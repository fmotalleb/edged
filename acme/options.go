package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fmotalleb/go-tools/log"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/challenge/resolver"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/arvancloud"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
	"go.uber.org/zap"

	"github.com/fmotalleb/edged/config"
)

const (
	defaultHttpTimeout    = 45 * time.Second
	defaultDNSHTTPTimeout = 30 * time.Second
)

type ManagerOption func(*managerOptions) error

type managerOptions struct {
	cfg config.ACMEConfig

	transport  *http.Transport
	httpClient *http.Client

	httpTimeout    time.Duration
	dnsHTTPTimeout time.Duration

	certKeyType certcrypto.KeyType

	registerAccount      bool
	termsOfServiceAgreed bool
	loadExistingCerts    bool

	recursiveNameservers []string
}

func defaultManagerOptions() managerOptions {
	return managerOptions{
		httpTimeout:          defaultHttpTimeout,
		dnsHTTPTimeout:       defaultDNSHTTPTimeout,
		certKeyType:          certcrypto.RSA2048,
		registerAccount:      true,
		termsOfServiceAgreed: true,
		loadExistingCerts:    true,
	}
}

func WithConfig(cfg config.ACMEConfig) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg = cfg
		return nil
	}
}

// Useful when you want options pattern without exposing every nested config type.
func WithConfigFunc(fn func(*config.ACMEConfig)) ManagerOption {
	return func(o *managerOptions) error {
		if fn == nil {
			return errors.New("nil ACME config mutation function")
		}

		fn(&o.cfg)
		return nil
	}
}

func WithEmail(email string) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.Email = email
		return nil
	}
}

func WithStoragePath(path string) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.StoragePath = path
		return nil
	}
}

func WithDirectoryURL(url string) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.DirectoryURL = url
		return nil
	}
}

func WithSOCKS5Proxy(proxy string) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.SOCKS5Proxy = proxy
		return nil
	}
}

func WithRenewBeforeDays(days int) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.RenewBeforeDays = days
		return nil
	}
}

func WithCheckIntervalHours(hours int) ManagerOption {
	return func(o *managerOptions) error {
		o.cfg.CheckIntervalHours = hours
		return nil
	}
}

func WithHTTPTransport(transport *http.Transport) ManagerOption {
	return func(o *managerOptions) error {
		if transport == nil {
			return errors.New("nil HTTP transport")
		}

		o.transport = transport
		return nil
	}
}

func WithHTTPClient(client *http.Client) ManagerOption {
	return func(o *managerOptions) error {
		if client == nil {
			return errors.New("nil HTTP client")
		}

		o.httpClient = client
		return nil
	}
}

func WithHTTPTimeout(timeout time.Duration) ManagerOption {
	return func(o *managerOptions) error {
		if timeout <= 0 {
			return errors.New("HTTP timeout must be positive")
		}

		o.httpTimeout = timeout
		return nil
	}
}

func WithDNSHTTPTimeout(timeout time.Duration) ManagerOption {
	return func(o *managerOptions) error {
		if timeout <= 0 {
			return errors.New("DNS HTTP timeout must be positive")
		}

		o.dnsHTTPTimeout = timeout
		return nil
	}
}

func WithCertificateKeyType(keyType certcrypto.KeyType) ManagerOption {
	return func(o *managerOptions) error {
		o.certKeyType = keyType
		return nil
	}
}

func WithRecursiveNameservers(nameservers ...string) ManagerOption {
	return func(o *managerOptions) error {
		o.recursiveNameservers = append([]string(nil), nameservers...)
		return nil
	}
}

func WithAccountRegistration(enabled bool) ManagerOption {
	return func(o *managerOptions) error {
		o.registerAccount = enabled
		return nil
	}
}

func WithTermsOfServiceAgreed(agreed bool) ManagerOption {
	return func(o *managerOptions) error {
		o.termsOfServiceAgreed = agreed
		return nil
	}
}

func WithLoadExistingCertificates(enabled bool) ManagerOption {
	return func(o *managerOptions) error {
		o.loadExistingCerts = enabled
		return nil
	}
}

// NewManager prepares the local certificate cache and HTTP-01 handler.
// Only a missing or expiring certificate requires contacting the CA.
func NewManager(ctx context.Context, opts ...ManagerOption) (*Manager, error) {
	logger := log.FromContext(ctx)

	options := defaultManagerOptions()
	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt(&options); err != nil {
			return nil, err
		}
	}

	cfg := options.cfg

	if strings.TrimSpace(cfg.StoragePath) == "" {
		return nil, errors.New("ACME storage path is required")
	}

	m := &Manager{
		managerOptions: options,
		certs:          make(map[string]*tls.Certificate),
	}

	// Listeners capture this provider before the first order is placed.
	for _, entry := range cfg.Challenges {
		if entry.Type == challenge.HTTP01 {
			m.httpChallenge = &httpChallengeProvider{}
			break
		}
	}
	if options.loadExistingCerts {
		if err := m.loadCertificatesFromDisk(ctx); err != nil {
			logger.Warn("Failed to load certificates from disk", zap.Error(err))
		}
	}
	return m, nil
}

// initCertifier runs under obtainMu. Publish the certifier only after successful
// registration so that the next check can retry a failed initialization.
func (m *Manager) initCertifier(ctx context.Context) error {
	cfg := m.cfg
	if err := mkStorageDirs(cfg); err != nil {
		return err
	}
	if m.transport == nil {
		transport, err := newACMETransport(ctx, cfg)
		if err != nil {
			return err
		}
		m.transport = transport
	}

	accountKeyPath := filepath.Join(cfg.StoragePath, "accounts", "private.key")

	accountKey, err := loadOrCreatePrivateKey(accountKeyPath)
	if err != nil {
		return fmt.Errorf("failed to manage account private key: %w", err)
	}

	userPath := filepath.Join(cfg.StoragePath, "accounts", "user.json")

	user, err := loadUser(userPath, accountKey)
	if err != nil {
		user = &User{
			Email: cfg.Email,
			key:   accountKey,
		}
	}

	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = cfg.DirectoryURL
	legoCfg.Certificate.KeyType = m.certKeyType

	if m.httpClient != nil {
		// Lego wraps the transport on each initialization.
		client := *m.httpClient
		legoCfg.HTTPClient = &client
	} else {
		legoCfg.HTTPClient = &http.Client{
			Transport: m.transport,
			Timeout:   m.httpTimeout,
		}
	}

	var accountURL string
	if user.Registration != nil {
		accountURL = user.Registration.URI
	}
	core, err := api.New(legoCfg.HTTPClient, legoCfg.UserAgent, legoCfg.CADirURL, accountURL, accountKey)
	if err != nil {
		return fmt.Errorf("failed to create ACME client: %w", err)
	}

	router, err := m.newChallengeRouter(ctx, core)
	if err != nil {
		return err
	}

	if m.registerAccount && user.Registration == nil {
		err = m.registerUser(log.FromContext(ctx), registration.NewRegistrar(core, user), user, userPath)
		if err != nil {
			return err
		}
	}

	m.certifier = certificate.NewCertifier(core, router, certificate.CertifierOptions(legoCfg.Certificate))
	return nil
}

func (m *Manager) registerUser(logger *zap.Logger, registrar *registration.Registrar, user *User, userPath string) error {
	logger.Info("Registering new ACME account", zap.String("email", m.cfg.Email))

	reg, err := registrar.Register(registration.RegisterOptions{
		TermsOfServiceAgreed: m.termsOfServiceAgreed,
	})
	if err != nil {
		return fmt.Errorf("failed to register ACME account: %w", err)
	}

	user.Registration = reg

	if err := saveUser(userPath, user); err != nil {
		logger.Warn("Failed to save account registration to disk", zap.Error(err))
	}

	logger.Info("ACME Account registered successfully", zap.String("uri", reg.URI))
	return nil
}

func mkStorageDirs(cfg config.ACMEConfig) error {
	if err := os.MkdirAll(filepath.Join(cfg.StoragePath, "accounts"), 0o700); err != nil {
		return fmt.Errorf("failed to create storage dir: %w", err)
	}

	if err := os.MkdirAll(filepath.Join(cfg.StoragePath, "certs"), 0o700); err != nil {
		return fmt.Errorf("failed to create certs dir: %w", err)
	}
	return nil
}

// Optional compatibility helper if you still want config-first call sites.
func NewManagerFromConfig(ctx context.Context, cfg config.ACMEConfig, opts ...ManagerOption) (*Manager, error) {
	allOpts := make([]ManagerOption, 0, len(opts)+1)
	allOpts = append(allOpts, WithConfig(cfg))
	allOpts = append(allOpts, opts...)

	return NewManager(ctx, allOpts...)
}

func newACMETransport(ctx context.Context, cfg config.ACMEConfig) (*http.Transport, error) {
	logger := log.FromContext(ctx)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	// Disable ACME server certificate verification when explicitly set to false.
	if cfg.VerifySSL != nil && !*cfg.VerifySSL {
		tlsConfig.InsecureSkipVerify = true
		logger.Warn("ACME server TLS verification is disabled (VERIFY_SSL_ACME=false)")
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}

	if cfg.SOCKS5Proxy == "" {
		return transport, nil
	}

	proxyURL, err := url.Parse(cfg.SOCKS5Proxy)
	if err != nil {
		return nil, fmt.Errorf("invalid socks5_proxy URL %q: %w", cfg.SOCKS5Proxy, err)
	}

	logger.Info(
		"Configuring Let's Encrypt HTTP client to use SOCKS5 proxy",
		zap.String("proxy", cfg.SOCKS5Proxy),
	)

	transport.Proxy = http.ProxyURL(proxyURL)

	return transport, nil
}

// Each provider gets a prober with exactly one challenge type. All probers
// share an account and a certifier, so an order can mix HTTP and DNS names.
func (m *Manager) newChallengeRouter(ctx context.Context, core *api.Core) (*challengeRouter, error) {
	logger := log.FromContext(ctx)
	entries := m.cfg.Challenges
	providers := make([]challenge.Provider, len(entries))
	for i := range entries {
		switch entries[i].Type {
		case challenge.HTTP01:
			continue
		case "", challenge.DNS01:
			var err error
			providers[i], err = m.newDNS01Provider(ctx, &entries[i])
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported ACME challenge type %q", entries[i].Type)
		}
	}

	timeouts := dnsTimeouts(providers)
	nameservers := resolveRecursiveNameservers(entries, m.recursiveNameservers)
	router := &challengeRouter{entries: entries}
	for i, p := range entries {
		solvers := resolver.NewSolversManager(core)
		var err error
		if p.Type == challenge.HTTP01 {
			err = solvers.SetHTTP01Provider(m.httpChallenge)
		} else {
			provider := timedDNSProvider{Provider: providers[i], propagationTiming: timeouts}
			err = solvers.SetDNS01Provider(provider, dns01.AddRecursiveNameservers(nameservers))
		}
		if err != nil {
			return nil, fmt.Errorf("failed to configure ACME challenge %d: %w", i, err)
		}
		router.probers = append(router.probers, resolver.NewProber(solvers))
		logger.Info("Configured ACME challenge",
			zap.Stringer("type", p.Type),
			zap.String("name", p.Name),
			zap.Strings("match", p.Match),
			zap.Bool("default", i == 0))
	}
	return router, nil
}

// resolveRecursiveNameservers picks the nameservers used to verify TXT
// propagation: an explicit option wins, then the first provider entry that
// configures its own list, then the public defaults.
func resolveRecursiveNameservers(providers []config.ChallengeConfig, override []string) []string {
	if len(override) > 0 {
		return override
	}

	for i := range providers {
		if providers[i].Type != challenge.HTTP01 && len(providers[i].RecursiveNameservers) > 0 {
			return providers[i].RecursiveNameservers
		}
	}

	return defaultRecursiveNS
}

// newDNS01Provider builds the lego challenge provider for one config entry.
func (m *Manager) newDNS01Provider(
	ctx context.Context,
	p *config.ChallengeConfig,
) (challenge.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(p.Name)) {
	case "arvancloud":
		return m.newArvanCloudDNS01Provider(ctx, p)

	case "cloudflare":
		return m.newCloudflareDNS01Provider(ctx, p)

	default:
		return nil, fmt.Errorf("unsupported ACME DNS provider %q (supported: arvancloud, cloudflare)", p.Name)
	}
}

// newArvanCloudDNS01Provider builds the ArvanCloud challenge provider for
// one acme.challenges entry.
func (m *Manager) newArvanCloudDNS01Provider(
	ctx context.Context,
	p *config.ChallengeConfig,
) (challenge.Provider, error) {
	logger := log.FromContext(ctx)

	if p.ArvanCloud.APIKey == "" {
		return nil, errors.New("arvancloud DNS provider requires api_key")
	}

	logger.Info("Configuring ArvanCloud DNS-01 challenge provider...")

	arvConfig := arvancloud.NewDefaultConfig()
	arvConfig.APIKey = p.ArvanCloud.APIKey

	if p.ArvanCloud.PropagationTimeout > 0 {
		arvConfig.PropagationTimeout = time.Duration(p.ArvanCloud.PropagationTimeout) * time.Second
	}

	if p.ArvanCloud.PollingInterval > 0 {
		arvConfig.PollingInterval = time.Duration(p.ArvanCloud.PollingInterval) * time.Second
	}

	if p.ArvanCloud.TTL > 0 {
		arvConfig.TTL = p.ArvanCloud.TTL
	}

	if p.UseSOCKS5 && m.transport != nil {
		logger.Info("Routing ArvanCloud DNS API requests via SOCKS5 proxy")

		arvConfig.HTTPClient = &http.Client{
			Transport: m.transport,
			Timeout:   m.dnsHTTPTimeout,
		}
	}

	innerProvider, err := arvancloud.NewDNSProviderConfig(arvConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize ArvanCloud DNS provider: %w", err)
	}

	// Wrap in a fix provider that cleans stale records before creating new ones,
	// preventing "DNS Record Data is duplicate" 422 errors from the ArvanCloud API.
	return newArvancloudFixProvider(
		innerProvider,
		p.ArvanCloud.APIKey,
		arvConfig.HTTPClient,
	), nil
}

// newCloudflareDNS01Provider builds the Cloudflare challenge provider for
// one acme.challenges entry.
func (m *Manager) newCloudflareDNS01Provider(
	ctx context.Context,
	p *config.ChallengeConfig,
) (challenge.Provider, error) {
	logger := log.FromContext(ctx)

	logger.Info("Configuring Cloudflare DNS-01 challenge provider...")

	cfConfig := cloudflare.NewDefaultConfig()

	if p.Cloudflare.APIToken != "" {
		cfConfig.AuthToken = p.Cloudflare.APIToken
		cfConfig.ZoneToken = p.Cloudflare.ZoneToken
	} else {
		cfConfig.AuthEmail = p.Cloudflare.AuthEmail
		cfConfig.AuthKey = p.Cloudflare.AuthKey
	}

	if p.Cloudflare.PropagationTimeout > 0 {
		cfConfig.PropagationTimeout = time.Duration(p.Cloudflare.PropagationTimeout) * time.Second
	}

	if p.Cloudflare.PollingInterval > 0 {
		cfConfig.PollingInterval = time.Duration(p.Cloudflare.PollingInterval) * time.Second
	}

	if p.Cloudflare.TTL > 0 {
		cfConfig.TTL = p.Cloudflare.TTL
	}

	if p.UseSOCKS5 && m.transport != nil {
		logger.Info("Routing Cloudflare DNS API requests via SOCKS5 proxy")

		cfConfig.HTTPClient = &http.Client{
			Transport: m.transport,
			Timeout:   m.dnsHTTPTimeout,
		}
	}

	provider, err := cloudflare.NewDNSProviderConfig(cfConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize Cloudflare DNS provider: %w", err)
	}

	return provider, nil
}
