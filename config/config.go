package config

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	toolconfig "github.com/fmotalleb/go-tools/config"
	"github.com/fmotalleb/go-tools/decoder"
	"github.com/fmotalleb/go-tools/defaulter"
	"github.com/fmotalleb/go-tools/log"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-playground/validator/v10"
	"go.uber.org/zap"
)

// validate is the shared validator instance with custom validations registered.
var validate = func() *validator.Validate {
	v := validator.New(validator.WithRequiredStructEnabled())
	// Register custom cross-field / conditional validations on the top-level Config.
	v.RegisterStructValidation(configStructLevelValidation, Config{})
	v.RegisterStructValidation(listenerStructLevelValidation, ListenerConfig{})
	return v
}()

// Config represents the top-level configuration structure.
type Config struct {
	DefaultUpstreamSOCKS5Proxy string                     `yaml:"default_upstream_socks5_proxy" mapstructure:"default_upstream_socks5_proxy"`
	Listeners                  []ListenerConfig           `yaml:"listeners" mapstructure:"listeners" validate:"required,min=1,dive"`
	ACME                       ACMEConfig                 `yaml:"acme" mapstructure:"acme"`
	EphemeralCertificate       EphemeralCertificateConfig `yaml:"ephemeral_certificate" mapstructure:"ephemeral_certificate" env_prefix:"EPHEMERAL_CERT"`
}

// EphemeralCertificateConfig describes the in-memory, self-signed TLS fallback.
type EphemeralCertificateConfig struct {
	CommonName   string        `yaml:"common_name" mapstructure:"common_name" env:"COMMON_NAME" default:"edged"`
	Organization string        `yaml:"organization" mapstructure:"organization" env:"ORGANIZATION" default:"edged"`
	DNSNames     []string      `yaml:"dns_names" mapstructure:"dns_names" env:"DNS_NAMES" validate:"dive,required,ascii" default:"example.com"`
	IPAddresses  []string      `yaml:"ip_addresses" mapstructure:"ip_addresses" env:"IP_ADDRESSES" validate:"dive,ip"`
	Validity     time.Duration `yaml:"validity" mapstructure:"validity" env:"VALIDITY" default:"24h" validate:"gte=1s"`
}

// ListenerConfig defines a network listener (e.g., HTTP or HTTPS).
type ListenerConfig struct {
	Name                string        `yaml:"name" mapstructure:"name"`
	Address             string        `yaml:"address" mapstructure:"address" validate:"required"`
	Protocol            string        `yaml:"protocol" mapstructure:"protocol" validate:"required,oneof=http https"`
	RedirectToHTTPS     bool          `yaml:"redirect_to_https" mapstructure:"redirect_to_https"`
	UpstreamSOCKS5Proxy string        `yaml:"upstream_socks5_proxy" mapstructure:"upstream_socks5_proxy"`
	TLS                 TLSConfig     `yaml:"tls" mapstructure:"tls"`
	Routes              []RouteConfig `yaml:"routes" mapstructure:"routes" validate:"dive"`
	ProxyProtocol       string        `yaml:"proxy_protocol" mapstructure:"proxy_protocol" default:"none" validate:"omitempty,oneof=none 1 2"`

	ReadTimeout  time.Duration `yaml:"read_timeout" mapstructure:"read_timeout" default:"15s"`
	WriteTimeout time.Duration `yaml:"write_timeout" mapstructure:"write_timeout" default:"60s"`
	IdleTimeout  time.Duration `yaml:"idle_timeout" mapstructure:"idle_timeout" default:"12s"`
}

// TLSConfig defines TLS settings for a listener.
type TLSConfig struct {
	Enabled  bool     `yaml:"enabled" mapstructure:"enabled"`
	UseACME  bool     `yaml:"use_acme" mapstructure:"use_acme"`
	Domains  []string `yaml:"domains" mapstructure:"domains"`
	CertFile string   `yaml:"cert_file" mapstructure:"cert_file"`
	KeyFile  string   `yaml:"key_file" mapstructure:"key_file"`
}

// RouteConfig defines routing rules from virtual host/path to upstream backends.
type RouteConfig struct {
	Host                string            `yaml:"host" mapstructure:"host"`
	PathPrefix          string            `yaml:"path_prefix" mapstructure:"path_prefix" default:"/"`
	Upstream            string            `yaml:"upstream" mapstructure:"upstream" validate:"omitempty,url"`
	VerifySSL           *bool             `yaml:"verify_ssl" mapstructure:"verify_ssl" env:"VERIFY_SSL_UPSTREAM"`
	StripPrefix         bool              `yaml:"strip_prefix" mapstructure:"strip_prefix"`
	NoTLSTermination    bool              `yaml:"no_tls_termination" mapstructure:"no_tls_termination"`
	Timeout             time.Duration     `yaml:"timeout" mapstructure:"timeout" default:"30s"`
	CustomHeaders       map[string]string `yaml:"custom_headers" mapstructure:"custom_headers"`
	Debug               bool              `yaml:"debug" mapstructure:"debug" env:"DEBUG"`
	UpstreamSOCKS5Proxy string            `yaml:"upstream_socks5_proxy" mapstructure:"upstream_socks5_proxy"`

	DialerTimeout          time.Duration `yaml:"dialer_timeout" mapstructure:"dialer_timeout" default:"30s"`
	DialerKeepalive        time.Duration `yaml:"dialer_keepalive" mapstructure:"dialer_keepalive" default:"30s"`
	ForceAttemptHTTP2      bool          `yaml:"force_attempt_http2" mapstructure:"force_attempt_http2" default:"true"`
	MaxIdleConns           int           `yaml:"max_idle_conns" mapstructure:"max_idle_conns" default:"100"`
	IdleConnTimeout        time.Duration `yaml:"idle_conn_timeout" mapstructure:"idle_conn_timeout" default:"90s"`
	TLSHandshakeTimeout    time.Duration `yaml:"tls_handshake_timeout" mapstructure:"tls_handshake_timeout" default:"10s"`
	ExpectContinueTimeout  time.Duration `yaml:"expect_continue_timeout" mapstructure:"expect_continue_timeout" default:"1s"`
	PassthroughIdleTimeout time.Duration `yaml:"passthrough_idle_timeout" mapstructure:"passthrough_idle_timeout" default:"30s"`
	ProxyProtocol          string        `yaml:"proxy_protocol" mapstructure:"proxy_protocol" default:"none" validate:"omitempty,oneof=none 1 2"`

	// RealIPHeader is the HTTP header to read the real client IP from.
	// When empty, no real-IP header is trusted — the direct connection
	// RemoteAddr is used as the client IP.
	// Common values: "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Forwarded-For".
	RealIPHeader string `yaml:"real_ip_header" mapstructure:"real_ip_header"`

	// TrustedEdgeProxyIPs is a list of CIDR ranges (e.g. "10.0.0.0/8",
	// "172.16.0.0/12") identifying edge proxy / load balancer addresses.
	// The real_ip_header is ONLY trusted when the direct connection's
	// RemoteAddr falls within one of these ranges. Without this, spoofed
	// headers from untrusted clients are ignored.
	TrustedEdgeProxyIPs []string `yaml:"trusted_edge_proxy_ips" mapstructure:"trusted_edge_proxy_ips"`
}

// ACMEConfig defines global settings for Let's Encrypt certificate acquisition.
// Note: Email is only *conditionally* required (when a listener uses ACME), so it
// isn't marked `required` here; that's enforced in configStructLevelValidation.
type ACMEConfig struct {
	Email              string            `yaml:"email" mapstructure:"email" validate:"omitempty,email"`
	DirectoryURL       string            `yaml:"directory_url" mapstructure:"directory_url" default:"https://acme-v02.api.letsencrypt.org/directory" validate:"omitempty,url"`
	VerifySSL          *bool             `yaml:"verify_ssl" mapstructure:"verify_ssl" env:"VERIFY_SSL_ACME"`
	SOCKS5Proxy        string            `yaml:"socks5_proxy" mapstructure:"socks5_proxy"`
	StoragePath        string            `yaml:"storage_path" mapstructure:"storage_path" default:"./acme_storage"`
	RenewBeforeDays    int               `yaml:"renew_before_days" mapstructure:"renew_before_days" default:"30" validate:"gte=1"`
	CheckIntervalHours int               `yaml:"check_interval_hours" mapstructure:"check_interval_hours" default:"24" validate:"gte=1"`
	ClientTimeout      time.Duration     `yaml:"client_timeout" mapstructure:"client_timeout" default:"40s"`
	Challenges         []ChallengeConfig `yaml:"challenges" mapstructure:"challenges" validate:"dive"`
}

// ChallengeConfig defines one entry in acme.challenges for DNS-01 or HTTP-01.
// Each entry selects the domains it serves through glob match patterns.
type ChallengeConfig struct {
	Type challenge.Type `yaml:"type" mapstructure:"type" default:"dns-01" validate:"oneof=dns-01 http-01"`

	// Match lists glob patterns (see MatchDomain) of the domains served by
	// this provider, e.g. "example.org", "*.cdn.example.org" or "*".
	// Entries are evaluated in configuration order and the first entry whose
	// patterns hit a domain wins. The first entry needs no patterns: it is
	// the default provider for domains no other entry matches, and match
	// patterns on entries after the first are required so they stay reachable.
	Match []string `yaml:"match" mapstructure:"match"`

	// Name selects the DNS provider and is ignored for HTTP-01.
	Name                 string           `yaml:"name" mapstructure:"name"`
	UseSOCKS5            bool             `yaml:"use_socks5" mapstructure:"use_socks5"`
	RecursiveNameservers []string         `yaml:"recursive_nameservers" mapstructure:"recursive_nameservers"`
	ArvanCloud           ArvanCloudConfig `yaml:"arvancloud" mapstructure:"arvancloud"`
	Cloudflare           CloudflareConfig `yaml:"cloudflare" mapstructure:"cloudflare"`
}

// MatchesDomain reports whether any of the entry's glob patterns selects it
// for the given domain. It does not consider the entry's position, so the
// default entry (the first one) reports false for domains outside its match
// patterns even though it still serves them as the fallback.
func (p ChallengeConfig) MatchesDomain(domain string) bool {
	return MatchGlobs(p.Match, domain)
}

// SelectChallenge returns the index of the provider entry selected for the
// domain: the first entry whose match globs hit the domain, falling back to
// the first configured entry (the default provider). It returns -1 when no
// provider is configured.
func SelectChallenge(providers []ChallengeConfig, domain string) int {
	if len(providers) == 0 {
		return -1
	}
	for i := range providers {
		if providers[i].MatchesDomain(domain) {
			return i
		}
	}
	return 0
}

// UsesHTTP01 reports whether the provider selected for domain uses HTTP-01.
func (c ACMEConfig) UsesHTTP01(domain string) bool {
	index := SelectChallenge(c.Challenges, domain)
	return index >= 0 && c.Challenges[index].Type == challenge.HTTP01
}

// ArvanCloudConfig contains credentials and timings for ArvanCloud DNS.
type ArvanCloudConfig struct {
	APIKey             string `yaml:"api_key" mapstructure:"api_key" env:"ARVANCLOUD_API_KEY"`
	PropagationTimeout int    `yaml:"propagation_timeout" mapstructure:"propagation_timeout" default:"120" validate:"gte=1"`
	PollingInterval    int    `yaml:"polling_interval" mapstructure:"polling_interval" default:"2" validate:"gte=1"`
	TTL                int    `yaml:"ttl" mapstructure:"ttl" default:"600" validate:"gte=1"`
}

// CloudflareConfig contains credentials and timings for Cloudflare DNS.
type CloudflareConfig struct {
	APIToken           string `yaml:"api_token" mapstructure:"api_token" env:"CLOUDFLARE_DNS_API_TOKEN"`
	ZoneToken          string `yaml:"zone_token" mapstructure:"zone_token" env:"CLOUDFLARE_ZONE_API_TOKEN"`
	AuthEmail          string `yaml:"auth_email" mapstructure:"auth_email" env:"CLOUDFLARE_EMAIL"`
	AuthKey            string `yaml:"auth_key" mapstructure:"auth_key" env:"CLOUDFLARE_API_KEY"`
	PropagationTimeout int    `yaml:"propagation_timeout" mapstructure:"propagation_timeout" default:"120" validate:"gte=1"`
	PollingInterval    int    `yaml:"polling_interval" mapstructure:"polling_interval" default:"2" validate:"gte=1"`
	TTL                int    `yaml:"ttl" mapstructure:"ttl" default:"300" validate:"gte=1"`
}

// listenerStructLevelValidation covers rules that can't be expressed as simple tags
// on a single field of ListenerConfig.
func listenerStructLevelValidation(sl validator.StructLevel) {
	l := sl.Current().Interface().(ListenerConfig)

	// use_acme requires at least one domain
	if l.Protocol == "https" && l.TLS.UseACME && len(l.TLS.Domains) == 0 {
		sl.ReportError(l.TLS.Domains, "Domains", "Domains", "required_with_acme", "")
	}

	// A route without an upstream is only valid when the listener redirects to HTTPS.
	for i, r := range l.Routes {
		if r.Upstream == "" && !l.RedirectToHTTPS {
			sl.ReportError(l.Routes[i].Upstream, fmt.Sprintf("Routes[%d].Upstream", i), "Upstream", "required_without_redirect", "")
		}
	}
}

// configStructLevelValidation handles cross-cutting rules that span multiple
// sub-structs (e.g. ACME email required when any listener uses ACME, and DNS
// provider coverage/credentials for every domain served via DNS-01).
func configStructLevelValidation(sl validator.StructLevel) {
	c := sl.Current().Interface().(Config)

	usesACME := false
	for _, l := range c.Listeners {
		if l.TLS.UseACME {
			usesACME = true
			break
		}
	}

	if usesACME && c.ACME.Email == "" {
		sl.ReportError(c.ACME.Email, "ACME.Email", "Email", "required_with_acme", "")
	}

	domains := c.acmeDomains()
	validateChallenges(sl, &c.ACME, len(domains) > 0)
	validateHTTP01Domains(sl, &c, domains)
}

func validateHTTP01Domains(sl validator.StructLevel, cfg *Config, domains []string) {
	hasHTTPListener := slices.ContainsFunc(cfg.Listeners, func(l ListenerConfig) bool { return l.Protocol == "http" })
	for _, domain := range domains {
		if !cfg.ACME.UsesHTTP01(domain) {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			sl.ReportError(domain, "ACME.Challenges", "Challenges", "http_wildcard", domain)
		} else if !hasHTTPListener {
			sl.ReportError(domain, "Listeners", "Listeners", "http_listener_required", domain)
		}
	}
}

// validateChallenges always checks DNS provider names. Match rules and
// credentials are required only when a listener requests certificates.
func validateChallenges(sl validator.StructLevel, acme *ACMEConfig, active bool) {
	if active && len(acme.Challenges) == 0 {
		sl.ReportError(acme.Challenges, "ACME.Challenges", "Challenges", "dns_provider_required", "")
		return
	}

	for i := range acme.Challenges {
		p := acme.Challenges[i]
		ns := fmt.Sprintf("ACME.Challenges[%d]", i)

		if p.Type == challenge.DNS01 {
			validateDNSProvider(sl, p, ns, active)
		}
		if !active {
			continue
		}

		// Only the first entry may omit match: it is the default provider.
		// A later entry without patterns could never be selected.
		if i > 0 && len(p.Match) == 0 {
			sl.ReportError(p.Match, ns+".Match", "Match", "match_required", "")
		}

		for _, pattern := range p.Match {
			if err := ValidateGlobPattern(pattern); err != nil {
				sl.ReportError(pattern, ns+".Match", "Match", "invalid_domain_pattern", pattern)
				break
			}
		}
	}
}

// validateDNSProvider checks the provider name and credentials for a DNS-01 entry.
func validateDNSProvider(sl validator.StructLevel, p ChallengeConfig, ns string, requireCredentials bool) {
	switch p.Name {
	case "":
		sl.ReportError(p.Name, ns+".Name", "Name", "required", "")
	case "arvancloud":
		if requireCredentials && p.ArvanCloud.APIKey == "" {
			sl.ReportError(p.ArvanCloud.APIKey, ns+".ArvanCloud.APIKey", "APIKey", "dns_api_key_required", "")
		}
	case "cloudflare":
		cf := p.Cloudflare
		if requireCredentials && cf.APIToken == "" && (cf.AuthEmail == "" || cf.AuthKey == "") {
			sl.ReportError(cf.APIToken, ns+".Cloudflare", "Cloudflare", "dns_credentials_required", "")
		}
	default:
		sl.ReportError(p.Name, ns+".Name", "Name", "oneof", "arvancloud cloudflare")
	}
}

// Load merges configuration files and their includes before decoding and validating them.
func Load(ctx context.Context, path string) (*Config, error) {
	logger := log.FromContext(ctx)
	logger.Info("Loading configuration file", zap.String("path", path))

	raw, err := toolconfig.ReadAndMergeConfig(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read and merge config %q: %w", path, err)
	}
	// The reader returns an empty map when no files match or all reads fail.
	if len(raw) == 0 {
		return nil, fmt.Errorf("no configuration loaded from %q", path)
	}

	var cfg Config
	if err := decoder.Decode(&cfg, raw); err != nil {
		return nil, fmt.Errorf("decode config %q: %w", path, err)
	}
	if err := cfg.setDefaults(ctx); err != nil {
		return nil, fmt.Errorf("failed to apply configuration defaults: %w", err)
	}
	if err := cfg.validate(ctx); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	logger.Info("Configuration loaded and validated successfully", zap.Int("listener_count", len(cfg.Listeners)))
	return &cfg, nil
}

// setDefaults applies `default`/`env` tag values via defaulter, then resolves
// the values that depend on sibling/parent fields (protocol inference and
// hierarchical SOCKS5 proxy inheritance).
func (c *Config) setDefaults(_ context.Context) error {
	if err := defaulter.ApplyDefaults(c, nil); err != nil {
		return err
	}

	for i := range c.Listeners {
		l := &c.Listeners[i]
		if l.Protocol == "" {
			if strings.HasSuffix(l.Address, ":443") {
				l.Protocol = "https"
			} else {
				l.Protocol = "http"
			}
		}
		if l.UpstreamSOCKS5Proxy == "" && c.DefaultUpstreamSOCKS5Proxy != "" {
			l.UpstreamSOCKS5Proxy = c.DefaultUpstreamSOCKS5Proxy
		}

		for j := range l.Routes {
			r := &l.Routes[j]
			if r.UpstreamSOCKS5Proxy == "" && l.UpstreamSOCKS5Proxy != "" {
				r.UpstreamSOCKS5Proxy = l.UpstreamSOCKS5Proxy
			}
		}
	}

	cert := &c.EphemeralCertificate
	for i, name := range cert.DNSNames {
		cert.DNSNames[i] = strings.TrimSpace(name)
	}
	for i, addr := range cert.IPAddresses {
		cert.IPAddresses[i] = strings.TrimSpace(addr)
	}
	if len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0 {
		cert.DNSNames = c.acmeDomains()
		if len(cert.DNSNames) == 0 {
			cert.DNSNames = []string{cert.CommonName}
		}
	}

	return nil
}

// validate runs go-playground/validator over the config tree and turns any
// validation errors into a readable, aggregated error.
func (c *Config) validate(_ context.Context) error {
	if err := validate.Struct(c); err != nil {
		var invalid *validator.InvalidValidationError
		if errors.As(err, &invalid) {
			return fmt.Errorf("invalid validation target: %w", err)
		}
		var ve validator.ValidationErrors
		if errors.As(err, &ve) {
			msgs := make([]string, 0, len(ve))
			for _, fe := range ve {
				msgs = append(msgs, formatFieldError(fe))
			}
			return fmt.Errorf("configuration validation failed: %s", strings.Join(msgs, "; "))
		}
		return err
	}
	return nil
}

// formatFieldError converts a single FieldError into a human-friendly message
// with hints for the custom tags we register above.
func formatFieldError(fe validator.FieldError) string {
	ns := fe.Namespace()
	switch fe.Tag() {
	case "required":
		return ns + " is required"
	case "min":
		return fmt.Sprintf("%s must have at least %s items", ns, fe.Param())
	case "gte":
		return fmt.Sprintf("%s must be >= %s", ns, fe.Param())
	case "oneof":
		return fmt.Sprintf("%s must be one of [%s], got '%v'", ns, fe.Param(), fe.Value())
	case "url":
		return fmt.Sprintf("%s must be a valid URL, got '%v'", ns, fe.Value())
	case "email":
		return fmt.Sprintf("%s must be a valid email, got '%v'", ns, fe.Value())
	case "required_with_acme":
		return ns + " is required when TLS use_acme is enabled"
	case "required_without_redirect":
		return ns + " is required (route has no upstream and listener does not redirect_to_https)"
	case "dns_provider_required":
		return ns + " is required: at least one acme.challenges entry must be configured when a listener uses use_acme"
	case "http_wildcard":
		return fmt.Sprintf("%s selects HTTP-01 for %q, but wildcard certificates require DNS-01", ns, fe.Param())
	case "http_listener_required":
		return fmt.Sprintf("%s must include an HTTP listener to serve the HTTP-01 challenge for %q", ns, fe.Param())
	case "match_required":
		return ns + " is required for acme.challenges entries after the first one (the first entry is the default provider)"
	case "invalid_domain_pattern":
		return fmt.Sprintf("%s contains an invalid glob pattern '%s'", ns, fe.Param())
	case "dns_api_key_required":
		return ns + " is required to solve DNS-01 challenges (set arvancloud.api_key on this acme.challenges entry)"
	case "dns_credentials_required":
		return ns + " is incomplete: provide cloudflare api_token OR (auth_email and auth_key) to solve DNS-01 challenges"
	default:
		return fmt.Sprintf("%s failed '%s' validation", ns, fe.Tag())
	}
}

// acmeDomains collects all unique domains across all HTTPS listeners that
// use ACME, lowercased and trimmed.
func (c *Config) acmeDomains() []string {
	domainSet := make(map[string]struct{})
	for _, l := range c.Listeners {
		if l.Protocol == "https" && l.TLS.Enabled && l.TLS.UseACME {
			for _, d := range l.TLS.Domains {
				domainSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
			}
		}
	}
	domains := make([]string, 0, len(domainSet))
	for d := range domainSet {
		domains = append(domains, d)
	}
	slices.Sort(domains)
	return domains
}

// GetAllACMEDomains collects all unique domains across all HTTPS listeners that use ACME.
func (c *Config) GetAllACMEDomains() []string {
	return c.acmeDomains()
}
