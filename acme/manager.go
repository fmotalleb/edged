package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fmotalleb/go-tools/constants"
	"github.com/fmotalleb/go-tools/log"
	"github.com/go-acme/lego/v4/certificate"
	"go.uber.org/zap"
)

var defaultRecursiveNS = []string{"8.8.8.8:53", "1.1.1.1:53"}

// Manager handles automatic TLS certificate acquisition, renewal, and serving via Lego and Let's Encrypt.
type Manager struct {
	managerOptions
	certifier     *certificate.Certifier
	httpChallenge *httpChallengeProvider
	certs         map[string]*tls.Certificate // Map from domain name / wildcard pattern to TLS cert
	mu            sync.RWMutex
	obtainMu      sync.Mutex // Mutex to prevent duplicate concurrent obtain requests
}

// GetCertificate looks up an exact name, then a single-label wildcard.
// A nil result lets the listener serve its ephemeral certificate.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSpace(hello.ServerName))
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	if cert := m.certs[name]; validAt(cert, now) {
		return cert, nil
	}
	if _, suffix, ok := strings.Cut(name, "."); ok {
		if cert := m.certs["*."+suffix]; validAt(cert, now) {
			return cert, nil
		}
	}
	return nil, nil
}

// Go populates Leaf for both tls.LoadX509KeyPair and tls.X509KeyPair.
func validAt(cert *tls.Certificate, now time.Time) bool {
	return cert != nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter)
}

// EnsureDomains serializes orders without blocking TLS handshakes on ACME.
func (m *Manager) EnsureDomains(ctx context.Context, domains []string) error {
	m.obtainMu.Lock()
	defer m.obtainMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if !m.needsCertificate(domains) {
		return nil
	}
	return m.obtainCertificate(ctx, domains)
}

func (m *Manager) needsCertificate(domains []string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	renewBefore := now.Add(time.Duration(m.cfg.RenewBeforeDays) * constants.Day)
	for _, domain := range domains {
		cert := m.certs[strings.ToLower(strings.TrimSpace(domain))]
		if !validAt(cert, now) || cert.Leaf.NotAfter.Before(renewBefore) {
			return true
		}
	}
	return false
}

// obtainCertificate requests a new or renewed certificate for the domain bundle.
func (m *Manager) obtainCertificate(ctx context.Context, domains []string) error {
	logger := log.FromContext(ctx)
	if m.certifier == nil {
		if err := m.initCertifier(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	logger.Info("Requesting certificate via Let's Encrypt", zap.Strings("domains", domains))
	request := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}

	certificates, err := m.certifier.Obtain(request)
	if err != nil {
		return fmt.Errorf("failed to obtain certificate for %v: %w", domains, err)
	}

	logger.Info("Successfully obtained certificate bundle", zap.Strings("domains", domains))

	primaryDomain := strings.ReplaceAll(strings.ToLower(domains[0]), "*", "_wildcard")
	certPath := filepath.Join(m.cfg.StoragePath, "certs", primaryDomain+".crt")
	keyPath := filepath.Join(m.cfg.StoragePath, "certs", primaryDomain+".key")

	if err = os.WriteFile(certPath, certificates.Certificate, 0o600); err != nil {
		return fmt.Errorf("failed to save cert to disk: %w", err)
	}
	if err = os.WriteFile(keyPath, certificates.PrivateKey, 0o600); err != nil {
		return fmt.Errorf("failed to save key to disk: %w", err)
	}
	var tlsCert tls.Certificate
	tlsCert, err = tls.X509KeyPair(certificates.Certificate, certificates.PrivateKey)
	if err != nil {
		return fmt.Errorf("failed to parse X509 key pair: %w", err)
	}

	m.mu.Lock()
	for _, d := range domains {
		dLower := strings.ToLower(strings.TrimSpace(d))
		m.certs[dLower] = &tlsCert
	}
	m.mu.Unlock()

	return nil
}

// StartRenewalDaemon checks certificates immediately in the background and
// repeats at the configured interval, including after a failed first attempt.
func (m *Manager) StartRenewalDaemon(ctx context.Context, domains []string) {
	interval := time.Duration(m.cfg.CheckIntervalHours) * time.Hour
	if interval <= 0 {
		interval = constants.Day
	}

	logger := log.FromContext(ctx)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if err := m.EnsureDomains(ctx, domains); err != nil {
				logger.Warn("Failed to acquire or renew certificates", zap.Error(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// loadCertificatesFromDisk scans the certs directory and loads existing certs into memory.
func (m *Manager) loadCertificatesFromDisk(ctx context.Context) error {
	logger := log.FromContext(ctx)
	certDir := filepath.Join(m.cfg.StoragePath, "certs")
	files, err := os.ReadDir(certDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".crt") {
			continue
		}
		baseName := strings.TrimSuffix(file.Name(), ".crt")
		certPath := filepath.Join(certDir, file.Name())
		keyPath := filepath.Join(certDir, baseName+".key")

		if _, err := os.Stat(keyPath); os.IsNotExist(err) {
			continue
		}

		tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			logger.Warn("Failed to load X509 key pair from disk", zap.String("base_name", baseName), zap.Error(err))
			continue
		}

		dnsNames := tlsCert.Leaf.DNSNames
		if len(dnsNames) == 0 {
			domain := strings.ReplaceAll(baseName, "_wildcard", "*")
			dnsNames = []string{domain}
		}

		m.mu.Lock()
		for _, d := range dnsNames {
			dLower := strings.ToLower(strings.TrimSpace(d))
			m.certs[dLower] = &tlsCert
			logger.Info("Loaded certificate from disk", zap.String("domain", dLower), zap.Time("expires", tlsCert.Leaf.NotAfter))
		}
		m.mu.Unlock()
	}
	return nil
}

// loadOrCreatePrivateKey loads an ECDSA private key from disk or generates a new P-256 key.
func loadOrCreatePrivateKey(path string) (crypto.PrivateKey, error) {
	// #nosec G304 -- This variable is loaded from config.
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}

	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	pemBlock := &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	// #nosec G304 -- This variable is loaded from config.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	if err := pem.Encode(file, pemBlock); err != nil {
		return nil, err
	}

	return key, nil
}
