package proxy

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/go-acme/lego/v4/certcrypto"

	"github.com/fmotalleb/edged/acme"
	"github.com/fmotalleb/edged/config"
)

func TestEphemeralCertificateSharedAndReplacedOnExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{EphemeralCertificate: config.EphemeralCertificateConfig{
			CommonName: "fallback", Validity: time.Hour,
		}}
		s := NewServer(cfg, nil)
		listener := config.ListenerConfig{TLS: config.TLSConfig{Enabled: true}}
		first, err := s.buildTLSConfig(t.Context(), listener)
		assert.NoError(t, err)
		initial := s.ephemeral.cert
		assert.NotZero(t, initial)

		listener.TLS.CertFile = filepath.Join(t.TempDir(), "missing.crt")
		listener.TLS.KeyFile = filepath.Join(t.TempDir(), "missing.key")
		second, err := s.buildTLSConfig(t.Context(), listener)
		assert.NoError(t, err)
		hello := &tls.ClientHelloInfo{ServerName: "unknown.example"}
		cert, err := second.GetCertificate(hello)
		assert.NoError(t, err)
		assert.True(t, cert == initial)

		time.Sleep(time.Hour)
		replacement, err := first.GetCertificate(hello)
		assert.NoError(t, err)
		assert.False(t, replacement.Leaf.Equal(initial.Leaf))
		cert, err = second.GetCertificate(hello)
		assert.NoError(t, err)
		assert.True(t, cert == replacement)
	})
}

func TestCachedAndStaticCertificatesBeforeACME(t *testing.T) {
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs")
	assert.NoError(t, os.Mkdir(certDir, 0o700))
	certFile := filepath.Join(certDir, "example.org.crt")
	keyFile := filepath.Join(certDir, "example.org.key")
	var saved ephemeralCertificate
	cached, err := saved.get(config.EphemeralCertificateConfig{
		CommonName: "cached", DNSNames: []string{"example.org", "*.example.org"}, Validity: time.Hour,
	})
	assert.NoError(t, err)
	assert.NoError(t, os.WriteFile(certFile, certcrypto.PEMEncode(certcrypto.DERCertificateBytes(cached.Certificate[0])), 0o600))
	assert.NoError(t, os.WriteFile(keyFile, certcrypto.PEMEncode(cached.PrivateKey), 0o600))

	mgr, err := acme.NewManager(t.Context(), acme.WithStoragePath(dir))
	assert.NoError(t, err)
	assert.NoError(t, mgr.EnsureDomains(t.Context(), cached.Leaf.DNSNames))
	s := NewServer(&config.Config{EphemeralCertificate: config.EphemeralCertificateConfig{
		CommonName: "fallback", Validity: time.Hour,
	}}, mgr)

	listener := config.ListenerConfig{TLS: config.TLSConfig{Enabled: true, UseACME: true}}
	automatic, err := s.buildTLSConfig(t.Context(), listener)
	assert.NoError(t, err)
	for name, want := range map[string]string{
		"EXAMPLE.ORG": "cached", "sub.example.org": "cached",
		"nested.sub.example.org": "fallback", "other.example": "fallback", "": "fallback",
	} {
		cert, lookupErr := automatic.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		assert.NoError(t, lookupErr)
		assert.Equal(t, want, cert.Leaf.Subject.CommonName, name)
	}

	listener.TLS = config.TLSConfig{Enabled: true, CertFile: certFile, KeyFile: keyFile}
	static, err := s.buildTLSConfig(t.Context(), listener)
	assert.NoError(t, err)
	assert.True(t, static.Certificates[0].Leaf.Equal(cached.Leaf))
}
