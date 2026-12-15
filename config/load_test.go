package config_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"

	"github.com/fmotalleb/edged/config"
)

func TestLoadMergesIncludesBeforeDecoding(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("EDGED_TEST_UPSTREAM", "http://localhost:9000")
	writeConfigFile(t, "config.yaml", `
include:
  - "listeners/*.json"
default_upstream_socks5_proxy: "localhost:1080"
`)
	writeConfigFile(t, "listeners/web.json", `{
  "listeners": [{
    "address": ":443",
    "routes": [{"upstream": "${EDGED_TEST_UPSTREAM}", "timeout": "750ms"}]
  }]
}`)

	cfg, err := config.Load(t.Context(), "config.yaml")
	assert.NoError(t, err)
	assert.Equal(t, 1, len(cfg.Listeners))
	listener := cfg.Listeners[0]
	assert.Equal(t, "https", listener.Protocol)
	assert.Equal(t, 15*time.Second, listener.ReadTimeout)
	assert.Equal(t, 1, len(listener.Routes))
	route := listener.Routes[0]
	assert.Equal(t, "http://localhost:9000", route.Upstream)
	assert.Equal(t, 750*time.Millisecond, route.Timeout)
	assert.Equal(t, "localhost:1080", route.UpstreamSOCKS5Proxy)
}

func TestLoadPropagatesReaderCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeConfigFile(t, path, `listeners: [{address: ":8080"}]`)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := config.Load(ctx, path)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", err)
	}
}

func TestLoadRejectsMissingOrMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	writeConfigFile(t, filepath.Join(dir, "malformed.yaml"), "listeners: [")
	for _, file := range []string{"missing.yaml", "malformed.yaml"} {
		path := filepath.Join(dir, file)
		_, err := config.Load(t.Context(), path)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), path)
	}
}

func loadConfig(t *testing.T, body string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeConfigFile(t, path, body)
	return config.Load(t.Context(), path)
}

func writeConfigFile(t *testing.T, path, body string) {
	t.Helper()
	assert.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	assert.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

func TestEphemeralCertificateDefaults(t *testing.T) {
	for _, name := range []string{"COMMON_NAME", "ORGANIZATION", "DNS_NAMES", "IP_ADDRESSES", "VALIDITY"} {
		t.Setenv("EPHEMERAL_CERT_"+name, "")
	}
	cfg, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: cloudflare
      cloudflare: {api_token: test-token}
`)
	assert.NoError(t, err)
	cert := cfg.EphemeralCertificate
	assert.Equal(t, "edged", cert.CommonName)
	assert.Equal(t, 24*time.Hour, cert.Validity)
	assert.Equal(t, cfg.GetAllACMEDomains(), cert.DNSNames)
}

func TestEphemeralCertificateConfigAndEnvironment(t *testing.T) {
	t.Setenv("EPHEMERAL_CERT_COMMON_NAME", "test.example")
	t.Setenv("EPHEMERAL_CERT_ORGANIZATION", "Example")
	t.Setenv("EPHEMERAL_CERT_DNS_NAMES", "test.example, *.test.example")
	t.Setenv("EPHEMERAL_CERT_IP_ADDRESSES", "127.0.0.1, ::1")
	t.Setenv("EPHEMERAL_CERT_VALIDITY", "2h")
	const listener = `listeners: [{address: ":443", tls: {enabled: true}}]
`
	cfg, err := loadConfig(t, listener)
	assert.NoError(t, err)
	assert.Equal(t, config.EphemeralCertificateConfig{
		CommonName: "test.example", Organization: "Example", Validity: 2 * time.Hour,
		DNSNames: []string{"test.example", "*.test.example"}, IPAddresses: []string{"127.0.0.1", "::1"},
	}, cfg.EphemeralCertificate)

	cfg, err = loadConfig(t, listener+`ephemeral_certificate:
  common_name: configured.example
  dns_names: [configured.example]
  validity: 15m
`)
	assert.NoError(t, err)
	assert.Equal(t, "configured.example", cfg.EphemeralCertificate.CommonName)
	assert.Equal(t, []string{"configured.example"}, cfg.EphemeralCertificate.DNSNames)
	assert.Equal(t, 15*time.Minute, cfg.EphemeralCertificate.Validity)
	assert.Equal(t, "Example", cfg.EphemeralCertificate.Organization)

	for _, invalid := range []string{"validity: -1h", "ip_addresses: [bogus]"} {
		_, err = loadConfig(t, listener+"ephemeral_certificate: {"+invalid+"}")
		assert.Error(t, err)
	}
}
