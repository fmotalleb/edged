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
