package config_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alecthomas/assert/v2"
	"github.com/go-acme/lego/v4/challenge"

	"github.com/fmotalleb/edged/config"
)

// acmeListenerYAML is an ACME-enabled listener requesting a wildcard certificate.
const acmeListenerYAML = `
listeners:
  - name: "https"
    address: "0.0.0.0:443"
    protocol: "https"
    tls:
      enabled: true
      use_acme: true
      domains:
        - "example.com"
        - "*.example.com"
        - "cdn.example.org"
acme:
  email: "admin@example.com"
`

// loadConfig writes YAML to a temp file and loads it through config.Load.
func loadConfig(t *testing.T, yaml string) (*config.Config, error) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("failed to write test config: %v", err)
	}

	return config.Load(context.Background(), path)
}

func TestLoadWithPerDomainChallenges(t *testing.T) {
	cfg, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "cloudflare"
      cloudflare:
        api_token: "cf-token"
    - type: dns-01
      name: "arvancloud"
      match:
        - "example.org"
        - "*.example.org"
      arvancloud:
        api_key: "apikey 00000000-0000-0000-0000-000000000000"
`)

	assert.NoError(t, err)
	if err != nil {
		return
	}

	assert.Equal(t, "cloudflare", cfg.ACME.Challenges[0].Name)
	assert.Equal(t, challenge.DNS01, cfg.ACME.Challenges[0].Type)
	assert.Equal(t, challenge.DNS01, cfg.ACME.Challenges[1].Type)
	assert.Equal(t, 0, len(cfg.ACME.Challenges[0].Match), "the default entry may omit match")
	assert.Equal(t, []string{"example.org", "*.example.org"}, cfg.ACME.Challenges[1].Match)

	// Per-entry defaults are still applied to list elements.
	assert.Equal(t, 120, cfg.ACME.Challenges[0].Cloudflare.PropagationTimeout)
	assert.Equal(t, 300, cfg.ACME.Challenges[0].Cloudflare.TTL)
	assert.Equal(t, 600, cfg.ACME.Challenges[1].ArvanCloud.TTL)
}

func TestLoadACMEWithoutChallengesFails(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges is required")
	assert.Contains(t, err.Error(), "acme.challenges")
}

func TestLoadWithoutACMEMeansNoDNSProviderNeeded(t *testing.T) {
	cfg, err := loadConfig(t, `
listeners:
  - name: "http"
    address: "0.0.0.0:8080"
    protocol: "http"
`)

	assert.NoError(t, err)
	if err != nil {
		return
	}
	assert.Equal(t, 0, len(cfg.ACME.Challenges))
}

func TestLoadRejectsLaterEntryWithoutMatch(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "cloudflare"
      cloudflare:
        api_token: "cf-token"
    - name: "arvancloud"
      arvancloud:
        api_key: "apikey 00000000-0000-0000-0000-000000000000"
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[1].Match is required")
}

func TestLoadRejectsInvalidMatchPattern(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "cloudflare"
      match:
        - "bad["
      cloudflare:
        api_token: "cf-token"
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[0].Match contains an invalid glob pattern")
}

func TestLoadRejectsMissingArvanCloudCredentials(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "arvancloud"
      arvancloud:
        ttl: 600
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[0].ArvanCloud.APIKey is required")
}

func TestLoadRejectsMissingCloudflareCredentials(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "cloudflare"
      cloudflare:
        zone_token: "zone-token"
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[0].Cloudflare is incomplete")
}

func TestLoadRejectsUnknownProviderName(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - name: "route53"
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[0].Name must be one of [arvancloud cloudflare]")
}

func TestLoadValidatesDNSProviderNameWithoutACMEListener(t *testing.T) {
	_, err := loadConfig(t, `
listeners:
  - address: ":8080"
acme:
  challenges:
    - name: route53
`)
	assert.Error(t, err)
	if err != nil {
		assert.Contains(t, err.Error(), "ACME.Challenges[0].Name must be one of [arvancloud cloudflare]")
	}
}

func TestLoadHTTP01Provider(t *testing.T) {
	const httpListener = `  - address: ":8080"
    redirect_to_https: true`
	const dns = `    - name: cloudflare
      cloudflare:
        api_token: test-token`
	const http = `    - type: http-01`

	tests := []struct {
		name, httpListener, domains, providers, wantErr string
	}{
		{"HTTP only without credentials", httpListener, `["example.org"]`, http, ""},
		{"HTTP ignores DNS provider name", httpListener, `["example.org"]`, http + `
      name: cloudflare`, ""},
		{"HTTP accepts an arbitrary name", httpListener, `["example.org"]`, http + `
      name: public-web`, ""},
		{"name alone cannot select HTTP", httpListener, `["example.org"]`, `    - name: http`, "Name must be one of [arvancloud cloudflare]"},
		{"unsupported challenge type", httpListener, `["example.org"]`, `    - type: tls-alpn-01`, "Type must be one of [dns-01 http-01]"},
		{"mixed wildcard DNS and HTTP match", httpListener, `["*.example.org", "web.example.net"]`, dns + "\n" + http + `
      match: ["*.example.net"]`, ""},
		{"HTTP as default with wildcard DNS override", httpListener, `["*.example.org", "example.net"]`, http + "\n" + dns + `
      match: ["example.org"]`, ""},
		{"wildcard selected by apex HTTP match", httpListener, `["*.example.net"]`, dns + "\n" + http + `
      match: ["example.net"]`, `selects HTTP-01 for "*.example.net"`},
		{"HTTP fallback requires listener", "", `["example.org"]`, http, "must include an HTTP listener"},
		{"unused HTTP rule requires no listener", "", `["example.org"]`, dns + "\n" + http + `
      match: ["example.net"]`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(t, fmt.Sprintf(`listeners:
  - address: ":443"
    tls:
      enabled: true
      use_acme: true
      domains: %s
%s
acme:
  email: "admin@example.org"
  challenges:
%s
`, tc.domains, tc.httpListener, tc.providers))
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoadRejectsMissingProviderName(t *testing.T) {
	_, err := loadConfig(t, acmeListenerYAML+`
  challenges:
    - match:
        - "example.com"
`)

	assert.Error(t, err)
	if err == nil {
		return
	}
	assert.Contains(t, err.Error(), "ACME.Challenges[0].Name is required")
}
