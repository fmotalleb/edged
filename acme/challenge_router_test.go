package acme

import (
	"testing"

	"github.com/alecthomas/assert/v2"
	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/challenge"

	"github.com/fmotalleb/edged/config"
)

type recordingProber struct {
	domains []string
}

func (p *recordingProber) Solve(group []legoacme.Authorization) error {
	for _, auth := range group {
		p.domains = append(p.domains, challenge.GetTargetedDomain(auth))
	}
	return nil
}

func TestChallengeRouterMixedOrder(t *testing.T) {
	var defaultDNS, wildcardDNS, httpSolver recordingProber
	router := challengeRouter{
		entries: []config.ChallengeConfig{
			{Name: "cloudflare"},
			// Match the literal wildcard identifier, independently of its apex.
			{Name: "arvancloud", Match: []string{"[*].example.org"}},
			{Type: challenge.HTTP01, Match: []string{"*.example.org"}},
		},
		probers: []authorizationSolver{&defaultDNS, &wildcardDNS, &httpSolver},
	}
	err := router.Solve([]legoacme.Authorization{
		{Identifier: legoacme.Identifier{Value: "example.org"}, Wildcard: true},
		{Identifier: legoacme.Identifier{Value: "example.org"}},
		{Identifier: legoacme.Identifier{Value: "other.test"}},
		{Identifier: legoacme.Identifier{Value: "www.example.org"}},
		{Identifier: legoacme.Identifier{Value: "valid.example.org"}, Status: legoacme.StatusValid},
	})
	assert.NoError(t, err)
	assert.Equal(t, []string{"other.test"}, defaultDNS.domains)
	assert.Equal(t, []string{"*.example.org"}, wildcardDNS.domains)
	assert.Equal(t, []string{"example.org", "www.example.org"}, httpSolver.domains)
}

func TestChallengeRouterWildcardUsingHTTP(t *testing.T) {
	var httpSolver recordingProber
	router := challengeRouter{
		entries: []config.ChallengeConfig{{Type: challenge.HTTP01}},
		probers: []authorizationSolver{&httpSolver},
	}
	err := router.Solve([]legoacme.Authorization{
		{Identifier: legoacme.Identifier{Value: "example.org"}, Wildcard: true},
	})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "wildcard domain")
	assert.Equal(t, 0, len(httpSolver.domains))
}

func TestChallengeRouterRequiresSelectedChallengeType(t *testing.T) {
	m, err := NewManager(t.Context(), WithStoragePath(t.TempDir()), WithConfigFunc(func(cfg *config.ACMEConfig) {
		cfg.Challenges = []config.ChallengeConfig{
			{Name: "cloudflare", Cloudflare: config.CloudflareConfig{APIToken: "test-token"}},
			{Type: challenge.HTTP01, Name: "arvancloud", Match: []string{"www.example.org"}},
		}
	}))
	assert.NoError(t, err)
	router, err := m.newChallengeRouter(t.Context(), nil)
	assert.NoError(t, err)

	// If a CA offers only the other challenge, neither entry may use it.
	for _, tc := range []struct {
		domain string
		offer  challenge.Type
	}{
		{"www.example.org", challenge.DNS01},
		{"dns.example.org", challenge.HTTP01},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			err := router.Solve([]legoacme.Authorization{{
				Identifier: legoacme.Identifier{Value: tc.domain},
				Challenges: []legoacme.Challenge{{Type: tc.offer.String()}},
			}})
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "could not determine solvers")
			assert.Contains(t, err.Error(), tc.domain)
		})
	}
}

func TestResolveRecursiveNameserversSkipsHTTP01(t *testing.T) {
	entries := []config.ChallengeConfig{
		{Type: challenge.HTTP01, Name: "cloudflare", RecursiveNameservers: []string{"192.0.2.1"}},
		{Type: challenge.DNS01, Name: "cloudflare", RecursiveNameservers: []string{"192.0.2.2"}},
	}
	assert.Equal(t, entries[1].RecursiveNameservers, resolveRecursiveNameservers(entries, nil))
}
