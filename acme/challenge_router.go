package acme

import (
	"errors"
	"fmt"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/challenge"

	"github.com/fmotalleb/edged/config"
)

type authorizationSolver interface {
	Solve([]legoacme.Authorization) error
}

type challengeRouter struct {
	entries []config.ChallengeConfig
	probers []authorizationSolver
}

// Solve selects the provider before lego strips the wildcard from a DNS
// authorization. Grouping by provider lets lego prepare and clean up all
// records for that provider together, including duplicate challenge tokens.
func (r *challengeRouter) Solve(authorizations []legoacme.Authorization) error {
	groups := make([][]legoacme.Authorization, len(r.entries))
	for _, auth := range authorizations {
		if auth.Status == legoacme.StatusValid {
			continue
		}
		domain := challenge.GetTargetedDomain(auth)
		idx := config.SelectChallenge(r.entries, domain)
		if idx < 0 {
			return fmt.Errorf("no ACME challenge provider configured for %q", domain)
		}
		if auth.Wildcard && r.entries[idx].Name == config.HTTPProviderName {
			return fmt.Errorf("wildcard domain %q requires a DNS-01 provider", domain)
		}
		groups[idx] = append(groups[idx], auth)
	}
	var failures []error
	for i, group := range groups {
		if len(group) == 0 {
			continue
		}
		if err := r.probers[i].Solve(group); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
