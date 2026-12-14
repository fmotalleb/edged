package acme

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/go-acme/lego/v4/challenge/http01"
)

type httpChallengeKey struct {
	domain string
	token  string
}

type httpChallengeProvider struct {
	mu      sync.RWMutex
	pending map[httpChallengeKey]string
}

func challengeKey(domain, token string) httpChallengeKey {
	return httpChallengeKey{domain: strings.ToLower(strings.TrimSuffix(domain, ".")), token: token}
}

func (p *httpChallengeProvider) Present(domain, token, keyAuth string) error {
	if token == "" || http01.ChallengePath(token) != http01.PathPrefix+token {
		return errors.New("invalid HTTP-01 challenge token")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil {
		p.pending = make(map[httpChallengeKey]string)
	}
	p.pending[challengeKey(domain, token)] = keyAuth
	return nil
}

func (p *httpChallengeProvider) CleanUp(domain, token, _ string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pending, challengeKey(domain, token))
	return nil
}

// HTTPChallengeHandler serves active HTTP-01 tokens before a listener's usual handler.
func (m *Manager) HTTPChallengeHandler(next http.Handler) http.Handler {
	p := m.httpChallenge
	if p == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, ok := strings.CutPrefix(r.URL.EscapedPath(), http01.PathPrefix); ok && r.Method == http.MethodGet {
			host := (&url.URL{Host: r.Host}).Hostname()
			p.mu.RLock()
			keyAuth, found := p.pending[challengeKey(host, token)]
			p.mu.RUnlock()
			if found {
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = io.WriteString(w, keyAuth)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
