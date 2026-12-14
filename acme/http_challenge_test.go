package acme

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-acme/lego/v4/challenge/http01"
)

func TestHTTPChallengeHandler(t *testing.T) {
	var provider httpChallengeProvider
	manager := Manager{httpChallenge: &provider}
	handler := manager.HTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMovedPermanently)
	}))

	const first, second = "www.example.com", "api.example.com"
	const token = "Abc_12-3" // #nosec G101 -- Public ACME challenge token used as test data.
	path := http01.ChallengePath(token)
	if err := provider.Present(first, token, "first-key-auth"); err != nil {
		t.Fatal(err)
	}
	if err := provider.Present(second, token, "second-key-auth"); err != nil {
		t.Fatal(err)
	}

	check := func(method, host, requestPath string, status int, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, requestPath, nil)
		req.Host = host
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != status || res.Body.String() != body {
			t.Errorf("%s %s%s returned %d %q, want %d %q", method, host, requestPath, res.Code, res.Body, status, body)
		}
	}
	check(http.MethodGet, "WWW.Example.Com:80", path, 200, "first-key-auth")
	check(http.MethodGet, "unrelated.example.com", path, 301, "")
	check(http.MethodGet, first, path+"/suffix", 301, "")
	check(http.MethodPost, first, path, 301, "")
	check(http.MethodGet, first, "/", 301, "")

	if err := provider.CleanUp(first, token, "first-key-auth"); err != nil {
		t.Fatal(err)
	}
	check(http.MethodGet, first, path, 301, "")
	check(http.MethodGet, second, path, 200, "second-key-auth")
}
