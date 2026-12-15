package cmd

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"

	"github.com/fmotalleb/edged/config"
)

func TestServeWhileObtainingCertificate(t *testing.T) {
	requested := make(chan struct{})
	resume := make(chan string, 1)
	ca := startTestCA(t, requested, resume)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	assert.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`
listeners:
  - address: "127.0.0.1:0"
    protocol: http
    redirect_to_https: true
  - address: "127.0.0.1:0"
    protocol: https
    tls: {enabled: true, use_acme: true, domains: [web.example.org]}
acme:
  email: admin@example.org
  directory_url: %s/directory
  verify_ssl: false
  storage_path: %s
  challenges: [{type: http-01}]
ephemeral_certificate:
  common_name: startup
  organization: Example
  dns_names: [web.example.org]
  ip_addresses: ["127.0.0.1"]
  validity: 2h
`, ca.URL, dir)), 0o600))
	cfg, err := config.Load(t.Context(), path)
	assert.NoError(t, err)
	srv, err := startServer(t.Context(), cfg)
	assert.NoError(t, err)
	defer func() { assert.NoError(t, srv.Stop(t.Context())) }()
	addrs := srv.GetListenersAddrs()
	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("ACME directory was never requested")
	}

	const host = "web.example.org"
	first := peerCertificate(t, addrs[1], host)
	assert.Equal(t, "startup", first.Subject.CommonName)
	assert.Equal(t, []string{"Example"}, first.Subject.Organization)
	assert.Equal(t, 2*time.Hour, first.NotAfter.Sub(first.NotBefore))
	assert.NoError(t, first.VerifyHostname(host))
	assert.NoError(t, first.VerifyHostname("127.0.0.1"))
	assert.NoError(t, first.CheckSignature(first.SignatureAlgorithm, first.RawTBSCertificate, first.Signature))
	assert.True(t, first.Equal(peerCertificate(t, addrs[1], "")))
	files, err := os.ReadDir(filepath.Join(dir, "certs"))
	assert.NoError(t, err)
	assert.Equal(t, 0, len(files))

	// Let the CA validate HTTP-01 on the running HTTP listener and issue.
	resume <- addrs[0]
	deadline := time.Now().Add(5 * time.Second)
	for {
		cert := peerCertificate(t, addrs[1], host)
		if !first.Equal(cert) {
			assert.NoError(t, cert.CheckSignatureFrom(ca.Certificate()))
			assert.NoError(t, cert.VerifyHostname(host))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listener did not switch to the issued certificate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	assert.True(t, first.Equal(peerCertificate(t, addrs[1], "other.example.org")))
}

func peerCertificate(t *testing.T, address, host string) *x509.Certificate {
	t.Helper()
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 2 * time.Second},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, //nolint:gosec // The test checks both self-signed and issued leaf certificates.
		},
	}
	conn, err := dialer.DialContext(t.Context(), "tcp", address)
	assert.NoError(t, err)
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
}

// startTestCA pauses directory discovery until the test supplies the address
// of the HTTP-01 listener. Sign the actual CSR submitted by the ACME client.
func startTestCA(t *testing.T, requested chan<- struct{}, resume <-chan string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	ca := httptest.NewTLSServer(mux)
	t.Cleanup(ca.Close)
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		close(requested)
		select {
		case addr := <-resume:
			mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
				checkHTTPChallenge(t, r, addr)
				fmt.Fprint(w, `{"status":"valid"}`)
			})
		case <-time.After(5 * time.Second):
			t.Error("server startup blocked on ACME")
			return
		}
		fmt.Fprintf(w, `{"newNonce":"%[1]s/nonce","newAccount":"%[1]s/account","newOrder":"%[1]s/order"}`, ca.URL)
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "dGVzdA")
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", ca.URL+"/account/1")
		fmt.Fprint(w, `{"status":"valid"}`)
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"identifiers":[{"type":"dns","value":"web.example.org"}],
			"authorizations":["%[1]s/auth"],"finalize":"%[1]s/finalize"}`, ca.URL)
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"status":"pending","identifier":{"type":"dns","value":"web.example.org"},
			"challenges":[{"type":"http-01","url":"%s/challenge","token":"test-token"}]}`, ca.URL)
	})
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		der, err := signOrder(ca, r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mux.HandleFunc("/certificate", func(w http.ResponseWriter, _ *http.Request) {
			if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
				t.Error(err)
			}
		})
		fmt.Fprintf(w, `{"status":"valid","certificate":"%s/certificate"}`, ca.URL)
	})
	return ca
}

func checkHTTPChallenge(t *testing.T, r *http.Request, addr string) {
	t.Helper()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+addr+"/.well-known/acme-challenge/test-token", nil)
	if err != nil {
		t.Error(err)
		return
	}
	req.Host = "web.example.org"
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Error(err)
		return
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "test-token.") {
		t.Errorf("HTTP-01 returned %d %q, err %v", res.StatusCode, body, err)
	}
}

func signOrder(ca *httptest.Server, body io.Reader) ([]byte, error) {
	var jws struct{ Payload string }
	if err := json.NewDecoder(body).Decode(&jws); err != nil {
		return nil, err
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, err
	}
	var order struct{ CSR string }
	if err = json.Unmarshal(payload, &order); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(order.CSR)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{DNSNames: csr.DNSNames, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 3, 0)}
	return x509.CreateCertificate(rand.Reader, leaf, ca.Certificate(), csr.PublicKey, ca.TLS.Certificates[0].PrivateKey)
}
