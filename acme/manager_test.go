package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alecthomas/assert/v2"
)

func TestCertificateSelectionDuringRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		exact := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now, NotAfter: now.Add(time.Hour)}}
		wildcard := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now, NotAfter: now.Add(2 * time.Hour)}}
		m := &Manager{certs: map[string]*tls.Certificate{"api.example.org": exact, "*.example.org": wildcard}}
		hello := &tls.ClientHelloInfo{ServerName: "api.example.org"}

		for _, want := range []*tls.Certificate{exact, wildcard, nil} {
			got, err := m.GetCertificate(hello)
			assert.NoError(t, err)
			assert.True(t, got == want)
			time.Sleep(time.Hour)
		}
	})
}

type unavailableDirectory struct{ calls atomic.Int32 }

func (d *unavailableDirectory) RoundTrip(*http.Request) (*http.Response, error) {
	d.calls.Add(1)
	return nil, errors.New("directory unavailable")
}

func TestRenewalRetriesDirectoryFailureUntilCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		directory := &unavailableDirectory{}
		m, err := NewManager(ctx, WithStoragePath(t.TempDir()), WithCheckIntervalHours(1),
			WithHTTPClient(&http.Client{Transport: directory}), WithDirectoryURL("https://ca.example.org/directory"))
		assert.NoError(t, err)
		assert.Equal(t, 0, int(directory.calls.Load()))

		m.StartRenewalDaemon(ctx, []string{"example.org"})
		synctest.Wait()
		assert.Equal(t, 1, int(directory.calls.Load()))
		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, 2, int(directory.calls.Load()))
		cancel()
		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, 2, int(directory.calls.Load()))
	})
}
