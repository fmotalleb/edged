package acme

import (
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

const (
	testShortTimeout  = 30 * time.Second
	testShortInterval = time.Second
	testLongTimeout   = 2 * time.Minute
	testLongInterval  = 5 * time.Second
)

// fakeDNSProvider supplies the configured DNS propagation timing.
type fakeDNSProvider struct {
	plainDNSProvider
	timeout  time.Duration
	interval time.Duration
}

func (f *fakeDNSProvider) Timeout() (time.Duration, time.Duration) {
	return f.timeout, f.interval
}

// plainDNSProvider does not implement challenge.ProviderTimeout.
type plainDNSProvider struct{}

func (p *plainDNSProvider) Present(_, _, _ string) error { return nil }

func (p *plainDNSProvider) CleanUp(_, _, _ string) error { return nil }

func TestDNSTimeoutAggregation(t *testing.T) {
	fast := &fakeDNSProvider{timeout: testShortTimeout, interval: testShortInterval}
	slow := &fakeDNSProvider{timeout: testLongTimeout, interval: testLongInterval}
	timeout, interval := dnsTimeouts([]challenge.Provider{fast, nil, slow}).Timeout()
	assert.Equal(t, testLongTimeout, timeout, "the longest propagation timeout wins")
	assert.Equal(t, testShortInterval, interval, "the shortest polling interval wins")
}

func TestDNSTimeoutDefaults(t *testing.T) {
	timeout, interval := dnsTimeouts([]challenge.Provider{&plainDNSProvider{}}).Timeout()
	assert.Equal(t, dns01.DefaultPropagationTimeout, timeout)
	assert.Equal(t, dns01.DefaultPollingInterval, interval)
}
