package acme

import (
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

// Keep the configured DNS propagation window shared across all DNS providers.
type timedDNSProvider struct {
	challenge.Provider
	propagationTiming
}

type propagationTiming struct {
	timeout, interval time.Duration
}

func (p propagationTiming) Timeout() (time.Duration, time.Duration) {
	return p.timeout, p.interval
}

func dnsTimeouts(providers []challenge.Provider) propagationTiming {
	var timeout, interval time.Duration

	for _, p := range providers {
		provider, ok := p.(challenge.ProviderTimeout)
		if !ok {
			continue
		}

		providerTimeout, providerInterval := provider.Timeout()
		if providerTimeout > timeout {
			timeout = providerTimeout
		}
		if providerInterval > 0 && (interval == 0 || providerInterval < interval) {
			interval = providerInterval
		}
	}

	if timeout <= 0 {
		timeout = dns01.DefaultPropagationTimeout
	}
	if interval <= 0 {
		interval = dns01.DefaultPollingInterval
	}

	return propagationTiming{timeout: timeout, interval: interval}
}
