package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"sync"
	"time"

	"github.com/fmotalleb/edged/config"
)

// ephemeralCertificate is shared by all terminating listeners. The first call
// happens at startup. Replace an expired pair only if it is needed again.
type ephemeralCertificate struct {
	mu   sync.Mutex
	cert *tls.Certificate
}

func (e *ephemeralCertificate) get(cfg config.EphemeralCertificateConfig) (*tls.Certificate, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	if e.cert != nil && now.Before(e.cert.Leaf.NotAfter) {
		return e.cert, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   cfg.CommonName,
			Organization: []string{cfg.Organization},
		},
		NotBefore:   now,
		NotAfter:    now.Add(cfg.Validity),
		DNSNames:    cfg.DNSNames,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, addr := range cfg.IPAddresses {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(addr))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	e.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return e.cert, nil
}
