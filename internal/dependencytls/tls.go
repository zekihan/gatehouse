// Package dependencytls enforces the transport policy for edge dependencies.
package dependencytls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

func Endpoint(address string, allowInsecureLoopback bool) (*url.URL, error) {
	u, err := url.ParseRequestURI(address)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(address, "#") {
		return nil, errors.New("expected an absolute URL without credentials or fragments")
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if u.Scheme == "http" && allowInsecureLoopback {
		ip, err := netip.ParseAddr(u.Hostname())
		if err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback() {
			return u, nil
		}
		return nil, errors.New("plaintext HTTP requires a literal loopback IP address")
	}
	return nil, errors.New("HTTPS is required (loopback HTTP requires explicit opt-in)")
}

type Material struct {
	CA   []byte `json:"ca,omitempty"`
	Cert []byte `json:"cert,omitempty"`
	Key  []byte `json:"key,omitempty"`
}

func (m Material) Config() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(m.CA) != 0 {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(m.CA) {
			return nil, errors.New("CA bundle contains no PEM certificates")
		}
	}
	if len(m.Cert) != 0 || len(m.Key) != 0 {
		pair, err := tls.X509KeyPair(m.Cert, m.Key)
		if err != nil {
			return nil, errors.New("invalid client certificate or key")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
