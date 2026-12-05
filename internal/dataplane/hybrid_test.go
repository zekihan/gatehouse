package dataplane

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestHybridListenerRefusesClassicalKeyExchange(t *testing.T) {
	listener, port := newListener(t)
	pair, roots := makeCertificate(t)
	p := New(Options{})
	listen := config.Port{Identity: "direct", TLSGroups: "hybrid"}
	if err := p.Update(testSnapshot(port, listen, snapshot.Host{Certificate: pair})); err != nil {
		t.Fatal(err)
	}
	startListener(t, listener, p, port, "")
	handshake := func(client *tls.Config) (tls.ConnectionState, error) {
		raw, err := (&net.Dialer{Timeout: time.Second}).DialContext(
			t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		client.RootCAs, client.ServerName = roots, fixtureHost
		conn := tls.Client(raw, client)
		err = conn.HandshakeContext(t.Context())
		return conn.ConnectionState(), err
	}
	state, err := handshake(&tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("default client: %v", err)
	}
	if state.Version != tls.VersionTLS13 || !slices.Contains(hybridGroups, state.CurveID) {
		t.Fatalf("negotiated version %x group %v", state.Version, state.CurveID)
	}
	for name, client := range map[string]*tls.Config{
		"classical groups": {
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		},
		"TLS 1.2": {MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	} {
		if _, err := handshake(client); err == nil {
			t.Errorf("%s: handshake succeeded on a hybrid-only listener", name)
		}
	}
}
