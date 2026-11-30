package dataplane

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

// TestHandshakeSourceQuota holds every preparation slot from one source and
// checks that another source still completes its TLS handshake.
func TestHandshakeSourceQuota(t *testing.T) {
	for _, tc := range []struct {
		name   string
		port   config.Port
		attack netip.AddrPort
		client netip.AddrPort
	}{
		{name: "direct", port: config.Port{Identity: "direct"}},
		{
			name: "proxy protocol",
			port: config.Port{
				Identity:     "proxyProtocol",
				TrustedCIDRs: []string{"127.0.0.0/8"},
			},
			attack: netip.MustParseAddrPort("198.51.100.7:4000"),
			client: netip.MustParseAddrPort("[2001:db8::9]:4001"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, port := newListener(t)
			pair, roots := makeCertificate(t)
			p := New(Options{})
			if err := p.Update(
				testSnapshot(port, tc.port, snapshot.Host{Certificate: pair}),
			); err != nil {
				t.Fatal(err)
			}
			startListener(t, l, p, port, "")
			for range 128 {
				conn := dialFrom(t, "127.0.0.2", l.Addr().String())
				if tc.attack.IsValid() {
					if err := writeProxyV2(conn, tc.attack, addrPort(l.Addr())); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := handshakeFrom(t, l, "127.0.0.3", tc.client, roots); err != nil {
				t.Fatalf("second source handshake: %v", err)
			}
			listener := strconv.Itoa(int(port))
			awaitMetric(t, p, `gatehouse_handshakes_in_progress{listener="`+listener+`"} 32`)
			awaitMetric(t, p, `gatehouse_handshake_rejections_total{listener="`+listener+
				`",reason="source_quota"} 96`)
			if tc.attack.IsValid() {
				// The trusted proxy is charged only until its header names
				// the client, so other clients behind it still connect.
				if err := handshakeFrom(t, l, "127.0.0.2", tc.client, roots); err != nil {
					t.Fatalf("handshake through the attacking proxy: %v", err)
				}
			}
		})
	}
}

// TestHandshakeCapacity keeps the listener-wide bound once sources share it.
func TestHandshakeCapacity(t *testing.T) {
	l, port := newListener(t)
	pair, roots := makeCertificate(t)
	p := New(Options{})
	if err := p.Update(
		testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{Certificate: pair}),
	); err != nil {
		t.Fatal(err)
	}
	startListener(t, l, p, port, "")
	for source := range handshakeSlots / sourceHandshakes {
		for range sourceHandshakes {
			dialFrom(t, "127.0.1."+strconv.Itoa(source+1), l.Addr().String())
		}
	}
	listener := strconv.Itoa(int(port))
	awaitMetric(t, p, `gatehouse_handshakes_in_progress{listener="`+listener+`"} 128`)
	if err := handshakeFrom(t, l, "127.0.2.1", netip.AddrPort{}, roots); err == nil {
		t.Fatal("handshake admitted beyond listener capacity")
	}
	awaitMetric(t, p, `gatehouse_handshake_rejections_total{listener="`+listener+
		`",reason="capacity"} 1`)
}

// TestHandshakeStageDeadlines closes a connection that stalls before its PROXY
// header or ClientHello, while a client that pauses later in the handshake
// keeps the full handshake budget.
func TestHandshakeStageDeadlines(t *testing.T) {
	l, port := newListener(t)
	pair, roots := makeCertificate(t)
	p := New(Options{})
	p.stages = handshakeStages{
		proxyHeader: 100 * time.Millisecond,
		clientHello: 200 * time.Millisecond,
	}
	if err := p.Update(testSnapshot(
		port,
		config.Port{Identity: "proxyProtocol", TrustedCIDRs: []string{"127.0.0.0/8"}},
		snapshot.Host{Certificate: pair},
	)); err != nil {
		t.Fatal(err)
	}
	startListener(t, l, p, port, "")
	listener := strconv.Itoa(int(port))
	source := netip.MustParseAddrPort("198.51.100.7:4000")

	silent := dialFrom(t, "127.0.0.2", l.Addr().String())
	assertClosedBy(t, silent, time.Second)
	awaitMetric(t, p, `gatehouse_handshake_rejections_total{listener="`+listener+
		`",reason="proxy_header_timeout"} 1`)

	headerOnly := dialFrom(t, "127.0.0.2", l.Addr().String())
	if err := writeProxyV2(headerOnly, source, addrPort(l.Addr())); err != nil {
		t.Fatal(err)
	}
	assertClosedBy(t, headerOnly, time.Second)
	awaitMetric(t, p, `gatehouse_handshake_rejections_total{listener="`+listener+
		`",reason="client_hello_timeout"} 1`)

	raw := dialFrom(t, "127.0.0.2", l.Addr().String())
	if err := writeProxyV2(raw, source, addrPort(l.Addr())); err != nil {
		t.Fatal(err)
	}
	client := tls.Client(&stalledConn{Conn: raw, stall: 3 * p.stages.clientHello}, &tls.Config{
		RootCAs: roots, ServerName: fixtureHost, MinVersion: tls.VersionTLS12,
	})
	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("handshake paused after its ClientHello: %v", err)
	}
	awaitMetric(t, p, `gatehouse_handshakes_in_progress{listener="`+listener+`"} 0`)
}

func assertClosedBy(t *testing.T, conn net.Conn, limit time.Duration) {
	t.Helper()
	start := time.Now()
	if err := conn.SetReadDeadline(start.Add(limit)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection still open after %s: %v", time.Since(start), err)
	}
}

// stalledConn delays the first write after the ClientHello.
type stalledConn struct {
	net.Conn

	stall  time.Duration
	writes int
}

func (c *stalledConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == 2 {
		<-time.After(c.stall)
	}
	return c.Conn.Write(p)
}

func dialFrom(t *testing.T, local, address string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	conn, err := d.DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func handshakeFrom(
	t *testing.T,
	l net.Listener,
	local string,
	source netip.AddrPort,
	roots *x509.CertPool,
) error {
	t.Helper()
	conn := dialFrom(t, local, l.Addr().String())
	if source.IsValid() {
		if err := writeProxyV2(conn, source, addrPort(l.Addr())); err != nil {
			return err
		}
	}
	client := tls.Client(conn, &tls.Config{
		RootCAs: roots, ServerName: fixtureHost, MinVersion: tls.VersionTLS12,
	})
	return client.HandshakeContext(t.Context())
}

func awaitMetric(t *testing.T, p *Plane, sample string) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	for {
		w := httptest.NewRecorder()
		p.Metrics().ServeHTTP(
			w,
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil),
		)
		if strings.Contains(w.Body.String(), sample+"\n") {
			return
		}
		select {
		case <-tick.C:
		case <-timeout.C:
			t.Fatalf("scrape never contained %q", sample)
		}
	}
}
