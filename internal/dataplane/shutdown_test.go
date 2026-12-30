package dataplane

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

type shutdownListener struct {
	net.Listener

	closed chan struct{}
}

func (l shutdownListener) Close() error {
	err := l.Listener.Close()
	if err == nil {
		close(l.closed)
	}
	return err
}

func runUntilShutdown(
	t *testing.T,
	p *Plane,
	socket net.Listener,
	port uint16,
) func() <-chan error {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	listener := shutdownListener{Listener: socket, closed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- p.serve(ctx, port, "", listener) }()
	return func() <-chan error {
		t.Helper()
		stop()
		select {
		case <-listener.closed:
		case <-time.After(2 * time.Second):
			t.Fatal("listener kept accepting during shutdown")
		}
		return done
	}
}

func awaitShutdown(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not complete")
	}
}

func TestShutdownDrainsHTTP(t *testing.T) {
	for _, kind := range streamKinds {
		if kind.path != "/events" {
			continue
		}
		t.Run(kind.name, func(t *testing.T) {
			edge, port := newListener(t)
			backend, addr := newStreamBackend(t)
			pair, _ := makeCertificate(t)
			plane := New(Options{})
			if err := plane.Update(streamSnapshot(port, pair, addr, "")); err != nil {
				t.Fatal(err)
			}
			stop := runUntilShutdown(t, plane, edge, port)
			reader := openStream(t, streamClient(t, edge, pair, kind.h2), kind, "")
			done := stop()
			backend.finish()
			requireSecond(t, kind, reader)
			awaitShutdown(t, done)
		})
	}
}

func TestShutdownBoundsLongLivedConnections(t *testing.T) {
	t.Parallel()
	for _, kind := range streamKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			edge, port := newListener(t)
			backend, addr := newStreamBackend(t)
			pair, _ := makeCertificate(t)
			plane := New(Options{})
			plane.drainTimeout = 250 * time.Millisecond
			if err := plane.Update(streamSnapshot(port, pair, addr, "")); err != nil {
				t.Fatal(err)
			}
			stop := runUntilShutdown(t, plane, edge, port)
			reader := openStream(t, streamClient(t, edge, pair, kind.h2), kind, "")
			started := time.Now()
			awaitShutdown(t, stop())
			if time.Since(started) < plane.drainTimeout {
				t.Error("active connection closed before the grace period elapsed")
			}
			requireClosed(t, reader)
			if kind.path == "/ws" {
				requireUpstreamClosed(t, backend)
			}
		})
	}
}

func TestShutdownDrainsPassthrough(t *testing.T) {
	t.Parallel()
	edge, port := newListener(t)
	up, upPort := newListener(t)
	pair, roots := makeCertificate(t)
	cert, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	go echoTLS(t, up, cert, make(chan netip.AddrPort, 1))
	plane := New(Options{})
	plane.drainTimeout = time.Second
	host := snapshot.Host{Passthrough: &snapshot.Backend{
		Service: "ns/tcp", Port: upPort, Endpoints: []string{up.Addr().String()}, ProxyV2: true,
	}}
	if err := plane.Update(testSnapshot(port, config.Port{Identity: "direct"}, host)); err != nil {
		t.Fatal(err)
	}
	stop := runUntilShutdown(t, plane, edge, port)
	client := tls.Client(dialTest(t, edge.Addr().String()), &tls.Config{
		RootCAs: roots, ServerName: fixtureHost, MinVersion: tls.VersionTLS12,
	})
	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	done := stop()
	if _, err := io.WriteString(client, "last"); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(client, reply); err != nil || string(reply) != "last" {
		t.Fatalf("passthrough interrupted during drain: %q, %v", reply, err)
	}
	_ = client.Close()
	awaitShutdown(t, done)
}
