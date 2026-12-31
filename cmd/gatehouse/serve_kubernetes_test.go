package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/dataplane"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func reservePort(t *testing.T) (net.Listener, netip.AddrPort) {
	t.Helper()
	var cfg net.ListenConfig
	l, err := cfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, netip.MustParseAddrPort(l.Addr().String())
}

func redirectSnapshot(digest string, ports ...netip.AddrPort) *snapshot.Snapshot {
	cfg := &config.Config{Ports: make(map[uint16]config.Port)}
	for _, addr := range ports {
		cfg.Ports[addr.Port()] = config.Port{Mode: "redirect", Identity: "direct"}
	}
	return &snapshot.Snapshot{Digest: digest, Config: cfg, DataPlane: &snapshot.DataPlane{}}
}

func testRuntime(t *testing.T) (*dataplane.Plane, func(*snapshot.Snapshot) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	failures := make(chan error, 3)
	r := &edgeRuntime{listening: make(chan struct{}, 1)}
	r.plane = dataplane.New(dataplane.Options{OnListening: func() {
		r.serving.Store(true)
		r.listening <- struct{}{}
	}})
	t.Cleanup(func() {
		cancel()
		r.workers.Wait()
		select {
		case err := <-failures:
			t.Errorf("runtime terminated on recoverable error: %v", err)
		default:
		}
	})
	return r.plane, func(s *snapshot.Snapshot) error {
		return r.install(ctx, s, "127.0.0.1", failures)
	}
}

func persistentProbe(t *testing.T, addr netip.AddrPort) func(int) {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	reader := bufio.NewReader(conn)
	return func(want int) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: edge.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("status = %d, want %d", resp.StatusCode, want)
		}
	}
}

func TestListenerReloadRollbackAndRetry(t *testing.T) {
	base, original := reservePort(t)
	blocker, extra := reservePort(t)
	spare, available := reservePort(t)
	// Ports bind in ascending order. Reserve the higher one to exercise
	// rollback after the lower one has already been acquired.
	if extra.Port() < available.Port() {
		spare, blocker = blocker, spare
		available, extra = extra, available
	}
	plane, install := testRuntime(t)
	_ = base.Close()
	if err := install(redirectSnapshot("original", original)); err != nil {
		t.Fatal(err)
	}
	probe := persistentProbe(t, original)
	probe(http.StatusMovedPermanently)
	_ = spare.Close()
	candidate := redirectSnapshot("expanded", original, available, extra)
	if err := install(candidate); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("expected port conflict, got %v", err)
	}
	if state := plane.State(); !state.Ready || state.SnapshotDigest != "original" ||
		len(state.Listeners) != 1 {
		t.Fatalf("failed reload changed serving state: %+v", state)
	}
	probe(http.StatusMovedPermanently)
	persistentProbe(t, original)(http.StatusMovedPermanently)
	requireReleased(t, available)
	_ = blocker.Close()
	if err := install(candidate); err != nil {
		t.Fatal(err)
	}
	if state := plane.State(); !state.Ready || state.SnapshotDigest != "expanded" ||
		len(state.Listeners) != 3 {
		t.Fatalf("retry did not activate all listeners: %+v", state)
	}
	probe(http.StatusMovedPermanently)
	persistentProbe(t, extra)(http.StatusMovedPermanently)
	persistentProbe(t, available)(http.StatusMovedPermanently)
	if err := install(redirectSnapshot("reduced", original)); err != nil {
		t.Fatal(err)
	}
	probe(http.StatusMovedPermanently)
	requireReleased(t, extra)
	requireReleased(t, available)
}

func requireReleased(t *testing.T, address netip.AddrPort) {
	t.Helper()
	var cfg net.ListenConfig
	reclaimed, err := cfg.Listen(t.Context(), "tcp4", address.String())
	if err != nil {
		t.Fatalf("unused socket still bound: %v", err)
	}
	_ = reclaimed.Close()
}

func TestColdListenerConflict(t *testing.T) {
	blocker, port := reservePort(t)
	plane, install := testRuntime(t)
	candidate := redirectSnapshot("first", port)
	if err := install(candidate); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("expected port conflict, got %v", err)
	}
	if state := plane.State(); state.Ready || state.SnapshotDigest != "" ||
		len(state.Listeners) != 0 {
		t.Fatalf("published an unbound snapshot: %+v", state)
	}
	_ = blocker.Close()
	if err := install(candidate); err != nil {
		t.Fatal(err)
	}
	persistentProbe(t, port)(http.StatusMovedPermanently)
}

func TestListenerModeReload(t *testing.T) {
	base, addr := reservePort(t)
	_, install := testRuntime(t)
	_ = base.Close()
	if err := install(redirectSnapshot("redirect", addr)); err != nil {
		t.Fatal(err)
	}
	probe := persistentProbe(t, addr)
	probe(http.StatusMovedPermanently)
	secure := redirectSnapshot("tls", addr)
	secure.Config.Ports[addr.Port()] = config.Port{Identity: "direct"}
	if err := install(secure); err != nil {
		t.Fatal(err)
	}
	probe(http.StatusServiceUnavailable)
	if err := install(redirectSnapshot("redirect", addr)); err != nil {
		t.Fatal(err)
	}
	persistentProbe(t, addr)(http.StatusMovedPermanently)
}
