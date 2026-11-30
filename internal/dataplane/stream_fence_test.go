package dataplane

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/dependencytls"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

const (
	oidcClass  = "user"
	oidcIssuer = "https://auth.example.test"
)

// streamKind is one long-lived request shape the edge forwards.
type streamKind struct {
	name, method, path string
	h2                 bool
}

var streamKinds = []streamKind{
	{"HTTP/2 SSE", http.MethodGet, "/events", true},
	{"HTTP/1.1 chunked", http.MethodGet, "/events", false},
	{"gRPC-style HTTP/2", http.MethodPost, "/grpc", true},
	{"WebSocket", http.MethodGet, "/ws", false},
}

// streamBackend answers each stream with "first", then "second" once
// released. It reports when the upstream side of a WebSocket is closed.
type streamBackend struct {
	t       *testing.T
	release chan struct{}
	finish  func()
	closed  chan struct{}
}

func newStreamBackend(t *testing.T) (*streamBackend, string) {
	t.Helper()
	b := &streamBackend{t: t, release: make(chan struct{}), closed: make(chan struct{}, 8)}
	b.finish = sync.OnceFunc(func() { close(b.release) })
	server := httptest.NewServer(b)
	t.Cleanup(server.Close)
	// A stream that was wrongly kept open must not block the server close.
	t.Cleanup(b.finish)
	return b, strings.TrimPrefix(server.URL, "http://")
}

func (b *streamBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/events":
		w.Header().Set("Content-Type", "text/event-stream")
		if b.first(w) {
			select {
			case <-b.release:
				_, _ = io.WriteString(w, "second\n")
			case <-r.Context().Done():
			}
		}
	case "/grpc":
		// A full-duplex handler learns about a closed connection by reading
		// the request stream, as a gRPC server does.
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			b.t.Error(err)
			return
		}
		read := make(chan struct{})
		go func() {
			defer close(read)
			_, _ = io.Copy(io.Discard, r.Body)
		}()
		defer func() { <-read }()
		w.Header().Set("Content-Type", "application/grpc")
		if b.first(w) {
			select {
			case <-b.release:
				_, _ = io.WriteString(w, "second\n")
				_ = http.NewResponseController(w).Flush()
			case <-read:
			}
		}
	case "/ws":
		b.websocket(w)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (b *streamBackend) first(w http.ResponseWriter) bool {
	if _, err := io.WriteString(w, "first\n"); err != nil {
		b.t.Error(err)
		return false
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		b.t.Error(err)
		return false
	}
	return true
}

func (b *streamBackend) websocket(w http.ResponseWriter) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		b.t.Error(err)
		return
	}
	defer conn.Close()
	const handshake = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n" +
		"Upgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
	if _, err := rw.WriteString(handshake + "\x81\x06first\n"); err != nil || rw.Flush() != nil {
		b.t.Error("WebSocket handshake failed")
		return
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-b.release:
			_, _ = conn.Write([]byte("\x81\x07second\n"))
		case <-done:
		}
	}()
	_, _ = io.Copy(io.Discard, rw)
	b.closed <- struct{}{}
}

// openStream returns a reader positioned after the "first" message.
func openStream(t *testing.T, client *http.Client, kind streamKind, cookie string) *bufio.Reader {
	t.Helper()
	var body io.Reader
	if kind.method == http.MethodPost {
		reader, writer := io.Pipe()
		t.Cleanup(func() { _ = writer.Close() })
		body = reader
	}
	req, err := http.NewRequestWithContext(t.Context(), kind.method,
		"https://"+fixtureHost+kind.path, body)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	switch kind.path {
	case "/ws":
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Sec-WebSocket-Version", "13")
	case "/grpc":
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
	default:
		req.Header.Set("Accept", "text/event-stream")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	reader := bufio.NewReader(resp.Body)
	first := []byte("first\n")
	want := http.StatusOK
	if kind.path == "/ws" {
		first = append([]byte{0x81, 6}, first...)
		want = http.StatusSwitchingProtocols
	}
	got := make([]byte, len(first))
	if _, err := io.ReadFull(reader, got); err != nil || resp.StatusCode != want ||
		!bytes.Equal(got, first) || (resp.ProtoMajor == 2) != kind.h2 {
		t.Fatalf("%s opened as %s %d with %q, %v", kind.name, resp.Proto, resp.StatusCode, got, err)
	}
	return reader
}

func requireSecond(t *testing.T, kind streamKind, reader *bufio.Reader) {
	t.Helper()
	want := []byte("second\n")
	if kind.path == "/ws" {
		want = append([]byte{0x81, 7}, want...)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s did not continue: %q, %v", kind.name, got, err)
	}
}

func requireUpstreamClosed(t *testing.T, backend *streamBackend) {
	t.Helper()
	select {
	case <-backend.closed:
	case <-time.After(5 * time.Second):
		t.Error("the upstream side of the WebSocket stayed open")
	}
}

func streamClient(t *testing.T, l net.Listener, server *snapshot.KeyPair, h2 bool) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(server.CertPEM) {
		t.Fatal("append test CA")
	}
	client := testClient(t, l, roots)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("missing fixture transport")
	}
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP2(h2)
	transport.Protocols.SetHTTP1(!h2)
	client.Timeout = 5 * time.Second
	return client
}

// streamSnapshot routes every stream path exactly, so a registry exception
// can grant each one.
func streamSnapshot(port uint16, server *snapshot.KeyPair, backend, forwardAuth string,
) *snapshot.Snapshot {
	var routes []snapshot.Route
	for _, kind := range streamKinds {
		if kind.h2 && kind.path == "/events" {
			continue
		}
		routes = append(routes, snapshot.Route{
			Name: strings.TrimPrefix(kind.path, "/"), Namespace: "ns", Path: kind.path,
			Exact: true, Method: kind.method, ForwardAuth: forwardAuth,
			Backend: &snapshot.Backend{
				Service: "ns/app", Port: 80, Endpoints: []string{backend},
			},
		})
	}
	return testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{
		Certificate: server, Routes: routes,
	})
}

type streamFixture struct {
	plane   *Plane
	port    uint16
	backend *streamBackend
	clients map[bool]*http.Client
	input   func() *snapshot.Snapshot
}

func newStreamFixture(t *testing.T, input func(port uint16, backend string) *snapshot.Snapshot,
) *streamFixture {
	t.Helper()
	l, port := newListener(t)
	backend, address := newStreamBackend(t)
	server, _ := makeCertificate(t)
	f := &streamFixture{plane: New(Options{}), port: port, backend: backend}
	f.input = func() *snapshot.Snapshot {
		s := input(port, address)
		for _, host := range s.DataPlane.Ports[port] {
			host.Certificate = server
			s.DataPlane.Ports[port][fixtureHost] = host
		}
		return s
	}
	if err := f.plane.Update(f.input()); err != nil {
		t.Fatal(err)
	}
	startListener(t, l, f.plane, port, "")
	f.clients = map[bool]*http.Client{
		true:  streamClient(t, l, server, true),
		false: streamClient(t, l, server, false),
	}
	return f
}

func (f *streamFixture) open(t *testing.T, cookie string) []*bufio.Reader {
	t.Helper()
	readers := make([]*bufio.Reader, len(streamKinds))
	for i, kind := range streamKinds {
		readers[i] = openStream(t, f.clients[kind.h2], kind, cookie)
	}
	return readers
}

func (f *streamFixture) update(t *testing.T, change func(*snapshot.Snapshot, uint16)) {
	t.Helper()
	next := f.input()
	change(next, f.port)
	if err := f.plane.Update(next); err != nil {
		t.Fatal(err)
	}
}

func (f *streamFixture) requireEnded(t *testing.T, readers []*bufio.Reader) {
	t.Helper()
	for i, reader := range readers {
		t.Run(streamKinds[i].name, func(t *testing.T) { requireClosed(t, reader) })
	}
	requireUpstreamClosed(t, f.backend)
}

// requireClosed bounds the read itself. An HTTP/2 client timeout does not
// interrupt a response read while the request stream is still open.
func requireClosed(t *testing.T, reader *bufio.Reader) {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		_, err := reader.ReadByte()
		result <- err
	}()
	select {
	case err := <-result:
		var timeout net.Error
		if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
			t.Errorf("revocation did not close the stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("revocation did not close the stream")
	}
}

func (f *streamFixture) requireContinued(t *testing.T, readers []*bufio.Reader) {
	t.Helper()
	f.backend.finish()
	for i, reader := range readers {
		requireSecond(t, streamKinds[i], reader)
	}
}

func removeRoutes(s *snapshot.Snapshot, port uint16) {
	host := s.DataPlane.Ports[port][fixtureHost]
	host.Routes = nil
	s.DataPlane.Ports[port][fixtureHost] = host
}

func denyRegistry(s *snapshot.Snapshot, _ uint16) {
	registry := s.Config.Hosts[fixtureHost]
	registry.Deny = &config.Deny{Prefixes: []string{"/"}}
	s.Config.Hosts[fixtureHost] = registry
}

func TestPublicStreamsEndWithTheirRoute(t *testing.T) {
	public := func(port uint16, backend string) *snapshot.Snapshot {
		return streamSnapshot(port, nil, backend, "")
	}
	for _, tc := range []struct {
		name   string
		change func(*snapshot.Snapshot, uint16)
		status int
	}{
		{"route removed", removeRoutes, http.StatusNotFound},
		{"registry deny", denyRegistry, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStreamFixture(t, public)
			readers := f.open(t, "")
			f.update(t, tc.change)
			f.requireEnded(t, readers)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
				"https://"+fixtureHost+"/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			if code, _, _ := doRequest(t, f.clients[true], req); code != tc.status {
				t.Fatalf("new request got %d, want %d", code, tc.status)
			}
		})
	}
}

// Endpoints follow pod readiness and rollouts. Their changes must not cut
// requests that are still authorized.
func TestStreamsSurviveEndpointChanges(t *testing.T) {
	_, replacement := newStreamBackend(t)
	f := newStreamFixture(t, func(port uint16, backend string) *snapshot.Snapshot {
		s := streamSnapshot(port, nil, replacement, "")
		// The operator networks cover both endpoints, as pod networks do.
		s.Config.LANBackends = listedBackends(s.DataPlane.Ports[port][fixtureHost])
		s = withEndpoint(s, port, backend)
		s.Config.LANBackends = append(s.Config.LANBackends,
			listedBackends(s.DataPlane.Ports[port][fixtureHost])...)
		return s
	})
	readers := f.open(t, "")
	f.update(t, func(s *snapshot.Snapshot, port uint16) { withEndpoint(s, port, replacement) })
	f.requireContinued(t, readers)
}

func withEndpoint(s *snapshot.Snapshot, port uint16, endpoint string) *snapshot.Snapshot {
	host := s.DataPlane.Ports[port][fixtureHost]
	host.Routes = slices.Clone(host.Routes)
	for i := range host.Routes {
		backend := *host.Routes[i].Backend
		backend.Endpoints = []string{endpoint}
		host.Routes[i].Backend = &backend
	}
	s.DataPlane.Ports[port][fixtureHost] = host
	return s
}

func TestForwardAuthStreamsEndWithTheirGrant(t *testing.T) {
	auth := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(auth.Close)
	f := newStreamFixture(t, func(port uint16, backend string) *snapshot.Snapshot {
		s := streamSnapshot(port, nil, backend, "exception")
		s.Config.ForwardAuthClasses = map[string]config.ForwardAuthClass{"exception": {
			Address: auth.URL + "/exception", CAConfigMap: "fixture-ca",
			RequestHeaders: []string{"Authorization"}, MaxResponseBytes: 32,
		}}
		s.DataPlane.ForwardAuthTLS = map[string]dependencytls.Material{"exception": {
			CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.Certificate().Raw}),
		}}
		registry := s.Config.Hosts[fixtureHost]
		for _, kind := range streamKinds {
			registry.Exceptions = append(registry.Exceptions, config.Exception{
				Path: kind.path, Methods: []string{kind.method}, ForwardAuth: "exception",
			})
		}
		s.Config.Hosts[fixtureHost] = registry
		return s
	})
	readers := f.open(t, "")
	f.update(t, func(s *snapshot.Snapshot, _ uint16) {
		registry := s.Config.Hosts[fixtureHost]
		registry.Exceptions = nil
		s.Config.Hosts[fixtureHost] = registry
	})
	f.requireEnded(t, readers)
}

type oidcFixture struct {
	key   []byte
	class config.AuthClass
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return &oidcFixture{key: key, class: config.AuthClass{
		Issuer: oidcIssuer, ClientID: "edge-user", Scopes: []string{"openid"},
		Callback: oidcIssuer + "/oauth2/callback", Groups: []string{"users"},
		SoftExpiry: "1h", HardExpiry: "8h", CookieDomain: ".example.test",
		RedirectHosts: []string{fixtureHost},
	}}
}

func (o *oidcFixture) snapshot(port uint16, backend string) *snapshot.Snapshot {
	s := streamSnapshot(port, nil, backend, "")
	s.Config.AuthClasses = map[string]config.AuthClass{oidcClass: o.class}
	s.DataPlane.OIDCSecrets = map[string]string{
		"oidc-" + oidcClass + "-client-secret": "disposable-secret",
		"cookie-" + oidcClass + "-current":     base64.StdEncoding.EncodeToString(o.key),
	}
	registry := s.Config.Hosts[fixtureHost]
	registry.Protection = "oidc:" + oidcClass
	s.Config.Hosts[fixtureHost] = registry
	return s
}

// cookie seals a session with the browser cookie format of the user class.
func (o *oidcFixture) cookie(t *testing.T, issued time.Time) string {
	t.Helper()
	block, err := aes.NewCipher(o.key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(struct {
		User     string    `json:"User"`
		Email    string    `json:"Email"`
		Groups   []string  `json:"Groups"`
		IssuedAt time.Time `json:"IssuedAt"`
	}{"fixture", "fixture@example.test", []string{"users"}, issued})
	if err != nil {
		t.Fatal(err)
	}
	name := "__Secure-gatehouse-session-" + oidcClass
	context := strings.Join([]string{
		name, strings.TrimPrefix(o.class.CookieDomain, "."), o.class.Issuer, o.class.ClientID,
		o.class.Callback,
	}, "\x00")
	//nolint:gosec // G407: NewGCMWithRandomNonce generates and prepends the nonce.
	sealed := aead.Seal(nil, nil, plain, []byte(context))
	return name + "=" + base64.RawURLEncoding.EncodeToString(sealed)
}

func TestOIDCStreamsEndAtSessionHardExpiry(t *testing.T) {
	o := newOIDCFixture(t)
	f := newStreamFixture(t, o.snapshot)
	expires := time.Now().Add(1500 * time.Millisecond)
	expiring := f.open(t, o.cookie(t, expires.Add(-8*time.Hour)))
	fresh := openStream(t, f.clients[true], streamKinds[0], o.cookie(t, time.Now()))
	f.requireEnded(t, expiring)
	if time.Now().Before(expires) {
		t.Fatal("streams ended before the session hard expiry")
	}
	f.backend.finish()
	requireSecond(t, streamKinds[0], fresh)
}

func TestOIDCStreamsEndWithTheirClass(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*oidcFixture, *snapshot.Snapshot)
	}{
		{"cookie key rotated", func(o *oidcFixture, s *snapshot.Snapshot) {
			next := make([]byte, 32)
			if _, err := rand.Read(next); err != nil {
				panic(err)
			}
			secrets := s.DataPlane.OIDCSecrets
			current := "cookie-" + oidcClass + "-current"
			secrets["cookie-"+oidcClass+"-previous"] = secrets[current]
			secrets[current] = base64.StdEncoding.EncodeToString(next)
		}},
		{"client secret rotated", func(_ *oidcFixture, s *snapshot.Snapshot) {
			s.DataPlane.OIDCSecrets["oidc-"+oidcClass+"-client-secret"] = "rotated-secret"
		}},
		{"groups narrowed", func(o *oidcFixture, s *snapshot.Snapshot) {
			class := o.class
			class.Groups = []string{"admins"}
			s.Config.AuthClasses[oidcClass] = class
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOIDCFixture(t)
			f := newStreamFixture(t, o.snapshot)
			readers := f.open(t, o.cookie(t, time.Now()))
			f.update(t, func(s *snapshot.Snapshot, _ uint16) { tc.change(o, s) })
			f.requireEnded(t, readers)
		})
	}
	t.Run("another class changed", func(t *testing.T) {
		o := newOIDCFixture(t)
		f := newStreamFixture(t, o.snapshot)
		readers := f.open(t, o.cookie(t, time.Now()))
		f.update(t, func(s *snapshot.Snapshot, _ uint16) {
			s.Config.AuthClasses["admin"] = o.class
			s.DataPlane.OIDCSecrets["oidc-admin-client-secret"] = "unrelated"
		})
		f.requireContinued(t, readers)
	})
}
