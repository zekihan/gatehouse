package dataplane

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestCloudflareListenerKeySelection(t *testing.T) {
	t.Parallel()
	const current = "disposable-current"
	const other = "disposable-other"
	port, err := newPort(config.Port{
		Identity: "cloudflare", TrustedCIDRs: []string{"192.0.2.0/24"},
		EdgeSecret: &config.EdgeSecret{
			Header: "X-Edge-Test", Secret: "edge", Keys: []string{"current", "previous"},
		},
	}, map[string]map[string]string{"edge": {
		"current": current + "\n", "previous": "too-short", "other": other,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !port.validSecret([]string{current}) || port.validSecret([]string{other}) ||
		port.validSecret([]string{"too-short"}) {
		t.Fatal("listener must accept only its usable, selected credentials")
	}
}

func TestCloudflareIdentity(t *testing.T) {
	p, err := newPort(config.Port{
		Identity: "cloudflare", TrustedCIDRs: []string{"192.0.2.0/24", "2001:db8:100::/64"},
		EdgeSecret: &config.EdgeSecret{
			Header: "X-Edge-Test", Secret: "edge", Keys: []string{"current", "previous"},
		},
	}, map[string]map[string]string{"edge": {"current": "synthetic-current", "previous": "synthetic-previous"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, peer, ip, secret, connection string
		duplicateIP, duplicateSecret       bool
		code                               int
	}{
		{name: "IPv4", ip: "198.51.100.3"},
		{name: "IPv6", peer: "[2001:db8:100::2]:42", ip: "2001:db8::73", secret: "synthetic-previous"},
		{name: "IPv4-mapped peer", peer: "[::ffff:192.0.2.2]:42", ip: "2001:db8::73"},
		{name: "scoped peer", peer: "[2001:db8:100::2%test]:42", ip: "198.51.100.3"},
		{name: "wrong peer", peer: "203.0.113.5:42", ip: "198.51.100.3", code: 403},
		{name: "wrong secret", ip: "198.51.100.3", secret: "incorrect", code: 403},
		{name: "missing secret", ip: "198.51.100.3", secret: "-", code: 403},
		{name: "duplicate secret", ip: "198.51.100.3", duplicateSecret: true, code: 403},
		{name: "missing IP", code: 403},
		{name: "malformed IP", ip: "not-an-address", code: 400},
		{name: "duplicate IP", ip: "198.51.100.3", duplicateIP: true, code: 400},
		{name: "comma-separated IPs", ip: "198.51.100.3, 198.51.100.4", code: 400},
		{name: "zone in IP assertion", ip: "2001:db8::73%test", code: 400},
		{name: "nominated edge header", ip: "198.51.100.3", connection: "X_Edge_Test", code: 403},
		{name: "nominated IP assertion", ip: "198.51.100.3", connection: "Cf_Connecting_Ip", code: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				"https://"+fixtureHost,
				nil,
			)
			r.RemoteAddr = "192.0.2.2:42"
			if tc.peer != "" {
				r.RemoteAddr = tc.peer
			}
			secret := tc.secret
			if secret == "" {
				secret = "synthetic-current"
			}
			if secret != "-" {
				r.Header.Set("X-Edge-Test", secret)
			}
			if tc.duplicateSecret {
				r.Header.Add("X-Edge-Test", secret)
			}
			r.Header.Set("Cf-Ray", "kept")
			if tc.ip != "" {
				r.Header.Set("Cf-Connecting-Ip", tc.ip)
			}
			if tc.duplicateIP {
				r.Header.Add("Cf-Connecting-Ip", tc.ip)
			}
			if tc.connection != "" {
				r.Header.Set("Connection", tc.connection)
			}
			assertCloudflareIP(t, p, r, tc.code, tc.ip)
		})
	}
}

func assertCloudflareIP(t *testing.T, p *edgePort, r *http.Request, code int, ip string) {
	t.Helper()
	w := httptest.NewRecorder()
	got := requestIP(w, r, p)
	if code != 0 {
		if w.Code != code || got.IsValid() {
			t.Fatalf("response %d, address %v, wanted status %d", w.Code, got, code)
		}
		return
	}
	state := &compiled{edgeHeaders: map[string]bool{"x-edge-test": true}}
	state.stripHeaders(r.Header)
	if got.String() != ip || r.Header.Get("Cf-Ray") != "kept" || r.Header.Get("X-Edge-Test") != "" {
		t.Fatalf("address %v or incorrect sanitized headers", got)
	}
}

func TestStripFramingHeaderAliases(t *testing.T) {
	headers := http.Header{
		"Transfer_Encoding":  {"marker"},
		"cOnTeNt_LeNgTh":     {"marker"},
		"Keep_Alive":         {"marker"},
		"Proxy_Connection":   {"marker"},
		"Proxy-Custom_Field": {"marker"},
		"Content-Length":     {"12"},
		"X_custom_field":     {"kept"},
	}
	state := &compiled{}
	state.stripHeaders(headers)
	for _, name := range []string{
		"Transfer_Encoding", "cOnTeNt_LeNgTh", "Keep_Alive", "Proxy_Connection", "Proxy-Custom_Field",
	} {
		if _, present := headers[name]; present {
			t.Errorf("sanitized headers still contain %q", name)
		}
	}
	if headers.Get("Content-Length") != "12" || headers.Get("X_Custom_Field") != "kept" {
		t.Errorf("sanitized headers lost ordinary fields: %v", headers)
	}
}

func TestTLSPassthroughAndRevocation(t *testing.T) {
	up, upPort := newListener(t)
	second, _ := newListener(t)
	edge, port := newListener(t)
	pair, roots := makeCertificate(t)
	cert, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	peers := make(chan netip.AddrPort, 1)
	go echoTLS(t, up, cert, peers)
	p := New(Options{})
	listener := config.Port{Identity: "proxyProtocol", TrustedCIDRs: []string{"127.0.0.0/8"}}
	endpoints := []string{up.Addr().String(), second.Addr().String()}
	allowed := listedBackends(snapshot.Host{Passthrough: &snapshot.Backend{Endpoints: endpoints}})
	plan := func(count int) *snapshot.Snapshot {
		s := testSnapshot(port, listener, snapshot.Host{Passthrough: &snapshot.Backend{
			Service: "ns/tcp", Port: upPort, Endpoints: endpoints[:count], ProxyV2: true,
		}})
		s.Config.LANBackends = allowed
		return s
	}
	input := plan(1)
	if err := p.Update(input); err != nil {
		t.Fatal(err)
	}
	startListener(t, edge, p, port, "")
	raw := dialTest(t, edge.Addr().String())
	ip := netip.MustParseAddrPort("[2001:db8::2]:3000")
	if err := writeProxyV2(raw, ip, addrPort(edge.Addr())); err != nil {
		t.Fatal(err)
	}
	client := tls.Client(
		raw,
		&tls.Config{RootCAs: roots, ServerName: fixtureHost, MinVersion: tls.VersionTLS12},
	)
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-peers; got != ip {
		t.Fatalf("passthrough source %v, want %v", got, ip)
	}
	reader := bufio.NewReader(client)
	exchange := func(message string) {
		t.Helper()
		if _, err := io.WriteString(client, message); err != nil {
			t.Fatal(err)
		}
		if text, err := reader.ReadString('\n'); err != nil || text != message {
			t.Fatalf("passthrough read %q: %v", text, err)
		}
	}
	exchange("before\n")
	if err := p.Update(plan(2)); err != nil {
		t.Fatal(err)
	}
	exchange("after scale-up\n")
	if got := p.state.Load().
		host(port, fixtureHost).
		passthrough; got == nil ||
		len(got.targets) != 2 {
		t.Fatal("new connections must see both endpoints")
	}
	revoked := testSnapshot(port, listener, snapshot.Host{})
	revoked.Config.LANBackends = allowed
	if err := p.Update(revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("revoked stream did not close: %v", err)
	}
}

func TestPassthroughDialTimeout(t *testing.T) {
	t.Parallel()
	const port = 8443
	p := New(Options{})
	for _, timeout := range []time.Duration{0, 2 * time.Second, 25 * time.Second} {
		host := snapshot.Host{
			Passthrough: &snapshot.Backend{
				Service:   "ns/tcp",
				Port:      443,
				Endpoints: []string{"192.0.2.1:443"},
			},
			PassthroughDialTimeout: timeout,
		}
		if err := p.Update(testSnapshot(port, config.Port{Identity: "direct"}, host)); err != nil {
			t.Fatal(err)
		}
		want := timeout
		if want == 0 {
			want = defaultDeadline
		}
		b := p.state.Load().host(port, fixtureHost).passthrough
		if b == nil || b.time.Dial != want || b.time.TLS != defaultDeadline {
			t.Errorf("passthrough must apply %v to the dial phase only", want)
		}
	}
}

func TestPassthroughLosesAllEndpoints(t *testing.T) {
	t.Parallel()
	const port = 8443
	backend := &snapshot.Backend{Service: "ns/tcp", Port: 443, Endpoints: []string{"192.0.2.1:443"}}
	snap := testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{Passthrough: backend})
	p := New(Options{})
	if err := p.Update(snap); err != nil {
		t.Fatal(err)
	}
	stream, done := p.state.Load().host(port, fixtureHost).fence.track(t.Context(), time.Time{})
	defer done()
	empty := testSnapshot(port, snap.Config.Ports[port], snapshot.Host{
		Passthrough: &snapshot.Backend{Service: backend.Service, Port: backend.Port},
	})
	empty.Config.LANBackends = snap.Config.LANBackends
	if err := p.Update(empty); err != nil {
		t.Fatal(err)
	}
	if stream.Err() == nil {
		t.Fatal("passthrough must stop when the backend becomes unavailable")
	}
}

func echoTLS(t *testing.T, up net.Listener, cert tls.Certificate, peers chan<- netip.AddrPort) {
	t.Helper()

	raw, err := up.Accept()
	if err != nil {
		return
	}
	defer raw.Close()
	addr, err := readProxyV2(raw)
	if err != nil {
		t.Error(err)
		return
	}
	peers <- addr
	server := tls.Server(
		raw,
		&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	)
	_, _ = io.Copy(server, server)
}

func TestBackendDialRetryAndResponseDeadline(t *testing.T) {
	dead, _ := newListener(t)
	deadAddr := dead.Addr().String()
	if err := dead.Close(); err != nil {
		t.Fatal(err)
	}
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "request" {
			http.Error(w, "test payload mismatch", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/slow" {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(back.Close)
	l, port := newListener(t)
	pair, roots := makeCertificate(t)
	be := &snapshot.Backend{
		Port:      80,
		Endpoints: []string{deadAddr, strings.TrimPrefix(back.URL, "http://")},
	}
	p := New(Options{})
	input := testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{
		Certificate: pair,
		Routes: []snapshot.Route{
			{
				Name:      "slow",
				Exact:     true,
				Path:      "/slow",
				Backend:   be,
				Deadlines: snapshot.Deadlines{ResponseHeader: 50 * time.Millisecond},
			},
			{Name: "upload", Path: "/", Backend: be},
		},
	})
	if err := p.Update(input); err != nil {
		t.Fatal(err)
	}
	startListener(t, l, p, port, "")
	client := testClient(t, l, roots)
	for path, want := range map[string]int{"/slow": 504, "/upload": 204} {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"https://"+fixtureHost+path,
			strings.NewReader("request"),
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Idempotency-Key", "fixture")
		status, _, _ := doRequest(t, client, req)
		if status != want {
			t.Errorf("%s got %d, want %d", path, status, want)
		}
	}
}

func TestTLSBackendSNI(t *testing.T) {
	pair, roots := makeCertificate(t)
	cert, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	back := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.ServerName != "other.test" || r.Host != fixtureHost {
				t.Error("transport did not preserve authority and use the configured upstream SNI")
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	)
	back.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	back.StartTLS()
	t.Cleanup(back.Close)
	l, port := newListener(t)
	backend := snapshot.Backend{
		Service:     "external-secrets/external-secrets-sops-api",
		Port:        8080,
		Endpoints:   []string{strings.TrimPrefix(back.URL, "https://")},
		TLSRequired: true,
		TLS:         &snapshot.BackendTLS{ServerName: "other.test", CAPEM: pair.CertPEM},
	}
	wrong := backend
	wrong.TLS = &snapshot.BackendTLS{ServerName: "wrong.test", CAPEM: pair.CertPEM}
	p := New(Options{})
	input := testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{
		Certificate: pair,
		Routes: []snapshot.Route{
			{Name: "sops", Path: "/", Backend: &backend},
			{Name: "sops-wrong-name", Path: "/wrong-name", Exact: true, Backend: &wrong},
		},
	})
	if err := p.Update(input); err != nil {
		t.Fatal(err)
	}
	startListener(t, l, p, port, "")
	client := testClient(t, l, roots)
	for path, want := range map[string]int{"/": http.StatusNoContent, "/wrong-name": http.StatusBadGateway} {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"https://"+fixtureHost+path,
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		status, _, _ := doRequest(t, client, req)
		if status != want {
			t.Errorf("%s got %d, want %d", path, status, want)
		}
	}
}

func TestEdgeGroup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{name: "absent", want: ""},
		{name: "hybrid", values: []string{"X25519MLKEM768"}, want: "X25519MLKEM768"},
		{name: "classical", values: []string{"P-256"}, want: "P-256"},
		{name: "duplicate", values: []string{"X25519", "X25519"}, want: "invalid"},
		{name: "not a name", values: []string{"X25519; drop"}, want: "invalid"},
		{name: "empty", values: []string{""}, want: "invalid"},
		{name: "too long", values: []string{strings.Repeat("A", 33)}, want: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			for _, value := range tc.values {
				headers.Add(edgeKexHeader, value)
			}
			if got := edgeGroup(headers); got != tc.want {
				t.Fatalf("edgeGroup = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEdgeGroupIsLoggedOnlyFromTheAuthenticatedEdge(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Header.Get(edgeKexHeader))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer back.Close()
	direct, directPort := newListener(t)
	edge, edgePort := newListener(t)
	pair, roots := makeCertificate(t)
	backend := &snapshot.Backend{
		Port:      80,
		Endpoints: []string{strings.TrimPrefix(back.URL, "http://")},
	}
	host := snapshot.Host{
		Certificate: pair,
		Routes: []snapshot.Route{
			{Name: "default", Path: "/", Namespace: "ns", Backend: backend},
		},
	}
	input := testSnapshot(directPort, config.Port{Identity: "direct"}, host)
	input.Config.Ports[edgePort] = config.Port{
		Identity:     "cloudflare",
		TrustedCIDRs: []string{"127.0.0.0/8"},
		EdgeSecret: &config.EdgeSecret{
			Header: "X-Edge-Test",
			Secret: "edge",
			Keys:   []string{"current"},
		},
	}
	registry := input.Config.Hosts[fixtureHost]
	registry.Ports = []uint16{directPort, edgePort}
	input.Config.Hosts[fixtureHost] = registry
	input.DataPlane.Ports[edgePort] = map[string]snapshot.Host{fixtureHost: host}
	input.DataPlane.EdgeSecrets = map[string]map[string]string{
		"edge": {"current": "synthetic-current"},
	}
	var logs synchronizedLog
	p := New(Options{AccessLog: &logs})
	if err := p.Update(input); err != nil {
		t.Fatal(err)
	}
	startListener(t, direct, p, directPort, "")
	startListener(t, edge, p, edgePort, "")
	for _, l := range []net.Listener{edge, direct} {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"https://"+fixtureHost+"/",
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(edgeKexHeader, "X25519")
		req.Header.Set("X-Edge-Test", "synthetic-current")
		req.Header.Set("Cf-Connecting-Ip", "198.51.100.3")
		if status, _, _ := doRequest(
			t,
			testClient(t, l, roots),
			req,
		); status != http.StatusNoContent {
			t.Fatalf("status %d", status)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d access entries", len(lines))
	}
	if got := readAccess(t, []byte(lines[0])).EdgeGroup; got != "X25519" {
		t.Fatalf("edge listener logged edge.tls.group %q", got)
	}
	if got := readAccess(t, []byte(lines[1])).EdgeGroup; got != "" {
		t.Fatalf("direct listener logged edge.tls.group %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "" || seen[1] != "" {
		t.Fatalf("the backend received the edge header: %q", seen)
	}
}
