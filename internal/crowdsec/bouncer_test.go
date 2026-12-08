package crowdsec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/dependencytls"
)

func TestPollVerifiesLAPITLS(t *testing.T) {
	lapi := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "fixture" {
			t.Error("LAPI request is missing the fixture key")
		}
		fmt.Fprint(w, `{"new":[],"deleted":[]}`)
	}))
	t.Cleanup(lapi.Close)
	key := func() (string, error) { return "fixture", nil }
	bouncer, err := New(lapi.URL, key, TLSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := bouncer.poll(t.Context()); err == nil || bouncer.Ready() {
		t.Fatal("accepted a snapshot from an untrusted LAPI")
	}
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lapi.Certificate().Raw})
	bouncer, err = New(lapi.URL, key, TLSOptions{Material: dependencytls.Material{CA: bundle}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bouncer.poll(t.Context()); err != nil || !bouncer.Ready() {
		t.Fatalf("failed to install a snapshot from the trusted LAPI: %v", err)
	}
}

func TestPollReloadsLAPITLS(t *testing.T) {
	lapi := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"new":[],"deleted":[]}`)
	}))
	t.Cleanup(lapi.Close)
	other := unrelatedCA(t)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lapi.Certificate().Raw})
	current := dependencytls.Material{CA: other}
	var failure error
	bouncer, err := New(lapi.URL, func() (string, error) { return "fixture", nil }, TLSOptions{
		Material: current,
		Reload:   func() (dependencytls.Material, error) { return current, failure },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bouncer.poll(t.Context()); err == nil || bouncer.Ready() {
		t.Fatal("accepted a snapshot signed by a CA outside the bundle")
	}
	current = dependencytls.Material{CA: append(other, trusted...)}
	if err := bouncer.poll(t.Context()); err != nil || !bouncer.Ready() {
		t.Fatalf("did not pick up the rotated CA bundle: %v", err)
	}
	failure = errors.New("unreadable")
	if err := bouncer.poll(t.Context()); err == nil {
		t.Fatal("polled with unreadable TLS material")
	}
	failure, current = nil, dependencytls.Material{CA: []byte("not PEM")}
	if err := bouncer.poll(t.Context()); err == nil {
		t.Fatal("polled with an invalid CA bundle")
	}
}

func unrelatedCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestIPScopeAcceptsCIDR(t *testing.T) {
	start := time.Now()
	next, err := decode(strings.NewReader(`{"new":[
		{"type":"ban","scope":"Ip","value":"198.51.100.2/31","duration":"1h"},
		{"type":"ban","scope":"Ip","value":"2001:db8::1/128","duration":"1h"}
	],"deleted":[]}`), start)
	if err != nil {
		t.Fatal(err)
	}
	b := &Bouncer{now: func() time.Time { return start }}
	b.active.Store(next)
	expectBan(t, b, true, "198.51.100.2", "198.51.100.3", "2001:db8::1")
	expectBan(t, b, false, "198.51.100.1", "198.51.100.4", "2001:db8::2")
}

func TestFullSnapshotsAcrossReplicas(t *testing.T) {
	var mu sync.Mutex
	var calls int
	status, body := http.StatusOK, `{"new":[
		{"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"5s"},
		{"type":"ban","scope":"IP","value":"::ffff:192.0.2.1","duration":"20s"},
		{"type":"ban","scope":"Range","value":"2001:db8::5/48","duration":"1m"},
		{"type":"ban","scope":"range","value":"198.51.100.0/24","duration":"40s"},
		{"type":"captcha","scope":"Ip","value":"192.0.2.2","duration":"1m"}
	],"deleted":null}`
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if req.Method != http.MethodGet || req.URL.Path != "/v1/decisions/stream" ||
			req.URL.RawQuery != "startup=true" || req.Header.Get("X-Api-Key") != "fixture" {
			t.Errorf("unexpected LAPI request")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(lapi.Close)
	before := time.Unix(120, 0)
	first, second := testBouncer(
		t,
		lapi.URL,
		before,
	), testBouncer(
		t,
		lapi.URL,
		before.Add(time.Second),
	)
	poll := func(b *Bouncer, fail bool) {
		t.Helper()
		if err := b.poll(t.Context()); (err != nil) != fail {
			t.Fatalf("poll error = %v, expected failure = %t", err, fail)
		}
	}
	if first.Ready() || first.Banned(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("a cold bouncer must fail open and be unready")
	}
	poll(first, false)
	if second.Ready() {
		t.Fatal("another replica's first poll activated this replica")
	}
	poll(second, false)
	expectBan(t, first, true, "192.0.2.1", "::ffff:192.0.2.1", "2001:db8::e", "198.51.100.2")
	expectBan(t, first, false, "192.0.2.2", "2001:db9::1")
	expectBan(t, second, true, "192.0.2.1", "2001:db8::e")

	first.now = func() time.Time { return before.Add(10 * time.Second) }
	expectBan(t, first, true, "192.0.2.1")
	mu.Lock()
	body = `{"new":[{"type":"ban","scope":"Ip","value":"192.0.2.2","duration":"23s"}],"deleted":`
	mu.Unlock()
	poll(first, true)
	expectBan(t, first, false, "192.0.2.2")
	expectBan(t, first, true, "192.0.2.1", "2001:db8::e")
	first.now = func() time.Time { return before.Add(30 * time.Second) }
	expectBan(t, first, false, "192.0.2.1")
	expectBan(t, first, true, "2001:db8::e", "198.51.100.2")
	if metric := first.Metrics(); metric.Decisions != 2 || metric.Staleness != 30*time.Second {
		t.Fatalf("unexpected stale metrics: %+v", metric)
	}

	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	poll(first, true)
	if !first.Ready() {
		t.Fatal("a failed poll removed readiness")
	}
	mu.Lock()
	status = http.StatusOK
	body = `{"new":[{"type":"ban","scope":"Ip","value":"192.0.2.2","duration":"23s"}],"deleted":[]}`
	mu.Unlock()
	poll(first, false)
	expectBan(t, first, false, "198.51.100.2", "2001:db8::e")
	expectBan(t, first, true, "192.0.2.2")
	expectBan(t, second, true, "198.51.100.2", "2001:db8::e")
	poll(second, false)
	expectBan(t, second, false, "198.51.100.2", "2001:db8::e")
	expectBan(t, second, true, "192.0.2.2")
	mu.Lock()
	defer mu.Unlock()
	if calls != 6 {
		t.Fatalf("got %d full snapshot calls, want 6", calls)
	}
}

func testBouncer(t *testing.T, address string, start time.Time) *Bouncer {
	t.Helper()
	bouncer, err := New(address, func() (string, error) { return "fixture", nil },
		TLSOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	bouncer.now = func() time.Time { return start }
	return bouncer
}

func expectBan(t *testing.T, b *Bouncer, want bool, ips ...string) {
	t.Helper()
	for _, ip := range ips {
		if b.Banned(netip.MustParseAddr(ip)) != want {
			t.Errorf("%s ban = %t, want %t", ip, !want, want)
		}
	}
}

func TestInvalidFullSnapshot(t *testing.T) {
	inputs := []string{
		`null`,
		`{"new":[]}`,
		`{"new":{},"deleted":[]}`,
		`{"new":[],"deleted":[]} {}`,
		`{"new":[null],"deleted":[]}`,
		`{"new":[{"type":"ban","scope":"Ip","value":"oops","duration":"1h"}],"deleted":[]}`,
		`{"new":[{"type":"ban","scope":"Range","value":"192.0.2.0/99","duration":"1h"}],"deleted":[]}`,
		`{"new":[{"type":"ban","scope":"Ip","value":"192.0.2.0/99","duration":"1h"}],"deleted":[]}`,
		`{"new":[{"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"oops"}],"deleted":[]}`,
	}
	for _, input := range inputs {
		if _, err := decode(strings.NewReader(input), time.Now()); err == nil {
			t.Errorf("accepted invalid input %s", input)
		}
	}
	if _, err := decode(strings.NewReader(`{"new":null,"deleted":null}`), time.Now()); err != nil {
		t.Fatal("valid empty snapshot rejected:", err)
	}
}
