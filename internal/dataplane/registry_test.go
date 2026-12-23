package dataplane

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestRegistryDeniesAndInvalidPoliciesStayClosed(t *testing.T) {
	var requests atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	l, port := newListener(t)
	cert, roots := makeCertificate(t)
	upstream := &snapshot.Backend{
		Service:   "ns/storage",
		Port:      80,
		Endpoints: []string{strings.TrimPrefix(backend.URL, "http://")},
	}
	routes := []snapshot.Route{
		{Name: "catch-all", Path: "/", Backend: upstream},
		{
			Name:          "restricted",
			Path:          "/restricted",
			Exact:         true,
			Backend:       upstream,
			InvalidPolicy: true,
		},
	}
	host := snapshot.Host{Certificate: cert, Routes: routes}
	snap := testSnapshot(port, config.Port{Identity: "direct"}, host)
	registry := snap.Config.Hosts[fixtureHost]
	prefixes := []string{
		"/minio/admin", "/rustfs/admin", "/rustfs/console",
		"/metrics/minio/admin", "/metrics/rustfs/admin", "/metrics/rustfs/console",
	}
	registry.Deny = &config.Deny{Prefixes: prefixes}
	snap.Config.Hosts[fixtureHost] = registry
	plane := New(Options{})
	startListener(t, l, plane, port, "")
	client := testClient(t, l, roots)
	for _, state := range []struct {
		name              string
		routes            []snapshot.Route
		allow, restricted int
	}{
		{"cold start", nil, http.StatusNotFound, http.StatusNotFound},
		{"broad route", routes, http.StatusNoContent, http.StatusServiceUnavailable},
		{"route removed", nil, http.StatusNotFound, http.StatusNotFound},
	} {
		t.Run(state.name, func(t *testing.T) {
			host.Routes = state.routes
			snap.DataPlane.Ports[port][fixtureHost] = host
			if err := plane.Update(snap); err != nil {
				t.Fatal(err)
			}
			checkRegistryPath(t, client, "/s3/bucket", state.allow)
			before := requests.Load()
			for _, prefix := range prefixes {
				checkRegistryPath(t, client, prefix, http.StatusForbidden)
				checkRegistryPath(t, client, prefix+"/fixture", http.StatusForbidden)
			}
			checkRegistryPath(t, client, "/restricted", state.restricted)
			if requests.Load() != before {
				t.Fatal("a denied or invalid route forwarded an upstream request")
			}
		})
	}
}

func TestOwningRewriteCannotReachRegistryDeny(t *testing.T) {
	deny := &config.Deny{Exact: []string{"/reserved"}, Prefixes: []string{"/internal"}}
	t.Run("full path", func(t *testing.T) {
		checkDeniedRewrite(t, deny, "/public", &snapshot.Rewrite{Path: "/reserved"}, authResult{})
	})
	t.Run("prefix suffix", func(t *testing.T) {
		rewrite := &snapshot.Rewrite{Path: "/internal", Prefix: true}
		checkDeniedRewrite(t, deny, "/public/item", rewrite, authResult{})
	})
	t.Run("normalized destination", func(t *testing.T) {
		rewrite := &snapshot.Rewrite{Path: "/section/../reserved"}
		checkDeniedRewrite(t, deny, "/public", rewrite, authResult{})
	})
}

func TestRewriteCannotReachRegistryDeny(t *testing.T) {
	deny := &config.Deny{Exact: []string{"/reserved", "/"}}
	t.Run("registry delegation", func(t *testing.T) {
		auth := authResult{delegation: &config.Delegation{Rewrite: "/reserved"}}
		checkDeniedRewrite(t, deny, "/public", &snapshot.Rewrite{Path: "/allowed"}, auth)
	})
	t.Run("metrics default", func(t *testing.T) {
		checkDeniedRewrite(t, deny, "/metrics", nil, authResult{})
	})
}

func checkDeniedRewrite(
	t *testing.T,
	deny *config.Deny,
	path string,
	rewrite *snapshot.Rewrite,
	auth authResult,
) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	out := httptest.NewRecorder()
	w := &responseWriter{ResponseWriter: out}
	record := &requestRecord{}
	// No backend is configured. The policy must reject the destination before backend selection.
	route := &route{rule: snapshot.Route{Path: "/public", Rewrite: rewrite}}
	New(Options{}).proxyRequest(&compiled{}, deny, route, w, req, record, path, auth)
	if w.status != http.StatusForbidden || record.deny != "registry_path" {
		t.Fatalf("got status %d and deny reason %q", w.status, record.deny)
	}
	if req.URL.Path != path {
		t.Fatal("rewrite changed the inbound request")
	}
}

func checkRegistryPath(t *testing.T, client *http.Client, path string, want int) {
	t.Helper()
	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"https://"+fixtureHost+path,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := doRequest(t, client, req); got != want {
		t.Errorf("GET %s returned %d, want %d", path, got, want)
	}
}

func TestRegistryDenyIgnoresCase(t *testing.T) {
	deny := &config.Deny{
		Exact:    []string{"/api/server/license"},
		Prefixes: []string{"/api/admin", "/Jobs/"},
	}
	for path, want := range map[string]bool{
		"/api/admin/users":      true,
		"/api/Admin/users":      true,
		"/API/ADMIN":            true,
		"/api/Server/License":   true,
		"/jobs/1":               true,
		"/api/job\u017f":        false,
		"/job\u017f":            true,
		"/api/administrators":   false,
		"/api/server/licenses":  false,
		"/api/server/license/x": false,
		"/":                     false,
	} {
		if got := denied(deny, path); got != want {
			t.Errorf("denied(%q) = %t, want %t", path, got, want)
		}
	}
	if denied(nil, "/api/admin") {
		t.Error("nil deny rejected a path")
	}
}
