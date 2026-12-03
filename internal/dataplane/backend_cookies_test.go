package dataplane

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strings"
	"testing"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

const (
	applicationCookie = "app=kept; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/"
	themeCookie       = "theme=__Secure-gatehouse-dark; Path=/"
)

func TestReservedStickyCookieIsNotInstalled(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		LANBackends: []config.LANBackend{{CIDR: "127.0.0.1/32", Ports: []uint16{9}}},
	}
	input := &snapshot.Backend{
		Service: "ns/app", Port: 80, Endpoints: []string{"127.0.0.1:9"}, StickyCookie: "app-sticky",
	}
	keys := snapshot.AffinityKeys{Current: make([]byte, 32)}
	ordinary := newBackend(cfg, input, snapshot.Deadlines{}, false, keys)
	if ordinary == nil || ordinary.cookie != "app-sticky" {
		t.Fatal("ordinary sticky cookie backend was rejected")
	}
	for _, name := range []string{
		"__Host-gatehouse-session-admin", "__hOsT-gatehouse-flow-user",
		"__Secure-gatehouse-session-user", "__sEcUrE-GATEHOUSE-fixture", "__Secure-gatehouse-",
	} {
		input.StickyCookie = name
		if reserved := newBackend(cfg, input, snapshot.Deadlines{}, false, keys); reserved != nil {
			t.Errorf("reserved sticky cookie %q was installed on a backend", name)
		}
	}
}

func TestBackendSetCookieCannotPlantGatehousePrefix(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(cookieBackend))
	t.Cleanup(back.Close)
	listener, port := newListener(t)
	cert, roots := makeCertificate(t)
	be := &snapshot.Backend{
		Service: "ns/app", Port: 80, Endpoints: []string{strings.TrimPrefix(back.URL, "http://")},
	}
	plane := New(Options{})
	if err := plane.Update(testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{
		Certificate: cert,
		Routes:      []snapshot.Route{{Name: "app", Path: "/", Backend: be}},
	})); err != nil {
		t.Fatal(err)
	}
	startListener(t, listener, plane, port, "")

	for _, tc := range []struct {
		name   string
		status int
		proto  int
	}{
		{name: "success", status: http.StatusOK, proto: 1},
		{name: "error", status: http.StatusInternalServerError, proto: 1},
		{name: "http2", status: http.StatusOK, proto: 2},
		{name: "upgrade", status: http.StatusSwitchingProtocols, proto: 1},
		{name: "early-hints", status: http.StatusOK, proto: 1},
		{name: "trailers", status: http.StatusOK, proto: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := authorizationClient(t, listener, roots, tls.Certificate{}, tc.proto == 2)
			got := backendResponseCookies(t, client, tc.name, tc.status, tc.proto)
			if !slices.Equal(got, []string{applicationCookie, themeCookie}) {
				t.Fatalf("Set-Cookie = %q, want the original application cookies", got)
			}
		})
	}
}

func backendResponseCookies(
	t *testing.T,
	client *http.Client,
	path string,
	status, proto int,
) []string {
	t.Helper()
	var early http.Header
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(status int, header textproto.MIMEHeader) error {
			if status == http.StatusEarlyHints {
				early = http.Header(header).Clone()
			}
			return nil
		},
	})
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://"+fixtureHost+"/"+path,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if status == http.StatusSwitchingProtocols {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status || resp.ProtoMajor != proto {
		t.Fatalf("response = %s %d, want HTTP/%d %d", resp.Proto, resp.StatusCode, proto, status)
	}
	if status != http.StatusSwitchingProtocols {
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
	}
	switch path {
	case "early-hints":
		return early.Values("Set-Cookie")
	case "trailers":
		return resp.Trailer.Values("Set-Cookie")
	default:
		return resp.Header.Values("Set-Cookie")
	}
}

func cookieBackend(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if r.URL.Path == "/trailers" {
		h.Set("Trailer", "Set-Cookie")
		w.WriteHeader(http.StatusOK)
	}
	h.Add(
		"Set-Cookie",
		"__Secure-gatehouse-session-user=fixture; Domain=edge.test; Path=/; Secure; HttpOnly",
	)
	h.Add("Set-Cookie", "__Host-gatehouse-session-admin=fixture; Path=/; Secure; HttpOnly")
	h.Add("Set-Cookie", applicationCookie)
	h.Add("Set-Cookie", "__sEcUrE-GATEHOUSE-flow-admin \t=fixture; Path=/; Secure")
	h.Add("Set-Cookie", themeCookie)
	switch r.URL.Path {
	case "/error":
		w.WriteHeader(http.StatusInternalServerError)
	case "/early-hints":
		w.WriteHeader(http.StatusEarlyHints)
		h.Del("Set-Cookie")
	case "/upgrade":
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		_ = h.Write(rw)
		_, _ = rw.WriteString("\r\n")
		_ = rw.Flush()
	}
}
