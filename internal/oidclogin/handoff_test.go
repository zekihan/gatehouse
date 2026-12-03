package oidclogin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
)

const testAppHost = "application.example.test"

func migrationClass(t *testing.T, name string) *Class {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	cfg := config.AuthClass{
		Issuer: "https://issuer.example.test", ClientID: "client-" + name,
		Callback: "https://callback.example.test/oauth2/callback", CookieDomain: ".example.test",
		RedirectHosts: []string{testAppHost}, SoftExpiry: "1h", HardExpiry: "8h",
	}
	if name == "admin" {
		cfg.LegacyCookieDomain, cfg.CookieDomain = cfg.CookieDomain, ""
	}
	return NewClass(
		name,
		cfg,
		map[string]string{
			"cookie-" + name + "-current":     base64.StdEncoding.EncodeToString(key),
			"oidc-" + name + "-client-secret": "disposable",
		},
		nil,
		nil,
	)
}

// legacyCookie reproduces the v0.2 wire format with this test class's current key.
func legacyCookie(t *testing.T, c *Class, purpose string, value any) *http.Cookie {
	t.Helper()
	name := cookiePrefix + purpose + "-" + c.name
	aad := strings.Join(
		[]string{name, c.legacyDomain, c.provider.issuer, c.oauth.ClientID, c.oauth.RedirectURL},
		"\x00",
	)
	plain, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G407: the fixture AEAD generates a random nonce.
	ciphertext := c.keys.current.Seal(nil, nil, plain, []byte(aad))
	return authCookie(
		name,
		c.legacyDomain,
		base64.RawURLEncoding.EncodeToString(ciphertext),
		time.Hour,
	)
}

func TestLegacyCookiesRequireNewSignIn(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"admin", "user"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			class := migrationClass(t, name)
			req := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				"https://"+testAppHost+"/",
				nil,
			)
			now := time.Now()
			old := legacyCookie(
				t,
				class,
				sessionCookie,
				session{User: "fixture", Groups: []string{"members"}, IssuedAt: now},
			)
			req.AddCookie(old)
			req.AddCookie(
				legacyCookie(
					t,
					class,
					flowCookie,
					flow{
						State:   "old",
						Return:  "https://" + testAppHost + "/",
						Expires: now.Add(flowLifetime),
					},
				),
			)
			rec := httptest.NewRecorder()
			if _, ok := class.Authorize(
				rec,
				req,
				testAppHost,
				"/",
				time.Now(),
			); ok ||
				rec.Code != http.StatusUnauthorized {
				t.Fatal("old cookie authenticated a request")
			}
			resp := rec.Result()
			defer resp.Body.Close()
			// Renaming an otherwise valid domain session cannot promote it to a host session.
			renamed := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				req.URL.String(),
				nil,
			)
			renamed.AddCookie(class.cookie(sessionCookie, old.Value, time.Hour))
			rejection := httptest.NewRecorder()
			if _, ok := class.Authorize(
				rejection,
				renamed,
				testAppHost,
				"/",
				now,
			); ok ||
				rejection.Code != http.StatusUnauthorized {
				t.Fatal("renamed legacy session authenticated")
			}
			cookies := resp.Cookies()
			if len(cookies) != 2 {
				t.Fatalf("got %d legacy deletions", len(cookies))
			}
			for _, cookie := range cookies {
				if cookie.Domain != "example.test" || cookie.Path != "/" || cookie.MaxAge != -1 ||
					cookie.Value != "" ||
					!cookie.Secure ||
					!cookie.HttpOnly {
					t.Fatal("invalid legacy deletion")
				}
			}
		})
	}
}

func TestHandoffExpiresBeforeBrowserFlow(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c := migrationClass(t, "user")
	state, ok := c.seal("route", "", loginRoute{Host: testAppHost, Expires: now.Add(flowLifetime)})
	if !ok {
		t.Fatal("seal state")
	}
	callback := httptest.NewRequestWithContext(t.Context(),
		http.MethodGet,
		c.callback.String()+"?code=disposable&state="+state,
		nil,
	)
	rec := httptest.NewRecorder()
	c.Callback(rec, callback, c.callback.Host, c.callback.Path, now)
	if rec.Code != http.StatusFound {
		t.Fatal("callback failed")
	}
	target, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, state string
		at          time.Time
	}{
		{"expired", state, now.Add(time.Minute)},
		{"different browser flow", "other", now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start := httptest.NewRecorder()
			if !c.sealCookie(
				start,
				flowCookie,
				testAppHost,
				flow{
					State:   tc.state,
					Return:  "https://" + testAppHost + "/",
					Expires: now.Add(flowLifetime),
				},
				flowLifetime,
			) {
				t.Fatal("seal flow")
			}
			resp := start.Result()
			defer resp.Body.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target.String(), nil)
			req.AddCookie(resp.Cookies()[0])
			result := httptest.NewRecorder()
			c.Authorize(result, req, testAppHost, SignInPath, tc.at)
			if result.Code != http.StatusBadRequest ||
				len(result.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("invalid handoff accepted or cookie changed")
			}
		})
	}
}
