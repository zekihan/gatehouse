package oidclogin

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

const (
	fixtureIssuer = "https://issuer.example.test"
	fixtureClient = "disposable-client"
	fixtureNonce  = "original-nonce"
)

// fakeIssuer answers discovery, token, and JWKS requests on the loopback
// transport. It never dials a network.
type fakeIssuer struct {
	mu       sync.Mutex
	jwks     string
	token    string
	jwksCode int
	jwksErr  error
	jwksHits int
}

func (f *fakeIssuer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		return jsonResponse(http.StatusOK, `{
			"issuer":"`+fixtureIssuer+`",
			"authorization_endpoint":"`+fixtureIssuer+`/authorize",
			"token_endpoint":"`+fixtureIssuer+`/token",
			"jwks_uri":"`+fixtureIssuer+`/jwks",
			"id_token_signing_alg_values_supported":["RS256","ES256","ML-DSA-65","HS256","none"]
		}`), nil
	case "/token":
		body := `{"access_token":"disposable","token_type":"Bearer","id_token":"` + f.token + `"}`
		return jsonResponse(http.StatusOK, body), nil
	case "/jwks":
		f.jwksHits++
		if f.jwksErr != nil {
			return nil, f.jwksErr
		}
		code := f.jwksCode
		if code == 0 {
			code = http.StatusOK
		}
		return jsonResponse(code, f.jwks), nil
	default:
		return jsonResponse(http.StatusNotFound, `{"error":"unknown"}`), nil
	}
}

func (f *fakeIssuer) setToken(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token = token
}

func (f *fakeIssuer) setJWKS(status int, body string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwksCode = status
	f.jwks = body
	f.jwksErr = err
}

func (f *fakeIssuer) hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jwksHits
}

func (f *fakeIssuer) class() *Class {
	return &Class{
		provider: newProvider(fixtureIssuer, fixtureClient, f),
		oauth: oauth2.Config{
			ClientID:     fixtureClient,
			ClientSecret: "disposable-secret",
			RedirectURL:  fixtureIssuer + "/callback",
		},
	}
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func jwksOf(t *testing.T, keys ...jose.JSONWebKey) string {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func rsaJWK(key *rsa.PrivateKey, kid string) jose.JSONWebKey {
	return jose.JSONWebKey{
		Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
	}
}

func signClaims(
	t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any,
) string {
	t.Helper()
	var opts *jose.SignerOptions
	if kid != "" {
		opts = (&jose.SignerOptions{}).WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func fixtureClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":                fixtureIssuer,
		"aud":                fixtureClient,
		"nonce":              fixtureNonce,
		"sub":                "subject-id",
		"iat":                now.Unix(),
		"exp":                now.Add(time.Minute).Unix(),
		"preferred_username": "fixture",
		"email":              "fixture@example.test",
		"email_verified":     true,
		"groups":             []string{"readers"},
	}
}

func newRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func exchangeFixture(t *testing.T, class *Class) (session, error) {
	t.Helper()
	return class.exchange(t.Context(), "disposable-code", flow{
		Nonce: fixtureNonce, Verifier: "fixture-verifier",
	})
}

func TestRemovedJWKSKeyStillVerifies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		current := newRSA(t)
		replacement := newRSA(t)
		issuer := &fakeIssuer{}
		issuer.setJWKS(http.StatusOK, jwksOf(t, rsaJWK(current, "current")), nil)
		class := issuer.class()
		now := time.Now()
		issuer.setToken(signClaims(t, jose.RS256, current, "current", fixtureClaims(now)))
		if _, err := exchangeFixture(t, class); err != nil {
			t.Fatalf("priming login failed: %v", err)
		}
		issuer.setJWKS(http.StatusOK, jwksOf(t, rsaJWK(replacement, "replacement")), nil)
		<-time.After(jwksTTL)
		issuer.setToken(signClaims(t, jose.RS256, current, "current", fixtureClaims(time.Now())))
		session, err := exchangeFixture(t, class)
		if err == nil {
			t.Fatalf(
				"accepted a token after its signing key left the JWKS (user %q, jwks fetches %d)",
				session.User,
				issuer.hits(),
			)
		}
		if !errors.Is(err, errToken) {
			t.Fatalf("removed key returned %v", err)
		}
		issuer.setToken(
			signClaims(t, jose.RS256, replacement, "replacement", fixtureClaims(time.Now())),
		)
		if _, err := exchangeFixture(t, class); err != nil {
			t.Fatalf("replacement key was rejected: %v", err)
		}
		if hits := issuer.hits(); hits != 2 {
			t.Fatalf("JWKS fetched %d times, want 2", hits)
		}
	})
}

func TestJWKSRefreshOutage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		err    error
	}{
		{name: "HTTP 503", status: http.StatusServiceUnavailable},
		{name: "transport error", err: io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				key := newRSA(t)
				issuer := &fakeIssuer{}
				class := issuer.class()
				issuer.setJWKS(tc.status, "", tc.err)
				issuer.setToken(
					signClaims(t, jose.RS256, key, "current", fixtureClaims(time.Now())),
				)
				if _, err := exchangeFixture(t, class); !errors.Is(err, errToken) {
					t.Fatalf("cold JWKS outage returned %v", err)
				}
				<-time.After(jwksRetry)
				issuer.setJWKS(http.StatusOK, jwksOf(t, rsaJWK(key, "current")), nil)
				if _, err := exchangeFixture(t, class); err != nil {
					t.Fatalf("login after cold cache recovery failed: %v", err)
				}
				issuer.setJWKS(tc.status, "", tc.err)
				<-time.After(jwksTTL)
				issuer.setToken(
					signClaims(t, jose.RS256, key, "current", fixtureClaims(time.Now())),
				)
				if _, err := exchangeFixture(t, class); err != nil {
					t.Fatalf("warm JWKS outage rejected the cached key: %v", err)
				}
				<-time.After(jwksRetry)
				issuer.setJWKS(http.StatusOK, `{"keys":[]}`, nil)
				if _, err := exchangeFixture(t, class); !errors.Is(err, errToken) {
					t.Fatalf("empty JWKS after recovery returned %v", err)
				}
			})
		})
	}
}

func TestUnknownJWKSKeyRefreshIsRateLimited(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		key := newRSA(t)
		issuer := &fakeIssuer{}
		class := issuer.class()
		issuer.setJWKS(http.StatusOK, jwksOf(t, rsaJWK(key, "current")), nil)
		issuer.setToken(signClaims(t, jose.RS256, key, "current", fixtureClaims(time.Now())))
		if _, err := exchangeFixture(t, class); err != nil {
			t.Fatalf("priming login failed: %v", err)
		}
		<-time.After(jwksRetry)
		issuer.setToken(signClaims(t, jose.RS256, key, "unpublished", fixtureClaims(time.Now())))
		var requests sync.WaitGroup
		for range 16 {
			requests.Go(func() {
				if _, err := exchangeFixture(t, class); !errors.Is(err, errToken) {
					t.Errorf("unknown key returned %v", err)
				}
			})
		}
		requests.Wait()
		if hits := issuer.hits(); hits != 2 {
			t.Fatalf("concurrent unknown keys triggered %d JWKS fetches in total, want 2", hits)
		}
	})
}

func TestMLDSAKeyBesideRSA(t *testing.T) {
	t.Parallel()
	rsaKey := newRSA(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	issuer := &fakeIssuer{}
	issuer.setJWKS(http.StatusOK, jwksOf(t, rsaJWK(rsaKey, "rsa"), jose.JSONWebKey{
		Key: key.PublicKey(), KeyID: "mldsa", Algorithm: string(jose.MLDSA65), Use: "sig",
	}), nil)
	class := issuer.class()
	claims := fixtureClaims(time.Now())
	for _, test := range []struct {
		name string
		tok  string
		ok   bool
	}{
		{"rsa", signClaims(t, jose.RS256, rsaKey, "rsa", claims), true},
		{"mldsa", signClaims(t, jose.MLDSA65, key, "mldsa", claims), true},
		{"wrong mldsa key", signClaims(t, jose.MLDSA65, other, "mldsa", claims), false},
		{"rsa under mldsa kid", signClaims(t, jose.RS256, rsaKey, "mldsa", claims), false},
	} {
		issuer.setToken(test.tok)
		_, err := exchangeFixture(t, class)
		if (err == nil) != test.ok {
			t.Errorf("%s: err = %v, want accepted %v", test.name, err, test.ok)
		}
		if err != nil && !errors.Is(err, errToken) {
			t.Errorf("%s: err = %v, want errToken", test.name, err)
		}
	}
}
