package oidclogin

import (
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestNotYetValidClockSkew(t *testing.T) {
	t.Parallel()
	key := newRSA(t)
	jwks := jwksOf(t, rsaJWK(key, "rsa-1"))
	for _, tc := range []struct {
		name  string
		claim string
		skew  time.Duration
		valid bool
	}{
		{name: "absent nbf", valid: true},
		{name: "nbf just inside limit", claim: "nbf", skew: 60*time.Second - time.Millisecond, valid: true},
		{name: "nbf at limit", claim: "nbf", skew: 60 * time.Second, valid: true},
		{name: "nbf just outside limit", claim: "nbf", skew: 60*time.Second + time.Millisecond},
		{name: "nbf 61 seconds", claim: "nbf", skew: 61 * time.Second},
		{name: "nbf 90 seconds", claim: "nbf", skew: 90 * time.Second},
		{name: "nbf 4 minutes", claim: "nbf", skew: 4 * time.Minute},
		{name: "nbf 4 minutes 59 seconds", claim: "nbf", skew: 5*time.Minute - time.Second},
		{name: "nbf 5 minutes", claim: "nbf", skew: 5 * time.Minute},
		{name: "nbf beyond verifier leeway", claim: "nbf", skew: 5*time.Minute + 2*time.Second},
		{name: "iat at limit", claim: "iat", skew: 60 * time.Second, valid: true},
		{name: "iat just outside limit", claim: "iat", skew: 60*time.Second + time.Millisecond},
		{name: "expired", claim: "exp", skew: -30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				issuer := &fakeIssuer{}
				issuer.setJWKS(http.StatusOK, jwks, nil)
				class := issuer.class()
				now := time.Now()
				claims := fixtureClaims(now)
				claims["exp"] = now.Add(10 * time.Minute).Unix()
				if tc.claim != "" {
					claims[tc.claim] = float64(now.Unix()) + tc.skew.Seconds()
				}
				issuer.setToken(signClaims(t, jose.RS256, key, "rsa-1", claims))
				got, err := exchangeFixture(t, class)
				if tc.valid && (err != nil || got.User != "fixture") {
					t.Fatalf("valid token did not yield the expected identity: %v", err)
				}
				if !tc.valid && !errors.Is(err, errToken) {
					t.Fatalf("invalid token returned %v", err)
				}
			})
		})
	}
}
