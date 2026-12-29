package oidclogin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	jwksTTL      = time.Minute
	jwksRetry    = 5 * time.Second
	jwksMaxBytes = 1 << 20
)

// Match the public-key algorithms accepted by go-oidc discovery.
var signingAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512, jose.EdDSA,
	jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
}

func supportsSigningAlgorithm(alg string) bool {
	return slices.Contains(signingAlgorithms, jose.SignatureAlgorithm(alg))
}

type jwksCache struct {
	url    string
	client *http.Client

	mu        sync.Mutex
	refreshAt time.Time
	retryAt   time.Time
	keys      []jose.JSONWebKey
}

func (c *jwksCache) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	// The IDTokenVerifier has already checked the issuer's signing algorithm policy.
	jws, err := jose.ParseSignedCompact(token, signingAlgorithms)
	if err != nil {
		return nil, errToken
	}
	kid := jws.Signatures[0].Header.KeyID
	for _, key := range c.keysFor(ctx, kid) {
		if kid == "" || key.KeyID == kid {
			if payload, err := jws.Verify(&key); err == nil {
				return payload, nil
			}
		}
	}
	return nil, errToken
}

func (c *jwksCache) keysFor(ctx context.Context, kid string) []jose.JSONWebKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Before(c.retryAt) || (now.Before(c.refreshAt) && (kid == "" ||
		slices.ContainsFunc(c.keys, func(key jose.JSONWebKey) bool { return key.KeyID == kid }))) {
		return c.keys
	}

	// A disconnected browser must not interrupt a refresh shared by other logins.
	// The HTTP client bounds the duration of the fetch.
	keys, err := c.fetch(context.WithoutCancel(ctx))
	now = time.Now()
	c.retryAt = now.Add(jwksRetry)
	c.refreshAt = c.retryAt
	switch {
	case err == nil:
		c.keys = keys
		c.refreshAt = now.Add(jwksTTL)
	case errors.Is(err, errProvider):
		// Keep the last good keys through a temporary issuer outage.
	default:
		c.keys = nil
	}
	return c.keys
}

func (c *jwksCache) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, errToken
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, errProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusInternalServerError {
		return nil, errProvider
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errToken
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBytes+1))
	if err != nil {
		return nil, errProvider
	}
	if len(body) > jwksMaxBytes {
		return nil, errToken
	}
	return parseJWKS(body)
}

func parseJWKS(body []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil || set.Keys == nil {
		return nil, errToken
	}
	keys := make([]jose.JSONWebKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		var metadata struct {
			Algorithm string `json:"alg"`
		}
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return nil, errToken
		}
		if metadata.Algorithm != "" && !supportsSigningAlgorithm(metadata.Algorithm) {
			continue
		}
		var key jose.JSONWebKey
		if err := json.Unmarshal(raw, &key); errors.Is(err, jose.ErrUnsupportedKeyType) {
			continue
		} else if err != nil {
			return nil, errToken
		}
		keys = append(keys, key)
	}
	return keys, nil
}
