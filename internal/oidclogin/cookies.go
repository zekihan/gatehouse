package oidclogin

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	cookiePrefix     = "__Secure-gatehouse-"
	hostCookiePrefix = "__Host-gatehouse-"
	maxCookieValue   = 3600
	flowLifetime     = 10 * time.Minute
)

type cookieKeys struct {
	current  cipher.AEAD
	previous cipher.AEAD
}

func decodeKey(value string) cipher.AEAD {
	key, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil
	}
	return aead
}

func (c *Class) cookieName(purpose string) string {
	return cookiePrefix + purpose + "-" + c.name
}

func (c *Class) cookie(purpose, value string, lifetime time.Duration) *http.Cookie {
	cookie := &http.Cookie{
		Name: c.cookieName(purpose), Value: value, Domain: c.domain, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(lifetime.Round(time.Second) / time.Second),
	}
	if lifetime <= 0 {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0).UTC()
	}
	return cookie
}

func (c *Class) cookieContext(purpose string) []byte {
	return []byte(c.cookieName(purpose) + "\x00" + c.domain + "\x00" + c.provider.issuer +
		"\x00" + c.oauth.ClientID + "\x00" + c.oauth.RedirectURL)
}

func (c *Class) sealCookie(
	w http.ResponseWriter,
	purpose string,
	value any,
	lifetime time.Duration,
) bool {
	plain, err := json.Marshal(value)
	encoding := base64.RawURLEncoding
	if err != nil || encoding.EncodedLen(len(plain)+c.keys.current.Overhead()) > maxCookieValue {
		return false
	}
	//nolint:gosec // G407: NewGCMWithRandomNonce generates and prepends the nonce.
	sealed := c.keys.current.Seal(nil, nil, plain, c.cookieContext(purpose))
	http.SetCookie(w, c.cookie(purpose, encoding.EncodeToString(sealed), lifetime))
	return true
}

func (c *Class) openCookie(r *http.Request, purpose string, value any) bool {
	cookies := r.CookiesNamed(c.cookieName(purpose))
	if len(cookies) != 1 || len(cookies[0].Value) > maxCookieValue {
		return false
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(cookies[0].Value)
	if err != nil {
		return false
	}
	context := c.cookieContext(purpose)
	plain, err := c.keys.current.Open(nil, nil, sealed, context)
	if err != nil && c.keys.previous != nil {
		plain, err = c.keys.previous.Open(nil, nil, sealed, context)
	}
	return err == nil && json.Unmarshal(plain, value) == nil
}

// StripCookies removes Gatehouse credentials from all backend-bound requests.
func StripCookies(header http.Header) {
	cookies := header.Values("Cookie")
	if len(cookies) == 0 {
		return
	}
	kept := cookies[:0]
	for _, line := range cookies {
		if !strings.Contains(line, cookiePrefix) && !strings.Contains(line, hostCookiePrefix) {
			kept = append(kept, line)
			continue
		}
		if remaining := stripCookieLine(line); remaining != "" {
			kept = append(kept, remaining)
		}
	}
	if len(kept) == 0 {
		header.Del("Cookie")
	} else {
		header["Cookie"] = kept
	}
}

func stripCookieLine(line string) string {
	var kept strings.Builder
	start := 0
	separator := byte(';')
	for end := 0; end <= len(line); end++ {
		if end < len(line) && line[end] != ';' && line[end] != ',' {
			continue
		}
		part := line[start:end]
		name, _, _ := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if strings.HasPrefix(name, cookiePrefix) || strings.HasPrefix(name, hostCookiePrefix) {
			separator = ';'
		} else {
			if kept.Len() > 0 {
				kept.WriteByte(separator)
			}
			kept.WriteString(part)
			if end < len(line) {
				separator = line[end]
			}
		}
		start = end + 1
	}
	return strings.TrimSpace(kept.String())
}

// ReservedCookieName reports whether a cookie name uses Gatehouse's reserved prefix.
func ReservedCookieName(name string) bool {
	for _, prefix := range []string{cookiePrefix, hostCookiePrefix} {
		if len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

// ReservedSetCookie reports whether a Set-Cookie value sets a Gatehouse cookie.
func ReservedSetCookie(line string) bool {
	pair, _, _ := strings.Cut(line, ";")
	name, _, ok := strings.Cut(pair, "=")
	return ok && ReservedCookieName(strings.TrimSpace(name))
}

// StripSetCookies prevents backend responses from setting Gatehouse cookies.
func StripSetCookies(header http.Header) {
	cookies := header.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	kept := slices.DeleteFunc(cookies, ReservedSetCookie)
	if len(kept) == 0 {
		header.Del("Set-Cookie")
	} else {
		header["Set-Cookie"] = kept
	}
}
