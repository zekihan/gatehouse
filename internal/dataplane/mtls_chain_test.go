package dataplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

const (
	insideSkew  = 59 * time.Second
	outsideSkew = 61 * time.Second
)

type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

type skewCase struct {
	name                  string
	leafNotBefore         time.Duration
	leafNotAfter          time.Duration
	intermediateNotBefore time.Duration
	intermediateNotAfter  time.Duration
}

func (c *issued) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

func (c *issued) fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

func testSerial(t *testing.T) *big.Int {
	t.Helper()
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatal(err)
	}
	return serial
}

func mintCert(t *testing.T, parent *issued, template *x509.Certificate) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := template
	var signer any = key
	if parent != nil {
		issuer = parent.cert
		signer = parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{cert: cert, key: key, der: der}
}

func caTemplate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	return &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

func leafTemplate(t *testing.T, identity string) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{
		SerialNumber: testSerial(t),
		Subject:      pkix.Name{CommonName: "client"},
		URIs:         []*url.URL{uri},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

func insideSkewCases() []skewCase {
	return []skewCase{
		{name: "leaf 59s before NotBefore", leafNotBefore: insideSkew},
		{name: "leaf 59s after NotAfter", leafNotAfter: -insideSkew},
		{name: "intermediate 59s before NotBefore", intermediateNotBefore: insideSkew},
		{name: "intermediate 59s after NotAfter", intermediateNotAfter: -insideSkew},
		{
			name:          "leaf and intermediate validity periods do not overlap",
			leafNotBefore: insideSkew, intermediateNotAfter: -insideSkew,
		},
	}
}

func issueSkewed(t *testing.T, root *issued, tc skewCase) (*issued, *issued) {
	t.Helper()
	now := time.Now()
	intermediateTemplate := caTemplate(t, "intermediate")
	if tc.intermediateNotBefore != 0 {
		intermediateTemplate.NotBefore = now.Add(tc.intermediateNotBefore)
	}
	if tc.intermediateNotAfter != 0 {
		intermediateTemplate.NotBefore = now.Add(-time.Hour)
		intermediateTemplate.NotAfter = now.Add(tc.intermediateNotAfter)
	}
	intermediate := mintCert(t, root, intermediateTemplate)
	leafTpl := leafTemplate(t, testIdentity)
	if tc.leafNotAfter != 0 {
		leafTpl.NotBefore = now.Add(-time.Hour)
		leafTpl.NotAfter = now.Add(tc.leafNotAfter)
	}
	if tc.leafNotBefore != 0 {
		leafTpl.NotBefore = now.Add(tc.leafNotBefore)
	}
	return mintCert(t, intermediate, leafTpl), intermediate
}

const chainPort = 18080

func compiledChainHost(t *testing.T, root *issued) *edgeHost {
	t.Helper()
	server, _ := makeCertificate(t)
	plane := New(Options{})
	if err := plane.Update(chainSnapshot(server, root.pem(), root)); err != nil {
		t.Fatal(err)
	}
	return chainHost(t, plane)
}

func chainHost(t *testing.T, plane *Plane) *edgeHost {
	t.Helper()
	host := plane.state.Load().ports[chainPort].hosts[fixtureHost]
	if host == nil || len(host.routes) == 0 || host.routes[0].mtls == nil || host.tls == nil {
		t.Fatal("mTLS trust was not compiled")
	}
	return host
}

func chainSnapshot(server *snapshot.KeyPair, bundle []byte, root *issued) *snapshot.Snapshot {
	const port = chainPort
	snap := testSnapshot(port, config.Port{Identity: "direct"}, snapshot.Host{
		Certificate: server, ClientCA: bundle,
		Routes: []snapshot.Route{{
			Name: "protected", Path: "/", Namespace: "ns",
			Backend: &snapshot.Backend{Port: 80, Endpoints: []string{"127.0.0.1:9"}},
			MTLS: &snapshot.MTLSPolicy{
				Identities: []string{testIdentity}, TrustedAnchors: []string{root.fingerprint()},
			},
		}},
	})
	snap.Config.ClientCertProfiles = map[string]config.ClientCertProfile{
		"clients": {MinVersion: "1.2"},
	}
	snap.Config.Hosts[fixtureHost] = config.Host{
		Namespace: "ns", Ports: []uint16{port}, Protection: "mtls:clients",
		Identities: []string{testIdentity},
	}
	return snap
}

func chainRequest(t *testing.T, conn *sourceConn, peers []*x509.Certificate) *http.Request {
	t.Helper()
	req := &http.Request{
		Method: http.MethodGet, Host: fixtureHost, Header: make(http.Header),
		URL: &url.URL{Path: "/"},
		TLS: &tls.ConnectionState{
			Version: tls.VersionTLS12, ServerName: fixtureHost,
			PeerCertificates: peers[:len(peers)-1], VerifiedChains: [][]*x509.Certificate{peers},
		},
	}
	return req.WithContext(context.WithValue(t.Context(), connKey{}, conn))
}

func authorizeChain(
	t *testing.T, host *edgeHost, conn *sourceConn, peers []*x509.Certificate,
) (streamIdentity, http.Header, bool) {
	t.Helper()
	req := chainRequest(t, conn, peers)
	identity, _, allowed := authorizeMTLS(httptest.NewRecorder(), req, host.routes[0].mtls, host)
	return identity, req.Header, allowed
}

func TestMTLSChainReverifyInsideSkew(t *testing.T) {
	for _, tc := range insideSkewCases() {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root := mintCert(t, nil, caTemplate(t, "root"))
				host := compiledChainHost(t, root)
				leaf, intermediate := issueSkewed(t, root, tc)
				peer := []*x509.Certificate{leaf.cert, intermediate.cert, root.cert}
				identity, headers, allowed := authorizeChain(t, host, &sourceConn{}, peer)
				if !allowed || identity.anchor != sha256.Sum256(root.cert.Raw) {
					t.Fatal("reverify rejected a certificate inside the ±60s window")
				}
				expiry := leaf.cert.NotAfter.UTC().Format(time.RFC3339)
				if got := headers.Get(expiryHeader); got != expiry {
					t.Fatalf("forwarded expiry = %q, want %q", got, expiry)
				}
				intermediates := x509.NewCertPool()
				intermediates.AddCert(intermediate.cert)
				if _, err := leaf.cert.Verify(x509.VerifyOptions{
					Roots: host.tls.ClientCAs, Intermediates: intermediates,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}); err == nil {
					t.Fatal("the handshake trust pool must still reject a time-invalid chain")
				}
			})
		})
	}
}

func TestMTLSChainReverifyRejectsRemovedCA(t *testing.T) {
	original := mintCert(t, nil, caTemplate(t, "old-root"))
	replacement := mintCert(t, nil, caTemplate(t, "new-root"))
	host := compiledChainHost(t, replacement)
	leaf, intermediate := issueSkewed(t, original, skewCase{leafNotAfter: -insideSkew})
	peer := []*x509.Certificate{leaf.cert, intermediate.cert, original.cert}
	if _, _, allowed := authorizeChain(t, host, &sourceConn{}, peer); allowed {
		t.Fatal("reverify accepted a chain rooted in the removed CA")
	}
}

func TestMTLSChainReverifyChecksTimeOnCachedPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := mintCert(t, nil, caTemplate(t, "root"))
		host := compiledChainHost(t, root)
		leaf, intermediate := issueSkewed(t, root, skewCase{
			leafNotBefore: outsideSkew,
			leafNotAfter:  outsideSkew + time.Minute,
		})
		peer := []*x509.Certificate{leaf.cert, intermediate.cert, root.cert}
		conn := &sourceConn{}
		if _, _, allowed := authorizeChain(t, host, conn, peer); allowed {
			t.Fatal("reverify accepted a chain before the grace window")
		}
		<-time.After(time.Second)
		if _, _, allowed := authorizeChain(t, host, conn, peer); !allowed {
			t.Fatal("cached path rejected at the beginning of the grace window")
		}
		<-time.After(3 * time.Minute)
		if _, _, allowed := authorizeChain(t, host, conn, peer); !allowed {
			t.Fatal("cached path rejected at the end of the grace window")
		}
		<-time.After(time.Nanosecond)
		if _, _, allowed := authorizeChain(t, host, conn, peer); allowed {
			t.Fatal("cached path accepted after the end of the grace window")
		}
	})
}

// A client-certificate stream ends 60 seconds after the earliest NotAfter in
// its accepted chain, also after a trust change has reverified it.
func TestMTLSStreamEndsAtChainExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := mintCert(t, nil, caTemplate(t, "root"))
		other := mintCert(t, nil, caTemplate(t, "other-root"))
		intermediateTemplate := caTemplate(t, "intermediate")
		intermediateTemplate.NotAfter = time.Now().Add(10 * time.Minute)
		intermediate := mintCert(t, root, intermediateTemplate)
		leaf := mintCert(t, intermediate, leafTemplate(t, testIdentity))
		peer := []*x509.Certificate{leaf.cert, intermediate.cert, root.cert}

		server, _ := makeCertificate(t)
		plane := New(Options{})
		if err := plane.Update(chainSnapshot(server, root.pem(), root)); err != nil {
			t.Fatal(err)
		}
		host := chainHost(t, plane)
		req := chainRequest(t, &sourceConn{}, peer)
		identity, expires, allowed := authorizeMTLS(
			httptest.NewRecorder(), req, host.routes[0].mtls, host,
		)
		if want := intermediate.cert.NotAfter.Add(time.Minute); !allowed || !expires.Equal(want) {
			t.Fatalf("stream expiry = %v, %t; want %v", expires, allowed, want)
		}
		ctx, finish := host.trackRequest(req.Context(), req, host.routes[0], identity, expires)
		defer finish()

		// A trust-only change keeps the fence and reverifies the stream.
		bundle := append(root.pem(), other.pem()...)
		if err := plane.Update(chainSnapshot(server, bundle, root)); err != nil {
			t.Fatal(err)
		}
		if chainHost(t, plane).fence != host.fence {
			t.Fatal("a trust-only change retired the fence")
		}
		<-time.After(time.Until(expires) - time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("stream ended before its chain expired")
		}
		<-time.After(time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("stream outlived its accepted chain")
		}
	})
}

func TestMTLSStreamRejectsExpiredChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := mintCert(t, nil, caTemplate(t, "root"))
		host := compiledChainHost(t, root)
		leaf, intermediate := issueSkewed(t, root, skewCase{leafNotAfter: -insideSkew})
		peer := []*x509.Certificate{leaf.cert, intermediate.cert, root.cert}
		req := chainRequest(t, &sourceConn{}, peer)
		identity, expires, allowed := authorizeMTLS(
			httptest.NewRecorder(), req, host.routes[0].mtls, host,
		)
		if !allowed || time.Until(expires) != time.Minute-insideSkew {
			t.Fatalf("skewed chain expiry = %v, %t", expires, allowed)
		}
		for _, until := range []time.Time{time.Now(), {}} {
			ctx, finish := host.trackRequest(req.Context(), req, host.routes[0], identity, until)
			if ctx.Err() == nil {
				t.Fatalf("stream started with expiry %v", until)
			}
			finish()
		}
	})
}
