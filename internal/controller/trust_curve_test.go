package controller

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	corev1 "k8s.io/api/core/v1"
)

func servingSecret(t *testing.T, host string, key crypto.Signer) *unstructured.Unstructured {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	must(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	secret := &corev1.Secret{
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey: pem.EncodeToMemory(
				&pem.Block{Type: "CERTIFICATE", Bytes: der},
			),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(
				&pem.Block{Type: "PRIVATE KEY", Bytes: private},
			),
		},
	}
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(secret)
	must(t, err)
	return &unstructured.Unstructured{Object: object}
}

func TestKeyPairAcceptsLetsEncryptAndPrivatePKICurves(t *testing.T) {
	const host = "app.example.test"
	for name, curve := range map[string]elliptic.Curve{
		"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521(),
	} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		must(t, err)
		if keyPair(servingSecret(t, host, key), host, time.Now()) == nil {
			t.Errorf("%s certificate rejected", name)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	must(t, err)
	if keyPair(servingSecret(t, host, key), host, time.Now()) != nil {
		t.Error("P-224 certificate accepted")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	if keyPair(servingSecret(t, host, rsaKey), host, time.Now()) != nil {
		t.Error("RSA certificate accepted")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
