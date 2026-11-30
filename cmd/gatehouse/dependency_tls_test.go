package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zekihan/gatehouse/internal/config"
)

func TestForwardAuthRejectsPlaintext(t *testing.T) {
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "operator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"authelia.authelia.svc.cluster.local", "127.0.0.1", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			operator := strings.Replace(
				string(
					example,
				),
				"address: https://authelia-authz-tls.authelia.svc.cluster.local:8443",
				"address: http://"+host+":9091",
				1,
			)
			_, err := config.Parse([]byte(operator))
			if err == nil ||
				!strings.Contains(err.Error(), "/forwardAuthClasses/gatus-bearer/address") {
				t.Fatalf("expected a forward-auth address error, got %v", err)
			}
		})
	}
}

func TestCrowdSecRejectsPlaintext(t *testing.T) {
	for _, address := range []string{"http://crowdsec.example:8080", "http://127.0.0.1:8080"} {
		t.Run(address, func(t *testing.T) {
			p := policyFlags{lapi: address, lapiKey: "unused"}
			_, stop, err := p.start(t.Context(), io.Discard)
			if stop != nil {
				defer stop()
			}
			if err == nil || !strings.Contains(err.Error(), "HTTPS") {
				t.Fatalf("expected a CrowdSec HTTPS error, got %v", err)
			}
		})
	}
}

func TestPlaintextOptInRequiresLiteralLoopback(t *testing.T) {
	for _, tc := range []struct {
		address string
		allowed bool
	}{
		{"http://127.0.0.1:8080", true},
		{"http://[::1]:8080", true},
		{"http://localhost:8080", false},
		{"http://192.0.2.1:8080", false},
		{"http://crowdsec.example:8080", false},
	} {
		t.Run(tc.address, func(t *testing.T) {
			class := config.ForwardAuthClass{Address: tc.address, AllowInsecureLoopback: true}
			if err := class.ValidateEndpoint(); (err == nil) != tc.allowed {
				t.Errorf("forward-auth: allowed = %t, error = %v", tc.allowed, err)
			}
			p := policyFlags{lapi: tc.address, lapiKey: "unused", lapiAllowInsecureLoopback: true}
			_, stop, err := p.start(t.Context(), io.Discard)
			if stop != nil {
				defer stop()
			}
			if (err == nil) != tc.allowed {
				t.Errorf("CrowdSec: allowed = %t, error = %v", tc.allowed, err)
			}
		})
	}
}
