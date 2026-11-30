package dataplane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestStickyAffinityIDIsKeyed(t *testing.T) {
	t.Parallel()
	const address = "192.0.2.1:8080"
	cfg := &config.Config{
		LANBackends: []config.LANBackend{{CIDR: "192.0.2.0/24", Ports: []uint16{8080}}},
	}
	input := &snapshot.Backend{
		Service: "ns/app", Port: 8080, Endpoints: []string{address}, StickyCookie: "sticky",
	}
	keys := snapshot.AffinityKeys{Current: make([]byte, 32)}
	backend := newBackend(cfg, input, snapshot.Deadlines{}, false, keys)
	if backend == nil || len(backend.targets) != 1 {
		t.Fatal("sticky backend is unavailable")
	}
	publicHash := sha256.Sum256([]byte(address))
	if backend.targets[0].id == hex.EncodeToString(publicHash[:8]) {
		t.Fatal("sticky affinity ID is an unkeyed endpoint hash")
	}
}

func TestStickyAffinityAcrossReplicasAndRotation(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		LANBackends: []config.LANBackend{{CIDR: "192.0.2.0/24", Ports: []uint16{8080}}},
	}
	input := &snapshot.Backend{
		Service: "ns/app", Port: 8080, StickyCookie: "sticky",
		Endpoints: []string{"192.0.2.1:8080", "192.0.2.2:8080"},
	}
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	original := newBackend(
		cfg,
		input,
		snapshot.Deadlines{},
		false,
		snapshot.AffinityKeys{Current: oldKey},
	)
	if original == nil {
		t.Fatal("original backend is unavailable")
	}
	oldID := original.targets[1].id
	input.Endpoints[1] = "[::ffff:192.0.2.2]:8080"
	for _, tc := range []struct {
		name string
		keys snapshot.AffinityKeys
		id   string
		want int
	}{
		{name: "same key on another replica", keys: snapshot.AffinityKeys{Current: oldKey}, id: oldID, want: 1},
		{name: "previous key after rotation", keys: snapshot.AffinityKeys{Current: newKey, Previous: oldKey}, id: oldID, want: 1},
		{name: "retired key", keys: snapshot.AffinityKeys{Current: newKey}, id: oldID},
		{name: "empty cookie", keys: snapshot.AffinityKeys{Current: newKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			replica := newBackend(cfg, input, snapshot.Deadlines{}, false, tc.keys)
			if replica == nil {
				t.Fatal("replica backend is unavailable")
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{
				Name:     "sticky",
				Value:    tc.id,
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			got := replica.selectEndpoint(req)
			if got.addr != original.targets[tc.want].addr {
				t.Fatalf("selected %s, want %s", got.addr, original.targets[tc.want].addr)
			}
			if tc.want == 1 && bytes.Equal(tc.keys.Current, newKey) && got.id == oldID {
				t.Fatal("selected endpoint still carries the previous ID for the response")
			}
		})
	}
	if newBackend(cfg, input, snapshot.Deadlines{}, false, snapshot.AffinityKeys{}) != nil {
		t.Fatal("sticky backend accepted without a current key")
	}
}
