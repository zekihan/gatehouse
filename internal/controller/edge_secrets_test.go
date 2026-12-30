package controller

import (
	"encoding/base64"
	"maps"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func objectsWithSecret(id key, values map[string]string) Objects {
	data := make(map[string]any, len(values))
	for name, value := range values {
		data[name] = base64.StdEncoding.EncodeToString([]byte(value))
	}
	return Objects{items: map[key]*unstructured.Unstructured{
		id: {Object: map[string]any{"data": data}},
	}}
}

func edgeListener(keys ...string) config.Port {
	return config.Port{
		Identity: "cloudflare", TrustedCIDRs: []string{"192.0.2.0/24"},
		EdgeSecret: &config.EdgeSecret{Secret: "edge", Header: "X-Edge-Test", Keys: keys},
	}
}

func TestSharedEdgeSecretSnapshot(t *testing.T) {
	t.Parallel()
	operator := key{configMaps, "gatehouse", "operator"}
	id := key{secrets, operator.namespace, "edge"}
	cfg := &config.Config{Ports: map[uint16]config.Port{
		8446: edgeListener("current", "previous"), 8447: edgeListener("other"),
	}}
	selected := map[string]string{
		"current":  "disposable-current",
		"previous": "disposable-previous",
		"other":    "disposable-other",
	}
	values := maps.Clone(selected)
	values["unused"] = "disposable-unused"
	now := time.Now()
	read := func() *snapshot.Snapshot {
		t.Helper()
		out, err := compile(objectsWithSecret(id, values), cfg, operator, "edge", now)
		if err != nil {
			t.Fatal(err)
		}
		return out.snapshot
	}
	first := read()
	for range 32 {
		next := read()
		if !maps.Equal(next.DataPlane.EdgeSecrets[id.name], selected) ||
			next.Digest != first.Digest {
			t.Fatal("listeners sharing a Secret must have a stable union of selected keys")
		}
	}
	values["other"] = "disposable-rotated"
	rotated := read()
	if rotated.Digest == first.Digest ||
		rotated.DataPlane.EdgeSecrets[id.name]["other"] != values["other"] ||
		!maps.Equal(first.DataPlane.EdgeSecrets[id.name], selected) {
		t.Fatal("rotation must change the digest without mutating the old snapshot")
	}
}

func TestEdgeSecretReadiness(t *testing.T) {
	t.Parallel()
	operator := key{configMaps, "gatehouse", "operator"}
	id := key{secrets, operator.namespace, "edge"}
	cfg := &config.Config{Ports: map[uint16]config.Port{
		8446: edgeListener("current", "previous"), 8447: edgeListener("other"),
	}}
	required, _ := requiredWatches(operator, cfg)
	needs := map[key]requirement{id: required[id]}
	const valid = "disposable-current"
	for _, tc := range []struct {
		name, current, previous, other string
		ready                          bool
	}{
		{"previous optional", valid, "", valid, true},
		{"trim mounted newline", valid + "\n", "", valid, true},
		{"missing", "", valid, valid, false},
		{"short", "disposable-edge", valid, valid, false},
		{"short after trimming", " disposable-edge ", "", valid, false},
		{"embedded newline", valid + "\nnext", "", valid, false},
		{"other listener invalid", valid, valid, "short", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := map[string]string{"current": tc.current, "other": tc.other}
			if tc.previous != "" {
				data["previous"] = tc.previous
			}
			if got := bootstrapReady(
				objectsWithSecret(id, data),
				needs,
				time.Now(),
			); got != tc.ready {
				t.Fatalf("readiness = %t, want %t", got, tc.ready)
			}
		})
	}
}
