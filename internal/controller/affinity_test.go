package controller

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/zekihan/gatehouse/internal/config"
)

func TestAffinityKeysFollowBootstrapSecret(t *testing.T) {
	t.Parallel()
	const namespace = "gatehouse"
	id := key{secrets, namespace, bootstrapSecret}
	operator := key{configMaps, namespace, "operator"}
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	encode := func(key []byte) string {
		return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(key)))
	}
	data := map[string]any{affinityCurrent: encode(oldKey), affinityPrevious: encode(oldKey)}
	objects := Objects{items: map[key]*unstructured.Unstructured{
		id: {Object: map[string]any{"data": data}},
	}}
	cfg, now := &config.Config{}, time.Now()
	read := func() result {
		out, err := compile(objects, cfg, operator, "edge", now)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := read()
	if first.snapshot.Digest != read().snapshot.Digest {
		t.Fatal("same Secret produced different snapshot digests")
	}
	data[affinityCurrent] = encode(newKey)
	next := read()
	if first.snapshot.Digest == next.snapshot.Digest ||
		!bytes.Equal(first.snapshot.DataPlane.AffinityKeys.Current, oldKey) ||
		!bytes.Equal(next.snapshot.DataPlane.AffinityKeys.Current, newKey) ||
		!bytes.Equal(next.snapshot.DataPlane.AffinityKeys.Previous, oldKey) {
		t.Fatal("key rotation did not publish a new, immutable snapshot")
	}
	data[affinityPrevious] = encode([]byte("short"))
	if got := read().snapshot.DataPlane.AffinityKeys; got.Current != nil || got.Previous != nil {
		t.Fatal("snapshot published an incomplete bootstrap key pair")
	}
}
