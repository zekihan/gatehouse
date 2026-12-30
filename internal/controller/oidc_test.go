package controller

import (
	"bytes"
	"encoding/base64"
	"maps"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/zekihan/gatehouse/internal/config"
)

func TestBootstrapRequiresConfiguredOIDCClasses(t *testing.T) {
	t.Parallel()
	operator := key{configMaps, "gatehouse", "operator"}
	id := key{secrets, operator.namespace, bootstrapSecret}
	encoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	values := map[string]string{
		"crowdsec-lapi-key": "test-bouncer",
		"gossip-current":    encoded, "gossip-previous": encoded,
		affinityCurrent: encoded, affinityPrevious: encoded,
	}
	cfg := &config.Config{}
	ready := func() bool {
		required, _ := requiredWatches(operator, cfg)
		return bootstrapReady(objectsWithSecret(id, values), required, time.Now())
	}
	if !ready() {
		t.Error("no OIDC classes should require no OIDC credentials")
	}
	cfg.AuthClasses = map[string]config.AuthClass{"admin": {}, "team": {}}
	for name := range cfg.AuthClasses {
		values["oidc-"+name+"-client-secret"] = "test-client"
		values["cookie-"+name+"-current"] = encoded
		values["cookie-"+name+"-previous"] = encoded
	}
	if !ready() {
		t.Error("complete credentials for configured classes must be sufficient")
	}
	values["oidc-user-client-secret"] = "unused"
	values["cookie-user-current"], values["cookie-user-previous"] = encoded, encoded
	for _, field := range []string{"oidc-team-client-secret", "cookie-team-current", "cookie-team-previous"} {
		saved := values[field]
		delete(values, field)
		if ready() {
			t.Errorf("ready without %s", field)
		}
		values[field] = saved
	}
	values["cookie-team-current"] = base64.StdEncoding.EncodeToString([]byte("short"))
	if ready() {
		t.Error("ready with a malformed class cookie key")
	}
	values["cookie-team-current"] = encoded
	values["cookie-user-previous"] = "invalid"
	if !ready() {
		t.Error("unused credentials should not block readiness")
	}
}

func TestBootstrapKeyEncodingMatchesConsumer(t *testing.T) {
	t.Parallel()
	op := key{configMaps, "gatehouse", "operator"}
	id := key{secrets, op.namespace, bootstrapSecret}
	encoded := base64.StdEncoding.EncodeToString(make([]byte, 32))
	// The standard decoder accepts nonzero padding bits. The OIDC cookie
	// decoder uses strict base64, while the legacy bootstrap keys do not.
	noncanonical := encoded[:len(encoded)-2] + "B="
	values := map[string]string{
		"crowdsec-lapi-key": "disposable",
		"gossip-current":    noncanonical, "gossip-previous": encoded,
		affinityCurrent: noncanonical, affinityPrevious: encoded,
		"oidc-team-client-secret": "disposable-client",
		"cookie-team-current":     encoded, "cookie-team-previous": encoded,
	}
	required, _ := requiredWatches(
		op,
		&config.Config{AuthClasses: map[string]config.AuthClass{"team": {}}},
	)
	if !bootstrapReady(objectsWithSecret(id, values), required, time.Now()) {
		t.Error("changing OIDC readiness must preserve existing affinity and gossip key decoding")
	}
	values["gossip-current"], values[affinityCurrent] = encoded, encoded
	values["cookie-team-previous"] = noncanonical
	if bootstrapReady(objectsWithSecret(id, values), required, time.Now()) {
		t.Error("OIDC cookie validation must match the runtime decoder")
	}
}

func TestOIDCSnapshotCredentials(t *testing.T) {
	t.Parallel()
	id := key{secrets, "gatehouse", bootstrapSecret}
	keys := map[string]string{
		"oidc-user-client-secret": "disposable-client",
		"cookie-user-current":     "disposable-current",
		"cookie-user-previous":    "disposable-previous",
	}
	data := map[string]any{
		"oidc-unconfigured-client-secret": base64.StdEncoding.EncodeToString(
			[]byte("outside-class"),
		),
		"gossip-current": base64.StdEncoding.EncodeToString([]byte("unrelated")),
	}
	for name, value := range keys {
		data[name] = base64.StdEncoding.EncodeToString([]byte(value))
	}
	objects := Objects{items: map[key]*unstructured.Unstructured{
		id: {Object: map[string]any{"data": data}},
	}}
	cfg := &config.Config{AuthClasses: map[string]config.AuthClass{"user": {}}}
	operator := key{configMaps, "gatehouse", "operator"}
	now := time.Now()
	first, err := compile(objects, cfg, operator, "edge", now)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(first.snapshot.DataPlane.OIDCSecrets, keys) {
		t.Fatal("snapshot must contain only configured OIDC credentials")
	}
	delete(data, "cookie-user-previous")
	next, err := compile(objects, cfg, operator, "edge", now)
	if err != nil {
		t.Fatal(err)
	}
	if next.snapshot.Digest == first.snapshot.Digest ||
		len(next.snapshot.DataPlane.OIDCSecrets) != 2 ||
		len(first.snapshot.DataPlane.OIDCSecrets) != 3 {
		t.Fatal("rotation must publish a new digest and leave the previous snapshot immutable")
	}
	delete(objects.items, id)
	missing, err := compile(objects, cfg, operator, "edge", now)
	if err != nil {
		t.Fatal(err)
	}
	if missing.snapshot.Digest == next.snapshot.Digest ||
		len(missing.snapshot.DataPlane.OIDCSecrets) != 0 {
		t.Fatal("bootstrap Secret removal must revoke OIDC credentials")
	}
}
