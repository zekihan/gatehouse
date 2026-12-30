package controller

import (
	"encoding/base64"
	"log/slog"
	"maps"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/zekihan/gatehouse/internal/snapshot"
)

const reloadConfig = `
ports:
  8446:
    identity: cloudflare
    trustedCIDRs: [192.0.2.0/24]
    edgeSecret: {header: X-Edge-Auth, secret: edge, keys: [current]}
hosts:
  fixture.test: {namespace: demo, ports: [8446], dnsGroup: none, proxied: false, protection: public}
dnsGroups: {none: null}
clientCertProfiles: {}
forwardAuthClasses: {}
authClasses: {}
clusterNetworks: {pods: [10.42.0.0/16], services: [10.43.0.0/16]}
lanBackends: []
deviceTrust: {caConfigMap: device-ca, exceptions: []}
defaults:
  crowdsec: false
  limits:
    perRouteClient: {perMinute: 30000, perSecondSlot: 3000, inFlight: 3000}
    perRouteHost: {inFlight: 6000}
  compression: {encodings: [gzip], minBytes: 1024}
`

func expandedConfig() string {
	cfg := strings.Replace(reloadConfig, "secret: edge,", "secret: replacement,", 1)
	return strings.Replace(
		cfg,
		"ports:\n",
		"ports:\n  8000: {identity: direct, mode: redirect}\n",
		1,
	)
}

type reloadFixture struct {
	controller *Controller
	objects    Objects
	state      watchState
	blocked    bool
	installed  *snapshot.Snapshot
}

func newReloadFixture() *reloadFixture {
	encoded := base64.StdEncoding.EncodeToString(make([]byte, 32))
	objects := objectsWithSecret(key{secrets, defaultNamespace, bootstrapSecret}, map[string]string{
		"crowdsec-lapi-key": "disposable",
		"gossip-current":    encoded, "gossip-previous": encoded,
		affinityCurrent: encoded, affinityPrevious: encoded,
	})
	for _, name := range []string{"edge", "replacement"} {
		id := key{secrets, defaultNamespace, name}
		maps.Copy(
			objects.items,
			objectsWithSecret(id, map[string]string{"current": "disposable-credential"}).items,
		)
	}
	objects.items[key{gateways, defaultNamespace, defaultGateway}] = &unstructured.Unstructured{
		Object: map[string]any{"spec": map[string]any{"gatewayClassName": "edge"}},
	}
	objects.items[key{classes, "", "edge"}] = &unstructured.Unstructured{
		Object: map[string]any{"spec": map[string]any{"controllerName": string(controllerName)}},
	}
	f := &reloadFixture{objects: objects, blocked: true}
	f.controller = &Controller{
		logger: slog.New(slog.DiscardHandler),
		options: Options{
			Gateway:   defaultGateway,
			ConfigMap: defaultConfigMap,
			ConfigKey: defaultConfigKey,
			Namespace: defaultNamespace,
			Install: func(next *snapshot.Snapshot) error {
				if _, added := next.Config.Ports[8000]; added && f.blocked {
					return &net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}
				}
				f.installed = next
				return nil
			},
		},
	}
	return f
}

func (f *reloadFixture) apply(t *testing.T, revision, cfg string) map[key]bool {
	t.Helper()
	f.objects.items[f.controller.operatorID()] = &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"resourceVersion": revision},
		"data":     map[string]any{defaultConfigKey: cfg},
	}}
	named, err := f.state.reconcileObjects(t.Context(), f.controller, f.objects, time.Now())
	requireNoError(t, err)
	if current := f.controller.Snapshot(); current != nil &&
		(f.installed == nil || current.Digest != f.installed.Digest) {
		t.Fatal("acknowledged a snapshot that was never installed")
	}
	return named
}

func (f *reloadFixture) checkStatus(
	t *testing.T,
	generation string,
	rejected bool,
	failures uint64,
) {
	t.Helper()
	status := f.controller.ObservabilityState()
	if status.OperatorConfigGeneration != generation || status.OperatorConfigRejected != rejected ||
		status.ConfigErrors != failures {
		t.Fatalf(
			"want revision %q, rejected=%t, errors=%d, got %+v",
			generation,
			rejected,
			failures,
			status,
		)
	}
}

func TestRejectedListenerRevisionKeepsWatchingActiveTrust(t *testing.T) {
	t.Parallel()
	f := newReloadFixture()
	f.apply(t, "1", reloadConfig)
	if !f.controller.Ready() {
		t.Fatal("initial operator configuration did not become ready")
	}
	old := f.installed.Digest
	active := key{secrets, defaultNamespace, "edge"}
	replacement := key{secrets, defaultNamespace, "replacement"}
	for range 2 {
		watches := f.apply(t, "2", expandedConfig())
		f.checkStatus(t, "1", true, 1)
		if !watches[active] || !watches[replacement] || !f.controller.Ready() ||
			f.installed.Digest != old {
			t.Fatal("did not preserve the active revision and its dependencies")
		}
	}
	delete(f.objects.items, active)
	f.apply(t, "2", expandedConfig())
	if f.controller.Ready() || f.installed.Digest == old ||
		len(f.installed.DataPlane.EdgeSecrets) != 0 {
		t.Fatal("failed listener update blocked an independent credential revocation")
	}
	f.blocked = false
	watches := f.apply(t, "2", expandedConfig())
	f.checkStatus(t, "2", false, 1)
	if watches[active] || !watches[replacement] || !f.controller.Ready() ||
		len(f.installed.Config.Ports) != 2 {
		t.Fatal("same operator revision failed to recover")
	}
}

func TestInvalidRevisionAfterRejectedListener(t *testing.T) {
	t.Parallel()
	f := newReloadFixture()
	f.apply(t, "1", reloadConfig)
	f.apply(t, "2", expandedConfig())
	f.blocked = false
	f.apply(t, "3", "ports: invalid")
	f.checkStatus(t, "1", true, 2)
	if len(f.installed.Config.Ports) != 1 {
		t.Fatal("invalid config resurrected an uninstalled revision")
	}
}

func TestColdListenerRevisionRetries(t *testing.T) {
	t.Parallel()
	f := newReloadFixture()
	// Management status must also be available before a Gateway exists.
	delete(f.objects.items, key{gateways, defaultNamespace, defaultGateway})
	for range 2 {
		f.apply(t, "1", expandedConfig())
		f.checkStatus(t, "", true, 1)
		if f.installed != nil || f.controller.Ready() {
			t.Fatal("cold rejection should remain unready")
		}
	}
	f.blocked = false
	f.apply(t, "1", expandedConfig())
	if gen, rejected := f.controller.OperatorStatus(); gen != "1" || rejected ||
		!f.controller.Ready() {
		t.Fatal("cold startup did not recover on the next reconcile")
	}
}
