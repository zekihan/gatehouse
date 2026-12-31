package controller

import (
	"fmt"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/zekihan/gatehouse/internal/config"
)

func TestPolicyAncestorCleanup(t *testing.T) {
	t.Parallel()
	for _, res := range []resource{routePolicies, backendPolicies, tlsPolicies} {
		for _, tc := range []struct {
			name    string
			gateway bool
			foreign int
		}{
			{"gateway removed", false, 0},
			{"namespace left registry", true, 1},
		} {
			t.Run(res.kind+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				id := key{res, "app", "policy"}
				ref := referenceFor(key{listenerSets, id.namespace, "web"}, "https")
				active := objectStatus{id: id, generation: 1, parents: []parentStatus{{ref: ref}}}
				others := foreignAncestors(tc.foreign)
				prior, err := active.render(map[string]any{"ancestors": others}, nil, true)
				requireNoError(t, err)
				objects := policyStatusObjects(id, prior)
				cfg := &config.Config{Hosts: map[string]config.Host{
					"app.example": {Namespace: id.namespace},
				}}
				c := backendCompiler(cfg, objects)
				if tc.gateway {
					c.statuses[c.gatewayID()] = &objectStatus{id: c.gatewayID()}
					cfg.Hosts["app.example"] = config.Host{Namespace: "other"}
				}

				c.recordPolicyStatuses()
				cleanup := c.statuses[id]
				if cleanup == nil {
					t.Fatal("no update to remove the obsolete Programmed=True ancestor")
				}
				if _, ok := c.inputs[id]; ok {
					t.Error("status cleanup must not change the snapshot digest")
				}
				next, err := cleanup.render(runtime.DeepCopyJSON(prior), nil, true)
				requireNoError(t, err)
				if !reflect.DeepEqual(next["ancestors"], others) {
					t.Fatalf("remaining ancestors = %v, want %v", next["ancestors"], others)
				}
				c = backendCompiler(cfg, policyStatusObjects(id, next))
				c.recordPolicyStatuses()
				if c.statuses[id] != nil {
					t.Fatal("unexpected update for a policy with no owned ancestors")
				}
			})
		}
	}
}

func policyStatusObjects(id key, status map[string]any) Objects {
	obj := &unstructured.Unstructured{Object: map[string]any{"status": status}}
	obj.SetName(id.name)
	obj.SetNamespace(id.namespace)
	obj.SetGeneration(1)
	return Objects{items: map[key]*unstructured.Unstructured{id: obj}}
}

func foreignAncestors(n int) []any {
	entries := make([]any, n)
	for i := range n {
		entries[i] = map[string]any{
			"controllerName": "other.example/controller",
			"ancestorRef": map[string]any{
				"group": gatewayGroup, "kind": gateways.kind,
				"namespace": "other", "name": fmt.Sprintf("gateway-%d", i),
			},
			"conditions": []any{map[string]any{
				"type": accepted, "status": "True", "reason": accepted,
				"message": "Accepted by another controller", "observedGeneration": int64(1),
				"lastTransitionTime": "2026-01-01T00:00:00Z",
			}},
		}
	}
	return entries
}
