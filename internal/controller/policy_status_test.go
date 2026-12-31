package controller

import (
	"fmt"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/zekihan/gatehouse/internal/config"
)

func TestPolicyAncestorLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		listeners int
		foreign   int
		wantOwned int
		last      outcome
	}{
		{"at limit", 16, 0, 16, outcome{}},
		{"above limit", 17, 0, 1, outcome{}},
		{"mixed outcomes", 17, 0, 1, outcome{unresolved: "InvalidClusterIP"}},
		{"shared at limit", 2, 14, 2, outcome{}},
		{"one free slot", 2, 15, 1, outcome{rejected: conflicted}},
		{"no free slots", 1, 16, 0, outcome{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id := key{backendPolicies, backendNamespace, "app"}
			others := foreignAncestors(tc.foreign)
			before := map[string]any{"ancestors": others}
			objects := policyStatusObjects(id, before)
			c := backendCompiler(&config.Config{}, objects)
			gw := &objectStatus{id: c.gatewayID()}
			c.statuses[gw.id] = gw
			for i := range tc.listeners {
				ancestor := referenceFor(gw.id, fmt.Sprintf("listener-%d", i))
				var state outcome
				if i == tc.listeners-1 {
					state = tc.last
				}
				c.markPolicy(id.resource, objects.items[id], ancestor, state)
			}
			c.recordPolicyStatuses()
			s := c.statuses[id]
			status, err := s.render(runtime.DeepCopyJSON(before), nil, true)
			requireNoError(t, err)
			ancestors, _, err := unstructured.NestedSlice(status, "ancestors")
			requireNoError(t, err)
			ours, preserved, err := splitParents(ancestors, "ancestorRef")
			requireNoError(t, err)
			if !reflect.DeepEqual(preserved, others) {
				t.Fatal("changed another controller's ancestors")
			}
			if len(ours) != tc.wantOwned || len(ancestors) > 16 {
				t.Fatalf("got %d owned and %d total ancestors, want %d owned and at most 16 total",
					len(ours), len(ancestors), tc.wantOwned)
			}
			checkPolicyAggregation(t, gw, ours, tc.last)
			again, err := s.render(runtime.DeepCopyJSON(status), nil, true)
			requireNoError(t, err)
			if !reflect.DeepEqual(status, again) {
				t.Fatal("unchanged policy produced another status update")
			}
		})
	}
}

func checkPolicyAggregation(t *testing.T, gw *objectStatus, ours []relatedStatus, last outcome) {
	t.Helper()
	if len(ours) == 0 {
		if gw.unresolved != "PolicyAncestorLimitExceeded" {
			t.Errorf("expected Gateway to report policy capacity, got %+v", gw.outcome)
		}
		return
	}
	if !gw.valid() {
		t.Errorf("unexpected Gateway failure: %+v", gw.outcome)
	}
	if len(ours) > 1 {
		return
	}
	if !sameRef(ours[0].Ref, referenceFor(gw.id, "")) {
		t.Fatal("expected one aggregate Gateway ancestor")
	}
	condition := meta.FindStatusCondition(ours[0].Conditions, programmed)
	want := metav1.ConditionTrue
	if !last.valid() {
		want = metav1.ConditionFalse
	}
	reason := fallback(last.rejected, fallback(last.unresolved, programmed))
	if condition == nil || condition.Status != want || condition.Reason != reason {
		t.Fatalf("aggregate Programmed = %v, want %s with reason %s", condition, want, reason)
	}
}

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
