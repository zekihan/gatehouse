package controller

import (
	"testing"

	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/zekihan/gatehouse/internal/config"
	policy "github.com/zekihan/gatehouse/internal/policy/v1alpha1"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestResponseHeaderModifiersRejectReservedCookies(t *testing.T) {
	t.Parallel()
	c := &compiler{cfg: &config.Config{}}
	for _, tc := range []struct {
		value    string
		accepted bool
	}{
		{value: "__Secure-gatehouse-fixture=fixture; Secure"},
		{value: " \t__sEcUrE-GATEHOUSE-fixture \t=fixture; Secure"},
		{value: "theme=__Secure-gatehouse-dark; Expires=Wed, 01 Jan 2031 00:00:00 GMT", accepted: true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Parallel()
			header := gateway.HTTPHeader{Name: "sEt-CoOkIe", Value: tc.value}
			for name, filter := range map[string]*gateway.HTTPHeaderFilter{
				"set": {Set: []gateway.HTTPHeader{header}},
				"add": {Add: []gateway.HTTPHeader{header}},
			} {
				var route snapshot.Route
				ok := c.applyFilters(&route, []gateway.HTTPRouteFilter{
					{
						Type:                   gateway.HTTPRouteFilterResponseHeaderModifier,
						ResponseHeaderModifier: filter,
					},
				})
				if ok != tc.accepted {
					t.Errorf("HTTPRoute %s accepted = %t, want %t", name, ok, tc.accepted)
				}
			}
			var route snapshot.Route
			reason := c.mergePolicy(&route, config.Host{}, policy.RoutePolicySpec{
				ResponseHeaders: map[string]string{string(header.Name): header.Value},
			}, "")
			want := "InvalidResponseHeaders"
			if tc.accepted {
				want = ""
			}
			if reason != want {
				t.Errorf("RoutePolicy reason = %q, want %q", reason, want)
			}
		})
	}
}
