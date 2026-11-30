package controller

import (
	"net/http"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/zekihan/gatehouse/internal/config"
	policy "github.com/zekihan/gatehouse/internal/policy/v1alpha1"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func TestExceptionGrantDropsAppRewrite(t *testing.T) {
	t.Parallel()
	host := config.Host{
		Namespace: "app", Protection: "oidc:user",
		Exceptions: []config.Exception{{
			Path: "/ready", Methods: []string{http.MethodGet}, ForwardAuth: "probe",
		}},
		Delegate: []config.Delegation{{
			Namespace: "monitor", Paths: []string{"/ready"}, Methods: []string{http.MethodGet},
			ForwardAuth: "probe", Rewrite: "/health",
		}},
	}
	rewrite := &snapshot.Rewrite{Path: "/health", Host: "backend.example.test"}
	auth := &policy.Auth{ForwardAuth: "probe"}
	for _, test := range []struct {
		name      string
		namespace string
		want      *snapshot.Rewrite
	}{
		{name: "exception", namespace: "app"},
		{name: "delegation", namespace: "monitor", want: &snapshot.Rewrite{Path: "/health"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			route := snapshot.Route{
				Namespace: test.namespace, Path: "/ready", Exact: true, Method: http.MethodGet,
				Rewrite: rewrite,
			}
			if !applyDelegation(&route, host) || !applyAuth(&route, host, auth) {
				t.Fatal("configured forward auth was rejected")
			}
			if route.ForwardAuth != auth.ForwardAuth {
				t.Errorf("forward auth = %q, want %q", route.ForwardAuth, auth.ForwardAuth)
			}
			got := route.Rewrite
			if (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
				t.Errorf("rewrite = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestExceptionUsesGrantedRouteMatch(t *testing.T) {
	t.Parallel()
	app := &unstructured.Unstructured{}
	app.SetNamespace("app")
	app.SetName("probe")
	ctx := ruleContext{
		id: key{httpRoutes, "app", "probe"}, object: app,
		registry: config.Host{
			Namespace: "app", Protection: "oidc:user",
			Exceptions: []config.Exception{{
				Path: "/ready", Methods: []string{http.MethodGet}, ForwardAuth: "probe",
			}},
		},
	}
	method := gateway.HTTPMethodGet
	pathType := gateway.PathMatchExact
	grantedPath := "/ready"
	replacementPath := "/health"
	rule := gateway.HTTPRouteRule{
		Matches: []gateway.HTTPRouteMatch{{
			Method: &method,
			Path:   &gateway.HTTPPathMatch{Type: &pathType, Value: &grantedPath},
		}},
		Filters: []gateway.HTTPRouteFilter{{
			Type: gateway.HTTPRouteFilterURLRewrite,
			URLRewrite: &gateway.HTTPURLRewriteFilter{
				Path: &gateway.HTTPPathModifier{
					Type: gateway.FullPathHTTPPathModifier, ReplaceFullPath: &replacementPath,
				},
			},
		}},
	}
	routePolicy := &unstructured.Unstructured{}
	routePolicy.SetNamespace("app")
	routePolicy.SetName("probe")
	policies := routePolicyIndex{
		{namespace: "app", name: "probe"}: {{
			obj:  routePolicy,
			spec: policy.RoutePolicySpec{Auth: &policy.Auth{ForwardAuth: "probe"}},
		}},
	}
	c := &compiler{statuses: make(map[key]*objectStatus), inputs: make(map[key]snapshot.Input)}
	routes, state := c.httpRule(ctx, rule, policies)
	if state != (outcome{}) || len(routes) != 1 {
		t.Fatalf("compile outcome = %+v, got %d routes", state, len(routes))
	}
	route := routes[0]
	if route.InvalidPolicy || route.Path != grantedPath || !route.Exact ||
		route.Method != http.MethodGet || route.ForwardAuth != "probe" || route.Rewrite != nil {
		t.Errorf("compiled route does not preserve the exact exception: %+v", route)
	}
}
