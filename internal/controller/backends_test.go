package controller

import (
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	corev1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ktypes "k8s.io/apimachinery/pkg/types"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/zekihan/gatehouse/internal/config"
	policy "github.com/zekihan/gatehouse/internal/policy/v1alpha1"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

const backendNamespace = "tenant"

func TestTLSRouteDialTimeout(t *testing.T) {
	t.Parallel()
	const host = "stream.test"
	const port = 8443
	cfg := &config.Config{
		ClusterNetworks: config.ClusterNetworks{Pods: []string{"10.42.0.0/16"}},
		Hosts: map[string]config.Host{
			host: {Namespace: backendNamespace, Protection: "public"},
		},
	}
	svc := backendService(map[string]string{"app": "service"}, "10.43.0.15")
	slice := backendSlice(svc, "ready", discovery.AddressTypeIPv4, 80, true, "10.42.1.15")
	ref := gateway.BackendObjectReference{Name: "app", Port: new(gateway.PortNumber(80))}
	rules := []gateway.TLSRouteRule{
		{BackendRefs: []gateway.BackendRef{{BackendObjectReference: ref}}},
	}
	for _, timeout := range []time.Duration{2 * time.Second, 25 * time.Second} {
		settings := &policy.BackendPolicy{
			APIVersion: policy.Group + "/v1alpha1",
			Kind:       "BackendPolicy",
			Name:       "dial",
			Namespace:  backendNamespace,
			Spec: policy.BackendPolicySpec{
				TargetRefs: []policy.TargetRef{
					{Kind: "Service", Name: svc.Name, SectionName: "http"},
				},
				DialTimeout: timeout.String(),
				ProxyV2:     true,
			},
		}
		c := backendCompiler(cfg, backendObjects(t, svc, slice, settings))
		c.data.Ports = make(map[uint16]map[string]snapshot.Host)
		out := c.bindTLS(key{tlsRoutes, backendNamespace, "stream"},
			attachment{host: host, status: &listenerStatus{port: port}},
			rules, gateway.ParentReference{Name: "gatehouse"})
		got := c.data.Ports[port][host]
		if !out.valid() || got.Passthrough == nil || !got.Passthrough.ProxyV2 ||
			got.PassthroughDialTimeout != timeout {
			t.Errorf(
				"TLSRoute outcome %+v, dial timeout %v, want %v",
				out,
				got.PassthroughDialTimeout,
				timeout,
			)
		}
	}
}

func TestDeviceExceptionCutoff(t *testing.T) {
	t.Parallel()
	plan := &snapshot.Backend{Service: "ns/device", Port: 8006, TLSRequired: true}
	cfg := &config.Config{DeviceTrust: config.DeviceTrust{Exceptions: []config.DeviceException{
		{Service: plan.Service, Port: plan.Port, Expires: "2099-01-01T12:10:11.5+03:00"},
	}}}
	expiry := time.Date(2099, time.January, 1, 9, 10, 11, 500_000_000, time.UTC)
	c := compiler{cfg: cfg, now: expiry.Add(-time.Nanosecond)}
	if !c.deviceException(plan) {
		t.Fatal("exception should be valid before expiry")
	}
	c.now = expiry
	if c.deviceException(plan) {
		t.Fatal("exception still valid at expiry")
	}
}

func TestBackendPolicyRejectsReservedStickyCookie(t *testing.T) {
	t.Parallel()
	plan := &snapshot.Backend{}
	if _, reason := useBackendPolicy(
		plan,
		policy.BackendPolicySpec{StickyCookie: "app-sticky"},
	); reason != "" || plan.StickyCookie != "app-sticky" {
		t.Fatalf("ordinary sticky cookie rejected: %q", reason)
	}
	for _, name := range []string{
		"__Secure-gatehouse-session-user", "__sEcUrE-GATEHOUSE-fixture", "__Secure-gatehouse-",
	} {
		_, reason := useBackendPolicy(plan, policy.BackendPolicySpec{StickyCookie: name})
		if reason != "InvalidStickyCookie" || plan.StickyCookie != "app-sticky" {
			t.Errorf("reserved sticky cookie %q: result %q, installed cookie %q",
				name, reason, plan.StickyCookie)
		}
	}
}

// A tenant that can write a Service and an EndpointSlice must not make the
// edge dial an address the operator did not allow. A selector and a matching
// owner reference are tenant-controlled and prove nothing about the address.
func TestEndpointSliceOutsideOperatorNetworks(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		LANBackends: []config.LANBackend{{CIDR: "192.168.2.50/32", Ports: []uint16{8006}}},
	}
	svc := backendService(map[string]string{"app": "tenant"}, "10.43.0.20")
	objects := backendObjects(t, svc, backendSlice(svc, "tenant-manual", discovery.AddressTypeIPv4,
		80, true, "192.168.2.1"))
	plan := resolveBackend(t, cfg, objects, 80)
	if plan.failure != "" || len(plan.backend.Endpoints) != 0 {
		t.Fatalf("endpoint outside operator networks accepted: %+v %q",
			plan.backend, plan.failure)
	}
}

func TestEndpointSliceReadinessDefaults(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ClusterNetworks: config.ClusterNetworks{Pods: []string{"192.0.2.0/24"}}}
	svc := backendService(nil, "198.51.100.1")
	slice := backendSlice(svc, "manual", discovery.AddressTypeIPv4, 80, false,
		"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "203.0.113.1")
	slice.Endpoints[0].Conditions.Ready = nil
	slice.Endpoints[1].Conditions.Ready = new(false)
	slice.Endpoints[2].Conditions = discovery.EndpointConditions{Terminating: new(true)}
	slice.Endpoints[3].Conditions.Terminating = new(true)
	slice.Endpoints[5].Conditions.Ready = nil

	plan := resolveBackend(t, cfg, backendObjects(t, svc, slice), 80)
	if plan.failure != "" || plan.backend == nil {
		t.Fatalf("backend resolution failed: %q", plan.failure)
	}
	want := []string{"192.0.2.1:80", "192.0.2.5:80"}
	if !slices.Equal(plan.backend.Endpoints, want) {
		t.Fatalf("eligible endpoints = %v, want %v", plan.backend.Endpoints, want)
	}
}

func TestBackendAddressesIgnoreTenantProvenance(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		ClusterNetworks: config.ClusterNetworks{
			Pods:     []string{"10.42.0.0/16", "fd12:3456:789a:4200::/56"},
			Services: []string{"10.43.0.0/16", "fd12:3456:789a:4300::/112"},
		},
		LANBackends: []config.LANBackend{{CIDR: "192.168.2.50/32", Ports: []uint16{8006}}},
	}
	selector := map[string]string{"app": "tenant"}
	outside := []string{
		"192.168.2.1", "192.168.2.50", "10.43.0.10", "127.0.0.1", "169.254.169.254", "0.0.0.0",
	}
	for _, tc := range []struct {
		name      string
		selector  map[string]string
		clusterIP string
		port      int32
		policy    *policy.BackendPolicySpec
		slices    func(*corev1.Service) []any
		endpoints []string
		cluster   string
		failure   string
	}{
		{
			name:     "selector",
			selector: selector,
			slices: func(svc *corev1.Service) []any {
				return []any{backendSlice(svc, "owned", discovery.AddressTypeIPv4, 80, true,
					append([]string{"10.42.1.5"}, outside...)...)}
			},
			endpoints: []string{"10.42.1.5:80"},
		},
		{
			name:     "unowned slice beside a selector",
			selector: selector,
			slices: func(svc *corev1.Service) []any {
				return []any{
					backendSlice(svc, "owned", discovery.AddressTypeIPv4, 80, true, "10.42.1.5"),
					backendSlice(svc, "manual", discovery.AddressTypeIPv4, 80, false,
						append([]string{"10.42.1.6"}, outside...)...),
				}
			},
			endpoints: []string{"10.42.1.5:80", "10.42.1.6:80"},
		},
		{
			name: "selectorless",
			slices: func(svc *corev1.Service) []any {
				return []any{backendSlice(svc, "manual", discovery.AddressTypeIPv4, 80, false,
					append([]string{"10.42.1.5"}, outside...)...)}
			},
			endpoints: []string{"10.42.1.5:80"},
		},
		{
			name: "selectorless listed LAN",
			port: 8006,
			slices: func(svc *corev1.Service) []any {
				return []any{backendSlice(svc, "manual", discovery.AddressTypeIPv4, 8006, false,
					"192.168.2.50", "192.168.2.51")}
			},
			endpoints: []string{"192.168.2.50:8006"},
		},
		{
			name: "earlier Service",
			slices: func(svc *corev1.Service) []any {
				stale := backendSlice(svc, "stale", discovery.AddressTypeIPv4, 80, true, "10.42.1.5")
				stale.OwnerReferences[0].UID = "earlier-uid"
				return []any{stale}
			},
		},
		{
			name:     "IPv6",
			selector: selector,
			policy:   &policy.BackendPolicySpec{AddressFamily: "IPv6"},
			slices: func(svc *corev1.Service) []any {
				return []any{
					backendSlice(svc, "v4", discovery.AddressTypeIPv4, 80, true, "10.42.1.5"),
					backendSlice(svc, "v6", discovery.AddressTypeIPv6, 80, true,
						"fd12:3456:789a:4205::12", "fd12:3456:789a:4300::a", "2001:db8::1",
						"::1", "fe80::1"),
				}
			},
			endpoints: []string{"[fd12:3456:789a:4205::12]:80"},
		},
		{
			name:     "ClusterIP",
			selector: selector,
			policy:   &policy.BackendPolicySpec{ClusterIP: true},
			slices: func(svc *corev1.Service) []any {
				return []any{
					backendSlice(svc, "owned", discovery.AddressTypeIPv4, 80, true, "10.42.1.5"),
					backendSlice(svc, "v6", discovery.AddressTypeIPv6, 80, true, "2001:db8::1"),
				}
			},
			cluster: "10.43.0.20:80",
		},
		{
			name:     "ClusterIP forwarding outside",
			selector: selector,
			policy:   &policy.BackendPolicySpec{ClusterIP: true},
			slices: func(svc *corev1.Service) []any {
				unready := backendSlice(svc, "manual", discovery.AddressTypeIPv4, 80, false,
					"192.168.2.1")
				unready.Endpoints[0].Conditions.Ready = nil
				return []any{
					backendSlice(svc, "owned", discovery.AddressTypeIPv4, 80, true, "10.42.1.5"),
					unready,
				}
			},
			failure: "InvalidClusterIP",
		},
		{
			name:      "ClusterIP outside the Service network",
			selector:  selector,
			clusterIP: "192.168.2.20",
			policy:    &policy.BackendPolicySpec{ClusterIP: true},
			failure:   "InvalidClusterIP",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clusterIP := tc.clusterIP
			if clusterIP == "" {
				clusterIP = "10.43.0.20"
			}
			port := tc.port
			if port == 0 {
				port = 80
			}
			svc := backendService(tc.selector, clusterIP)
			items := []any{svc}
			if tc.slices != nil {
				items = append(items, tc.slices(svc)...)
			}
			if tc.policy != nil {
				spec := *tc.policy
				spec.TargetRefs = []policy.TargetRef{
					{Kind: "Service", Name: svc.Name, SectionName: "http"},
				}
				items = append(items, &policy.BackendPolicy{
					APIVersion: policy.Group + "/v1alpha1", Kind: "BackendPolicy",
					Name: "app", Namespace: backendNamespace,
					Spec: spec,
				})
			}
			plan := resolveBackend(t, cfg, backendObjects(t, items...), port)
			if plan.failure != tc.failure {
				t.Fatalf("failure %q, want %q", plan.failure, tc.failure)
			}
			if tc.failure != "" {
				return
			}
			if !slices.Equal(plan.backend.Endpoints, tc.endpoints) ||
				plan.backend.ClusterIP != tc.cluster {
				t.Fatalf("endpoints %q clusterIP %q, want %q %q",
					plan.backend.Endpoints, plan.backend.ClusterIP, tc.endpoints, tc.cluster)
			}
		})
	}
}

// kube-proxy reads every slice labeled for the Service, so a ClusterIP backend
// must recompile when any of them changes.
func TestClusterIPDependsOnEveryServiceSlice(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ClusterNetworks: config.ClusterNetworks{
		Pods: []string{"10.42.0.0/16"}, Services: []string{"10.43.0.0/16"},
	}}
	svc := backendService(map[string]string{"app": "tenant"}, "10.43.0.20")
	backendPolicy := &policy.BackendPolicy{
		APIVersion: policy.Group + "/v1alpha1", Kind: "BackendPolicy",
		Name: "app", Namespace: backendNamespace,
		Spec: policy.BackendPolicySpec{
			ClusterIP:  true,
			TargetRefs: []policy.TargetRef{{Kind: "Service", Name: svc.Name, SectionName: "http"}},
		},
	}
	manual := backendSlice(svc, "manual", discovery.AddressTypeIPv4, 80, false, "10.42.1.6")
	objects := backendObjects(t, svc, backendPolicy, manual)
	c := backendCompiler(cfg, objects)
	if plan := c.backendRef(
		key{httpRoutes, backendNamespace, "app"},
		gateway.BackendObjectReference{Name: "app", Port: new(gateway.PortNumber(80))},
		gateway.ParentReference{Name: "gatehouse"},
		false,
	); plan.backend == nil || plan.backend.ClusterIP != "10.43.0.20:80" {
		t.Fatalf("ClusterIP not resolved: %+v %q", plan.backend, plan.failure)
	}
	if _, ok := c.inputs[key{endpointSlices, backendNamespace, manual.Name}]; !ok {
		t.Fatal("the unowned slice is not a snapshot input")
	}
}

func TestProxyV2BackendPolicyByRouteKind(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ClusterNetworks: config.ClusterNetworks{Pods: []string{"192.0.2.0/24"}}}
	svc := backendService(nil, "198.51.100.1")
	port := backendSlice(svc, "web", discovery.AddressTypeIPv4, 80, true, "192.0.2.1")
	other := backendSlice(svc, "other", discovery.AddressTypeIPv4, 8006, true, "192.0.2.2")
	p := backendPortPolicy(policy.BackendPolicySpec{ProxyV2: true})
	c := backendCompiler(cfg, backendObjects(t, svc, p, port, other))
	ref := gateway.BackendObjectReference{Name: "app", Port: new(gateway.PortNumber(80))}
	stream := referenceFor(c.gatewayID(), "stream")
	plan := c.backendRef(key{tlsRoutes, backendNamespace, "stream"}, ref, stream, false)
	if plan.failure != "" || plan.backend == nil || !plan.backend.ProxyV2 {
		t.Fatalf("TLS passthrough lost PROXY v2: %q", plan.failure)
	}

	web := referenceFor(key{listenerSets, backendNamespace, "app"}, "web")
	ctx := ruleContext{
		id: key{httpRoutes, backendNamespace, "web"}, parent: web,
		registry: config.Host{Namespace: backendNamespace, Protection: "public"},
	}
	var route snapshot.Route
	state := c.resolveHTTPBackends(&route, ctx, []gateway.HTTPBackendRef{
		{BackendObjectReference: ref, Weight: new(int32(2))},
		{Name: "app", Port: new(gateway.PortNumber(8006))},
	})
	const reason = "UnsupportedProtocol"
	if state.unresolved != reason || route.InvalidPolicy || len(route.Backends) != 2 ||
		route.Backends[0].Weight != 2 || route.Backends[0].Backend != nil ||
		route.Backends[1].Backend == nil {
		t.Errorf("HTTP resolution = %+v, backends = %+v", state, route.Backends)
	}
	checkBackendPolicyStatus(t, c, web, reason)
	checkBackendPolicyStatus(t, c, stream, "")
}

func TestClusterIPPolicyTracksServiceAddressFamily(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ClusterNetworks: config.ClusterNetworks{
		Services: []string{"198.51.100.0/24", "2001:db8::/64"},
	}}
	p := backendPortPolicy(policy.BackendPolicySpec{ClusterIP: true, AddressFamily: "IPv6"})
	svc := backendService(nil, "198.51.100.1")
	source := key{httpRoutes, backendNamespace, "app"}
	ancestor := referenceFor(key{listenerSets, backendNamespace, "app"}, "web")
	ref := gateway.BackendObjectReference{Name: "app", Port: new(gateway.PortNumber(80))}
	c := backendCompiler(cfg, backendObjects(t, svc, p))
	plan := c.backendRef(source, ref, ancestor, false)
	if plan.backend != nil || plan.failure != "InvalidClusterIP" {
		t.Fatalf("IPv4-only service: expected InvalidClusterIP, got %+v", plan)
	}
	checkBackendPolicyStatus(t, c, ancestor, "InvalidClusterIP")

	svc.Spec.ClusterIPs = append(svc.Spec.ClusterIPs, "2001:db8::1")
	c = backendCompiler(cfg, backendObjects(t, svc, p))
	plan = c.backendRef(source, ref, ancestor, false)
	if plan.failure != "" || plan.backend == nil || plan.backend.ClusterIP != "[2001:db8::1]:80" {
		t.Fatalf("dual-stack service: expected IPv6 backend, got %+v", plan)
	}
	checkBackendPolicyStatus(t, c, ancestor, "")
}

func backendPortPolicy(spec policy.BackendPolicySpec) *policy.BackendPolicy {
	spec.TargetRefs = []policy.TargetRef{{Kind: "Service", Name: "app", SectionName: "http"}}
	return &policy.BackendPolicy{
		APIVersion: policy.Group + "/v1alpha1", Kind: "BackendPolicy",
		Name: "app", Namespace: backendNamespace, Generation: 1, Spec: spec,
	}
}

func checkBackendPolicyStatus(
	t *testing.T,
	c *compiler,
	ref gateway.ParentReference,
	failure string,
) {
	t.Helper()
	s := c.statuses[key{backendPolicies, backendNamespace, "app"}]
	if s == nil {
		t.Fatal("missing BackendPolicy status")
	}
	for _, parent := range s.parents {
		if sameRef(ref, parent.ref) {
			conditions := mergeConditions(nil, s.generation, parent.outcome, true)
			got := meta.FindStatusCondition(conditions, programmed)
			want := metav1.ConditionTrue
			if failure != "" {
				want = metav1.ConditionFalse
			}
			if got == nil || got.Status != want || got.Reason != fallback(failure, programmed) {
				t.Errorf("policy Programmed = %+v, want %s with failure %q", got, want, failure)
			}
			return
		}
	}
	t.Errorf("missing BackendPolicy ancestor %v", ref)
}

func backendCompiler(cfg *config.Config, objects Objects) *compiler {
	c := &compiler{
		objects: objects, cfg: cfg, op: key{configMaps, "gatehouse", "gatehouse-operator"},
		gatewayName: "gatehouse",
		data:        &snapshot.DataPlane{},
		statuses:    make(map[key]*objectStatus), inputs: make(map[key]snapshot.Input),
		listeners: make(map[key][]attachment), caWatches: make(map[key]bool),
	}
	c.backend = newBackendIndex(objects)
	return c
}

func resolveBackend(t *testing.T, cfg *config.Config, objects Objects, port int32) backendPlan {
	t.Helper()
	return backendCompiler(cfg, objects).backendRef(
		key{httpRoutes, backendNamespace, "app"},
		gateway.BackendObjectReference{Name: "app", Port: new(port)},
		gateway.ParentReference{Name: "gatehouse"},
		false,
	)
}

func backendService(selector map[string]string, clusterIPs ...string) *corev1.Service {
	return &corev1.Service{
		APIVersion: "v1", Kind: "Service",
		Name: "app", Namespace: backendNamespace, UID: ktypes.UID("service-uid"),
		Spec: corev1.ServiceSpec{
			Selector:   selector,
			ClusterIP:  clusterIPs[0],
			ClusterIPs: clusterIPs,
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP},
				{Name: "admin", Port: 8006, Protocol: corev1.ProtocolTCP},
			},
		},
	}
}

func backendSlice(
	svc *corev1.Service,
	name string,
	family discovery.AddressType,
	port int32,
	owned bool,
	addresses ...string,
) *discovery.EndpointSlice {
	portName := "http"
	if port == 8006 {
		portName = "admin"
	}
	protocol := corev1.ProtocolTCP
	ready := true
	slice := &discovery.EndpointSlice{
		APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice",
		Name: name, Namespace: svc.Namespace,
		Labels:      map[string]string{discovery.LabelServiceName: svc.Name},
		AddressType: family,
		Ports:       []discovery.EndpointPort{{Name: &portName, Protocol: &protocol, Port: &port}},
	}
	if owned {
		slice.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "v1", Kind: "Service", Name: svc.Name, UID: svc.UID,
		}}
	}
	for _, address := range addresses {
		slice.Endpoints = append(slice.Endpoints, discovery.Endpoint{
			Addresses:  []string{address},
			Conditions: discovery.EndpointConditions{Ready: &ready},
		})
	}
	return slice
}

func backendObjects(t *testing.T, items ...any) Objects {
	t.Helper()
	objects := Objects{items: make(map[key]*unstructured.Unstructured)}
	for _, item := range items {
		data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(item)
		if err != nil {
			t.Fatal(err)
		}
		obj := &unstructured.Unstructured{Object: data}
		res := endpointSlices
		switch item.(type) {
		case *corev1.Service:
			res = services
		case *policy.BackendPolicy:
			res = backendPolicies
		}
		objects.items[key{res, obj.GetNamespace(), obj.GetName()}] = obj
	}
	return objects
}
