package config

import (
	"net/netip"
	"testing"
)

func TestBackendAddresses(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		ClusterNetworks: ClusterNetworks{
			Pods: []string{
				"10.42.0.0/16",
				"fd12:3456:789a:4200::/56",
				"127.0.0.0/8",
				"fe80::/10",
			},
			Services: []string{"10.43.0.0/16", "fd12:3456:789a:4300::/112"},
		},
		LANBackends: []LANBackend{
			{CIDR: "192.168.2.50/32", Ports: []uint16{8006}},
			{CIDR: "127.0.0.1/32", Ports: []uint16{9000}},
			{CIDR: "224.0.0.0/4", Ports: []uint16{80}},
			{CIDR: "0.0.0.0/32", Ports: []uint16{80}},
		},
	}
	for _, tc := range []struct {
		address           string
		endpoint, cluster bool
	}{
		{address: "10.42.7.9:8080", endpoint: true},
		{address: "[fd12:3456:789a:4205::12]:8080", endpoint: true},
		{address: "10.42.7.9:0"},
		{address: "10.43.0.10:53", cluster: true},
		{address: "[fd12:3456:789a:4300::a]:53", cluster: true},
		{address: "192.168.2.50:8006", endpoint: true, cluster: true},
		{address: "192.168.2.50:22"},
		{address: "192.168.2.1:80"},
		{address: "[2001:db8::1]:80"},
		{address: "[::ffff:10.42.7.9]:8080"},
		{address: "127.0.0.1:8080"},
		{address: "127.0.0.1:9000", endpoint: true, cluster: true},
		{address: "[::1]:9000"},
		{address: "[fe80::1]:8080"},
		{address: "169.254.169.254:80"},
		{address: "224.0.0.1:80"},
		{address: "0.0.0.0:80"},
	} {
		addr := netip.MustParseAddrPort(tc.address)
		if got := cfg.AllowsEndpoint(addr); got != tc.endpoint {
			t.Errorf("AllowsEndpoint(%s) = %t, want %t", tc.address, got, tc.endpoint)
		}
		if got := cfg.AllowsClusterIP(addr); got != tc.cluster {
			t.Errorf("AllowsClusterIP(%s) = %t, want %t", tc.address, got, tc.cluster)
		}
	}
	if (&Config{}).AllowsEndpoint(netip.MustParseAddrPort("10.42.7.9:8080")) {
		t.Error("an address was allowed without operator networks")
	}
}
