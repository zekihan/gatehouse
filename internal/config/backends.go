package config

import (
	"net/netip"
	"slices"
)

// AllowsEndpoint reports whether Gatehouse may dial an EndpointSlice address.
func (c *Config) AllowsEndpoint(addr netip.AddrPort) bool {
	return c.allowsBackend(addr, c.ClusterNetworks.Pods)
}

// AllowsClusterIP reports whether Gatehouse may dial a Service ClusterIP.
func (c *Config) AllowsClusterIP(addr netip.AddrPort) bool {
	return c.allowsBackend(addr, c.ClusterNetworks.Services)
}

// allowsBackend decides from the address alone. Selectors, labels and owner
// references are written by the tenant and say nothing about the target.
// Loopback and link-local addresses need a lanBackends grant even inside a
// cluster network. Unspecified and multicast addresses are never dialed.
func (c *Config) allowsBackend(addr netip.AddrPort, cluster []string) bool {
	ip := addr.Addr()
	if addr.Port() == 0 || !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && containsAddr(cluster, ip) {
		return true
	}
	for _, rule := range c.LANBackends {
		if containsAddr([]string{rule.CIDR}, ip) && slices.Contains(rule.Ports, addr.Port()) {
			return true
		}
	}
	return false
}

func containsAddr(cidrs []string, ip netip.Addr) bool {
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}
