package dataplane

import (
	"maps"
	"net/netip"
	"sync"
)

const (
	rejectCapacity           = "capacity"
	rejectSourceQuota        = "source_quota"
	rejectProxyHeaderTimeout = "proxy_header_timeout"
	rejectClientHelloTimeout = "client_hello_timeout"
)

var handshakeRejections = [...]string{
	rejectCapacity, rejectSourceQuota, rejectProxyHeaderTimeout, rejectClientHelloTimeout,
}

// handshakeGate bounds the connections one listener is still preparing. Every
// slot is charged to one source, and no source holds more than
// sourceHandshakes of them.
type handshakeGate struct {
	mu       sync.Mutex
	used     int
	sources  map[netip.Addr]int
	rejected map[string]uint64
}

type handshakeSlot struct {
	gate   *handshakeGate
	source netip.Addr
}

func (g *handshakeGate) enter(source netip.Addr) *handshakeSlot {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.used >= handshakeSlots:
		g.rejectLocked(rejectCapacity)
		return nil
	case g.sources[source] >= sourceHandshakes:
		g.rejectLocked(rejectSourceQuota)
		return nil
	}
	if g.sources == nil {
		g.sources = make(map[netip.Addr]int)
	}
	g.used++
	g.sources[source]++
	return &handshakeSlot{gate: g, source: source}
}

// move charges the slot to source instead, unless source is at its quota.
func (s *handshakeSlot) move(source netip.Addr) bool {
	g := s.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if source == s.source {
		return true
	}
	if g.sources[source] >= sourceHandshakes {
		g.rejectLocked(rejectSourceQuota)
		return false
	}
	g.releaseLocked(s.source)
	g.sources[source]++
	s.source = source
	return true
}

func (s *handshakeSlot) leave() {
	g := s.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	g.used--
	g.releaseLocked(s.source)
}

func (g *handshakeGate) releaseLocked(source netip.Addr) {
	if g.sources[source] <= 1 {
		delete(g.sources, source)
		return
	}
	g.sources[source]--
}

func (g *handshakeGate) reject(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rejectLocked(reason)
}

func (g *handshakeGate) rejectLocked(reason string) {
	if g.rejected == nil {
		g.rejected = make(map[string]uint64)
	}
	g.rejected[reason]++
}

func (g *handshakeGate) snapshot() (int, map[string]uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used, maps.Clone(g.rejected)
}
