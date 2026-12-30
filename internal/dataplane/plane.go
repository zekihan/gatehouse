// Package dataplane serves immutable Gatehouse snapshots.
package dataplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/observability"
	"github.com/zekihan/gatehouse/internal/oidclogin"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

const (
	defaultDeadline = 300 * time.Second
	redirectMode    = "redirect"
)

var groups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384, tls.CurveP521}

// hybridGroups serves a listener with tlsGroups "hybrid": post-quantum hybrid
// key exchange only, so a client without ML-KEM fails the handshake.
var hybridGroups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}

type RequestInfo struct {
	Listener        uint16
	Host            string
	Protection      string
	Path            string
	ClientIP        netip.Addr
	Route           *snapshot.Route
	CrowdSecEnabled bool
	Limits          config.Limits
	record          *requestRecord
}

// SetClientIdentity records a validated identity supplied by a request policy.
// Call only during the policy hook.
func (i RequestInfo) SetClientIdentity(identity string) {
	if i.record != nil {
		i.record.identity = identity
	}
}

// SetDenyReason records a fixed policy reason for a refusal. Call only during
// the policy hook, with a bounded label independent of the incoming request.
func (i RequestInfo) SetDenyReason(reason string) {
	if i.record != nil {
		i.record.deny = reason
	}
}

// Options connects independently managed request policies to the data plane.
// Policies return false after writing a refusal.
type Options struct {
	OnListening     func()
	AccessLog       io.Writer
	CrowdSecMetrics func() observability.CrowdSecMetrics
	LimiterMetrics  func() observability.LimiterMetrics
	CrowdSec        func(http.ResponseWriter, *http.Request, RequestInfo) bool
	Limits          func(http.ResponseWriter, *http.Request, RequestInfo) (release func(), allowed bool)
	OIDCTransport   http.RoundTripper
	PolicyReady     func(crowdSecEnabled bool) bool
}

type Plane struct {
	opts         Options
	state        atomic.Pointer[compiled]
	updateMu     sync.Mutex
	metrics      metrics
	logMu        sync.Mutex
	serving      atomic.Bool
	drainTimeout time.Duration
	stages       handshakeStages
}

type compiled struct {
	digest              string
	ports               map[uint16]*edgePort
	registry            map[string]config.Host
	edgeHeaders         map[string]bool
	forwardAuth         map[string]forwardAuth
	oidc                map[string]*oidclogin.Class
	compression         config.Compression
	logQueryAllowlist   []string
	deviceTLSExceptions int
	defaults            config.Defaults
	transports          []*http.Transport
}

type edgePort struct {
	mode     string
	hybrid   bool
	identity string
	trusted  []netip.Prefix
	secret   string
	hashes   [][32]byte
	resolver http.Handler
	hosts    map[string]*edgeHost
}

func (p *edgePort) trusts(ip netip.Addr) bool {
	return slices.ContainsFunc(p.trusted, func(prefix netip.Prefix) bool {
		return prefix.Contains(ip)
	})
}

type edgeHost struct {
	fence          *hostFence
	authKey        [32]byte
	snapshotDigest string
	tls            *tls.Config
	clientTrust    mtlsTrust
	passthrough    *backend
	routes         []*route
}

func New(opts Options) *Plane {
	return &Plane{opts: opts, stages: defaultHandshakeStages, drainTimeout: 20 * time.Second}
}

func (p *Plane) Ready() bool {
	state := p.state.Load()
	return p.serving.Load() && state != nil && (p.opts.PolicyReady == nil ||
		p.opts.PolicyReady(state.defaults.CrowdSec))
}

// Update compiles and activates a snapshot. Invalid app objects are denied at
// their existing match, so they cannot expose a broader route.
func (p *Plane) Update(input *snapshot.Snapshot) error {
	if input == nil || input.Config == nil || input.DataPlane == nil {
		return errors.New("operator configuration and data plane are required")
	}
	p.updateMu.Lock()
	defer p.updateMu.Unlock()
	old := p.state.Load()
	if old != nil && input.Digest != "" && old.digest == input.Digest {
		return nil
	}
	next := &compiled{
		digest: input.Digest, ports: make(map[uint16]*edgePort), registry: input.Config.Hosts,
		edgeHeaders:         make(map[string]bool),
		forwardAuth:         make(map[string]forwardAuth, len(input.Config.ForwardAuthClasses)),
		compression:         input.Config.Defaults.Compression,
		logQueryAllowlist:   slices.Clone(input.Config.AccessLogQueryAllowlist),
		deviceTLSExceptions: len(input.Config.DeviceTrust.Exceptions),
		defaults:            input.Config.Defaults,
		oidc:                make(map[string]*oidclogin.Class, len(input.Config.AuthClasses)),
	}
	for name, class := range input.Config.AuthClasses {
		var previous *oidclogin.Class
		if old != nil {
			previous = old.oidc[name]
		}
		next.oidc[name] = oidclogin.NewClass(name, class, input.DataPlane.OIDCSecrets,
			p.opts.OIDCTransport, previous)
	}
	for number, options := range input.Config.Ports {
		port, err := newPort(options, input.DataPlane.EdgeSecrets)
		if err != nil {
			return fmt.Errorf("listener %d: %w", number, err)
		}
		if port.secret != "" {
			next.edgeHeaders[config.FoldHeader(port.secret)] = true
		}
		next.ports[number] = port
	}
	next.compileForwardAuth(input)
	next.compileHosts(input, old)
	p.state.Store(next)
	if old != nil {
		old.revokeChanged(next)
		for _, transport := range old.transports {
			transport.CloseIdleConnections()
		}
	}
	return nil
}

func (s *compiled) compileHosts(input *snapshot.Snapshot, old *compiled) {
	for number, port := range s.ports {
		if port.mode == redirectMode {
			continue
		}
		hosts := input.DataPlane.Hosts
		if input.DataPlane.Ports != nil {
			hosts = input.DataPlane.Ports[number]
		}
		for name, host := range hosts {
			registry, ok := s.registry[name]
			if !ok || registry.Protection == "deny" || !slices.Contains(registry.Ports, number) {
				continue
			}
			compiled := s.compileHost(
				input.Config,
				name,
				registry,
				host,
				input.DataPlane.AffinityKeys,
				port.hybrid,
			)
			compiled.fence = newFence(input.Config, number, port, registry, host,
				input.DataPlane.OIDCSecrets)
			compiled.authKey = compiled.fence.authKey
			compiled.snapshotDigest = s.digest
			previous := old.host(number, name)
			if previous != nil && previous.fence.key == compiled.fence.key &&
				(previous.passthrough == nil) == (compiled.passthrough == nil) &&
				!compiled.fence.revoked {
				compiled.fence = previous.fence
			}
			port.hosts[name] = compiled
		}
	}
}

func (s *compiled) host(port uint16, name string) *edgeHost {
	if s != nil && s.ports[port] != nil {
		return s.ports[port].hosts[name]
	}
	return nil
}

func (s *compiled) revokeChanged(next *compiled) {
	for number, port := range s.ports {
		for name, host := range port.hosts {
			current := next.host(number, name)
			if current == nil || current.fence != host.fence {
				host.fence.revoke()
			} else if host.authKey != current.authKey {
				host.fence.refreshAuthentication(current)
			}
		}
	}
}

func (s *compiled) compileHost(
	cfg *config.Config,
	name string,
	registry config.Host,
	input snapshot.Host,
	keys snapshot.AffinityKeys,
	hybrid bool,
) *edgeHost {
	h := new(edgeHost)
	if input.Passthrough != nil {
		if registry.Protection == "public" && registry.Deny == nil &&
			len(registry.Exceptions) == 0 &&
			len(registry.Delegate) == 0 &&
			input.Certificate == nil {
			h.passthrough = newBackend(
				cfg,
				input.Passthrough,
				snapshot.Deadlines{Dial: input.PassthroughDialTimeout},
				true,
				snapshot.AffinityKeys{},
			)
		}
		return h
	}

	if input.Certificate != nil {
		h.tls = h.makeTLS(cfg, name, registry, input, hybrid)
	}
	if h.tls == nil {
		return h
	}
	for _, rule := range input.Routes {
		r := s.compileRoute(cfg, registry, rule, keys)
		h.routes = append(h.routes, r)
	}
	sortRoutes(h.routes)
	for i, route := range h.routes {
		route.position = i
	}
	return h
}

func (h *edgeHost) makeTLS(
	cfg *config.Config,
	name string,
	registry config.Host,
	host snapshot.Host,
	hybrid bool,
) *tls.Config {
	cert, err := tls.X509KeyPair(host.Certificate.CertPEM, host.Certificate.KeyPEM)
	if err != nil {
		return nil
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil
		}
	}
	public, ok := cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !servingCurve(public.Curve) || cert.Leaf.VerifyHostname(name) != nil {
		return nil
	}
	out := &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		CurvePreferences: groups, NextProtos: []string{"h2", "http/1.1"},
	}
	if profileName, ok := strings.CutPrefix(registry.Protection, "mtls:"); ok {
		profile, ok := cfg.ClientCertProfiles[profileName]
		if !ok {
			return nil
		}
		pool, trust := newMTLSTrust(host.ClientCA)
		if len(trust.originals) == 0 {
			return nil
		}
		h.clientTrust = trust
		out.ClientCAs = pool
		out.ClientAuth = tls.RequireAndVerifyClientCert
		out.SessionTicketsDisabled = !profile.SessionTickets
		if profile.MinVersion == "1.3" {
			out.MinVersion = tls.VersionTLS13
		}
	}
	if hybrid {
		out.MinVersion, out.CurvePreferences = tls.VersionTLS13, hybridGroups
	}
	return out
}

func (h *edgeHost) tlsAvailable(now time.Time) bool {
	if h == nil || h.tls == nil {
		return false
	}
	leaf := h.tls.Certificates[0].Leaf
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// Serve binds the operator's configured ports and serves until canceled.
// The controller can update request policy and trust through Update.
func (p *Plane) Serve(ctx context.Context, bindIP string) error {
	state := p.state.Load()
	if state == nil || len(state.ports) == 0 {
		return errors.New("no snapshot listeners")
	}
	listeners := make(map[uint16]net.Listener, len(state.ports))
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	for number := range state.ports {
		addr := net.JoinHostPort(bindIP, strconv.Itoa(int(number)))
		var cfg net.ListenConfig
		listener, err := cfg.Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("bind %s: %w", addr, err)
		}
		listeners[number] = listener
	}

	p.serving.Store(true)
	if p.opts.OnListening != nil {
		p.opts.OnListening()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(listeners))
	var workers sync.WaitGroup
	defer workers.Wait()
	for number, listener := range listeners {
		mode := state.ports[number].mode
		workers.Go(func() { results <- p.serve(ctx, number, mode, listener) })
	}
	var err error
	select {
	case err = <-results:
	case <-ctx.Done():
	}
	p.serving.Store(false)
	cancel()
	return err
}

func (p *Plane) serve(
	ctx context.Context,
	number uint16,
	mode string,
	listener net.Listener,
) error {
	// Stop accepting and preparing connections immediately. Active requests keep
	// their own cancellation, expiry and revocation until the drain deadline.
	requests, stopRequests := context.WithCancel(context.WithoutCancel(ctx))
	defer stopRequests()
	l := wrapListener(ctx, requests, listener, p, number, mode)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if conn, ok := r.Context().Value(requestConnKey{}).(*requestConn); ok {
				conn.handled = true
			}
			p.serveRequest(number, mode, w, r)
		}),
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            handshakeTimeout,
		IdleTimeout:                  defaultDeadline,
		ErrorLog:                     log.New(io.Discard, "", 0),
		ConnContext:                  connContext,
		ConnState:                    requestConnState,
		BaseContext:                  func(net.Listener) context.Context { return requests },
	}
	if mode != redirectMode {
		server.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		}
	}
	// Cancellation unblocks edgeListener.Accept and Serve closes the listener.
	err := server.Serve(l)
	if ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
		_ = server.Close()
		return err
	}
	drain, cancel := context.WithTimeout(requests, p.drainTimeout)
	defer cancel()
	if server.Shutdown(drain) == nil {
		select {
		case <-l.stopped:
			return nil
		case <-drain.Done():
		}
	}
	stopRequests()
	return server.Close()
}

type connKey struct{}

func connContext(ctx context.Context, c net.Conn) context.Context {
	if tracked := http1Conn(c); tracked != nil {
		ctx = context.WithValue(ctx, requestConnKey{}, tracked)
		c = tracked.Conn
	}
	if secure, ok := c.(*tls.Conn); ok {
		c = secure.NetConn()
	}
	if source, ok := c.(*sourceConn); ok {
		return context.WithValue(ctx, connKey{}, source)
	}
	return ctx
}

// servingCurve reports whether a served certificate's ECDSA key is on an
// accepted curve. Let's Encrypt issues P-256 and P-384; the private PKI moves
// to P-521.
func servingCurve(curve elliptic.Curve) bool {
	return curve == elliptic.P256() || curve == elliptic.P384() || curve == elliptic.P521()
}
