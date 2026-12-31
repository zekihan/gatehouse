package dataplane

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/observability"
	"github.com/zekihan/gatehouse/internal/oidclogin"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

var discardedLogs = log.New(io.Discard, "", 0)

func (p *Plane) serveRequest(
	number uint16,
	mode string,
	out http.ResponseWriter,
	req *http.Request,
) {
	start := time.Now()
	w := &responseWriter{ResponseWriter: out}
	record := requestRecord{listener: number, requestBytes: new(atomicCounter)}
	var entry accessEntry
	if p.opts.AccessLog != nil {
		entry = incomingRequest(req)
	}
	method := req.Method
	defer func() { p.observe(w, record, entry, method, start) }()
	state := p.state.Load()
	if state == nil {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	port := state.ports[number]
	if port == nil || port.mode != mode {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	record.client = requestIP(w, req, port)
	if !record.client.IsValid() {
		record.deny = "client_identity"
		if w.status == 0 {
			http.Error(w, "Bad Request", http.StatusBadRequest)
		}
		return
	}
	if mode == redirectMode {
		redirect(w, req)
		return
	}
	// Read before serveTLSRequest strips the reserved edge headers; requestIP
	// has already rejected a Cloudflare request without the edge secret.
	if port.identity == "cloudflare" && p.opts.AccessLog != nil {
		entry.EdgeGroup = edgeGroup(req.Header)
	}
	p.serveTLSRequest(state, port, w, req, &record)
}

func (p *Plane) serveTLSRequest(
	state *compiled,
	port *edgePort,
	w *responseWriter,
	req *http.Request,
	record *requestRecord,
) {
	state.stripHeaders(req.Header)
	state.stripHeaders(req.Trailer)
	setForwarded(req, record.client)
	hostName := hostname(req.Host)
	registry, host := selectHost(state, port, w, req, record, hostName)
	if host == nil {
		return
	}
	path, valid := normalizedPath(req)
	if !valid {
		reject(w, record, "ambiguous_path", http.StatusBadRequest)
		return
	}
	if denied(registry.Deny, path) {
		reject(w, record, "registry_path", http.StatusForbidden)
		return
	}
	route := matchRoute(host.routes, req, path)
	if route == nil {
		route = nativeAuthRoute(registry, len(host.routes), path)
	}
	if route == nil {
		if isMTLS(registry.Protection) && len(host.routes) == 0 {
			reject(w, record, "mtls_policy", http.StatusForbidden)
		} else if strings.HasPrefix(registry.Protection, "oidc:") && len(host.routes) == 0 {
			reject(w, record, "auth_policy", http.StatusServiceUnavailable)
		} else {
			http.NotFound(w, req)
		}
		return
	}
	p.applyPolicies(state, registry, host, route, w, req, record, hostName, path)
}

func selectHost(
	state *compiled,
	port *edgePort,
	w http.ResponseWriter,
	req *http.Request,
	record *requestRecord,
	hostName string,
) (config.Host, *edgeHost) {
	registry, known := state.registry[hostName]
	sni := ""
	if req.TLS != nil {
		sni = hostname(req.TLS.ServerName)
	}
	if sni != hostName && (isMTLS(registry.Protection) || isMTLS(state.registry[sni].Protection)) {
		reject(w, record, "sni_host_mismatch", http.StatusMisdirectedRequest)
		return registry, nil
	}
	host := port.hosts[hostName]
	allowedPort := slices.Contains(registry.Ports, record.listener)
	if !known || !allowedPort || host == nil || host.tls == nil {
		switch {
		case registry.Protection == "deny":
			reject(w, record, "registry_host", http.StatusForbidden)
		case allowedPort && isMTLS(registry.Protection):
			reject(w, record, "mtls_policy", http.StatusForbidden)
		default:
			reject(w, record, "listener_host", http.StatusMisdirectedRequest)
		}
		return registry, nil
	}
	return registry, host
}

func (p *Plane) applyPolicies(
	state *compiled,
	registry config.Host,
	host *edgeHost,
	route *route,
	w *responseWriter,
	req *http.Request,
	record *requestRecord,
	hostName, path string,
) {
	record.route = observability.RouteID(route.rule.Namespace, route.rule.Name)
	record.logOff = route.rule.AccessLogOff
	if denied(route.rule.Deny, path) {
		reject(w, record, "route_path", http.StatusForbidden)
		return
	}
	if route.rule.InvalidPolicy {
		status := http.StatusServiceUnavailable
		if isMTLS(registry.Protection) {
			status = http.StatusForbidden
		}
		reject(w, record, "invalid_policy", status)
		return
	}
	var identity streamIdentity
	var expires time.Time
	if isMTLS(registry.Protection) {
		var allowed bool
		identity, expires, allowed = authorizeMTLS(w, req, route.mtls, host)
		if !allowed {
			record.deny = "mtls_policy"
			return
		}
		record.identity = identity.name
		authorizeForwardedMTLS(req.Header, route.rule.MTLS)
	}
	info := RequestInfo{
		Listener:        record.listener,
		Host:            hostName,
		Protection:      registry.Protection,
		Path:            path,
		ClientIP:        record.client,
		Route:           &route.rule,
		CrowdSecEnabled: state.defaults.CrowdSec,
		Limits:          state.routeLimits(&route.rule),
		record:          record,
	}
	crowdSecExempt := route.rule.CrowdSecExempt &&
		slices.Contains(registry.CrowdSecExemptPaths, path)
	if p.opts.CrowdSec != nil && !crowdSecExempt && !p.opts.CrowdSec(w, req, info) {
		record.policyDeny("crowdsec")
		return
	}
	if p.opts.Limits != nil {
		release, allowed := p.opts.Limits(w, req, info)
		if !allowed {
			record.policyDeny("limits")
			return
		}
		if release != nil {
			defer release()
		}
	}
	auth, allows := state.authorizeRequest(w, req, registry, info, record)
	if !allows {
		return
	}

	p.proxyAuthorized(
		state,
		registry.Deny,
		host,
		route,
		w,
		req,
		record,
		path,
		auth,
		identity,
		earliest(expires, auth.expires),
	)
}

// earliest returns the earlier credential expiry. Zero means none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// proxyAuthorized registers every proxied request with the host fence, so a
// snapshot that revokes the route or the credential ends it in both directions.
func (p *Plane) proxyAuthorized(state *compiled, deny *config.Deny, host *edgeHost, route *route,
	w *responseWriter, req *http.Request, record *requestRecord, path string, auth authResult,
	identity streamIdentity, expires time.Time,
) {
	ctx, finish := host.trackRequest(req.Context(), req, route, identity, expires)
	defer finish()
	if ctx.Err() != nil {
		reject(w, record, "snapshot_replaced", http.StatusServiceUnavailable)
		return
	}
	p.proxyRequest(state, deny, route, w, req.WithContext(ctx), record, path, auth)
}

func authorizeForwardedMTLS(header http.Header, policy *snapshot.MTLSPolicy) {
	values := map[string]string{
		identityHeader: header.Get(identityHeader),
		leafHeader:     header.Get(leafHeader),
		expiryHeader:   header.Get(expiryHeader),
	}
	for name := range values {
		header.Del(name)
	}
	if policy == nil {
		return
	}
	for _, name := range policy.ForwardHeaders {
		if value := values[snapshot.MTLSHeaderSource(name)]; value != "" {
			header.Set(name, value)
		}
	}
}

func (p *Plane) proxyRequest(
	state *compiled,
	deny *config.Deny,
	route *route,
	w *responseWriter,
	req *http.Request,
	record *requestRecord,
	path string,
	auth authResult,
) {
	// Keep the inbound request immutable for logging and authorization.
	r := req.Clone(req.Context())
	if !applyRewrite(w, record, r, deny, rewriteTarget(route, path, auth.delegation)) {
		return
	}
	target := route.choose()
	if !target.available() {
		reject(w, record, "invalid_backend", http.StatusInternalServerError)
		return
	}
	record.backend = target.name + ":" + strconv.Itoa(int(target.port))
	if len(target.targets) == 0 {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	if rewrite := route.rule.Rewrite; auth.delegation == nil && rewrite != nil &&
		rewrite.Host != "" {
		r.Host = rewrite.Host
	}
	applyFilter(r.Header, route.rule.RequestHeaders, state.reserved)
	auth.stripCredentials(r.Header)
	auth.stripCredentials(r.Trailer)
	oidclogin.StripCookies(r.Header)
	setForwarded(r, record.client)
	r.Header.Set("X-Forwarded-Host", req.Host)
	compression := state.compression
	if route.rule.Compression != nil {
		compression = *route.rule.Compression
	}
	call := &backendRequest{
		writer:      w,
		target:      target.selectEndpoint(r),
		noRetry:     !idempotent(r.Method),
		compression: compression,
		coding:      negotiate(r.Header.Values("Accept-Encoding"), compression.Encodings),
	}
	defer func() { record.upstream = call.upstream }()
	if r.Body != nil && r.Body != http.NoBody {
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now().Add(target.time.RequestBody)); err == nil {
			defer resetReadDeadline(controller)
		}
		r.Body = &countedBody{ReadCloser: r.Body, size: record.requestBytes}
	}
	w.bodyDeadline = target.time.ResponseBody
	ctx := context.WithValue(req.Context(), backendKey{}, call)
	if !target.expires.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, target.expires)
		defer cancel()
	}
	target.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func applyRewrite(
	w http.ResponseWriter,
	record *requestRecord,
	r *http.Request,
	deny *config.Deny,
	next string,
) bool {
	if next == "" {
		return true
	}
	rewritePath(r, next)
	rewritten, valid := normalizedPath(r)
	if !valid || !strings.HasPrefix(next, "/") {
		reject(w, record, "ambiguous_path", http.StatusBadRequest)
		return false
	}
	if denied(deny, rewritten) {
		reject(w, record, "registry_path", http.StatusForbidden)
		return false
	}
	return true
}

func rewriteTarget(route *route, path string, delegation *config.Delegation) string {
	rewrite := route.rule.Rewrite
	switch {
	case path == "/metrics" || path == "/metrics/":
		return "/"
	case delegation != nil && delegation.Rewrite != "":
		return delegation.Rewrite
	case delegation == nil && rewrite != nil:
		if !rewrite.Prefix {
			return rewrite.Path
		}
		suffix := strings.TrimPrefix(path, route.rule.Path)
		if suffix == "" && rewrite.Path != "" {
			return rewrite.Path
		}
		return strings.TrimRight(rewrite.Path, "/") + "/" + strings.TrimLeft(suffix, "/")
	default:
		return ""
	}
}

func resetReadDeadline(controller *http.ResponseController) {
	//nolint:errcheck // the connection may already be closed.
	_ = controller.SetReadDeadline(time.Time{})
}

func isMTLS(protection string) bool { return strings.HasPrefix(protection, "mtls:") }

func idempotent(method string) bool {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodOptions,
		http.MethodTrace,
		http.MethodPut,
		http.MethodDelete:
		return true
	}
	return false
}

func reject(w http.ResponseWriter, record *requestRecord, reason string, code int) {
	record.deny = reason
	http.Error(w, http.StatusText(code), code)
}

func redirect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
		if ip, err := netip.ParseAddr(name); err == nil && ip.Is6() {
			host = "[" + name + "]"
		}
	}
	target := r.URL.RequestURI()
	if !strings.HasPrefix(target, "/") {
		target = "/"
	}
	w.Header().Set("Location", "https://"+host+target)
	w.WriteHeader(http.StatusMovedPermanently)
}

type countedBody struct {
	io.ReadCloser

	size *atomicCounter
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.size.Add(uint64(n))
	}
	return n, err
}

func (s *compiled) routeLimits(rule *snapshot.Route) config.Limits {
	if rule.Limits != nil {
		return *rule.Limits
	}
	return s.defaults.Limits
}
