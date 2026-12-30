package dataplane

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zekihan/gatehouse/internal/config"
	"github.com/zekihan/gatehouse/internal/oidclogin"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

// A host fence owns every proxied request and stream for one port and
// hostname. Routing, attachment and authentication class changes retire the
// fence. A trust-only change rechecks the authenticated streams and lets those
// still authorized continue. Route endpoint changes do not retire it.
type hostFence struct {
	key           [32]byte
	mu            sync.Mutex
	revoked       bool
	next          uint64
	streams       map[uint64]context.CancelFunc
	authKey       [32]byte
	authenticated map[streamIdentity]map[*authenticatedStream]struct{}
}

type streamIdentity struct {
	name   string
	anchor [32]byte
}

type authenticatedStream struct {
	identity streamIdentity
	route    int
	request  *http.Request
	cancel   context.CancelFunc
	expiry   *time.Timer
}

func newFence(
	cfg *config.Config, number uint16, port *edgePort, registry config.Host, host snapshot.Host,
	oidcSecrets map[string]string,
) *hostFence {
	var authKey [32]byte
	host = withoutEndpoints(host)
	if isMTLS(registry.Protection) {
		var err error
		authKey, err = authenticationKey(cfg, registry, host)
		if err != nil {
			return &hostFence{revoked: true}
		}
		host.ClientCA = nil
		for i := range host.Routes {
			host.Routes[i].MTLS = nil
		}
		registry.Identities, registry.IdentityConstraints = nil, nil
	}
	var authClass *config.AuthClass
	var credentials [32]byte
	// Validated hosts name an auth class only for oidc and oidcCallback.
	if _, name, ok := strings.Cut(registry.Protection, ":"); ok && !isMTLS(registry.Protection) {
		if class, ok := cfg.AuthClasses[name]; ok {
			authClass = &class
		}
		credentials = oidclogin.CredentialDigest(name, oidcSecrets)
	}
	input := struct {
		Host        snapshot.Host                      `json:"host"`
		Registry    config.Host                        `json:"registry"`
		Port        config.Port                        `json:"port"`
		EdgeSecrets [][32]byte                         `json:"edgeSecrets"`
		ForwardAuth map[string]config.ForwardAuthClass `json:"forwardAuth"`
		AuthClass   *config.AuthClass                  `json:"authClass"`
		Credentials [32]byte                           `json:"credentials"`
		Trust       config.DeviceTrust                 `json:"trust"`
		Cluster     config.ClusterNetworks             `json:"cluster"`
		LAN         []config.LANBackend                `json:"lan"`
	}{
		host, registry, cfg.Ports[number], port.hashes, cfg.ForwardAuthClasses, authClass,
		credentials, cfg.DeviceTrust, cfg.ClusterNetworks, cfg.LANBackends,
	}
	data, err := json.Marshal(input)
	if err != nil {
		// A malformed file or controller input must never keep an old fence
		// alive accidentally. Such a host cannot establish new streams.
		return &hostFence{revoked: true}
	}
	return &hostFence{key: sha256.Sum256(data), authKey: authKey}
}

// withoutEndpoints drops route endpoint addresses, which follow pod readiness
// and rollouts. Open requests keep their established upstream connection.
// The service, port, trust and operator network inputs stay in the key.
func withoutEndpoints(host snapshot.Host) snapshot.Host {
	host.Passthrough = backendWithoutEndpoints(host.Passthrough)
	host.Routes = slices.Clone(host.Routes)
	for i := range host.Routes {
		route := &host.Routes[i]
		route.Backend = backendWithoutEndpoints(route.Backend)
		route.Backends = slices.Clone(route.Backends)
		for j := range route.Backends {
			route.Backends[j].Backend = backendWithoutEndpoints(route.Backends[j].Backend)
		}
	}
	return host
}

func backendWithoutEndpoints(backend *snapshot.Backend) *snapshot.Backend {
	if backend == nil {
		return nil
	}
	view := *backend
	view.Endpoints = nil
	return &view
}

func authenticationKey(
	cfg *config.Config,
	registry config.Host,
	host snapshot.Host,
) ([32]byte, error) {
	policies := make([]*snapshot.MTLSPolicy, len(host.Routes))
	for i, route := range host.Routes {
		policies[i] = route.MTLS
	}
	profile := cfg.ClientCertProfiles[strings.TrimPrefix(registry.Protection, "mtls:")]
	data, err := json.Marshal(struct {
		CA          []byte                               `json:"ca"`
		Profile     config.ClientCertProfile             `json:"profile"`
		Identities  []string                             `json:"identities"`
		Constraints map[string]config.IdentityConstraint `json:"constraints"`
		Policies    []*snapshot.MTLSPolicy               `json:"policies"`
	}{host.ClientCA, profile, registry.Identities, registry.IdentityConstraints, policies})
	return sha256.Sum256(data), err
}

// track registers a request or stream. A non-zero expiry ends it when the
// credential that authorized it expires.
func (f *hostFence) track(ctx context.Context, expires time.Time) (context.Context, func()) {
	var cancel context.CancelFunc
	if expires.IsZero() {
		ctx, cancel = context.WithCancel(ctx)
	} else {
		ctx, cancel = context.WithDeadline(ctx, expires)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked {
		cancel()
		return ctx, cancel
	}
	if f.streams == nil {
		f.streams = make(map[uint64]context.CancelFunc)
	}
	id := f.next
	f.next++
	f.streams[id] = cancel
	return ctx, func() {
		f.mu.Lock()
		delete(f.streams, id)
		f.mu.Unlock()
		cancel()
	}
}

func (f *hostFence) revoke() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = true
	for _, cancel := range f.streams {
		cancel()
	}
	for _, streams := range f.authenticated {
		for stream := range streams {
			stream.cancel()
		}
	}
	f.streams = nil
	f.authenticated = nil
}

func (h *edgeHost) trackRequest(
	ctx context.Context, r *http.Request, route *route, identity streamIdentity, expires time.Time,
) (context.Context, func()) {
	if identity.name == "" {
		return h.fence.track(ctx, expires)
	}
	return h.fence.trackMTLS(ctx, r, h.authKey, route.position, identity, expires)
}

// trackMTLS indexes a client-certificate stream by identity and anchor. Its
// expiry follows the accepted chain and moves when a trust change reverifies it.
func (f *hostFence) trackMTLS(
	ctx context.Context, r *http.Request, authKey [32]byte, position int, identity streamIdentity,
	expires time.Time,
) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked || f.authKey != authKey || !time.Now().Before(expires) {
		cancel()
		return ctx, cancel
	}
	// The route index is stable for the lifetime of the fence. The plugin only
	// needs the method, raw path, and peer TLS state to recheck authorization.
	probe := &http.Request{
		Host: r.Host, Method: r.Method, TLS: r.TLS,
		URL: &url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath},
	}
	stream := &authenticatedStream{
		identity: identity, route: position, request: probe.WithContext(ctx), cancel: cancel,
		expiry: time.AfterFunc(time.Until(expires), cancel),
	}
	f.index(stream)
	return ctx, func() {
		f.mu.Lock()
		stream.expiry.Stop()
		group := f.authenticated[stream.identity]
		delete(group, stream)
		if len(group) == 0 {
			delete(f.authenticated, stream.identity)
		}
		f.mu.Unlock()
		cancel()
	}
}

func (f *hostFence) index(stream *authenticatedStream) {
	if f.authenticated == nil {
		f.authenticated = make(map[streamIdentity]map[*authenticatedStream]struct{})
	}
	group := f.authenticated[stream.identity]
	if group == nil {
		group = make(map[*authenticatedStream]struct{})
		f.authenticated[stream.identity] = group
	}
	group[stream] = struct{}{}
}

func (f *hostFence) refreshAuthentication(host *edgeHost) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authKey == host.authKey {
		return
	}
	f.authKey = host.authKey
	previous := f.authenticated
	f.authenticated = nil
	for _, group := range previous {
		for stream := range group {
			if host.tls == nil || stream.route >= len(host.routes) {
				stream.cancel()
				continue
			}
			probe := stream.request.WithContext(stream.request.Context())
			probe.Header = make(http.Header)
			decision := &discardPolicyResponse{make(http.Header)}
			if identity, expires, allowed := authorizeMTLS(
				decision,
				probe,
				host.routes[stream.route].mtls,
				host,
			); allowed {
				stream.identity = identity
				stream.expiry.Reset(time.Until(expires))
				f.index(stream)
			} else {
				stream.cancel()
			}
		}
	}
}

type discardPolicyResponse struct{ header http.Header }

func (w *discardPolicyResponse) Header() http.Header       { return w.header }
func (*discardPolicyResponse) WriteHeader(int)             {}
func (*discardPolicyResponse) Write(p []byte) (int, error) { return len(p), nil }
