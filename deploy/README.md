# Kubernetes controller

Install the Gateway API v1.6.3 standard CRDs and the Gatehouse CRDs in
`deploy/crds`. Create the operator and trust namespaces before applying the
RBAC manifests. The included service account is `gatehouse/gatehouse`.

Set `POD_NAME`, `POD_UID`, and `POD_NAMESPACE` from the Downward API. Label
replica Pods `app.kubernetes.io/name=gatehouse`. The default Gateway is
`gatehouse/gatehouse`, using controller name `gatehouse.noqer.com/controller`.
Run `gatehouse serve-kubernetes` and probe `GET /readyz` on its management
listener (port 8080). Keep that listener on the operator network.

Place the operator YAML in the `operator.yaml` key of the `gatehouse-operator`
ConfigMap. The generated role permits the standard three bootstrap Secrets
and two public trust ConfigMaps described in the design. Each app namespace
must grant the Gatehouse service account `get`, `list`, and `watch` for its
specific certificate Secret names through a Role with `resourceNames` and
a RoleBinding. Apply the same pattern for additional public trust ConfigMaps.
For a cross-namespace Gateway API reference, the target namespace also
needs a ReferenceGrant.

Gatehouse binds added ports before activating a new operator revision. If a
port is unavailable, the previous revision keeps serving and the controller
retries automatically. Check `/state` for the active revision and rejection
flag. Trust and route changes still apply during a retry. A replica with no
active revision stays unready until it can bind all configured ports.

On SIGTERM, Gatehouse stops accepting connections and gives active requests
and tunnels up to 20 seconds to finish. Allow time for this drain when
setting the Pod termination grace period.

For each OIDC class, `gatehouse-bootstrap` supplies
`oidc-<class>-client-secret`, `cookie-<class>-current`, and
`cookie-<class>-previous`. Cookie keys are base64-encoded 32-byte values.
Register each callback as a Gatehouse-owned HTTPS listener with its
certificate. Gatehouse handles the configured callback path directly.
Browser probes can send `Accept: text/html` to `/oauth2/sign_in` on a
protected host to check the login redirect. The application host sets
`__Host-gatehouse-session-<class>` with `Secure`, `HttpOnly`, `SameSite=Lax`
and `Path=/`. A same-origin `POST /oauth2/sign_out` expires this host's
session and pending flow. The issuer maintains the shared sign-in across apps.

The application keeps its PKCE verifier, nonce and original return URL in a
host-only flow cookie for up to ten minutes. The central callback uses
authenticated state to relay the unredeemed authorization code to the exact
allowlisted HTTPS application origin. The encrypted relay expires after one
minute. The application checks the matching browser flow and exchanges the
code with the original registered redirect URI. The issuer consumes the code
once across all replicas. Keep both classes' registered callback URLs unchanged.

### Upgrading from domain cookies

1. Roll out v0.2.1 to every replica using the existing configuration. This
   bridge strips both generations of credentials from backend requests and
   responses. Verify all replicas before introducing v0.3.0.
2. Roll out v0.3.0 with the same configuration. New replicas ignore old
   sessions and expire the old class cookies when presented. An in-flight
   login spanning versions can require another navigation. The issuer's
   existing sign-in can establish a fresh application session.
3. Once all replicas run v0.3.0, rename each class's `cookieDomain` to
   `legacyCookieDomain`. Both spellings serve only to expire parent-domain
   cookies on v0.3.0. Use one spelling per class. The setting can be removed
   after the last old cookie lifetime has elapsed.
4. For rollback, restore the old spelling before rolling back to v0.2.1.
   Keep the bridge as the rollback floor while browsers may hold host-only
   cookies. Rolling back resumes the earlier domain-wide session behavior.

For backend stickiness, `gatehouse-bootstrap` also supplies independent
base64-encoded 32-byte `affinity-current` and `affinity-previous` keys. All
replicas watch the same Secret. Gatehouse accepts IDs made with either key and
issues IDs with the current key. To rotate without repinning during propagation,
stage the new key as previous, wait for all replicas to acknowledge the update,
then swap the two keys. Existing unkeyed cookies repin on their next request.
For file-mode sticky backends, set `affinityKeys.current` and optionally
`affinityKeys.previous` on the resolved JSON snapshot using the same encoding.

The generated controller Role permits Lease operations in the Gatehouse
namespace. Keep that namespace and its replica label under operator control.
Gatehouse writes acknowledgements named `gatehouse-ack-<pod>` every ten
seconds. A leader publishes Programmed only when every ready Pod has
acknowledged the current digest in the past 30 seconds.

Use `make generate` after changing policy types or controller permissions.
