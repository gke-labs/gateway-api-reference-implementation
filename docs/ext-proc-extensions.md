# Design: Generic HTTPRoute ExtensionRef via CRD ext_proc Annotation

## Context and Goals

Gateway API provides the `ExtensionRef` filter on `HTTPRoute` rules so operators can attach implementation-specific or experimental behaviors without encoding configuration in annotations. Supporting each third-party extension CRD directly in GARI would couple the controller and data plane to external schemas and release cycles.

This document defines a minimal v1 mechanism that lets GARI execute arbitrary third-party `ExtensionRef` filters without knowing their CRD schemas. An extension's `CustomResourceDefinition` advertises a Kubernetes `Service` and port in an annotation. That `Service` implements Envoy's `ext_proc` gRPC protocol (`envoy.service.ext_proc.v3.ExternalProcessor`). GARI reads the CRD annotation through its existing CRD watch (`CRDView`), resolves the target `Service` and any `BackendTLSPolicy`, compiles the target into `DataplaneConfig`, and invokes `ext_proc` from `pkg/proxy`.

This design complements in-process path-template redirects (which handle declarative redirects without an extra network hop) by proving end-to-end that any Gateway API implementation can run unknown extensions—such as custom regex redirectors, `?go-get=1` HTML responders, header enrichment, or policy checks—over a standard protocol.

### Terms

- **Extension CRD:** A `CustomResourceDefinition` whose metadata carries the `gateway.gke-labs.io/ext-proc-service` annotation.
- **Extension object:** The Kubernetes CR instance named by an `HTTPRoute` filter's `extensionRef` (`LocalObjectReference`), located in the `HTTPRoute`'s namespace.
- **External processor (`ext_proc`):** A gRPC server implementing `envoy.service.ext_proc.v3.ExternalProcessor` that inspects and mutates HTTP requests or returns immediate HTTP responses.

### Scope of v1

v1 targets the smallest surface needed to run out-of-process `ExtensionRef` filters end-to-end:

- Discovery from a single CRD annotation via `CRDView`.
- Standard Gateway API backend transport (`h2c` default, TLS via `BackendTLSPolicy`, mTLS via `Gateway.spec.tls.backend.clientCertificateRef`).
- Request-headers-only `ext_proc` v3 (`ImmediateResponse` and `RequestHeadersResponse`), fail-closed, with fixed default timeout and size caps.
- `HTTPRoute` rule-level `filters[].type: ExtensionRef`.

Heavier capabilities—including per-object status discovery, SPIFFE-by-default mTLS, `FailOpen`, custom timeouts, and body streaming—belong in Future Improvements (Section 6).

## Design Invariants

- **Cluster-admin-controlled discovery.** Discovery comes solely from annotations on `CustomResourceDefinition` objects, which only cluster administrators can create or modify. Tenants cannot steer data planes to arbitrary cluster endpoints through `HTTPRoute` or CR status writes.
- **Service-only addressing.** The CRD annotation accepts only `<namespace>/<service>:<port>` with a numeric port. The controller rejects raw IPs, hostnames, URLs, and `ExternalName` Services so an extension cannot direct data planes to metadata servers, loopback addresses, or external hosts.
- **No dynamic CR watches or tenant-data RBAC.** GARI reads CRD metadata only and does not watch extension CR instances. The extension's own controller watches its CRs and serves them from its `ext_proc` server.
- **Fail-closed default.** Unresolved `ExtensionRef` rules return HTTP `500`. Request-time `ext_proc` failures (timeouts, transport errors, or invalid responses) fail closed with HTTP `504`, `502`, or `500`.
- **Bounded request-path work.** Every `ext_proc` call runs under a bounded per-call timeout clamped by the rule's `timeouts.request` deadline. The proxy also caps `ImmediateResponse` body sizes and header mutation counts.
- **No API server calls on the data plane.** The controller resolves CRD annotations, `Service` targets, and `BackendTLSPolicy` into `DataplaneConfig`. Data planes do not query the Kubernetes API server.

## 1. Discovery Contract

### 1.1 CRD Annotation Format

An extension opts into GARI discovery by setting a single annotation on its `CustomResourceDefinition`:

```yaml
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: vanityredirects.redirect.k8s.io
  annotations:
    gateway.gke-labs.io/ext-proc-service: redirect-system/k8s-redirect-extproc:9001
```

Validation rules:

- **Syntax:** `<namespace>/<service>:<port>`, where `<namespace>` and `<service>` are valid Kubernetes DNS labels and `<port>` is an integer from `1` to `65535`.
- **Service validation:** The referenced `Service` must exist in `State`, must not be `ExternalName`, and must declare the referenced port. The controller resolves it to its cluster DNS name (`<service>.<namespace>.svc.cluster.local`) and port.
- **Why a CRD annotation instead of per-object `status` in v1:** GARI already watches CRDs through `CRDView`. Reading the endpoint from CRD metadata avoids dynamic unstructured CR informers, extension-CR RBAC, aggregated `ClusterRole` splitting in `k8s/controller.yaml`, and two-hop `ReferenceGrant` machinery, because only cluster administrators can create or annotate CRDs.

**Trade-off:** Because GARI does not watch extension CR instances, GARI cannot detect whether the specific object named in `extensionRef.name` exists or is ready in the `HTTPRoute`'s namespace. `ResolvedRefs` validates that the CRD exists, carries a valid annotation, and resolves to a valid `Service`; missing or invalid CR instances are handled by the `ext_proc` server at request time (for example, returning HTTP `500` or `404` via `ImmediateResponse`).

**Beyond the Gateway API specification:** Gateway API leaves `ExtensionRef` semantics implementation-specific and defines no discovery annotation. The `gateway.gke-labs.io/ext-proc-service` annotation is a minimal GARI convention that any Gateway API implementation can adopt.

### 1.2 Per-Object Context for Shared Processors

One `ext_proc` Service handles all CR instances of that CRD across namespaces. To tell the processor which CR instance triggered a request, `pkg/proxy` attaches a protobuf `Struct` in `ProcessingRequest.attributes` under `"gateway.gke-labs.io/ext_proc"`:

```json
{
  "extension.group": "redirect.k8s.io",
  "extension.kind": "VanityRedirect",
  "extension.namespace": "k8s-io",
  "extension.name": "git-k8s-io",
  "route.namespace": "k8s-io",
  "route.name": "git-k8s-io",
  "route.rule_name": "vanity-redirects"
}
```

Because the data plane constructs these attributes from compiled `DataplaneConfig`, untrusted HTTP clients cannot spoof them. The `ext_proc` server looks up `(extension.namespace, extension.name)` in its own informer cache.

### 1.3 HTTPRoute Conditions (`Accepted` and `ResolvedRefs`)

GARI separates structural route validity (`Accepted`) from reference resolution (`ResolvedRefs`). When resolution fails, `Accepted` remains `True` (assuming valid structure and parent attachment), `ResolvedRefs` becomes `False`, and the matched rule returns HTTP `500`.

| Scenario | `Accepted` | `ResolvedRefs` | Reason | Proxy Behavior |
| --- | --- | --- | --- | --- |
| `type: ExtensionRef` with missing `extensionRef`, `kind`, or `name` | `False` | unchanged | `UnsupportedValue` | Rule returns `500` |
| `ExtensionRef` combined with `RequestRedirect` in the same rule | `False` | unchanged | `IncompatibleFilters` | Rule returns `500` |
| Extension CRD not installed or missing `ext-proc-service` annotation | `True` | `False` | `InvalidKind` | Rule returns `500` |
| Malformed `ext-proc-service` annotation or `ExternalName` Service | `True` | `False` | `InvalidExtensionRef` | Rule returns `500` |
| Target `Service` or declared port missing | `True` | `False` | `BackendNotFound` | Rule returns `500` |
| Target `Service` has an invalid `BackendTLSPolicy` | `True` | `False` | `BackendTLSPolicy` error | Rule returns `500` |
| Valid CRD annotation and resolved `Service` | `True` | `True` | `ResolvedRefs` | Invokes `ext_proc` |

**Beyond the Gateway API specification:** Gateway API v1 defines `InvalidKind`, `BackendNotFound`, `UnsupportedValue`, and `IncompatibleFilters`, but defines no dedicated reason for a malformed extension endpoint annotation. GARI uses `InvalidExtensionRef` with an actionable condition message.

An `HTTPRoute` rule with an `ExtensionRef` filter and no `backendRefs` is valid because extensions such as redirectors and `?go-get=1` responders answer directly with `ImmediateResponse`.

## 2. Security, Transport, and Limits

### 2.1 Trust Boundary

Because only cluster administrators can install or annotate CRDs, a namespace tenant writing an `HTTPRoute` can invoke only extensions explicitly registered on cluster CRDs. Because `HTTPRoute` uses `LocalObjectReference`, a tenant can reference only CR names within its own namespace; the data plane passes that namespace in `ProcessingRequest.attributes` so the `ext_proc` server enforces tenant isolation using the CR in that namespace. Rejecting raw IPs, URLs, and `ExternalName` Services prevents DNS or address-based SSRF even if a CRD annotation is misconfigured.

To observe extension CRD annotations via `CRDView`, the controller requires read (`get`, `list`, `watch`) access to `customresourcedefinitions` (cluster schema metadata only, not CR instances or Secrets).

### 2.2 Transport and Authentication

v1 treats an `ext_proc` `Service` like any other Gateway API backend `Service`, matching Envoy Gateway, kgateway, and Gateway API Inference Extension:

- **Default plaintext `h2c`:** When no `BackendTLSPolicy` targets the `ext_proc` `Service`, `pkg/proxy` dials plaintext HTTP/2 (`h2c`).
- **Server TLS via `BackendTLSPolicy`:** Creating a `BackendTLSPolicy` targeting the `ext_proc` `Service` (and optional port `sectionName`) enables TLS automatically using GARI's existing `BackendTLSPolicy` compiler—supporting custom CA ConfigMaps, system roots, hostname verification, and URI SANs.
- **Client mTLS via `Gateway`:** Configuring `Gateway.spec.tls.backend.clientCertificateRef` presents that client certificate on TLS `ext_proc` connections automatically, reusing GARI's existing backend client certificate wiring.

### 2.3 Timeouts, Failure Behavior, and Resource Caps

- **Timeout:** Each `ext_proc` call runs under a bounded default timeout (for example, `200ms`), clamped by the remaining `HTTPRoute` rule `timeouts.request` deadline if shorter.
- **Fail-closed:** Deadlines return HTTP `504 Gateway Timeout`. Transport errors, gRPC errors, unexpected EOF, or malformed responses return HTTP `502 Bad Gateway` (or `500` for invalid header mutations). The proxy logs diagnostic details (including `ImmediateResponse.details`) and does not expose internal gRPC errors to clients unless debug error responses are enabled.
- **Response and header bounds:** The proxy caps `ImmediateResponse.body` at `1 MiB` (via gRPC receive limit and length check), caps header mutations per response (for example, 100), validates header names and values against RFC 9110 rules to prevent CRLF injection, and rejects hop-by-hop headers (`Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade`, `Proxy-Connection`, `TE`) in `HeaderMutation`.

## 3. Data-Plane Execution (`pkg/proxy`)

### 3.1 Protocol Surface and Execution Model

Envoy's `ext_proc` service exposes one bidirectional streaming RPC: `Process(stream ProcessingRequest) returns (stream ProcessingResponse)`.

v1 runs **request headers only**:

1. `pkg/proxy` opens a `Process` stream on the pooled gRPC connection for the target `Service`.
2. It sends one `ProcessingRequest` carrying `request_headers` (`:method`, `:scheme`, `:authority`, `:path` with raw query, lowercased incoming HTTP headers using `raw_value`, and `end_of_stream`) plus the `"gateway.gke-labs.io/ext_proc"` attributes `Struct`, then closes the send side immediately.
3. It reads one `ProcessingResponse` and closes the stream.

**Why headers-only first:** Redirects, `?go-get=1` HTML responses, auth checks, and header or path rewrites need only request headers. Deferring body streaming avoids memory buffering, preserves streaming responses (SSE, WebSockets, and chunked bodies), and avoids bidirectional flow-control complexity.

### 3.2 Handling `ProcessingResponse`

- **`ImmediateResponse`:** Validates the status code (`100` to `599`), applies `headers` (`set_headers` and `remove_headers`), strips hop-by-hop headers, applies rule-level `CORS` and `ResponseHeaderModifier`, writes the status and `body`, and short-circuits remaining filters, mirrors, and backends. This covers both `301`/`302`/`307`/`308` redirects (`Location` header) and synthetic responses such as `?go-get=1` HTML (`200 OK`).
- **`RequestHeadersResponse`:**
  - `CONTINUE` proceeds. `pkg/proxy` rejects `CONTINUE_AND_REPLACE` in v1 because body streaming is disabled.
  - `remove_headers` deletes matching headers case-insensitively and rejects attempts to remove pseudo-headers.
  - `set_headers` honors `append_action` (`APPEND_IF_EXISTS_OR_ADD`, `OVERWRITE_IF_EXISTS_OR_ADD` default, `ADD_IF_ABSENT`, `OVERWRITE_IF_EXISTS`).
  - `:path` mutation updates the request path and raw query after validating it starts with `/`, contains no CR/LF, and passes path normalization.
  - `:authority` mutation updates the request `Host` header and marks the host as explicitly rewritten for backend forwarding.
  - `pkg/proxy` rejects `:method` and `:scheme` mutations in v1 to prevent request smuggling or protocol mismatch.
  - `pkg/proxy` ignores `clear_route_cache` in v1 because route selection is final.

### 3.3 Request-Processing Pipeline and Connection Lifecycle

For a matched `HTTPRoute` rule, the data plane executes stages in this order:

1. **CORS preflight:** Answers `OPTIONS` preflight requests first, matching existing behavior.
2. **Compiled rule errors and static redirects:** Returns HTTP `500` for unresolved rules or answers static `RequestRedirect` rules. The compiler rejects combining `ExtensionRef` and `RequestRedirect` in the same rule (`IncompatibleFilters`).
3. **Client connection-header stripping:** Strips hop-by-hop headers named by the client's `Connection` header so clients cannot strip gateway- or filter-added headers.
4. **`ExtensionRef` chain (declaration order):** Invokes each `ext_proc` filter sequentially. Any `ImmediateResponse` applies rule-level `CORS` and `ResponseHeaderModifier`, writes the response, and terminates processing. Otherwise, mutations take effect before the next filter runs.
5. **Rule-level `URLRewrite` and `RequestHeaderModifier`:** Applies built-in request mutations after `ext_proc`.
6. **Request mirroring:** Mirrors requests using post-`ext_proc` headers and path, and skips mirroring if `ext_proc` returned an `ImmediateResponse`.
7. **Backend forwarding:** Selects a backend, applies backend-level filters, and forwards the request. If a rule has no `backendRefs` and all `ext_proc` filters return `CONTINUE`, the proxy returns HTTP `500`.

**Trade-off:** Running `ExtensionRef` before `URLRewrite` and `RequestHeaderModifier` ensures redirectors and auth filters see the normalized client path and host, and prevents extensions from stripping gateway-enforced headers. The trade-off is that a route cannot use `RequestHeaderModifier` to pass metadata to `ext_proc`; instead, `ext_proc` receives structured extension and route identity via `ProcessingRequest.attributes`.

Connection and certificate lifecycle invariants:

- **Connection reuse:** `pkg/proxy` pools one gRPC client connection per distinct `(host, port, TLS configuration)` target so each HTTP request opens a lightweight HTTP/2 stream.
- **Reload eviction:** On every `DataplaneConfig` update, `pkg/proxy` closes and evicts pooled gRPC connections no longer referenced by any active rule.
- **Certificate deduplication:** `DataplaneConfig` reuses its content-addressed certificate map to wire Gateway backend client certificates into `ext_proc` TLS configurations without duplicating key material.

## 4. Validation Scenario: `k8s.io` Vanity Redirector

The `k8s.io` vanity redirector workload requires ordered path-capture redirects and `?go-get=1` Go import HTML on the same Gateway and hostnames:

- Ordered captures: `git.k8s.io/<repo>` (`^/([^/]*)/?$`) before `git.k8s.io/<repo>/<path>` (`^/([^/]*)/(.*)$`)
- Optional suffix captures: `sbom.k8s.io/<ver>/release.sig` -> `https://dl.k8s.io/release/<ver>/kubernetes-release.spdx.sig`
- Capture into pre-encoded query strings: `go.k8s.io/owners/<user>` -> `https://cs.k8s.io/?q=<user>&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos=`
- Captures across path and `#fragment`: `rel.k8s.io/v1.32/retro` -> `https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md#retro`
- Trailing-slash sensitivity: `ci-test.k8s.io/e2e/` vs `ci-test.k8s.io/e2e/file`
- `?go-get=1` HTML (`<meta name="go-import" ...>`) coexisting with redirects on `HTTPRoute`

An out-of-process extension deploys `redirect-system/k8s-redirect-extproc:9001` and installs `VanityRedirect` and `GoGetResponder` CRDs annotated with `gateway.gke-labs.io/ext-proc-service: redirect-system/k8s-redirect-extproc:9001`. The extension controller watches those CRs directly; GARI knows nothing about their schemas.

Two coexistence patterns work cleanly on `HTTPRoute`:

**Pattern A: `HTTPRoute` query-parameter precedence routes `?go-get=1` separately.** Because Gateway API ranks query-parameter matches ahead of path-only matches, `?go-get=1` hits a `GoGetResponder` `ExtensionRef` (or standard `Service` backend) returning `200 OK` HTML, while other paths hit `VanityRedirect` returning ordered `301`/`302` `ImmediateResponse` redirects:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: git-k8s-io
  namespace: k8s-io
spec:
  parentRefs: [{ name: k8s-io-gateway }]
  hostnames: [git.k8s.io]
  rules:
    - name: go-get
      matches:
        - path: { type: PathPrefix, value: / }
          queryParams: [{ name: go-get, value: "1" }]
      filters:
        - type: ExtensionRef
          extensionRef: { group: redirect.k8s.io, kind: GoGetResponder, name: k8s-go-get }
    - name: vanity-redirects
      matches:
        - path: { type: PathPrefix, value: / }
      filters:
        - type: ExtensionRef
          extensionRef: { group: redirect.k8s.io, kind: VanityRedirect, name: git-k8s-io }
```

**Pattern B: Single `ext_proc` with fallback `backendRefs`.** For hostnames serving both redirects and static files, one rule attaches both `ExtensionRef` and `backendRefs`. The processor returns `ImmediateResponse` for `?go-get=1` or matched redirects and returns `CONTINUE` for unmatched paths so GARI forwards them to the fallback backend.

## 5. Implementation Breakdown

Each follow-up issue represents one idea (~200 non-test lines each), ordered by dependency:

1. **Issue 1 — CRD annotation discovery and `HTTPRoute` `ExtensionRef` compilation (`pkg/controller`, `pkg/state`).**
   - Goal: Surface `gateway.gke-labs.io/ext-proc-service` annotations from `CRDView` into `State`, validate syntax and reject `ExternalName` Services, resolve `Service` and `BackendTLSPolicy` targets, and compute `Accepted`/`ResolvedRefs` conditions.
   - Acceptance: Unit tests cover every condition row in Section 1.3, including rules without `backendRefs`, and CRD annotation updates trigger state recomputation.
2. **Issue 2 — Headers-only `ext_proc` v3 gRPC client and connection pool (`pkg/proxy`).**
   - Goal: Add the `envoy.service.ext_proc.v3.ExternalProcessor` client, pooled gRPC connections (`h2c` default plus `BackendTLSPolicy`/client-cert TLS), per-call deadlines, `ImmediateResponse` size/status caps, and `HeaderMutation` validation.
   - Acceptance: Unit tests against an in-process fake `ext_proc` server verify `ImmediateResponse`, header/`:path`/`:authority` mutations, timeouts, and malformed responses.
3. **Issue 3 — `DataplaneConfig` serialization and proxy filter pipeline wiring (`pkg/state`, `pkg/proxy`).**
   - Goal: Serialize compiled `ext_proc` targets (with deduplicated client certs) in `DataplaneConfig`, execute `ExtensionRef` chains in the Section 3.3 pipeline order with fail-closed semantics, and evict unused gRPC connections on config reload.
   - Acceptance: Unit tests verify filter ordering, rules with and without `backendRefs`, mirroring suppression on `ImmediateResponse`, and reload eviction.
4. **Issue 4 — End-to-end validation with an out-of-process `k8s.io` redirector (`tests/e2e`).**
   - Goal: Deploy a sample annotated extension CRD and out-of-process `ext_proc` server verifying CRD annotation discovery, ordered `k8s.io` redirects (captures into path, query, and `#fragment`, plus trailing-slash ordering), `?go-get=1` coexistence with `HTTPRoute`, and fail-closed timeout behavior.

## 6. Future Improvements

Once v1 proves end-to-end generic `ExtensionRef` execution, the following extensions can layer on incrementally:

- **SPIFFE-by-default TLS and workload identity:** Verify `ext_proc` servers against GARI's cluster SPIFFE trust bundle (`spiffe/`) by default, present per-Gateway X.509-SVIDs for mTLS once multi-namespace SVID issuance lands, optionally gate plaintext `h2c` via `appProtocol` and a controller flag (such as `--allow-insecure-ext-proc`), or support projected `ServiceAccount` token authentication.
- **Per-object status discovery and aggregated RBAC:** Allow extension CR instances to publish per-object `ext_proc` endpoints and `Ready` conditions in `status` (with two-hop `ReferenceGrant` authorization and opt-in aggregated `ClusterRole` RBAC for extension CRDs) so `ResolvedRefs` reflects per-instance existence and readiness.
- **Cluster-scoped mapping CRD override:** Let cluster administrators bind a `(group, kind)` to an `ext_proc` `Service` via a cluster-scoped mapping CRD when an upstream third-party CRD cannot be annotated directly.
- **Configurable failure mode and timeouts:** Support per-extension `FailOpen` opt-in and bounded custom timeouts where appropriate (for example, non-security enrichment filters).
- **Broader `ext_proc` and Gateway API phases:** Add `ResponseHeaders` processing, bounded `RequestBody`/`ResponseBody` streaming, `ExtensionRef` on `backendRefs[].filters` and `GRPCRoute`, and bounded `clear_route_cache` re-routing.

## Open Questions

- **Protobuf dependency vs minimal stubs.** Import `github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3` directly, or generate wire-compatible stubs from a minimal `.proto` subset via `ap tool protoc` to keep `go.mod` small?
- **Annotation naming.** Confirm `gateway.gke-labs.io/ext-proc-service` as the initial annotation key and whether it should align with any upstream Gateway API extension discovery convention.
- **CRD watch RBAC scope.** `k8s/controller.yaml` currently scopes `customresourcedefinitions` reads via `resourceNames` for Gateway API CRDs. Confirm whether widening `customresourcedefinitions` `get`/`list`/`watch` to all CRDs (metadata only) is acceptable for the controller `ClusterRole`.
