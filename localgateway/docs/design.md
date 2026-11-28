# Design: localgateway Controller, Data Plane, and DNS

## Summary

`localgateway` separates control, traffic forwarding, and mDNS publishing into three decoupled components:

1. **Controller**: Reconciles Gateway API resources and Secrets, provisions per-Gateway host-port data planes, compiles data-plane configurations, and publishes DNS records to the `localgateway-dns` Secret. It runs as a standard in-cluster Deployment without host networking and exposes no ports outside the cluster.
2. **Gateway data plane**: Serves client traffic on the LAN using the reference implementation's standard per-Gateway data-plane pod (`--dataplane-mode`). It receives and holds only its own Gateway's configuration.
3. **DNS**: Runs `localgateway-dns`, a standalone mDNS responder with host networking. It answers multicast queries for single-label `.local` domains on the LAN, reading only the `localgateway-dns` Secret and watching no Gateways. Its Role names only this one object so the host-network pod gets the smallest permission that works.

**The Core Rule**: No Secret-reading process listens on the host network.

## 1. LAN Exposure: Host Ports vs. Host Networking

The data plane exposes listener ports, such as HTTP on port 80 and HTTPS on port 443 when enabled, to clients on the local network:

- **Host ports (`hostPort`)**: The pod runs in the standard pod network namespace (`hostNetwork: false`). The Deployment maps host ports 80 and 443 to unprivileged container ports (8080 and 8443). The node's CNI portmap plugin forwards incoming LAN traffic directly to the container ports. The container runs as an unprivileged user without `NET_BIND_SERVICE` or root privileges, and the host network stack remains isolated from the proxy process.
- **Host networking (`hostNetwork: true`)**: The pod runs directly in the host network namespace. The proxy process binds directly to host interfaces on ports 80 and 443. Because ports 80 and 443 are privileged (< 1024), the container requires `securityContext.capabilities.add: [NET_BIND_SERVICE]` (and `allowPrivilegeEscalation: true`) or UID 0. Host networking grants the container access to all host network interfaces. Because the data plane holds TLS certificates and private keys, host networking places a key-holding process directly onto the host network.

`localgateway` uses host ports (`hostPort`). Host networking avoids CNI portmap overhead, but it grants host network access to the container, requires elevated capabilities, and places TLS credentials on the host network. Host ports require CNI portmap support, preserve network namespace isolation, need no container capabilities, and uphold credential isolation.

## 2. Several Gateways on One Node

Per-Gateway data-plane pods cannot bind conflicting host ports on a single node:

- **One Gateway per port**: The first Gateway scheduled on a node claims host ports 80 and 443. The Kubernetes scheduler rejects scheduling subsequent data-plane pods that request the same host ports on that node (`HostPortConflict`).
- **An address per Gateway**: Each Gateway binds a distinct secondary IP address on the host network. This requires automated LAN IP allocation and host interface configuration rarely available in homelab environments.
- **Documented limit**: Document a limit of one Gateway per node for standard ports. Multi-node clusters distribute Gateways across nodes using pod anti-affinity.

`localgateway` uses one Gateway per port and documents a limit of one standard Gateway per node. An address per Gateway adds LAN IP management complexity, whereas one Gateway per port relies on `kube-scheduler` for first-come, first-served allocation. When a second Gateway cannot schedule because of a host-port collision, `HostPortAddressProvider` inspects the owned pod's `PodScheduled=False` condition and reports `Programmed=False` with reason `AddressNotUsable` and the scheduler's conflict message.

## 3. Component RBAC and Secret Isolation

Each component receives scoped RBAC:

- **Controller**:
  - `gateway.networking.k8s.io`: Gateway API resources (`get`, `list`, `watch`, `update`, `patch`) and their `/status` subresources (`update`, `patch`).
  - `core`: `secrets`, `services`, `namespaces` (`get`, `list`, `watch`), plus a namespace-scoped Role granting `get`, `create`, `patch`, `delete` on the `localgateway-dns` Secret.
  - `core`: `pods` (`get`, `list`), `nodes` (`get`), and `apps`: `replicasets` (`get`) for uncached data-plane pod and node lookups.
  - `core`: `configmaps` (`get`, `list`, `watch`, `create`, `patch` to distribute the trust bundle into Gateway namespaces).
  - `core`: `serviceaccounts` (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete` for per-Gateway data planes).
  - `apps`: `deployments` (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`).
  - `authentication.k8s.io`: `tokenreviews` (`create` to authenticate data planes).
  - `coordination.k8s.io`: `leases` (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`).
- **Gateway Data Plane**:
  - The data plane receives its configuration from the controller's internal API over a TLS stream. It authenticates to the internal API using its projected ServiceAccount token (`audience: gari-controller`) and validates the controller's TLS certificate against the mounted cluster trust bundle ConfigMap. It requires no Kubernetes RBAC permissions and makes no calls to the Kubernetes API server.
- **DNS (mDNS Responder)**:
  - `core`: `secrets` (`get`, `list`, `watch`) restricted by `resourceNames: ["localgateway-dns"]`.
  - The DNS component is a data plane. The controller computes the DNS records and publishes them in one Secret, `localgateway-dns`, and the DNS component reads that one Secret and nothing else. It watches no Gateways. Because the component runs with host networking, its Role names only this one object so it gets the smallest permission that works.

## 4. What the Data Plane Holds

The data plane holds only its compiled `DataplaneConfig` received from the controller's internal API over a TLS stream. This configuration carries:

- HTTP and HTTPS routing tables (paths, headers, query parameters, backend references).
- TLS certificates and private keys for its own Gateway's listeners.
- Local proxy filter settings (timeouts, client IP preservation).

The data plane has no access to Secrets or Gateway API objects in the Kubernetes API, holds only its own Gateway's configuration in memory, and cannot access host network sockets when using host ports.

## 5. Addresses and Readiness: HostPortAddressProvider

The architecture decouples host-port data-plane provisioning from the reference implementation's default provisioner (`pkg/provisioning/singlepod`). A dedicated address provider, `HostPortAddressProvider`, lives in `localgateway/pkg/hostport` and manages host-port data planes.

### 5.1 Architecture and the Seam

`singlepod.AddressProvider` manages single-replica data-plane infrastructure for a Gateway. By default, it provisions a ServiceAccount, a trust bundle ConfigMap, a Deployment, and a LoadBalancer Service whose ingress address populates `Gateway.status.addresses`.

`HostPortAddressProvider` wraps `singlepod.AddressProvider` rather than decomposing `singlepod` into exported building blocks:

- **Why wrapping**: `singlepod` encapsulates per-Gateway infrastructure (`ServiceAccount`, trust bundle `ConfigMap`), server-side apply (SSA) field management (`FieldManager`), and base container flags (`--dataplane-mode`, `--internal-api-address`). Exposing exported building blocks (`ReconcileServiceAccount`, `ReconcileConfigMap`, `ApplyDeployment`, etc.) would leak singlepod's internal orchestration order and error handling. Wrapping maintains singlepod's integrity as a cohesive provisioning engine while delegating host-port specifics to `HostPortAddressProvider`.
- **Comparison with `gcpgateway`**: `gcpgateway` customizes `singlepod` through narrow options (`WithExtraReadinessGates`, `WithPreStopCommand`, `WithExtraVolumes`, `WithTerminationGracePeriodSeconds`). This fits `gcpgateway` because it operates within the standard Service-backed architecture (using `ClusterIP` Services) and delegates cloud load balancing to an external controller. `HostPortAddressProvider` differs from the Service model by binding directly to node host ports, eliminating the Service, enforcing zero-surge rolling updates, and discovering addresses from the scheduled Node.

To support this without embedding host-port knowledge inside `singlepod`, `singlepod` exposes two general-purpose extension hooks:

1. **`WithNoService()`**: Instructs `singlepod` to skip creating and reconciling a `corev1.Service`.
2. **`WithDeploymentMutator(fn func(deploy *appsv1ac.DeploymentApplyConfiguration, gw *gatewayv1.Gateway, effectiveListeners []*state.EffectiveListener) error)`**: Invoked immediately before `singlepod` applies the Deployment apply configuration. The hook lets the caller mutate container ports, pod template specs, and deployment strategies before server-side apply.

`HostPortAddressProvider` implements `controller.AddressProvider`, `controller.AddressTypeProvider`, and `controller.AddressWatcher`. `SupportedAddressTypes()` returns `nil`, so the controller rejects requested `spec.addresses` with `UnsupportedAddress`. Its `MutateDeployment` hook sets the Deployment strategy to `RollingUpdate` with `maxSurge: 0` and `maxUnavailable: 1` to prevent port-collision deadlocks during rollouts on single-node clusters. The hook also sets `HostPort` on the container ports that `singlepod` creates: `http` maps to the HTTP listener port, `https` and `http3` map to the HTTPS or TLS listener port, and TCP or UDP ports map directly.

When reconciling a Gateway, `HostPortAddressProvider`:
1. Validates listener ports, rejecting configurations that exceed port limits before modifying infrastructure.
2. Delegates underlying resource provisioning (ServiceAccount, trust bundle ConfigMap, Deployment apply) to the wrapped `singlepod.AddressProvider` configured with `WithNoService()` and `MutateDeployment`.
3. Performs uncached queries against the API server to locate scheduled data-plane pods and their Nodes.
4. Computes the Gateway's addresses from the Nodes' `NodeInternalIP` addresses and reports readiness based on pod scheduling and Deployment availability.

### 5.2 The Address Rule

The Gateway's addresses are the internal addresses of every node that runs a data-plane pod the Deployment owns, leaving out pods that have failed, completed, or have no node. A terminating pod holds its host port until it exits, so its node stays in the list until the pod is gone.

#### Data-Plane Pod Invariants

`HostPortAddressProvider` finds all valid data-plane pods matching the following criteria:

1. **Phase filtering**: Ignore pods in `PodFailed` or `PodSucceeded` phase (e.g., evicted or completed pods).
2. **Owner verification**: Verify that the pod belongs to the Gateway's Deployment through owner references. The pod's controller must be a `ReplicaSet` whose controller is the Gateway's Deployment UID. Unowned pods or pods owned by unrelated ReplicaSets are rejected to prevent label spoofing.
3. **Scheduled only**: Ignore pods that have no assigned node (`Spec.NodeName == ""`).
4. **Terminating pods kept**: A terminating pod (`DeletionTimestamp != nil`) continues to bind its host port on its node until the process exits and the pod is removed from the cluster. Therefore, terminating pods remain in the active pod list until deleted.

#### Address and Status Reporting

The Gateway reports addresses and readiness based on the nodes running those pods:

- **When one or more data-plane pods have assigned nodes**:
  - The provider reads each unique assigned Node once by name (`Spec.NodeName`) and collects all addresses with type `corev1.NodeInternalIP`.
  - The addresses are sorted (IPv4 before IPv6, then numerically) and deduplicated.
  - If the Deployment is not yet available (`ReadyReplicas == 0` and `AvailableReplicas == 0`), the Gateway reports the nodes' internal addresses, but sets condition `Programmed=False` with reason `Pending` and message `"Waiting for data-plane deployment to become available"`.
  - When the Deployment is available (at least one ready or available replica), the Gateway reports the nodes' internal addresses with condition `Programmed=True` and reason `Programmed`.
- **While no such pod exists**:
  - When no pod exists, or when all candidate pods are unscheduled, failed, or completed:
  - The Gateway reports **zero addresses** (`addresses: []`).
  - The Gateway sets condition `Programmed=False` with reason `AddressNotAssigned` and message `"Waiting for data-plane deployment to become available"` (or `"Waiting for node address to be assigned to host-port Gateway"` if the Deployment is ready).

### 5.3 Update Triggers, Node Lookups, and RBAC Isolation

#### What Triggers an Update

When a data-plane pod moves to another node:

- The controller watches `appsv1.Deployment` using `handler.EnqueueRequestForOwner(..., &gatewayv1.Gateway{})`.
- The controller does **not** maintain informers or watches for all Pods or Nodes in the cluster.
- When the data-plane pod is scheduled, terminates, or reschedules onto another node, the Kubernetes Deployment controller observes the ReplicaSet and Pod status transitions and updates the Deployment's status (`ReadyReplicas`, `AvailableReplicas`).
- This Deployment status update fires the Deployment watch and enqueues the owning Gateway for reconciliation.

**Node address changes without reschedule (Limit)**: If a node's IP address changes while the data-plane pod remains running on it, no Deployment status change occurs. Because the controller watches Deployments and keeps no watch on Nodes, this address change is not handled immediately. The Gateway retains the previous address until another event reconciles the Gateway (such as a pod restart, reschedule, or Gateway spec change). This is accepted as a limit because node IP addresses rarely change on running nodes in target environments.

#### API Reads for Node Discovery

During reconciliation, `HostPortAddressProvider` reads from the API server using the direct, uncached API reader (`mgr.GetAPIReader()`):

1. **`PodList`**: Lists pods in the Gateway's namespace matching labels `LabelGatewayName` and `LabelAppName`.
2. **`ReplicaSet`**: Reads the candidate pod's controller ReplicaSet by name to verify owner references back to the Deployment.
3. **`Node`**: Reads each assigned Node object directly by name (`Spec.NodeName`) to inspect `status.addresses`.

Using `client.Reader` (uncached GET/LIST) avoids initializing cluster-wide informers or caches for Pods, ReplicaSets, and Nodes, which avoids caching every Pod and Node in the cluster.

#### Scoped RBAC Permissions

Permissions are scoped to the component that needs them:

- **`localgateway-controller`** (`localgateway/k8s/controller.yaml`): Holds read access to Pods, ReplicaSets, and Nodes:
  - `core`: `pods` (`get`, `list`)
  - `apps`: `replicasets` (`get`)
  - `core`: `nodes` (`get`)
  - `apps`: `deployments` (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`)
  - `core`: `serviceaccounts`, `configmaps` (per-Gateway data-plane provisioning)
- **`gari-controller`** (`k8s/controller.yaml`): The default reference implementation controller provisions standard LoadBalancer Services. Its ClusterRole holds no permissions for `pods`, `replicasets`, or `nodes`.

### 5.4 Port Conflicts Between Gateways

Host ports are node-scoped resources. Port conflicts occur in two scenarios:

#### One HTTP and One HTTPS Port Limit

The data-plane container runs an unprivileged proxy process that listens on a single fixed container port for HTTP (`DataPlaneHTTPPort`, 8080) and a single fixed container port for HTTPS (`DataPlaneHTTPSPort`, 8443). The container port mapping translates external host ports to these fixed internal ports. Because all HTTP listeners map to container port 8080 and all HTTPS/TLS listeners map to container port 8443, multiple HTTP listeners on different host ports would collide on the same internal container port, which the single proxy listener and Kubernetes container spec do not support.

Therefore, `HostPortAddressProvider` limits each Gateway to at most one HTTP port and at most one HTTPS port. If a Gateway configures more than one HTTP listener (such as ports 80 and 8080) or more than one HTTPS listener (such as ports 443 and 8443):

- `HostPortAddressProvider` rejects the configuration before calling `singlepod`.
- It reports Gateway condition `Programmed=False` with reason `AddressNotUsable` and message `"host ports allow one HTTP and one HTTPS port"`.
- It creates no Deployment for the invalid configuration.

#### Inter-Gateway Node Port Collision

Two Gateways request the same host port (e.g., both request port 80 or port 443):

- **Multi-node cluster**: `kube-scheduler` detects `HostPortConflict` on the node running the first Gateway's data-plane pod and schedules the second Gateway's pod onto a different node where the host port is free. Both Gateways become `Programmed=True`, each advertising its assigned node's LAN IP address.
- **Single-node cluster (or all nodes occupied)**:
  - The first Gateway schedules successfully, binds the host port, and reports `Programmed=True` with the node's LAN IP.
  - The second Gateway's pod cannot schedule because the requested host port is held by the first Gateway's pod.
  - When the scheduler marks the second Gateway's owned pod `PodScheduled=False` with reason `Unschedulable` and a host-port conflict message, `HostPortAddressProvider` reports `Programmed=False` with reason `AddressNotUsable` and zero addresses. Before the scheduler sets that condition, or for other unschedulable reasons, `HostPortAddressProvider` reports `Programmed=False` with reason `AddressNotAssigned`.
