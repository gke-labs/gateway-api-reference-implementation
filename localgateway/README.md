# localgateway

`localgateway` implements the Kubernetes Gateway API for homelabs and local clusters. It serves single-label `.local` hostnames, such as `grafana.local` or `vault.local`, over HTTP on the local network without cloud load balancers.

## Architecture

`localgateway` separates control, traffic forwarding, and mDNS publishing into three components:

- **`localgateway` controller (`k8s/controller.yaml`):** The controller runs as an in-cluster Deployment without host networking. It reconciles Gateway API resources, validates listeners, and provisions one host-port data-plane Deployment per Gateway. It serves compiled configurations to data planes over the SPIFFE-authenticated internal API on port 8443 and writes the `localgateway-dns` Secret.
- **Per-Gateway host-port data planes:** The controller creates a Deployment for each Gateway using the Gateway API Reference Implementation (GARI) data-plane image (`gari-controller:latest` by default) in `--dataplane-mode` without `hostNetwork` or elevated capabilities. The Deployment maps the HTTP listener host port to container port `8080`, creates no `Service`, and rolls out with `maxSurge: 0` and `maxUnavailable: 1`. Each Gateway allows at most one HTTP port, and each node hosts at most one Gateway per host port. The controller populates `Gateway.status.addresses` from the `NodeInternalIP` addresses of the nodes running the Gateway's data-plane pods.
- **`localgateway-dns` (`k8s/dns.yaml`):** The mDNS responder runs as a single-replica Deployment with `strategy: Recreate`, `hostNetwork: true`, and `dnsPolicy: ClusterFirstWithHostNet`. Its Role grants read access only to the `localgateway-dns` Secret, and the process opens no listening TCP port. It answers multicast DNS queries on UDP port 5353 (`224.0.0.251:5353` and `[ff02::fb]:5353`) and probes names per RFC 6762 before announcing them. When another host conflicts with a name, it withdraws the name and logs an error. It sends goodbye packets when records change or during shutdown. Stop or move any host `avahi-daemon` or `systemd-resolved` mDNS responder off UDP port 5353 before deploying `localgateway-dns`.

### Listener Rules

- **Single-label `.local` hostnames:** The controller accepts only `<label>.local` hostnames where `<label>` follows RFC 1123. It rejects empty hostnames, wildcards (`*.local`), multi-label `.local` names (`a.b.local`), and non-`.local` domains with `Accepted=False` (`UnsupportedValue`) and `Programmed=False` (`Invalid`).
- **HTTP only:** The controller accepts only HTTP listeners. It rejects non-HTTP listeners with `Accepted=False` (`UnsupportedProtocol`) and `Programmed=False` (`Invalid`).

---

## Homelab Quickstart

### 1. Prerequisites

- A Kubernetes cluster with CNI `hostPort` (portmap) support, such as kubeadm or kind.
- Standard Gateway API CRDs installed:
  ```bash
  kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
  ```

### 2. Deploy localgateway

Deploy the controller, SPIFFE credentials Job, internal API Service, RBAC, and `GatewayClass`:
```bash
kubectl apply -f k8s/controller.yaml
```

Deploy `localgateway-dns` to publish `.local` hostnames over mDNS on the LAN:
```bash
kubectl apply -f k8s/dns.yaml
```

Verify that the controller accepts the `GatewayClass`:
```bash
kubectl get gatewayclass localgateway
```

### 3. Create a Gateway and HTTPRoute

Create an example Gateway serving `grafana.local`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: homelab-gateway
  namespace: default
spec:
  gatewayClassName: localgateway
  listeners:
  - name: http
    port: 80
    protocol: HTTP
    hostname: grafana.local
```

Deploy your application Service and attach an HTTPRoute:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: grafana-route
  namespace: default
spec:
  parentRefs:
  - name: homelab-gateway
  hostnames:
  - grafana.local
  rules:
  - backendRefs:
    - name: grafana-service
      port: 3000
```

Apply the manifests:
```bash
kubectl apply -f gateway.yaml
kubectl apply -f route.yaml
```

### 4. Verify Gateway Status

Inspect the Gateway status to confirm that the controller accepts and programs the listener and assigns node `InternalIP` addresses:
```bash
kubectl get gateway homelab-gateway -o yaml
```

### 5. Test Access

Send an HTTP request to the node's LAN IP with the `.local` host header, or browse `http://grafana.local/` directly from the LAN when `localgateway-dns` runs:
```bash
curl -v -H "Host: grafana.local" http://<NODE_LAN_IP>/
```

---

## Configuration Flags

### `localgateway` Controller

The controller also requires the `POD_NAMESPACE` environment variable.

| Flag | Default | Description |
|---|---|---|
| `--controller-name` | `github.com/gke-labs/gateway-api-reference-implementation/localgateway` | GatewayClass controller name managed by this instance |
| `--dataplane-image` | `$GARI_IMAGE` or `gari-controller:latest` | Container image for per-Gateway data-plane Deployments |
| `--internal-api-bind-address` | `""` (required) | Bind address for the internal API server (for example, `:8443`) |
| `--internal-api-tls-cert-file` | `""` (required) | TLS certificate file for the internal API server |
| `--internal-api-tls-key-file` | `""` (required) | TLS private key file for the internal API server |
| `--metrics-bind-address` | `:8999` | Address for Prometheus metrics |
| `--health-probe-bind-address` | `:8999` | Address for `/readyz` and `/healthz` health probes |
| `--leader-elect` | `false` | Enable leader election |
| `--leader-election-id` | `localgateway-controller` | Lease name used for leader election |

### `localgateway-dns`

| Flag | Default | Description |
|---|---|---|
| `--secret-namespace` | `default` | Namespace of the DNS configuration Secret |
| `--secret-name` | `localgateway-dns` | Name of the DNS configuration Secret |
| `--interface` | `""` | Network interface on which to publish mDNS records |
| `--mdns-port` | `5353` | UDP port for mDNS publishing |
