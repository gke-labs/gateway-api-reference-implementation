// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gari

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/concurrent"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/controller"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/dataplane/push"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxy"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxyproto"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
)

var setupLog = ctrl.Log.WithName("gari")

// AddressProvider returns the addresses to report in Gateway.status.addresses.
// An empty result means the address is not assigned yet.
type AddressProvider = controller.AddressProvider

// AddressWatcher is an optional interface an AddressProvider can implement
// to register custom watches with the Gateway controller.
type AddressWatcher = controller.AddressWatcher

// AddressTypeProvider is an optional interface an AddressProvider can implement
// to declare which address types it supports for requested addresses (spec.addresses).
type AddressTypeProvider = controller.AddressTypeProvider

// GatewayStatusHook is an optional hook called by GARI's Gateway reconciler after computing
// the desired status and before writing it to the API server.
type GatewayStatusHook = controller.GatewayStatusHook

// CertificateSourceOptionKey is the tls.options key used to select a certificate source for a listener.
const CertificateSourceOptionKey = controller.CertificateSourceOptionKey

// CertificateResult contains the resolved certificates and condition details for a listener.
type CertificateResult = controller.CertificateResult

// CertificateSource supplies TLS certificates for a Gateway's listeners.
// Implementations must be non-blocking and must not modify gw or listener (they are shared State objects).
type CertificateSource = controller.CertificateSource

// TriggerableCertificateSource is an optional interface that a CertificateSource can implement
// to receive a trigger callback when registered with GARI.
type TriggerableCertificateSource = controller.TriggerableCertificateSource

// SecretsCertificateSource resolves certificates from Secret references specified in listener.TLS.CertificateRefs.
type SecretsCertificateSource = controller.SecretsCertificateSource

// DefaultScheme creates a new runtime.Scheme initialized with client-go and Gateway API schemes.
func DefaultScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1beta1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1alpha2.AddToScheme(scheme))
	return scheme
}

// Options contains configuration for running GARI.
type Options struct {
	// RestConfig is the Kubernetes client REST configuration.
	// If nil and Manager is nil, ctrl.GetConfig() will be called.
	RestConfig *rest.Config

	// Scheme is the runtime.Scheme. If nil, DefaultScheme() is used.
	Scheme *runtime.Scheme

	// ControllerName is the GatewayClass controller name managed by this instance.
	// Defaults to controller.DefaultControllerName.
	ControllerName string

	// MetricsAddr is the address the metrics endpoint binds to.
	// Defaults to ":8999". Set to "0" or empty to disable metrics.
	MetricsAddr string

	// HealthProbeBindAddress is the address the health probe endpoint binds to.
	// Defaults to ":8999". If configured to the same port as MetricsAddr, health checks
	// and metrics share a single listener. Set to a separate host:port to serve health probes
	// from a separate server, or "0" to disable.
	HealthProbeBindAddress string

	// ProxyAddr is the address the HTTP proxy server binds to.
	// Defaults to ":8080". Ignored if HTTPListener is provided.
	ProxyAddr string

	// ProxyHTTPSAddr is the address the HTTPS proxy server binds to.
	// Defaults to ":8443". Ignored if HTTPSListener is provided.
	ProxyHTTPSAddr string

	// ProxyHTTP3Addr is the UDP address the HTTP/3 proxy server binds to.
	// Defaults to "" (disabled). Ignored if HTTP3PacketConn is provided.
	ProxyHTTP3Addr string

	// ProxyHTTP3AdvertisedPort is the port advertised in Alt-Svc headers on HTTPS responses.
	// If 0, the port is inferred from the HTTP/3 listener address.
	ProxyHTTP3AdvertisedPort int

	// HTTP3PacketConn is an optional custom net.PacketConn for the HTTP/3 proxy server.
	// If set, ProxyHTTP3Addr is ignored.
	HTTP3PacketConn net.PacketConn

	// HTTP3QUICConfig is an optional custom QUIC configuration for the HTTP/3 proxy server.
	HTTP3QUICConfig *quic.Config

	// EnableH2C enables HTTP/2 Cleartext (H2C) support on the HTTP proxy server.
	EnableH2C bool

	// ForwardedForMode specifies how the X-Forwarded-For header is handled: "append" or "replace".
	// Defaults to "append".
	ForwardedForMode proxy.ForwardedForMode

	// LeaderElection enables leader election for the controller manager.
	LeaderElection bool

	// LeaderElectionID is the ID used for leader election.
	// Defaults to "gateway-api-reference-implementation".
	LeaderElectionID string

	// HTTPListener is an optional custom net.Listener for the HTTP proxy server.
	// If set, ProxyAddr is ignored.
	HTTPListener net.Listener

	// HTTPSListener is an optional custom net.Listener for the HTTPS proxy server.
	// If set, ProxyHTTPSAddr is ignored.
	HTTPSListener net.Listener

	// DefaultCertificate is an optional default fallback TLS certificate for the HTTPS proxy.
	// If nil, a self-signed certificate will be automatically generated.
	DefaultCertificate *tls.Certificate

	// OnGatewaysUpdate is an optional hook invoked whenever configuration is pushed
	// to the proxy with the currently resolved Gateways.
	OnGatewaysUpdate func(gateways []*gatewayv1.Gateway)

	// AddressProvider is an optional hook that returns addresses to report in Gateway.status.addresses.
	// If nil or returns no addresses, Gateways report Programmed=False with reason AddressNotAssigned.
	AddressProvider AddressProvider

	// GatewayFilter is an optional filter func restricting which Gateways this instance serves.
	// If set, only Gateways for which GatewayFilter returns true are reconciled and served.
	GatewayFilter func(gw *gatewayv1.Gateway) bool

	// DisableStatusUpdates disables writing status back to the Kubernetes API.
	// Useful for data-plane instances where the control-plane controller owns status reporting.
	DisableStatusUpdates bool

	// CertificateSources is an optional map of named CertificateSource implementations
	// for Gateway TLS listeners configured with tls.options[gateway.gke-labs.io/certificate-source].
	CertificateSources map[string]CertificateSource

	// ListenerValidator is an optional hook to validate listener specifications.
	// If it returns conditions, they are applied to the listener.
	ListenerValidator state.ListenerValidator

	// Manager is an optional controller-runtime manager. If provided, New will
	// register reconcilers with it instead of creating a new manager.
	Manager ctrl.Manager

	// DataplaneMode runs in data-plane mode serving a single Gateway.
	// In this mode, the instance watches only its per-Gateway configuration Secret
	// and applies updates directly to the proxy, without running state computation.
	DataplaneMode bool

	// DataplaneGatewayNamespace is the namespace of the Gateway in DataplaneMode.
	DataplaneGatewayNamespace string

	// DataplaneGatewayName is the name of the Gateway in DataplaneMode.
	DataplaneGatewayName string

	// UDPIdleTimeout is the idle timeout for UDP sessions.
	// Defaults to 60s.
	UDPIdleTimeout time.Duration

	// UDPMaxSessions is the maximum number of concurrent UDP sessions per listener.
	// Defaults to 10000.
	UDPMaxSessions int

	// ReadHeaderTimeout is the amount of time allowed to read request headers on HTTP and HTTPS servers.
	// Defaults to 10s.
	ReadHeaderTimeout time.Duration

	// ReadTimeout is the maximum duration for reading the entire request, including the body.
	// Defaults to 0 (disabled).
	ReadTimeout time.Duration

	// BodyReadTimeout is the maximum duration allowed between read progress while reading a request body.
	// Defaults to 5m (proxy.DefaultBodyReadTimeout).
	BodyReadTimeout time.Duration

	// WriteTimeout is the maximum duration before timing out writes of the response.
	// Defaults to 0 (disabled).
	WriteTimeout time.Duration

	// IdleTimeout is the maximum amount of time to wait for the next request when keep-alives are enabled.
	// Defaults to 60s.
	IdleTimeout time.Duration

	// TCPIdleTimeout is the idle timeout for spliced TCP and TLS passthrough connections.
	// Defaults to 0 (disabled).
	TCPIdleTimeout time.Duration

	// TCPMaxConnections is the maximum number of concurrent TCP connections per listener.
	// Defaults to 10000.
	TCPMaxConnections int

	// AllowedSourceCIDRs is an optional list of CIDRs permitted to connect to HTTP and HTTPS listeners.
	// Connections from outside these CIDRs are closed immediately before TLS.
	AllowedSourceCIDRs []string

	// ProxyProtocol enables PROXY protocol parsing on HTTP and HTTPS listeners when set to "enabled".
	ProxyProtocol string

	// ProxyProtocolTrustedCIDRs is an optional list of CIDRs from which PROXY headers are parsed.
	// If a connection's source IP is not in this list, PROXY headers are not honoured.
	ProxyProtocolTrustedCIDRs []string

	// DrainSentinelPath is the file path checked for connection draining.
	// If the file exists, the readyz probe reports draining (HTTP 503).
	// Disabled if empty (default).
	DrainSentinelPath string

	// DebugErrorResponses enables verbose error messages in unmatched responses.
	DebugErrorResponses bool

	// GatewayStatusHook is an optional hook called by GARI's Gateway reconciler after computing
	// the desired status and before writing it to the API server.
	// The hook receives a deep copy of the desired status and may adjust Programmed
	// (status, reason, and message) and addresses, downgrade Accepted to False,
	// and add its own condition types. The gw parameter must not be modified.
	// GARI retains ownership of Accepted (other than downgrading), listener conditions,
	// and other core status fields.
	GatewayStatusHook GatewayStatusHook

	// InternalAPIBindAddress is the address the internal API server binds to.
	// Defaults to "" (disabled). Ignored if InternalAPIListener is provided.
	InternalAPIBindAddress string

	// InternalAPITLSCertFile is the path to the TLS server certificate file for the internal API server.
	InternalAPITLSCertFile string

	// InternalAPITLSKeyFile is the path to the TLS server private key file for the internal API server.
	InternalAPITLSKeyFile string

	// InternalAPITLSConfig is an optional custom TLS configuration for the internal API server.
	InternalAPITLSConfig *tls.Config

	// InternalAPIListener is an optional custom net.Listener for the internal API server.
	// If set, InternalAPIBindAddress is ignored.
	InternalAPIListener net.Listener

	// PushTokenReviewer is an optional custom token reviewer for the push server.
	// If nil and push is enabled, a KubeTokenReviewer is created targeting the
	// Kubernetes TokenReview API with the gari-controller audience (push.DefaultAudience).
	PushTokenReviewer push.TokenReviewer

	// InternalAPIAddress is the host and port of the controller's internal API Service.
	// When configured in data-plane mode, the data plane receives configuration pushed from
	// the controller over a gRPC stream rather than watching a Secret.
	InternalAPIAddress string

	// InternalAPICAFile is the path to the trust bundle that verifies the controller's certificate.
	InternalAPICAFile string

	// InternalAPITokenFile is the path to the projected ServiceAccount token for data-plane identity.
	InternalAPITokenFile string

	// SetupWithManager is an optional callback called after the controller-runtime Manager
	// is created, allowing callers to register additional reconcilers or runnables before
	// the manager starts. If non-nil, it is passed the manager and the GARI Server.
	SetupWithManager func(mgr ctrl.Manager, s *Server) error
}

// ErrDraining indicates that the server is draining connections.
var ErrDraining = errors.New("draining")

// DefaultOptions returns standard default options for GARI.
func DefaultOptions() Options {
	return Options{
		ControllerName:         controller.DefaultControllerName,
		MetricsAddr:            fmt.Sprintf(":%d", state.DataPlaneHealthProbePort),
		HealthProbeBindAddress: fmt.Sprintf(":%d", state.DataPlaneHealthProbePort),
		ProxyAddr:              fmt.Sprintf(":%d", state.DataPlaneHTTPPort),
		ProxyHTTPSAddr:         fmt.Sprintf(":%d", state.DataPlaneHTTPSPort),
		LeaderElectionID:       "gateway-api-reference-implementation",
		UDPIdleTimeout:         proxy.DefaultUDPIdleTimeout,
		UDPMaxSessions:         proxy.DefaultUDPMaxSessions,
		BodyReadTimeout:        proxy.DefaultBodyReadTimeout,
		ReadHeaderTimeout:      10 * time.Second,
		IdleTimeout:            60 * time.Second,
		TCPIdleTimeout:         proxy.DefaultTCPIdleTimeout,
		TCPMaxConnections:      proxy.DefaultTCPMaxConnections,
		ForwardedForMode:       proxy.ForwardedForModeAppend,
		DrainSentinelPath:      "",
	}
}

func (o *Options) complete() error {
	if o.ControllerName == "" {
		o.ControllerName = controller.DefaultControllerName
	}
	if o.Scheme == nil {
		o.Scheme = DefaultScheme()
	}
	if o.LeaderElectionID == "" {
		o.LeaderElectionID = "gateway-api-reference-implementation"
	}
	if o.UDPIdleTimeout <= 0 {
		o.UDPIdleTimeout = proxy.DefaultUDPIdleTimeout
	}
	if o.UDPMaxSessions <= 0 {
		o.UDPMaxSessions = proxy.DefaultUDPMaxSessions
	}
	if o.ReadHeaderTimeout == 0 {
		o.ReadHeaderTimeout = 10 * time.Second
	}
	if o.IdleTimeout == 0 {
		o.IdleTimeout = 60 * time.Second
	}
	if o.TCPMaxConnections == 0 {
		o.TCPMaxConnections = proxy.DefaultTCPMaxConnections
	}
	if o.ForwardedForMode == "" {
		o.ForwardedForMode = proxy.ForwardedForModeAppend
	} else if o.ForwardedForMode != proxy.ForwardedForModeAppend && o.ForwardedForMode != proxy.ForwardedForModeReplace {
		return fmt.Errorf("invalid forwarded-for-mode: %q (must be %q or %q)", o.ForwardedForMode, proxy.ForwardedForModeAppend, proxy.ForwardedForModeReplace)
	}
	if o.DataplaneMode {
		o.LeaderElection = false
		o.DisableStatusUpdates = true
		o.AddressProvider = nil
		if o.DataplaneGatewayNamespace == "" || o.DataplaneGatewayName == "" {
			return errors.New("--gateway-namespace and --gateway-name are required in --dataplane-mode")
		}
		if o.InternalAPIAddress == "" || o.InternalAPICAFile == "" || o.InternalAPITokenFile == "" {
			return errors.New("--internal-api-address, --internal-api-ca-file, and --internal-api-token-file are required in --dataplane-mode")
		}
	} else {
		if o.InternalAPIAddress != "" || o.InternalAPICAFile != "" || o.InternalAPITokenFile != "" {
			return errors.New("--internal-api-address, --internal-api-ca-file, and --internal-api-token-file require --dataplane-mode")
		}
	}
	return nil
}

// Server encapsulates GARI components: state, proxy, manager, and proxy servers.
type Server struct {
	opts Options

	manager ctrl.Manager
	state   *state.State
	proxy   *proxy.Proxy

	pushServer        *push.Server
	internalAPIClient *internalAPIClient

	healthProbeServer *http.Server

	// httpListener is the startup listener bound for HTTP proxy traffic.
	httpListener net.Listener

	// httpsListener is the startup listener bound for HTTPS proxy traffic.
	httpsListener net.Listener

	// listenersBound indicates whether startup listeners have been bound.
	listenersBound concurrent.WaitableBool

	proxySynced atomic.Bool

	// filterMu guards listenerOpts, httpFilter, and httpsFilter.
	filterMu     sync.Mutex
	listenerOpts *proxyproto.ListenerOptions
	httpFilter   *proxyproto.Listener
	httpsFilter  *proxyproto.Listener

	// appliedMu guards appliedConfigs.
	appliedMu      sync.RWMutex
	appliedConfigs map[string]appliedConfig
}

// appliedConfig holds the revision a Gateway currently serves and any newer
// revision waiting for its TCP or UDP listener ports to bind.
type appliedConfig struct {
	appliedRevision  string
	pendingRevision  string
	pendingListeners []state.InternalListener
}

func (s *Server) listenerOptionsLocked() proxyproto.ListenerOptions {
	if s.listenerOpts != nil {
		return *s.listenerOpts
	}
	return proxyproto.ListenerOptions{
		AllowedSourceCIDRs:        s.opts.AllowedSourceCIDRs,
		ProxyProtocolTrustedCIDRs: s.opts.ProxyProtocolTrustedCIDRs,
		ProxyProtocol:             s.opts.ProxyProtocol,
	}
}

func validateListenerOptions(opts proxyproto.ListenerOptions) error {
	if _, err := proxyproto.ParseCIDRs(opts.AllowedSourceCIDRs); err != nil {
		return fmt.Errorf("parsing allowedSourceCIDRs: %w", err)
	}
	if _, err := proxyproto.ParseCIDRs(opts.ProxyProtocolTrustedCIDRs); err != nil {
		return fmt.Errorf("parsing proxyProtocolTrustedCIDRs: %w", err)
	}
	return nil
}

func (s *Server) updateListenerFilters(opts proxyproto.ListenerOptions) error {
	if err := validateListenerOptions(opts); err != nil {
		return err
	}

	s.filterMu.Lock()
	defer s.filterMu.Unlock()

	cloned := opts
	if opts.AllowedSourceCIDRs != nil {
		cloned.AllowedSourceCIDRs = slices.Clone(opts.AllowedSourceCIDRs)
	}
	if opts.ProxyProtocolTrustedCIDRs != nil {
		cloned.ProxyProtocolTrustedCIDRs = slices.Clone(opts.ProxyProtocolTrustedCIDRs)
	}
	s.listenerOpts = &cloned

	if s.httpFilter != nil {
		if err := s.httpFilter.UpdateOptions(cloned); err != nil {
			setupLog.Error(err, "failed to update HTTP listener options")
		}
	}
	if s.httpsFilter != nil {
		if err := s.httpsFilter.UpdateOptions(cloned); err != nil {
			setupLog.Error(err, "failed to update HTTPS listener options")
		}
	}
	return nil
}

func (s *Server) initHTTPFilter(lis net.Listener) (*proxyproto.Listener, error) {
	s.filterMu.Lock()
	defer s.filterMu.Unlock()

	filterLis, err := proxyproto.NewListener(lis, s.listenerOptionsLocked())
	if err != nil {
		return nil, err
	}
	s.httpFilter = filterLis
	return filterLis, nil
}

func (s *Server) initHTTPSFilter(lis net.Listener) (*proxyproto.Listener, error) {
	s.filterMu.Lock()
	defer s.filterMu.Unlock()

	filterLis, err := proxyproto.NewListener(lis, s.listenerOptionsLocked())
	if err != nil {
		return nil, err
	}
	s.httpsFilter = filterLis
	return filterLis, nil
}

// State returns the internal state store.
func (s *Server) State() *state.State {
	return s.state
}

// Proxy returns the internal HTTP proxy.
func (s *Server) Proxy() *proxy.Proxy {
	return s.proxy
}

// Manager returns the controller-runtime Manager, if one was configured or created.
func (s *Server) Manager() ctrl.Manager {
	return s.manager
}

// Options returns the server configuration options.
func (s *Server) Options() Options {
	return s.opts
}

// EnqueueGateway requests a reconcile of the given Gateway in the GARI Gateway controller.
func (s *Server) EnqueueGateway(req types.NamespacedName) {
	if s.state != nil {
		s.state.EnqueueGateway(req)
	}
}

// New creates and initializes a new GARI Server.
// If opts.Manager is nil, a controller-runtime Manager is created using opts.RestConfig and registered with GARI reconcilers.
func New(opts Options) (*Server, error) {
	if err := opts.complete(); err != nil {
		return nil, err
	}

	st := state.NewState()
	p := proxy.NewProxy()
	if opts.UDPIdleTimeout > 0 {
		p.SetUDPIdleTimeout(opts.UDPIdleTimeout)
	}
	if opts.UDPMaxSessions > 0 {
		p.SetUDPMaxSessions(opts.UDPMaxSessions)
	}
	if opts.TCPIdleTimeout > 0 {
		p.SetTCPIdleTimeout(opts.TCPIdleTimeout)
	}
	if opts.TCPMaxConnections > 0 {
		p.SetTCPMaxConnections(opts.TCPMaxConnections)
	}
	p.SetBodyReadTimeout(opts.BodyReadTimeout)
	if opts.ForwardedForMode != "" {
		p.SetForwardedForMode(opts.ForwardedForMode)
	}
	if opts.DebugErrorResponses {
		p.SetDebugErrorResponses(true)
	}

	s := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}
	p.SetOnListenerBound(s.promotePending)

	if opts.DataplaneMode {
		// In data-plane mode, the data plane starts no controller manager because it needs
		// no access to the Kubernetes API. Health and readiness endpoints are served directly.
		if opts.HealthProbeBindAddress != "" && opts.HealthProbeBindAddress != "0" {
			mux := http.NewServeMux()
			for path, handler := range s.healthEndpoints() {
				mux.Handle(path, handler)
			}
			s.healthProbeServer = &http.Server{
				Addr:    opts.HealthProbeBindAddress,
				Handler: mux,
			}
		}

		s.internalAPIClient = newInternalAPIClient(s, opts)
		return s, nil
	}

	mgr := opts.Manager
	if mgr == nil {
		cfg := opts.RestConfig
		if cfg == nil {
			var err error
			cfg, err = ctrl.GetConfig()
			if err != nil {
				return nil, fmt.Errorf("unable to get kubeconfig: %w", err)
			}
		}

		metricsOpts := metricsserver.Options{
			BindAddress: opts.MetricsAddr,
		}
		healthProbeBindAddress := opts.HealthProbeBindAddress
		extraHandlers := s.healthEndpoints()
		if samePortOrAddr(opts.MetricsAddr, opts.HealthProbeBindAddress) && opts.MetricsAddr != "" && opts.MetricsAddr != "0" && opts.HealthProbeBindAddress != "" && opts.HealthProbeBindAddress != "0" {
			metricsOpts.ExtraHandlers = extraHandlers
			healthProbeBindAddress = ""
		} else if (opts.MetricsAddr == "" || opts.MetricsAddr == "0") && opts.HealthProbeBindAddress != "" && opts.HealthProbeBindAddress != "0" {
			metricsOpts.BindAddress = opts.HealthProbeBindAddress
			metricsOpts.ExtraHandlers = extraHandlers
			healthProbeBindAddress = ""
		}

		var err error
		mgr, err = ctrl.NewManager(cfg, ctrl.Options{
			Scheme:  opts.Scheme,
			Metrics: metricsOpts,
			WebhookServer: webhook.NewServer(webhook.Options{
				Port: 9443,
			}),
			HealthProbeBindAddress: healthProbeBindAddress,
			LeaderElection:         opts.LeaderElection,
			LeaderElectionID:       opts.LeaderElectionID,
		})
		if err != nil {
			return nil, fmt.Errorf("unable to start manager: %w", err)
		}
	}

	s.manager = mgr

	// The internal API push server must be initialized before SetupWithManager runs
	// because SetupWithManager uses it as the DataplanePublisher.
	if opts.InternalAPIListener != nil || opts.InternalAPIBindAddress != "" {
		tokenReviewer := opts.PushTokenReviewer
		if tokenReviewer == nil {
			cfg := opts.RestConfig
			if cfg == nil && mgr != nil {
				cfg = mgr.GetConfig()
			}
			if cfg == nil {
				var err error
				cfg, err = ctrl.GetConfig()
				if err != nil {
					return nil, fmt.Errorf("unable to get kubeconfig for push server: %w", err)
				}
			}
			clientset, err := kubernetes.NewForConfig(cfg)
			if err != nil {
				return nil, fmt.Errorf("creating kubernetes clientset for push server: %w", err)
			}
			tokenReviewer = push.NewKubeTokenReviewer(clientset.AuthenticationV1().TokenReviews(), push.DefaultAudience)
		}
		pushServer, err := push.NewServer(push.ServerOptions{
			TokenReviewer: tokenReviewer,
		})
		if err != nil {
			return nil, fmt.Errorf("creating push server: %w", err)
		}
		s.pushServer = pushServer
	}

	if err := s.SetupWithManager(mgr); err != nil {
		return nil, err
	}

	if s.opts.SetupWithManager != nil {
		if err := s.opts.SetupWithManager(mgr, s); err != nil {
			return nil, fmt.Errorf("custom SetupWithManager failed: %w", err)
		}
	}

	return s, nil
}

// NewWithManager initializes a GARI Server using an existing controller-runtime Manager.
func NewWithManager(mgr ctrl.Manager, opts Options) (*Server, error) {
	opts.Manager = mgr
	return New(opts)
}

func samePortOrAddr(addr1, addr2 string) bool {
	if addr1 == addr2 && addr1 != "0" && addr1 != ":0" && addr1 != "" {
		_, port, err := net.SplitHostPort(addr1)
		if err == nil && port == "0" {
			return false
		}
		return true
	}
	_, port1, err1 := net.SplitHostPort(addr1)
	_, port2, err2 := net.SplitHostPort(addr2)
	if err1 == nil && err2 == nil && port1 == port2 && port1 != "" && port1 != "0" {
		return true
	}
	return false
}

// readyzChecker returns a healthz.Checker for readiness checks.
// The data plane reports ready only after it has bound its startup listeners.
func (s *Server) readyzChecker() healthz.Checker {
	return func(req *http.Request) error {
		if s.opts.DrainSentinelPath != "" {
			if _, err := os.Stat(s.opts.DrainSentinelPath); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("checking drain sentinel: %w", err)
				}
			} else {
				return ErrDraining
			}
		}
		if !s.proxySynced.Load() {
			return errors.New("proxy configuration not yet applied")
		}
		return nil
	}
}

func (s *Server) healthzHandlers() (readyz http.Handler, healthzHandler http.Handler) {
	rHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if err := s.readyzChecker()(req); err != nil {
			if errors.Is(err, ErrDraining) {
				http.Error(w, ErrDraining.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("ok")); err != nil {
			klog.V(4).Infof("failed to write readyz response: %v", err)
		}
	})
	hHandler := &healthz.Handler{Checks: map[string]healthz.Checker{"ping": healthz.Ping}}
	return rHandler, hHandler
}

func (s *Server) proxyListenersBound(listeners []state.InternalListener) bool {
	if s.proxy == nil {
		return true
	}
	for _, listener := range listeners {
		switch listener.Protocol {
		case gatewayv1.TCPProtocolType:
			if s.proxy.GetTCPListener(listener.Port) == nil {
				return false
			}
		case gatewayv1.UDPProtocolType:
			if s.proxy.GetUDPListener(listener.Port) == nil {
				return false
			}
		}
	}
	return true
}

// promotePendingLocked promotes any pending revision whose TCP and UDP listeners
// are now bound. Callers must hold s.appliedMu.
func (s *Server) promotePendingLocked() {
	for gatewayKey, config := range s.appliedConfigs {
		if config.pendingRevision != "" && s.proxyListenersBound(config.pendingListeners) {
			config.appliedRevision = config.pendingRevision
			config.pendingRevision = ""
			config.pendingListeners = nil
			s.appliedConfigs[gatewayKey] = config
		}
	}
}

func (s *Server) promotePending() {
	s.appliedMu.Lock()
	defer s.appliedMu.Unlock()
	s.promotePendingLocked()
}

func (s *Server) appliedRevisionsList() []string {
	s.appliedMu.RLock()
	defer s.appliedMu.RUnlock()
	revisions := make([]string, 0, len(s.appliedConfigs))
	for _, config := range s.appliedConfigs {
		if config.appliedRevision != "" {
			revisions = append(revisions, config.appliedRevision)
		}
	}
	slices.Sort(revisions)
	return revisions
}

// recordConfigRevision stores revision as pending for gatewayKey and immediately
// promotes it when every TCP and UDP listener it needs is already bound.
// Because Proxy installs a newly bound listener before invoking promotePending,
// calling promotePendingLocked here closes any window between bind completion
// and revision recording.
func (s *Server) recordConfigRevision(gatewayKey, revision string, listeners []state.InternalListener) {
	s.appliedMu.Lock()
	defer s.appliedMu.Unlock()
	if s.appliedConfigs == nil {
		s.appliedConfigs = make(map[string]appliedConfig)
	}
	config := s.appliedConfigs[gatewayKey]
	config.pendingRevision = revision
	config.pendingListeners = listeners
	s.appliedConfigs[gatewayKey] = config
	s.promotePendingLocked()
}

// AppliedRevision returns the applied revision for the given gatewayKey, or empty string if none.
func (s *Server) AppliedRevision(gatewayKey string) string {
	s.appliedMu.RLock()
	defer s.appliedMu.RUnlock()
	return s.appliedConfigs[gatewayKey].appliedRevision
}

func (s *Server) appliedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		revisions := s.appliedRevisionsList()
		if err := json.NewEncoder(w).Encode(revisions); err != nil {
			// Disconnects while writing the response are safe to ignore; the probe will retry.
			klog.Warningf("failed to write applied revisions response: %v", err)
		}
	})
}

// healthEndpoints returns the map of health, readiness, and revision handlers.
func (s *Server) healthEndpoints() map[string]http.Handler {
	readyzHandler, healthzHandler := s.healthzHandlers()
	appliedHandler := s.appliedHandler()
	return map[string]http.Handler{
		"/healthz":        http.StripPrefix("/healthz", healthzHandler),
		"/healthz/":       http.StripPrefix("/healthz", healthzHandler),
		"/readyz":         http.StripPrefix("/readyz", readyzHandler),
		"/readyz/":        http.StripPrefix("/readyz", readyzHandler),
		"/_gari/readyz":   http.StripPrefix("/_gari/readyz", readyzHandler),
		"/_gari/readyz/":  http.StripPrefix("/_gari/readyz", readyzHandler),
		"/_gari/applied":  appliedHandler,
		"/_gari/applied/": appliedHandler,
	}
}

// SetupWithManager registers all GARI reconcilers with the given Manager.
func (s *Server) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.AddReadyzCheck("readyz", s.readyzChecker()); err != nil {
		return fmt.Errorf("failed to register readyz check: %w", err)
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return fmt.Errorf("failed to register healthz check: %w", err)
	}

	userHook := s.opts.OnGatewaysUpdate
	wrappedHook := func(gateways []*gatewayv1.Gateway) {
		s.proxySynced.Store(true)
		dpConfigs := make(map[string]*state.DataplaneConfig, len(gateways))
		for _, gw := range gateways {
			if gw == nil {
				continue
			}
			gwKey := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
			if s.state != nil {
				if dpCfg := s.state.GetDataplaneConfig(gwKey); dpCfg != nil && dpCfg.Revision != "" {
					dpConfigs[gwKey.String()] = dpCfg
				}
			}
		}
		s.appliedMu.Lock()
		newConfigs := make(map[string]appliedConfig, len(dpConfigs))
		for gatewayKey, dpCfg := range dpConfigs {
			if s.pushServer != nil {
				// Controller-only mode pushes configs to external data planes rather than
				// binding listener ports on the in-process proxy.
				newConfigs[gatewayKey] = appliedConfig{
					appliedRevision: dpCfg.Revision,
				}
				continue
			}
			config := s.appliedConfigs[gatewayKey]
			config.pendingRevision = dpCfg.Revision
			config.pendingListeners = dpCfg.Listeners
			newConfigs[gatewayKey] = config
		}
		s.appliedConfigs = newConfigs
		if s.pushServer == nil {
			s.promotePendingLocked()
		}
		s.appliedMu.Unlock()
		if userHook != nil {
			userHook(gateways)
		}
	}

	// When the internal API push server is enabled, configurations are pushed
	// directly to data planes over gRPC streams.
	var dataplanePublisher state.DataplanePublisher
	if s.pushServer != nil {
		dataplanePublisher = s.pushServer
	}

	return controller.RegisterReconcilers(mgr, s.state, s.proxy, controller.ReconcilerOptions{
		ControllerName:       s.opts.ControllerName,
		OnGatewaysUpdate:     wrappedHook,
		AddressProvider:      s.opts.AddressProvider,
		GatewayFilter:        s.opts.GatewayFilter,
		DisableStatusUpdates: s.opts.DisableStatusUpdates,
		GatewayStatusHook:    s.opts.GatewayStatusHook,
		ListenerValidator:    s.opts.ListenerValidator,
		DataplanePublisher:   dataplanePublisher,

		CertificateSources: s.opts.CertificateSources,
	})
}

func (s *Server) applyDataplaneConfig(data []byte) error {
	dpCfg, err := state.UnmarshalDataplaneConfig(data)
	if err != nil {
		return fmt.Errorf("failed to unmarshal dataplane config: %w", err)
	}

	opts := proxyproto.ListenerOptions{
		AllowedSourceCIDRs:        dpCfg.AllowedSourceCIDRs,
		ProxyProtocol:             dpCfg.ProxyProtocol,
		ProxyProtocolTrustedCIDRs: dpCfg.ProxyProtocolTrustedCIDRs,
	}
	// Validate listener filter options before mutating the proxy or revision state
	// so a failed apply leaves any earlier pending revision and its bind retries intact.
	if err := validateListenerOptions(opts); err != nil {
		return fmt.Errorf("failed to update listener filters: %w", err)
	}

	if err := state.ApplyDataplaneConfig(s.proxy, data); err != nil {
		return fmt.Errorf("failed to apply dataplane config: %w", err)
	}
	s.proxySynced.Store(true)

	if err := s.updateListenerFilters(opts); err != nil {
		return fmt.Errorf("failed to update listener filters: %w", err)
	}

	if dpCfg.Revision != "" {
		s.recordConfigRevision(dpCfg.GatewayName.String(), dpCfg.Revision, dpCfg.Listeners)
	}

	return nil
}

func (s *Server) initDefaultCertificate() error {
	if s.opts.DefaultCertificate != nil {
		s.proxy.SetDefaultCertificate(s.opts.DefaultCertificate)
		return nil
	}
	cert, err := GenerateSelfSignedCert()
	if err != nil {
		return fmt.Errorf("failed to generate self-signed cert: %w", err)
	}
	s.proxy.SetDefaultCertificate(&cert)
	return nil
}

func (s *Server) newTLSConfig() *tls.Config {
	return s.proxy.TLSConfig()
}

func parsePort(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

// StartProxyServers starts the HTTP and HTTPS proxy servers and blocks until ctx is canceled.
func (s *Server) newHTTPServer(handler http.Handler, tlsConfig *tls.Config) *http.Server {
	readHeaderTimeout := s.opts.ReadHeaderTimeout
	if readHeaderTimeout <= 0 {
		if readHeaderTimeout < 0 {
			readHeaderTimeout = 0
		} else {
			readHeaderTimeout = 10 * time.Second
		}
	}
	idleTimeout := s.opts.IdleTimeout
	if idleTimeout <= 0 {
		if idleTimeout < 0 {
			idleTimeout = 0
		} else {
			idleTimeout = 60 * time.Second
		}
	}
	readTimeout := s.opts.ReadTimeout
	if readTimeout < 0 {
		readTimeout = 0
	}
	writeTimeout := s.opts.WriteTimeout
	if writeTimeout < 0 {
		writeTimeout = 0
	}
	return &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
	}
}

// bindStartupListeners binds the HTTP and HTTPS proxy sockets before the health
// server starts reporting readiness, ensuring clients do not receive connection
// refused errors when connecting immediately after the data plane reports ready.
func (s *Server) bindStartupListeners() error {
	if s.listenersBound.Get() {
		return nil
	}

	if s.opts.HTTPListener != nil {
		s.httpListener = s.opts.HTTPListener
	} else if s.opts.ProxyAddr != "" {
		lis, err := net.Listen("tcp", s.opts.ProxyAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on HTTP proxy address %q: %w", s.opts.ProxyAddr, err)
		}
		s.httpListener = lis
	}

	if s.opts.HTTPSListener != nil {
		s.httpsListener = s.opts.HTTPSListener
	} else if s.opts.ProxyHTTPSAddr != "" {
		lis, err := net.Listen("tcp", s.opts.ProxyHTTPSAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on HTTPS proxy address %q: %w", s.opts.ProxyHTTPSAddr, err)
		}
		s.httpsListener = lis
	}

	s.listenersBound.Set(true)
	return nil
}

func (s *Server) StartProxyServers(ctx context.Context) error {
	if err := s.bindStartupListeners(); err != nil {
		return err
	}

	g, ctx := errgroup.WithContext(ctx)

	go func() {
		<-ctx.Done()
		if err := s.proxy.Close(); err != nil {
			klog.Warningf("failed to close proxy: %v", err)
		}
	}()

	hasHTTP3 := s.opts.HTTP3PacketConn != nil || s.opts.ProxyHTTP3Addr != ""
	if s.httpsListener != nil || hasHTTP3 {
		if err := s.initDefaultCertificate(); err != nil {
			return err
		}
	}

	// HTTP Proxy Server
	if s.httpListener != nil {
		g.Go(func() error {
			filterLis, err := s.initHTTPFilter(s.httpListener)
			if err != nil {
				if closeErr := s.httpListener.Close(); closeErr != nil {
					klog.V(4).Infof("closing HTTP listener: %v", closeErr)
				}
				return fmt.Errorf("failed to create HTTP listener filter: %w", err)
			}

			setupLog.Info("starting proxy server", "addr", filterLis.Addr().String())
			var handler http.Handler = s.proxy
			if s.opts.EnableH2C {
				h2s := &http2.Server{}
				handler = h2c.NewHandler(s.proxy, h2s)
			}
			srv := s.newHTTPServer(handler, nil)
			go func() {
				<-ctx.Done()
				setupLog.Info("shutting down proxy server")
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := srv.Shutdown(shutdownCtx); err != nil {
					klog.Warningf("failed to shut down proxy server: %v", err)
				}
			}()
			if err := srv.Serve(filterLis); err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("proxy server failed: %w", err)
			}
			return nil
		})
	}

	var h3Conn net.PacketConn
	var advertisedH3Port int

	if hasHTTP3 {
		if s.opts.HTTP3PacketConn != nil {
			h3Conn = s.opts.HTTP3PacketConn
		} else {
			var err error
			h3Conn, err = net.ListenPacket("udp", s.opts.ProxyHTTP3Addr)
			if err != nil {
				return fmt.Errorf("failed to listen on HTTP/3 proxy address %q: %w", s.opts.ProxyHTTP3Addr, err)
			}
		}

		advertisedH3Port = s.opts.ProxyHTTP3AdvertisedPort
		if advertisedH3Port == 0 && h3Conn != nil {
			if udpAddr, ok := h3Conn.LocalAddr().(*net.UDPAddr); ok {
				advertisedH3Port = udpAddr.Port
			} else {
				p, err := parsePort(h3Conn.LocalAddr().String())
				if err != nil {
					return fmt.Errorf("failed to parse port from HTTP/3 connection address %q: %w", h3Conn.LocalAddr().String(), err)
				}
				if p > 0 {
					advertisedH3Port = p
				}
			}
		}
	}

	// HTTPS Proxy Server
	if s.httpsListener != nil {
		g.Go(func() error {
			filterLis, err := s.initHTTPSFilter(s.httpsListener)
			if err != nil {
				if closeErr := s.httpsListener.Close(); closeErr != nil {
					klog.V(4).Infof("closing HTTPS listener: %v", closeErr)
				}
				return fmt.Errorf("failed to create HTTPS listener filter: %w", err)
			}

			setupLog.Info("starting proxy HTTPS server", "addr", filterLis.Addr().String())

			var handler http.Handler = s.proxy
			if hasHTTP3 && advertisedH3Port > 0 {
				altSvcVal := fmt.Sprintf(`h3=":%d"; ma=86400`, advertisedH3Port)
				handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Alt-Svc", altSvcVal)
					s.proxy.ServeHTTP(w, r)
				})
			}

			tlsConfig := s.newTLSConfig()
			srv := s.newHTTPServer(handler, tlsConfig)
			if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
				return fmt.Errorf("failed to configure HTTP/2 on HTTPS proxy: %w", err)
			}
			sniLis := s.proxy.NewSNIListener(filterLis)
			tlsLis := tls.NewListener(sniLis, tlsConfig)
			go func() {
				<-ctx.Done()
				setupLog.Info("shutting down proxy HTTPS server")
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := srv.Shutdown(shutdownCtx); err != nil {
					klog.Warningf("failed to shut down proxy HTTPS server: %v", err)
				}
				if err := sniLis.Close(); err != nil {
					klog.Warningf("failed to close HTTPS SNI listener: %v", err)
				}
			}()
			if err := srv.Serve(tlsLis); err != nil && err != http.ErrServerClosed {
				return fmt.Errorf("proxy HTTPS server failed: %w", err)
			}
			return nil
		})
	}

	// HTTP/3 Proxy Server
	if hasHTTP3 && h3Conn != nil {
		g.Go(func() error {
			setupLog.Info("starting proxy HTTP/3 server", "addr", h3Conn.LocalAddr().String())

			tlsConfig := s.newTLSConfig()
			quicConfig := s.opts.HTTP3QUICConfig
			if quicConfig == nil {
				quicConfig = &quic.Config{}
			} else {
				quicConfig = quicConfig.Clone()
			}
			if quicConfig.MaxIdleTimeout == 0 {
				idleTimeout := s.opts.IdleTimeout
				if idleTimeout <= 0 {
					if idleTimeout < 0 {
						idleTimeout = 0
					} else {
						idleTimeout = 60 * time.Second
					}
				}
				quicConfig.MaxIdleTimeout = idleTimeout
			}

			h3Server := &http3.Server{
				Handler:    s.proxy,
				TLSConfig:  tlsConfig,
				Port:       advertisedH3Port,
				QUICConfig: quicConfig,
			}

			go func() {
				<-ctx.Done()
				setupLog.Info("shutting down proxy HTTP/3 server")
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := h3Server.Shutdown(shutdownCtx); err != nil {
					klog.Warningf("failed to shut down proxy HTTP/3 server: %v", err)
				}
				if err := h3Conn.Close(); err != nil {
					klog.Warningf("failed to close HTTP/3 packet connection: %v", err)
				}
			}()

			if err := h3Server.Serve(h3Conn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, quic.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("proxy HTTP/3 server failed: %w", err)
			}
			return nil
		})
	}

	return g.Wait()
}

// StartPushServer starts the configuration push gRPC server and blocks until ctx is canceled.
func (s *Server) StartPushServer(ctx context.Context) error {
	if s.pushServer == nil {
		return nil
	}

	var listener net.Listener

	tlsConfig := s.opts.InternalAPITLSConfig
	if tlsConfig == nil {
		if s.opts.InternalAPITLSCertFile == "" || s.opts.InternalAPITLSKeyFile == "" {
			return errors.New("TLS configuration required for push server; plaintext and self-signed certificates are not permitted")
		}
		cert, err := tls.LoadX509KeyPair(s.opts.InternalAPITLSCertFile, s.opts.InternalAPITLSKeyFile)
		if err != nil {
			return fmt.Errorf("loading TLS key pair for push server: %w", err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}
	grpcOptions := []grpc.ServerOption{grpc.Creds(credentials.NewTLS(tlsConfig))}

	if s.opts.InternalAPIListener != nil {
		listener = s.opts.InternalAPIListener
	} else if s.opts.InternalAPIBindAddress != "" {
		var err error
		listener, err = net.Listen("tcp", s.opts.InternalAPIBindAddress)
		if err != nil {
			return fmt.Errorf("listening on internal API bind address %q: %w", s.opts.InternalAPIBindAddress, err)
		}
	} else {
		return nil
	}

	setupLog.Info("starting internal API listener", "addr", listener.Addr().String())
	return s.pushServer.Serve(ctx, listener, grpcOptions...)
}

// Start starts the proxy servers, push server, and controller manager, running until ctx is canceled.
func (s *Server) Start(ctx context.Context) error {
	if err := s.bindStartupListeners(); err != nil {
		return err
	}

	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		return s.StartProxyServers(ctx)
	})

	if s.pushServer != nil && (s.opts.InternalAPIListener != nil || s.opts.InternalAPIBindAddress != "") {
		g.Go(func() error {
			return s.StartPushServer(ctx)
		})
	}

	if s.internalAPIClient != nil {
		g.Go(func() error {
			return s.internalAPIClient.run(ctx)
		})
	}

	if s.healthProbeServer != nil {
		g.Go(func() error {
			go func() {
				<-ctx.Done()
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer shutdownCancel()
				if shutdownErr := s.healthProbeServer.Shutdown(shutdownCtx); shutdownErr != nil {
					klog.FromContext(ctx).Error(shutdownErr, "failed to shut down health probe server")
				}
			}()
			if err := s.healthProbeServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("health probe server failed: %w", err)
			}
			return nil
		})
	}

	if s.manager != nil {
		g.Go(func() error {
			setupLog.Info("starting manager")
			if err := s.manager.Start(ctx); err != nil {
				return fmt.Errorf("problem running manager: %w", err)
			}
			return nil
		})
	}

	return g.Wait()
}

// Run creates a new Server with opts and runs it until ctx is canceled.
func Run(ctx context.Context, opts Options) error {
	s, err := New(opts)
	if err != nil {
		return err
	}
	return s.Start(ctx)
}
