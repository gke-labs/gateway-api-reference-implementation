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
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/controller"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/dataplane/push"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxy"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxyproto"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testdataplane"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testenv"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()
	if opts.ControllerName != controller.DefaultControllerName {
		t.Errorf("expected controller name %q, got %q", controller.DefaultControllerName, opts.ControllerName)
	}
	if opts.ProxyAddr != ":8080" {
		t.Errorf("expected proxy addr :8080, got %q", opts.ProxyAddr)
	}
	if opts.ProxyHTTPSAddr != ":8443" {
		t.Errorf("expected proxy https addr :8443, got %q", opts.ProxyHTTPSAddr)
	}
	if opts.ProxyHTTP3Addr != "" {
		t.Errorf("expected proxy http3 addr to be empty by default, got %q", opts.ProxyHTTP3Addr)
	}
	if opts.ProxyHTTP3AdvertisedPort != 0 {
		t.Errorf("expected proxy http3 advertised port to be 0 by default, got %d", opts.ProxyHTTP3AdvertisedPort)
	}
	if opts.MetricsAddr != ":8999" {
		t.Errorf("expected metrics addr :8999, got %q", opts.MetricsAddr)
	}
	if opts.HealthProbeBindAddress != ":8999" {
		t.Errorf("expected probe addr :8999, got %q", opts.HealthProbeBindAddress)
	}
	if opts.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("expected read header timeout 10s, got %v", opts.ReadHeaderTimeout)
	}
	if opts.IdleTimeout != 60*time.Second {
		t.Errorf("expected idle timeout 60s, got %v", opts.IdleTimeout)
	}
	if opts.TCPIdleTimeout != 0 {
		t.Errorf("expected tcp idle timeout 0, got %v", opts.TCPIdleTimeout)
	}
	if opts.TCPMaxConnections != 10000 {
		t.Errorf("expected tcp max connections 10000, got %d", opts.TCPMaxConnections)
	}
	if opts.ForwardedForMode != proxy.ForwardedForModeAppend {
		t.Errorf("expected forwarded for mode %q, got %q", proxy.ForwardedForModeAppend, opts.ForwardedForMode)
	}
}

func TestHealthzAndReadyzHandlers(t *testing.T) {
	s := &Server{}
	readyzHandler, healthzHandler := s.healthzHandlers()
	wrappedHealthz := http.StripPrefix("/healthz", healthzHandler)
	wrappedReadyz := http.StripPrefix("/readyz", readyzHandler)

	// 1. healthz should return 200 "ok"
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	wrappedHealthz.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Errorf("expected healthz 200 ok, got %d %q", rec.Code, rec.Body.String())
	}

	// 2. readyz before sync should return 500
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	wrappedReadyz.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected readyz 500 before sync, got %d", rec.Code)
	}

	// 3. readyz after sync should return 200 "ok"
	s.proxySynced.Store(true)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	wrappedReadyz.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Errorf("expected readyz 200 ok after sync, got %d %q", rec.Code, rec.Body.String())
	}
}

func TestMetricsAndHealthServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	s := &Server{}
	readyzHandler, healthzHandler := s.healthzHandlers()

	ms, err := metricsserver.NewServer(metricsserver.Options{
		BindAddress: fmt.Sprintf("127.0.0.1:%d", port),
		ExtraHandlers: map[string]http.Handler{
			"/healthz":  http.StripPrefix("/healthz", healthzHandler),
			"/healthz/": http.StripPrefix("/healthz", healthzHandler),
			"/readyz":   http.StripPrefix("/readyz", readyzHandler),
			"/readyz/":  http.StripPrefix("/readyz", readyzHandler),
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("failed to create metrics server: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ms.Start(ctx)
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	httpClient := &http.Client{Timeout: 2 * time.Second}

	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = httpClient.Get(baseURL + "/healthz")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to server: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected /healthz 200 OK, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Errorf("expected /healthz 'ok', got %q", string(body))
	}

	// Verify /readyz returns 500 before sync
	respReady, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("failed to get /readyz: %v", err)
	}
	defer respReady.Body.Close()
	if respReady.StatusCode != http.StatusInternalServerError {
		t.Errorf("expected /readyz 500 before sync, got %d", respReady.StatusCode)
	}

	// Mark synced and verify /readyz returns 200 OK
	s.proxySynced.Store(true)
	respReadySynced, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("failed to get /readyz after sync: %v", err)
	}
	defer respReadySynced.Body.Close()
	if respReadySynced.StatusCode != http.StatusOK {
		t.Errorf("expected /readyz 200 OK after sync, got %d", respReadySynced.StatusCode)
	}
	bodyReady, _ := io.ReadAll(respReadySynced.Body)
	if string(bodyReady) != "ok" {
		t.Errorf("expected /readyz 'ok', got %q", string(bodyReady))
	}

	// Verify /metrics returns 200 OK and Prometheus metrics
	respMetrics, err := httpClient.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("failed to get /metrics: %v", err)
	}
	defer respMetrics.Body.Close()
	if respMetrics.StatusCode != http.StatusOK {
		t.Errorf("expected /metrics 200 OK, got %d", respMetrics.StatusCode)
	}
	metricsBody, _ := io.ReadAll(respMetrics.Body)
	if !strings.Contains(string(metricsBody), "promhttp_metric_handler_requests_total") && !strings.Contains(string(metricsBody), "go_goroutines") {
		t.Errorf("expected prometheus metrics in response, got %s", string(metricsBody[:min(len(metricsBody), 200)]))
	}
}

func TestSamePortOrAddr(t *testing.T) {
	tests := []struct {
		addr1    string
		addr2    string
		expected bool
	}{
		{":8999", ":8999", true},
		{"0.0.0.0:8999", ":8999", true},
		{":8999", "127.0.0.1:8999", true},
		{"127.0.0.1:8999", "127.0.0.1:8999", true},
		{":8999", ":8081", false},
		{":8999", "127.0.0.1:8081", false},
		{"", "", false},
		{"0", "0", false},
		{":0", ":0", false},
		{"127.0.0.1:0", "127.0.0.1:0", false},
	}
	for _, tc := range tests {
		if actual := samePortOrAddr(tc.addr1, tc.addr2); actual != tc.expected {
			t.Errorf("samePortOrAddr(%q, %q) = %v, want %v", tc.addr1, tc.addr2, actual, tc.expected)
		}
	}
}

func TestForwardedForModeOptions(t *testing.T) {
	t.Run("default empty completes to append", func(t *testing.T) {
		opts := Options{}
		if err := opts.complete(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.ForwardedForMode != proxy.ForwardedForModeAppend {
			t.Errorf("expected %q, got %q", proxy.ForwardedForModeAppend, opts.ForwardedForMode)
		}
	})

	t.Run("valid replace mode", func(t *testing.T) {
		opts := Options{ForwardedForMode: proxy.ForwardedForModeReplace}
		if err := opts.complete(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.ForwardedForMode != proxy.ForwardedForModeReplace {
			t.Errorf("expected %q, got %q", proxy.ForwardedForModeReplace, opts.ForwardedForMode)
		}
	})

	t.Run("invalid mode returns error", func(t *testing.T) {
		opts := Options{ForwardedForMode: "invalid-mode"}
		if err := opts.complete(); err == nil {
			t.Fatalf("expected error for invalid forwarded-for-mode, got nil")
		}
	})
}

func TestOptions_SetupWithManagerCalled(t *testing.T) {
	env := testenv.Start(t)

	called := false
	opts := DefaultOptions()
	opts.LeaderElection = false
	opts.DisableStatusUpdates = true
	opts.MetricsAddr = "0"
	opts.HealthProbeBindAddress = "0"
	opts.ProxyAddr = ""
	opts.ProxyHTTPSAddr = ""
	opts.Scheme = env.Scheme
	opts.SetupWithManager = func(mgr ctrl.Manager, s *Server) error {
		called = true
		return nil
	}

	skipNameValidation := true
	mgr, err := ctrl.NewManager(env.Config, ctrl.Options{
		Scheme:  env.Scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{
			SkipNameValidation: &skipNameValidation,
		},
	})
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}

	_, err = NewWithManager(mgr, opts)
	if err != nil {
		t.Fatalf("NewWithManager failed: %v", err)
	}
	if !called {
		t.Errorf("expected SetupWithManager to be called, but was not")
	}
}

func TestOptions_SetupWithManagerServerAccess(t *testing.T) {
	env := testenv.Start(t)

	var serverFromSetup *Server
	opts := DefaultOptions()
	opts.LeaderElection = false
	opts.DisableStatusUpdates = true
	opts.MetricsAddr = "0"
	opts.HealthProbeBindAddress = "0"
	opts.ProxyAddr = ""
	opts.ProxyHTTPSAddr = ""
	opts.Scheme = env.Scheme
	opts.SetupWithManager = func(mgr ctrl.Manager, s *Server) error {
		serverFromSetup = s
		return nil
	}

	skipNameValidation := true
	mgr, err := ctrl.NewManager(env.Config, ctrl.Options{
		Scheme:  env.Scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{
			SkipNameValidation: &skipNameValidation,
		},
	})
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}

	server, err := NewWithManager(mgr, opts)
	if err != nil {
		t.Fatalf("NewWithManager failed: %v", err)
	}
	if serverFromSetup == nil || serverFromSetup != server {
		t.Fatalf("expected SetupWithManager to receive Server instance, got %v", serverFromSetup)
	}

	// Trigger server.EnqueueGateway directly (should not panic)
	server.EnqueueGateway(types.NamespacedName{Namespace: "default", Name: "test-gw"})
	server.EnqueueGateway(types.NamespacedName{Namespace: "default", Name: "test-gw"})
}

func TestServerCustomHTTPListener(t *testing.T) {
	// Create an in-memory TCP listener
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpLis.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend response"))
	}))
	defer backend.Close()

	opts := Options{
		HTTPListener:   httpLis,
		ProxyHTTPSAddr: "", // disable default HTTPS listener for this test
		Scheme:         DefaultScheme(),
		ControllerName: "custom.io/gateway-controller",
	}

	st := state.NewState()
	p := proxy.NewProxy()

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// Configure a route directly on proxy
	p.UpdateRoutes([]state.InternalRoute{
		{
			Rules: []state.InternalRule{
				{
					Backends: []state.InternalBackend{
						{
							Host:   host,
							Port:   int32(port),
							Weight: 1,
						},
					},
				},
			},
		},
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	reqURL := "http://" + httpLis.Addr().String() + "/test"

	// Wait briefly for server to accept connections
	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = client.Get(reqURL)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to custom HTTP listener: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "backend response" {
		t.Errorf("expected 'backend response', got %q", string(body))
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestServerCustomHTTPSListener(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpsLis.Close()

	opts := Options{
		HTTPSListener: httpsLis,
		ProxyAddr:     "", // disable default HTTP listener for this test
		Scheme:        DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	// TLS client that trusts self-signed certs
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/notfound"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = client.Get(reqURL)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to custom HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

type staticTestTokenReviewer struct {
	fn func(ctx context.Context, token string) (string, string, error)
}

func (s *staticTestTokenReviewer) ReviewToken(ctx context.Context, token string) (string, string, error) {
	return s.fn(ctx, token)
}

func TestServerPushServer_RequiresTLSWhenBindAddressSet(t *testing.T) {
	opts := Options{
		InternalAPIBindAddress: "127.0.0.1:0",
		PushTokenReviewer:      &staticTestTokenReviewer{fn: func(ctx context.Context, token string) (string, string, error) { return "default", "sa", nil }},
	}
	pushServer, err := push.NewServer(push.ServerOptions{
		TokenReviewer: opts.PushTokenReviewer,
	})
	if err != nil {
		t.Fatalf("push.NewServer failed: %v", err)
	}
	server := &Server{
		opts:       opts,
		pushServer: pushServer,
	}

	err = server.StartPushServer(t.Context())
	if err == nil {
		t.Fatal("expected error when InternalAPIBindAddress is set without TLS config or cert files, got nil")
	}
	if !strings.Contains(err.Error(), "TLS configuration required for push server") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestServerPushServer_RequiresTLSWhenListenerSet(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer listener.Close()

	opts := Options{
		InternalAPIListener: listener,
		PushTokenReviewer:   &staticTestTokenReviewer{fn: func(ctx context.Context, token string) (string, string, error) { return "default", "sa", nil }},
	}
	pushServer, err := push.NewServer(push.ServerOptions{
		TokenReviewer: opts.PushTokenReviewer,
	})
	if err != nil {
		t.Fatalf("push.NewServer failed: %v", err)
	}
	server := &Server{
		opts:       opts,
		pushServer: pushServer,
	}

	err = server.StartPushServer(t.Context())
	if err == nil {
		t.Fatal("expected error when InternalAPIListener is set without TLS config, got nil")
	}
	if !strings.Contains(err.Error(), "TLS configuration required for push server") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestServerPushServer_CustomListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer listener.Close()

	cert, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate test cert: %v", err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	opts := Options{
		InternalAPIListener:  listener,
		InternalAPITLSConfig: tlsConfig,
		PushTokenReviewer:    &staticTestTokenReviewer{fn: func(ctx context.Context, token string) (string, string, error) { return "default", "sa", nil }},
	}
	pushServer, err := push.NewServer(push.ServerOptions{
		TokenReviewer: opts.PushTokenReviewer,
	})
	if err != nil {
		t.Fatalf("push.NewServer failed: %v", err)
	}
	server := &Server{
		opts:       opts,
		pushServer: pushServer,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartPushServer(ctx)
	}()

	clientCreds := credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})
	clientConn, err := grpc.NewClient(listener.Addr().String(),
		grpc.WithTransportCredentials(clientCreds),
	)
	if err != nil {
		t.Fatalf("failed to connect to push server: %v", err)
	}
	defer clientConn.Close()

	pushClient := push.NewPushServiceClient(clientConn)
	stream, err := pushClient.StreamConfig(t.Context())
	if err != nil {
		t.Fatalf("StreamConfig failed: %v", err)
	}
	// Missing token returns error
	_, err = stream.Recv()
	if err == nil {
		t.Fatal("expected error without token, got nil")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("StartPushServer returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StartPushServer timed out on cancel")
	}
}

func TestOnGatewaysUpdateHookAndCustomControllerName(t *testing.T) {
	var mu sync.Mutex
	var lastGateways []*gatewayv1.Gateway
	hookCallCount := 0

	customControllerName := "example.com/custom-controller"

	opts := Options{
		ControllerName: customControllerName,
		OnGatewaysUpdate: func(gateways []*gatewayv1.Gateway) {
			mu.Lock()
			defer mu.Unlock()
			hookCallCount++
			lastGateways = gateways
		},
	}

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = gatewayv1.AddToScheme(scheme)
	opts.Scheme = scheme

	st := state.NewState()
	p := proxy.NewProxy()

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-gateway",
			Namespace: "default",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "custom-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Hostname: state.Ptr(gatewayv1.Hostname("example.com")),
					Port:     443,
					Protocol: gatewayv1.HTTPSProtocolType,
				},
				{
					Name:     "http",
					Hostname: state.Ptr(gatewayv1.Hostname("app.example.com")),
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
				},
			},
		},
	}

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name: "custom-class",
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayv1.GatewayController(customControllerName),
		},
	}

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-route",
			Namespace: "default",
		},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{
					{
						Name: "test-gateway",
					},
				},
			},
			Hostnames: []gatewayv1.Hostname{"example.com"},
		},
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gari-proxy",
			Namespace: "default",
		},
		Status: corev1.ServiceStatus{
			LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{
					{IP: "1.2.3.4"},
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(gw, gc, route, svc).
		WithStatusSubresource(gw, gc, route).
		Build()

	st.SetProxy(p)
	st.SetControllerName(customControllerName)
	st.SetOnGatewaysUpdate(opts.OnGatewaysUpdate)
	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.UpsertHTTPRoute(route)
	st.UpsertService(svc)
	st.Recompute()

	gwReconciler := &controller.GatewayReconciler{
		Client:         fakeClient,
		Scheme:         scheme,
		State:          st,
		ControllerName: customControllerName,
	}

	ctx := t.Context()
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "test-gateway"}}

	_, err := gwReconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if hookCallCount == 0 {
		t.Fatalf("expected OnGatewaysUpdate hook to be called, got 0 calls")
	}

	if len(lastGateways) != 1 {
		t.Fatalf("expected 1 resolved gateway, got %d", len(lastGateways))
	}

	resolved := lastGateways[0]
	if resolved.Name != "test-gateway" || resolved.Namespace != "default" {
		t.Errorf("unexpected gateway name/namespace: %s/%s", resolved.Namespace, resolved.Name)
	}
	if len(resolved.Spec.Listeners) != 2 {
		t.Fatalf("expected 2 listeners, got %d", len(resolved.Spec.Listeners))
	}
	if string(*resolved.Spec.Listeners[0].Hostname) != "example.com" {
		t.Errorf("expected hostname example.com, got %v", *resolved.Spec.Listeners[0].Hostname)
	}
	if string(*resolved.Spec.Listeners[1].Hostname) != "app.example.com" {
		t.Errorf("expected hostname app.example.com, got %v", *resolved.Spec.Listeners[1].Hostname)
	}
}

func TestNewWithManager(t *testing.T) {
	opts := Options{
		RestConfig: &rest.Config{
			Host: "http://localhost:8080",
		},
		MetricsAddr:            "0",
		HealthProbeBindAddress: "0",
	}

	// Verify complete sets defaults
	err := opts.complete()
	if err != nil {
		t.Fatalf("complete returned error: %v", err)
	}
	if opts.ControllerName != controller.DefaultControllerName {
		t.Errorf("expected default controller name, got %s", opts.ControllerName)
	}
	if opts.Scheme == nil {
		t.Errorf("expected scheme to be initialized")
	}
}

func TestHTTP3_DisabledByDefault(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	opts := Options{
		HTTPSListener: httpsLis,
		ProxyAddr:     "",
		// HTTP/3 is disabled (ProxyHTTP3Addr is empty, HTTP3PacketConn is nil)
		Scheme: DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/test"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = client.Get(reqURL)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	if altSvc := resp.Header.Get("Alt-Svc"); altSvc != "" {
		t.Errorf("expected no Alt-Svc header when HTTP/3 is disabled, got %q", altSvc)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_Enabled_AltSvcAndQUICRouting(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	h3Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create UDP packet conn: %v", err)
	}
	defer h3Conn.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Host", r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend:" + r.URL.Path))
	}))
	defer backend.Close()

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	advertisedPort := 9443

	opts := Options{
		HTTPSListener:            httpsLis,
		HTTP3PacketConn:          h3Conn,
		ProxyHTTP3AdvertisedPort: advertisedPort,
		ProxyAddr:                "",
		Scheme:                   DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	// Configure listeners and routes on proxy
	p.UpdateListeners([]state.InternalListener{
		{
			Name:     "https",
			Protocol: gatewayv1.HTTPSProtocolType,
			Hostname: "example.com",
			Port:     443,
			Routes: []state.InternalRoute{
				{
					Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
					Rules: []state.InternalRule{
						{
							Matches: []state.InternalMatch{
								{
									Path: &state.InternalPathMatch{
										Type:  gatewayv1.PathMatchPathPrefix,
										Value: "/foo",
									},
								},
							},
							Backends: []state.InternalBackend{
								{
									Host:   host,
									Port:   int32(port),
									Weight: 1,
								},
							},
						},
					},
				},
			},
		},
		{
			Name:     "https-wildcard",
			Protocol: gatewayv1.HTTPSProtocolType,
			Hostname: "*.other.com",
			Port:     443,
			Routes: []state.InternalRoute{
				{
					Hostnames: []state.RouteHostname{state.NewRouteHostname("*.other.com", "*.other.com")},
					Rules: []state.InternalRule{
						{
							Matches: []state.InternalMatch{
								{
									Path: &state.InternalPathMatch{
										Type:  gatewayv1.PathMatchPathPrefix,
										Value: "/bar",
									},
								},
							},
							Backends: []state.InternalBackend{
								{
									Host:   host,
									Port:   int32(port),
									Weight: 1,
								},
							},
						},
					},
				},
			},
		},
	})

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	// 1. Verify Alt-Svc on HTTPS TCP responses
	tcpTr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	tcpClient := &http.Client{Transport: tcpTr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/foo"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest("GET", reqURL, nil)
		req.Host = "example.com"
		resp, err = tcpClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	expectedAltSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, advertisedPort)
	if altSvc := resp.Header.Get("Alt-Svc"); altSvc != expectedAltSvc {
		t.Errorf("expected Alt-Svc %q, got %q", expectedAltSvc, altSvc)
	}

	// 2. Test HTTP/3 (QUIC) requests
	h3Addr := h3Conn.LocalAddr().String()
	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, h3Addr, tlsCfg, cfg)
		},
	}
	defer h3Transport.Close()

	h3Client := &http.Client{
		Transport: h3Transport,
		Timeout:   3 * time.Second,
	}

	// Request to example.com/foo
	h3Resp1, err := h3Client.Get("https://example.com/foo")
	if err != nil {
		t.Fatalf("HTTP/3 request to example.com/foo failed: %v", err)
	}
	defer h3Resp1.Body.Close()

	if h3Resp1.StatusCode != http.StatusOK {
		t.Errorf("expected HTTP/3 status 200, got %d", h3Resp1.StatusCode)
	}
	body1, _ := io.ReadAll(h3Resp1.Body)
	if string(body1) != "backend:/foo" {
		t.Errorf("expected body 'backend:/foo', got %q", string(body1))
	}

	// Request to app.other.com/bar (wildcard listener match)
	h3Resp2, err := h3Client.Get("https://app.other.com/bar")
	if err != nil {
		t.Fatalf("HTTP/3 request to app.other.com/bar failed: %v", err)
	}
	defer h3Resp2.Body.Close()

	if h3Resp2.StatusCode != http.StatusOK {
		t.Errorf("expected HTTP/3 status 200, got %d", h3Resp2.StatusCode)
	}
	body2, _ := io.ReadAll(h3Resp2.Body)
	if string(body2) != "backend:/bar" {
		t.Errorf("expected body 'backend:/bar', got %q", string(body2))
	}

	// Request to unmatched path
	h3Resp3, err := h3Client.Get("https://example.com/unknown")
	if err != nil {
		t.Fatalf("HTTP/3 request to example.com/unknown failed: %v", err)
	}
	defer h3Resp3.Body.Close()

	if h3Resp3.StatusCode != http.StatusNotFound {
		t.Errorf("expected HTTP/3 status 404, got %d", h3Resp3.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_TCPCrossProtocolResumption(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend:" + r.URL.Path))
	}))
	defer backend.Close()

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	h3Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create UDP packet conn: %v", err)
	}
	defer h3Conn.Close()

	h3Addr := h3Conn.LocalAddr().String()

	opts := Options{
		HTTPSListener:            httpsLis,
		HTTP3PacketConn:          h3Conn,
		ProxyHTTP3AdvertisedPort: 443,
		ProxyAddr:                "",
		Scheme:                   DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	p.UpdateListeners([]state.InternalListener{
		{
			Name:     "https-resumption",
			Protocol: gatewayv1.HTTPSProtocolType,
			Hostname: "example.com",
			Port:     443,
			Routes: []state.InternalRoute{
				{
					Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
					Rules: []state.InternalRule{
						{
							Matches: []state.InternalMatch{
								{
									Path: &state.InternalPathMatch{
										Type:  gatewayv1.PathMatchPathPrefix,
										Value: "/foo",
									},
								},
							},
							Backends: []state.InternalBackend{
								{
									Host:   host,
									Port:   int32(port),
									Weight: 1,
								},
							},
						},
					},
				},
			},
		},
	})

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	httpsAddr := httpsLis.Addr().String()

	// Wait for server to start
	for i := 0; i < 20; i++ {
		c, err := net.DialTimeout("tcp", httpsAddr, 50*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. TCP (HTTPS) -> HTTP/3 cross-protocol resumption
	t.Run("TCP ticket resumes over HTTP/3", func(t *testing.T) {
		sessionCache := tls.NewLRUClientSessionCache(10)

		tcpTr := &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true,
				ClientSessionCache: sessionCache,
			},
		}
		tcpClient := &http.Client{Transport: tcpTr, Timeout: 3 * time.Second}

		req, _ := http.NewRequest("GET", "https://"+httpsAddr+"/foo", nil)
		req.Host = "example.com"
		respTCP, err := tcpClient.Do(req)
		if err != nil {
			t.Fatalf("TCP request failed: %v", err)
		}
		_, _ = io.ReadAll(respTCP.Body)
		respTCP.Body.Close()
		tcpTr.CloseIdleConnections()

		if respTCP.TLS == nil {
			t.Fatalf("expected non-nil respTCP.TLS")
		}
		if respTCP.TLS.DidResume {
			t.Errorf("expected initial TCP connection DidResume=false, got true")
		}

		h3Transport := &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true,
				ClientSessionCache: sessionCache,
			},
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, h3Addr, tlsCfg, cfg)
			},
		}
		defer h3Transport.Close()

		h3Client := &http.Client{Transport: h3Transport, Timeout: 3 * time.Second}
		respH3, err := h3Client.Get("https://example.com/foo")
		if err != nil {
			t.Fatalf("HTTP/3 request failed: %v", err)
		}
		_, _ = io.ReadAll(respH3.Body)
		respH3.Body.Close()

		if respH3.TLS == nil {
			t.Fatalf("expected non-nil respH3.TLS")
		}
		if !respH3.TLS.DidResume {
			t.Errorf("expected HTTP/3 request to resume from TCP ticket, got DidResume=false")
		}
	})

	// 2. HTTP/3 -> TCP cross-protocol resumption
	t.Run("HTTP/3 ticket resumes over TCP", func(t *testing.T) {
		sessionCache := tls.NewLRUClientSessionCache(10)

		h3Transport := &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true,
				ClientSessionCache: sessionCache,
			},
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, h3Addr, tlsCfg, cfg)
			},
		}
		defer h3Transport.Close()

		h3Client := &http.Client{Transport: h3Transport, Timeout: 3 * time.Second}
		respH3, err := h3Client.Get("https://example.com/foo")
		if err != nil {
			t.Fatalf("HTTP/3 request failed: %v", err)
		}
		_, _ = io.ReadAll(respH3.Body)
		respH3.Body.Close()

		if respH3.TLS == nil {
			t.Fatalf("expected non-nil respH3.TLS")
		}
		if respH3.TLS.DidResume {
			t.Errorf("expected initial HTTP/3 connection DidResume=false, got true")
		}

		tcpTr := &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true,
				ClientSessionCache: sessionCache,
			},
		}
		tcpClient := &http.Client{Transport: tcpTr, Timeout: 3 * time.Second}

		req, _ := http.NewRequest("GET", "https://"+httpsAddr+"/foo", nil)
		req.Host = "example.com"
		respTCP, err := tcpClient.Do(req)
		if err != nil {
			t.Fatalf("TCP request failed: %v", err)
		}
		_, _ = io.ReadAll(respTCP.Body)
		respTCP.Body.Close()
		tcpTr.CloseIdleConnections()

		if respTCP.TLS == nil {
			t.Fatalf("expected non-nil respTCP.TLS")
		}
		if !respTCP.TLS.DidResume {
			t.Errorf("expected TCP request to resume from HTTP/3 ticket, got DidResume=false")
		}
	})

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_AutomaticAdvertisedPort(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	h3Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create UDP packet conn: %v", err)
	}
	defer h3Conn.Close()

	h3Port := h3Conn.LocalAddr().(*net.UDPAddr).Port

	opts := Options{
		HTTPSListener:            httpsLis,
		HTTP3PacketConn:          h3Conn,
		ProxyHTTP3AdvertisedPort: 0, // Inferred automatically from HTTP3 listener
		ProxyAddr:                "",
		Scheme:                   DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	tcpTr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	tcpClient := &http.Client{Transport: tcpTr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/test"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = tcpClient.Get(reqURL)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	expectedAltSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, h3Port)
	if altSvc := resp.Header.Get("Alt-Svc"); altSvc != expectedAltSvc {
		t.Errorf("expected Alt-Svc %q, got %q", expectedAltSvc, altSvc)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_StripBackendAltSvc(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	h3Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create UDP packet conn: %v", err)
	}
	defer h3Conn.Close()

	// Backend returns its own Alt-Svc headers
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Alt-Svc", `h3=":9999"; ma=100`)
		w.Header().Add("Alt-Svc", `h3-29=":9999"; ma=100`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-response"))
	}))
	defer backend.Close()

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	advertisedPort := 9443

	opts := Options{
		HTTPSListener:            httpsLis,
		HTTP3PacketConn:          h3Conn,
		ProxyHTTP3AdvertisedPort: advertisedPort,
		ProxyAddr:                "",
		Scheme:                   DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	p.UpdateListeners([]state.InternalListener{
		{
			Name:     "https",
			Protocol: gatewayv1.HTTPSProtocolType,
			Hostname: "example.com",
			Port:     443,
			Routes: []state.InternalRoute{
				{
					Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
					Rules: []state.InternalRule{
						{
							Matches: []state.InternalMatch{
								{
									Path: &state.InternalPathMatch{
										Type:  gatewayv1.PathMatchPathPrefix,
										Value: "/foo",
									},
								},
							},
							Backends: []state.InternalBackend{
								{
									Host:   host,
									Port:   int32(port),
									Weight: 1,
								},
							},
						},
					},
				},
			},
		},
	})

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	tcpTr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	tcpClient := &http.Client{Transport: tcpTr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/foo"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest("GET", reqURL, nil)
		req.Host = "example.com"
		resp, err = tcpClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	expectedAltSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, advertisedPort)
	altSvcValues := resp.Header.Values("Alt-Svc")
	if len(altSvcValues) != 1 {
		t.Fatalf("expected exactly 1 Alt-Svc header, got %d: %v", len(altSvcValues), altSvcValues)
	}
	if altSvcValues[0] != expectedAltSvc {
		t.Errorf("expected Alt-Svc %q, got %q", expectedAltSvc, altSvcValues[0])
	}

	// 2. HTTP/3 response must not carry backend Alt-Svc headers
	h3Addr := h3Conn.LocalAddr().String()
	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, h3Addr, tlsCfg, cfg)
		},
	}
	defer h3Transport.Close()

	h3Client := &http.Client{
		Transport: h3Transport,
		Timeout:   3 * time.Second,
	}

	h3Req, _ := http.NewRequest("GET", "https://example.com/foo", nil)
	h3Resp, err := h3Client.Do(h3Req)
	if err != nil {
		t.Fatalf("HTTP/3 request failed: %v", err)
	}
	defer h3Resp.Body.Close()

	if h3Resp.StatusCode != http.StatusOK {
		t.Errorf("expected HTTP/3 status 200, got %d", h3Resp.StatusCode)
	}
	if altSvc := h3Resp.Header.Get("Alt-Svc"); altSvc != "" {
		t.Errorf("expected no Alt-Svc header on HTTP/3 response, got %q", altSvc)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_Disabled_StripBackendAltSvc(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create HTTPS listener: %v", err)
	}
	defer httpsLis.Close()

	// Backend returns its own Alt-Svc headers
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Alt-Svc", `h3=":9999"; ma=100`)
		w.Header().Add("Alt-Svc", `h2=":8443"; ma=100`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-response"))
	}))
	defer backend.Close()

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	opts := Options{
		HTTPSListener: httpsLis,
		ProxyAddr:     "",
		Scheme:        DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	p.UpdateListeners([]state.InternalListener{
		{
			Name:     "https",
			Protocol: gatewayv1.HTTPSProtocolType,
			Hostname: "example.com",
			Port:     443,
			Routes: []state.InternalRoute{
				{
					Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
					Rules: []state.InternalRule{
						{
							Matches: []state.InternalMatch{
								{
									Path: &state.InternalPathMatch{
										Type:  gatewayv1.PathMatchPathPrefix,
										Value: "/foo",
									},
								},
							},
							Backends: []state.InternalBackend{
								{
									Host:   host,
									Port:   int32(port),
									Weight: 1,
								},
							},
						},
					},
				},
			},
		},
	})

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	tcpTr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	tcpClient := &http.Client{Transport: tcpTr, Timeout: 2 * time.Second}
	reqURL := "https://" + httpsLis.Addr().String() + "/foo"

	var resp *http.Response
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest("GET", reqURL, nil)
		req.Host = "example.com"
		resp, err = tcpClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to connect to HTTPS listener: %v", err)
	}
	defer resp.Body.Close()

	if altSvc := resp.Header.Get("Alt-Svc"); altSvc != "" {
		t.Errorf("expected no Alt-Svc header when HTTP/3 is disabled, got %q", altSvc)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestHTTP3_CustomQUICConfig(t *testing.T) {
	h3Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create UDP packet conn: %v", err)
	}
	defer h3Conn.Close()

	opts := Options{
		HTTP3PacketConn: h3Conn,
		HTTP3QUICConfig: &quic.Config{
			InitialPacketSize: 1200,
		},
		ProxyAddr:      "",
		ProxyHTTPSAddr: "",
		Scheme:         DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	h3Addr := h3Conn.LocalAddr().String()
	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, h3Addr, tlsCfg, cfg)
		},
	}
	defer h3Transport.Close()

	h3Client := &http.Client{
		Transport: h3Transport,
		Timeout:   3 * time.Second,
	}

	h3Resp, err := h3Client.Get("https://example.com/test")
	if err != nil {
		t.Fatalf("HTTP/3 request with custom QUICConfig failed: %v", err)
	}
	defer h3Resp.Body.Close()

	if h3Resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", h3Resp.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for proxy shutdown")
	}
}

func TestDataplane_AppliedRevisionEndpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const (
		gwNamespace = "test-ns"
		gwName      = "test-gw"
		testToken   = "test-token"
	)
	gwKey := types.NamespacedName{Namespace: gwNamespace, Name: gwName}
	saName := state.ResourceNameForGateway(gwName)

	caPEM, serverTLSCert, err := testdataplane.GenerateTestCAAndServerCert()
	if err != nil {
		t.Fatalf("generating TLS credentials: %v", err)
	}

	tempDir := t.TempDir()
	caFile := filepath.Join(tempDir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("writing CA file: %v", err)
	}

	tokenFile := filepath.Join(tempDir, "token")
	if err := os.WriteFile(tokenFile, []byte(testToken), 0o600); err != nil {
		t.Fatalf("writing token file: %v", err)
	}

	reviewer := &testdataplane.StaticTokenReviewer{
		ExpectedToken:  testToken,
		Namespace:      gwNamespace,
		ServiceAccount: saName,
	}

	pushServer, err := push.NewServer(push.ServerOptions{
		TokenReviewer: reviewer,
	})
	if err != nil {
		t.Fatalf("creating push server: %v", err)
	}

	internalAPILis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for internal API: %v", err)
	}
	internalAPIAddr := internalAPILis.Addr().String()

	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewServerTLSFromCert(&serverTLSCert)),
		grpc.MaxRecvMsgSize(push.MaxMessageBytes),
		grpc.MaxSendMsgSize(push.MaxMessageBytes),
	)
	push.RegisterPushServiceServer(grpcServer, pushServer)

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- grpcServer.Serve(internalAPILis)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		if err := <-serverErr; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("internal API push server error: %v", err)
		}
	})

	healthLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocating health port: %v", err)
	}
	healthAddr := healthLis.Addr().String()
	if err := healthLis.Close(); err != nil {
		t.Fatalf("closing health listener: %v", err)
	}

	opts := DefaultOptions()
	opts.DataplaneMode = true
	opts.DataplaneGatewayNamespace = gwNamespace
	opts.DataplaneGatewayName = gwName
	opts.HealthProbeBindAddress = healthAddr
	opts.MetricsAddr = "0"
	opts.InternalAPIAddress = internalAPIAddr
	opts.InternalAPICAFile = caFile
	opts.InternalAPITokenFile = tokenFile

	server, err := New(opts)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	startErr := make(chan error, 1)
	go func() {
		startErr <- server.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-startErr; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("server.Start error: %v", err)
		}
	})

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gwNamespace,
			Name:      gwName,
		},
	}

	healthURL := fmt.Sprintf("http://%s/_gari/applied", healthAddr)
	httpClient := &http.Client{Timeout: 2 * time.Second}

	waitForRevision := func(expectedRev string) {
		t.Helper()
		var lastRevs []string
		pollErr := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			resp, err := httpClient.Get(healthURL)
			if err != nil {
				return false, nil
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return false, nil
			}
			var revs []string
			if err := json.NewDecoder(resp.Body).Decode(&revs); err != nil {
				return false, err
			}
			lastRevs = revs
			if expectedRev == "" {
				return len(revs) == 0, nil
			}
			return slices.Contains(revs, expectedRev), nil
		})
		if pollErr != nil {
			t.Fatalf("timed out waiting for revision %q, last got: %v", expectedRev, lastRevs)
		}
	}

	// 1. Before config is applied: endpoint returns 200 OK with empty revisions list (Gateway appears only after config applied)
	waitForRevision("")

	// 2. Publish initial config via internal API push server
	route1 := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/v1"}},
				},
				Backends: []state.InternalBackend{
					{Host: "backend-1", Port: 8080, Weight: 1},
				},
			},
		},
	}
	dpConfig1, err := state.BuildDataplaneConfig(gwKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route1}},
	}, []state.InternalRoute{route1}, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig 1 failed: %v", err)
	}
	dpConfig1.Revision, err = dpConfig1.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision 1 failed: %v", err)
	}

	if err := pushServer.PublishDataplaneConfig(ctx, gw, dpConfig1); err != nil {
		t.Fatalf("PublishDataplaneConfig 1 failed: %v", err)
	}
	if _, err := pushServer.WaitApplied(ctx, gw, dpConfig1.Revision); err != nil {
		t.Fatalf("pushServer.WaitApplied 1 failed: %v", err)
	}

	// Wait for endpoint to report revision 1
	waitForRevision(dpConfig1.Revision)

	// 3. Update config with new route and verify new revision reported
	route2 := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/v2"}},
				},
				Backends: []state.InternalBackend{
					{Host: "backend-2", Port: 8080, Weight: 1},
				},
			},
		},
	}
	dpConfig2, err := state.BuildDataplaneConfig(gwKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route2}},
	}, []state.InternalRoute{route2}, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig 2 failed: %v", err)
	}
	dpConfig2.Revision, err = dpConfig2.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision 2 failed: %v", err)
	}

	if err := pushServer.PublishDataplaneConfig(ctx, gw, dpConfig2); err != nil {
		t.Fatalf("PublishDataplaneConfig 2 failed: %v", err)
	}
	if _, err := pushServer.WaitApplied(ctx, gw, dpConfig2.Revision); err != nil {
		t.Fatalf("pushServer.WaitApplied 2 failed: %v", err)
	}

	// Wait for endpoint to report revision 2
	waitForRevision(dpConfig2.Revision)

	// 4. Verify security limits:
	// a) Endpoint returns only revision hashes and reveals no Gateway names or namespaces
	resp, err := httpClient.Get(healthURL)
	if err != nil {
		t.Fatalf("failed to GET applied revisions: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if strings.Contains(string(bodyBytes), gwName) || strings.Contains(string(bodyBytes), gwNamespace) {
		t.Errorf("security violation: applied endpoint exposed gateway identity: %s", string(bodyBytes))
	}

	// b) Endpoint must NOT be served on Gateway listener (proxy)
	rec := httptest.NewRecorder()
	proxyReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com/_gari/applied", nil)
	if err != nil {
		t.Fatalf("failed to create proxy request: %v", err)
	}
	server.Proxy().ServeHTTP(rec, proxyReq)
	if strings.Contains(rec.Body.String(), dpConfig2.Revision) {
		t.Errorf("security violation: proxy listener served revision endpoint: %s", rec.Body.String())
	}
}

func TestDataplane_HTTPPortBoundBeforeReady(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocating http port: %v", err)
	}
	httpAddr := httpLis.Addr().String()
	if err := httpLis.Close(); err != nil {
		t.Fatalf("closing http listener: %v", err)
	}

	healthLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocating health port: %v", err)
	}
	healthAddr := healthLis.Addr().String()
	if err := healthLis.Close(); err != nil {
		t.Fatalf("closing health listener: %v", err)
	}

	server := &Server{
		opts: Options{
			ProxyAddr: httpAddr,
		},
		proxy: proxy.NewProxy(),
	}
	server.proxySynced.Store(true)

	mux := http.NewServeMux()
	for path, handler := range server.healthEndpoints() {
		mux.Handle(path, handler)
	}
	server.healthProbeServer = &http.Server{
		Addr:    healthAddr,
		Handler: mux,
	}

	startErr := make(chan error, 1)
	go func() {
		startErr <- server.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-startErr; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("server.Start error: %v", err)
		}
	})

	readyzURL := fmt.Sprintf("http://%s/readyz", healthAddr)
	httpClient := &http.Client{Timeout: 1 * time.Second}
	for {
		resp, err := httpClient.Get(readyzURL)
		if err == nil {
			status := resp.StatusCode
			_ = resp.Body.Close()
			if status == http.StatusOK {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for /readyz to pass: %v", ctx.Err())
		default:
			time.Sleep(1 * time.Millisecond)
		}
	}

	conn, err := net.DialTimeout("tcp", httpAddr, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("failed to connect to HTTP port %s after readyz passed: %v", httpAddr, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("closing connection: %v", err)
	}
}

func TestDataplane_RoutesAndCertificates(t *testing.T) {
	ctx := t.Context()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend ok"))
	}))
	defer backend.Close()

	backendHost, backendPortStr, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to split backend addr: %v", err)
	}
	var backendPort int
	_, _ = fmt.Sscanf(backendPortStr, "%d", &backendPort)

	cert, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate cert: %v", err)
	}

	const (
		gwNamespace = "default"
		gwName      = "test-gw"
	)
	gwKey := types.NamespacedName{Namespace: gwNamespace, Name: gwName}
	route := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/ok"}},
				},
				Backends: []state.InternalBackend{
					{Host: backendHost, Port: int32(backendPort), Weight: 1},
				},
			},
		},
	}
	listeners := []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route}},
		{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType},
	}
	certsMap := map[string]*tls.Certificate{
		"https.example.com": &cert,
	}

	dpConfig, err := state.BuildDataplaneConfig(gwKey, listeners, []state.InternalRoute{route}, certsMap, &cert, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}
	dpConfig.Revision, err = dpConfig.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision failed: %v", err)
	}

	dp := testdataplane.StartDataplane(t, gwNamespace, gwName, testdataplane.WithInitialConfig(dpConfig))
	initialPID := dp.PID

	// 1. Assert proxy serves the compiled backend route
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+dp.HTTPAddress+"/ok", nil)
	if err != nil {
		t.Fatalf("creating request: %v", err)
	}
	req.Host = "example.com"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through subprocess failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		t.Errorf("closing response body: %v", closeErr)
	}
	if readErr != nil {
		t.Fatalf("reading response body: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 OK from proxy, got %d", resp.StatusCode)
	}
	if string(body) != "backend ok" {
		t.Errorf("expected 'backend ok' body, got %q", string(body))
	}

	// 2. Assert proxy serves the compiled certificates on HTTPS listener
	httpsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "https.example.com",
			},
		},
	}
	reqHTTPS, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+dp.HTTPSAddress+"/", nil)
	if err != nil {
		t.Fatalf("creating https request: %v", err)
	}
	reqHTTPS.Host = "https.example.com"
	respHTTPS, err := httpsClient.Do(reqHTTPS)
	if err != nil {
		t.Fatalf("https request failed: %v", err)
	}
	if closeErr := respHTTPS.Body.Close(); closeErr != nil {
		t.Errorf("closing https response body: %v", closeErr)
	}
	if respHTTPS.TLS == nil || len(respHTTPS.TLS.PeerCertificates) == 0 {
		t.Fatalf("expected non-nil peer certificates on TLS connection")
	}
	if !bytes.Equal(respHTTPS.TLS.PeerCertificates[0].Raw, cert.Certificate[0]) {
		t.Errorf("certificate presented on https listener does not match expected cert")
	}

	// 3. Assert default certificate fallback on unrecognized server name
	fallbackClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "unrecognized.example.com",
			},
		},
	}
	reqFallback, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+dp.HTTPSAddress+"/", nil)
	if err != nil {
		t.Fatalf("creating fallback request: %v", err)
	}
	reqFallback.Host = "unrecognized.example.com"
	respFallback, err := fallbackClient.Do(reqFallback)
	if err != nil {
		t.Fatalf("fallback https request failed: %v", err)
	}
	if closeErr := respFallback.Body.Close(); closeErr != nil {
		t.Errorf("closing fallback response body: %v", closeErr)
	}
	if respFallback.TLS == nil || len(respFallback.TLS.PeerCertificates) == 0 {
		t.Errorf("expected default fallback certificate on unrecognized server name")
	}

	// 4. Publish second config with updated route and verify applied without restart
	backend2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend v2"))
	}))
	defer backend2.Close()
	_, backend2PortStr, err := net.SplitHostPort(backend2.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to split backend2 addr: %v", err)
	}
	var backend2Port int
	_, _ = fmt.Sscanf(backend2PortStr, "%d", &backend2Port)

	route2 := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/v2"}},
				},
				Backends: []state.InternalBackend{
					{Host: backendHost, Port: int32(backend2Port), Weight: 1},
				},
			},
		},
	}
	listeners2 := []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route2}},
		{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType},
	}
	dpConfig2, err := state.BuildDataplaneConfig(gwKey, listeners2, []state.InternalRoute{route2}, certsMap, &cert, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig 2 failed: %v", err)
	}
	dpConfig2.Revision, err = dpConfig2.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision 2 failed: %v", err)
	}

	if err := dp.Publish(ctx, dpConfig2); err != nil {
		t.Fatalf("dp.Publish 2 failed: %v", err)
	}

	if err := dp.WaitApplied(ctx); err != nil {
		t.Fatalf("waiting for second config applied: %v", err)
	}

	if dp.PID != initialPID {
		t.Errorf("subprocess restarted: original PID %d, now %d", initialPID, dp.PID)
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+dp.HTTPAddress+"/v2", nil)
	if err != nil {
		t.Fatalf("creating request 2: %v", err)
	}
	req2.Host = "example.com"
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("request 2 through subprocess failed: %v", err)
	}
	body2, readErr2 := io.ReadAll(resp2.Body)
	if closeErr := resp2.Body.Close(); closeErr != nil {
		t.Errorf("closing response body 2: %v", closeErr)
	}
	if readErr2 != nil {
		t.Fatalf("reading response body 2: %v", readErr2)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("expected 200 OK from second config, got %d", resp2.StatusCode)
	}
	if string(body2) != "backend v2" {
		t.Errorf("expected 'backend v2', got %q", string(body2))
	}

	// Old route /ok should no longer match (returns 404)
	reqOld, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+dp.HTTPAddress+"/ok", nil)
	reqOld.Host = "example.com"
	respOld, err := client.Do(reqOld)
	if err == nil {
		if closeErr := respOld.Body.Close(); closeErr != nil {
			t.Errorf("closing old response body: %v", closeErr)
		}
		if respOld.StatusCode != http.StatusNotFound {
			t.Errorf("expected 404 for old route, got %d", respOld.StatusCode)
		}
	}
}

func TestInProcessDataplanePublisher_MultipleGatewaysDistinctCertificates(t *testing.T) {
	// Generate distinct self-signed certificates
	certA, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate certA: %v", err)
	}
	certB, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate certB: %v", err)
	}

	if bytes.Equal(certA.Certificate[0], certB.Certificate[0]) {
		t.Fatalf("expected distinct certificates for certA and certB")
	}

	p := proxy.NewProxy()
	publisher := state.NewInProcessDataplanePublisher(p)

	gwA := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "gw-a",
		},
	}
	gwB := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "gw-b",
		},
	}

	listenersA := []state.InternalListener{
		{Name: "https-a", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, Hostname: "a.example.com"},
	}
	certsMapA := map[string]*tls.Certificate{
		"a.example.com": &certA,
	}
	dpConfigA, err := state.BuildDataplaneConfig(
		types.NamespacedName{Namespace: gwA.Namespace, Name: gwA.Name},
		listenersA, nil, certsMapA, &certA, nil,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig gwA failed: %v", err)
	}

	listenersB := []state.InternalListener{
		{Name: "https-b", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, Hostname: "b.example.com"},
	}
	certsMapB := map[string]*tls.Certificate{
		"b.example.com": &certB,
	}
	dpConfigB, err := state.BuildDataplaneConfig(
		types.NamespacedName{Namespace: gwB.Namespace, Name: gwB.Name},
		listenersB, nil, certsMapB, &certB, nil,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig gwB failed: %v", err)
	}

	ctx := t.Context()
	if err := publisher.PublishDataplaneConfig(ctx, gwA, dpConfigA); err != nil {
		t.Fatalf("PublishDataplaneConfig gwA failed: %v", err)
	}
	if err := publisher.PublishDataplaneConfig(ctx, gwB, dpConfigB); err != nil {
		t.Fatalf("PublishDataplaneConfig gwB failed: %v", err)
	}

	// Assert each hostname resolves to its own distinct certificate
	gotA, err := p.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate for a.example.com failed: %v", err)
	}
	if gotA == nil || !bytes.Equal(gotA.Certificate[0], certA.Certificate[0]) {
		t.Errorf("a.example.com did not resolve to certA")
	}

	gotB, err := p.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate for b.example.com failed: %v", err)
	}
	if gotB == nil || !bytes.Equal(gotB.Certificate[0], certB.Certificate[0]) {
		t.Errorf("b.example.com did not resolve to certB")
	}

	if bytes.Equal(gotA.Certificate[0], gotB.Certificate[0]) {
		t.Errorf("expected distinct certificates for a.example.com and b.example.com, but got identical certificates")
	}
}

func TestHTTP_ReadHeaderTimeout_SlowlorisClosed(t *testing.T) {
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpLis.Close()

	opts := Options{
		HTTPListener:      httpLis,
		ProxyHTTPSAddr:    "",
		ReadHeaderTimeout: 100 * time.Millisecond,
		Scheme:            DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()
	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		_ = server.StartProxyServers(ctx)
	}()

	conn, err := net.DialTimeout("tcp", httpLis.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("failed to dial server: %v", err)
	}
	defer conn.Close()

	// Send partial headers without closing CRLF CRLF (slowloris)
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n")); err != nil {
		t.Fatalf("failed to write partial headers: %v", err)
	}

	// Read until connection is closed by server
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	buf := make([]byte, 1024)
	for {
		_, rerr := conn.Read(buf)
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start)

	if elapsed < 50*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Errorf("expected connection to be closed around 100ms, elapsed %v", elapsed)
	}
}

func TestHTTPS_TLSStallAfterClientHello_ClosedOnReadHeaderTimeout(t *testing.T) {
	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpsLis.Close()

	opts := Options{
		HTTPSListener:     httpsLis,
		ProxyAddr:         "",
		ReadHeaderTimeout: 150 * time.Millisecond,
		Scheme:            DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()
	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		_ = server.StartProxyServers(ctx)
	}()

	clientPipe, serverPipe := net.Pipe()
	go func() {
		_ = tls.Client(clientPipe, &tls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
		}).Handshake()
	}()
	buf := make([]byte, 4096)
	n, err := serverPipe.Read(buf)
	_ = clientPipe.Close()
	_ = serverPipe.Close()
	if err != nil {
		t.Fatalf("failed to generate ClientHello: %v", err)
	}
	clientHello := buf[:n]

	rawConn, err := net.DialTimeout("tcp", httpsLis.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("failed to dial https listener: %v", err)
	}
	defer rawConn.Close()

	start := time.Now()
	if _, err := rawConn.Write(clientHello); err != nil {
		t.Fatalf("failed to write ClientHello: %v", err)
	}

	// Read until connection is closed by server on ReadHeaderTimeout
	_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	readBuf := make([]byte, 1024)
	for {
		_, rerr := rawConn.Read(readBuf)
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start)

	if elapsed < 80*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Errorf("expected TLS handshake stall to be closed around 150ms, elapsed %v", elapsed)
	}
}

func TestHTTP_IdleTimeout_KeepAliveClosed(t *testing.T) {
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpLis.Close()

	opts := Options{
		HTTPListener:   httpLis,
		ProxyHTTPSAddr: "",
		IdleTimeout:    150 * time.Millisecond,
		Scheme:         DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()
	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		_ = server.StartProxyServers(ctx)
	}()

	conn, err := net.DialTimeout("tcp", httpLis.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn.Close()

	req := "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("failed to write request: %v", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// Connection is now idle on keep-alive. Server should close it after IdleTimeout (150ms).
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	for {
		_, rerr := reader.Read(buf)
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start)

	if elapsed < 80*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Errorf("expected keep-alive connection to close around 150ms, elapsed %v", elapsed)
	}
}

func TestHTTP_SlowProgressingResponseBody_NotCutOff(t *testing.T) {
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer httpLis.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		flusher, ok := w.(http.Flusher)
		for i := 0; i < 5; i++ {
			_, _ = fmt.Fprintf(w, "chunk-%d\n", i)
			if ok {
				flusher.Flush()
			}
			time.Sleep(40 * time.Millisecond)
		}
	}))
	defer backend.Close()

	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	opts := Options{
		HTTPListener:      httpLis,
		ProxyHTTPSAddr:    "",
		ReadHeaderTimeout: 100 * time.Millisecond, // shorter than total response time (200ms)
		Scheme:            DefaultScheme(),
	}

	st := state.NewState()
	p := proxy.NewProxy()
	p.UpdateRoutes([]state.InternalRoute{
		{
			Rules: []state.InternalRule{
				{
					Backends: []state.InternalBackend{
						{Host: host, Port: int32(port), Weight: 1},
					},
				},
			},
		},
	})

	server := &Server{
		opts:  opts,
		state: st,
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		_ = server.StartProxyServers(ctx)
	}()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + httpLis.Addr().String() + "/")
	if err != nil {
		t.Fatalf("client.Get failed: %v", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	expected := "chunk-0\nchunk-1\nchunk-2\nchunk-3\nchunk-4\n"
	if string(bodyBytes) != expected {
		t.Errorf("expected body %q, got %q", expected, string(bodyBytes))
	}
}

func TestGari_HealthProbeReadyz_And_DrainingSentinel(t *testing.T) {
	sentinelDir := t.TempDir()
	sentinelPath := filepath.Join(sentinelDir, "draining")

	opts := DefaultOptions()
	opts.DrainSentinelPath = sentinelPath

	server := &Server{
		opts: opts,
	}

	checker := server.readyzChecker()
	readyzHandler, _ := server.healthzHandlers()
	gariReadyzHandler := http.StripPrefix("/_gari/readyz", readyzHandler)

	// 1. Not synced yet: should return 500
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "/_gari/readyz", nil)
	rr := httptest.NewRecorder()
	gariReadyzHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when not synced, got %d", rr.Code)
	}

	// 2. Mark synced: should return 200 OK
	server.proxySynced.Store(true)
	if err := checker(req); err != nil {
		t.Fatalf("expected nil error when synced and not draining, got %v", err)
	}
	rr = httptest.NewRecorder()
	gariReadyzHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 OK when synced and not draining, got %d", rr.Code)
	}

	// 3. Write drain sentinel: should return 503 Service Unavailable (draining)
	if err := os.WriteFile(sentinelPath, []byte("draining\n"), 0644); err != nil {
		t.Fatalf("failed to write sentinel file: %v", err)
	}
	if err := checker(req); err == nil || err.Error() != "draining" {
		t.Fatalf("expected draining error, got %v", err)
	}
	rr = httptest.NewRecorder()
	gariReadyzHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 Service Unavailable when draining, got %d", rr.Code)
	}

	// 4. Remove drain sentinel: should recover to 200 OK
	if err := os.Remove(sentinelPath); err != nil {
		t.Fatalf("failed to remove sentinel file: %v", err)
	}
	if err := checker(req); err != nil {
		t.Fatalf("expected nil error after sentinel removed, got %v", err)
	}
	rr = httptest.NewRecorder()
	gariReadyzHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 OK after sentinel removed, got %d", rr.Code)
	}
}

func TestDataplane_ListenerOptionsPreservedWhenConfigSyncsBeforeListenerStart(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = gatewayv1.AddToScheme(scheme)

	var receivedXFF string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedXFF = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend ok"))
	}))
	defer backend.Close()

	backendHost, backendPortStr, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to split backend addr: %v", err)
	}
	var backendPort int
	_, _ = fmt.Sscanf(backendPortStr, "%d", &backendPort)

	p := proxy.NewProxy()

	gwKey := types.NamespacedName{Namespace: "test-ns", Name: "test-gw"}
	route := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/ok"}},
				},
				Backends: []state.InternalBackend{
					{Host: backendHost, Port: int32(backendPort), Weight: 1},
				},
			},
		},
	}

	dpConfig := &state.DataplaneConfig{
		GatewayName: gwKey,
		Listeners: []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route}},
		},
		Routes:                    []state.InternalRoute{route},
		ProxyProtocol:             "enabled",
		ProxyProtocolTrustedCIDRs: []string{"127.0.0.0/8"},
		AllowedSourceCIDRs:        []string{"127.0.0.0/8"},
	}
	configBytes, err := dpConfig.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}

	gwName := "test-gw"

	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer httpLis.Close()

	server := &Server{
		opts: Options{
			DataplaneMode:             true,
			DataplaneGatewayNamespace: "test-ns",
			DataplaneGatewayName:      gwName,
			HTTPListener:              httpLis,
			ProxyAddr:                 "",
			ProxyHTTPSAddr:            "",
			Scheme:                    scheme,
		},
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// 1. Apply config BEFORE StartProxyServers is invoked.
	// This simulates a rollout where the config arrives before the new pod's listeners are created.
	if err := server.applyDataplaneConfig(configBytes); err != nil {
		t.Fatalf("applyDataplaneConfig failed: %v", err)
	}

	// 2. Start proxy servers now (listeners created after config sync).
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	// 3. Dial listener and send a PROXY v1 header followed by HTTP request.
	conn, err := net.DialTimeout("tcp", httpLis.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial HTTP listener: %v", err)
	}
	defer conn.Close()

	proxyHeader := "PROXY TCP4 203.0.113.195 127.0.0.1 54321 80\r\n"
	httpRequest := "GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if _, err := conn.Write([]byte(proxyHeader + httpRequest)); err != nil {
		t.Fatalf("failed to write PROXY header and request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "backend ok" {
		t.Errorf("expected 'backend ok' body, got %q", string(body))
	}

	if receivedXFF != "203.0.113.195" {
		t.Errorf("expected X-Forwarded-For to match PROXY source IP 203.0.113.195, got %q", receivedXFF)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for StartProxyServers to stop")
	}
}

func TestDataplane_HTTPS_ListenerOptionsPreservedWhenConfigSyncsBeforeListenerStart(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = gatewayv1.AddToScheme(scheme)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("https backend ok"))
	}))
	defer backend.Close()

	backendHost, backendPortStr, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to split backend addr: %v", err)
	}
	var backendPort int
	_, _ = fmt.Sscanf(backendPortStr, "%d", &backendPort)

	p := proxy.NewProxy()

	gwKey := types.NamespacedName{Namespace: "test-ns", Name: "test-gw"}
	route := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/ok"}},
				},
				Backends: []state.InternalBackend{
					{Host: backendHost, Port: int32(backendPort), Weight: 1},
				},
			},
		},
	}

	cert, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("failed to generate cert: %v", err)
	}
	listeners := []state.InternalListener{
		{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, Routes: []state.InternalRoute{route}},
	}
	certsMap := map[string]*tls.Certificate{
		"example.com": &cert,
	}
	dpConfig, err := state.BuildDataplaneConfig(gwKey, listeners, []state.InternalRoute{route}, certsMap, &cert, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}
	dpConfig.ProxyProtocol = "enabled"
	dpConfig.ProxyProtocolTrustedCIDRs = []string{"127.0.0.0/8"}
	dpConfig.AllowedSourceCIDRs = []string{"127.0.0.0/8"}

	configBytes, err := dpConfig.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}

	gwName := "test-gw"

	httpsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer httpsLis.Close()

	server := &Server{
		opts: Options{
			DataplaneMode:             true,
			DataplaneGatewayNamespace: "test-ns",
			DataplaneGatewayName:      gwName,
			HTTPSListener:             httpsLis,
			ProxyAddr:                 "",
			ProxyHTTPSAddr:            "",
			Scheme:                    scheme,
			DefaultCertificate:        &cert,
		},
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// 1. Apply config before StartProxyServers
	if err := server.applyDataplaneConfig(configBytes); err != nil {
		t.Fatalf("applyDataplaneConfig failed: %v", err)
	}

	// 2. Start proxy servers
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	// 3. Dial TCP, send PROXY v1 header, then perform TLS handshake
	rawConn, err := net.DialTimeout("tcp", httpsLis.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial HTTPS listener: %v", err)
	}
	defer rawConn.Close()

	proxyHeader := "PROXY TCP4 203.0.113.195 127.0.0.1 54321 443\r\n"
	if _, err := rawConn.Write([]byte(proxyHeader)); err != nil {
		t.Fatalf("failed to write PROXY header: %v", err)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "example.com",
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake failed (PROXY header likely not stripped): %v", err)
	}

	// Send HTTP request over TLS
	httpRequest := "GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if _, err := tlsConn.Write([]byte(httpRequest)); err != nil {
		t.Fatalf("failed to write HTTP request over TLS: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("failed to read TLS response: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for StartProxyServers to stop")
	}
}

func TestDataplane_ListenerOptionsUpdatedDynamicallyAfterListenerStart(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = gatewayv1.AddToScheme(scheme)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	backendHost, backendPortStr, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to split backend addr: %v", err)
	}
	var backendPort int
	_, _ = fmt.Sscanf(backendPortStr, "%d", &backendPort)

	p := proxy.NewProxy()

	gwKey := types.NamespacedName{Namespace: "test-ns", Name: "test-gw"}
	route := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Matches: []state.InternalMatch{
					{Path: &state.InternalPathMatch{Type: gatewayv1.PathMatchExact, Value: "/ok"}},
				},
				Backends: []state.InternalBackend{
					{Host: backendHost, Port: int32(backendPort), Weight: 1},
				},
			},
		},
	}

	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer httpLis.Close()

	gwName := "test-gw"
	server := &Server{
		opts: Options{
			DataplaneMode:             true,
			DataplaneGatewayNamespace: "test-ns",
			DataplaneGatewayName:      gwName,
			HTTPListener:              httpLis,
			ProxyAddr:                 "",
			ProxyHTTPSAddr:            "",
			Scheme:                    scheme,
		},
		proxy: p,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// 1. Start proxy servers with initial/empty listener options (PROXY disabled)
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.StartProxyServers(ctx)
	}()

	// Direct dial sending PROXY header should fail with 400 Bad Request because PROXY is not yet enabled
	conn1, err := net.DialTimeout("tcp", httpLis.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	proxyHeader := "PROXY TCP4 203.0.113.195 127.0.0.1 54321 80\r\n"
	httpRequest := "GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if _, err := conn1.Write([]byte(proxyHeader + httpRequest)); err != nil {
		t.Fatalf("failed to write PROXY header and request: %v", err)
	}
	resp1, err := http.ReadResponse(bufio.NewReader(conn1), nil)
	if err != nil {
		t.Fatalf("failed to read response when PROXY is disabled: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request when PROXY is disabled, got %d", resp1.StatusCode)
	}
	_ = conn1.Close()

	// 2. Now apply config enabling PROXY protocol
	dpConfig := &state.DataplaneConfig{
		GatewayName: gwKey,
		Listeners: []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{route}},
		},
		Routes:                    []state.InternalRoute{route},
		ProxyProtocol:             "enabled",
		ProxyProtocolTrustedCIDRs: []string{"127.0.0.0/8"},
	}
	configBytes, err := dpConfig.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}

	if err := server.applyDataplaneConfig(configBytes); err != nil {
		t.Fatalf("applyDataplaneConfig failed: %v", err)
	}

	// 3. Dial again with PROXY header: should now succeed with 200 OK
	conn2, err := net.DialTimeout("tcp", httpLis.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial: %v", err)
	}
	defer conn2.Close()

	if _, err := conn2.Write([]byte(proxyHeader + httpRequest)); err != nil {
		t.Fatalf("failed to write PROXY header: %v", err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatalf("failed to read response after dynamic update: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("expected 200 OK after enabling PROXY, got %d", resp2.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("unexpected error from StartProxyServers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("timed out waiting for StartProxyServers to stop")
	}
}

func TestDataplane_ConcurrentReconcileAndListenerInit(t *testing.T) {
	server := &Server{
		opts: Options{
			DataplaneMode:             true,
			DataplaneGatewayNamespace: "test-ns",
			DataplaneGatewayName:      "test-gw",
		},
		proxy: proxy.NewProxy(),
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			if err := server.updateListenerFilters(proxyproto.ListenerOptions{
				ProxyProtocol:             "enabled",
				ProxyProtocolTrustedCIDRs: []string{"10.0.0.0/8"},
				AllowedSourceCIDRs:        []string{"0.0.0.0/0"},
			}); err != nil {
				t.Errorf("updateListenerFilters failed: %v", err)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("net.Listen failed: %v", err)
				return
			}
			defer lis.Close()
			if idx%2 == 0 {
				if _, err := server.initHTTPFilter(lis); err != nil {
					t.Errorf("initHTTPFilter failed: %v", err)
				}
			} else {
				if _, err := server.initHTTPSFilter(lis); err != nil {
					t.Errorf("initHTTPSFilter failed: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()

	server.filterMu.Lock()
	opts := server.listenerOptionsLocked()
	hasHTTP := server.httpFilter != nil
	hasHTTPS := server.httpsFilter != nil
	server.filterMu.Unlock()

	if opts.ProxyProtocol != "enabled" {
		t.Errorf("expected ProxyProtocol to be enabled, got %q", opts.ProxyProtocol)
	}
	if !hasHTTP {
		t.Errorf("expected httpFilter to be set")
	}
	if !hasHTTPS {
		t.Errorf("expected httpsFilter to be set")
	}
}

func TestDataplane_InvalidCIDRsRejectedAndNotStored(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = gatewayv1.AddToScheme(scheme)

	p := proxy.NewProxy()

	gwName := "test-gw"

	server := &Server{
		opts: Options{
			DataplaneMode:             true,
			DataplaneGatewayNamespace: "test-ns",
			DataplaneGatewayName:      gwName,
		},
		proxy: p,
	}

	// 1. Initial valid config
	dpConfigValid := &state.DataplaneConfig{
		GatewayName:               types.NamespacedName{Namespace: "test-ns", Name: gwName},
		ProxyProtocol:             "enabled",
		ProxyProtocolTrustedCIDRs: []string{"10.0.0.0/8"},
		AllowedSourceCIDRs:        []string{"10.0.0.0/8"},
	}
	validBytes, err := dpConfigValid.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal valid config: %v", err)
	}

	if err := server.applyDataplaneConfig(validBytes); err != nil {
		t.Fatalf("initial valid apply failed: %v", err)
	}

	// Verify options were stored
	server.filterMu.Lock()
	opts := server.listenerOptionsLocked()
	server.filterMu.Unlock()
	if opts.ProxyProtocol != "enabled" || len(opts.AllowedSourceCIDRs) != 1 || opts.AllowedSourceCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("unexpected stored options: %+v", opts)
	}

	// 2. Config updated with invalid CIDR
	dpConfigInvalid := &state.DataplaneConfig{
		GatewayName:               types.NamespacedName{Namespace: "test-ns", Name: gwName},
		ProxyProtocol:             "enabled",
		ProxyProtocolTrustedCIDRs: []string{"not-a-valid-cidr"},
		AllowedSourceCIDRs:        []string{"invalid-cidr"},
	}
	invalidBytes, err := dpConfigInvalid.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal invalid config: %v", err)
	}

	// Applying invalid CIDRs should fail with an error
	err = server.applyDataplaneConfig(invalidBytes)
	if err == nil {
		t.Fatalf("expected applyDataplaneConfig to fail for invalid CIDR, but succeeded")
	}

	// Verify old valid options are preserved and invalid ones were not stored
	server.filterMu.Lock()
	optsAfter := server.listenerOptionsLocked()
	server.filterMu.Unlock()
	if optsAfter.ProxyProtocol != "enabled" || len(optsAfter.AllowedSourceCIDRs) != 1 || optsAfter.AllowedSourceCIDRs[0] != "10.0.0.0/8" {
		t.Errorf("expected previous valid options to be preserved, got %+v", optsAfter)
	}
}

type fakeGariCertSource struct{}

func (f *fakeGariCertSource) ResolveCertificates(gw *gatewayv1.Gateway, listener *gatewayv1.Listener) (CertificateResult, error) {
	return CertificateResult{Pending: true}, nil
}

func TestCertificateSources_OptionsWiring(t *testing.T) {
	src := &fakeGariCertSource{}
	opts := Options{
		RestConfig: &rest.Config{
			Host: "http://localhost:8080",
		},
		MetricsAddr:            "0",
		HealthProbeBindAddress: "0",
		CertificateSources:     map[string]CertificateSource{"my-source": src},
	}

	err := opts.complete()
	if err != nil {
		t.Fatalf("complete returned error: %v", err)
	}
	if opts.CertificateSources["my-source"] != src {
		t.Errorf("expected CertificateSources[my-source] to be preserved")
	}
}

type dataplaneRetryTestEnv struct {
	server     *Server
	pushServer *push.Server
	gateway    *gatewayv1.Gateway
	gatewayKey types.NamespacedName
	healthAddr string
	httpClient *http.Client
}

func startDataplaneRetryTestEnv(t *testing.T) (*dataplaneRetryTestEnv, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())

	const (
		gatewayNamespace = "test-ns"
		gatewayName      = "test-gw"
		testToken        = "test-token"
	)
	gatewayKey := types.NamespacedName{Namespace: gatewayNamespace, Name: gatewayName}
	serviceAccountName := state.ResourceNameForGateway(gatewayName)

	caPEM, serverTLSCert, err := testdataplane.GenerateTestCAAndServerCert()
	if err != nil {
		t.Fatalf("generating TLS credentials: %v", err)
	}

	tempDir := t.TempDir()
	caFile := filepath.Join(tempDir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("writing CA file: %v", err)
	}
	tokenFile := filepath.Join(tempDir, "token")
	if err := os.WriteFile(tokenFile, []byte(testToken), 0o600); err != nil {
		t.Fatalf("writing token file: %v", err)
	}

	reviewer := &testdataplane.StaticTokenReviewer{
		ExpectedToken:  testToken,
		Namespace:      gatewayNamespace,
		ServiceAccount: serviceAccountName,
	}
	pushServer, err := push.NewServer(push.ServerOptions{TokenReviewer: reviewer})
	if err != nil {
		t.Fatalf("creating push server: %v", err)
	}

	internalAPIListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for internal API: %v", err)
	}
	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewServerTLSFromCert(&serverTLSCert)),
		grpc.MaxRecvMsgSize(push.MaxMessageBytes),
		grpc.MaxSendMsgSize(push.MaxMessageBytes),
	)
	push.RegisterPushServiceServer(grpcServer, pushServer)

	grpcErrChannel := make(chan error, 1)
	go func() {
		grpcErrChannel <- grpcServer.Serve(internalAPIListener)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		if serveErr := <-grpcErrChannel; serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			t.Errorf("internal API push server error: %v", serveErr)
		}
	})

	healthListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocating health port: %v", err)
	}
	healthAddr := healthListener.Addr().String()
	if err := healthListener.Close(); err != nil {
		t.Fatalf("closing health listener: %v", err)
	}

	opts := DefaultOptions()
	opts.DataplaneMode = true
	opts.DataplaneGatewayNamespace = gatewayNamespace
	opts.DataplaneGatewayName = gatewayName
	opts.ProxyAddr = "127.0.0.1:0"
	opts.ProxyHTTPSAddr = ""
	opts.HealthProbeBindAddress = healthAddr
	opts.MetricsAddr = "0"
	opts.InternalAPIAddress = internalAPIListener.Addr().String()
	opts.InternalAPICAFile = caFile
	opts.InternalAPITokenFile = tokenFile

	server, err := New(opts)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	server.Proxy().SetTCPBindHost("127.0.0.1")
	server.Proxy().SetUDPBindHost("127.0.0.1")

	startErrChannel := make(chan error, 1)
	go func() {
		startErrChannel <- server.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if startErr := <-startErrChannel; startErr != nil && !errors.Is(startErr, context.Canceled) {
			t.Errorf("server.Start error: %v", startErr)
		}
	})

	env := &dataplaneRetryTestEnv{
		server:     server,
		pushServer: pushServer,
		gateway: &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: gatewayNamespace,
				Name:      gatewayName,
			},
		},
		gatewayKey: gatewayKey,
		healthAddr: healthAddr,
		httpClient: &http.Client{Timeout: 2 * time.Second},
	}

	// Wait until the health endpoint is reachable.
	pollErr := wait.PollUntilContextTimeout(ctx, 20*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		resp, getErr := env.httpClient.Get(fmt.Sprintf("http://%s/_gari/applied", healthAddr))
		if getErr != nil {
			return false, nil
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK, nil
	})
	if pollErr != nil {
		t.Fatalf("health server never became reachable: %v", pollErr)
	}

	return env, ctx
}

func (e *dataplaneRetryTestEnv) getAppliedRevisions(t *testing.T) []string {
	t.Helper()
	resp, err := e.httpClient.Get(fmt.Sprintf("http://%s/_gari/applied", e.healthAddr))
	if err != nil {
		t.Fatalf("GET /_gari/applied failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /_gari/applied status = %d, want 200", resp.StatusCode)
	}
	var revisions []string
	if err := json.NewDecoder(resp.Body).Decode(&revisions); err != nil {
		t.Fatalf("decoding /_gari/applied response: %v", err)
	}
	return revisions
}

func (e *dataplaneRetryTestEnv) waitForAppliedRevision(ctx context.Context, t *testing.T, expectedRevision string) {
	t.Helper()
	var lastRevisions []string
	pollErr := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		revisions := e.getAppliedRevisions(t)
		lastRevisions = revisions
		return slices.Contains(revisions, expectedRevision), nil
	})
	if pollErr != nil {
		t.Fatalf("timed out waiting for revision %q in /_gari/applied, last got %v", expectedRevision, lastRevisions)
	}
}

func TestDataplane_ListenerBindRetryListsRevision(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		env, ctx := startDataplaneRetryTestEnv(t)

		// Publish initial HTTP-only config rev-1.
		rev1Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		}, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("BuildDataplaneConfig rev-1 failed: %v", err)
		}
		rev1Config.Revision = "rev-1"
		if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev1Config); err != nil {
			t.Fatalf("PublishDataplaneConfig rev-1 failed: %v", err)
		}
		if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev1Config.Revision); err != nil {
			t.Fatalf("WaitApplied rev-1 failed: %v", err)
		}
		env.waitForAppliedRevision(ctx, t, "rev-1")

		// Start a TCP backend and occupy the target proxy port with a blocker.
		backendListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to start TCP backend: %v", err)
		}
		t.Cleanup(func() { _ = backendListener.Close() })
		go func() {
			for {
				conn, acceptErr := backendListener.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					_, _ = io.WriteString(c, "TCP-OK\n")
				}(conn)
			}
		}()

		blocker, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to bind TCP blocker: %v", err)
		}
		blockedPort := gatewayv1.PortNumber(blocker.Addr().(*net.TCPAddr).Port)

		// Publish rev-2 requiring the blocked TCP port.
		rev2Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{
				Name:     "tcp",
				Port:     blockedPort,
				Protocol: gatewayv1.TCPProtocolType,
				TCPBackends: []state.InternalTCPBackend{
					{Target: backendListener.Addr().String(), Weight: 1},
				},
			},
		}, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("BuildDataplaneConfig rev-2 failed: %v", err)
		}
		rev2Config.Revision = "rev-2"
		if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev2Config); err != nil {
			t.Fatalf("PublishDataplaneConfig rev-2 failed: %v", err)
		}
		if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev2Config.Revision); err != nil {
			t.Fatalf("WaitApplied rev-2 failed: %v", err)
		}

		// While the port is blocked, /_gari/applied must keep listing rev-1 and omit rev-2.
		if revisions := env.getAppliedRevisions(t); !slices.Equal(revisions, []string{"rev-1"}) {
			t.Fatalf("expected /_gari/applied = [rev-1] while TCP port is blocked, got %v", revisions)
		}

		// Free the blocked port without pushing any new config.
		if err := blocker.Close(); err != nil {
			t.Fatalf("failed to close TCP blocker: %v", err)
		}

		env.waitForAppliedRevision(ctx, t, "rev-2")

		// Verify traffic is served through the newly bound TCP port.
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", blockedPort), 2*time.Second)
		if err != nil {
			t.Fatalf("failed to dial TCP listener after retry: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("failed to read from TCP listener: %v", err)
		}
		if line != "TCP-OK\n" {
			t.Fatalf("expected %q, got %q", "TCP-OK\n", line)
		}
	})

	t.Run("UDP", func(t *testing.T) {
		env, ctx := startDataplaneRetryTestEnv(t)

		rev1Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		}, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("BuildDataplaneConfig rev-1 failed: %v", err)
		}
		rev1Config.Revision = "rev-1"
		if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev1Config); err != nil {
			t.Fatalf("PublishDataplaneConfig rev-1 failed: %v", err)
		}
		if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev1Config.Revision); err != nil {
			t.Fatalf("WaitApplied rev-1 failed: %v", err)
		}
		env.waitForAppliedRevision(ctx, t, "rev-1")

		// Start a UDP echo backend and occupy the target proxy port with a blocker.
		backendConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to start UDP backend: %v", err)
		}
		t.Cleanup(func() { _ = backendConn.Close() })
		go func() {
			buffer := make([]byte, 1024)
			for {
				bytesRead, clientAddr, readErr := backendConn.ReadFrom(buffer)
				if readErr != nil {
					return
				}
				_, _ = backendConn.WriteTo(buffer[:bytesRead], clientAddr)
			}
		}()

		blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to bind UDP blocker: %v", err)
		}
		blockedPort := gatewayv1.PortNumber(blocker.LocalAddr().(*net.UDPAddr).Port)

		rev2Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
			{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{
				Name:     "udp",
				Port:     blockedPort,
				Protocol: gatewayv1.UDPProtocolType,
				UDPBackends: []state.InternalUDPBackend{
					{Target: backendConn.LocalAddr().String(), Weight: 1},
				},
			},
		}, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("BuildDataplaneConfig rev-2 failed: %v", err)
		}
		rev2Config.Revision = "rev-2"
		if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev2Config); err != nil {
			t.Fatalf("PublishDataplaneConfig rev-2 failed: %v", err)
		}
		if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev2Config.Revision); err != nil {
			t.Fatalf("WaitApplied rev-2 failed: %v", err)
		}

		if revisions := env.getAppliedRevisions(t); !slices.Equal(revisions, []string{"rev-1"}) {
			t.Fatalf("expected /_gari/applied = [rev-1] while UDP port is blocked, got %v", revisions)
		}

		if err := blocker.Close(); err != nil {
			t.Fatalf("failed to close UDP blocker: %v", err)
		}

		env.waitForAppliedRevision(ctx, t, "rev-2")

		clientConn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", blockedPort))
		if err != nil {
			t.Fatalf("failed to dial UDP listener after retry: %v", err)
		}
		defer func() { _ = clientConn.Close() }()
		_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := clientConn.Write([]byte("udp-ok")); err != nil {
			t.Fatalf("failed to send UDP datagram: %v", err)
		}
		buffer := make([]byte, 64)
		bytesRead, err := clientConn.Read(buffer)
		if err != nil {
			t.Fatalf("failed to read UDP reply: %v", err)
		}
		if !bytes.Equal(buffer[:bytesRead], []byte("udp-ok")) {
			t.Fatalf("expected %q, got %q", "udp-ok", string(buffer[:bytesRead]))
		}
	})
}

func TestDataplane_FailedConfigPreservesPendingRevision(t *testing.T) {
	env, ctx := startDataplaneRetryTestEnv(t)

	// 1. Apply rev-1 cleanly.
	rev1Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig rev-1 failed: %v", err)
	}
	rev1Config.Revision = "rev-1"
	if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev1Config); err != nil {
		t.Fatalf("PublishDataplaneConfig rev-1 failed: %v", err)
	}
	if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev1Config.Revision); err != nil {
		t.Fatalf("WaitApplied rev-1 failed: %v", err)
	}
	env.waitForAppliedRevision(ctx, t, "rev-1")

	// 2. Apply rev-2 with a blocked TCP port so rev-2 stays pending.
	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start TCP backend: %v", err)
	}
	t.Cleanup(func() { _ = backendListener.Close() })
	go func() {
		for {
			conn, acceptErr := backendListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, "REV-2-BACKEND\n")
			}(conn)
		}
	}()

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind TCP blocker: %v", err)
	}
	blockedPort := gatewayv1.PortNumber(blocker.Addr().(*net.TCPAddr).Port)

	rev2Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{
			Name:     "tcp",
			Port:     blockedPort,
			Protocol: gatewayv1.TCPProtocolType,
			TCPBackends: []state.InternalTCPBackend{
				{Target: backendListener.Addr().String(), Weight: 1},
			},
		},
	}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig rev-2 failed: %v", err)
	}
	rev2Config.Revision = "rev-2"
	if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev2Config); err != nil {
		t.Fatalf("PublishDataplaneConfig rev-2 failed: %v", err)
	}
	if _, err := env.pushServer.WaitApplied(ctx, env.gateway, rev2Config.Revision); err != nil {
		t.Fatalf("WaitApplied rev-2 failed: %v", err)
	}
	if revisions := env.getAppliedRevisions(t); !slices.Equal(revisions, []string{"rev-1"}) {
		t.Fatalf("expected /_gari/applied = [rev-1] while rev-2 is pending, got %v", revisions)
	}

	// 3. Push rev-3 that fails ApplyDataplaneConfig (missing client certificate).
	badRoute := state.InternalRoute{
		Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
		Rules: []state.InternalRule{
			{
				Backends: []state.InternalBackend{
					{
						Host:      "127.0.0.1",
						Port:      8080,
						Weight:    1,
						TLSConfig: &state.InternalTLSConfig{ClientCertID: "missing-cert"},
					},
				},
			},
		},
	}
	rev3Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Routes: []state.InternalRoute{badRoute}},
	}, []state.InternalRoute{badRoute}, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig rev-3 failed: %v", err)
	}
	rev3Config.Revision = "rev-3"
	if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev3Config); err != nil {
		t.Fatalf("PublishDataplaneConfig rev-3 failed: %v", err)
	}
	rev3Result, err := env.pushServer.WaitApplied(ctx, env.gateway, rev3Config.Revision)
	if err != nil {
		t.Fatalf("WaitApplied rev-3 failed: %v", err)
	}
	if len(rev3Result.Rejections) != 1 {
		t.Fatalf("expected rev-3 to be rejected, got %+v", rev3Result)
	}

	// 4. Push rev-4 that fails listener filter validation (invalid CIDR).
	rev4Config, err := state.BuildDataplaneConfig(env.gatewayKey, []state.InternalListener{
		{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
	}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig rev-4 failed: %v", err)
	}
	rev4Config.AllowedSourceCIDRs = []string{"not-a-cidr"}
	rev4Config.Revision = "rev-4"
	if err := env.pushServer.PublishDataplaneConfig(ctx, env.gateway, rev4Config); err != nil {
		t.Fatalf("PublishDataplaneConfig rev-4 failed: %v", err)
	}
	rev4Result, err := env.pushServer.WaitApplied(ctx, env.gateway, rev4Config.Revision)
	if err != nil {
		t.Fatalf("WaitApplied rev-4 failed: %v", err)
	}
	if len(rev4Result.Rejections) != 1 {
		t.Fatalf("expected rev-4 to be rejected, got %+v", rev4Result)
	}

	if revisions := env.getAppliedRevisions(t); !slices.Equal(revisions, []string{"rev-1"}) {
		t.Fatalf("expected /_gari/applied = [rev-1] after failed configs, got %v", revisions)
	}

	// 5. Free the blocked port; rev-2 must still bind and become listed.
	if err := blocker.Close(); err != nil {
		t.Fatalf("failed to close TCP blocker: %v", err)
	}
	env.waitForAppliedRevision(ctx, t, "rev-2")

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", blockedPort), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to dial rev-2 TCP listener: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("failed to read from rev-2 TCP listener: %v", err)
	}
	if line != "REV-2-BACKEND\n" {
		t.Fatalf("expected %q, got %q", "REV-2-BACKEND\n", line)
	}
}

func TestSingleProcess_ListenerBindRetryListsRevision(t *testing.T) {
	env := testenv.Start(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	skipNameValidation := true
	mgr, err := ctrl.NewManager(env.Config, ctrl.Options{
		Scheme:  env.Scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{
			SkipNameValidation: &skipNameValidation,
		},
	})
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}

	gatewayKey := types.NamespacedName{Namespace: "default", Name: "single-process-gw"}
	hookRevisions := make(chan string, 16)
	var server *Server
	opts := DefaultOptions()
	opts.LeaderElection = false
	opts.DisableStatusUpdates = true
	opts.MetricsAddr = "0"
	opts.HealthProbeBindAddress = "0"
	opts.ProxyAddr = ""
	opts.ProxyHTTPSAddr = ""
	opts.Scheme = env.Scheme
	opts.OnGatewaysUpdate = func(gateways []*gatewayv1.Gateway) {
		if server == nil || server.state == nil {
			return
		}
		if dpCfg := server.state.GetDataplaneConfig(gatewayKey); dpCfg != nil && dpCfg.Revision != "" {
			select {
			case hookRevisions <- dpCfg.Revision:
			default:
			}
		}
	}

	server, err = NewWithManager(mgr, opts)
	if err != nil {
		t.Fatalf("NewWithManager failed: %v", err)
	}
	server.Proxy().SetTCPBindHost("127.0.0.1")
	bindFailedChannel := make(chan struct{}, 1)
	server.Proxy().SetListenFunc(func(network, address string) (net.Listener, error) {
		listener, listenErr := net.Listen(network, address)
		if listenErr != nil {
			select {
			case bindFailedChannel <- struct{}{}:
			default:
			}
		}
		return listener, listenErr
	})
	t.Cleanup(func() {
		if closeErr := server.Proxy().Close(); closeErr != nil {
			t.Errorf("failed to close proxy: %v", closeErr)
		}
	})

	mgrErrChannel := make(chan error, 1)
	go func() {
		mgrErrChannel <- mgr.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if startErr := <-mgrErrChannel; startErr != nil && !errors.Is(startErr, context.Canceled) {
			t.Errorf("manager.Start error: %v", startErr)
		}
	})

	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatalf("timed out waiting for cache sync")
	}

	appliedHandler := server.healthEndpoints()["/_gari/applied"]
	getAppliedRevisions := func() []string {
		t.Helper()
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/_gari/applied", nil)
		appliedHandler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET /_gari/applied status = %d, want 200", recorder.Code)
		}
		var revisions []string
		if decodeErr := json.NewDecoder(recorder.Body).Decode(&revisions); decodeErr != nil {
			t.Fatalf("decoding /_gari/applied: %v", decodeErr)
		}
		return revisions
	}

	className := "gari-single-process-retry"
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name: className,
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayv1.GatewayController(opts.ControllerName),
		},
	}
	if err := env.Client.Create(ctx, gatewayClass); err != nil {
		t.Fatalf("creating GatewayClass: %v", err)
	}

	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: gatewayKey.Namespace,
			Name:      gatewayKey.Name,
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: gatewayv1.ObjectName(className),
			Listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
				},
			},
		},
	}
	if err := env.Client.Create(ctx, gateway); err != nil {
		t.Fatalf("creating Gateway: %v", err)
	}

	var rev1 string
	pollErr := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		rev1 = server.AppliedRevision(gatewayKey.String())
		return rev1 != "", nil
	})
	if pollErr != nil {
		t.Fatalf("timed out waiting for initial revision to be applied: %v", pollErr)
	}
	if revisions := getAppliedRevisions(); !slices.Equal(revisions, []string{rev1}) {
		t.Fatalf("expected /_gari/applied = [%s], got %v", rev1, revisions)
	}

	// Occupy a TCP port and update the Gateway to add a listener on that blocked port.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind TCP blocker: %v", err)
	}
	blockedPort := gatewayv1.PortNumber(blocker.Addr().(*net.TCPAddr).Port)

	if err := env.Client.Get(ctx, gatewayKey, gateway); err != nil {
		t.Fatalf("fetching Gateway: %v", err)
	}
	gateway.Spec.Listeners = append(gateway.Spec.Listeners, gatewayv1.Listener{
		Name:     "tcp-blocked",
		Port:     blockedPort,
		Protocol: gatewayv1.TCPProtocolType,
	})
	if err := env.Client.Update(ctx, gateway); err != nil {
		t.Fatalf("updating Gateway with blocked TCP listener: %v", err)
	}

	// Wait for wrappedHook to finish processing the new revision rev2.
	var rev2 string
	deadline := time.After(10 * time.Second)
	for rev2 == "" {
		select {
		case revision := <-hookRevisions:
			if revision != "" && revision != rev1 {
				rev2 = revision
			}
		case <-deadline:
			t.Fatalf("timed out waiting for OnGatewaysUpdate hook with rev2")
		}
	}

	// Wait for the in-process proxy to attempt and fail the initial bind on blockedPort.
	select {
	case <-bindFailedChannel:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for initial TCP bind failure on port %d", blockedPort)
	}

	// While the TCP port is blocked, /_gari/applied must keep listing rev1 and not rev2.
	if got := server.AppliedRevision(gatewayKey.String()); got != rev1 {
		t.Fatalf("expected AppliedRevision to remain %q while TCP port is blocked, got %q", rev1, got)
	}
	if revisions := getAppliedRevisions(); !slices.Equal(revisions, []string{rev1}) {
		t.Fatalf("expected /_gari/applied = [%s] while TCP port is blocked, got %v", rev1, revisions)
	}

	// Free the blocked port; the retry must bind it and promote rev2 without a Gateway update.
	if err := blocker.Close(); err != nil {
		t.Fatalf("failed to close TCP blocker: %v", err)
	}

	pollErr = wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
		return slices.Equal(getAppliedRevisions(), []string{rev2}), nil
	})
	if pollErr != nil {
		t.Fatalf("timed out waiting for /_gari/applied to list %q, got %v", rev2, getAppliedRevisions())
	}
	if got := server.AppliedRevision(gatewayKey.String()); got != rev2 {
		t.Fatalf("expected AppliedRevision = %q after TCP port bound, got %q", rev2, got)
	}
}
