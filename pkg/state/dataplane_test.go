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

package state

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func generateTestTLSCert(t *testing.T, isRSA bool, commonName string, dnsNames []string) *tls.Certificate {
	t.Helper()
	var priv any
	var pub any
	var err error
	if isRSA {
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate RSA key: %v", err)
		}
		pub = &priv.(*rsa.PrivateKey).PublicKey
	} else {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate ECDSA key: %v", err)
		}
		pub = &priv.(*ecdsa.PrivateKey).PublicKey
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		DNSNames:  dnsNames,
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func generatePEMSecret(t *testing.T, name, ns, host string) *corev1.Secret {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: host,
		},
		DNSNames:  []string{host},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM,
			corev1.TLSPrivateKeyKey: keyPEM,
		},
	}
}

func TestDataplaneConfig_Roundtrip(t *testing.T) {
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gateway"}

	rsaCert := generateTestTLSCert(t, true, "example.com", []string{"example.com", "www.example.com"})
	ecdsaCert := generateTestTLSCert(t, false, "api.example.com", []string{"api.example.com"})
	clientCert := generateTestTLSCert(t, false, "client.example.com", []string{"client.example.com"})

	passthroughMode := gatewayv1.TLSModePassthrough
	listeners := []InternalListener{
		{
			Name:        "http",
			Protocol:    gatewayv1.HTTPProtocolType,
			Port:        80,
			Hostname:    "example.com",
			GatewayName: gwKey,
		},
		{
			Name:         "https-example",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         443,
			Hostname:     "example.com",
			GatewayName:  gwKey,
			Certificates: []*tls.Certificate{rsaCert},
		},
		{
			Name:         "https-www",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         443,
			Hostname:     "www.example.com",
			GatewayName:  gwKey,
			Certificates: []*tls.Certificate{rsaCert},
		},
		{
			Name:         "https-api",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         443,
			Hostname:     "api.example.com",
			GatewayName:  gwKey,
			Certificates: []*tls.Certificate{ecdsaCert},
		},
		{
			Name:        "tls-pt",
			Protocol:    gatewayv1.TLSProtocolType,
			Port:        443,
			Hostname:    "pt.example.com",
			GatewayName: gwKey,
			TLSMode:     &passthroughMode,
			TLSBackends: map[string][]InternalTLSBackend{
				"pt.example.com": {{Target: "10.0.0.1:8443", Weight: 1}},
			},
		},
		{
			Name:        "tcp",
			Protocol:    gatewayv1.TCPProtocolType,
			Port:        9000,
			GatewayName: gwKey,
			TCPBackends: []InternalTCPBackend{
				{Target: "backend1.default.svc.cluster.local:9000", Weight: 10},
				{Target: "backend2.default.svc.cluster.local:9000", Weight: 0},
			},
		},
		{
			Name:        "udp",
			Protocol:    gatewayv1.UDPProtocolType,
			Port:        5301,
			GatewayName: gwKey,
			UDPBackends: []InternalUDPBackend{
				{Target: "dns1.default.svc.cluster.local:53", Weight: 10},
				{Target: "dns2.default.svc.cluster.local:53", Weight: 0},
			},
		},
	}

	routes := []InternalRoute{
		{
			Hostnames: routeHostnamesFromStrings("example.com"),
			Rules: []InternalRule{
				{
					Matches: []InternalMatch{
						{
							Path: &InternalPathMatch{
								Type:  gatewayv1.PathMatchPathPrefix,
								Value: "/api",
							},
							Headers: []InternalHeaderMatch{
								{
									Type:                        gatewayv1.HeaderMatchRegularExpression,
									Name:                        "X-Version",
									MatchRegularExpressionValue: regexp.MustCompile("^v[0-9]+$"),
								},
							},
						},
					},
					Backends: []InternalBackend{
						{
							Host:   "backend-svc.default.svc.cluster.local",
							Port:   8080,
							Weight: 100,
						},
					},
				},
			},
		},
	}

	cfg, err := BuildDataplaneConfig(gwKey, listeners, routes, clientCert)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}

	// Verify certificate deduplication: 3 certificates total (rsaCert, ecdsaCert, clientCert)
	if len(cfg.Certificates) != 3 {
		t.Fatalf("expected 3 unique certificates in cfg, got %d", len(cfg.Certificates))
	}
	// example.com and www.example.com listeners should point to the same certID
	if len(cfg.Listeners[1].CertificateIDs) != 1 || len(cfg.Listeners[2].CertificateIDs) != 1 ||
		cfg.Listeners[1].CertificateIDs[0] != cfg.Listeners[2].CertificateIDs[0] {
		t.Errorf("expected example.com and www.example.com to share certID, got %v and %v",
			cfg.Listeners[1].CertificateIDs, cfg.Listeners[2].CertificateIDs)
	}
	// backendClientCertID should be non-empty and content-addressed by sha256
	expectedClientCertID := hex.EncodeToString(func() []byte {
		h := sha256.Sum256(clientCert.Certificate[0])
		return h[:]
	}())
	if cfg.BackendClientCertID != expectedClientCertID {
		t.Errorf("expected BackendClientCertID %s, got %s", expectedClientCertID, cfg.BackendClientCertID)
	}

	// Marshal to JSON
	data, err := cfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	// Unmarshal from JSON
	restored, err := UnmarshalDataplaneConfig(data)
	if err != nil {
		t.Fatalf("UnmarshalDataplaneConfig failed: %v", err)
	}

	if restored.GatewayName != gwKey {
		t.Errorf("GatewayName mismatch: want %v, got %v", gwKey, restored.GatewayName)
	}
	if len(restored.Listeners) != len(listeners) {
		t.Fatalf("Listeners count mismatch: want %d, got %d", len(listeners), len(restored.Listeners))
	}
	if len(restored.Routes) != len(routes) {
		t.Fatalf("Routes count mismatch: want %d, got %d", len(routes), len(restored.Routes))
	}

	// Verify regex preserved in matches
	reg := restored.Routes[0].Rules[0].Matches[0].Headers[0].MatchRegularExpressionValue
	if reg == nil || !reg.MatchString("v2") || reg.MatchString("bad") {
		t.Errorf("expected regular expression to match v2 and not bad, got %v", reg)
	}

	// Verify TCP listener with weighted backends
	var tcpListener *InternalListener
	for i := range restored.Listeners {
		if restored.Listeners[i].Protocol == gatewayv1.TCPProtocolType {
			tcpListener = &restored.Listeners[i]
			break
		}
	}
	if tcpListener == nil {
		t.Fatal("expected TCP listener in restored listeners")
	}
	if len(tcpListener.TCPBackends) != 2 {
		t.Fatalf("expected 2 TCPBackends, got %d", len(tcpListener.TCPBackends))
	}
	if tcpListener.TCPBackends[0].Target != "backend1.default.svc.cluster.local:9000" || tcpListener.TCPBackends[0].Weight != 10 {
		t.Errorf("unexpected TCPBackend[0]: %+v", tcpListener.TCPBackends[0])
	}
	if tcpListener.TCPBackends[1].Target != "backend2.default.svc.cluster.local:9000" || tcpListener.TCPBackends[1].Weight != 0 {
		t.Errorf("unexpected TCPBackend[1]: %+v", tcpListener.TCPBackends[1])
	}

	// Verify UDP listener with weighted backends
	var udpListener *InternalListener
	for i := range restored.Listeners {
		if restored.Listeners[i].Protocol == gatewayv1.UDPProtocolType {
			udpListener = &restored.Listeners[i]
			break
		}
	}
	if udpListener == nil {
		t.Fatal("expected UDP listener in restored listeners")
	}
	if len(udpListener.UDPBackends) != 2 {
		t.Fatalf("expected 2 UDPBackends, got %d", len(udpListener.UDPBackends))
	}
	if udpListener.UDPBackends[0].Target != "dns1.default.svc.cluster.local:53" || udpListener.UDPBackends[0].Weight != 10 {
		t.Errorf("unexpected UDPBackend[0]: %+v", udpListener.UDPBackends[0])
	}
	if udpListener.UDPBackends[1].Target != "dns2.default.svc.cluster.local:53" || udpListener.UDPBackends[1].Weight != 0 {
		t.Errorf("unexpected UDPBackend[1]: %+v", udpListener.UDPBackends[1])
	}

	// Extract parsed certificates and apply to updater
	updater := &mockProxyUpdater{}
	if err := ApplyDataplaneConfig(updater, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	listenerCerts := make(map[string]*tls.Certificate)
	for _, listener := range updater.listeners {
		if len(listener.Certificates) > 0 {
			listenerCerts[listener.Hostname] = listener.Certificates[0]
		}
	}
	if listenerCerts["example.com"] == nil || listenerCerts["www.example.com"] == nil || listenerCerts["api.example.com"] == nil {
		t.Fatalf("expected restored certificates on HTTPS listeners, got %v", listenerCerts)
	}
	if listenerCerts["example.com"] != listenerCerts["www.example.com"] {
		t.Errorf("expected example.com and www.example.com to have pointer equality")
	}
	if listenerCerts["api.example.com"] == listenerCerts["example.com"] {
		t.Errorf("expected api.example.com to have distinct cert pointer")
	}

	// Verify restored certs can perform TLS handshakes
	testTLSHandshake(t, listenerCerts["example.com"], "example.com")
	testTLSHandshake(t, listenerCerts["api.example.com"], "api.example.com")

	// Verify restored backend client certificate
	if restored.BackendClientCertID != expectedClientCertID {
		t.Errorf("expected restored BackendClientCertID %s, got %s", expectedClientCertID, restored.BackendClientCertID)
	}
	restoredClientCert, err := restored.ExtractBackendClientCertificate()
	if err != nil {
		t.Fatalf("ExtractBackendClientCertificate failed: %v", err)
	}
	if restoredClientCert == nil {
		t.Fatalf("expected non-nil restoredClientCert")
	}
	testTLSHandshake(t, restoredClientCert, "client.example.com")
}

func TestInternalRoute_MarshalRoundTrip_PreservesOriginalHostname(t *testing.T) {
	route := InternalRoute{
		Hostnames: []RouteHostname{
			NewRouteHostname("abc.example.com", "*.example.com"),
		},
		Rules: []InternalRule{{Backends: []InternalBackend{{Host: "backend-2", Port: 8080}}}},
	}
	data, err := json.Marshal(route)
	if err != nil {
		t.Fatalf("failed to marshal route: %v", err)
	}

	var roundTripped InternalRoute
	if err := json.Unmarshal(data, &roundTripped); err != nil {
		t.Fatalf("failed to unmarshal route: %v", err)
	}
	if len(roundTripped.Hostnames) != 1 {
		t.Fatalf("expected 1 hostname, got %d", len(roundTripped.Hostnames))
	}
	if roundTripped.Hostnames[0].Hostname != "abc.example.com" {
		t.Errorf("expected effective hostname 'abc.example.com', got %q", roundTripped.Hostnames[0].Hostname)
	}
	if roundTripped.Hostnames[0].OriginalHostname != "*.example.com" {
		t.Errorf("expected original hostname '*.example.com', got %q", roundTripped.Hostnames[0].OriginalHostname)
	}
}

func TestInternalRoute_MarshalRoundTrip_MixedCaseRouteHostnameMatches(t *testing.T) {
	route := InternalRoute{
		Hostnames: []RouteHostname{
			NewRouteHostname("AbC.ExAmPlE.CoM", "*.ExAmPlE.CoM"),
		},
		Rules: []InternalRule{{Backends: []InternalBackend{{Host: "backend-1", Port: 8080}}}},
	}
	data, err := json.Marshal(route)
	if err != nil {
		t.Fatalf("failed to marshal route: %v", err)
	}

	var roundTripped InternalRoute
	if err := json.Unmarshal(data, &roundTripped); err != nil {
		t.Fatalf("failed to unmarshal route: %v", err)
	}
	if len(roundTripped.Hostnames) != 1 {
		t.Fatalf("expected 1 hostname, got %d", len(roundTripped.Hostnames))
	}
	if roundTripped.Hostnames[0].Hostname != "AbC.ExAmPlE.CoM" {
		t.Errorf("expected Hostname %q, got %q", "AbC.ExAmPlE.CoM", roundTripped.Hostnames[0].Hostname)
	}
	if roundTripped.Hostnames[0].OriginalHostname != "*.ExAmPlE.CoM" {
		t.Errorf("expected OriginalHostname %q, got %q", "*.ExAmPlE.CoM", roundTripped.Hostnames[0].OriginalHostname)
	}

	req := httptest.NewRequest("GET", "http://abc.example.com/", nil)
	rule, _ := MatchRoute([]InternalRoute{roundTripped}, req)
	if rule == nil || len(rule.Backends) == 0 || rule.Backends[0].Host != "backend-1" {
		t.Errorf("MatchRoute after unmarshal = %v, want backend-1", rule)
	}
}

func testTLSHandshake(t *testing.T, cert *tls.Certificate, serverName string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*cert},
	})
	if err != nil {
		t.Fatalf("failed to listen tls: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if tlsConn, ok := conn.(*tls.Conn); ok {
			_ = tlsConn.Handshake()
		}
		_ = conn.Close()
	}()

	certPool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}
	certPool.AddCert(leaf)

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: serverName,
		RootCAs:    certPool,
	})
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	_ = conn.Close()
	<-done
}

func TestBuildGatewayDataplaneConfig_Scoping(t *testing.T) {
	secretA := generatePEMSecret(t, "secret-a", "ns-a", "gw-a.example.com")
	secretB := generatePEMSecret(t, "secret-b", "ns-b", "gw-b.example.com")

	secrets := map[types.NamespacedName]*corev1.Secret{
		{Namespace: "ns-a", Name: "secret-a"}: secretA,
		{Namespace: "ns-b", Name: "secret-b"}: secretB,
	}

	gwA := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "gw-a"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "ref-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Protocol: gatewayv1.HTTPSProtocolType,
					Port:     443,
					Hostname: Ptr(gatewayv1.Hostname("gw-a.example.com")),
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{Name: "secret-a"},
						},
					},
				},
			},
		},
	}
	gwB := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "gw-b"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "ref-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Protocol: gatewayv1.HTTPSProtocolType,
					Port:     443,
					Hostname: Ptr(gatewayv1.Hostname("gw-b.example.com")),
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{Name: "secret-b"},
						},
					},
				},
			},
		},
	}

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "ref-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "test-controller"},
	}

	inputs := ModelInputs{
		Gateways:       []*gatewayv1.Gateway{gwA, gwB},
		GatewayClasses: []*gatewayv1.GatewayClass{gc},
		Secrets:        compileSecrets(secrets),
		ControllerName: "test-controller",
	}

	outputs := ComputeOutputs(inputs)
	if outputs == nil {
		t.Fatalf("expected non-nil outputs")
	}

	cgA := outputs.CompiledGateways[types.NamespacedName{Namespace: "ns-a", Name: "gw-a"}]
	if cgA == nil {
		t.Fatalf("expected compiled gateway for gw-a")
	}

	cfgA, err := BuildGatewayDataplaneConfig(cgA)
	if err != nil {
		t.Fatalf("BuildGatewayDataplaneConfig failed: %v", err)
	}

	// Verify cfgA only contains certificate for gw-a, NOT gw-b
	if len(cfgA.Listeners) != 1 || cfgA.Listeners[0].Hostname != "gw-a.example.com" || len(cfgA.Listeners[0].CertificateIDs) != 1 {
		t.Errorf("expected single listener for gw-a.example.com with 1 certID, got %+v", cfgA.Listeners)
	}
	if len(cfgA.Certificates) != 1 {
		t.Errorf("expected exactly 1 certificate in cfgA, got %d", len(cfgA.Certificates))
	}
}

func TestInProcessDataplanePublisher_MultipleGatewaysClientCertIsolation(t *testing.T) {
	ctx := t.Context()

	clientCert := generateTestTLSCert(t, false, "client.example.com", nil)
	serverCertA := generateTestTLSCert(t, false, "a.example.com", []string{"a.example.com"})
	serverCertB := generateTestTLSCert(t, false, "b.example.com", []string{"b.example.com"})

	gwA := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-a"},
	}
	gwB := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-b"},
	}

	routeA := InternalRoute{
		Hostnames: routeHostnamesFromStrings("a.example.com"),
		Rules: []InternalRule{
			{
				Backends: []InternalBackend{
					{
						Host: "backend-a",
						Port: 443,
						TLSConfig: &InternalTLSConfig{
							Hostname: "backend-a.local",
						},
					},
				},
			},
		},
	}
	routeB := InternalRoute{
		Hostnames: routeHostnamesFromStrings("b.example.com"),
		Rules: []InternalRule{
			{
				Backends: []InternalBackend{
					{
						Host: "backend-b",
						Port: 443,
						TLSConfig: &InternalTLSConfig{
							Hostname: "backend-b.local",
						},
					},
				},
			},
		},
	}

	listenersA := []InternalListener{
		{
			Name:         "https-a",
			Port:         443,
			Protocol:     gatewayv1.HTTPSProtocolType,
			Hostname:     "a.example.com",
			GatewayName:  types.NamespacedName{Namespace: "default", Name: "gw-a"},
			Routes:       []InternalRoute{routeA},
			Certificates: []*tls.Certificate{serverCertA},
		},
	}
	listenersB := []InternalListener{
		{
			Name:         "https-b",
			Port:         443,
			Protocol:     gatewayv1.HTTPSProtocolType,
			Hostname:     "b.example.com",
			GatewayName:  types.NamespacedName{Namespace: "default", Name: "gw-b"},
			Routes:       []InternalRoute{routeB},
			Certificates: []*tls.Certificate{serverCertB},
		},
	}

	// Gateway A has client certificate configured
	cfgA, err := BuildDataplaneConfig(
		types.NamespacedName{Namespace: "default", Name: "gw-a"},
		listenersA, []InternalRoute{routeA},
		clientCert,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig gw-a failed: %v", err)
	}

	// Gateway B has NO client certificate configured
	cfgB, err := BuildDataplaneConfig(
		types.NamespacedName{Namespace: "default", Name: "gw-b"},
		listenersB, []InternalRoute{routeB},
		nil,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig gw-b failed: %v", err)
	}

	updater := &mockProxyUpdater{}
	pub := NewInProcessDataplanePublisher(updater)
	if err := pub.PublishDataplaneConfig(ctx, gwA, cfgA); err != nil {
		t.Fatalf("PublishDataplaneConfig gwA failed: %v", err)
	}
	if err := pub.PublishDataplaneConfig(ctx, gwB, cfgB); err != nil {
		t.Fatalf("PublishDataplaneConfig gwB failed: %v", err)
	}

	// Check top-level routes applied to proxy
	var foundA, foundB bool
	for _, r := range updater.routes {
		for _, rule := range r.Rules {
			for _, b := range rule.Backends {
				if b.Host == "backend-a" {
					foundA = true
					if b.TLSConfig == nil || b.TLSConfig.ClientCert == nil {
						t.Errorf("expected backend-a to carry client cert, got nil")
					}
				}
				if b.Host == "backend-b" {
					foundB = true
					if b.TLSConfig != nil && b.TLSConfig.ClientCert != nil {
						t.Errorf("expected backend-b to carry NO client cert, but got: %v", b.TLSConfig.ClientCert)
					}
				}
			}
		}
	}
	if !foundA {
		t.Errorf("backend-a not found in updater routes")
	}
	if !foundB {
		t.Errorf("backend-b not found in updater routes")
	}

	// Check listener routes applied to proxy
	for _, l := range updater.listeners {
		for _, r := range l.Routes {
			for _, rule := range r.Rules {
				for _, b := range rule.Backends {
					if b.Host == "backend-a" {
						if b.TLSConfig == nil || b.TLSConfig.ClientCert == nil {
							t.Errorf("expected listener backend-a to carry client cert, got nil")
						}
					}
					if b.Host == "backend-b" {
						if b.TLSConfig != nil && b.TLSConfig.ClientCert != nil {
							t.Errorf("expected listener backend-b to carry NO client cert, but got: %v", b.TLSConfig.ClientCert)
						}
					}
				}
			}
		}
	}
}

func TestDataplaneConfig_Roundtrip_ClientValidation(t *testing.T) {
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gateway"}
	caPEM := []byte("-----BEGIN CERTIFICATE-----\nMIICfakecert\n-----END CERTIFICATE-----\n")

	listeners := []InternalListener{
		{
			Name:        "https",
			Protocol:    gatewayv1.HTTPSProtocolType,
			Port:        443,
			Hostname:    "example.com",
			GatewayName: gwKey,
			ClientValidation: &InternalClientValidation{
				CACertPEMs: [][]byte{caPEM},
				Mode:       gatewayv1.AllowValidOnly,
			},
		},
		{
			Name:        "http",
			Protocol:    gatewayv1.HTTPProtocolType,
			Port:        80,
			Hostname:    "example.com",
			GatewayName: gwKey,
		},
	}

	cfg, err := BuildDataplaneConfig(gwKey, listeners, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}

	data, err := cfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	restored, err := UnmarshalDataplaneConfig(data)
	if err != nil {
		t.Fatalf("UnmarshalDataplaneConfig failed: %v", err)
	}

	if len(restored.Listeners) != 2 {
		t.Fatalf("expected 2 listeners, got %d", len(restored.Listeners))
	}

	httpsLis := restored.Listeners[0]
	if httpsLis.ClientValidation == nil {
		t.Fatalf("expected ClientValidation to be restored, got nil")
	}
	if httpsLis.ClientValidation.Mode != gatewayv1.AllowValidOnly {
		t.Errorf("expected Mode %v, got %v", gatewayv1.AllowValidOnly, httpsLis.ClientValidation.Mode)
	}
	if len(httpsLis.ClientValidation.CACertPEMs) != 1 || string(httpsLis.ClientValidation.CACertPEMs[0]) != string(caPEM) {
		t.Errorf("expected CACertPEMs to be restored, got %v", httpsLis.ClientValidation.CACertPEMs)
	}

	httpLis := restored.Listeners[1]
	if httpLis.ClientValidation != nil {
		t.Errorf("expected http listener ClientValidation to be nil, got %v", httpLis.ClientValidation)
	}
}

func TestInProcessDataplanePublisher_ConflictingHostnameCertificates(t *testing.T) {
	ctx := t.Context()

	now := metav1.Now()
	olderTime := metav1.NewTime(now.Add(-10 * time.Minute))
	newerTime := metav1.NewTime(now.Add(-5 * time.Minute))

	certPEM_A, keyPEM_A := generateTestCertPEM(t, "shared.example.com")
	certPEM_B, keyPEM_B := generateTestCertPEM(t, "shared.example.com")

	secretA := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "secret-a", Namespace: "default"},
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM_A,
			corev1.TLSPrivateKeyKey: keyPEM_A,
		},
	}
	secretB := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "secret-b", Namespace: "default"},
		Data: map[string][]byte{
			corev1.TLSCertKey:       certPEM_B,
			corev1.TLSPrivateKeyKey: keyPEM_B,
		},
	}

	gwA := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "gw-a-older",
			Namespace:         "default",
			CreationTimestamp: olderTime,
			Generation:        1,
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "reference-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https-shared",
					Port:     443,
					Protocol: gatewayv1.HTTPSProtocolType,
					Hostname: Ptr(gatewayv1.Hostname("shared.example.com")),
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{Name: "secret-a"},
						},
					},
				},
			},
		},
	}

	gwB := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "gw-b-newer",
			Namespace:         "default",
			CreationTimestamp: newerTime,
			Generation:        1,
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "reference-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https-shared",
					Port:     443,
					Protocol: gatewayv1.HTTPSProtocolType,
					Hostname: Ptr(gatewayv1.Hostname("shared.example.com")),
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{Name: "secret-b"},
						},
					},
				},
			},
		},
	}

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "reference-class"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "test-controller",
		},
	}

	secrets := map[types.NamespacedName]*corev1.Secret{
		{Namespace: "default", Name: "secret-a"}: secretA,
		{Namespace: "default", Name: "secret-b"}: secretB,
	}

	inputs := ModelInputs{
		Gateways:       []*gatewayv1.Gateway{gwB, gwA}, // passed in arbitrary order
		GatewayClasses: []*gatewayv1.GatewayClass{gc},
		Secrets:        compileSecrets(secrets),
		ControllerName: "test-controller",
		AllInOneMode:   true,
	}

	outputs := ComputeOutputs(inputs)

	gwAKey := types.NamespacedName{Namespace: "default", Name: "gw-a-older"}
	gwBKey := types.NamespacedName{Namespace: "default", Name: "gw-b-newer"}

	cfgA := outputs.DataplaneConfigs[gwAKey]
	cfgB := outputs.DataplaneConfigs[gwBKey]

	if cfgA == nil {
		t.Fatalf("expected DataplaneConfig for gw-a-older")
	}
	if cfgB == nil {
		t.Fatalf("expected DataplaneConfig for gw-b-newer")
	}

	// gw-a-older (winner) carries the certificate for shared.example.com
	if len(cfgA.Listeners) != 1 || cfgA.Listeners[0].Hostname != "shared.example.com" || len(cfgA.Listeners[0].CertificateIDs) != 1 {
		t.Errorf("gw-a-older expected listener for shared.example.com with 1 certificate ID, got %+v", cfgA.Listeners)
	}

	// gw-b-newer (loser, Programmed=False) must NOT carry certificate for shared.example.com
	if len(cfgB.Listeners) != 0 || len(cfgB.Certificates) != 0 {
		t.Errorf("gw-b-newer should NOT carry listeners or certificates when excluded, got listeners=%+v certs=%d", cfgB.Listeners, len(cfgB.Certificates))
	}

	// Publish both configs to InProcessDataplanePublisher
	updater := &mockProxyUpdater{}
	pub := NewInProcessDataplanePublisher(updater)
	if err := pub.PublishDataplaneConfig(ctx, gwA, cfgA); err != nil {
		t.Fatalf("PublishDataplaneConfig gwA failed: %v", err)
	}
	if err := pub.PublishDataplaneConfig(ctx, gwB, cfgB); err != nil {
		t.Fatalf("PublishDataplaneConfig gwB failed: %v", err)
	}

	// updater must only carry the winner's cert for shared.example.com
	if len(updater.listeners) != 1 || len(updater.listeners[0].Certificates) != 1 {
		t.Fatalf("expected 1 listener with 1 cert in updater, got %+v", updater.listeners)
	}
	appliedCert := updater.listeners[0].Certificates[0]
	expectedCert, err := tls.X509KeyPair(certPEM_A, keyPEM_A)
	if err != nil {
		t.Fatalf("failed to parse expected cert A: %v", err)
	}
	if !bytes.Equal(appliedCert.Certificate[0], expectedCert.Certificate[0]) {
		t.Errorf("expected winner (gw-a) certificate to be served for shared.example.com")
	}
}

func TestApplyDataplaneConfig_MissingBackendClientCertID(t *testing.T) {
	updater := &mockProxyUpdater{}

	// 1. Apply initial valid config
	initialCfg := &DataplaneConfig{
		GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
		Routes: []InternalRoute{
			{
				Hostnames: routeHostnamesFromStrings("initial.example.com"),
				Rules: []InternalRule{
					{
						Backends: []InternalBackend{
							{Host: "initial-backend", Port: 8080},
						},
					},
				},
			},
		},
	}
	initialData, err := initialCfg.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal initial config: %v", err)
	}
	if err := ApplyDataplaneConfig(updater, initialData); err != nil {
		t.Fatalf("failed to apply initial config: %v", err)
	}
	if len(updater.routes) != 1 || updater.routes[0].Hostnames[0].Hostname != "initial.example.com" {
		t.Fatalf("expected initial config in updater")
	}

	clientCert := generateTestTLSCert(t, false, "client.example.com", nil)
	h := sha256.Sum256(clientCert.Certificate[0])
	clientCertID := hex.EncodeToString(h[:])
	certData, err := tlsCertToData(clientCert)
	if err != nil {
		t.Fatalf("failed to convert client cert to data: %v", err)
	}

	t.Run("route backend with missing ClientCertID is rejected and previous config persists", func(t *testing.T) {
		missingCfg := &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
			Routes: []InternalRoute{
				{
					Hostnames: routeHostnamesFromStrings("secure.example.com"),
					Rules: []InternalRule{
						{
							Backends: []InternalBackend{
								{
									Host: "secure-backend",
									Port: 8443,
									TLSConfig: &InternalTLSConfig{
										Hostname:     "secure-backend",
										ClientCertID: clientCertID,
									},
								},
							},
						},
					},
				},
			},
			Certificates: map[string]CertificateData{}, // clientCertID is absent
		}
		missingData, err := missingCfg.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal missing config: %v", err)
		}

		err = ApplyDataplaneConfig(updater, missingData)
		if err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject config with missing ClientCertID")
		}

		// Verify previously applied config stays in effect
		if len(updater.routes) != 1 || updater.routes[0].Hostnames[0].Hostname != "initial.example.com" {
			t.Fatalf("expected previously applied config to stay in effect, got routes: %+v", updater.routes)
		}
		if updater.routes[0].Rules[0].Backends[0].Host != "initial-backend" {
			t.Fatalf("expected initial backend to stay in effect")
		}

		// The same config with the certificate present applies as today
		missingCfg.Certificates[clientCertID] = certData
		validData, err := missingCfg.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal valid config: %v", err)
		}
		if err := ApplyDataplaneConfig(updater, validData); err != nil {
			t.Fatalf("expected ApplyDataplaneConfig to succeed with certificate present: %v", err)
		}
		if len(updater.routes) != 1 || updater.routes[0].Hostnames[0].Hostname != "secure.example.com" {
			t.Fatalf("expected updated config to be applied, got routes: %+v", updater.routes)
		}
		appliedBackend := updater.routes[0].Rules[0].Backends[0]
		if appliedBackend.TLSConfig == nil || appliedBackend.TLSConfig.ClientCert == nil {
			t.Fatalf("expected ClientCert to be wired when certificate is present")
		}
		if !bytes.Equal(appliedBackend.TLSConfig.ClientCert.Certificate[0], clientCert.Certificate[0]) {
			t.Errorf("expected wired client certificate to match")
		}
	})

	t.Run("listener backend with missing ClientCertID is rejected", func(t *testing.T) {
		missingCfg := &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
			Listeners: []InternalListener{
				{
					Name: "https",
					Routes: []InternalRoute{
						{
							Rules: []InternalRule{
								{
									Backends: []InternalBackend{
										{
											Host: "listener-backend",
											Port: 8443,
											TLSConfig: &InternalTLSConfig{
												Hostname:     "listener-backend",
												ClientCertID: "missing-cert-id",
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Certificates: map[string]CertificateData{},
		}
		missingData, err := missingCfg.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal missing config: %v", err)
		}
		if err := ApplyDataplaneConfig(updater, missingData); err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject listener config with missing ClientCertID")
		}
	})

	t.Run("mirror backend with missing ClientCertID is rejected", func(t *testing.T) {
		missingCfg := &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
			Routes: []InternalRoute{
				{
					Hostnames: routeHostnamesFromStrings("mirror.example.com"),
					Rules: []InternalRule{
						{
							Backends: []InternalBackend{
								{Host: "normal-backend", Port: 8080},
							},
							Mirrors: []InternalMirror{
								{
									Backend: InternalBackend{
										Host: "mirror-backend",
										Port: 8443,
										TLSConfig: &InternalTLSConfig{
											Hostname:     "mirror-backend",
											ClientCertID: "missing-mirror-cert-id",
										},
									},
									Numerator:   1,
									Denominator: 1,
								},
							},
						},
					},
				},
			},
			Certificates: map[string]CertificateData{},
		}
		missingData, err := missingCfg.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal missing config: %v", err)
		}
		if err := ApplyDataplaneConfig(updater, missingData); err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject mirror config with missing ClientCertID")
		}
	})
}

func TestDataplaneConfig_Revision(t *testing.T) {
	base := func() *DataplaneConfig {
		return &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "my-gw"},
			Listeners: []InternalListener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		}
	}

	baseRev, err := base().ComputeRevision()
	if err != nil || baseRev == "" {
		t.Fatalf("ComputeRevision failed: %v", err)
	}

	tests := []struct {
		name      string
		cfg       *DataplaneConfig
		wantEqual bool
	}{
		{
			name:      "equal configs produce identical revision",
			cfg:       base(),
			wantEqual: true,
		},
		{
			name: "existing revision field ignored",
			cfg: func() *DataplaneConfig {
				c := base()
				c.Revision = "old-revision"
				return c
			}(),
			wantEqual: true,
		},
		{
			name: "one-field change produces different revision",
			cfg: func() *DataplaneConfig {
				c := base()
				c.Listeners[0].Port = 8080
				return c
			}(),
			wantEqual: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rev, err := tc.cfg.ComputeRevision()
			if err != nil {
				t.Fatalf("ComputeRevision failed: %v", err)
			}
			if (rev == baseRev) != tc.wantEqual {
				t.Errorf("got revision %q, base %q, wantEqual=%v", rev, baseRev, tc.wantEqual)
			}
		})
	}
}

func TestInProcessDataplanePublisher_PublishDataplaneConfig_ApplyError(t *testing.T) {
	updater := &mockProxyUpdater{}
	pub := NewInProcessDataplanePublisher(updater)

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-1"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-1"}
	badConfig := &DataplaneConfig{
		GatewayName: gwKey,
		Certificates: map[string]CertificateData{
			"invalid-cert": {
				Certificate: [][]byte{[]byte("invalid-cert-bytes")},
				PrivateKey:  []byte("invalid-key-bytes"),
			},
		},
	}

	ctx := t.Context()
	if err := pub.PublishDataplaneConfig(ctx, gw, badConfig); err != nil {
		t.Fatalf("expected PublishDataplaneConfig to succeed without error, got: %v", err)
	}

	result, err := pub.WaitApplied(ctx, gw, badConfig.Revision)
	if err != nil {
		t.Fatalf("expected WaitApplied to succeed without error, got: %v", err)
	}
	if len(result.Rejections) != 1 {
		t.Fatalf("expected 1 rejection, got %d", len(result.Rejections))
	}
	if result.Rejections[0].DataPlane != "in-process" {
		t.Errorf("expected DataPlane %q, got %q", "in-process", result.Rejections[0].DataPlane)
	}
	if result.Rejections[0].Reason == "" {
		t.Errorf("expected non-empty rejection reason")
	}
	if result.Applied != 0 {
		t.Errorf("expected 0 applied, got %d", result.Applied)
	}

	// Valid config succeeds and updates proxy updater
	validConfig := &DataplaneConfig{
		GatewayName: gwKey,
		Routes: []InternalRoute{
			{
				Hostnames: routeHostnamesFromStrings("valid.example.com"),
			},
		},
	}
	if err := pub.PublishDataplaneConfig(ctx, gw, validConfig); err != nil {
		t.Fatalf("expected PublishDataplaneConfig to succeed, got: %v", err)
	}
	validResult, err := pub.WaitApplied(ctx, gw, validConfig.Revision)
	if err != nil {
		t.Fatalf("expected WaitApplied to succeed, got: %v", err)
	}
	if validResult.Applied != 1 {
		t.Errorf("expected 1 applied, got %d", validResult.Applied)
	}
	if len(validResult.Rejections) != 0 {
		t.Errorf("expected 0 rejections, got %d", len(validResult.Rejections))
	}
	if len(updater.routes) != 1 || updater.routes[0].Hostnames[0].Hostname != "valid.example.com" {
		t.Errorf("expected updater to receive valid config")
	}
}

func TestInProcessDataplanePublisher_WaitApplied_NeverPublishedRevision(t *testing.T) {
	updater := &mockProxyUpdater{}
	pub := NewInProcessDataplanePublisher(updater)
	ctx := t.Context()

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-test"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: gwKey.Name},
	}

	// 1. Gateway never published at all: reports NotAnswered=1.
	resUnseenGateway, err := pub.WaitApplied(ctx, gw, "rev-1")
	if err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
	if resUnseenGateway.NotAnswered != 1 || resUnseenGateway.Applied != 0 || len(resUnseenGateway.Rejections) != 0 {
		t.Errorf("expected NotAnswered=1 on unseen gateway, got: %+v", resUnseenGateway)
	}

	// 2. Publish config with revision "rev-1".
	config := &DataplaneConfig{
		GatewayName: gwKey,
		Revision:    "rev-1",
	}
	if err := pub.PublishDataplaneConfig(ctx, gw, config); err != nil {
		t.Fatalf("PublishDataplaneConfig failed: %v", err)
	}

	// 3. Ask for a revision that was never published: reports NotAnswered=1.
	resNeverPublishedRevision, err := pub.WaitApplied(ctx, gw, "never-published-rev")
	if err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
	if resNeverPublishedRevision.NotAnswered != 1 || resNeverPublishedRevision.Applied != 0 || len(resNeverPublishedRevision.Rejections) != 0 {
		t.Errorf("expected NotAnswered=1 on never published revision, got: %+v", resNeverPublishedRevision)
	}

	// 4. Ask for the published revision: reports Applied=1.
	resPublished, err := pub.WaitApplied(ctx, gw, "rev-1")
	if err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
	if resPublished.Applied != 1 || resPublished.NotAnswered != 0 || len(resPublished.Rejections) != 0 {
		t.Errorf("expected Applied=1 on published revision, got: %+v", resPublished)
	}
}

type fakePublisherForMulti struct {
	publishErr  error
	waitResult  PublishResult
	waitErr     error
	published   []*DataplaneConfig
	waitGateway *gatewayv1.Gateway
	waitRev     string
}

func (f *fakePublisherForMulti) PublishDataplaneConfig(ctx context.Context, gateway *gatewayv1.Gateway, config *DataplaneConfig) error {
	f.published = append(f.published, config)
	return f.publishErr
}

func (f *fakePublisherForMulti) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	f.waitGateway = gateway
	f.waitRev = revision
	return f.waitResult, f.waitErr
}

func TestMultiDataplanePublisher(t *testing.T) {
	ctx := t.Context()
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-1"},
	}
	cfg := &DataplaneConfig{Revision: "rev-1"}

	// 1. Constructor edge cases
	if res := NewMultiDataplanePublisher(); res != nil {
		t.Errorf("expected nil for empty publishers, got %v", res)
	}
	if res := NewMultiDataplanePublisher(nil, nil); res != nil {
		t.Errorf("expected nil for all nil publishers, got %v", res)
	}

	singlePub := &fakePublisherForMulti{}
	if res := NewMultiDataplanePublisher(nil, singlePub, nil); res != DataplanePublisher(singlePub) {
		t.Errorf("expected single publisher returned directly, got %v", res)
	}

	// 2. PublishDataplaneConfig broadcasts and joins errors
	pub1 := &fakePublisherForMulti{publishErr: errors.New("err1")}
	pub2 := &fakePublisherForMulti{publishErr: errors.New("err2")}
	multi := NewMultiDataplanePublisher(pub1, pub2)

	err := multi.PublishDataplaneConfig(ctx, gw, cfg)
	if err == nil {
		t.Fatal("expected joined error, got nil")
	}
	if !strings.Contains(err.Error(), "err1") || !strings.Contains(err.Error(), "err2") {
		t.Errorf("expected joined error to contain both err1 and err2, got %q", err.Error())
	}
	if len(pub1.published) != 1 || len(pub2.published) != 1 {
		t.Errorf("expected both publishers to receive config, got %d and %d", len(pub1.published), len(pub2.published))
	}

	// 3. WaitApplied aggregates results and joins errors
	pub1.waitResult = PublishResult{
		Applied:     2,
		Rejections:  []DataPlaneRejection{{DataPlane: "dp1", Reason: "bad config"}},
		NotAnswered: 1,
	}
	pub1.waitErr = errors.New("wait-err1")

	pub2.waitResult = PublishResult{
		Applied:     3,
		Rejections:  []DataPlaneRejection{{DataPlane: "dp2", Reason: "crash"}},
		NotAnswered: 2,
	}
	pub2.waitErr = errors.New("wait-err2")

	res, err := multi.WaitApplied(ctx, gw, "rev-1")
	if err == nil {
		t.Fatal("expected joined wait error, got nil")
	}
	if !strings.Contains(err.Error(), "wait-err1") || !strings.Contains(err.Error(), "wait-err2") {
		t.Errorf("expected joined error to contain wait-err1 and wait-err2, got %q", err.Error())
	}
	if res.Applied != 5 {
		t.Errorf("expected Applied=5, got %d", res.Applied)
	}
	if res.NotAnswered != 3 {
		t.Errorf("expected NotAnswered=3, got %d", res.NotAnswered)
	}
	if len(res.Rejections) != 2 {
		t.Fatalf("expected 2 rejections, got %d", len(res.Rejections))
	}
	if res.Rejections[0].DataPlane != "dp1" || res.Rejections[1].DataPlane != "dp2" {
		t.Errorf("unexpected rejections order: %+v", res.Rejections)
	}
}

func TestDataplaneConfigPathRegexRoundTrip(t *testing.T) {
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "regex-gw", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			Listeners: []gatewayv1.Listener{
				{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80},
			},
		},
	}
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "items-svc", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Port: 8080}},
		},
	}
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "regex-route", Namespace: "default"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "regex-gw"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Matches: []gatewayv1.HTTPRouteMatch{
						{
							Path: &gatewayv1.HTTPPathMatch{
								Type:  Ptr(gatewayv1.PathMatchRegularExpression),
								Value: Ptr("^/items/[0-9]+$"),
							},
						},
					},
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: "items-svc",
									Port: Ptr(gatewayv1.PortNumber(8080)),
								},
							},
						},
					},
				},
			},
		},
	}

	compiled := CompileModel(ModelInputs{
		Gateways:   []*gatewayv1.Gateway{gateway},
		HTTPRoutes: []*gatewayv1.HTTPRoute{route},
		Services: map[types.NamespacedName]*corev1.Service{
			{Namespace: "default", Name: "items-svc"}: service,
		},
		Namespaces: map[string]*corev1.Namespace{
			"default": {ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		},
	})
	compiledGateway := compiled.Gateways[types.NamespacedName{Namespace: "default", Name: "regex-gw"}]
	config, err := BuildGatewayDataplaneConfig(compiledGateway)
	if err != nil {
		t.Fatalf("BuildGatewayDataplaneConfig failed: %v", err)
	}

	data, err := config.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	restored, err := UnmarshalDataplaneConfig(data)
	if err != nil {
		t.Fatalf("UnmarshalDataplaneConfig failed: %v", err)
	}

	matchingRequest := httptest.NewRequest("GET", "http://example.com/items/42", nil)
	matchedRule, _ := MatchRoute(restored.Routes, matchingRequest)
	if matchedRule == nil || len(matchedRule.Backends) != 1 || matchedRule.Backends[0].Host != "items-svc.default.svc.cluster.local" {
		t.Fatalf("expected matching path after round-trip, got %+v", matchedRule)
	}

	nonMatchingRequest := httptest.NewRequest("GET", "http://example.com/items/abc", nil)
	if unmatchedRule, _ := MatchRoute(restored.Routes, nonMatchingRequest); unmatchedRule != nil {
		t.Errorf("expected non-matching path to return nil after round-trip, got %+v", unmatchedRule)
	}
}

func TestDataplaneConfig_ExtensionRefRoundTripAndCertDeduplication(t *testing.T) {
	const controllerName = "example.io/controller"
	vanityGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "VanityRedirect"}
	authGK := schema.GroupKind{Group: "auth.k8s.io", Kind: "TokenCheck"}
	plainGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "PlainFilter"}

	vanityServiceKey := types.NamespacedName{Namespace: "redirect-system", Name: "vanity-extproc"}
	authServiceKey := types.NamespacedName{Namespace: "auth-system", Name: "auth-extproc"}
	plainServiceKey := types.NamespacedName{Namespace: "redirect-system", Name: "plain-extproc"}
	backendServiceKey := types.NamespacedName{Namespace: "default", Name: "app-backend"}

	clientCertSecret := generatePEMSecret(t, "gw-client-cert", "default", "gw-client.example.com")
	vanityCAPEM, _ := generateTestCertPEM(t, "vanity.redirect-system.svc")
	authCAPEM, _ := generateTestCertPEM(t, "auth.auth-system.svc")
	backendCAPEM, _ := generateTestCertPEM(t, "app.default.svc")

	gateway := makeExtProcTestGateway("default", "gw-extproc", &gatewayv1.SecretObjectReference{
		Name: "gw-client-cert",
	})
	ruleName := gatewayv1.SectionName("vanity-rule")
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "extproc-route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "gw-extproc"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Name: &ruleName,
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "VanityRedirect",
								Name:  "vanity-config",
							},
						},
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "auth.k8s.io",
								Kind:  "TokenCheck",
								Name:  "auth-config",
							},
						},
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "PlainFilter",
								Name:  "plain-config",
							},
						},
					},
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: "app-backend",
									Port: Ptr(gatewayv1.PortNumber(8443)),
								},
							},
						},
					},
				},
			},
		},
	}

	outputs := ComputeOutputs(ModelInputs{
		Gateways:       []*gatewayv1.Gateway{gateway},
		GatewayClasses: []*gatewayv1.GatewayClass{makeExtProcTestGatewayClass()},
		HTTPRoutes:     []*gatewayv1.HTTPRoute{route},
		Services: map[types.NamespacedName]*corev1.Service{
			vanityServiceKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: vanityServiceKey.Namespace, Name: vanityServiceKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "grpc", Port: 9443}}},
			},
			authServiceKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: authServiceKey.Namespace, Name: authServiceKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "grpc", Port: 9444}}},
			},
			plainServiceKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: plainServiceKey.Namespace, Name: plainServiceKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "grpc", Port: 9001}}},
			},
			backendServiceKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: backendServiceKey.Namespace, Name: backendServiceKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 8443}}},
			},
		},
		BackendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "vanity-tls"},
				Spec: gatewayv1.BackendTLSPolicySpec{
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
						{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: "vanity-extproc"}},
					},
					Validation: gatewayv1.BackendTLSPolicyValidation{
						Hostname:          "vanity.redirect-system.svc",
						CACertificateRefs: []gatewayv1.LocalObjectReference{{Kind: "ConfigMap", Name: "vanity-ca"}},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "auth-system", Name: "auth-tls"},
				Spec: gatewayv1.BackendTLSPolicySpec{
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
						{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: "auth-extproc"}},
					},
					Validation: gatewayv1.BackendTLSPolicyValidation{
						Hostname:          "auth.auth-system.svc",
						CACertificateRefs: []gatewayv1.LocalObjectReference{{Kind: "ConfigMap", Name: "auth-ca"}},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend-tls"},
				Spec: gatewayv1.BackendTLSPolicySpec{
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
						{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: "app-backend"}},
					},
					Validation: gatewayv1.BackendTLSPolicyValidation{
						Hostname:          "app.default.svc",
						CACertificateRefs: []gatewayv1.LocalObjectReference{{Kind: "ConfigMap", Name: "backend-ca"}},
					},
				},
			},
		},
		ConfigMaps: compileConfigMaps(map[types.NamespacedName]*corev1.ConfigMap{
			{Namespace: "redirect-system", Name: "vanity-ca"}: {
				ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "vanity-ca"},
				Data:       map[string]string{"ca.crt": string(vanityCAPEM)},
			},
			{Namespace: "auth-system", Name: "auth-ca"}: {
				ObjectMeta: metav1.ObjectMeta{Namespace: "auth-system", Name: "auth-ca"},
				Data:       map[string]string{"ca.crt": string(authCAPEM)},
			},
			{Namespace: "default", Name: "backend-ca"}: {
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend-ca"},
				Data:       map[string]string{"ca.crt": string(backendCAPEM)},
			},
		}),
		Secrets: compileSecrets(map[types.NamespacedName]*corev1.Secret{
			{Namespace: "default", Name: "gw-client-cert"}: clientCertSecret,
		}),
		ExtProcServices: map[schema.GroupKind]string{
			vanityGK: "redirect-system/vanity-extproc:9443",
			authGK:   "auth-system/auth-extproc:9444",
			plainGK:  "redirect-system/plain-extproc:9001",
		},
		ControllerName: controllerName,
	})

	config := outputs.DataplaneConfigs[types.NamespacedName{Namespace: "default", Name: "gw-extproc"}]
	if config == nil {
		t.Fatal("expected DataplaneConfig for gw-extproc")
	}
	if len(config.Certificates) != 1 {
		t.Fatalf("expected 1 deduplicated client certificate in Certificates map, got %d", len(config.Certificates))
	}
	if _, ok := config.Certificates[config.BackendClientCertID]; !ok {
		t.Fatalf("expected BackendClientCertID %q in Certificates map", config.BackendClientCertID)
	}

	data, err := config.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if strings.Contains(string(data), "ClientCert\":") {
		t.Errorf("expected ClientCert key material to be omitted from serialized TLSConfig")
	}

	restored, err := UnmarshalDataplaneConfig(data)
	if err != nil {
		t.Fatalf("UnmarshalDataplaneConfig failed: %v", err)
	}
	if len(restored.Routes) != 1 || len(restored.Routes[0].Rules) != 1 || len(restored.Routes[0].Rules[0].ExtensionRefs) != 3 {
		t.Fatalf("expected 3 ExtensionRefs after round-trip, got %+v", restored.Routes)
	}

	firstRef := restored.Routes[0].Rules[0].ExtensionRefs[0]
	if firstRef.Group != "redirect.k8s.io" || firstRef.Kind != "VanityRedirect" ||
		firstRef.Namespace != "default" || firstRef.Name != "vanity-config" ||
		firstRef.RouteNamespace != "default" || firstRef.RouteName != "extproc-route" || firstRef.RouteRuleName != "vanity-rule" ||
		firstRef.ServiceNamespace != "redirect-system" || firstRef.ServiceName != "vanity-extproc" ||
		firstRef.Host != "vanity-extproc.redirect-system.svc.cluster.local" || firstRef.Port != 9443 {
		t.Errorf("unexpected first ExtensionRef after round-trip: %+v", firstRef)
	}
	if firstRef.TLSConfig == nil || firstRef.TLSConfig.Hostname != "vanity.redirect-system.svc" ||
		firstRef.TLSConfig.ClientCertID != config.BackendClientCertID || len(firstRef.TLSConfig.CACerts) != 1 {
		t.Errorf("unexpected first ExtensionRef TLSConfig after round-trip: %+v", firstRef.TLSConfig)
	}

	updater := &mockProxyUpdater{}
	if err := ApplyDataplaneConfig(updater, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	appliedRule := updater.routes[0].Rules[0]
	backendCert := appliedRule.Backends[0].TLSConfig.ClientCert
	vanityCert := appliedRule.ExtensionRefs[0].TLSConfig.ClientCert
	authCert := appliedRule.ExtensionRefs[1].TLSConfig.ClientCert
	if backendCert == nil || vanityCert == nil || authCert == nil {
		t.Fatalf("expected resolved ClientCert on backend and TLS ExtensionRefs")
	}
	if vanityCert != backendCert || authCert != backendCert {
		t.Errorf("expected TLS ExtensionRefs and backend to share the deduplicated parsed ClientCert pointer")
	}
	if appliedRule.ExtensionRefs[2].TLSConfig != nil {
		t.Errorf("expected plaintext ExtensionRef to keep nil TLSConfig, got %+v", appliedRule.ExtensionRefs[2].TLSConfig)
	}
	if len(updater.listeners) != 1 || len(updater.listeners[0].Routes) != 1 || len(updater.listeners[0].Routes[0].Rules[0].ExtensionRefs) != 3 {
		t.Fatalf("expected listener routes to include ExtensionRefs, got %+v", updater.listeners)
	}
	listenerVanityCert := updater.listeners[0].Routes[0].Rules[0].ExtensionRefs[0].TLSConfig.ClientCert
	if listenerVanityCert != backendCert {
		t.Errorf("expected listener ExtensionRef to share deduplicated ClientCert pointer")
	}

	// Verify revision changes when an ExtensionRef target changes.
	originalRevision, err := config.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision failed: %v", err)
	}
	modified := *restored
	modified.Routes = append([]InternalRoute(nil), restored.Routes...)
	modified.Routes[0].Rules = append([]InternalRule(nil), restored.Routes[0].Rules...)
	modified.Routes[0].Rules[0].ExtensionRefs = append([]InternalExtensionRef(nil), restored.Routes[0].Rules[0].ExtensionRefs...)
	modified.Routes[0].Rules[0].ExtensionRefs[2].Port = 9002
	updatedRevision, err := modified.ComputeRevision()
	if err != nil {
		t.Fatalf("ComputeRevision on modified config failed: %v", err)
	}
	if updatedRevision == originalRevision {
		t.Errorf("expected revision to change when ExtensionRef port changes, both were %s", originalRevision)
	}
}

func TestApplyDataplaneConfig_MissingExtensionRefClientCertID(t *testing.T) {
	updater := &mockProxyUpdater{}

	initialConfig := &DataplaneConfig{
		GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
		Routes: []InternalRoute{
			{
				Hostnames: routeHostnamesFromStrings("initial.example.com"),
				Rules: []InternalRule{
					{Backends: []InternalBackend{{Host: "initial-backend", Port: 8080}}},
				},
			},
		},
	}
	initialData, err := initialConfig.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal initial config: %v", err)
	}
	if err := ApplyDataplaneConfig(updater, initialData); err != nil {
		t.Fatalf("failed to apply initial config: %v", err)
	}

	t.Run("route extensionRef with missing ClientCertID is rejected and previous config persists", func(t *testing.T) {
		missingConfig := &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
			Routes: []InternalRoute{
				{
					Hostnames: routeHostnamesFromStrings("extproc.example.com"),
					Rules: []InternalRule{
						{
							ExtensionRefs: []InternalExtensionRef{
								{
									Host: "extproc.redirect-system.svc.cluster.local",
									Port: 9443,
									TLSConfig: &InternalTLSConfig{
										Hostname:     "extproc.redirect-system.svc",
										ClientCertID: "missing-extproc-cert-id",
									},
								},
							},
						},
					},
				},
			},
			Certificates: map[string]CertificateData{},
		}
		missingData, err := missingConfig.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal missing config: %v", err)
		}
		if err := ApplyDataplaneConfig(updater, missingData); err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject route ExtensionRef with missing ClientCertID")
		}
		if len(updater.routes) != 1 || updater.routes[0].Hostnames[0].Hostname != "initial.example.com" {
			t.Fatalf("expected previously applied config to stay in effect, got routes: %+v", updater.routes)
		}
	})

	t.Run("listener extensionRef with missing ClientCertID is rejected", func(t *testing.T) {
		missingConfig := &DataplaneConfig{
			GatewayName: types.NamespacedName{Namespace: "default", Name: "gw-1"},
			Listeners: []InternalListener{
				{
					Name: "http",
					Routes: []InternalRoute{
						{
							Rules: []InternalRule{
								{
									ExtensionRefs: []InternalExtensionRef{
										{
											Host: "extproc.redirect-system.svc.cluster.local",
											Port: 9443,
											TLSConfig: &InternalTLSConfig{
												Hostname:     "extproc.redirect-system.svc",
												ClientCertID: "missing-listener-extproc-cert-id",
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Certificates: map[string]CertificateData{},
		}
		missingData, err := missingConfig.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal missing config: %v", err)
		}
		if err := ApplyDataplaneConfig(updater, missingData); err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject listener ExtensionRef with missing ClientCertID")
		}
	})
}

func TestBuildAndApplyDataplaneConfig_ListenerCertificates(t *testing.T) {
	cert1 := generateTestTLSCert(t, true, "shared.example.com", []string{"shared.example.com"})
	cert2 := generateTestTLSCert(t, false, "shared.example.com", []string{"shared.example.com"})
	cert3 := generateTestTLSCert(t, false, "extra.example.com", []string{"extra.example.com"})

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-certs"}
	el1 := EffectiveListener{
		Name:          "https-443",
		Protocol:      gatewayv1.HTTPSProtocolType,
		Port:          443,
		Hostname:      Ptr(gatewayv1.Hostname("shared.example.com")),
		ParentGateway: gwKey,
		Owner:         ListenerOwner{Kind: "Gateway", Namespace: gwKey.Namespace, Name: gwKey.Name},
		ListenerInfo: ListenerInfo{
			Certificates: []*tls.Certificate{cert1, cert3},
		},
	}
	el2 := EffectiveListener{
		Name:          "https-8443",
		Protocol:      gatewayv1.HTTPSProtocolType,
		Port:          8443,
		Hostname:      Ptr(gatewayv1.Hostname("shared.example.com")),
		ParentGateway: gwKey,
		Owner:         ListenerOwner{Kind: "Gateway", Namespace: gwKey.Namespace, Name: gwKey.Name},
		ListenerInfo: ListenerInfo{
			Certificates: []*tls.Certificate{cert2, cert3},
		},
	}

	listeners := []InternalListener{
		el1.ToInternalListener(),
		el2.ToInternalListener(),
	}

	cfg, err := BuildDataplaneConfig(gwKey, listeners, nil, nil)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}

	// cert3 is shared by both listeners, so only 3 unique certificates should be stored.
	if len(cfg.Certificates) != 3 {
		t.Fatalf("expected 3 deduplicated certificates, got %d", len(cfg.Certificates))
	}
	if len(cfg.Listeners) != 2 {
		t.Fatalf("expected 2 listeners, got %d", len(cfg.Listeners))
	}
	if len(cfg.Listeners[0].CertificateIDs) != 2 || len(cfg.Listeners[1].CertificateIDs) != 2 {
		t.Fatalf("expected 2 CertificateIDs per listener, got %v and %v",
			cfg.Listeners[0].CertificateIDs, cfg.Listeners[1].CertificateIDs)
	}
	if cfg.Listeners[0].CertificateIDs[0] == cfg.Listeners[1].CertificateIDs[0] {
		t.Errorf("expected distinct primary CertificateIDs for port 443 and port 8443 listeners")
	}
	if cfg.Listeners[0].CertificateIDs[1] != cfg.Listeners[1].CertificateIDs[1] {
		t.Errorf("expected shared cert3 to deduplicate to the same CertificateID")
	}

	data, err := cfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	updater := &mockProxyUpdater{}
	if err := ApplyDataplaneConfig(updater, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	if len(updater.listeners) != 2 {
		t.Fatalf("expected 2 applied listeners, got %d", len(updater.listeners))
	}
	if len(updater.listeners[0].Certificates) != 2 || len(updater.listeners[1].Certificates) != 2 {
		t.Fatalf("expected 2 resolved certificates per listener, got %d and %d",
			len(updater.listeners[0].Certificates), len(updater.listeners[1].Certificates))
	}
	if !bytes.Equal(updater.listeners[0].Certificates[0].Certificate[0], cert1.Certificate[0]) {
		t.Errorf("listener 0 first certificate mismatch")
	}
	if !bytes.Equal(updater.listeners[0].Certificates[1].Certificate[0], cert3.Certificate[0]) {
		t.Errorf("listener 0 second certificate mismatch")
	}
	if !bytes.Equal(updater.listeners[1].Certificates[0].Certificate[0], cert2.Certificate[0]) {
		t.Errorf("listener 1 first certificate mismatch")
	}
	if !bytes.Equal(updater.listeners[1].Certificates[1].Certificate[0], cert3.Certificate[0]) {
		t.Errorf("listener 1 second certificate mismatch")
	}

	t.Run("missing listener CertificateID is rejected", func(t *testing.T) {
		badCfg := &DataplaneConfig{
			GatewayName: gwKey,
			Listeners: []InternalListener{
				{
					Name:           "https-443",
					Protocol:       gatewayv1.HTTPSProtocolType,
					Port:           443,
					CertificateIDs: []string{"non-existent-cert-id"},
				},
			},
			Certificates: map[string]CertificateData{},
		}
		badData, err := badCfg.Marshal()
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		if err := ApplyDataplaneConfig(&mockProxyUpdater{}, badData); err == nil {
			t.Fatalf("expected ApplyDataplaneConfig to reject listener with missing CertificateID")
		}
	})
}
