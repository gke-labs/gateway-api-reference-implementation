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

package proxy

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type stubLocalAddrConn struct {
	net.Conn
	localAddr net.Addr
}

func (c stubLocalAddrConn) LocalAddr() net.Addr { return c.localAddr }

type certificateQuery struct {
	serverName string
	want       *tls.Certificate // nil expects an error
}

func testCertificate(t *testing.T, dnsName string) *tls.Certificate {
	t.Helper()
	_, certificate := generateTestCAAndCert(t, []string{dnsName}, nil)
	return &certificate
}

func httpsListener(port gatewayv1.PortNumber, hostname string, certificates ...*tls.Certificate) state.InternalListener {
	return state.InternalListener{Name: fmt.Sprintf("https-%d-%s", port, hostname), Protocol: gatewayv1.HTTPSProtocolType, Port: port, Hostname: hostname, Certificates: certificates}
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func startTLSListenerOnPort(t *testing.T, p *Proxy) (string, gatewayv1.PortNumber) {
	t.Helper()
	rawListener := listenLocal(t)
	server := &http.Server{Handler: p}
	go func() { _ = server.Serve(tls.NewListener(rawListener, p.TLSConfig())) }()
	t.Cleanup(func() { _ = server.Close() })
	return rawListener.Addr().String(), gatewayv1.PortNumber(rawListener.Addr().(*net.TCPAddr).Port)
}

func dialTLS(address, serverName string) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, &tls.Config{InsecureSkipVerify: true, ServerName: serverName})
}

func assertCertificateResult(t *testing.T, target, serverName string, gotDER []byte, err error, want *tls.Certificate) {
	t.Helper()
	if want == nil {
		if err == nil {
			t.Errorf("SNI %q on %s: expected failure, got certificate", serverName, target)
		}
		return
	}
	if err != nil {
		t.Fatalf("SNI %q on %s: unexpected error: %v", serverName, target, err)
	}
	if !bytes.Equal(gotDER, want.Certificate[0]) {
		t.Errorf("SNI %q on %s: served unexpected certificate", serverName, target)
	}
}

func assertDialCertificate(t *testing.T, address, serverName string, want *tls.Certificate) {
	t.Helper()
	connection, err := dialTLS(address, serverName)
	var gotDER []byte
	if err == nil {
		defer func() { _ = connection.Close() }()
		if peerCertificates := connection.ConnectionState().PeerCertificates; len(peerCertificates) > 0 {
			gotDER = peerCertificates[0].Raw
		}
	}
	assertCertificateResult(t, address, serverName, gotDER, err, want)
}

func assertGetCertificateOnPort(t *testing.T, p *Proxy, port int, serverName string, want *tls.Certificate) {
	t.Helper()
	got, err := p.GetCertificate(&tls.ClientHelloInfo{
		ServerName:        serverName,
		Conn:              stubLocalAddrConn{localAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}},
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	var gotDER []byte
	if err == nil && got != nil && len(got.Certificate) > 0 {
		gotDER = got.Certificate[0]
	}
	assertCertificateResult(t, fmt.Sprintf("port %d", port), serverName, gotDER, err, want)
}

func TestGetCertificate_SameHostnameDifferentPorts(t *testing.T) {
	certificate1, certificate2 := testCertificate(t, "shared.example.com"), testCertificate(t, "shared.example.com")
	certificateA, certificateB := testCertificate(t, "a.example.com"), testCertificate(t, "b.example.com")

	p := NewProxy()
	address1, port1 := startTLSListenerOnPort(t, p)
	address2, port2 := startTLSListenerOnPort(t, p)

	// Exercise DataplaneConfig serialization and verify both same-hostname
	// selection and cross-port isolation.
	config, err := state.BuildDataplaneConfig(
		types.NamespacedName{Namespace: "default", Name: "gw"},
		[]state.InternalListener{
			httpsListener(port1, "shared.example.com", certificate1),
			httpsListener(port2, "shared.example.com", certificate2),
			httpsListener(port1, "a.example.com", certificateA),
			httpsListener(port2, "b.example.com", certificateB),
		},
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}
	data, err := config.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if err := state.ApplyDataplaneConfig(p, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	assertDialCertificate(t, address1, "shared.example.com", certificate1)
	assertDialCertificate(t, address2, "shared.example.com", certificate2)
	assertDialCertificate(t, address1, "b.example.com", nil)
	assertDialCertificate(t, address2, "a.example.com", nil)
}

func TestGetCertificate_Selection(t *testing.T) {
	exactCertificate := testCertificate(t, "api.sub.example.com")
	longWildcardCertificate := testCertificate(t, "*.sub.example.com")
	shortWildcardCertificate := testCertificate(t, "*.example.com")
	catchAllCertificate := testCertificate(t, "catchall.invalid")
	shared443Certificate, shared8443Certificate := testCertificate(t, "shared.example.com"), testCertificate(t, "shared.example.com")
	certificateA, certificateB := testCertificate(t, "a.example.com"), testCertificate(t, "b.example.com")

	tests := []struct {
		name      string
		localPort int // defaults to 443 when 0
		listeners []state.InternalListener
		queries   []certificateQuery
	}{
		{
			name:      "no listeners configured fails handshake",
			listeners: nil,
			queries:   []certificateQuery{{"a.example.com", nil}, {"", nil}},
		},
		{
			name:      "matched listener without certificates fails handshake",
			listeners: []state.InternalListener{httpsListener(443, "a.example.com")},
			queries:   []certificateQuery{{"a.example.com", nil}},
		},
		{
			name: "longest matching hostname precedence",
			listeners: []state.InternalListener{
				httpsListener(443, "", catchAllCertificate),
				httpsListener(443, "*.example.com", shortWildcardCertificate),
				httpsListener(443, "*.sub.example.com", longWildcardCertificate),
				httpsListener(443, "api.sub.example.com", exactCertificate),
			},
			queries: []certificateQuery{
				{"api.sub.example.com", exactCertificate},
				{"web.sub.example.com", longWildcardCertificate},
				{"app.example.com", shortWildcardCertificate},
				{"other.org", catchAllCertificate},
			},
		},
		{
			name:      "catch-all multi-cert selects matching SAN and falls back to first cert",
			listeners: []state.InternalListener{httpsListener(443, "", certificateA, certificateB)},
			queries:   []certificateQuery{{"a.example.com", certificateA}, {"b.example.com", certificateB}, {"other.example.com", certificateA}, {"", certificateA}},
		},
		{
			name:      "named listener falls back to first cert when SAN does not match",
			listeners: []state.InternalListener{httpsListener(443, "foo.example.com", certificateA)},
			queries:   []certificateQuery{{"foo.example.com", certificateA}},
		},
		{
			name:      "wildcard multi-cert selects matching SAN and falls back to first cert",
			listeners: []state.InternalListener{httpsListener(443, "*.example.com", certificateA, certificateB)},
			queries:   []certificateQuery{{"b.example.com", certificateB}, {"c.example.com", certificateA}},
		},
		{
			name:      "unmatched and empty SNI fail handshake",
			listeners: []state.InternalListener{httpsListener(443, "a.example.com", certificateA)},
			queries:   []certificateQuery{{"unknown.example.com", nil}, {"", nil}},
		},
		{
			name:      "HTTP-only listeners fail TLS handshake",
			listeners: []state.InternalListener{{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 443, Hostname: "a.example.com"}},
			queries:   []certificateQuery{{"a.example.com", nil}},
		},
		{
			name:      "single-pod DataPlaneHTTPSPort falls back to listeners on other ports",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "", catchAllCertificate), httpsListener(state.DataPlaneHTTPSPort, "api.sub.example.com", exactCertificate)},
			queries:   []certificateQuery{{"other.example.com", catchAllCertificate}, {"api.sub.example.com", exactCertificate}},
		},
		{
			name:      "single-pod catch-all on DataPlaneHTTPSPort does not shadow exact on 443",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "api.sub.example.com", exactCertificate), httpsListener(state.DataPlaneHTTPSPort, "", catchAllCertificate)},
			queries:   []certificateQuery{{"api.sub.example.com", exactCertificate}, {"other.example.com", catchAllCertificate}},
		},
		{
			name:      "single-pod shorter wildcard on DataPlaneHTTPSPort does not shadow longer wildcard on 443",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "*.sub.example.com", longWildcardCertificate), httpsListener(state.DataPlaneHTTPSPort, "*.example.com", shortWildcardCertificate)},
			queries:   []certificateQuery{{"app.sub.example.com", longWildcardCertificate}, {"app.example.com", shortWildcardCertificate}},
		},
		{
			name:      "single-pod same hostname on 443 and DataPlaneHTTPSPort keeps 8443 on tie",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "shared.example.com", shared443Certificate), httpsListener(state.DataPlaneHTTPSPort, "shared.example.com", shared8443Certificate)},
			queries:   []certificateQuery{{"shared.example.com", shared8443Certificate}},
		},
		{
			name:      "tied wildcard listeners across ports check all listeners before fallback",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "*.example.com", certificateA), httpsListener(8444, "*.example.com", certificateB)},
			queries:   []certificateQuery{{"a.example.com", certificateA}, {"b.example.com", certificateB}, {"c.example.com", certificateA}},
		},
		{
			name:      "tied catch-all listeners across ports check all listeners before fallback",
			localPort: state.DataPlaneHTTPSPort,
			listeners: []state.InternalListener{httpsListener(443, "", certificateA), httpsListener(8444, "", certificateB)},
			queries:   []certificateQuery{{"b.example.com", certificateB}, {"unmatched.example.com", certificateA}},
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			p := NewProxy()
			if err := p.UpdateConfig(testCase.listeners, nil); err != nil {
				t.Fatalf("UpdateConfig failed: %v", err)
			}
			port := testCase.localPort
			if port == 0 {
				port = 443
			}
			for _, query := range testCase.queries {
				assertGetCertificateOnPort(t, p, port, query.serverName, query.want)
			}
		})
	}
}

func TestSNIListener_TLSTerminateUsesListenerCertificates(t *testing.T) {
	echoListener := listenLocal(t)
	go func() {
		if accepted, err := echoListener.Accept(); err == nil {
			defer func() { _ = accepted.Close() }()
			_, _ = io.Copy(accepted, accepted)
		}
	}()

	terminateCertificate := testCertificate(t, "terminate.example.com")
	httpsCertificate := testCertificate(t, "terminate.example.com")
	terminateMode := gatewayv1.TLSModeTerminate

	p := NewProxy()
	rawListener := listenLocal(t)
	rawPort := gatewayv1.PortNumber(rawListener.Addr().(*net.TCPAddr).Port)

	// Populate per-listener Certificates on the TLS-terminating listener and include
	// an HTTPS listener sharing the hostname on the local port to ensure TLS terminate
	// serves the already-matched TLS listener's certificate.
	if err := p.UpdateConfig([]state.InternalListener{
		{
			Name:         "tls-terminate",
			Protocol:     gatewayv1.TLSProtocolType,
			Port:         443,
			Hostname:     "terminate.example.com",
			TLSMode:      &terminateMode,
			Certificates: []*tls.Certificate{terminateCertificate},
			TLSBackends:  map[string][]state.InternalTLSBackend{"terminate.example.com": {{Target: echoListener.Addr().String(), Weight: 1}}},
		},
		httpsListener(rawPort, "terminate.example.com", httpsCertificate),
	}, nil); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	sniListener := p.NewSNIListener(rawListener)
	t.Cleanup(func() { _ = sniListener.Close() })

	connection, err := dialTLS(rawListener.Addr().String(), "terminate.example.com")
	if err != nil {
		t.Fatalf("TLS terminate handshake failed: %v", err)
	}
	defer func() { _ = connection.Close() }()

	if peerCertificates := connection.ConnectionState().PeerCertificates; len(peerCertificates) == 0 || !bytes.Equal(peerCertificates[0].Raw, terminateCertificate.Certificate[0]) {
		t.Errorf("expected TLS terminate listener certificate")
	}
	if _, err := connection.Write([]byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	buffer := make([]byte, 16)
	if count, err := connection.Read(buffer); err != nil || string(buffer[:count]) != "hello" {
		t.Fatalf("expected echo %q, got %q (err=%v)", "hello", string(buffer[:count]), err)
	}
}
