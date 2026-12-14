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
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func startTLSListenerOnPort(t *testing.T, p *Proxy) (string, gatewayv1.PortNumber) {
	t.Helper()
	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	port := gatewayv1.PortNumber(rawLis.Addr().(*net.TCPAddr).Port)
	tlsLis := tls.NewListener(rawLis, p.TLSConfig())
	srv := &http.Server{Handler: p}
	go func() {
		_ = srv.Serve(tlsLis)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = rawLis.Close()
	})
	return rawLis.Addr().String(), port
}

func dialAndGetLeafDER(t *testing.T, addr, serverName string) ([]byte, error) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.Close()
	}()
	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		t.Fatalf("expected at least one peer certificate")
	}
	return cs.PeerCertificates[0].Raw, nil
}

type stubLocalAddrConn struct {
	net.Conn
	localAddr net.Addr
}

func (c stubLocalAddrConn) LocalAddr() net.Addr {
	return c.localAddr
}

func TestGetCertificate_SameHostnameDifferentPorts(t *testing.T) {
	_, cert1 := generateTestCAAndCert(t, []string{"shared.example.com"}, nil)
	_, cert2 := generateTestCAAndCert(t, []string{"shared.example.com"}, nil)
	if bytes.Equal(cert1.Certificate[0], cert2.Certificate[0]) {
		t.Fatal("expected distinct test certificates")
	}

	p := NewProxy()
	addr1, port1 := startTLSListenerOnPort(t, p)
	addr2, port2 := startTLSListenerOnPort(t, p)

	// Apply through DataplaneConfig serialization/deserialization to exercise the full pipeline.
	listeners := []state.InternalListener{
		{
			Name:         "https-port1",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port1,
			Hostname:     "shared.example.com",
			Certificates: []*tls.Certificate{&cert1},
		},
		{
			Name:         "https-port2",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port2,
			Hostname:     "shared.example.com",
			Certificates: []*tls.Certificate{&cert2},
		},
	}
	dpCfg, err := state.BuildDataplaneConfig(
		types.NamespacedName{Namespace: "default", Name: "gw"},
		listeners,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("BuildDataplaneConfig failed: %v", err)
	}
	data, err := dpCfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if err := state.ApplyDataplaneConfig(p, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	got1, err := dialAndGetLeafDER(t, addr1, "shared.example.com")
	if err != nil {
		t.Fatalf("handshake on port1 failed: %v", err)
	}
	if !bytes.Equal(got1, cert1.Certificate[0]) {
		t.Errorf("port1 served wrong certificate")
	}

	got2, err := dialAndGetLeafDER(t, addr2, "shared.example.com")
	if err != nil {
		t.Fatalf("handshake on port2 failed: %v", err)
	}
	if !bytes.Equal(got2, cert2.Certificate[0]) {
		t.Errorf("port2 served wrong certificate")
	}
}

func TestGetCertificate_LongestMatchingHostnamePrecedence(t *testing.T) {
	_, certExact := generateTestCAAndCert(t, []string{"api.sub.example.com"}, nil)
	_, certLongWildcard := generateTestCAAndCert(t, []string{"*.sub.example.com"}, nil)
	_, certShortWildcard := generateTestCAAndCert(t, []string{"*.example.com"}, nil)
	_, certCatchAll := generateTestCAAndCert(t, []string{"catchall.invalid"}, nil)

	p := NewProxy()
	addr, port := startTLSListenerOnPort(t, p)

	p.UpdateConfig([]state.InternalListener{
		{
			Name:         "catch-all",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port,
			Hostname:     "",
			Certificates: []*tls.Certificate{&certCatchAll},
		},
		{
			Name:         "short-wildcard",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port,
			Hostname:     "*.example.com",
			Certificates: []*tls.Certificate{&certShortWildcard},
		},
		{
			Name:         "long-wildcard",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port,
			Hostname:     "*.sub.example.com",
			Certificates: []*tls.Certificate{&certLongWildcard},
		},
		{
			Name:         "exact",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         port,
			Hostname:     "api.sub.example.com",
			Certificates: []*tls.Certificate{&certExact},
		},
	}, nil)

	tests := []struct {
		name     string
		sni      string
		wantCert []byte
	}{
		{
			name:     "exact beats wildcard and catch-all",
			sni:      "api.sub.example.com",
			wantCert: certExact.Certificate[0],
		},
		{
			name:     "longer wildcard beats shorter wildcard and catch-all",
			sni:      "web.sub.example.com",
			wantCert: certLongWildcard.Certificate[0],
		},
		{
			name:     "shorter wildcard beats catch-all",
			sni:      "app.example.com",
			wantCert: certShortWildcard.Certificate[0],
		},
		{
			name:     "catch-all matches unmatched hostname",
			sni:      "other.org",
			wantCert: certCatchAll.Certificate[0],
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dialAndGetLeafDER(t, addr, tc.sni)
			if err != nil {
				t.Fatalf("TLS handshake for SNI %q failed: %v", tc.sni, err)
			}
			if !bytes.Equal(got, tc.wantCert) {
				t.Errorf("SNI %q served unexpected certificate", tc.sni)
			}
		})
	}
}

func TestGetCertificate_MultipleCertsAndCatchAllFallback(t *testing.T) {
	_, certA := generateTestCAAndCert(t, []string{"a.example.com"}, nil)
	_, certB := generateTestCAAndCert(t, []string{"b.example.com"}, nil)

	t.Run("catch-all listener selects by SupportsCertificate and falls back to first cert", func(t *testing.T) {
		p := NewProxy()
		addr, port := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-catchall",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         port,
				Hostname:     "",
				Certificates: []*tls.Certificate{&certA, &certB},
			},
		}, nil)

		gotA, err := dialAndGetLeafDER(t, addr, "a.example.com")
		if err != nil {
			t.Fatalf("handshake for a.example.com failed: %v", err)
		}
		if !bytes.Equal(gotA, certA.Certificate[0]) {
			t.Errorf("expected certA for a.example.com")
		}

		gotB, err := dialAndGetLeafDER(t, addr, "b.example.com")
		if err != nil {
			t.Fatalf("handshake for b.example.com failed: %v", err)
		}
		if !bytes.Equal(gotB, certB.Certificate[0]) {
			t.Errorf("expected certB for b.example.com")
		}

		gotUnmatchedSAN, err := dialAndGetLeafDER(t, addr, "other.example.com")
		if err != nil {
			t.Fatalf("handshake for unmatched SAN on catch-all listener failed: %v", err)
		}
		if !bytes.Equal(gotUnmatchedSAN, certA.Certificate[0]) {
			t.Errorf("expected fallback to first cert (certA) when no SAN matches on catch-all listener")
		}

		gotEmptySNI, err := dialAndGetLeafDER(t, addr, "")
		if err != nil {
			t.Fatalf("handshake with empty SNI on catch-all listener failed: %v", err)
		}
		if !bytes.Equal(gotEmptySNI, certA.Certificate[0]) {
			t.Errorf("expected fallback to first cert (certA) when SNI is empty on catch-all listener")
		}
	})

	t.Run("wildcard listener selects by SupportsCertificate and fails when no SAN matches", func(t *testing.T) {
		p := NewProxy()
		addr, port := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-wildcard",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         port,
				Hostname:     "*.example.com",
				Certificates: []*tls.Certificate{&certA, &certB},
			},
		}, nil)

		gotB, err := dialAndGetLeafDER(t, addr, "b.example.com")
		if err != nil {
			t.Fatalf("handshake for b.example.com failed: %v", err)
		}
		if !bytes.Equal(gotB, certB.Certificate[0]) {
			t.Errorf("expected certB for b.example.com")
		}

		if _, err := dialAndGetLeafDER(t, addr, "c.example.com"); err == nil {
			t.Errorf("expected TLS handshake to fail for c.example.com when no cert SAN matches on non-catch-all listener")
		}
	})
}

func TestGetCertificate_NoMatchingListenerFailsHandshake(t *testing.T) {
	_, certA := generateTestCAAndCert(t, []string{"a.example.com"}, nil)
	_, certB := generateTestCAAndCert(t, []string{"b.example.com"}, nil)

	t.Run("no listeners configured fails handshake", func(t *testing.T) {
		p := NewProxy()
		addr, _ := startTLSListenerOnPort(t, p)

		if _, err := dialAndGetLeafDER(t, addr, "a.example.com"); err == nil {
			t.Errorf("expected TLS handshake to fail when no listeners are configured")
		}
		if _, err := dialAndGetLeafDER(t, addr, ""); err == nil {
			t.Errorf("expected TLS handshake to fail for empty SNI when no listeners are configured")
		}
	})

	t.Run("matched listener without certificates fails handshake", func(t *testing.T) {
		p := NewProxy()
		addr, port := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:     "https-empty-certs",
				Protocol: gatewayv1.HTTPSProtocolType,
				Port:     port,
				Hostname: "a.example.com",
			},
		}, nil)

		if _, err := dialAndGetLeafDER(t, addr, "a.example.com"); err == nil {
			t.Errorf("expected TLS handshake to fail when matched listener has no certificates")
		}
	})

	t.Run("unmatched SNI fails handshake", func(t *testing.T) {
		p := NewProxy()
		addr, port := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-a",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         port,
				Hostname:     "a.example.com",
				Certificates: []*tls.Certificate{&certA},
			},
		}, nil)

		if _, err := dialAndGetLeafDER(t, addr, "unknown.example.com"); err == nil {
			t.Errorf("expected TLS handshake to fail for unmatched SNI")
		}
		if _, err := dialAndGetLeafDER(t, addr, ""); err == nil {
			t.Errorf("expected TLS handshake to fail for empty SNI when no catch-all listener exists")
		}
	})

	t.Run("SNI for listener on another port fails handshake", func(t *testing.T) {
		p := NewProxy()
		addr1, port1 := startTLSListenerOnPort(t, p)
		addr2, port2 := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-a",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         port1,
				Hostname:     "a.example.com",
				Certificates: []*tls.Certificate{&certA},
			},
			{
				Name:         "https-b",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         port2,
				Hostname:     "b.example.com",
				Certificates: []*tls.Certificate{&certB},
			},
		}, nil)

		if _, err := dialAndGetLeafDER(t, addr1, "b.example.com"); err == nil {
			t.Errorf("expected TLS handshake on port1 for b.example.com to fail")
		}
		if _, err := dialAndGetLeafDER(t, addr2, "a.example.com"); err == nil {
			t.Errorf("expected TLS handshake on port2 for a.example.com to fail")
		}
	})

	t.Run("HTTP-only listeners fail TLS handshake", func(t *testing.T) {
		p := NewProxy()
		addr, port := startTLSListenerOnPort(t, p)

		p.UpdateConfig([]state.InternalListener{
			{
				Name:     "http-only",
				Protocol: gatewayv1.HTTPProtocolType,
				Port:     port,
				Hostname: "a.example.com",
			},
		}, nil)

		if _, err := dialAndGetLeafDER(t, addr, "a.example.com"); err == nil {
			t.Errorf("expected TLS handshake to fail when only HTTP listeners are configured")
		}
	})
}

func TestGetCertificate_SinglePodSharedHTTPSPortFallback(t *testing.T) {
	_, cert443 := generateTestCAAndCert(t, []string{"*.org"}, nil)
	_, cert8443 := generateTestCAAndCert(t, []string{"second-example.org"}, nil)

	p := NewProxy()
	p.UpdateConfig([]state.InternalListener{
		{
			Name:         "https",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         443,
			Hostname:     "",
			Certificates: []*tls.Certificate{&cert443},
		},
		{
			Name:         "https-with-hostname",
			Protocol:     gatewayv1.HTTPSProtocolType,
			Port:         state.DataPlaneHTTPSPort,
			Hostname:     "second-example.org",
			Certificates: []*tls.Certificate{&cert8443},
		},
	}, nil)

	conn8443 := stubLocalAddrConn{
		localAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: state.DataPlaneHTTPSPort},
	}

	got443, err := p.GetCertificate(&tls.ClientHelloInfo{
		ServerName:        "example.org",
		Conn:              conn8443,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	if err != nil {
		t.Fatalf("GetCertificate for example.org on shared port 8443 failed: %v", err)
	}
	if !bytes.Equal(got443.Certificate[0], cert443.Certificate[0]) {
		t.Errorf("expected cert443 for example.org")
	}

	got8443, err := p.GetCertificate(&tls.ClientHelloInfo{
		ServerName:        "second-example.org",
		Conn:              conn8443,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	if err != nil {
		t.Fatalf("GetCertificate for second-example.org on shared port 8443 failed: %v", err)
	}
	if !bytes.Equal(got8443.Certificate[0], cert8443.Certificate[0]) {
		t.Errorf("expected cert8443 for second-example.org")
	}

	t.Run("catch-all on DataPlaneHTTPSPort does not shadow exact listener on port 443", func(t *testing.T) {
		_, exactCert := generateTestCAAndCert(t, []string{"exact.example.com"}, nil)
		_, catchAllCert := generateTestCAAndCert(t, []string{"catchall.example.com"}, nil)

		p := NewProxy()
		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-443-exact",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         443,
				Hostname:     "exact.example.com",
				Certificates: []*tls.Certificate{&exactCert},
			},
			{
				Name:         "https-8443-catchall",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         state.DataPlaneHTTPSPort,
				Hostname:     "",
				Certificates: []*tls.Certificate{&catchAllCert},
			},
		}, nil)

		gotExact, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "exact.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for exact.example.com failed: %v", err)
		}
		if !bytes.Equal(gotExact.Certificate[0], exactCert.Certificate[0]) {
			t.Errorf("expected exact listener on port 443 to beat catch-all on DataPlaneHTTPSPort")
		}

		gotFallback, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "other.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for other.example.com failed: %v", err)
		}
		if !bytes.Equal(gotFallback.Certificate[0], catchAllCert.Certificate[0]) {
			t.Errorf("expected catch-all on DataPlaneHTTPSPort for unmatched hostname")
		}
	})

	t.Run("shorter wildcard on DataPlaneHTTPSPort does not shadow longer wildcard on port 443", func(t *testing.T) {
		_, longerWildcardCert := generateTestCAAndCert(t, []string{"*.sub.example.com"}, nil)
		_, shorterWildcardCert := generateTestCAAndCert(t, []string{"*.example.com"}, nil)

		p := NewProxy()
		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-443-long",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         443,
				Hostname:     "*.sub.example.com",
				Certificates: []*tls.Certificate{&longerWildcardCert},
			},
			{
				Name:         "https-8443-short",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         state.DataPlaneHTTPSPort,
				Hostname:     "*.example.com",
				Certificates: []*tls.Certificate{&shorterWildcardCert},
			},
		}, nil)

		gotLong, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "app.sub.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for app.sub.example.com failed: %v", err)
		}
		if !bytes.Equal(gotLong.Certificate[0], longerWildcardCert.Certificate[0]) {
			t.Errorf("expected longer wildcard on port 443 to beat shorter wildcard on DataPlaneHTTPSPort")
		}

		gotShort, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "app.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for app.example.com failed: %v", err)
		}
		if !bytes.Equal(gotShort.Certificate[0], shorterWildcardCert.Certificate[0]) {
			t.Errorf("expected shorter wildcard on DataPlaneHTTPSPort for app.example.com")
		}
	})

	t.Run("same hostname on port 443 and DataPlaneHTTPSPort keeps port 8443 on tie", func(t *testing.T) {
		_, certPort443 := generateTestCAAndCert(t, []string{"shared.example.com"}, nil)
		_, certPort8443 := generateTestCAAndCert(t, []string{"shared.example.com"}, nil)

		p := NewProxy()
		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-443",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         443,
				Hostname:     "shared.example.com",
				Certificates: []*tls.Certificate{&certPort443},
			},
			{
				Name:         "https-8443",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         state.DataPlaneHTTPSPort,
				Hostname:     "shared.example.com",
				Certificates: []*tls.Certificate{&certPort8443},
			},
		}, nil)

		got, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "shared.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for shared.example.com failed: %v", err)
		}
		if !bytes.Equal(got.Certificate[0], certPort8443.Certificate[0]) {
			t.Errorf("expected port 8443 listener to win tie on local port 8443")
		}
	})
}

func TestGetCertificate_TiedListenersAcrossPorts(t *testing.T) {
	_, certA := generateTestCAAndCert(t, []string{"a.example.com"}, nil)
	_, certB := generateTestCAAndCert(t, []string{"b.example.com"}, nil)

	conn8443 := stubLocalAddrConn{
		localAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: state.DataPlaneHTTPSPort},
	}

	t.Run("wildcard listeners on different ports try SupportsCertificate across all tied listeners", func(t *testing.T) {
		p := NewProxy()
		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-443",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         443,
				Hostname:     "*.example.com",
				Certificates: []*tls.Certificate{&certA},
			},
			{
				Name:         "https-8444",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         8444,
				Hostname:     "*.example.com",
				Certificates: []*tls.Certificate{&certB},
			},
		}, nil)

		gotA, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "a.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for a.example.com failed: %v", err)
		}
		if !bytes.Equal(gotA.Certificate[0], certA.Certificate[0]) {
			t.Errorf("expected certA for a.example.com")
		}

		gotB, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "b.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for b.example.com failed: %v", err)
		}
		if !bytes.Equal(gotB.Certificate[0], certB.Certificate[0]) {
			t.Errorf("expected certB from second tied listener for b.example.com")
		}

		if _, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "c.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		}); err == nil {
			t.Errorf("expected handshake error when no tied wildcard listener has a matching certificate")
		}
	})

	t.Run("catch-all listeners on different ports check all tied listeners before falling back to first listener", func(t *testing.T) {
		p := NewProxy()
		p.UpdateConfig([]state.InternalListener{
			{
				Name:         "https-443",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         443,
				Hostname:     "",
				Certificates: []*tls.Certificate{&certA},
			},
			{
				Name:         "https-8444",
				Protocol:     gatewayv1.HTTPSProtocolType,
				Port:         8444,
				Hostname:     "",
				Certificates: []*tls.Certificate{&certB},
			},
		}, nil)

		gotB, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "b.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for b.example.com failed: %v", err)
		}
		if !bytes.Equal(gotB.Certificate[0], certB.Certificate[0]) {
			t.Errorf("expected certB from second tied catch-all listener for b.example.com")
		}

		gotFallback, err := p.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        "unmatched.example.com",
			Conn:              conn8443,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		})
		if err != nil {
			t.Fatalf("GetCertificate for unmatched.example.com failed: %v", err)
		}
		if !bytes.Equal(gotFallback.Certificate[0], certA.Certificate[0]) {
			t.Errorf("expected fallback to first tied listener's first certificate (certA)")
		}
	})
}

func TestSNIListener_TLSTerminateUsesListenerCertificates(t *testing.T) {
	echoLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start echo backend: %v", err)
	}
	defer func() {
		_ = echoLis.Close()
	}()
	go func() {
		for {
			c, err := echoLis.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
				}()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	_, termCert := generateTestCAAndCert(t, []string{"terminate.example.com"}, nil)
	terminateMode := gatewayv1.TLSModeTerminate

	p := NewProxy()
	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer func() {
		_ = rawLis.Close()
	}()
	port := gatewayv1.PortNumber(rawLis.Addr().(*net.TCPAddr).Port)

	// Populate per-listener Certificates on the TLS-terminating listener.
	p.UpdateConfig([]state.InternalListener{
		{
			Name:         "tls-terminate",
			Protocol:     gatewayv1.TLSProtocolType,
			Port:         port,
			Hostname:     "terminate.example.com",
			TLSMode:      &terminateMode,
			Certificates: []*tls.Certificate{&termCert},
			TLSBackends: map[string][]state.InternalTLSBackend{
				"terminate.example.com": {{Target: echoLis.Addr().String(), Weight: 1}},
			},
		},
	}, nil)

	sniLis := p.NewSNIListener(rawLis)
	defer func() {
		_ = sniLis.Close()
	}()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", rawLis.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "terminate.example.com",
	})
	if err != nil {
		t.Fatalf("TLS terminate handshake failed: %v", err)
	}
	defer func() {
		_ = conn.Close()
	}()

	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, termCert.Certificate[0]) {
		t.Errorf("expected TLS terminate listener certificate")
	}

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Errorf("expected echo %q, got %q", "hello", string(buf[:n]))
	}
}
