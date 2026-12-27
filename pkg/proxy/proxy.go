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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/sni"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"k8s.io/klog/v2"
	"sigs.k8s.io/controller-runtime/pkg/log"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// ForwardedForMode specifies how forwarded headers (X-Forwarded-For and RFC 7239 Forwarded) should be handled.
type ForwardedForMode string

const (
	// ForwardedForModeAppend appends the client connection info to any existing forwarded headers.
	ForwardedForModeAppend ForwardedForMode = "append"
	// ForwardedForModeReplace replaces any existing forwarded headers with the client connection info.
	ForwardedForModeReplace ForwardedForMode = "replace"
)

var (
	defaultForwardedForModeAppend  = ForwardedForModeAppend
	defaultForwardedForModeReplace = ForwardedForModeReplace
)

type contextKey string

const (
	originalHostContextKey  contextKey = "original-host"
	hostRewrittenContextKey contextKey = "host-rewritten"
)

// Proxy is a minimal implementation of a Gateway API proxy.
const (
	// DefaultTCPIdleTimeout is the default duration after which an idle spliced TCP connection expires (0 = disabled).
	DefaultTCPIdleTimeout = 0

	// DefaultTCPMaxConnections is the default maximum number of concurrent TCP connections per listener.
	DefaultTCPMaxConnections = 10000

	// DefaultBodyReadTimeout is the default duration allowed between read progress while reading a request body (5 minutes).
	DefaultBodyReadTimeout = 5 * time.Minute

	// ACMEChallengePrefix is the standard URI path prefix for ACME HTTP-01 challenges.
	ACMEChallengePrefix = "/.well-known/acme-challenge/"

	// MaxBufferedBodySize is the maximum request body size buffered in memory for mirroring or retry replay.
	MaxBufferedBodySize = 8 * 1024 * 1024
)

// ErrListenerBind indicates that one or more TCP or UDP listeners failed to bind.
var ErrListenerBind = errors.New("listener bind failed")

type Proxy struct {
	mu           sync.RWMutex
	routes       []state.InternalRoute
	listeners    []state.InternalListener
	tlsListeners []state.InternalListener
	certificates map[string]*tls.Certificate
	defaultCert  *tls.Certificate

	sniConfig              atomic.Pointer[sniConfig]
	clientValidationConfig atomic.Pointer[clientValidationConfig]

	forwardedForMode    atomic.Pointer[ForwardedForMode]
	debugErrorResponses atomic.Bool

	tcpListeners      map[gatewayv1.PortNumber]*tcpPortListener
	tcpBindHost       string
	tcpIdleTimeout    time.Duration
	tcpMaxConnections int
	listenFunc        func(network, addr string) (net.Listener, error)
	dialFunc          func(network, addr string) (net.Conn, error)
	bodyReadTimeout   time.Duration

	udpListeners     map[gatewayv1.PortNumber]*udpPortListener
	udpBindHost      string
	udpIdleTimeout   time.Duration
	udpMaxSessions   int
	listenPacketFunc func(network, addr string) (net.PacketConn, error)

	// baseTLSConfig and ticketConfig are initialized once in NewProxy and read concurrently
	// without holding p.mu during TLS handshakes.
	baseTLSConfig      *tls.Config
	ticketConfig       *tls.Config
	clientSessionCache *sni.LRUClientSessionCache

	transportsMu sync.Mutex
	transports   map[string]http.RoundTripper
	extProcPool  *ExtProcPool

	// challenges holds active ACME HTTP-01 challenges mapped by (hostname, token)
	// to key authorization. Readers load the pointer atomically without acquiring mu.
	challenges atomic.Pointer[map[challengeKey]string]

	closed bool
}

type challengeKey struct {
	hostname string
	token    string
}

type tcpPortListener struct {
	port        gatewayv1.PortNumber
	ln          net.Listener
	backends    atomic.Pointer[[]state.InternalTCPBackend]
	closed      atomic.Bool
	done        chan struct{}
	activeConns atomic.Int64
	maxConns    atomic.Int64
}

type sniConfig struct {
	hasPassthrough bool
	candidates     []state.InternalListener
}

type clientValidationConfig struct {
	listeners  []state.InternalListener
	tlsConfigs map[string]*tls.Config
	tlsErrors  map[string]error
}

func NewProxy() *Proxy {
	clientSessionCache := sni.NewLRUClientSessionCache(256)
	extProcPool := NewExtProcPool()
	extProcPool.SetClientSessionCache(clientSessionCache)
	p := &Proxy{
		routes:             []state.InternalRoute{},
		listeners:          []state.InternalListener{},
		certificates:       make(map[string]*tls.Certificate),
		tcpListeners:       make(map[gatewayv1.PortNumber]*tcpPortListener),
		tcpIdleTimeout:     DefaultTCPIdleTimeout,
		tcpMaxConnections:  DefaultTCPMaxConnections,
		bodyReadTimeout:    DefaultBodyReadTimeout,
		udpListeners:       make(map[gatewayv1.PortNumber]*udpPortListener),
		udpIdleTimeout:     DefaultUDPIdleTimeout,
		udpMaxSessions:     DefaultUDPMaxSessions,
		clientSessionCache: clientSessionCache,
		transports:         make(map[string]http.RoundTripper),
		extProcPool:        extProcPool,
		ticketConfig:       &tls.Config{},
	}
	p.forwardedForMode.Store(&defaultForwardedForModeAppend)
	p.baseTLSConfig = &tls.Config{
		GetCertificate:     p.GetCertificate,
		GetConfigForClient: p.GetConfigForClient,
		WrapSession:        p.wrapSession,
		UnwrapSession:      p.unwrapSession,
	}

	p.sniConfig.Store(&sniConfig{})
	p.clientValidationConfig.Store(&clientValidationConfig{})
	emptyChallenges := make(map[challengeKey]string)
	p.challenges.Store(&emptyChallenges)
	return p
}

func (p *Proxy) SetDefaultCertificate(cert *tls.Certificate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.defaultCert = cert
}

func (p *Proxy) SetTCPBindHost(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tcpBindHost = host
}

// SetTCPIdleTimeout sets the idle timeout for spliced TCP connections.
func (p *Proxy) SetTCPIdleTimeout(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tcpIdleTimeout = d
}

// SetTCPMaxConnections sets the maximum number of concurrent TCP connections per listener.
func (p *Proxy) SetTCPMaxConnections(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tcpMaxConnections = n
}

func (p *Proxy) getTCPIdleTimeout() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tcpIdleTimeout
}

func (p *Proxy) getTCPMaxConnections() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.tcpMaxConnections <= 0 {
		return DefaultTCPMaxConnections
	}
	return p.tcpMaxConnections
}

// SetBodyReadTimeout sets the maximum duration allowed between read progress while reading a request body.
// 0 disables the deadline.
func (p *Proxy) SetBodyReadTimeout(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bodyReadTimeout = d
}

func (p *Proxy) getBodyReadTimeout() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.bodyReadTimeout <= 0 {
		return 0
	}
	return p.bodyReadTimeout
}

func (p *Proxy) SetUDPBindHost(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.udpBindHost = host
}

func (p *Proxy) SetListenFunc(fn func(network, addr string) (net.Listener, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.listenFunc = fn
}

func (p *Proxy) SetListenPacketFunc(fn func(network, addr string) (net.PacketConn, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.listenPacketFunc = fn
}

func (p *Proxy) SetDialFunc(fn func(network, addr string) (net.Conn, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialFunc = fn
	if p.extProcPool != nil {
		p.extProcPool.SetDialFunc(fn)
	}
}

// SetExtProcTimeout sets the per-call deadline for ext_proc RPCs.
// Non-positive values restore DefaultExtProcTimeout.
func (p *Proxy) SetExtProcTimeout(timeout time.Duration) {
	p.getExtProcPool().SetTimeout(timeout)
}

func (p *Proxy) getExtProcPool() *ExtProcPool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.extProcPool == nil {
		if p.clientSessionCache == nil {
			p.clientSessionCache = sni.NewLRUClientSessionCache(256)
		}
		pool := NewExtProcPool()
		pool.SetClientSessionCache(p.clientSessionCache)
		if p.dialFunc != nil {
			pool.SetDialFunc(p.dialFunc)
		}
		if p.closed {
			if closeErr := pool.Close(); closeErr != nil {
				klog.Errorf("closing ext_proc pool for closed proxy: %v", closeErr)
			}
		}
		p.extProcPool = pool
	}
	return p.extProcPool
}

func (p *Proxy) SetUDPIdleTimeout(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.udpIdleTimeout = d
}

func (p *Proxy) SetUDPMaxSessions(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.udpMaxSessions = n
}

// SetForwardedForMode sets the forwarding mode for X-Forwarded-For headers (append or replace).
func (p *Proxy) SetForwardedForMode(mode ForwardedForMode) {
	switch strings.ToLower(string(mode)) {
	case string(ForwardedForModeReplace):
		p.forwardedForMode.Store(&defaultForwardedForModeReplace)
	default:
		p.forwardedForMode.Store(&defaultForwardedForModeAppend)
	}
}

func (p *Proxy) getForwardedForMode() ForwardedForMode {
	if m := p.forwardedForMode.Load(); m != nil && *m != "" {
		return *m
	}
	return ForwardedForModeAppend
}

// SetDebugErrorResponses configures whether detailed error messages are included in unmatched responses.
func (p *Proxy) SetDebugErrorResponses(enabled bool) {
	p.debugErrorResponses.Store(enabled)
}

// DebugErrorResponses returns whether detailed error messages are included in unmatched responses.
func (p *Proxy) DebugErrorResponses() bool {
	return p.debugErrorResponses.Load()
}

func getOriginalHost(r *http.Request) string {
	if v, ok := r.Context().Value(originalHostContextKey).(string); ok && v != "" {
		return v
	}
	return r.Host
}

func (p *Proxy) GetTCPListener(port gatewayv1.PortNumber) net.Listener {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pl, ok := p.tcpListeners[port]; ok {
		return pl.ln
	}
	return nil
}

func (p *Proxy) GetUDPListener(port gatewayv1.PortNumber) net.PacketConn {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pl, ok := p.udpListeners[port]; ok {
		return pl.conn
	}
	return nil
}

func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	var errs []error
	for port, pl := range p.tcpListeners {
		pl.closed.Store(true)
		close(pl.done)
		if err := pl.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		delete(p.tcpListeners, port)
	}
	for port, pl := range p.udpListeners {
		if err := pl.close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		delete(p.udpListeners, port)
	}
	extProcPool := p.extProcPool
	p.mu.Unlock()

	p.transportsMu.Lock()
	for k, tr := range p.transports {
		if ic, ok := tr.(idleConnCloser); ok {
			ic.CloseIdleConnections()
		}
		delete(p.transports, k)
	}
	p.transportsMu.Unlock()

	if extProcPool != nil {
		if err := extProcPool.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (p *Proxy) UpdateRoutes(routes []state.InternalRoute) {
	p.mu.Lock()
	p.routes = routes
	listeners := p.listeners
	extProcPool := p.extProcPool
	p.mu.Unlock()
	p.evictUnusedTransports(routes)
	if extProcPool != nil {
		extProcPool.EvictUnused(collectActiveExtProcTargets(listeners, routes))
	}
}

func (p *Proxy) UpdateListeners(listeners []state.InternalListener) error {
	p.mu.Lock()
	p.listeners = listeners
	routes := p.routes
	extProcPool := p.extProcPool
	p.updateTLSListenersLocked(listeners)
	p.updateSNIConfigLocked(listeners)
	p.updateClientValidationLocked(listeners)
	err := errors.Join(
		p.updateTCPListenersLocked(listeners),
		p.updateUDPListenersLocked(listeners),
	)
	p.mu.Unlock()
	if extProcPool != nil {
		extProcPool.EvictUnused(collectActiveExtProcTargets(listeners, routes))
	}
	return err
}

func (p *Proxy) UpdateConfig(listeners []state.InternalListener, routes []state.InternalRoute) error {
	p.mu.Lock()
	p.listeners = listeners
	p.routes = routes
	extProcPool := p.extProcPool
	p.updateTLSListenersLocked(listeners)
	p.updateSNIConfigLocked(listeners)
	p.updateClientValidationLocked(listeners)
	err := errors.Join(
		p.updateTCPListenersLocked(listeners),
		p.updateUDPListenersLocked(listeners),
	)
	p.mu.Unlock()
	p.evictUnusedTransports(routes)
	if extProcPool != nil {
		extProcPool.EvictUnused(collectActiveExtProcTargets(listeners, routes))
	}
	return err
}

func (p *Proxy) updateTCPListenersLocked(listeners []state.InternalListener) error {
	desired := make(map[gatewayv1.PortNumber][]state.InternalTCPBackend)
	for _, lis := range listeners {
		if lis.Protocol != gatewayv1.TCPProtocolType {
			continue
		}
		if _, exists := desired[lis.Port]; !exists {
			desired[lis.Port] = lis.TCPBackends
		}
	}
	if p.closed {
		if len(desired) > 0 {
			return net.ErrClosed
		}
		return nil
	}
	if p.tcpListeners == nil {
		p.tcpListeners = make(map[gatewayv1.PortNumber]*tcpPortListener)
	}

	// Remove ports that are no longer present
	for port, pl := range p.tcpListeners {
		if _, exists := desired[port]; !exists {
			pl.closed.Store(true)
			close(pl.done)
			if err := pl.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				klog.V(2).Infof("failed to close TCP listener on port %d: %v", port, err)
			}
			delete(p.tcpListeners, port)
		}
	}

	// Update existing ports or open new ones
	var errs []error
	for port, backends := range desired {
		backendsCopy := make([]state.InternalTCPBackend, len(backends))
		copy(backendsCopy, backends)

		maxConns := p.tcpMaxConnections
		if maxConns <= 0 {
			maxConns = DefaultTCPMaxConnections
		}

		if pl, exists := p.tcpListeners[port]; exists {
			pl.backends.Store(&backendsCopy)
			pl.maxConns.Store(int64(maxConns))
		} else {
			listenFn := p.listenFunc
			if listenFn == nil {
				listenFn = net.Listen
			}
			addr := net.JoinHostPort(p.tcpBindHost, strconv.Itoa(int(port)))
			ln, err := listenFn("tcp", addr)
			if err != nil {
				klog.Errorf("failed to listen on TCP port %d (%s): %v", port, addr, err)
				errs = append(errs, fmt.Errorf("%w: TCP port %d (%s): %w", ErrListenerBind, port, addr, err))
				continue
			}
			pl := &tcpPortListener{
				port: port,
				ln:   ln,
				done: make(chan struct{}),
			}
			pl.backends.Store(&backendsCopy)
			pl.maxConns.Store(int64(maxConns))
			p.tcpListeners[port] = pl
			go p.tcpAcceptLoop(pl)
		}
	}
	return errors.Join(errs...)
}

func (p *Proxy) tcpAcceptLoop(pl *tcpPortListener) {
	for {
		conn, err := pl.ln.Accept()
		if err != nil {
			if pl.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-pl.done:
				return
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		maxConns := pl.maxConns.Load()
		if maxConns > 0 && pl.activeConns.Add(1) > maxConns {
			pl.activeConns.Add(-1)
			closeConn(conn)
			continue
		}
		go p.handleTCPConn(conn, pl)
	}
}

func (p *Proxy) getDialFunc() func(network, addr string) (net.Conn, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.dialFunc != nil {
		return p.dialFunc
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).Dial
}

func (p *Proxy) handleTCPConn(conn net.Conn, pl *tcpPortListener) {
	defer pl.activeConns.Add(-1)
	defer closeConn(conn)

	bp := pl.backends.Load()
	if bp == nil || len(*bp) == 0 {
		return
	}
	target, ok := state.PickTCPBackend(*bp)
	if !ok || target == "" {
		return
	}

	dialFn := p.getDialFunc()
	backendConn, err := dialFn("tcp", target)
	if err != nil {
		return
	}

	idleTimeout := p.getTCPIdleTimeout()
	spliceConns(conn, backendConn, idleTimeout)
}

func (p *Proxy) updateSNIConfigLocked(listeners []state.InternalListener) {
	hasPassthrough := false
	var candidates []state.InternalListener
	for _, lis := range listeners {
		if lis.Protocol == gatewayv1.TLSProtocolType {
			hasPassthrough = true
		}
		if lis.Protocol == gatewayv1.HTTPSProtocolType || lis.Protocol == gatewayv1.TLSProtocolType {
			candidates = append(candidates, lis)
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Port != candidates[j].Port {
			return candidates[i].Port < candidates[j].Port
		}
		return candidates[i].Name < candidates[j].Name
	})

	p.sniConfig.Store(&sniConfig{
		hasPassthrough: hasPassthrough,
		candidates:     candidates,
	})
}

func isClientValidationServable(cv *state.InternalClientValidation) (bool, string) {
	if cv == nil {
		return true, ""
	}
	if cv.Mode != "" && cv.Mode != gatewayv1.AllowValidOnly && cv.Mode != gatewayv1.AllowInsecureFallback {
		return false, fmt.Sprintf("unsupported validation mode %q (only AllowValidOnly and AllowInsecureFallback are supported)", cv.Mode)
	}
	if len(cv.CACertPEMs) == 0 {
		return false, "no CA certificates provided"
	}
	hasValidCA := false
	pool := x509.NewCertPool()
	for _, pem := range cv.CACertPEMs {
		if pool.AppendCertsFromPEM(pem) {
			hasValidCA = true
		}
	}
	if !hasValidCA {
		return false, "no valid CA certificates could be parsed from PEM"
	}
	return true, ""
}

func hashCAPEMs(pems [][]byte) string {
	h := sha256.New()
	for _, pem := range pems {
		h.Write(pem)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

const caHashSessionExtraPrefix = "gari-ca-hash:"

func (p *Proxy) wrapSession(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
	if cs.ServerName != "" {
		snap := p.clientValidationConfig.Load()
		if snap != nil && len(snap.listeners) > 0 {
			matched, matchType := state.MatchListeners(snap.listeners, cs.ServerName)
			if matchType != state.NoMatch && len(matched) > 0 {
				selected := matched[0]
				if selected.ClientValidation != nil {
					caHash := hashCAPEMs(selected.ClientValidation.CACertPEMs)
					ss.Extra = append(ss.Extra, []byte(caHashSessionExtraPrefix+caHash))
				}
			}
		}
	}
	return p.ticketConfig.EncryptTicket(cs, ss)
}

func (p *Proxy) unwrapSession(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
	ss, err := p.ticketConfig.DecryptTicket(identity, cs)
	if err != nil || ss == nil {
		return nil, nil
	}

	var ticketCAHash string
	for _, extra := range ss.Extra {
		if bytes.HasPrefix(extra, []byte(caHashSessionExtraPrefix)) {
			ticketCAHash = string(bytes.TrimPrefix(extra, []byte(caHashSessionExtraPrefix)))
			break
		}
	}

	snap := p.clientValidationConfig.Load()
	var currentCAHash string
	hasClientValidation := false
	if snap != nil && len(snap.listeners) > 0 && cs.ServerName != "" {
		matched, matchType := state.MatchListeners(snap.listeners, cs.ServerName)
		if matchType != state.NoMatch && len(matched) > 0 {
			selected := matched[0]
			if selected.ClientValidation != nil {
				hasClientValidation = true
				currentCAHash = hashCAPEMs(selected.ClientValidation.CACertPEMs)
			}
		}
	}

	if hasClientValidation {
		// Validated listener: only resume if ticket was minted for the exact current CA set.
		if ticketCAHash == "" || ticketCAHash != currentCAHash {
			return nil, nil
		}
	} else {
		// Unvalidated listener: do not resume tickets minted under a validated listener.
		if ticketCAHash != "" {
			return nil, nil
		}
	}

	return ss, nil
}

func (p *Proxy) updateClientValidationLocked(listeners []state.InternalListener) {
	var httpsListeners []state.InternalListener
	tlsConfigs := make(map[string]*tls.Config)
	tlsErrors := make(map[string]error)

	for _, lis := range listeners {
		if lis.Protocol != gatewayv1.HTTPSProtocolType {
			continue
		}
		httpsListeners = append(httpsListeners, lis)

		if lis.ClientValidation != nil {
			servable, reason := isClientValidationServable(lis.ClientValidation)
			if !servable {
				klog.Warningf("Listener %q with ClientValidation cannot be served: %s", lis.Name, reason)
				tlsErrors[lis.Name] = fmt.Errorf("listener %q cannot be served: %s", lis.Name, reason)
				continue
			}

			caPool := x509.NewCertPool()
			for _, pem := range lis.ClientValidation.CACertPEMs {
				caPool.AppendCertsFromPEM(pem)
			}
			clientAuth := tls.RequireAndVerifyClientCert
			if lis.ClientValidation.Mode == gatewayv1.AllowInsecureFallback {
				clientAuth = tls.RequestClientCert
			}

			cfg := &tls.Config{
				ClientAuth:     clientAuth,
				ClientCAs:      caPool,
				GetCertificate: p.GetCertificate,
				NextProtos:     []string{"h2", "http/1.1"},
				WrapSession:    p.wrapSession,
				UnwrapSession:  p.unwrapSession,
			}

			// Validated listeners (both AllowValidOnly and AllowInsecureFallback) have session tickets
			// enabled for TLS session resumption.
			//
			// Trade-off: When session resumption is enabled on a mutual TLS listener, a resumed TLS
			// handshake (via session ticket) reuses the client certificate verified during the initial
			// full handshake without re-verifying the client certificate against the CA pool on every
			// resumed connection. If a client certificate is revoked or the CA trust pool changes, an
			// existing session ticket could allow resumption until expired or rotated.
			// To ensure tickets cannot resume after a CA change, WrapSession binds the listener's CA
			// set hash into the ticket payload (SessionState.Extra), and UnwrapSession refuses to resume
			// if the ticket's CA hash does not match the listener's current CA set hash.

			tlsConfigs[lis.Name] = cfg
		}
	}

	sort.Slice(httpsListeners, func(i, j int) bool {
		if httpsListeners[i].Port != httpsListeners[j].Port {
			return httpsListeners[i].Port < httpsListeners[j].Port
		}
		return httpsListeners[i].Name < httpsListeners[j].Name
	})

	p.clientValidationConfig.Store(&clientValidationConfig{
		listeners:  httpsListeners,
		tlsConfigs: tlsConfigs,
		tlsErrors:  tlsErrors,
	})
}

// GetConfigForClient selects the per-listener *tls.Config by SNI using the MatchListeners
// precedence the HTTPS path already uses.
// All HTTPS ports collapse onto 8443 behind the Service, so per-port CA pools are distinguished
// by hostname; two validated listeners on different ports with the same hostname cannot be told apart.
func (p *Proxy) GetConfigForClient(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	snap := p.clientValidationConfig.Load()
	if snap == nil || len(snap.listeners) == 0 {
		return nil, nil
	}

	sniHostname := ""
	if hello != nil {
		sniHostname = hello.ServerName
	}

	matched, matchType := state.MatchListeners(snap.listeners, sniHostname)
	if matchType == state.NoMatch || len(matched) == 0 {
		return nil, nil
	}

	selected := matched[0]
	if snap.tlsErrors != nil {
		if err, ok := snap.tlsErrors[selected.Name]; ok {
			return nil, err
		}
	}
	return snap.tlsConfigs[selected.Name], nil
}

// TLSConfig returns a cloned base *tls.Config for HTTPS servers, configured with
// GetCertificate, GetConfigForClient, WrapSession, and UnwrapSession callbacks wired to this Proxy.
// A clone is returned per caller to ensure servers (e.g. HTTPS http.Server and http3.Server) do not
// mutate shared TLS configuration fields (such as NextProtos), while still sharing ticket encryption
// and decryption through Proxy-managed WrapSession and UnwrapSession callbacks.
func (p *Proxy) TLSConfig() *tls.Config {
	return p.baseTLSConfig.Clone()
}

func (p *Proxy) UpdateCertificates(certs map[string]*tls.Certificate, defaultCert *tls.Certificate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.certificates = certs
	if defaultCert != nil {
		p.defaultCert = defaultCert
	}
}

// UpdateChallenges updates the pending ACME HTTP-01 challenges served directly from memory.
func (p *Proxy) UpdateChallenges(challenges []state.HTTP01Challenge) {
	challengeMap := make(map[challengeKey]string, len(challenges))
	for _, challenge := range challenges {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(challenge.Hostname), "."))
		challengeMap[challengeKey{hostname: host, token: challenge.Token}] = challenge.KeyAuthorization
	}
	p.challenges.Store(&challengeMap)
}

func isTLSTerminatingListener(listener state.InternalListener) bool {
	if listener.Protocol == gatewayv1.HTTPSProtocolType {
		return true
	}
	if listener.Protocol == gatewayv1.TLSProtocolType {
		return listener.TLSMode == nil || *listener.TLSMode == gatewayv1.TLSModeTerminate
	}
	return false
}

func (p *Proxy) updateTLSListenersLocked(listeners []state.InternalListener) {
	var tlsListeners []state.InternalListener
	for _, listener := range listeners {
		if isTLSTerminatingListener(listener) {
			tlsListeners = append(tlsListeners, listener)
		}
	}
	sort.Slice(tlsListeners, func(i, j int) bool {
		if tlsListeners[i].Port != tlsListeners[j].Port {
			return tlsListeners[i].Port < tlsListeners[j].Port
		}
		return tlsListeners[i].Name < tlsListeners[j].Name
	})
	p.tlsListeners = tlsListeners
}

func clientHelloLocalPort(hello *tls.ClientHelloInfo) (gatewayv1.PortNumber, bool) {
	if hello == nil || hello.Conn == nil || hello.Conn.LocalAddr() == nil {
		return 0, false
	}
	switch addr := hello.Conn.LocalAddr().(type) {
	case *net.TCPAddr:
		if addr.Port > 0 {
			return gatewayv1.PortNumber(addr.Port), true
		}
	case *net.UDPAddr:
		if addr.Port > 0 {
			return gatewayv1.PortNumber(addr.Port), true
		}
	default:
		_, portString, err := net.SplitHostPort(addr.String())
		if err != nil {
			klog.V(4).Infof("failed to split local address %q: %v", addr.String(), err)
			return 0, false
		}
		port, err := strconv.Atoi(portString)
		if err != nil {
			klog.V(4).Infof("failed to parse local port %q: %v", portString, err)
			return 0, false
		}
		if port > 0 {
			return gatewayv1.PortNumber(port), true
		}
	}
	return 0, false
}

func isMoreSpecificListenerMatch(candidateMatchType state.MatchType, candidateListeners []state.InternalListener, currentMatchType state.MatchType, currentListeners []state.InternalListener) bool {
	if candidateMatchType == state.NoMatch || len(candidateListeners) == 0 {
		return false
	}
	if currentMatchType == state.NoMatch || len(currentListeners) == 0 {
		return true
	}
	if candidateMatchType != currentMatchType {
		return candidateMatchType > currentMatchType
	}
	if candidateMatchType == state.WildcardMatch {
		return len(candidateListeners[0].Hostname) > len(currentListeners[0].Hostname)
	}
	return false
}

func matchTLSListeners(listeners []state.InternalListener, localPort gatewayv1.PortNumber, hasPort bool, sni string) ([]state.InternalListener, state.MatchType) {
	if hasPort {
		var portMatched []state.InternalListener
		for _, listener := range listeners {
			if listener.Port == 0 || listener.Port == localPort {
				portMatched = append(portMatched, listener)
			}
		}
		if len(portMatched) > 0 {
			matched, matchType := state.MatchListeners(portMatched, sni)
			if localPort == state.DataPlaneHTTPSPort {
				// In single-pod mode, the Service maps every HTTPS/TLS listener port onto
				// DataPlaneHTTPSPort (8443). Compare against all TLS listeners so a catch-all
				// or shorter-wildcard listener on port 8443 does not shadow a strictly more
				// specific listener on another port, while keeping port 8443 on ties.
				allMatched, allMatchType := state.MatchListeners(listeners, sni)
				if isMoreSpecificListenerMatch(allMatchType, allMatched, matchType, matched) {
					return allMatched, allMatchType
				}
			}
			return matched, matchType
		}
	}
	return state.MatchListeners(listeners, sni)
}

func selectMatchedListenersCertificate(matched []state.InternalListener, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil {
		for _, listener := range matched {
			for _, certificate := range listener.Certificates {
				if certificate == nil {
					continue
				}
				err := hello.SupportsCertificate(certificate)
				if err == nil {
					return certificate, nil
				}
				klog.V(4).Infof("certificate on listener %s does not match server name %q: %v", listener.Name, hello.ServerName, err)
			}
		}
	}

	// Beyond the Gateway API specification: the specification does not define
	// which certificate to serve when no certificate on the matched listener
	// matches the ClientHello server name or when the ClientHello omits SNI.
	// This proxy falls back to the first configured certificate on the matched
	// listener so the TLS handshake presents that certificate instead of
	// aborting with an internal error.
	for _, listener := range matched {
		for _, certificate := range listener.Certificates {
			if certificate != nil {
				return certificate, nil
			}
		}
	}

	sni := ""
	if hello != nil {
		sni = hello.ServerName
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no certificate found for server name %q", sni)
	}
	return nil, fmt.Errorf("no certificate found on listener %s for server name %q", matched[0].Name, sni)
}

func (p *Proxy) getLegacyCertificateLocked(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && hello.ServerName != "" {
		sni := strings.ToLower(hello.ServerName)
		if cert, ok := p.certificates[sni]; ok {
			return cert, nil
		}
		parts := strings.Split(sni, ".")
		if len(parts) > 1 {
			wildcard := "*." + strings.Join(parts[1:], ".")
			if cert, ok := p.certificates[wildcard]; ok {
				return cert, nil
			}
		}
	}

	if p.defaultCert != nil {
		return p.defaultCert, nil
	}

	if hello != nil && hello.ServerName != "" {
		return nil, fmt.Errorf("no certificate found for server name %s", hello.ServerName)
	}
	return nil, fmt.Errorf("no default certificate available")
}

func (p *Proxy) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if len(p.listeners) == 0 {
		return p.getLegacyCertificateLocked(hello)
	}

	sni := ""
	if hello != nil {
		sni = hello.ServerName
	}

	if len(p.tlsListeners) == 0 {
		return nil, fmt.Errorf("no TLS listener configured for server name %q", sni)
	}

	localPort, hasPort := clientHelloLocalPort(hello)
	matched, matchType := matchTLSListeners(p.tlsListeners, localPort, hasPort, sni)
	if matchType == state.NoMatch || len(matched) == 0 {
		return nil, fmt.Errorf("no TLS listener matched port %d and server name %q", localPort, sni)
	}

	for _, listener := range matched {
		if len(listener.Certificates) > 0 {
			return selectMatchedListenersCertificate(matched, hello)
		}
	}

	return p.getLegacyCertificateLocked(hello)
}

// HasCertificate reports whether a certificate exists in the proxy for the given SNI (exact or wildcard).
func (p *Proxy) HasCertificate(sni string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if sni == "" {
		return false
	}
	s := strings.ToLower(sni)
	if _, ok := p.certificates[s]; ok {
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) > 1 {
		wildcard := "*." + strings.Join(parts[1:], ".")
		if _, ok := p.certificates[wildcard]; ok {
			return true
		}
	}
	return false
}

func splitHostPort(hostPort string, defaultPort int32) (string, int32, bool) {
	h, pStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort, defaultPort, false
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		return h, defaultPort, false
	}
	return h, int32(p), true
}

// narrowListenersByPort narrows candidate listeners using the port in the Host header.
// The Service maps every listener port of a protocol to one pod port, so the Host port is only a hint
// between same-protocol listeners, and it never widens the candidate set: if the port matches at least
// one candidate listener, we keep only those listeners; if it matches no candidate, we keep all candidates.
// On the plaintext server, a Host with no port means port 80, so we narrow to port-80 listeners when
// at least one exists. On the TLS server, a port-less Host keeps all candidates because SNI selects
// the listener there.
func narrowListenersByPort(candidates []state.InternalListener, hostHeader string, defaultPort int32, defaultPortNarrows bool) ([]state.InternalListener, string) {
	reqHost, reqPort, hasPort := splitHostPort(hostHeader, defaultPort)
	reqHost = strings.ToLower(reqHost)
	if !hasPort && !defaultPortNarrows {
		return candidates, reqHost
	}
	var matched []state.InternalListener
	for _, l := range candidates {
		if l.Port == 0 || int32(l.Port) == reqPort {
			matched = append(matched, l)
		}
	}
	if len(matched) > 0 {
		return matched, reqHost
	}
	return candidates, reqHost
}

// matchHTTPListeners finds HTTP listeners matching the host header.
func matchHTTPListeners(listeners []state.InternalListener, hostHeader string) ([]state.InternalListener, bool) {
	var httpListeners []state.InternalListener
	for _, l := range listeners {
		if l.Protocol == gatewayv1.HTTPProtocolType {
			httpListeners = append(httpListeners, l)
		}
	}

	if len(httpListeners) == 0 {
		return nil, false
	}

	candidates, reqHost := narrowListenersByPort(httpListeners, hostHeader, 80, true)
	matchedListeners, _ := state.MatchListeners(candidates, reqHost)
	return matchedListeners, true
}

// Beyond the Gateway API specification:
// On HTTP listeners, the data plane answers GET /.well-known/acme-challenge/<token> with the key
// authorization as text/plain when the request's hostname and token both match an entry and an HTTP
// listener matches the hostname. It checks this before route matching, so that no route can take
// or redirect the request. Every other request, including other tokens under that prefix and other
// methods, takes normal route matching.
func (p *Proxy) maybeServeACMEChallenge(w http.ResponseWriter, r *http.Request, listeners []state.InternalListener) bool {
	if r.TLS != nil || r.Method != http.MethodGet {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, ACMEChallengePrefix) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, ACMEChallengePrefix)
	if token == "" || strings.Contains(token, "/") || strings.Contains(token, "%2F") || strings.Contains(token, "%2f") || strings.Contains(r.URL.RawPath, "%2F") || strings.Contains(r.URL.RawPath, "%2f") {
		return false
	}
	entries := p.challenges.Load()
	if entries == nil || len(*entries) == 0 {
		return false
	}
	originalHost := r.Host
	if value := r.Context().Value(originalHostContextKey); value != nil {
		if hostString, ok := value.(string); ok && hostString != "" {
			originalHost = hostString
		}
	}
	reqHost, _, _ := splitHostPort(originalHost, 80)
	reqHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(reqHost), "."))

	keyAuthorization, ok := (*entries)[challengeKey{hostname: reqHost, token: token}]
	if !ok {
		return false
	}

	matchedListeners, hasHTTP := matchHTTPListeners(listeners, originalHost)
	if !hasHTTP || len(matchedListeners) == 0 {
		return false
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(keyAuthorization)))
	w.WriteHeader(http.StatusOK)
	if _, writeErr := w.Write([]byte(keyAuthorization)); writeErr != nil {
		// A write error occurs when the remote client (e.g. ACME validator) closes the connection
		// before receiving the full body; the proxy can safely ignore it because the connection is finished.
		klog.V(4).Infof("error writing acme challenge response: %v", writeErr)
	}
	return true
}

// isUnreserved reports whether byteValue is an unreserved character per RFC 3986 §2.3:
// unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
func isUnreserved(byteValue byte) bool {
	return (byteValue >= 'a' && byteValue <= 'z') ||
		(byteValue >= 'A' && byteValue <= 'Z') ||
		(byteValue >= '0' && byteValue <= '9') ||
		byteValue == '-' || byteValue == '.' || byteValue == '_' || byteValue == '~'
}

func fromHex(character byte) (byte, bool) {
	switch {
	case character >= '0' && character <= '9':
		return character - '0', true
	case character >= 'a' && character <= 'f':
		return character - 'a' + 10, true
	case character >= 'A' && character <= 'F':
		return character - 'A' + 10, true
	}
	return 0, false
}

func toUpperHex(character byte) byte {
	if character >= 'a' && character <= 'f' {
		return character - 'a' + 'A'
	}
	return character
}

// normalizePercentEncoding implements RFC 3986 §6.2.2.1 (case normalization) and
// §6.2.2.2 (percent-encoding normalization): uppercase hex digits within percent-encoded
// triplets and decode unreserved characters. Reserved characters (such as %2F) remain encoded.
func normalizePercentEncoding(input string) (string, error) {
	var builder strings.Builder
	for i := 0; i < len(input); {
		if input[i] == '%' {
			if i+2 >= len(input) {
				return "", fmt.Errorf("malformed percent-encoding in %q", input)
			}
			highNibble, firstHexValid := fromHex(input[i+1])
			lowNibble, secondHexValid := fromHex(input[i+2])
			if !firstHexValid || !secondHexValid {
				return "", fmt.Errorf("invalid hex in percent-encoding in %q", input)
			}
			decodedByte := (highNibble << 4) | lowNibble
			if isUnreserved(decodedByte) {
				builder.WriteByte(decodedByte)
			} else {
				builder.WriteByte('%')
				builder.WriteByte(toUpperHex(input[i+1]))
				builder.WriteByte(toUpperHex(input[i+2]))
			}
			i += 3
		} else {
			builder.WriteByte(input[i])
			i++
		}
	}
	return builder.String(), nil
}

// removeDotSegments implements the algorithm in RFC 3986 §5.2.4 to remove dot segments
// ('.' and '..') from a path, dropping '..' above root.
func removeDotSegments(path string) string {
	var output []string
	input := path

	for len(input) > 0 {
		if strings.HasPrefix(input, "../") {
			input = input[3:]
		} else if strings.HasPrefix(input, "./") {
			input = input[2:]
		} else if strings.HasPrefix(input, "/./") {
			input = "/" + input[3:]
		} else if input == "/." {
			input = "/"
		} else if strings.HasPrefix(input, "/../") {
			input = "/" + input[4:]
			if len(output) > 0 {
				output = output[:len(output)-1]
			}
		} else if input == "/.." {
			input = "/"
			if len(output) > 0 {
				output = output[:len(output)-1]
			}
		} else if input == "." || input == ".." {
			input = ""
		} else {
			var segment string
			if input[0] == '/' {
				nextSlash := strings.IndexByte(input[1:], '/')
				if nextSlash == -1 {
					segment = input
					input = ""
				} else {
					segment = input[:1+nextSlash]
					input = input[1+nextSlash:]
				}
			} else {
				nextSlash := strings.IndexByte(input, '/')
				if nextSlash == -1 {
					segment = input
					input = ""
				} else {
					segment = input[:nextSlash]
					input = input[nextSlash:]
				}
			}
			output = append(output, segment)
		}
	}

	result := strings.Join(output, "")
	if result == "" || result[0] != '/' {
		result = "/" + result
	}
	return result
}

// mergeSlashes collapses consecutive slashes into a single slash (e.g. //admin -> /admin),
// matching Envoy and kgateway defaults.
func mergeSlashes(path string) string {
	var builder strings.Builder
	var lastSlash bool
	for i := 0; i < len(path); i++ {
		if path[i] == '/' {
			if !lastSlash {
				builder.WriteByte('/')
				lastSlash = true
			}
		} else {
			builder.WriteByte(path[i])
			lastSlash = false
		}
	}
	result := builder.String()
	if result == "" {
		return "/"
	}
	return result
}

// normalizeRequestPath normalizes r.URL.Path and r.URL.RawPath per RFC 3986 §6.2.2:
//  1. Percent-encoding normalization (§6.2.2.1 and §6.2.2.2): uppercase hex digits and
//     decode unreserved characters. Reserved characters (e.g., %2F) remain encoded.
//  2. Remove dot segments (§5.2.4): resolve '.' and '..' segments, dropping '..' above root.
//  3. Merge repeated slashes: collapse consecutive slashes into a single slash.
//
// Matches routes on the normalized path and keeps URL.Path and URL.RawPath consistent for forwarding.
// Returns an error (resulting in 400 Bad Request) if percent-encoding cannot be parsed.
func normalizeRequestPath(r *http.Request) error {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.EscapedPath()
	}
	if rawPath == "" {
		rawPath = "/"
	}

	// Only normalize origin-form paths (starting with '/').
	// Asterisk-form (e.g. OPTIONS *) is returned unchanged.
	if !strings.HasPrefix(rawPath, "/") {
		return nil
	}

	// 1. Percent-encoding normalization (§6.2.2.1, §6.2.2.2)
	normalizedPath, err := normalizePercentEncoding(rawPath)
	if err != nil {
		return err
	}

	// 2. Merge repeated slashes before removing dot segments
	normalizedPath = mergeSlashes(normalizedPath)

	// 3. Remove dot segments (§5.2.4)
	normalizedPath = removeDotSegments(normalizedPath)

	// 4. Decode normalized path into URL.Path and keep URL.RawPath consistent
	decodedPath, err := url.PathUnescape(normalizedPath)
	if err != nil {
		return err
	}

	r.URL.Path = decodedPath
	if normalizedPath != decodedPath {
		r.URL.RawPath = normalizedPath
	} else {
		r.URL.RawPath = ""
	}

	return nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(originalHostContextKey) == nil {
		r = r.WithContext(context.WithValue(r.Context(), originalHostContextKey, r.Host))
	}
	if err := normalizeRequestPath(r); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	p.mu.RLock()
	routes := p.routes
	listeners := p.listeners
	p.mu.RUnlock()

	if p.maybeServeACMEChallenge(w, r, listeners) {
		return
	}

	if len(listeners) > 0 {
		if r.TLS != nil {
			var httpsListeners []state.InternalListener
			for _, l := range listeners {
				if l.Protocol == gatewayv1.HTTPSProtocolType {
					if servable, _ := isClientValidationServable(l.ClientValidation); servable {
						httpsListeners = append(httpsListeners, l)
					}
				}
			}

			if len(httpsListeners) == 0 {
				// Gateway API listener-isolation rule: reject requests that match no listener.
				p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
				return
			}

			candidates, reqHost := narrowListenersByPort(httpsListeners, r.Host, 443, false)

			sni := strings.ToLower(r.TLS.ServerName)
			connListeners, connMatchType := state.MatchListeners(candidates, sni)
			if len(connListeners) == 0 {
				p.respondNotFound(w, r, fmt.Sprintf("No listener for server name %s", sni))
				return
			}

			reqHostListeners, reqMatchType := state.MatchListeners(candidates, reqHost)

			if connMatchType == state.CatchAllMatch {
				if reqMatchType == state.ExactMatch || reqMatchType == state.WildcardMatch {
					http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
					return
				}
			} else if connMatchType == state.WildcardMatch {
				hasMatchingConnListener := false
				for _, l := range connListeners {
					if state.MatchesWildcard(l.Hostname, reqHost) {
						hasMatchingConnListener = true
						break
					}
				}
				if !hasMatchingConnListener {
					if len(reqHostListeners) > 0 {
						http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
					} else {
						p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
					}
					return
				}
				if reqMatchType == state.ExactMatch {
					http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
					return
				}
			} else if connMatchType == state.ExactMatch {
				hasMatchingConnListener := false
				for _, l := range connListeners {
					if strings.EqualFold(l.Hostname, reqHost) {
						hasMatchingConnListener = true
						break
					}
				}
				if !hasMatchingConnListener {
					if len(reqHostListeners) > 0 {
						http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
					} else {
						p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
					}
					return
				}
			}

			var connRoutes []state.InternalRoute
			for _, l := range connListeners {
				connRoutes = append(connRoutes, l.Routes...)
			}
			routes = connRoutes
		} else {
			reqHostListeners, hasPortListeners := matchHTTPListeners(listeners, r.Host)
			if !hasPortListeners {
				// Gateway API listener-isolation rule: reject requests that match no listener.
				p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
				return
			}
			if len(reqHostListeners) == 0 {
				p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
				return
			}
			var matchedRoutes []state.InternalRoute
			for _, l := range reqHostListeners {
				matchedRoutes = append(matchedRoutes, l.Routes...)
			}
			routes = matchedRoutes
		}
	}

	bestRule, bestMatch := state.MatchRoute(routes, r)

	if bestRule != nil {
		cors := bestRule.CORS
		if cors == nil && len(bestRule.Backends) > 0 {
			cors = bestRule.Backends[0].CORS
		}

		// Handle CORS preflight request
		if r.Method == http.MethodOptions && r.Header.Get("Origin") != "" && cors != nil {
			applyCORSHeaders(w.Header(), r, cors, true)
			if bestRule.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		if bestRule.Redirect != nil {
			if bestRule.CORS != nil {
				applyCORSHeaders(w.Header(), r, bestRule.CORS, false)
			}
			if bestRule.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
			}
			p.redirect(w, r, *bestRule.Redirect, bestMatch)
			return
		}
		if bestRule.Error != nil {
			if bestRule.CORS != nil {
				applyCORSHeaders(w.Header(), r, bestRule.CORS, false)
			}
			if bestRule.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
			}
			// Per Gateway API specification, if a rule matches but its backend is invalid
			// or unresolved, the implementation SHOULD return an HTTP 500 Internal Server Error.
			// This is also verified by conformance tests like HTTPRouteInvalidBackendRefUnknownKind.
			http.Error(w, bestRule.Error.HTTPMessage, bestRule.Error.HTTPStatusCode)
			return
		}

		// Invariant: client-controlled Connection tokens must never remove headers that
		// the gateway or route filters add.
		// The proxy strips all headers listed in the client's Connection header before
		// ExtensionRef, RequestHeaderModifier, and setForwardedHeaders run. This prevents
		// a client from using Connection to strip headers that the gateway or route filters configure.
		stripClientConnectionHeaders(r.Header)

		// Apply the rule's request timeout before ExtensionRef so ext_proc calls and
		// subsequent backend forwarding share the same bounded request deadline.
		var requestDeadline time.Time
		if bestRule.Timeouts != nil && bestRule.Timeouts.Request != nil && *bestRule.Timeouts.Request > 0 {
			requestContext, cancel := context.WithTimeout(r.Context(), *bestRule.Timeouts.Request)
			defer cancel()
			requestDeadline = time.Now().Add(*bestRule.Timeouts.Request)
			r = r.WithContext(requestContext)
		}

		var handled bool
		r, handled = p.runExtProcChain(w, r, bestRule)
		if handled {
			return
		}

		if bestRule.Rewrite != nil {
			r = p.rewrite(r, *bestRule.Rewrite, bestMatch)
		}
		if bestRule.RequestHeaderModifier != nil {
			p.modifyHeaders(r, *bestRule.RequestHeaderModifier)
		}
		if len(bestRule.Backends) > 0 {
			backend, err := pickBackend(bestRule.Backends)
			if err != nil {
				if bestRule.CORS != nil {
					applyCORSHeaders(w.Header(), r, bestRule.CORS, false)
				}
				if bestRule.ResponseHeaderModifier != nil {
					modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
				}
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if backend.Error != nil {
				effectiveCORS := bestRule.CORS
				if backend.CORS != nil {
					effectiveCORS = backend.CORS
				}
				if effectiveCORS != nil {
					applyCORSHeaders(w.Header(), r, effectiveCORS, false)
				}
				if bestRule.ResponseHeaderModifier != nil {
					modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
				}
				if backend.ResponseHeaderModifier != nil {
					modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
				}
				http.Error(w, backend.Error.HTTPMessage, backend.Error.HTTPStatusCode)
				return
			}

			responseController := http.NewResponseController(w)

			var deadlineReader *bodyDeadlineReader
			bodyReadTimeout := p.getBodyReadTimeout()
			if r.Body != nil && r.Body != http.NoBody && (bodyReadTimeout > 0 || !requestDeadline.IsZero()) {
				deadlineReader = &bodyDeadlineReader{
					responseController: responseController,
					body:               r.Body,
					timeout:            bodyReadTimeout,
					requestContext:     r.Context(),
					requestDeadline:    requestDeadline,
				}
				r.Body = deadlineReader
			}

			// Read request body if there are mirrors so it can be sent to both main backend and mirrors.
			// TODO: Support streaming/spooling for request bodies exceeding the memory limit.
			var bodyBytes []byte
			if len(bestRule.Mirrors) > 0 && r.Body != nil && r.Body != http.NoBody {
				limitedReader := io.LimitReader(r.Body, MaxBufferedBodySize+1)
				var errs []error
				var readErr error
				bodyBytes, readErr = io.ReadAll(limitedReader)
				if readErr != nil {
					switch classifyBodyReadError(readErr, deadlineReader) {
					case bodyFailureGatewayTimeout:
						p.respondGatewayTimeout(w, responseController)
						return
					case bodyFailureRequestTimeout:
						p.respondRequestTimeout(w, r, responseController)
						return
					}
					errs = append(errs, readErr)
				}
				if closeErr := r.Body.Close(); closeErr != nil {
					errs = append(errs, closeErr)
				}
				if len(errs) > 0 {
					joinedErr := errors.Join(errs...)
					log.Log.Error(joinedErr, "Failed to read request body for mirroring", "path", r.URL.Path)
					if backend.ResponseHeaderModifier != nil {
						modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
					}
					if bestRule.ResponseHeaderModifier != nil {
						modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
					}
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
				if int64(len(bodyBytes)) > MaxBufferedBodySize {
					log.Log.Info("Request body exceeds maximum size for mirroring", "path", r.URL.Path, "maxBytes", MaxBufferedBodySize)
					if backend.ResponseHeaderModifier != nil {
						modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
					}
					if bestRule.ResponseHeaderModifier != nil {
						modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
					}
					http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			}

			// Process mirrors
			for _, m := range bestRule.Mirrors {
				shouldMirror := false
				if m.Numerator >= m.Denominator && m.Denominator > 0 {
					shouldMirror = true
				} else if m.Numerator > 0 && m.Denominator > 0 {
					if rand.Int32N(m.Denominator) < m.Numerator {
						shouldMirror = true
					}
				}
				if shouldMirror {
					p.mirror(r, bodyBytes, m.Backend, bestRule.Timeouts)
				}
			}

			if backend.Rewrite != nil {
				r = p.rewrite(r, *backend.Rewrite, bestMatch)
			}
			if backend.RequestHeaderModifier != nil {
				p.modifyHeaders(r, *backend.RequestHeaderModifier)
			}
			p.forward(w, r, backend, bestRule.ResponseHeaderModifier, bestRule.CORS, bestRule.Timeouts, bestRule.Retry, deadlineReader)
			return
		}

		if bestRule.CORS != nil {
			applyCORSHeaders(w.Header(), r, bestRule.CORS, false)
		}
		if bestRule.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *bestRule.ResponseHeaderModifier)
		}
		http.Error(w, "No backend refs specified", http.StatusInternalServerError)
		return
	}

	p.respondNotFound(w, r, fmt.Sprintf("No route for host %s and path %s", r.Host, r.URL.Path))
}

func (p *Proxy) respondNotFound(w http.ResponseWriter, r *http.Request, msg string) {
	log.Log.Info("No matching route", "host", r.Host, "path", r.URL.Path)
	if isGRPCRequest(r) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
		if p.debugErrorResponses.Load() {
			w.Header().Set("Grpc-Message", msg)
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	if p.debugErrorResponses.Load() {
		http.Error(w, msg, http.StatusNotFound)
		return
	}
	http.Error(w, "404 page not found", http.StatusNotFound)
}

func isGRPCRequest(r *http.Request) bool {
	ct := strings.TrimSpace(strings.ToLower(r.Header.Get("Content-Type")))
	return ct == "application/grpc" || strings.HasPrefix(ct, "application/grpc+") || strings.HasPrefix(ct, "application/grpc;")
}

// modifyHeaders modifies the request headers in place before forwarding.
func (p *Proxy) modifyHeaders(r *http.Request, modifier gatewayv1.HTTPHeaderFilter) {
	modifyHeaders(r.Header, modifier)
}

// modifyHeaders modifies the HTTP headers in place according to the modifier.
func modifyHeaders(header http.Header, modifier gatewayv1.HTTPHeaderFilter) {
	for _, h := range modifier.Remove {
		header.Del(h)
		for k := range header {
			if strings.EqualFold(k, h) {
				delete(header, k)
			}
		}
	}
	for _, h := range modifier.Set {
		for k := range header {
			if strings.EqualFold(k, string(h.Name)) {
				delete(header, k)
			}
		}
		header.Set(string(h.Name), h.Value)
	}
	for _, h := range modifier.Add {
		var existing []string
		for k, v := range header {
			if strings.EqualFold(k, string(h.Name)) {
				existing = append(existing, v...)
				delete(header, k)
			}
		}
		for _, v := range existing {
			header.Add(string(h.Name), v)
		}
		header.Add(string(h.Name), h.Value)
	}
}

// rewrite returns an updated *http.Request with path and host rewritten before forwarding to the backend.
func (p *Proxy) rewrite(r *http.Request, rewrite state.InternalRewrite, match *state.InternalMatch) *http.Request {
	if state.ValueOf(rewrite.Hostname) == "" && rewrite.Path == nil {
		return r
	}
	ctx := r.Context()
	if hostname := state.ValueOf(rewrite.Hostname); hostname != "" {
		if ctx.Value(originalHostContextKey) == nil {
			ctx = context.WithValue(ctx, originalHostContextKey, r.Host)
		}
		ctx = context.WithValue(ctx, hostRewrittenContextKey, true)
	}
	r = r.Clone(ctx)
	if hostname := state.ValueOf(rewrite.Hostname); hostname != "" {
		r.Host = string(hostname)
	}

	if rewrite.Path != nil {
		switch rewrite.Path.Type {
		case gatewayv1.FullPathHTTPPathModifier:
			r.URL.Path = rewrite.Path.Value
			r.URL.RawPath = ""
		case gatewayv1.PrefixMatchHTTPPathModifier:
			prefix := "/"
			isValidPrefixMatch := true
			if match != nil && match.Path != nil {
				if match.Path.Type == gatewayv1.PathMatchPathPrefix {
					prefix = match.Path.Value
				} else {
					isValidPrefixMatch = false
				}
			}
			if isValidPrefixMatch && strings.HasPrefix(r.URL.Path, prefix) {
				suffix := r.URL.Path[len(prefix):]
				if len(suffix) > 0 && !strings.HasPrefix(suffix, "/") {
					suffix = "/" + suffix
				}
				newPath := rewrite.Path.Value + suffix
				for strings.Contains(newPath, "//") {
					newPath = strings.ReplaceAll(newPath, "//", "/")
				}
				r.URL.Path = newPath
				r.URL.RawPath = ""
			}
		}
	}
	return r
}

func (p *Proxy) redirect(w http.ResponseWriter, r *http.Request, redirect state.InternalRedirect, match *state.InternalMatch) {
	newURL := &url.URL{
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	// Determine scheme
	targetScheme := "http"
	if r.TLS != nil {
		targetScheme = "https"
	}
	if scheme := state.ValueOf(redirect.Scheme); scheme != "" {
		targetScheme = scheme
	}
	newURL.Scheme = targetScheme

	// Determine host and port
	inHost, inPort, err := net.SplitHostPort(r.Host)
	if err != nil {
		inHost = r.Host
		inPort = ""
	}

	targetHost := inHost
	if hostname := state.ValueOf(redirect.Hostname); hostname != "" {
		targetHost = string(hostname)
	}

	var targetPort string
	if redirect.Port != nil {
		targetPort = fmt.Sprintf("%d", *redirect.Port)
	} else if redirect.Scheme != nil && *redirect.Scheme != "" {
		// If redirect scheme is not-empty, the redirect port MUST be the well-known port associated with the redirect scheme.
		// Specifically "http" to port 80 and "https" to port 443.
		if targetScheme == "http" {
			targetPort = "80"
		} else if targetScheme == "https" {
			targetPort = "443"
		}
	} else {
		// If redirect scheme is empty, the redirect port MUST be the Gateway Listener port.
		targetPort = inPort
	}

	// Implementations SHOULD NOT add the port number in the 'Location' header if:
	// - HTTP and port 80
	// - HTTPS and port 443
	if (targetScheme == "http" && targetPort == "80") || (targetScheme == "https" && targetPort == "443") {
		targetPort = ""
	}

	if targetPort != "" {
		newURL.Host = net.JoinHostPort(targetHost, targetPort)
	} else {
		newURL.Host = targetHost
	}

	if redirect.Path != nil {
		switch redirect.Path.Type {
		case gatewayv1.FullPathHTTPPathModifier:
			newURL.Path = redirect.Path.Value
		case gatewayv1.PrefixMatchHTTPPathModifier:
			prefix := "/"
			isValidPrefixMatch := true
			if match != nil && match.Path != nil {
				if match.Path.Type == gatewayv1.PathMatchPathPrefix {
					prefix = match.Path.Value
				} else {
					isValidPrefixMatch = false
				}
			}
			if isValidPrefixMatch && strings.HasPrefix(r.URL.Path, prefix) {
				suffix := r.URL.Path[len(prefix):]
				if len(suffix) > 0 && !strings.HasPrefix(suffix, "/") {
					suffix = "/" + suffix
				}
				newPath := redirect.Path.Value + suffix
				for strings.Contains(newPath, "//") {
					newPath = strings.ReplaceAll(newPath, "//", "/")
				}
				newURL.Path = newPath
			}
		}
	}

	statusCode := state.ValueOf(redirect.StatusCode)
	if statusCode == 0 {
		statusCode = http.StatusFound
	}

	log.Log.Info("Redirecting request", "host", r.Host, "path", r.URL.Path, "target", newURL.String(), "status", statusCode)
	http.Redirect(w, r, newURL.String(), statusCode)
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func removeConnectionTokens(header http.Header) {
	for _, connectionValue := range header.Values("Connection") {
		for _, token := range strings.Split(connectionValue, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			if strings.EqualFold(token, "Te") && strings.EqualFold(header.Get("Te"), "trailers") {
				continue
			}
			if strings.EqualFold(token, "upgrade") && strings.EqualFold(header.Get("Upgrade"), "websocket") {
				continue
			}
			header.Del(token)
		}
	}
}

func removeHopByHopHeaders(header http.Header) {
	removeConnectionTokens(header)
	for _, name := range hopByHopHeaders {
		if name == "Te" && strings.EqualFold(header.Get("Te"), "trailers") {
			continue
		}
		header.Del(name)
	}
}

func stripClientConnectionHeaders(header http.Header) {
	isWebSocket := strings.EqualFold(header.Get("Upgrade"), "websocket") && containsToken(header.Get("Connection"), "upgrade")
	removeConnectionTokens(header)
	if isWebSocket {
		header.Set("Connection", "Upgrade")
	} else {
		header.Del("Connection")
	}
}

func isWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		containsToken(r.Header.Get("Connection"), "upgrade")
}

func containsToken(header, token string) bool {
	for _, v := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(v), token) {
			return true
		}
	}
	return false
}

// setForwardedHeaders stamps X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host,
// and Forwarded headers on outbound requests forwarded to backends.
//
// Forwarded Headers Trust Policy:
// 1. X-Forwarded-For:
//   - append mode (default): Appends the immediate downstream client IP to any existing
//     X-Forwarded-For header received from the client. In an edge deployment facing untrusted clients,
//     only the rightmost IP address added by GARI is trustworthy; any preceding entries could be
//     forged by the client unless GARI is deployed behind an upstream trusted proxy.
//   - replace mode (--forwarded-for-mode=replace): Drops any client-supplied X-Forwarded-For header
//     and sets X-Forwarded-For solely to the immediate downstream client IP. This is recommended
//     when GARI is the edge proxy (first hop), ensuring backends receive only verified client IPs.
//
// 2. X-Forwarded-Proto:
//   - Set to "https" when the client connection used TLS (inReq.TLS != nil) or HTTP/3, and "http"
//     for plaintext requests.
//   - Any client-supplied X-Forwarded-Proto header is untrusted and always replaced by GARI,
//     as GARI is the protocol termination and transport boundary.
//
// 3. X-Forwarded-Host:
//   - When URLRewrite modifies the Host header, X-Forwarded-Host is set to the client's
//     original pre-rewrite Host while the outbound Host header carries the rewritten hostname.
//   - When no hostname rewrite occurs, X-Forwarded-Host is omitted (and any client-supplied
//     X-Forwarded-Host is removed) because the outbound Host header already carries the
//     authoritative client Host.
//   - Any client-supplied X-Forwarded-Host header is untrusted and dropped/replaced.
//
// 4. Forwarded (RFC 7239):
//   - Kept consistent with the X-Forwarded-* header family.
//   - append mode (default): Appends a new Forwarded element with for=, proto=, and host=
//     derived from the connection to any existing Forwarded header(s).
//   - replace mode (--forwarded-for-mode=replace): Drops any client-supplied Forwarded header
//     and sets Forwarded solely to the element with for=, proto=, and host= derived from the connection.
func (p *Proxy) setForwardedHeaders(outReq *http.Request, inReq *http.Request) {
	// 1. X-Forwarded-For
	var clientIP string
	if host, _, err := net.SplitHostPort(inReq.RemoteAddr); err == nil {
		clientIP = host
	} else if inReq.RemoteAddr != "" {
		clientIP = inReq.RemoteAddr
	}

	mode := p.getForwardedForMode()
	if mode == ForwardedForModeReplace {
		if clientIP != "" {
			outReq.Header.Set("X-Forwarded-For", clientIP)
		} else {
			outReq.Header.Del("X-Forwarded-For")
		}
	} else {
		if clientIP != "" {
			priors := outReq.Header.Values("X-Forwarded-For")
			if len(priors) > 0 {
				clientIP = strings.Join(priors, ", ") + ", " + clientIP
			}
			outReq.Header.Set("X-Forwarded-For", clientIP)
		}
	}

	// 2. X-Forwarded-Proto
	proto := "http"
	if inReq.TLS != nil || inReq.ProtoMajor == 3 || strings.HasPrefix(strings.ToUpper(inReq.Proto), "HTTP/3") || strings.EqualFold(inReq.URL.Scheme, "https") {
		proto = "https"
	}
	outReq.Header.Set("X-Forwarded-Proto", proto)

	// 3. X-Forwarded-Host
	origHost := getOriginalHost(inReq)
	rewritten, _ := inReq.Context().Value(hostRewrittenContextKey).(bool)
	if !rewritten && origHost != "" && inReq.Host != "" && origHost != inReq.Host {
		rewritten = true
	}
	if rewritten && origHost != "" {
		outReq.Header.Set("X-Forwarded-Host", origHost)
	} else {
		outReq.Header.Del("X-Forwarded-Host")
	}

	// 4. Forwarded (RFC 7239)
	// Keep the two header families consistent: in replace mode, drop any client-supplied
	// Forwarded header and set for=, proto=, and host= from the connection; in append mode,
	// append an element.
	var forwardedParams []string
	if clientIP != "" {
		forVal := clientIP
		if strings.Contains(clientIP, ":") {
			forVal = fmt.Sprintf("\"[%s]\"", strings.Trim(clientIP, "[]\""))
		}
		forwardedParams = append(forwardedParams, "for="+forVal)
	}
	if proto != "" {
		forwardedParams = append(forwardedParams, "proto="+proto)
	}
	if origHost != "" {
		hostVal := origHost
		if strings.ContainsAny(origHost, ":,;=\" ") {
			hostVal = fmt.Sprintf("%q", origHost)
		}
		forwardedParams = append(forwardedParams, "host="+hostVal)
	}
	if len(forwardedParams) > 0 {
		forwardedElem := strings.Join(forwardedParams, ";")
		if mode == ForwardedForModeReplace {
			outReq.Header.Set("Forwarded", forwardedElem)
		} else {
			priors := outReq.Header.Values("Forwarded")
			if len(priors) > 0 {
				outReq.Header.Set("Forwarded", strings.Join(priors, ", ")+", "+forwardedElem)
			} else {
				outReq.Header.Set("Forwarded", forwardedElem)
			}
		}
	} else if mode == ForwardedForModeReplace {
		outReq.Header.Del("Forwarded")
	}
}

func (p *Proxy) buildBackendRequest(ctx context.Context, r *http.Request, backend state.InternalBackend, body io.Reader) (*http.Request, *url.URL, error) {
	scheme := "http"
	if strings.EqualFold(state.ValueOf(backend.AppProtocol), "https") {
		scheme = "https"
	}

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     fmt.Sprintf("%s:%d", backend.Host, backend.Port),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	req, err := http.NewRequestWithContext(ctx, r.Method, targetURL.String(), body)
	if err != nil {
		return nil, nil, err
	}

	req.Header = r.Header.Clone()
	removeHopByHopHeaders(req.Header)

	p.setForwardedHeaders(req, r)

	req.Host = r.Host
	return req, targetURL, nil
}

func (p *Proxy) getClientSessionCache() *sni.LRUClientSessionCache {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clientSessionCache == nil {
		p.clientSessionCache = sni.NewLRUClientSessionCache(256)
	}
	return p.clientSessionCache
}

var errMissingClientCert = errors.New("backend specifies ClientCertID but has no client certificate")

func backendMissingClientCert(backend state.InternalBackend) bool {
	return backend.TLSConfig != nil && backend.TLSConfig.ClientCertID != "" && backend.TLSConfig.ClientCert == nil
}

func (p *Proxy) buildBackendTLSConfig(backend state.InternalBackend) *tls.Config {
	return buildBackendTLSConfigWithCache(backend, p.getClientSessionCache())
}

// Invariant: the proxy namespaces ClientSessionCache entries by backendTLSKey
// so a backend resumes a session ticket only when target address, HTTP/2 ALPN
// mode, CA roots, SAN verification, and client certificate match.
func buildBackendTLSConfigWithCache(backend state.InternalBackend, baseCache *sni.LRUClientSessionCache) *tls.Config {
	var sessionCache tls.ClientSessionCache
	if baseCache != nil {
		sessionCache = sni.NewPrefixedClientSessionCache(backendTLSKey(backend)+"|", baseCache)
	}

	if backend.TLSConfig == nil {
		return &tls.Config{
			ServerName:         backend.Host,
			InsecureSkipVerify: false,
			ClientSessionCache: sessionCache,
		}
	}

	serverName := backend.TLSConfig.Hostname

	var rootCAs *x509.CertPool
	if backend.TLSConfig.WellKnownCACertificates != nil && *backend.TLSConfig.WellKnownCACertificates == gatewayv1.WellKnownCACertificatesSystem {
		// Leave RootCAs nil so the system pool is used
		rootCAs = nil
	} else if len(backend.TLSConfig.CACerts) > 0 {
		rootCAs = x509.NewCertPool()
		for _, cert := range backend.TLSConfig.CACerts {
			rootCAs.AppendCertsFromPEM(cert)
		}
	} else {
		rootCAs = x509.NewCertPool()
	}

	if backendMissingClientCert(backend) {
		return &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: false,
			RootCAs:            rootCAs,
			ClientSessionCache: sessionCache,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return nil, errMissingClientCert
			},
			VerifyConnection: func(tls.ConnectionState) error {
				return errMissingClientCert
			},
		}
	}

	var clientCerts []tls.Certificate
	if backend.TLSConfig.ClientCert != nil {
		clientCerts = []tls.Certificate{*backend.TLSConfig.ClientCert}
	}

	if len(backend.TLSConfig.SubjectAltNames) > 0 {
		sans := backend.TLSConfig.SubjectAltNames
		return &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
			Certificates:       clientCerts,
			ClientSessionCache: sessionCache,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("no peer certificates presented")
				}
				leaf := cs.PeerCertificates[0]

				verifyOpts := x509.VerifyOptions{
					Roots:         rootCAs,
					Intermediates: x509.NewCertPool(),
				}
				for _, cert := range cs.PeerCertificates[1:] {
					verifyOpts.Intermediates.AddCert(cert)
				}
				if _, err := leaf.Verify(verifyOpts); err != nil {
					return fmt.Errorf("certificate verification failed: %w", err)
				}

				if err := verifySubjectAltNames(leaf, sans); err != nil {
					return err
				}
				return nil
			},
		}
	}

	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: false,
		RootCAs:            rootCAs,
		Certificates:       clientCerts,
		ClientSessionCache: sessionCache,
	}
}

func verifySubjectAltNames(cert *x509.Certificate, sans []gatewayv1.SubjectAltName) error {
	if cert == nil {
		return fmt.Errorf("no peer certificate found")
	}
	var lastErr error
	for _, san := range sans {
		switch san.Type {
		case gatewayv1.HostnameSubjectAltNameType:
			expectedHost := string(san.Hostname)
			if err := cert.VerifyHostname(expectedHost); err == nil {
				return nil
			} else {
				lastErr = err
				for _, dns := range cert.DNSNames {
					if strings.EqualFold(dns, expectedHost) {
						return nil
					}
				}
			}
		case gatewayv1.URISubjectAltNameType:
			expectedURI := string(san.URI)
			parsedExpected, err := url.Parse(expectedURI)
			if err != nil {
				lastErr = fmt.Errorf("invalid expected URI %q: %w", expectedURI, err)
				continue
			}
			for _, u := range cert.URIs {
				if u == nil {
					continue
				}
				if u.String() == expectedURI {
					return nil
				}
				if strings.EqualFold(u.Scheme, parsedExpected.Scheme) &&
					strings.EqualFold(u.Host, parsedExpected.Host) &&
					u.Path == parsedExpected.Path &&
					u.RawQuery == parsedExpected.RawQuery {
					return nil
				}
			}
			lastErr = fmt.Errorf("certificate URIs do not match expected URI %q", expectedURI)
		}
	}
	if lastErr != nil {
		return fmt.Errorf("certificate does not match configured SubjectAltNames: %w", lastErr)
	}
	return fmt.Errorf("certificate does not match configured SubjectAltNames")
}

func backendTLSKey(backend state.InternalBackend) string {
	var builder strings.Builder
	if backend.HTTP2 {
		builder.WriteString("https-h2|")
	} else {
		builder.WriteString("https|")
	}
	fmt.Fprintf(&builder, "%s:%d|", backend.Host, backend.Port)
	if backend.TLSConfig != nil {
		builder.WriteString("host:")
		builder.WriteString(backend.TLSConfig.Hostname)
		builder.WriteString("|wk:")
		if backend.TLSConfig.WellKnownCACertificates != nil {
			builder.WriteString(string(*backend.TLSConfig.WellKnownCACertificates))
		}
		builder.WriteString("|cas:")
		if len(backend.TLSConfig.CACerts) > 0 {
			hash := sha256.New()
			for _, ca := range backend.TLSConfig.CACerts {
				hash.Write(ca)
				hash.Write([]byte{0})
			}
			builder.WriteString(hex.EncodeToString(hash.Sum(nil)))
		}
		builder.WriteString("|sans:")
		for i, san := range backend.TLSConfig.SubjectAltNames {
			if i > 0 {
				builder.WriteString(",")
			}
			builder.WriteString(string(san.Type))
			builder.WriteString(":")
			if san.Type == gatewayv1.HostnameSubjectAltNameType {
				builder.WriteString(string(san.Hostname))
			} else if san.Type == gatewayv1.URISubjectAltNameType {
				builder.WriteString(string(san.URI))
			}
		}
		builder.WriteString("|clientCert:")
		if backend.TLSConfig.ClientCertID != "" {
			builder.WriteString(backend.TLSConfig.ClientCertID)
		} else if backend.TLSConfig.ClientCert != nil && len(backend.TLSConfig.ClientCert.Certificate) > 0 {
			sum := sha256.Sum256(backend.TLSConfig.ClientCert.Certificate[0])
			builder.WriteString(hex.EncodeToString(sum[:]))
		}
	} else {
		builder.WriteString("system-roots|host:")
		builder.WriteString(backend.Host)
	}
	return builder.String()
}

func backendTransportKey(backend state.InternalBackend) string {
	appProto := strings.ToLower(state.ValueOf(backend.AppProtocol))
	if !strings.EqualFold(appProto, "https") && appProto != "kubernetes.io/h2c" {
		return "default"
	}
	if appProto == "kubernetes.io/h2c" {
		return fmt.Sprintf("h2c|%s:%d", backend.Host, backend.Port)
	}
	return backendTLSKey(backend)
}

type idleConnCloser interface {
	CloseIdleConnections()
}

func (p *Proxy) evictUnusedTransports(activeRoutes []state.InternalRoute) {
	activeKeys := make(map[string]bool)
	distinctTLSCount := 0
	for _, route := range activeRoutes {
		for _, rule := range route.Rules {
			for _, b := range rule.Backends {
				key := backendTransportKey(b)
				if !activeKeys[key] {
					activeKeys[key] = true
					if strings.HasPrefix(key, "https|") || strings.HasPrefix(key, "https-h2|") {
						distinctTLSCount++
					}
				}
			}
			for _, m := range rule.Mirrors {
				key := backendTransportKey(m.Backend)
				if !activeKeys[key] {
					activeKeys[key] = true
					if strings.HasPrefix(key, "https|") || strings.HasPrefix(key, "https-h2|") {
						distinctTLSCount++
					}
				}
			}
		}
	}

	desiredCap := 2 * distinctTLSCount
	if desiredCap < 256 {
		desiredCap = 256
	} else if desiredCap > 65536 {
		desiredCap = 65536
	}
	p.getClientSessionCache().SetCapacity(desiredCap)

	p.transportsMu.Lock()
	defer p.transportsMu.Unlock()
	for k, tr := range p.transports {
		if !activeKeys[k] {
			if ic, ok := tr.(idleConnCloser); ok {
				ic.CloseIdleConnections()
			}
			delete(p.transports, k)
		}
	}
}

func (p *Proxy) buildTransport(backend state.InternalBackend) http.RoundTripper {
	key := backendTransportKey(backend)
	if key == "default" {
		return http.DefaultTransport
	}

	p.transportsMu.Lock()
	defer p.transportsMu.Unlock()
	if p.transports == nil {
		p.transports = make(map[string]http.RoundTripper)
	}
	if transport, ok := p.transports[key]; ok {
		return transport
	}

	var transport http.RoundTripper
	if strings.EqualFold(state.ValueOf(backend.AppProtocol), "https") {
		// When a custom TLSClientConfig is configured on http.Transport, Go disables
		// HTTP/2 by default and falls back to HTTP/1.1. Because GARI always sets
		// TLSClientConfig for BackendTLSPolicy (CA validation, client certs, SAN checks),
		// we must explicitly configure Protocols to enable HTTP/2 for backends that
		// require it (such as GRPCRoute backends). For non-HTTP/2 backends, http.Transport
		// defaults to HTTP/1.1.
		if backend.HTTP2 {
			var protocols http.Protocols
			protocols.SetHTTP2(true)
			tlsConfig := p.buildBackendTLSConfig(backend).Clone()
			// Even with Protocols set to HTTP/2 only, net/http falls back to HTTP/1.1
			// if the backend does not negotiate h2 through ALPN. Because gRPC cannot
			// work over HTTP/1.1, reject the connection with a clear error.
			originalVerifyConnection := tlsConfig.VerifyConnection
			tlsConfig.VerifyConnection = func(connState tls.ConnectionState) error {
				if originalVerifyConnection != nil {
					if err := originalVerifyConnection(connState); err != nil {
						return err
					}
				}
				if connState.NegotiatedProtocol != "h2" {
					return fmt.Errorf("unexpected ALPN protocol %q; want %q", connState.NegotiatedProtocol, "h2")
				}
				return nil
			}
			transport = &http.Transport{
				DialContext: (&net.Dialer{
					Timeout: 5 * time.Second,
				}).DialContext,
				TLSClientConfig: tlsConfig,
				Protocols:       &protocols,
			}
		} else {
			transport = &http.Transport{
				TLSClientConfig: p.buildBackendTLSConfig(backend),
			}
		}
	} else if state.ValueOf(backend.AppProtocol) == "kubernetes.io/h2c" {
		// Enabling only UnencryptedHTTP2 makes net/http use HTTP/2 with prior knowledge over plain TCP, which kubernetes.io/h2c backends expect.
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		transport = &http.Transport{
			DialContext: (&net.Dialer{}).DialContext,
			Protocols:   &protocols,
		}
	} else {
		return http.DefaultTransport
	}

	p.transports[key] = transport
	return transport
}

func (p *Proxy) forwardWebSocket(w http.ResponseWriter, r *http.Request, backend state.InternalBackend, respHeaderModifier *gatewayv1.HTTPHeaderFilter, timeouts *state.InternalTimeouts) {
	if backendMissingClientCert(backend) {
		klog.Errorf("backend %s:%d specifies ClientCertID %q but has no resolved client certificate", backend.Host, backend.Port, backend.TLSConfig.ClientCertID)
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		http.Error(w, "missing client certificate", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		http.Error(w, "Websocket hijacking not supported", http.StatusInternalServerError)
		return
	}

	reqCtx := r.Context()
	if timeouts != nil && timeouts.Request != nil && *timeouts.Request > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, *timeouts.Request)
		defer cancel()
	}

	backendCtx := reqCtx
	if timeouts != nil && timeouts.BackendRequest != nil && *timeouts.BackendRequest > 0 {
		var cancel context.CancelFunc
		backendCtx, cancel = context.WithTimeout(backendCtx, *timeouts.BackendRequest)
		defer cancel()
	}

	scheme := "http"
	if strings.EqualFold(state.ValueOf(backend.AppProtocol), "https") || strings.EqualFold(state.ValueOf(backend.AppProtocol), "wss") {
		scheme = "https"
	}

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     fmt.Sprintf("%s:%d", backend.Host, backend.Port),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	targetAddr := fmt.Sprintf("%s:%d", backend.Host, backend.Port)
	var backendConn net.Conn
	var err error

	if scheme == "https" {
		tlsConfig := p.buildBackendTLSConfig(backend)
		var d net.Dialer
		backendConn, err = tls.DialWithDialer(&d, "tcp", targetAddr, tlsConfig)
	} else {
		var d net.Dialer
		backendConn, err = d.DialContext(backendCtx, "tcp", targetAddr)
	}

	if err != nil {
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(backendCtx.Err(), context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer closeConn(backendConn)

	outReq, err := http.NewRequestWithContext(backendCtx, r.Method, targetURL.String(), nil)
	if err != nil {
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	outReq.Header = r.Header.Clone()
	for _, k := range hopByHopHeaders {
		if strings.EqualFold(k, "Upgrade") || strings.EqualFold(k, "Connection") {
			continue
		}
		outReq.Header.Del(k)
	}

	p.setForwardedHeaders(outReq, r)

	outReq.Host = r.Host

	log.Log.Info("Forwarding WebSocket handshake", "host", r.Host, "path", r.URL.Path, "target", targetURL.String())

	if err := outReq.Write(backendConn); err != nil {
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	br := bufio.NewReader(backendConn)
	resp, err := http.ReadResponse(br, outReq)
	if err != nil {
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(backendCtx.Err(), context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer closeConn(resp.Body)

	resp.Header.Del("Alt-Svc")

	if backend.ResponseHeaderModifier != nil {
		modifyHeaders(resp.Header, *backend.ResponseHeaderModifier)
	}
	if respHeaderModifier != nil {
		modifyHeaders(resp.Header, *respHeaderModifier)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		removeHopByHopHeaders(resp.Header)
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		if err := copyResponseBody(w, r, resp); err != nil {
			if !isNormalClose(err) {
				log.Log.Error(err, "Failed to copy websocket response body")
			}
			abortFailedResponse(w, r)
			return
		}
		return
	}

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "Hijack failed", http.StatusInternalServerError)
		return
	}
	defer closeConn(clientConn)

	if err := resp.Write(clientConn); err != nil {
		return
	}

	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		bufferedBytes, err := io.ReadAll(io.LimitReader(clientBuf, int64(clientBuf.Reader.Buffered())))
		if err != nil {
			log.Log.Error(err, "Failed to read buffered websocket client data")
			return
		}
		if len(bufferedBytes) > 0 {
			if _, err := backendConn.Write(bufferedBytes); err != nil {
				log.Log.Error(err, "Failed to write buffered bytes to websocket backend")
				return
			}
		}
	}
	if br.Buffered() > 0 {
		bufferedBytes, err := io.ReadAll(io.LimitReader(br, int64(br.Buffered())))
		if err != nil {
			log.Log.Error(err, "Failed to read buffered websocket backend data")
			return
		}
		if len(bufferedBytes) > 0 {
			if _, err := clientConn.Write(bufferedBytes); err != nil {
				log.Log.Error(err, "Failed to write buffered bytes to websocket client")
				return
			}
		}
	}

	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(backendConn, clientConn)
		errc <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, backendConn)
		errc <- err
	}()
	<-errc
}

// bodyDeadlineReader wraps a request body to enforce a progress-refreshing read deadline
// and route request timeout. The proxy responds 408 Request Timeout and closes the connection
// for a request whose body makes no progress for BodyReadTimeout, and a body that keeps arriving
// is never cut off by it.
type bodyDeadlineReader struct {
	responseController *http.ResponseController
	body               io.ReadCloser
	timeout            time.Duration
	requestContext     context.Context
	requestDeadline    time.Time
	timedOut           atomic.Bool
	notSupported       bool
	loggedError        bool
}

// calculateDeadline computes the earliest deadline between the progress-refreshing bodyReadTimeout
// and the route's request timeout.
// The reader folds the route request deadline into the socket read deadline because the
// mirror and retry paths block in Read, which a context cannot interrupt.
func (r *bodyDeadlineReader) calculateDeadline() time.Time {
	var deadline time.Time
	if r.timeout > 0 {
		deadline = time.Now().Add(r.timeout)
	}
	if !r.requestDeadline.IsZero() {
		if deadline.IsZero() || r.requestDeadline.Before(deadline) {
			deadline = r.requestDeadline
		}
	}
	return deadline
}

// setReadDeadline sets the read deadline on the underlying connection via the response controller.
// If the response writer does not support deadlines (e.g. in certain unit tests), it marks notSupported
// so subsequent calls are skipped. Errors other than http.ErrNotSupported are logged as an error once per request.
func (r *bodyDeadlineReader) setReadDeadline(deadline time.Time) {
	if r.notSupported {
		return
	}
	if err := r.responseController.SetReadDeadline(deadline); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			r.notSupported = true
			return
		}
		if !r.loggedError {
			r.loggedError = true
			klog.Errorf("failed to set body read deadline: %v", err)
		}
	}
}

// updateDeadlines recalculates and resets the read deadline on the underlying connection.
// Deadlines in net/http and net.Conn are absolute points in time (wall-clock timestamps),
// not relative durations or per-read timeouts. Therefore, the deadline must be recalculated
// and reset before each read so that ongoing progress extends the deadline into the future.
func (r *bodyDeadlineReader) updateDeadlines() {
	if r.timedOut.Load() {
		return
	}
	if deadline := r.calculateDeadline(); !deadline.IsZero() {
		r.setReadDeadline(deadline)
	}
}

func (r *bodyDeadlineReader) Read(p []byte) (int, error) {
	if r.timedOut.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	if r.requestContext != nil && r.requestContext.Err() != nil {
		return 0, r.requestContext.Err()
	}
	r.updateDeadlines()
	n, err := r.body.Read(p)
	if err != nil {
		// Case 1: The underlying read returned a context deadline exceeded error directly.
		// The route's request timeout passed; signal timeout to caller.
		if errors.Is(err, context.DeadlineExceeded) {
			return n, context.DeadlineExceeded
		}

		// Case 2: The route's request context expired while reading the body.
		// The route's request timeout passed; return context.DeadlineExceeded.
		if r.requestContext != nil && errors.Is(r.requestContext.Err(), context.DeadlineExceeded) {
			return n, context.DeadlineExceeded
		}

		// Case 3: The route's request timeout deadline has passed wall-clock time.
		// The route's request timeout passed; return context.DeadlineExceeded.
		if !r.requestDeadline.IsZero() && !time.Now().Before(r.requestDeadline) {
			return n, context.DeadlineExceeded
		}

		// Case 4: The underlying socket read timed out (os.ErrDeadlineExceeded or net.Error timeout).
		// The client stalled and made no progress within the body read deadline.
		var netErr net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			r.timedOut.Store(true)
			r.setReadDeadline(time.Now())
		} else {
			// Case 5: Other read errors (such as EOF or connection closed); clear the read deadline.
			r.setReadDeadline(time.Time{})
		}
		return n, err
	}
	if r.requestContext != nil && r.requestContext.Err() != nil {
		return n, r.requestContext.Err()
	}
	return n, nil
}

func (r *bodyDeadlineReader) Close() error {
	// Don't clear the read deadline if the body read timed out or if the route request timeout has passed.
	// If the deadline is cleared, Go's net/http server will block waiting to drain any remaining Content-Length
	// body before writing the 504 response.
	if r.timedOut.Load() || (!r.requestDeadline.IsZero() && !time.Now().Before(r.requestDeadline)) || (r.requestContext != nil && r.requestContext.Err() != nil) {
		r.setReadDeadline(time.Now())
	} else {
		r.setReadDeadline(time.Time{})
	}
	return r.body.Close()
}

// bodyFailureAction represents the outcome of inspecting a body read or forwarding failure.
type bodyFailureAction int

const (
	// bodyFailureNone indicates the error is not a body timeout or stall; standard error handling applies.
	bodyFailureNone bodyFailureAction = iota

	// bodyFailureGatewayTimeout indicates the route's overall request timeout expired (timeouts.request).
	// The proxy responds with HTTP 504 Gateway Timeout.
	bodyFailureGatewayTimeout

	// bodyFailureRequestTimeout indicates the client stalled and made no progress within the body read deadline.
	// The proxy responds with HTTP 408 Request Timeout and closes the connection.
	bodyFailureRequestTimeout
)

// classifyBodyReadError determines whether a body read or forwarding error should respond
// with an HTTP 504 Gateway Timeout (the route's request timeout passed), an HTTP 408 Request Timeout
// (the client stalled and body made no progress), or proceed with default error handling.
func classifyBodyReadError(err error, deadlineReader *bodyDeadlineReader) bodyFailureAction {
	// Case 1: The error itself is context.DeadlineExceeded from a cancelled round-trip or interrupted read.
	// The route's request timeout passed; return HTTP 504 Gateway Timeout.
	if errors.Is(err, context.DeadlineExceeded) {
		return bodyFailureGatewayTimeout
	}

	// Case 2: The route's request context expired while transferring the request body.
	// The route's request timeout passed; return HTTP 504 Gateway Timeout.
	if deadlineReader != nil && deadlineReader.requestContext != nil && errors.Is(deadlineReader.requestContext.Err(), context.DeadlineExceeded) {
		return bodyFailureGatewayTimeout
	}

	// Case 3: The route's request deadline has passed wall-clock time.
	// The route's request timeout passed; return HTTP 504 Gateway Timeout.
	if deadlineReader != nil && !deadlineReader.requestDeadline.IsZero() && !time.Now().Before(deadlineReader.requestDeadline) {
		return bodyFailureGatewayTimeout
	}

	// Case 4: The client made no progress and exceeded the body read deadline.
	// The client stalled; return HTTP 408 Request Timeout and close the connection.
	if deadlineReader != nil && deadlineReader.timedOut.Load() {
		return bodyFailureRequestTimeout
	}

	// Case 5: The read failed due to an I/O network timeout on the underlying socket.
	// The route's request timeout or socket deadline passed; return HTTP 504 Gateway Timeout.
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return bodyFailureGatewayTimeout
	}

	// Case 6: Not a timeout or stall error (e.g. backend error, payload too large, EOF); proceed with default handling.
	return bodyFailureNone
}

// respondGatewayTimeout writes an HTTP 504 Gateway Timeout response. It sets an
// expired read deadline on the client connection first because Go's net/http server
// drains the unread request body before it writes the response, so without the deadline
// a slow client blocks the 504.
func (p *Proxy) respondGatewayTimeout(w http.ResponseWriter, responseController *http.ResponseController) {
	if err := responseController.SetReadDeadline(time.Now()); err != nil && !errors.Is(err, http.ErrNotSupported) {
		klog.Errorf("failed to set read deadline for timeout response: %v", err)
	}
	http.Error(w, "Gateway Timeout", http.StatusGatewayTimeout)
}

// respondRequestTimeout writes an HTTP 408 Request Timeout response. It sets an
// expired read deadline on the client connection. For HTTP/1.x requests, it also sets
// "Connection: close" so the server closes the connection without attempting to drain
// the unread body. For HTTP/2 requests, "Connection: close" is omitted because Go's
// HTTP/2 server treats it as a directive to shut down the entire shared connection with a GOAWAY,
// which would terminate other concurrent streams sharing the same connection.
func (p *Proxy) respondRequestTimeout(w http.ResponseWriter, r *http.Request, responseController *http.ResponseController) {
	if err := responseController.SetReadDeadline(time.Now()); err != nil && !errors.Is(err, http.ErrNotSupported) {
		klog.Errorf("failed to set read deadline for timeout response: %v", err)
	}
	if r.ProtoMajor < 2 {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, "Request Timeout", http.StatusRequestTimeout)
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, backend state.InternalBackend, respHeaderModifier *gatewayv1.HTTPHeaderFilter, respCORS *gatewayv1.HTTPCORSFilter, timeouts *state.InternalTimeouts, retry *state.CompiledHTTPRouteRetry, deadlineReader *bodyDeadlineReader) {
	if backendMissingClientCert(backend) {
		klog.Errorf("backend %s:%d specifies ClientCertID %q but has no resolved client certificate", backend.Host, backend.Port, backend.TLSConfig.ClientCertID)
		if backend.ResponseHeaderModifier != nil {
			modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
		}
		if respHeaderModifier != nil {
			modifyHeaders(w.Header(), *respHeaderModifier)
		}
		http.Error(w, "missing client certificate", http.StatusBadGateway)
		return
	}

	if isWebSocketRequest(r) {
		p.forwardWebSocket(w, r, backend, respHeaderModifier, timeouts)
		return
	}

	responseController := http.NewResponseController(w)
	if deadlineReader != nil && deadlineReader.responseController != nil {
		responseController = deadlineReader.responseController
	}

	reqCtx := r.Context()

	scheme := "http"
	if strings.EqualFold(state.ValueOf(backend.AppProtocol), "https") {
		scheme = "https"
	}

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     fmt.Sprintf("%s:%d", backend.Host, backend.Port),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	maxRetries := 0
	if retry != nil && retry.Attempts != nil && *retry.Attempts > 0 {
		maxRetries = *retry.Attempts
	}

	// Invariants:
	// - The proxy streams the request body to the backend when the route does not configure retries.
	// - The proxy buffers the request body in memory only when the route configures retries.
	// - In-memory body buffering never exceeds MaxBufferedBodySize bytes.
	// - When a request body exceeds the buffer cap, the proxy disables retries and forwards the body as a stream.
	//
	// Retrying a failed request requires replaying the body to the backend, so the proxy
	// must retain the payload across attempts. The proxy caps the buffer at MaxBufferedBodySize
	// to prevent unbounded memory growth and out-of-memory crashes from large payloads. When
	// an upload exceeds this cap, the proxy foregoes retry support rather than rejecting the
	// request, allowing large transfers to proceed without exhausting memory.
	var bodyBytes []byte
	var bodyStream io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		if maxRetries > 0 {
			if r.ContentLength > MaxBufferedBodySize {
				klog.V(2).Infof("Request body exceeds retry buffer cap of %d bytes. Sending without retry support.", MaxBufferedBodySize)
				maxRetries = 0
				bodyStream = r.Body
			} else {
				limitedReader := io.LimitReader(r.Body, MaxBufferedBodySize+1)
				buffered, readErr := io.ReadAll(limitedReader)
				if readErr != nil {
					switch classifyBodyReadError(readErr, deadlineReader) {
					case bodyFailureGatewayTimeout:
						p.respondGatewayTimeout(w, responseController)
						return
					case bodyFailureRequestTimeout:
						p.respondRequestTimeout(w, r, responseController)
						return
					}
					http.Error(w, "Bad Request", http.StatusBadRequest)
					return
				}
				if int64(len(buffered)) > MaxBufferedBodySize {
					klog.V(2).Infof("Request body exceeds retry buffer cap of %d bytes. Sending without retry support.", MaxBufferedBodySize)
					maxRetries = 0
					bodyStream = io.MultiReader(bytes.NewReader(buffered), r.Body)
				} else {
					bodyBytes = buffered
					if closeErr := r.Body.Close(); closeErr != nil {
						klog.V(2).Infof("failed to close request body: %v", closeErr)
					}
				}
			}
		} else {
			bodyStream = r.Body
		}
	}

	transport := p.buildTransport(backend)

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if reqCtx.Err() != nil {
			effectiveCORS := respCORS
			if backend.CORS != nil {
				effectiveCORS = backend.CORS
			}
			if effectiveCORS != nil {
				applyCORSHeaders(w.Header(), r, effectiveCORS, false)
			}
			if backend.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
			}
			if respHeaderModifier != nil {
				modifyHeaders(w.Header(), *respHeaderModifier)
			}
			if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
				p.respondGatewayTimeout(w, responseController)
			} else {
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
			}
			return
		}

		if attempt > 0 && retry != nil && retry.Backoff != nil && *retry.Backoff > 0 {
			select {
			case <-time.After(*retry.Backoff):
			case <-reqCtx.Done():
				effectiveCORS := respCORS
				if backend.CORS != nil {
					effectiveCORS = backend.CORS
				}
				if effectiveCORS != nil {
					applyCORSHeaders(w.Header(), r, effectiveCORS, false)
				}
				if backend.ResponseHeaderModifier != nil {
					modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
				}
				if respHeaderModifier != nil {
					modifyHeaders(w.Header(), *respHeaderModifier)
				}
				p.respondGatewayTimeout(w, responseController)
				return
			}
		}

		backendCtx := reqCtx
		var cancel context.CancelFunc
		if timeouts != nil && timeouts.BackendRequest != nil && *timeouts.BackendRequest > 0 {
			backendCtx, cancel = context.WithTimeout(reqCtx, *timeouts.BackendRequest)
		}

		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		} else if bodyStream != nil {
			bodyReader = bodyStream
		}
		outReq, err := http.NewRequestWithContext(backendCtx, r.Method, targetURL.String(), bodyReader)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			effectiveCORS := respCORS
			if backend.CORS != nil {
				effectiveCORS = backend.CORS
			}
			if effectiveCORS != nil {
				applyCORSHeaders(w.Header(), r, effectiveCORS, false)
			}
			if backend.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
			}
			if respHeaderModifier != nil {
				modifyHeaders(w.Header(), *respHeaderModifier)
			}
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		if bodyStream != nil {
			outReq.ContentLength = r.ContentLength
		}

		outReq.Header = r.Header.Clone()
		removeHopByHopHeaders(outReq.Header)

		p.setForwardedHeaders(outReq, r)

		outReq.Host = r.Host

		log.Log.Info("Forwarding request", "host", r.Host, "path", r.URL.Path, "target", targetURL.String(), "appProtocol", state.ValueOf(backend.AppProtocol), "attempt", attempt)

		resp, err := transport.RoundTrip(outReq)
		if cancel != nil {
			cancel()
		}

		if err != nil {
			if attempt < maxRetries && reqCtx.Err() == nil {
				continue
			}
			effectiveCORS := respCORS
			if backend.CORS != nil {
				effectiveCORS = backend.CORS
			}
			if effectiveCORS != nil {
				applyCORSHeaders(w.Header(), r, effectiveCORS, false)
			}
			if backend.ResponseHeaderModifier != nil {
				modifyHeaders(w.Header(), *backend.ResponseHeaderModifier)
			}
			if respHeaderModifier != nil {
				modifyHeaders(w.Header(), *respHeaderModifier)
			}
			switch classifyBodyReadError(err, deadlineReader) {
			case bodyFailureGatewayTimeout:
				p.respondGatewayTimeout(w, responseController)
				return
			case bodyFailureRequestTimeout:
				p.respondRequestTimeout(w, r, responseController)
				return
			}
			log.FromContext(r.Context()).Error(err, "Failed to forward request", "host", r.Host, "path", r.URL.Path, "target", targetURL.String())
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}

		shouldRetry := false
		if retry != nil && attempt < maxRetries {
			for _, code := range retry.Codes {
				if resp.StatusCode == code {
					shouldRetry = true
					break
				}
			}
		}

		if shouldRetry {
			if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1024*1024)); err != nil && !isNormalClose(err) {
				klog.V(2).Infof("failed to drain retry response body: %v", err)
			}
			closeConn(resp.Body)
			continue
		}

		writeHTTPResponse(w, r, resp, backend, respHeaderModifier, respCORS)
		return
	}
}

func writeHTTPResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, backend state.InternalBackend, respHeaderModifier *gatewayv1.HTTPHeaderFilter, respCORS *gatewayv1.HTTPCORSFilter) {
	defer closeConn(resp.Body)

	resp.Header.Del("Alt-Svc")

	effectiveCORS := respCORS
	if backend.CORS != nil {
		effectiveCORS = backend.CORS
	}
	if effectiveCORS != nil {
		applyCORSHeaders(resp.Header, r, effectiveCORS, false)
	}

	if backend.ResponseHeaderModifier != nil {
		modifyHeaders(resp.Header, *backend.ResponseHeaderModifier)
	}
	if respHeaderModifier != nil {
		modifyHeaders(resp.Header, *respHeaderModifier)
	}

	removeHopByHopHeaders(resp.Header)

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if err := copyResponseBody(w, r, resp); err != nil {
		if !isNormalClose(err) {
			log.Log.Error(err, "Failed to copy response body")
		}
		abortFailedResponse(w, r)
		return
	}
	closeConn(resp.Body)

	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
}

// copyResponseBody copies the backend's response body to the client.
//
// A streamed response is flushed to the client as each piece arrives.
// Without that, the HTTP server holds a response in its write buffer until
// the buffer fills or the response ends, so Server-Sent Events and other
// incremental responses reach the client late or, on a stream that stays
// open, not at all.
func copyResponseBody(w http.ResponseWriter, r *http.Request, resp *http.Response) error {
	if !isStreamingResponse(resp) {
		_, err := io.Copy(w, resp.Body)
		return err
	}

	responseController := http.NewResponseController(w)
	flushingSupported := true
	flush := func() error {
		if !flushingSupported {
			return nil
		}
		if err := responseController.Flush(); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				flushingSupported = false
				log.FromContext(r.Context()).Error(err, "Streamed response cannot be flushed", "method", r.Method, "path", r.URL.Path, "contentType", resp.Header.Get("Content-Type"))
				return nil
			}
			return err
		}
		return nil
	}
	// Send the headers now: a client such as EventSource waits for them
	// before it considers the stream open.
	if err := flush(); err != nil {
		return err
	}
	buffer := make([]byte, 32*1024)
	for {
		bytesRead, readErr := resp.Body.Read(buffer)
		if bytesRead > 0 {
			if _, err := w.Write(buffer[:bytesRead]); err != nil {
				return err
			}
			if err := flush(); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// isStreamingResponse reports whether the response should be flushed as it
// arrives: Server-Sent Events, and any response whose length the backend
// did not announce. This is the rule net/http/httputil.ReverseProxy uses.
func isStreamingResponse(resp *http.Response) bool {
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && mediaType == "text/event-stream" {
		return true
	}
	return resp.ContentLength == -1
}

// abortFailedResponse aborts a response after headers have already been written.
// The client must observe a response that fails, never a short response that
// looks complete.
//
// On HTTP/1, the proxy avoids panicking by hijacking the connection (via
// http.ResponseController or http.Hijacker) and closing it. The client then sees
// the connection close before the declared length or the final chunk. If hijacking
// fails, the proxy logs the error and falls back to panic(http.ErrAbortHandler)
// because the client must still see a failed response.
//
// On HTTP/2, multiplexed streams share a single TCP connection and cannot be hijacked.
// The Go HTTP/2 server provides no mechanism to reset an individual stream from a
// handler other than panicking with http.ErrAbortHandler. The proxy panics with
// http.ErrAbortHandler for HTTP/2, which causes the HTTP/2 server to send a
// RST_STREAM to the client without terminating the connection or logging a stack trace.
func abortFailedResponse(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.ProtoMajor < 2 {
		rc := http.NewResponseController(w)
		conn, _, err := rc.Hijack()
		if err == nil {
			closeConn(conn)
			return
		}
		log.Log.Error(err, "Failed to hijack HTTP/1 connection to abort response")
	}

	// The client must still see a failed response, and the Go HTTP/2 server
	// (or an unhijackable HTTP/1 handler) requires http.ErrAbortHandler to abort.
	panic(http.ErrAbortHandler)
}

func matchOrigin(allowedOrigins []gatewayv1.CORSOrigin, reqOrigin string) bool {
	if len(allowedOrigins) == 0 || reqOrigin == "" {
		return false
	}
	u, err := url.Parse(reqOrigin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	reqScheme := strings.ToLower(u.Scheme)
	reqHost := u.Hostname()
	reqPort := u.Port()
	if reqPort == "" {
		if reqScheme == "http" {
			reqPort = "80"
		} else if reqScheme == "https" {
			reqPort = "443"
		}
	}

	for _, allowed := range allowedOrigins {
		allowedStr := string(allowed)
		if allowedStr == "*" {
			return true
		}
		au, err := url.Parse(allowedStr)
		if err != nil || au.Scheme == "" || au.Host == "" {
			continue
		}
		allowedScheme := strings.ToLower(au.Scheme)
		allowedHost := au.Hostname()
		allowedPort := au.Port()
		if allowedPort == "" {
			if allowedScheme == "http" {
				allowedPort = "80"
			} else if allowedScheme == "https" {
				allowedPort = "443"
			}
		}

		if allowedScheme != reqScheme {
			continue
		}
		if allowedPort != reqPort {
			continue
		}

		if allowedHost == "*" {
			return true
		}
		if strings.HasPrefix(allowedHost, "*.") {
			suffix := strings.ToLower(allowedHost[1:])
			reqHostLower := strings.ToLower(reqHost)
			if strings.HasSuffix(reqHostLower, suffix) && len(reqHostLower) > len(suffix) {
				return true
			}
		}
		if strings.EqualFold(allowedHost, reqHost) {
			return true
		}
	}
	return false
}

func containsWildcardOrigin(origins []gatewayv1.CORSOrigin) bool {
	for _, o := range origins {
		if string(o) == "*" {
			return true
		}
	}
	return false
}

func containsWildcardMethod(methods []gatewayv1.HTTPMethodWithWildcard) bool {
	for _, m := range methods {
		if string(m) == "*" {
			return true
		}
	}
	return false
}

func containsWildcardHeader(headers []gatewayv1.HTTPHeaderName) bool {
	for _, h := range headers {
		if string(h) == "*" {
			return true
		}
	}
	return false
}

func applyCORSHeaders(header http.Header, r *http.Request, cors *gatewayv1.HTTPCORSFilter, isPreflight bool) bool {
	if cors == nil {
		return false
	}
	reqOrigin := r.Header.Get("Origin")
	if reqOrigin == "" {
		return false
	}
	if !matchOrigin(cors.AllowOrigins, reqOrigin) {
		return false
	}

	allowCredentials := cors.AllowCredentials != nil && *cors.AllowCredentials

	// Access-Control-Allow-Origin
	if allowCredentials {
		header.Set("Access-Control-Allow-Origin", reqOrigin)
	} else if containsWildcardOrigin(cors.AllowOrigins) {
		header.Set("Access-Control-Allow-Origin", "*")
	} else {
		header.Set("Access-Control-Allow-Origin", reqOrigin)
	}

	// Access-Control-Allow-Credentials
	if allowCredentials {
		header.Set("Access-Control-Allow-Credentials", "true")
	} else {
		header.Del("Access-Control-Allow-Credentials")
		for k := range header {
			if strings.EqualFold(k, "Access-Control-Allow-Credentials") {
				delete(header, k)
			}
		}
	}

	// Access-Control-Expose-Headers
	if len(cors.ExposeHeaders) > 0 {
		if containsWildcardHeader(cors.ExposeHeaders) {
			if !allowCredentials {
				header.Set("Access-Control-Expose-Headers", "*")
			}
		} else {
			headers := make([]string, len(cors.ExposeHeaders))
			for i, h := range cors.ExposeHeaders {
				headers[i] = string(h)
			}
			header.Set("Access-Control-Expose-Headers", strings.Join(headers, ", "))
		}
	}

	if isPreflight {
		// Access-Control-Allow-Methods
		if len(cors.AllowMethods) > 0 {
			if containsWildcardMethod(cors.AllowMethods) {
				reqMethod := r.Header.Get("Access-Control-Request-Method")
				if reqMethod != "" {
					header.Set("Access-Control-Allow-Methods", reqMethod)
				} else if !allowCredentials {
					header.Set("Access-Control-Allow-Methods", "*")
				}
			} else {
				methods := make([]string, len(cors.AllowMethods))
				for i, m := range cors.AllowMethods {
					methods[i] = string(m)
				}
				header.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
			}
		}

		// Access-Control-Allow-Headers
		if len(cors.AllowHeaders) > 0 {
			if containsWildcardHeader(cors.AllowHeaders) {
				reqHeaders := r.Header.Get("Access-Control-Request-Headers")
				if reqHeaders != "" {
					header.Set("Access-Control-Allow-Headers", reqHeaders)
				} else if !allowCredentials {
					header.Set("Access-Control-Allow-Headers", "*")
				}
			} else {
				headers := make([]string, len(cors.AllowHeaders))
				for i, h := range cors.AllowHeaders {
					headers[i] = string(h)
				}
				header.Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
			}
		}

		// Access-Control-Max-Age
		maxAge := cors.MaxAge
		if maxAge <= 0 {
			maxAge = 5
		}
		header.Set("Access-Control-Max-Age", strconv.Itoa(int(maxAge)))
	}

	return true
}

// pickBackend selects a backend from the list based on their weights.
// If all backends have weight 0 or the list is empty, an error is returned.
func pickBackend(backends []state.InternalBackend) (state.InternalBackend, error) {
	return state.PickBackend(backends)
}

func (p *Proxy) mirror(r *http.Request, bodyBytes []byte, backend state.InternalBackend, timeouts *state.InternalTimeouts) {
	if backendMissingClientCert(backend) {
		klog.Errorf("mirror backend %s:%d specifies ClientCertID %q but has no resolved client certificate", backend.Host, backend.Port, backend.TLSConfig.ClientCertID)
		return
	}

	// Snapshot the request synchronously so backend-level filters on the primary
	// request cannot race with or leak into the background mirror goroutine.
	sourceRequest := r.Clone(r.Context())

	go func() {
		timeout := 30 * time.Second
		if timeouts != nil && timeouts.BackendRequest != nil && *timeouts.BackendRequest > 0 {
			timeout = *timeouts.BackendRequest
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		var body io.Reader
		if len(bodyBytes) > 0 {
			body = bytes.NewReader(bodyBytes)
		}

		mirrorReq, targetURL, err := p.buildBackendRequest(ctx, sourceRequest, backend, body)
		if err != nil {
			log.Log.Error(err, "Failed to create mirror request")
			return
		}

		transport := p.buildTransport(backend)
		log.Log.Info("Mirroring request", "host", mirrorReq.Host, "path", mirrorReq.URL.Path, "target", targetURL.String())

		resp, err := transport.RoundTrip(mirrorReq)
		if err != nil {
			log.Log.Error(err, "Failed to send mirrored request", "target", targetURL.String())
			return
		}
		defer closeConn(resp.Body)
		if _, err := io.Copy(io.Discard, resp.Body); err != nil && !isNormalClose(err) {
			klog.V(2).Infof("failed to discard mirrored response body: %v", err)
		}
	}()
}
