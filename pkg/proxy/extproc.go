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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/sni"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"golang.org/x/net/http/httpguts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
	"k8s.io/klog/v2"
)

const (
	// ExtProcAttributesKey is the ProcessingRequest.attributes key carrying
	// compiled extension and route identity from the data plane.
	ExtProcAttributesKey = "gateway.gke-labs.io/ext_proc"

	// DefaultExtProcTimeout is the default per-call deadline for an ext_proc RPC.
	DefaultExtProcTimeout = 200 * time.Millisecond

	// MaxExtProcImmediateBodySize caps ImmediateResponse.body to 1 MiB.
	MaxExtProcImmediateBodySize = 1 << 20

	// MaxExtProcHeaderMutations caps the combined set_headers and remove_headers count per response.
	MaxExtProcHeaderMutations = 100

	// maxExtProcReceiveMessageSize leaves headroom above MaxExtProcImmediateBodySize for protobuf framing and headers
	// while still bounding memory allocation on the gRPC receive path.
	maxExtProcReceiveMessageSize = MaxExtProcImmediateBodySize + 256*1024
)

var forbiddenExtProcHeaders = map[string]struct{}{
	"connection":        {},
	"transfer-encoding": {},
	"keep-alive":        {},
	"upgrade":           {},
	"proxy-connection":  {},
	"te":                {},
}

// ExtProcTarget identifies an ext_proc v3 gRPC service and its transport configuration.
// A nil TLSConfig selects plaintext HTTP/2 (h2c); a non-nil TLSConfig enables TLS or mTLS.
type ExtProcTarget struct {
	Host      string
	Port      int32
	TLSConfig *state.InternalTLSConfig
}

// ExtProcAttributes carries compiled extension and route identity for ProcessingRequest.attributes.
type ExtProcAttributes struct {
	ExtensionGroup     string
	ExtensionKind      string
	ExtensionNamespace string
	ExtensionName      string
	RouteNamespace     string
	RouteName          string
	RouteRuleName      string
}

// ExtProcImmediateResponse holds a validated immediate HTTP response returned by an ext_proc server.
type ExtProcImmediateResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Details    string
}

// ExtProcResult holds the outcome of a single request-headers ext_proc call.
// When Immediate is non-nil, the caller writes it and terminates filter execution.
// Otherwise, Request carries the request with validated mutations applied.
type ExtProcResult struct {
	Immediate *ExtProcImmediateResponse
	Request   *http.Request
}

// ExtProcError represents a fail-closed ext_proc failure mapped to an HTTP status code (504, 502, or 500).
type ExtProcError struct {
	StatusCode int
	Cause      error
}

func (e *ExtProcError) Error() string {
	return fmt.Sprintf("ext_proc failed (HTTP %d): %v", e.StatusCode, e.Cause)
}

func (e *ExtProcError) Unwrap() error {
	return e.Cause
}

type pooledExtProcConnection struct {
	connection *grpc.ClientConn
	inFlight   int
	evicted    bool
	closed     bool
}

// ExtProcPool manages pooled gRPC client connections to ext_proc v3 servers.
//
// Concurrency and lifecycle invariants:
//   - The pool holds mu only while inspecting or mutating connections, draining, closed, timeout, dialFunc, and sessionCache.
//   - The pool never holds mu while executing RPCs or closing client connections.
//   - Once Close marks closed true, acquireConnection refuses to allocate new client connections.
//   - Each distinct (host, port, TLS configuration) target maps to at most one active pooledExtProcConnection.
//   - Each pooledExtProcConnection tracks inFlight RPCs under mu; EvictUnused marks evicted entries and defers Close until inFlight reaches zero, while Close tears down active and draining connections at most once.
type ExtProcPool struct {
	mu           sync.Mutex
	connections  map[string]*pooledExtProcConnection
	draining     map[*pooledExtProcConnection]struct{}
	closed       bool
	timeout      time.Duration
	dialFunc     func(network, address string) (net.Conn, error)
	sessionCache *sni.LRUClientSessionCache
}

// NewExtProcPool creates an ExtProcPool with DefaultExtProcTimeout.
func NewExtProcPool() *ExtProcPool {
	return &ExtProcPool{
		connections:  make(map[string]*pooledExtProcConnection),
		draining:     make(map[*pooledExtProcConnection]struct{}),
		timeout:      DefaultExtProcTimeout,
		sessionCache: sni.NewLRUClientSessionCache(256),
	}
}

// SetTimeout sets the per-call ext_proc deadline. Non-positive values restore DefaultExtProcTimeout.
func (p *ExtProcPool) SetTimeout(timeout time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if timeout <= 0 {
		p.timeout = DefaultExtProcTimeout
		return
	}
	p.timeout = timeout
}

// SetDialFunc sets a custom dialer for new pooled gRPC connections.
func (p *ExtProcPool) SetDialFunc(dialFunc func(network, address string) (net.Conn, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialFunc = dialFunc
}

// SetClientSessionCache configures the shared TLS client session cache used for TLS ext_proc targets.
func (p *ExtProcPool) SetClientSessionCache(sessionCache *sni.LRUClientSessionCache) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessionCache = sessionCache
}

// ProcessRequestHeaders sends request headers to target over a pooled ext_proc v3 stream
// and validates the server's ImmediateResponse or RequestHeadersResponse.
// The call deadline is clamped to the shorter of the pool timeout and any deadline on ctx.
func (p *ExtProcPool) ProcessRequestHeaders(ctx context.Context, target ExtProcTarget, request *http.Request, attributes ExtProcAttributes) (*ExtProcResult, error) {
	if request == nil || request.URL == nil {
		return nil, &ExtProcError{StatusCode: http.StatusInternalServerError, Cause: errors.New("nil HTTP request")}
	}
	entry, callTimeout, err := p.acquireConnection(target)
	if err != nil {
		return nil, err
	}
	defer p.releaseConnection(entry)

	processingRequest, err := buildExtProcRequest(request, attributes)
	if err != nil {
		return nil, &ExtProcError{StatusCode: http.StatusInternalServerError, Cause: err}
	}

	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()

	client := extprocv3.NewExternalProcessorClient(entry.connection)
	stream, err := client.Process(callCtx)
	if err != nil {
		return nil, classifyExtProcRPCError(err, callCtx)
	}
	if sendErr := stream.Send(processingRequest); sendErr != nil {
		if !errors.Is(sendErr, io.EOF) {
			return nil, classifyExtProcRPCError(sendErr, callCtx)
		}
	} else if closeSendErr := stream.CloseSend(); closeSendErr != nil && !errors.Is(closeSendErr, io.EOF) {
		return nil, classifyExtProcRPCError(closeSendErr, callCtx)
	}

	response, err := stream.Recv()
	if err != nil {
		return nil, classifyExtProcRPCError(err, callCtx)
	}
	return handleExtProcResponse(request, response)
}

// EvictUnused removes pooled connections not present in activeTargets.
// Idle connections close immediately; connections with in-flight RPCs close once those RPCs finish.
func (p *ExtProcPool) EvictUnused(activeTargets []ExtProcTarget) {
	activeKeys := make(map[string]struct{}, len(activeTargets))
	for _, target := range activeTargets {
		activeKeys[extProcTargetKey(target)] = struct{}{}
	}

	var toClose []*grpc.ClientConn
	p.mu.Lock()
	for key, entry := range p.connections {
		if _, keep := activeKeys[key]; !keep {
			delete(p.connections, key)
			entry.evicted = true
			if entry.inFlight == 0 && !entry.closed {
				entry.closed = true
				toClose = append(toClose, entry.connection)
			} else if entry.inFlight > 0 {
				p.draining[entry] = struct{}{}
			}
		}
	}
	p.mu.Unlock()

	for _, connection := range toClose {
		if closeErr := connection.Close(); closeErr != nil {
			klog.Errorf("closing evicted ext_proc connection: %v", closeErr)
		}
	}
}

// Close closes all active and draining gRPC connections and prevents the pool from opening new ones.
func (p *ExtProcPool) Close() error {
	p.mu.Lock()
	p.closed = true
	var toClose []*grpc.ClientConn
	for key, entry := range p.connections {
		delete(p.connections, key)
		entry.evicted = true
		if !entry.closed {
			entry.closed = true
			toClose = append(toClose, entry.connection)
		}
	}
	for entry := range p.draining {
		delete(p.draining, entry)
		if !entry.closed {
			entry.closed = true
			toClose = append(toClose, entry.connection)
		}
	}
	p.mu.Unlock()

	var errs []error
	for _, connection := range toClose {
		if closeErr := connection.Close(); closeErr != nil {
			errs = append(errs, closeErr)
		}
	}
	return errors.Join(errs...)
}

func extProcTargetKey(target ExtProcTarget) string {
	appProtocol := "kubernetes.io/h2c"
	if target.TLSConfig != nil {
		appProtocol = "https"
	}
	return backendTransportKey(state.InternalBackend{
		Host:        target.Host,
		Port:        target.Port,
		AppProtocol: &appProtocol,
		HTTP2:       true,
		TLSConfig:   target.TLSConfig,
	})
}

func (p *ExtProcPool) acquireConnection(target ExtProcTarget) (*pooledExtProcConnection, time.Duration, error) {
	if target.Host == "" || target.Port < 1 || target.Port > 65535 {
		return nil, 0, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("invalid ext_proc target %q:%d", target.Host, target.Port)}
	}
	if target.TLSConfig != nil && target.TLSConfig.ClientCertID != "" && target.TLSConfig.ClientCert == nil {
		return nil, 0, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: errMissingClientCert}
	}

	key := extProcTargetKey(target)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, 0, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: errors.New("ext_proc pool is closed")}
	}
	timeout := p.timeout
	if timeout <= 0 {
		timeout = DefaultExtProcTimeout
	}
	if existing, ok := p.connections[key]; ok {
		existing.inFlight++
		return existing, timeout, nil
	}

	var transportCredentials credentials.TransportCredentials
	if target.TLSConfig == nil {
		transportCredentials = insecure.NewCredentials()
	} else {
		tlsConfig := buildBackendTLSConfigWithCache(state.InternalBackend{
			Host:      target.Host,
			Port:      target.Port,
			HTTP2:     true,
			TLSConfig: target.TLSConfig,
		}, p.sessionCache)
		transportCredentials = credentials.NewTLS(tlsConfig)
	}

	address := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
	dialTarget := address
	dialOptions := []grpc.DialOption{
		grpc.WithTransportCredentials(transportCredentials),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxExtProcReceiveMessageSize)),
	}
	if p.dialFunc != nil {
		dialFunc := p.dialFunc
		dialTarget = "passthrough:///" + address
		dialOptions = append(dialOptions, grpc.WithContextDialer(func(_ context.Context, dialAddress string) (net.Conn, error) {
			return dialFunc("tcp", dialAddress)
		}))
	}

	connection, err := grpc.NewClient(dialTarget, dialOptions...)
	if err != nil {
		return nil, 0, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("creating ext_proc client for %s: %w", address, err)}
	}
	entry := &pooledExtProcConnection{
		connection: connection,
		inFlight:   1,
	}
	p.connections[key] = entry
	return entry, timeout, nil
}

func (p *ExtProcPool) releaseConnection(entry *pooledExtProcConnection) {
	var toClose *grpc.ClientConn
	p.mu.Lock()
	entry.inFlight--
	if entry.evicted && entry.inFlight == 0 && !entry.closed {
		entry.closed = true
		delete(p.draining, entry)
		toClose = entry.connection
	}
	p.mu.Unlock()

	if toClose != nil {
		if closeErr := toClose.Close(); closeErr != nil {
			klog.Errorf("closing drained ext_proc connection: %v", closeErr)
		}
	}
}

func buildExtProcRequest(request *http.Request, attributes ExtProcAttributes) (*extprocv3.ProcessingRequest, error) {
	scheme := "http"
	if request.TLS != nil || request.ProtoMajor == 3 || strings.HasPrefix(strings.ToUpper(request.Proto), "HTTP/3") || strings.EqualFold(request.URL.Scheme, "https") {
		scheme = "https"
	}
	authority := request.Host
	if authority == "" {
		authority = request.URL.Host
	}

	headers := make([]*corev3.HeaderValue, 0, 4+len(request.Header))
	headers = append(headers,
		&corev3.HeaderValue{Key: ":method", RawValue: []byte(request.Method)},
		&corev3.HeaderValue{Key: ":scheme", RawValue: []byte(scheme)},
		&corev3.HeaderValue{Key: ":authority", RawValue: []byte(authority)},
		&corev3.HeaderValue{Key: ":path", RawValue: []byte(request.URL.RequestURI())},
	)

	headerNames := make([]string, 0, len(request.Header))
	for name := range request.Header {
		if strings.EqualFold(name, "host") {
			continue
		}
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	for _, name := range headerNames {
		lowerName := strings.ToLower(name)
		for _, value := range request.Header[name] {
			headers = append(headers, &corev3.HeaderValue{Key: lowerName, RawValue: []byte(value)})
		}
	}

	attributeStruct, err := structpb.NewStruct(map[string]any{
		"extension.group":     attributes.ExtensionGroup,
		"extension.kind":      attributes.ExtensionKind,
		"extension.namespace": attributes.ExtensionNamespace,
		"extension.name":      attributes.ExtensionName,
		"route.namespace":     attributes.RouteNamespace,
		"route.name":          attributes.RouteName,
		"route.rule_name":     attributes.RouteRuleName,
	})
	if err != nil {
		return nil, fmt.Errorf("building ext_proc attributes: %w", err)
	}

	endOfStream := request.Body == nil || request.Body == http.NoBody || request.ContentLength == 0
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers:     &corev3.HeaderMap{Headers: headers},
				EndOfStream: endOfStream,
			},
		},
		Attributes: map[string]*structpb.Struct{
			ExtProcAttributesKey: attributeStruct,
		},
	}, nil
}

func classifyExtProcRPCError(err error, callCtx context.Context) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded {
		return &ExtProcError{StatusCode: http.StatusGatewayTimeout, Cause: err}
	}
	return &ExtProcError{StatusCode: http.StatusBadGateway, Cause: err}
}

func handleExtProcResponse(request *http.Request, response *extprocv3.ProcessingResponse) (*ExtProcResult, error) {
	if response == nil || response.Response == nil {
		return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: errors.New("empty ext_proc response")}
	}

	switch typed := response.Response.(type) {
	case *extprocv3.ProcessingResponse_ImmediateResponse:
		immediate := typed.ImmediateResponse
		if immediate == nil || immediate.Status == nil {
			return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: errors.New("immediate response missing status")}
		}
		statusCode := int(immediate.Status.Code)
		if statusCode < 100 || statusCode > 599 {
			return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("immediate response status %d out of range", statusCode)}
		}
		if len(immediate.Body) > MaxExtProcImmediateBodySize {
			return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("immediate response body size %d exceeds limit %d", len(immediate.Body), MaxExtProcImmediateBodySize)}
		}
		headers := make(http.Header)
		if _, err := applyExtProcHeaderMutation(headers, nil, immediate.Headers, false); err != nil {
			return nil, &ExtProcError{StatusCode: http.StatusInternalServerError, Cause: err}
		}
		removeHopByHopHeaders(headers)
		if immediate.Details != "" {
			klog.V(2).Infof("ext_proc immediate response: status=%d details=%q", statusCode, immediate.Details)
		}
		return &ExtProcResult{
			Immediate: &ExtProcImmediateResponse{
				StatusCode: statusCode,
				Headers:    headers,
				Body:       immediate.Body,
				Details:    immediate.Details,
			},
		}, nil

	case *extprocv3.ProcessingResponse_RequestHeaders:
		common := typed.RequestHeaders.GetResponse()
		if common != nil && common.GetStatus() != extprocv3.CommonResponse_CONTINUE {
			return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("unsupported ext_proc response status %v", common.GetStatus())}
		}
		mutated := request.Clone(request.Context())
		if common != nil && common.GetHeaderMutation() != nil {
			var err error
			mutated, err = applyExtProcHeaderMutation(mutated.Header, mutated, common.GetHeaderMutation(), true)
			if err != nil {
				return nil, &ExtProcError{StatusCode: http.StatusInternalServerError, Cause: err}
			}
		}
		return &ExtProcResult{Request: mutated}, nil

	default:
		return nil, &ExtProcError{StatusCode: http.StatusBadGateway, Cause: fmt.Errorf("unexpected ext_proc response type %T", response.Response)}
	}
}

func applyExtProcHeaderMutation(headers http.Header, request *http.Request, mutation *extprocv3.HeaderMutation, allowRequestPseudoHeaders bool) (*http.Request, error) {
	if mutation == nil {
		return request, nil
	}
	if len(mutation.SetHeaders)+len(mutation.RemoveHeaders) > MaxExtProcHeaderMutations {
		return nil, fmt.Errorf("header mutation count %d exceeds limit %d", len(mutation.SetHeaders)+len(mutation.RemoveHeaders), MaxExtProcHeaderMutations)
	}

	for _, name := range mutation.RemoveHeaders {
		if err := validateExtProcRemoveHeader(name); err != nil {
			return nil, err
		}
		deleteHeaderFold(headers, name)
	}

	for _, option := range mutation.SetHeaders {
		if option == nil || option.Header == nil {
			return nil, errors.New("nil header value option in HeaderMutation")
		}
		value, err := extractExtProcHeaderValue(option.Header)
		if err != nil {
			return nil, err
		}
		action, err := resolveExtProcAppendAction(option)
		if err != nil {
			return nil, err
		}

		key := option.Header.Key
		if strings.HasPrefix(key, ":") {
			if !allowRequestPseudoHeaders || request == nil {
				return nil, fmt.Errorf("pseudo-header mutation %q is not allowed", key)
			}
			request, err = applyExtProcPseudoHeader(request, strings.ToLower(key), value, action)
			if err != nil {
				return nil, err
			}
			continue
		}

		if err := validateExtProcSetHeader(key, value); err != nil {
			return nil, err
		}
		applyHeaderValueAction(headers, key, value, action)
	}
	return request, nil
}

func validateExtProcRemoveHeader(name string) error {
	if name == "" || strings.HasPrefix(name, ":") || strings.EqualFold(name, "host") {
		return fmt.Errorf("removing header %q is forbidden", name)
	}
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("invalid header name %q", name)
	}
	if isForbiddenExtProcHeader(name) {
		return fmt.Errorf("removing hop-by-hop header %q is forbidden", name)
	}
	return nil
}

func validateExtProcSetHeader(name, value string) error {
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("invalid header name %q", name)
	}
	if strings.EqualFold(name, "host") {
		return fmt.Errorf("mutating header %q is forbidden; use :authority", name)
	}
	if isForbiddenExtProcHeader(name) {
		return fmt.Errorf("setting hop-by-hop header %q is forbidden", name)
	}
	if !httpguts.ValidHeaderFieldValue(value) {
		return fmt.Errorf("invalid value for header %q", name)
	}
	return nil
}

func isForbiddenExtProcHeader(name string) bool {
	_, forbidden := forbiddenExtProcHeaders[strings.ToLower(name)]
	return forbidden
}

func extractExtProcHeaderValue(header *corev3.HeaderValue) (string, error) {
	if len(header.RawValue) > 0 && header.Value != "" {
		return "", fmt.Errorf("header %q sets both value and raw_value", header.Key)
	}
	if len(header.RawValue) > 0 {
		return string(header.RawValue), nil
	}
	return header.Value, nil
}

func resolveExtProcAppendAction(option *corev3.HeaderValueOption) (corev3.HeaderValueOption_HeaderAppendAction, error) {
	action := option.AppendAction
	if option.Append != nil && action == corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
		if option.Append.Value {
			action = corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD
		} else {
			action = corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD
		}
	}
	switch action {
	case corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD,
		corev3.HeaderValueOption_ADD_IF_ABSENT,
		corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		corev3.HeaderValueOption_OVERWRITE_IF_EXISTS:
		return action, nil
	default:
		return action, fmt.Errorf("unsupported append_action %v", action)
	}
}

func applyExtProcPseudoHeader(request *http.Request, key, value string, action corev3.HeaderValueOption_HeaderAppendAction) (*http.Request, error) {
	switch key {
	case ":path":
		if !strings.HasPrefix(value, "/") {
			return nil, fmt.Errorf("invalid :path %q: must start with '/'", value)
		}
		for i := 0; i < len(value); i++ {
			currentByte := value[i]
			if currentByte <= 0x20 || currentByte >= 0x7f || currentByte == '#' {
				return nil, fmt.Errorf("invalid character in :path %q", value)
			}
		}
		if action == corev3.HeaderValueOption_ADD_IF_ABSENT {
			return request, nil
		}
		rawPath, rawQuery, hasQuery := strings.Cut(value, "?")
		request.URL.RawPath = rawPath
		request.URL.Path = ""
		request.URL.RawQuery = rawQuery
		request.URL.ForceQuery = hasQuery && rawQuery == ""
		if err := normalizeRequestPath(request); err != nil {
			return nil, fmt.Errorf("normalizing :path %q: %w", value, err)
		}
		return request, nil

	case ":authority":
		if value == "" || !httpguts.ValidHostHeader(value) {
			return nil, fmt.Errorf("invalid :authority %q", value)
		}
		if action == corev3.HeaderValueOption_ADD_IF_ABSENT && request.Host != "" {
			return request, nil
		}
		if action == corev3.HeaderValueOption_OVERWRITE_IF_EXISTS && request.Host == "" {
			return request, nil
		}
		ctx := request.Context()
		if ctx.Value(originalHostContextKey) == nil {
			ctx = context.WithValue(ctx, originalHostContextKey, request.Host)
		}
		ctx = context.WithValue(ctx, hostRewrittenContextKey, true)
		request = request.WithContext(ctx)
		request.Host = value
		return request, nil

	default:
		return nil, fmt.Errorf("pseudo-header mutation %q is not supported", key)
	}
}

func applyHeaderValueAction(headers http.Header, name, value string, action corev3.HeaderValueOption_HeaderAppendAction) {
	switch action {
	case corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD:
		var existing []string
		for key, values := range headers {
			if strings.EqualFold(key, name) {
				existing = append(existing, values...)
				delete(headers, key)
			}
		}
		for _, previous := range existing {
			headers.Add(name, previous)
		}
		headers.Add(name, value)
	case corev3.HeaderValueOption_ADD_IF_ABSENT:
		if !hasHeaderFold(headers, name) {
			headers.Set(name, value)
		}
	case corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD:
		deleteHeaderFold(headers, name)
		headers.Set(name, value)
	case corev3.HeaderValueOption_OVERWRITE_IF_EXISTS:
		if hasHeaderFold(headers, name) {
			deleteHeaderFold(headers, name)
			headers.Set(name, value)
		}
	}
}

func hasHeaderFold(headers http.Header, name string) bool {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return true
		}
	}
	return false
}

func deleteHeaderFold(headers http.Header, name string) {
	for key := range headers {
		if strings.EqualFold(key, name) {
			delete(headers, key)
		}
	}
}

func extProcTargetFromRef(extensionRef state.InternalExtensionRef) ExtProcTarget {
	return ExtProcTarget{
		Host:      extensionRef.Host,
		Port:      extensionRef.Port,
		TLSConfig: extensionRef.TLSConfig,
	}
}

func extProcAttributesFromRef(extensionRef state.InternalExtensionRef) ExtProcAttributes {
	return ExtProcAttributes{
		ExtensionGroup:     extensionRef.Group,
		ExtensionKind:      extensionRef.Kind,
		ExtensionNamespace: extensionRef.Namespace,
		ExtensionName:      extensionRef.Name,
		RouteNamespace:     extensionRef.RouteNamespace,
		RouteName:          extensionRef.RouteName,
		RouteRuleName:      extensionRef.RouteRuleName,
	}
}

func collectActiveExtProcTargets(listeners []state.InternalListener, routes []state.InternalRoute) []ExtProcTarget {
	var targets []ExtProcTarget
	appendFromRoutes := func(routeList []state.InternalRoute) {
		for _, route := range routeList {
			for _, rule := range route.Rules {
				for _, extensionRef := range rule.ExtensionRefs {
					targets = append(targets, extProcTargetFromRef(extensionRef))
				}
			}
		}
	}
	appendFromRoutes(routes)
	for _, listener := range listeners {
		appendFromRoutes(listener.Routes)
	}
	return targets
}

// runExtProcChain executes a rule's ExtensionRef filters in declaration order.
// It returns the mutated request and handled=false to continue processing, or
// handled=true after writing an ImmediateResponse or fail-closed error response.
func (p *Proxy) runExtProcChain(w http.ResponseWriter, r *http.Request, rule *state.InternalRule) (*http.Request, bool) {
	if len(rule.ExtensionRefs) == 0 {
		return r, false
	}
	pool := p.getExtProcPool()
	for _, extensionRef := range rule.ExtensionRefs {
		result, err := pool.ProcessRequestHeaders(
			r.Context(),
			extProcTargetFromRef(extensionRef),
			r,
			extProcAttributesFromRef(extensionRef),
		)
		if err != nil {
			p.writeExtProcError(w, r, rule, err)
			return r, true
		}
		if result.Immediate != nil {
			p.writeExtProcImmediateResponse(w, r, rule, result.Immediate)
			return r, true
		}
		if result.Request != nil {
			r = result.Request
		}
	}
	return r, false
}

func (p *Proxy) writeExtProcImmediateResponse(w http.ResponseWriter, r *http.Request, rule *state.InternalRule, immediate *ExtProcImmediateResponse) {
	headers := immediate.Headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	if rule.CORS != nil {
		applyCORSHeaders(headers, r, rule.CORS, false)
	}
	if rule.ResponseHeaderModifier != nil {
		modifyHeaders(headers, *rule.ResponseHeaderModifier)
	}
	removeHopByHopHeaders(headers)

	for key, values := range headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(immediate.StatusCode)
	if len(immediate.Body) > 0 && r.Method != http.MethodHead && bodyAllowedForStatus(immediate.StatusCode) {
		if _, err := w.Write(immediate.Body); err != nil && !isNormalClose(err) {
			klog.V(2).Infof("writing ext_proc immediate response body: %v", err)
		}
	}
}

func (p *Proxy) writeExtProcError(w http.ResponseWriter, r *http.Request, rule *state.InternalRule, err error) {
	statusCode := http.StatusBadGateway
	var extProcErr *ExtProcError
	if errors.As(err, &extProcErr) && extProcErr.StatusCode >= 400 && extProcErr.StatusCode <= 599 {
		statusCode = extProcErr.StatusCode
	}
	klog.Errorf("ext_proc request failed: host=%s path=%s status=%d err=%v", r.Host, r.URL.Path, statusCode, err)

	if rule.CORS != nil {
		applyCORSHeaders(w.Header(), r, rule.CORS, false)
	}
	if rule.ResponseHeaderModifier != nil {
		modifyHeaders(w.Header(), *rule.ResponseHeaderModifier)
	}

	message := http.StatusText(statusCode)
	if p.debugErrorResponses.Load() {
		message = err.Error()
	}
	http.Error(w, message, statusCode)
}

func bodyAllowedForStatus(statusCode int) bool {
	switch {
	case statusCode >= 100 && statusCode <= 199:
		return false
	case statusCode == http.StatusNoContent:
		return false
	case statusCode == http.StatusNotModified:
		return false
	}
	return true
}
