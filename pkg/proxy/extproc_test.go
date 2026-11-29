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
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type fakeExtProcServer struct {
	extprocv3.UnimplementedExternalProcessorServer
	process func(stream extprocv3.ExternalProcessor_ProcessServer) error
}

func (s *fakeExtProcServer) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	return s.process(stream)
}

func startFakeExtProcServer(t *testing.T, handler func(stream extprocv3.ExternalProcessor_ProcessServer) error, serverOptions ...grpc.ServerOption) (string, int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for fake ext_proc server: %v", err)
	}
	grpcServer := grpc.NewServer(serverOptions...)
	extprocv3.RegisterExternalProcessorServer(grpcServer, &fakeExtProcServer{process: handler})

	go func() {
		if serveErr := grpcServer.Serve(listener); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			t.Errorf("fake ext_proc server failed: %v", serveErr)
		}
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("closing fake ext_proc listener: %v", closeErr)
		}
	})

	host, portString, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("splitting listener address: %v", err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatalf("parsing listener port: %v", err)
	}
	return host, int32(port)
}

func mustExtProcStatusCode(t *testing.T, err error, wantStatus int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ExtProcError with HTTP %d, got nil", wantStatus)
	}
	var extProcErr *ExtProcError
	if !errors.As(err, &extProcErr) {
		t.Fatalf("expected *ExtProcError, got %T: %v", err, err)
	}
	if extProcErr.StatusCode != wantStatus {
		t.Errorf("expected HTTP %d, got HTTP %d (%v)", wantStatus, extProcErr.StatusCode, extProcErr)
	}
}

func headerMapFromProto(headerMap *corev3.HeaderMap) map[string][]string {
	result := make(map[string][]string)
	if headerMap == nil {
		return result
	}
	for _, entry := range headerMap.Headers {
		result[entry.Key] = append(result[entry.Key], string(entry.RawValue))
	}
	return result
}

func TestExtProc_RequestEncodingAndAttributes(t *testing.T) {
	var receivedRequest *extprocv3.ProcessingRequest
	var sawCloseSend atomic.Bool

	host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		receivedRequest = request
		if _, eofErr := stream.Recv(); errors.Is(eofErr, io.EOF) {
			sawCloseSend.Store(true)
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status: extprocv3.CommonResponse_CONTINUE,
					},
				},
			},
		})
	})

	pool := NewExtProcPool()
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Errorf("closing pool: %v", err)
		}
	})

	httpRequest := httptest.NewRequest(http.MethodPost, "https://git.k8s.io/kubernetes/README.md?go-get=1&foo=bar%2Fbaz", strings.NewReader("payload"))
	httpRequest.Header.Add("X-Custom-Header", "first")
	httpRequest.Header.Add("X-Custom-Header", "second")

	attributes := ExtProcAttributes{
		ExtensionGroup:     "redirect.k8s.io",
		ExtensionKind:      "VanityRedirect",
		ExtensionNamespace: "k8s-io",
		ExtensionName:      "git-k8s-io",
		RouteNamespace:     "k8s-io",
		RouteName:          "git-k8s-io",
		RouteRuleName:      "vanity-redirects",
	}

	result, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, httpRequest, attributes)
	if err != nil {
		t.Fatalf("ProcessRequestHeaders failed: %v", err)
	}
	if result.Immediate != nil || result.Request == nil {
		t.Fatalf("expected continued request, got immediate=%v request=%v", result.Immediate, result.Request)
	}
	if !sawCloseSend.Load() {
		t.Errorf("expected client to close send side immediately after sending request_headers")
	}

	requestHeaders := receivedRequest.GetRequestHeaders()
	if requestHeaders == nil {
		t.Fatalf("expected request_headers payload")
	}
	if requestHeaders.EndOfStream {
		t.Errorf("expected end_of_stream=false for POST request with body")
	}

	gotHeaders := headerMapFromProto(requestHeaders.Headers)
	wantSingle := map[string]string{
		":method":    "POST",
		":scheme":    "https",
		":authority": "git.k8s.io",
		":path":      "/kubernetes/README.md?go-get=1&foo=bar%2Fbaz",
	}
	for key, want := range wantSingle {
		if values := gotHeaders[key]; len(values) != 1 || values[0] != want {
			t.Errorf("header %q = %v, want [%q]", key, values, want)
		}
	}
	if values := gotHeaders["x-custom-header"]; len(values) != 2 || values[0] != "first" || values[1] != "second" {
		t.Errorf("header x-custom-header = %v, want [first second]", values)
	}

	attributeStruct := receivedRequest.GetAttributes()[ExtProcAttributesKey]
	if attributeStruct == nil {
		t.Fatalf("missing attributes[%q]", ExtProcAttributesKey)
	}
	fields := attributeStruct.AsMap()
	wantAttributes := map[string]string{
		"extension.group":     "redirect.k8s.io",
		"extension.kind":      "VanityRedirect",
		"extension.namespace": "k8s-io",
		"extension.name":      "git-k8s-io",
		"route.namespace":     "k8s-io",
		"route.name":          "git-k8s-io",
		"route.rule_name":     "vanity-redirects",
	}
	for key, want := range wantAttributes {
		if got, ok := fields[key].(string); !ok || got != want {
			t.Errorf("attribute %q = %v, want %q", key, fields[key], want)
		}
	}

	// Verify GET without body sets end_of_stream=true and scheme=http.
	getRequest := httptest.NewRequest(http.MethodGet, "http://git.k8s.io/", nil)
	if _, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, getRequest, attributes); err != nil {
		t.Fatalf("GET ProcessRequestHeaders failed: %v", err)
	}
	if !receivedRequest.GetRequestHeaders().GetEndOfStream() {
		t.Errorf("expected end_of_stream=true for GET without body")
	}
	if got := headerMapFromProto(receivedRequest.GetRequestHeaders().GetHeaders())[":scheme"]; len(got) != 1 || got[0] != "http" {
		t.Errorf("expected :scheme=http, got %v", got)
	}
}

func TestExtProc_ImmediateResponseAndCaps(t *testing.T) {
	tests := []struct {
		name       string
		response   *extprocv3.ProcessingResponse
		wantErr    int
		wantStatus int
		wantBody   []byte
		wantHeader map[string]string
	}{
		{
			name: "redirect response",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_MovedPermanently},
						Headers: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{
									Header:       &corev3.HeaderValue{Key: "Location", RawValue: []byte("https://github.com/kubernetes/kubernetes")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
							},
						},
						Details: "vanity redirect matched",
					},
				},
			},
			wantStatus: http.StatusMovedPermanently,
			wantHeader: map[string]string{"Location": "https://github.com/kubernetes/kubernetes"},
		},
		{
			name: "synthetic go-get HTML response",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Headers: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{Header: &corev3.HeaderValue{Key: "Content-Type", Value: "text/html; charset=utf-8"}},
							},
						},
						Body: []byte(`<meta name="go-import" content="k8s.io/kubernetes git https://github.com/kubernetes/kubernetes">`),
					},
				},
			},
			wantStatus: http.StatusOK,
			wantBody:   []byte(`<meta name="go-import" content="k8s.io/kubernetes git https://github.com/kubernetes/kubernetes">`),
			wantHeader: map[string]string{"Content-Type": "text/html; charset=utf-8"},
		},
		{
			name: "body at exact 1 MiB limit succeeds",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Body:   bytes.Repeat([]byte("a"), MaxExtProcImmediateBodySize),
					},
				},
			},
			wantStatus: http.StatusOK,
			wantBody:   bytes.Repeat([]byte("a"), MaxExtProcImmediateBodySize),
		},
		{
			name: "body 1 byte over 1 MiB limit rejected with 502",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Body:   bytes.Repeat([]byte("a"), MaxExtProcImmediateBodySize+1),
					},
				},
			},
			wantErr: http.StatusBadGateway,
		},
		{
			name: "body exceeding gRPC receive limit rejected with 502",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Body:   bytes.Repeat([]byte("a"), 2*MaxExtProcImmediateBodySize),
					},
				},
			},
			wantErr: http.StatusBadGateway,
		},
		{
			name: "missing status rejected with 502",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{},
				},
			},
			wantErr: http.StatusBadGateway,
		},
		{
			name: "status code below 100 rejected with 502",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode(99)},
					},
				},
			},
			wantErr: http.StatusBadGateway,
		},
		{
			name: "status code above 599 rejected with 502",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode(600)},
					},
				},
			},
			wantErr: http.StatusBadGateway,
		},
		{
			name: "hop-by-hop header in immediate response rejected with 500",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Headers: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{Header: &corev3.HeaderValue{Key: "Connection", RawValue: []byte("close")}},
							},
						},
					},
				},
			},
			wantErr: http.StatusInternalServerError,
		},
		{
			name: "pseudo-header in immediate response rejected with 500",
			response: &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Headers: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{Header: &corev3.HeaderValue{Key: ":path", RawValue: []byte("/ignored")}},
							},
						},
					},
				},
			},
			wantErr: http.StatusInternalServerError,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(testCase.response)
			})
			pool := NewExtProcPool()
			t.Cleanup(func() {
				if err := pool.Close(); err != nil {
					t.Errorf("closing pool: %v", err)
				}
			})

			request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			result, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
			if testCase.wantErr != 0 {
				mustExtProcStatusCode(t, err, testCase.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Immediate == nil {
				t.Fatalf("expected ImmediateResponse, got nil")
			}
			if result.Immediate.StatusCode != testCase.wantStatus {
				t.Errorf("status = %d, want %d", result.Immediate.StatusCode, testCase.wantStatus)
			}
			if !bytes.Equal(result.Immediate.Body, testCase.wantBody) {
				t.Errorf("body length = %d, want %d", len(result.Immediate.Body), len(testCase.wantBody))
			}
			for key, want := range testCase.wantHeader {
				if got := result.Immediate.Headers.Get(key); got != want {
					t.Errorf("header %q = %q, want %q", key, got, want)
				}
			}
		})
	}
}

func TestExtProc_RequestHeaderPathAndAuthorityMutations(t *testing.T) {
	host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status:          extprocv3.CommonResponse_CONTINUE,
						ClearRouteCache: true, // Ignored in v1.
						HeaderMutation: &extprocv3.HeaderMutation{
							RemoveHeaders: []string{"x-remove-me"},
							SetHeaders: []*corev3.HeaderValueOption{
								{
									Header:       &corev3.HeaderValue{Key: "x-append", RawValue: []byte("second")},
									AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-overwrite", RawValue: []byte("new")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-add-absent-existing", RawValue: []byte("ignored")},
									AppendAction: corev3.HeaderValueOption_ADD_IF_ABSENT,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-add-absent-new", RawValue: []byte("created")},
									AppendAction: corev3.HeaderValueOption_ADD_IF_ABSENT,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-overwrite-existing", RawValue: []byte("updated")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-overwrite-missing", RawValue: []byte("skipped")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS,
								},
								{
									Header: &corev3.HeaderValue{Key: "x-legacy-overwrite", Value: "replaced"},
									Append: wrapperspb.Bool(false),
								},
								{
									Header:       &corev3.HeaderValue{Key: ":path", RawValue: []byte("/v1/../v2//items%2F1?debug=1")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: ":authority", RawValue: []byte("rewritten.example.com:8443")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
							},
						},
					},
				},
			},
		})
	})

	pool := NewExtProcPool()
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Errorf("closing pool: %v", err)
		}
	})

	request := httptest.NewRequest(http.MethodGet, "http://original.example.com/old", nil)
	request.Header.Set("X-Remove-Me", "gone")
	request.Header.Set("X-Append", "first")
	request.Header.Set("X-Overwrite", "old")
	request.Header.Set("X-Add-Absent-Existing", "keep")
	request.Header.Set("X-Overwrite-Existing", "before")
	request.Header.Set("X-Legacy-Overwrite", "before")

	result, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
	if err != nil {
		t.Fatalf("ProcessRequestHeaders failed: %v", err)
	}
	mutated := result.Request
	if mutated == nil {
		t.Fatalf("expected mutated request")
	}

	if got := mutated.Header.Get("X-Remove-Me"); got != "" {
		t.Errorf("X-Remove-Me = %q, want empty", got)
	}
	if values := mutated.Header.Values("X-Append"); len(values) != 2 || values[0] != "first" || values[1] != "second" {
		t.Errorf("X-Append = %v, want [first second]", values)
	}
	if got := mutated.Header.Get("X-Overwrite"); got != "new" {
		t.Errorf("X-Overwrite = %q, want %q", got, "new")
	}
	if got := mutated.Header.Get("X-Add-Absent-Existing"); got != "keep" {
		t.Errorf("X-Add-Absent-Existing = %q, want %q", got, "keep")
	}
	if got := mutated.Header.Get("X-Add-Absent-New"); got != "created" {
		t.Errorf("X-Add-Absent-New = %q, want %q", got, "created")
	}
	if got := mutated.Header.Get("X-Overwrite-Existing"); got != "updated" {
		t.Errorf("X-Overwrite-Existing = %q, want %q", got, "updated")
	}
	if got := mutated.Header.Get("X-Overwrite-Missing"); got != "" {
		t.Errorf("X-Overwrite-Missing = %q, want empty", got)
	}
	if got := mutated.Header.Get("X-Legacy-Overwrite"); got != "replaced" {
		t.Errorf("X-Legacy-Overwrite = %q, want %q", got, "replaced")
	}

	if mutated.URL.Path != "/v2/items/1" || mutated.URL.RawPath != "/v2/items%2F1" || mutated.URL.RawQuery != "debug=1" {
		t.Errorf("mutated URL = path:%q rawPath:%q rawQuery:%q, want /v2/items/1, /v2/items%%2F1, debug=1", mutated.URL.Path, mutated.URL.RawPath, mutated.URL.RawQuery)
	}
	if mutated.Host != "rewritten.example.com:8443" {
		t.Errorf("mutated Host = %q, want %q", mutated.Host, "rewritten.example.com:8443")
	}
	if originalHost := getOriginalHost(mutated); originalHost != "original.example.com" {
		t.Errorf("original host context = %q, want %q", originalHost, "original.example.com")
	}
	if rewritten, _ := mutated.Context().Value(hostRewrittenContextKey).(bool); !rewritten {
		t.Errorf("expected hostRewrittenContextKey to be true")
	}
	// Original request must remain unmodified.
	if request.Host != "original.example.com" || request.URL.Path != "/old" || request.Header.Get("X-Remove-Me") != "gone" {
		t.Errorf("original request was unexpectedly modified")
	}
}

func TestExtProc_HeaderMutationValidationErrors(t *testing.T) {
	tooManyHeaders := make([]*corev3.HeaderValueOption, MaxExtProcHeaderMutations+1)
	for i := range tooManyHeaders {
		tooManyHeaders[i] = &corev3.HeaderValueOption{
			Header: &corev3.HeaderValue{Key: "x-h", RawValue: []byte("v")},
		}
	}

	tests := []struct {
		name     string
		mutation *extprocv3.HeaderMutation
	}{
		{
			name:     "mutation count exceeds limit",
			mutation: &extprocv3.HeaderMutation{SetHeaders: tooManyHeaders},
		},
		{
			name: "CRLF injection in header value",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "x-test", RawValue: []byte("ok\r\nX-Injected: 1")}},
				},
			},
		},
		{
			name: "invalid header name",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "Bad Name", RawValue: []byte("v")}},
				},
			},
		},
		{
			name: "both value and raw_value set",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "x-test", Value: "a", RawValue: []byte("b")}},
				},
			},
		},
		{
			name: "forbidden hop-by-hop set Transfer-Encoding",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "Transfer-Encoding", RawValue: []byte("chunked")}},
				},
			},
		},
		{
			name: "forbidden hop-by-hop set Proxy-Connection",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "Proxy-Connection", RawValue: []byte("keep-alive")}},
				},
			},
		},
		{
			name: "forbidden hop-by-hop set TE",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "TE", RawValue: []byte("trailers")}},
				},
			},
		},
		{
			name:     "forbidden hop-by-hop remove Keep-Alive",
			mutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{"Keep-Alive"}},
		},
		{
			name:     "removing pseudo-header forbidden",
			mutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{":path"}},
		},
		{
			name:     "removing host forbidden",
			mutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{"Host"}},
		},
		{
			name: "setting Host directly forbidden",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "Host", RawValue: []byte("evil.example.com")}},
				},
			},
		},
		{
			name: "mutating :method rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":method", RawValue: []byte("POST")}},
				},
			},
		},
		{
			name: "mutating :scheme rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":scheme", RawValue: []byte("https")}},
				},
			},
		},
		{
			name: ":path without leading slash rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":path", RawValue: []byte("http://evil.example/x")}},
				},
			},
		},
		{
			name: ":path with CRLF rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":path", RawValue: []byte("/ok\r\nX-Evil: 1")}},
				},
			},
		},
		{
			name: ":path with invalid percent encoding rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":path", RawValue: []byte("/bad%ZZ")}},
				},
			},
		},
		{
			name: ":path with fragment rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":path", RawValue: []byte("/ok#frag")}},
				},
			},
		},
		{
			name: "empty :authority rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":authority", RawValue: []byte("")}},
				},
			},
		},
		{
			name: ":authority with slash rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":authority", RawValue: []byte("evil.com/path")}},
				},
			},
		},
		{
			name: ":authority with CRLF rejected",
			mutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: ":authority", RawValue: []byte("evil.com\r\nX-Injected: 1")}},
				},
			},
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&extprocv3.ProcessingResponse{
					Response: &extprocv3.ProcessingResponse_RequestHeaders{
						RequestHeaders: &extprocv3.HeadersResponse{
							Response: &extprocv3.CommonResponse{
								Status:         extprocv3.CommonResponse_CONTINUE,
								HeaderMutation: testCase.mutation,
							},
						},
					},
				})
			})
			pool := NewExtProcPool()
			t.Cleanup(func() {
				if err := pool.Close(); err != nil {
					t.Errorf("closing pool: %v", err)
				}
			})

			request := httptest.NewRequest(http.MethodGet, "http://example.com/start", nil)
			_, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
			mustExtProcStatusCode(t, err, http.StatusInternalServerError)
		})
	}
}

func TestExtProc_TimeoutsAndMalformedResponses(t *testing.T) {
	t.Run("pool timeout returns 504", func(t *testing.T) {
		host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			<-stream.Context().Done()
			return stream.Context().Err()
		})
		pool := NewExtProcPool()
		pool.SetTimeout(40 * time.Millisecond)
		t.Cleanup(func() {
			if err := pool.Close(); err != nil {
				t.Errorf("closing pool: %v", err)
			}
		})

		request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		_, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, err, http.StatusGatewayTimeout)
	})

	t.Run("shorter request context deadline clamps pool timeout and returns 504", func(t *testing.T) {
		host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			<-stream.Context().Done()
			return stream.Context().Err()
		})
		pool := NewExtProcPool()
		pool.SetTimeout(5 * time.Second)
		t.Cleanup(func() {
			if err := pool.Close(); err != nil {
				t.Errorf("closing pool: %v", err)
			}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()

		start := time.Now()
		request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		_, err := pool.ProcessRequestHeaders(ctx, ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, err, http.StatusGatewayTimeout)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("expected call to be clamped by request context deadline, took %v", elapsed)
		}
	})

	malformedCases := []struct {
		name       string
		handler    func(stream extprocv3.ExternalProcessor_ProcessServer) error
		wantStatus int
	}{
		{
			name: "CONTINUE_AND_REPLACE rejected with 502",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&extprocv3.ProcessingResponse{
					Response: &extprocv3.ProcessingResponse_RequestHeaders{
						RequestHeaders: &extprocv3.HeadersResponse{
							Response: &extprocv3.CommonResponse{
								Status: extprocv3.CommonResponse_CONTINUE_AND_REPLACE,
							},
						},
					},
				})
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "empty ProcessingResponse rejected with 502",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&extprocv3.ProcessingResponse{})
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "unexpected ResponseHeaders rejected with 502",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				if _, err := stream.Recv(); err != nil {
					return err
				}
				return stream.Send(&extprocv3.ProcessingResponse{
					Response: &extprocv3.ProcessingResponse_ResponseHeaders{
						ResponseHeaders: &extprocv3.HeadersResponse{},
					},
				})
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "unexpected EOF returns 502",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				_, _ = stream.Recv()
				return nil
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "gRPC Internal error returns 502",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				_, _ = stream.Recv()
				return status.Error(codes.Internal, "processor failure")
			},
			wantStatus: http.StatusBadGateway,
		},
		{
			name: "gRPC DeadlineExceeded error returns 504",
			handler: func(stream extprocv3.ExternalProcessor_ProcessServer) error {
				_, _ = stream.Recv()
				return status.Error(codes.DeadlineExceeded, "upstream deadline")
			},
			wantStatus: http.StatusGatewayTimeout,
		},
	}

	for _, testCase := range malformedCases {
		t.Run(testCase.name, func(t *testing.T) {
			host, port := startFakeExtProcServer(t, testCase.handler)
			pool := NewExtProcPool()
			t.Cleanup(func() {
				if err := pool.Close(); err != nil {
					t.Errorf("closing pool: %v", err)
				}
			})

			request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			_, err := pool.ProcessRequestHeaders(t.Context(), ExtProcTarget{Host: host, Port: port}, request, ExtProcAttributes{})
			mustExtProcStatusCode(t, err, testCase.wantStatus)
		})
	}
}

func TestExtProc_TLSAndMTLSAndSANs(t *testing.T) {
	spiffeURI, err := url.Parse("spiffe://cluster.local/ns/redirect-system/sa/extproc")
	if err != nil {
		t.Fatalf("parsing SPIFFE URI: %v", err)
	}
	serverCAPEM, serverCert := generateTestCAAndCert(t, []string{"extproc.local"}, []*url.URL{spiffeURI})
	otherCAPEM, _ := generateTestCAAndCert(t, []string{"other.local"}, nil)
	clientCAPEM, clientCert := generateTestCAAndClientCert(t, "gateway-client")

	clientCAPool := x509.NewCertPool()
	clientCAPool.AppendCertsFromPEM(clientCAPEM)

	continueHandler := func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, receiveErr := stream.Recv(); receiveErr != nil {
			return receiveErr
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		})
	}

	serverTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPool,
		MinVersion:   tls.VersionTLS12,
	}
	host, port := startFakeExtProcServer(t, continueHandler, grpc.Creds(credentials.NewTLS(serverTLSConfig)))

	pool := NewExtProcPool()
	t.Cleanup(func() {
		if closeErr := pool.Close(); closeErr != nil {
			t.Errorf("closing pool: %v", closeErr)
		}
	})

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)

	t.Run("mTLS with matching CA and URI SAN succeeds", func(t *testing.T) {
		target := ExtProcTarget{
			Host: host,
			Port: port,
			TLSConfig: &state.InternalTLSConfig{
				Hostname:   "extproc.local",
				CACerts:    [][]byte{serverCAPEM},
				ClientCert: &clientCert,
				SubjectAltNames: []gatewayv1.SubjectAltName{
					{Type: gatewayv1.URISubjectAltNameType, URI: gatewayv1.AbsoluteURI(spiffeURI.String())},
				},
			},
		}
		if _, callErr := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{}); callErr != nil {
			t.Fatalf("expected mTLS call to succeed, got %v", callErr)
		}
	})

	t.Run("missing client certificate fails closed with 502", func(t *testing.T) {
		target := ExtProcTarget{
			Host: host,
			Port: port,
			TLSConfig: &state.InternalTLSConfig{
				Hostname:     "extproc.local",
				CACerts:      [][]byte{serverCAPEM},
				ClientCertID: "missing-cert-id",
			},
		}
		_, callErr := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, callErr, http.StatusBadGateway)
	})

	t.Run("untrusted CA fails closed with 502", func(t *testing.T) {
		target := ExtProcTarget{
			Host: host,
			Port: port,
			TLSConfig: &state.InternalTLSConfig{
				Hostname:   "extproc.local",
				CACerts:    [][]byte{otherCAPEM},
				ClientCert: &clientCert,
			},
		}
		_, callErr := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, callErr, http.StatusBadGateway)
	})

	t.Run("mismatched URI SAN fails closed with 502", func(t *testing.T) {
		target := ExtProcTarget{
			Host: host,
			Port: port,
			TLSConfig: &state.InternalTLSConfig{
				Hostname:   "extproc.local",
				CACerts:    [][]byte{serverCAPEM},
				ClientCert: &clientCert,
				SubjectAltNames: []gatewayv1.SubjectAltName{
					{Type: gatewayv1.URISubjectAltNameType, URI: "spiffe://cluster.local/ns/other/sa/wrong"},
				},
			},
		}
		_, callErr := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, callErr, http.StatusBadGateway)
	})

	t.Run("omitting client cert against mTLS server fails closed with 502", func(t *testing.T) {
		target := ExtProcTarget{
			Host: host,
			Port: port,
			TLSConfig: &state.InternalTLSConfig{
				Hostname: "extproc.local",
				CACerts:  [][]byte{serverCAPEM},
			},
		}
		_, callErr := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{})
		mustExtProcStatusCode(t, callErr, http.StatusBadGateway)
	})
}

func TestExtProc_PoolReuseEvictionAndClose(t *testing.T) {
	continueHandler := func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		})
	}

	host1, port1 := startFakeExtProcServer(t, continueHandler)
	host2, port2 := startFakeExtProcServer(t, continueHandler)
	target1 := ExtProcTarget{Host: host1, Port: port1}
	target2 := ExtProcTarget{Host: host2, Port: port2}

	var dials1 atomic.Int32
	var dials2 atomic.Int32
	address1 := net.JoinHostPort(host1, strconv.Itoa(int(port1)))
	address2 := net.JoinHostPort(host2, strconv.Itoa(int(port2)))

	pool := NewExtProcPool()
	pool.SetDialFunc(func(network, address string) (net.Conn, error) {
		switch address {
		case address1:
			dials1.Add(1)
		case address2:
			dials2.Add(1)
		}
		return net.DialTimeout(network, address, time.Second)
	})

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)

	// Two calls to target1 reuse one pooled connection.
	for i := 0; i < 2; i++ {
		if _, err := pool.ProcessRequestHeaders(t.Context(), target1, request, ExtProcAttributes{}); err != nil {
			t.Fatalf("call %d to target1 failed: %v", i, err)
		}
	}
	if _, err := pool.ProcessRequestHeaders(t.Context(), target2, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("call to target2 failed: %v", err)
	}
	if got := dials1.Load(); got != 1 {
		t.Errorf("expected 1 dial to target1 across 2 requests, got %d", got)
	}
	if got := dials2.Load(); got != 1 {
		t.Errorf("expected 1 dial to target2, got %d", got)
	}

	// Evict target2 while retaining target1.
	pool.EvictUnused([]ExtProcTarget{target1})

	if _, err := pool.ProcessRequestHeaders(t.Context(), target1, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("retained target1 call failed: %v", err)
	}
	if got := dials1.Load(); got != 1 {
		t.Errorf("expected retained target1 not to redial, got %d dials", got)
	}

	// Calling target2 again must establish a new connection because it was evicted.
	if _, err := pool.ProcessRequestHeaders(t.Context(), target2, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("post-eviction target2 call failed: %v", err)
	}
	if got := dials2.Load(); got != 2 {
		t.Errorf("expected evicted target2 to redial (2 total), got %d", got)
	}

	// Closing the pool prevents subsequent calls.
	if err := pool.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	_, err := pool.ProcessRequestHeaders(t.Context(), target1, request, ExtProcAttributes{})
	mustExtProcStatusCode(t, err, http.StatusBadGateway)
}

func TestExtProc_PoolKeysDistinctTLSConfigs(t *testing.T) {
	serverCAPEM, serverCert := generateTestCAAndCert(t, []string{"extproc.local"}, nil)
	_, clientCert1 := generateTestCAAndClientCert(t, "client-one")
	_, clientCert2 := generateTestCAAndClientCert(t, "client-two")

	host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		})
	}, grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
	})))

	var dials atomic.Int32
	pool := NewExtProcPool()
	pool.SetDialFunc(func(network, address string) (net.Conn, error) {
		dials.Add(1)
		return net.DialTimeout(network, address, time.Second)
	})
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Errorf("closing pool: %v", err)
		}
	})

	targetA := ExtProcTarget{
		Host: host,
		Port: port,
		TLSConfig: &state.InternalTLSConfig{
			Hostname:     "extproc.local",
			CACerts:      [][]byte{serverCAPEM},
			ClientCertID: "cert-a",
			ClientCert:   &clientCert1,
		},
	}
	targetB := ExtProcTarget{
		Host: host,
		Port: port,
		TLSConfig: &state.InternalTLSConfig{
			Hostname:     "extproc.local",
			CACerts:      [][]byte{serverCAPEM},
			ClientCertID: "cert-b",
			ClientCert:   &clientCert2,
		},
	}

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if _, err := pool.ProcessRequestHeaders(t.Context(), targetA, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("targetA call failed: %v", err)
	}
	if _, err := pool.ProcessRequestHeaders(t.Context(), targetB, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("targetB call failed: %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Errorf("expected 2 distinct pooled connections for different client certs on same host:port, got %d", got)
	}

	pool.EvictUnused([]ExtProcTarget{targetB})
	if _, err := pool.ProcessRequestHeaders(t.Context(), targetB, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("retained targetB call failed: %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Errorf("expected retained targetB not to redial, got %d dials", got)
	}
	if _, err := pool.ProcessRequestHeaders(t.Context(), targetA, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("post-eviction targetA call failed: %v", err)
	}
	if got := dials.Load(); got != 3 {
		t.Errorf("expected evicted targetA to redial (3 total), got %d", got)
	}
}

type closeTrackingConnection struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *closeTrackingConnection) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestExtProc_EvictUnusedWaitsForInFlightRPC(t *testing.T) {
	requestReceived := make(chan struct{})
	releaseResponse := make(chan struct{})
	var callCount atomic.Int32

	host, port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if callCount.Add(1) == 1 {
			close(requestReceived)
			<-releaseResponse
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		})
	})

	firstConnectionClosed := make(chan struct{})
	var dials atomic.Int32

	pool := NewExtProcPool()
	pool.SetTimeout(5 * time.Second)
	pool.SetDialFunc(func(network, address string) (net.Conn, error) {
		rawConnection, err := net.DialTimeout(network, address, time.Second)
		if err != nil {
			return nil, err
		}
		if dials.Add(1) == 1 {
			return &closeTrackingConnection{Conn: rawConnection, closed: firstConnectionClosed}, nil
		}
		return rawConnection, nil
	})
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Errorf("closing pool: %v", err)
		}
	})

	target := ExtProcTarget{Host: host, Port: port}
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)

	type rpcOutcome struct {
		result *ExtProcResult
		err    error
	}
	outcomeChannel := make(chan rpcOutcome, 1)
	go func() {
		result, err := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{})
		outcomeChannel <- rpcOutcome{result: result, err: err}
	}()

	select {
	case <-requestReceived:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight RPC to reach server")
	}

	// Evict target while the RPC is in flight.
	pool.EvictUnused(nil)

	select {
	case <-firstConnectionClosed:
		t.Fatal("evicted connection closed while RPC was still in flight")
	default:
	}

	// Allow the in-flight RPC to finish and verify it succeeds cleanly.
	close(releaseResponse)

	select {
	case outcome := <-outcomeChannel:
		if outcome.err != nil {
			t.Fatalf("expected in-flight RPC to succeed despite concurrent EvictUnused, got %v", outcome.err)
		}
		if outcome.result == nil || outcome.result.Request == nil {
			t.Fatalf("expected non-nil continued request result, got %+v", outcome.result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight RPC outcome")
	}

	// Once the in-flight RPC finishes, the evicted connection must close.
	select {
	case <-firstConnectionClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected evicted connection to close after in-flight RPC completed")
	}

	// Subsequent calls for the evicted target must dial a fresh connection.
	if _, err := pool.ProcessRequestHeaders(t.Context(), target, request, ExtProcAttributes{}); err != nil {
		t.Fatalf("post-eviction call failed: %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Errorf("expected 2 dials (initial + post-eviction), got %d", got)
	}
}
