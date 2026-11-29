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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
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

func startHTTPTestBackend(t *testing.T, handler http.HandlerFunc) (string, int32) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parsing backend URL %q: %v", server.URL, err)
	}
	host, portString, err := net.SplitHostPort(parsedURL.Host)
	if err != nil {
		t.Fatalf("splitting backend host/port %q: %v", parsedURL.Host, err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatalf("parsing backend port %q: %v", portString, err)
	}
	return host, int32(port)
}

func TestProxy_ExtProc_PipelineOrder(t *testing.T) {
	var orderMu sync.Mutex
	var executionOrder []string
	recordStage := func(stage string) {
		orderMu.Lock()
		executionOrder = append(executionOrder, stage)
		orderMu.Unlock()
	}

	var firstAttributes map[string]any
	var firstSawClientHop bool
	ext1Host, ext1Port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		recordStage("ext1")
		headers := headerMapFromProto(request.GetRequestHeaders().GetHeaders())
		_, firstSawClientHop = headers["x-client-hop"]
		if attributeStruct := request.GetAttributes()[ExtProcAttributesKey]; attributeStruct != nil {
			firstAttributes = attributeStruct.AsMap()
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status: extprocv3.CommonResponse_CONTINUE,
						HeaderMutation: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{
									Header:       &corev3.HeaderValue{Key: "x-from-ext1", RawValue: []byte("one")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: "x-override", RawValue: []byte("from-ext1")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: ":path", RawValue: []byte("/prefix/rewritten?from=ext1")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
								{
									Header:       &corev3.HeaderValue{Key: ":authority", RawValue: []byte("ext1.internal")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
							},
						},
					},
				},
			},
		})
	})

	var secondHeaders map[string][]string
	ext2Host, ext2Port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		recordStage("ext2")
		secondHeaders = headerMapFromProto(request.GetRequestHeaders().GetHeaders())
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status: extprocv3.CommonResponse_CONTINUE,
						HeaderMutation: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{
									Header:       &corev3.HeaderValue{Key: "x-from-ext2", RawValue: []byte("two")},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
							},
						},
					},
				},
			},
		})
	})

	type capturedRequest struct {
		host          string
		requestURI    string
		ext1Header    string
		ext2Header    string
		override      string
		ruleHeader    string
		backendHeader string
		forwardedHost string
	}
	mirrorReceived := make(chan capturedRequest, 1)
	mirrorHost, mirrorPort := startHTTPTestBackend(t, func(w http.ResponseWriter, r *http.Request) {
		mirrorReceived <- capturedRequest{
			host:          r.Host,
			requestURI:    r.URL.RequestURI(),
			ext1Header:    r.Header.Get("X-From-Ext1"),
			ext2Header:    r.Header.Get("X-From-Ext2"),
			override:      r.Header.Get("X-Override"),
			ruleHeader:    r.Header.Get("X-Rule-Header"),
			forwardedHost: r.Header.Get("X-Forwarded-Host"),
		}
		w.WriteHeader(http.StatusNoContent)
	})

	var backendCaptured capturedRequest
	backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, r *http.Request) {
		recordStage("backend")
		backendCaptured = capturedRequest{
			host:          r.Host,
			requestURI:    r.URL.RequestURI(),
			ext1Header:    r.Header.Get("X-From-Ext1"),
			ext2Header:    r.Header.Get("X-From-Ext2"),
			override:      r.Header.Get("X-Override"),
			ruleHeader:    r.Header.Get("X-Rule-Header"),
			backendHeader: r.Header.Get("X-Backend-Header"),
			forwardedHost: r.Header.Get("X-Forwarded-Host"),
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	proxyInstance := NewProxy()
	t.Cleanup(func() {
		if err := proxyInstance.Close(); err != nil {
			t.Errorf("closing proxy: %v", err)
		}
	})

	proxyInstance.UpdateRoutes([]state.InternalRoute{
		{
			Hostnames: []state.RouteHostname{state.NewRouteHostname("original.example.com", "original.example.com")},
			Rules: []state.InternalRule{
				{
					Matches: []state.InternalMatch{
						{
							Path: &state.InternalPathMatch{
								Type:  gatewayv1.PathMatchPathPrefix,
								Value: "/prefix",
							},
						},
					},
					CORS: &gatewayv1.HTTPCORSFilter{
						AllowOrigins: []gatewayv1.CORSOrigin{"https://app.example.com"},
						AllowMethods: []gatewayv1.HTTPMethodWithWildcard{"GET"},
					},
					ExtensionRefs: []state.InternalExtensionRef{
						{
							Group:          "ext.example.io",
							Kind:           "FirstFilter",
							Namespace:      "default",
							Name:           "first",
							RouteNamespace: "default",
							RouteName:      "pipeline-route",
							RouteRuleName:  "main-rule",
							Host:           ext1Host,
							Port:           ext1Port,
						},
						{
							Group:          "ext.example.io",
							Kind:           "SecondFilter",
							Namespace:      "default",
							Name:           "second",
							RouteNamespace: "default",
							RouteName:      "pipeline-route",
							RouteRuleName:  "main-rule",
							Host:           ext2Host,
							Port:           ext2Port,
						},
					},
					Rewrite: &state.InternalRewrite{
						Path: &state.InternalPathRewrite{
							Type:  gatewayv1.PrefixMatchHTTPPathModifier,
							Value: "/api",
						},
					},
					RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
						Set: []gatewayv1.HTTPHeader{
							{Name: "X-Override", Value: "from-rule"},
							{Name: "X-Rule-Header", Value: "yes"},
						},
					},
					Mirrors: []state.InternalMirror{
						{
							Backend:     state.InternalBackend{Host: mirrorHost, Port: mirrorPort, Weight: 1},
							Numerator:   1,
							Denominator: 1,
						},
					},
					Backends: []state.InternalBackend{
						{
							Host:   backendHost,
							Port:   backendPort,
							Weight: 1,
							RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
								Set: []gatewayv1.HTTPHeader{{Name: "X-Backend-Header", Value: "backend-only"}},
							},
						},
					},
				},
			},
		},
	})

	// Stage 1: CORS preflight must answer before ext_proc runs.
	preflightRequest := httptest.NewRequest(http.MethodOptions, "http://original.example.com/prefix/item", nil)
	preflightRequest.Header.Set("Origin", "https://app.example.com")
	preflightRequest.Header.Set("Access-Control-Request-Method", "GET")
	preflightRecorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(preflightRecorder, preflightRequest)
	if preflightRecorder.Code != http.StatusOK {
		t.Fatalf("expected 200 for CORS preflight, got %d", preflightRecorder.Code)
	}
	if len(executionOrder) != 0 {
		t.Fatalf("expected CORS preflight to skip ext_proc and backend, got stages %v", executionOrder)
	}

	// Full request exercising Stages 3 -> 4 -> 5 -> 6 -> 7.
	request := httptest.NewRequest(http.MethodGet, "http://original.example.com/prefix/initial", nil)
	request.Header.Set("Connection", "X-Client-Hop")
	request.Header.Set("X-Client-Hop", "should-be-stripped")
	recorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%q)", recorder.Code, recorder.Body.String())
	}

	wantOrder := []string{"ext1", "ext2", "backend"}
	if strings.Join(executionOrder, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("execution order = %v, want %v", executionOrder, wantOrder)
	}
	if firstSawClientHop {
		t.Errorf("expected client Connection header X-Client-Hop to be stripped before ext_proc ran")
	}
	if firstAttributes["extension.kind"] != "FirstFilter" || firstAttributes["route.rule_name"] != "main-rule" {
		t.Errorf("unexpected ext1 attributes: %+v", firstAttributes)
	}
	if values := secondHeaders["x-from-ext1"]; len(values) != 1 || values[0] != "one" {
		t.Errorf("expected ext2 to see X-From-Ext1=one, got %v", values)
	}
	if values := secondHeaders[":path"]; len(values) != 1 || values[0] != "/prefix/rewritten?from=ext1" {
		t.Errorf("expected ext2 to see mutated :path, got %v", values)
	}
	if values := secondHeaders[":authority"]; len(values) != 1 || values[0] != "ext1.internal" {
		t.Errorf("expected ext2 to see mutated :authority, got %v", values)
	}

	// Verify Stage 5 ran after ext_proc and Stage 7 received all mutations.
	if backendCaptured.requestURI != "/api/rewritten?from=ext1" {
		t.Errorf("backend requestURI = %q, want %q", backendCaptured.requestURI, "/api/rewritten?from=ext1")
	}
	if backendCaptured.host != "ext1.internal" {
		t.Errorf("backend host = %q, want %q", backendCaptured.host, "ext1.internal")
	}
	if backendCaptured.forwardedHost != "original.example.com" {
		t.Errorf("backend X-Forwarded-Host = %q, want %q", backendCaptured.forwardedHost, "original.example.com")
	}
	if backendCaptured.ext1Header != "one" || backendCaptured.ext2Header != "two" ||
		backendCaptured.override != "from-rule" || backendCaptured.ruleHeader != "yes" ||
		backendCaptured.backendHeader != "backend-only" {
		t.Errorf("unexpected backend headers: %+v", backendCaptured)
	}

	// Verify Stage 6 mirror received post-ext_proc and post-Stage-5 request.
	select {
	case mirrored := <-mirrorReceived:
		if mirrored.requestURI != "/api/rewritten?from=ext1" || mirrored.host != "ext1.internal" ||
			mirrored.ext1Header != "one" || mirrored.ext2Header != "two" ||
			mirrored.override != "from-rule" || mirrored.ruleHeader != "yes" {
			t.Errorf("unexpected mirrored request: %+v", mirrored)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mirrored request")
	}
}

func TestProxy_ExtProc_ImmediateResponseAndMirrorSuppression(t *testing.T) {
	var secondExtCalled atomic.Int32
	var mirrorCalled atomic.Int32
	var backendCalled atomic.Int32

	ext1Host, ext1Port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		headers := headerMapFromProto(request.GetRequestHeaders().GetHeaders())
		if values := headers[":path"]; len(values) > 0 && values[0] == "/no-content" {
			return stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_NoContent},
						Body:   []byte("must-not-be-sent"),
					},
				},
			})
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ImmediateResponse{
				ImmediateResponse: &extprocv3.ImmediateResponse{
					Status: &typev3.HttpStatus{Code: typev3.StatusCode_Found},
					Headers: &extprocv3.HeaderMutation{
						SetHeaders: []*corev3.HeaderValueOption{
							{Header: &corev3.HeaderValue{Key: "Location", RawValue: []byte("https://github.com/kubernetes/kubernetes")}},
							{Header: &corev3.HeaderValue{Key: "X-Ext-Header", RawValue: []byte("kept")}},
							{Header: &corev3.HeaderValue{Key: "X-Remove-Me", RawValue: []byte("bye")}},
						},
					},
					Body:    []byte("redirecting"),
					Details: "vanity-redirect",
				},
			},
		})
	})

	ext2Host, ext2Port := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		secondExtCalled.Add(1)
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
	})

	mirrorHost, mirrorPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		mirrorCalled.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
		backendCalled.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	proxyInstance := NewProxy()
	t.Cleanup(func() {
		if err := proxyInstance.Close(); err != nil {
			t.Errorf("closing proxy: %v", err)
		}
	})

	proxyInstance.UpdateRoutes([]state.InternalRoute{
		{
			Hostnames: []state.RouteHostname{state.NewRouteHostname("git.k8s.io", "git.k8s.io")},
			Rules: []state.InternalRule{
				{
					CORS: &gatewayv1.HTTPCORSFilter{
						AllowOrigins: []gatewayv1.CORSOrigin{"https://app.example.com"},
					},
					ResponseHeaderModifier: &gatewayv1.HTTPHeaderFilter{
						Set:    []gatewayv1.HTTPHeader{{Name: "X-Rule-Resp", Value: "added"}},
						Remove: []string{"X-Remove-Me"},
					},
					ExtensionRefs: []state.InternalExtensionRef{
						{Host: ext1Host, Port: ext1Port},
						{Host: ext2Host, Port: ext2Port},
					},
					Mirrors: []state.InternalMirror{
						{
							Backend:     state.InternalBackend{Host: mirrorHost, Port: mirrorPort, Weight: 1},
							Numerator:   1,
							Denominator: 1,
						},
					},
					Backends: []state.InternalBackend{
						{Host: backendHost, Port: backendPort, Weight: 1},
					},
				},
			},
		},
	})

	request := httptest.NewRequest(http.MethodPost, "http://git.k8s.io/kubernetes", strings.NewReader("payload"))
	request.Header.Set("Origin", "https://app.example.com")
	recorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", recorder.Code)
	}
	if got := recorder.Header().Get("Location"); got != "https://github.com/kubernetes/kubernetes" {
		t.Errorf("Location = %q, want %q", got, "https://github.com/kubernetes/kubernetes")
	}
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, "https://app.example.com")
	}
	if got := recorder.Header().Get("X-Rule-Resp"); got != "added" {
		t.Errorf("X-Rule-Resp = %q, want %q", got, "added")
	}
	if got := recorder.Header().Get("X-Ext-Header"); got != "kept" {
		t.Errorf("X-Ext-Header = %q, want %q", got, "kept")
	}
	if got := recorder.Header().Get("X-Remove-Me"); got != "" {
		t.Errorf("expected X-Remove-Me to be removed by ResponseHeaderModifier, got %q", got)
	}
	if recorder.Body.String() != "redirecting" {
		t.Errorf("body = %q, want %q", recorder.Body.String(), "redirecting")
	}

	// HEAD requests and 204 responses must not write a body.
	headRequest := httptest.NewRequest(http.MethodHead, "http://git.k8s.io/kubernetes", nil)
	headRecorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(headRecorder, headRequest)
	if headRecorder.Code != http.StatusFound || headRecorder.Body.Len() != 0 {
		t.Errorf("HEAD ImmediateResponse: status=%d bodyLen=%d, want 302 and 0", headRecorder.Code, headRecorder.Body.Len())
	}

	noContentRequest := httptest.NewRequest(http.MethodGet, "http://git.k8s.io/no-content", nil)
	noContentRecorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(noContentRecorder, noContentRequest)
	if noContentRecorder.Code != http.StatusNoContent || noContentRecorder.Body.Len() != 0 {
		t.Errorf("204 ImmediateResponse: status=%d bodyLen=%d, want 204 and 0", noContentRecorder.Code, noContentRecorder.Body.Len())
	}

	if secondExtCalled.Load() != 0 {
		t.Errorf("expected second ExtensionRef to be skipped on ImmediateResponse, got %d calls", secondExtCalled.Load())
	}
	if backendCalled.Load() != 0 {
		t.Errorf("expected primary backend to be skipped on ImmediateResponse, got %d calls", backendCalled.Load())
	}
	// Give any erroneously spawned mirror goroutine a brief moment to settle, then verify zero calls.
	time.Sleep(50 * time.Millisecond)
	if mirrorCalled.Load() != 0 {
		t.Errorf("expected mirroring to be suppressed on ImmediateResponse, got %d calls", mirrorCalled.Load())
	}
}

func TestProxy_ExtProc_WithoutBackendRefs(t *testing.T) {
	extHost, extPort := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		headers := headerMapFromProto(request.GetRequestHeaders().GetHeaders())
		if values := headers[":path"]; len(values) > 0 && strings.Contains(values[0], "go-get=1") {
			return stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extprocv3.ImmediateResponse{
						Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
						Headers: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{Header: &corev3.HeaderValue{Key: "Content-Type", RawValue: []byte("text/html; charset=utf-8")}},
							},
						},
						Body: []byte(`<meta name="go-import" content="k8s.io/client-go git https://github.com/kubernetes/client-go">`),
					},
				},
			})
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		})
	})

	proxyInstance := NewProxy()
	t.Cleanup(func() {
		if err := proxyInstance.Close(); err != nil {
			t.Errorf("closing proxy: %v", err)
		}
	})

	proxyInstance.UpdateRoutes([]state.InternalRoute{
		{
			Hostnames: []state.RouteHostname{state.NewRouteHostname("k8s.io", "k8s.io")},
			Rules: []state.InternalRule{
				{
					CORS: &gatewayv1.HTTPCORSFilter{
						AllowOrigins: []gatewayv1.CORSOrigin{"https://app.example.com"},
					},
					ResponseHeaderModifier: &gatewayv1.HTTPHeaderFilter{
						Set: []gatewayv1.HTTPHeader{{Name: "X-Rule-Header", Value: "present"}},
					},
					ExtensionRefs: []state.InternalExtensionRef{
						{Host: extHost, Port: extPort},
					},
				},
			},
		},
	})

	t.Run("ImmediateResponse succeeds without backendRefs", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "http://k8s.io/client-go?go-get=1", nil)
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q, want %q", got, "text/html; charset=utf-8")
		}
		if !strings.Contains(recorder.Body.String(), "go-import") {
			t.Errorf("expected go-import HTML body, got %q", recorder.Body.String())
		}
	})

	t.Run("CONTINUE without backendRefs returns HTTP 500", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "http://k8s.io/client-go", nil)
		request.Header.Set("Origin", "https://app.example.com")
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 Internal Server Error, got %d", recorder.Code)
		}
		if got := recorder.Header().Get("X-Rule-Header"); got != "present" {
			t.Errorf("expected ResponseHeaderModifier on 500 response, got %q", got)
		}
		if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
			t.Errorf("expected CORS header on 500 response, got %q", got)
		}
	})
}

func TestProxy_ExtProc_FailClosed(t *testing.T) {
	t.Run("compiled unresolved ExtensionRef returns HTTP 500 without calling backend", func(t *testing.T) {
		var backendCalled atomic.Int32
		backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			backendCalled.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		const controllerName = "example.io/controller"
		portNumber := gatewayv1.PortNumber(backendPort)
		gateway := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "example-class",
				Listeners: []gatewayv1.Listener{
					{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80},
				},
			},
		}
		gatewayClass := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "example-class"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: controllerName},
		}
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "unresolved-ext"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}},
				},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Filters: []gatewayv1.HTTPRouteFilter{
							{
								Type: gatewayv1.HTTPRouteFilterExtensionRef,
								ExtensionRef: &gatewayv1.LocalObjectReference{
									Group: "missing.example.io",
									Kind:  "MissingFilter",
									Name:  "demo",
								},
							},
						},
						BackendRefs: []gatewayv1.HTTPBackendRef{
							{
								BackendRef: gatewayv1.BackendRef{
									BackendObjectReference: gatewayv1.BackendObjectReference{
										Name: "app",
										Port: &portNumber,
									},
								},
							},
						},
					},
				},
			},
		}

		outputs := state.ComputeOutputs(state.ModelInputs{
			Gateways:       []*gatewayv1.Gateway{gateway},
			GatewayClasses: []*gatewayv1.GatewayClass{gatewayClass},
			HTTPRoutes:     []*gatewayv1.HTTPRoute{route},
			Services: map[types.NamespacedName]*corev1.Service{
				{Namespace: "default", Name: "app"}: {
					ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app"},
					Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: backendPort}}},
				},
			},
			ControllerName: controllerName,
		})
		dataplaneConfig := outputs.DataplaneConfigs[types.NamespacedName{Namespace: "default", Name: "gw"}]
		if dataplaneConfig == nil {
			t.Fatal("expected DataplaneConfig for gw")
		}
		data, err := dataplaneConfig.Marshal()
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		proxyInstance := NewProxy()
		t.Cleanup(func() {
			if closeErr := proxyInstance.Close(); closeErr != nil {
				t.Errorf("closing proxy: %v", closeErr)
			}
		})
		if err := state.ApplyDataplaneConfig(proxyInstance, data); err != nil {
			t.Fatalf("ApplyDataplaneConfig failed: %v", err)
		}
		// Redirect backend address if it were ever dialed; it must not be called.
		_ = backendHost

		request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 for unresolved ExtensionRef, got %d", recorder.Code)
		}
		if backendCalled.Load() != 0 {
			t.Errorf("expected backend not to be called for unresolved ExtensionRef")
		}
	})

	t.Run("gRPC error returns 502, suppresses mirroring, and hides internal details by default", func(t *testing.T) {
		var mirrorCalled atomic.Int32
		var backendCalled atomic.Int32

		extHost, extPort := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return status.Error(codes.Unavailable, "secret-internal-backend-down")
		})
		mirrorHost, mirrorPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			mirrorCalled.Add(1)
			w.WriteHeader(http.StatusOK)
		})
		backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			backendCalled.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		proxyInstance := NewProxy()
		t.Cleanup(func() {
			if err := proxyInstance.Close(); err != nil {
				t.Errorf("closing proxy: %v", err)
			}
		})
		proxyInstance.UpdateRoutes([]state.InternalRoute{
			{
				Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
				Rules: []state.InternalRule{
					{
						ExtensionRefs: []state.InternalExtensionRef{{Host: extHost, Port: extPort}},
						Mirrors: []state.InternalMirror{
							{Backend: state.InternalBackend{Host: mirrorHost, Port: mirrorPort, Weight: 1}, Numerator: 1, Denominator: 1},
						},
						Backends: []state.InternalBackend{{Host: backendHost, Port: backendPort, Weight: 1}},
					},
				},
			},
		})

		request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway, got %d", recorder.Code)
		}
		if strings.Contains(recorder.Body.String(), "secret-internal-backend-down") {
			t.Errorf("internal gRPC error leaked to client when debugErrorResponses is false: %q", recorder.Body.String())
		}

		// With debug error responses enabled, diagnostic detail is included.
		proxyInstance.SetDebugErrorResponses(true)
		debugRecorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(debugRecorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		if debugRecorder.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway with debug errors enabled, got %d", debugRecorder.Code)
		}
		if !strings.Contains(debugRecorder.Body.String(), "secret-internal-backend-down") {
			t.Errorf("expected diagnostic error detail when debugErrorResponses is true, got %q", debugRecorder.Body.String())
		}

		if backendCalled.Load() != 0 {
			t.Errorf("expected backend not to be called after ext_proc error")
		}
		time.Sleep(50 * time.Millisecond)
		if mirrorCalled.Load() != 0 {
			t.Errorf("expected mirroring to be suppressed after ext_proc error")
		}
	})

	t.Run("rule timeouts.request clamps ext_proc deadline and returns 504", func(t *testing.T) {
		var backendCalled atomic.Int32
		extHost, extPort := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			select {
			case <-stream.Context().Done():
				return stream.Context().Err()
			case <-time.After(2 * time.Second):
				return nil
			}
		})
		backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			backendCalled.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		proxyInstance := NewProxy()
		proxyInstance.SetExtProcTimeout(2 * time.Second)
		t.Cleanup(func() {
			if err := proxyInstance.Close(); err != nil {
				t.Errorf("closing proxy: %v", err)
			}
		})
		shortTimeout := 60 * time.Millisecond
		proxyInstance.UpdateRoutes([]state.InternalRoute{
			{
				Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
				Rules: []state.InternalRule{
					{
						Timeouts:      &state.InternalTimeouts{Request: &shortTimeout},
						ExtensionRefs: []state.InternalExtensionRef{{Host: extHost, Port: extPort}},
						Backends:      []state.InternalBackend{{Host: backendHost, Port: backendPort, Weight: 1}},
					},
				},
			},
		})

		start := time.Now()
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		elapsed := time.Since(start)

		if recorder.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504 Gateway Timeout, got %d", recorder.Code)
		}
		if elapsed >= time.Second {
			t.Errorf("expected rule timeouts.request (60ms) to clamp 2s pool timeout, took %v", elapsed)
		}
		if backendCalled.Load() != 0 {
			t.Errorf("expected backend not to be called after ext_proc timeout")
		}
	})

	t.Run("invalid ext_proc header mutation fails closed with 500", func(t *testing.T) {
		var backendCalled atomic.Int32
		extHost, extPort := startFakeExtProcServer(t, func(stream extprocv3.ExternalProcessor_ProcessServer) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestHeaders{
					RequestHeaders: &extprocv3.HeadersResponse{
						Response: &extprocv3.CommonResponse{
							Status: extprocv3.CommonResponse_CONTINUE,
							HeaderMutation: &extprocv3.HeaderMutation{
								SetHeaders: []*corev3.HeaderValueOption{
									{Header: &corev3.HeaderValue{Key: "Connection", RawValue: []byte("close")}},
								},
							},
						},
					},
				},
			})
		})
		backendHost, backendPort := startHTTPTestBackend(t, func(w http.ResponseWriter, _ *http.Request) {
			backendCalled.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		proxyInstance := NewProxy()
		t.Cleanup(func() {
			if err := proxyInstance.Close(); err != nil {
				t.Errorf("closing proxy: %v", err)
			}
		})
		proxyInstance.UpdateRoutes([]state.InternalRoute{
			{
				Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
				Rules: []state.InternalRule{
					{
						ExtensionRefs: []state.InternalExtensionRef{{Host: extHost, Port: extPort}},
						Backends:      []state.InternalBackend{{Host: backendHost, Port: backendPort, Weight: 1}},
					},
				},
			},
		})

		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 Internal Server Error for forbidden header mutation, got %d", recorder.Code)
		}
		if backendCalled.Load() != 0 {
			t.Errorf("expected backend not to be called after invalid header mutation")
		}
	})
}

func TestProxy_ExtProc_ReloadEviction(t *testing.T) {
	continueHandler := func(stream extprocv3.ExternalProcessor_ProcessServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ImmediateResponse{
				ImmediateResponse: &extprocv3.ImmediateResponse{
					Status: &typev3.HttpStatus{Code: typev3.StatusCode_OK},
					Body:   []byte("ok"),
				},
			},
		})
	}

	hostA, portA := startFakeExtProcServer(t, continueHandler)
	hostB, portB := startFakeExtProcServer(t, continueHandler)
	addressA := net.JoinHostPort(hostA, strconv.Itoa(int(portA)))
	addressB := net.JoinHostPort(hostB, strconv.Itoa(int(portB)))

	var dialsA atomic.Int32
	var dialsB atomic.Int32
	connAClosed := make(chan struct{})
	connBClosed := make(chan struct{})

	proxyInstance := NewProxy()
	proxyInstance.SetDialFunc(func(network, address string) (net.Conn, error) {
		rawConnection, err := net.DialTimeout(network, address, time.Second)
		if err != nil {
			return nil, err
		}
		switch address {
		case addressA:
			if dialsA.Add(1) == 1 {
				return &closeTrackingConnection{Conn: rawConnection, closed: connAClosed}, nil
			}
		case addressB:
			if dialsB.Add(1) == 1 {
				return &closeTrackingConnection{Conn: rawConnection, closed: connBClosed}, nil
			}
		}
		return rawConnection, nil
	})
	t.Cleanup(func() {
		if err := proxyInstance.Close(); err != nil {
			t.Errorf("closing proxy: %v", err)
		}
	})

	routeFor := func(host string, port int32) state.InternalRoute {
		return state.InternalRoute{
			Hostnames: []state.RouteHostname{state.NewRouteHostname("example.com", "example.com")},
			Rules: []state.InternalRule{
				{
					ExtensionRefs: []state.InternalExtensionRef{{Host: host, Port: port}},
				},
			},
		}
	}
	listenerFor := func(host string, port int32) state.InternalListener {
		return state.InternalListener{
			Name:     "http",
			Protocol: gatewayv1.HTTPProtocolType,
			Port:     80,
			Routes:   []state.InternalRoute{routeFor(host, port)},
		}
	}

	// Step 1: Configure target A via UpdateConfig (on listener routes only) and invoke twice.
	proxyInstance.UpdateConfig([]state.InternalListener{listenerFor(hostA, portA)}, nil)
	for i := 0; i < 2; i++ {
		recorder := httptest.NewRecorder()
		proxyInstance.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("request %d to target A failed with status %d", i, recorder.Code)
		}
	}
	if got := dialsA.Load(); got != 1 {
		t.Fatalf("expected 1 pooled dial to target A, got %d", got)
	}

	// Step 2: Reload with target A still present on listener routes; connection must stay open.
	proxyInstance.UpdateConfig([]state.InternalListener{listenerFor(hostA, portA)}, nil)
	select {
	case <-connAClosed:
		t.Fatal("target A connection was closed even though it remained active in listener routes")
	default:
	}
	recorder := httptest.NewRecorder()
	proxyInstance.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if recorder.Code != http.StatusOK || dialsA.Load() != 1 {
		t.Fatalf("expected target A connection reuse after reload, status=%d dials=%d", recorder.Code, dialsA.Load())
	}

	// Step 3: Reload replacing target A with target B; target A connection must be evicted and closed.
	proxyInstance.UpdateConfig([]state.InternalListener{listenerFor(hostB, portB)}, nil)
	select {
	case <-connAClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evicted target A connection to close on reload")
	}

	recorder = httptest.NewRecorder()
	proxyInstance.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if recorder.Code != http.StatusOK || dialsB.Load() != 1 {
		t.Fatalf("expected target B to succeed with 1 dial, status=%d dials=%d", recorder.Code, dialsB.Load())
	}

	// Step 4: Proxy.Close closes remaining pooled target B connection.
	if err := proxyInstance.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	select {
	case <-connBClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for target B connection to close on Proxy.Close")
	}
}
