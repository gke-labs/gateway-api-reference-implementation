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

package extproc_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
)

const testBufferSize = 1 << 20

func mustCompile(t *testing.T, source string) *filterlang.Program {
	t.Helper()
	program, err := filterlang.Compile("test.fl", source, filterlang.CompileOptions{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	return program
}

func startTestServer(t *testing.T, store *extproc.ProgramStore, limits filterlang.EvalLimits) extprocv3.ExternalProcessorClient {
	t.Helper()
	listener := bufconn.Listen(testBufferSize)
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, extproc.NewServer(store, limits))

	go func() {
		if serveErr := grpcServer.Serve(listener); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			t.Errorf("serving test ext_proc server: %v", serveErr)
		}
	}()

	connection, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		grpcServer.Stop()
		if closeErr := listener.Close(); closeErr != nil {
			t.Errorf("closing listener after dial failure: %v", closeErr)
		}
		t.Fatalf("creating gRPC client: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := connection.Close(); closeErr != nil {
			t.Errorf("closing gRPC client connection: %v", closeErr)
		}
		grpcServer.Stop()
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("closing bufconn listener: %v", closeErr)
		}
	})
	return extprocv3.NewExternalProcessorClient(connection)
}

func makeProcessingRequest(t *testing.T, namespace, name string, headers []*corev3.HeaderValue) *extprocv3.ProcessingRequest {
	t.Helper()
	var attributes map[string]*structpb.Struct
	if namespace != "" || name != "" {
		attributeStruct, err := structpb.NewStruct(map[string]any{
			"extension.namespace": namespace,
			"extension.name":      name,
		})
		if err != nil {
			t.Fatalf("building attributes struct: %v", err)
		}
		attributes = map[string]*structpb.Struct{
			proxy.ExtProcAttributesKey: attributeStruct,
		}
	}
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers:     &corev3.HeaderMap{Headers: headers},
				EndOfStream: true,
			},
		},
		Attributes: attributes,
	}
}

func callProcess(ctx context.Context, client extprocv3.ExternalProcessorClient, request *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	stream, err := client.Process(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(request); err != nil {
		return nil, err
	}
	if err := stream.CloseSend(); err != nil {
		return nil, err
	}
	return stream.Recv()
}

func mustProcess(t *testing.T, client extprocv3.ExternalProcessorClient, request *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	t.Helper()
	response, err := callProcess(t.Context(), client, request)
	if err != nil {
		t.Fatalf("ext_proc Process failed: %v", err)
	}
	return response
}

func TestExtProcRedirect(t *testing.T) {
	store := extproc.NewProgramStore()
	store.Set("k8s-io", "git-k8s-io", mustCompile(t, `REPO_PATTERN = re_compile(r"^/([^/]+)/?$")

def handle(request):
    match = REPO_PATTERN.match(request.path)
    if match is not None:
        repo = match.group(1)
        if repo is not None:
            return redirect(301, f"https://github.com/kubernetes/{url_path_escape(repo)}")
    return next()
`))
	client := startTestServer(t, store, filterlang.EvalLimits{})

	testCases := []struct {
		name         string
		rawPath      string
		wantLocation string
	}{
		{
			name:         "plain path",
			rawPath:      "/kubernetes/",
			wantLocation: "https://github.com/kubernetes/kubernetes",
		},
		{
			name:         "percent-encoded path is decoded before script sees it",
			rawPath:      "/my%20repo/",
			wantLocation: "https://github.com/kubernetes/my%20repo",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			response := mustProcess(t, client, makeProcessingRequest(t, "k8s-io", "git-k8s-io", []*corev3.HeaderValue{
				{Key: ":method", RawValue: []byte(http.MethodGet)},
				{Key: ":scheme", RawValue: []byte("https")},
				{Key: ":authority", RawValue: []byte("git.k8s.io")},
				{Key: ":path", RawValue: []byte(testCase.rawPath)},
			}))

			immediate := response.GetImmediateResponse()
			if immediate == nil {
				t.Fatalf("expected ImmediateResponse, got %T", response.GetResponse())
			}
			if immediate.GetStatus().GetCode() != typev3.StatusCode_MovedPermanently {
				t.Fatalf("status = %v, want %v", immediate.GetStatus().GetCode(), typev3.StatusCode_MovedPermanently)
			}
			setHeaders := immediate.GetHeaders().GetSetHeaders()
			if len(setHeaders) != 1 {
				t.Fatalf("len(set_headers) = %d, want 1", len(setHeaders))
			}
			if setHeaders[0].GetHeader().GetKey() != "Location" {
				t.Errorf("header key = %q, want Location", setHeaders[0].GetHeader().GetKey())
			}
			if got := string(setHeaders[0].GetHeader().GetRawValue()); got != testCase.wantLocation {
				t.Errorf("Location = %q, want %q", got, testCase.wantLocation)
			}
			if setHeaders[0].GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
				t.Errorf("append_action = %v, want OVERWRITE_IF_EXISTS_OR_ADD", setHeaders[0].GetAppendAction())
			}
			if len(immediate.GetBody()) != 0 {
				t.Errorf("expected empty body for redirect, got %q", string(immediate.GetBody()))
			}
		})
	}
}

func TestExtProcRespond(t *testing.T) {
	store := extproc.NewProgramStore()
	store.Set("k8s-io", "go-get", mustCompile(t, `def handle(request):
    go_get = request.query.get("go-get")
    custom = request.headers.get("x-custom")
    if go_get is not None and go_get == "1" and custom is not None:
        body = f"{request.method}|{request.scheme}|{request.host}|{request.path}|{request.raw_query}|{custom}"
        return respond(200, body, {
            "X-Zebra": "last",
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "public, max-age=60",
        })
    return next()
`))
	client := startTestServer(t, store, filterlang.EvalLimits{})

	response := mustProcess(t, client, makeProcessingRequest(t, "k8s-io", "go-get", []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(http.MethodGet)},
		{Key: ":scheme", Value: "HTTPS"},
		{Key: ":authority", RawValue: []byte("K8S.IO:443")},
		{Key: ":path", RawValue: []byte("/client-go?go-get=1&go-get=2")},
		{Key: "X-Custom", RawValue: []byte("first")},
		{Key: "x-custom", RawValue: []byte("second")},
	}))

	immediate := response.GetImmediateResponse()
	if immediate == nil {
		t.Fatalf("expected ImmediateResponse, got %T", response.GetResponse())
	}
	if immediate.GetStatus().GetCode() != typev3.StatusCode_OK {
		t.Fatalf("status = %v, want %v", immediate.GetStatus().GetCode(), typev3.StatusCode_OK)
	}
	wantBody := "GET|https|k8s.io|/client-go|go-get=1&go-get=2|first"
	if got := string(immediate.GetBody()); got != wantBody {
		t.Errorf("body = %q, want %q", got, wantBody)
	}

	wantHeaders := [][2]string{
		{"Cache-Control", "public, max-age=60"},
		{"Content-Type", "text/html; charset=utf-8"},
		{"X-Zebra", "last"},
	}
	setHeaders := immediate.GetHeaders().GetSetHeaders()
	if len(setHeaders) != len(wantHeaders) {
		t.Fatalf("len(set_headers) = %d, want %d", len(setHeaders), len(wantHeaders))
	}
	for i, want := range wantHeaders {
		gotKey := setHeaders[i].GetHeader().GetKey()
		gotValue := string(setHeaders[i].GetHeader().GetRawValue())
		if gotKey != want[0] || gotValue != want[1] {
			t.Errorf("set_headers[%d] = (%q, %q), want (%q, %q)", i, gotKey, gotValue, want[0], want[1])
		}
	}
}

func TestExtProcNext(t *testing.T) {
	store := extproc.NewProgramStore()
	store.Set("default", "passthrough", mustCompile(t, `def handle(request):
    return next()
`))
	client := startTestServer(t, store, filterlang.EvalLimits{})

	response := mustProcess(t, client, makeProcessingRequest(t, "default", "passthrough", []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(http.MethodGet)},
		{Key: ":scheme", RawValue: []byte("http")},
		{Key: ":authority", RawValue: []byte("example.com")},
		{Key: ":path", RawValue: []byte("/static/index.html")},
	}))

	requestHeaders := response.GetRequestHeaders()
	if requestHeaders == nil {
		t.Fatalf("expected RequestHeaders response, got %T", response.GetResponse())
	}
	if requestHeaders.GetResponse().GetStatus() != extprocv3.CommonResponse_CONTINUE {
		t.Fatalf("status = %v, want CONTINUE", requestHeaders.GetResponse().GetStatus())
	}
}

func TestExtProcErrors(t *testing.T) {
	store := extproc.NewProgramStore()
	store.Set("default", "budget-burner", mustCompile(t, `def handle(request):
    total = 0
    for i in range(100):
        total = total + i
    return respond(200, str(total), None)
`))
	store.Set("default", "runtime-error", mustCompile(t, `def handle(request):
    divisor = 0
    value = 1 // divisor
    return respond(200, str(value), None)
`))
	store.Set("default", "healthy", mustCompile(t, `def handle(request):
    return next()
`))
	client := startTestServer(t, store, filterlang.EvalLimits{MaxSteps: 20})

	baseHeaders := []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(http.MethodGet)},
		{Key: ":scheme", RawValue: []byte("http")},
		{Key: ":authority", RawValue: []byte("example.com")},
		{Key: ":path", RawValue: []byte("/")},
	}

	testCases := []struct {
		name    string
		request *extprocv3.ProcessingRequest
	}{
		{
			name:    "missing attributes map",
			request: makeProcessingRequest(t, "", "", baseHeaders),
		},
		{
			name:    "missing extension name attribute",
			request: makeProcessingRequest(t, "default", "", baseHeaders),
		},
		{
			name:    "missing extension namespace attribute",
			request: makeProcessingRequest(t, "", "healthy", baseHeaders),
		},
		{
			name:    "unknown program key",
			request: makeProcessingRequest(t, "default", "does-not-exist", baseHeaders),
		},
		{
			name:    "runtime budget exhaustion",
			request: makeProcessingRequest(t, "default", "budget-burner", baseHeaders),
		},
		{
			name:    "runtime division by zero",
			request: makeProcessingRequest(t, "default", "runtime-error", baseHeaders),
		},
		{
			name: "malformed percent-encoded path",
			request: makeProcessingRequest(t, "default", "healthy", []*corev3.HeaderValue{
				{Key: ":method", RawValue: []byte(http.MethodGet)},
				{Key: ":scheme", RawValue: []byte("http")},
				{Key: ":authority", RawValue: []byte("example.com")},
				{Key: ":path", RawValue: []byte("/%ZZ")},
			}),
		},
		{
			name:    "missing request headers payload",
			request: &extprocv3.ProcessingRequest{},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			response := mustProcess(t, client, testCase.request)
			immediate := response.GetImmediateResponse()
			if immediate == nil {
				t.Fatalf("expected ImmediateResponse, got %T", response.GetResponse())
			}
			if immediate.GetStatus().GetCode() != typev3.StatusCode_InternalServerError {
				t.Errorf("status = %v, want %v", immediate.GetStatus().GetCode(), typev3.StatusCode_InternalServerError)
			}
		})
	}

	// Verify the gRPC server continues serving healthy requests after errors.
	healthyResponse := mustProcess(t, client, makeProcessingRequest(t, "default", "healthy", baseHeaders))
	if healthyResponse.GetRequestHeaders().GetResponse().GetStatus() != extprocv3.CommonResponse_CONTINUE {
		t.Fatalf("server did not recover after errors: got %v", healthyResponse.GetResponse())
	}
}

func TestExtProcConcurrentStoreUpdates(t *testing.T) {
	store := extproc.NewProgramStore()
	programV1 := mustCompile(t, `def handle(request):
    return respond(200, "v1", None)
`)
	programV2 := mustCompile(t, `def handle(request):
    return redirect(302, "https://example.com/v2")
`)
	store.Set("default", "dynamic", programV1)

	client := startTestServer(t, store, filterlang.EvalLimits{})
	request := makeProcessingRequest(t, "default", "dynamic", []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(http.MethodGet)},
		{Key: ":scheme", RawValue: []byte("https")},
		{Key: ":authority", RawValue: []byte("example.com")},
		{Key: ":path", RawValue: []byte("/test")},
	})

	const (
		readerWorkers = 8
		iterations    = 40
	)
	ctx := t.Context()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range iterations {
			switch i % 4 {
			case 0:
				store.Set("default", "dynamic", programV1)
			case 1:
				store.Set("default", "dynamic", programV2)
			case 2:
				store.Delete("default", "dynamic")
			case 3:
				store.Set("default", "dynamic", nil)
			}
		}
		store.Set("default", "dynamic", programV1)
	}()

	for range readerWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iterations {
				response, err := callProcess(ctx, client, request)
				if err != nil {
					t.Errorf("ext_proc Process failed: %v", err)
					return
				}
				immediate := response.GetImmediateResponse()
				if immediate == nil {
					t.Errorf("expected ImmediateResponse, got %T", response.GetResponse())
					return
				}
				switch immediate.GetStatus().GetCode() {
				case typev3.StatusCode_OK, typev3.StatusCode_Found, typev3.StatusCode_InternalServerError:
				default:
					t.Errorf("unexpected status code %v", immediate.GetStatus().GetCode())
					return
				}
			}
		}()
	}
	wg.Wait()

	finalProgram, ok := store.Get("default", "dynamic")
	if !ok || finalProgram != programV1 {
		t.Fatalf("final store.Get = (%v, %v), want (programV1, true)", finalProgram, ok)
	}
}
