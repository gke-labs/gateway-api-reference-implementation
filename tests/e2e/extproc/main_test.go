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

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxy"
	"google.golang.org/protobuf/types/known/structpb"
)

func buildProcessingRequest(t *testing.T, path, kind, name string) *extprocv3.ProcessingRequest {
	t.Helper()
	attributes, err := structpb.NewStruct(map[string]any{
		"extension.group":     extensionGroup,
		"extension.kind":      kind,
		"extension.namespace": "default",
		"extension.name":      name,
		"route.namespace":     "default",
		"route.name":          "test-route",
		"route.rule_name":     "test-rule",
	})
	if err != nil {
		t.Fatalf("building attributes struct: %v", err)
	}
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":path", RawValue: []byte(path)},
					},
				},
			},
		},
		Attributes: map[string]*structpb.Struct{
			proxy.ExtProcAttributesKey: attributes,
		},
	}
}

func mutationHeader(mutation *extprocv3.HeaderMutation, name string) string {
	if mutation == nil {
		return ""
	}
	for _, option := range mutation.GetSetHeaders() {
		if strings.EqualFold(option.GetHeader().GetKey(), name) {
			return string(option.GetHeader().GetRawValue())
		}
	}
	return ""
}

func TestRedirectServer_HandleRequest(t *testing.T) {
	server := &redirectServer{slowDelay: 50 * time.Millisecond}

	redirectTests := []struct {
		name         string
		kind         string
		extName      string
		path         string
		wantStatus   typev3.StatusCode
		wantLocation string
	}{
		{"git bare repo", kindVanityRedirect, "git-k8s-io", "/kubernetes", typev3.StatusCode_MovedPermanently, "https://github.com/kubernetes/kubernetes"},
		{"git trailing slash", kindVanityRedirect, "git-k8s-io", "/kubernetes/", typev3.StatusCode_MovedPermanently, "https://github.com/kubernetes/kubernetes"},
		{"git subpath", kindVanityRedirect, "git-k8s-io", "/kubernetes/cmd/kubeadm", typev3.StatusCode_MovedPermanently, "https://github.com/kubernetes/kubernetes/tree/master/cmd/kubeadm"},
		{"sbom with sig", kindVanityRedirect, "sbom-k8s-io", "/v1.32.0/release.sig", typev3.StatusCode_MovedPermanently, "https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx.sig"},
		{"sbom without sig", kindVanityRedirect, "sbom-k8s-io", "/v1.32.0/release", typev3.StatusCode_MovedPermanently, "https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx"},
		{"go query capture", kindVanityRedirect, "go-k8s-io", "/owners/alice", typev3.StatusCode_Found, "https://cs.k8s.io/?q=alice&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos="},
		{"rel path and fragment", kindVanityRedirect, "rel-k8s-io", "/v1.32/retro", typev3.StatusCode_Found, "https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md#retro"},
		{"ci-test without slash", kindVanityRedirect, "ci-test-k8s-io", "/e2e", typev3.StatusCode_MovedPermanently, "https://ci-test.k8s.io/e2e/"},
		{"ci-test directory slash", kindVanityRedirect, "ci-test-k8s-io", "/e2e/", typev3.StatusCode_Found, "https://storage.googleapis.com/kubernetes-ci-logs/e2e/index.html"},
		{"ci-test file under dir", kindVanityRedirect, "ci-test-k8s-io", "/e2e/file", typev3.StatusCode_Found, "https://storage.googleapis.com/kubernetes-ci-logs/e2e/file"},
	}

	for _, testCase := range redirectTests {
		t.Run(testCase.name, func(t *testing.T) {
			response, err := server.handleRequest(t.Context(), buildProcessingRequest(t, testCase.path, testCase.kind, testCase.extName))
			if err != nil {
				t.Fatalf("handleRequest error: %v", err)
			}
			immediate := response.GetImmediateResponse()
			if immediate == nil {
				t.Fatalf("expected ImmediateResponse, got %T", response.GetResponse())
			}
			if immediate.GetStatus().GetCode() != testCase.wantStatus {
				t.Errorf("status = %v, want %v", immediate.GetStatus().GetCode(), testCase.wantStatus)
			}
			if got := mutationHeader(immediate.GetHeaders(), "Location"); got != testCase.wantLocation {
				t.Errorf("Location = %q, want %q", got, testCase.wantLocation)
			}
		})
	}

	t.Run("go-get responder", func(t *testing.T) {
		response, err := server.handleRequest(t.Context(), buildProcessingRequest(t, "/kubernetes?go-get=1", kindGoGetResponder, "k8s-go-get"))
		if err != nil {
			t.Fatalf("handleRequest error: %v", err)
		}
		immediate := response.GetImmediateResponse()
		if immediate == nil || immediate.GetStatus().GetCode() != typev3.StatusCode_OK {
			t.Fatalf("expected 200 ImmediateResponse, got %v", immediate)
		}
		if !strings.Contains(string(immediate.GetBody()), `content="k8s.io/kubernetes git https://github.com/kubernetes/kubernetes"`) {
			t.Errorf("unexpected go-get body: %s", string(immediate.GetBody()))
		}
	})

	t.Run("fallback returns CONTINUE with header mutation", func(t *testing.T) {
		response, err := server.handleRequest(t.Context(), buildProcessingRequest(t, "/static/hello", kindVanityRedirect, "k8s-io-fallback"))
		if err != nil {
			t.Fatalf("handleRequest error: %v", err)
		}
		headersResponse := response.GetRequestHeaders()
		if headersResponse == nil || headersResponse.GetResponse().GetStatus() != extprocv3.CommonResponse_CONTINUE {
			t.Fatalf("expected CONTINUE RequestHeadersResponse, got %v", response.GetResponse())
		}
		if got := mutationHeader(headersResponse.GetResponse().GetHeaderMutation(), extensionHeaderName); got != "VanityRedirect/default/k8s-io-fallback" {
			t.Errorf("%s = %q, want VanityRedirect/default/k8s-io-fallback", extensionHeaderName, got)
		}
	})

	t.Run("slow redirector honors context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		_, err := server.handleRequest(ctx, buildProcessingRequest(t, "/slow", kindVanityRedirect, "slow-redirector"))
		if err == nil {
			t.Fatal("expected context deadline error, got nil")
		}
	})
}
