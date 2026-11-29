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

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayconsts "sigs.k8s.io/gateway-api/pkg/consts"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
)

const (
	extProcNamespace        = "redirect-system"
	extProcServiceName      = "k8s-redirect-extproc"
	extProcServicePort      = 9001
	extProcServiceTarget    = "redirect-system/k8s-redirect-extproc:9001"
	extProcGatewayName      = "extproc-gw"
	vanityRedirectCRDName   = "vanityredirects.redirect.example.io"
	goGetResponderCRDName   = "gogetresponders.redirect.example.io"
	extProcExtensionHeader  = "X-Ext-Proc-Extension"
	extProcRoutePollTimeout = 1 * time.Minute
)

func TestExtProc(t *testing.T) {
	if os.Getenv("RUN_E2E") == "" {
		t.Skip("RUN_E2E env var not set, skipping")
	}

	clusterName := os.Getenv("KIND_CLUSTER_NAME")
	if clusterName == "" {
		clusterName = "kind"
	}

	h := NewHarness(t, clusterName)
	h.Setup()

	routeNames := []string{
		"git-k8s-io",
		"sbom-k8s-io",
		"go-k8s-io",
		"rel-k8s-io",
		"ci-test-k8s-io",
		"k8s-io-fallback",
		"timeout-k8s-io",
	}

	t.Cleanup(func() {
		if t.Failed() {
			if output, err := h.RunCommand("kubectl", "logs", "deployment/"+extProcServiceName, "--namespace="+extProcNamespace, "--tail=2000"); err == nil && strings.TrimSpace(output) != "" {
				t.Log("=== EXT_PROC SERVER LOGS ===")
				t.Log(output)
			}
			h.dumpOnce.Do(h.DumpDiagnostics)
		}
		deleteArgs := []string{"delete", "--namespace=default", "--ignore-not-found", "gateway/" + extProcGatewayName}
		for _, routeName := range routeNames {
			deleteArgs = append(deleteArgs, "httproute/"+routeName)
		}
		if _, err := h.RunCommand("kubectl", deleteArgs...); err != nil {
			t.Logf("cleanup delete routes/gateway failed: %v", err)
		}
		if _, err := h.RunCommand("kubectl", "delete", "--ignore-not-found",
			"crd/"+vanityRedirectCRDName, "crd/"+goGetResponderCRDName, "namespace/"+extProcNamespace); err != nil {
			t.Logf("cleanup delete crds/namespace failed: %v", err)
		}
		h.WaitForResourceDeletion("gateway", extProcGatewayName, "default", 30*time.Second)
	})

	h.InstallGatewayAPI(gatewayconsts.BundleVersion)
	h.DeployController()
	h.DeployBackend()

	gitRoot := h.GetGitRoot()
	h.DockerBuild("extproc:e2e", filepath.Join(gitRoot, "tests/e2e/extproc/Dockerfile"), gitRoot)
	h.KindLoad("extproc:e2e")

	// 1. Deploy the out-of-process ext_proc gRPC server in redirect-system.
	h.KubectlApplyContent(extProcServerManifest())
	h.WaitForDeploymentInNamespace(extProcNamespace, extProcServiceName, 2*time.Minute)

	// 2. Install VanityRedirect CRD without the ext-proc-service annotation first,
	// along with the Gateway and HTTPRoutes, to verify unresolved ExtensionRef handling.
	h.KubectlApplyContent(extensionCRDManifest(vanityRedirectCRDName, "vanityredirects", "vanityredirect", "VanityRedirect", ""))
	h.RunCmd("kubectl", "wait", "--for=condition=Established", "crd/"+vanityRedirectCRDName, "--timeout=30s")
	h.KubectlApplyContent(extProcGatewayAndRoutesManifest())

	gatewayAddress, _ := h.WaitForGatewayAddress(extProcGatewayName, "default", 2*time.Minute)
	waitForHTTPRouteCondition(t, h, "default", "git-k8s-io",
		string(gatewayv1.RouteConditionResolvedRefs), string(metav1.ConditionFalse), string(gatewayv1.RouteReasonInvalidKind), extProcRoutePollTimeout)

	unresolvedResponse := sendGatewayRequest(t, h, gatewayAddress, "git.k8s.io", "/kubernetes", http.StatusInternalServerError)
	if !strings.HasPrefix(unresolvedResponse.status, "500 ") {
		t.Fatalf("expected HTTP 500 before CRD annotation discovery, got %q", unresolvedResponse.status)
	}

	// 3. Annotate VanityRedirect and install annotated GoGetResponder CRD; verify runtime
	// discovery updates every HTTPRoute to ResolvedRefs=True without restarting the controller.
	h.KubectlApplyContent(extensionCRDManifest(vanityRedirectCRDName, "vanityredirects", "vanityredirect", "VanityRedirect", extProcServiceTarget))
	h.KubectlApplyContent(extensionCRDManifest(goGetResponderCRDName, "gogetresponders", "gogetresponder", "GoGetResponder", extProcServiceTarget))
	h.RunCmd("kubectl", "wait", "--for=condition=Established", "crd/"+goGetResponderCRDName, "--timeout=30s")

	for _, routeName := range routeNames {
		waitForHTTPRouteCondition(t, h, "default", routeName,
			string(gatewayv1.RouteConditionAccepted), string(metav1.ConditionTrue), string(gatewayv1.RouteReasonAccepted), extProcRoutePollTimeout)
		waitForHTTPRouteCondition(t, h, "default", routeName,
			string(gatewayv1.RouteConditionResolvedRefs), string(metav1.ConditionTrue), string(gatewayv1.RouteReasonResolvedRefs), extProcRoutePollTimeout)
	}

	// 4. Verify ordered k8s.io-style redirects across path, query, #fragment, and trailing slash.
	redirectCases := []struct {
		name              string
		host              string
		path              string
		wantStatus        int
		wantLocation      string
		wantExtensionMeta string
	}{
		{
			name:              "ordered capture bare repo",
			host:              "git.k8s.io",
			path:              "/kubernetes",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://github.com/kubernetes/kubernetes",
			wantExtensionMeta: "VanityRedirect/default/git-k8s-io",
		},
		{
			name:              "ordered capture repo with trailing slash stays on first rule",
			host:              "git.k8s.io",
			path:              "/kubernetes/",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://github.com/kubernetes/kubernetes",
			wantExtensionMeta: "VanityRedirect/default/git-k8s-io",
		},
		{
			name:              "ordered capture repo and subpath hits second rule",
			host:              "git.k8s.io",
			path:              "/kubernetes/cmd/kubeadm",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://github.com/kubernetes/kubernetes/tree/master/cmd/kubeadm",
			wantExtensionMeta: "VanityRedirect/default/git-k8s-io",
		},
		{
			name:              "optional suffix capture present",
			host:              "sbom.k8s.io",
			path:              "/v1.32.0/release.sig",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx.sig",
			wantExtensionMeta: "VanityRedirect/default/sbom-k8s-io",
		},
		{
			name:              "optional suffix capture absent",
			host:              "sbom.k8s.io",
			path:              "/v1.32.0/release",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx",
			wantExtensionMeta: "VanityRedirect/default/sbom-k8s-io",
		},
		{
			name:              "capture into pre-encoded query string",
			host:              "go.k8s.io",
			path:              "/owners/alice",
			wantStatus:        http.StatusFound,
			wantLocation:      "https://cs.k8s.io/?q=alice&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos=",
			wantExtensionMeta: "VanityRedirect/default/go-k8s-io",
		},
		{
			name:              "captures across path and fragment",
			host:              "rel.k8s.io",
			path:              "/v1.32/retro",
			wantStatus:        http.StatusFound,
			wantLocation:      "https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md#retro",
			wantExtensionMeta: "VanityRedirect/default/rel-k8s-io",
		},
		{
			name:              "trailing-slash ordering without slash",
			host:              "ci-test.k8s.io",
			path:              "/e2e",
			wantStatus:        http.StatusMovedPermanently,
			wantLocation:      "https://ci-test.k8s.io/e2e/",
			wantExtensionMeta: "VanityRedirect/default/ci-test-k8s-io",
		},
		{
			name:              "trailing-slash ordering directory index",
			host:              "ci-test.k8s.io",
			path:              "/e2e/",
			wantStatus:        http.StatusFound,
			wantLocation:      "https://storage.googleapis.com/kubernetes-ci-logs/e2e/index.html",
			wantExtensionMeta: "VanityRedirect/default/ci-test-k8s-io",
		},
		{
			name:              "trailing-slash ordering file under directory",
			host:              "ci-test.k8s.io",
			path:              "/e2e/file",
			wantStatus:        http.StatusFound,
			wantLocation:      "https://storage.googleapis.com/kubernetes-ci-logs/e2e/file",
			wantExtensionMeta: "VanityRedirect/default/ci-test-k8s-io",
		},
	}

	for _, testCase := range redirectCases {
		t.Run(testCase.name, func(t *testing.T) {
			response := sendGatewayRequest(t, h, gatewayAddress, testCase.host, testCase.path, testCase.wantStatus)
			wantStatusPrefix := fmt.Sprintf("%d ", testCase.wantStatus)
			if !strings.HasPrefix(response.status, wantStatusPrefix) {
				t.Fatalf("status = %q, want prefix %q (body=%q)", response.status, wantStatusPrefix, response.body)
			}
			if gotLocation := response.headers.Get("Location"); gotLocation != testCase.wantLocation {
				t.Errorf("Location = %q, want %q", gotLocation, testCase.wantLocation)
			}
			if gotExtension := response.headers.Get(extProcExtensionHeader); gotExtension != testCase.wantExtensionMeta {
				t.Errorf("%s = %q, want %q", extProcExtensionHeader, gotExtension, testCase.wantExtensionMeta)
			}
		})
	}

	// 5. Verify ?go-get=1 coexistence via HTTPRoute query-parameter precedence (Pattern A).
	t.Run("go-get query precedence on git.k8s.io", func(t *testing.T) {
		response := sendGatewayRequest(t, h, gatewayAddress, "git.k8s.io", "/kubernetes?go-get=1", http.StatusOK)
		if !strings.HasPrefix(response.status, "200 ") {
			t.Fatalf("status = %q, want 200 OK", response.status)
		}
		if contentType := response.headers.Get("Content-Type"); !strings.Contains(contentType, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", contentType)
		}
		if gotExtension := response.headers.Get(extProcExtensionHeader); gotExtension != "GoGetResponder/default/k8s-go-get" {
			t.Errorf("%s = %q, want GoGetResponder/default/k8s-go-get", extProcExtensionHeader, gotExtension)
		}
		wantMeta := `<meta name="go-import" content="k8s.io/kubernetes git https://github.com/kubernetes/kubernetes">`
		if !strings.Contains(response.body, wantMeta) {
			t.Errorf("body %q does not contain %q", response.body, wantMeta)
		}
	})

	// 6. Verify ?go-get=1, redirect, and CONTINUE fallback to HTTPRoute backendRefs (Pattern B).
	t.Run("go-get and redirect with fallback backendRefs on k8s.io", func(t *testing.T) {
		goGetResponse := sendGatewayRequest(t, h, gatewayAddress, "k8s.io", "/apimachinery?go-get=1", http.StatusOK)
		if !strings.HasPrefix(goGetResponse.status, "200 ") {
			t.Fatalf("go-get status = %q, want 200 OK", goGetResponse.status)
		}
		wantMeta := `<meta name="go-import" content="k8s.io/apimachinery git https://github.com/kubernetes/apimachinery">`
		if !strings.Contains(goGetResponse.body, wantMeta) {
			t.Errorf("go-get body %q does not contain %q", goGetResponse.body, wantMeta)
		}

		redirectResponse := sendGatewayRequest(t, h, gatewayAddress, "k8s.io", "/docs/home", http.StatusMovedPermanently)
		if !strings.HasPrefix(redirectResponse.status, "301 ") {
			t.Fatalf("redirect status = %q, want 301", redirectResponse.status)
		}
		if gotLocation := redirectResponse.headers.Get("Location"); gotLocation != "https://kubernetes.io/docs/home" {
			t.Errorf("Location = %q, want https://kubernetes.io/docs/home", gotLocation)
		}

		fallbackResponse := sendGatewayRequest(t, h, gatewayAddress, "k8s.io", "/static/hello", http.StatusOK)
		if !strings.HasPrefix(fallbackResponse.status, "200 ") {
			t.Fatalf("fallback status = %q, want 200 OK", fallbackResponse.status)
		}
		var echoPayload struct {
			Hostname string              `json:"hostname"`
			Path     string              `json:"path"`
			Headers  map[string][]string `json:"headers"`
		}
		if err := json.Unmarshal([]byte(fallbackResponse.body), &echoPayload); err != nil {
			t.Fatalf("unmarshaling fallback backend response %q: %v", fallbackResponse.body, err)
		}
		if echoPayload.Hostname != "k8s.io" {
			t.Errorf("backend hostname = %q, want k8s.io", echoPayload.Hostname)
		}
		if echoPayload.Path != "/static/hello" {
			t.Errorf("backend path = %q, want /static/hello", echoPayload.Path)
		}
		gotMutated := http.Header(echoPayload.Headers).Get(extProcExtensionHeader)
		if gotMutated != "VanityRedirect/default/k8s-io-fallback" {
			t.Errorf("backend received %s = %q, want VanityRedirect/default/k8s-io-fallback", extProcExtensionHeader, gotMutated)
		}
	})

	// 7. Verify fail-closed timeout behavior returns HTTP 504 instead of falling through to backendRefs.
	t.Run("fail-closed timeout returns 504", func(t *testing.T) {
		timeoutResponse := sendGatewayRequest(t, h, gatewayAddress, "timeout.k8s.io", "/slow", http.StatusGatewayTimeout)
		if !strings.HasPrefix(timeoutResponse.status, "504 ") {
			t.Fatalf("timeout status = %q, want 504 Gateway Timeout (body=%q)", timeoutResponse.status, timeoutResponse.body)
		}
	})
}

type gatewayResponse struct {
	status  string
	headers http.Header
	body    string
}

func sendGatewayRequest(t *testing.T, h *Harness, gatewayAddress, host, pathAndQuery string, expectedStatus int) gatewayResponse {
	t.Helper()
	output := h.RunCmd(
		"kubectl", "exec", "deployment/backend", "--namespace=default", "--",
		"/app/toolbox", "client",
		"--no-redirect",
		fmt.Sprintf("--expected-status=%d", expectedStatus),
		"--retries=20",
		"--retry-interval=500ms",
		"--host="+host,
		fmt.Sprintf("http://%s%s", gatewayAddress, pathAndQuery),
	)
	return parseToolboxResponse(t, output)
}

func parseToolboxResponse(t *testing.T, output string) gatewayResponse {
	t.Helper()
	response := gatewayResponse{headers: make(http.Header)}
	headerSection, bodySection, hasBody := strings.Cut(output, "\nBody: ")
	if hasBody {
		response.body = strings.TrimSuffix(bodySection, "\n")
	}
	for _, line := range strings.Split(headerSection, "\n") {
		switch {
		case strings.HasPrefix(line, "Status: "):
			response.status = strings.TrimPrefix(line, "Status: ")
		case strings.HasPrefix(line, "Header-"):
			rest := strings.TrimPrefix(line, "Header-")
			key, value, ok := strings.Cut(rest, ": ")
			if ok {
				response.headers.Add(key, value)
			}
		}
	}
	if response.status == "" {
		t.Fatalf("missing Status line in toolbox output:\n%s", output)
	}
	return response
}

func waitForHTTPRouteCondition(t *testing.T, h *Harness, namespace, routeName, conditionType, wantStatus, wantReason string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastSummary string
	for time.Now().Before(deadline) {
		output, err := h.RunCommand("kubectl", "get", "httproute", routeName, "--namespace="+namespace, "-o", "json")
		if err == nil {
			var route gatewayv1.HTTPRoute
			if unmarshalErr := json.Unmarshal([]byte(output), &route); unmarshalErr == nil {
				for _, parent := range route.Status.Parents {
					for _, condition := range parent.Conditions {
						if condition.Type == conditionType {
							lastSummary = fmt.Sprintf("status=%s reason=%s message=%q", condition.Status, condition.Reason, condition.Message)
							if string(condition.Status) == wantStatus && condition.Reason == wantReason {
								return
							}
						}
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for HTTPRoute %s/%s condition %s=%s (reason=%s); last=%s",
		namespace, routeName, conditionType, wantStatus, wantReason, lastSummary)
}

func extProcServerManifest() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: %s
  namespace: %s
spec:
  replicas: 1
  selector:
    matchLabels:
      app: %s
  template:
    metadata:
      labels:
        app: %s
    spec:
      containers:
      - name: extproc
        image: extproc:e2e
        imagePullPolicy: Never
        args: ["--listen-addr=:%d"]
        ports:
        - containerPort: %d
        readinessProbe:
          tcpSocket:
            port: %d
          periodSeconds: 1
---
apiVersion: v1
kind: Service
metadata:
  name: %s
  namespace: %s
spec:
  selector:
    app: %s
  ports:
  - name: grpc
    port: %d
    targetPort: %d
`, extProcNamespace, extProcServiceName, extProcNamespace, extProcServiceName, extProcServiceName,
		extProcServicePort, extProcServicePort, extProcServicePort,
		extProcServiceName, extProcNamespace, extProcServiceName, extProcServicePort, extProcServicePort)
}

func extensionCRDManifest(crdName, plural, singular, kind, extProcService string) string {
	annotationsBlock := ""
	if extProcService != "" {
		annotationsBlock = fmt.Sprintf("\n  annotations:\n    %s: %q", state.ExtProcServiceAnnotation, extProcService)
	}
	return fmt.Sprintf(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: %s%s
spec:
  group: redirect.example.io
  names:
    plural: %s
    singular: %s
    kind: %s
  scope: Namespaced
  versions:
  - name: v1alpha1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
`, crdName, annotationsBlock, plural, singular, kind)
}

func extProcGatewayAndRoutesManifest() string {
	return fmt.Sprintf(`apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: %s
  namespace: default
spec:
  gatewayClassName: reference-class
  listeners:
  - name: http
    protocol: HTTP
    port: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: git-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["git.k8s.io"]
  rules:
  - name: go-get
    matches:
    - path: {type: PathPrefix, value: /}
      queryParams: [{name: go-get, value: "1"}]
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: GoGetResponder, name: k8s-go-get}
  - name: vanity-redirects
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: git-k8s-io}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: sbom-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["sbom.k8s.io"]
  rules:
  - name: vanity-redirects
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: sbom-k8s-io}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: go-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["go.k8s.io"]
  rules:
  - name: vanity-redirects
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: go-k8s-io}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: rel-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["rel.k8s.io"]
  rules:
  - name: vanity-redirects
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: rel-k8s-io}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: ci-test-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["ci-test.k8s.io"]
  rules:
  - name: vanity-redirects
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: ci-test-k8s-io}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: k8s-io-fallback
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["k8s.io"]
  rules:
  - name: vanity-with-fallback
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: k8s-io-fallback}
    backendRefs:
    - name: backend
      port: 8080
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: timeout-k8s-io
  namespace: default
spec:
  parentRefs: [{name: %s}]
  hostnames: ["timeout.k8s.io"]
  rules:
  - name: slow-extension
    matches:
    - path: {type: PathPrefix, value: /}
    filters:
    - type: ExtensionRef
      extensionRef: {group: redirect.example.io, kind: VanityRedirect, name: slow-redirector}
    backendRefs:
    - name: backend
      port: 8080
`, extProcGatewayName, extProcGatewayName, extProcGatewayName, extProcGatewayName, extProcGatewayName, extProcGatewayName, extProcGatewayName, extProcGatewayName)
}
