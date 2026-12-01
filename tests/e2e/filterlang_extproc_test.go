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

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc/kube"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
)

const (
	filterLangNamespace     = "filterlang-system"
	filterLangServiceName   = "filterlang-extproc"
	filterLangServicePort   = 9001
	filterLangServiceTarget = filterLangNamespace + "/" + filterLangServiceName + ":9001"
	filterLangImage         = "filterlang-extproc:e2e"
	filterLangGatewayName   = "filterlang-gw"
	filterLangRouteName     = "filterlang-k8s-io"
	filterLangScriptName    = "k8s-io"
	filterLangPollTimeout   = 1 * time.Minute
)

const initialFilterLangScript = `GIT_REPO = re_compile(r"^/(?P<repo>[^/]+)/?$")
GIT_FILE = re_compile(r"^/(?P<repo>[^/]+)/(?P<path>.+)$")
REL_LINK = path_template("/{version}/{section}")
GO_GET = re_compile(r"^/(?P<repo>[^/]+)(?:/.*)?$")

def capture(match, name):
    if match is None:
        return None
    return match.named(name)

def handle(request):
    if request.host == "git.k8s.io":
        repo = capture(GIT_REPO.match(request.path), "repo")
        if repo is not None:
            return redirect(301, f"https://github.com/kubernetes/{url_path_escape(repo)}")
        file_match = GIT_FILE.match(request.path)
        repo = capture(file_match, "repo")
        file_path = capture(file_match, "path")
        if repo is not None and file_path is not None:
            return redirect(301, f"https://github.com/kubernetes/{url_path_escape(repo)}/tree/master/{url_segments_escape(file_path)}")
        return redirect(301, "https://github.com/kubernetes")
    if request.host == "rel.k8s.io":
        match = REL_LINK.match(request.path)
        raw_version = capture(match, "version")
        section = capture(match, "section")
        if raw_version is not None and section is not None:
            release = raw_version.strip_prefix("v")
            if release is not None:
                return redirect(302, f"https://github.com/kubernetes/sig-release/tree/master/releases/release-{url_path_escape(release)}/links.md#{url_path_escape(section)}")
        return next()
    if request.host == "k8s.io":
        go_get = request.query.get("go-get")
        if go_get is not None and go_get == "1":
            repo = capture(GO_GET.match(request.path), "repo")
            if repo is not None:
                safe = html_escape(repo)
                body = f'<!DOCTYPE html><html><head><meta name="go-import" content="k8s.io/{safe} git https://github.com/kubernetes/{safe}"></head><body></body></html>'
                return respond(200, body, {"Content-Type": "text/html; charset=utf-8"})
    return next()
`

const updatedFilterLangScript = `def handle(request):
    if request.host == "git.k8s.io":
        return redirect(302, "https://github.com/kubernetes/kubernetes/releases")
    return next()
`

const invalidFilterLangScript = `def handle(request):
    request.path = "/mutated"
    return next()
`

func TestFilterLangExtProc(t *testing.T) {
	if os.Getenv("RUN_E2E") == "" {
		t.Skip("RUN_E2E env var not set, skipping")
	}

	clusterName := os.Getenv("KIND_CLUSTER_NAME")
	if clusterName == "" {
		clusterName = "kind"
	}

	h := NewHarness(t, clusterName)
	h.Setup()

	t.Cleanup(func() {
		if t.Failed() {
			if output, err := h.RunCommand("kubectl", "logs", "deployment/"+filterLangServiceName, "--namespace="+filterLangNamespace, "--tail=2000"); err == nil && strings.TrimSpace(output) != "" {
				t.Log("=== FILTERLANG EXT_PROC LOGS ===")
				t.Log(output)
			}
			h.dumpOnce.Do(h.DumpDiagnostics)
		}
		if _, err := h.RunCommand("kubectl", "delete", "--namespace=default", "--ignore-not-found",
			"gateway/"+filterLangGatewayName, "httproute/"+filterLangRouteName); err != nil {
			t.Logf("cleanup delete gateway/route failed: %v", err)
		}
		if _, err := h.RunCommand("kubectl", "delete", "--ignore-not-found",
			"crd/"+kube.CRDName, "clusterrole/"+filterLangServiceName,
			"clusterrolebinding/"+filterLangServiceName, "namespace/"+filterLangNamespace); err != nil {
			t.Logf("cleanup delete filterlang resources failed: %v", err)
		}
		h.WaitForResourceDeletion("gateway", filterLangGatewayName, "default", 30*time.Second)
	})

	h.InstallGatewayAPI(gatewayconsts.BundleVersion)
	h.DeployController()
	h.DeployBackend()

	gitRoot := h.GetGitRoot()
	h.DockerBuild(filterLangImage, filepath.Join(gitRoot, "experiments/filterlang/cmd/filterlang-extproc/Dockerfile"), gitRoot)
	h.KindLoad(filterLangImage)

	h.KubectlApplyContent(filterScriptCRDManifest())
	h.RunCmd("kubectl", "wait", "--for=condition=Established", "crd/"+kube.CRDName, "--timeout=30s")
	h.KubectlApplyContent(filterLangServerManifest())
	h.WaitForDeploymentInNamespace(filterLangNamespace, filterLangServiceName, 2*time.Minute)

	h.KubectlApplyContent(filterScriptManifest(t, filterLangScriptName, initialFilterLangScript))
	h.KubectlApplyContent(filterLangGatewayAndRouteManifest())

	gatewayAddress, _ := h.WaitForGatewayAddress(filterLangGatewayName, "default", 2*time.Minute)
	waitForFilterScriptCondition(t, h, "default", filterLangScriptName, 1, string(metav1.ConditionTrue), kube.ReasonCompiled, filterLangPollTimeout)
	waitForHTTPRouteCondition(t, h, "default", filterLangRouteName,
		string(gatewayv1.RouteConditionAccepted), string(metav1.ConditionTrue), string(gatewayv1.RouteReasonAccepted), filterLangPollTimeout)
	waitForHTTPRouteCondition(t, h, "default", filterLangRouteName,
		string(gatewayv1.RouteConditionResolvedRefs), string(metav1.ConditionTrue), string(gatewayv1.RouteReasonResolvedRefs), filterLangPollTimeout)

	redirectCases := []struct {
		name, host, path, wantLocation string
		wantStatus                     int
	}{
		{"ordered capture bare repo", "git.k8s.io", "/kubernetes", "https://github.com/kubernetes/kubernetes", http.StatusMovedPermanently},
		{"ordered capture trailing slash", "git.k8s.io", "/kubernetes/", "https://github.com/kubernetes/kubernetes", http.StatusMovedPermanently},
		{"ordered capture subpath", "git.k8s.io", "/kubernetes/cmd/kubeadm", "https://github.com/kubernetes/kubernetes/tree/master/cmd/kubeadm", http.StatusMovedPermanently},
		{"fragment redirect", "rel.k8s.io", "/v1.32/retro", "https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md#retro", http.StatusFound},
	}
	for _, testCase := range redirectCases {
		t.Run(testCase.name, func(t *testing.T) {
			response := sendGatewayRequest(t, h, gatewayAddress, testCase.host, testCase.path, testCase.wantStatus)
			if gotLocation := response.headers.Get("Location"); gotLocation != testCase.wantLocation {
				t.Errorf("Location = %q, want %q", gotLocation, testCase.wantLocation)
			}
		})
	}

	t.Run("go-get HTML response", func(t *testing.T) {
		response := sendGatewayRequest(t, h, gatewayAddress, "k8s.io", "/apimachinery?go-get=1", http.StatusOK)
		if contentType := response.headers.Get("Content-Type"); !strings.Contains(contentType, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", contentType)
		}
		wantMeta := `<meta name="go-import" content="k8s.io/apimachinery git https://github.com/kubernetes/apimachinery">`
		if !strings.Contains(response.body, wantMeta) {
			t.Errorf("body %q does not contain %q", response.body, wantMeta)
		}
	})

	t.Run("next fallback to backend", func(t *testing.T) {
		response := sendGatewayRequest(t, h, gatewayAddress, "k8s.io", "/static/hello", http.StatusOK)
		var echoPayload struct {
			Hostname string `json:"hostname"`
			Path     string `json:"path"`
		}
		if err := json.Unmarshal([]byte(response.body), &echoPayload); err != nil {
			t.Fatalf("unmarshaling fallback backend response %q: %v", response.body, err)
		}
		if echoPayload.Hostname != "k8s.io" || echoPayload.Path != "/static/hello" {
			t.Errorf("backend payload = %+v, want hostname=k8s.io path=/static/hello", echoPayload)
		}
	})

	t.Run("live script update without restart", func(t *testing.T) {
		h.KubectlApplyContent(filterScriptManifest(t, filterLangScriptName, updatedFilterLangScript))
		waitForFilterScriptCondition(t, h, "default", filterLangScriptName, 2, string(metav1.ConditionTrue), kube.ReasonCompiled, filterLangPollTimeout)
		response := sendGatewayRequest(t, h, gatewayAddress, "git.k8s.io", "/kubernetes", http.StatusFound)
		if gotLocation := response.headers.Get("Location"); gotLocation != "https://github.com/kubernetes/kubernetes/releases" {
			t.Errorf("updated Location = %q, want https://github.com/kubernetes/kubernetes/releases", gotLocation)
		}
	})

	t.Run("invalid script reports diagnostics and fails closed", func(t *testing.T) {
		h.KubectlApplyContent(filterScriptManifest(t, filterLangScriptName, invalidFilterLangScript))
		message := waitForFilterScriptCondition(t, h, "default", filterLangScriptName, 3, string(metav1.ConditionFalse), kube.ReasonCompileError, filterLangPollTimeout)
		if !strings.Contains(message, "default/"+filterLangScriptName+":2:") || !strings.Contains(message, "^") {
			t.Errorf("Accepted message = %q, want caret diagnostic for line 2", message)
		}
		response := sendGatewayRequest(t, h, gatewayAddress, "git.k8s.io", "/kubernetes", http.StatusInternalServerError)
		if !strings.HasPrefix(response.status, "500 ") {
			t.Fatalf("status = %q, want 500 Internal Server Error", response.status)
		}
	})
}

func waitForFilterScriptCondition(t *testing.T, h *Harness, namespace, name string, wantGeneration int64, wantStatus, wantReason string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastSummary string
	for time.Now().Before(deadline) {
		output, err := h.RunCommand("kubectl", "get", kube.Resource, name, "--namespace="+namespace, "-o", "json")
		if err == nil {
			var scriptObject struct {
				Status struct {
					ObservedGeneration int64 `json:"observedGeneration"`
					Conditions         []struct {
						Type    string `json:"type"`
						Status  string `json:"status"`
						Reason  string `json:"reason"`
						Message string `json:"message"`
					} `json:"conditions"`
				} `json:"status"`
			}
			if unmarshalErr := json.Unmarshal([]byte(output), &scriptObject); unmarshalErr == nil {
				for _, condition := range scriptObject.Status.Conditions {
					if condition.Type == kube.ConditionAccepted {
						lastSummary = fmt.Sprintf("observedGeneration=%d status=%s reason=%s message=%q",
							scriptObject.Status.ObservedGeneration, condition.Status, condition.Reason, condition.Message)
						if scriptObject.Status.ObservedGeneration == wantGeneration && condition.Status == wantStatus && condition.Reason == wantReason {
							return condition.Message
						}
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for FilterScript %s/%s generation=%d %s=%s (reason=%s); last=%s",
		namespace, name, wantGeneration, kube.ConditionAccepted, wantStatus, wantReason, lastSummary)
	return ""
}

func filterLangServerManifest() string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: %[2]s, namespace: %[1]s}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: %[2]s}
rules:
- {apiGroups: [%[5]q], resources: [%[6]q], verbs: [get, list, watch]}
- {apiGroups: [%[5]q], resources: ["%[6]s/status"], verbs: [update, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: %[2]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %[2]s}
subjects: [{kind: ServiceAccount, name: %[2]s, namespace: %[1]s}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  replicas: 1
  selector: {matchLabels: {app: %[2]s}}
  template:
    metadata: {labels: {app: %[2]s}}
    spec:
      serviceAccountName: %[2]s
      containers:
      - name: extproc
        image: %[3]s
        imagePullPolicy: Never
        args: ["--listen-addr=:%[4]d"]
        ports: [{containerPort: %[4]d}]
        readinessProbe: {tcpSocket: {port: %[4]d}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  selector: {app: %[2]s}
  ports: [{name: grpc, port: %[4]d, targetPort: %[4]d}]
`, filterLangNamespace, filterLangServiceName, filterLangImage, filterLangServicePort, kube.Group, kube.Resource)
}

func filterScriptCRDManifest() string {
	return fmt.Sprintf(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: %s
  annotations: {%s: %q}
spec:
  group: %s
  names: {plural: %s, singular: %s, kind: %s}
  scope: Namespaced
  versions:
  - name: %s
    served: true
    storage: true
    subresources: {status: {}}
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec: {type: object, properties: {script: {type: string}}}
          status:
            type: object
            properties:
              observedGeneration: {type: integer}
              conditions:
                type: array
                items:
                  type: object
                  properties: {type: {type: string}, status: {type: string}, reason: {type: string}, message: {type: string}, observedGeneration: {type: integer}, lastTransitionTime: {type: string}}
`, kube.CRDName, state.ExtProcServiceAnnotation, filterLangServiceTarget,
		kube.Group, kube.Resource, kube.Singular, kube.Kind, kube.Version)
}

func filterLangGatewayAndRouteManifest() string {
	return fmt.Sprintf(`apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: %[1]s, namespace: default}
spec:
  gatewayClassName: reference-class
  listeners: [{name: http, protocol: HTTP, port: 80}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: %[2]s, namespace: default}
spec:
  parentRefs: [{name: %[1]s}]
  hostnames: ["k8s.io", "git.k8s.io", "rel.k8s.io"]
  rules:
  - matches: [{path: {type: PathPrefix, value: /}}]
    filters:
    - type: ExtensionRef
      extensionRef: {group: %[3]s, kind: %[4]s, name: %[5]s}
    backendRefs: [{name: backend, port: 8080}]
`, filterLangGatewayName, filterLangRouteName, kube.Group, kube.Kind, filterLangScriptName)
}

func filterScriptManifest(t *testing.T, name, script string) string {
	t.Helper()
	encodedScript, err := json.Marshal(script)
	if err != nil {
		t.Fatalf("marshaling FilterScript %q: %v", name, err)
	}
	return fmt.Sprintf(`apiVersion: %s/%s
kind: %s
metadata: {name: %s, namespace: default}
spec: {script: %s}
`, kube.Group, kube.Version, kube.Kind, name, encodedScript)
}
