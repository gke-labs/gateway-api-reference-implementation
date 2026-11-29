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

package filterlang_test

import (
	"crypto/tls"
	_ "embed"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

//go:embed design.md
var designDocument string

// loadK8sRedirectorScript extracts the k8s.io script from design.md so corpus
// tests and benchmarks exercise the documented program verbatim.
func loadK8sRedirectorScript(t testing.TB) string {
	t.Helper()
	newline := string([]byte{0x0a})
	_, afterHeading, ok := strings.Cut(designDocument, "## Concrete Examples: `k8s.io` Vanity Redirector")
	if !ok {
		t.Fatal("design.md is missing k8s.io Concrete Examples heading")
	}
	_, afterOpen, ok := strings.Cut(afterHeading, "```python"+newline)
	if !ok {
		t.Fatal("design.md is missing python code block for k8s.io script")
	}
	script, _, ok := strings.Cut(afterOpen, newline+"```"+newline)
	if !ok {
		t.Fatal("design.md python code block is unterminated")
	}
	return script + newline
}

func TestK8sRedirectorCorpus(t *testing.T) {
	program, err := filterlang.Compile("design.md/k8s-io", loadK8sRedirectorScript(t), filterlang.CompileOptions{})
	if err != nil {
		t.Fatalf("Compile(k8s.io) failed: %v", err)
	}

	httpGoGet := httptest.NewRequest(http.MethodGet, "/client-go?go-get=1", nil)
	httpGoGet.Host = "K8S.IO:443"
	httpGoGet.TLS = &tls.ConnectionState{}

	htmlHeaders := map[string]string{"Content-Type": "text/html; charset=utf-8"}
	redirectAction := func(location string) filterlang.Action {
		return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: location}
	}
	nextAction := filterlang.Action{Kind: filterlang.ActionNext}

	cases := []struct {
		name       string
		request    filterlang.Request
		wantAction filterlang.Action
	}{
		{
			"k8s.io go-get HTML via RequestFromHTTP",
			filterlang.RequestFromHTTP(httpGoGet),
			filterlang.Action{Kind: filterlang.ActionRespond, Status: 200, Headers: htmlHeaders,
				Body: `<!DOCTYPE html><html><head><meta name="go-import" content="k8s.io/client-go git https://github.com/kubernetes/client-go"></head><body></body></html>`},
		},
		{
			"k8s.io go-get escapes HTML metacharacters",
			filterlang.Request{Method: "GET", Scheme: "https", Host: "k8s.io", Path: `/foo<"&'>/sub`, RawQuery: "go-get=1"},
			filterlang.Action{Kind: filterlang.ActionRespond, Status: 200, Headers: htmlHeaders,
				Body: `<!DOCTYPE html><html><head><meta name="go-import" content="k8s.io/foo&lt;&#34;&amp;&#39;&gt; git https://github.com/kubernetes/foo&lt;&#34;&amp;&#39;&gt;"></head><body></body></html>`},
		},
		{"k8s.io without go-get falls through", filterlang.Request{Host: "k8s.io", Path: "/client-go"}, nextAction},
		{"k8s.io root path with go-get falls through", filterlang.Request{Host: "k8s.io", Path: "/", RawQuery: "go-get=1"}, nextAction},
		{"git.k8s.io go-get passes through", filterlang.Request{Host: "git.k8s.io", Path: "/kubernetes", RawQuery: "go-get=1"}, nextAction},
		{"git.k8s.io repo redirect", filterlang.Request{Host: "git.k8s.io", Path: "/client-go/"}, redirectAction("https://github.com/kubernetes/client-go")},
		{"git.k8s.io file redirect escapes segments", filterlang.Request{Host: "git.k8s.io", Path: "/my repo/dir a/file?x=1#h"}, redirectAction("https://github.com/kubernetes/my%20repo/blob/master/dir%20a/file%3Fx=1%23h")},
		{"git.k8s.io root redirect", filterlang.Request{Host: "git.k8s.io", Path: "/"}, redirectAction("https://github.com/kubernetes")},
		{"go.k8s.io short link /b", filterlang.Request{Host: "go.k8s.io", Path: "/b"}, redirectAction("https://github.com/kubernetes/kubernetes/issues")},
		{"go.k8s.io short link /pr", filterlang.Request{Host: "go.k8s.io", Path: "/pr"}, redirectAction("https://github.com/kubernetes/kubernetes/pulls")},
		{"go.k8s.io owners escapes query and preserves %2F", filterlang.Request{Host: "go.k8s.io", Path: "/owners/a b&c=1"}, redirectAction("https://cs.k8s.io/?q=a+b%26c%3D1&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos=")},
		{"go.k8s.io unmatched falls through", filterlang.Request{Host: "go.k8s.io", Path: "/missing"}, nextAction},
		{"rel.k8s.io without query", filterlang.Request{Host: "rel.k8s.io", Path: "/v1.32/retro"}, redirectAction("https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md#retro")},
		{"rel.k8s.io preserves query before fragment", filterlang.Request{Host: "rel.k8s.io", Path: "/v1.32/team retro", RawQuery: "plain=1&tab=readme"}, redirectAction("https://github.com/kubernetes/sig-release/tree/master/releases/release-1.32/links.md?plain=1&tab=readme#team%20retro")},
		{"rel.k8s.io without v prefix falls through", filterlang.Request{Host: "rel.k8s.io", Path: "/1.32/retro"}, nextAction},
		{"sbom.k8s.io without optional extension", filterlang.Request{Host: "sbom.k8s.io", Path: "/v1.32.0/release"}, redirectAction("https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx")},
		{"sbom.k8s.io with .sig extension", filterlang.Request{Host: "sbom.k8s.io", Path: "/v1.32.0/release.sig"}, redirectAction("https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx.sig")},
		{"sbom.k8s.io with .cert extension", filterlang.Request{Host: "sbom.k8s.io", Path: "/v1.32.0/release.cert"}, redirectAction("https://dl.k8s.io/release/v1.32.0/kubernetes-release.spdx.cert")},
		{"sbom.k8s.io unknown extension falls through", filterlang.Request{Host: "sbom.k8s.io", Path: "/v1.32.0/release.txt"}, nextAction},
		{"unknown host falls through", filterlang.Request{Host: "example.com", Path: "/kubernetes"}, nextAction},
	}

	allowAllLimits := filterlang.EvalLimits{AllowedRedirectHosts: []string{"github.com", "cs.k8s.io", "dl.k8s.io"}}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			gotAction, err := program.Eval(testCase.request, allowAllLimits)
			if err != nil {
				t.Fatalf("Eval failed: %v", err)
			}
			if !actionsEqual(gotAction, testCase.wantAction) {
				t.Errorf("Eval = %+v, want %+v", gotAction, testCase.wantAction)
			}
			if referenceAction := evalK8sRedirectorGo(testCase.request); !actionsEqual(referenceAction, testCase.wantAction) {
				t.Errorf("evalK8sRedirectorGo = %+v, want %+v", referenceAction, testCase.wantAction)
			}
		})
	}

	githubOnlyLimits := filterlang.EvalLimits{AllowedRedirectHosts: []string{"github.com"}}
	if _, err := program.Eval(filterlang.Request{Host: "git.k8s.io", Path: "/kubernetes"}, githubOnlyLimits); err != nil {
		t.Errorf("github.com redirect rejected under allowlist: %v", err)
	}
	for _, disallowed := range []filterlang.Request{
		{Host: "go.k8s.io", Path: "/owners/alice"},
		{Host: "sbom.k8s.io", Path: "/v1.32.0/release"},
	} {
		if _, err := program.Eval(disallowed, githubOnlyLimits); !errors.Is(err, filterlang.ErrInvalidOutput) {
			t.Errorf("Eval(%s%s) error = %v, want ErrInvalidOutput", disallowed.Host, disallowed.Path, err)
		}
	}
}

func TestNegativeCompileDiagnostics(t *testing.T) {
	cases := []struct {
		name           string
		source         string
		wantSubstrings []string
	}{
		{
			"type mismatch",
			`def handle(request):
    bad = "status=" + 302
    return next()
`,
			[]string{"route.fl:2:", "type error:", "^"},
		},
		{
			"missing is None narrowing",
			`def handle(request):
    target = request.query.get("target")
    return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")
`,
			[]string{"route.fl:3:", "type error:", "^^^^^^", "hint: narrow 'target' first with 'if target is not None:'"},
		},
		{
			"non-exhaustive return paths",
			`def handle(request):
    if request.host == "k8s.io":
        return next()
`,
			[]string{"route.fl:1:", "type error:", "does not return on all control-flow paths", "^^^^^^^^^^^^^^^^^^^^"},
		},
		{
			"invalid handle return type",
			`def handle(request):
    return "not-an-action"
`,
			[]string{"route.fl:1:", "type error:", "Action", "^^^^^^^^^^^^^^^^^^^^"},
		},
		{
			"invalid handle arity",
			`def handle(request, extra):
    return next()
`,
			[]string{"route.fl:1:", "type error:", "entry-point 'handle' must have signature (Request) -> Action", "^^^^^^^^^^^^^^^^^^^^^^^^^^^"},
		},
		{
			"invalid regex literal",
			`PATTERN = re_compile(r"^/(?P<bad")
def handle(request):
    return next()
`,
			[]string{"route.fl:1:", "invalid regex", "^^^^^^^^^^^^"},
		},
		{
			"invalid path template literal",
			`TEMPLATE = path_template("missing-slash/{user}")
def handle(request):
    return next()
`,
			[]string{"route.fl:1:", "invalid path template", "^^^^^^^^^^^^^^^^^^^^^^"},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Compile("route.fl", testCase.source, filterlang.CompileOptions{})
			var compileErr *filterlang.CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("Compile error = %v, want *CompileError", err)
			}
			formatted := err.Error()
			for _, want := range testCase.wantSubstrings {
				if !strings.Contains(formatted, want) {
					t.Errorf("diagnostic missing %q: %s", want, formatted)
				}
			}
		})
	}
}

func actionsEqual(left, right filterlang.Action) bool {
	return left.Kind == right.Kind &&
		left.Status == right.Status &&
		left.Location == right.Location &&
		left.Body == right.Body &&
		maps.Equal(left.Headers, right.Headers)
}
