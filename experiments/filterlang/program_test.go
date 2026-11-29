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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func mustCompile(t *testing.T, source string) *filterlang.Program {
	t.Helper()
	program, err := filterlang.Compile("test.fl", source, filterlang.CompileOptions{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	return program
}

func TestRequestFromHTTPAndAttributes(t *testing.T) {
	httpRequest := httptest.NewRequest(http.MethodGet, "/client-go?go-get=1&go-get=2&q=a+b", nil)
	httpRequest.Host = "K8S.IO:8443"
	httpRequest.TLS = &tls.ConnectionState{}
	httpRequest.Header.Add("X-Custom", "first")
	httpRequest.Header.Add("X-Custom", "second")

	request := filterlang.RequestFromHTTP(httpRequest)
	if request.Scheme != "https" || request.Host != "k8s.io" || request.Path != "/client-go" {
		t.Fatalf("RequestFromHTTP = %+v, want https/k8s.io/client-go", request)
	}
	if request.Query["go-get"] != "1" || request.Query["q"] != "a b" || request.Headers["x-custom"] != "first" {
		t.Fatalf("RequestFromHTTP query/headers = %+v / %+v", request.Query, request.Headers)
	}
	if empty := filterlang.RequestFromHTTP(nil); empty.Method != "" {
		t.Fatalf("RequestFromHTTP(nil) = %+v, want zero Request", empty)
	}

	program := mustCompile(t, `def handle(request):
    go_get = request.query.get("go-get")
    custom = request.headers.get("x-custom")
    if go_get is not None and custom is not None:
        body = f"{request.method}|{request.scheme}|{request.host}|{request.path}|{request.raw_query}|{go_get}|{custom}"
        return respond(200, body, {"Content-Type": "text/plain"})
    return next()
`)
	action, err := program.Eval(request, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Eval failed: %v", err)
	}
	wantBody := "GET|https|k8s.io|/client-go|go-get=1&go-get=2&q=a+b|1|first"
	if action.Kind != filterlang.ActionRespond || action.Status != 200 || action.Body != wantBody {
		t.Fatalf("action = %+v, want 200 %q", action, wantBody)
	}
	if action.Headers["Content-Type"] != "text/plain" {
		t.Fatalf("action.Headers = %+v, want Content-Type=text/plain", action.Headers)
	}

	fallbackAction, err := program.Eval(filterlang.Request{
		Method: "HEAD", Scheme: "http", Host: "[::1]:8080", Path: "/p",
		RawQuery: "go-get=1", Headers: map[string]string{"X-Custom": "ok"},
	}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Eval fallback failed: %v", err)
	}
	if want := "HEAD|http|::1|/p|go-get=1|1|ok"; fallbackAction.Body != want {
		t.Fatalf("fallback body = %q, want %q", fallbackAction.Body, want)
	}
}

func TestRegexAndPathTemplateMatching(t *testing.T) {
	program := mustCompile(t, `SBOM_PATTERN = re_compile(r"^/(?P<version>[^/]+)/release(?P<ext>\.sig|\.cert)?$")
OWNERS_TEMPLATE = path_template("/owners/{user}")
WILD_TEMPLATE = path_template("/files/{rest=**}")

def handle(request):
    m = SBOM_PATTERN.match(request.path)
    if m is not None:
        version = m.named("version")
        full = m.group(0)
        ext = m.named("ext")
        missing = m.named("nope")
        oob = m.group(99)
        neg = m.group(-1)
        if version is not None and full is not None and missing is None and oob is None and neg is None:
            suffix = ""
            if ext is not None:
                suffix = ext
            return respond(200, f"sbom:{version}:{suffix}:{full}", None)
    owner = OWNERS_TEMPLATE.match(request.path)
    if owner is not None:
        user = owner.named("user")
        if user is not None and owner.group(0) is None:
            return redirect(302, f"https://github.com/{url_path_escape(user)}")
    wild = WILD_TEMPLATE.match(request.path)
    if wild is not None:
        rest = wild.named("rest")
        if rest is not None:
            return redirect(302, f"https://example.com/{url_segments_escape(rest)}")
    inline = re_compile(r"^/inline/([a-z]+)$").match(request.path)
    if inline is not None:
        word = inline.group(1)
        if word is not None:
            return respond(200, word, None)
    return next()
`)

	cases := []struct {
		path     string
		wantKind filterlang.ActionKind
		wantText string
	}{
		{"/v1.32/release", filterlang.ActionRespond, "sbom:v1.32::/v1.32/release"},
		{"/v1.32/release.sig", filterlang.ActionRespond, "sbom:v1.32:.sig:/v1.32/release.sig"},
		{"/owners/alice", filterlang.ActionRedirect, "https://github.com/alice"},
		{"/files/a/b c/d?x=1#frag", filterlang.ActionRedirect, "https://example.com/a/b%20c/d%3Fx=1%23frag"},
		{"/inline/hello", filterlang.ActionRespond, "hello"},
		{"/unmatched", filterlang.ActionNext, ""},
	}
	for _, testCase := range cases {
		action, err := program.Eval(filterlang.Request{Path: testCase.path}, filterlang.EvalLimits{})
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", testCase.path, err)
		}
		if action.Kind != testCase.wantKind {
			t.Fatalf("Eval(%q).Kind = %q, want %q", testCase.path, action.Kind, testCase.wantKind)
		}
		gotText := action.Body
		if action.Kind == filterlang.ActionRedirect {
			gotText = action.Location
		}
		if gotText != testCase.wantText {
			t.Errorf("Eval(%q) text = %q, want %q", testCase.path, gotText, testCase.wantText)
		}
	}

	// Scan step charging proportional to len(text) on both Regex.match and PathTemplate.match.
	longPath := "/" + strings.Repeat("a", 4096)
	scanScripts := []string{
		`PAT = re_compile(r"^/a+$")
def handle(request):
    if PAT.match(request.path) is not None:
        return next()
    return next()
`,
		`PAT = path_template("/{seg}")
def handle(request):
    if PAT.match(request.path) is not None:
        return next()
    return next()
`,
	}
	for _, script := range scanScripts {
		compiled := mustCompile(t, script)
		if _, err := compiled.Eval(filterlang.Request{Path: longPath}, filterlang.EvalLimits{MaxSteps: 30}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Errorf("expected ErrBudgetExceeded on long scan, got %v", err)
		}
	}
}

func TestCompileTimePatternValidationAndLimits(t *testing.T) {
	cases := []struct {
		name          string
		source        string
		options       filterlang.CompileOptions
		wantSubstring string
		wantCaret     string
		wantErrType   error
	}{
		{
			name: "invalid regex in constant",
			source: `BAD = re_compile(r"^/([a-z$")
def handle(request):
    return next()
`,
			wantSubstring: "invalid regex",
			wantCaret:     "^^^^^^^^^^",
		},
		{
			name: "invalid regex inside function body",
			source: `def handle(request):
    if request.path == "/never":
        m = re_compile(r"[unclosed").match(request.path)
    return next()
`,
			wantSubstring: "invalid regex",
			wantCaret:     "^^^^^^^^^^^^",
		},
		{
			name: "invalid path template",
			source: `BAD = path_template("no-leading-slash/{x}")
def handle(request):
    return next()
`,
			wantSubstring: "invalid path template",
			wantCaret:     "^^^^^^^^^^^^^^^^^^^^^^",
		},
		{
			name: "MaxCompiledPatterns exceeded",
			source: `P1 = re_compile(r"^/a$")
P2 = path_template("/{x}")
P3 = re_compile(r"^/b$")
def handle(request):
    return next()
`,
			options:       filterlang.CompileOptions{MaxCompiledPatterns: 2},
			wantSubstring: "compiled pattern limit of 2 exceeded",
			wantCaret:     "^^^^^^^^^^^^^^^^^^^",
			wantErrType:   filterlang.ErrBudgetExceeded,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Compile("routes.fl", testCase.source, testCase.options)
			if err == nil {
				t.Fatalf("Compile unexpectedly succeeded")
			}
			var compileErr *filterlang.CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("error = %T, want *CompileError", err)
			}
			if testCase.wantErrType != nil && !errors.Is(err, testCase.wantErrType) {
				t.Errorf("error = %v, want errors.Is(_, %v)", err, testCase.wantErrType)
			}
			message := err.Error()
			if !strings.Contains(message, "routes.fl:") || !strings.Contains(message, testCase.wantSubstring) || !strings.Contains(message, testCase.wantCaret) {
				t.Errorf("formatted error missing expected parts: %s", message)
			}
		})
	}

	exactSource := `P1 = re_compile(r"^/a$")
P2 = path_template("/{x}")
def handle(request):
    return next()
`
	if _, err := filterlang.Compile("exact.fl", exactSource, filterlang.CompileOptions{MaxCompiledPatterns: 2}); err != nil {
		t.Fatalf("Compile at exact MaxCompiledPatterns failed: %v", err)
	}
}

func TestEscapingHelpers(t *testing.T) {
	program := mustCompile(t, `def handle(request):
    q = url_query_escape("a b&c=1")
    p = url_path_escape("a/b c?d#e")
    s = url_segments_escape("a/b c/d?x=1#y")
    h = html_escape('<script>"a" & ' + "'b'</script>")
    return respond(200, f"{q}|{p}|{s}|{h}", None)
`)
	action, err := program.Eval(filterlang.Request{}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Eval failed: %v", err)
	}
	want := "a+b%26c%3D1|a%2Fb%20c%3Fd%23e|a/b%20c/d%3Fx=1%23y|&lt;script&gt;&#34;a&#34; &amp; &#39;b&#39;&lt;/script&gt;"
	if action.Body != want {
		t.Errorf("escaped body = %q, want %q", action.Body, want)
	}
	if _, err := program.Eval(filterlang.Request{}, filterlang.EvalLimits{MaxStringBytes: 12}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
		t.Errorf("expected ErrBudgetExceeded on tight MaxStringBytes, got %v", err)
	}
}

func TestHTTPOutputSafetyValidation(t *testing.T) {
	redirectProgram := mustCompile(t, `def handle(request):
    status = 302
    code = request.query.get("code")
    if code is not None:
        if code == "301":
            status = 301
        elif code == "303":
            status = 303
        elif code == "307":
            status = 307
        elif code == "308":
            status = 308
        elif code == "200":
            status = 200
        elif code == "304":
            status = 304
    target = request.query.get("target")
    if target is not None:
        return redirect(status, target)
    return next()
`)

	for _, status := range []string{"301", "302", "303", "307", "308"} {
		action, err := redirectProgram.Eval(filterlang.Request{
			Query: map[string]string{"code": status, "target": "/docs/index"},
		}, filterlang.EvalLimits{})
		if err != nil || action.Kind != filterlang.ActionRedirect {
			t.Fatalf("status %s relative redirect failed: action=%+v err=%v", status, action, err)
		}
	}

	crlf := string([]byte{0x0d, 0x0a})
	lf := string([]byte{0x0a})
	nul := string([]byte{0x00})
	tab := string([]byte{0x09})
	del := string([]byte{0x7f})
	backslash := string([]byte{0x5c})
	slashBackslash := "/" + backslash

	rejectedRedirects := []struct {
		name   string
		query  map[string]string
		limits filterlang.EvalLimits
	}{
		{"invalid status 200", map[string]string{"code": "200", "target": "/ok"}, filterlang.EvalLimits{}},
		{"invalid status 304", map[string]string{"code": "304", "target": "/ok"}, filterlang.EvalLimits{}},
		{"empty location", map[string]string{"target": ""}, filterlang.EvalLimits{}},
		{"bare relative path", map[string]string{"target": "docs/page"}, filterlang.EvalLimits{}},
		{"protocol-relative double slash", map[string]string{"target": "//evil.example/p"}, filterlang.EvalLimits{}},
		{"protocol-relative slash backslash", map[string]string{"target": slashBackslash + "evil.example/p"}, filterlang.EvalLimits{}},
		{"protocol-relative tab slash bypass", map[string]string{"target": "/" + tab + "/evil.example"}, filterlang.EvalLimits{}},
		{"protocol-relative tab backslash bypass", map[string]string{"target": "/" + tab + backslash + "evil.example"}, filterlang.EvalLimits{}},
		{"DEL control byte", map[string]string{"target": "/ok" + del + "tail"}, filterlang.EvalLimits{}},
		{"javascript scheme", map[string]string{"target": "javascript:alert(1)"}, filterlang.EvalLimits{}},
		{"ftp scheme", map[string]string{"target": "ftp://example.com/file"}, filterlang.EvalLimits{}},
		{"empty host URL", map[string]string{"target": "https:///only-path"}, filterlang.EvalLimits{}},
		{"CRLF injection", map[string]string{"target": "/ok" + crlf + "X-Injected: 1"}, filterlang.EvalLimits{}},
		{"LF injection", map[string]string{"target": "/ok" + lf + "Set-Cookie: a=b"}, filterlang.EvalLimits{}},
		{"NUL injection", map[string]string{"target": "/ok" + nul + "tail"}, filterlang.EvalLimits{}},
		{
			"disallowed redirect host",
			map[string]string{"target": "https://evil.example/x"},
			filterlang.EvalLimits{AllowedRedirectHosts: []string{"github.com"}},
		},
		{
			"userinfo host smuggling blocked",
			map[string]string{"target": "https://github.com@evil.example/x"},
			filterlang.EvalLimits{AllowedRedirectHosts: []string{"github.com"}},
		},
	}
	for _, testCase := range rejectedRedirects {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := redirectProgram.Eval(filterlang.Request{Query: testCase.query}, testCase.limits); !errors.Is(err, filterlang.ErrInvalidOutput) {
				t.Errorf("Eval(%s) error = %v, want ErrInvalidOutput", testCase.name, err)
			}
		})
	}

	allowLimits := filterlang.EvalLimits{AllowedRedirectHosts: []string{"GitHub.com"}}
	for _, allowed := range []string{"https://GITHUB.COM/kubernetes/kubernetes", "http://github.com:8080/k8s", "/local/path"} {
		if _, err := redirectProgram.Eval(filterlang.Request{Query: map[string]string{"target": allowed}}, allowLimits); err != nil {
			t.Errorf("allowed redirect %q failed: %v", allowed, err)
		}
	}

	constRedirect := mustCompile(t, `DEFAULT_REDIRECT = redirect(302, "https://evil.example/landing")
def handle(request):
    return DEFAULT_REDIRECT
`)
	if _, err := constRedirect.Eval(filterlang.Request{}, allowLimits); !errors.Is(err, filterlang.ErrInvalidOutput) {
		t.Errorf("top-level constant redirect ignored AllowedRedirectHosts: err = %v", err)
	}

	respondProgram := mustCompile(t, `def handle(request):
    status = 200
    code = request.query.get("code")
    if code is not None:
        if code == "199":
            status = 199
        elif code == "600":
            status = 600
        elif code == "599":
            status = 599
    header_name = request.query.get("name")
    header_value = request.query.get("value")
    if header_name is not None and header_value is not None:
        return respond(status, "ok", {header_name: header_value})
    return respond(status, "ok", None)
`)
	if action, err := respondProgram.Eval(filterlang.Request{
		Query: map[string]string{"code": "599", "name": "X-Custom_Token-1", "value": "a" + tab + "b"},
	}, filterlang.EvalLimits{}); err != nil || action.Status != 599 {
		t.Fatalf("valid respond failed: action=%+v err=%v", action, err)
	}

	rejectedResponds := []map[string]string{
		{"code": "199"},
		{"code": "600"},
		{"name": "", "value": "v"},
		{"name": "Bad Header", "value": "v"},
		{"name": "Bad:Name", "value": "v"},
		{"name": "Bad/Name", "value": "v"},
		{"name": "X-É", "value": "v"},
		{"name": "X-Test", "value": "a" + crlf + "b"},
		{"name": "X-Test", "value": "a" + lf + "b"},
		{"name": "X-Test", "value": "a" + nul + "b"},
	}
	for _, query := range rejectedResponds {
		if _, err := respondProgram.Eval(filterlang.Request{Query: query}, filterlang.EvalLimits{}); !errors.Is(err, filterlang.ErrInvalidOutput) {
			t.Errorf("respond(%+v) error = %v, want ErrInvalidOutput", query, err)
		}
	}
}

func TestCompileDiagnosticsAndInitLimits(t *testing.T) {
	t.Run("type error includes caret underline and narrowing hint", func(t *testing.T) {
		source := `def handle(request):
    target = request.query.get("target")
    return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")
`
		_, err := filterlang.Compile("HTTPRoute/default/go-k8s-io", source, filterlang.CompileOptions{})
		var typeErr *filterlang.TypeError
		if !errors.As(err, &typeErr) {
			t.Fatalf("error = %v, want wrapped *TypeError", err)
		}
		got := err.Error()
		for _, want := range []string{
			"HTTPRoute/default/go-k8s-io:3:",
			"type error:",
			"^^^^^^",
			"hint: narrow 'target' first with 'if target is not None:'",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("diagnostic missing %q: %s", want, got)
			}
		}
	})

	t.Run("lex and parse errors include caret diagnostics", func(t *testing.T) {
		_, lexErr := filterlang.Compile("bad.fl", `X = "unterminated`+string([]byte{0x0a}), filterlang.CompileOptions{})
		var rawLex *filterlang.LexError
		if !errors.As(lexErr, &rawLex) || !strings.Contains(lexErr.Error(), "bad.fl:1:") || !strings.Contains(lexErr.Error(), "^") {
			t.Fatalf("unexpected lex error: %v", lexErr)
		}

		_, parseErr := filterlang.Compile("bad.fl", `def handle(request)
    return next()
`, filterlang.CompileOptions{})
		var rawParse *filterlang.ParseError
		if !errors.As(parseErr, &rawParse) || !strings.Contains(parseErr.Error(), "bad.fl:1:") || !strings.Contains(parseErr.Error(), "^") {
			t.Fatalf("unexpected parse error: %v", parseErr)
		}
	})

	t.Run("MaxInitSteps and MaxInitAllocBytes bound constant init", func(t *testing.T) {
		stepsSource := `TOTAL = 1 + 2 + 3 + 4 + 5 + 6
def handle(request):
    return next()
`
		if _, err := filterlang.Compile("init.fl", stepsSource, filterlang.CompileOptions{MaxInitSteps: 5}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("MaxInitSteps error = %v, want ErrBudgetExceeded", err)
		}

		allocSource := `BIG = "0123456789abcdef" + "0123456789abcdef"
def handle(request):
    return next()
`
		if _, err := filterlang.Compile("init.fl", allocSource, filterlang.CompileOptions{MaxInitAllocBytes: 16}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("MaxInitAllocBytes error = %v, want ErrBudgetExceeded", err)
		}
	})
}

func TestProgramEvalConcurrent(t *testing.T) {
	program := mustCompile(t, `REPO_PATTERN = re_compile(r"^/(?P<repo>[^/]+)$")
OWNER_TEMPLATE = path_template("/owners/{user}")
STATIC_RESPONSE = respond(200, "static", {"X-Mode": "const"})

def handle(request):
    if request.path == "/static":
        return STATIC_RESPONSE
    owner = OWNER_TEMPLATE.match(request.path)
    if owner is not None:
        user = owner.named("user")
        if user is not None:
            return redirect(302, f"https://github.com/{url_path_escape(user)}")
    matched = REPO_PATTERN.match(request.path)
    if matched is not None:
        repo = matched.named("repo")
        if repo is not None:
            return redirect(302, f"https://github.com/kubernetes/{url_path_escape(repo)}")
    return next()
`)

	const goroutines = 32
	const iterations = 100
	var waitGroup sync.WaitGroup
	errorsChannel := make(chan error, goroutines)

	for worker := range goroutines {
		waitGroup.Add(1)
		go func(id int) {
			defer waitGroup.Done()
			for step := range iterations {
				switch (id + step) % 4 {
				case 0:
					action, err := program.Eval(filterlang.Request{Path: "/static"}, filterlang.EvalLimits{})
					if err != nil || action.Body != "static" || action.Headers["X-Mode"] != "const" {
						errorsChannel <- fmt.Errorf("static mismatch: action=%+v err=%v", action, err)
						return
					}
					action.Headers["X-Mode"] = "mutated"
				case 1:
					action, err := program.Eval(filterlang.Request{Path: fmt.Sprintf("/owners/user-%d", id)}, filterlang.EvalLimits{})
					want := fmt.Sprintf("https://github.com/user-%d", id)
					if err != nil || action.Kind != filterlang.ActionRedirect || action.Location != want {
						errorsChannel <- fmt.Errorf("owner mismatch: action=%+v want=%q err=%v", action, want, err)
						return
					}
				case 2:
					action, err := program.Eval(filterlang.Request{Path: fmt.Sprintf("/repo-%d", id)}, filterlang.EvalLimits{})
					want := fmt.Sprintf("https://github.com/kubernetes/repo-%d", id)
					if err != nil || action.Kind != filterlang.ActionRedirect || action.Location != want {
						errorsChannel <- fmt.Errorf("repo mismatch: action=%+v want=%q err=%v", action, want, err)
						return
					}
				default:
					action, err := program.Eval(filterlang.Request{Path: "/a/b/c"}, filterlang.EvalLimits{})
					if err != nil || action.Kind != filterlang.ActionNext {
						errorsChannel <- fmt.Errorf("next mismatch: action=%+v err=%v", action, err)
						return
					}
				}
			}
		}(worker)
	}
	waitGroup.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		t.Fatal(err)
	}
}
