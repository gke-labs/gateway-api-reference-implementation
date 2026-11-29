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
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func FuzzCompileAndEval(f *testing.F) {
	f.Add(loadK8sRedirectorScript(f), "git.k8s.io", "/kubernetes/README.md", "go-get=0")
	f.Add(`def handle(request):
    return next()
`, "k8s.io", "/", "")
	f.Add(`def handle(request):
    while True:
        pass
    return next()
`, "k8s.io", "/", "")
	f.Add(`def recurse(depth):
    return recurse(depth + 1)
def handle(request):
    value = recurse(0)
    return next()
`, "k8s.io", "/", "")
	f.Add(`def handle(request):
    return respond(200, html_escape(request.path), {"X-Path": request.host})
`, "example.com", "/<b>", "")
	f.Add(`X = 1 // 0
def handle(request):
    return next()
`, "", "", "")

	compileOptions := filterlang.CompileOptions{
		MaxSourceBytes: 4096, MaxASTNodes: 512, MaxCompiledPatterns: 16,
		MaxInitSteps: 500, MaxInitAllocBytes: 16 << 10, MaxCollectionLen: 64, MaxStringBytes: 1024,
	}
	evalLimits := filterlang.EvalLimits{
		MaxSteps: 500, MaxCallDepth: 16, MaxRangeLen: 64,
		MaxCollectionLen: 64, MaxStringBytes: 1024, MaxAllocBytes: 16 << 10,
	}

	f.Fuzz(func(t *testing.T, source, host, path, rawQuery string) {
		program, err := filterlang.Compile("fuzz.fl", source, compileOptions)
		if err != nil {
			return
		}
		request := filterlang.Request{
			Method: "GET", Scheme: "https", Host: host, Path: path, RawQuery: rawQuery,
			Headers: map[string]string{"X-Fuzz": host},
		}
		firstAction, firstErr := program.Eval(request, evalLimits)
		secondAction, secondErr := program.Eval(request, evalLimits)
		if (firstErr == nil) != (secondErr == nil) {
			t.Fatalf("non-deterministic Eval error: %v vs %v", firstErr, secondErr)
		}
		if firstErr != nil {
			if firstErr.Error() != secondErr.Error() {
				t.Fatalf("non-deterministic Eval message: %q vs %q", firstErr.Error(), secondErr.Error())
			}
			return
		}
		if !actionsEqual(firstAction, secondAction) {
			t.Fatalf("non-deterministic Eval action: %+v vs %+v", firstAction, secondAction)
		}
		assertActionSafety(t, firstAction, nil)
	})
}

func FuzzRedirectAndHeaderSafety(f *testing.F) {
	const safetyScript = `DIGITS = {"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9}
def parse_status(text):
    negative = False
    rest = text.strip_prefix("-")
    if rest is not None:
        negative = True
        text = rest
    value = 0
    for i in range(len(text)):
        digit = DIGITS.get(text[i:i + 1])
        if digit is None:
            return 302
        value = value * 10 + digit
    if negative:
        return 0 - value
    return value
def handle(request):
    mode = request.query.get("mode")
    status_text = request.query.get("status")
    status = 302
    if status_text is not None:
        status = parse_status(status_text)
    location = request.query.get("location")
    if mode is not None and location is not None:
        if mode == "redirect":
            return redirect(status, location)
        if mode == "escaped_redirect":
            return redirect(status, f"https://github.com/{url_segments_escape(location)}")
    body = request.query.get("body")
    header_name = request.query.get("header_name")
    header_value = request.query.get("header_value")
    if mode is not None and mode == "respond" and body is not None and header_name is not None and header_value is not None:
        return respond(status, body, {header_name: header_value})
    return next()
`
	program, err := filterlang.Compile("safety.fl", safetyScript, filterlang.CompileOptions{})
	if err != nil {
		f.Fatalf("Compile(safetyScript) failed: %v", err)
	}

	carriageReturnLineFeed, lineFeed, nullByte, tab, backslash := string([]byte{0x0d, 0x0a}), string([]byte{0x0a}), string([]byte{0x00}), string([]byte{0x09}), string([]byte{0x5c})
	f.Add(302, "/docs/index", "ok", "Content-Type", "text/plain", "")
	f.Add(301, "https://github.com/kubernetes/kubernetes", "body", "X-Custom", "value", "github.com")
	f.Add(302, "//evil.example/path", "", "Bad Header", "a"+carriageReturnLineFeed+"b", "github.com")
	f.Add(302, "/"+backslash+"evil.example/path", "", "X-Null", "a"+nullByte+"b", "")
	f.Add(302, "/"+tab+"/evil.example", "", "X-Line", "a"+lineFeed+"b", "")
	f.Add(599, "https://github.com@evil.example/x", "err", "X-Token_1", "a"+tab+"b", "github.com")

	f.Fuzz(func(t *testing.T, statusCode int, location, body, headerName, headerValue, allowedHost string) {
		statusString := strconv.Itoa(statusCode)
		var allowedHosts []string
		if trimmed := strings.TrimSpace(allowedHost); trimmed != "" {
			allowedHosts = []string{trimmed}
		}
		limits := filterlang.EvalLimits{AllowedRedirectHosts: allowedHosts}
		for _, mode := range []string{"redirect", "escaped_redirect"} {
			if action, evalErr := program.Eval(filterlang.Request{
				Query: map[string]string{"mode": mode, "status": statusString, "location": location},
			}, limits); evalErr == nil {
				assertActionSafety(t, action, allowedHosts)
			}
		}
		if action, evalErr := program.Eval(filterlang.Request{
			Query: map[string]string{"mode": "respond", "status": statusString, "body": body, "header_name": headerName, "header_value": headerValue},
		}, filterlang.EvalLimits{}); evalErr == nil {
			assertActionSafety(t, action, nil)
		}
	})
}

var forbiddenResponseHeaderBytes = string([]byte{0x0d, 0x0a, 0x00})

func assertActionSafety(t *testing.T, action filterlang.Action, allowedHosts []string) {
	t.Helper()
	switch action.Kind {
	case filterlang.ActionNext:
		return
	case filterlang.ActionRedirect:
		if action.Status != 301 && action.Status != 302 && action.Status != 303 && action.Status != 307 && action.Status != 308 {
			t.Fatalf("unsafe redirect status %d", action.Status)
		}
		for i := range len(action.Location) {
			if action.Location[i] < 0x20 || action.Location[i] == 0x7f {
				t.Fatalf("redirect location %q contains ASCII control byte 0x%02x", action.Location, action.Location[i])
			}
		}
		if strings.HasPrefix(action.Location, "/") {
			if len(action.Location) >= 2 && (action.Location[1] == '/' || action.Location[1] == 0x5c) {
				t.Fatalf("redirect location %q has protocol-relative prefix", action.Location)
			}
			if parsed, err := url.Parse(action.Location); err != nil || parsed.Scheme != "" || parsed.Host != "" {
				t.Fatalf("relative redirect location %q parsed unexpectedly: url=%+v err=%v", action.Location, parsed, err)
			}
			return
		}
		lowerLocation := strings.ToLower(action.Location)
		if !strings.HasPrefix(lowerLocation, "http://") && !strings.HasPrefix(lowerLocation, "https://") {
			t.Fatalf("redirect location %q has disallowed scheme", action.Location)
		}
		parsed, err := url.Parse(action.Location)
		if err != nil || parsed.Hostname() == "" {
			t.Fatalf("absolute redirect location %q failed URL check: err=%v", action.Location, err)
		}
		if len(allowedHosts) > 0 {
			hostname, hostWithPort := strings.ToLower(parsed.Hostname()), strings.ToLower(parsed.Host)
			permitted := false
			for _, allowed := range allowedHosts {
				if normalized := strings.ToLower(strings.TrimSpace(allowed)); hostname == normalized || hostWithPort == normalized {
					permitted = true
					break
				}
			}
			if !permitted {
				t.Fatalf("redirect host %q bypassed AllowedRedirectHosts %v", parsed.Host, allowedHosts)
			}
		}
	case filterlang.ActionRespond:
		if action.Status < 200 || action.Status > 599 {
			t.Fatalf("unsafe respond status %d", action.Status)
		}
		for name, value := range action.Headers {
			if name == "" {
				t.Fatal("empty response header name")
			}
			for i := range len(name) {
				octet := name[i]
				if !((octet >= 'a' && octet <= 'z') || (octet >= 'A' && octet <= 'Z') || (octet >= '0' && octet <= '9') || strings.IndexByte("!#$%&'*+-.^_`|~", octet) >= 0) {
					t.Fatalf("invalid RFC 9110 header name %q", name)
				}
			}
			if strings.ContainsAny(value, forbiddenResponseHeaderBytes) {
				t.Fatalf("response header %q value %q contains CR, LF, or NUL", name, value)
			}
		}
	default:
		t.Fatalf("unexpected ActionKind %q", action.Kind)
	}
}
