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
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/pathtemplate"
)

var (
	benchmarkActionSink filterlang.Action

	goGitRepoPattern     = regexp.MustCompile(`^/(?P<repo>[^/]+)/?$`)
	goGitFilePattern     = regexp.MustCompile(`^/(?P<repo>[^/]+)/(?P<path>.+)$`)
	goOwnersTemplate     = mustParsePathTemplate("/owners/{user}")
	goReleaseTemplate    = mustParsePathTemplate("/{version}/{section}")
	goSBOMPattern        = regexp.MustCompile(`^/(?P<version>[^/]+)/release(?P<extension>\.sig|\.cert)?$`)
	goGoGetPattern       = regexp.MustCompile(`^/(?P<repo>[^/]+)(?:/.*)?$`)
	goShortLinkRedirects = [][2]string{
		{"/b", "https://github.com/kubernetes/kubernetes/issues"},
		{"/pr", "https://github.com/kubernetes/kubernetes/pulls"},
	}
)

func mustParsePathTemplate(pattern string) *pathtemplate.Template {
	parsed, err := pathtemplate.Parse(pattern)
	if err != nil {
		panic(err)
	}
	return parsed
}

func escapeSegmentsGo(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func queryValueGo(request filterlang.Request, key string) (string, bool) {
	if request.Query != nil {
		value, ok := request.Query[key]
		return value, ok
	}
	if request.RawQuery == "" {
		return "", false
	}
	values := (&url.URL{RawQuery: request.RawQuery}).Query()
	first, ok := values[key]
	if !ok || len(first) == 0 {
		return "", false
	}
	return first[0], true
}

// evalK8sRedirectorGo mirrors the k8s.io filterlang script in handwritten Go
// for apples-to-apples latency and allocation benchmarks.
func evalK8sRedirectorGo(request filterlang.Request) filterlang.Action {
	nextAction := filterlang.Action{Kind: filterlang.ActionNext}
	switch strings.ToLower(strings.TrimSpace(request.Host)) {
	case "k8s.io":
		if goGet, ok := queryValueGo(request, "go-get"); !ok || goGet != "1" {
			return nextAction
		}
		match := goGoGetPattern.FindStringSubmatch(request.Path)
		if match == nil {
			return nextAction
		}
		safeRepo := html.EscapeString(match[1])
		return filterlang.Action{
			Kind: filterlang.ActionRespond, Status: 200,
			Body:    `<!DOCTYPE html><html><head><meta name="go-import" content="k8s.io/` + safeRepo + ` git https://github.com/kubernetes/` + safeRepo + `"></head><body></body></html>`,
			Headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
		}
	case "git.k8s.io":
		if goGet, ok := queryValueGo(request, "go-get"); ok && goGet == "1" {
			return nextAction
		}
		if match := goGitRepoPattern.FindStringSubmatch(request.Path); match != nil {
			return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://github.com/kubernetes/" + url.PathEscape(match[1])}
		}
		if match := goGitFilePattern.FindStringSubmatch(request.Path); match != nil {
			return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://github.com/kubernetes/" + url.PathEscape(match[1]) + "/blob/master/" + escapeSegmentsGo(match[2])}
		}
		return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://github.com/kubernetes"}
	case "go.k8s.io":
		for _, entry := range goShortLinkRedirects {
			if request.Path == entry[0] {
				return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: entry[1]}
			}
		}
		if captures, ok := goOwnersTemplate.Match(request.Path); ok {
			return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://cs.k8s.io/?q=" + url.QueryEscape(captures["user"]) + "&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos="}
		}
		return nextAction
	case "rel.k8s.io":
		captures, ok := goReleaseTemplate.Match(request.Path)
		if !ok {
			return nextAction
		}
		releaseNumber, ok := strings.CutPrefix(captures["version"], "v")
		if !ok {
			return nextAction
		}
		queryPart := ""
		if len(request.RawQuery) > 0 {
			queryPart = "?" + request.RawQuery
		}
		return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://github.com/kubernetes/sig-release/tree/master/releases/release-" + url.PathEscape(releaseNumber) + "/links.md" + queryPart + "#" + url.PathEscape(captures["section"])}
	case "sbom.k8s.io":
		match := goSBOMPattern.FindStringSubmatch(request.Path)
		if match == nil {
			return nextAction
		}
		return filterlang.Action{Kind: filterlang.ActionRedirect, Status: 302, Location: "https://dl.k8s.io/release/" + url.PathEscape(match[1]) + "/kubernetes-release.spdx" + match[2]}
	default:
		return nextAction
	}
}

func BenchmarkK8sRedirector(b *testing.B) {
	program, err := filterlang.Compile("design.md/k8s-io", loadK8sRedirectorScript(b), filterlang.CompileOptions{})
	if err != nil {
		b.Fatalf("Compile(k8s.io) failed: %v", err)
	}
	cases := []struct {
		name    string
		request filterlang.Request
	}{
		{"git.k8s.io", filterlang.Request{Method: "GET", Scheme: "https", Host: "git.k8s.io", Path: "/kubernetes/cmd/kubelet/kubelet.go"}},
		{"go.k8s.io", filterlang.Request{Method: "GET", Scheme: "https", Host: "go.k8s.io", Path: "/owners/alice"}},
		{"rel.k8s.io", filterlang.Request{Method: "GET", Scheme: "https", Host: "rel.k8s.io", Path: "/v1.32/retro", RawQuery: "plain=1"}},
		{"sbom.k8s.io", filterlang.Request{Method: "GET", Scheme: "https", Host: "sbom.k8s.io", Path: "/v1.32.0/release.sig"}},
		{"k8s.io_go_get", filterlang.Request{Method: "GET", Scheme: "https", Host: "k8s.io", Path: "/client-go", RawQuery: "go-get=1", Query: map[string]string{"go-get": "1"}}},
		{"miss_next", filterlang.Request{Method: "GET", Scheme: "https", Host: "example.com", Path: "/healthz"}},
	}
	for _, benchmarkCase := range cases {
		b.Run(benchmarkCase.name+"/filterlang", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				action, evalErr := program.Eval(benchmarkCase.request, filterlang.EvalLimits{})
				if evalErr != nil {
					b.Fatalf("Eval failed: %v", evalErr)
				}
				benchmarkActionSink = action
			}
		})
		b.Run(benchmarkCase.name+"/go", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				benchmarkActionSink = evalK8sRedirectorGo(benchmarkCase.request)
			}
		})
	}
}
