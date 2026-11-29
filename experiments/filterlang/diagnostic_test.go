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
	"errors"
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func TestDiagnosticFormat(t *testing.T) {
	source := `def handle(request):
    target = request.query.get("target")
    return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")`

	diagnostic := filterlang.Diagnostic{
		Span: filterlang.Span{
			Start: filterlang.Position{Line: 3, Column: 67},
			End:   filterlang.Position{Line: 3, Column: 73},
		},
		Message: "type error: cannot pass 'str | None' to parameter 'value' of type 'str'",
		Hint:    "narrow 'target' first with 'if target is not None:'",
	}

	want := `HTTPRoute/default/go-k8s-io:3:67: type error: cannot pass 'str | None' to parameter 'value' of type 'str'
  3 |     return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")
    |                                                                   ^^^^^^
  hint: narrow 'target' first with 'if target is not None:'`

	if got := diagnostic.Format("HTTPRoute/default/go-k8s-io", source); got != want {
		t.Errorf("Diagnostic.Format() mismatch:\ngot:\n%s\n\nwant:\n%s", got, want)
	}

	t.Run("multi-line span, empty span, multi-digit line, and missing source", func(t *testing.T) {
		lines := make([]string, 12)
		for i := range lines {
			lines[i] = "pass"
		}
		lines[9] = "    alpha = beta"
		multiSource := strings.Join(lines, "\n")

		multiLine := filterlang.Diagnostic{
			Span: filterlang.Span{
				Start: filterlang.Position{Line: 10, Column: 13},
				End:   filterlang.Position{Line: 11, Column: 3},
			},
			Message: "type error: bad expression",
		}
		wantMulti := `script.fl:10:13: type error: bad expression
  10 |     alpha = beta
     |             ^^^^`
		if got := multiLine.Format("script.fl", multiSource); got != wantMulti {
			t.Errorf("multi-line Format() =\n%s\nwant:\n%s", got, wantMulti)
		}

		emptySpan := filterlang.Diagnostic{
			Span: filterlang.Span{
				Start: filterlang.Position{Line: 10, Column: 5},
				End:   filterlang.Position{Line: 10, Column: 5},
			},
			Message: "unexpected token",
		}
		wantEmpty := `script.fl:10:5: unexpected token
  10 |     alpha = beta
     |     ^`
		if got := emptySpan.Format("script.fl", multiSource); got != wantEmpty {
			t.Errorf("empty-span Format() =\n%s\nwant:\n%s", got, wantEmpty)
		}

		noSource := filterlang.Diagnostic{
			Span:    filterlang.Span{Start: filterlang.Position{Line: 2, Column: 4}, End: filterlang.Position{Line: 2, Column: 7}},
			Message: "type error: boom",
			Hint:    "fix it",
		}
		wantNoSource := `script.fl:2:4: type error: boom
  hint: fix it`
		if got := noSource.Format("script.fl", ""); got != wantNoSource {
			t.Errorf("no-source Format() =\n%s\nwant:\n%s", got, wantNoSource)
		}
	})

	t.Run("UTF-8 runes and CRLF line endings", func(t *testing.T) {
		utf8Source := "# résumé\r\n" + `    x = "é" + target` + "\r\n"
		diagnostic := filterlang.Diagnostic{
			Span: filterlang.Span{
				Start: filterlang.Position{Line: 2, Column: 15},
				End:   filterlang.Position{Line: 2, Column: 21},
			},
			Message: "type error: mismatch",
		}
		wantUTF8 := `utf8.fl:2:15: type error: mismatch
  2 |     x = "é" + target
    |               ^^^^^^`
		if got := diagnostic.Format("utf8.fl", utf8Source); got != wantUTF8 {
			t.Errorf("UTF-8 CRLF Format() =\n%s\nwant:\n%s", got, wantUTF8)
		}
	})

	t.Run("FormatError falls back for plain errors", func(t *testing.T) {
		if got := filterlang.FormatError("script.fl", source, errors.New("boom")); got != "script.fl: boom" {
			t.Errorf("FormatError() = %q, want %q", got, "script.fl: boom")
		}
		if got := filterlang.FormatError("", source, nil); got != "" {
			t.Errorf("FormatError(nil) = %q, want empty", got)
		}
	})
}

func TestCheckDiagnosticHints(t *testing.T) {
	source := `def handle(request):
    target = request.query.get("target")
    return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")`

	targetIdentifier := &filterlang.IdentifierExpression{
		Name: "target",
		Span: filterlang.Span{
			Start: filterlang.Position{Line: 3, Column: 67},
			End:   filterlang.Position{Line: 3, Column: 73},
		},
	}
	module := moduleOf(handleFunction(
		assign("target", queryGet("target")),
		returnStatement(call(identifier("redirect"), intLiteral(302), &filterlang.FStringExpression{
			Parts: []filterlang.Expression{
				stringLiteral("https://cs.k8s.io/?q="),
				call(identifier("url_query_escape"), targetIdentifier),
			},
		})),
	))

	_, err := filterlang.Check(module)
	if err == nil {
		t.Fatal("Check() succeeded, want error")
	}
	formatted := filterlang.FormatError("HTTPRoute/default/go-k8s-io", source, err)
	want := `HTTPRoute/default/go-k8s-io:3:67: type error: argument 1 to "url_query_escape" requires str, got str | None
  3 |     return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")
    |                                                                   ^^^^^^
  hint: narrow 'target' first with 'if target is not None:'`
	if formatted != want {
		t.Errorf("FormatError() mismatch:\ngot:\n%s\n\nwant:\n%s", formatted, want)
	}

	hintCases := []struct {
		name     string
		module   *filterlang.Module
		wantHint string
	}{
		{
			name: "unbound nullable expression passed to parameter",
			module: moduleOf(handleFunction(
				returnStatement(call(identifier("redirect"), intLiteral(302), queryGet("target"))),
			)),
			wantHint: "bind the value to a local variable and narrow it with 'if x is not None:'",
		},
		{
			name: "method call on nullable Match local",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "PAT", Value: call(identifier("re_compile"), stringLiteral("^/a$"))},
				handleFunction(
					assign("match", call(attribute(identifier("PAT"), "match"), attribute(identifier("request"), "path"))),
					assign("repo", call(attribute(identifier("match"), "named"), stringLiteral("repo"))),
					returnStatement(call(identifier("next"))),
				),
			),
			wantHint: "narrow 'match' first with 'if match is not None:'",
		},
		{
			name: "equality comparison with None",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				ifThen(binary(filterlang.BinaryEqual, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				returnStatement(call(identifier("next"))),
			)),
			wantHint: "use 'is None' instead of '==' to compare with None",
		},
		{
			name: "inequality comparison with None",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				ifThen(binary(filterlang.BinaryNotEqual, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				returnStatement(call(identifier("next"))),
			)),
			wantHint: "use 'is not None' instead of '!=' to compare with None",
		},
		{
			name: "equality comparison between nullable local and str",
			module: moduleOf(handleFunction(
				assign("goGet", queryGet("go-get")),
				ifThen(binary(filterlang.BinaryEqual, identifier("goGet"), stringLiteral("1")), returnStatement(call(identifier("next")))),
				returnStatement(call(identifier("next"))),
			)),
			wantHint: "narrow 'goGet' first with 'if goGet is not None:'",
		},
		{
			name: "nullable local in if condition",
			module: moduleOf(handleFunction(
				assign("target", queryGet("target")),
				ifThen(identifier("target"), returnStatement(call(identifier("next")))),
				returnStatement(call(identifier("next"))),
			)),
			wantHint: "use 'target is not None' to check for None",
		},
		{
			name: "no misleading hint when inner type still mismatches expected",
			module: moduleOf(handleFunction(
				&filterlang.AssignStatement{Targets: []string{"count"}, Type: &filterlang.NullableType{Inner: namedType("int")}, Value: noneLiteral()},
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("count"))),
			)),
			wantHint: "",
		},
	}

	for _, testCase := range hintCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Check(testCase.module)
			if err == nil {
				t.Fatal("Check() succeeded, want error")
			}
			var typeErr *filterlang.TypeError
			if !errors.As(err, &typeErr) {
				t.Fatalf("Check() error type = %T, want *filterlang.TypeError", err)
			}
			if typeErr.Hint != testCase.wantHint {
				t.Errorf("TypeError.Hint = %q, want %q", typeErr.Hint, testCase.wantHint)
			}
		})
	}
}
