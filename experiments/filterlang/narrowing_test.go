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
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func queryGet(key string) filterlang.Expression {
	return call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral(key))
}

func TestNarrowingValidCases(t *testing.T) {
	cases := []struct {
		name   string
		module *filterlang.Module
	}{
		{
			name: "if is not None and else branches",
			module: moduleOf(handleFunction(
				assign("target", queryGet("target")),
				&filterlang.IfStatement{
					Branches: []filterlang.IfBranch{
						{
							Condition: binary(filterlang.BinaryIsNot, identifier("target"), noneLiteral()),
							Body:      []filterlang.Statement{returnStatement(call(identifier("redirect"), intLiteral(302), call(identifier("url_query_escape"), identifier("target"))))},
						},
					},
					Else: []filterlang.Statement{
						returnStatement(call(identifier("next"))),
					},
				},
			)),
		},
		{
			name: "if is None narrows elif condition and else branch",
			module: moduleOf(handleFunction(
				assign("value", queryGet("value")),
				&filterlang.IfStatement{
					Branches: []filterlang.IfBranch{
						{
							Condition: binary(filterlang.BinaryIs, identifier("value"), noneLiteral()),
							Body:      []filterlang.Statement{returnStatement(call(identifier("next")))},
						},
						{
							Condition: binary(filterlang.BinaryEqual, identifier("value"), stringLiteral("1")),
							Body:      []filterlang.Statement{returnStatement(call(identifier("redirect"), intLiteral(302), stringLiteral("/one")))},
						},
					},
					Else: []filterlang.Statement{
						returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
					},
				},
			)),
		},
		{
			name: "early-exit guard narrows fallthrough via return",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "PAT", Value: call(identifier("re_compile"), stringLiteral("^/(?P<repo>[^/]+)$"))},
				handleFunction(
					assign("match", call(attribute(identifier("PAT"), "match"), attribute(identifier("request"), "path"))),
					ifThen(binary(filterlang.BinaryIs, identifier("match"), noneLiteral()), returnStatement(call(identifier("next")))),
					assign("repo", call(attribute(identifier("match"), "named"), stringLiteral("repo"))),
					ifThen(binary(filterlang.BinaryIs, identifier("repo"), noneLiteral()), returnStatement(call(identifier("next")))),
					returnStatement(call(identifier("redirect"), intLiteral(302), call(identifier("url_path_escape"), identifier("repo")))),
				),
			),
		},
		{
			name: "early-exit guard narrows inside loop via continue and break",
			module: moduleOf(handleFunction(
				&filterlang.ForStatement{
					Targets:  []string{"index"},
					Iterable: call(identifier("range"), intLiteral(3)),
					Body: []filterlang.Statement{
						assign("first", queryGet("first")),
						ifThen(binary(filterlang.BinaryIs, identifier("first"), noneLiteral()), &filterlang.ContinueStatement{}),
						assign("second", queryGet("second")),
						ifThen(binary(filterlang.BinaryIs, identifier("second"), noneLiteral()), &filterlang.BreakStatement{}),
						assign("combined", binary(filterlang.BinaryAdd, identifier("first"), identifier("second"))),
						ifThen(binary(filterlang.BinaryGreater, call(identifier("len"), identifier("combined")), intLiteral(0)), returnStatement(call(identifier("redirect"), intLiteral(302), identifier("combined")))),
					},
				},
				returnStatement(call(identifier("next"))),
			)),
		},
		{
			name: "compound and short-circuit narrows RHS and then branch",
			module: moduleOf(handleFunction(
				assign("goGet", queryGet("go-get")),
				ifThen(
					binary(filterlang.BinaryAnd, binary(filterlang.BinaryIsNot, identifier("goGet"), noneLiteral()), binary(filterlang.BinaryEqual, identifier("goGet"), stringLiteral("1"))),
					returnStatement(call(identifier("redirect"), intLiteral(302), identifier("goGet"))),
				),
				returnStatement(call(identifier("next"))),
			)),
		},
		{
			name: "compound or short-circuit narrows RHS and post-guard",
			module: moduleOf(handleFunction(
				assign("goGet", queryGet("go-get")),
				ifThen(
					binary(filterlang.BinaryOr, binary(filterlang.BinaryIs, identifier("goGet"), noneLiteral()), binary(filterlang.BinaryNotEqual, identifier("goGet"), stringLiteral("1"))),
					returnStatement(call(identifier("next"))),
				),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("goGet"))),
			)),
		},
		{
			name: "compound or guard narrows multiple variables",
			module: moduleOf(handleFunction(
				assign("first", queryGet("a")),
				assign("second", queryGet("b")),
				ifThen(
					binary(filterlang.BinaryOr, binary(filterlang.BinaryIs, identifier("first"), noneLiteral()), binary(filterlang.BinaryIs, identifier("second"), noneLiteral())),
					returnStatement(call(identifier("next"))),
				),
				returnStatement(call(identifier("redirect"), intLiteral(302), binary(filterlang.BinaryAdd, identifier("first"), identifier("second")))),
			)),
		},
		{
			name: "not over compound or narrows then branch",
			module: moduleOf(handleFunction(
				assign("first", queryGet("a")),
				assign("second", queryGet("b")),
				ifThen(
					unary(filterlang.UnaryNot, binary(filterlang.BinaryOr, binary(filterlang.BinaryIs, identifier("first"), noneLiteral()), binary(filterlang.BinaryIs, identifier("second"), noneLiteral()))),
					returnStatement(call(identifier("redirect"), intLiteral(302), binary(filterlang.BinaryAdd, identifier("first"), identifier("second")))),
				),
				returnStatement(call(identifier("next"))),
			)),
		},
		{
			name: "while is not None narrows body and while is None narrows post-loop",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				&filterlang.WhileStatement{
					Condition: binary(filterlang.BinaryIsNot, identifier("value"), noneLiteral()),
					Body: []filterlang.Statement{
						assign("value", call(attribute(identifier("value"), "strip_prefix"), stringLiteral("/"))),
					},
				},
				assign("ready", queryGet("y")),
				&filterlang.WhileStatement{
					Condition: binary(filterlang.BinaryIs, identifier("ready"), noneLiteral()),
					Body: []filterlang.Statement{
						assign("ready", queryGet("z")),
					},
				},
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("ready"))),
			)),
		},
		{
			name: "rebinding None branch to non-null narrows after merge",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), assign("value", stringLiteral("/default"))),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
			)),
		},
		{
			name: "pre-loop narrowing preserved when variable is not reassigned in loop",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				&filterlang.ForStatement{
					Targets:  []string{"index"},
					Iterable: call(identifier("range"), intLiteral(3)),
					Body: []filterlang.Statement{
						assign("escaped", call(identifier("url_path_escape"), identifier("value"))),
						ifThen(binary(filterlang.BinaryEqual, identifier("escaped"), stringLiteral("stop")), &filterlang.BreakStatement{}),
					},
				},
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
			)),
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := filterlang.Check(testCase.module); err != nil {
				t.Fatalf("Check() unexpected error: %v", err)
			}
		})
	}
}

func TestNarrowingInvalidCases(t *testing.T) {
	cases := []struct {
		name        string
		module      *filterlang.Module
		wantMessage string
	}{
		{
			name: "else of is not None narrows to None",
			module: moduleOf(handleFunction(
				assign("value", queryGet("x")),
				&filterlang.IfStatement{
					Branches: []filterlang.IfBranch{
						{
							Condition: binary(filterlang.BinaryIsNot, identifier("value"), noneLiteral()),
							Body:      []filterlang.Statement{returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value")))},
						},
					},
					Else: []filterlang.Statement{
						returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
					},
				},
			)),
			wantMessage: "requires str, got None",
		},
		{
			name: "compound and does not narrow fallthrough after early exit",
			module: moduleOf(handleFunction(
				assign("goGet", queryGet("go-get")),
				ifThen(
					binary(filterlang.BinaryAnd, binary(filterlang.BinaryIsNot, identifier("goGet"), noneLiteral()), binary(filterlang.BinaryEqual, identifier("goGet"), stringLiteral("1"))),
					returnStatement(call(identifier("next"))),
				),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("goGet"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "compound or does not narrow then branch",
			module: moduleOf(handleFunction(
				assign("goGet", queryGet("go-get")),
				ifThen(
					binary(filterlang.BinaryOr, binary(filterlang.BinaryIs, identifier("goGet"), noneLiteral()), binary(filterlang.BinaryNotEqual, identifier("goGet"), stringLiteral("1"))),
					returnStatement(call(identifier("redirect"), intLiteral(302), identifier("goGet"))),
				),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "rebinding narrowed local to nullable invalidates narrowing",
			module: moduleOf(handleFunction(
				assign("value", queryGet("a")),
				ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				assign("value", queryGet("b")),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "rebinding inside while invalidates pre-loop narrowing on back-edge",
			module: moduleOf(handleFunction(
				assign("value", queryGet("a")),
				ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				&filterlang.WhileStatement{
					Condition: boolLiteral(true),
					Body: []filterlang.Statement{
						assign("escaped", call(identifier("url_path_escape"), identifier("value"))),
						assign("value", queryGet("b")),
						ifThen(binary(filterlang.BinaryEqual, identifier("escaped"), stringLiteral("")), &filterlang.BreakStatement{}),
					},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "rebinding inside nested loop invalidates outer pre-loop narrowing",
			module: moduleOf(handleFunction(
				assign("value", queryGet("a")),
				ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), returnStatement(call(identifier("next")))),
				&filterlang.ForStatement{
					Targets:  []string{"outer"},
					Iterable: call(identifier("range"), intLiteral(2)),
					Body: []filterlang.Statement{
						assign("escaped", call(identifier("url_path_escape"), identifier("value"))),
						&filterlang.ForStatement{
							Targets:  []string{"inner"},
							Iterable: call(identifier("range"), intLiteral(2)),
							Body:     []filterlang.Statement{assign("value", queryGet("b"))},
						},
						ifThen(binary(filterlang.BinaryEqual, identifier("escaped"), stringLiteral("")), &filterlang.BreakStatement{}),
					},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "while break merges narrowed None with non-null into nullable",
			module: moduleOf(handleFunction(
				assign("value", queryGet("a")),
				&filterlang.WhileStatement{
					Condition: binary(filterlang.BinaryIs, identifier("value"), noneLiteral()),
					Body: []filterlang.Statement{
						ifThen(binary(filterlang.BinaryEqual, attribute(identifier("request"), "path"), stringLiteral("/")), &filterlang.BreakStatement{}),
						assign("value", queryGet("b")),
					},
				},
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("value"))),
			)),
			wantMessage: "requires str, got str | None",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Check(testCase.module)
			if err == nil {
				t.Fatalf("Check() succeeded, want error containing %q", testCase.wantMessage)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("Check() error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}
}

func TestNarrowingPolymorphicHelpers(t *testing.T) {
	unwrapIfNotNone := functionDeclaration("unwrap_or", []filterlang.Parameter{parameter("value", nil), parameter("fallback", nil)},
		ifThen(binary(filterlang.BinaryIsNot, identifier("value"), noneLiteral()), returnStatement(identifier("value"))),
		returnStatement(identifier("fallback")),
	)
	unwrapGuard := functionDeclaration("unwrap_or_guard", []filterlang.Parameter{parameter("value", nil), parameter("fallback", nil)},
		ifThen(binary(filterlang.BinaryIs, identifier("value"), noneLiteral()), returnStatement(identifier("fallback"))),
		returnStatement(identifier("value")),
	)
	captureHelper := functionDeclaration("capture", []filterlang.Parameter{parameter("match", nil), parameter("name", nil)},
		ifThen(binary(filterlang.BinaryIs, identifier("match"), noneLiteral()), returnStatement(noneLiteral())),
		returnStatement(call(attribute(identifier("match"), "named"), identifier("name"))),
	)

	unwrappedString := call(identifier("unwrap_or"), queryGet("ext"), stringLiteral(""))
	unwrappedInt := call(identifier("unwrap_or_guard"), noneLiteral(), intLiteral(302))
	captured := call(identifier("capture"), call(attribute(identifier("PAT"), "match"), attribute(identifier("request"), "path")), stringLiteral("repo"))

	module := moduleOf(
		&filterlang.ConstantDeclaration{Name: "PAT", Value: call(identifier("re_compile"), stringLiteral("^/(?P<repo>[^/]+)$"))},
		unwrapIfNotNone,
		unwrapGuard,
		captureHelper,
		handleFunction(
			assign("suffix", unwrappedString),
			assign("status", unwrappedInt),
			assign("repo", captured),
			ifThen(binary(filterlang.BinaryIs, identifier("repo"), noneLiteral()), returnStatement(call(identifier("next")))),
			returnStatement(call(identifier("redirect"), identifier("status"), binary(filterlang.BinaryAdd, identifier("repo"), identifier("suffix")))),
		),
	)

	result, err := filterlang.Check(module)
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	for _, name := range []string{"unwrap_or", "unwrap_or_guard"} {
		scheme := result.Functions[name]
		if len(scheme.Variables) != 1 || !scheme.Variables[0].NonNullable {
			t.Fatalf("%s variables = %+v, want 1 non-nullable variable", name, scheme.Variables)
		}
		functionType, ok := scheme.Body.(*filterlang.Function)
		if !ok || len(functionType.Parameters) != 2 {
			t.Fatalf("%s body = %v, want 2-arg function", name, scheme.Body)
		}
		nullableParam, ok := functionType.Parameters[0].(*filterlang.Nullable)
		if !ok || nullableParam.Inner.String() != functionType.Parameters[1].String() || functionType.Return.String() != functionType.Parameters[1].String() {
			t.Errorf("%s signature = %s, want (?a | None, ?a) -> ?a", name, functionType)
		}
	}
	if got := result.Functions["capture"].Body.String(); got != "(const Match | None, str) -> str | None" {
		t.Errorf("capture = %q, want (const Match | None, str) -> str | None", got)
	}
	if got := result.Expressions[unwrappedString].String(); got != "str" {
		t.Errorf("unwrap_or string call = %q, want str", got)
	}
	if got := result.Expressions[unwrappedInt].String(); got != "int" {
		t.Errorf("unwrap_or_guard int call = %q, want int", got)
	}
}
