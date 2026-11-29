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

func spanAt(line, column int) filterlang.Span {
	return filterlang.Span{
		Start: filterlang.Position{Line: line, Column: column},
		End:   filterlang.Position{Line: line, Column: column + 1},
	}
}

func identifier(name string) *filterlang.IdentifierExpression {
	return &filterlang.IdentifierExpression{Name: name}
}

func stringLiteral(value string) *filterlang.StringLiteral {
	return &filterlang.StringLiteral{Value: value}
}

func intLiteral(value int64) *filterlang.IntLiteral {
	return &filterlang.IntLiteral{Value: value}
}

func boolLiteral(value bool) *filterlang.BoolLiteral {
	return &filterlang.BoolLiteral{Value: value}
}

func noneLiteral() *filterlang.NoneLiteral { return &filterlang.NoneLiteral{} }

func attribute(object filterlang.Expression, name string) *filterlang.AttributeExpression {
	return &filterlang.AttributeExpression{Object: object, Attribute: name}
}

func call(callee filterlang.Expression, arguments ...filterlang.Expression) *filterlang.CallExpression {
	return &filterlang.CallExpression{Callee: callee, Arguments: arguments}
}

func unary(operator filterlang.UnaryOperator, operand filterlang.Expression) *filterlang.UnaryExpression {
	return &filterlang.UnaryExpression{Operator: operator, Operand: operand}
}

func binary(operator filterlang.BinaryOperator, left, right filterlang.Expression) *filterlang.BinaryExpression {
	return &filterlang.BinaryExpression{Operator: operator, Left: left, Right: right}
}

func assign(target string, value filterlang.Expression) *filterlang.AssignStatement {
	return &filterlang.AssignStatement{Targets: []string{target}, Value: value}
}

func returnStatement(value filterlang.Expression) *filterlang.ReturnStatement {
	return &filterlang.ReturnStatement{Value: value}
}

func ifThen(condition filterlang.Expression, body ...filterlang.Statement) *filterlang.IfStatement {
	return &filterlang.IfStatement{
		Branches: []filterlang.IfBranch{{Condition: condition, Body: body}},
	}
}

func parameter(name string, annotation filterlang.TypeAnnotation) filterlang.Parameter {
	return filterlang.Parameter{Name: name, Type: annotation}
}

func namedType(name string) *filterlang.NamedType { return &filterlang.NamedType{Name: name} }

func functionDeclaration(name string, parameters []filterlang.Parameter, body ...filterlang.Statement) *filterlang.FunctionDeclaration {
	return &filterlang.FunctionDeclaration{Name: name, Parameters: parameters, Body: body}
}

func handleFunction(body ...filterlang.Statement) *filterlang.FunctionDeclaration {
	return functionDeclaration("handle", []filterlang.Parameter{parameter("request", nil)}, body...)
}

func moduleOf(declarations ...filterlang.Declaration) *filterlang.Module {
	return &filterlang.Module{Declarations: declarations}
}

func TestCheckInferenceAndHostAPI(t *testing.T) {
	module := moduleOf(
		&filterlang.ConstantDeclaration{Name: "REPO_PATTERN", Value: call(identifier("re_compile"), stringLiteral("^/([a-z]+)$"))},
		&filterlang.ConstantDeclaration{Name: "OWNER_TEMPLATE", Value: call(identifier("path_template"), stringLiteral("/owners/{user}"))},
		&filterlang.ConstantDeclaration{
			Name: "SHORT_LINKS",
			Value: &filterlang.ListLiteral{
				Elements: []filterlang.Expression{
					&filterlang.TupleLiteral{Elements: []filterlang.Expression{stringLiteral("/docs"), stringLiteral("https://example.com/docs")}},
				},
			},
		},
		handleFunction(
			&filterlang.ForStatement{
				Targets:  []string{"path", "target"},
				Iterable: identifier("SHORT_LINKS"),
				Body: []filterlang.Statement{
					ifThen(
						binary(filterlang.BinaryEqual, attribute(identifier("request"), "path"), identifier("path")),
						returnStatement(call(identifier("redirect"), intLiteral(302), identifier("target"))),
					),
				},
			},
			assign("headers", &filterlang.DictLiteral{
				Entries: []filterlang.DictEntry{{Key: stringLiteral("content-type"), Value: stringLiteral("text/plain")}},
			}),
			assign("prefix", &filterlang.SliceExpression{Object: attribute(identifier("request"), "path"), Start: intLiteral(0), End: intLiteral(1)}),
			assign("escaped", &filterlang.FStringExpression{
				Parts: []filterlang.Expression{
					stringLiteral("https://"),
					call(attribute(attribute(identifier("request"), "host"), "lower")),
					call(identifier("url_segments_escape"), identifier("prefix")),
					call(identifier("str"), unary(filterlang.UnaryNegate, binary(filterlang.BinaryFloorDivide, intLiteral(10), intLiteral(2)))),
				},
			}),
			assign("regexMatch", call(attribute(identifier("REPO_PATTERN"), "match"), attribute(identifier("request"), "path"))),
			assign("templateMatch", call(attribute(identifier("OWNER_TEMPLATE"), "match"), attribute(identifier("request"), "path"))),
			assign("index", intLiteral(0)),
			&filterlang.WhileStatement{
				Condition: binary(filterlang.BinaryLess, identifier("index"), call(identifier("len"), call(attribute(attribute(identifier("request"), "path"), "split"), stringLiteral("/")))),
				Body: []filterlang.Statement{
					assign("index", binary(filterlang.BinaryAdd, identifier("index"), intLiteral(1))),
					&filterlang.IfStatement{
						Branches: []filterlang.IfBranch{
							{Condition: binary(filterlang.BinaryEqual, identifier("index"), intLiteral(1)), Body: []filterlang.Statement{&filterlang.ContinueStatement{}}},
						},
						Else: []filterlang.Statement{&filterlang.PassStatement{}},
					},
					&filterlang.BreakStatement{},
				},
			},
			&filterlang.IfStatement{
				Branches: []filterlang.IfBranch{
					{
						Condition: binary(filterlang.BinaryAnd,
							unary(filterlang.UnaryNot, binary(filterlang.BinaryIs, identifier("regexMatch"), noneLiteral())),
							binary(filterlang.BinaryIs, identifier("templateMatch"), noneLiteral()),
						),
						Body: []filterlang.Statement{returnStatement(call(identifier("respond"), intLiteral(200), identifier("escaped"), identifier("headers")))},
					},
					{
						Condition: call(attribute(attribute(identifier("request"), "path"), "startswith"), stringLiteral("/health")),
						Body:      []filterlang.Statement{returnStatement(call(identifier("respond"), intLiteral(200), stringLiteral("ok"), noneLiteral()))},
					},
				},
				Else: []filterlang.Statement{returnStatement(call(identifier("next")))},
			},
		),
	)

	result, err := filterlang.Check(module)
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	wantConstants := map[string]string{
		"REPO_PATTERN":   "Regex",
		"OWNER_TEMPLATE": "PathTemplate",
		"SHORT_LINKS":    "list[tuple[str, str]]",
	}
	for name, want := range wantConstants {
		if got := result.Constants[name].String(); got != want {
			t.Errorf("Constants[%q] = %q, want %q", name, got, want)
		}
	}
	if got := result.Functions["handle"].Body.String(); got != "(Request) -> Action" {
		t.Errorf("Functions[handle] = %q, want (Request) -> Action", got)
	}
}

func TestCheckSCCLetPolymorphism(t *testing.T) {
	// Declare handle before unwrap_or and mutual recursion helpers to verify
	// call-graph SCC topological ordering checks callees before callers.
	stringCall := call(identifier("unwrap_or"), call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral("name")), stringLiteral("guest"))
	intCall := call(identifier("unwrap_or"), noneLiteral(), intLiteral(42))
	chooseString := call(identifier("choose"), boolLiteral(true), stringLiteral("a"), stringLiteral("b"))
	chooseInt := call(identifier("choose"), boolLiteral(false), intLiteral(1), intLiteral(2))

	unwrapOr := functionDeclaration("unwrap_or", []filterlang.Parameter{parameter("value", nil), parameter("fallback", nil)},
		ifThen(binary(filterlang.BinaryIsNot, identifier("value"), noneLiteral()), returnStatement(identifier("value"))),
		returnStatement(identifier("fallback")),
	)
	module := moduleOf(
		handleFunction(
			assign("first", stringCall),
			assign("second", intCall),
			assign("pickedString", chooseString),
			assign("pickedInt", chooseInt),
			ifThen(
				binary(filterlang.BinaryAnd, call(identifier("is_even"), intLiteral(4)), binary(filterlang.BinaryGreater, identifier("pickedInt"), intLiteral(0))),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("pickedString"))),
			),
			ifThen(
				binary(filterlang.BinaryOr, binary(filterlang.BinaryIsNot, identifier("first"), noneLiteral()), binary(filterlang.BinaryIsNot, identifier("second"), noneLiteral())),
				returnStatement(call(identifier("next"))),
			),
			returnStatement(call(identifier("next"))),
		),
		unwrapOr,
		functionDeclaration("choose", []filterlang.Parameter{parameter("flag", nil), parameter("left", nil), parameter("right", nil)},
			&filterlang.IfStatement{
				Branches: []filterlang.IfBranch{{Condition: identifier("flag"), Body: []filterlang.Statement{returnStatement(identifier("left"))}}},
				Else:     []filterlang.Statement{returnStatement(identifier("right"))},
			},
		),
		functionDeclaration("is_even", []filterlang.Parameter{parameter("number", nil)},
			ifThen(binary(filterlang.BinaryEqual, identifier("number"), intLiteral(0)), returnStatement(boolLiteral(true))),
			returnStatement(call(identifier("is_odd"), binary(filterlang.BinarySubtract, identifier("number"), intLiteral(1)))),
		),
		functionDeclaration("is_odd", []filterlang.Parameter{parameter("number", nil)},
			ifThen(binary(filterlang.BinaryEqual, identifier("number"), intLiteral(0)), returnStatement(boolLiteral(false))),
			returnStatement(call(identifier("is_even"), binary(filterlang.BinarySubtract, identifier("number"), intLiteral(1)))),
		),
	)

	result, err := filterlang.Check(module)
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	if len(result.Functions["unwrap_or"].Variables) != 1 || !result.Functions["unwrap_or"].Variables[0].NonNullable {
		t.Fatalf("unwrap_or quantified variables = %+v, want 1 non-nullable variable", result.Functions["unwrap_or"].Variables)
	}
	for expression, want := range map[filterlang.Expression]string{
		stringCall:   "str | None",
		intCall:      "int | None",
		chooseString: "str",
		chooseInt:    "int",
	} {
		if got := result.Expressions[expression].String(); got != want {
			t.Errorf("expression type = %q, want %q", got, want)
		}
	}
	for _, name := range []string{"is_even", "is_odd"} {
		if got := result.Functions[name].Body.String(); got != "(int) -> bool" {
			t.Errorf("%s = %q, want (int) -> bool", name, got)
		}
	}

	// Non-nullable fallback constraint on unwrap_or must reject None fallback.
	badModule := moduleOf(unwrapOr, handleFunction(
		assign("bad", call(identifier("unwrap_or"), noneLiteral(), noneLiteral())),
		returnStatement(call(identifier("next"))),
	))
	if _, err := filterlang.Check(badModule); err == nil {
		t.Fatal("Check() accepted unwrap_or(None, None), want error")
	}
}

func TestCheckDeferredOverloads(t *testing.T) {
	t.Run("deferred constraints resolve once constrained before generalization", func(t *testing.T) {
		lookup := functionDeclaration("lookup_query", []filterlang.Parameter{parameter("mapping", nil), parameter("pattern", nil)},
			assign("entry", call(attribute(identifier("mapping"), "get"), stringLiteral("key"))),
			assign("matched", call(attribute(identifier("pattern"), "match"), stringLiteral("/a"))),
			ifThen(binary(filterlang.BinaryIsNot, identifier("matched"), noneLiteral()), returnStatement(identifier("entry"))),
			returnStatement(identifier("entry")),
		)
		module := moduleOf(
			functionDeclaration("inspect_text", []filterlang.Parameter{parameter("first", nil), parameter("second", nil)},
				assign("size", call(identifier("len"), identifier("first"))),
				assign("combined", binary(filterlang.BinaryAdd, identifier("first"), identifier("second"))),
				assign("ordered", binary(filterlang.BinaryLess, identifier("first"), identifier("second"))),
				assign("contains", binary(filterlang.BinaryIn, stringLiteral("a"), identifier("first"))),
				assign("part", &filterlang.SliceExpression{Object: identifier("first"), Start: intLiteral(0), End: identifier("size")}),
				assign("lowered", call(attribute(identifier("part"), "lower"))),
				ifThen(binary(filterlang.BinaryAnd, identifier("ordered"), identifier("contains")), returnStatement(identifier("combined"))),
				returnStatement(identifier("lowered")),
			),
			lookup,
			handleFunction(
				assign("text", call(identifier("inspect_text"), attribute(identifier("request"), "path"), stringLiteral("/"))),
				assign("compiled", call(identifier("re_compile"), stringLiteral("^/a$"))),
				assign("value", call(identifier("lookup_query"), attribute(identifier("request"), "query"), identifier("compiled"))),
				assign("firstSegment", call(attribute(call(attribute(attribute(identifier("request"), "path"), "split"), stringLiteral("/")), "get"), intLiteral(0))),
				ifThen(
					binary(filterlang.BinaryAnd, binary(filterlang.BinaryIsNot, identifier("value"), noneLiteral()), binary(filterlang.BinaryIsNot, identifier("firstSegment"), noneLiteral())),
					returnStatement(call(identifier("redirect"), intLiteral(302), identifier("text"))),
				),
				returnStatement(call(identifier("next"))),
			),
		)
		if _, err := filterlang.Check(module); err == nil {
			t.Fatal("Check() accepted unresolved .get/.match polymorphism in lookup_query, want error")
		}

		lookup.Parameters[0].Type = &filterlang.DictType{Key: namedType("str"), Value: namedType("str")}
		lookup.Parameters[1].Type = namedType("Regex")
		result, err := filterlang.Check(module)
		if err != nil {
			t.Fatalf("Check() unexpected error after annotation: %v", err)
		}
		if got := result.Functions["inspect_text"].Body.String(); got != "(str, str) -> str" {
			t.Errorf("inspect_text = %q, want (str, str) -> str", got)
		}
		if got := result.Functions["lookup_query"].Body.String(); got != "(dict[str, str], Regex) -> str | None" {
			t.Errorf("lookup_query = %q, want (dict[str, str], Regex) -> str | None", got)
		}
	})

	t.Run("append_query_and_fragment resolves deferred len via f-string", func(t *testing.T) {
		module := moduleOf(
			&filterlang.ConstantDeclaration{Name: "HOST", Value: stringLiteral("k8s.io")},
			functionDeclaration("override_host", []filterlang.Parameter{parameter("HOST", nil)},
				assign("HOST", stringLiteral("example.com")),
				returnStatement(identifier("HOST")),
			),
			functionDeclaration("append_query_and_fragment",
				[]filterlang.Parameter{parameter("base_url", nil), parameter("raw_query", nil), parameter("fragment", nil)},
				assign("query_part", stringLiteral("")),
				ifThen(
					binary(filterlang.BinaryGreater, call(identifier("len"), identifier("raw_query")), intLiteral(0)),
					assign("query_part", &filterlang.FStringExpression{Parts: []filterlang.Expression{stringLiteral("?"), identifier("raw_query")}}),
				),
				returnStatement(&filterlang.FStringExpression{
					Parts: []filterlang.Expression{identifier("base_url"), identifier("query_part"), stringLiteral("#"), identifier("fragment")},
				}),
			),
			handleFunction(
				assign("host", call(identifier("override_host"), identifier("HOST"))),
				assign("location", call(identifier("append_query_and_fragment"), identifier("host"), attribute(identifier("request"), "raw_query"), stringLiteral("top"))),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("location"))),
			),
		)
		result, err := filterlang.Check(module)
		if err != nil {
			t.Fatalf("Check() unexpected error: %v", err)
		}
		if got := result.Functions["append_query_and_fragment"].Body.String(); got != "(str, str, str) -> str" {
			t.Errorf("append_query_and_fragment = %q, want (str, str, str) -> str", got)
		}
		if got := result.Functions["override_host"].Body.String(); got != "(str) -> str" {
			t.Errorf("override_host = %q, want (str) -> str", got)
		}
	})

	ambiguousCases := []struct {
		name     string
		function *filterlang.FunctionDeclaration
	}{
		{"ambiguous len", functionDeclaration("helper", []filterlang.Parameter{parameter("value", nil)}, returnStatement(call(identifier("len"), identifier("value"))))},
		{"ambiguous add", functionDeclaration("helper", []filterlang.Parameter{parameter("left", nil), parameter("right", nil)}, returnStatement(binary(filterlang.BinaryAdd, identifier("left"), identifier("right"))))},
		{"ambiguous ordering", functionDeclaration("helper", []filterlang.Parameter{parameter("left", nil), parameter("right", nil)}, returnStatement(binary(filterlang.BinaryLess, identifier("left"), identifier("right"))))},
		{"ambiguous in", functionDeclaration("helper", []filterlang.Parameter{parameter("needle", nil), parameter("container", nil)}, returnStatement(binary(filterlang.BinaryIn, identifier("needle"), identifier("container"))))},
		{"ambiguous slice", functionDeclaration("helper", []filterlang.Parameter{parameter("value", nil)}, returnStatement(&filterlang.SliceExpression{Object: identifier("value"), Start: intLiteral(0)}))},
		{"ambiguous get", functionDeclaration("helper", []filterlang.Parameter{parameter("container", nil)}, returnStatement(call(attribute(identifier("container"), "get"), intLiteral(0))))},
		{"ambiguous match", functionDeclaration("helper", []filterlang.Parameter{parameter("pattern", nil)}, returnStatement(call(attribute(identifier("pattern"), "match"), stringLiteral("/x"))))},
	}

	for _, testCase := range ambiguousCases {
		t.Run(testCase.name, func(t *testing.T) {
			module := moduleOf(testCase.function, handleFunction(returnStatement(call(identifier("next")))))
			if _, err := filterlang.Check(module); err == nil {
				t.Fatalf("Check() accepted %s, want overload error", testCase.name)
			}
		})
	}
}

func TestCheckExplicitAnnotations(t *testing.T) {
	headersType := &filterlang.DictType{Key: namedType("str"), Value: namedType("str")}
	makeAction := functionDeclaration("make_action", []filterlang.Parameter{parameter("request", namedType("Request"))},
		&filterlang.AssignStatement{Targets: []string{"items"}, Type: &filterlang.ListType{Element: namedType("int")}, Value: &filterlang.ListLiteral{}},
		&filterlang.AssignStatement{Targets: []string{"maybe"}, Type: &filterlang.NullableType{Inner: namedType("str")}, Value: noneLiteral()},
		assign("maybe", attribute(identifier("request"), "path")),
		ifThen(
			binary(filterlang.BinaryAnd, binary(filterlang.BinaryEqual, call(identifier("len"), identifier("items")), intLiteral(0)), binary(filterlang.BinaryIsNot, identifier("maybe"), noneLiteral())),
			returnStatement(call(identifier("respond"), intLiteral(200), stringLiteral("ok"), identifier("EMPTY_HEADERS"))),
		),
		returnStatement(call(identifier("respond"), intLiteral(200), stringLiteral("ok"), identifier("OPTIONAL_HEADERS"))),
	)
	makeAction.ReturnType = namedType("Action")

	handle := functionDeclaration("handle", []filterlang.Parameter{parameter("request", namedType("Request"))},
		returnStatement(call(identifier("make_action"), identifier("request"))),
	)
	handle.ReturnType = namedType("Action")

	module := moduleOf(
		&filterlang.ConstantDeclaration{Name: "EMPTY_HEADERS", Type: headersType, Value: &filterlang.DictLiteral{}},
		&filterlang.ConstantDeclaration{Name: "OPTIONAL_HEADERS", Type: &filterlang.NullableType{Inner: headersType}, Value: noneLiteral()},
		makeAction,
		handle,
	)

	result, err := filterlang.Check(module)
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	if got := result.Constants["EMPTY_HEADERS"].String(); got != "dict[str, str]" {
		t.Errorf("EMPTY_HEADERS = %q, want dict[str, str]", got)
	}

	invalidCases := []struct {
		name   string
		module *filterlang.Module
	}{
		{
			name: "invalid dict key type",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "BAD", Type: &filterlang.DictType{Key: namedType("bool"), Value: namedType("str")}, Value: &filterlang.DictLiteral{}},
				handleFunction(returnStatement(call(identifier("next")))),
			),
		},
		{
			name: "unknown type name",
			module: moduleOf(handleFunction(
				&filterlang.AssignStatement{Targets: []string{"value"}, Type: namedType("Float"), Value: intLiteral(1)},
				returnStatement(call(identifier("next"))),
			)),
		},
		{
			name: "reassign annotated local with None",
			module: moduleOf(handleFunction(
				&filterlang.AssignStatement{Targets: []string{"value"}, Type: namedType("str"), Value: stringLiteral("ok")},
				assign("value", noneLiteral()),
				returnStatement(call(identifier("next"))),
			)),
		},
	}

	for _, testCase := range invalidCases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := filterlang.Check(testCase.module); err == nil {
				t.Fatalf("Check() accepted %s, want error", testCase.name)
			}
		})
	}
}

func TestCheckErrors(t *testing.T) {
	cases := []struct {
		name        string
		module      *filterlang.Module
		wantMessage string
	}{
		{
			name: "while non-bool str condition",
			module: moduleOf(handleFunction(
				&filterlang.WhileStatement{Condition: attribute(identifier("request"), "path"), Body: []filterlang.Statement{&filterlang.BreakStatement{}}},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "while condition requires bool",
		},
		{
			name: "while non-bool nullable condition",
			module: moduleOf(handleFunction(
				&filterlang.WhileStatement{Condition: call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral("q")), Body: []filterlang.Statement{&filterlang.BreakStatement{}}},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "while condition requires bool",
		},
		{
			name:        "break outside loop",
			module:      moduleOf(handleFunction(&filterlang.BreakStatement{}, returnStatement(call(identifier("next"))))),
			wantMessage: "inside a loop",
		},
		{
			name:        "continue outside loop",
			module:      moduleOf(handleFunction(&filterlang.ContinueStatement{}, returnStatement(call(identifier("next"))))),
			wantMessage: "inside a loop",
		},
		{
			name:        "nullable passed to non-nullable parameter",
			module:      moduleOf(handleFunction(returnStatement(call(identifier("redirect"), intLiteral(302), call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral("target")))))),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "f-string interpolation requires str not int",
			module: moduleOf(handleFunction(
				assign("text", &filterlang.FStringExpression{Parts: []filterlang.Expression{stringLiteral("n="), intLiteral(1)}}),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "f-string interpolation requires str, got int",
		},
		{
			name: "f-string interpolation rejects nullable str",
			module: moduleOf(handleFunction(
				assign("text", &filterlang.FStringExpression{Parts: []filterlang.Expression{call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral("x"))}}),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "f-string interpolation requires str, got str | None",
		},
		{
			name: "equality rejects None",
			module: moduleOf(handleFunction(
				assign("same", binary(filterlang.BinaryEqual, noneLiteral(), noneLiteral())),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "equality comparison is not supported",
		},
		{
			name: "equality rejects nullable",
			module: moduleOf(handleFunction(
				assign("queryValue", call(attribute(attribute(identifier("request"), "query"), "get"), stringLiteral("x"))),
				assign("same", binary(filterlang.BinaryEqual, identifier("queryValue"), identifier("queryValue"))),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "equality comparison is not supported",
		},
		{
			name: "is None rejected on non-nullable str",
			module: moduleOf(handleFunction(
				assign("dead", binary(filterlang.BinaryIs, attribute(identifier("request"), "path"), noneLiteral())),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "requires nullable operand",
		},
		{
			name: "method call on Match | None rejected",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "PAT", Value: call(identifier("re_compile"), stringLiteral("^/a$"))},
				handleFunction(
					assign("match", call(attribute(identifier("PAT"), "match"), attribute(identifier("request"), "path"))),
					assign("group", call(attribute(identifier("match"), "group"), intLiteral(0))),
					returnStatement(call(identifier("next"))),
				),
			),
			wantMessage: "requires Match, got Match | None",
		},
		{
			name: "re_compile requires string literal",
			module: moduleOf(handleFunction(
				assign("pattern", call(identifier("re_compile"), attribute(identifier("request"), "path"))),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "requires a string literal argument",
		},
		{
			name:        "missing return on if without else",
			module:      moduleOf(handleFunction(ifThen(boolLiteral(true), returnStatement(call(identifier("next")))))),
			wantMessage: "does not return on all control-flow paths",
		},
		{
			name: "missing return after for loop",
			module: moduleOf(handleFunction(&filterlang.ForStatement{
				Targets: []string{"index"}, Iterable: call(identifier("range"), intLiteral(3)),
				Body: []filterlang.Statement{returnStatement(call(identifier("next")))},
			})),
			wantMessage: "does not return on all control-flow paths",
		},
		{
			name: "missing return after while True",
			module: moduleOf(handleFunction(&filterlang.WhileStatement{
				Condition: boolLiteral(true),
				Body:      []filterlang.Statement{returnStatement(call(identifier("next")))},
			})),
			wantMessage: "does not return on all control-flow paths",
		},
		{
			name: "for rejects non-list iterable",
			module: moduleOf(handleFunction(
				&filterlang.ForStatement{
					Targets:  []string{"ch"},
					Iterable: attribute(identifier("request"), "path"),
					Body:     []filterlang.Statement{&filterlang.PassStatement{}},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "for iterable requires list[",
		},
		{
			name:        "missing handle entry point",
			module:      moduleOf(functionDeclaration("helper", []filterlang.Parameter{parameter("value", namedType("int"))}, returnStatement(identifier("value")))),
			wantMessage: "must define entry-point function 'handle'",
		},
		{
			name:        "handle wrong return type",
			module:      moduleOf(handleFunction(returnStatement(stringLiteral("not-an-action")))),
			wantMessage: "entry-point 'handle' must have signature (Request) -> Action",
		},
		{
			name:        "handle wrong parameter count",
			module:      moduleOf(functionDeclaration("handle", nil, returnStatement(call(identifier("next"))))),
			wantMessage: "entry-point 'handle' must have signature (Request) -> Action",
		},
		{
			name: "unresolved empty list in handle",
			module: moduleOf(handleFunction(
				assign("items", &filterlang.ListLiteral{Span: spanAt(3, 13)}),
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "unresolved type list[",
		},
		{
			name: "unresolved empty list constant",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "ITEMS", Value: &filterlang.ListLiteral{}},
				handleFunction(returnStatement(call(identifier("next")))),
			),
			wantMessage: "unresolved type list[",
		},
		{
			name: "unresolved empty list inside constant len call",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "COUNT", Value: call(identifier("len"), &filterlang.ListLiteral{})},
				handleFunction(returnStatement(call(identifier("next")))),
			),
			wantMessage: "unresolved type list[",
		},
		{
			name: "cannot reassign top-level constant",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "HOST", Value: stringLiteral("k8s.io")},
				handleFunction(assign("HOST", stringLiteral("other")), returnStatement(call(identifier("next")))),
			),
			wantMessage: "cannot reassign top-level constant",
		},
		{
			name: "loop widening to None invalidates earlier non-null use",
			module: moduleOf(handleFunction(
				assign("text", stringLiteral("init")),
				&filterlang.WhileStatement{
					Condition: boolLiteral(true),
					Body: []filterlang.Statement{
						assign("joined", binary(filterlang.BinaryAdd, identifier("text"), stringLiteral("!"))),
						assign("text", noneLiteral()),
					},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "cannot unify",
		},
		{
			name: "loop widening before continue invalidates earlier non-null use",
			module: moduleOf(handleFunction(
				assign("text", stringLiteral("init")),
				&filterlang.WhileStatement{
					Condition: boolLiteral(true),
					Body: []filterlang.Statement{
						assign("joined", binary(filterlang.BinaryAdd, identifier("text"), stringLiteral("!"))),
						ifThen(
							binary(filterlang.BinaryEqual, attribute(identifier("request"), "path"), stringLiteral("/")),
							assign("text", noneLiteral()),
							&filterlang.ContinueStatement{},
						),
					},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "cannot unify",
		},
		{
			name: "loop widening before break propagates to post-loop locals",
			module: moduleOf(handleFunction(
				assign("text", stringLiteral("init")),
				&filterlang.WhileStatement{
					Condition: boolLiteral(true),
					Body: []filterlang.Statement{
						ifThen(
							binary(filterlang.BinaryEqual, attribute(identifier("request"), "path"), stringLiteral("/")),
							assign("text", noneLiteral()),
							&filterlang.BreakStatement{},
						),
					},
				},
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("text"))),
			)),
			wantMessage: "requires str, got str | None",
		},
		{
			name: "tuple unpacking arity mismatch",
			module: moduleOf(handleFunction(
				&filterlang.AssignStatement{
					Targets: []string{"first", "second"},
					Value:   &filterlang.TupleLiteral{Elements: []filterlang.Expression{intLiteral(1), intLiteral(2), intLiteral(3)}},
				},
				returnStatement(call(identifier("next"))),
			)),
			wantMessage: "cannot unpack",
		},
		{
			name: "variable assigned only in if branch is undefined after if",
			module: moduleOf(handleFunction(
				ifThen(boolLiteral(true), assign("scoped", stringLiteral("a"))),
				returnStatement(call(identifier("redirect"), intLiteral(302), identifier("scoped"))),
			)),
			wantMessage: `undefined identifier "scoped"`,
		},
		{
			name: "duplicate top-level declaration",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "VALUE", Value: intLiteral(1)},
				&filterlang.ConstantDeclaration{Name: "VALUE", Value: intLiteral(2)},
				handleFunction(returnStatement(call(identifier("next")))),
			),
			wantMessage: `duplicate top-level declaration "VALUE"`,
		},
		{
			name: "cannot redefine built-in",
			module: moduleOf(
				&filterlang.ConstantDeclaration{Name: "len", Value: intLiteral(1)},
				handleFunction(returnStatement(call(identifier("next")))),
			),
			wantMessage: `cannot redefine built-in "len"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Check(testCase.module)
			if err == nil {
				t.Fatalf("Check() succeeded, want error containing %q", testCase.wantMessage)
			}
			var typeErr *filterlang.TypeError
			if !errors.As(err, &typeErr) {
				t.Fatalf("Check() error type = %T, want *filterlang.TypeError", err)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("Check() error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}
}

func TestTypeErrorFormatting(t *testing.T) {
	withSpan := &filterlang.TypeError{Span: spanAt(4, 9), Message: "boom"}
	if got, want := withSpan.Error(), "4:9: type error: boom"; got != want {
		t.Errorf("TypeError.Error() = %q, want %q", got, want)
	}
	withoutSpan := &filterlang.TypeError{Message: "boom"}
	if got, want := withoutSpan.Error(), "type error: boom"; got != want {
		t.Errorf("TypeError.Error() = %q, want %q", got, want)
	}
}
