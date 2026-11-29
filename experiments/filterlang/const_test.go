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

func TestConstTypeFormattingFlatteningAndUnify(t *testing.T) {
	stringDict := &filterlang.Dict{Key: filterlang.TypeString, Value: filterlang.TypeString}
	constDict := &filterlang.Const{Inner: stringDict}
	constRequest := &filterlang.Const{Inner: filterlang.TypeRequest}
	constListOfConstDict := &filterlang.Const{Inner: &filterlang.List{Element: constDict}}
	listOfDict := &filterlang.List{Element: stringDict}

	t.Run("formatting and substitute flattening", func(t *testing.T) {
		formatCases := []struct {
			target filterlang.Type
			want   string
		}{
			{constRequest, "const Request"},
			{constDict, "const dict[str, str]"},
			{&filterlang.Nullable{Inner: constDict}, "const dict[str, str] | None"},
			{&filterlang.List{Element: constDict}, "list[const dict[str, str]]"},
			{constListOfConstDict, "const list[const dict[str, str]]"},
		}
		for _, testCase := range formatCases {
			if got := testCase.target.String(); got != testCase.want {
				t.Errorf("Type.String() = %q, want %q", got, testCase.want)
			}
		}

		variable := &filterlang.TypeVariable{ID: 0}
		substituteCases := []struct {
			name         string
			target       filterlang.Type
			replacements map[int]filterlang.Type
			want         string
		}{
			{"idempotent const", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: constRequest}, "const Request"},
			{"lifts nullable outside const", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: &filterlang.Nullable{Inner: stringDict}}, "const dict[str, str] | None"},
			{"collapses const None", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: filterlang.TypeNone}, "None"},
			{"collapses const scalar str", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: filterlang.TypeString}, "str"},
			{"collapses const scalar int", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: filterlang.TypeInt}, "int"},
			{"collapses const scalar bool", &filterlang.Const{Inner: variable}, map[int]filterlang.Type{0: filterlang.TypeBool}, "bool"},
		}
		for _, testCase := range substituteCases {
			t.Run(testCase.name, func(t *testing.T) {
				if got := filterlang.Substitute(testCase.target, testCase.replacements).String(); got != testCase.want {
					t.Errorf("Substitute() = %q, want %q", got, testCase.want)
				}
			})
		}
	})

	t.Run("MakeConst deep propagation", func(t *testing.T) {
		unifier := filterlang.NewUnifier()
		cases := []struct {
			target filterlang.Type
			want   string
		}{
			{filterlang.TypeRequest, "const Request"},
			{stringDict, "const dict[str, str]"},
			{listOfDict, "const list[const dict[str, str]]"},
			{&filterlang.Dict{Key: filterlang.TypeString, Value: &filterlang.List{Element: filterlang.TypeString}}, "const dict[str, const list[str]]"},
			{&filterlang.Tuple{Elements: []filterlang.Type{stringDict, filterlang.TypeString}}, "const tuple[const dict[str, str], str]"},
			{&filterlang.Nullable{Inner: stringDict}, "const dict[str, str] | None"},
			{filterlang.TypeString, "str"},
			{filterlang.TypeInt, "int"},
			{filterlang.TypeBool, "bool"},
			{filterlang.TypeNone, "None"},
		}
		for _, testCase := range cases {
			if got := unifier.MakeConst(testCase.target).String(); got != testCase.want {
				t.Errorf("MakeConst(%v) = %q, want %q", testCase.target, got, testCase.want)
			}
		}
	})

	t.Run("Assign const subtyping", func(t *testing.T) {
		cases := []struct {
			name           string
			source, target filterlang.Type
			wantErr        bool
		}{
			{"mutable Request to const Request", filterlang.TypeRequest, constRequest, false},
			{"const Request to const Request", constRequest, constRequest, false},
			{"const Request to mutable Request rejected", constRequest, filterlang.TypeRequest, true},
			{"mutable dict to const dict", stringDict, constDict, false},
			{"mutable dict to const dict | None", stringDict, &filterlang.Nullable{Inner: constDict}, false},
			{"const dict to const dict | None", constDict, &filterlang.Nullable{Inner: constDict}, false},
			{"const dict to mutable dict rejected", constDict, stringDict, true},
			{"const dict to mutable dict | None rejected", constDict, &filterlang.Nullable{Inner: stringDict}, true},
			{"mutable list[dict] to const list[const dict]", listOfDict, constListOfConstDict, false},
			{"mutable list[dict] to mutable list[const dict] rejected", listOfDict, &filterlang.List{Element: constDict}, true},
			{"mutable list[const dict] to mutable list[dict] rejected", &filterlang.List{Element: constDict}, listOfDict, true},
			{"const list[const dict] to const list[dict] rejected", constListOfConstDict, &filterlang.Const{Inner: listOfDict}, true},
		}
		for _, testCase := range cases {
			t.Run(testCase.name, func(t *testing.T) {
				unifier := filterlang.NewUnifier()
				err := unifier.Assign(testCase.source, testCase.target)
				if (err != nil) != testCase.wantErr {
					t.Errorf("Assign(%v, %v) err = %v, wantErr %v", testCase.source, testCase.target, err, testCase.wantErr)
				}
			})
		}

		// Assigning const list[const dict[str, str]] to const list[?a] preserves const on ?a.
		unifier := filterlang.NewUnifier()
		elementVariable := unifier.FreshVariable()
		if err := unifier.Assign(constListOfConstDict, &filterlang.Const{Inner: &filterlang.List{Element: elementVariable}}); err != nil {
			t.Fatalf("Assign(const list[const dict], const list[?a]) unexpected error: %v", err)
		}
		if got := unifier.Normalize(elementVariable).String(); got != "const dict[str, str]" {
			t.Errorf("elementVariable = %q, want const dict[str, str]", got)
		}

		// Nullable wrapping const ?a marks ?a non-nullable.
		nullableConstVariable := unifier.FreshVariable()
		_ = unifier.MakeNullable(&filterlang.Const{Inner: nullableConstVariable})
		if err := unifier.Unify(nullableConstVariable, filterlang.TypeNone); err == nil {
			t.Error("Unify(?a, None) after Normalize(const ?a | None) succeeded, want error")
		}

		// Occurs check traverses Const.
		cyclic := unifier.FreshVariable()
		if err := unifier.Unify(cyclic, &filterlang.Const{Inner: &filterlang.List{Element: cyclic}}); err == nil {
			t.Error("Unify(?a, const list[?a]) succeeded, want occurs-check error")
		}
	})

	t.Run("Join and JoinConst", func(t *testing.T) {
		unifier := filterlang.NewUnifier()
		if got, err := unifier.Join(stringDict, constDict); err != nil || got.String() != "const dict[str, str]" {
			t.Errorf("Join(dict, const dict) = (%v, %v), want const dict[str, str]", got, err)
		}
		if got, err := unifier.Join(constDict, filterlang.TypeNone); err != nil || got.String() != "const dict[str, str] | None" {
			t.Errorf("Join(const dict, None) = (%v, %v), want const dict[str, str] | None", got, err)
		}
		if got, err := unifier.Join(constListOfConstDict, listOfDict); err != nil || got.String() != "const list[const dict[str, str]]" {
			t.Errorf("Join(const list[const dict], list[dict]) = (%v, %v), want const list[const dict[str, str]]", got, err)
		}
		constListOfNullableConstDict := &filterlang.Const{Inner: &filterlang.List{Element: &filterlang.Nullable{Inner: constDict}}}
		listOfNullableDict := &filterlang.List{Element: &filterlang.Nullable{Inner: stringDict}}
		if got, err := unifier.Join(constListOfNullableConstDict, listOfNullableDict); err != nil || got.String() != "const list[const dict[str, str] | None]" {
			t.Errorf("Join(const list[const dict | None], list[dict | None]) = (%v, %v), want const list[const dict[str, str] | None]", got, err)
		}
		if _, err := unifier.Join(listOfDict, &filterlang.List{Element: constDict}); err == nil {
			t.Error("Join(list[dict], list[const dict]) succeeded, want error")
		}
		if got, err := unifier.JoinConst(constDict, stringDict); err != nil || got.String() != "const dict[str, str]" {
			t.Errorf("JoinConst(const dict, dict) = (%v, %v), want const dict[str, str]", got, err)
		}
		if got, err := unifier.JoinConst(&filterlang.Nullable{Inner: constDict}, &filterlang.Nullable{Inner: stringDict}); err != nil || got.String() != "const dict[str, str] | None" {
			t.Errorf("JoinConst(const dict | None, dict | None) = (%v, %v), want const dict[str, str] | None", got, err)
		}
		if _, err := unifier.JoinConst(&filterlang.Nullable{Inner: filterlang.TypeString}, filterlang.TypeString); err == nil {
			t.Error("JoinConst(str | None, str) succeeded, want error")
		}
	})
}

func TestParseMutationStatementsAndNoConstSurfaceSyntax(t *testing.T) {
	source := `HEADERS: dict[str, str] | None = None

def inspect(req: Request, items: list[dict[str, str]]) -> dict[str, str]:
    req.path = "/other"
    req.headers["x-test"] = "1"
    items[0] = req.headers
    return req.headers
`
	module := parseMustSucceed(t, source)
	constant := module.Declarations[0].(*filterlang.ConstantDeclaration)
	if got := formatType(constant.Type); got != "(dict[str, str] | None)" {
		t.Errorf("constant.Type = %q, want (dict[str, str] | None)", got)
	}
	function := module.Declarations[1].(*filterlang.FunctionDeclaration)
	if got := formatType(function.Parameters[0].Type); got != "Request" {
		t.Errorf("param 0 type = %q, want Request", got)
	}
	if got := formatType(function.Parameters[1].Type); got != "list[dict[str, str]]" {
		t.Errorf("param 1 type = %q, want list[dict[str, str]]", got)
	}
	if got := formatType(function.ReturnType); got != "dict[str, str]" {
		t.Errorf("return type = %q, want dict[str, str]", got)
	}
	attributeAssign, ok := function.Body[0].(*filterlang.AttributeAssignStatement)
	if !ok || attributeAssign.Attribute != "path" {
		t.Fatalf("stmt 0 = %#v, want AttributeAssignStatement(path)", function.Body[0])
	}
	nestedIndexAssign, ok := function.Body[1].(*filterlang.IndexAssignStatement)
	if !ok || formatExpression(nestedIndexAssign.Object) != "(. req headers)" {
		t.Fatalf("stmt 1 = %#v (object=%q), want IndexAssignStatement((. req headers))", function.Body[1], formatExpression(nestedIndexAssign.Object))
	}
	if _, ok := function.Body[2].(*filterlang.IndexAssignStatement); !ok {
		t.Fatalf("stmt 2 = %#v, want IndexAssignStatement", function.Body[2])
	}

	// const is not a surface-syntax keyword or type qualifier.
	for _, bad := range []string{
		"X: const dict[str, str] = {}\n",
		"def handle(request: const Request) -> Action:\n    return next()\n",
	} {
		if _, err := filterlang.Parse(bad, filterlang.ParseOptions{}); err == nil {
			t.Errorf("Parse(%q) succeeded, want parse error", bad)
		}
	}
}

func TestCompileRejectsRequestMutationsWithCaretDiagnostics(t *testing.T) {
	cases := []struct {
		name           string
		source         string
		wantSubstrings []string
	}{
		{
			name: "assign request.method",
			source: `def handle(request):
    request.method = "POST"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				"type error:",
				`cannot assign attribute "method" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^",
				"hint: this Request value is read-only and cannot be mutated",
			},
		},
		{
			name: "assign request.method on annotated handle",
			source: `def handle(request: Request) -> Action:
    request.method = "POST"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "method" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^",
				"hint: this Request value is read-only and cannot be mutated",
			},
		},
		{
			name: "assign request.scheme",
			source: `def handle(request):
    request.scheme = "http"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "scheme" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "assign request.host",
			source: `def handle(request):
    request.host = "evil.example"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "host" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "assign request.path",
			source: `def handle(request):
    request.path = "/admin"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "path" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "assign request.raw_query",
			source: `def handle(request):
    request.raw_query = "a=1"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "raw_query" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "assign request.query",
			source: `def handle(request):
    request.query = {"go-get": "1"}
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "query" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "assign request.headers",
			source: `def handle(request):
    request.headers = {"host": "evil.example"}
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign attribute "headers" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "index assign request.headers",
			source: `def handle(request):
    request.headers["x-injected"] = "evil"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
				"hint: this dict[str, str] value is read-only and cannot be mutated",
			},
		},
		{
			name: "index assign request.headers on annotated handle",
			source: `def handle(request: Request) -> Action:
    request.headers["x-injected"] = "evil"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "index assign request.query",
			source: `def handle(request):
    request.query["go-get"] = "1"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "index assign directly on request",
			source: `def handle(request):
    request["path"] = "/admin"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				"type Request does not support index assignment",
				"^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "aliased request attribute mutation",
			source: `def handle(request):
    alias = request
    alias.path = "/admin"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				`cannot assign attribute "path" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "aliased request.headers index mutation",
			source: `def handle(request):
    h = request.headers
    h["x-injected"] = "evil"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "aliased request.query index mutation",
			source: `def handle(request):
    q = request.query
    q["go-get"] = "1"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "annotated local initialized from request.headers rejects index assignment",
			source: `def handle(request):
    h: dict[str, str] = request.headers
    h["a"] = "c"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				"cannot assign index on read-only dict[str, str]",
				"^^^^^^^^^^^^",
			},
		},
		{
			name: "unannotated helper attempting write to Request.path rejected",
			source: `def rewrite(r):
    r.path = "/other"
    return next()

def handle(request):
    return rewrite(request)
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign read-only attribute "path" on Request`,
				"^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "annotated helper attempting write to Request.path rejected",
			source: `def rewrite(r: Request) -> Action:
    r.path = "/other"
    return next()

def handle(request: Request) -> Action:
    return rewrite(request)
`,
			wantSubstrings: []string{
				"route.fl:2:5:",
				`cannot assign read-only attribute "path" on Request`,
				"^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "local mutable dict rejects index assignment as immutable",
			source: `def handle(request):
    d = {"a": "b"}
    d["a"] = "c"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				"cannot assign index on immutable type dict[str, str]",
				"^^^^^^^^^^^^",
			},
		},
		{
			name: "local mutable list rejects index assignment as immutable",
			source: `def handle(request):
    xs = ["a", "b"]
    xs[0] = "c"
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:5:",
				"cannot assign index on immutable type list[str]",
				"^^^^^^^^^^^",
			},
		},
		{
			name: "handle wrong parameter type does not leak internal const",
			source: `def handle(request: int) -> Action:
    return next()
`,
			wantSubstrings: []string{
				"route.fl:1:1:",
				"entry-point 'handle' must have signature (Request) -> Action, got (int) -> Action",
			},
		},
		{
			name: "non-bool condition on request does not leak internal const",
			source: `def handle(request):
    if request:
        return next()
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:8:",
				"condition requires bool, got Request",
			},
		},
		{
			name: "unknown attribute on request does not leak internal const",
			source: `def handle(request):
    _ = request.bogus
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`type Request has no attribute "bogus"`,
			},
		},
		{
			name: "is None on request does not leak internal const",
			source: `def handle(request):
    if request is None:
        return next()
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:8:",
				`operator "is" requires nullable operand, got Request`,
			},
		},
		{
			name: "unknown method on request does not leak internal const",
			source: `def handle(request):
    _ = request.bogus()
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`type Request has no method "bogus"`,
			},
		},
		{
			name: "wrong-receiver method on request does not leak internal const",
			source: `def handle(request):
    _ = request.lower()
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`method "lower" receiver requires str, got Request`,
			},
		},
		{
			name: "wrong-arity unknown-receiver method on request does not leak internal const",
			source: `def handle(request):
    _ = request.lower("extra")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`type Request has no method "lower"`,
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Compile("route.fl", testCase.source, filterlang.CompileOptions{})
			if err == nil {
				t.Fatalf("Compile() succeeded, want compile-time immutability error")
			}
			var compileErr *filterlang.CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("Compile() err = %T, want *CompileError", err)
			}
			for _, want := range testCase.wantSubstrings {
				if !strings.Contains(compileErr.Formatted, want) {
					t.Errorf("diagnostic missing %q:\n%s", want, compileErr.Formatted)
				}
			}
			if strings.Contains(compileErr.Formatted, "const ") {
				t.Errorf("diagnostic should not mention surface 'const' keyword:\n%s", compileErr.Formatted)
			}
		})
	}
}

func builtinsWithMutatingMethods() *filterlang.Builtins {
	builtins := filterlang.DefaultBuiltins()
	element, key, value := &filterlang.TypeVariable{ID: 0}, &filterlang.TypeVariable{ID: 0}, &filterlang.TypeVariable{ID: 1}
	noop := func(*filterlang.Budget, filterlang.Value, []filterlang.Value) (filterlang.Value, error) {
		return filterlang.None, nil
	}
	builtins.RegisterMethod("set_header", filterlang.BuiltinMethod{
		Receiver:   filterlang.TypeRequest,
		Parameters: []filterlang.Type{filterlang.TypeString, filterlang.TypeString},
		Return:     filterlang.TypeNone,
		Mutates:    true,
		Eval:       noop,
	})
	builtins.RegisterMethod("set", filterlang.BuiltinMethod{
		Receiver:   &filterlang.Dict{Key: key, Value: value},
		Parameters: []filterlang.Type{key, value},
		Return:     filterlang.TypeNone,
		Mutates:    true,
		Eval:       noop,
	})
	builtins.RegisterMethod("append", filterlang.BuiltinMethod{
		Receiver:   &filterlang.List{Element: element},
		Parameters: []filterlang.Type{element},
		Return:     filterlang.TypeNone,
		Mutates:    true,
		Eval:       noop,
	})
	// Overloaded mutating method across list and dict.
	builtins.RegisterMethod("clear", filterlang.BuiltinMethod{
		Receiver: &filterlang.List{Element: element},
		Return:   filterlang.TypeNone,
		Mutates:  true,
		Eval:     noop,
	})
	builtins.RegisterMethod("clear", filterlang.BuiltinMethod{
		Receiver: &filterlang.Dict{Key: key, Value: value},
		Return:   filterlang.TypeNone,
		Mutates:  true,
		Eval:     noop,
	})
	return builtins
}

func TestConstMutatingMethodsAndControlFlowPropagation(t *testing.T) {
	builtins := builtinsWithMutatingMethods()

	rejectedCases := []struct {
		name           string
		source         string
		wantSubstrings []string
	}{
		{
			name: "mutating method on request",
			source: `def handle(request):
    _ = request.set_header("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`cannot call mutating method "set_header" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
				"hint: this Request value is read-only and cannot be mutated",
			},
		},
		{
			name: "mutating method on annotated handle request",
			source: `def handle(request: Request) -> Action:
    _ = request.set_header("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`cannot call mutating method "set_header" on read-only Request`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "annotated Request helper mutating request rejected when called from handle",
			source: `def mutate_request(r: Request) -> Action:
    _ = r.set_header("x-foo", "bar")
    return next()

def handle(request: Request) -> Action:
    return mutate_request(request)
`,
			wantSubstrings: []string{
				"route.fl:6:27:",
				`argument 1 to "mutate_request" requires mutable Request, got read-only Request`,
				"^^^^^^^",
				"hint: this Request value is read-only and cannot be passed where a mutable value is required",
			},
		},
		{
			name: "mutating method on request.headers",
			source: `def handle(request):
    _ = request.headers.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
				"^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "overloaded mutating method clear on request.query",
			source: `def handle(request):
    _ = request.query.clear()
    return next()
`,
			wantSubstrings: []string{
				"route.fl:2:9:",
				`cannot call mutating method "clear" on read-only dict[str, str]`,
				"^^^^^^^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "aliased request.headers mutating method",
			source: `def handle(request):
    h = request.headers
    _ = h.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "indirect mutation via unannotated mutating helper",
			source: `def add_header(h):
    _ = h.set("x-foo", "bar")
    return h

def handle(request):
    _ = add_header(request.headers)
    return next()
`,
			wantSubstrings: []string{
				"route.fl:6:20:",
				`argument 1 to "add_header" requires mutable dict[str, str], got read-only dict[str, str]`,
				"^^^^^^^^^^^^^^^",
				"hint: this dict[str, str] value is read-only and cannot be passed where a mutable value is required",
			},
		},
		{
			name: "indirect mutation via annotated mutating helper",
			source: `def add_header(h: dict[str, str]) -> dict[str, str]:
    _ = h.set("x-foo", "bar")
    return h

def outer_add(h: dict[str, str]) -> dict[str, str]:
    return add_header(h)

def handle(request: Request) -> Action:
    _ = outer_add(request.headers)
    return next()
`,
			wantSubstrings: []string{
				"route.fl:9:19:",
				`argument 1 to "outer_add" requires mutable dict[str, str], got read-only dict[str, str]`,
				"^^^^^^^^^^^^^^^",
			},
		},
		{
			name: "annotated helper returning request.headers preserves read-only on caller",
			source: `def get_headers(r: Request) -> dict[str, str]:
    return r.headers

def handle(request: Request) -> Action:
    h = get_headers(request)
    _ = h.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:6:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "if branch merging mutable dict with request.headers widens to read-only",
			source: `def handle(request):
    h = {"a": "b"}
    if request.path == "/req":
        h = request.headers
    _ = h.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:5:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "loop reassigning mutable dict to request.headers catches earlier mutation on fixpoint pass",
			source: `def handle(request):
    h = {"a": "b"}
    for i in range(2):
        _ = h.set("x-foo", "bar")
        h = request.headers
    return next()
`,
			wantSubstrings: []string{
				"route.fl:4:13:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "annotated local initialized from request.headers preserves read-only",
			source: `def handle(request):
    h: dict[str, str] = request.headers
    _ = h.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:3:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "annotated nullable local assigned from request.headers narrows non-null but preserves read-only",
			source: `def handle(request):
    h: dict[str, str] | None = None
    h = request.headers
    _ = h.get("a")
    _ = h.set("x-foo", "bar")
    return next()
`,
			wantSubstrings: []string{
				"route.fl:5:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
	}

	for _, testCase := range rejectedCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Compile("route.fl", testCase.source, filterlang.CompileOptions{Builtins: builtins})
			if err == nil {
				t.Fatalf("Compile() succeeded, want compile-time immutability error")
			}
			var compileErr *filterlang.CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("Compile() err = %T, want *CompileError", err)
			}
			for _, want := range testCase.wantSubstrings {
				if !strings.Contains(compileErr.Formatted, want) {
					t.Errorf("diagnostic missing %q:\n%s", want, compileErr.Formatted)
				}
			}
			if strings.Contains(compileErr.Formatted, "const ") {
				t.Errorf("diagnostic should not mention surface 'const' keyword:\n%s", compileErr.Formatted)
			}
		})
	}

	// Mutable local collections and annotated/unannotated mutating helpers must succeed on mutable locals,
	// while annotated read-only helpers must accept both mutable locals and read-only request fields.
	validSource := `def add_header(h: dict[str, str]) -> dict[str, str]:
    _ = h.set("x-foo", "bar")
    return h

def read_header(h: dict[str, str], name: str) -> str | None:
    return h.get(name)

def handle(request: Request) -> Action:
    local: dict[str, str] = {"a": "b"}
    _ = add_header(local)
    _ = local.clear()
    xs = ["a"]
    _ = xs.append("b")
    _ = xs.clear()
    merged = {"a": "b"}
    if request.path == "/req":
        merged = request.headers
    v = read_header(merged, "a")
    v2 = read_header(request.headers, "host")
    if v is not None and v2 is not None:
        return respond(200, v, merged)
    return next()
`
	if _, err := filterlang.Compile("route.fl", validSource, filterlang.CompileOptions{Builtins: builtins}); err != nil {
		t.Fatalf("Compile(valid mutable locals and const reads) unexpected error: %v", err)
	}
}

type mutableChildHost struct {
	label string
}

func (*mutableChildHost) TypeName() string { return "Child" }
func (c *mutableChildHost) String() string { return "Child(" + c.label + ")" }
func (c *mutableChildHost) GetAttribute(name string) (filterlang.Value, bool) {
	if name == "label" {
		return filterlang.StringValue(c.label), true
	}
	return nil, false
}
func (c *mutableChildHost) SetAttribute(name string, value filterlang.Value) error {
	if name != "label" {
		return errors.New("unknown attribute " + name)
	}
	text, ok := value.(filterlang.StringValue)
	if !ok {
		return errors.New("label requires str")
	}
	c.label = string(text)
	return nil
}
func (c *mutableChildHost) CallMethod(_ *filterlang.Budget, name string, args []filterlang.Value) (filterlang.Value, bool, error) {
	switch name {
	case "get_label":
		return filterlang.StringValue(c.label), true, nil
	case "rename":
		c.label = string(args[0].(filterlang.StringValue))
		return filterlang.None, true, nil
	default:
		return nil, false, nil
	}
}

func TestConstTransitivePropagationThroughNestedFieldsAndCollections(t *testing.T) {
	const (
		typeEnvelope filterlang.BasicType = "Envelope"
		typeChild    filterlang.BasicType = "Child"
	)
	stringDict := &filterlang.Dict{Key: filterlang.TypeString, Value: filterlang.TypeString}
	stringList := &filterlang.List{Element: filterlang.TypeString}

	builtins := builtinsWithMutatingMethods()
	builtins.RegisterType("Envelope", typeEnvelope)
	builtins.RegisterType("Child", typeChild)
	builtins.RegisterField("meta", filterlang.HostField{
		Receiver: typeEnvelope,
		Type:     &filterlang.Dict{Key: filterlang.TypeString, Value: stringList},
	})
	builtins.RegisterField("records", filterlang.HostField{
		Receiver: typeEnvelope,
		Type:     &filterlang.List{Element: stringDict},
	})
	builtins.RegisterField("pair", filterlang.HostField{
		Receiver: typeEnvelope,
		Type:     &filterlang.Tuple{Elements: []filterlang.Type{stringDict, filterlang.TypeString}},
	})
	builtins.RegisterField("child", filterlang.HostField{
		Receiver: typeEnvelope,
		Type:     typeChild,
		Writable: true,
	})
	builtins.RegisterField("label", filterlang.HostField{
		Receiver: typeChild,
		Type:     filterlang.TypeString,
		Writable: true,
	})
	builtins.RegisterMethod("get_label", filterlang.BuiltinMethod{
		Receiver: typeChild,
		Return:   filterlang.TypeString,
	})
	builtins.RegisterMethod("rename", filterlang.BuiltinMethod{
		Receiver:   typeChild,
		Parameters: []filterlang.Type{filterlang.TypeString},
		Return:     filterlang.TypeNone,
		Mutates:    true,
	})
	element := &filterlang.TypeVariable{ID: 0}
	builtins.RegisterMethod("at", filterlang.BuiltinMethod{
		Receiver:   &filterlang.List{Element: element},
		Parameters: []filterlang.Type{filterlang.TypeInt},
		Return:     &filterlang.Nullable{Inner: element},
	})
	builtins.RegisterFunction("make_child", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Parameters: []filterlang.Type{filterlang.TypeString}, Return: typeChild},
		Eval: func(_ *filterlang.Budget, args []filterlang.Value) (filterlang.Value, error) {
			return filterlang.HostValue{Object: &mutableChildHost{label: string(args[0].(filterlang.StringValue))}}, nil
		},
	})
	builtins.RegisterFunction("const_envelope", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Return: &filterlang.Const{Inner: typeEnvelope}},
	})

	// 1. Mutable host object allows writable attribute assignment, mutating methods,
	// and annotated passthrough helpers at compile time and runtime.
	mutableSource := `def passthrough(c: Child) -> Child:
    _ = c.label
    return c

def update_child(c: Child) -> str:
    c.label = "written"
    _ = c.rename("renamed")
    return c.label

def handle(request: Request) -> Action:
    child = passthrough(make_child("initial"))
    label = update_child(child)
    return respond(200, label, None)
`
	program, err := filterlang.Compile("mutable.fl", mutableSource, filterlang.CompileOptions{Builtins: builtins})
	if err != nil {
		t.Fatalf("Compile(mutable host object) unexpected error: %v", err)
	}
	action, err := program.Eval(filterlang.Request{}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Eval(mutable host object) unexpected error: %v", err)
	}
	if action.Kind != filterlang.ActionRespond || action.Body != "renamed" {
		t.Errorf("action = %+v, want respond(200, \"renamed\")", action)
	}

	// 2. Read-only operations through const Envelope succeed cleanly, including annotated helpers.
	readOnlySource := `def identity(x):
    return x

def passthrough(c: Child) -> Child:
    return c

def first_record(records):
    return records.at(0)

def handle(request: Request) -> Action:
    env = const_envelope()
    lbl = env.child.get_label()
    lbl2 = identity(env.child).label
    lbl3 = passthrough(env.child).label
    tags = env.meta.get("k")
    if tags is not None:
        n = len(tags)
        if n > 0 and lbl == lbl2 and lbl2 == lbl3:
            pass
    for rec in env.records:
        v = rec.get("a")
        if v is not None:
            pass
    rec, name = env.pair
    v2 = rec.get(name)
    first = first_record(env.records)
    if first is not None and v2 is not None:
        v3 = first.get("a")
        if v3 is not None:
            return respond(200, v3, None)
    return next()
`
	if _, err := filterlang.Compile("readonly.fl", readOnlySource, filterlang.CompileOptions{Builtins: builtins}); err != nil {
		t.Fatalf("Compile(read-only nested const accesses) unexpected error: %v", err)
	}

	// 3. Every mutation path through const Envelope's nested fields and collections is rejected at compile time.
	mutationCases := []struct {
		name           string
		source         string
		wantSubstrings []string
	}{
		{
			name: "nested host writable attribute on const Envelope",
			source: `def handle(request):
    env = const_envelope()
    env.child.label = "evil"
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:3:5:",
				`cannot assign attribute "label" on read-only Child`,
			},
		},
		{
			name: "nested host mutating method on const Envelope",
			source: `def handle(request):
    env = const_envelope()
    _ = env.child.rename("evil")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:3:9:",
				`cannot call mutating method "rename" on read-only Child`,
			},
		},
		{
			name: "passing nested const Child to unannotated mutating helper",
			source: `def set_label(c):
    c.label = "evil"
    return c.label

def handle(request):
    env = const_envelope()
    _ = set_label(env.child)
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:7:19:",
				`argument 1 to "set_label" requires mutable Child, got read-only Child`,
			},
		},
		{
			name: "passing nested const Child to annotated mutating helper",
			source: `def set_label(c: Child) -> str:
    c.label = "evil"
    return c.label

def handle(request: Request) -> Action:
    env = const_envelope()
    _ = set_label(env.child)
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:7:19:",
				`argument 1 to "set_label" requires mutable Child, got read-only Child`,
			},
		},
		{
			name: "annotated passthrough preserves read-only on const Child",
			source: `def passthrough(c: Child) -> Child:
    return c

def handle(request):
    env = const_envelope()
    c = passthrough(env.child)
    c.label = "evil"
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:7:5:",
				`cannot assign attribute "label" on read-only Child`,
			},
		},
		{
			name: "nested list inside const dict[str, list[str]] via dict.get",
			source: `def handle(request):
    env = const_envelope()
    tags = env.meta.get("k")
    if tags is not None:
        _ = tags.append("evil")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:5:13:",
				`cannot call mutating method "append" on read-only list[str]`,
			},
		},
		{
			name: "nested dict inside const list[dict[str, str]] via for loop",
			source: `def handle(request):
    env = const_envelope()
    for rec in env.records:
        _ = rec.set("k", "v")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:4:13:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "sliced const list preserves read-only",
			source: `def handle(request):
    env = const_envelope()
    sliced = env.records[0:1]
    _ = sliced.append({"a": "b"})
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:4:9:",
				`cannot call mutating method "append" on read-only list[dict[str, str]]`,
			},
		},
		{
			name: "nested dict unpacked from const tuple",
			source: `def handle(request):
    env = const_envelope()
    rec, name = env.pair
    _ = rec.set(name, "v")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:4:9:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "polymorphic identity preserves read-only",
			source: `def identity(x):
    return x

def handle(request):
    env = const_envelope()
    c = identity(env.child)
    _ = c.rename("evil")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:7:9:",
				`cannot call mutating method "rename" on read-only Child`,
			},
		},
		{
			name: "polymorphic list.at helper preserves read-only on nested elements",
			source: `def first_item(xs):
    return xs.at(0)

def handle(request):
    env = const_envelope()
    rec = first_item(env.records)
    if rec is not None:
        _ = rec.set("k", "v")
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:8:13:",
				`cannot call mutating method "set" on read-only dict[str, str]`,
			},
		},
		{
			name: "nested loop with annotated local reassigned read-only child does not drop const on inner reset",
			source: `def handle(request):
    child: Child = make_child("init")
    for i in range(2):
        for j in range(2):
            child.label = "mutated"
            if j == 1:
                child = make_child("fresh")
        child = const_envelope().child
    return next()
`,
			wantSubstrings: []string{
				"nested.fl:5:13:",
				`cannot assign attribute "label" on read-only Child`,
			},
		},
	}

	for _, testCase := range mutationCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Compile("nested.fl", testCase.source, filterlang.CompileOptions{Builtins: builtins})
			if err == nil {
				t.Fatalf("Compile() succeeded, want compile-time immutability error")
			}
			var compileErr *filterlang.CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("Compile() err = %T, want *CompileError", err)
			}
			for _, want := range testCase.wantSubstrings {
				if !strings.Contains(compileErr.Formatted, want) {
					t.Errorf("diagnostic missing %q:\n%s", want, compileErr.Formatted)
				}
			}
			if strings.Contains(compileErr.Formatted, "const ") {
				t.Errorf("diagnostic should not mention surface 'const' keyword:\n%s", compileErr.Formatted)
			}
		})
	}
}

func TestHostFieldDefensiveNilGuards(t *testing.T) {
	const typeOther filterlang.BasicType = "Other"

	cases := []struct {
		name        string
		register    func(*filterlang.Builtins)
		source      string
		wantMessage string
	}{
		{
			name: "single field nil receiver on read",
			register: func(builtins *filterlang.Builtins) {
				builtins.RegisterField("broken", filterlang.HostField{Type: filterlang.TypeString})
			},
			source: `def handle(request):
    _ = request.broken
    return next()
`,
			wantMessage: `host field "broken" has nil receiver type`,
		},
		{
			name: "single field nil type on read",
			register: func(builtins *filterlang.Builtins) {
				builtins.RegisterField("broken", filterlang.HostField{Receiver: filterlang.TypeRequest})
			},
			source: `def handle(request):
    _ = request.broken
    return next()
`,
			wantMessage: `host field "broken" has nil type`,
		},
		{
			name: "overloaded field nil type on read",
			register: func(builtins *filterlang.Builtins) {
				builtins.RegisterType("Other", typeOther)
				builtins.RegisterField("shared", filterlang.HostField{Receiver: filterlang.TypeRequest})
				builtins.RegisterField("shared", filterlang.HostField{Receiver: typeOther, Type: filterlang.TypeString})
			},
			source: `def handle(request):
    _ = request.shared
    return next()
`,
			wantMessage: `host field "shared" has nil type`,
		},
		{
			name: "single writable field nil receiver on assign",
			register: func(builtins *filterlang.Builtins) {
				builtins.RegisterField("broken", filterlang.HostField{Type: filterlang.TypeString, Writable: true})
			},
			source: `def mutate(x):
    x.broken = "v"
    return x

def handle(request):
    return next()
`,
			wantMessage: `host field "broken" has nil receiver type`,
		},
		{
			name: "single writable field nil type on assign",
			register: func(builtins *filterlang.Builtins) {
				builtins.RegisterType("Other", typeOther)
				builtins.RegisterField("broken", filterlang.HostField{Receiver: typeOther, Writable: true})
			},
			source: `def mutate(x: Other) -> Other:
    x.broken = "v"
    return x

def handle(request):
    return next()
`,
			wantMessage: `host field "broken" has nil type`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			builtins := filterlang.DefaultBuiltins()
			testCase.register(builtins)
			_, err := filterlang.Compile("nilfield.fl", testCase.source, filterlang.CompileOptions{Builtins: builtins})
			if err == nil {
				t.Fatalf("Compile() succeeded, want error containing %q", testCase.wantMessage)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("Compile() error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}
}

func TestConstCommonCaseReadOnlyErgonomicsAndRuntimeDefense(t *testing.T) {
	source := `def read_path(req: Request) -> str:
    return req.path

def handle(request: Request) -> Action:
    if "x-debug" in request.headers and len(request.headers) > 0:
        if request.query == {"mode": "echo"} and len(request.query) == 1:
            return respond(200, read_path(request), request.headers)
    return next()
`
	program, err := filterlang.Compile("ergonomics.fl", source, filterlang.CompileOptions{})
	if err != nil {
		t.Fatalf("Compile() unexpected error: %v", err)
	}
	action, err := program.Eval(filterlang.Request{
		Path:    "/ok",
		Query:   map[string]string{"mode": "echo"},
		Headers: map[string]string{"x-debug": "1"},
	}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Eval() unexpected error: %v", err)
	}
	if action.Kind != filterlang.ActionRespond || action.Body != "/ok" || action.Headers["x-debug"] != "1" {
		t.Errorf("Eval() action = %+v, want respond(200, /ok, {x-debug: 1})", action)
	}

	// Defense in depth: direct Evaluator execution without Check still rejects AST mutation statements.
	attributeModule := moduleOf(handleFunction(
		&filterlang.AttributeAssignStatement{
			Object:    identifier("request"),
			Attribute: "path",
			Value:     stringLiteral("/evil"),
		},
		returnStatement(call(identifier("next"))),
	))
	evalAttribute, err := filterlang.NewEvaluator(attributeModule, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator(attributeModule) unexpected error: %v", err)
	}
	if _, err := evalAttribute.Call("handle", []filterlang.Value{filterlang.HostValue{Object: &fakeHostObject{name: "Request"}}}, filterlang.EvalLimits{}); err == nil || !strings.Contains(err.Error(), "read-only Request") {
		t.Errorf("direct AttributeAssign eval err = %v, want read-only Request error", err)
	}

	indexModule := moduleOf(handleFunction(
		assign("d", &filterlang.DictLiteral{}),
		&filterlang.IndexAssignStatement{
			Object: identifier("d"),
			Index:  stringLiteral("k"),
			Value:  stringLiteral("v"),
		},
		returnStatement(call(identifier("next"))),
	))
	evalIndex, err := filterlang.NewEvaluator(indexModule, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator(indexModule) unexpected error: %v", err)
	}
	if _, err := evalIndex.Call("handle", []filterlang.Value{filterlang.None}, filterlang.EvalLimits{}); err == nil || !strings.Contains(err.Error(), "cannot assign index on immutable") {
		t.Errorf("direct IndexAssign eval err = %v, want immutable error", err)
	}
}
