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
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func newTypeScriptStyleBuiltins() *filterlang.Builtins {
	builtins := filterlang.NewBuiltins()
	element := &filterlang.TypeVariable{ID: 0}

	builtins.RegisterFunction("encodeURIComponent", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{
			Parameters: []filterlang.Type{filterlang.TypeString},
			Return:     filterlang.TypeString,
		},
		Eval: func(budget *filterlang.Budget, args []filterlang.Value) (filterlang.Value, error) {
			text := string(args[0].(filterlang.StringValue))
			encoded := url.PathEscape(text)
			if err := budget.AllocString(len(encoded)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(encoded), nil
		},
	})
	builtins.RegisterFunction("toString", filterlang.BuiltinFunction{
		Overloads: []*filterlang.Function{
			{Parameters: []filterlang.Type{filterlang.TypeInt}, Return: filterlang.TypeString},
			{Parameters: []filterlang.Type{filterlang.TypeBool}, Return: filterlang.TypeString},
		},
		Eval: func(budget *filterlang.Budget, args []filterlang.Value) (filterlang.Value, error) {
			var formatted string
			switch value := args[0].(type) {
			case filterlang.IntValue:
				formatted = strconv.FormatInt(int64(value), 10)
			case filterlang.BoolValue:
				formatted = strconv.FormatBool(bool(value))
			default:
				return nil, fmt.Errorf("toString unsupported type %s", value.TypeName())
			}
			if err := budget.AllocString(len(formatted)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(formatted), nil
		},
	})
	builtins.RegisterFunction("literalTag", filterlang.BuiltinFunction{
		Signature:            &filterlang.Function{Parameters: []filterlang.Type{filterlang.TypeString}, Return: filterlang.TypeString},
		RequireStringLiteral: true,
		Eval: func(budget *filterlang.Budget, args []filterlang.Value) (filterlang.Value, error) {
			tagged := "tag:" + string(args[0].(filterlang.StringValue))
			if err := budget.AllocString(len(tagged)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(tagged), nil
		},
	})
	builtins.RegisterFunction("allow", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Return: filterlang.TypeAction},
		Eval: func(*filterlang.Budget, []filterlang.Value) (filterlang.Value, error) {
			return filterlang.StringValue("allow"), nil
		},
	})

	builtins.RegisterMethod("startsWith", filterlang.BuiltinMethod{
		Receiver:   filterlang.TypeString,
		Parameters: []filterlang.Type{filterlang.TypeString},
		Return:     filterlang.TypeBool,
		Eval: func(_ *filterlang.Budget, receiver filterlang.Value, args []filterlang.Value) (filterlang.Value, error) {
			return filterlang.BoolValue(strings.HasPrefix(string(receiver.(filterlang.StringValue)), string(args[0].(filterlang.StringValue)))), nil
		},
	})
	builtins.RegisterMethod("toLowerCase", filterlang.BuiltinMethod{
		Receiver: filterlang.TypeString,
		Return:   filterlang.TypeString,
		Eval: func(budget *filterlang.Budget, receiver filterlang.Value, _ []filterlang.Value) (filterlang.Value, error) {
			lowered := strings.ToLower(string(receiver.(filterlang.StringValue)))
			if err := budget.AllocString(len(lowered)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(lowered), nil
		},
	})
	builtins.RegisterMethod("slice", filterlang.BuiltinMethod{
		Receiver:   filterlang.TypeString,
		Parameters: []filterlang.Type{filterlang.TypeInt},
		Return:     filterlang.TypeString,
		Eval: func(budget *filterlang.Budget, receiver filterlang.Value, args []filterlang.Value) (filterlang.Value, error) {
			runes := []rune(string(receiver.(filterlang.StringValue)))
			start := max(0, min(int(args[0].(filterlang.IntValue)), len(runes)))
			output := string(runes[start:])
			if err := budget.AllocString(len(output)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(output), nil
		},
	})
	builtins.RegisterMethod("slice", filterlang.BuiltinMethod{
		Receiver:   filterlang.TypeString,
		Parameters: []filterlang.Type{filterlang.TypeInt, filterlang.TypeInt},
		Return:     filterlang.TypeString,
		Eval: func(budget *filterlang.Budget, receiver filterlang.Value, args []filterlang.Value) (filterlang.Value, error) {
			runes := []rune(string(receiver.(filterlang.StringValue)))
			start := max(0, min(int(args[0].(filterlang.IntValue)), len(runes)))
			end := max(start, min(int(args[1].(filterlang.IntValue)), len(runes)))
			output := string(runes[start:end])
			if err := budget.AllocString(len(output)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(output), nil
		},
	})
	builtins.RegisterMethod("at", filterlang.BuiltinMethod{
		Receiver:   &filterlang.List{Element: element},
		Parameters: []filterlang.Type{filterlang.TypeInt},
		Return:     &filterlang.Nullable{Inner: element},
		Eval: func(_ *filterlang.Budget, receiver filterlang.Value, args []filterlang.Value) (filterlang.Value, error) {
			list := receiver.(*filterlang.ListValue)
			index := int(args[0].(filterlang.IntValue))
			if index < 0 {
				index += list.Len()
			}
			if value, ok := list.At(index); ok {
				return value, nil
			}
			return filterlang.None, nil
		},
	})
	builtins.RegisterMethod("length", filterlang.BuiltinMethod{
		Receiver: filterlang.TypeString,
		Return:   filterlang.TypeInt,
		Eval: func(_ *filterlang.Budget, receiver filterlang.Value, _ []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(utf8.RuneCountInString(string(receiver.(filterlang.StringValue)))), nil
		},
	})
	builtins.RegisterMethod("length", filterlang.BuiltinMethod{
		Receiver: &filterlang.List{Element: element},
		Return:   filterlang.TypeInt,
		Eval: func(_ *filterlang.Budget, receiver filterlang.Value, _ []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(receiver.(*filterlang.ListValue).Len()), nil
		},
	})
	return builtins
}

func TestCustomBuiltinsCheckAndEval(t *testing.T) {
	typeScriptBuiltins := newTypeScriptStyleBuiltins()

	// Exercise TypeScript-style functions, unique/arity-overloaded/receiver-overloaded
	// methods, generic container methods, deferred overloads, and null narrowing.
	// Also define a user function named "len" to prove Python built-ins are absent.
	source := `
PREFIX = literalTag("/Docs")

def len(items: list[str]) -> int:
    return items.length()

def format_flag(flag):
    if flag:
        return toString(flag)
    return toString(flag)

def first_item(items):
    return items.at(0)

def compute(path: str, items: list[str]) -> str:
    lowered = path.toLowerCase()
    if lowered.startsWith("/docs/"):
        trimmed = lowered.slice(6)
        short = lowered.slice(1, 5)
        head = first_item(items)
        if head is not None:
            return f"{PREFIX}|{short}|{encodeURIComponent(trimmed)}|{head}|{toString(len(items))}|{toString(trimmed.length())}|{format_flag(True)}"
    return "miss"

def handle(request):
    _ = compute(request.path, ["a", "b"])
    return allow()
`
	module, err := filterlang.Parse(source, filterlang.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	checkResult, err := filterlang.CheckWithBuiltins(module, typeScriptBuiltins)
	if err != nil {
		t.Fatalf("CheckWithBuiltins() unexpected error: %v", err)
	}
	if got, want := checkResult.Functions["format_flag"].Body.String(), "(bool) -> str"; got != want {
		t.Errorf("format_flag type = %q, want %q", got, want)
	}
	firstItemScheme := checkResult.Functions["first_item"]
	if len(firstItemScheme.Variables) != 1 || !firstItemScheme.Variables[0].NonNullable {
		t.Fatalf("first_item quantified variables = %+v, want 1 non-nullable variable", firstItemScheme.Variables)
	}
	quantified := &filterlang.TypeVariable{ID: firstItemScheme.Variables[0].ID}
	wantFirstItem := (&filterlang.Function{
		Parameters: []filterlang.Type{&filterlang.Const{Inner: &filterlang.List{Element: quantified}}},
		Return:     &filterlang.Nullable{Inner: quantified},
	}).String()
	if got := firstItemScheme.Body.String(); got != wantFirstItem {
		t.Errorf("first_item type = %q, want %q", got, wantFirstItem)
	}

	evaluator, err := filterlang.NewEvaluatorWithBuiltins(module, typeScriptBuiltins, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluatorWithBuiltins() unexpected error: %v", err)
	}

	got, err := evaluator.Call("compute", []filterlang.Value{
		filterlang.StringValue("/Docs/Hello World"),
		filterlang.NewList(filterlang.StringValue("alpha"), filterlang.StringValue("beta")),
	}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Call(compute) unexpected error: %v", err)
	}
	want := filterlang.StringValue("tag:/Docs|docs|hello%20world|alpha|2|11|true")
	if !got.Equal(want) {
		t.Errorf("Call(compute) = %v, want %v", got, want)
	}

	// Verify list.at miss returns None.
	miss, err := evaluator.Call("first_item", []filterlang.Value{filterlang.NewList()}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Call(first_item, []) unexpected error: %v", err)
	}
	if !miss.Equal(filterlang.None) {
		t.Errorf("Call(first_item, []) = %v, want None", miss)
	}

	// Verify custom built-in budget enforcement.
	_, err = evaluator.Call("compute", []filterlang.Value{
		filterlang.StringValue("/Docs/Hello World"),
		filterlang.NewList(filterlang.StringValue("alpha")),
	}, filterlang.EvalLimits{MaxStringBytes: 4})
	if !errors.Is(err, filterlang.ErrBudgetExceeded) {
		t.Errorf("Call(compute) with tiny MaxStringBytes err = %v, want ErrBudgetExceeded", err)
	}
}

func TestCustomBuiltinsRejectUnregisteredAndInvalidCalls(t *testing.T) {
	typeScriptBuiltins := newTypeScriptStyleBuiltins()

	checkErrorCases := []struct {
		name        string
		source      string
		wantMessage string
	}{
		{
			name: "default Python builtin function is absent",
			source: `def handle(request):
    n = len(request.path)
    return allow()
`,
			wantMessage: `undefined function "len"`,
		},
		{
			name: "default Python builtin method is absent",
			source: `def handle(request):
    if request.path.startswith("/"):
        return allow()
    return allow()
`,
			wantMessage: `type str has no method "startswith"`,
		},
		{
			name: "cannot redefine custom builtin",
			source: `encodeURIComponent = "nope"
def handle(request):
    return allow()
`,
			wantMessage: `cannot redefine built-in "encodeURIComponent"`,
		},
		{
			name: "custom RequireStringLiteral rejects non-literal",
			source: `def handle(request):
    t = literalTag(request.path)
    return allow()
`,
			wantMessage: `"literalTag" requires a string literal argument`,
		},
		{
			name: "overloaded function rejects unsupported type",
			source: `def handle(request):
    s = toString(request.path)
    return allow()
`,
			wantMessage: `"toString" does not support str`,
		},
		{
			name: "overloaded function rejects unconstrained variable",
			source: `def bad(x):
    return toString(x)
def handle(request):
    return allow()
`,
			wantMessage: "cannot resolve overloaded operation",
		},
		{
			name: "overloaded method rejects unsupported receiver",
			source: `def handle(request):
    n = 42
    m = n.length()
    return allow()
`,
			wantMessage: `type int has no method "length"`,
		},
		{
			name: "overloaded method rejects unconstrained receiver",
			source: `def bad(x):
    return x.length()
def handle(request):
    return allow()
`,
			wantMessage: "cannot resolve overloaded operation",
		},
		{
			name: "arity-overloaded method rejects invalid argument count",
			source: `def handle(request):
    s = request.path.slice()
    return allow()
`,
			wantMessage: `method "slice" expects`,
		},
		{
			name: "wrong receiver checked before arity on registered method",
			source: `def handle(request):
    n = 42
    s = n.startsWith()
    return allow()
`,
			wantMessage: `type int has no method "startsWith"`,
		},
		{
			name: "undefined receiver checked before arity on registered method",
			source: `def handle(request):
    s = unknown.startsWith()
    return allow()
`,
			wantMessage: `undefined identifier "unknown"`,
		},
	}

	for _, testCase := range checkErrorCases {
		t.Run(testCase.name, func(t *testing.T) {
			module, err := filterlang.Parse(testCase.source, filterlang.ParseOptions{})
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			_, err = filterlang.CheckWithBuiltins(module, typeScriptBuiltins)
			if err == nil {
				t.Fatalf("CheckWithBuiltins() succeeded, want error containing %q", testCase.wantMessage)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("CheckWithBuiltins() error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}

	// Verify evaluator rejects unregistered Python built-ins and mismatched arity
	// without invoking custom Eval callbacks (which index args[0]/args[1]).
	evalRejectCases := []struct {
		name        string
		expr        filterlang.Expression
		wantMessage string
	}{
		{"unregistered len", callExpr(idExpr("len"), strExpr("abc")), `undefined function "len"`},
		{"unregistered str.lower", callExpr(attrExpr(strExpr("ABC"), "lower")), `has no method "lower"`},
		{"mismatched method arity startsWith", callExpr(attrExpr(strExpr("abc"), "startsWith")), "expects 1 arguments, got 0"},
		{"mismatched method arity slice", callExpr(attrExpr(strExpr("abc"), "slice")), "expects 1 arguments, got 0"},
		{"mismatched method arity at", callExpr(attrExpr(&filterlang.ListLiteral{}, "at")), "expects 1 arguments, got 0"},
		{"mismatched function arity encodeURIComponent", callExpr(idExpr("encodeURIComponent")), "expects 1 arguments, got 0"},
	}
	for _, testCase := range evalRejectCases {
		t.Run("eval_"+testCase.name, func(t *testing.T) {
			module := &filterlang.Module{Declarations: []filterlang.Declaration{
				fnDecl("main", nil, retStmt(testCase.expr)),
			}}
			evaluator, err := filterlang.NewEvaluatorWithBuiltins(module, typeScriptBuiltins, nil, filterlang.InitLimits{})
			if err != nil {
				t.Fatalf("NewEvaluatorWithBuiltins() unexpected error: %v", err)
			}
			_, err = evaluator.Call("main", nil, filterlang.EvalLimits{})
			if err == nil {
				t.Fatalf("Call(main) succeeded for %s, want error", testCase.name)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("Call(main) error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}
}

func TestBuiltinsDefensiveNilSignatures(t *testing.T) {
	// Filtering nil overloads allows valid overloads to work without panicking.
	builtins := filterlang.DefaultBuiltins()
	builtins.RegisterFunction("safe_overloads", filterlang.BuiltinFunction{
		Overloads: []*filterlang.Function{
			nil,
			{Parameters: []filterlang.Type{filterlang.TypeString}, Return: filterlang.TypeInt},
		},
	})
	validModule, err := filterlang.Parse(`def handle(request):
    n = safe_overloads(request.path)
    return next()
`, filterlang.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if _, err := filterlang.CheckWithBuiltins(validModule, builtins); err != nil {
		t.Fatalf("CheckWithBuiltins() unexpected error with nil overload filtered: %v", err)
	}

	// Incomplete built-in signatures must produce a TypeError rather than nil types or panics.
	incompleteCases := []struct {
		name        string
		register    func(*filterlang.Builtins)
		source      string
		wantMessage string
	}{
		{
			name: "all-nil overloads",
			register: func(registry *filterlang.Builtins) {
				registry.RegisterFunction("broken", filterlang.BuiltinFunction{
					Overloads: []*filterlang.Function{nil},
				})
			},
			source: `def handle(request):
    x = broken()
    return next()
`,
			wantMessage: `undefined function "broken"`,
		},
		{
			name: "nil function return type",
			register: func(registry *filterlang.Builtins) {
				registry.RegisterFunction("broken", filterlang.BuiltinFunction{
					Signature: &filterlang.Function{Parameters: []filterlang.Type{filterlang.TypeString}},
				})
			},
			source: `def handle(request):
    x = broken(request.path)
    return next()
`,
			wantMessage: `has nil return type`,
		},
		{
			name: "nil method receiver type",
			register: func(registry *filterlang.Builtins) {
				registry.RegisterMethod("broken", filterlang.BuiltinMethod{
					Return: filterlang.TypeString,
				})
			},
			source: `def handle(request):
    x = request.path.broken()
    return next()
`,
			wantMessage: `has nil receiver type`,
		},
		{
			name: "nil method return type",
			register: func(registry *filterlang.Builtins) {
				registry.RegisterMethod("broken", filterlang.BuiltinMethod{
					Receiver: filterlang.TypeString,
				})
			},
			source: `def handle(request):
    x = request.path.broken()
    return next()
`,
			wantMessage: `has nil return type`,
		},
	}
	for _, testCase := range incompleteCases {
		t.Run(testCase.name, func(t *testing.T) {
			registry := filterlang.DefaultBuiltins()
			testCase.register(registry)
			module, parseErr := filterlang.Parse(testCase.source, filterlang.ParseOptions{})
			if parseErr != nil {
				t.Fatalf("Parse() unexpected error: %v", parseErr)
			}
			_, checkErr := filterlang.CheckWithBuiltins(module, registry)
			if checkErr == nil {
				t.Fatalf("CheckWithBuiltins() succeeded, want TypeError containing %q", testCase.wantMessage)
			}
			var typeErr *filterlang.TypeError
			if !errors.As(checkErr, &typeErr) {
				t.Fatalf("CheckWithBuiltins() error type = %T, want *filterlang.TypeError", checkErr)
			}
			if !strings.Contains(checkErr.Error(), testCase.wantMessage) {
				t.Errorf("CheckWithBuiltins() error = %q, want substring %q", checkErr.Error(), testCase.wantMessage)
			}
		})
	}
}

func TestCompileWithCustomBuiltinsAndHostOverride(t *testing.T) {
	// Extend DefaultBuiltins with a custom str method and a renamed Match method
	// that delegates through HostObject.CallMethod.
	extended := filterlang.DefaultBuiltins()
	extended.RegisterMethod("toUpperCase", filterlang.BuiltinMethod{
		Receiver: filterlang.TypeString,
		Return:   filterlang.TypeString,
		Eval: func(budget *filterlang.Budget, receiver filterlang.Value, _ []filterlang.Value) (filterlang.Value, error) {
			upper := strings.ToUpper(string(receiver.(filterlang.StringValue)))
			if err := budget.AllocString(len(upper)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(upper), nil
		},
	})
	extended.RegisterMethod("getNamed", filterlang.BuiltinMethod{
		Receiver:   filterlang.TypeMatch,
		Parameters: []filterlang.Type{filterlang.TypeString},
		Return:     &filterlang.Nullable{Inner: filterlang.TypeString},
		Eval: func(budget *filterlang.Budget, receiver filterlang.Value, args []filterlang.Value) (filterlang.Value, error) {
			result, found, err := receiver.(filterlang.HostValue).Object.CallMethod(budget, "named", args)
			if err != nil {
				return nil, err
			}
			if !found {
				return filterlang.None, nil
			}
			return result, nil
		},
	})

	source := `
PAT = re_compile(r"^/items/(?P<name>[a-z]+)$")

def handle(request):
    m = PAT.match(request.path)
    if m is not None:
        name = m.getNamed("name")
        if name is not None:
            return redirect(302, f"/upper/{name.toUpperCase()}")
    return next()
`
	program, err := filterlang.Compile("custom.fl", source, filterlang.CompileOptions{Builtins: extended})
	if err != nil {
		t.Fatalf("Compile() unexpected error: %v", err)
	}

	httpRequest, err := http.NewRequest(http.MethodGet, "https://example.com/items/widget", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() unexpected error: %v", err)
	}
	action, err := program.Eval(filterlang.RequestFromHTTP(httpRequest), filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("Program.Eval() unexpected error: %v", err)
	}
	if action.Kind != filterlang.ActionRedirect || action.Location != "/upper/WIDGET" {
		t.Errorf("Program.Eval() = %+v, want redirect to /upper/WIDGET", action)
	}

	// Verify a clean-slate Builtins can reuse default host actions under custom
	// names and define a user function named re_compile without triggering
	// compile-time regex compilation.
	defaults := filterlang.DefaultBuiltins()
	redirectFunction, ok := defaults.Function("redirect")
	if !ok {
		t.Fatal("DefaultBuiltins().Function(redirect) not found")
	}
	nextFunction, ok := defaults.Function("next")
	if !ok {
		t.Fatal("DefaultBuiltins().Function(next) not found")
	}
	startsWithMethods := defaults.Methods("startswith")
	if len(startsWithMethods) != 1 {
		t.Fatalf("DefaultBuiltins().Methods(startswith) len = %d, want 1", len(startsWithMethods))
	}

	clean := filterlang.NewBuiltins()
	clean.RegisterFunction("httpRedirect", redirectFunction)
	clean.RegisterFunction("passThrough", nextFunction)
	clean.RegisterMethod("startsWith", startsWithMethods[0])

	cleanSource := `
def re_compile(prefix: str) -> str:
    return prefix

def handle(request):
    if request.path.startsWith(re_compile("/go/")):
        return httpRedirect(301, "/target")
    return passThrough()
`
	cleanProgram, err := filterlang.Compile("clean.fl", cleanSource, filterlang.CompileOptions{Builtins: clean})
	if err != nil {
		t.Fatalf("Compile(clean) unexpected error: %v", err)
	}
	cleanRequest, err := http.NewRequest(http.MethodGet, "https://example.com/go/docs", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() unexpected error: %v", err)
	}
	cleanAction, err := cleanProgram.Eval(filterlang.RequestFromHTTP(cleanRequest), filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("cleanProgram.Eval() unexpected error: %v", err)
	}
	if cleanAction.Kind != filterlang.ActionRedirect || cleanAction.Status != 301 || cleanAction.Location != "/target" {
		t.Errorf("cleanProgram.Eval() = %+v, want 301 redirect to /target", cleanAction)
	}
}

func TestBuiltinsIsolationAndConcurrency(t *testing.T) {
	// Mutating DefaultBuiltins() or slices returned by Methods/Function must not
	// leak into defaultBuiltins or stored entries.
	mutatedDefault := filterlang.DefaultBuiltins()
	mutatedDefault.RegisterFunction("only_in_mutated", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Return: filterlang.TypeInt},
		Eval: func(*filterlang.Budget, []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(7), nil
		},
	})
	startsWithCopy := mutatedDefault.Methods("startswith")
	startsWithCopy[0].Parameters[0] = filterlang.TypeInt
	if got := filterlang.DefaultBuiltins().Methods("startswith")[0].Parameters[0]; got != filterlang.TypeString {
		t.Fatalf("defaultBuiltins startswith parameter mutated to %v, want str", got)
	}
	if got := mutatedDefault.Methods("startswith")[0].Parameters[0]; got != filterlang.TypeString {
		t.Fatalf("mutatedDefault startswith parameter mutated via Methods() return slice to %v, want str", got)
	}
	strFunctionCopy, _ := mutatedDefault.Function("str")
	strFunctionCopy.Signature.Parameters[0] = filterlang.TypeBool
	if freshStr, _ := filterlang.DefaultBuiltins().Function("str"); freshStr.Signature.Parameters[0] != filterlang.TypeInt {
		t.Fatalf("defaultBuiltins str parameter mutated to %v, want int", freshStr.Signature.Parameters[0])
	}

	// Mutating caller-owned Parameters slice after RegisterMethod/RegisterFunction
	// must not affect stored entries or clones.
	methodParameters := []filterlang.Type{filterlang.TypeString}
	functionParameters := []filterlang.Type{filterlang.TypeInt}
	isolated := filterlang.NewBuiltins()
	isolated.RegisterMethod("check", filterlang.BuiltinMethod{
		Receiver: filterlang.TypeString, Parameters: methodParameters, Return: filterlang.TypeBool,
	})
	isolated.RegisterFunction("check_fn", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Parameters: functionParameters, Return: filterlang.TypeBool},
	})
	methodParameters[0] = filterlang.TypeInt
	functionParameters[0] = filterlang.TypeString
	if got := isolated.Methods("check")[0].Parameters[0]; got != filterlang.TypeString {
		t.Fatalf("RegisterMethod aliased caller Parameters slice: got %v, want str", got)
	}
	if gotFunction, _ := isolated.Function("check_fn"); gotFunction.Signature.Parameters[0] != filterlang.TypeInt {
		t.Fatalf("RegisterFunction aliased caller Signature.Parameters slice: got %v, want int", gotFunction.Signature.Parameters[0])
	}

	module, err := filterlang.Parse(`def handle(request):
    x = only_in_mutated()
    return next()
`, filterlang.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if _, err := filterlang.Check(module); err == nil {
		t.Fatal("Check() accepted only_in_mutated after mutating DefaultBuiltins() copy")
	}

	// Mutating a custom Builtins after NewEvaluatorWithBuiltins must not race or
	// change behavior of concurrent Call invocations.
	custom := filterlang.NewBuiltins()
	custom.RegisterFunction("version", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Return: filterlang.TypeInt},
		Eval: func(*filterlang.Budget, []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(1), nil
		},
	})
	evalModule := &filterlang.Module{Declarations: []filterlang.Declaration{
		fnDecl("get_version", nil, retStmt(callExpr(idExpr("version")))),
	}}
	evaluator, err := filterlang.NewEvaluatorWithBuiltins(evalModule, custom, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluatorWithBuiltins() unexpected error: %v", err)
	}

	// Mutate custom concurrently with evaluator.Call to verify isolation under -race.
	var waitGroup sync.WaitGroup
	waitGroup.Add(1)
	go func() {
		defer waitGroup.Done()
		for i := range 20 {
			custom.RegisterFunction("version", filterlang.BuiltinFunction{
				Signature: &filterlang.Function{Return: filterlang.TypeInt},
				Eval: func(*filterlang.Budget, []filterlang.Value) (filterlang.Value, error) {
					return filterlang.IntValue(int64(i + 2)), nil
				},
			})
		}
	}()
	for range 8 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for range 10 {
				got, callErr := evaluator.Call("get_version", nil, filterlang.EvalLimits{})
				if callErr != nil {
					t.Errorf("Call(get_version) unexpected error: %v", callErr)
					return
				}
				if !got.Equal(filterlang.IntValue(1)) {
					t.Errorf("Call(get_version) = %v, want 1", got)
					return
				}
			}
		}()
	}
	waitGroup.Wait()
}
