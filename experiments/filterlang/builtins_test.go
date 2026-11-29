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
	elem := &filterlang.TypeVariable{ID: 0}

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
			out := string(runes[start:])
			if err := budget.AllocString(len(out)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(out), nil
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
			out := string(runes[start:end])
			if err := budget.AllocString(len(out)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(out), nil
		},
	})
	builtins.RegisterMethod("at", filterlang.BuiltinMethod{
		Receiver:   &filterlang.List{Element: elem},
		Parameters: []filterlang.Type{filterlang.TypeInt},
		Return:     &filterlang.Nullable{Inner: elem},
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
		Receiver: &filterlang.List{Element: elem},
		Return:   filterlang.TypeInt,
		Eval: func(_ *filterlang.Budget, receiver filterlang.Value, _ []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(receiver.(*filterlang.ListValue).Len()), nil
		},
	})
	return builtins
}

func TestCustomBuiltinsCheckAndEval(t *testing.T) {
	tsBuiltins := newTypeScriptStyleBuiltins()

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

	checkResult, err := filterlang.CheckWithBuiltins(module, tsBuiltins)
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
		Parameters: []filterlang.Type{&filterlang.List{Element: quantified}},
		Return:     &filterlang.Nullable{Inner: quantified},
	}).String()
	if got := firstItemScheme.Body.String(); got != wantFirstItem {
		t.Errorf("first_item type = %q, want %q", got, wantFirstItem)
	}

	evaluator, err := filterlang.NewEvaluatorWithBuiltins(module, tsBuiltins, nil, filterlang.InitLimits{})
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

	// Verify list.at negative index miss returns None.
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
	tsBuiltins := newTypeScriptStyleBuiltins()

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
	}

	for _, testCase := range checkErrorCases {
		t.Run(testCase.name, func(t *testing.T) {
			module, err := filterlang.Parse(testCase.source, filterlang.ParseOptions{})
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			_, err = filterlang.CheckWithBuiltins(module, tsBuiltins)
			if err == nil {
				t.Fatalf("CheckWithBuiltins() succeeded, want error containing %q", testCase.wantMessage)
			}
			if !strings.Contains(err.Error(), testCase.wantMessage) {
				t.Errorf("CheckWithBuiltins() error = %q, want substring %q", err.Error(), testCase.wantMessage)
			}
		})
	}

	// Verify evaluator also rejects Python built-ins when given a custom registry directly.
	evalRejectCases := []struct {
		name string
		expr filterlang.Expression
	}{
		{"unregistered len", callExpr(idExpr("len"), strExpr("abc"))},
		{"unregistered str.lower", callExpr(attrExpr(strExpr("ABC"), "lower"))},
	}
	for _, testCase := range evalRejectCases {
		t.Run("eval_"+testCase.name, func(t *testing.T) {
			module := &filterlang.Module{Declarations: []filterlang.Declaration{
				fnDecl("main", nil, retStmt(testCase.expr)),
			}}
			evaluator, err := filterlang.NewEvaluatorWithBuiltins(module, tsBuiltins, nil, filterlang.InitLimits{})
			if err != nil {
				t.Fatalf("NewEvaluatorWithBuiltins() unexpected error: %v", err)
			}
			if _, err := evaluator.Call("main", nil, filterlang.EvalLimits{}); err == nil {
				t.Fatalf("Call(main) succeeded for %s, want error", testCase.name)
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

	httpReq, err := http.NewRequest(http.MethodGet, "https://example.com/items/widget", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() unexpected error: %v", err)
	}
	action, err := program.Eval(filterlang.RequestFromHTTP(httpReq), filterlang.EvalLimits{})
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
	redirectFn, ok := defaults.Function("redirect")
	if !ok {
		t.Fatal("DefaultBuiltins().Function(redirect) not found")
	}
	nextFn, ok := defaults.Function("next")
	if !ok {
		t.Fatal("DefaultBuiltins().Function(next) not found")
	}
	startsWithMethods := defaults.Methods("startswith")
	if len(startsWithMethods) != 1 {
		t.Fatalf("DefaultBuiltins().Methods(startswith) len = %d, want 1", len(startsWithMethods))
	}

	clean := filterlang.NewBuiltins()
	clean.RegisterFunction("httpRedirect", redirectFn)
	clean.RegisterFunction("passThrough", nextFn)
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
	cleanReq, err := http.NewRequest(http.MethodGet, "https://example.com/go/docs", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() unexpected error: %v", err)
	}
	cleanAction, err := cleanProgram.Eval(filterlang.RequestFromHTTP(cleanReq), filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("cleanProgram.Eval() unexpected error: %v", err)
	}
	if cleanAction.Kind != filterlang.ActionRedirect || cleanAction.Status != 301 || cleanAction.Location != "/target" {
		t.Errorf("cleanProgram.Eval() = %+v, want 301 redirect to /target", cleanAction)
	}
}

func TestBuiltinsIsolationAndConcurrency(t *testing.T) {
	// Mutating DefaultBuiltins() must not leak into default Check/NewEvaluator.
	mutatedDefault := filterlang.DefaultBuiltins()
	mutatedDefault.RegisterFunction("only_in_mutated", filterlang.BuiltinFunction{
		Signature: &filterlang.Function{Return: filterlang.TypeInt},
		Eval: func(*filterlang.Budget, []filterlang.Value) (filterlang.Value, error) {
			return filterlang.IntValue(7), nil
		},
	})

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
