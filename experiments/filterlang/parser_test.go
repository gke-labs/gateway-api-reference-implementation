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
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func parseMustSucceed(t *testing.T, source string) *filterlang.Module {
	t.Helper()
	module, err := filterlang.Parse(source, filterlang.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse unexpected error: %v (source: %q)", err, source)
	}
	assertValidSpans(t, module)
	return module
}

func formatExpression(expression filterlang.Expression) string {
	switch node := expression.(type) {
	case *filterlang.BoolLiteral:
		if node.Value {
			return "True"
		}
		return "False"
	case *filterlang.IntLiteral:
		return fmt.Sprintf("%d", node.Value)
	case *filterlang.StringLiteral:
		return fmt.Sprintf("%q", node.Value)
	case *filterlang.NoneLiteral:
		return "None"
	case *filterlang.IdentifierExpression:
		return node.Name
	case *filterlang.UnaryExpression:
		return fmt.Sprintf("(%s %s)", node.Operator, formatExpression(node.Operand))
	case *filterlang.BinaryExpression:
		return fmt.Sprintf("(%s %s %s)", node.Operator, formatExpression(node.Left), formatExpression(node.Right))
	case *filterlang.CallExpression:
		parts := make([]string, len(node.Arguments))
		for i, argument := range node.Arguments {
			parts[i] = formatExpression(argument)
		}
		return fmt.Sprintf("(call %s [%s])", formatExpression(node.Callee), strings.Join(parts, ", "))
	case *filterlang.AttributeExpression:
		return fmt.Sprintf("(. %s %s)", formatExpression(node.Object), node.Attribute)
	case *filterlang.SliceExpression:
		start, end := "_", "_"
		if node.Start != nil {
			start = formatExpression(node.Start)
		}
		if node.End != nil {
			end = formatExpression(node.End)
		}
		return fmt.Sprintf("(slice %s %s:%s)", formatExpression(node.Object), start, end)
	case *filterlang.ListLiteral:
		parts := make([]string, len(node.Elements))
		for i, element := range node.Elements {
			parts[i] = formatExpression(element)
		}
		return fmt.Sprintf("[%s]", strings.Join(parts, ", "))
	case *filterlang.TupleLiteral:
		parts := make([]string, len(node.Elements))
		for i, element := range node.Elements {
			parts[i] = formatExpression(element)
		}
		return fmt.Sprintf("(tuple %s)", strings.Join(parts, ", "))
	case *filterlang.DictLiteral:
		parts := make([]string, len(node.Entries))
		for i, entry := range node.Entries {
			parts[i] = fmt.Sprintf("%s:%s", formatExpression(entry.Key), formatExpression(entry.Value))
		}
		return fmt.Sprintf("{%s}", strings.Join(parts, ", "))
	case *filterlang.FStringExpression:
		parts := make([]string, len(node.Parts))
		for i, part := range node.Parts {
			parts[i] = formatExpression(part)
		}
		return fmt.Sprintf("(fstr %s)", strings.Join(parts, " "))
	default:
		return fmt.Sprintf("<unknown %T>", expression)
	}
}

func formatType(annotation filterlang.TypeAnnotation) string {
	switch node := annotation.(type) {
	case nil:
		return ""
	case *filterlang.NamedType:
		return node.Name
	case *filterlang.ListType:
		return fmt.Sprintf("list[%s]", formatType(node.Element))
	case *filterlang.DictType:
		return fmt.Sprintf("dict[%s, %s]", formatType(node.Key), formatType(node.Value))
	case *filterlang.TupleType:
		parts := make([]string, len(node.Elements))
		for i, element := range node.Elements {
			parts[i] = formatType(element)
		}
		return fmt.Sprintf("tuple[%s]", strings.Join(parts, ", "))
	case *filterlang.NullableType:
		return fmt.Sprintf("(%s | None)", formatType(node.Inner))
	default:
		return fmt.Sprintf("<unknown %T>", annotation)
	}
}

func assertValidSpans(t *testing.T, node filterlang.Node) {
	t.Helper()
	if node == nil {
		return
	}
	if !node.SourceSpan().IsValid() {
		t.Errorf("%T has invalid span %v", node, node.SourceSpan())
	}
	switch typed := node.(type) {
	case *filterlang.Module:
		for _, declaration := range typed.Declarations {
			assertValidSpans(t, declaration)
		}
	case *filterlang.ConstantDeclaration:
		assertValidSpans(t, typed.Type)
		assertValidSpans(t, typed.Value)
	case *filterlang.FunctionDeclaration:
		for _, parameter := range typed.Parameters {
			if !parameter.Span.IsValid() {
				t.Errorf("Parameter %q has invalid span %v", parameter.Name, parameter.Span)
			}
			assertValidSpans(t, parameter.Type)
		}
		assertValidSpans(t, typed.ReturnType)
		for _, statement := range typed.Body {
			assertValidSpans(t, statement)
		}
	case *filterlang.AssignStatement:
		assertValidSpans(t, typed.Type)
		assertValidSpans(t, typed.Value)
	case *filterlang.AttributeAssignStatement:
		assertValidSpans(t, typed.Object)
		assertValidSpans(t, typed.Value)
	case *filterlang.IndexAssignStatement:
		assertValidSpans(t, typed.Object)
		assertValidSpans(t, typed.Index)
		assertValidSpans(t, typed.Value)
	case *filterlang.IfStatement:
		for _, branch := range typed.Branches {
			if !branch.Span.IsValid() {
				t.Errorf("IfBranch has invalid span %v", branch.Span)
			}
			assertValidSpans(t, branch.Condition)
			for _, statement := range branch.Body {
				assertValidSpans(t, statement)
			}
		}
		for _, statement := range typed.Else {
			assertValidSpans(t, statement)
		}
	case *filterlang.ForStatement:
		assertValidSpans(t, typed.Iterable)
		for _, statement := range typed.Body {
			assertValidSpans(t, statement)
		}
	case *filterlang.WhileStatement:
		assertValidSpans(t, typed.Condition)
		for _, statement := range typed.Body {
			assertValidSpans(t, statement)
		}
	case *filterlang.ReturnStatement:
		assertValidSpans(t, typed.Value)
	case *filterlang.UnaryExpression:
		assertValidSpans(t, typed.Operand)
	case *filterlang.BinaryExpression:
		assertValidSpans(t, typed.Left)
		assertValidSpans(t, typed.Right)
	case *filterlang.CallExpression:
		assertValidSpans(t, typed.Callee)
		for _, argument := range typed.Arguments {
			assertValidSpans(t, argument)
		}
	case *filterlang.AttributeExpression:
		assertValidSpans(t, typed.Object)
	case *filterlang.SliceExpression:
		assertValidSpans(t, typed.Object)
		assertValidSpans(t, typed.Start)
		assertValidSpans(t, typed.End)
	case *filterlang.ListLiteral:
		for _, element := range typed.Elements {
			assertValidSpans(t, element)
		}
	case *filterlang.TupleLiteral:
		for _, element := range typed.Elements {
			assertValidSpans(t, element)
		}
	case *filterlang.DictLiteral:
		for _, entry := range typed.Entries {
			if !entry.Span.IsValid() {
				t.Errorf("DictEntry has invalid span %v", entry.Span)
			}
			assertValidSpans(t, entry.Key)
			assertValidSpans(t, entry.Value)
		}
	case *filterlang.FStringExpression:
		for _, part := range typed.Parts {
			assertValidSpans(t, part)
		}
	case *filterlang.ListType:
		assertValidSpans(t, typed.Element)
	case *filterlang.DictType:
		assertValidSpans(t, typed.Key)
		assertValidSpans(t, typed.Value)
	case *filterlang.TupleType:
		for _, element := range typed.Elements {
			assertValidSpans(t, element)
		}
	case *filterlang.NullableType:
		assertValidSpans(t, typed.Inner)
	}
}

func TestParseEmptyModule(t *testing.T) {
	module := parseMustSucceed(t, `
# only comments
`)
	if len(module.Declarations) != 0 {
		t.Fatalf("len(Declarations) = %d, want 0", len(module.Declarations))
	}
	if want := makeSpan(3, 1, 3, 1); module.Span != want {
		t.Errorf("Module.Span = %v, want %v", module.Span, want)
	}
}

func TestParseDeclarationsAndTypeAnnotations(t *testing.T) {
	source := `PLAIN = 42
TYPED: dict[str, list[tuple[str, int | None] | None]] | None = None
NONE_CONST: None = None
def helper(
    request: Request,
    fallback: tuple[str, int, bool,],
    untyped,
) -> Action:
    return next()`

	module := parseMustSucceed(t, source)
	if len(module.Declarations) != 4 {
		t.Fatalf("len(Declarations) = %d, want 4", len(module.Declarations))
	}

	plain, ok := module.Declarations[0].(*filterlang.ConstantDeclaration)
	if !ok || plain.Name != "PLAIN" || plain.Type != nil || formatExpression(plain.Value) != "42" {
		t.Fatalf("Declarations[0] = %#v, want PLAIN = 42", module.Declarations[0])
	}
	if want := makeSpan(1, 1, 1, 11); plain.Span != want {
		t.Errorf("PLAIN.Span = %v, want %v", plain.Span, want)
	}

	typed := module.Declarations[1].(*filterlang.ConstantDeclaration)
	wantType := "(dict[str, list[(tuple[str, (int | None)] | None)]] | None)"
	if got := formatType(typed.Type); got != wantType {
		t.Errorf("TYPED.Type = %q, want %q", got, wantType)
	}

	noneConstant := module.Declarations[2].(*filterlang.ConstantDeclaration)
	if got := formatType(noneConstant.Type); got != "None" {
		t.Errorf("NONE_CONST.Type = %q, want %q", got, "None")
	}

	function := module.Declarations[3].(*filterlang.FunctionDeclaration)
	if function.Name != "helper" || len(function.Parameters) != 3 || formatType(function.ReturnType) != "Action" {
		t.Fatalf("unexpected FunctionDeclaration: %#v", function)
	}
	if formatType(function.Parameters[0].Type) != "Request" ||
		formatType(function.Parameters[1].Type) != "tuple[str, int, bool]" ||
		function.Parameters[2].Type != nil {
		t.Errorf("unexpected parameter types: %#v", function.Parameters)
	}
	if want := makeSpan(4, 1, 9, 18); function.Span != want {
		t.Errorf("helper.Span = %v, want %v", function.Span, want)
	}
}

func TestParseStatements(t *testing.T) {
	source := `def run(items: list[tuple[str, str]]) -> str:
    result: str = ""
    a, b = ("x", "y")
    i = 0
    while i < 3:
        if i == 0:
            i = i + 1
            continue
        elif i == 1:
            pass
        else:
            break
        i = i + 1
    for key, value in items:
        result = key + value
    for pair in items:
        pass
    return result`

	module := parseMustSucceed(t, source)
	function := module.Declarations[0].(*filterlang.FunctionDeclaration)
	if len(function.Body) != 7 {
		t.Fatalf("len(Body) = %d, want 7", len(function.Body))
	}

	assignTyped := function.Body[0].(*filterlang.AssignStatement)
	if len(assignTyped.Targets) != 1 || assignTyped.Targets[0] != "result" || formatType(assignTyped.Type) != "str" {
		t.Errorf("Body[0] = %#v", assignTyped)
	}
	assignTuple := function.Body[1].(*filterlang.AssignStatement)
	if strings.Join(assignTuple.Targets, ",") != "a,b" || assignTuple.Type != nil {
		t.Errorf("Body[1] = %#v", assignTuple)
	}

	whileStatement := function.Body[3].(*filterlang.WhileStatement)
	if formatExpression(whileStatement.Condition) != "(< i 3)" || len(whileStatement.Body) != 2 {
		t.Errorf("WhileStatement = %#v", whileStatement)
	}
	ifStatement := whileStatement.Body[0].(*filterlang.IfStatement)
	if len(ifStatement.Branches) != 2 || len(ifStatement.Else) != 1 {
		t.Fatalf("IfStatement branches=%d else=%d, want 2, 1", len(ifStatement.Branches), len(ifStatement.Else))
	}
	if _, ok := ifStatement.Branches[0].Body[1].(*filterlang.ContinueStatement); !ok {
		t.Errorf("want ContinueStatement, got %T", ifStatement.Branches[0].Body[1])
	}
	if _, ok := ifStatement.Branches[1].Body[0].(*filterlang.PassStatement); !ok {
		t.Errorf("want PassStatement, got %T", ifStatement.Branches[1].Body[0])
	}
	if _, ok := ifStatement.Else[0].(*filterlang.BreakStatement); !ok {
		t.Errorf("want BreakStatement, got %T", ifStatement.Else[0])
	}

	forUnpack := function.Body[4].(*filterlang.ForStatement)
	if strings.Join(forUnpack.Targets, ",") != "key,value" {
		t.Errorf("ForStatement targets = %v, want [key value]", forUnpack.Targets)
	}
	forSingle := function.Body[5].(*filterlang.ForStatement)
	if strings.Join(forSingle.Targets, ",") != "pair" {
		t.Errorf("ForStatement targets = %v, want [pair]", forSingle.Targets)
	}
	if _, ok := function.Body[6].(*filterlang.ReturnStatement); !ok {
		t.Errorf("want ReturnStatement, got %T", function.Body[6])
	}
}

func TestParseExpressionPrecedenceAndLiterals(t *testing.T) {
	cases := []struct {
		expression string
		want       string
	}{
		{`a or b and c`, `(or a (and b c))`},
		{`a and b or c and d`, `(or (and a b) (and c d))`},
		{`not a and b`, `(and (not a) b)`},
		{`a and not b == c or d`, `(or (and a (not (== b c))) d)`},
		{`not not a`, `(not (not a))`},
		{`not a is None`, `(not (is a None))`},
		{`not a in b`, `(not (in a b))`},
		{`(a == b) == c`, `(== (== a b) c)`},
		{`a is not None and b not in c`, `(and (is not a None) (not in b c))`},
		{`a is None or b in c`, `(or (is a None) (in b c))`},
		{`a + b * c - d // e % f`, `(- (+ a (* b c)) (% (// d e) f))`},
		{`1 - 2 - 3`, `(- (- 1 2) 3)`},
		{`12 // 3 // 2`, `(// (// 12 3) 2)`},
		{`(a + b) * c`, `(* (+ a b) c)`},
		{`-a * -b`, `(* (- a) (- b))`},
		{`--a`, `(- (- a))`},
		{`-a.b(1)[0:2]`, `(- (slice (call (. a b) [1]) 0:2))`},
		{`not -a == 1`, `(not (== (- a) 1))`},
		{`a <= b and c >= d and e < f and g > h and i != j`, `(and (and (and (and (<= a b) (>= c d)) (< e f)) (> g h)) (!= i j))`},
		{`s[:]`, `(slice s _:_)`},
		{`s[1:]`, `(slice s 1:_)`},
		{`s[:2]`, `(slice s _:2)`},
		{`s[a + 1:b - 1]`, `(slice s (+ a 1):(- b 1))`},
		{`[]`, `[]`},
		{`[1, 2,]`, `[1, 2]`},
		{`{}`, `{}`},
		{`{"a": 1, "b": 2,}`, `{"a":1, "b":2}`},
		{`(1, 2,)`, `(tuple 1, 2)`},
		{`(1, 2, 3)`, `(tuple 1, 2, 3)`},
		{`True and False or None`, `(or (and True False) None)`},
		{`f""`, `(fstr )`},
		{`f"hi {name}!"`, `(fstr "hi " name "!")`},
		{`f"{{k}}={ {'k': f'v={x}'}.get('k') }"`, `(fstr "{k}=" (call (. {"k":(fstr "v=" x)} get) ["k"]))`},
	}

	for _, testCase := range cases {
		t.Run(testCase.expression, func(t *testing.T) {
			module := parseMustSucceed(t, "X = "+testCase.expression)
			declaration := module.Declarations[0].(*filterlang.ConstantDeclaration)
			if got := formatExpression(declaration.Value); got != testCase.want {
				t.Errorf("Parse(%q) = %s, want %s", testCase.expression, got, testCase.want)
			}
		})
	}
}

func TestParseK8sIOScript(t *testing.T) {
	source := `GIT_REPO_PATTERN = re_compile(r"^/(?P<repo>[^/]+)/?$")
GO_SHORT_LINKS: list[tuple[str, str]] = [
    ("/b", "https://github.com/kubernetes/kubernetes/issues"),
    ("/pr", "https://github.com/kubernetes/kubernetes/pulls"),
]

def unwrap_or(value, fallback):
    if value is not None:
        return value
    return fallback

def trim_slashes(path: str) -> str:
    result = path
    while len(result) > 1 and result[len(result) - 1:] == "/":
        result = result[:len(result) - 1]
    return result

def handle(request: Request) -> Action:
    target = request.query.get("target")
    if target is not None:
        return redirect(302, f"https://cs.k8s.io/?q={url_query_escape(target)}")
    for prefix, destination in GO_SHORT_LINKS:
        if trim_slashes(request.path) == prefix:
            return redirect(302, destination)
    match = GIT_REPO_PATTERN.match(request.path)
    if match is None:
        return next()
    repo = unwrap_or(match.named("repo"), "kubernetes")
    return respond(
        200,
        f'<meta name="go-import" content="k8s.io/{html_escape(repo)}">',
        {"Content-Type": "text/html; charset=utf-8"},
    )`

	module := parseMustSucceed(t, source)
	if len(module.Declarations) != 5 {
		t.Fatalf("len(Declarations) = %d, want 5", len(module.Declarations))
	}

	// Verify span accuracy inside an f-string call expression.
	handle := module.Declarations[4].(*filterlang.FunctionDeclaration)
	ifStatement := handle.Body[1].(*filterlang.IfStatement)
	returnStatement := ifStatement.Branches[0].Body[0].(*filterlang.ReturnStatement)
	call := returnStatement.Value.(*filterlang.CallExpression)
	fstring := call.Arguments[1].(*filterlang.FStringExpression)
	escapeCall := fstring.Parts[1].(*filterlang.CallExpression)
	targetIdentifier := escapeCall.Arguments[0].(*filterlang.IdentifierExpression)
	if want := makeSpan(21, 71, 21, 77); targetIdentifier.Span != want {
		t.Errorf("target identifier span = %v, want %v", targetIdentifier.Span, want)
	}
}

func TestParseResourceLimits(t *testing.T) {
	// MaxSourceBytes is enforced through the lexer.
	_, err := filterlang.Parse("X = 123", filterlang.ParseOptions{MaxSourceBytes: 4})
	var lexErr *filterlang.LexError
	if !errors.As(err, &lexErr) {
		t.Fatalf("Parse above MaxSourceBytes error = %v, want *LexError", err)
	}

	// Exact MaxASTNodes boundary: Module + ConstantDeclaration + IntLiteral = 3 nodes.
	if _, err := filterlang.Parse("X = 1", filterlang.ParseOptions{MaxASTNodes: 3}); err != nil {
		t.Fatalf("Parse at exact MaxASTNodes failed: %v", err)
	}
	_, err = filterlang.Parse("X = 1", filterlang.ParseOptions{MaxASTNodes: 2})
	var parseErr *filterlang.ParseError
	if !errors.As(err, &parseErr) {
		t.Fatalf("Parse above MaxASTNodes error = %v, want *ParseError", err)
	}
	if want := makeSpan(1, 5, 1, 6); parseErr.Span != want {
		t.Errorf("MaxASTNodes error span = %v, want %v", parseErr.Span, want)
	}
	if !strings.Contains(parseErr.Message, "AST node count exceeds limit") {
		t.Errorf("MaxASTNodes error message = %q", parseErr.Message)
	}

	// DefaultMaxASTNodes and deeply nested payloads fail cleanly.
	deepLists := "X = " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	if _, err := filterlang.Parse(deepLists, filterlang.ParseOptions{}); !errors.As(err, &parseErr) {
		t.Fatalf("deeply nested list error = %v, want *ParseError", err)
	}

	deepParentheses := "X = " + strings.Repeat("(", 64) + "1" + strings.Repeat(")", 64)
	if _, err := filterlang.Parse(deepParentheses, filterlang.ParseOptions{MaxASTNodes: 32}); !errors.As(err, &parseErr) {
		t.Fatalf("deeply nested parentheses error = %v, want *ParseError", err)
	}

	deepTypes := "X: " + strings.Repeat("list[", 50) + "int" + strings.Repeat("]", 50) + " = []"
	if _, err := filterlang.Parse(deepTypes, filterlang.ParseOptions{MaxASTNodes: 32}); !errors.As(err, &parseErr) {
		t.Fatalf("deeply nested types error = %v, want *ParseError", err)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name        string
		source      string
		wantSpan    filterlang.Span
		wantMessage string
	}{
		{"top-level indentation", "    X = 1", makeSpan(1, 1, 1, 5), "unexpected indentation"},
		{"statement at top level", "return 1", makeSpan(1, 1, 1, 7), "expected top-level declaration"},
		{"constant missing assign", "X: int", makeSpan(1, 7, 1, 7), "expected = in constant declaration"},
		{"nested def", `def f():
    def g():
        pass`, makeSpan(2, 5, 2, 8), "expected statement"},
		{"single-line suite", "def f(): pass", makeSpan(1, 10, 1, 14), "expected NEWLINE after ':'"},
		{"missing indent after colon", `def f():
return 1`, makeSpan(2, 1, 2, 7), "expected INDENT"},
		{"unexpected indent in block", `def f():
    a = 1
      b = 2`, makeSpan(3, 1, 3, 7), "unexpected indentation"},
		{"stray elif", `def f():
    elif True:
        pass`, makeSpan(2, 5, 2, 9), "expected statement"},
		{"stray else", `def f():
    else:
        pass`, makeSpan(2, 5, 2, 9), "expected statement"},
		{"bare expression statement", `def f():
    foo(1)`, makeSpan(2, 8, 2, 9), "expected '=', ':', or ','"},
		{"bare attribute expression", `def f():
    a.b`, makeSpan(2, 8, 2, 8), "expected '=' in assignment"},
		{"bare method call statement", `def f():
    a.b(1)`, makeSpan(2, 8, 2, 9), "expected '=' in assignment"},
		{"bare index expression", `def f():
    a[0]`, makeSpan(2, 9, 2, 9), "expected = in index assignment"},
		{"annotated tuple assignment", `def f():
    a, b: int = x`, makeSpan(2, 9, 2, 10), "expected = in assignment"},
		{"trailing comma in assign target", `def f():
    a, = x`, makeSpan(2, 8, 2, 9), "expected IDENTIFIER in assignment target list"},
		{"unparenthesized rhs tuple", `def f():
    a, b = 1, 2`, makeSpan(2, 13, 2, 14), "expected NEWLINE after assignment"},
		{"bare return", `def f():
    return`, makeSpan(2, 11, 2, 11), "expected expression"},
		{"for trailing comma", `def f():
    for a, in xs:
        pass`, makeSpan(2, 12, 2, 14), "expected IDENTIFIER in loop target list"},
		{"not inside comparison", "X = a == not b", makeSpan(1, 10, 1, 13), "unexpected 'not'"},
		{"chained less-than comparison", "X = a < b < c", makeSpan(1, 11, 1, 12), "chained comparisons are not supported"},
		{"chained equality comparison", "X = a == b == c", makeSpan(1, 12, 1, 14), "chained comparisons are not supported"},
		{"chained is and equality comparison", "X = a is None == True", makeSpan(1, 15, 1, 17), "chained comparisons are not supported"},
		{"chained two-token comparison", "X = a == b is not True", makeSpan(1, 12, 1, 18), "chained comparisons are not supported"},
		{"not inside unary minus", "X = -not a", makeSpan(1, 6, 1, 9), "unexpected 'not'"},
		{"unary plus", "X = +1", makeSpan(1, 5, 1, 6), "expected expression"},
		{"dangling not binary", "X = a not b", makeSpan(1, 7, 1, 10), "expected NEWLINE after constant declaration"},
		{"empty tuple", "X = ()", makeSpan(1, 5, 1, 7), "empty tuple is not allowed"},
		{"single-element tuple", "X = (1,)", makeSpan(1, 5, 1, 9), "tuple literal requires at least two elements"},
		{"missing closing parenthesis", "X = (1 2)", makeSpan(1, 8, 1, 9), "expected ')' or ',' in parenthesized expression"},
		{"adjacent strings", `X = "a" "b"`, makeSpan(1, 9, 1, 12), "expected NEWLINE after constant declaration"},
		{"integer overflow", "X = 9223372036854775808", makeSpan(1, 5, 1, 24), "out of 64-bit signed range"},
		{"empty f-string interpolation", `X = f"a{}b"`, makeSpan(1, 8, 1, 10), "empty expression in f-string"},
		{"f-string format spec", `X = f"{x:02d}"`, makeSpan(1, 9, 1, 10), "expected } after f-string expression"},
		{"single-element indexing", "X = s[0]", makeSpan(1, 8, 1, 9), "expected : in slice expression"},
		{"empty brackets", "X = s[]", makeSpan(1, 7, 1, 8), "expected ':' in slice expression"},
		{"slice with step", "X = s[0:1:2]", makeSpan(1, 10, 1, 11), "expected ] after slice expression"},
		{"dict missing colon", `X = {"a", 1}`, makeSpan(1, 9, 1, 10), "expected : after dictionary key"},
		{"general union type", `X: str | int = "a"`, makeSpan(1, 10, 1, 13), "expected None after '|'"},
		{"double nullable type", "X: str | None | None = None", makeSpan(1, 15, 1, 16), "expected = in constant declaration"},
		{"bare list type", "X: list = []", makeSpan(1, 9, 1, 10), "expected [ after 'list' type"},
		{"empty tuple type", "X: tuple[] = (1, 2)", makeSpan(1, 10, 1, 11), "expected type annotation"},
		{"single-element tuple type", "X: tuple[int] = (1, 2)", makeSpan(1, 13, 1, 14), "expected , in tuple type"},
		{"trailing comma single tuple type", "X: tuple[int,] = (1, 2)", makeSpan(1, 14, 1, 15), "expected type annotation"},
		{"type arguments on named type", `X: str[int] = "a"`, makeSpan(1, 4, 1, 7), "does not accept type arguments"},
		{"non-identifier type", "X: 1 = 2", makeSpan(1, 4, 1, 5), "expected type annotation"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Parse(testCase.source, filterlang.ParseOptions{})
			var parseErr *filterlang.ParseError
			if !errors.As(err, &parseErr) {
				t.Fatalf("Parse(%q) error = %v, want *ParseError", testCase.source, err)
			}
			if parseErr.Span != testCase.wantSpan {
				t.Errorf("ParseError.Span = %v, want %v (message: %q)", parseErr.Span, testCase.wantSpan, parseErr.Message)
			}
			if !strings.Contains(parseErr.Message, testCase.wantMessage) {
				t.Errorf("ParseError.Message = %q, want substring %q", parseErr.Message, testCase.wantMessage)
			}
			if !strings.HasPrefix(parseErr.Error(), testCase.wantSpan.String()+": ") {
				t.Errorf("ParseError.Error() = %q, want prefix %q", parseErr.Error(), testCase.wantSpan.String()+": ")
			}
		})
	}
}
