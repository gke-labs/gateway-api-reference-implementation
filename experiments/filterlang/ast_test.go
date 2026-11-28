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
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func spanAt(line, startColumn, endColumn int) filterlang.Span {
	return filterlang.Span{
		Start: filterlang.Position{Line: line, Column: startColumn},
		End:   filterlang.Position{Line: line, Column: endColumn},
	}
}

func TestASTNodeSourceSpans(t *testing.T) {
	declarations := []filterlang.Declaration{
		&filterlang.ConstantDeclaration{Name: "LIMIT", Span: spanAt(1, 1, 10)},
		&filterlang.FunctionDeclaration{Name: "handle", Span: spanAt(2, 1, 20)},
	}
	for i, declaration := range declarations {
		want := spanAt(i+1, 1, (i+1)*10)
		if got := declaration.SourceSpan(); got != want {
			t.Errorf("declaration[%d].SourceSpan() = %v, want %v", i, got, want)
		}
	}

	statements := []filterlang.Statement{
		&filterlang.AssignStatement{Targets: []string{"x"}, Span: spanAt(1, 1, 5)},
		&filterlang.IfStatement{Span: spanAt(2, 1, 5)},
		&filterlang.ForStatement{Targets: []string{"item"}, Span: spanAt(3, 1, 5)},
		&filterlang.WhileStatement{Span: spanAt(4, 1, 5)},
		&filterlang.ReturnStatement{Span: spanAt(5, 1, 5)},
		&filterlang.BreakStatement{Span: spanAt(6, 1, 5)},
		&filterlang.ContinueStatement{Span: spanAt(7, 1, 5)},
		&filterlang.PassStatement{Span: spanAt(8, 1, 5)},
	}
	for i, statement := range statements {
		want := spanAt(i+1, 1, 5)
		if got := statement.SourceSpan(); got != want {
			t.Errorf("statement[%d].SourceSpan() = %v, want %v", i, got, want)
		}
	}

	expressions := []filterlang.Expression{
		&filterlang.BoolLiteral{Value: true, Span: spanAt(1, 1, 5)},
		&filterlang.IntLiteral{Value: 302, Span: spanAt(2, 1, 5)},
		&filterlang.StringLiteral{Value: "ok", Span: spanAt(3, 1, 5)},
		&filterlang.NoneLiteral{Span: spanAt(4, 1, 5)},
		&filterlang.FStringExpression{Span: spanAt(5, 1, 5)},
		&filterlang.ListLiteral{Span: spanAt(6, 1, 5)},
		&filterlang.DictLiteral{Span: spanAt(7, 1, 5)},
		&filterlang.TupleLiteral{Span: spanAt(8, 1, 5)},
		&filterlang.IdentifierExpression{Name: "request", Span: spanAt(9, 1, 5)},
		&filterlang.UnaryExpression{Operator: filterlang.UnaryNot, Span: spanAt(10, 1, 5)},
		&filterlang.BinaryExpression{Operator: filterlang.BinaryAdd, Span: spanAt(11, 1, 5)},
		&filterlang.CallExpression{Span: spanAt(12, 1, 5)},
		&filterlang.AttributeExpression{Attribute: "path", Span: spanAt(13, 1, 5)},
		&filterlang.SliceExpression{Span: spanAt(14, 1, 5)},
	}
	for i, expression := range expressions {
		want := spanAt(i+1, 1, 5)
		if got := expression.SourceSpan(); got != want {
			t.Errorf("expression[%d].SourceSpan() = %v, want %v", i, got, want)
		}
	}

	annotations := []filterlang.TypeAnnotation{
		&filterlang.NamedType{Name: "str", Span: spanAt(1, 1, 4)},
		&filterlang.ListType{Span: spanAt(2, 1, 4)},
		&filterlang.DictType{Span: spanAt(3, 1, 4)},
		&filterlang.TupleType{Span: spanAt(4, 1, 4)},
		&filterlang.NullableType{Span: spanAt(5, 1, 4)},
	}
	for i, annotation := range annotations {
		want := spanAt(i+1, 1, 4)
		if got := annotation.SourceSpan(); got != want {
			t.Errorf("annotation[%d].SourceSpan() = %v, want %v", i, got, want)
		}
	}

	module := &filterlang.Module{Declarations: declarations, Span: spanAt(1, 1, 20)}
	var root filterlang.Node = module
	if got, want := root.SourceSpan(), spanAt(1, 1, 20); got != want {
		t.Errorf("Module.SourceSpan() = %v, want %v", got, want)
	}
}

func TestASTOperators(t *testing.T) {
	if filterlang.UnaryInvalid != "" {
		t.Errorf("UnaryInvalid = %q, want empty string", filterlang.UnaryInvalid)
	}
	if filterlang.BinaryInvalid != "" {
		t.Errorf("BinaryInvalid = %q, want empty string", filterlang.BinaryInvalid)
	}

	unaryOperators := []filterlang.UnaryOperator{
		filterlang.UnaryNot,
		filterlang.UnaryNegate,
	}
	seenUnary := make(map[filterlang.UnaryOperator]bool, len(unaryOperators))
	for _, operator := range unaryOperators {
		if operator == "" {
			t.Error("unary operator spelling is empty")
		}
		if seenUnary[operator] {
			t.Errorf("duplicate unary operator %q", operator)
		}
		seenUnary[operator] = true
	}

	binaryOperators := []filterlang.BinaryOperator{
		filterlang.BinaryOr,
		filterlang.BinaryAnd,
		filterlang.BinaryEqual,
		filterlang.BinaryNotEqual,
		filterlang.BinaryLess,
		filterlang.BinaryLessEqual,
		filterlang.BinaryGreater,
		filterlang.BinaryGreaterEqual,
		filterlang.BinaryIn,
		filterlang.BinaryNotIn,
		filterlang.BinaryIs,
		filterlang.BinaryIsNot,
		filterlang.BinaryAdd,
		filterlang.BinarySubtract,
		filterlang.BinaryMultiply,
		filterlang.BinaryFloorDivide,
		filterlang.BinaryModulo,
	}
	seenBinary := make(map[filterlang.BinaryOperator]bool, len(binaryOperators))
	for _, operator := range binaryOperators {
		if operator == "" {
			t.Error("binary operator spelling is empty")
		}
		if seenBinary[operator] {
			t.Errorf("duplicate binary operator %q", operator)
		}
		seenBinary[operator] = true
	}
}

func multiLineSpan(startLine, startColumn, endLine, endColumn int) filterlang.Span {
	return filterlang.Span{
		Start: filterlang.Position{Line: startLine, Column: startColumn},
		End:   filterlang.Position{Line: endLine, Column: endColumn},
	}
}

func TestASTRepresentativeModule(t *testing.T) {
	strType := &filterlang.NamedType{Name: "str", Span: spanAt(1, 1, 4)}
	pairType := &filterlang.TupleType{
		Elements: []filterlang.TypeAnnotation{strType, strType},
		Span:     spanAt(1, 1, 16),
	}
	routesType := &filterlang.ListType{Element: pairType, Span: spanAt(1, 1, 22)}
	headersType := &filterlang.NullableType{
		Inner: &filterlang.DictType{Key: strType, Value: strType, Span: spanAt(5, 1, 15)},
		Span:  spanAt(5, 1, 22),
	}

	module := &filterlang.Module{
		Span: multiLineSpan(1, 1, 18, 1),
		Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{
				Name: "ROUTES",
				Type: routesType,
				Value: &filterlang.ListLiteral{
					Elements: []filterlang.Expression{
						&filterlang.TupleLiteral{
							Elements: []filterlang.Expression{
								&filterlang.StringLiteral{Value: "/b", Span: spanAt(2, 5, 9)},
								&filterlang.StringLiteral{Value: "https://example.com", Span: spanAt(2, 11, 32)},
							},
							Span: spanAt(2, 4, 33),
						},
					},
					Span: multiLineSpan(1, 25, 3, 2),
				},
				Span: multiLineSpan(1, 1, 3, 2),
			},
			&filterlang.FunctionDeclaration{
				Name: "handle",
				Parameters: []filterlang.Parameter{
					{
						Name: "request",
						Type: &filterlang.NamedType{Name: "Request", Span: spanAt(4, 21, 28)},
						Span: spanAt(4, 12, 28),
					},
				},
				ReturnType: &filterlang.NamedType{Name: "Action", Span: spanAt(4, 33, 39)},
				Body: []filterlang.Statement{
					&filterlang.AssignStatement{
						Targets: []string{"headers"},
						Type:    headersType,
						Value: &filterlang.DictLiteral{
							Entries: []filterlang.DictEntry{
								{
									Key:   &filterlang.StringLiteral{Value: "X-Filter", Span: spanAt(5, 30, 40)},
									Value: &filterlang.StringLiteral{Value: "on", Span: spanAt(5, 42, 46)},
									Span:  spanAt(5, 30, 46),
								},
							},
							Span: spanAt(5, 29, 47),
						},
						Span: spanAt(5, 5, 47),
					},
					&filterlang.AssignStatement{
						Targets: []string{"first", "second"},
						Value: &filterlang.TupleLiteral{
							Elements: []filterlang.Expression{
								&filterlang.SliceExpression{
									Object: &filterlang.AttributeExpression{
										Object:    &filterlang.IdentifierExpression{Name: "request", Span: spanAt(6, 21, 28)},
										Attribute: "path",
										Span:      spanAt(6, 21, 33),
									},
									Start: &filterlang.IntLiteral{Value: 1, Span: spanAt(6, 34, 35)},
									Span:  spanAt(6, 21, 37),
								},
								&filterlang.NoneLiteral{Span: spanAt(6, 39, 43)},
							},
							Span: spanAt(6, 20, 44),
						},
						Span: spanAt(6, 5, 44),
					},
					&filterlang.ForStatement{
						Targets:  []string{"prefix", "target"},
						Iterable: &filterlang.IdentifierExpression{Name: "ROUTES", Span: spanAt(7, 25, 31)},
						Body: []filterlang.Statement{
							&filterlang.IfStatement{
								Branches: []filterlang.IfBranch{
									{
										Condition: &filterlang.BinaryExpression{
											Operator: filterlang.BinaryEqual,
											Left:     &filterlang.IdentifierExpression{Name: "first", Span: spanAt(8, 12, 17)},
											Right:    &filterlang.IdentifierExpression{Name: "prefix", Span: spanAt(8, 21, 27)},
											Span:     spanAt(8, 12, 27),
										},
										Body: []filterlang.Statement{
											&filterlang.ReturnStatement{
												Value: &filterlang.CallExpression{
													Callee: &filterlang.IdentifierExpression{Name: "redirect", Span: spanAt(9, 20, 28)},
													Arguments: []filterlang.Expression{
														&filterlang.IntLiteral{Value: 302, Span: spanAt(9, 29, 32)},
														&filterlang.FStringExpression{
															Parts: []filterlang.Expression{
																&filterlang.IdentifierExpression{Name: "target", Span: spanAt(9, 36, 42)},
															},
															Span: spanAt(9, 34, 44),
														},
													},
													Span: spanAt(9, 20, 45),
												},
												Span: spanAt(9, 13, 45),
											},
										},
										Span: multiLineSpan(8, 9, 9, 45),
									},
									{
										Condition: &filterlang.UnaryExpression{
											Operator: filterlang.UnaryNot,
											Operand:  &filterlang.BoolLiteral{Value: true, Span: spanAt(10, 18, 22)},
											Span:     spanAt(10, 14, 22),
										},
										Body: []filterlang.Statement{
											&filterlang.PassStatement{Span: spanAt(11, 13, 17)},
										},
										Span: multiLineSpan(10, 9, 11, 17),
									},
								},
								Else: []filterlang.Statement{
									&filterlang.ContinueStatement{Span: spanAt(13, 13, 21)},
								},
								Span: multiLineSpan(8, 9, 13, 21),
							},
						},
						Span: multiLineSpan(7, 5, 13, 21),
					},
					&filterlang.WhileStatement{
						Condition: &filterlang.BoolLiteral{Value: false, Span: spanAt(14, 11, 16)},
						Body: []filterlang.Statement{
							&filterlang.BreakStatement{Span: spanAt(15, 9, 14)},
						},
						Span: multiLineSpan(14, 5, 15, 14),
					},
					&filterlang.ReturnStatement{
						Value: &filterlang.CallExpression{
							Callee: &filterlang.IdentifierExpression{Name: "next", Span: spanAt(16, 12, 16)},
							Span:   spanAt(16, 12, 18),
						},
						Span: spanAt(16, 5, 18),
					},
				},
				Span: multiLineSpan(4, 1, 16, 18),
			},
		},
	}

	if len(module.Declarations) != 2 {
		t.Fatalf("len(module.Declarations) = %d, want 2", len(module.Declarations))
	}
	if !module.SourceSpan().IsValid() {
		t.Errorf("module.SourceSpan() = %v, want valid span", module.SourceSpan())
	}
	function, ok := module.Declarations[1].(*filterlang.FunctionDeclaration)
	if !ok {
		t.Fatalf("Declarations[1] = %T, want *FunctionDeclaration", module.Declarations[1])
	}
	if len(function.Body) != 5 {
		t.Fatalf("len(function.Body) = %d, want 5", len(function.Body))
	}
	ifStatement, ok := function.Body[2].(*filterlang.ForStatement).Body[0].(*filterlang.IfStatement)
	if !ok || len(ifStatement.Branches) != 2 || len(ifStatement.Else) != 1 {
		t.Fatalf("unexpected if statement structure: %#v", ifStatement)
	}
	if _, ok := function.Body[3].(*filterlang.WhileStatement); !ok {
		t.Fatalf("function.Body[3] = %T, want *WhileStatement", function.Body[3])
	}
}
