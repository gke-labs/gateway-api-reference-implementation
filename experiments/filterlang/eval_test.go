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
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func idExpr(name string) *filterlang.IdentifierExpression {
	return &filterlang.IdentifierExpression{Name: name}
}
func intExpr(value int64) *filterlang.IntLiteral     { return &filterlang.IntLiteral{Value: value} }
func strExpr(value string) *filterlang.StringLiteral { return &filterlang.StringLiteral{Value: value} }
func boolExpr(value bool) *filterlang.BoolLiteral    { return &filterlang.BoolLiteral{Value: value} }
func noneExpr() *filterlang.NoneLiteral              { return &filterlang.NoneLiteral{} }
func binExpr(op filterlang.BinaryOperator, left, right filterlang.Expression) *filterlang.BinaryExpression {
	return &filterlang.BinaryExpression{Operator: op, Left: left, Right: right}
}
func callExpr(callee filterlang.Expression, args ...filterlang.Expression) *filterlang.CallExpression {
	return &filterlang.CallExpression{Callee: callee, Arguments: args}
}
func attrExpr(object filterlang.Expression, name string) *filterlang.AttributeExpression {
	return &filterlang.AttributeExpression{Object: object, Attribute: name}
}
func assignStmt(value filterlang.Expression, targets ...string) *filterlang.AssignStatement {
	return &filterlang.AssignStatement{Targets: targets, Value: value}
}
func retStmt(value filterlang.Expression) *filterlang.ReturnStatement {
	return &filterlang.ReturnStatement{Value: value}
}
func fnDecl(name string, params []string, body ...filterlang.Statement) *filterlang.FunctionDeclaration {
	parameters := make([]filterlang.Parameter, len(params))
	for i, param := range params {
		parameters[i] = filterlang.Parameter{Name: param}
	}
	return &filterlang.FunctionDeclaration{Name: name, Parameters: parameters, Body: body}
}

func mustEvalSingleExpr(t *testing.T, expr filterlang.Expression, limits filterlang.EvalLimits) (filterlang.Value, error) {
	t.Helper()
	module := &filterlang.Module{Declarations: []filterlang.Declaration{
		fnDecl("main", nil, retStmt(expr)),
	}}
	evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator unexpected error: %v", err)
	}
	return evaluator.Call("main", nil, limits)
}

func TestEvalArithmeticAndErrors(t *testing.T) {
	cases := []struct {
		name    string
		expr    filterlang.Expression
		want    filterlang.Value
		wantErr error
	}{
		{"add", binExpr(filterlang.BinaryAdd, intExpr(10), intExpr(5)), filterlang.IntValue(15), nil},
		{"sub", binExpr(filterlang.BinarySubtract, intExpr(10), intExpr(15)), filterlang.IntValue(-5), nil},
		{"mul", binExpr(filterlang.BinaryMultiply, intExpr(-3), intExpr(4)), filterlang.IntValue(-12), nil},
		{"negate", &filterlang.UnaryExpression{Operator: filterlang.UnaryNegate, Operand: intExpr(7)}, filterlang.IntValue(-7), nil},
		{"floor div pos", binExpr(filterlang.BinaryFloorDivide, intExpr(7), intExpr(3)), filterlang.IntValue(2), nil},
		{"floor div neg left", binExpr(filterlang.BinaryFloorDivide, intExpr(-7), intExpr(3)), filterlang.IntValue(-3), nil},
		{"floor div neg right", binExpr(filterlang.BinaryFloorDivide, intExpr(7), intExpr(-3)), filterlang.IntValue(-3), nil},
		{"floor div both neg", binExpr(filterlang.BinaryFloorDivide, intExpr(-7), intExpr(-3)), filterlang.IntValue(2), nil},
		{"mod neg left", binExpr(filterlang.BinaryModulo, intExpr(-7), intExpr(3)), filterlang.IntValue(2), nil},
		{"mod neg right", binExpr(filterlang.BinaryModulo, intExpr(7), intExpr(-3)), filterlang.IntValue(-2), nil},
		{"mod exact", binExpr(filterlang.BinaryModulo, intExpr(-6), intExpr(3)), filterlang.IntValue(0), nil},
		{"div by zero", binExpr(filterlang.BinaryFloorDivide, intExpr(1), intExpr(0)), nil, filterlang.ErrDivisionByZero},
		{"mod by zero", binExpr(filterlang.BinaryModulo, intExpr(1), intExpr(0)), nil, filterlang.ErrDivisionByZero},
		{"add overflow", binExpr(filterlang.BinaryAdd, intExpr(math.MaxInt64), intExpr(1)), nil, filterlang.ErrIntegerOverflow},
		{"sub overflow", binExpr(filterlang.BinarySubtract, intExpr(math.MinInt64), intExpr(1)), nil, filterlang.ErrIntegerOverflow},
		{"mul overflow", binExpr(filterlang.BinaryMultiply, intExpr(math.MaxInt64), intExpr(2)), nil, filterlang.ErrIntegerOverflow},
		{"negate min overflow", &filterlang.UnaryExpression{Operator: filterlang.UnaryNegate, Operand: intExpr(math.MinInt64)}, nil, filterlang.ErrIntegerOverflow},
		{"min div -1 overflow", binExpr(filterlang.BinaryFloorDivide, intExpr(math.MinInt64), intExpr(-1)), nil, filterlang.ErrIntegerOverflow},
		{"min mod -1", binExpr(filterlang.BinaryModulo, intExpr(math.MinInt64), intExpr(-1)), filterlang.IntValue(0), nil},
		{"str concat", binExpr(filterlang.BinaryAdd, strExpr("hi "), strExpr("there")), filterlang.StringValue("hi there"), nil},
		{
			"list concat",
			binExpr(filterlang.BinaryAdd,
				&filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(1)}},
				&filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(2), intExpr(3)}},
			),
			filterlang.NewList(filterlang.IntValue(1), filterlang.IntValue(2), filterlang.IntValue(3)),
			nil,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := mustEvalSingleExpr(t, testCase.expr, filterlang.EvalLimits{})
			if testCase.wantErr != nil {
				if !errors.Is(err, testCase.wantErr) {
					t.Fatalf("err = %v, want %v", err, testCase.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(testCase.want) {
				t.Errorf("got %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestEvalComparisonsShortCircuitAndFString(t *testing.T) {
	// Short-circuit avoids evaluating division by zero on the right-hand side.
	divByZero := binExpr(filterlang.BinaryEqual, binExpr(filterlang.BinaryFloorDivide, intExpr(1), intExpr(0)), intExpr(0))
	cases := []struct {
		name string
		expr filterlang.Expression
		want filterlang.Value
	}{
		{"and short-circuit", binExpr(filterlang.BinaryAnd, boolExpr(false), divByZero), filterlang.BoolValue(false)},
		{"or short-circuit", binExpr(filterlang.BinaryOr, boolExpr(true), divByZero), filterlang.BoolValue(true)},
		{"not", &filterlang.UnaryExpression{Operator: filterlang.UnaryNot, Operand: boolExpr(false)}, filterlang.BoolValue(true)},
		{"is none true", binExpr(filterlang.BinaryIs, noneExpr(), noneExpr()), filterlang.BoolValue(true)},
		{"is not none", binExpr(filterlang.BinaryIsNot, strExpr("x"), noneExpr()), filterlang.BoolValue(true)},
		{"int ordering", binExpr(filterlang.BinaryLess, intExpr(-2), intExpr(3)), filterlang.BoolValue(true)},
		{"str ordering", binExpr(filterlang.BinaryGreaterEqual, strExpr("b"), strExpr("a")), filterlang.BoolValue(true)},
		{"str in", binExpr(filterlang.BinaryIn, strExpr("bc"), strExpr("abcd")), filterlang.BoolValue(true)},
		{"str not in", binExpr(filterlang.BinaryNotIn, strExpr("zz"), strExpr("abcd")), filterlang.BoolValue(true)},
		{
			"list in",
			binExpr(filterlang.BinaryIn, intExpr(2), &filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(1), intExpr(2)}}),
			filterlang.BoolValue(true),
		},
		{
			"dict in",
			binExpr(filterlang.BinaryIn, strExpr("k"), &filterlang.DictLiteral{Entries: []filterlang.DictEntry{{Key: strExpr("k"), Value: intExpr(1)}}}),
			filterlang.BoolValue(true),
		},
		{
			"f-string",
			&filterlang.FStringExpression{Parts: []filterlang.Expression{
				strExpr("https://example.com/"),
				callExpr(idExpr("str"), intExpr(42)),
				strExpr("/ok"),
			}},
			filterlang.StringValue("https://example.com/42/ok"),
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := mustEvalSingleExpr(t, testCase.expr, filterlang.EvalLimits{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(testCase.want) {
				t.Errorf("got %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestEvalSlicingBuiltinsAndMethods(t *testing.T) {
	listLit := &filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(10), intExpr(20), intExpr(30)}}
	dictLit := &filterlang.DictLiteral{Entries: []filterlang.DictEntry{
		{Key: strExpr("go-get"), Value: strExpr("1")},
	}}

	cases := []struct {
		name string
		expr filterlang.Expression
		want filterlang.Value
	}{
		{"utf8 slice middle", &filterlang.SliceExpression{Object: strExpr("café!"), Start: intExpr(1), End: intExpr(4)}, filterlang.StringValue("afé")},
		{"utf8 slice negative", &filterlang.SliceExpression{Object: strExpr("日本語"), Start: intExpr(-2)}, filterlang.StringValue("本語")},
		{"slice clamped", &filterlang.SliceExpression{Object: strExpr("abc"), Start: intExpr(-99), End: intExpr(99)}, filterlang.StringValue("abc")},
		{"slice reversed", &filterlang.SliceExpression{Object: strExpr("abc"), Start: intExpr(3), End: intExpr(1)}, filterlang.StringValue("")},
		{"list slice", &filterlang.SliceExpression{Object: listLit, Start: intExpr(1), End: intExpr(10)}, filterlang.NewList(filterlang.IntValue(20), filterlang.IntValue(30))},
		{"len utf8", callExpr(idExpr("len"), strExpr("café")), filterlang.IntValue(4)},
		{"len list", callExpr(idExpr("len"), listLit), filterlang.IntValue(3)},
		{"len dict", callExpr(idExpr("len"), dictLit), filterlang.IntValue(1)},
		{"str int", callExpr(idExpr("str"), intExpr(-302)), filterlang.StringValue("-302")},
		{"range positive", callExpr(idExpr("range"), intExpr(3)), filterlang.NewList(filterlang.IntValue(0), filterlang.IntValue(1), filterlang.IntValue(2))},
		{"range zero", callExpr(idExpr("range"), intExpr(0)), filterlang.NewList()},
		{"range negative", callExpr(idExpr("range"), intExpr(-5)), filterlang.NewList()},
		{"strip_prefix hit", callExpr(attrExpr(strExpr("v1.32"), "strip_prefix"), strExpr("v")), filterlang.StringValue("1.32")},
		{"strip_prefix miss", callExpr(attrExpr(strExpr("1.32"), "strip_prefix"), strExpr("v")), filterlang.None},
		{"strip_suffix hit", callExpr(attrExpr(strExpr("file.sig"), "strip_suffix"), strExpr(".sig")), filterlang.StringValue("file")},
		{"strip_suffix miss", callExpr(attrExpr(strExpr("file.txt"), "strip_suffix"), strExpr(".sig")), filterlang.None},
		{"lower", callExpr(attrExpr(strExpr("K8S.IO"), "lower")), filterlang.StringValue("k8s.io")},
		{"startswith", callExpr(attrExpr(strExpr("/owners/u"), "startswith"), strExpr("/owners/")), filterlang.BoolValue(true)},
		{"endswith", callExpr(attrExpr(strExpr("/owners/u"), "endswith"), strExpr("/u")), filterlang.BoolValue(true)},
		{"split", callExpr(attrExpr(strExpr("a/b/c"), "split"), strExpr("/")), filterlang.NewList(filterlang.StringValue("a"), filterlang.StringValue("b"), filterlang.StringValue("c"))},
		{"dict.get hit", callExpr(attrExpr(dictLit, "get"), strExpr("go-get")), filterlang.StringValue("1")},
		{"dict.get miss", callExpr(attrExpr(dictLit, "get"), strExpr("missing")), filterlang.None},
		{"list.get hit", callExpr(attrExpr(listLit, "get"), intExpr(1)), filterlang.IntValue(20)},
		{"list.get miss", callExpr(attrExpr(listLit, "get"), intExpr(9)), filterlang.None},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := mustEvalSingleExpr(t, testCase.expr, filterlang.EvalLimits{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(testCase.want) {
				t.Errorf("got %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestEvalControlFlowRecursionAndHostObjects(t *testing.T) {
	// Exercise constants, if/elif/else, while, for + tuple unpacking, break, continue,
	// pass, recursion, host functions, host object attributes/methods, and concurrency.
	module := &filterlang.Module{
		Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{
				Name: "PAIRS",
				Value: &filterlang.ListLiteral{Elements: []filterlang.Expression{
					&filterlang.TupleLiteral{Elements: []filterlang.Expression{strExpr("skip"), intExpr(100)}},
					&filterlang.TupleLiteral{Elements: []filterlang.Expression{strExpr("add"), intExpr(5)}},
					&filterlang.TupleLiteral{Elements: []filterlang.Expression{strExpr("stop"), intExpr(999)}},
					&filterlang.TupleLiteral{Elements: []filterlang.Expression{strExpr("after"), intExpr(1000)}},
				}},
			},
			fnDecl("fact", []string{"n"},
				&filterlang.IfStatement{
					Branches: []filterlang.IfBranch{{
						Condition: binExpr(filterlang.BinaryLessEqual, idExpr("n"), intExpr(1)),
						Body:      []filterlang.Statement{retStmt(intExpr(1))},
					}},
					Else: []filterlang.Statement{
						retStmt(binExpr(filterlang.BinaryMultiply,
							idExpr("n"),
							callExpr(idExpr("fact"), binExpr(filterlang.BinarySubtract, idExpr("n"), intExpr(1))),
						)),
					},
				},
			),
			fnDecl("run", []string{"req"},
				&filterlang.PassStatement{},
				assignStmt(intExpr(0), "total"),
				// for loop with tuple unpacking, continue, elif, and break.
				&filterlang.ForStatement{
					Targets:  []string{"kind", "amount"},
					Iterable: idExpr("PAIRS"),
					Body: []filterlang.Statement{
						&filterlang.IfStatement{
							Branches: []filterlang.IfBranch{
								{
									Condition: binExpr(filterlang.BinaryEqual, idExpr("kind"), strExpr("skip")),
									Body:      []filterlang.Statement{&filterlang.ContinueStatement{}},
								},
								{
									Condition: binExpr(filterlang.BinaryEqual, idExpr("kind"), strExpr("stop")),
									Body:      []filterlang.Statement{&filterlang.BreakStatement{}},
								},
							},
							Else: []filterlang.Statement{
								assignStmt(binExpr(filterlang.BinaryAdd, idExpr("total"), idExpr("amount")), "total"),
							},
						},
					},
				},
				// while loop summing 1 + 2 + 3 = 6 (skipping 2 via continue, breaking at 4).
				assignStmt(intExpr(0), "i"),
				&filterlang.WhileStatement{
					Condition: binExpr(filterlang.BinaryLess, idExpr("i"), intExpr(10)),
					Body: []filterlang.Statement{
						assignStmt(binExpr(filterlang.BinaryAdd, idExpr("i"), intExpr(1)), "i"),
						&filterlang.IfStatement{
							Branches: []filterlang.IfBranch{
								{
									Condition: binExpr(filterlang.BinaryEqual, idExpr("i"), intExpr(2)),
									Body:      []filterlang.Statement{&filterlang.ContinueStatement{}},
								},
								{
									Condition: binExpr(filterlang.BinaryEqual, idExpr("i"), intExpr(4)),
									Body:      []filterlang.Statement{&filterlang.BreakStatement{}},
								},
							},
						},
						assignStmt(binExpr(filterlang.BinaryAdd, idExpr("total"), idExpr("i")), "total"),
					},
				},
				// Combine total (5 + 1 + 3 = 9), fact(4) = 24 -> 33, host attr + method + host fn.
				assignStmt(binExpr(filterlang.BinaryAdd, idExpr("total"), callExpr(idExpr("fact"), intExpr(4))), "total"),
				assignStmt(callExpr(attrExpr(idExpr("req"), "echo"), attrExpr(idExpr("req"), "path")), "echoed"),
				retStmt(callExpr(idExpr("tag"), idExpr("echoed"), callExpr(idExpr("str"), idExpr("total")))),
			),
		},
	}

	hostFunctions := map[string]filterlang.HostFunction{
		"tag": func(budget *filterlang.Budget, args []filterlang.Value) (filterlang.Value, error) {
			joined := string(args[0].(filterlang.StringValue)) + ":" + string(args[1].(filterlang.StringValue))
			if err := budget.AllocString(len(joined)); err != nil {
				return nil, err
			}
			return filterlang.StringValue(joined), nil
		},
	}

	evaluator, err := filterlang.NewEvaluator(module, hostFunctions, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator unexpected error: %v", err)
	}
	if _, ok := evaluator.Constant("PAIRS"); !ok {
		t.Fatal("Constant(PAIRS) not found")
	}

	// Verify concurrent Call invocations against the shared immutable Evaluator.
	var waitGroup sync.WaitGroup
	for range 8 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			req := filterlang.HostValue{Object: &fakeHostObject{
				name:       "Request",
				attributes: map[string]filterlang.Value{"path": filterlang.StringValue("/v1")},
			}}
			got, callErr := evaluator.Call("run", []filterlang.Value{req}, filterlang.EvalLimits{})
			if callErr != nil {
				t.Errorf("Call(run) unexpected error: %v", callErr)
				return
			}
			if !got.Equal(filterlang.StringValue("/v1:33")) {
				t.Errorf("Call(run) = %v, want /v1:33", got)
			}
		}()
	}
	waitGroup.Wait()
}

func TestInitResourceLimits(t *testing.T) {
	t.Run("MaxInitSteps", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{Name: "A", Value: binExpr(filterlang.BinaryAdd, intExpr(1), intExpr(2))},
			&filterlang.ConstantDeclaration{Name: "B", Value: binExpr(filterlang.BinaryAdd, idExpr("A"), intExpr(3))},
		}}
		_, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{MaxInitSteps: 3})
		if !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxInitAllocBytes", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{Name: "S", Value: binExpr(filterlang.BinaryAdd, strExpr("123456"), strExpr("7890"))},
		}}
		_, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{MaxInitAllocBytes: 8})
		if !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxCollectionLen", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{
				Name:  "ITEMS",
				Value: &filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(1), intExpr(2), intExpr(3)}},
			},
		}}
		_, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{MaxCollectionLen: 2})
		if !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxStringBytes", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			&filterlang.ConstantDeclaration{Name: "S", Value: strExpr("too-long")},
		}}
		_, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{MaxStringBytes: 4})
		if !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("err = %v, want ErrBudgetExceeded", err)
		}
	})
}

func TestEvalResourceLimits(t *testing.T) {
	t.Run("MaxSteps on infinite while loop", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			fnDecl("spin", nil,
				&filterlang.WhileStatement{Condition: boolExpr(true), Body: []filterlang.Statement{&filterlang.PassStatement{}}},
				retStmt(intExpr(0)),
			),
		}}
		evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
		if err != nil {
			t.Fatalf("NewEvaluator failed: %v", err)
		}
		_, err = evaluator.Call("spin", nil, filterlang.EvalLimits{MaxSteps: 20})
		if !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxCallDepth on recursion", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			fnDecl("recurse", []string{"n"},
				&filterlang.IfStatement{
					Branches: []filterlang.IfBranch{{
						Condition: binExpr(filterlang.BinaryLessEqual, idExpr("n"), intExpr(0)),
						Body:      []filterlang.Statement{retStmt(intExpr(0))},
					}},
				},
				retStmt(callExpr(idExpr("recurse"), binExpr(filterlang.BinarySubtract, idExpr("n"), intExpr(1)))),
			),
		}}
		evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
		if err != nil {
			t.Fatalf("NewEvaluator failed: %v", err)
		}
		if _, err := evaluator.Call("recurse", []filterlang.Value{filterlang.IntValue(2)}, filterlang.EvalLimits{MaxCallDepth: 3}); err != nil {
			t.Fatalf("depth 3 call unexpected error: %v", err)
		}
		if _, err := evaluator.Call("recurse", []filterlang.Value{filterlang.IntValue(3)}, filterlang.EvalLimits{MaxCallDepth: 3}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("depth 4 call err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxRangeLen boundary", func(t *testing.T) {
		got, err := mustEvalSingleExpr(t, callExpr(idExpr("range"), intExpr(4)), filterlang.EvalLimits{MaxRangeLen: 4})
		if err != nil {
			t.Fatalf("range(4) at limit 4 unexpected error: %v", err)
		}
		if got.(*filterlang.ListValue).Len() != 4 {
			t.Fatalf("range(4) len = %d, want 4", got.(*filterlang.ListValue).Len())
		}
		if _, err := mustEvalSingleExpr(t, callExpr(idExpr("range"), intExpr(5)), filterlang.EvalLimits{MaxRangeLen: 4}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("range(5) err = %v, want ErrBudgetExceeded", err)
		}
		if _, err := mustEvalSingleExpr(t, callExpr(idExpr("range"), intExpr(math.MaxInt64)), filterlang.EvalLimits{}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("range(MaxInt64) err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxCollectionLen on list dict and split", func(t *testing.T) {
		listOver := &filterlang.ListLiteral{Elements: []filterlang.Expression{intExpr(1), intExpr(2), intExpr(3)}}
		if _, err := mustEvalSingleExpr(t, listOver, filterlang.EvalLimits{MaxCollectionLen: 2}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("list err = %v, want ErrBudgetExceeded", err)
		}
		dictOver := &filterlang.DictLiteral{Entries: []filterlang.DictEntry{
			{Key: strExpr("a"), Value: intExpr(1)},
			{Key: strExpr("b"), Value: intExpr(2)},
			{Key: strExpr("c"), Value: intExpr(3)},
		}}
		if _, err := mustEvalSingleExpr(t, dictOver, filterlang.EvalLimits{MaxCollectionLen: 2}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("dict err = %v, want ErrBudgetExceeded", err)
		}
		splitOver := callExpr(attrExpr(strExpr("a,b,c"), "split"), strExpr(","))
		if _, err := mustEvalSingleExpr(t, splitOver, filterlang.EvalLimits{MaxCollectionLen: 2}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("split err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("MaxStringBytes and MaxAllocBytes", func(t *testing.T) {
		concat := binExpr(filterlang.BinaryAdd, strExpr("12345"), strExpr("67890"))
		if _, err := mustEvalSingleExpr(t, concat, filterlang.EvalLimits{MaxStringBytes: 8}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("MaxStringBytes err = %v, want ErrBudgetExceeded", err)
		}
		// Cumulative allocation across multiple concatenations hits MaxAllocBytes even when each string fits MaxStringBytes.
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			fnDecl("grow", nil,
				assignStmt(strExpr("12345678"), "s"),
				assignStmt(binExpr(filterlang.BinaryAdd, idExpr("s"), idExpr("s")), "a"),
				assignStmt(binExpr(filterlang.BinaryAdd, idExpr("s"), idExpr("s")), "b"),
				retStmt(binExpr(filterlang.BinaryAdd, idExpr("a"), idExpr("b"))),
			),
		}}
		evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
		if err != nil {
			t.Fatalf("NewEvaluator failed: %v", err)
		}
		if _, err := evaluator.Call("grow", nil, filterlang.EvalLimits{MaxStringBytes: 64, MaxAllocBytes: 40}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("MaxAllocBytes err = %v, want ErrBudgetExceeded", err)
		}
	})

	t.Run("Proportional scan steps for split and substring in", func(t *testing.T) {
		// 640-byte input charges 10 scan steps (640 / 64 = 10) plus expression overhead.
		big := strings.Repeat("a", 640)
		containsExpr := binExpr(filterlang.BinaryIn, strExpr("z"), strExpr(big))
		if _, err := mustEvalSingleExpr(t, containsExpr, filterlang.EvalLimits{MaxSteps: 12}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("substring in with tight step budget err = %v, want ErrBudgetExceeded", err)
		}
		if got, err := mustEvalSingleExpr(t, containsExpr, filterlang.EvalLimits{MaxSteps: 30}); err != nil || !got.Equal(filterlang.BoolValue(false)) {
			t.Fatalf("substring in with sufficient budget = (%v, %v), want (False, nil)", got, err)
		}

		splitExpr := callExpr(attrExpr(strExpr(big), "split"), strExpr(","))
		if _, err := mustEvalSingleExpr(t, splitExpr, filterlang.EvalLimits{MaxSteps: 12}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("split with tight step budget err = %v, want ErrBudgetExceeded", err)
		}
		if _, err := mustEvalSingleExpr(t, splitExpr, filterlang.EvalLimits{MaxSteps: 30}); err != nil {
			t.Fatalf("split with sufficient budget unexpected error: %v", err)
		}

		lowerExpr := callExpr(attrExpr(strExpr(strings.Repeat("A", 640)), "lower"))
		if _, err := mustEvalSingleExpr(t, lowerExpr, filterlang.EvalLimits{MaxSteps: 12}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("lower with tight step budget err = %v, want ErrBudgetExceeded", err)
		}
		if _, err := mustEvalSingleExpr(t, lowerExpr, filterlang.EvalLimits{MaxSteps: 30}); err != nil {
			t.Fatalf("lower with sufficient budget unexpected error: %v", err)
		}
	})

	t.Run("lower rejects oversized host string and AllocList/AllocDict guard int overflow", func(t *testing.T) {
		module := &filterlang.Module{Declarations: []filterlang.Declaration{
			fnDecl("lower_arg", []string{"s"}, retStmt(callExpr(attrExpr(idExpr("s"), "lower")))),
			fnDecl("alloc_overflow", nil, retStmt(callExpr(idExpr("probe_alloc")))),
		}}
		hostFunctions := map[string]filterlang.HostFunction{
			"probe_alloc": func(budget *filterlang.Budget, _ []filterlang.Value) (filterlang.Value, error) {
				if err := budget.AllocList(math.MaxInt); !errors.Is(err, filterlang.ErrBudgetExceeded) {
					return nil, errors.New("expected ErrBudgetExceeded from AllocList(MaxInt)")
				}
				if err := budget.AllocDict(math.MaxInt); !errors.Is(err, filterlang.ErrBudgetExceeded) {
					return nil, errors.New("expected ErrBudgetExceeded from AllocDict(MaxInt)")
				}
				return filterlang.BoolValue(true), nil
			},
		}
		evaluator, err := filterlang.NewEvaluator(module, hostFunctions, filterlang.InitLimits{})
		if err != nil {
			t.Fatalf("NewEvaluator failed: %v", err)
		}
		oversized := filterlang.StringValue(strings.Repeat("A", 128))
		if _, err := evaluator.Call("lower_arg", []filterlang.Value{oversized}, filterlang.EvalLimits{MaxStringBytes: 64, MaxAllocBytes: 1024}); !errors.Is(err, filterlang.ErrBudgetExceeded) {
			t.Fatalf("lower_arg err = %v, want ErrBudgetExceeded", err)
		}
		got, err := evaluator.Call("alloc_overflow", nil, filterlang.EvalLimits{MaxCollectionLen: math.MaxInt, MaxAllocBytes: 1024})
		if err != nil || !got.Equal(filterlang.BoolValue(true)) {
			t.Fatalf("alloc_overflow = (%v, %v), want (True, nil)", got, err)
		}
	})
}

func TestEvalNestedLoops(t *testing.T) {
	// Outer for over [0, 1, 2], inner while over j = 1..4 skipping j==2 (continue)
	// and stopping at j==4 (break): each outer iteration adds 1 + 3 = 4, total = 12.
	// Second function returns immediately from inside the nested inner loop when i==1 and j==2.
	module := &filterlang.Module{Declarations: []filterlang.Declaration{
		fnDecl("nested_break_continue", nil,
			assignStmt(intExpr(0), "total"),
			&filterlang.ForStatement{
				Targets:  []string{"i"},
				Iterable: callExpr(idExpr("range"), intExpr(3)),
				Body: []filterlang.Statement{
					assignStmt(intExpr(0), "j"),
					&filterlang.WhileStatement{
						Condition: binExpr(filterlang.BinaryLess, idExpr("j"), intExpr(5)),
						Body: []filterlang.Statement{
							assignStmt(binExpr(filterlang.BinaryAdd, idExpr("j"), intExpr(1)), "j"),
							&filterlang.IfStatement{
								Branches: []filterlang.IfBranch{
									{
										Condition: binExpr(filterlang.BinaryEqual, idExpr("j"), intExpr(2)),
										Body:      []filterlang.Statement{&filterlang.ContinueStatement{}},
									},
									{
										Condition: binExpr(filterlang.BinaryEqual, idExpr("j"), intExpr(4)),
										Body:      []filterlang.Statement{&filterlang.BreakStatement{}},
									},
								},
							},
							assignStmt(binExpr(filterlang.BinaryAdd, idExpr("total"), idExpr("j")), "total"),
						},
					},
				},
			},
			retStmt(idExpr("total")),
		),
		fnDecl("nested_return", nil,
			&filterlang.ForStatement{
				Targets:  []string{"i"},
				Iterable: callExpr(idExpr("range"), intExpr(3)),
				Body: []filterlang.Statement{
					assignStmt(intExpr(0), "j"),
					&filterlang.WhileStatement{
						Condition: binExpr(filterlang.BinaryLess, idExpr("j"), intExpr(3)),
						Body: []filterlang.Statement{
							&filterlang.IfStatement{
								Branches: []filterlang.IfBranch{{
									Condition: binExpr(filterlang.BinaryAnd,
										binExpr(filterlang.BinaryEqual, idExpr("i"), intExpr(1)),
										binExpr(filterlang.BinaryEqual, idExpr("j"), intExpr(2)),
									),
									Body: []filterlang.Statement{
										retStmt(binExpr(filterlang.BinaryAdd,
											binExpr(filterlang.BinaryMultiply, idExpr("i"), intExpr(10)),
											idExpr("j"),
										)),
									},
								}},
							},
							assignStmt(binExpr(filterlang.BinaryAdd, idExpr("j"), intExpr(1)), "j"),
						},
					},
				},
			},
			retStmt(intExpr(-1)),
		),
	}}
	evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator failed: %v", err)
	}
	got, err := evaluator.Call("nested_break_continue", nil, filterlang.EvalLimits{})
	if err != nil || !got.Equal(filterlang.IntValue(12)) {
		t.Fatalf("nested_break_continue = (%v, %v), want (12, nil)", got, err)
	}
	got, err = evaluator.Call("nested_return", nil, filterlang.EvalLimits{})
	if err != nil || !got.Equal(filterlang.IntValue(12)) {
		t.Fatalf("nested_return = (%v, %v), want (12, nil)", got, err)
	}
}

func TestEvalRuntimeGuards(t *testing.T) {
	// Reassigning a top-level constant, falling off a function, non-bool conditions,
	// and empty split separator all fail with EvalError (including source spans).
	span := filterlang.Span{
		Start: filterlang.Position{Line: 2, Column: 5},
		End:   filterlang.Position{Line: 2, Column: 12},
	}
	module := &filterlang.Module{Declarations: []filterlang.Declaration{
		&filterlang.ConstantDeclaration{Name: "LIMIT", Value: intExpr(10)},
		fnDecl("mutate", nil, assignStmt(intExpr(20), "LIMIT"), retStmt(idExpr("LIMIT"))),
		fnDecl("no_return", nil, &filterlang.PassStatement{}),
		fnDecl("non_bool_if", nil, &filterlang.IfStatement{
			Branches: []filterlang.IfBranch{{Condition: strExpr("truthy"), Body: []filterlang.Statement{retStmt(intExpr(1))}}},
			Else:     []filterlang.Statement{retStmt(intExpr(0))},
		}),
		fnDecl("empty_split", nil, retStmt(&filterlang.CallExpression{
			Span:      span,
			Callee:    attrExpr(strExpr("a,b"), "split"),
			Arguments: []filterlang.Expression{strExpr("")},
		})),
		fnDecl("dict_order", nil,
			assignStmt(strExpr(""), "out"),
			&filterlang.ForStatement{
				Targets: []string{"k"},
				Iterable: &filterlang.DictLiteral{Entries: []filterlang.DictEntry{
					{Key: strExpr("b"), Value: intExpr(1)},
					{Key: strExpr("a"), Value: intExpr(2)},
				}},
				Body: []filterlang.Statement{
					assignStmt(binExpr(filterlang.BinaryAdd, idExpr("out"), idExpr("k")), "out"),
				},
			},
			retStmt(idExpr("out")),
		),
	}}
	evaluator, err := filterlang.NewEvaluator(module, nil, filterlang.InitLimits{})
	if err != nil {
		t.Fatalf("NewEvaluator failed: %v", err)
	}
	for _, fn := range []string{"mutate", "no_return", "non_bool_if"} {
		if _, err := evaluator.Call(fn, nil, filterlang.EvalLimits{}); err == nil {
			t.Errorf("Call(%q) succeeded, want runtime error", fn)
		}
	}
	_, err = evaluator.Call("empty_split", nil, filterlang.EvalLimits{})
	var evalErr *filterlang.EvalError
	if !errors.As(err, &evalErr) || evalErr.Span != span || !strings.Contains(evalErr.Error(), "2:5") {
		t.Fatalf("empty_split err = %v, want EvalError at %v", err, span)
	}
	got, err := evaluator.Call("dict_order", nil, filterlang.EvalLimits{})
	if err != nil || !got.Equal(filterlang.StringValue("ba")) {
		t.Fatalf("dict_order = (%v, %v), want (\"ba\", nil)", got, err)
	}
}
