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

var (
	_ filterlang.Node = (*filterlang.Module)(nil)

	_ filterlang.Declaration = (*filterlang.ConstantDeclaration)(nil)
	_ filterlang.Declaration = (*filterlang.FunctionDeclaration)(nil)

	_ filterlang.Statement = (*filterlang.AssignStatement)(nil)
	_ filterlang.Statement = (*filterlang.AttributeAssignStatement)(nil)
	_ filterlang.Statement = (*filterlang.IndexAssignStatement)(nil)
	_ filterlang.Statement = (*filterlang.IfStatement)(nil)
	_ filterlang.Statement = (*filterlang.ForStatement)(nil)
	_ filterlang.Statement = (*filterlang.WhileStatement)(nil)
	_ filterlang.Statement = (*filterlang.ReturnStatement)(nil)
	_ filterlang.Statement = (*filterlang.BreakStatement)(nil)
	_ filterlang.Statement = (*filterlang.ContinueStatement)(nil)
	_ filterlang.Statement = (*filterlang.PassStatement)(nil)

	_ filterlang.Expression = (*filterlang.BoolLiteral)(nil)
	_ filterlang.Expression = (*filterlang.IntLiteral)(nil)
	_ filterlang.Expression = (*filterlang.StringLiteral)(nil)
	_ filterlang.Expression = (*filterlang.NoneLiteral)(nil)
	_ filterlang.Expression = (*filterlang.FStringExpression)(nil)
	_ filterlang.Expression = (*filterlang.ListLiteral)(nil)
	_ filterlang.Expression = (*filterlang.DictLiteral)(nil)
	_ filterlang.Expression = (*filterlang.TupleLiteral)(nil)
	_ filterlang.Expression = (*filterlang.IdentifierExpression)(nil)
	_ filterlang.Expression = (*filterlang.UnaryExpression)(nil)
	_ filterlang.Expression = (*filterlang.BinaryExpression)(nil)
	_ filterlang.Expression = (*filterlang.CallExpression)(nil)
	_ filterlang.Expression = (*filterlang.AttributeExpression)(nil)
	_ filterlang.Expression = (*filterlang.SliceExpression)(nil)

	_ filterlang.TypeAnnotation = (*filterlang.NamedType)(nil)
	_ filterlang.TypeAnnotation = (*filterlang.ListType)(nil)
	_ filterlang.TypeAnnotation = (*filterlang.DictType)(nil)
	_ filterlang.TypeAnnotation = (*filterlang.TupleType)(nil)
	_ filterlang.TypeAnnotation = (*filterlang.NullableType)(nil)
)

func TestASTNodeSourceSpan(t *testing.T) {
	want := makeSpan(1, 1, 1, 12)
	var node filterlang.Node = &filterlang.WhileStatement{Span: want}
	if got := node.SourceSpan(); got != want {
		t.Errorf("SourceSpan() = %v, want %v", got, want)
	}
}
