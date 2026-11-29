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

package filterlang

// Every AST node implements Node.
type Node interface {
	SourceSpan() Span
}

// Declaration is a top-level module declaration.
type Declaration interface {
	Node
	declarationNode()
}

// Statement is a statement inside a function body.
type Statement interface {
	Node
	statementNode()
}

// Expression is a value-producing expression.
type Expression interface {
	Node
	expressionNode()
}

// TypeAnnotation is an optional static type annotation in source code.
type TypeAnnotation interface {
	Node
	typeAnnotationNode()
}

// Module is the root AST node for a filterlang source file.
type Module struct {
	Declarations []Declaration
	Span         Span
}

// ConstantDeclaration binds an immutable top-level constant.
type ConstantDeclaration struct {
	Name  string
	Type  TypeAnnotation
	Value Expression
	Span  Span
}

// Parameter is a function parameter with an optional type annotation.
type Parameter struct {
	Name string
	Type TypeAnnotation
	Span Span
}

// FunctionDeclaration defines a top-level function.
type FunctionDeclaration struct {
	Name       string
	Parameters []Parameter
	ReturnType TypeAnnotation
	Body       []Statement
	Span       Span
}

// AssignStatement binds one or more local variables.
// Type may be non-nil only when len(Targets) == 1.
type AssignStatement struct {
	Targets []string
	Type    TypeAnnotation
	Value   Expression
	Span    Span
}

// AttributeAssignStatement assigns Value to Object.Attribute.
type AttributeAssignStatement struct {
	Object    Expression
	Attribute string
	Value     Expression
	Span      Span
}

// IndexAssignStatement assigns Value to Object[Index].
type IndexAssignStatement struct {
	Object, Index, Value Expression
	Span                 Span
}

// IfBranch holds one if or elif condition and its body statements.
type IfBranch struct {
	Condition Expression
	Body      []Statement
	Span      Span
}

// IfStatement represents an if/elif/else conditional with at least one branch.
type IfStatement struct {
	Branches []IfBranch
	Else     []Statement
	Span     Span
}

// ForStatement iterates over Iterable and binds one or more loop targets per step.
type ForStatement struct {
	Targets  []string
	Iterable Expression
	Body     []Statement
	Span     Span
}

// WhileStatement repeats Body while Condition evaluates to true.
type WhileStatement struct {
	Condition Expression
	Body      []Statement
	Span      Span
}

// ReturnStatement returns Value from the enclosing function.
type ReturnStatement struct {
	Value Expression
	Span  Span
}

// BreakStatement exits the innermost enclosing loop.
type BreakStatement struct{ Span Span }

// ContinueStatement starts the next iteration of the innermost enclosing loop.
type ContinueStatement struct{ Span Span }

// PassStatement is an explicit no-op placeholder.
type PassStatement struct{ Span Span }

// UnaryOperator identifies a prefix unary operator.
type UnaryOperator string

const (
	UnaryInvalid UnaryOperator = ""
	UnaryNot     UnaryOperator = "not"
	UnaryNegate  UnaryOperator = "-"
)

// BinaryOperator identifies an infix binary operator.
type BinaryOperator string

const (
	BinaryInvalid      BinaryOperator = ""
	BinaryOr           BinaryOperator = "or"
	BinaryAnd          BinaryOperator = "and"
	BinaryEqual        BinaryOperator = "=="
	BinaryNotEqual     BinaryOperator = "!="
	BinaryLess         BinaryOperator = "<"
	BinaryLessEqual    BinaryOperator = "<="
	BinaryGreater      BinaryOperator = ">"
	BinaryGreaterEqual BinaryOperator = ">="
	BinaryIn           BinaryOperator = "in"
	BinaryNotIn        BinaryOperator = "not in"
	BinaryIs           BinaryOperator = "is"
	BinaryIsNot        BinaryOperator = "is not"
	BinaryAdd          BinaryOperator = "+"
	BinarySubtract     BinaryOperator = "-"
	BinaryMultiply     BinaryOperator = "*"
	BinaryFloorDivide  BinaryOperator = "//"
	BinaryModulo       BinaryOperator = "%"
)

// BoolLiteral is a boolean literal.
type BoolLiteral struct {
	Value bool
	Span  Span
}

// IntLiteral is a signed 64-bit integer literal.
type IntLiteral struct {
	Value int64
	Span  Span
}

// StringLiteral is a decoded regular or raw string literal.
type StringLiteral struct {
	Value string
	Span  Span
}

// NoneLiteral is the None literal.
type NoneLiteral struct{ Span Span }

// FStringExpression concatenates literal text and interpolated expressions.
type FStringExpression struct {
	Parts []Expression
	Span  Span
}

// ListLiteral is a list literal.
type ListLiteral struct {
	Elements []Expression
	Span     Span
}

// DictEntry is a single key-value entry inside a DictLiteral.
type DictEntry struct {
	Key, Value Expression
	Span       Span
}

// DictLiteral is a dictionary literal.
type DictLiteral struct {
	Entries []DictEntry
	Span    Span
}

// TupleLiteral is a fixed-length tuple literal of two or more elements.
type TupleLiteral struct {
	Elements []Expression
	Span     Span
}

// IdentifierExpression references a local variable, constant, function, or host symbol.
type IdentifierExpression struct {
	Name string
	Span Span
}

// UnaryExpression applies Operator to Operand.
type UnaryExpression struct {
	Operator UnaryOperator
	Operand  Expression
	Span     Span
}

// BinaryExpression applies Operator to Left and Right.
type BinaryExpression struct {
	Operator    BinaryOperator
	Left, Right Expression
	Span        Span
}

// CallExpression invokes Callee with positional Arguments.
type CallExpression struct {
	Callee    Expression
	Arguments []Expression
	Span      Span
}

// AttributeExpression accesses Attribute on Object.
type AttributeExpression struct {
	Object    Expression
	Attribute string
	Span      Span
}

// SliceExpression slices Object from optional Start to optional End.
type SliceExpression struct {
	Object, Start, End Expression
	Span               Span
}

// NamedType references a primitive or host type name such as str or Action.
type NamedType struct {
	Name string
	Span Span
}

// ListType annotates a list[Element] type.
type ListType struct {
	Element TypeAnnotation
	Span    Span
}

// DictType annotates a dict[Key, Value] type.
type DictType struct {
	Key, Value TypeAnnotation
	Span       Span
}

// TupleType annotates a tuple[T1, T2, ...] type with two or more elements.
type TupleType struct {
	Elements []TypeAnnotation
	Span     Span
}

// NullableType annotates an Inner | None type.
type NullableType struct {
	Inner TypeAnnotation
	Span  Span
}

func (n *Module) SourceSpan() Span                   { return n.Span }
func (n *ConstantDeclaration) SourceSpan() Span      { return n.Span }
func (n *FunctionDeclaration) SourceSpan() Span      { return n.Span }
func (n *AssignStatement) SourceSpan() Span          { return n.Span }
func (n *AttributeAssignStatement) SourceSpan() Span { return n.Span }
func (n *IndexAssignStatement) SourceSpan() Span     { return n.Span }
func (n *IfStatement) SourceSpan() Span              { return n.Span }
func (n *ForStatement) SourceSpan() Span             { return n.Span }
func (n *WhileStatement) SourceSpan() Span           { return n.Span }
func (n *ReturnStatement) SourceSpan() Span          { return n.Span }
func (n *BreakStatement) SourceSpan() Span           { return n.Span }
func (n *ContinueStatement) SourceSpan() Span        { return n.Span }
func (n *PassStatement) SourceSpan() Span            { return n.Span }
func (n *BoolLiteral) SourceSpan() Span              { return n.Span }
func (n *IntLiteral) SourceSpan() Span               { return n.Span }
func (n *StringLiteral) SourceSpan() Span            { return n.Span }
func (n *NoneLiteral) SourceSpan() Span              { return n.Span }
func (n *FStringExpression) SourceSpan() Span        { return n.Span }
func (n *ListLiteral) SourceSpan() Span              { return n.Span }
func (n *DictLiteral) SourceSpan() Span              { return n.Span }
func (n *TupleLiteral) SourceSpan() Span             { return n.Span }
func (n *IdentifierExpression) SourceSpan() Span     { return n.Span }
func (n *UnaryExpression) SourceSpan() Span          { return n.Span }
func (n *BinaryExpression) SourceSpan() Span         { return n.Span }
func (n *CallExpression) SourceSpan() Span           { return n.Span }
func (n *AttributeExpression) SourceSpan() Span      { return n.Span }
func (n *SliceExpression) SourceSpan() Span          { return n.Span }
func (n *NamedType) SourceSpan() Span                { return n.Span }
func (n *ListType) SourceSpan() Span                 { return n.Span }
func (n *DictType) SourceSpan() Span                 { return n.Span }
func (n *TupleType) SourceSpan() Span                { return n.Span }
func (n *NullableType) SourceSpan() Span             { return n.Span }

func (*ConstantDeclaration) declarationNode() {}
func (*FunctionDeclaration) declarationNode() {}

func (*AssignStatement) statementNode()          {}
func (*AttributeAssignStatement) statementNode() {}
func (*IndexAssignStatement) statementNode()     {}
func (*IfStatement) statementNode()              {}
func (*ForStatement) statementNode()             {}
func (*WhileStatement) statementNode()           {}
func (*ReturnStatement) statementNode()          {}
func (*BreakStatement) statementNode()           {}
func (*ContinueStatement) statementNode()        {}
func (*PassStatement) statementNode()            {}

func (*BoolLiteral) expressionNode()          {}
func (*IntLiteral) expressionNode()           {}
func (*StringLiteral) expressionNode()        {}
func (*NoneLiteral) expressionNode()          {}
func (*FStringExpression) expressionNode()    {}
func (*ListLiteral) expressionNode()          {}
func (*DictLiteral) expressionNode()          {}
func (*TupleLiteral) expressionNode()         {}
func (*IdentifierExpression) expressionNode() {}
func (*UnaryExpression) expressionNode()      {}
func (*BinaryExpression) expressionNode()     {}
func (*CallExpression) expressionNode()       {}
func (*AttributeExpression) expressionNode()  {}
func (*SliceExpression) expressionNode()      {}

func (*NamedType) typeAnnotationNode()    {}
func (*ListType) typeAnnotationNode()     {}
func (*DictType) typeAnnotationNode()     {}
func (*TupleType) typeAnnotationNode()    {}
func (*NullableType) typeAnnotationNode() {}

// Reference unexported marker methods directly because ap's unused analyzer
// does not recognize unexported interface-satisfaction methods.
var (
	_ = (*ConstantDeclaration).declarationNode
	_ = (*FunctionDeclaration).declarationNode
	_ = (*AssignStatement).statementNode
	_ = (*AttributeAssignStatement).statementNode
	_ = (*IndexAssignStatement).statementNode
	_ = (*IfStatement).statementNode
	_ = (*ForStatement).statementNode
	_ = (*WhileStatement).statementNode
	_ = (*ReturnStatement).statementNode
	_ = (*BreakStatement).statementNode
	_ = (*ContinueStatement).statementNode
	_ = (*PassStatement).statementNode
	_ = (*BoolLiteral).expressionNode
	_ = (*IntLiteral).expressionNode
	_ = (*StringLiteral).expressionNode
	_ = (*NoneLiteral).expressionNode
	_ = (*FStringExpression).expressionNode
	_ = (*ListLiteral).expressionNode
	_ = (*DictLiteral).expressionNode
	_ = (*TupleLiteral).expressionNode
	_ = (*IdentifierExpression).expressionNode
	_ = (*UnaryExpression).expressionNode
	_ = (*BinaryExpression).expressionNode
	_ = (*CallExpression).expressionNode
	_ = (*AttributeExpression).expressionNode
	_ = (*SliceExpression).expressionNode
	_ = (*NamedType).typeAnnotationNode
	_ = (*ListType).typeAnnotationNode
	_ = (*DictType).typeAnnotationNode
	_ = (*TupleType).typeAnnotationNode
	_ = (*NullableType).typeAnnotationNode
)
