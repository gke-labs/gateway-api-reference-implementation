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

import (
	"fmt"
	"strconv"
)

// DefaultMaxASTNodes caps AST node count when ParseOptions.MaxASTNodes is zero or negative.
const DefaultMaxASTNodes = 4096

// ParseOptions configures lexical analysis and parser limits.
type ParseOptions struct {
	// MaxSourceBytes caps source length in bytes. Zero or negative uses DefaultMaxSourceBytes.
	MaxSourceBytes int
	// MaxASTNodes caps allocated AST nodes. Zero or negative uses DefaultMaxASTNodes.
	MaxASTNodes int
}

// ParseError describes a syntax error with its 1-based source span.
type ParseError struct {
	Span    Span
	Message string
}

// Error formats the syntax error as "span: message".
func (e *ParseError) Error() string { return fmt.Sprintf("%s: %s", e.Span, e.Message) }

const (
	precedenceLowest = iota
	precedenceOr
	precedenceAnd
	precedenceNot
	precedenceComparison
	precedenceAdditive
	precedenceMultiplicative
	precedenceUnary
)

type binaryOperatorRule struct {
	operator   BinaryOperator
	precedence int
}

var singleTokenBinaryOperators = map[TokenKind]binaryOperatorRule{
	TokenOr: {BinaryOr, precedenceOr}, TokenAnd: {BinaryAnd, precedenceAnd},
	TokenEqual: {BinaryEqual, precedenceComparison}, TokenNotEqual: {BinaryNotEqual, precedenceComparison},
	TokenLess: {BinaryLess, precedenceComparison}, TokenLessEqual: {BinaryLessEqual, precedenceComparison},
	TokenGreater: {BinaryGreater, precedenceComparison}, TokenGreaterEqual: {BinaryGreaterEqual, precedenceComparison},
	TokenIn:   {BinaryIn, precedenceComparison},
	TokenPlus: {BinaryAdd, precedenceAdditive}, TokenMinus: {BinarySubtract, precedenceAdditive},
	TokenStar: {BinaryMultiply, precedenceMultiplicative}, TokenDoubleSlash: {BinaryFloorDivide, precedenceMultiplicative},
	TokenPercent: {BinaryModulo, precedenceMultiplicative},
}

// Parse lexes and parses source into a Module AST.
func Parse(source string, options ParseOptions) (*Module, error) {
	tokens, err := Lex(source, LexOptions{MaxSourceBytes: options.MaxSourceBytes})
	if err != nil {
		return nil, err
	}
	maxASTNodes := options.MaxASTNodes
	if maxASTNodes <= 0 {
		maxASTNodes = DefaultMaxASTNodes
	}
	instance := &parser{tokens: tokens, maxASTNodes: maxASTNodes}
	module := instance.parseModule()
	if instance.err != nil {
		return nil, instance.err
	}
	return module, nil
}

// parser holds recursive-descent and Pratt parsing state.
// Once err is non-nil, check and match return false, expect and countNode
// become no-ops, and Parse discards the partial AST and returns the first error.
type parser struct {
	tokens           []Token
	index            int
	nodeCount        int
	maxASTNodes      int
	parenthesisDepth int
	err              error
}

func (p *parser) parseModule() *Module {
	p.countNode(p.current().Span)
	var declarations []Declaration
	for p.err == nil && !p.check(TokenEOF) {
		switch p.current().Kind {
		case TokenDef:
			declarations = append(declarations, p.parseFunctionDeclaration())
		case TokenIdentifier:
			declarations = append(declarations, p.parseConstantDeclaration())
		case TokenIndent:
			p.fail(p.current().Span, "unexpected indentation at top level")
		default:
			p.fail(p.current().Span, "expected top-level declaration ('def' or constant assignment), got %s", p.current())
		}
	}
	span := p.current().Span
	if len(declarations) > 0 {
		span = nodeSpan(declarations[0]).Merge(nodeSpan(declarations[len(declarations)-1]))
	}
	return &Module{Declarations: declarations, Span: span}
}

func (p *parser) parseConstantDeclaration() Declaration {
	nameToken := p.consumeNode()
	var typeAnnotation TypeAnnotation
	if p.match(TokenColon) {
		typeAnnotation = p.parseTypeAnnotation()
	}
	p.expect(TokenAssign, "in constant declaration")
	value := p.parseExpression(precedenceLowest)
	p.expect(TokenNewline, "after constant declaration")
	return &ConstantDeclaration{
		Name: nameToken.Literal, Type: typeAnnotation, Value: value,
		Span: nameToken.Span.Merge(nodeSpan(value)),
	}
}

func (p *parser) parseFunctionDeclaration() Declaration {
	defToken := p.consumeNode()
	nameToken := p.expect(TokenIdentifier, "for function name")
	p.expect(TokenLeftParenthesis, "after function name")
	var parameters []Parameter
	for p.err == nil && !p.check(TokenRightParenthesis) {
		parameterToken := p.expect(TokenIdentifier, "for parameter name")
		p.countNode(parameterToken.Span)
		span := parameterToken.Span
		var typeAnnotation TypeAnnotation
		if p.match(TokenColon) {
			typeAnnotation = p.parseTypeAnnotation()
			span = span.Merge(nodeSpan(typeAnnotation))
		}
		parameters = append(parameters, Parameter{Name: parameterToken.Literal, Type: typeAnnotation, Span: span})
		if !p.match(TokenComma) {
			break
		}
	}
	p.expect(TokenRightParenthesis, "after parameter list")
	var returnType TypeAnnotation
	if p.match(TokenArrow) {
		returnType = p.parseTypeAnnotation()
	}
	body := p.parseSuite()
	return &FunctionDeclaration{
		Name: nameToken.Literal, Parameters: parameters, ReturnType: returnType, Body: body,
		Span: defToken.Span.Merge(suiteEndSpan(body)),
	}
}

func (p *parser) parseSuite() []Statement {
	if p.err != nil {
		return nil
	}
	p.expect(TokenColon, "before block")
	p.expect(TokenNewline, "after ':'")
	p.expect(TokenIndent, "to start indented block")
	var statements []Statement
	for p.err == nil && !p.check(TokenDedent) && !p.check(TokenEOF) {
		statements = append(statements, p.parseStatement())
	}
	p.expect(TokenDedent, "to end indented block")
	if p.err == nil && len(statements) == 0 {
		p.fail(p.current().Span, "block must contain at least one statement")
	}
	return statements
}

func (p *parser) parseStatement() Statement {
	if p.err != nil {
		return nil
	}
	switch p.current().Kind {
	case TokenIdentifier:
		return p.parseAssignStatement()
	case TokenIf:
		return p.parseIfStatement()
	case TokenFor:
		return p.parseForStatement()
	case TokenWhile:
		whileToken := p.consumeNode()
		condition := p.parseExpression(precedenceLowest)
		body := p.parseSuite()
		return &WhileStatement{Condition: condition, Body: body, Span: whileToken.Span.Merge(suiteEndSpan(body))}
	case TokenReturn:
		returnToken := p.consumeNode()
		value := p.parseExpression(precedenceLowest)
		p.expect(TokenNewline, "after return expression")
		return &ReturnStatement{Value: value, Span: returnToken.Span.Merge(nodeSpan(value))}
	case TokenBreak:
		token := p.consumeNode()
		p.expect(TokenNewline, "after statement")
		return &BreakStatement{Span: token.Span}
	case TokenContinue:
		token := p.consumeNode()
		p.expect(TokenNewline, "after statement")
		return &ContinueStatement{Span: token.Span}
	case TokenPass:
		token := p.consumeNode()
		p.expect(TokenNewline, "after statement")
		return &PassStatement{Span: token.Span}
	case TokenIndent:
		p.fail(p.current().Span, "unexpected indentation")
		return nil
	default:
		p.fail(p.current().Span, "expected statement, got %s", p.current())
		return nil
	}
}

func (p *parser) parseAssignStatement() Statement {
	firstToken := p.consumeNode()
	if p.check(TokenDot) || p.check(TokenLeftBracket) {
		return p.parseTargetAssignStatement(firstToken)
	}
	targets := []string{firstToken.Literal}
	var typeAnnotation TypeAnnotation
	switch p.current().Kind {
	case TokenColon:
		p.advance()
		typeAnnotation = p.parseTypeAnnotation()
	case TokenComma:
		targets = p.parseTargetList(firstToken, "in assignment target list")
	case TokenAssign:
	default:
		p.fail(p.current().Span, "expected '=', ':', or ',' in assignment, got %s", p.current())
		return nil
	}
	p.expect(TokenAssign, "in assignment")
	value := p.parseExpression(precedenceLowest)
	p.expect(TokenNewline, "after assignment")
	return &AssignStatement{Targets: targets, Type: typeAnnotation, Value: value, Span: firstToken.Span.Merge(nodeSpan(value))}
}

func (p *parser) parseTargetAssignStatement(firstToken Token) Statement {
	target := Expression(&IdentifierExpression{Name: firstToken.Literal, Span: firstToken.Span})
	for p.err == nil {
		switch p.current().Kind {
		case TokenDot:
			p.advance()
			attributeToken := p.expect(TokenIdentifier, "for attribute name")
			p.countNode(attributeToken.Span)
			if p.match(TokenAssign) {
				value := p.parseExpression(precedenceLowest)
				p.expect(TokenNewline, "after assignment")
				return &AttributeAssignStatement{
					Object: target, Attribute: attributeToken.Literal, Value: value,
					Span: firstToken.Span.Merge(nodeSpan(value)),
				}
			}
			target = &AttributeExpression{
				Object: target, Attribute: attributeToken.Literal,
				Span: nodeSpan(target).Merge(attributeToken.Span),
			}
		case TokenLeftBracket:
			p.advance()
			index := p.parseExpression(precedenceLowest)
			closeToken := p.expect(TokenRightBracket, "after index expression")
			p.countNode(closeToken.Span)
			p.expect(TokenAssign, "in index assignment")
			value := p.parseExpression(precedenceLowest)
			p.expect(TokenNewline, "after assignment")
			return &IndexAssignStatement{
				Object: target, Index: index, Value: value,
				Span: firstToken.Span.Merge(nodeSpan(value)),
			}
		default:
			p.fail(p.current().Span, "expected '=' in assignment, got %s", p.current())
			return nil
		}
	}
	return nil
}

func (p *parser) parseIfStatement() Statement {
	ifToken := p.consumeNode()
	var branches []IfBranch
	for branchToken := ifToken; ; branchToken = p.advance() {
		condition := p.parseExpression(precedenceLowest)
		body := p.parseSuite()
		branches = append(branches, IfBranch{Condition: condition, Body: body, Span: branchToken.Span.Merge(suiteEndSpan(body))})
		if !p.check(TokenElif) {
			break
		}
	}
	endSpan := branches[len(branches)-1].Span
	var elseBody []Statement
	if p.match(TokenElse) {
		elseBody = p.parseSuite()
		endSpan = suiteEndSpan(elseBody)
	}
	return &IfStatement{Branches: branches, Else: elseBody, Span: ifToken.Span.Merge(endSpan)}
}

func (p *parser) parseForStatement() Statement {
	forToken := p.consumeNode()
	firstTarget := p.expect(TokenIdentifier, "for loop target")
	targets := p.parseTargetList(firstTarget, "in loop target list")
	p.expect(TokenIn, "after loop target")
	iterable := p.parseExpression(precedenceLowest)
	body := p.parseSuite()
	return &ForStatement{Targets: targets, Iterable: iterable, Body: body, Span: forToken.Span.Merge(suiteEndSpan(body))}
}

func (p *parser) parseTargetList(first Token, context string) []string {
	targets := []string{first.Literal}
	for p.match(TokenComma) {
		targets = append(targets, p.expect(TokenIdentifier, context).Literal)
	}
	return targets
}

func (p *parser) parseExpression(minPrecedence int) Expression {
	if p.err != nil {
		return nil
	}
	left := p.parsePrefixExpression(minPrecedence)
	seenComparison := false
	for p.err == nil {
		switch p.current().Kind {
		case TokenLeftParenthesis, TokenDot, TokenLeftBracket:
			left = p.parsePostfixExpression(left)
			continue
		}
		operator, precedence, tokenCount := p.peekBinaryOperator()
		if operator == BinaryInvalid || precedence < minPrecedence {
			break
		}
		operatorSpan := p.current().Span
		if tokenCount == 2 {
			operatorSpan = operatorSpan.Merge(p.peek(1).Span)
		}
		if precedence == precedenceComparison {
			if seenComparison {
				p.fail(operatorSpan, "chained comparisons are not supported; use 'and' or parentheses")
				return nil
			}
			seenComparison = true
		}
		p.countNode(operatorSpan)
		for range tokenCount {
			p.advance()
		}
		right := p.parseExpression(precedence + 1)
		left = &BinaryExpression{Operator: operator, Left: left, Right: right, Span: nodeSpan(left).Merge(nodeSpan(right))}
	}
	return left
}

func (p *parser) parsePrefixExpression(minPrecedence int) Expression {
	token := p.current()
	switch token.Kind {
	case TokenTrue, TokenFalse:
		p.consumeNode()
		return &BoolLiteral{Value: token.Kind == TokenTrue, Span: token.Span}
	case TokenNone:
		return &NoneLiteral{Span: p.consumeNode().Span}
	case TokenInt:
		p.consumeNode()
		value, err := strconv.ParseInt(token.Literal, 10, 64)
		if err != nil {
			p.fail(token.Span, "integer literal %q out of 64-bit signed range", token.Literal)
			return nil
		}
		return &IntLiteral{Value: value, Span: token.Span}
	case TokenString:
		p.consumeNode()
		return &StringLiteral{Value: token.Literal, Span: token.Span}
	case TokenIdentifier:
		p.consumeNode()
		return &IdentifierExpression{Name: token.Literal, Span: token.Span}
	case TokenNot:
		if minPrecedence > precedenceNot {
			p.fail(token.Span, "unexpected 'not' in expression; wrap in parentheses")
			return nil
		}
		return p.parseUnaryExpression(UnaryNot, precedenceNot)
	case TokenMinus:
		return p.parseUnaryExpression(UnaryNegate, precedenceUnary)
	case TokenLeftParenthesis:
		return p.parseParenthesizedOrTuple()
	case TokenLeftBracket:
		openToken := p.consumeNode()
		elements, closeToken := p.parseExpressionList(TokenRightBracket, "after list literal")
		return &ListLiteral{Elements: elements, Span: openToken.Span.Merge(closeToken.Span)}
	case TokenLeftBrace:
		return p.parseDictLiteral()
	case TokenFStringStart:
		return p.parseFString()
	default:
		p.fail(token.Span, "expected expression, got %s", token)
		return nil
	}
}

func (p *parser) parseUnaryExpression(operator UnaryOperator, precedence int) Expression {
	operatorToken := p.consumeNode()
	operand := p.parseExpression(precedence)
	return &UnaryExpression{Operator: operator, Operand: operand, Span: operatorToken.Span.Merge(nodeSpan(operand))}
}

func (p *parser) parseParenthesizedOrTuple() Expression {
	openToken := p.advance()
	p.parenthesisDepth++
	defer func() { p.parenthesisDepth-- }()
	if p.parenthesisDepth > p.maxASTNodes {
		p.fail(openToken.Span, "parenthesis nesting exceeds limit of %d", p.maxASTNodes)
		return nil
	}
	if p.check(TokenRightParenthesis) {
		p.fail(openToken.Span.Merge(p.current().Span), "empty tuple is not allowed; tuples require at least two elements")
		return nil
	}
	first := p.parseExpression(precedenceLowest)
	if p.err != nil {
		return nil
	}
	if p.match(TokenRightParenthesis) {
		return first
	}
	if !p.match(TokenComma) {
		p.fail(p.current().Span, "expected ')' or ',' in parenthesized expression, got %s", p.current())
		return nil
	}
	if p.check(TokenRightParenthesis) {
		p.fail(openToken.Span.Merge(p.current().Span), "tuple literal requires at least two elements")
		return nil
	}
	p.countNode(openToken.Span)
	rest, closeToken := p.parseExpressionList(TokenRightParenthesis, "after tuple literal")
	return &TupleLiteral{Elements: append([]Expression{first}, rest...), Span: openToken.Span.Merge(closeToken.Span)}
}

func (p *parser) parseDictLiteral() Expression {
	openToken := p.consumeNode()
	var entries []DictEntry
	for p.err == nil && !p.check(TokenRightBrace) {
		key := p.parseExpression(precedenceLowest)
		p.expect(TokenColon, "after dictionary key")
		value := p.parseExpression(precedenceLowest)
		entries = append(entries, DictEntry{Key: key, Value: value, Span: nodeSpan(key).Merge(nodeSpan(value))})
		if !p.match(TokenComma) {
			break
		}
	}
	closeToken := p.expect(TokenRightBrace, "after dictionary literal")
	return &DictLiteral{Entries: entries, Span: openToken.Span.Merge(closeToken.Span)}
}

func (p *parser) parseFString() Expression {
	startToken := p.consumeNode()
	var parts []Expression
	for p.err == nil && !p.check(TokenFStringEnd) && !p.check(TokenEOF) {
		switch p.current().Kind {
		case TokenFStringText:
			textToken := p.consumeNode()
			parts = append(parts, &StringLiteral{Value: textToken.Literal, Span: textToken.Span})
		case TokenLeftBrace:
			openBrace := p.advance()
			if p.check(TokenRightBrace) {
				p.fail(openBrace.Span.Merge(p.current().Span), "empty expression in f-string")
				return nil
			}
			parts = append(parts, p.parseExpression(precedenceLowest))
			p.expect(TokenRightBrace, "after f-string expression")
		default:
			p.fail(p.current().Span, "unexpected token %s in f-string", p.current())
		}
	}
	endToken := p.expect(TokenFStringEnd, "to close f-string")
	return &FStringExpression{Parts: parts, Span: startToken.Span.Merge(endToken.Span)}
}

func (p *parser) parsePostfixExpression(left Expression) Expression {
	openToken := p.consumeNode()
	switch openToken.Kind {
	case TokenLeftParenthesis:
		arguments, closeToken := p.parseExpressionList(TokenRightParenthesis, "after call arguments")
		return &CallExpression{Callee: left, Arguments: arguments, Span: nodeSpan(left).Merge(closeToken.Span)}
	case TokenDot:
		attributeToken := p.expect(TokenIdentifier, "for attribute name")
		return &AttributeExpression{Object: left, Attribute: attributeToken.Literal, Span: nodeSpan(left).Merge(attributeToken.Span)}
	default:
		var start, end Expression
		if !p.check(TokenColon) {
			if p.check(TokenRightBracket) {
				p.fail(p.current().Span, "expected ':' in slice expression, got ']'")
				return nil
			}
			start = p.parseExpression(precedenceLowest)
		}
		p.expect(TokenColon, "in slice expression")
		if p.err == nil && !p.check(TokenRightBracket) {
			end = p.parseExpression(precedenceLowest)
		}
		closeToken := p.expect(TokenRightBracket, "after slice expression")
		return &SliceExpression{Object: left, Start: start, End: end, Span: nodeSpan(left).Merge(closeToken.Span)}
	}
}

func (p *parser) parseExpressionList(closeKind TokenKind, context string) ([]Expression, Token) {
	var elements []Expression
	for p.err == nil && !p.check(closeKind) {
		elements = append(elements, p.parseExpression(precedenceLowest))
		if !p.match(TokenComma) {
			break
		}
	}
	return elements, p.expect(closeKind, context)
}

func (p *parser) peekBinaryOperator() (BinaryOperator, int, int) {
	kind := p.current().Kind
	if rule, ok := singleTokenBinaryOperators[kind]; ok {
		return rule.operator, rule.precedence, 1
	}
	switch kind {
	case TokenNot:
		if p.peek(1).Kind == TokenIn {
			return BinaryNotIn, precedenceComparison, 2
		}
	case TokenIs:
		if p.peek(1).Kind == TokenNot {
			return BinaryIsNot, precedenceComparison, 2
		}
		return BinaryIs, precedenceComparison, 1
	}
	return BinaryInvalid, precedenceLowest, 0
}

func (p *parser) parseTypeAnnotation() TypeAnnotation {
	if p.err != nil {
		return nil
	}
	token := p.current()
	var base TypeAnnotation
	switch token.Kind {
	case TokenNone:
		p.consumeNode()
		base = &NamedType{Name: "None", Span: token.Span}
	case TokenIdentifier:
		p.advance()
		switch token.Literal {
		case "list", "dict", "tuple":
			base = p.parseContainerType(token)
		default:
			if p.check(TokenLeftBracket) {
				p.fail(token.Span, "type %q does not accept type arguments", token.Literal)
				return nil
			}
			p.countNode(token.Span)
			base = &NamedType{Name: token.Literal, Span: token.Span}
		}
	default:
		p.fail(token.Span, "expected type annotation, got %s", token)
		return nil
	}
	if !p.match(TokenPipe) {
		return base
	}
	noneToken := p.expect(TokenNone, "after '|' in nullable type")
	p.countNode(noneToken.Span)
	return &NullableType{Inner: base, Span: nodeSpan(base).Merge(noneToken.Span)}
}

func (p *parser) parseContainerType(nameToken Token) TypeAnnotation {
	p.countNode(nameToken.Span)
	p.expect(TokenLeftBracket, fmt.Sprintf("after '%s' type", nameToken.Literal))
	switch nameToken.Literal {
	case "list":
		element := p.parseTypeAnnotation()
		closeToken := p.expect(TokenRightBracket, "after list element type")
		return &ListType{Element: element, Span: nameToken.Span.Merge(closeToken.Span)}
	case "dict":
		key := p.parseTypeAnnotation()
		p.expect(TokenComma, "between dict key and value types")
		value := p.parseTypeAnnotation()
		closeToken := p.expect(TokenRightBracket, "after dict value type")
		return &DictType{Key: key, Value: value, Span: nameToken.Span.Merge(closeToken.Span)}
	default:
		first := p.parseTypeAnnotation()
		p.expect(TokenComma, "in tuple type (tuples require at least two elements)")
		second := p.parseTypeAnnotation()
		elements := []TypeAnnotation{first, second}
		for p.match(TokenComma) {
			if p.check(TokenRightBracket) {
				break
			}
			elements = append(elements, p.parseTypeAnnotation())
		}
		closeToken := p.expect(TokenRightBracket, "after tuple element types")
		return &TupleType{Elements: elements, Span: nameToken.Span.Merge(closeToken.Span)}
	}
}

func (p *parser) current() Token { return p.peek(0) }

func (p *parser) peek(delta int) Token {
	if p.index+delta >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.index+delta]
}

func (p *parser) advance() Token {
	token := p.current()
	if p.index < len(p.tokens)-1 {
		p.index++
	}
	return token
}

func (p *parser) consumeNode() Token {
	token := p.advance()
	p.countNode(token.Span)
	return token
}

func (p *parser) check(kind TokenKind) bool { return p.err == nil && p.current().Kind == kind }

func (p *parser) match(kind TokenKind) bool {
	if !p.check(kind) {
		return false
	}
	p.advance()
	return true
}

func (p *parser) expect(kind TokenKind, context string) Token {
	token := p.current()
	if p.err != nil {
		return token
	}
	if token.Kind != kind {
		p.fail(token.Span, "expected %s %s, got %s", kind, context, token)
		return token
	}
	return p.advance()
}

func (p *parser) countNode(span Span) {
	if p.err != nil {
		return
	}
	p.nodeCount++
	if p.nodeCount > p.maxASTNodes {
		p.fail(span, "AST node count exceeds limit of %d", p.maxASTNodes)
	}
}

func (p *parser) fail(span Span, format string, values ...any) {
	if p.err == nil {
		p.err = &ParseError{Span: span, Message: fmt.Sprintf(format, values...)}
	}
}

func nodeSpan(node Node) Span {
	if node == nil {
		return Span{}
	}
	return node.SourceSpan()
}

func suiteEndSpan(statements []Statement) Span {
	if len(statements) == 0 {
		return Span{}
	}
	return nodeSpan(statements[len(statements)-1])
}
