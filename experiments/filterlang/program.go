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
	"errors"
	"fmt"
	"regexp"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/pathtemplate"
)

// DefaultMaxCompiledPatterns caps compiled regex and path template literals
// per script when CompileOptions.MaxCompiledPatterns is zero or negative.
const DefaultMaxCompiledPatterns = 256

// CompileOptions configures compile-time resource limits and built-ins.
// Zero or negative limit fields use the corresponding Default* constants.
// When Builtins is nil, Compile uses DefaultBuiltins.
type CompileOptions struct {
	MaxSourceBytes      int
	MaxASTNodes         int
	MaxCompiledPatterns int
	MaxInitSteps        int
	MaxInitAllocBytes   int
	MaxCollectionLen    int
	MaxStringBytes      int
	Builtins            *Builtins
}

// CompileError describes a compile-time failure formatted with source context
// and a caret underline.
type CompileError struct {
	Diagnostic Diagnostic
	Formatted  string
	Err        error
}

func (e *CompileError) Error() string { return e.Formatted }
func (e *CompileError) Unwrap() error { return e.Err }

// Program is an immutable compiled filterlang script safe for concurrent Eval calls.
//
// Invariants:
//   - Compile lexes, parses, type-checks, compiles all literal patterns, and
//     freezes top-level constants before returning Program.
//   - Eval never mutates Program state, so concurrent goroutines share one Program
//     without locks.
type Program struct {
	evaluator *Evaluator
}

// Compile lexes, parses, type-checks, pre-compiles patterns, and initializes
// top-level constants for source under options.
func Compile(sourceName, source string, options CompileOptions) (*Program, error) {
	module, err := Parse(source, ParseOptions{
		MaxSourceBytes: options.MaxSourceBytes,
		MaxASTNodes:    options.MaxASTNodes,
	})
	if err != nil {
		return nil, formatCompileError(sourceName, source, err)
	}
	if _, err := CheckWithBuiltins(module, options.Builtins); err != nil {
		return nil, formatCompileError(sourceName, source, err)
	}
	effectiveBuiltins := resolveBuiltins(options.Builtins)
	patterns, err := compileModulePatterns(module, effectiveBuiltins, sourceName, source, positiveOrDefault(options.MaxCompiledPatterns, DefaultMaxCompiledPatterns))
	if err != nil {
		return nil, err
	}
	evaluator, err := NewEvaluatorWithBuiltins(module, options.Builtins, buildPatternHostFunctions(patterns, effectiveBuiltins), InitLimits{
		MaxInitSteps:      options.MaxInitSteps,
		MaxInitAllocBytes: options.MaxInitAllocBytes,
		MaxCollectionLen:  options.MaxCollectionLen,
		MaxStringBytes:    options.MaxStringBytes,
	})
	if err != nil {
		return nil, formatCompileError(sourceName, source, err)
	}
	return &Program{evaluator: evaluator}, nil
}

// Eval runs handle(request) under a fresh per-request resource budget and
// returns the resulting HTTP Action. It is safe for concurrent calls.
func (p *Program) Eval(request Request, limits EvalLimits) (Action, error) {
	if p == nil || p.evaluator == nil {
		return Action{}, errors.New("program is nil")
	}
	result, err := p.evaluator.Call("handle", []Value{HostValue{Object: newRequestObject(request)}}, limits)
	if err != nil {
		return Action{}, err
	}
	hostValue, ok := result.(HostValue)
	if !ok {
		return Action{}, fmt.Errorf("handle returned %s, want Action", valueTypeName(result))
	}
	actionValue, ok := hostValue.Object.(*actionObject)
	if !ok {
		return Action{}, fmt.Errorf("handle returned %s, want Action", hostValue.TypeName())
	}
	action := actionValue.toAction()
	// Re-check AllowedRedirectHosts so top-level constant redirects created at
	// Compile time also obey per-request host policies.
	if action.Kind == ActionRedirect && len(limits.AllowedRedirectHosts) > 0 {
		if err := validateRedirectLocation(action.Location, buildAllowedHosts(limits.AllowedRedirectHosts)); err != nil {
			return Action{}, err
		}
	}
	return action, nil
}

type compiledPatterns struct {
	regexes   map[string]*regexObject
	templates map[string]*pathTemplateObject
}

type patternCompiler struct {
	builtins           *Builtins
	sourceName, source string
	maxPatterns, count int
	patterns           *compiledPatterns
	err                error
}

func compileModulePatterns(module *Module, builtins *Builtins, sourceName, source string, maxPatterns int) (*compiledPatterns, error) {
	compiler := &patternCompiler{
		builtins: builtins, sourceName: sourceName, source: source, maxPatterns: maxPatterns,
		patterns: &compiledPatterns{
			regexes:   make(map[string]*regexObject),
			templates: make(map[string]*pathTemplateObject),
		},
	}
	for _, declaration := range module.Declarations {
		switch node := declaration.(type) {
		case *ConstantDeclaration:
			compiler.visitExpressions(node.Value)
		case *FunctionDeclaration:
			compiler.visitStatements(node.Body)
		}
	}
	return compiler.patterns, compiler.err
}

func (c *patternCompiler) visitStatements(statements []Statement) {
	for _, statement := range statements {
		if c.err != nil {
			return
		}
		switch node := statement.(type) {
		case *AssignStatement:
			c.visitExpressions(node.Value)
		case *AttributeAssignStatement:
			c.visitExpressions(node.Object, node.Value)
		case *IndexAssignStatement:
			c.visitExpressions(node.Object, node.Index, node.Value)
		case *IfStatement:
			for _, branch := range node.Branches {
				c.visitExpressions(branch.Condition)
				c.visitStatements(branch.Body)
			}
			c.visitStatements(node.Else)
		case *ForStatement:
			c.visitExpressions(node.Iterable)
			c.visitStatements(node.Body)
		case *WhileStatement:
			c.visitExpressions(node.Condition)
			c.visitStatements(node.Body)
		case *ReturnStatement:
			c.visitExpressions(node.Value)
		}
	}
}

func (c *patternCompiler) visitExpressions(expressions ...Expression) {
	for _, expression := range expressions {
		if c.err != nil || expression == nil {
			continue
		}
		switch node := expression.(type) {
		case *FStringExpression:
			c.visitExpressions(node.Parts...)
		case *ListLiteral:
			c.visitExpressions(node.Elements...)
		case *TupleLiteral:
			c.visitExpressions(node.Elements...)
		case *DictLiteral:
			for _, entry := range node.Entries {
				c.visitExpressions(entry.Key, entry.Value)
			}
		case *UnaryExpression:
			c.visitExpressions(node.Operand)
		case *BinaryExpression:
			c.visitExpressions(node.Left, node.Right)
		case *AttributeExpression:
			c.visitExpressions(node.Object)
		case *SliceExpression:
			c.visitExpressions(node.Object, node.Start, node.End)
		case *CallExpression:
			if callee, ok := node.Callee.(*IdentifierExpression); ok &&
				(callee.Name == "re_compile" || callee.Name == "path_template") &&
				isPatternBuiltin(c.builtins, callee.Name) {
				c.compilePatternCall(callee.Name, node)
				continue
			}
			c.visitExpressions(node.Callee)
			c.visitExpressions(node.Arguments...)
		}
	}
}

func (c *patternCompiler) compilePatternCall(kind string, call *CallExpression) {
	if len(call.Arguments) != 1 {
		c.fail(call.Span, fmt.Sprintf("%q expects 1 argument, got %d", kind, len(call.Arguments)), nil)
		return
	}
	literal, ok := call.Arguments[0].(*StringLiteral)
	if !ok {
		c.fail(call.Arguments[0].SourceSpan(), fmt.Sprintf("%q requires a string literal argument", kind), nil)
		return
	}
	c.count++
	if c.count > c.maxPatterns {
		limitErr := fmt.Errorf("%w: compiled pattern limit of %d exceeded", ErrBudgetExceeded, c.maxPatterns)
		c.fail(call.Span, limitErr.Error(), limitErr)
		return
	}
	if kind == "re_compile" {
		if _, exists := c.patterns.regexes[literal.Value]; exists {
			return
		}
		compiled, err := regexp.Compile(literal.Value)
		if err != nil {
			c.fail(literal.Span, fmt.Sprintf("invalid regex %q: %v", literal.Value, err), err)
			return
		}
		c.patterns.regexes[literal.Value] = &regexObject{
			pattern: literal.Value, compiled: compiled, groupNames: compiled.SubexpNames(),
		}
		return
	}
	if _, exists := c.patterns.templates[literal.Value]; exists {
		return
	}
	compiled, err := pathtemplate.Parse(literal.Value)
	if err != nil {
		c.fail(literal.Span, fmt.Sprintf("invalid path template %q: %v", literal.Value, err), err)
		return
	}
	c.patterns.templates[literal.Value] = &pathTemplateObject{pattern: literal.Value, compiled: compiled}
}

func (c *patternCompiler) fail(span Span, message string, cause error) {
	diagnostic := Diagnostic{Span: span, Message: message}
	c.err = &CompileError{Diagnostic: diagnostic, Formatted: diagnostic.Format(c.sourceName, c.source), Err: cause}
}

func formatCompileError(sourceName, source string, err error) error {
	var diagnostic Diagnostic
	var lexErr *LexError
	var parseErr *ParseError
	var typeErr *TypeError
	var evalErr *EvalError
	switch {
	case errors.As(err, &typeErr):
		diagnostic = Diagnostic{Span: typeErr.Span, Message: "type error: " + typeErr.Message, Hint: typeErr.Hint}
	case errors.As(err, &parseErr):
		diagnostic = Diagnostic{Span: parseErr.Span, Message: "parse error: " + parseErr.Message}
	case errors.As(err, &lexErr):
		diagnostic = Diagnostic{Span: lexErr.Span, Message: "lex error: " + lexErr.Message}
	case errors.As(err, &evalErr):
		diagnostic = Diagnostic{Span: evalErr.Span, Message: "init error: " + evalErr.Message}
	default:
		diagnostic = Diagnostic{Message: err.Error()}
	}
	return &CompileError{Diagnostic: diagnostic, Formatted: diagnostic.Format(sourceName, source), Err: err}
}
