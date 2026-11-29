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
	"maps"
	"slices"
)

// TypeError describes a static type-checking failure at a source span.
type TypeError struct {
	Span    Span
	Message string
}

// Error formats e with its source location when the span is valid.
func (e *TypeError) Error() string {
	if e.Span.IsValid() {
		return fmt.Sprintf("%s: type error: %s", e.Span.FormatLocation(""), e.Message)
	}
	return "type error: " + e.Message
}

// CheckResult holds the resolved static types produced by Check.
type CheckResult struct {
	Constants   map[string]Type
	Functions   map[string]*Scheme
	Expressions map[Expression]Type
}

type overloadKind int

const (
	overloadLen overloadKind = iota
	overloadAdd
	overloadOrder
	overloadEqual
	overloadIn
	overloadSlice
	overloadGet
	overloadMatch
	overloadDictKey
)

type deferredConstraint struct {
	kind                      overloadKind
	span                      Span
	target, auxiliary, result Type
}

type localSlot struct {
	slotType  Type
	annotated bool
}

type flowResult struct{ returns, exits bool }

type functionState struct {
	signature       *Function
	hasReturnType   bool
	accumulatedType Type
	loopDepth       int
	recordedNodes   []Expression
}

// checker holds state for a single module type-checking pass.
// Invariant: once err is non-nil, helper methods short-circuit without
// mutating unifier state or dereferencing partial types.
type checker struct {
	unifier       *Unifier
	err           error
	constants     map[string]Type
	constantNodes []Expression
	declarations  map[string]*FunctionDeclaration
	sccFunctions  map[string]*Function
	functions     map[string]*Scheme
	expressions   map[Expression]Type
	functionNodes map[string][]Expression
	constraints   []deferredConstraint
	current       *functionState
}

var basicTypeNames = map[string]BasicType{
	"bool": TypeBool, "int": TypeInt, "str": TypeString, "None": TypeNone,
	"Request": TypeRequest, "Regex": TypeRegex, "PathTemplate": TypePathTemplate,
	"Match": TypeMatch, "Action": TypeAction,
}

var builtinFunctions = map[string]*Function{
	"url_query_escape":    {Parameters: []Type{TypeString}, Return: TypeString},
	"url_path_escape":     {Parameters: []Type{TypeString}, Return: TypeString},
	"url_segments_escape": {Parameters: []Type{TypeString}, Return: TypeString},
	"html_escape":         {Parameters: []Type{TypeString}, Return: TypeString},
	"str":                 {Parameters: []Type{TypeInt}, Return: TypeString},
	"range":               {Parameters: []Type{TypeInt}, Return: &List{Element: TypeInt}},
	"redirect":            {Parameters: []Type{TypeInt, TypeString}, Return: TypeAction},
	"respond":             {Parameters: []Type{TypeInt, TypeString, &Nullable{Inner: &Dict{Key: TypeString, Value: TypeString}}}, Return: TypeAction},
	"next":                {Return: TypeAction},
}

var requestFields = map[string]Type{
	"method": TypeString, "scheme": TypeString, "host": TypeString,
	"path": TypeString, "raw_query": TypeString,
	"query": &Dict{Key: TypeString, Value: TypeString}, "headers": &Dict{Key: TypeString, Value: TypeString},
}

type methodSignature struct {
	receiver   Type
	parameters []Type
	returnType Type
}

var uniqueMethods = map[string]methodSignature{
	"startswith":   {receiver: TypeString, parameters: []Type{TypeString}, returnType: TypeBool},
	"endswith":     {receiver: TypeString, parameters: []Type{TypeString}, returnType: TypeBool},
	"strip_prefix": {receiver: TypeString, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"strip_suffix": {receiver: TypeString, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"lower":        {receiver: TypeString, returnType: TypeString},
	"split":        {receiver: TypeString, parameters: []Type{TypeString}, returnType: &List{Element: TypeString}},
	"named":        {receiver: TypeMatch, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"group":        {receiver: TypeMatch, parameters: []Type{TypeInt}, returnType: &Nullable{Inner: TypeString}},
}

// Check type-checks module using SCC topological inference, deferred overload
// resolution, exhaustive return checking, and handle entry-point validation.
func Check(module *Module) (*CheckResult, error) {
	if module == nil {
		return nil, &TypeError{Message: "module is nil"}
	}
	c := &checker{
		unifier: NewUnifier(), constants: make(map[string]Type),
		declarations: make(map[string]*FunctionDeclaration), sccFunctions: make(map[string]*Function),
		functions: make(map[string]*Scheme), expressions: make(map[Expression]Type),
		functionNodes: make(map[string][]Expression),
	}
	c.checkModule(module)
	if c.err != nil {
		return nil, c.err
	}
	result := &CheckResult{
		Constants:   make(map[string]Type, len(c.constants)),
		Functions:   make(map[string]*Scheme, len(c.functions)),
		Expressions: make(map[Expression]Type, len(c.expressions)),
	}
	for name, constantType := range c.constants {
		result.Constants[name] = c.unifier.Normalize(constantType)
	}
	for name, scheme := range c.functions {
		result.Functions[name] = &Scheme{Variables: scheme.Variables, Body: c.unifier.Normalize(scheme.Body)}
	}
	for expression, expressionType := range c.expressions {
		result.Expressions[expression] = c.unifier.Normalize(expressionType)
	}
	return result, nil
}

func (c *checker) fail(span Span, format string, arguments ...any) {
	if c.err == nil {
		c.err = &TypeError{Span: span, Message: fmt.Sprintf(format, arguments...)}
	}
}

func (c *checker) assign(span Span, source, target Type, context string) {
	if c.err != nil {
		return
	}
	if err := c.unifier.Assign(source, target); err != nil {
		c.fail(span, "%s: %v", context, err)
	}
}

func (c *checker) unify(span Span, left, right Type, context string) {
	if c.err != nil {
		return
	}
	if err := c.unifier.Unify(left, right); err != nil {
		c.fail(span, "%s: %v", context, err)
	}
}

func (c *checker) join(span Span, left, right Type, context string) Type {
	if c.err != nil {
		return nil
	}
	joined, err := c.unifier.Join(left, right)
	if err != nil {
		c.fail(span, "%s: %v", context, err)
		return nil
	}
	return joined
}

func (c *checker) checkModule(module *Module) {
	var constants []*ConstantDeclaration
	var functionOrder []string
	seen := make(map[string]bool)
	for _, declaration := range module.Declarations {
		switch item := declaration.(type) {
		case *ConstantDeclaration:
			c.registerTopLevel(item.Name, item.Span, seen)
			constants = append(constants, item)
		case *FunctionDeclaration:
			c.registerTopLevel(item.Name, item.Span, seen)
			c.declarations[item.Name] = item
			functionOrder = append(functionOrder, item.Name)
		default:
			c.fail(Span{}, "unsupported declaration %T", declaration)
		}
		if c.err != nil {
			return
		}
	}
	for _, constant := range constants {
		c.checkConstant(constant)
	}
	if c.err == nil {
		if _, ok := c.declarations["handle"]; !ok {
			c.fail(module.Span, "module must define entry-point function 'handle'")
		}
	}
	for _, component := range c.computeSCCs(functionOrder) {
		if c.err != nil {
			return
		}
		c.checkSCC(component)
	}
	for _, constant := range constants {
		if c.err == nil && len(c.unifier.FreeVariables(c.constants[constant.Name])) > 0 {
			c.fail(constant.Span, "constant %q has unresolved type %s; add an explicit type annotation", constant.Name, c.unifier.Normalize(c.constants[constant.Name]))
		}
	}
	c.checkResolvedNodes(c.constantNodes, nil)
	for _, name := range functionOrder {
		if c.err != nil {
			return
		}
		quantified := make(map[int]bool, len(c.functions[name].Variables))
		for _, variable := range c.functions[name].Variables {
			quantified[variable.ID] = true
		}
		c.checkResolvedNodes(c.functionNodes[name], quantified)
	}
}

func (c *checker) checkResolvedNodes(nodes []Expression, allowed map[int]bool) {
	for _, expression := range nodes {
		if c.err != nil {
			return
		}
		resolved := c.unifier.Normalize(c.expressions[expression])
		for id := range c.unifier.FreeVariables(resolved) {
			if !allowed[id] {
				c.fail(expression.SourceSpan(), "unresolved type %s; add an explicit type annotation", resolved)
				return
			}
		}
	}
}

func (c *checker) registerTopLevel(name string, span Span, seen map[string]bool) {
	if isBuiltinName(name) {
		c.fail(span, "cannot redefine built-in %q", name)
	} else if seen[name] {
		c.fail(span, "duplicate top-level declaration %q", name)
	}
	seen[name] = true
}

func isBuiltinName(name string) bool {
	_, ok := builtinFunctions[name]
	return ok || name == "len" || name == "re_compile" || name == "path_template"
}

func (c *checker) checkConstant(constant *ConstantDeclaration) {
	if c.err != nil {
		return
	}
	valueType := c.checkExpression(constant.Value, nil)
	resolvedType := valueType
	if constant.Type != nil {
		annotatedType := c.resolveAnnotation(constant.Type)
		c.assign(constant.Span, valueType, annotatedType, fmt.Sprintf("constant %q", constant.Name))
		resolvedType = annotatedType
	}
	c.solveConstraints()
	if c.err == nil {
		c.constants[constant.Name] = c.unifier.Normalize(resolvedType)
	}
}

// computeSCCs returns strongly connected components of the function call graph
// in topological order with callees before callers using Tarjan's algorithm.
func (c *checker) computeSCCs(functionOrder []string) [][]string {
	adjacency := make(map[string][]string, len(functionOrder))
	for _, name := range functionOrder {
		declaration := c.declarations[name]
		blocked := make(map[string]bool, len(declaration.Parameters))
		for _, parameter := range declaration.Parameters {
			blocked[parameter.Name] = true
		}
		var callees []string
		collectFunctionCalls(declaration.Body, c.declarations, blocked, make(map[string]bool), &callees)
		adjacency[name] = callees
	}

	nextIndex := 0
	indices, lowLink, onStack := make(map[string]int), make(map[string]int), make(map[string]bool)
	var stack []string
	var components [][]string

	var visit func(string)
	visit = func(name string) {
		indices[name], lowLink[name] = nextIndex, nextIndex
		nextIndex++
		stack = append(stack, name)
		onStack[name] = true
		for _, callee := range adjacency[name] {
			if _, visited := indices[callee]; !visited {
				visit(callee)
				lowLink[name] = min(lowLink[name], lowLink[callee])
			} else if onStack[callee] {
				lowLink[name] = min(lowLink[name], indices[callee])
			}
		}
		if lowLink[name] == indices[name] {
			var component []string
			for {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[top] = false
				component = append(component, top)
				if top == name {
					break
				}
			}
			components = append(components, component)
		}
	}
	for _, name := range functionOrder {
		if _, visited := indices[name]; !visited {
			visit(name)
		}
	}
	return components
}

func collectFunctionCalls(statements []Statement, functions map[string]*FunctionDeclaration, blocked, seen map[string]bool, ordered *[]string) {
	var walk func(...Expression)
	walk = func(expressions ...Expression) {
		for _, expression := range expressions {
			switch node := expression.(type) {
			case *FStringExpression:
				walk(node.Parts...)
			case *ListLiteral:
				walk(node.Elements...)
			case *TupleLiteral:
				walk(node.Elements...)
			case *DictLiteral:
				for _, entry := range node.Entries {
					walk(entry.Key, entry.Value)
				}
			case *UnaryExpression:
				walk(node.Operand)
			case *BinaryExpression:
				walk(node.Left, node.Right)
			case *CallExpression:
				if identifier, ok := node.Callee.(*IdentifierExpression); ok {
					if _, isFunction := functions[identifier.Name]; isFunction && !blocked[identifier.Name] && !seen[identifier.Name] {
						seen[identifier.Name] = true
						*ordered = append(*ordered, identifier.Name)
					}
				} else {
					walk(node.Callee)
				}
				walk(node.Arguments...)
			case *AttributeExpression:
				walk(node.Object)
			case *SliceExpression:
				walk(node.Object, node.Start, node.End)
			}
		}
	}
	for _, statement := range statements {
		switch node := statement.(type) {
		case *AssignStatement:
			walk(node.Value)
		case *IfStatement:
			for _, branch := range node.Branches {
				walk(branch.Condition)
				collectFunctionCalls(branch.Body, functions, blocked, seen, ordered)
			}
			collectFunctionCalls(node.Else, functions, blocked, seen, ordered)
		case *ForStatement:
			walk(node.Iterable)
			collectFunctionCalls(node.Body, functions, blocked, seen, ordered)
		case *WhileStatement:
			walk(node.Condition)
			collectFunctionCalls(node.Body, functions, blocked, seen, ordered)
		case *ReturnStatement:
			walk(node.Value)
		}
	}
}

func (c *checker) checkSCC(component []string) {
	for _, name := range component {
		declaration := c.declarations[name]
		parameters := make([]Type, len(declaration.Parameters))
		seenParameters := make(map[string]bool, len(declaration.Parameters))
		for i, parameter := range declaration.Parameters {
			if seenParameters[parameter.Name] {
				c.fail(parameter.Span, "duplicate parameter %q in function %q", parameter.Name, name)
				return
			}
			seenParameters[parameter.Name] = true
			parameters[i] = c.optionalAnnotation(parameter.Type)
		}
		c.sccFunctions[name] = &Function{Parameters: parameters, Return: c.optionalAnnotation(declaration.ReturnType)}
		if c.err != nil {
			return
		}
	}

	for _, name := range component {
		declaration, signature := c.declarations[name], c.sccFunctions[name]
		locals := make(map[string]localSlot, len(declaration.Parameters))
		for i, parameter := range declaration.Parameters {
			locals[parameter.Name] = localSlot{slotType: signature.Parameters[i], annotated: parameter.Type != nil}
		}
		c.current = &functionState{signature: signature, hasReturnType: declaration.ReturnType != nil}
		flow := c.checkBlock(declaration.Body, locals)
		state := c.current
		c.current = nil
		if c.err != nil {
			return
		}
		if !flow.returns {
			c.fail(declaration.Span, "function %q does not return on all control-flow paths", name)
			return
		}
		if !state.hasReturnType && state.accumulatedType != nil {
			c.unify(declaration.Span, signature.Return, state.accumulatedType, fmt.Sprintf("function %q return type mismatch", name))
		}
		c.functionNodes[name] = state.recordedNodes
	}

	if handleSignature, ok := c.sccFunctions["handle"]; ok {
		expected := &Function{Parameters: []Type{TypeRequest}, Return: TypeAction}
		c.unify(c.declarations["handle"].Span, handleSignature, expected, "entry-point 'handle' must have signature (Request) -> Action")
	}
	c.solveConstraints()
	if c.err != nil {
		return
	}
	excluded := make(map[int]bool)
	for _, constantType := range c.constants {
		maps.Copy(excluded, c.unifier.FreeVariables(constantType))
	}
	for _, name := range component {
		c.functions[name] = c.unifier.Generalize(c.sccFunctions[name], excluded)
		delete(c.sccFunctions, name)
	}
}

func (c *checker) optionalAnnotation(annotation TypeAnnotation) Type {
	if annotation == nil {
		return c.unifier.FreshVariable()
	}
	return c.resolveAnnotation(annotation)
}

func (c *checker) resolveAnnotation(annotation TypeAnnotation) Type {
	if c.err != nil {
		return nil
	}
	switch node := annotation.(type) {
	case *NamedType:
		if basic, ok := basicTypeNames[node.Name]; ok {
			return basic
		}
		c.fail(node.Span, "unknown type %q", node.Name)
	case *ListType:
		return &List{Element: c.resolveAnnotation(node.Element)}
	case *DictType:
		key, value := c.resolveAnnotation(node.Key), c.resolveAnnotation(node.Value)
		if c.err == nil && key != TypeString && key != TypeInt {
			c.fail(node.Key.SourceSpan(), "dict key type must be str or int, got %s", key)
		}
		return &Dict{Key: key, Value: value}
	case *TupleType:
		if len(node.Elements) < 2 {
			c.fail(node.Span, "tuple type must have at least two elements")
			return nil
		}
		elements := make([]Type, len(node.Elements))
		for i, element := range node.Elements {
			elements[i] = c.resolveAnnotation(element)
		}
		return &Tuple{Elements: elements}
	case *NullableType:
		return c.unifier.MakeNullable(c.resolveAnnotation(node.Inner))
	default:
		c.fail(Span{}, "unsupported type annotation %T", annotation)
	}
	return nil
}

func (c *checker) checkBlock(statements []Statement, locals map[string]localSlot) flowResult {
	var flow flowResult
	for _, statement := range statements {
		if c.err != nil {
			return flowResult{}
		}
		statementFlow := c.checkStatement(statement, locals)
		if !flow.exits {
			flow = statementFlow
		}
	}
	return flow
}

func (c *checker) checkStatement(statement Statement, locals map[string]localSlot) flowResult {
	if c.err != nil {
		return flowResult{}
	}
	switch node := statement.(type) {
	case *AssignStatement:
		if len(node.Targets) == 0 {
			c.fail(node.Span, "assignment requires at least one target")
		} else if node.Type != nil && len(node.Targets) != 1 {
			c.fail(node.Span, "type annotation is only allowed on single-target assignment")
		} else if valueType := c.checkExpression(node.Value, locals); len(node.Targets) > 1 {
			c.unpackTargets(node.Targets, valueType, node.Span, locals)
		} else {
			var annotatedType Type
			if node.Type != nil {
				annotatedType = c.resolveAnnotation(node.Type)
			}
			c.bindLocal(node.Targets[0], valueType, annotatedType, node.Span, locals)
		}
	case *IfStatement:
		return c.checkIf(node, locals)
	case *ForStatement:
		if len(node.Targets) == 0 {
			c.fail(node.Span, "for loop requires at least one target")
			return flowResult{}
		}
		elementType := c.unifier.FreshVariable()
		c.expect(node.Iterable, &List{Element: elementType}, locals, "for iterable")
		c.checkLoopBody(node.Body, locals, func(loopLocals map[string]localSlot) {
			if len(node.Targets) == 1 {
				c.bindLocal(node.Targets[0], c.unifier.Normalize(elementType), nil, node.Span, loopLocals)
			} else {
				c.unpackTargets(node.Targets, c.unifier.Normalize(elementType), node.Span, loopLocals)
			}
		})
	case *WhileStatement:
		c.checkLoopBody(node.Body, locals, func(loopLocals map[string]localSlot) {
			c.expect(node.Condition, TypeBool, loopLocals, "while condition")
		})
	case *ReturnStatement:
		if node.Value == nil {
			c.fail(node.Span, "return statement requires a value")
			return flowResult{}
		}
		valueType := c.checkExpression(node.Value, locals)
		if c.err == nil {
			if c.current.hasReturnType {
				c.assign(node.Span, valueType, c.current.signature.Return, "invalid return value")
			} else if c.unifier.Normalize(valueType) != c.unifier.Normalize(c.current.signature.Return) {
				if c.current.accumulatedType == nil {
					c.current.accumulatedType = valueType
				} else {
					c.current.accumulatedType = c.join(node.Span, c.current.accumulatedType, valueType, "incompatible return types")
				}
			}
		}
		return flowResult{returns: true, exits: true}
	case *BreakStatement:
		if c.current.loopDepth == 0 {
			c.fail(node.Span, "'break' is only allowed inside a loop")
		}
		return flowResult{exits: true}
	case *ContinueStatement:
		if c.current.loopDepth == 0 {
			c.fail(node.Span, "'continue' is only allowed inside a loop")
		}
		return flowResult{exits: true}
	case *PassStatement:
	default:
		c.fail(Span{}, "unsupported statement %T", statement)
	}
	return flowResult{}
}

func (c *checker) bindLocal(name string, valueType, annotatedType Type, span Span, locals map[string]localSlot) {
	if c.err != nil {
		return
	}
	if _, isConstant := c.constants[name]; isConstant {
		c.fail(span, "cannot reassign top-level constant %q", name)
		return
	}
	if _, isFunction := c.declarations[name]; isFunction || isBuiltinName(name) {
		c.fail(span, "cannot reassign top-level function %q", name)
		return
	}
	existing, exists := locals[name]
	if annotatedType != nil {
		c.assign(span, valueType, annotatedType, fmt.Sprintf("cannot assign to %q", name))
		if exists {
			c.unify(span, existing.slotType, annotatedType, fmt.Sprintf("conflicting type annotation for %q", name))
		}
		locals[name] = localSlot{slotType: annotatedType, annotated: true}
		return
	}
	if !exists {
		locals[name] = localSlot{slotType: valueType}
		return
	}
	if existing.annotated {
		c.assign(span, valueType, existing.slotType, fmt.Sprintf("cannot reassign %q", name))
		return
	}
	locals[name] = localSlot{slotType: c.join(span, existing.slotType, valueType, fmt.Sprintf("cannot reassign %q", name))}
}

func (c *checker) unpackTargets(targets []string, valueType Type, span Span, locals map[string]localSlot) {
	if c.err != nil {
		return
	}
	elements := make([]Type, len(targets))
	for i := range targets {
		elements[i] = c.unifier.FreshVariable()
	}
	c.assign(span, valueType, &Tuple{Elements: elements}, fmt.Sprintf("cannot unpack %s into %d targets", c.unifier.Normalize(valueType), len(targets)))
	for i, target := range targets {
		c.bindLocal(target, c.unifier.Normalize(elements[i]), nil, span, locals)
	}
}

func (c *checker) checkIf(statement *IfStatement, locals map[string]localSlot) flowResult {
	if len(statement.Branches) == 0 {
		c.fail(statement.Span, "if statement requires at least one branch")
		return flowResult{}
	}
	hasElse := len(statement.Else) > 0
	allReturn, allExit := hasElse, hasElse
	var fallthroughLocals []map[string]localSlot

	checkBranch := func(body []Statement) {
		branchLocals := maps.Clone(locals)
		branchFlow := c.checkBlock(body, branchLocals)
		allReturn = allReturn && branchFlow.returns
		allExit = allExit && branchFlow.exits
		if !branchFlow.exits {
			fallthroughLocals = append(fallthroughLocals, branchLocals)
		}
	}
	for _, branch := range statement.Branches {
		c.expect(branch.Condition, TypeBool, locals, "condition")
		checkBranch(branch.Body)
	}
	if hasElse {
		checkBranch(statement.Else)
	} else {
		fallthroughLocals = append(fallthroughLocals, maps.Clone(locals))
	}
	if c.err == nil && len(fallthroughLocals) > 0 {
		c.mergeBranchLocals(locals, fallthroughLocals, statement.Span)
	}
	return flowResult{returns: allReturn, exits: allExit}
}

func (c *checker) mergeBranchLocals(target map[string]localSlot, branches []map[string]localSlot, span Span) {
	merged := make(map[string]localSlot)
	for _, name := range slices.Sorted(maps.Keys(branches[0])) {
		slot, presentEverywhere := branches[0][name], true
		for _, branch := range branches[1:] {
			otherSlot, ok := branch[name]
			if !ok {
				presentEverywhere = false
				break
			}
			joined := c.join(span, slot.slotType, otherSlot.slotType, fmt.Sprintf("incompatible types for %q across branches", name))
			if c.err != nil {
				return
			}
			slot = localSlot{slotType: joined, annotated: slot.annotated || otherSlot.annotated}
		}
		if presentEverywhere {
			merged[name] = slot
		}
	}
	clear(target)
	maps.Copy(target, merged)
}

func (c *checker) checkLoopBody(body []Statement, locals map[string]localSlot, prepare func(map[string]localSlot)) {
	if c.err != nil {
		return
	}
	c.current.loopDepth++
	defer func() { c.current.loopDepth-- }()

	// A pre-existing local may widen from T to T | None during an iteration, so
	// run at most one extra pass if any slot type widens to keep loops sound.
	for pass := 0; pass < 2 && c.err == nil; pass++ {
		loopLocals := maps.Clone(locals)
		prepare(loopLocals)
		c.checkBlock(body, loopLocals)
		widened := false
		for name, existing := range locals {
			if updated, ok := loopLocals[name]; c.err == nil && ok && !existing.annotated &&
				c.unifier.Normalize(existing.slotType).String() != c.unifier.Normalize(updated.slotType).String() {
				locals[name] = localSlot{slotType: updated.slotType}
				widened = true
			}
		}
		if !widened {
			return
		}
	}
}

func (c *checker) expect(expression Expression, expected Type, locals map[string]localSlot, context string) {
	actual := c.checkExpression(expression, locals)
	if c.err != nil {
		return
	}
	if err := c.unifier.Assign(actual, expected); err != nil {
		c.fail(expression.SourceSpan(), "%s requires %s, got %s", context, c.unifier.Normalize(expected), c.unifier.Normalize(actual))
	}
}

func (c *checker) checkExpression(expression Expression, locals map[string]localSlot) Type {
	if c.err != nil {
		return nil
	}
	if expression == nil {
		c.fail(Span{}, "missing expression")
		return nil
	}
	resolved := c.inferExpression(expression, locals)
	if c.err != nil {
		return nil
	}
	c.expressions[expression] = resolved
	if c.current != nil {
		c.current.recordedNodes = append(c.current.recordedNodes, expression)
	} else {
		c.constantNodes = append(c.constantNodes, expression)
	}
	return resolved
}

func (c *checker) inferExpression(expression Expression, locals map[string]localSlot) Type {
	switch node := expression.(type) {
	case *BoolLiteral:
		return TypeBool
	case *IntLiteral:
		return TypeInt
	case *StringLiteral:
		return TypeString
	case *NoneLiteral:
		return TypeNone
	case *FStringExpression:
		for _, part := range node.Parts {
			c.expect(part, TypeString, locals, "f-string interpolation")
		}
		return TypeString
	case *ListLiteral:
		if len(node.Elements) == 0 {
			return &List{Element: c.unifier.FreshVariable()}
		}
		elementType := c.checkExpression(node.Elements[0], locals)
		for _, element := range node.Elements[1:] {
			elementType = c.join(element.SourceSpan(), elementType, c.checkExpression(element, locals), "incompatible list element")
		}
		return &List{Element: elementType}
	case *DictLiteral:
		if len(node.Entries) == 0 {
			key := c.unifier.FreshVariable()
			c.deferConstraint(deferredConstraint{kind: overloadDictKey, span: node.Span, target: key})
			return &Dict{Key: key, Value: c.unifier.FreshVariable()}
		}
		keyType := c.checkExpression(node.Entries[0].Key, locals)
		valueType := c.checkExpression(node.Entries[0].Value, locals)
		for _, entry := range node.Entries[1:] {
			c.unify(entry.Key.SourceSpan(), keyType, c.checkExpression(entry.Key, locals), "incompatible dict key")
			valueType = c.join(entry.Value.SourceSpan(), valueType, c.checkExpression(entry.Value, locals), "incompatible dict value")
		}
		c.deferConstraint(deferredConstraint{kind: overloadDictKey, span: node.Span, target: keyType})
		return &Dict{Key: keyType, Value: valueType}
	case *TupleLiteral:
		if len(node.Elements) < 2 {
			c.fail(node.Span, "tuple literal must have at least two elements")
			return nil
		}
		elements := make([]Type, len(node.Elements))
		for i, element := range node.Elements {
			elements[i] = c.checkExpression(element, locals)
		}
		return &Tuple{Elements: elements}
	case *IdentifierExpression:
		if slot, ok := locals[node.Name]; ok {
			return slot.slotType
		}
		if constantType, ok := c.constants[node.Name]; ok {
			return constantType
		}
		if _, isFunction := c.declarations[node.Name]; isFunction || isBuiltinName(node.Name) {
			c.fail(node.Span, "function %q cannot be used as a value", node.Name)
			return nil
		}
		c.fail(node.Span, "undefined identifier %q", node.Name)
	case *UnaryExpression:
		switch node.Operator {
		case UnaryNot:
			c.expect(node.Operand, TypeBool, locals, "'not' operand")
			return TypeBool
		case UnaryNegate:
			c.expect(node.Operand, TypeInt, locals, "unary '-' operand")
			return TypeInt
		default:
			c.fail(node.Span, "unsupported unary operator %q", node.Operator)
		}
	case *BinaryExpression:
		return c.checkBinary(node, locals)
	case *AttributeExpression:
		fieldType, ok := requestFields[node.Attribute]
		if !ok {
			objectType := c.checkExpression(node.Object, locals)
			if c.err == nil {
				c.fail(node.Span, "type %s has no attribute %q", c.unifier.Normalize(objectType), node.Attribute)
			}
			return nil
		}
		c.expect(node.Object, TypeRequest, locals, fmt.Sprintf("attribute %q", node.Attribute))
		return fieldType
	case *CallExpression:
		return c.checkCall(node, locals)
	case *SliceExpression:
		objectType := c.checkExpression(node.Object, locals)
		for _, bound := range []Expression{node.Start, node.End} {
			if bound != nil {
				c.expect(bound, TypeInt, locals, "slice bound")
			}
		}
		c.deferConstraint(deferredConstraint{kind: overloadSlice, span: node.Span, target: objectType})
		return objectType
	default:
		c.fail(Span{}, "unsupported expression %T", expression)
	}
	return nil
}

func (c *checker) checkBinary(node *BinaryExpression, locals map[string]localSlot) Type {
	switch node.Operator {
	case BinaryAnd, BinaryOr:
		context := fmt.Sprintf("operator %q", node.Operator)
		c.expect(node.Left, TypeBool, locals, context)
		c.expect(node.Right, TypeBool, locals, context)
		return TypeBool
	case BinarySubtract, BinaryMultiply, BinaryFloorDivide, BinaryModulo:
		context := fmt.Sprintf("operator %q", node.Operator)
		c.expect(node.Left, TypeInt, locals, context)
		c.expect(node.Right, TypeInt, locals, context)
		return TypeInt
	}

	leftType := c.checkExpression(node.Left, locals)
	if node.Operator == BinaryIs || node.Operator == BinaryIsNot {
		if _, ok := node.Right.(*NoneLiteral); !ok {
			c.fail(node.Span, "operator %q requires None on the right-hand side", node.Operator)
			return nil
		}
		c.checkExpression(node.Right, locals)
		if c.err != nil {
			return nil
		}
		normalized := c.unifier.Normalize(leftType)
		if _, isNullable := normalized.(*Nullable); isNullable || normalized == TypeNone {
			return TypeBool
		}
		if _, isVariable := normalized.(*TypeVariable); isVariable {
			if err := c.unifier.Unify(normalized, c.unifier.MakeNullable(c.unifier.FreshVariable())); err != nil {
				c.fail(node.Span, "operator %q requires nullable operand, got %s: %v", node.Operator, normalized, err)
				return nil
			}
			return TypeBool
		}
		c.fail(node.Span, "operator %q requires nullable operand, got %s", node.Operator, normalized)
		return nil
	}

	rightType := c.checkExpression(node.Right, locals)
	if c.err != nil {
		return nil
	}
	if node.Operator == BinaryIn || node.Operator == BinaryNotIn {
		c.deferConstraint(deferredConstraint{kind: overloadIn, span: node.Span, target: rightType, auxiliary: leftType})
		return TypeBool
	}
	var kind overloadKind
	var resultType Type = TypeBool
	switch node.Operator {
	case BinaryEqual, BinaryNotEqual:
		kind = overloadEqual
	case BinaryLess, BinaryLessEqual, BinaryGreater, BinaryGreaterEqual:
		kind = overloadOrder
	case BinaryAdd:
		kind, resultType = overloadAdd, leftType
	default:
		c.fail(node.Span, "unsupported binary operator %q", node.Operator)
		return nil
	}
	c.unify(node.Span, leftType, rightType, fmt.Sprintf("operator %q operand mismatch", node.Operator))
	c.deferConstraint(deferredConstraint{kind: kind, span: node.Span, target: leftType})
	return resultType
}

func (c *checker) checkCall(node *CallExpression, locals map[string]localSlot) Type {
	if attribute, ok := node.Callee.(*AttributeExpression); ok {
		return c.checkMethodCall(attribute, node.Arguments, node.Span, locals)
	}
	identifier, ok := node.Callee.(*IdentifierExpression)
	if !ok {
		c.fail(node.Span, "expression is not callable")
		return nil
	}
	if _, isLocal := locals[identifier.Name]; isLocal {
		c.fail(node.Span, "cannot call non-function %q", identifier.Name)
		return nil
	}
	switch identifier.Name {
	case "len":
		if len(node.Arguments) != 1 {
			c.fail(node.Span, "'len' expects 1 argument, got %d", len(node.Arguments))
			return nil
		}
		c.deferConstraint(deferredConstraint{kind: overloadLen, span: node.Span, target: c.checkExpression(node.Arguments[0], locals)})
		return TypeInt
	case "re_compile", "path_template":
		if len(node.Arguments) != 1 {
			c.fail(node.Span, "%q expects 1 argument, got %d", identifier.Name, len(node.Arguments))
			return nil
		}
		if _, ok := node.Arguments[0].(*StringLiteral); !ok {
			c.fail(node.Arguments[0].SourceSpan(), "%q requires a string literal argument", identifier.Name)
			return nil
		}
		c.checkExpression(node.Arguments[0], locals)
		if identifier.Name == "re_compile" {
			return TypeRegex
		}
		return TypePathTemplate
	}

	var signature *Function
	if builtin, ok := builtinFunctions[identifier.Name]; ok {
		signature = builtin
	} else if sccFunction, ok := c.sccFunctions[identifier.Name]; ok {
		signature = sccFunction
	} else if scheme, ok := c.functions[identifier.Name]; ok {
		signature = c.unifier.Instantiate(scheme).(*Function)
	} else {
		c.fail(node.Span, "undefined function %q", identifier.Name)
		return nil
	}
	return c.checkArguments(identifier.Name, signature.Parameters, signature.Return, node.Arguments, node.Span, locals)
}

func (c *checker) checkMethodCall(attribute *AttributeExpression, arguments []Expression, span Span, locals map[string]localSlot) Type {
	if method, ok := uniqueMethods[attribute.Attribute]; ok {
		c.expect(attribute.Object, method.receiver, locals, fmt.Sprintf("method %q receiver", attribute.Attribute))
		return c.checkArguments(attribute.Attribute, method.parameters, method.returnType, arguments, span, locals)
	}
	receiverType := c.checkExpression(attribute.Object, locals)
	if c.err != nil {
		return nil
	}
	switch attribute.Attribute {
	case "get":
		if len(arguments) != 1 {
			c.fail(span, "method 'get' expects 1 argument, got %d", len(arguments))
			return nil
		}
		resultType := c.unifier.FreshVariable()
		c.deferConstraint(deferredConstraint{kind: overloadGet, span: span, target: receiverType, auxiliary: c.checkExpression(arguments[0], locals), result: resultType})
		return resultType
	case "match":
		if len(arguments) != 1 {
			c.fail(span, "method 'match' expects 1 argument, got %d", len(arguments))
			return nil
		}
		c.expect(arguments[0], TypeString, locals, "method 'match' argument")
		c.deferConstraint(deferredConstraint{kind: overloadMatch, span: span, target: receiverType})
		return c.unifier.MakeNullable(TypeMatch)
	default:
		c.fail(span, "type %s has no method %q", c.unifier.Normalize(receiverType), attribute.Attribute)
		return nil
	}
}

func (c *checker) checkArguments(name string, parameters []Type, returnType Type, arguments []Expression, span Span, locals map[string]localSlot) Type {
	if c.err != nil {
		return nil
	}
	if len(arguments) != len(parameters) {
		c.fail(span, "%q expects %d arguments, got %d", name, len(parameters), len(arguments))
		return nil
	}
	for i, argument := range arguments {
		c.expect(argument, parameters[i], locals, fmt.Sprintf("argument %d to %q", i+1, name))
	}
	return returnType
}

func (c *checker) deferConstraint(constraint deferredConstraint) {
	if c.err != nil {
		return
	}
	if !c.resolveConstraint(constraint) && c.err == nil {
		c.constraints = append(c.constraints, constraint)
	}
}

func (c *checker) solveConstraints() {
	for c.err == nil && len(c.constraints) > 0 {
		progressed := false
		remaining := c.constraints[:0]
		for _, constraint := range c.constraints {
			if c.resolveConstraint(constraint) {
				progressed = true
			} else if c.err != nil {
				return
			} else {
				remaining = append(remaining, constraint)
			}
		}
		c.constraints = remaining
		if !progressed {
			unresolved := c.constraints[0]
			c.fail(unresolved.span, "cannot resolve overloaded operation on %s; add an explicit type annotation", c.unifier.Normalize(unresolved.target))
		}
	}
}

func (c *checker) resolveConstraint(constraint deferredConstraint) bool {
	target := c.unifier.Normalize(constraint.target)
	if _, isVariable := target.(*TypeVariable); isVariable {
		return false
	}
	_, isList := target.(*List)
	_, isDict := target.(*Dict)
	switch constraint.kind {
	case overloadLen:
		if isList || isDict || target == TypeString {
			return true
		}
		c.fail(constraint.span, "'len' requires str, list, or dict, got %s", target)
	case overloadAdd:
		if isList || target == TypeInt || target == TypeString {
			return true
		}
		c.fail(constraint.span, "'+' requires int, str, or list, got %s", target)
	case overloadOrder:
		if target == TypeInt || target == TypeString {
			return true
		}
		c.fail(constraint.span, "ordering comparison requires int or str, got %s", target)
	case overloadEqual:
		return c.checkEquatable(target, constraint.span)
	case overloadIn:
		var expected Type
		switch container := target.(type) {
		case *List:
			expected = container.Element
		case *Dict:
			expected = container.Key
		default:
			if target != TypeString {
				c.fail(constraint.span, "'in' requires str, list, or dict, got %s", target)
				return false
			}
			expected = TypeString
		}
		c.assign(constraint.span, constraint.auxiliary, expected, "membership check")
		return c.err == nil
	case overloadSlice:
		if isList || target == TypeString {
			return true
		}
		c.fail(constraint.span, "slicing requires str or list, got %s", target)
	case overloadGet:
		var expectedKey, elementType Type
		switch container := target.(type) {
		case *List:
			expectedKey, elementType = TypeInt, container.Element
		case *Dict:
			expectedKey, elementType = container.Key, container.Value
		default:
			c.fail(constraint.span, "method 'get' requires list or dict, got %s", target)
			return false
		}
		c.assign(constraint.span, constraint.auxiliary, expectedKey, "method 'get' key mismatch")
		c.unify(constraint.span, constraint.result, c.unifier.MakeNullable(elementType), "method 'get' result")
		return c.err == nil
	case overloadMatch:
		if target == TypeRegex || target == TypePathTemplate {
			return true
		}
		c.fail(constraint.span, "method 'match' requires Regex or PathTemplate, got %s", target)
	case overloadDictKey:
		if target == TypeString || target == TypeInt {
			return true
		}
		c.fail(constraint.span, "dict key type must be str or int, got %s", target)
	default:
		c.fail(constraint.span, "unknown overload constraint")
	}
	return false
}

func (c *checker) checkEquatable(target Type, span Span) bool {
	switch value := c.unifier.Normalize(target).(type) {
	case *TypeVariable:
		return false
	case BasicType:
		if value == TypeBool || value == TypeInt || value == TypeString {
			return true
		}
	case *List:
		return c.checkEquatable(value.Element, span)
	case *Dict:
		return c.checkEquatable(value.Key, span) && c.checkEquatable(value.Value, span)
	case *Tuple:
		for _, element := range value.Elements {
			if !c.checkEquatable(element, span) {
				return false
			}
		}
		return true
	}
	c.fail(span, "equality comparison is not supported for %s", c.unifier.Normalize(target))
	return false
}
