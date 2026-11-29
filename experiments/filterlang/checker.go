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
	Hint    string
}

// Error formats e with its source location when the span is valid.
func (e *TypeError) Error() string {
	if e.Span.IsValid() {
		return fmt.Sprintf("%s: type error: %s", e.Span.FormatLocation(""), e.Message)
	}
	return "type error: " + e.Message
}

// Format renders e with sourceName, the offending source line, a caret
// underline, and any corrective hint.
func (e *TypeError) Format(sourceName, source string) string {
	return Diagnostic{
		Span:    e.Span,
		Message: "type error: " + e.Message,
		Hint:    e.Hint,
	}.Format(sourceName, source)
}

// CheckResult holds the resolved static types produced by Check.
type CheckResult struct {
	Constants   map[string]Type
	Functions   map[string]*Scheme
	Expressions map[Expression]Type
}

type localSlot struct {
	slotType     Type
	narrowedType Type
	annotated    bool
}

func (s localSlot) currentType() Type {
	if s.narrowedType != nil {
		return s.narrowedType
	}
	return s.slotType
}

type flowResult struct{ returns, exits bool }

type loopFrame struct {
	continueSnapshots []map[string]localSlot
	breakSnapshots    []map[string]localSlot
}

type functionState struct {
	signature       *Function
	hasReturnType   bool
	accumulatedType Type
	loops           []*loopFrame
	recordedNodes   []Expression
}

// checker holds state for a single module type-checking pass.
// Invariant: once err is non-nil, helper methods short-circuit without
// mutating unifier state or dereferencing partial types.
type checker struct {
	unifier       *Unifier
	builtins      *Builtins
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

// Check type-checks module using DefaultBuiltins, SCC topological inference,
// deferred overload resolution, exhaustive return checking, and handle
// entry-point validation.
func Check(module *Module) (*CheckResult, error) {
	return CheckWithBuiltins(module, nil)
}

// CheckWithBuiltins type-checks module against builtins.
// When builtins is nil, it uses DefaultBuiltins.
func CheckWithBuiltins(module *Module, builtins *Builtins) (*CheckResult, error) {
	if module == nil {
		return nil, &TypeError{Message: "module is nil"}
	}
	c := &checker{
		unifier: NewUnifier(), builtins: resolveBuiltins(builtins),
		constants: make(map[string]Type), declarations: make(map[string]*FunctionDeclaration),
		sccFunctions: make(map[string]*Function), functions: make(map[string]*Scheme),
		expressions: make(map[Expression]Type), functionNodes: make(map[string][]Expression),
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
	c.failWithHint(span, "", format, arguments...)
}

func (c *checker) failWithHint(span Span, hint, format string, arguments ...any) {
	if c.err == nil {
		c.err = &TypeError{Span: span, Message: fmt.Sprintf(format, arguments...), Hint: hint}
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

func (c *checker) assignValue(expression Expression, span Span, source, target Type, locals map[string]localSlot, context string) {
	if c.err != nil {
		return
	}
	if err := c.unifier.Assign(source, target); err != nil {
		hint := c.nullableHint(expression, source, target, locals)
		c.failWithHint(span, hint, "%s: %v", context, err)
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
	if c.builtins.hasFunction(name) {
		c.fail(span, "cannot redefine built-in %q", name)
	} else if seen[name] {
		c.fail(span, "duplicate top-level declaration %q", name)
	}
	seen[name] = true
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
			locals[parameter.Name] = localSlot{
				slotType:     signature.Parameters[i],
				narrowedType: signature.Parameters[i],
				annotated:    parameter.Type != nil,
			}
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
			c.bindLocal(node.Targets[0], node.Value, valueType, annotatedType, node.Span, locals)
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
		c.checkLoopBody(node.Body, node.Targets, locals, node.Span, func(loopLocals map[string]localSlot) narrowingSet {
			if len(node.Targets) == 1 {
				c.bindLocal(node.Targets[0], nil, c.unifier.Normalize(elementType), nil, node.Span, loopLocals)
			} else {
				c.unpackTargets(node.Targets, c.unifier.Normalize(elementType), node.Span, loopLocals)
			}
			return narrowingSet{}
		})
	case *WhileStatement:
		c.checkLoopBody(node.Body, nil, locals, node.Span, func(loopLocals map[string]localSlot) narrowingSet {
			conditionNarrowing := c.checkCondition(node.Condition, loopLocals, "while condition")
			applyNarrowingsInPlace(loopLocals, conditionNarrowing.whenTrue)
			return conditionNarrowing
		})
	case *ReturnStatement:
		if node.Value == nil {
			c.fail(node.Span, "return statement requires a value")
			return flowResult{}
		}
		valueType := c.checkExpression(node.Value, locals)
		if c.err == nil {
			if c.current.hasReturnType {
				errorSpan := node.Span
				if node.Value.SourceSpan().IsValid() {
					errorSpan = node.Value.SourceSpan()
				}
				c.assignValue(node.Value, errorSpan, valueType, c.current.signature.Return, locals, "invalid return value")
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
		if len(c.current.loops) == 0 {
			c.fail(node.Span, "'break' is only allowed inside a loop")
			return flowResult{exits: true}
		}
		frame := c.current.loops[len(c.current.loops)-1]
		frame.breakSnapshots = append(frame.breakSnapshots, maps.Clone(locals))
		return flowResult{exits: true}
	case *ContinueStatement:
		if len(c.current.loops) == 0 {
			c.fail(node.Span, "'continue' is only allowed inside a loop")
			return flowResult{exits: true}
		}
		frame := c.current.loops[len(c.current.loops)-1]
		frame.continueSnapshots = append(frame.continueSnapshots, maps.Clone(locals))
		return flowResult{exits: true}
	case *PassStatement:
	default:
		c.fail(Span{}, "unsupported statement %T", statement)
	}
	return flowResult{}
}

func (c *checker) bindLocal(name string, valueExpression Expression, valueType, annotatedType Type, span Span, locals map[string]localSlot) {
	if c.err != nil {
		return
	}
	existing, exists := locals[name]
	if !exists {
		if _, isConstant := c.constants[name]; isConstant {
			c.fail(span, "cannot reassign top-level constant %q", name)
			return
		}
		if _, isFunction := c.declarations[name]; isFunction || c.builtins.hasFunction(name) {
			c.fail(span, "cannot reassign top-level function %q", name)
			return
		}
	}
	errorSpan := span
	if valueExpression != nil && valueExpression.SourceSpan().IsValid() {
		errorSpan = valueExpression.SourceSpan()
	}
	if annotatedType != nil {
		c.assignValue(valueExpression, errorSpan, valueType, annotatedType, locals, fmt.Sprintf("cannot assign to %q", name))
		if exists {
			c.unify(span, existing.slotType, annotatedType, fmt.Sprintf("conflicting type annotation for %q", name))
		}
		locals[name] = localSlot{slotType: annotatedType, narrowedType: valueType, annotated: true}
		return
	}
	if !exists {
		locals[name] = localSlot{slotType: valueType, narrowedType: valueType}
		return
	}
	if existing.annotated {
		c.assignValue(valueExpression, errorSpan, valueType, existing.slotType, locals, fmt.Sprintf("cannot reassign %q", name))
		locals[name] = localSlot{slotType: existing.slotType, narrowedType: valueType, annotated: true}
		return
	}
	joined := c.join(span, existing.slotType, valueType, fmt.Sprintf("cannot reassign %q", name))
	locals[name] = localSlot{slotType: joined, narrowedType: valueType}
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
		c.bindLocal(target, nil, c.unifier.Normalize(elements[i]), nil, span, locals)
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
	remainingLocals := maps.Clone(locals)

	checkBranch := func(body []Statement, branchLocals map[string]localSlot) {
		branchFlow := c.checkBlock(body, branchLocals)
		allReturn = allReturn && branchFlow.returns
		allExit = allExit && branchFlow.exits
		if !branchFlow.exits {
			fallthroughLocals = append(fallthroughLocals, branchLocals)
		}
	}
	for _, branch := range statement.Branches {
		conditionNarrowing := c.checkCondition(branch.Condition, remainingLocals, "condition")
		thenLocals := applyNarrowings(remainingLocals, conditionNarrowing.whenTrue)
		checkBranch(branch.Body, thenLocals)
		applyNarrowingsInPlace(remainingLocals, conditionNarrowing.whenFalse)
	}
	if hasElse {
		checkBranch(statement.Else, remainingLocals)
	} else {
		fallthroughLocals = append(fallthroughLocals, remainingLocals)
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
			joinedSlot := c.join(span, slot.slotType, otherSlot.slotType, fmt.Sprintf("incompatible types for %q across branches", name))
			if c.err != nil {
				return
			}
			joinedNarrowed := c.join(span, slot.currentType(), otherSlot.currentType(), fmt.Sprintf("incompatible types for %q across branches", name))
			if c.err != nil {
				return
			}
			slot = localSlot{
				slotType:     joinedSlot,
				narrowedType: joinedNarrowed,
				annotated:    slot.annotated || otherSlot.annotated,
			}
		}
		if presentEverywhere {
			merged[name] = slot
		}
	}
	clear(target)
	maps.Copy(target, merged)
}

func (c *checker) checkLoopBody(body []Statement, loopTargets []string, locals map[string]localSlot, span Span, prepare func(map[string]localSlot) narrowingSet) {
	if c.err != nil {
		return
	}
	// Reset narrowings for locals reassigned inside the loop before running the
	// fixpoint passes so iterations cannot rely on invalidated pre-loop narrowings.
	assigned := make(map[string]bool)
	for _, target := range loopTargets {
		assigned[target] = true
	}
	collectAssignedNames(body, assigned)
	for name := range assigned {
		if slot, ok := locals[name]; ok {
			slot.narrowedType = slot.slotType
			locals[name] = slot
		}
	}

	// Under flat nullability each pre-existing local's slot and narrowed type can
	// each widen at most once, so at most 2*len(locals)+1 passes reach a fixpoint.
	var lastBreakSnapshots []map[string]localSlot
	var lastConditionNarrowing narrowingSet
	maxPasses := 2*len(locals) + 1
	for pass := 0; pass < maxPasses && c.err == nil; pass++ {
		frame := &loopFrame{}
		c.current.loops = append(c.current.loops, frame)
		loopLocals := maps.Clone(locals)
		lastConditionNarrowing = prepare(loopLocals)
		bodyFlow := c.checkBlock(body, loopLocals)
		c.current.loops = c.current.loops[:len(c.current.loops)-1]
		if c.err != nil {
			return
		}
		lastBreakSnapshots = frame.breakSnapshots
		nextIterationSnapshots := frame.continueSnapshots
		if !bodyFlow.exits {
			nextIterationSnapshots = append(nextIterationSnapshots, loopLocals)
		}
		if !c.widenLocalsFromSnapshots(locals, nextIterationSnapshots, span) {
			break
		}
	}
	if c.err != nil {
		return
	}
	applyNarrowingsInPlace(locals, lastConditionNarrowing.whenFalse)
	if len(lastBreakSnapshots) > 0 {
		c.widenLocalsFromSnapshots(locals, lastBreakSnapshots, span)
	}
}

func (c *checker) widenLocalsFromSnapshots(locals map[string]localSlot, snapshots []map[string]localSlot, span Span) bool {
	widened := false
	for _, name := range slices.Sorted(maps.Keys(locals)) {
		existing := locals[name]
		mergedSlot := existing.slotType
		mergedNarrowed := existing.currentType()
		for _, snapshot := range snapshots {
			updated, ok := snapshot[name]
			if !ok {
				continue
			}
			if !existing.annotated {
				mergedSlot = c.join(span, mergedSlot, updated.slotType, fmt.Sprintf("incompatible types for %q in loop", name))
				if c.err != nil {
					return false
				}
			}
			mergedNarrowed = c.join(span, mergedNarrowed, updated.currentType(), fmt.Sprintf("incompatible types for %q in loop", name))
			if c.err != nil {
				return false
			}
		}
		slotChanged := c.unifier.Normalize(existing.slotType).String() != c.unifier.Normalize(mergedSlot).String()
		narrowedChanged := c.unifier.Normalize(existing.currentType()).String() != c.unifier.Normalize(mergedNarrowed).String()
		if slotChanged || narrowedChanged {
			locals[name] = localSlot{slotType: mergedSlot, narrowedType: mergedNarrowed, annotated: existing.annotated}
			widened = true
		}
	}
	return widened
}

func (c *checker) expect(expression Expression, expected Type, locals map[string]localSlot, context string) {
	actual := c.checkExpression(expression, locals)
	if c.err != nil {
		return
	}
	if err := c.unifier.Assign(actual, expected); err != nil {
		hint := c.nullableHint(expression, actual, expected, locals)
		c.failWithHint(expression.SourceSpan(), hint, "%s requires %s, got %s", context, c.unifier.Normalize(expected), c.unifier.Normalize(actual))
	}
}

func (c *checker) checkCondition(expression Expression, locals map[string]localSlot, context string) narrowingSet {
	if c.err != nil {
		return narrowingSet{}
	}
	switch node := expression.(type) {
	case *UnaryExpression:
		if node.Operator == UnaryNot {
			inner := c.checkCondition(node.Operand, locals, "'not' operand")
			c.recordExpression(node, TypeBool)
			return narrowingSet{whenTrue: inner.whenFalse, whenFalse: inner.whenTrue}
		}
	case *BinaryExpression:
		if node.Operator == BinaryAnd || node.Operator == BinaryOr {
			narrowing := c.checkLogicalBinary(node, locals)
			c.recordExpression(node, TypeBool)
			return narrowing
		}
		if node.Operator == BinaryIs || node.Operator == BinaryIsNot {
			c.checkExpression(node, locals)
			if c.err != nil {
				return narrowingSet{}
			}
			return c.extractNullNarrowing(node, locals)
		}
	}
	actual := c.checkExpression(expression, locals)
	if c.err != nil {
		return narrowingSet{}
	}
	if err := c.unifier.Assign(actual, TypeBool); err != nil {
		hint := c.conditionHint(expression, actual, locals)
		c.failWithHint(expression.SourceSpan(), hint, "%s requires bool, got %s", context, c.unifier.Normalize(actual))
	}
	return narrowingSet{}
}

func (c *checker) checkLogicalBinary(node *BinaryExpression, locals map[string]localSlot) narrowingSet {
	context := fmt.Sprintf("operator %q", node.Operator)
	left := c.checkCondition(node.Left, locals, context)
	if node.Operator == BinaryAnd {
		right := c.checkCondition(node.Right, applyNarrowings(locals, left.whenTrue), context)
		return narrowingSet{whenTrue: combineNarrowings(left.whenTrue, right.whenTrue)}
	}
	right := c.checkCondition(node.Right, applyNarrowings(locals, left.whenFalse), context)
	return narrowingSet{whenFalse: combineNarrowings(left.whenFalse, right.whenFalse)}
}

func (c *checker) recordExpression(expression Expression, resolved Type) {
	if c.err != nil {
		return
	}
	c.expressions[expression] = resolved
	if c.current != nil {
		c.current.recordedNodes = append(c.current.recordedNodes, expression)
	} else {
		c.constantNodes = append(c.constantNodes, expression)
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
	c.recordExpression(expression, resolved)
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
			return slot.currentType()
		}
		if constantType, ok := c.constants[node.Name]; ok {
			return constantType
		}
		if _, isFunction := c.declarations[node.Name]; isFunction || c.builtins.hasFunction(node.Name) {
			c.fail(node.Span, "function %q cannot be used as a value", node.Name)
			return nil
		}
		c.fail(node.Span, "undefined identifier %q", node.Name)
	case *UnaryExpression:
		switch node.Operator {
		case UnaryNot:
			c.checkCondition(node.Operand, locals, "'not' operand")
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
		c.checkLogicalBinary(node, locals)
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
	if err := c.unifier.Unify(leftType, rightType); err != nil {
		hint := c.binaryHint(node, leftType, rightType, locals)
		c.failWithHint(node.Span, hint, "operator %q operand mismatch: %v", node.Operator, err)
		return nil
	}
	c.deferConstraint(deferredConstraint{kind: kind, span: node.Span, target: leftType})
	if c.err != nil {
		if typeError, ok := c.err.(*TypeError); ok && typeError.Hint == "" {
			typeError.Hint = c.binaryHint(node, leftType, rightType, locals)
		}
		return nil
	}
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
	if builtin, ok := c.builtins.lookupFunction(identifier.Name); ok {
		return c.checkBuiltinCall(identifier.Name, builtin, node.Arguments, node.Span, locals)
	}

	var signature *Function
	if sccFunction, ok := c.sccFunctions[identifier.Name]; ok {
		signature = sccFunction
	} else if scheme, ok := c.functions[identifier.Name]; ok {
		signature = c.unifier.Instantiate(scheme).(*Function)
	} else {
		c.fail(node.Span, "undefined function %q", identifier.Name)
		return nil
	}
	return c.checkArguments(identifier.Name, signature.Parameters, signature.Return, node.Arguments, node.Span, locals)
}

func (c *checker) checkBuiltinCall(name string, builtin BuiltinFunction, arguments []Expression, span Span, locals map[string]localSlot) Type {
	allSignatures := builtin.signatures()
	if len(allSignatures) == 0 {
		c.fail(span, "undefined function %q", name)
		return nil
	}
	var matching []*Function
	for _, signature := range allSignatures {
		if len(signature.Parameters) == len(arguments) {
			matching = append(matching, signature)
		}
	}
	if len(matching) == 0 {
		c.fail(span, "%q expects %d arguments, got %d", name, len(allSignatures[0].Parameters), len(arguments))
		return nil
	}
	if builtin.RequireStringLiteral {
		if len(arguments) == 0 {
			c.fail(span, "%q requires a string literal argument", name)
			return nil
		}
		if _, ok := arguments[0].(*StringLiteral); !ok {
			c.fail(arguments[0].SourceSpan(), "%q requires a string literal argument", name)
			return nil
		}
	}
	if len(matching) == 1 || len(arguments) == 0 {
		signature := matching[0]
		if signature.Return == nil {
			c.fail(span, "built-in function %q has nil return type", name)
			return nil
		}
		var replacements map[int]Type
		for i, argument := range arguments {
			expected := instantiateTemplate(c.unifier, signature.Parameters[i], &replacements)
			if expected == nil {
				c.fail(span, "built-in function %q parameter %d has nil type", name, i+1)
				return nil
			}
			c.expect(argument, expected, locals, fmt.Sprintf("argument %d to %q", i+1, name))
		}
		return c.unifier.Normalize(instantiateTemplate(c.unifier, signature.Return, &replacements))
	}
	argumentTypes, argumentSpans := c.checkArgumentList(arguments, locals)
	if c.err != nil {
		return nil
	}
	resultType := c.unifier.FreshVariable()
	c.deferConstraint(deferredConstraint{
		kind: overloadFunction, name: name, span: span,
		target: argumentTypes[0], result: resultType,
		argumentTypes: argumentTypes, argumentSpans: argumentSpans, functions: matching,
	})
	return resultType
}

func (c *checker) checkMethodCall(attribute *AttributeExpression, arguments []Expression, span Span, locals map[string]localSlot) Type {
	overloads := c.builtins.lookupMethods(attribute.Attribute)
	if len(overloads) == 0 {
		receiverType := c.checkExpression(attribute.Object, locals)
		if c.err == nil {
			c.fail(span, "type %s has no method %q", c.unifier.Normalize(receiverType), attribute.Attribute)
		}
		return nil
	}
	var matching []BuiltinMethod
	for _, method := range overloads {
		if len(method.Parameters) == len(arguments) {
			matching = append(matching, method)
		}
	}
	if len(matching) == 0 {
		receiverType := c.checkExpression(attribute.Object, locals)
		if c.err != nil {
			return nil
		}
		normalizedReceiver := c.unifier.Normalize(receiverType)
		if _, isVariable := normalizedReceiver.(*TypeVariable); !isVariable {
			key := receiverTypeKey(normalizedReceiver)
			expectedParameters := -1
			for _, method := range overloads {
				if key != "" && receiverTypeKey(method.Receiver) == key {
					expectedParameters = len(method.Parameters)
					break
				}
			}
			if expectedParameters < 0 {
				c.fail(span, "type %s has no method %q", normalizedReceiver, attribute.Attribute)
				return nil
			}
			c.fail(span, "method %q expects %d arguments, got %d", attribute.Attribute, expectedParameters, len(arguments))
			return nil
		}
		c.fail(span, "method %q expects %d arguments, got %d", attribute.Attribute, len(overloads[0].Parameters), len(arguments))
		return nil
	}
	if len(matching) == 1 {
		method := matching[0]
		if method.Receiver == nil {
			c.fail(span, "built-in method %q has nil receiver type", attribute.Attribute)
			return nil
		}
		if method.Return == nil {
			c.fail(span, "built-in method %q has nil return type", attribute.Attribute)
			return nil
		}
		var replacements map[int]Type
		c.expect(attribute.Object, instantiateTemplate(c.unifier, method.Receiver, &replacements), locals, fmt.Sprintf("method %q receiver", attribute.Attribute))
		for i, argument := range arguments {
			expected := instantiateTemplate(c.unifier, method.Parameters[i], &replacements)
			if expected == nil {
				c.fail(span, "built-in method %q parameter %d has nil type", attribute.Attribute, i+1)
				return nil
			}
			c.expect(argument, expected, locals, fmt.Sprintf("argument %d to %q", i+1, attribute.Attribute))
		}
		return c.unifier.Normalize(instantiateTemplate(c.unifier, method.Return, &replacements))
	}
	receiverType := c.checkExpression(attribute.Object, locals)
	if c.err != nil {
		return nil
	}
	argumentTypes, argumentSpans := c.checkArgumentList(arguments, locals)
	if c.err != nil {
		return nil
	}
	resultType := c.unifier.FreshVariable()
	c.deferConstraint(deferredConstraint{
		kind: overloadMethod, name: attribute.Attribute, span: span,
		target: receiverType, result: resultType,
		argumentTypes: argumentTypes, argumentSpans: argumentSpans, methods: matching,
	})
	return resultType
}

func (c *checker) checkArgumentList(arguments []Expression, locals map[string]localSlot) ([]Type, []Span) {
	types := make([]Type, len(arguments))
	spans := make([]Span, len(arguments))
	for i, argument := range arguments {
		types[i] = c.checkExpression(argument, locals)
		if argument != nil {
			spans[i] = argument.SourceSpan()
		}
	}
	return types, spans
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
