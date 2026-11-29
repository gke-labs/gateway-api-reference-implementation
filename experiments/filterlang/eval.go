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
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"strings"
	"unicode/utf8"
)

// HostFunction is an immutable host-provided callable invoked by the evaluator.
type HostFunction func(budget *Budget, args []Value) (Value, error)

// Evaluator executes a compiled filterlang Module with immutable constants.
//
// Invariant: after NewEvaluator or NewEvaluatorWithBuiltins returns, constants,
// functions, hostFunctions, and builtins are read-only, so concurrent Call
// invocations need no locks.
type Evaluator struct {
	constants     map[string]Value
	functions     map[string]*FunctionDeclaration
	hostFunctions map[string]HostFunction
	builtins      *Builtins
}

// NewEvaluator registers functions from module using DefaultBuiltins and
// evaluates top-level constants in declaration order under limits.
func NewEvaluator(module *Module, hostFunctions map[string]HostFunction, limits InitLimits) (*Evaluator, error) {
	return NewEvaluatorWithBuiltins(module, nil, hostFunctions, limits)
}

// NewEvaluatorWithBuiltins registers functions from module using builtins and
// evaluates top-level constants in declaration order under limits.
// When builtins is nil, it uses DefaultBuiltins.
func NewEvaluatorWithBuiltins(module *Module, builtins *Builtins, hostFunctions map[string]HostFunction, limits InitLimits) (*Evaluator, error) {
	if module == nil {
		return nil, errors.New("module must not be nil")
	}
	resolvedBuiltins := defaultBuiltins
	if builtins != nil {
		resolvedBuiltins = builtins.Clone()
	}
	evaluator := &Evaluator{
		constants:     make(map[string]Value),
		functions:     make(map[string]*FunctionDeclaration),
		hostFunctions: maps.Clone(hostFunctions),
		builtins:      resolvedBuiltins,
	}
	for _, declaration := range module.Declarations {
		if function, ok := declaration.(*FunctionDeclaration); ok {
			if _, exists := evaluator.functions[function.Name]; exists {
				return nil, wrapEvalError(function.Span, fmt.Errorf("duplicate function %q", function.Name))
			}
			evaluator.functions[function.Name] = function
		}
	}
	state := &evalState{
		evaluator: evaluator,
		budget: newBudget(
			positiveOrDefault(limits.MaxInitSteps, DefaultMaxInitSteps),
			DefaultMaxCallDepth, DefaultMaxRangeLen,
			limits.MaxCollectionLen, limits.MaxStringBytes,
			positiveOrDefault(limits.MaxInitAllocBytes, DefaultMaxInitAllocBytes),
		),
	}
	for _, declaration := range module.Declarations {
		constant, ok := declaration.(*ConstantDeclaration)
		if !ok {
			continue
		}
		if _, exists := evaluator.constants[constant.Name]; exists {
			return nil, wrapEvalError(constant.Span, fmt.Errorf("duplicate constant %q", constant.Name))
		}
		if _, exists := evaluator.functions[constant.Name]; exists {
			return nil, wrapEvalError(constant.Span, fmt.Errorf("constant %q conflicts with function name", constant.Name))
		}
		if err := state.budget.ChargeStep(); err != nil {
			return nil, wrapEvalError(constant.Span, err)
		}
		value, err := state.evalExpression(constant.Value, nil)
		if err != nil {
			return nil, wrapEvalError(constant.Span, err)
		}
		evaluator.constants[constant.Name] = value
	}
	return evaluator, nil
}

// Constant returns the initialized value of a top-level constant.
func (e *Evaluator) Constant(name string) (Value, bool) {
	value, ok := e.constants[name]
	return value, ok
}

// Call invokes top-level function name with args under a fresh per-request budget.
func (e *Evaluator) Call(name string, args []Value, limits EvalLimits) (Value, error) {
	function, ok := e.functions[name]
	if !ok {
		return nil, wrapEvalError(Span{}, fmt.Errorf("undefined function %q", name))
	}
	budget := newBudget(
		limits.MaxSteps, limits.MaxCallDepth, limits.MaxRangeLen,
		limits.MaxCollectionLen, limits.MaxStringBytes, limits.MaxAllocBytes,
	)
	budget.allowedRedirectHosts = buildAllowedHosts(limits.AllowedRedirectHosts)
	return (&evalState{evaluator: e, budget: budget}).callFunction(function, args, function.Span)
}

type controlSignal uint8

const (
	signalNone controlSignal = iota
	signalReturn
	signalBreak
	signalContinue
)

type evalState struct {
	evaluator *Evaluator
	budget    *Budget
}

func wrapEvalError(span Span, err error) error {
	var evalErr *EvalError
	if errors.As(err, &evalErr) {
		return err
	}
	return &EvalError{Span: span, Err: err, Message: err.Error()}
}

func (s *evalState) callFunction(function *FunctionDeclaration, args []Value, callSpan Span) (Value, error) {
	if len(args) != len(function.Parameters) {
		return nil, wrapEvalError(callSpan, fmt.Errorf("function %q expects %d arguments, got %d", function.Name, len(function.Parameters), len(args)))
	}
	if s.budget.callDepth >= s.budget.maxCallDepth {
		return nil, wrapEvalError(callSpan, fmt.Errorf("%w: call depth limit of %d exceeded", ErrBudgetExceeded, s.budget.maxCallDepth))
	}
	s.budget.callDepth++
	defer func() { s.budget.callDepth-- }()

	locals := make(map[string]Value, len(function.Parameters))
	for i, parameter := range function.Parameters {
		locals[parameter.Name] = args[i]
	}
	value, signal, err := s.execBlock(function.Body, locals)
	if err != nil {
		return nil, err
	}
	if signal == signalReturn {
		return value, nil
	}
	if signal != signalNone {
		return nil, wrapEvalError(function.Span, errors.New("break or continue outside loop"))
	}
	return nil, wrapEvalError(function.Span, fmt.Errorf("function %q exited without returning a value", function.Name))
}

func (s *evalState) execBlock(statements []Statement, locals map[string]Value) (Value, controlSignal, error) {
	for _, statement := range statements {
		value, signal, err := s.execStatement(statement, locals)
		if err != nil || signal != signalNone {
			return value, signal, err
		}
	}
	return nil, signalNone, nil
}

func (s *evalState) execStatement(statement Statement, locals map[string]Value) (Value, controlSignal, error) {
	if statement == nil {
		return nil, signalNone, wrapEvalError(Span{}, errors.New("nil statement"))
	}
	span := statement.SourceSpan()
	if err := s.budget.ChargeStep(); err != nil {
		return nil, signalNone, wrapEvalError(span, err)
	}
	value, signal, err := s.execStatementInner(statement, locals)
	if err != nil {
		return nil, signalNone, wrapEvalError(span, err)
	}
	return value, signal, nil
}

func (s *evalState) execStatementInner(statement Statement, locals map[string]Value) (Value, controlSignal, error) {
	switch node := statement.(type) {
	case *PassStatement:
		return nil, signalNone, nil
	case *BreakStatement:
		return nil, signalBreak, nil
	case *ContinueStatement:
		return nil, signalContinue, nil
	case *ReturnStatement:
		value, err := s.evalExpression(node.Value, locals)
		return value, signalReturn, err
	case *AssignStatement:
		value, err := s.evalExpression(node.Value, locals)
		if err != nil {
			return nil, signalNone, err
		}
		return nil, signalNone, s.assignTargets(node.Targets, value, locals)
	case *AttributeAssignStatement:
		object, err := s.evalExpression(node.Object, locals)
		if err != nil {
			return nil, signalNone, err
		}
		value, err := s.evalExpression(node.Value, locals)
		if err != nil {
			return nil, signalNone, err
		}
		host, ok := object.(HostValue)
		if !ok || host.Object == nil {
			return nil, signalNone, fmt.Errorf("cannot assign attribute %q on %s", node.Attribute, valueTypeName(object))
		}
		mutable, ok := host.Object.(MutableHostObject)
		if !ok {
			return nil, signalNone, fmt.Errorf("cannot assign attribute %q on read-only %s", node.Attribute, host.TypeName())
		}
		return nil, signalNone, mutable.SetAttribute(node.Attribute, value)
	case *IndexAssignStatement:
		object, err := s.evalExpression(node.Object, locals)
		if err != nil {
			return nil, signalNone, err
		}
		return nil, signalNone, fmt.Errorf("cannot assign index on immutable %s", valueTypeName(object))
	case *IfStatement:
		for _, branch := range node.Branches {
			condition, err := s.evalBool(branch.Condition, locals)
			if err != nil {
				return nil, signalNone, err
			}
			if condition {
				return s.execBlock(branch.Body, locals)
			}
		}
		return s.execBlock(node.Else, locals)
	case *ForStatement:
		return s.execFor(node, locals)
	case *WhileStatement:
		return s.execWhile(node, locals)
	default:
		return nil, signalNone, fmt.Errorf("unsupported statement %T", statement)
	}
}

func (s *evalState) execFor(node *ForStatement, locals map[string]Value) (Value, controlSignal, error) {
	iterable, err := s.evalExpression(node.Iterable, locals)
	if err != nil {
		return nil, signalNone, err
	}
	var length int
	var itemAt func(int) Value
	switch collection := iterable.(type) {
	case *ListValue:
		length, itemAt = len(collection.elements), func(i int) Value { return collection.elements[i] }
	case *TupleValue:
		length, itemAt = len(collection.elements), func(i int) Value { return collection.elements[i] }
	case *DictValue:
		length, itemAt = len(collection.items), func(i int) Value { return collection.items[i].Key }
	default:
		return nil, signalNone, wrapEvalError(node.Iterable.SourceSpan(), fmt.Errorf("type %s is not iterable", valueTypeName(iterable)))
	}
	for i := range length {
		if err := s.budget.ChargeStep(); err != nil {
			return nil, signalNone, err
		}
		if err := s.assignTargets(node.Targets, itemAt(i), locals); err != nil {
			return nil, signalNone, err
		}
		value, signal, err := s.execBlock(node.Body, locals)
		if err != nil || signal == signalReturn {
			return value, signal, err
		}
		if signal == signalBreak {
			break
		}
	}
	return nil, signalNone, nil
}

func (s *evalState) execWhile(node *WhileStatement, locals map[string]Value) (Value, controlSignal, error) {
	for {
		if err := s.budget.ChargeStep(); err != nil {
			return nil, signalNone, err
		}
		condition, err := s.evalBool(node.Condition, locals)
		if err != nil || !condition {
			return nil, signalNone, err
		}
		value, signal, err := s.execBlock(node.Body, locals)
		if err != nil || signal == signalReturn {
			return value, signal, err
		}
		if signal == signalBreak {
			break
		}
	}
	return nil, signalNone, nil
}

func (s *evalState) assignTargets(targets []string, value Value, locals map[string]Value) error {
	values := []Value{value}
	if len(targets) > 1 {
		tuple, ok := value.(*TupleValue)
		if !ok || len(tuple.elements) != len(targets) {
			return fmt.Errorf("cannot unpack %s into %d targets", valueTypeName(value), len(targets))
		}
		values = tuple.elements
	}
	for i, target := range targets {
		if _, existsLocally := locals[target]; !existsLocally {
			if _, isConstant := s.evaluator.constants[target]; isConstant {
				return fmt.Errorf("cannot reassign top-level constant %q", target)
			}
		}
		locals[target] = values[i]
	}
	return nil
}

func (s *evalState) evalBool(expression Expression, locals map[string]Value) (bool, error) {
	value, err := s.evalExpression(expression, locals)
	if err != nil {
		return false, err
	}
	boolean, ok := value.(BoolValue)
	if !ok {
		return false, wrapEvalError(expression.SourceSpan(), fmt.Errorf("expected bool, got %s", valueTypeName(value)))
	}
	return bool(boolean), nil
}

func (s *evalState) evalExpression(expression Expression, locals map[string]Value) (Value, error) {
	if expression == nil {
		return nil, wrapEvalError(Span{}, errors.New("nil expression"))
	}
	span := expression.SourceSpan()
	if err := s.budget.ChargeStep(); err != nil {
		return nil, wrapEvalError(span, err)
	}
	value, err := s.evalExpressionInner(expression, locals)
	if err != nil {
		return nil, wrapEvalError(span, err)
	}
	return value, nil
}

func (s *evalState) evalExpressionInner(expression Expression, locals map[string]Value) (Value, error) {
	switch node := expression.(type) {
	case *NoneLiteral:
		return None, nil
	case *BoolLiteral:
		return BoolValue(node.Value), nil
	case *IntLiteral:
		return IntValue(node.Value), nil
	case *StringLiteral:
		if err := s.budget.CheckStringBytes(len(node.Value)); err != nil {
			return nil, err
		}
		return StringValue(node.Value), nil
	case *FStringExpression:
		return s.evalFString(node, locals)
	case *ListLiteral:
		elements, err := s.evalSequence(node.Elements, locals)
		if err != nil {
			return nil, err
		}
		return &ListValue{elements: elements}, nil
	case *TupleLiteral:
		elements, err := s.evalSequence(node.Elements, locals)
		if err != nil {
			return nil, err
		}
		return &TupleValue{elements: elements}, nil
	case *DictLiteral:
		return s.evalDictLiteral(node, locals)
	case *IdentifierExpression:
		if value, ok := locals[node.Name]; ok {
			return value, nil
		}
		if value, ok := s.evaluator.constants[node.Name]; ok {
			return value, nil
		}
		return nil, fmt.Errorf("undefined identifier %q", node.Name)
	case *UnaryExpression:
		return s.evalUnary(node, locals)
	case *BinaryExpression:
		return s.evalBinary(node, locals)
	case *AttributeExpression:
		object, err := s.evalExpression(node.Object, locals)
		if err != nil {
			return nil, err
		}
		if hostValue, ok := object.(HostValue); ok && hostValue.Object != nil {
			if attribute, found := hostValue.Object.GetAttribute(node.Attribute); found {
				return attribute, nil
			}
		}
		return nil, fmt.Errorf("type %s has no attribute %q", valueTypeName(object), node.Attribute)
	case *SliceExpression:
		return s.evalSlice(node, locals)
	case *CallExpression:
		return s.evalCall(node, locals)
	default:
		return nil, fmt.Errorf("unsupported expression %T", expression)
	}
}

func (s *evalState) evalSequence(expressions []Expression, locals map[string]Value) ([]Value, error) {
	if err := s.budget.AllocList(len(expressions)); err != nil {
		return nil, err
	}
	return s.evalArguments(expressions, locals)
}

func (s *evalState) evalDictLiteral(node *DictLiteral, locals map[string]Value) (Value, error) {
	if err := s.budget.ChargeAlloc(dictHeaderBytes); err != nil {
		return nil, err
	}
	var items []DictItem
	index := make(map[Value]int)
	for _, entry := range node.Entries {
		key, err := s.evalExpression(entry.Key, locals)
		if err != nil {
			return nil, err
		}
		if !isDictKey(key) {
			return nil, wrapEvalError(entry.Key.SourceSpan(), fmt.Errorf("dict key must be str or int, got %s", valueTypeName(key)))
		}
		value, err := s.evalExpression(entry.Value, locals)
		if err != nil {
			return nil, err
		}
		if existing, found := index[key]; found {
			items[existing].Value = value
			continue
		}
		if err := s.budget.checkCollectionLen(len(items) + 1); err != nil {
			return nil, err
		}
		if err := s.budget.ChargeAlloc(dictEntryBytes); err != nil {
			return nil, err
		}
		index[key] = len(items)
		items = append(items, DictItem{Key: key, Value: value})
	}
	return &DictValue{items: items, index: index}, nil
}

func (s *evalState) evalFString(node *FStringExpression, locals map[string]Value) (Value, error) {
	parts := make([]string, len(node.Parts))
	totalBytes := 0
	for i, part := range node.Parts {
		value, err := s.evalExpression(part, locals)
		if err != nil {
			return nil, err
		}
		text, ok := value.(StringValue)
		if !ok {
			return nil, wrapEvalError(part.SourceSpan(), fmt.Errorf("f-string interpolation requires str, got %s", valueTypeName(value)))
		}
		if len(text) > s.budget.maxStringBytes-totalBytes {
			return nil, fmt.Errorf("%w: string length exceeds limit of %d bytes", ErrBudgetExceeded, s.budget.maxStringBytes)
		}
		totalBytes += len(text)
		parts[i] = string(text)
	}
	if err := s.budget.AllocString(totalBytes); err != nil {
		return nil, err
	}
	var builder strings.Builder
	builder.Grow(totalBytes)
	for _, part := range parts {
		builder.WriteString(part)
	}
	return StringValue(builder.String()), nil
}

func (s *evalState) evalUnary(node *UnaryExpression, locals map[string]Value) (Value, error) {
	operand, err := s.evalExpression(node.Operand, locals)
	if err != nil {
		return nil, err
	}
	switch node.Operator {
	case UnaryNot:
		if boolean, ok := operand.(BoolValue); ok {
			return BoolValue(!boolean), nil
		}
		return nil, fmt.Errorf("operator 'not' requires bool, got %s", valueTypeName(operand))
	case UnaryNegate:
		number, ok := operand.(IntValue)
		if !ok {
			return nil, fmt.Errorf("unary '-' requires int, got %s", valueTypeName(operand))
		}
		if number == math.MinInt64 {
			return nil, ErrIntegerOverflow
		}
		return IntValue(-number), nil
	default:
		return nil, fmt.Errorf("unsupported unary operator %q", node.Operator)
	}
}

func (s *evalState) evalBinary(node *BinaryExpression, locals map[string]Value) (Value, error) {
	if node.Operator == BinaryAnd || node.Operator == BinaryOr {
		left, err := s.evalBool(node.Left, locals)
		if err != nil {
			return nil, err
		}
		if (node.Operator == BinaryAnd && !left) || (node.Operator == BinaryOr && left) {
			return BoolValue(left), nil
		}
		right, err := s.evalBool(node.Right, locals)
		if err != nil {
			return nil, err
		}
		return BoolValue(right), nil
	}
	left, err := s.evalExpression(node.Left, locals)
	if err != nil {
		return nil, err
	}
	right, err := s.evalExpression(node.Right, locals)
	if err != nil {
		return nil, err
	}
	switch node.Operator {
	case BinaryIs, BinaryIsNot:
		_, leftNone := left.(NoneValue)
		_, rightNone := right.(NoneValue)
		if !leftNone && !rightNone {
			return nil, fmt.Errorf("operator %q requires a None operand", node.Operator)
		}
		return BoolValue((leftNone && rightNone) == (node.Operator == BinaryIs)), nil
	case BinaryEqual, BinaryNotEqual:
		return BoolValue(valuesEqual(left, right) == (node.Operator == BinaryEqual)), nil
	case BinaryLess, BinaryLessEqual, BinaryGreater, BinaryGreaterEqual:
		return evalOrdering(node.Operator, left, right)
	case BinaryIn, BinaryNotIn:
		found, err := s.evalContains(left, right)
		if err != nil {
			return nil, err
		}
		return BoolValue(found == (node.Operator == BinaryIn)), nil
	case BinaryAdd, BinarySubtract, BinaryMultiply, BinaryFloorDivide, BinaryModulo:
		return s.evalArithmetic(node.Operator, left, right)
	default:
		return nil, fmt.Errorf("unsupported binary operator %q", node.Operator)
	}
}

func evalOrdering(operator BinaryOperator, left, right Value) (Value, error) {
	var order int
	switch leftValue := left.(type) {
	case IntValue:
		rightValue, ok := right.(IntValue)
		if !ok {
			return nil, fmt.Errorf("cannot compare %s and %s", valueTypeName(left), valueTypeName(right))
		}
		order = cmp.Compare(leftValue, rightValue)
	case StringValue:
		rightValue, ok := right.(StringValue)
		if !ok {
			return nil, fmt.Errorf("cannot compare %s and %s", valueTypeName(left), valueTypeName(right))
		}
		order = cmp.Compare(leftValue, rightValue)
	default:
		return nil, fmt.Errorf("operator %q does not support %s", operator, valueTypeName(left))
	}
	switch operator {
	case BinaryLess:
		return BoolValue(order < 0), nil
	case BinaryLessEqual:
		return BoolValue(order <= 0), nil
	case BinaryGreater:
		return BoolValue(order > 0), nil
	default:
		return BoolValue(order >= 0), nil
	}
}

func (s *evalState) evalContains(needle, haystack Value) (bool, error) {
	switch container := haystack.(type) {
	case StringValue:
		substring, ok := needle.(StringValue)
		if !ok {
			return false, fmt.Errorf("'in' on str requires str, got %s", valueTypeName(needle))
		}
		if err := s.budget.ChargeScanBytes(len(container)); err != nil {
			return false, err
		}
		return strings.Contains(string(container), string(substring)), nil
	case *ListValue:
		for _, element := range container.elements {
			if err := s.budget.ChargeStep(); err != nil {
				return false, err
			}
			if valuesEqual(element, needle) {
				return true, nil
			}
		}
		return false, nil
	case *DictValue:
		if !isDictKey(needle) {
			return false, fmt.Errorf("dict key must be str or int, got %s", valueTypeName(needle))
		}
		_, found := container.Get(needle)
		return found, nil
	default:
		return false, fmt.Errorf("'in' does not support %s", valueTypeName(haystack))
	}
}

func (s *evalState) evalArithmetic(operator BinaryOperator, left, right Value) (Value, error) {
	if operator == BinaryAdd {
		switch leftValue := left.(type) {
		case StringValue:
			rightValue, ok := right.(StringValue)
			if !ok {
				return nil, fmt.Errorf("cannot concatenate %s and %s", valueTypeName(left), valueTypeName(right))
			}
			if len(leftValue) > s.budget.maxStringBytes-len(rightValue) {
				return nil, fmt.Errorf("%w: string length exceeds limit of %d bytes", ErrBudgetExceeded, s.budget.maxStringBytes)
			}
			if err := s.budget.AllocString(len(leftValue) + len(rightValue)); err != nil {
				return nil, err
			}
			return StringValue(string(leftValue) + string(rightValue)), nil
		case *ListValue:
			rightValue, ok := right.(*ListValue)
			if !ok {
				return nil, fmt.Errorf("cannot concatenate %s and %s", valueTypeName(left), valueTypeName(right))
			}
			totalLength := len(leftValue.elements) + len(rightValue.elements)
			if err := s.budget.AllocList(totalLength); err != nil {
				return nil, err
			}
			merged := make([]Value, totalLength)
			copy(merged, leftValue.elements)
			copy(merged[len(leftValue.elements):], rightValue.elements)
			return &ListValue{elements: merged}, nil
		}
	}
	leftInt, leftOK := left.(IntValue)
	rightInt, rightOK := right.(IntValue)
	if !leftOK || !rightOK {
		return nil, fmt.Errorf("operator %q requires int operands, got %s and %s", operator, valueTypeName(left), valueTypeName(right))
	}
	result, err := evalIntArithmetic(operator, int64(leftInt), int64(rightInt))
	if err != nil {
		return nil, err
	}
	return IntValue(result), nil
}

func evalIntArithmetic(operator BinaryOperator, left, right int64) (int64, error) {
	switch operator {
	case BinaryAdd:
		if (right > 0 && left > math.MaxInt64-right) || (right < 0 && left < math.MinInt64-right) {
			return 0, ErrIntegerOverflow
		}
		return left + right, nil
	case BinarySubtract:
		if (right < 0 && left > math.MaxInt64+right) || (right > 0 && left < math.MinInt64+right) {
			return 0, ErrIntegerOverflow
		}
		return left - right, nil
	case BinaryMultiply:
		if left == 0 || right == 0 {
			return 0, nil
		}
		if (left == math.MinInt64 && right == -1) || (right == math.MinInt64 && left == -1) || (left*right)/right != left {
			return 0, ErrIntegerOverflow
		}
		return left * right, nil
	default:
		if right == 0 {
			return 0, ErrDivisionByZero
		}
		if left == math.MinInt64 && right == -1 {
			if operator == BinaryFloorDivide {
				return 0, ErrIntegerOverflow
			}
			return 0, nil
		}
		quotient, remainder := left/right, left%right
		if remainder != 0 && (remainder < 0) != (right < 0) {
			quotient--
			remainder += right
		}
		if operator == BinaryFloorDivide {
			return quotient, nil
		}
		return remainder, nil
	}
}

func (s *evalState) evalSlice(node *SliceExpression, locals map[string]Value) (Value, error) {
	object, err := s.evalExpression(node.Object, locals)
	if err != nil {
		return nil, err
	}
	startIndex, hasStart, err := s.evalOptionalInt(node.Start, locals)
	if err != nil {
		return nil, err
	}
	endIndex, hasEnd, err := s.evalOptionalInt(node.End, locals)
	if err != nil {
		return nil, err
	}
	switch target := object.(type) {
	case StringValue:
		text := string(target)
		if err := s.budget.ChargeScanBytes(len(text)); err != nil {
			return nil, err
		}
		runeCount := utf8.RuneCountInString(text)
		start := clampSliceIndex(startIndex, runeCount, hasStart, 0)
		end := clampSliceIndex(endIndex, runeCount, hasEnd, runeCount)
		if end <= start {
			return StringValue(""), nil
		}
		startByte, endByte := runeSliceOffsets(text, start, end)
		sliced := text[startByte:endByte]
		if err := s.budget.AllocString(len(sliced)); err != nil {
			return nil, err
		}
		return StringValue(sliced), nil
	case *ListValue:
		length := len(target.elements)
		start := clampSliceIndex(startIndex, length, hasStart, 0)
		end := clampSliceIndex(endIndex, length, hasEnd, length)
		count := max(0, end-start)
		if err := s.budget.AllocList(count); err != nil {
			return nil, err
		}
		sliced := make([]Value, count)
		copy(sliced, target.elements[start:start+count])
		return &ListValue{elements: sliced}, nil
	default:
		return nil, fmt.Errorf("type %s does not support slicing", valueTypeName(object))
	}
}

func (s *evalState) evalOptionalInt(expression Expression, locals map[string]Value) (int64, bool, error) {
	if expression == nil {
		return 0, false, nil
	}
	value, err := s.evalExpression(expression, locals)
	if err != nil {
		return 0, false, err
	}
	number, ok := value.(IntValue)
	if !ok {
		return 0, false, wrapEvalError(expression.SourceSpan(), fmt.Errorf("slice index must be int, got %s", valueTypeName(value)))
	}
	return int64(number), true, nil
}

func clampSliceIndex(index int64, length int, hasValue bool, defaultValue int) int {
	if !hasValue {
		return defaultValue
	}
	limit := int64(length)
	if index < 0 {
		if index < -limit {
			return 0
		}
		return int(index + limit)
	}
	if index > limit {
		return length
	}
	return int(index)
}

func runeSliceOffsets(text string, startRune, endRune int) (int, int) {
	startByte, runeIndex := 0, 0
	for byteIndex := range text {
		if runeIndex == startRune {
			startByte = byteIndex
		}
		if runeIndex == endRune {
			return startByte, byteIndex
		}
		runeIndex++
	}
	return startByte, len(text)
}

func (s *evalState) evalCall(node *CallExpression, locals map[string]Value) (Value, error) {
	switch callee := node.Callee.(type) {
	case *IdentifierExpression:
		args, err := s.evalArguments(node.Arguments, locals)
		if err != nil {
			return nil, err
		}
		if function, ok := s.evaluator.functions[callee.Name]; ok {
			return s.callFunction(function, args, node.Span)
		}
		if hostFunction, ok := s.evaluator.hostFunctions[callee.Name]; ok {
			return hostFunction(s.budget, args)
		}
		if builtin, ok := s.evaluator.builtins.lookupFunction(callee.Name); ok && builtin.Eval != nil {
			if signatures := builtin.signatures(); len(signatures) > 0 {
				matchedArity := false
				for _, signature := range signatures {
					if len(signature.Parameters) == len(args) {
						matchedArity = true
						break
					}
				}
				if !matchedArity {
					return nil, fmt.Errorf("%s expects %d arguments, got %d", callee.Name, len(signatures[0].Parameters), len(args))
				}
			}
			return builtin.Eval(s.budget, args)
		}
		return nil, fmt.Errorf("undefined function %q", callee.Name)
	case *AttributeExpression:
		receiver, err := s.evalExpression(callee.Object, locals)
		if err != nil {
			return nil, err
		}
		args, err := s.evalArguments(node.Arguments, locals)
		if err != nil {
			return nil, err
		}
		return s.evalMethod(receiver, callee.Attribute, args)
	default:
		return nil, errors.New("expression is not callable")
	}
}

func (s *evalState) evalMethod(receiver Value, method string, args []Value) (Value, error) {
	if receiver == nil {
		return nil, fmt.Errorf("type %s has no method %q", valueTypeName(receiver), method)
	}
	if entry, found, arityMismatch := s.evaluator.builtins.lookupMethod(receiver.TypeName(), method, len(args)); found {
		if arityMismatch {
			return nil, fmt.Errorf("%s.%s expects %d arguments, got %d", receiver.TypeName(), method, len(entry.Parameters), len(args))
		}
		if entry.Eval != nil {
			return entry.Eval(s.budget, receiver, args)
		}
	}
	if hostValue, ok := receiver.(HostValue); ok {
		if hostValue.Object == nil {
			return nil, fmt.Errorf("host has no method %q", method)
		}
		result, found, err := hostValue.Object.CallMethod(s.budget, method, args)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("type %s has no method %q", hostValue.TypeName(), method)
		}
		return result, nil
	}
	return nil, fmt.Errorf("type %s has no method %q", valueTypeName(receiver), method)
}

func (s *evalState) evalArguments(expressions []Expression, locals map[string]Value) ([]Value, error) {
	args := make([]Value, len(expressions))
	for i, expression := range expressions {
		value, err := s.evalExpression(expression, locals)
		if err != nil {
			return nil, err
		}
		args[i] = value
	}
	return args, nil
}
