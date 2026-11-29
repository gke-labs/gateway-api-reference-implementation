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
	"strconv"
	"strings"
	"unicode/utf8"
)

// Default resource limits for constant initialization and per-request evaluation.
const (
	DefaultMaxInitSteps      = 50_000
	DefaultMaxInitAllocBytes = 256 << 10
	DefaultMaxSteps          = 10_000
	DefaultMaxCallDepth      = 32
	DefaultMaxRangeLen       = 1_024
	DefaultMaxCollectionLen  = 1_024
	DefaultMaxStringBytes    = 16 << 10
	DefaultMaxAllocBytes     = 64 << 10

	scanBytesPerStep = 64
	listHeaderBytes  = 24
	valueSlotBytes   = 16
	dictHeaderBytes  = 32
	dictEntryBytes   = 48
)

var (
	// ErrBudgetExceeded indicates a step, call-depth, range, size, or allocation cap was exceeded.
	ErrBudgetExceeded = errors.New("budget exceeded")
	// ErrDivisionByZero indicates integer floor division or modulo by zero.
	ErrDivisionByZero = errors.New("division by zero")
	// ErrIntegerOverflow indicates a signed 64-bit integer arithmetic overflow.
	ErrIntegerOverflow = errors.New("integer overflow")
)

// EvalError describes a runtime failure during evaluation at a source span.
type EvalError struct {
	Span    Span
	Err     error
	Message string
}

func (e *EvalError) Error() string {
	if e.Span.IsValid() {
		return fmt.Sprintf("%s: %s", e.Span, e.Message)
	}
	return e.Message
}

func (e *EvalError) Unwrap() error { return e.Err }

// InitLimits bounds top-level constant initialization.
// Zero or negative fields use the corresponding Default* constants.
type InitLimits struct {
	MaxInitSteps      int
	MaxInitAllocBytes int
	MaxCollectionLen  int
	MaxStringBytes    int
}

// EvalLimits bounds per-request function evaluation.
// Zero or negative fields use the corresponding Default* constants.
type EvalLimits struct {
	MaxSteps         int
	MaxCallDepth     int
	MaxRangeLen      int
	MaxCollectionLen int
	MaxStringBytes   int
	MaxAllocBytes    int
}

// Budget tracks and enforces step, call-depth, size, and allocation caps.
//
// Invariant: callers check and charge Budget before allocating strings or
// composite collections so oversized allocations abort before hitting the heap.
type Budget struct {
	maxSteps, stepsUsed           int
	maxCallDepth, callDepth       int
	maxRangeLen                   int
	maxCollectionLen              int
	maxStringBytes                int
	maxAllocBytes, allocBytesUsed int
}

func newBudget(maxSteps, maxCallDepth, maxRangeLen, maxCollectionLen, maxStringBytes, maxAllocBytes int) *Budget {
	return &Budget{
		maxSteps:         positiveOrDefault(maxSteps, DefaultMaxSteps),
		maxCallDepth:     positiveOrDefault(maxCallDepth, DefaultMaxCallDepth),
		maxRangeLen:      positiveOrDefault(maxRangeLen, DefaultMaxRangeLen),
		maxCollectionLen: positiveOrDefault(maxCollectionLen, DefaultMaxCollectionLen),
		maxStringBytes:   positiveOrDefault(maxStringBytes, DefaultMaxStringBytes),
		maxAllocBytes:    positiveOrDefault(maxAllocBytes, DefaultMaxAllocBytes),
	}
}

func positiveOrDefault(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

// ChargeStep charges one execution step against the step budget.
func (b *Budget) ChargeStep() error { return b.ChargeSteps(1) }

// ChargeSteps charges count execution steps against the step budget.
func (b *Budget) ChargeSteps(count int) error {
	if count < 0 || count > b.maxSteps-b.stepsUsed {
		return fmt.Errorf("%w: step limit of %d exceeded", ErrBudgetExceeded, b.maxSteps)
	}
	b.stepsUsed += count
	return nil
}

// ChargeScanBytes charges 1 step per 64 bytes scanned, with a minimum of 1 step.
func (b *Budget) ChargeScanBytes(byteCount int) error {
	steps := 1
	if byteCount > scanBytesPerStep {
		steps = (byteCount + scanBytesPerStep - 1) / scanBytesPerStep
	}
	return b.ChargeSteps(steps)
}

// ChargeAlloc charges bytes against the cumulative allocation budget.
func (b *Budget) ChargeAlloc(bytes int) error {
	if bytes < 0 || bytes > b.maxAllocBytes-b.allocBytesUsed {
		return fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, b.maxAllocBytes)
	}
	b.allocBytesUsed += bytes
	return nil
}

// CheckStringBytes verifies that byteCount does not exceed MaxStringBytes.
func (b *Budget) CheckStringBytes(byteCount int) error {
	if byteCount < 0 || byteCount > b.maxStringBytes {
		return fmt.Errorf("%w: string length %d bytes exceeds limit of %d bytes", ErrBudgetExceeded, byteCount, b.maxStringBytes)
	}
	return nil
}

// AllocString verifies MaxStringBytes and charges byteCount to the allocation budget.
func (b *Budget) AllocString(byteCount int) error {
	if err := b.CheckStringBytes(byteCount); err != nil {
		return err
	}
	return b.ChargeAlloc(byteCount)
}

func (b *Budget) checkCollectionLen(length int) error {
	if length < 0 || length > b.maxCollectionLen {
		return fmt.Errorf("%w: collection length %d exceeds limit of %d", ErrBudgetExceeded, length, b.maxCollectionLen)
	}
	return nil
}

// AllocList verifies MaxCollectionLen and charges list storage to the allocation budget.
func (b *Budget) AllocList(length int) error {
	if err := b.checkCollectionLen(length); err != nil {
		return err
	}
	return b.ChargeAlloc(listHeaderBytes + length*valueSlotBytes)
}

// AllocDict verifies MaxCollectionLen and charges dict storage to the allocation budget.
func (b *Budget) AllocDict(length int) error {
	if err := b.checkCollectionLen(length); err != nil {
		return err
	}
	return b.ChargeAlloc(dictHeaderBytes + length*dictEntryBytes)
}

// HostFunction is an immutable host-provided callable invoked by the evaluator.
type HostFunction func(budget *Budget, args []Value) (Value, error)

// Evaluator executes a compiled filterlang Module with immutable constants.
//
// Invariant: after NewEvaluator returns, constants, functions, and hostFunctions
// are read-only, so concurrent Call invocations need no locks.
type Evaluator struct {
	constants     map[string]Value
	functions     map[string]*FunctionDeclaration
	hostFunctions map[string]HostFunction
}

// NewEvaluator registers functions from module and evaluates top-level
// constants in declaration order under limits.
func NewEvaluator(module *Module, hostFunctions map[string]HostFunction, limits InitLimits) (*Evaluator, error) {
	if module == nil {
		return nil, errors.New("module must not be nil")
	}
	evaluator := &Evaluator{
		constants:     make(map[string]Value),
		functions:     make(map[string]*FunctionDeclaration),
		hostFunctions: maps.Clone(hostFunctions),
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
			totalLen := len(leftValue.elements) + len(rightValue.elements)
			if err := s.budget.AllocList(totalLen); err != nil {
				return nil, err
			}
			merged := make([]Value, totalLen)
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

func evalIntArithmetic(operator BinaryOperator, a, b int64) (int64, error) {
	switch operator {
	case BinaryAdd:
		if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
			return 0, ErrIntegerOverflow
		}
		return a + b, nil
	case BinarySubtract:
		if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
			return 0, ErrIntegerOverflow
		}
		return a - b, nil
	case BinaryMultiply:
		if a == 0 || b == 0 {
			return 0, nil
		}
		if (a == math.MinInt64 && b == -1) || (b == math.MinInt64 && a == -1) || (a*b)/b != a {
			return 0, ErrIntegerOverflow
		}
		return a * b, nil
	default:
		if b == 0 {
			return 0, ErrDivisionByZero
		}
		if a == math.MinInt64 && b == -1 {
			if operator == BinaryFloorDivide {
				return 0, ErrIntegerOverflow
			}
			return 0, nil
		}
		quotient, remainder := a/b, a%b
		if remainder != 0 && (remainder < 0) != (b < 0) {
			quotient--
			remainder += b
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
		return s.evalBuiltin(callee.Name, args)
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

func (s *evalState) evalBuiltin(name string, args []Value) (Value, error) {
	if name != "len" && name != "str" && name != "range" {
		return nil, fmt.Errorf("undefined function %q", name)
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("%s expects 1 argument, got %d", name, len(args))
	}
	switch name {
	case "len":
		switch target := args[0].(type) {
		case StringValue:
			return IntValue(utf8.RuneCountInString(string(target))), nil
		case *ListValue:
			return IntValue(len(target.elements)), nil
		case *DictValue:
			return IntValue(len(target.items)), nil
		default:
			return nil, fmt.Errorf("len does not support %s", valueTypeName(args[0]))
		}
	case "str":
		number, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("str expects int, got %s", valueTypeName(args[0]))
		}
		formatted := strconv.FormatInt(int64(number), 10)
		if err := s.budget.AllocString(len(formatted)); err != nil {
			return nil, err
		}
		return StringValue(formatted), nil
	default:
		stop, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("range expects int, got %s", valueTypeName(args[0]))
		}
		if stop <= 0 {
			if err := s.budget.AllocList(0); err != nil {
				return nil, err
			}
			return &ListValue{}, nil
		}
		if int64(stop) > int64(s.budget.maxRangeLen) {
			return nil, fmt.Errorf("%w: range length %d exceeds limit of %d", ErrBudgetExceeded, stop, s.budget.maxRangeLen)
		}
		count := int(stop)
		if err := s.budget.AllocList(count); err != nil {
			return nil, err
		}
		elements := make([]Value, count)
		for i := range count {
			elements[i] = IntValue(i)
		}
		return &ListValue{elements: elements}, nil
	}
}

func (s *evalState) evalMethod(receiver Value, method string, args []Value) (Value, error) {
	switch target := receiver.(type) {
	case StringValue:
		return s.evalStringMethod(string(target), method, args)
	case *ListValue:
		if method != "get" || len(args) != 1 {
			return nil, fmt.Errorf("invalid call list.%s with %d arguments", method, len(args))
		}
		index, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("list.get expects int, got %s", valueTypeName(args[0]))
		}
		if index < 0 || int64(index) >= int64(len(target.elements)) {
			return None, nil
		}
		return target.elements[index], nil
	case *DictValue:
		if method != "get" || len(args) != 1 {
			return nil, fmt.Errorf("invalid call dict.%s with %d arguments", method, len(args))
		}
		if !isDictKey(args[0]) {
			return nil, fmt.Errorf("dict key must be str or int, got %s", valueTypeName(args[0]))
		}
		if value, found := target.Get(args[0]); found {
			return value, nil
		}
		return None, nil
	case HostValue:
		if target.Object == nil {
			return nil, fmt.Errorf("host has no method %q", method)
		}
		result, found, err := target.Object.CallMethod(s.budget, method, args)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("type %s has no method %q", target.TypeName(), method)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("type %s has no method %q", valueTypeName(receiver), method)
	}
}

func (s *evalState) evalStringMethod(text, method string, args []Value) (Value, error) {
	if method == "lower" {
		if len(args) != 0 {
			return nil, fmt.Errorf("str.lower expects 0 arguments, got %d", len(args))
		}
		if len(text) > s.budget.maxAllocBytes-s.budget.allocBytesUsed {
			return nil, fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, s.budget.maxAllocBytes)
		}
		lowered := strings.ToLower(text)
		if err := s.budget.AllocString(len(lowered)); err != nil {
			return nil, err
		}
		return StringValue(lowered), nil
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("str.%s expects 1 argument, got %d", method, len(args))
	}
	argument, ok := args[0].(StringValue)
	if !ok {
		return nil, fmt.Errorf("str.%s expects str, got %s", method, valueTypeName(args[0]))
	}
	operand := string(argument)
	switch method {
	case "startswith":
		return BoolValue(strings.HasPrefix(text, operand)), nil
	case "endswith":
		return BoolValue(strings.HasSuffix(text, operand)), nil
	case "strip_prefix":
		after, found := strings.CutPrefix(text, operand)
		if !found {
			return None, nil
		}
		if err := s.budget.AllocString(len(after)); err != nil {
			return nil, err
		}
		return StringValue(after), nil
	case "strip_suffix":
		before, found := strings.CutSuffix(text, operand)
		if !found {
			return None, nil
		}
		if err := s.budget.AllocString(len(before)); err != nil {
			return nil, err
		}
		return StringValue(before), nil
	case "split":
		return s.evalStringSplit(text, operand)
	default:
		return nil, fmt.Errorf("str has no method %q", method)
	}
}

func (s *evalState) evalStringSplit(text, separator string) (Value, error) {
	if separator == "" {
		return nil, errors.New("str.split separator must not be empty")
	}
	if err := s.budget.ChargeScanBytes(len(text)); err != nil {
		return nil, err
	}
	count := 1
	for remaining := text; ; {
		position := strings.Index(remaining, separator)
		if position < 0 {
			break
		}
		count++
		if err := s.budget.checkCollectionLen(count); err != nil {
			return nil, err
		}
		remaining = remaining[position+len(separator):]
	}
	if err := s.budget.AllocList(count); err != nil {
		return nil, err
	}
	parts := strings.SplitN(text, separator, count)
	elements := make([]Value, len(parts))
	for i, part := range parts {
		elements[i] = StringValue(part)
	}
	return &ListValue{elements: elements}, nil
}
