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
	"slices"
)

// MethodFunction implements a built-in method invoked by the evaluator on receiver.
type MethodFunction func(budget *Budget, receiver Value, args []Value) (Value, error)

// BuiltinFunction defines a top-level built-in function's static type
// signature and optional runtime implementation.
//
// Set Signature for a single-signature function or Overloads for a function
// overloaded on its first argument or arity. TypeVariable values inside
// Signature or Overloads act as per-call generic type parameters. When
// RequireStringLiteral is true, the checker requires the first argument to be
// a string literal.
type BuiltinFunction struct {
	Signature            *Function
	Overloads            []*Function
	RequireStringLiteral bool
	Eval                 HostFunction
}

// BuiltinMethod defines a built-in method on a receiver type, pairing its
// static signature with an optional runtime implementation.
//
// TypeVariable values inside Receiver, Parameters, and Return act as per-call
// generic type parameters. When Mutates is false (the default), the method is
// read-only and may be called on both mutable and Const receivers. When Mutates
// is true, calling the method on a Const receiver is rejected at compile time.
// When Eval is nil, the evaluator delegates to HostObject.CallMethod for
// HostValue receivers.
type BuiltinMethod struct {
	Receiver   Type
	Parameters []Type
	Return     Type
	Mutates    bool
	Eval       MethodFunction
}

// HostField defines a static attribute on a host receiver type.
//
// When Writable is false (the default), assigning to the attribute is rejected
// at compile time even on a non-const receiver. When Writable is true,
// assigning to the attribute is allowed on a mutable receiver and rejected on
// a Const receiver.
type HostField struct {
	Receiver Type
	Type     Type
	Writable bool
}

// Builtins maps built-in function, method, host field, and host type names to
// their static signatures and runtime implementations.
//
// Invariants:
//   - CheckWithBuiltins and NewEvaluatorWithBuiltins treat a nil Builtins as
//     DefaultBuiltins and never mutate caller-provided registries.
//   - NewEvaluatorWithBuiltins clones a non-nil Builtins before returning so
//     later caller mutations cannot race with concurrent Eval calls.
type Builtins struct {
	functions map[string]BuiltinFunction
	methods   map[string][]BuiltinMethod
	fields    map[string][]HostField
	types     map[string]BasicType
}

// NewBuiltins returns an empty built-in registry.
func NewBuiltins() *Builtins {
	return &Builtins{
		functions: make(map[string]BuiltinFunction),
		methods:   make(map[string][]BuiltinMethod),
		fields:    make(map[string][]HostField),
		types:     make(map[string]BasicType),
	}
}

// DefaultBuiltins returns a mutable copy of the default built-in registry.
func DefaultBuiltins() *Builtins {
	return defaultBuiltins.Clone()
}

// Clone returns a copy of b whose function, method, field, and type maps can
// be modified independently of b.
func (b *Builtins) Clone() *Builtins {
	cloned := NewBuiltins()
	if b == nil {
		return cloned
	}
	for name, function := range b.functions {
		cloned.functions[name] = cloneBuiltinFunction(function)
	}
	for name, methods := range b.methods {
		cloned.methods[name] = cloneBuiltinMethods(methods)
	}
	for name, fields := range b.fields {
		cloned.fields[name] = slices.Clone(fields)
	}
	for name, target := range b.types {
		cloned.types[name] = target
	}
	return cloned
}

// RegisterFunction registers or replaces top-level built-in function name.
func (b *Builtins) RegisterFunction(name string, function BuiltinFunction) {
	if b.functions == nil {
		b.functions = make(map[string]BuiltinFunction)
	}
	b.functions[name] = cloneBuiltinFunction(function)
}

// RegisterMethod registers built-in method name for method.Receiver.
// Re-registering the same name, receiver type, and parameter count replaces
// the previous entry.
func (b *Builtins) RegisterMethod(name string, method BuiltinMethod) {
	if b.methods == nil {
		b.methods = make(map[string][]BuiltinMethod)
	}
	method = cloneBuiltinMethod(method)
	key := receiverTypeKey(method.Receiver)
	existing := b.methods[name]
	for i, entry := range existing {
		if key != "" && receiverTypeKey(entry.Receiver) == key && len(entry.Parameters) == len(method.Parameters) {
			existing[i] = method
			return
		}
	}
	b.methods[name] = append(existing, method)
}

// RegisterField registers host attribute name for field.Receiver.
// Re-registering the same name and receiver type replaces the previous entry.
func (b *Builtins) RegisterField(name string, field HostField) {
	if b.fields == nil {
		b.fields = make(map[string][]HostField)
	}
	key := receiverTypeKey(field.Receiver)
	existing := b.fields[name]
	for i, entry := range existing {
		if key != "" && receiverTypeKey(entry.Receiver) == key {
			existing[i] = field
			return
		}
	}
	b.fields[name] = append(existing, field)
}

// RegisterType registers a named host BasicType for type annotations.
func (b *Builtins) RegisterType(name string, target BasicType) {
	if b.types == nil {
		b.types = make(map[string]BasicType)
	}
	b.types[name] = target
}

// Function returns the built-in function registered under name.
func (b *Builtins) Function(name string) (BuiltinFunction, bool) {
	if b == nil {
		return BuiltinFunction{}, false
	}
	function, ok := b.functions[name]
	if !ok {
		return BuiltinFunction{}, false
	}
	return cloneBuiltinFunction(function), true
}

// Methods returns a copy of the built-in method overloads registered under name.
func (b *Builtins) Methods(name string) []BuiltinMethod {
	if b == nil {
		return nil
	}
	return cloneBuiltinMethods(b.methods[name])
}

// Fields returns a copy of the host fields registered under name.
func (b *Builtins) Fields(name string) []HostField {
	if b == nil {
		return nil
	}
	return slices.Clone(b.fields[name])
}

// Type returns the named BasicType registered under name, falling back to
// built-in language and host types.
func (b *Builtins) Type(name string) (BasicType, bool) {
	if b != nil {
		if target, ok := b.types[name]; ok {
			return target, true
		}
	}
	target, ok := basicTypeNames[name]
	return target, ok
}

func cloneFunction(signature *Function) *Function {
	if signature == nil {
		return nil
	}
	return &Function{
		Parameters: slices.Clone(signature.Parameters),
		Return:     signature.Return,
	}
}

func cloneBuiltinFunction(function BuiltinFunction) BuiltinFunction {
	function.Signature = cloneFunction(function.Signature)
	if len(function.Overloads) > 0 {
		overloads := make([]*Function, 0, len(function.Overloads))
		for _, overload := range function.Overloads {
			if overload != nil {
				overloads = append(overloads, cloneFunction(overload))
			}
		}
		function.Overloads = overloads
	} else {
		function.Overloads = nil
	}
	return function
}

func cloneBuiltinMethod(method BuiltinMethod) BuiltinMethod {
	method.Parameters = slices.Clone(method.Parameters)
	return method
}

func cloneBuiltinMethods(methods []BuiltinMethod) []BuiltinMethod {
	if len(methods) == 0 {
		return nil
	}
	cloned := make([]BuiltinMethod, len(methods))
	for i, method := range methods {
		cloned[i] = cloneBuiltinMethod(method)
	}
	return cloned
}

func (f BuiltinFunction) signatures() []*Function {
	if len(f.Overloads) > 0 {
		var valid []*Function
		for _, overload := range f.Overloads {
			if overload != nil {
				valid = append(valid, overload)
			}
		}
		return valid
	}
	if f.Signature != nil {
		return []*Function{f.Signature}
	}
	return nil
}

func resolveBuiltins(builtins *Builtins) *Builtins {
	if builtins == nil {
		return defaultBuiltins
	}
	return builtins
}

func (b *Builtins) hasFunction(name string) bool {
	if b == nil {
		return false
	}
	_, ok := b.functions[name]
	return ok
}

func (b *Builtins) lookupFunction(name string) (BuiltinFunction, bool) {
	if b == nil {
		return BuiltinFunction{}, false
	}
	function, ok := b.functions[name]
	return function, ok
}

func (b *Builtins) lookupMethods(name string) []BuiltinMethod {
	if b == nil {
		return nil
	}
	return b.methods[name]
}

func (b *Builtins) lookupMethod(receiverType, name string, argumentCount int) (method BuiltinMethod, found bool, arityMismatch bool) {
	if b == nil {
		return BuiltinMethod{}, false, false
	}
	var mismatched BuiltinMethod
	for _, entry := range b.methods[name] {
		if receiverTypeKey(entry.Receiver) != receiverType {
			continue
		}
		if len(entry.Parameters) == argumentCount {
			return entry, true, false
		}
		if !arityMismatch {
			mismatched, arityMismatch = entry, true
		}
	}
	if arityMismatch {
		return mismatched, true, true
	}
	return BuiltinMethod{}, false, false
}

func (b *Builtins) lookupFields(name string) []HostField {
	var registered []HostField
	if b != nil {
		registered = b.fields[name]
	}
	defaultField, hasDefault := defaultRequestFields[name]
	if !hasDefault {
		return registered
	}
	for _, entry := range registered {
		if receiverTypeKey(entry.Receiver) == string(TypeRequest) {
			return registered
		}
	}
	if len(registered) == 0 {
		return []HostField{defaultField}
	}
	combined := make([]HostField, len(registered)+1)
	copy(combined, registered)
	combined[len(registered)] = defaultField
	return combined
}

func receiverTypeKey(target Type) string {
	switch value := target.(type) {
	case *Const:
		return receiverTypeKey(value.Inner)
	case *inferredConst:
		return receiverTypeKey(value.Inner)
	case BasicType:
		return string(value)
	case *List:
		return "list"
	case *Dict:
		return "dict"
	case *Tuple:
		return "tuple"
	default:
		return ""
	}
}

func instantiateTemplate(unifier *Unifier, target Type, replacements *map[int]Type) Type {
	return mapType(target, func(variable *TypeVariable) Type {
		if *replacements == nil {
			*replacements = make(map[int]Type)
		}
		if fresh, exists := (*replacements)[variable.ID]; exists {
			return fresh
		}
		fresh := unifier.FreshVariable()
		(*replacements)[variable.ID] = fresh
		return fresh
	}, flattenNullable, flattenConst, flattenInferredConst)
}

type overloadKind int

const (
	overloadAdd overloadKind = iota
	overloadOrder
	overloadEqual
	overloadIn
	overloadSlice
	overloadDictKey
	overloadFunction
	overloadMethod
	overloadField
	overloadFieldAssign
)

type deferredConstraint struct {
	kind                      overloadKind
	name                      string
	span                      Span
	target, auxiliary, result Type
	argumentTypes             []Type
	argumentSpans             []Span
	functions                 []*Function
	methods                   []BuiltinMethod
	fields                    []HostField
}

var basicTypeNames = map[string]BasicType{
	"bool": TypeBool, "int": TypeInt, "str": TypeString, "None": TypeNone,
	"Request": TypeRequest, "Regex": TypeRegex, "PathTemplate": TypePathTemplate,
	"Match": TypeMatch, "Action": TypeAction,
}

var defaultRequestFields = map[string]HostField{
	"method":    {Receiver: TypeRequest, Type: TypeString},
	"scheme":    {Receiver: TypeRequest, Type: TypeString},
	"host":      {Receiver: TypeRequest, Type: TypeString},
	"path":      {Receiver: TypeRequest, Type: TypeString},
	"raw_query": {Receiver: TypeRequest, Type: TypeString},
	"query":     {Receiver: TypeRequest, Type: &Dict{Key: TypeString, Value: TypeString}},
	"headers":   {Receiver: TypeRequest, Type: &Dict{Key: TypeString, Value: TypeString}},
}

func readOnlyMutationHint(target Type) string {
	return fmt.Sprintf("this %s value is read-only and cannot be mutated", plainType(target))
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
			c.fail(unresolved.span, "cannot resolve overloaded operation on %s; add an explicit type annotation", plainType(c.unifier.Normalize(unresolved.target)))
		}
	}
}

func (c *checker) resolveConstraint(constraint deferredConstraint) bool {
	target := c.unifier.Normalize(constraint.target)
	unwrapped, _ := unwrapQualifier(target)
	if _, isVariable := unwrapped.(*TypeVariable); isVariable {
		return false
	}
	_, isList := unwrapped.(*List)
	switch constraint.kind {
	case overloadAdd:
		if isList || unwrapped == TypeInt || unwrapped == TypeString {
			return true
		}
		c.fail(constraint.span, "'+' requires int, str, or list, got %s", plainType(target))
	case overloadOrder:
		if unwrapped == TypeInt || unwrapped == TypeString {
			return true
		}
		c.fail(constraint.span, "ordering comparison requires int or str, got %s", plainType(target))
	case overloadEqual:
		return c.checkEquatable(target, constraint.span)
	case overloadIn:
		var expected Type
		switch container := unwrapped.(type) {
		case *List:
			expected = container.Element
		case *Dict:
			expected = container.Key
		default:
			if unwrapped != TypeString {
				c.fail(constraint.span, "'in' requires str, list, or dict, got %s", plainType(target))
				return false
			}
			expected = TypeString
		}
		c.assign(constraint.span, constraint.auxiliary, flattenConst(expected), "membership check")
		return c.err == nil
	case overloadSlice:
		if isList || unwrapped == TypeString {
			return true
		}
		c.fail(constraint.span, "slicing requires str or list, got %s", plainType(target))
	case overloadDictKey:
		if unwrapped == TypeString || unwrapped == TypeInt {
			return true
		}
		c.fail(constraint.span, "dict key type must be str or int, got %s", plainType(target))
	case overloadFunction:
		return c.resolveOverloadedFunction(constraint, target)
	case overloadMethod:
		return c.resolveOverloadedMethod(constraint, target)
	case overloadField:
		return c.resolveOverloadedField(constraint, target)
	case overloadFieldAssign:
		return c.resolveOverloadedFieldAssign(constraint, target)
	default:
		c.fail(constraint.span, "unknown overload constraint")
	}
	return false
}

func (c *checker) resolveOverloadedFunction(constraint deferredConstraint, target Type) bool {
	key := receiverTypeKey(target)
	for _, signature := range constraint.functions {
		if key == "" || len(signature.Parameters) == 0 || receiverTypeKey(signature.Parameters[0]) != key {
			continue
		}
		if signature.Return == nil {
			c.fail(constraint.span, "built-in function %q has nil return type", constraint.name)
			return false
		}
		var replacements map[int]Type
		for i, argumentType := range constraint.argumentTypes {
			expected := instantiateTemplate(c.unifier, signature.Parameters[i], &replacements)
			c.assign(constraint.argumentSpans[i], argumentType, expected, fmt.Sprintf("argument %d to %q", i+1, constraint.name))
		}
		returnType := c.unifier.Normalize(instantiateTemplate(c.unifier, signature.Return, &replacements))
		c.unify(constraint.span, constraint.result, returnType, fmt.Sprintf("%q result", constraint.name))
		return c.err == nil
	}
	c.fail(constraint.span, "%q does not support %s", constraint.name, plainType(target))
	return false
}

func (c *checker) resolveOverloadedMethod(constraint deferredConstraint, target Type) bool {
	key := receiverTypeKey(target)
	for _, method := range constraint.methods {
		if key == "" || receiverTypeKey(method.Receiver) != key {
			continue
		}
		if method.Return == nil {
			c.fail(constraint.span, "built-in method %q has nil return type", constraint.name)
			return false
		}
		if method.Mutates {
			if err := c.unifier.requireMutable(target); err != nil {
				c.failWithHint(constraint.span, readOnlyMutationHint(target), "cannot call mutating method %q on read-only %s", constraint.name, plainType(target))
				return false
			}
			target = c.unifier.Normalize(target)
		}
		var replacements map[int]Type
		expectedReceiver := instantiateTemplate(c.unifier, method.Receiver, &replacements)
		if !method.Mutates {
			expectedReceiver = flattenConst(expectedReceiver)
		}
		c.assign(constraint.span, target, expectedReceiver, fmt.Sprintf("method %q receiver", constraint.name))
		for i, argumentType := range constraint.argumentTypes {
			expected := instantiateTemplate(c.unifier, method.Parameters[i], &replacements)
			c.assign(constraint.argumentSpans[i], argumentType, expected, fmt.Sprintf("argument %d to method %q", i+1, constraint.name))
		}
		returnType := c.unifier.Normalize(instantiateTemplate(c.unifier, method.Return, &replacements))
		c.unify(constraint.span, constraint.result, returnType, fmt.Sprintf("method %q result", constraint.name))
		return c.err == nil
	}
	c.fail(constraint.span, "type %s has no method %q", plainType(target), constraint.name)
	return false
}

func (c *checker) resolveOverloadedField(constraint deferredConstraint, target Type) bool {
	field, ok := matchHostField(constraint.fields, target)
	if !ok {
		c.fail(constraint.span, "type %s has no attribute %q", plainType(target), constraint.name)
		return false
	}
	if field.Type == nil {
		c.fail(constraint.span, "host field %q has nil type", constraint.name)
		return false
	}
	fieldType := field.Type
	if _, isConst := target.(*Const); isConst {
		fieldType = c.unifier.MakeConst(fieldType)
	} else if inferred, isInferred := target.(*inferredConst); isInferred {
		fieldType = c.unifier.wrapInferredConst(inferred.ID, fieldType)
	}
	c.unify(constraint.span, constraint.result, fieldType, fmt.Sprintf("attribute %q", constraint.name))
	return c.err == nil
}

func (c *checker) resolveOverloadedFieldAssign(constraint deferredConstraint, target Type) bool {
	field, ok := matchHostField(constraint.fields, target)
	if !ok {
		c.fail(constraint.span, "type %s has no attribute %q", plainType(target), constraint.name)
		return false
	}
	if field.Type == nil {
		c.fail(constraint.span, "host field %q has nil type", constraint.name)
		return false
	}
	if _, isConst := target.(*Const); isConst {
		c.failWithHint(constraint.span, readOnlyMutationHint(target), "cannot assign attribute %q on read-only %s", constraint.name, plainType(target))
		return false
	}
	if !field.Writable {
		c.failWithHint(constraint.span, fmt.Sprintf("attribute %q on %s is read-only", constraint.name, plainType(target)), "cannot assign read-only attribute %q on %s", constraint.name, plainType(target))
		return false
	}
	if err := c.unifier.requireMutable(target); err != nil {
		c.failWithHint(constraint.span, readOnlyMutationHint(target), "cannot assign attribute %q on read-only %s", constraint.name, plainType(target))
		return false
	}
	valueSpan := constraint.span
	if len(constraint.argumentSpans) > 0 {
		valueSpan = constraint.argumentSpans[0]
	}
	c.assign(valueSpan, constraint.auxiliary, field.Type, fmt.Sprintf("attribute %q assignment", constraint.name))
	return c.err == nil
}

func matchHostField(fields []HostField, target Type) (HostField, bool) {
	key := receiverTypeKey(target)
	if key == "" {
		return HostField{}, false
	}
	for _, field := range fields {
		if receiverTypeKey(field.Receiver) == key {
			return field, true
		}
	}
	return HostField{}, false
}

func (c *checker) checkEquatable(target Type, span Span) bool {
	switch value := c.unifier.Normalize(target).(type) {
	case *TypeVariable:
		return false
	case *Const:
		return c.checkEquatable(value.Inner, span)
	case *inferredConst:
		return c.checkEquatable(value.Inner, span)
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
	c.fail(span, "equality comparison is not supported for %s", plainType(c.unifier.Normalize(target)))
	return false
}
