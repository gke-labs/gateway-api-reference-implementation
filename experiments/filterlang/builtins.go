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
// generic type parameters. When Eval is nil, the evaluator delegates to
// HostObject.CallMethod for HostValue receivers.
type BuiltinMethod struct {
	Receiver   Type
	Parameters []Type
	Return     Type
	Eval       MethodFunction
}

// Builtins maps built-in function and method names to their static signatures
// and runtime implementations.
//
// Invariants:
//   - CheckWithBuiltins and NewEvaluatorWithBuiltins treat a nil Builtins as
//     DefaultBuiltins and never mutate caller-provided registries.
//   - NewEvaluatorWithBuiltins clones a non-nil Builtins before returning so
//     later caller mutations cannot race with concurrent Eval calls.
type Builtins struct {
	functions map[string]BuiltinFunction
	methods   map[string][]BuiltinMethod
}

// NewBuiltins returns an empty built-in registry.
func NewBuiltins() *Builtins {
	return &Builtins{
		functions: make(map[string]BuiltinFunction),
		methods:   make(map[string][]BuiltinMethod),
	}
}

// DefaultBuiltins returns a mutable copy of the default built-in registry.
func DefaultBuiltins() *Builtins {
	return defaultBuiltins.Clone()
}

// Clone returns a copy of b whose function and method maps can be modified
// independently of b.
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

func receiverTypeKey(target Type) string {
	switch value := target.(type) {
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
	}, flattenNullable)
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
}

var basicTypeNames = map[string]BasicType{
	"bool": TypeBool, "int": TypeInt, "str": TypeString, "None": TypeNone,
	"Request": TypeRequest, "Regex": TypeRegex, "PathTemplate": TypePathTemplate,
	"Match": TypeMatch, "Action": TypeAction,
}

var requestFields = map[string]Type{
	"method": TypeString, "scheme": TypeString, "host": TypeString,
	"path": TypeString, "raw_query": TypeString,
	"query": &Dict{Key: TypeString, Value: TypeString}, "headers": &Dict{Key: TypeString, Value: TypeString},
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
	switch constraint.kind {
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
	case overloadDictKey:
		if target == TypeString || target == TypeInt {
			return true
		}
		c.fail(constraint.span, "dict key type must be str or int, got %s", target)
	case overloadFunction:
		return c.resolveOverloadedFunction(constraint, target)
	case overloadMethod:
		return c.resolveOverloadedMethod(constraint, target)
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
	c.fail(constraint.span, "%q does not support %s", constraint.name, target)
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
		var replacements map[int]Type
		c.assign(constraint.span, target, instantiateTemplate(c.unifier, method.Receiver, &replacements), fmt.Sprintf("method %q receiver", constraint.name))
		for i, argumentType := range constraint.argumentTypes {
			expected := instantiateTemplate(c.unifier, method.Parameters[i], &replacements)
			c.assign(constraint.argumentSpans[i], argumentType, expected, fmt.Sprintf("argument %d to method %q", i+1, constraint.name))
		}
		returnType := c.unifier.Normalize(instantiateTemplate(c.unifier, method.Return, &replacements))
		c.unify(constraint.span, constraint.result, returnType, fmt.Sprintf("method %q result", constraint.name))
		return c.err == nil
	}
	c.fail(constraint.span, "type %s has no method %q", target, constraint.name)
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
