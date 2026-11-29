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
	"maps"
)

type constBindingKind int

const (
	constUnbound constBindingKind = iota
	constMutable
	constReadOnly
	constLinked
)

type constBinding struct {
	kind   constBindingKind
	target int
}

// Unifier tracks type variable substitutions, non-nullable constraints, and
// inferred mutability/constness qualifier bindings.
//
// Invariants:
//   - Every binding chain in bindings is acyclic because bindVariable runs an
//     occurs check before inserting a binding.
//   - Every Nullable wraps a non-nullable Inner type, never None or Nullable.
//   - Normalize records every unbound TypeVariable inside Nullable in
//     nonNullable, and bindVariable propagates that constraint across variable
//     aliases.
//   - Unify, Join, and Assign roll back state on error.
type Unifier struct {
	nextID        int
	nextConstID   int
	bindings      map[int]Type
	nonNullable   map[int]bool
	constBindings map[int]constBinding
}

type unifierSnapshot struct {
	bindings      map[int]Type
	nonNullable   map[int]bool
	constBindings map[int]constBinding
}

// NewUnifier returns an empty Unifier.
func NewUnifier() *Unifier {
	return &Unifier{
		bindings:      make(map[int]Type),
		nonNullable:   make(map[int]bool),
		constBindings: make(map[int]constBinding),
	}
}

// FreshVariable allocates an unconstrained type variable.
func (u *Unifier) FreshVariable() *TypeVariable {
	variable := &TypeVariable{ID: u.nextID}
	u.nextID++
	return variable
}

func (u *Unifier) freshConstID() int {
	id := u.nextConstID
	u.nextConstID++
	return id
}

// MakeNullable constructs a normalized flat nullable type for target.
func (u *Unifier) MakeNullable(target Type) Type {
	if target == nil {
		return nil
	}
	return u.Normalize(&Nullable{Inner: target})
}

// MakeConst constructs a normalized deeply read-only type for target.
// Scalar value types (bool, int, str, None) remain unchanged, Nullable stays
// outermost (const T | None), and composite elements become Const transitively.
func (u *Unifier) MakeConst(target Type) Type {
	if target == nil {
		return nil
	}
	return u.Normalize(deepConst(u.Normalize(target)))
}

func (u *Unifier) wrapInferredConst(id int, target Type) Type {
	if target == nil {
		return nil
	}
	return u.Normalize(deepInferredConst(id, u.Normalize(target)))
}

func (u *Unifier) findConstRoot(id int) (int, constBindingKind) {
	current := id
	for {
		binding, ok := u.constBindings[current]
		if !ok {
			return current, constUnbound
		}
		if binding.kind != constLinked {
			return current, binding.kind
		}
		current = binding.target
	}
}

func (u *Unifier) bindConstMutable(id int) error {
	root, kind := u.findConstRoot(id)
	switch kind {
	case constReadOnly:
		return errors.New("read-only value cannot be mutated")
	case constMutable:
		return nil
	default:
		if u.constBindings == nil {
			u.constBindings = make(map[int]constBinding)
		}
		u.constBindings[root] = constBinding{kind: constMutable}
		return nil
	}
}

func (u *Unifier) bindConstReadOnly(id int) error {
	root, kind := u.findConstRoot(id)
	switch kind {
	case constMutable:
		return errors.New("read-only value cannot be used where a mutable value is required")
	case constReadOnly:
		return nil
	default:
		if u.constBindings == nil {
			u.constBindings = make(map[int]constBinding)
		}
		u.constBindings[root] = constBinding{kind: constReadOnly}
		return nil
	}
}

func (u *Unifier) setUnboundConst(id int, targetKind constBindingKind) {
	root, kind := u.findConstRoot(id)
	if kind != constUnbound {
		return
	}
	if u.constBindings == nil {
		u.constBindings = make(map[int]constBinding)
	}
	u.constBindings[root] = constBinding{kind: targetKind}
}

func (u *Unifier) linkConst(leftID, rightID int) error {
	leftRoot, leftKind := u.findConstRoot(leftID)
	rightRoot, rightKind := u.findConstRoot(rightID)
	if leftRoot == rightRoot {
		return nil
	}
	if u.constBindings == nil {
		u.constBindings = make(map[int]constBinding)
	}
	if leftKind == constUnbound {
		u.constBindings[leftRoot] = constBinding{kind: constLinked, target: rightRoot}
		return nil
	}
	if rightKind == constUnbound {
		u.constBindings[rightRoot] = constBinding{kind: constLinked, target: leftRoot}
		return nil
	}
	if leftKind == rightKind {
		return nil
	}
	return errors.New("conflicting mutability requirements")
}

func (u *Unifier) requireMutable(target Type) error {
	switch value := u.Normalize(target).(type) {
	case *Const:
		return fmt.Errorf("read-only %s cannot be mutated", plainType(value))
	case *inferredConst:
		return u.bindConstMutable(value.ID)
	default:
		return nil
	}
}

func (u *Unifier) resolveInferredConst(id int, inner Type) Type {
	root, kind := u.findConstRoot(id)
	switch kind {
	case constMutable:
		return inner
	case constReadOnly:
		return flattenConst(inner)
	default:
		return flattenInferredConst(root, inner)
	}
}

func (u *Unifier) collectConstIDs(target Type) map[int]bool {
	seen := make(map[int]bool)
	var walk func(Type)
	walk = func(current Type) {
		switch value := u.prune(current).(type) {
		case *Nullable:
			walk(value.Inner)
		case *Const:
			walk(value.Inner)
		case *inferredConst:
			root, kind := u.findConstRoot(value.ID)
			if kind == constUnbound {
				seen[root] = true
			}
			walk(value.Inner)
		case *List:
			walk(value.Element)
		case *Dict:
			walk(value.Key)
			walk(value.Value)
		case *Tuple:
			for _, element := range value.Elements {
				walk(element)
			}
		case *Function:
			for _, parameter := range value.Parameters {
				walk(parameter)
			}
			walk(value.Return)
		}
	}
	walk(target)
	return seen
}

// Normalize resolves bindings recursively, flattens nested nullability and
// const qualifiers, and constrains any unbound type variable inside Nullable
// to non-nullable types.
func (u *Unifier) Normalize(target Type) Type {
	return mapType(target, func(variable *TypeVariable) Type {
		if bound, ok := u.bindings[variable.ID]; ok {
			return u.Normalize(bound)
		}
		return variable
	}, func(inner Type) Type {
		flattened := flattenNullable(inner)
		if nullable, ok := flattened.(*Nullable); ok {
			unwrapped, _ := unwrapQualifier(nullable.Inner)
			if variable, ok := unwrapped.(*TypeVariable); ok {
				u.markNonNullable(variable.ID)
			}
		}
		return flattened
	}, flattenConst, u.resolveInferredConst)
}

// Unify solves the equality constraint left = right with occurs checking and
// flat nullability enforcement.
func (u *Unifier) Unify(left, right Type) error {
	if left == nil || right == nil {
		return errors.New("cannot unify nil type")
	}
	saved := u.snapshot()
	if err := u.unify(u.Normalize(left), u.Normalize(right)); err != nil {
		u.restore(saved)
		return err
	}
	return nil
}

// Join computes the flat optional and const join of left and right at merge points.
func (u *Unifier) Join(left, right Type) (Type, error) {
	if left == nil || right == nil {
		return nil, errors.New("cannot join nil type")
	}
	saved := u.snapshot()
	left, right = u.Normalize(left), u.Normalize(right)
	if left == TypeNone {
		return u.MakeNullable(right), nil
	}
	if right == TypeNone {
		return u.MakeNullable(left), nil
	}

	leftInner, leftNullable := unwrapNullable(left)
	rightInner, rightNullable := unwrapNullable(right)
	joined, err := u.joinConst(leftInner, rightInner)
	if err != nil {
		u.restore(saved)
		return nil, fmt.Errorf("cannot join %s and %s: %w", left, right, err)
	}
	if leftNullable || rightNullable {
		return u.MakeNullable(joined), nil
	}
	return u.Normalize(joined), nil
}

// JoinConst merges const qualifiers between left and right without widening
// nullability. It is used for read-only binary operations such as equality and
// concatenation where mutable and const values of the same type are compatible.
func (u *Unifier) JoinConst(left, right Type) (Type, error) {
	if left == nil || right == nil {
		return nil, errors.New("cannot join nil type")
	}
	saved := u.snapshot()
	left, right = u.Normalize(left), u.Normalize(right)
	joined, err := u.joinConst(left, right)
	if err != nil {
		u.restore(saved)
		return nil, err
	}
	return u.Normalize(joined), nil
}

func (u *Unifier) joinConst(left, right Type) (Type, error) {
	left, right = u.prune(left), u.prune(right)
	if leftNullable, ok := left.(*Nullable); ok {
		if rightNullable, ok := right.(*Nullable); ok {
			joined, err := u.joinConst(leftNullable.Inner, rightNullable.Inner)
			if err != nil {
				return nil, err
			}
			return u.MakeNullable(joined), nil
		}
	}
	_, leftConst := unwrapConst(left)
	_, rightConst := unwrapConst(right)
	leftInferred, leftIsInferred := left.(*inferredConst)
	rightInferred, rightIsInferred := right.(*inferredConst)

	if !leftConst && !rightConst && !leftIsInferred && !rightIsInferred {
		if err := u.unify(left, right); err != nil {
			return nil, err
		}
		return u.Normalize(left), nil
	}
	if leftVariable, ok := left.(*TypeVariable); ok {
		if err := u.bindVariable(leftVariable, right); err != nil {
			return nil, err
		}
		return right, nil
	}
	if rightVariable, ok := right.(*TypeVariable); ok {
		if err := u.bindVariable(rightVariable, left); err != nil {
			return nil, err
		}
		return left, nil
	}

	wrapResult := flattenConst
	if !leftConst && !rightConst {
		var resultID int
		switch {
		case leftIsInferred && rightIsInferred:
			if err := u.linkConst(leftInferred.ID, rightInferred.ID); err != nil {
				return nil, err
			}
			resultID, _ = u.findConstRoot(leftInferred.ID)
		case leftIsInferred:
			resultID, _ = u.findConstRoot(leftInferred.ID)
		default:
			resultID, _ = u.findConstRoot(rightInferred.ID)
		}
		wrapResult = func(inner Type) Type {
			return u.resolveInferredConst(resultID, inner)
		}
	}
	leftCore, _ := unwrapQualifier(left)
	rightCore, _ := unwrapQualifier(right)

	switch leftValue := leftCore.(type) {
	case *List:
		if rightValue, ok := rightCore.(*List); ok {
			element, err := u.joinConst(leftValue.Element, rightValue.Element)
			if err != nil {
				return nil, err
			}
			return wrapResult(&List{Element: element}), nil
		}
	case *Dict:
		if rightValue, ok := rightCore.(*Dict); ok {
			key, err := u.joinConst(leftValue.Key, rightValue.Key)
			if err != nil {
				return nil, err
			}
			value, err := u.joinConst(leftValue.Value, rightValue.Value)
			if err != nil {
				return nil, err
			}
			return wrapResult(&Dict{Key: key, Value: value}), nil
		}
	case *Tuple:
		if rightValue, ok := rightCore.(*Tuple); ok && len(leftValue.Elements) == len(rightValue.Elements) {
			elements := make([]Type, len(leftValue.Elements))
			for i := range leftValue.Elements {
				joinedElement, err := u.joinConst(leftValue.Elements[i], rightValue.Elements[i])
				if err != nil {
					return nil, err
				}
				elements[i] = joinedElement
			}
			return wrapResult(&Tuple{Elements: elements}), nil
		}
	}
	if err := u.unify(leftCore, rightCore); err != nil {
		return nil, err
	}
	return wrapResult(u.Normalize(leftCore)), nil
}

// Assign checks directed assignability from source to target.
// A nullable target T | None accepts None, T, and T | None.
// A const target const T accepts both T and const T (covariant const
// qualification), while a non-const target T rejects const T.
func (u *Unifier) Assign(source, target Type) error {
	if source == nil || target == nil {
		return errors.New("cannot assign nil type")
	}
	saved := u.snapshot()
	source, target = u.Normalize(source), u.Normalize(target)
	if err := u.assignType(source, target); err != nil {
		u.restore(saved)
		return fmt.Errorf("cannot assign %s to %s: %w", source, target, err)
	}
	return nil
}

func (u *Unifier) assignType(source, target Type) error {
	source, target = u.prune(source), u.prune(target)
	if targetNullable, ok := target.(*Nullable); ok {
		if source == TypeNone {
			return nil
		}
		if sourceNullable, ok := source.(*Nullable); ok {
			return u.assignNonNull(sourceNullable.Inner, targetNullable.Inner)
		}
		if variable, ok := source.(*TypeVariable); ok && !u.nonNullable[variable.ID] {
			return u.unify(variable, targetNullable)
		}
		return u.assignNonNull(source, targetNullable.Inner)
	}
	return u.assignNonNull(source, target)
}

func (u *Unifier) assignNonNull(source, target Type) error {
	source, target = u.prune(source), u.prune(target)
	if targetConst, ok := target.(*Const); ok {
		if variable, ok := source.(*TypeVariable); ok {
			return u.unify(variable, targetConst)
		}
		sourceInner, _ := unwrapQualifier(source)
		return u.assignContainerOrUnify(sourceInner, targetConst.Inner)
	}
	if targetInferred, ok := target.(*inferredConst); ok {
		if variable, ok := source.(*TypeVariable); ok {
			return u.unify(variable, targetInferred)
		}
		if sourceConst, isConst := source.(*Const); isConst {
			if err := u.bindConstReadOnly(targetInferred.ID); err != nil {
				return err
			}
			return u.assignContainerOrUnify(sourceConst.Inner, targetInferred.Inner)
		}
		if sourceInferred, isInferred := source.(*inferredConst); isInferred {
			if err := u.linkConst(sourceInferred.ID, targetInferred.ID); err != nil {
				return err
			}
			return u.assignContainerOrUnify(sourceInferred.Inner, targetInferred.Inner)
		}
		// Mutable source is compatible with both mutable and read-only target,
		// so targetInferred remains unconstrained unless mutated or joined with const.
		return u.assignContainerOrUnify(source, targetInferred.Inner)
	}
	if sourceInferred, ok := source.(*inferredConst); ok {
		if targetVariable, ok := target.(*TypeVariable); ok {
			return u.bindVariable(targetVariable, sourceInferred)
		}
		if err := u.bindConstMutable(sourceInferred.ID); err != nil {
			return err
		}
		return u.assignNonNull(sourceInferred.Inner, target)
	}
	return u.unify(source, target)
}

func (u *Unifier) assignContainerOrUnify(sourceInner, targetInner Type) error {
	switch targetValue := targetInner.(type) {
	case *List:
		if sourceList, ok := sourceInner.(*List); ok {
			return u.assignType(sourceList.Element, targetValue.Element)
		}
	case *Dict:
		if sourceDict, ok := sourceInner.(*Dict); ok {
			if err := u.assignType(sourceDict.Key, targetValue.Key); err != nil {
				return err
			}
			return u.assignType(sourceDict.Value, targetValue.Value)
		}
	case *Tuple:
		if sourceTuple, ok := sourceInner.(*Tuple); ok && len(sourceTuple.Elements) == len(targetValue.Elements) {
			for i := range targetValue.Elements {
				if err := u.assignType(sourceTuple.Elements[i], targetValue.Elements[i]); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return u.unify(sourceInner, targetInner)
}

// FreeVariables returns the set of unbound type variable IDs in target.
func (u *Unifier) FreeVariables(target Type) map[int]bool {
	seen := make(map[int]bool)
	u.visitVariables(target, func(variable *TypeVariable) bool {
		seen[variable.ID] = true
		return false
	})
	return seen
}

// Generalize quantifies every unbound type variable in body that excluded does
// not reach, preserving its non-nullable constraint and any polymorphic
// inferred constness qualifiers.
func (u *Unifier) Generalize(body Type, excluded map[int]bool) *Scheme {
	blocked := make(map[int]bool)
	for id := range excluded {
		u.visitVariables(&TypeVariable{ID: id}, func(variable *TypeVariable) bool {
			blocked[variable.ID] = true
			return false
		})
	}
	resolved := u.Normalize(body)
	seen := make(map[int]bool)
	var variables []QuantifiedVariable
	u.visitVariables(resolved, func(variable *TypeVariable) bool {
		if !seen[variable.ID] && !blocked[variable.ID] {
			seen[variable.ID] = true
			variables = append(variables, QuantifiedVariable{
				ID:          variable.ID,
				NonNullable: u.nonNullable[variable.ID],
			})
		}
		return false
	})
	constIDs := u.collectConstIDs(resolved)
	var constVariables []int
	for id := range constIDs {
		constVariables = append(constVariables, id)
	}
	return &Scheme{Variables: variables, constVariables: constVariables, Body: resolved}
}

// Instantiate creates a fresh monomorphic instance of scheme in u.
func (u *Unifier) Instantiate(scheme *Scheme) Type {
	if scheme == nil {
		return nil
	}
	replacements := make(map[int]Type, len(scheme.Variables))
	for _, variable := range scheme.Variables {
		fresh := u.FreshVariable()
		if variable.NonNullable {
			u.markNonNullable(fresh.ID)
		}
		replacements[variable.ID] = fresh
	}
	constReplacements := make(map[int]int, len(scheme.constVariables))
	for _, id := range scheme.constVariables {
		constReplacements[id] = u.freshConstID()
	}
	instantiated := mapType(scheme.Body, func(variable *TypeVariable) Type {
		if replacement, ok := replacements[variable.ID]; ok {
			return replacement
		}
		return variable
	}, flattenNullable, flattenConst, func(id int, inner Type) Type {
		if freshID, ok := constReplacements[id]; ok {
			return flattenInferredConst(freshID, inner)
		}
		return flattenInferredConst(id, inner)
	})
	return u.Normalize(instantiated)
}

func (u *Unifier) unify(left, right Type) error {
	left, right = u.prune(left), u.prune(right)
	if leftVariable, ok := left.(*TypeVariable); ok {
		return u.bindVariable(leftVariable, right)
	}
	if rightVariable, ok := right.(*TypeVariable); ok {
		return u.bindVariable(rightVariable, left)
	}
	if leftInferred, ok := left.(*inferredConst); ok {
		switch rightValue := right.(type) {
		case *inferredConst:
			if err := u.linkConst(leftInferred.ID, rightValue.ID); err != nil {
				return err
			}
			return u.unify(leftInferred.Inner, rightValue.Inner)
		case *Const:
			if err := u.bindConstReadOnly(leftInferred.ID); err != nil {
				return err
			}
			return u.unify(leftInferred.Inner, rightValue.Inner)
		default:
			if err := u.bindConstMutable(leftInferred.ID); err != nil {
				return err
			}
			return u.unify(leftInferred.Inner, right)
		}
	}
	if rightInferred, ok := right.(*inferredConst); ok {
		switch leftValue := left.(type) {
		case *Const:
			if err := u.bindConstReadOnly(rightInferred.ID); err != nil {
				return err
			}
			return u.unify(leftValue.Inner, rightInferred.Inner)
		default:
			if err := u.bindConstMutable(rightInferred.ID); err != nil {
				return err
			}
			return u.unify(left, rightInferred.Inner)
		}
	}

	switch leftValue := left.(type) {
	case BasicType:
		if rightValue, ok := right.(BasicType); ok && leftValue == rightValue {
			return nil
		}
		if rightConst, ok := right.(*Const); ok && isScalarValueType(leftValue) {
			if rightVariable, ok := rightConst.Inner.(*TypeVariable); ok {
				return u.bindVariable(rightVariable, leftValue)
			}
		}
	case *Nullable:
		if rightValue, ok := right.(*Nullable); ok {
			return u.unify(leftValue.Inner, rightValue.Inner)
		}
	case *Const:
		if rightValue, ok := right.(*Const); ok {
			return u.unify(leftValue.Inner, rightValue.Inner)
		}
		if isScalarValueType(right) {
			if leftVariable, ok := leftValue.Inner.(*TypeVariable); ok {
				return u.bindVariable(leftVariable, right)
			}
		}
	case *List:
		if rightValue, ok := right.(*List); ok {
			return u.unify(leftValue.Element, rightValue.Element)
		}
	case *Dict:
		if rightValue, ok := right.(*Dict); ok {
			if err := u.unify(leftValue.Key, rightValue.Key); err != nil {
				return err
			}
			return u.unify(leftValue.Value, rightValue.Value)
		}
	case *Tuple:
		if rightValue, ok := right.(*Tuple); ok && len(leftValue.Elements) == len(rightValue.Elements) {
			for i := range leftValue.Elements {
				if err := u.unify(leftValue.Elements[i], rightValue.Elements[i]); err != nil {
					return err
				}
			}
			return nil
		}
	case *Function:
		if rightValue, ok := right.(*Function); ok && len(leftValue.Parameters) == len(rightValue.Parameters) {
			for i := range leftValue.Parameters {
				if err := u.unify(leftValue.Parameters[i], rightValue.Parameters[i]); err != nil {
					return err
				}
			}
			return u.unify(leftValue.Return, rightValue.Return)
		}
	}
	return fmt.Errorf("cannot unify %s with %s", u.Normalize(left), u.Normalize(right))
}

func (u *Unifier) bindVariable(variable *TypeVariable, target Type) error {
	target = u.prune(target)
	if targetVariable, ok := target.(*TypeVariable); ok && targetVariable.ID == variable.ID {
		return nil
	}
	if u.visitVariables(target, func(found *TypeVariable) bool { return found.ID == variable.ID }) {
		return fmt.Errorf("infinite type: %s occurs in %s", variable, u.Normalize(target))
	}
	if u.nonNullable[variable.ID] {
		if _, isNullable := target.(*Nullable); target == TypeNone || isNullable {
			return fmt.Errorf("cannot unify non-nullable %s with %s", variable, u.Normalize(target))
		}
		unwrapped, _ := unwrapQualifier(target)
		if targetVariable, ok := unwrapped.(*TypeVariable); ok {
			u.markNonNullable(targetVariable.ID)
		}
	}
	if u.bindings == nil {
		u.bindings = make(map[int]Type)
	}
	u.bindings[variable.ID] = target
	return nil
}

func (u *Unifier) prune(target Type) Type {
	switch value := target.(type) {
	case *TypeVariable:
		if bound, ok := u.bindings[value.ID]; ok {
			return u.prune(bound)
		}
		return value
	case *Nullable:
		return flattenNullable(u.prune(value.Inner))
	case *Const:
		return flattenConst(u.prune(value.Inner))
	case *inferredConst:
		return u.resolveInferredConst(value.ID, u.prune(value.Inner))
	default:
		return value
	}
}

func (u *Unifier) visitVariables(target Type, visit func(*TypeVariable) bool) bool {
	switch value := target.(type) {
	case *TypeVariable:
		if bound, ok := u.bindings[value.ID]; ok {
			return u.visitVariables(bound, visit)
		}
		return visit(value)
	case *Nullable:
		return u.visitVariables(value.Inner, visit)
	case *Const:
		return u.visitVariables(value.Inner, visit)
	case *inferredConst:
		return u.visitVariables(value.Inner, visit)
	case *List:
		return u.visitVariables(value.Element, visit)
	case *Dict:
		return u.visitVariables(value.Key, visit) || u.visitVariables(value.Value, visit)
	case *Tuple:
		for _, element := range value.Elements {
			if u.visitVariables(element, visit) {
				return true
			}
		}
	case *Function:
		for _, parameter := range value.Parameters {
			if u.visitVariables(parameter, visit) {
				return true
			}
		}
		return u.visitVariables(value.Return, visit)
	}
	return false
}

func (u *Unifier) markNonNullable(id int) {
	if u.nonNullable == nil {
		u.nonNullable = make(map[int]bool)
	}
	u.nonNullable[id] = true
}

func (u *Unifier) snapshot() unifierSnapshot {
	return unifierSnapshot{
		bindings:      maps.Clone(u.bindings),
		nonNullable:   maps.Clone(u.nonNullable),
		constBindings: maps.Clone(u.constBindings),
	}
}

func (u *Unifier) restore(saved unifierSnapshot) {
	u.bindings = saved.bindings
	u.nonNullable = saved.nonNullable
	u.constBindings = saved.constBindings
}

func unwrapNullable(target Type) (Type, bool) {
	if nullable, ok := target.(*Nullable); ok {
		return nullable.Inner, true
	}
	return target, false
}

func unwrapConst(target Type) (Type, bool) {
	if constType, ok := target.(*Const); ok {
		return constType.Inner, true
	}
	return target, false
}

func unwrapQualifier(target Type) (Type, bool) {
	switch value := target.(type) {
	case *Const:
		return value.Inner, true
	case *inferredConst:
		return value.Inner, true
	default:
		return target, false
	}
}
