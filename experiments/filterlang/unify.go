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

// Unifier tracks type variable substitutions and non-nullable constraints.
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
	nextID      int
	bindings    map[int]Type
	nonNullable map[int]bool
}

type unifierSnapshot struct {
	bindings    map[int]Type
	nonNullable map[int]bool
}

// NewUnifier returns an empty Unifier.
func NewUnifier() *Unifier {
	return &Unifier{bindings: make(map[int]Type), nonNullable: make(map[int]bool)}
}

// FreshVariable allocates an unconstrained type variable.
func (u *Unifier) FreshVariable() *TypeVariable {
	variable := &TypeVariable{ID: u.nextID}
	u.nextID++
	return variable
}

// MakeNullable constructs a normalized flat nullable type for target.
func (u *Unifier) MakeNullable(target Type) Type {
	if target == nil {
		return nil
	}
	return u.Normalize(&Nullable{Inner: target})
}

// Normalize resolves bindings recursively, flattens nested nullability, and
// constrains any unbound type variable inside Nullable to non-nullable types.
func (u *Unifier) Normalize(target Type) Type {
	return mapType(target, func(variable *TypeVariable) Type {
		if bound, ok := u.bindings[variable.ID]; ok {
			return u.Normalize(bound)
		}
		return variable
	}, func(inner Type) Type {
		flattened := flattenNullable(inner)
		if nullable, ok := flattened.(*Nullable); ok {
			if variable, ok := nullable.Inner.(*TypeVariable); ok {
				u.markNonNullable(variable.ID)
			}
		}
		return flattened
	})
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

// Join computes the flat optional join of left and right at merge points.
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
	if err := u.unify(leftInner, rightInner); err != nil {
		u.restore(saved)
		return nil, fmt.Errorf("cannot join %s and %s: %w", left, right, err)
	}
	if leftNullable || rightNullable {
		return u.MakeNullable(leftInner), nil
	}
	return u.Normalize(leftInner), nil
}

// Assign checks directed assignability from source to target.
// A nullable target T | None accepts None, T, and T | None.
// A non-nullable target T rejects None and T | None and unifies source with T.
func (u *Unifier) Assign(source, target Type) error {
	if source == nil || target == nil {
		return errors.New("cannot assign nil type")
	}
	saved := u.snapshot()
	source, target = u.Normalize(source), u.Normalize(target)

	var err error
	if targetNullable, ok := target.(*Nullable); ok {
		if source == TypeNone {
			return nil
		}
		if sourceNullable, ok := source.(*Nullable); ok {
			err = u.unify(sourceNullable.Inner, targetNullable.Inner)
		} else if variable, ok := source.(*TypeVariable); ok && !u.nonNullable[variable.ID] {
			err = u.unify(variable, targetNullable)
		} else {
			err = u.unify(source, targetNullable.Inner)
		}
	} else {
		err = u.unify(source, target)
	}
	if err != nil {
		u.restore(saved)
		return fmt.Errorf("cannot assign %s to %s: %w", source, target, err)
	}
	return nil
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
// not reach, preserving its non-nullable constraint.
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
	return &Scheme{Variables: variables, Body: resolved}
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
	return u.Normalize(Substitute(scheme.Body, replacements))
}

func (u *Unifier) unify(left, right Type) error {
	left, right = u.prune(left), u.prune(right)
	if leftVariable, ok := left.(*TypeVariable); ok {
		return u.bindVariable(leftVariable, right)
	}
	if rightVariable, ok := right.(*TypeVariable); ok {
		return u.bindVariable(rightVariable, left)
	}

	switch leftValue := left.(type) {
	case BasicType:
		if rightValue, ok := right.(BasicType); ok && leftValue == rightValue {
			return nil
		}
	case *Nullable:
		if rightValue, ok := right.(*Nullable); ok {
			return u.unify(leftValue.Inner, rightValue.Inner)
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
		if targetVariable, ok := target.(*TypeVariable); ok {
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
	return unifierSnapshot{bindings: maps.Clone(u.bindings), nonNullable: maps.Clone(u.nonNullable)}
}

func (u *Unifier) restore(saved unifierSnapshot) {
	u.bindings = saved.bindings
	u.nonNullable = saved.nonNullable
}

func unwrapNullable(target Type) (Type, bool) {
	if nullable, ok := target.(*Nullable); ok {
		return nullable.Inner, true
	}
	return target, false
}
