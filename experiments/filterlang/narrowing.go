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
)

type narrowingSet struct {
	whenTrue  map[string]Type
	whenFalse map[string]Type
}

func applyNarrowings(locals map[string]localSlot, narrowings map[string]Type) map[string]localSlot {
	if locals == nil {
		return nil
	}
	cloned := maps.Clone(locals)
	applyNarrowingsInPlace(cloned, narrowings)
	return cloned
}

func applyNarrowingsInPlace(locals map[string]localSlot, narrowings map[string]Type) {
	for name, narrowedType := range narrowings {
		if slot, ok := locals[name]; ok {
			slot.narrowedType = narrowedType
			locals[name] = slot
		}
	}
}

func combineNarrowings(first, second map[string]Type) map[string]Type {
	if len(first) == 0 {
		return second
	}
	if len(second) == 0 {
		return first
	}
	combined := maps.Clone(first)
	maps.Copy(combined, second)
	return combined
}

func (c *checker) extractNullNarrowing(node *BinaryExpression, locals map[string]localSlot) narrowingSet {
	if locals == nil {
		return narrowingSet{}
	}
	identifier, ok := node.Left.(*IdentifierExpression)
	if !ok {
		return narrowingSet{}
	}
	slot, isLocal := locals[identifier.Name]
	if !isLocal {
		return narrowingSet{}
	}

	var nonNullType Type
	current := c.unifier.Normalize(slot.currentType())
	if nullable, ok := current.(*Nullable); ok {
		nonNullType = nullable.Inner
	} else if current == TypeNone {
		if slotNullable, ok := c.unifier.Normalize(slot.slotType).(*Nullable); ok {
			nonNullType = slotNullable.Inner
		}
	}

	noneMap := map[string]Type{identifier.Name: TypeNone}
	var nonNullMap map[string]Type
	if nonNullType != nil {
		nonNullMap = map[string]Type{identifier.Name: nonNullType}
	}

	if node.Operator == BinaryIsNot {
		return narrowingSet{whenTrue: nonNullMap, whenFalse: noneMap}
	}
	return narrowingSet{whenTrue: noneMap, whenFalse: nonNullMap}
}

func collectAssignedNames(statements []Statement, assigned map[string]bool) {
	for _, statement := range statements {
		switch node := statement.(type) {
		case *AssignStatement:
			for _, target := range node.Targets {
				assigned[target] = true
			}
		case *ForStatement:
			for _, target := range node.Targets {
				assigned[target] = true
			}
			collectAssignedNames(node.Body, assigned)
		case *IfStatement:
			for _, branch := range node.Branches {
				collectAssignedNames(branch.Body, assigned)
			}
			collectAssignedNames(node.Else, assigned)
		case *WhileStatement:
			collectAssignedNames(node.Body, assigned)
		}
	}
}

func (c *checker) nullableHint(expression Expression, actual, expected Type, locals map[string]localSlot) string {
	normalizedActual := c.unifier.Normalize(actual)
	nullable, ok := normalizedActual.(*Nullable)
	if !ok {
		return ""
	}
	normalizedExpected := c.unifier.Normalize(expected)
	if _, expectedNullable := normalizedExpected.(*Nullable); expectedNullable || normalizedExpected == TypeNone {
		return ""
	}
	saved := c.unifier.snapshot()
	assignable := c.unifier.Assign(nullable.Inner, normalizedExpected) == nil
	c.unifier.restore(saved)
	if !assignable {
		return ""
	}
	return localNarrowingHint(expression, locals)
}

func (c *checker) constHint(actual, expected Type) string {
	normalizedActual := c.unifier.Normalize(actual)
	normalizedExpected := c.unifier.Normalize(expected)
	actualInner, _ := unwrapNullable(normalizedActual)
	expectedInner, _ := unwrapNullable(normalizedExpected)
	if _, actualConst := actualInner.(*Const); !actualConst {
		return ""
	}
	if _, expectedConst := expectedInner.(*Const); expectedConst {
		return ""
	}
	if _, expectedInferred := expectedInner.(*inferredConst); expectedInferred {
		return ""
	}
	saved := c.unifier.snapshot()
	assignableAsConst := c.unifier.Assign(normalizedActual, c.unifier.MakeConst(normalizedExpected)) == nil
	c.unifier.restore(saved)
	if !assignableAsConst {
		return ""
	}
	return fmt.Sprintf("this %s value is read-only and cannot be passed where a mutable value is required", plainType(normalizedActual))
}

func (c *checker) conditionHint(expression Expression, actual Type, locals map[string]localSlot) string {
	normalizedActual := c.unifier.Normalize(actual)
	nullable, ok := normalizedActual.(*Nullable)
	if !ok {
		return ""
	}
	if nullable.Inner == TypeBool {
		return localNarrowingHint(expression, locals)
	}
	if identifier, ok := expression.(*IdentifierExpression); ok {
		return fmt.Sprintf("use '%s is not None' to check for None", identifier.Name)
	}
	return "use 'is not None' to check for None"
}

func (c *checker) binaryHint(node *BinaryExpression, leftType, rightType Type, locals map[string]localSlot) string {
	normalizedLeft := c.unifier.Normalize(leftType)
	normalizedRight := c.unifier.Normalize(rightType)
	if node.Operator == BinaryEqual || node.Operator == BinaryNotEqual {
		_, leftNoneLiteral := node.Left.(*NoneLiteral)
		_, rightNoneLiteral := node.Right.(*NoneLiteral)
		if leftNoneLiteral || rightNoneLiteral || normalizedLeft == TypeNone || normalizedRight == TypeNone {
			if node.Operator == BinaryEqual {
				return "use 'is None' instead of '==' to compare with None"
			}
			return "use 'is not None' instead of '!=' to compare with None"
		}
	}
	if hint := c.nullableHint(node.Left, leftType, rightType, locals); hint != "" {
		return hint
	}
	if hint := c.nullableHint(node.Right, rightType, leftType, locals); hint != "" {
		return hint
	}
	if node.Operator == BinaryEqual || node.Operator == BinaryNotEqual {
		if _, isNullable := normalizedLeft.(*Nullable); isNullable {
			return localNarrowingHint(node.Left, locals)
		}
	}
	return ""
}

func localNarrowingHint(expression Expression, locals map[string]localSlot) string {
	if identifier, ok := expression.(*IdentifierExpression); ok && locals != nil {
		if _, isLocal := locals[identifier.Name]; isLocal {
			return fmt.Sprintf("narrow '%s' first with 'if %s is not None:'", identifier.Name, identifier.Name)
		}
	}
	return "bind the value to a local variable and narrow it with 'if x is not None:'"
}
