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
	"strings"
)

// Every static filterlang type implements Type.
type Type interface {
	String() string
	filterType()
}

// BasicType identifies a primitive or built-in host type.
type BasicType string

const (
	TypeBool         BasicType = "bool"
	TypeInt          BasicType = "int"
	TypeString       BasicType = "str"
	TypeNone         BasicType = "None"
	TypeRequest      BasicType = "Request"
	TypeRegex        BasicType = "Regex"
	TypePathTemplate BasicType = "PathTemplate"
	TypeMatch        BasicType = "Match"
	TypeAction       BasicType = "Action"
)

// List represents a homogeneous immutable list[Element] type.
type List struct{ Element Type }

// Dict represents a homogeneous immutable dict[Key, Value] type.
type Dict struct{ Key, Value Type }

// Tuple represents a fixed-length tuple[T1, T2, ...] type.
type Tuple struct{ Elements []Type }

// Function represents a top-level function signature (Parameters...) -> Return.
type Function struct {
	Parameters []Type
	Return     Type
}

// Nullable represents a flat T | None type where Inner is non-nullable.
type Nullable struct{ Inner Type }

// TypeVariable represents an inference variable such as ?a or ?b.
type TypeVariable struct{ ID int }

// QuantifiedVariable records a generalized type variable and its nullability constraint.
type QuantifiedVariable struct {
	ID          int
	NonNullable bool
}

// Scheme represents a polymorphic type with universally quantified variables.
type Scheme struct {
	Variables []QuantifiedVariable
	Body      Type
}

func (b BasicType) String() string { return string(b) }
func (l *List) String() string     { return fmt.Sprintf("list[%v]", l.Element) }
func (d *Dict) String() string     { return fmt.Sprintf("dict[%v, %v]", d.Key, d.Value) }
func (t *Tuple) String() string    { return "tuple[" + formatTypeList(t.Elements) + "]" }
func (n *Nullable) String() string { return fmt.Sprintf("%v | None", n.Inner) }
func (f *Function) String() string {
	return fmt.Sprintf("(%s) -> %v", formatTypeList(f.Parameters), f.Return)
}

func (v *TypeVariable) String() string {
	if v.ID < 0 {
		return fmt.Sprintf("?%d", v.ID)
	}
	letter := byte('a' + v.ID%26)
	if v.ID < 26 {
		return "?" + string(letter)
	}
	return fmt.Sprintf("?%c%d", letter, v.ID/26)
}

func formatTypeList(types []Type) string {
	parts := make([]string, len(types))
	for i, item := range types {
		parts[i] = fmt.Sprint(item)
	}
	return strings.Join(parts, ", ")
}

func (BasicType) filterType()     {}
func (*List) filterType()         {}
func (*Dict) filterType()         {}
func (*Tuple) filterType()        {}
func (*Function) filterType()     {}
func (*Nullable) filterType()     {}
func (*TypeVariable) filterType() {}

// Reference unexported marker methods directly because ap's unused analyzer
// does not recognize unexported interface-satisfaction methods.
var (
	_ = BasicType.filterType
	_ = (*List).filterType
	_ = (*Dict).filterType
	_ = (*Tuple).filterType
	_ = (*Function).filterType
	_ = (*Nullable).filterType
	_ = (*TypeVariable).filterType
)

// Substitute replaces type variables according to replacements and flattens
// nested nullability so substitution never produces (T | None) | None or None | None.
func Substitute(target Type, replacements map[int]Type) Type {
	return mapType(target, func(variable *TypeVariable) Type {
		if replacement, ok := replacements[variable.ID]; ok {
			return Substitute(replacement, nil)
		}
		return variable
	}, flattenNullable)
}

func mapType(target Type, onVariable func(*TypeVariable) Type, onNullable func(Type) Type) Type {
	switch value := target.(type) {
	case nil, BasicType:
		return value
	case *TypeVariable:
		return onVariable(value)
	case *Nullable:
		return onNullable(mapType(value.Inner, onVariable, onNullable))
	case *List:
		return &List{Element: mapType(value.Element, onVariable, onNullable)}
	case *Dict:
		return &Dict{
			Key:   mapType(value.Key, onVariable, onNullable),
			Value: mapType(value.Value, onVariable, onNullable),
		}
	case *Tuple:
		elements := make([]Type, len(value.Elements))
		for i, element := range value.Elements {
			elements[i] = mapType(element, onVariable, onNullable)
		}
		return &Tuple{Elements: elements}
	case *Function:
		parameters := make([]Type, len(value.Parameters))
		for i, parameter := range value.Parameters {
			parameters[i] = mapType(parameter, onVariable, onNullable)
		}
		return &Function{
			Parameters: parameters,
			Return:     mapType(value.Return, onVariable, onNullable),
		}
	default:
		return value
	}
}

func flattenNullable(inner Type) Type {
	if inner == nil || inner == TypeNone {
		return inner
	}
	if nested, ok := inner.(*Nullable); ok {
		return flattenNullable(nested.Inner)
	}
	return &Nullable{Inner: inner}
}
