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
	"strconv"
	"strings"
)

// Value is an immutable filterlang runtime value.
//
// Invariants:
//   - No Value exposes a mutable slice or map; constructors and accessors clone
//     backing slices so callers cannot mutate shared top-level constants.
//   - DictValue stores only str or int keys and preserves first-insertion order.
type Value interface {
	TypeName() string
	String() string
	Equal(other Value) bool
	filterValue()
}

// HostObject is an extensible immutable host value such as Request, Regex,
// PathTemplate, Match, or Action.
type HostObject interface {
	TypeName() string
	String() string
	GetAttribute(name string) (Value, bool)
	CallMethod(budget *Budget, name string, args []Value) (Value, bool, error)
}

// MutableHostObject is an optional extension of HostObject for host values
// that expose writable attributes (declared via HostField{Writable: true}).
// Objects that do not implement MutableHostObject (such as Request) cannot
// be mutated at runtime.
type MutableHostObject interface {
	HostObject
	SetAttribute(name string, value Value) error
}

// NoneValue represents the filterlang None value.
type NoneValue struct{}

// None is the singleton None runtime value.
var None Value = NoneValue{}

// BoolValue represents an immutable filterlang bool value.
type BoolValue bool

// IntValue represents an immutable signed 64-bit filterlang int value.
type IntValue int64

// StringValue represents an immutable UTF-8 filterlang str value.
type StringValue string

// ListValue represents an immutable filterlang list.
type ListValue struct{ elements []Value }

// TupleValue represents an immutable fixed-length filterlang tuple.
type TupleValue struct{ elements []Value }

// DictItem pairs one immutable key and value in a DictValue.
type DictItem struct{ Key, Value Value }

// DictValue represents an immutable ordered filterlang dict with str or int keys.
type DictValue struct {
	items []DictItem
	index map[Value]int
}

// HostValue wraps a HostObject as an immutable Value.
type HostValue struct{ Object HostObject }

// NewList returns an immutable ListValue containing a copy of elements.
func NewList(elements ...Value) *ListValue { return &ListValue{elements: slices.Clone(elements)} }

// NewTuple returns an immutable TupleValue containing a copy of elements.
func NewTuple(elements ...Value) *TupleValue { return &TupleValue{elements: slices.Clone(elements)} }

// NewDict returns an immutable DictValue from items, rejecting keys other than
// str or int. Later entries with an existing key replace the value in place.
func NewDict(items ...DictItem) (*DictValue, error) {
	dict := &DictValue{
		items: make([]DictItem, 0, len(items)),
		index: make(map[Value]int, len(items)),
	}
	for _, item := range items {
		if !isDictKey(item.Key) {
			return nil, fmt.Errorf("dict key must be str or int, got %s", valueTypeName(item.Key))
		}
		if existing, found := dict.index[item.Key]; found {
			dict.items[existing].Value = item.Value
			continue
		}
		dict.index[item.Key] = len(dict.items)
		dict.items = append(dict.items, item)
	}
	return dict, nil
}

func (NoneValue) TypeName() string       { return "None" }
func (NoneValue) String() string         { return "None" }
func (NoneValue) Equal(other Value) bool { _, ok := other.(NoneValue); return ok }

func (BoolValue) TypeName() string { return "bool" }
func (b BoolValue) String() string {
	if b {
		return "True"
	}
	return "False"
}
func (b BoolValue) Equal(other Value) bool {
	otherBool, ok := other.(BoolValue)
	return ok && b == otherBool
}

func (IntValue) TypeName() string { return "int" }
func (i IntValue) String() string { return strconv.FormatInt(int64(i), 10) }
func (i IntValue) Equal(other Value) bool {
	otherInt, ok := other.(IntValue)
	return ok && i == otherInt
}

func (StringValue) TypeName() string { return "str" }
func (s StringValue) String() string { return string(s) }
func (s StringValue) Equal(other Value) bool {
	otherString, ok := other.(StringValue)
	return ok && s == otherString
}

func (*ListValue) TypeName() string             { return "list" }
func (l *ListValue) Len() int                   { return len(l.elements) }
func (l *ListValue) At(index int) (Value, bool) { return sequenceAt(l.elements, index) }
func (l *ListValue) Elements() []Value          { return slices.Clone(l.elements) }
func (l *ListValue) String() string             { return "[" + formatValueSequence(l.elements) + "]" }
func (l *ListValue) Equal(other Value) bool {
	otherList, ok := other.(*ListValue)
	return ok && equalValueSlices(l.elements, otherList.elements)
}

func (*TupleValue) TypeName() string             { return "tuple" }
func (t *TupleValue) Len() int                   { return len(t.elements) }
func (t *TupleValue) At(index int) (Value, bool) { return sequenceAt(t.elements, index) }
func (t *TupleValue) Elements() []Value          { return slices.Clone(t.elements) }
func (t *TupleValue) String() string             { return "(" + formatValueSequence(t.elements) + ")" }
func (t *TupleValue) Equal(other Value) bool {
	otherTuple, ok := other.(*TupleValue)
	return ok && equalValueSlices(t.elements, otherTuple.elements)
}

func (*DictValue) TypeName() string    { return "dict" }
func (d *DictValue) Len() int          { return len(d.items) }
func (d *DictValue) Items() []DictItem { return slices.Clone(d.items) }
func (d *DictValue) Get(key Value) (Value, bool) {
	if !isDictKey(key) {
		return nil, false
	}
	position, found := d.index[key]
	if !found {
		return nil, false
	}
	return d.items[position].Value, true
}
func (d *DictValue) String() string {
	parts := make([]string, len(d.items))
	for i, item := range d.items {
		parts[i] = formatValueRepr(item.Key) + ": " + formatValueRepr(item.Value)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
func (d *DictValue) Equal(other Value) bool {
	otherDict, ok := other.(*DictValue)
	if !ok || len(d.items) != len(otherDict.items) {
		return false
	}
	for _, item := range d.items {
		if otherValue, found := otherDict.Get(item.Key); !found || !valuesEqual(item.Value, otherValue) {
			return false
		}
	}
	return true
}

func (h HostValue) TypeName() string {
	if h.Object == nil {
		return "host"
	}
	return h.Object.TypeName()
}
func (h HostValue) String() string {
	if h.Object == nil {
		return "<nil host>"
	}
	return h.Object.String()
}
func (h HostValue) Equal(other Value) bool {
	otherHost, ok := other.(HostValue)
	if !ok {
		return false
	}
	if h.Object == nil || otherHost.Object == nil {
		return h.Object == otherHost.Object
	}
	equatable, ok := h.Object.(interface{ Equal(HostObject) bool })
	return ok && equatable.Equal(otherHost.Object)
}

func (NoneValue) filterValue()   {}
func (BoolValue) filterValue()   {}
func (IntValue) filterValue()    {}
func (StringValue) filterValue() {}
func (*ListValue) filterValue()  {}
func (*TupleValue) filterValue() {}
func (*DictValue) filterValue()  {}
func (HostValue) filterValue()   {}

// Reference unexported marker methods directly because ap's unused analyzer
// does not recognize unexported interface-satisfaction methods.
var (
	_ = NoneValue.filterValue
	_ = BoolValue.filterValue
	_ = IntValue.filterValue
	_ = StringValue.filterValue
	_ = (*ListValue).filterValue
	_ = (*TupleValue).filterValue
	_ = (*DictValue).filterValue
	_ = HostValue.filterValue
)

func isDictKey(value Value) bool {
	switch value.(type) {
	case StringValue, IntValue:
		return true
	default:
		return false
	}
}

func sequenceAt(elements []Value, index int) (Value, bool) {
	if index < 0 || index >= len(elements) {
		return nil, false
	}
	return elements[index], true
}

func valueTypeName(value Value) string {
	if value == nil {
		return "<nil>"
	}
	return value.TypeName()
}

func valuesEqual(left, right Value) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.Equal(right)
}

func equalValueSlices(left, right []Value) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !valuesEqual(left[i], right[i]) {
			return false
		}
	}
	return true
}

func formatValueSequence(values []Value) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = formatValueRepr(value)
	}
	return strings.Join(parts, ", ")
}

func formatValueRepr(value Value) string {
	if value == nil {
		return "<nil>"
	}
	if text, ok := value.(StringValue); ok {
		return strconv.Quote(string(text))
	}
	return value.String()
}
