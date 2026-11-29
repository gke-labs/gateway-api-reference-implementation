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

package filterlang_test

import (
	"fmt"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

type fakeHostObject struct {
	name       string
	attributes map[string]filterlang.Value
}

func (f *fakeHostObject) TypeName() string { return f.name }
func (f *fakeHostObject) String() string   { return "<" + f.name + ">" }

func (f *fakeHostObject) GetAttribute(name string) (filterlang.Value, bool) {
	value, ok := f.attributes[name]
	return value, ok
}

func (f *fakeHostObject) CallMethod(budget *filterlang.Budget, name string, args []filterlang.Value) (filterlang.Value, bool, error) {
	if name != "echo" || len(args) != 1 {
		return nil, false, nil
	}
	text, ok := args[0].(filterlang.StringValue)
	if !ok {
		return nil, true, fmt.Errorf("echo expects str, got %s", args[0].TypeName())
	}
	if err := budget.ChargeScanBytes(len(text)); err != nil {
		return nil, true, err
	}
	if err := budget.AllocString(len(text)); err != nil {
		return nil, true, err
	}
	return text, true, nil
}

func TestValueImmutabilityAndEquality(t *testing.T) {
	// Mutating the input or returned slice must not affect ListValue or TupleValue.
	source := []filterlang.Value{filterlang.IntValue(1), filterlang.StringValue("a")}
	list := filterlang.NewList(source...)
	tuple := filterlang.NewTuple(source...)
	source[0] = filterlang.IntValue(99)
	exported := list.Elements()
	exported[1] = filterlang.StringValue("mutated")

	if got, ok := list.At(0); !ok || !got.Equal(filterlang.IntValue(1)) {
		t.Errorf("list.At(0) = (%v, %v), want (1, true)", got, ok)
	}
	if got, ok := list.At(1); !ok || !got.Equal(filterlang.StringValue("a")) {
		t.Errorf("list.At(1) = (%v, %v), want (a, true)", got, ok)
	}
	if _, ok := list.At(-1); ok {
		t.Error("list.At(-1) succeeded, want out-of-bounds false")
	}
	if got, ok := tuple.At(0); !ok || !got.Equal(filterlang.IntValue(1)) {
		t.Errorf("tuple.At(0) = (%v, %v), want (1, true)", got, ok)
	}
	if list.Equal(tuple) {
		t.Error("list.Equal(tuple) = true, want false")
	}
	if list.String() != `[1, "a"]` || tuple.String() != `(1, "a")` {
		t.Errorf(`String() = %q / %q, want [1, "a"] / (1, "a")`, list.String(), tuple.String())
	}

	// DictValue preserves first-insertion order, distinguishes int vs str keys,
	// compares equal regardless of order, and rejects non-str/int keys.
	dictA, err := filterlang.NewDict(
		filterlang.DictItem{Key: filterlang.StringValue("1"), Value: filterlang.StringValue("first")},
		filterlang.DictItem{Key: filterlang.IntValue(1), Value: filterlang.IntValue(10)},
		filterlang.DictItem{Key: filterlang.StringValue("1"), Value: filterlang.StringValue("updated")},
	)
	if err != nil {
		t.Fatalf("NewDict unexpected error: %v", err)
	}
	if dictA.Len() != 2 {
		t.Fatalf("dictA.Len() = %d, want 2", dictA.Len())
	}
	items := dictA.Items()
	if !items[0].Key.Equal(filterlang.StringValue("1")) || !items[0].Value.Equal(filterlang.StringValue("updated")) {
		t.Errorf(`dictA.Items()[0] = %+v, want ("1", "updated")`, items[0])
	}
	if got, ok := dictA.Get(filterlang.IntValue(1)); !ok || !got.Equal(filterlang.IntValue(10)) {
		t.Errorf("dictA.Get(1) = (%v, %v), want (10, true)", got, ok)
	}
	dictB, err := filterlang.NewDict(
		filterlang.DictItem{Key: filterlang.IntValue(1), Value: filterlang.IntValue(10)},
		filterlang.DictItem{Key: filterlang.StringValue("1"), Value: filterlang.StringValue("updated")},
	)
	if err != nil {
		t.Fatalf("NewDict unexpected error: %v", err)
	}
	if !dictA.Equal(dictB) {
		t.Error("dictA.Equal(dictB) = false, want true for same entries in different order")
	}
	if _, err := filterlang.NewDict(filterlang.DictItem{Key: filterlang.BoolValue(true), Value: filterlang.IntValue(1)}); err == nil {
		t.Error("NewDict with bool key succeeded, want error")
	}

	// Primitives and HostValue formatting and equality.
	if !filterlang.None.Equal(filterlang.NoneValue{}) || filterlang.None.Equal(filterlang.BoolValue(false)) {
		t.Error("None equality mismatch")
	}
	if filterlang.BoolValue(true).String() != "True" || filterlang.BoolValue(false).String() != "False" {
		t.Error("BoolValue.String() mismatch")
	}
	host := filterlang.HostValue{Object: &fakeHostObject{name: "Request"}}
	if host.TypeName() != "Request" || host.String() != "<Request>" {
		t.Errorf("HostValue = (%q, %q), want (Request, <Request>)", host.TypeName(), host.String())
	}
}
