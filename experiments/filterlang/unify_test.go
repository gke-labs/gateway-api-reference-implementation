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
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func TestNormalizeFlatNullability(t *testing.T) {
	unifier := filterlang.NewUnifier()
	nestedString := &filterlang.Nullable{Inner: &filterlang.Nullable{Inner: filterlang.TypeString}}
	nestedNone := &filterlang.Nullable{Inner: filterlang.TypeNone}
	listWithNested := &filterlang.List{Element: nestedString}
	nullableListOfNullable := &filterlang.Nullable{
		Inner: &filterlang.List{Element: &filterlang.Nullable{Inner: filterlang.TypeString}},
	}

	cases := []struct {
		target filterlang.Type
		want   string
	}{
		{nestedString, "str | None"},
		{nestedNone, "None"},
		{unifier.MakeNullable(filterlang.TypeNone), "None"},
		{unifier.MakeNullable(nestedString), "str | None"},
		{listWithNested, "list[str | None]"},
		{nullableListOfNullable, "list[str | None] | None"},
	}

	for _, testCase := range cases {
		if got := unifier.Normalize(testCase.target).String(); got != testCase.want {
			t.Errorf("Normalize(%v) = %q, want %q", testCase.target, got, testCase.want)
		}
	}

	// Constraining ?t in ?t | None rejects None and T | None, including across aliases.
	inner := unifier.FreshVariable()
	alias := unifier.FreshVariable()
	wrapped := unifier.FreshVariable()
	if err := unifier.Unify(wrapped, &filterlang.Nullable{Inner: inner}); err != nil {
		t.Fatalf("Unify(wrapped, ?inner | None) unexpected error: %v", err)
	}
	if err := unifier.Unify(inner, alias); err != nil {
		t.Fatalf("Unify(inner, alias) unexpected error: %v", err)
	}
	if err := unifier.Unify(alias, filterlang.TypeNone); err == nil {
		t.Error("Unify(alias, None) succeeded, want non-nullable error")
	}
	if err := unifier.Unify(alias, &filterlang.Nullable{Inner: filterlang.TypeString}); err == nil {
		t.Error("Unify(alias, str | None) succeeded, want non-nullable error")
	}
	if err := unifier.Unify(alias, filterlang.TypeString); err != nil {
		t.Fatalf("Unify(alias, str) unexpected error: %v", err)
	}
	if got := unifier.Normalize(wrapped).String(); got != "str | None" {
		t.Errorf("Normalize(wrapped) = %q, want %q", got, "str | None")
	}

	// Flattening also handles variables that were already bound to None or T | None.
	boundNone := unifier.FreshVariable()
	boundNullable := unifier.FreshVariable()
	if err := unifier.Unify(boundNone, filterlang.TypeNone); err != nil {
		t.Fatalf("Unify(boundNone, None) unexpected error: %v", err)
	}
	if err := unifier.Unify(boundNullable, &filterlang.Nullable{Inner: filterlang.TypeInt}); err != nil {
		t.Fatalf("Unify(boundNullable, int | None) unexpected error: %v", err)
	}
	if got := unifier.MakeNullable(boundNone).String(); got != "None" {
		t.Errorf("MakeNullable(boundNone) = %q, want %q", got, "None")
	}
	if got := unifier.MakeNullable(boundNullable).String(); got != "int | None" {
		t.Errorf("MakeNullable(boundNullable) = %q, want %q", got, "int | None")
	}
}

func TestUnifyAndOccursCheck(t *testing.T) {
	t.Run("composites and self unification", func(t *testing.T) {
		unifier := filterlang.NewUnifier()
		element := unifier.FreshVariable()
		key := unifier.FreshVariable()
		returnType := unifier.FreshVariable()

		if err := unifier.Unify(element, element); err != nil {
			t.Fatalf("self Unify failed: %v", err)
		}
		left := &filterlang.Function{
			Parameters: []filterlang.Type{
				&filterlang.List{Element: element},
				&filterlang.Dict{Key: key, Value: &filterlang.Nullable{Inner: element}},
			},
			Return: &filterlang.Tuple{Elements: []filterlang.Type{key, returnType}},
		}
		right := &filterlang.Function{
			Parameters: []filterlang.Type{
				&filterlang.List{Element: filterlang.TypeString},
				&filterlang.Dict{Key: filterlang.TypeInt, Value: &filterlang.Nullable{Inner: filterlang.TypeString}},
			},
			Return: &filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeInt, filterlang.TypeAction}},
		}
		if err := unifier.Unify(left, right); err != nil {
			t.Fatalf("Unify(left, right) unexpected error: %v", err)
		}
		if got := unifier.Normalize(returnType); got != filterlang.TypeAction {
			t.Errorf("Normalize(returnType) = %v, want Action", got)
		}
	})

	t.Run("occurs check", func(t *testing.T) {
		cases := []struct {
			name  string
			build func(*filterlang.Unifier) (filterlang.Type, filterlang.Type)
		}{
			{
				name: "list cycle",
				build: func(unifier *filterlang.Unifier) (filterlang.Type, filterlang.Type) {
					variable := unifier.FreshVariable()
					return variable, &filterlang.List{Element: variable}
				},
			},
			{
				name: "dict cycle",
				build: func(unifier *filterlang.Unifier) (filterlang.Type, filterlang.Type) {
					variable := unifier.FreshVariable()
					return variable, &filterlang.Dict{Key: filterlang.TypeString, Value: variable}
				},
			},
			{
				name: "function cycle",
				build: func(unifier *filterlang.Unifier) (filterlang.Type, filterlang.Type) {
					variable := unifier.FreshVariable()
					return variable, &filterlang.Function{Parameters: []filterlang.Type{variable}, Return: filterlang.TypeInt}
				},
			},
			{
				name: "nullable cycle",
				build: func(unifier *filterlang.Unifier) (filterlang.Type, filterlang.Type) {
					variable := unifier.FreshVariable()
					return variable, &filterlang.Nullable{Inner: variable}
				},
			},
			{
				name: "indirect cycle",
				build: func(unifier *filterlang.Unifier) (filterlang.Type, filterlang.Type) {
					first := unifier.FreshVariable()
					second := unifier.FreshVariable()
					if err := unifier.Unify(first, &filterlang.List{Element: second}); err != nil {
						t.Fatalf("setup Unify failed: %v", err)
					}
					return second, &filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeString, first}}
				},
			},
		}

		for _, testCase := range cases {
			t.Run(testCase.name, func(t *testing.T) {
				unifier := filterlang.NewUnifier()
				left, right := testCase.build(unifier)
				err := unifier.Unify(left, right)
				if err == nil {
					t.Fatalf("Unify(%v, %v) succeeded, want infinite type error", left, right)
				}
				if !strings.Contains(err.Error(), "infinite type") {
					t.Errorf("Unify error = %q, want infinite type message", err.Error())
				}
			})
		}
	})

	t.Run("mismatches and rollback", func(t *testing.T) {
		unifier := filterlang.NewUnifier()
		variable := unifier.FreshVariable()

		mismatches := [][2]filterlang.Type{
			{filterlang.TypeInt, filterlang.TypeString},
			{filterlang.TypeString, &filterlang.Nullable{Inner: filterlang.TypeString}},
			{filterlang.TypeNone, &filterlang.Nullable{Inner: filterlang.TypeString}},
			{filterlang.TypeNone, &filterlang.Nullable{Inner: unifier.FreshVariable()}},
			{
				&filterlang.Tuple{Elements: []filterlang.Type{variable, filterlang.TypeInt}},
				&filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeString, filterlang.TypeBool}},
			},
			{
				&filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeInt, filterlang.TypeInt}},
				&filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeInt, filterlang.TypeInt, filterlang.TypeInt}},
			},
			{
				&filterlang.Function{Parameters: []filterlang.Type{filterlang.TypeInt}, Return: filterlang.TypeAction},
				&filterlang.Function{Parameters: nil, Return: filterlang.TypeAction},
			},
		}
		for _, pair := range mismatches {
			if err := unifier.Unify(pair[0], pair[1]); err == nil {
				t.Errorf("Unify(%v, %v) succeeded, want error", pair[0], pair[1])
			}
		}
		// Failed tuple unification must not leave variable bound to str.
		if got := unifier.Normalize(variable).String(); got != variable.String() {
			t.Errorf("variable bound after failed Unify: got %q, want %q", got, variable.String())
		}
	})
}

func TestJoin(t *testing.T) {
	nullableString := &filterlang.Nullable{Inner: filterlang.TypeString}
	nullableInt := &filterlang.Nullable{Inner: filterlang.TypeInt}

	cases := []struct {
		left, right filterlang.Type
		want        string
		wantErr     bool
	}{
		{filterlang.TypeNone, filterlang.TypeNone, "None", false},
		{filterlang.TypeString, filterlang.TypeString, "str", false},
		{filterlang.TypeString, filterlang.TypeNone, "str | None", false},
		{filterlang.TypeNone, filterlang.TypeString, "str | None", false},
		{filterlang.TypeString, nullableString, "str | None", false},
		{nullableString, filterlang.TypeString, "str | None", false},
		{nullableString, nullableString, "str | None", false},
		{filterlang.TypeNone, nullableString, "str | None", false},
		{nullableString, filterlang.TypeNone, "str | None", false},
		{filterlang.TypeInt, filterlang.TypeString, "", true},
		{nullableInt, filterlang.TypeString, "", true},
		{nullableInt, nullableString, "", true},
		{
			&filterlang.List{Element: filterlang.TypeString},
			&filterlang.List{Element: nullableString},
			"",
			true,
		},
	}

	for _, testCase := range cases {
		unifier := filterlang.NewUnifier()
		got, err := unifier.Join(testCase.left, testCase.right)
		if testCase.wantErr {
			if err == nil {
				t.Errorf("Join(%v, %v) = %v, want error", testCase.left, testCase.right, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("Join(%v, %v) unexpected error: %v", testCase.left, testCase.right, err)
			continue
		}
		if got.String() != testCase.want {
			t.Errorf("Join(%v, %v) = %q, want %q", testCase.left, testCase.right, got.String(), testCase.want)
		}
	}

	// Joining an unconstrained variable with None constrains it non-nullable.
	unifier := filterlang.NewUnifier()
	variable := unifier.FreshVariable()
	joined, err := unifier.Join(variable, filterlang.TypeNone)
	if err != nil {
		t.Fatalf("Join(?a, None) unexpected error: %v", err)
	}
	if err := unifier.Unify(variable, filterlang.TypeNone); err == nil {
		t.Error("Unify(?a, None) after Join(?a, None) succeeded, want error")
	}
	if err := unifier.Unify(variable, filterlang.TypeString); err != nil {
		t.Fatalf("Unify(?a, str) unexpected error: %v", err)
	}
	if got := unifier.Normalize(joined).String(); got != "str | None" {
		t.Errorf("Normalize(joined) = %q, want %q", got, "str | None")
	}

	// Joining str | None with an unconstrained variable keeps the variable non-nullable.
	other := unifier.FreshVariable()
	joined, err = unifier.Join(nullableString, other)
	if err != nil {
		t.Fatalf("Join(str | None, ?b) unexpected error: %v", err)
	}
	if got := joined.String(); got != "str | None" {
		t.Errorf("Join(str | None, ?b) = %q, want %q", got, "str | None")
	}
	if got := unifier.Normalize(other); got != filterlang.TypeString {
		t.Errorf("Normalize(?b) = %v, want str", got)
	}
}

func TestAssign(t *testing.T) {
	nullableString := &filterlang.Nullable{Inner: filterlang.TypeString}
	nullableInt := &filterlang.Nullable{Inner: filterlang.TypeInt}

	cases := []struct {
		source, target filterlang.Type
		wantErr        bool
	}{
		{filterlang.TypeNone, nullableString, false},
		{filterlang.TypeString, nullableString, false},
		{nullableString, nullableString, false},
		{filterlang.TypeInt, nullableString, true},
		{nullableInt, nullableString, true},
		{filterlang.TypeString, filterlang.TypeString, false},
		{filterlang.TypeNone, filterlang.TypeString, true},
		{nullableString, filterlang.TypeString, true},
		{filterlang.TypeNone, filterlang.TypeNone, false},
		{filterlang.TypeString, filterlang.TypeNone, true},
		{
			&filterlang.List{Element: filterlang.TypeString},
			&filterlang.List{Element: nullableString},
			true,
		},
	}

	for _, testCase := range cases {
		unifier := filterlang.NewUnifier()
		err := unifier.Assign(testCase.source, testCase.target)
		if (err != nil) != testCase.wantErr {
			t.Errorf("Assign(%v, %v) err = %v, wantErr %v", testCase.source, testCase.target, err, testCase.wantErr)
		}
	}

	// Assigning None to ?a | None succeeds without binding ?a, while keeping ?a non-nullable.
	unifier := filterlang.NewUnifier()
	inner := unifier.FreshVariable()
	if err := unifier.Assign(filterlang.TypeNone, &filterlang.Nullable{Inner: inner}); err != nil {
		t.Fatalf("Assign(None, ?a | None) unexpected error: %v", err)
	}
	if err := unifier.Assign(filterlang.TypeNone, inner); err == nil {
		t.Error("Assign(None, ?a) succeeded, want non-nullable error")
	}
	if err := unifier.Assign(filterlang.TypeString, inner); err != nil {
		t.Fatalf("Assign(str, ?a) unexpected error: %v", err)
	}
	if got := unifier.Normalize(inner); got != filterlang.TypeString {
		t.Errorf("Normalize(?a) = %v, want str", got)
	}

	// An unconstrained source variable widens to T | None; a non-nullable one stays T.
	unconstrained := unifier.FreshVariable()
	if err := unifier.Assign(unconstrained, nullableString); err != nil {
		t.Fatalf("Assign(?u, str | None) unexpected error: %v", err)
	}
	if got := unifier.Normalize(unconstrained).String(); got != "str | None" {
		t.Errorf("Normalize(?u) = %q, want %q", got, "str | None")
	}

	narrowed := unifier.FreshVariable()
	_ = unifier.MakeNullable(narrowed)
	if err := unifier.Assign(narrowed, nullableString); err != nil {
		t.Fatalf("Assign(non-null ?n, str | None) unexpected error: %v", err)
	}
	if got := unifier.Normalize(narrowed); got != filterlang.TypeString {
		t.Errorf("Normalize(?n) = %v, want str", got)
	}

	// T is assignable to T | None for a shared type variable.
	shared := unifier.FreshVariable()
	if err := unifier.Assign(shared, &filterlang.Nullable{Inner: shared}); err != nil {
		t.Errorf("Assign(?s, ?s | None) unexpected error: %v", err)
	}
}

func TestPolymorphicScheme(t *testing.T) {
	unifier := filterlang.NewUnifier()

	// Model unwrap_or(value, fallback): value is ?a | None, narrowed to ?a; return is join(?a, ?b).
	valueInner := unifier.FreshVariable()
	fallback := unifier.FreshVariable()
	valueParameter := unifier.MakeNullable(valueInner)
	returnType, err := unifier.Join(valueInner, fallback)
	if err != nil {
		t.Fatalf("Join(valueInner, fallback) unexpected error: %v", err)
	}
	unwrapOr := unifier.Generalize(&filterlang.Function{
		Parameters: []filterlang.Type{valueParameter, fallback},
		Return:     returnType,
	}, nil)

	// Instantiate independently at str and int.
	stringInstance := unifier.Instantiate(unwrapOr).(*filterlang.Function)
	if err := unifier.Assign(&filterlang.Nullable{Inner: filterlang.TypeString}, stringInstance.Parameters[0]); err != nil {
		t.Fatalf("str arg0 failed: %v", err)
	}
	if err := unifier.Assign(filterlang.TypeString, stringInstance.Parameters[1]); err != nil {
		t.Fatalf("str arg1 failed: %v", err)
	}
	if got := unifier.Normalize(stringInstance.Return); got != filterlang.TypeString {
		t.Errorf("stringInstance.Return = %v, want str", got)
	}

	intInstance := unifier.Instantiate(unwrapOr).(*filterlang.Function)
	if err := unifier.Assign(filterlang.TypeNone, intInstance.Parameters[0]); err != nil {
		t.Fatalf("None arg0 failed: %v", err)
	}
	if err := unifier.Assign(filterlang.TypeInt, intInstance.Parameters[1]); err != nil {
		t.Fatalf("int arg1 failed: %v", err)
	}
	if got := unifier.Normalize(intInstance.Return); got != filterlang.TypeInt {
		t.Errorf("intInstance.Return = %v, want int", got)
	}

	// Non-nullable constraint on the quantified variable rejects unwrap_or(None, None).
	invalidInstance := unifier.Instantiate(unwrapOr).(*filterlang.Function)
	if err := unifier.Assign(filterlang.TypeNone, invalidInstance.Parameters[0]); err != nil {
		t.Fatalf("invalidInstance arg0 failed: %v", err)
	}
	if err := unifier.Assign(filterlang.TypeNone, invalidInstance.Parameters[1]); err == nil {
		t.Error("Assign(None, non-null fallback) succeeded, want error")
	}

	// Generalize does not quantify variables referenced by the outer environment.
	outer := unifier.FreshVariable()
	outerAlias := unifier.FreshVariable()
	if err := unifier.Unify(outer, outerAlias); err != nil {
		t.Fatalf("Unify(outer, outerAlias) failed: %v", err)
	}
	local := unifier.FreshVariable()
	monomorphicOuter := unifier.Generalize(
		&filterlang.Function{Parameters: []filterlang.Type{outerAlias, local}, Return: local},
		unifier.FreeVariables(outer),
	)
	if len(monomorphicOuter.Variables) != 1 || monomorphicOuter.Variables[0].ID != local.ID {
		t.Fatalf("Generalize variables = %+v, want only %v", monomorphicOuter.Variables, local)
	}
	firstCall := unifier.Instantiate(monomorphicOuter).(*filterlang.Function)
	secondCall := unifier.Instantiate(monomorphicOuter).(*filterlang.Function)
	if err := unifier.Assign(filterlang.TypeRequest, firstCall.Parameters[0]); err != nil {
		t.Fatalf("Assign(Request, firstCall.Parameters[0]) failed: %v", err)
	}
	if got := unifier.Normalize(secondCall.Parameters[0]); got != filterlang.TypeRequest {
		t.Errorf("secondCall.Parameters[0] = %v, want Request", got)
	}
}
