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
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

var (
	_ filterlang.Type = filterlang.TypeBool
	_ filterlang.Type = (*filterlang.List)(nil)
	_ filterlang.Type = (*filterlang.Dict)(nil)
	_ filterlang.Type = (*filterlang.Tuple)(nil)
	_ filterlang.Type = (*filterlang.Function)(nil)
	_ filterlang.Type = (*filterlang.Nullable)(nil)
	_ filterlang.Type = (*filterlang.TypeVariable)(nil)
)

func TestTypeString(t *testing.T) {
	cases := []struct {
		target filterlang.Type
		want   string
	}{
		{filterlang.TypeBool, "bool"},
		{filterlang.TypeInt, "int"},
		{filterlang.TypeString, "str"},
		{filterlang.TypeNone, "None"},
		{filterlang.TypeRequest, "Request"},
		{filterlang.TypeRegex, "Regex"},
		{filterlang.TypePathTemplate, "PathTemplate"},
		{filterlang.TypeMatch, "Match"},
		{filterlang.TypeAction, "Action"},
		{&filterlang.List{Element: filterlang.TypeString}, "list[str]"},
		{&filterlang.Dict{Key: filterlang.TypeString, Value: filterlang.TypeInt}, "dict[str, int]"},
		{&filterlang.Tuple{Elements: []filterlang.Type{filterlang.TypeString, filterlang.TypeBool}}, "tuple[str, bool]"},
		{&filterlang.Function{Return: filterlang.TypeAction}, "() -> Action"},
		{
			&filterlang.Function{
				Parameters: []filterlang.Type{filterlang.TypeRequest, &filterlang.Nullable{Inner: filterlang.TypeString}},
				Return:     filterlang.TypeAction,
			},
			"(Request, str | None) -> Action",
		},
		{&filterlang.Nullable{Inner: filterlang.TypeMatch}, "Match | None"},
		{&filterlang.TypeVariable{ID: 0}, "?a"},
		{&filterlang.TypeVariable{ID: 1}, "?b"},
		{&filterlang.TypeVariable{ID: 25}, "?z"},
		{&filterlang.TypeVariable{ID: 26}, "?a1"},
		{&filterlang.TypeVariable{ID: -1}, "?-1"},
	}

	for _, testCase := range cases {
		if got := testCase.target.String(); got != testCase.want {
			t.Errorf("%#v.String() = %q, want %q", testCase.target, got, testCase.want)
		}
	}
}

func TestSubstitute(t *testing.T) {
	firstVariable := &filterlang.TypeVariable{ID: 0}
	secondVariable := &filterlang.TypeVariable{ID: 1}

	cases := []struct {
		name         string
		target       filterlang.Type
		replacements map[int]filterlang.Type
		want         string
	}{
		{
			name:   "flattens nested nullable replacement",
			target: &filterlang.Nullable{Inner: firstVariable},
			replacements: map[int]filterlang.Type{
				0: &filterlang.Nullable{Inner: filterlang.TypeString},
			},
			want: "str | None",
		},
		{
			name:   "flattens none replacement inside nullable",
			target: &filterlang.Nullable{Inner: firstVariable},
			replacements: map[int]filterlang.Type{
				0: filterlang.TypeNone,
			},
			want: "None",
		},
		{
			name: "substitutes composites without chaining replacements",
			target: &filterlang.Function{
				Parameters: []filterlang.Type{
					&filterlang.List{Element: firstVariable},
					&filterlang.Dict{Key: filterlang.TypeString, Value: secondVariable},
				},
				Return: &filterlang.Tuple{Elements: []filterlang.Type{firstVariable, secondVariable}},
			},
			replacements: map[int]filterlang.Type{
				0: secondVariable,
				1: filterlang.TypeInt,
			},
			want: "(list[?b], dict[str, int]) -> tuple[?b, int]",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := filterlang.Substitute(testCase.target, testCase.replacements)
			if got.String() != testCase.want {
				t.Errorf("Substitute() = %q, want %q", got.String(), testCase.want)
			}
		})
	}
}
