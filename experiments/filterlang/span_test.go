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

func TestPositionValidityAndString(t *testing.T) {
	cases := []struct {
		name      string
		position  filterlang.Position
		wantValid bool
		wantText  string
	}{
		{
			name:      "origin",
			position:  filterlang.Position{Line: 1, Column: 1},
			wantValid: true,
			wantText:  "1:1",
		},
		{
			name:      "later line and column",
			position:  filterlang.Position{Line: 3, Column: 67},
			wantValid: true,
			wantText:  "3:67",
		},
		{
			name:      "zero position",
			position:  filterlang.Position{},
			wantValid: false,
			wantText:  "<invalid>",
		},
		{
			name:      "zero line",
			position:  filterlang.Position{Line: 0, Column: 1},
			wantValid: false,
			wantText:  "<invalid>",
		},
		{
			name:      "zero column",
			position:  filterlang.Position{Line: 1, Column: 0},
			wantValid: false,
			wantText:  "<invalid>",
		},
		{
			name:      "negative coordinates",
			position:  filterlang.Position{Line: -1, Column: 4},
			wantValid: false,
			wantText:  "<invalid>",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := testCase.position.IsValid(); got != testCase.wantValid {
				t.Errorf("IsValid() = %v, want %v", got, testCase.wantValid)
			}
			if got := testCase.position.String(); got != testCase.wantText {
				t.Errorf("String() = %q, want %q", got, testCase.wantText)
			}
		})
	}
}

func TestSpanFormatting(t *testing.T) {
	cases := []struct {
		name      string
		span      filterlang.Span
		wantValid bool
		wantText  string
	}{
		{
			name: "empty span",
			span: filterlang.Span{
				Start: filterlang.Position{Line: 3, Column: 67},
				End:   filterlang.Position{Line: 3, Column: 67},
			},
			wantValid: true,
			wantText:  "3:67",
		},
		{
			name: "single line span",
			span: filterlang.Span{
				Start: filterlang.Position{Line: 3, Column: 67},
				End:   filterlang.Position{Line: 3, Column: 73},
			},
			wantValid: true,
			wantText:  "3:67-73",
		},
		{
			name: "multi line span",
			span: filterlang.Span{
				Start: filterlang.Position{Line: 3, Column: 5},
				End:   filterlang.Position{Line: 5, Column: 12},
			},
			wantValid: true,
			wantText:  "3:5-5:12",
		},
		{
			name:      "zero span",
			span:      filterlang.Span{},
			wantValid: false,
			wantText:  "<invalid>",
		},
		{
			name: "reversed columns on same line",
			span: filterlang.Span{
				Start: filterlang.Position{Line: 3, Column: 10},
				End:   filterlang.Position{Line: 3, Column: 5},
			},
			wantValid: false,
			wantText:  "<invalid>",
		},
		{
			name: "reversed lines",
			span: filterlang.Span{
				Start: filterlang.Position{Line: 5, Column: 1},
				End:   filterlang.Position{Line: 3, Column: 10},
			},
			wantValid: false,
			wantText:  "<invalid>",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := testCase.span.IsValid(); got != testCase.wantValid {
				t.Errorf("IsValid() = %v, want %v", got, testCase.wantValid)
			}
			if got := testCase.span.String(); got != testCase.wantText {
				t.Errorf("String() = %q, want %q", got, testCase.wantText)
			}
		})
	}
}

func TestSpanFormatLocation(t *testing.T) {
	validSpan := filterlang.Span{
		Start: filterlang.Position{Line: 3, Column: 67},
		End:   filterlang.Position{Line: 3, Column: 73},
	}

	cases := []struct {
		name   string
		span   filterlang.Span
		source string
		want   string
	}{
		{
			name:   "with route identifier",
			span:   validSpan,
			source: "HTTPRoute/default/go-k8s-io",
			want:   "HTTPRoute/default/go-k8s-io:3:67",
		},
		{
			name:   "without source identifier",
			span:   validSpan,
			source: "",
			want:   "3:67",
		},
		{
			name:   "invalid span with source identifier",
			span:   filterlang.Span{},
			source: "script.fl",
			want:   "script.fl",
		},
		{
			name:   "invalid span without source identifier",
			span:   filterlang.Span{},
			source: "",
			want:   "<invalid>",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := testCase.span.FormatLocation(testCase.source); got != testCase.want {
				t.Errorf("FormatLocation(%q) = %q, want %q", testCase.source, got, testCase.want)
			}
		})
	}
}

func TestSpanMerge(t *testing.T) {
	first := filterlang.Span{
		Start: filterlang.Position{Line: 2, Column: 5},
		End:   filterlang.Position{Line: 2, Column: 10},
	}
	second := filterlang.Span{
		Start: filterlang.Position{Line: 4, Column: 1},
		End:   filterlang.Position{Line: 4, Column: 8},
	}
	nested := filterlang.Span{
		Start: filterlang.Position{Line: 2, Column: 6},
		End:   filterlang.Position{Line: 2, Column: 8},
	}
	invalid := filterlang.Span{}

	wantCombined := filterlang.Span{Start: first.Start, End: second.End}

	if got := first.Merge(second); got != wantCombined {
		t.Errorf("first.Merge(second) = %v, want %v", got, wantCombined)
	}
	if got := second.Merge(first); got != wantCombined {
		t.Errorf("second.Merge(first) = %v, want %v", got, wantCombined)
	}
	if got := first.Merge(nested); got != first {
		t.Errorf("first.Merge(nested) = %v, want %v", got, first)
	}
	if got := invalid.Merge(first); got != first {
		t.Errorf("invalid.Merge(first) = %v, want %v", got, first)
	}
	if got := first.Merge(invalid); got != first {
		t.Errorf("first.Merge(invalid) = %v, want %v", got, first)
	}
	if got := invalid.Merge(invalid); got.IsValid() {
		t.Errorf("invalid.Merge(invalid) = %v, want invalid span", got)
	}
}
