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

func makeSpan(startLine, startColumn, endLine, endColumn int) filterlang.Span {
	return filterlang.Span{
		Start: filterlang.Position{Line: startLine, Column: startColumn},
		End:   filterlang.Position{Line: endLine, Column: endColumn},
	}
}

func TestPosition(t *testing.T) {
	cases := []struct {
		position  filterlang.Position
		wantValid bool
		wantText  string
	}{
		{filterlang.Position{Line: 1, Column: 1}, true, "1:1"},
		{filterlang.Position{Line: 3, Column: 67}, true, "3:67"},
		{filterlang.Position{}, false, "<invalid>"},
		{filterlang.Position{Line: 0, Column: 1}, false, "<invalid>"},
		{filterlang.Position{Line: 1, Column: 0}, false, "<invalid>"},
		{filterlang.Position{Line: -1, Column: 4}, false, "<invalid>"},
	}

	for _, testCase := range cases {
		if got := testCase.position.IsValid(); got != testCase.wantValid {
			t.Errorf("%+v.IsValid() = %v, want %v", testCase.position, got, testCase.wantValid)
		}
		if got := testCase.position.String(); got != testCase.wantText {
			t.Errorf("%+v.String() = %q, want %q", testCase.position, got, testCase.wantText)
		}
	}
}

func TestSpanString(t *testing.T) {
	cases := []struct {
		span      filterlang.Span
		wantValid bool
		wantText  string
	}{
		{makeSpan(3, 67, 3, 67), true, "3:67"},
		{makeSpan(3, 67, 3, 73), true, "3:67-73"},
		{makeSpan(3, 5, 5, 12), true, "3:5-5:12"},
		{filterlang.Span{}, false, "<invalid>"},
		{makeSpan(3, 10, 3, 5), false, "<invalid>"},
		{makeSpan(5, 1, 3, 10), false, "<invalid>"},
	}

	for _, testCase := range cases {
		if got := testCase.span.IsValid(); got != testCase.wantValid {
			t.Errorf("%+v.IsValid() = %v, want %v", testCase.span, got, testCase.wantValid)
		}
		if got := testCase.span.String(); got != testCase.wantText {
			t.Errorf("%+v.String() = %q, want %q", testCase.span, got, testCase.wantText)
		}
	}
}

func TestSpanFormatLocation(t *testing.T) {
	validSpan := makeSpan(3, 67, 3, 73)
	reversedSpan := makeSpan(3, 10, 3, 5)

	cases := []struct {
		span   filterlang.Span
		source string
		want   string
	}{
		{validSpan, "HTTPRoute/default/go-k8s-io", "HTTPRoute/default/go-k8s-io:3:67"},
		{validSpan, "", "3:67"},
		{filterlang.Span{}, "script.fl", "script.fl"},
		{filterlang.Span{}, "", "<invalid>"},
		{reversedSpan, "script.fl", "script.fl"},
		{reversedSpan, "", "<invalid>"},
	}

	for _, testCase := range cases {
		if got := testCase.span.FormatLocation(testCase.source); got != testCase.want {
			t.Errorf("%+v.FormatLocation(%q) = %q, want %q", testCase.span, testCase.source, got, testCase.want)
		}
	}
}

func TestSpanMerge(t *testing.T) {
	first := makeSpan(2, 5, 2, 10)
	second := makeSpan(4, 1, 4, 8)
	nested := makeSpan(2, 6, 2, 8)
	invalid := filterlang.Span{}
	combined := filterlang.Span{Start: first.Start, End: second.End}

	cases := []struct {
		left, right, want filterlang.Span
	}{
		{first, second, combined},
		{second, first, combined},
		{first, nested, first},
		{invalid, first, first},
		{first, invalid, first},
	}

	for _, testCase := range cases {
		if got := testCase.left.Merge(testCase.right); got != testCase.want {
			t.Errorf("%v.Merge(%v) = %v, want %v", testCase.left, testCase.right, got, testCase.want)
		}
	}
	if got := invalid.Merge(invalid); got.IsValid() {
		t.Errorf("invalid.Merge(invalid) = %v, want invalid span", got)
	}
}
