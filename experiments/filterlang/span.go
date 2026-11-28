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

// Package filterlang implements an implicitly-typed, statically-typed HTTP
// filter scripting language.
package filterlang

import (
	"cmp"
	"fmt"
)

// Position identifies a 1-based line and column in source text.
type Position struct {
	Line, Column int
}

// IsValid reports whether p holds a 1-based line and column.
func (p Position) IsValid() bool {
	return p.Line >= 1 && p.Column >= 1
}

// String formats p as "line:column", or "<invalid>" when p is not valid.
func (p Position) String() string {
	if !p.IsValid() {
		return "<invalid>"
	}
	return fmt.Sprintf("%d:%d", p.Line, p.Column)
}

func comparePosition(a, b Position) int {
	if lineOrder := cmp.Compare(a.Line, b.Line); lineOrder != 0 {
		return lineOrder
	}
	return cmp.Compare(a.Column, b.Column)
}

// Span identifies a half-open source range [Start, End).
// Start is inclusive, End is exclusive, and a valid span satisfies Start <= End.
type Span struct {
	Start, End Position
}

// IsValid reports whether both endpoints are valid and Start does not follow End.
func (s Span) IsValid() bool {
	return s.Start.IsValid() && s.End.IsValid() && comparePosition(s.Start, s.End) <= 0
}

// String formats s as "line:column" for an empty span, "line:start-end" for a
// single-line span, or "startLine:startColumn-endLine:endColumn" across lines.
func (s Span) String() string {
	if !s.IsValid() {
		return "<invalid>"
	}
	if s.Start == s.End {
		return s.Start.String()
	}
	if s.Start.Line == s.End.Line {
		return fmt.Sprintf("%d:%d-%d", s.Start.Line, s.Start.Column, s.End.Column)
	}
	return fmt.Sprintf("%d:%d-%d:%d", s.Start.Line, s.Start.Column, s.End.Line, s.End.Column)
}

// FormatLocation formats the start position with an optional source identifier
// as "source:line:column" for compile-time diagnostics.
func (s Span) FormatLocation(source string) string {
	if !s.Start.IsValid() {
		if source != "" {
			return source
		}
		return "<invalid>"
	}
	if source == "" {
		return s.Start.String()
	}
	return fmt.Sprintf("%s:%d:%d", source, s.Start.Line, s.Start.Column)
}

// Merge returns the smallest span covering both s and other.
// If only one span is valid, Merge returns that valid span.
func (s Span) Merge(other Span) Span {
	if !s.IsValid() {
		return other
	}
	if !other.IsValid() {
		return s
	}
	start := s.Start
	if comparePosition(other.Start, start) < 0 {
		start = other.Start
	}
	end := s.End
	if comparePosition(other.End, end) > 0 {
		end = other.End
	}
	return Span{Start: start, End: end}
}
