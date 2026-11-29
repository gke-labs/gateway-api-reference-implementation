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
	"strconv"
	"strings"
	"unicode/utf8"
)

// Diagnostic describes a compile-time error with its source span and optional hint.
type Diagnostic struct {
	Span    Span
	Message string
	Hint    string
}

// Format renders d with sourceName, the offending source line, a caret
// underline covering d.Span, and an optional corrective hint.
func (d Diagnostic) Format(sourceName, source string) string {
	var builder strings.Builder
	if d.Span.IsValid() || sourceName != "" {
		fmt.Fprintf(&builder, "%s: %s", d.Span.FormatLocation(sourceName), d.Message)
	} else {
		builder.WriteString(d.Message)
	}

	if d.Span.IsValid() && source != "" {
		if sourceLine, ok := sourceLineAt(source, d.Span.Start.Line); ok {
			lineNumber := strconv.Itoa(d.Span.Start.Line)
			gutterPadding := strings.Repeat(" ", len(lineNumber))
			prefix, carets := caretUnderline(sourceLine, d.Span)
			builder.WriteByte('\n')
			fmt.Fprintf(&builder, "  %s | %s", lineNumber, sourceLine)
			builder.WriteByte('\n')
			fmt.Fprintf(&builder, "  %s | %s%s", gutterPadding, prefix, carets)
		}
	}

	if d.Hint != "" {
		builder.WriteByte('\n')
		fmt.Fprintf(&builder, "  hint: %s", d.Hint)
	}
	return builder.String()
}

// FormatError formats err as a caret diagnostic when it carries a source span.
func FormatError(sourceName, source string, err error) string {
	if err == nil {
		return ""
	}
	var typeError *TypeError
	if errors.As(err, &typeError) {
		return typeError.Format(sourceName, source)
	}
	if sourceName != "" {
		return fmt.Sprintf("%s: %s", sourceName, err.Error())
	}
	return err.Error()
}

func sourceLineAt(source string, lineNumber int) (string, bool) {
	if lineNumber < 1 {
		return "", false
	}
	currentLine := 1
	remaining := source
	for {
		newlineIndex := strings.IndexByte(remaining, '\n')
		var line string
		if newlineIndex < 0 {
			line = remaining
		} else {
			line = remaining[:newlineIndex]
		}
		if currentLine == lineNumber {
			return strings.TrimSuffix(line, "\r"), true
		}
		if newlineIndex < 0 {
			return "", false
		}
		remaining = remaining[newlineIndex+1:]
		currentLine++
	}
}

func caretUnderline(sourceLine string, span Span) (string, string) {
	lineRunes := utf8.RuneCountInString(sourceLine)
	startColumn := min(max(span.Start.Column, 1), lineRunes+1)

	var prefix strings.Builder
	column := 1
	for _, character := range sourceLine {
		if column >= startColumn {
			break
		}
		if character == '\t' {
			prefix.WriteByte('\t')
		} else {
			prefix.WriteByte(' ')
		}
		column++
	}

	width := 1
	if span.End.Line == span.Start.Line {
		endColumn := min(max(span.End.Column, startColumn), lineRunes+1)
		width = max(1, endColumn-startColumn)
	} else {
		width = max(1, lineRunes-(startColumn-1))
	}
	return prefix.String(), strings.Repeat("^", width)
}
