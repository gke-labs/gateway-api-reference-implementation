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
	"unicode/utf8"
)

// DefaultMaxSourceBytes caps lexer input size when LexOptions.MaxSourceBytes is zero or negative.
const DefaultMaxSourceBytes = 64 << 10

// LexOptions configures lexical analysis limits.
type LexOptions struct {
	// MaxSourceBytes caps source length in bytes. Zero or negative uses DefaultMaxSourceBytes.
	MaxSourceBytes int
}

// LexError describes a lexical error with its 1-based source span.
type LexError struct {
	Span    Span
	Message string
}

// Error formats the lexical error as "span: message".
func (e *LexError) Error() string { return fmt.Sprintf("%s: %s", e.Span, e.Message) }

var twoByteTokens = map[[2]byte]TokenKind{
	{'-', '>'}: TokenArrow, {'=', '='}: TokenEqual, {'!', '='}: TokenNotEqual,
	{'<', '='}: TokenLessEqual, {'>', '='}: TokenGreaterEqual, {'/', '/'}: TokenDoubleSlash,
}

var singleByteTokens = map[byte]TokenKind{
	'+': TokenPlus, '-': TokenMinus, '*': TokenStar, '%': TokenPercent,
	'=': TokenAssign, '<': TokenLess, '>': TokenGreater,
	':': TokenColon, ',': TokenComma, '.': TokenDot, '|': TokenPipe,
	'(': TokenLeftParenthesis, ')': TokenRightParenthesis,
	'[': TokenLeftBracket, ']': TokenRightBracket,
	'{': TokenLeftBrace, '}': TokenRightBrace,
}

var stringEscapes = map[rune]byte{
	'n': '\n', 'r': '\r', 't': '\t', '\\': '\\', '"': '"', '\'': '\'',
}

// Lex tokenizes source into a slice of tokens ending with TokenEOF.
func Lex(source string, options LexOptions) ([]Token, error) {
	maxSourceBytes := options.MaxSourceBytes
	if maxSourceBytes <= 0 {
		maxSourceBytes = DefaultMaxSourceBytes
	}
	if len(source) > maxSourceBytes {
		start := Position{Line: 1, Column: 1}
		return nil, &LexError{
			Span:    Span{Start: start, End: start},
			Message: fmt.Sprintf("source length %d bytes exceeds limit of %d bytes", len(source), maxSourceBytes),
		}
	}
	instance := &lexer{
		source: source, line: 1, column: 1, atLineStart: true, indents: []int{0},
	}
	return instance.run()
}

type fstringState struct {
	quote      byte
	start      Position
	braceDepth int
}

type lexer struct {
	source               string
	offset, line, column int
	atLineStart          bool
	indents              []int
	delimiterDepth       int
	fstrings             []fstringState
	tokens               []Token
}

func (l *lexer) run() ([]Token, error) {
	for !l.eof() {
		if l.atLineStart && !l.inDelimiters() {
			if err := l.scanIndentation(); err != nil {
				return nil, err
			}
			if l.eof() || l.atLineStart {
				continue
			}
		}
		if err := l.scanToken(); err != nil {
			return nil, err
		}
	}
	if len(l.fstrings) > 0 {
		open := l.fstrings[len(l.fstrings)-1]
		return nil, l.errorAt(open.start, l.position(), "unterminated f-string literal")
	}

	end := l.position()
	if !l.atLineStart {
		l.emit(TokenNewline, "", end, end)
	}
	for len(l.indents) > 1 {
		l.indents = l.indents[:len(l.indents)-1]
		l.emit(TokenDedent, "", end, end)
	}
	l.emit(TokenEOF, "", end, end)
	return l.tokens, nil
}

func (l *lexer) scanIndentation() error {
	start := l.position()
	indent := 0
	for l.peek(0) == ' ' {
		l.advanceASCII()
		indent++
	}
	if l.peek(0) == '\t' {
		tabStart := l.position()
		l.advanceASCII()
		return l.errorAt(tabStart, l.position(), "tabs are not allowed in indentation")
	}
	if l.peek(0) == '#' {
		if err := l.skipComment(); err != nil {
			return err
		}
	}
	if l.consumeNewline() || l.eof() {
		return nil
	}
	if l.peek(0) == '\r' {
		carriageReturnStart := l.position()
		l.advanceASCII()
		return l.errorAt(carriageReturnStart, l.position(), "unexpected character %q", '\r')
	}

	end := l.position()
	current := l.indents[len(l.indents)-1]
	if indent > current {
		l.indents = append(l.indents, indent)
		l.emit(TokenIndent, "", start, end)
	} else if indent < current {
		for len(l.indents) > 1 && l.indents[len(l.indents)-1] > indent {
			l.indents = l.indents[:len(l.indents)-1]
			l.emit(TokenDedent, "", start, end)
		}
		if l.indents[len(l.indents)-1] != indent {
			return l.errorAt(start, end, "inconsistent dedent to column %d", indent+1)
		}
	}
	l.atLineStart = false
	return nil
}

func (l *lexer) scanToken() error {
	for l.peek(0) == ' ' || l.peek(0) == '\t' {
		l.advanceASCII()
	}
	if l.eof() {
		return nil
	}

	start := l.position()
	current := l.peek(0)
	if current == '#' {
		return l.skipComment()
	}
	if l.consumeNewline() {
		if !l.inDelimiters() {
			l.emit(TokenNewline, "", start, start)
			l.atLineStart = true
		}
		return nil
	}
	if (current == 'r' || current == 'f') && (l.peek(1) == '"' || l.peek(1) == '\'') {
		l.advanceASCII()
		if current == 'r' {
			return l.scanString(start, true)
		}
		quote := l.advanceASCII()
		l.emit(TokenFStringStart, "", start, l.position())
		l.fstrings = append(l.fstrings, fstringState{quote: quote, start: start})
		return l.scanFStringText()
	}
	switch {
	case current == '"' || current == '\'':
		return l.scanString(start, false)
	case isIdentifierStart(current):
		startOffset := l.offset
		for isIdentifierPart(l.peek(0)) {
			l.advanceASCII()
		}
		literal := l.source[startOffset:l.offset]
		kind := TokenIdentifier
		if keyword, ok := LookupKeyword(literal); ok {
			kind = keyword
		}
		l.emit(kind, literal, start, l.position())
		return nil
	case isASCIIDigit(current):
		startOffset := l.offset
		for isASCIIDigit(l.peek(0)) {
			l.advanceASCII()
		}
		l.emit(TokenInt, l.source[startOffset:l.offset], start, l.position())
		return nil
	default:
		return l.scanOperatorOrDelimiter(start)
	}
}

func (l *lexer) scanString(start Position, raw bool) error {
	quote := l.advanceASCII()
	unterminated := "unterminated string literal"
	if raw {
		unterminated = "unterminated raw string literal"
	}
	var builder strings.Builder
	for !l.eof() && !isLineBreak(l.peek(0)) {
		switch current := l.peek(0); current {
		case quote:
			l.advanceASCII()
			l.emit(TokenString, builder.String(), start, l.position())
			return nil
		case '\\':
			if err := l.scanStringBackslash(&builder, start, raw, unterminated); err != nil {
				return err
			}
		default:
			character, err := l.advanceRune()
			if err != nil {
				return err
			}
			builder.WriteRune(character)
		}
	}
	return l.errorAt(start, l.position(), "%s", unterminated)
}

func (l *lexer) scanFStringText() error {
	state := &l.fstrings[len(l.fstrings)-1]
	textStart := l.position()
	var builder strings.Builder
	flushText := func() {
		if builder.Len() > 0 {
			l.emit(TokenFStringText, builder.String(), textStart, l.position())
		}
	}

	for !l.eof() && !isLineBreak(l.peek(0)) {
		switch current := l.peek(0); current {
		case state.quote:
			flushText()
			endStart := l.position()
			l.advanceASCII()
			l.emit(TokenFStringEnd, "", endStart, l.position())
			l.fstrings = l.fstrings[:len(l.fstrings)-1]
			return nil
		case '{', '}':
			if l.peek(1) == current {
				l.advanceASCII()
				l.advanceASCII()
				builder.WriteByte(current)
				continue
			}
			if current == '}' {
				braceStart := l.position()
				l.advanceASCII()
				return l.errorAt(braceStart, l.position(), "single '}' is not allowed in f-string")
			}
			flushText()
			braceStart := l.position()
			l.advanceASCII()
			l.emit(TokenLeftBrace, "{", braceStart, l.position())
			state.braceDepth = 1
			return nil
		case '\\':
			if err := l.scanStringBackslash(&builder, state.start, false, "unterminated f-string literal"); err != nil {
				return err
			}
		default:
			character, err := l.advanceRune()
			if err != nil {
				return err
			}
			builder.WriteRune(character)
		}
	}
	return l.errorAt(state.start, l.position(), "unterminated f-string literal")
}

func (l *lexer) scanStringBackslash(builder *strings.Builder, literalStart Position, raw bool, unterminated string) error {
	escapeStart := l.position()
	l.advanceASCII()
	if l.eof() || isLineBreak(l.peek(0)) {
		return l.errorAt(literalStart, l.position(), "%s", unterminated)
	}
	next, err := l.advanceRune()
	if err != nil {
		return err
	}
	if raw {
		builder.WriteByte('\\')
		builder.WriteRune(next)
		return nil
	}
	escaped, ok := stringEscapes[next]
	if !ok {
		return l.errorAt(escapeStart, l.position(), "unknown escape sequence '\\%c'", next)
	}
	builder.WriteByte(escaped)
	return nil
}

func (l *lexer) scanOperatorOrDelimiter(start Position) error {
	current := l.peek(0)
	if kind, ok := twoByteTokens[[2]byte{current, l.peek(1)}]; ok {
		l.advanceASCII()
		l.advanceASCII()
		l.emit(kind, string(kind), start, l.position())
		return nil
	}
	if kind, ok := singleByteTokens[current]; ok {
		l.advanceASCII()
		l.emit(kind, string(kind), start, l.position())
		switch current {
		case '(', '[':
			l.delimiterDepth++
		case ')', ']':
			l.delimiterDepth = max(0, l.delimiterDepth-1)
		case '{':
			if len(l.fstrings) > 0 {
				l.fstrings[len(l.fstrings)-1].braceDepth++
			} else {
				l.delimiterDepth++
			}
		case '}':
			if len(l.fstrings) > 0 {
				state := &l.fstrings[len(l.fstrings)-1]
				state.braceDepth--
				if state.braceDepth == 0 {
					return l.scanFStringText()
				}
			} else {
				l.delimiterDepth = max(0, l.delimiterDepth-1)
			}
		}
		return nil
	}
	switch current {
	case '/':
		l.advanceASCII()
		return l.errorAt(start, l.position(), "unexpected character '/'; use '//' for integer division")
	case '!':
		l.advanceASCII()
		return l.errorAt(start, l.position(), "unexpected character '!'; use 'not' or '!='")
	case '\\':
		l.advanceASCII()
		if l.eof() || isLineBreak(l.peek(0)) {
			return l.errorAt(start, l.position(), "backslash line continuations are not allowed")
		}
		return l.errorAt(start, l.position(), "unexpected character '\\'")
	default:
		character, err := l.advanceRune()
		if err != nil {
			return err
		}
		return l.errorAt(start, l.position(), "unexpected character %q", character)
	}
}

func (l *lexer) skipComment() error {
	for !l.eof() && !isLineBreak(l.peek(0)) {
		if _, err := l.advanceRune(); err != nil {
			return err
		}
	}
	return nil
}

func (l *lexer) consumeNewline() bool {
	if l.peek(0) == '\r' && l.peek(1) == '\n' {
		l.offset += 2
	} else if l.peek(0) == '\n' {
		l.offset++
	} else {
		return false
	}
	l.line++
	l.column = 1
	return true
}

func (l *lexer) advanceASCII() byte {
	character := l.source[l.offset]
	l.offset++
	l.column++
	return character
}

func (l *lexer) advanceRune() (rune, error) {
	if l.source[l.offset] < utf8.RuneSelf {
		return rune(l.advanceASCII()), nil
	}
	start := l.position()
	character, size := utf8.DecodeRuneInString(l.source[l.offset:])
	l.offset += size
	l.column++
	if character == utf8.RuneError && size == 1 {
		return 0, l.errorAt(start, l.position(), "invalid UTF-8 encoding")
	}
	return character, nil
}

func (l *lexer) inDelimiters() bool { return l.delimiterDepth > 0 || len(l.fstrings) > 0 }
func (l *lexer) eof() bool          { return l.offset >= len(l.source) }
func (l *lexer) position() Position { return Position{Line: l.line, Column: l.column} }

func (l *lexer) peek(delta int) byte {
	if l.offset+delta >= len(l.source) {
		return 0
	}
	return l.source[l.offset+delta]
}

func (l *lexer) emit(kind TokenKind, literal string, start, end Position) {
	l.tokens = append(l.tokens, Token{Kind: kind, Literal: literal, Span: Span{Start: start, End: end}})
}

func (l *lexer) errorAt(start, end Position, format string, args ...any) error {
	return &LexError{Span: Span{Start: start, End: end}, Message: fmt.Sprintf(format, args...)}
}

func isLineBreak(character byte) bool  { return character == '\n' || character == '\r' }
func isASCIIDigit(character byte) bool { return character >= '0' && character <= '9' }
func isIdentifierPart(character byte) bool {
	return isIdentifierStart(character) || isASCIIDigit(character)
}
func isIdentifierStart(character byte) bool {
	return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || character == '_'
}
