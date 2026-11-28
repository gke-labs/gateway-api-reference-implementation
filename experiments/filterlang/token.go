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

import "fmt"

// TokenKind identifies the lexical category of a Token.
type TokenKind string

const (
	TokenInvalid TokenKind = ""
	TokenEOF     TokenKind = "EOF"
	TokenNewline TokenKind = "NEWLINE"
	TokenIndent  TokenKind = "INDENT"
	TokenDedent  TokenKind = "DEDENT"

	TokenIdentifier   TokenKind = "IDENTIFIER"
	TokenInt          TokenKind = "INT"
	TokenString       TokenKind = "STRING"
	TokenFStringStart TokenKind = "FSTRING_START"
	TokenFStringText  TokenKind = "FSTRING_TEXT"
	TokenFStringEnd   TokenKind = "FSTRING_END"

	// Reserved keywords.
	TokenAnd      TokenKind = "and"
	TokenBreak    TokenKind = "break"
	TokenContinue TokenKind = "continue"
	TokenDef      TokenKind = "def"
	TokenElif     TokenKind = "elif"
	TokenElse     TokenKind = "else"
	TokenFalse    TokenKind = "False"
	TokenFor      TokenKind = "for"
	TokenIf       TokenKind = "if"
	TokenIn       TokenKind = "in"
	TokenIs       TokenKind = "is"
	TokenNone     TokenKind = "None"
	TokenNot      TokenKind = "not"
	TokenOr       TokenKind = "or"
	TokenPass     TokenKind = "pass"
	TokenReturn   TokenKind = "return"
	TokenTrue     TokenKind = "True"
	TokenWhile    TokenKind = "while"

	// Operators and delimiters.
	TokenPlus             TokenKind = "+"
	TokenMinus            TokenKind = "-"
	TokenStar             TokenKind = "*"
	TokenDoubleSlash      TokenKind = "//"
	TokenPercent          TokenKind = "%"
	TokenAssign           TokenKind = "="
	TokenEqual            TokenKind = "=="
	TokenNotEqual         TokenKind = "!="
	TokenLess             TokenKind = "<"
	TokenLessEqual        TokenKind = "<="
	TokenGreater          TokenKind = ">"
	TokenGreaterEqual     TokenKind = ">="
	TokenColon            TokenKind = ":"
	TokenComma            TokenKind = ","
	TokenDot              TokenKind = "."
	TokenArrow            TokenKind = "->"
	TokenPipe             TokenKind = "|"
	TokenLeftParenthesis  TokenKind = "("
	TokenRightParenthesis TokenKind = ")"
	TokenLeftBracket      TokenKind = "["
	TokenRightBracket     TokenKind = "]"
	TokenLeftBrace        TokenKind = "{"
	TokenRightBrace       TokenKind = "}"
)

var keywords = map[string]TokenKind{
	"and": TokenAnd, "break": TokenBreak, "continue": TokenContinue,
	"def": TokenDef, "elif": TokenElif, "else": TokenElse,
	"False": TokenFalse, "for": TokenFor, "if": TokenIf,
	"in": TokenIn, "is": TokenIs, "None": TokenNone,
	"not": TokenNot, "or": TokenOr, "pass": TokenPass,
	"return": TokenReturn, "True": TokenTrue, "while": TokenWhile,
}

// String returns the display name of k.
func (k TokenKind) String() string {
	if k == TokenInvalid {
		return "INVALID"
	}
	return string(k)
}

// IsKeyword reports whether k is a reserved filterlang keyword.
func (k TokenKind) IsKeyword() bool {
	_, ok := keywords[string(k)]
	return ok
}

// LookupKeyword maps a reserved keyword string to its TokenKind.
// It returns TokenInvalid and false when identifier is not a keyword.
func LookupKeyword(identifier string) (TokenKind, bool) {
	kind, ok := keywords[identifier]
	return kind, ok
}

// Token is a lexical token with its kind, literal text, and source span.
type Token struct {
	Kind    TokenKind
	Literal string
	Span    Span
}

// String formats t for diagnostics and debugging.
func (t Token) String() string {
	name := t.Kind.String()
	if t.Literal == "" || t.Literal == name {
		return name
	}
	return fmt.Sprintf("%s(%q)", name, t.Literal)
}
