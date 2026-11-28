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

func TestLookupKeyword(t *testing.T) {
	expectedKeywords := map[string]filterlang.TokenKind{
		"and":      filterlang.TokenAnd,
		"break":    filterlang.TokenBreak,
		"continue": filterlang.TokenContinue,
		"def":      filterlang.TokenDef,
		"elif":     filterlang.TokenElif,
		"else":     filterlang.TokenElse,
		"False":    filterlang.TokenFalse,
		"for":      filterlang.TokenFor,
		"if":       filterlang.TokenIf,
		"in":       filterlang.TokenIn,
		"is":       filterlang.TokenIs,
		"None":     filterlang.TokenNone,
		"not":      filterlang.TokenNot,
		"or":       filterlang.TokenOr,
		"pass":     filterlang.TokenPass,
		"return":   filterlang.TokenReturn,
		"True":     filterlang.TokenTrue,
		"while":    filterlang.TokenWhile,
	}

	for text, wantKind := range expectedKeywords {
		gotKind, ok := filterlang.LookupKeyword(text)
		if !ok {
			t.Errorf("LookupKeyword(%q) ok = false, want true", text)
		}
		if gotKind != wantKind {
			t.Errorf("LookupKeyword(%q) = %q, want %q", text, gotKind, wantKind)
		}
		if !gotKind.IsKeyword() {
			t.Errorf("%q.IsKeyword() = false, want true", gotKind)
		}
		if gotKind.String() != text {
			t.Errorf("%q.String() = %q, want %q", gotKind, gotKind.String(), text)
		}
	}

	nonKeywords := []string{
		"",
		"true",
		"false",
		"none",
		"While",
		"IF",
		"str",
		"int",
		"bool",
		"list",
		"dict",
		"tuple",
		"Request",
		"Action",
		"handle",
		"class",
		"try",
		"lambda",
	}

	for _, text := range nonKeywords {
		gotKind, ok := filterlang.LookupKeyword(text)
		if ok {
			t.Errorf("LookupKeyword(%q) = (%q, true), want (TokenInvalid, false)", text, gotKind)
		}
		if gotKind != filterlang.TokenInvalid {
			t.Errorf("LookupKeyword(%q) kind = %q, want TokenInvalid", text, gotKind)
		}
	}
}

func TestTokenKindsAndFormatting(t *testing.T) {
	nonKeywordKinds := []struct {
		kind filterlang.TokenKind
		want string
	}{
		{filterlang.TokenInvalid, "INVALID"},
		{filterlang.TokenEOF, "EOF"},
		{filterlang.TokenNewline, "NEWLINE"},
		{filterlang.TokenIndent, "INDENT"},
		{filterlang.TokenDedent, "DEDENT"},
		{filterlang.TokenIdentifier, "IDENTIFIER"},
		{filterlang.TokenInt, "INT"},
		{filterlang.TokenString, "STRING"},
		{filterlang.TokenFStringStart, "FSTRING_START"},
		{filterlang.TokenFStringText, "FSTRING_TEXT"},
		{filterlang.TokenFStringEnd, "FSTRING_END"},
		{filterlang.TokenPlus, "+"},
		{filterlang.TokenMinus, "-"},
		{filterlang.TokenStar, "*"},
		{filterlang.TokenDoubleSlash, "//"},
		{filterlang.TokenPercent, "%"},
		{filterlang.TokenAssign, "="},
		{filterlang.TokenEqual, "=="},
		{filterlang.TokenNotEqual, "!="},
		{filterlang.TokenLess, "<"},
		{filterlang.TokenLessEqual, "<="},
		{filterlang.TokenGreater, ">"},
		{filterlang.TokenGreaterEqual, ">="},
		{filterlang.TokenColon, ":"},
		{filterlang.TokenComma, ","},
		{filterlang.TokenDot, "."},
		{filterlang.TokenArrow, "->"},
		{filterlang.TokenPipe, "|"},
		{filterlang.TokenLeftParenthesis, "("},
		{filterlang.TokenRightParenthesis, ")"},
		{filterlang.TokenLeftBracket, "["},
		{filterlang.TokenRightBracket, "]"},
		{filterlang.TokenLeftBrace, "{"},
		{filterlang.TokenRightBrace, "}"},
	}

	seen := make(map[string]bool, len(nonKeywordKinds))
	for _, entry := range nonKeywordKinds {
		if entry.kind.IsKeyword() {
			t.Errorf("%q.IsKeyword() = true, want false", entry.kind)
		}
		got := entry.kind.String()
		if got != entry.want {
			t.Errorf("TokenKind(%q).String() = %q, want %q", string(entry.kind), got, entry.want)
		}
		if seen[got] {
			t.Errorf("duplicate token display name %q", got)
		}
		seen[got] = true
	}

	tokenCases := []struct {
		token filterlang.Token
		want  string
	}{
		{filterlang.Token{Kind: filterlang.TokenIdentifier, Literal: "request"}, `IDENTIFIER("request")`},
		{filterlang.Token{Kind: filterlang.TokenInt, Literal: "302"}, `INT("302")`},
		{filterlang.Token{Kind: filterlang.TokenWhile, Literal: "while"}, "while"},
		{filterlang.Token{Kind: filterlang.TokenDoubleSlash, Literal: "//"}, "//"},
		{filterlang.Token{Kind: filterlang.TokenEOF}, "EOF"},
	}

	for _, testCase := range tokenCases {
		if got := testCase.token.String(); got != testCase.want {
			t.Errorf("Token.String() = %q, want %q", got, testCase.want)
		}
	}
}
