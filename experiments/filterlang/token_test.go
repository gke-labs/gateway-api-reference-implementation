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
	keywordCases := map[string]filterlang.TokenKind{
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

	for text, wantKind := range keywordCases {
		gotKind, ok := filterlang.LookupKeyword(text)
		if !ok || gotKind != wantKind {
			t.Errorf("LookupKeyword(%q) = (%q, %v), want (%q, true)", text, gotKind, ok, wantKind)
		}
	}

	nonKeywords := []string{
		"", "true", "false", "none", "While", "IF",
		"str", "Request", "handle", "class", "lambda",
	}
	for _, text := range nonKeywords {
		if gotKind, ok := filterlang.LookupKeyword(text); ok || gotKind != filterlang.TokenInvalid {
			t.Errorf("LookupKeyword(%q) = (%q, %v), want (TokenInvalid, false)", text, gotKind, ok)
		}
	}
}

func TestTokenString(t *testing.T) {
	if got := filterlang.TokenInvalid.String(); got != "INVALID" {
		t.Errorf("TokenInvalid.String() = %q, want %q", got, "INVALID")
	}

	cases := []struct {
		token filterlang.Token
		want  string
	}{
		{filterlang.Token{Kind: filterlang.TokenIdentifier, Literal: "request"}, `IDENTIFIER("request")`},
		{filterlang.Token{Kind: filterlang.TokenInt, Literal: "302"}, `INT("302")`},
		{filterlang.Token{Kind: filterlang.TokenWhile, Literal: "while"}, "while"},
		{filterlang.Token{Kind: filterlang.TokenDoubleSlash, Literal: "//"}, "//"},
		{filterlang.Token{Kind: filterlang.TokenEOF}, "EOF"},
	}

	for _, testCase := range cases {
		if got := testCase.token.String(); got != testCase.want {
			t.Errorf("Token.String() = %q, want %q", got, testCase.want)
		}
	}
}
