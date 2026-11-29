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
	"errors"
	"strings"
	"testing"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
)

func makeToken(kind filterlang.TokenKind, literal string) filterlang.Token {
	return filterlang.Token{Kind: kind, Literal: literal}
}

func makeTokenWithSpan(kind filterlang.TokenKind, literal string, span filterlang.Span) filterlang.Token {
	return filterlang.Token{Kind: kind, Literal: literal, Span: span}
}

func assertTokens(t *testing.T, source string, want []filterlang.Token) {
	t.Helper()
	got, err := filterlang.Lex(source, filterlang.LexOptions{})
	if err != nil {
		t.Fatalf("Lex(%q) unexpected error: %v", source, err)
	}
	if len(got) != len(want) {
		t.Fatalf("Lex(%q) produced %d tokens, want %d\ngot:  %v\nwant: %v", source, len(got), len(want), got, want)
	}
	for i := range want {
		if got[i].Kind != want[i].Kind || got[i].Literal != want[i].Literal {
			t.Errorf("token[%d] = %v, want %v", i, got[i], want[i])
		}
		if want[i].Span.IsValid() && got[i].Span != want[i].Span {
			t.Errorf("token[%d] (%v) span = %v, want %v", i, got[i], got[i].Span, want[i].Span)
		}
		if !got[i].Span.IsValid() {
			t.Errorf("token[%d] (%v) has invalid span %v", i, got[i], got[i].Span)
		}
	}
}

func TestLexEmptyAndComments(t *testing.T) {
	assertTokens(t, "", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenEOF, "", makeSpan(1, 1, 1, 1)),
	})
	assertTokens(t, "\n   \r\n  # comment\n# eof comment", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenEOF, "", makeSpan(4, 14, 4, 14)),
	})
	assertTokens(t, "pass # trailing", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenPass, "pass", makeSpan(1, 1, 1, 5)),
		makeTokenWithSpan(filterlang.TokenNewline, "", makeSpan(1, 16, 1, 16)),
		makeTokenWithSpan(filterlang.TokenEOF, "", makeSpan(1, 16, 1, 16)),
	})
}

func TestLexIndentationAndDedentation(t *testing.T) {
	source := strings.Join([]string{
		"def f(x):",
		"  # comment at mismatched indent is ignored",
		"    if x:",
		"",
		"# comment at column 0 is ignored",
		"        return 1",
		"    return 2",
	}, "\n")

	assertTokens(t, source, []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenDef, "def", makeSpan(1, 1, 1, 4)),
		makeTokenWithSpan(filterlang.TokenIdentifier, "f", makeSpan(1, 5, 1, 6)),
		makeTokenWithSpan(filterlang.TokenLeftParenthesis, "(", makeSpan(1, 6, 1, 7)),
		makeTokenWithSpan(filterlang.TokenIdentifier, "x", makeSpan(1, 7, 1, 8)),
		makeTokenWithSpan(filterlang.TokenRightParenthesis, ")", makeSpan(1, 8, 1, 9)),
		makeTokenWithSpan(filterlang.TokenColon, ":", makeSpan(1, 9, 1, 10)),
		makeTokenWithSpan(filterlang.TokenNewline, "", makeSpan(1, 10, 1, 10)),
		makeTokenWithSpan(filterlang.TokenIndent, "", makeSpan(3, 1, 3, 5)),
		makeTokenWithSpan(filterlang.TokenIf, "if", makeSpan(3, 5, 3, 7)),
		makeTokenWithSpan(filterlang.TokenIdentifier, "x", makeSpan(3, 8, 3, 9)),
		makeTokenWithSpan(filterlang.TokenColon, ":", makeSpan(3, 9, 3, 10)),
		makeTokenWithSpan(filterlang.TokenNewline, "", makeSpan(3, 10, 3, 10)),
		makeTokenWithSpan(filterlang.TokenIndent, "", makeSpan(6, 1, 6, 9)),
		makeTokenWithSpan(filterlang.TokenReturn, "return", makeSpan(6, 9, 6, 15)),
		makeTokenWithSpan(filterlang.TokenInt, "1", makeSpan(6, 16, 6, 17)),
		makeTokenWithSpan(filterlang.TokenNewline, "", makeSpan(6, 17, 6, 17)),
		makeTokenWithSpan(filterlang.TokenDedent, "", makeSpan(7, 1, 7, 5)),
		makeTokenWithSpan(filterlang.TokenReturn, "return", makeSpan(7, 5, 7, 11)),
		makeTokenWithSpan(filterlang.TokenInt, "2", makeSpan(7, 12, 7, 13)),
		makeTokenWithSpan(filterlang.TokenNewline, "", makeSpan(7, 13, 7, 13)),
		makeTokenWithSpan(filterlang.TokenDedent, "", makeSpan(7, 13, 7, 13)),
		makeTokenWithSpan(filterlang.TokenEOF, "", makeSpan(7, 13, 7, 13)),
	})

	// Multiple dedents in a single step back to column 1.
	assertTokens(t, "if a:\n    while b:\n        break\npass\n", []filterlang.Token{
		makeToken(filterlang.TokenIf, "if"), makeToken(filterlang.TokenIdentifier, "a"), makeToken(filterlang.TokenColon, ":"), makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenIndent, ""), makeToken(filterlang.TokenWhile, "while"), makeToken(filterlang.TokenIdentifier, "b"), makeToken(filterlang.TokenColon, ":"), makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenIndent, ""), makeToken(filterlang.TokenBreak, "break"), makeToken(filterlang.TokenNewline, ""),
		makeTokenWithSpan(filterlang.TokenDedent, "", makeSpan(4, 1, 4, 1)),
		makeTokenWithSpan(filterlang.TokenDedent, "", makeSpan(4, 1, 4, 1)),
		makeTokenWithSpan(filterlang.TokenPass, "pass", makeSpan(4, 1, 4, 5)),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})
}

func TestLexMultilineDelimiters(t *testing.T) {
	source := strings.Join([]string{
		"def f():",
		"    items = [",
		"      1, # inside list",
		"",
		"        (2,",
		"            {\"k\": 3},",
		"        ),",
		"    ]",
		"    return items",
	}, "\n")

	assertTokens(t, source, []filterlang.Token{
		makeToken(filterlang.TokenDef, "def"), makeToken(filterlang.TokenIdentifier, "f"), makeToken(filterlang.TokenLeftParenthesis, "("), makeToken(filterlang.TokenRightParenthesis, ")"), makeToken(filterlang.TokenColon, ":"), makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenIndent, ""), makeToken(filterlang.TokenIdentifier, "items"), makeToken(filterlang.TokenAssign, "="),
		makeToken(filterlang.TokenLeftBracket, "["), makeToken(filterlang.TokenInt, "1"), makeToken(filterlang.TokenComma, ","),
		makeToken(filterlang.TokenLeftParenthesis, "("), makeToken(filterlang.TokenInt, "2"), makeToken(filterlang.TokenComma, ","),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenString, "k"), makeToken(filterlang.TokenColon, ":"), makeToken(filterlang.TokenInt, "3"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenComma, ","), makeToken(filterlang.TokenRightParenthesis, ")"), makeToken(filterlang.TokenComma, ","), makeToken(filterlang.TokenRightBracket, "]"),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenReturn, "return"), makeToken(filterlang.TokenIdentifier, "items"),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenDedent, ""), makeToken(filterlang.TokenEOF, ""),
	})
}

func TestLexOperatorsAndKeywords(t *testing.T) {
	source := "+ - * // % = == != < <= > >= : , . -> | ( ) [ ] { }\n" +
		"and break continue def elif else False for if in is None not or pass return True while r f _id1 0 302\n"

	assertTokens(t, source, []filterlang.Token{
		makeToken(filterlang.TokenPlus, "+"), makeToken(filterlang.TokenMinus, "-"), makeToken(filterlang.TokenStar, "*"),
		makeToken(filterlang.TokenDoubleSlash, "//"), makeToken(filterlang.TokenPercent, "%"), makeToken(filterlang.TokenAssign, "="),
		makeToken(filterlang.TokenEqual, "=="), makeToken(filterlang.TokenNotEqual, "!="), makeToken(filterlang.TokenLess, "<"),
		makeToken(filterlang.TokenLessEqual, "<="), makeToken(filterlang.TokenGreater, ">"), makeToken(filterlang.TokenGreaterEqual, ">="),
		makeToken(filterlang.TokenColon, ":"), makeToken(filterlang.TokenComma, ","), makeToken(filterlang.TokenDot, "."),
		makeToken(filterlang.TokenArrow, "->"), makeToken(filterlang.TokenPipe, "|"),
		makeToken(filterlang.TokenLeftParenthesis, "("), makeToken(filterlang.TokenRightParenthesis, ")"),
		makeToken(filterlang.TokenLeftBracket, "["), makeToken(filterlang.TokenRightBracket, "]"),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenAnd, "and"), makeToken(filterlang.TokenBreak, "break"), makeToken(filterlang.TokenContinue, "continue"),
		makeToken(filterlang.TokenDef, "def"), makeToken(filterlang.TokenElif, "elif"), makeToken(filterlang.TokenElse, "else"),
		makeToken(filterlang.TokenFalse, "False"), makeToken(filterlang.TokenFor, "for"), makeToken(filterlang.TokenIf, "if"),
		makeToken(filterlang.TokenIn, "in"), makeToken(filterlang.TokenIs, "is"), makeToken(filterlang.TokenNone, "None"),
		makeToken(filterlang.TokenNot, "not"), makeToken(filterlang.TokenOr, "or"), makeToken(filterlang.TokenPass, "pass"),
		makeToken(filterlang.TokenReturn, "return"), makeToken(filterlang.TokenTrue, "True"), makeToken(filterlang.TokenWhile, "while"),
		makeToken(filterlang.TokenIdentifier, "r"), makeToken(filterlang.TokenIdentifier, "f"), makeToken(filterlang.TokenIdentifier, "_id1"),
		makeToken(filterlang.TokenInt, "0"), makeToken(filterlang.TokenInt, "302"),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})
}

func TestLexStringsAndRawStrings(t *testing.T) {
	source := "\"a\\nb\\rc\\td\\\\e\\\"f\\'g\" 'ok' \"\" r\"^/([^/]+)/?$\" r'a\\nb' r\"\\\\\" r\"\\\"\" \"café\" x\n"

	assertTokens(t, source, []filterlang.Token{
		makeToken(filterlang.TokenString, "a\nb\rc\td\\e\"f'g"),
		makeToken(filterlang.TokenString, "ok"),
		makeToken(filterlang.TokenString, ""),
		makeToken(filterlang.TokenString, "^/([^/]+)/?$"),
		makeToken(filterlang.TokenString, "a\\nb"),
		makeToken(filterlang.TokenString, "\\\\"),
		makeToken(filterlang.TokenString, "\\\""),
		makeTokenWithSpan(filterlang.TokenString, "café", makeSpan(1, 67, 1, 73)),
		makeTokenWithSpan(filterlang.TokenIdentifier, "x", makeSpan(1, 74, 1, 75)),
		makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenEOF, ""),
	})
}

func TestLexFStrings(t *testing.T) {
	assertTokens(t, "f\"\"", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenFStringStart, "", makeSpan(1, 1, 1, 3)),
		makeTokenWithSpan(filterlang.TokenFStringEnd, "", makeSpan(1, 3, 1, 4)),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})

	assertTokens(t, "f\"{{a}}={a}\\n{b}#{c}\"", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenFStringStart, "", makeSpan(1, 1, 1, 3)),
		makeTokenWithSpan(filterlang.TokenFStringText, "{a}=", makeSpan(1, 3, 1, 9)),
		makeTokenWithSpan(filterlang.TokenLeftBrace, "{", makeSpan(1, 9, 1, 10)),
		makeTokenWithSpan(filterlang.TokenIdentifier, "a", makeSpan(1, 10, 1, 11)),
		makeTokenWithSpan(filterlang.TokenRightBrace, "}", makeSpan(1, 11, 1, 12)),
		makeTokenWithSpan(filterlang.TokenFStringText, "\n", makeSpan(1, 12, 1, 14)),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenIdentifier, "b"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenFStringText, "#"),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenIdentifier, "c"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenFStringEnd, ""), makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})

	assertTokens(t, "f\"{ {'k': f'v={x}'}.get('k') }\"", []filterlang.Token{
		makeToken(filterlang.TokenFStringStart, ""), makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenLeftBrace, "{"),
		makeToken(filterlang.TokenString, "k"), makeToken(filterlang.TokenColon, ":"),
		makeToken(filterlang.TokenFStringStart, ""), makeToken(filterlang.TokenFStringText, "v="),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenIdentifier, "x"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenFStringEnd, ""), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenDot, "."), makeToken(filterlang.TokenIdentifier, "get"),
		makeToken(filterlang.TokenLeftParenthesis, "("), makeToken(filterlang.TokenString, "k"), makeToken(filterlang.TokenRightParenthesis, ")"),
		makeToken(filterlang.TokenRightBrace, "}"), makeToken(filterlang.TokenFStringEnd, ""),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})

	assertTokens(t, "f'<meta content=\"{repo}\">'", []filterlang.Token{
		makeToken(filterlang.TokenFStringStart, ""), makeToken(filterlang.TokenFStringText, "<meta content=\""),
		makeToken(filterlang.TokenLeftBrace, "{"), makeToken(filterlang.TokenIdentifier, "repo"), makeToken(filterlang.TokenRightBrace, "}"),
		makeToken(filterlang.TokenFStringText, "\">"), makeToken(filterlang.TokenFStringEnd, ""),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})

	assertTokens(t, "f\"a{}b\"", []filterlang.Token{
		makeTokenWithSpan(filterlang.TokenFStringStart, "", makeSpan(1, 1, 1, 3)),
		makeTokenWithSpan(filterlang.TokenFStringText, "a", makeSpan(1, 3, 1, 4)),
		makeTokenWithSpan(filterlang.TokenLeftBrace, "{", makeSpan(1, 4, 1, 5)),
		makeTokenWithSpan(filterlang.TokenRightBrace, "}", makeSpan(1, 5, 1, 6)),
		makeTokenWithSpan(filterlang.TokenFStringText, "b", makeSpan(1, 6, 1, 7)),
		makeTokenWithSpan(filterlang.TokenFStringEnd, "", makeSpan(1, 7, 1, 8)),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenEOF, ""),
	})

	multilineFString := "def f(a, b):\n    x = f\"sum={\n        a +\n        b\n    }\"\n    return x\n"
	assertTokens(t, multilineFString, []filterlang.Token{
		makeToken(filterlang.TokenDef, "def"), makeToken(filterlang.TokenIdentifier, "f"),
		makeToken(filterlang.TokenLeftParenthesis, "("), makeToken(filterlang.TokenIdentifier, "a"),
		makeToken(filterlang.TokenComma, ","), makeToken(filterlang.TokenIdentifier, "b"),
		makeToken(filterlang.TokenRightParenthesis, ")"), makeToken(filterlang.TokenColon, ":"),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenIndent, ""),
		makeToken(filterlang.TokenIdentifier, "x"), makeToken(filterlang.TokenAssign, "="),
		makeToken(filterlang.TokenFStringStart, ""), makeToken(filterlang.TokenFStringText, "sum="),
		makeToken(filterlang.TokenLeftBrace, "{"),
		makeTokenWithSpan(filterlang.TokenIdentifier, "a", makeSpan(3, 9, 3, 10)),
		makeToken(filterlang.TokenPlus, "+"),
		makeTokenWithSpan(filterlang.TokenIdentifier, "b", makeSpan(4, 9, 4, 10)),
		makeTokenWithSpan(filterlang.TokenRightBrace, "}", makeSpan(5, 5, 5, 6)),
		makeTokenWithSpan(filterlang.TokenFStringEnd, "", makeSpan(5, 6, 5, 7)),
		makeToken(filterlang.TokenNewline, ""),
		makeToken(filterlang.TokenReturn, "return"), makeToken(filterlang.TokenIdentifier, "x"),
		makeToken(filterlang.TokenNewline, ""), makeToken(filterlang.TokenDedent, ""),
		makeToken(filterlang.TokenEOF, ""),
	})

	// Verify the column span from design.md's diagnostic example.
	designExample := "def handle(request):\n    target = request.query.get(\"target\")\n    return redirect(302, f\"https://cs.k8s.io/?q={url_query_escape(target)}\")\n"
	tokens, err := filterlang.Lex(designExample, filterlang.LexOptions{})
	if err != nil {
		t.Fatalf("Lex(designExample) unexpected error: %v", err)
	}
	found := false
	for _, token := range tokens {
		if token.Kind == filterlang.TokenIdentifier && token.Literal == "target" && token.Span.Start.Line == 3 {
			found = true
			if wantSpan := makeSpan(3, 67, 3, 73); token.Span != wantSpan {
				t.Errorf("target span = %v, want %v", token.Span, wantSpan)
			}
		}
	}
	if !found {
		t.Fatalf("did not find identifier 'target' on line 3")
	}
}

func TestLexMaxSourceBytes(t *testing.T) {
	if _, err := filterlang.Lex("x = 1", filterlang.LexOptions{MaxSourceBytes: 5}); err != nil {
		t.Fatalf("Lex at exact MaxSourceBytes failed: %v", err)
	}

	_, err := filterlang.Lex("x = 12", filterlang.LexOptions{MaxSourceBytes: 5})
	var lexErr *filterlang.LexError
	if !errors.As(err, &lexErr) {
		t.Fatalf("Lex above MaxSourceBytes error = %v, want *LexError", err)
	}
	if lexErr.Span != makeSpan(1, 1, 1, 1) {
		t.Errorf("MaxSourceBytes error span = %v, want 1:1", lexErr.Span)
	}

	atDefault := strings.Repeat("a", filterlang.DefaultMaxSourceBytes)
	if _, err := filterlang.Lex(atDefault, filterlang.LexOptions{}); err != nil {
		t.Fatalf("Lex at DefaultMaxSourceBytes failed: %v", err)
	}
	if _, err := filterlang.Lex(atDefault+"a", filterlang.LexOptions{}); !errors.As(err, &lexErr) {
		t.Fatalf("Lex above DefaultMaxSourceBytes error = %v, want *LexError", err)
	}
}

func TestLexErrors(t *testing.T) {
	cases := []struct {
		name        string
		source      string
		wantSpan    filterlang.Span
		wantMessage string
	}{
		{"leading tab", "\treturn 1", makeSpan(1, 1, 1, 2), "tabs are not allowed"},
		{"spaces then tab", "if a:\n  \treturn 1", makeSpan(2, 3, 2, 4), "tabs are not allowed"},
		{"leading tab on blank line", "\t\npass", makeSpan(1, 1, 1, 2), "tabs are not allowed"},
		{"leading tab on comment line", "if a:\n    pass\n  \t# comment\n", makeSpan(3, 3, 3, 4), "tabs are not allowed"},
		{"inconsistent dedent", "if a:\n    if b:\n        pass\n  return 1", makeSpan(4, 1, 4, 3), "inconsistent dedent"},
		{"bare carriage return mid-line", "x = 1\r2", makeSpan(1, 6, 1, 7), "unexpected character '\\r'"},
		{"bare carriage return after indented comment", "if a:\n    pass\n  # comment\rfoo", makeSpan(3, 12, 3, 13), "unexpected character '\\r'"},
		{"bare carriage return after indented spaces", "if a:\n    pass\n  \rfoo", makeSpan(3, 3, 3, 4), "unexpected character '\\r'"},
		{"backslash continuation", "x = 1 + \\\n    2", makeSpan(1, 9, 1, 10), "backslash line continuations"},
		{"stray backslash", "x = 1 \\ 2", makeSpan(1, 7, 1, 8), "unexpected character"},
		{"single slash", "x = 1 / 2", makeSpan(1, 7, 1, 8), "unexpected character '/'"},
		{"single exclamation mark", "x = !a", makeSpan(1, 5, 1, 6), "unexpected character '!'"},
		{"unknown ascii character", "x = @a", makeSpan(1, 5, 1, 6), "unexpected character '@'"},
		{"unknown unicode character", "x = €", makeSpan(1, 5, 1, 6), "unexpected character '€'"},
		{"unterminated string at eof", "x = \"abc", makeSpan(1, 5, 1, 9), "unterminated string"},
		{"unterminated string at newline", "x = \"abc\ny = 1", makeSpan(1, 5, 1, 9), "unterminated string"},
		{"unknown escape", "x = \"a\\qb\"", makeSpan(1, 7, 1, 9), "unknown escape sequence '\\q'"},
		{"unterminated raw string", "r\"abc\\\"", makeSpan(1, 1, 1, 8), "unterminated raw string"},
		{"unterminated f-string in text", "f\"hi\n", makeSpan(1, 1, 1, 5), "unterminated f-string"},
		{"unterminated f-string in expr", "f\"hi {x", makeSpan(1, 1, 1, 8), "unterminated f-string"},
		{"lone closing brace in f-string", "f\"hi } there\"", makeSpan(1, 6, 1, 7), "single '}'"},
		{"invalid utf8", "\"a\xffb\"", makeSpan(1, 3, 1, 4), "invalid UTF-8"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := filterlang.Lex(testCase.source, filterlang.LexOptions{})
			var lexErr *filterlang.LexError
			if !errors.As(err, &lexErr) {
				t.Fatalf("Lex(%q) error = %v, want *LexError", testCase.source, err)
			}
			if lexErr.Span != testCase.wantSpan {
				t.Errorf("LexError.Span = %v, want %v", lexErr.Span, testCase.wantSpan)
			}
			if !strings.Contains(lexErr.Message, testCase.wantMessage) {
				t.Errorf("LexError.Message = %q, want substring %q", lexErr.Message, testCase.wantMessage)
			}
			if !strings.HasPrefix(lexErr.Error(), testCase.wantSpan.String()+": ") {
				t.Errorf("LexError.Error() = %q, want prefix %q", lexErr.Error(), testCase.wantSpan.String()+": ")
			}
		})
	}
}
