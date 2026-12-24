package php

import (
	"strconv"
	"strings"
)

// The kinds of token.
const (
	end    = iota
	inline // what is outside the tags
	variable
	name
	number
	text     // a string with nothing to fill in
	template // one with variables in it, as it was written
	ticks    // a command in backquotes, likewise
	sign
)

type token struct {
	kind  int
	s     string // the text of it; for a cast, "(int)"
	v     any    // of a number
	quote byte   // of a template: what a backslash may stand before
}

// lexer splits source into tokens, one at a time.
type lexer struct {
	src  string
	pos  int
	code bool // inside the tags
	tok  token
}

var signs = []string{"<<<", "**=", "...", "<=>", "===", "!==", "<<=", ">>=", "??=", "?->",
	"++", "--", "->", "=>", "::", "==", "!=", "<>", "<=", ">=", "&&", "||", "??", "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=", "<<", ">>", "**"}

var casts = map[string]string{"int": "int", "integer": "int", "bool": "bool", "boolean": "bool", "float": "float", "double": "float", "string": "string", "binary": "string", "array": "array", "object": "object", "unset": "unset"}

func (l *lexer) is(s string) bool { return l.tok.kind == sign && l.tok.s == s }

// word reports whether the token is a keyword.
func (l *lexer) word(s string) bool { return l.tok.kind == name && strings.EqualFold(l.tok.s, s) }

func isName(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c >= 0x80
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (l *lexer) rest() string { return l.src[l.pos:] }

// outside reads up to the next opening tag.
func (l *lexer) outside() {
	s := l.rest()
	i := strings.Index(s, "<?")
	opens := func(s string) bool {
		return strings.HasPrefix(s, "<?=") || len(s) >= 5 && strings.EqualFold(s[:5], "<?php") && (len(s) == 5 || strings.IndexByte(blanks, s[5]) >= 0)
	}
	for i >= 0 && !opens(s[i:]) {
		next := strings.Index(s[i+2:], "<?")
		if next < 0 {
			i = -1
			break
		}
		i += 2 + next
	}
	if i < 0 {
		l.tok, l.pos = token{kind: inline, s: s}, len(l.src)
		return
	}
	l.tok, l.code = token{kind: inline, s: s[:i]}, true
	if l.pos += i + 5; s[i+2] == '=' {
		l.pos -= 3 // the "=" stays, as echo
	}
}

func (l *lexer) next() {
	if !l.code {
		if l.pos >= len(l.src) {
			l.tok = token{}
			return
		}
		l.outside()
		return
	}
	l.space()
	s := l.rest()
	if s == "" {
		l.tok = token{}
		return
	}
	c := s[0]
	switch {
	case strings.HasPrefix(s, "?>"):
		l.pos += 2
		if r := l.rest(); strings.HasPrefix(r, "\n") {
			l.pos++
		} else if strings.HasPrefix(r, "\r\n") {
			l.pos += 2
		}
		l.code, l.tok = false, token{kind: sign, s: ";"}
	case c == '$' && len(s) > 1 && isName(s[1]) && !isDigit(s[1]):
		n := span(s[1:], isName)
		l.pos += n + 1
		l.tok = token{kind: variable, s: s[1 : n+1]}
	case isDigit(c) || c == '.' && len(s) > 1 && isDigit(s[1]):
		l.number(s)
	case isName(c) || c == '\\' && len(s) > 1 && isName(s[1]):
		n := span(s, func(c byte) bool { return isName(c) || c == '\\' })
		l.pos += n
		l.tok = token{kind: name, s: strings.TrimPrefix(s[:n], `\`)}
	case c == '\'' || c == '"' || c == '`':
		l.quoted(s)
	case strings.HasPrefix(s, "<<<") && l.heredoc(s):
	case c == '(' && l.cast(s):
	default:
		n := 1
		for _, op := range signs {
			if strings.HasPrefix(s, op) {
				n = len(op)
				break
			}
		}
		l.pos += n
		l.tok = token{kind: sign, s: s[:n]}
	}
}

func span(s string, ok func(byte) bool) int {
	n := 0
	for n < len(s) && ok(s[n]) {
		n++
	}
	return n
}

// space skips blanks and comments. A comment to the end of the line ends at a closing tag too.
func (l *lexer) space() {
	for {
		s := l.rest()
		switch {
		case s == "":
			return
		case s[0] == ' ' || s[0] == '\t' || s[0] == '\r' || s[0] == '\n':
			l.pos++
		case s[0] == '#' && !strings.HasPrefix(s, "#[") || strings.HasPrefix(s, "//"):
			n := len(s)
			for _, stop := range []string{"\n", "?>"} {
				if i := strings.Index(s[:n], stop); i >= 0 {
					n = i
				}
			}
			l.pos += n
		case strings.HasPrefix(s, "/*"):
			i := strings.Index(s[2:], "*/")
			if i < 0 {
				l.pos = len(l.src)
				return
			}
			l.pos += i + 4
		default:
			return
		}
	}
}

func (l *lexer) number(s string) {
	n := span(s, func(c byte) bool { return isName(c) || c == '.' })
	if t := strings.ToLower(s[:n]); !strings.HasPrefix(t, "0x") && strings.HasSuffix(t, "e") && n < len(s)-1 && (s[n] == '+' || s[n] == '-') {
		n += 1 + span(s[n+1:], isDigit)
	}
	for i := 1; i < n; i++ { // 1..2 and 1.$x: the second dot joins
		if s[i] == '.' && (i+1 == n || !isDigit(s[i+1]) || strings.Contains(s[:i], ".")) {
			n = i
		}
	}
	l.pos += max(n, 1)
	lit := strings.ReplaceAll(s[:n], "_", "")
	l.tok = token{kind: number, v: int64(0)}
	if len(lit) > 1 && lit[0] == '0' && strings.Trim(lit, "01234567") == "" {
		lit = "0o" + lit[1:]
	}
	if i, err := strconv.ParseInt(lit, 0, 64); err == nil {
		l.tok.v = i
	} else if f, err := strconv.ParseFloat(lit, 64); err == nil {
		l.tok.v = f
	}
}

// quoted reads a string, over the expressions in braces that a double-quoted one may hold.
func (l *lexer) quoted(s string) {
	q, i, plain := s[0], 1, true
	for i < len(s) && s[i] != q {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			plain = plain && q == '\''
		case q != '\'' && s[i] == '$':
			plain = false
		case q != '\'' && s[i] == '{' && i+1 < len(s) && s[i+1] == '$':
			i += braces(s[i:]) - 1
			plain = false
		}
		i++
	}
	i = min(i, len(s))
	body := s[1:i]
	l.pos += min(i+1, len(s))
	switch {
	case q == '`':
		l.tok = token{kind: ticks, s: body, quote: q}
	case q == '\'':
		if strings.Contains(body, `\`) {
			body = strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(body)
		}
		l.tok = token{kind: text, s: body}
	case plain:
		l.tok = token{kind: text, s: body}
	default:
		l.tok = token{kind: template, s: body, quote: q}
	}
}

// braces measures "{$…}", whose strings may hold braces of their own.
func braces(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i + 1
			}
		case '\'', '"':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		}
	}
	return len(s)
}

func (l *lexer) heredoc(s string) bool {
	line, rest, ok := strings.Cut(s[3:], "\n")
	label := strings.Trim(strings.TrimSpace(line), `'"`)
	if !ok || label == "" || span(label, isName) != len(label) {
		return false
	}
	at, indent := 0, 0
	for i := 0; ; { // the line that begins with the label
		n := span(rest[i:], func(c byte) bool { return c == ' ' || c == '\t' })
		if t := rest[i+n:]; strings.HasPrefix(t, label) && (len(t) == len(label) || !isName(t[len(label)])) {
			at, indent = i, n
			break
		}
		j := strings.IndexByte(rest[i:], '\n')
		if j < 0 {
			return false
		}
		i += j + 1
	}
	body := strings.TrimSuffix(strings.TrimSuffix(rest[:at], "\n"), "\r")
	if indent > 0 {
		lines := strings.Split(body, "\n")
		for i, t := range lines {
			lines[i] = t[min(indent, span(t, func(c byte) bool { return c == ' ' || c == '\t' })):]
		}
		body = strings.Join(lines, "\n")
	}
	l.pos += 3 + len(line) + 1 + at + indent + len(label)
	l.tok = token{kind: template, s: body}
	if strings.Contains(line, "'") {
		l.tok.kind = text
	}
	return true
}

func (l *lexer) cast(s string) bool {
	i := strings.IndexByte(s[:min(len(s), 32)], ')')
	if i < 0 {
		return false
	}
	to := casts[strings.ToLower(strings.TrimSpace(s[1:i]))]
	if to == "" {
		return false
	}
	l.pos += i + 1
	l.tok = token{kind: sign, s: "(" + to + ")"}
	return true
}

// escape reads one backslash sequence of a double-quoted string, and says how much of s it was.
func escape(s string, quote byte) (string, int) {
	if len(s) < 2 {
		return `\`, 1
	}
	switch c := s[1]; {
	case c == 'n':
		return "\n", 2
	case c == 't':
		return "\t", 2
	case c == 'r':
		return "\r", 2
	case c == 'v':
		return "\v", 2
	case c == 'e':
		return "\x1b", 2
	case c == 'f':
		return "\f", 2
	case c == '\\' || c == '$' || c == quote && quote != 0:
		return string(c), 2
	case c >= '0' && c <= '7':
		n := span(s[1:min(4, len(s))], func(c byte) bool { return c >= '0' && c <= '7' })
		v, _ := strconv.ParseUint(s[1:1+n], 8, 16)
		return string([]byte{byte(v)}), n + 1
	case c == 'x':
		n := span(s[2:min(4, len(s))], isHex)
		if n == 0 {
			break
		}
		v, _ := strconv.ParseUint(s[2:2+n], 16, 8)
		return string([]byte{byte(v)}), n + 2
	case c == 'u' && len(s) > 2 && s[2] == '{':
		if i := strings.IndexByte(s, '}'); i > 0 {
			if v, err := strconv.ParseUint(s[3:i], 16, 21); err == nil {
				return string(rune(v)), i + 1
			}
		}
	}
	return s[:2], 2
}

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
