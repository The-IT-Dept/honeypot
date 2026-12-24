package awk

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type tok int

const (
	tEOF tok = iota
	tNewline
	tNumber
	tString
	tRegex
	tName
	tFunc // a name with '(' straight after it
	tKeyword
	tOp
)

type token struct {
	kind tok
	text string
	num  float64
	line int
}

var keywords = map[string]bool{"BEGIN": true, "END": true, "function": true, "func": true, "if": true, "else": true,
	"while": true, "for": true, "do": true, "break": true, "continue": true, "next": true, "nextfile": true, "exit": true,
	"return": true, "delete": true, "in": true, "getline": true, "print": true, "printf": true}

// ops, longest first.
var ops = []string{"&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "==", "<=", ">=", "!=", ">>",
	"!~", "{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^", "!", ">", "<", "|", "?", ":", "~", "$", "="}

type lexer struct {
	src  string
	i    int
	line int
}

func isAlpha(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (l *lexer) next() token {
	for l.i < len(l.src) {
		switch c := l.src[l.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			l.i++
			continue
		case c == '\\' && strings.HasPrefix(l.src[l.i+1:], "\n"):
			l.i += 2
			l.line++
			continue
		case c == '#':
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
			continue
		}
		break
	}
	t := token{line: l.line}
	if l.i >= len(l.src) {
		return t
	}
	c := l.src[l.i]
	switch {
	case c == '\n':
		l.i++
		l.line++
		t.kind, t.text = tNewline, "\n"
	case isAlpha(c):
		j := l.i
		for j < len(l.src) && (isAlpha(l.src[j]) || isDigit(l.src[j])) {
			j++
		}
		t.text, t.kind = l.src[l.i:j], tName
		l.i = j
		if keywords[t.text] {
			t.kind = tKeyword
		} else if j < len(l.src) && l.src[j] == '(' {
			t.kind = tFunc
		}
	case isDigit(c) || c == '.' && l.i+1 < len(l.src) && isDigit(l.src[l.i+1]):
		n := numPrefix(l.src[l.i:min(len(l.src), l.i+400)])
		t.text, t.kind = l.src[l.i:l.i+n], tNumber
		t.num, _ = strconv.ParseFloat(t.text, 64)
		l.i += n
	case c == '"':
		t.kind = tString
		t.text = l.str()
	default:
		for _, o := range ops {
			if strings.HasPrefix(l.src[l.i:], o) {
				l.i += len(o)
				t.kind, t.text = tOp, o
				return t
			}
		}
		fail(2, "%d: unexpected character '%c'", l.line, c)
	}
	return t
}

func (l *lexer) str() string {
	var b strings.Builder
	for i := l.i + 1; i < len(l.src); i++ {
		switch c := l.src[i]; c {
		case '"':
			l.i = i + 1
			return b.String()
		case '\n':
			fail(2, "line %d: runaway string constant %s ...", l.line, l.src[l.i:min(i, l.i+10)])
		case '\\':
			if i++; i >= len(l.src) {
				break
			}
			if l.src[i] == '\n' {
				l.line++
				continue
			}
			s, n := unescape(l.src[i:])
			b.WriteString(s)
			i += n - 1
		default:
			b.WriteByte(c)
		}
	}
	fail(2, "line %d: runaway string constant %s ...", l.line, l.src[l.i:min(len(l.src), l.i+10)])
	return ""
}

// unescape decodes the escape after a backslash and says how long it was. An unknown one keeps its backslash.
func unescape(s string) (string, int) {
	if i := strings.IndexByte(`"\abfnrtv`, s[0]); i >= 0 {
		return "\"\\\a\b\f\n\r\t\v"[i : i+1], 1
	}
	n := 0
	for s[0] == 'x' && n < 2 && n+1 < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[n+1]) >= 0 {
		n++
	}
	if n > 0 {
		v, _ := strconv.ParseUint(s[1:n+1], 16, 8)
		return string([]byte{byte(v)}), n + 1
	}
	for n < 3 && n < len(s) && s[n] >= '0' && s[n] <= '7' {
		n++
	}
	if n > 0 {
		v, _ := strconv.ParseUint(s[:n], 8, 16)
		return string([]byte{byte(v)}), n
	}
	return `\` + s[:1], 1
}

// regex reads a regular expression literal; the opening '/' has been taken.
func (l *lexer) regex() string {
	class := false
	for i := l.i; i < len(l.src); i++ {
		switch c := l.src[i]; {
		case c == '\n':
			i = len(l.src)
		case c == '\\':
			i++
		case class && c == ']' && i > l.i && l.src[i-1] != '[':
			class = false
		case c == '[':
			class = true
		case c == '/' && !class:
			s := l.src[l.i:i]
			l.i = i + 1
			return strings.ReplaceAll(s, `\/`, "/")
		}
	}
	fail(2, "line %d: runaway regular expression /%s ...", l.line, l.src[l.i:min(len(l.src), l.i+10)])
	return ""
}

// fatal ends the program with a message.
type fatal struct {
	status int
	msg    string
}

func fail(status int, format string, a ...any) { panic(fatal{status, fmt.Sprintf(format, a...)}) }

// trouble is a fault of the running program, which mawk reports with the record it was at.
func trouble(format string, a ...any) {
	panic(fatal{2, "run time error: " + fmt.Sprintf(format, a...)})
}

// textNum is the number at the start of a text, and its length there: as strtod has it, so hexadecimal, inf and nan too.
func textNum(s string) (float64, int) {
	sign, i := 1.0, 0
	if s != "" && (s[0] == '+' || s[0] == '-') {
		if i = 1; s[0] == '-' {
			sign = -1
		}
	}
	t := s[i:]
	switch {
	case len(t) > 2 && t[0] == '0' && t[1]|0x20 == 'x':
		n, v := 2, 0.0
		for ; n < len(t); n++ {
			d := strings.IndexByte("0123456789abcdef", t[n]|0x20)
			if d < 0 || t[n] < '0' {
				break
			}
			v = v*16 + float64(d)
		}
		if n > 2 {
			return sign * v, i + n
		}
	case len(t) >= 3 && strings.EqualFold(t[:3], "nan"):
		return math.NaN(), i + 3
	case len(t) >= 8 && strings.EqualFold(t[:8], "infinity"):
		return math.Inf(int(sign)), i + 8
	case len(t) >= 3 && strings.EqualFold(t[:3], "inf"):
		return math.Inf(int(sign)), i + 3
	}
	n := numPrefix(s)
	f, _ := strconv.ParseFloat(s[:n], 64)
	return f, n
}

// numPrefix is how much of s reads as a decimal number.
func numPrefix(s string) int {
	i, digits := 0, 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	for ; i < len(s) && isDigit(s[i]); i++ {
		digits++
	}
	if i < len(s) && s[i] == '.' {
		i++
		for ; i < len(s) && isDigit(s[i]); i++ {
			digits++
		}
	}
	if digits == 0 {
		return 0
	}
	if i < len(s) && s[i]|0x20 == 'e' {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			i = j
		}
	}
	return i
}
