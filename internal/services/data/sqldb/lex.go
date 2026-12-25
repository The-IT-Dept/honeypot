package sqldb

import (
	"encoding/hex"
	"strconv"
	"strings"
)

type kind uint8

const (
	end    kind = iota
	word        // a bare identifier or keyword
	quoted      // `x`, or "x" outside MySQL
	str
	num
	variable // @x or @@x
	param    // $1
	op
)

type token struct {
	kind     kind
	s        string // the word, the string's value, or the operator
	at, stop int    // where it is in the source
}

// maxTokens bounds one request.
const maxTokens = 40_000

type lexer struct {
	src  string
	at   int
	my   bool // MySQL's rules: backslashes, # comments, "strings"
	open int  // of /*! comments, whose content counts
}

func letter(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func digit(c byte) bool { return c >= '0' && c <= '9' }

// lex splits a request into tokens. ok is false for an unfinished string or comment, or far too many tokens; what came
// before is returned too.
func lex(src string, my bool) (out []token, ok bool) {
	l := &lexer{src: src, my: my}
	for len(out) < maxTokens {
		t, ok := l.next()
		if !ok {
			return append(out, token{at: t.at, stop: len(src)}), false
		}
		out = append(out, t)
		if t.kind == end {
			return out, true
		}
	}
	return append(out, token{at: l.at, stop: len(src)}), false
}

func (l *lexer) rest() string { return l.src[l.at:] }

// space skips blanks and comments.
func (l *lexer) space() bool {
	for l.at < len(l.src) {
		r := l.rest()
		switch {
		case r[0] == ' ' || r[0] >= '\t' && r[0] <= '\r' || r[0] == 0:
			l.at++
		case strings.HasPrefix(r, "--") || l.my && r[0] == '#':
			i := strings.IndexByte(r, '\n')
			if i < 0 {
				i = len(r) - 1
			}
			l.at += i + 1
		case l.my && strings.HasPrefix(r, "/*!"):
			l.at += 3
			for l.at < len(l.src) && digit(l.src[l.at]) {
				l.at++
			}
			l.open++
		case l.open > 0 && strings.HasPrefix(r, "*/"):
			l.at += 2
			l.open--
		case strings.HasPrefix(r, "/*"):
			i := strings.Index(r[2:], "*/")
			if i < 0 {
				return false
			}
			l.at += i + 4
		default:
			return true
		}
	}
	return l.open == 0
}

func (l *lexer) next() (token, bool) {
	if !l.space() {
		return token{at: l.at}, false
	}
	t := token{at: l.at}
	r := l.rest()
	if r == "" {
		t.stop = l.at
		return t, true
	}
	ok := true
	switch c := r[0]; {
	case c == '\'' || c == '"' && l.my:
		t.kind, t.s = str, l.quote(c, l.my)
		ok = l.at <= len(l.src)
	case (c == 'E' || c == 'e') && len(r) > 1 && r[1] == '\'' && !l.my:
		l.at++
		t.kind, t.s = str, l.quote('\'', true)
		ok = l.at <= len(l.src)
	case (c == 'x' || c == 'X') && len(r) > 1 && r[1] == '\'':
		l.at++
		b, err := hex.DecodeString(l.quote('\'', false))
		t.kind, t.s, ok = str, string(b), err == nil && l.at <= len(l.src)
	case c == 'b' && len(r) > 1 && r[1] == '\'':
		l.at++
		w := l.quote('\'', false)
		ok = l.at <= len(l.src)
		if n, err := strconv.ParseUint(w, 2, 64); l.my && err == nil { // MySQL's are bytes
			b := make([]byte, max(1, (len(w)+7)/8))
			for i := len(b) - 1; i >= 0; i, n = i-1, n>>8 {
				b[i] = byte(n)
			}
			w = string(b)
		}
		t.kind, t.s = str, w
	case c == '"' || c == '`':
		t.kind, t.s = quoted, l.quote(c, false)
		ok = l.at <= len(l.src)
	case letter(c):
		i := 1
		for i < len(r) && (letter(r[i]) || digit(r[i]) || r[i] == '$') {
			i++
		}
		t.kind, t.s = word, r[:i]
		l.at += i
	case digit(c) || c == '.' && len(r) > 1 && digit(r[1]):
		if len(r) > 2 && c == '0' && (r[1] == 'x' || r[1] == 'X') {
			i := 2
			for i < len(r) && strings.IndexByte("0123456789abcdefABCDEF", r[i]) >= 0 {
				i++
			}
			h := r[2:i]
			if len(h)%2 == 1 {
				h = "0" + h
			}
			b, _ := hex.DecodeString(h)
			t.kind, t.s = str, string(b)
			l.at += i
			break
		}
		i := 0
		for i < len(r) && (digit(r[i]) || r[i] == '.' || (r[i] == 'e' || r[i] == 'E') && i+1 < len(r) && digit(r[i+1])) {
			i++
		}
		t.kind, t.s = num, r[:i]
		l.at += i
	case c == '@':
		i := 1
		for i < len(r) && (letter(r[i]) || digit(r[i]) || strings.IndexByte("@.$`", r[i]) >= 0) {
			if n := strings.IndexByte(r[i+1:], '`'); r[i] == '`' && n >= 0 { // `%`, of an account
				i += n + 1
			}
			i++
		}
		t.kind, t.s = variable, strings.ReplaceAll(r[:i], "`", "")
		l.at += i
	case c == '$' && !l.my:
		if len(r) > 1 && digit(r[1]) {
			i := 1
			for i < len(r) && digit(r[i]) {
				i++
			}
			t.kind, t.s = param, r[1:i]
			l.at += i
			break
		}
		i := strings.IndexByte(r[1:], '$')
		if i < 0 || i > 64 {
			return t, false
		}
		tag := r[:i+2]
		j := strings.Index(r[len(tag):], tag)
		if j < 0 {
			return t, false
		}
		t.kind, t.s = str, r[len(tag):len(tag)+j]
		l.at += 2*len(tag) + j
	default:
		t.kind, t.s = op, r[:1]
		for _, o := range []string{"!~*", "||/", "|/", "<=>", "->>", "<<", ">>", "!=", "<>", "<=", ">=", "||", "&&", "::", ":=", "!~", "~*", "->", "=="} {
			if strings.HasPrefix(r, o) && (!l.my || !strings.HasSuffix(o, "|/")) {
				t.s = o
				break
			}
		}
		l.at += len(t.s)
	}
	t.stop = min(l.at, len(l.src))
	return t, ok
}

// quote reads a quoted token from its opening quote. A doubled quote stands for itself. If it never ends, at is left past
// the end of the source.
func (l *lexer) quote(q byte, escapes bool) string {
	i := l.at + 1
	start := i
	var b []byte // nil until something had to be changed
	for i < len(l.src) {
		c := l.src[i]
		switch {
		case c == q && i+1 < len(l.src) && l.src[i+1] == q:
			b = append(append(b, l.src[start:i]...), q)
			i += 2
			start = i
		case c == q:
			l.at = i + 1
			return string(b) + l.src[start:i]
		case c == '\\' && escapes && i+1 < len(l.src):
			b = append(b, l.src[start:i]...)
			e := l.src[i+1]
			switch e {
			case 'n':
				e = '\n'
			case 'r':
				e = '\r'
			case 't':
				e = '\t'
			case '0':
				e = 0
			case 'Z':
				e = 26
			case 'b':
				e = '\b'
			}
			b = append(b, e)
			i += 2
			start = i
		default:
			i++
		}
	}
	l.at = len(l.src) + 1
	return ""
}

// statement is one statement of a request.
type statement struct {
	src  string
	toks []token // the last is an end token
	ok   bool    // false when a quote or comment is not closed
}

// split cuts a request into its statements, without their semicolons.
func split(src string, my bool) []statement {
	toks, ok := lex(src, my)
	var out []statement
	from := 0
	for i, t := range toks {
		if t.kind != end && (t.kind != op || t.s != ";") {
			continue
		}
		stop := t.at
		if t.kind == end {
			stop = t.stop
		}
		if part := toks[from:i]; len(part) > 0 || stop > t.at {
			at := t.at
			if len(part) > 0 {
				at = part[0].at
			}
			// The end remembers the semicolon, because PostgreSQL points at it when something is missing.
			out = append(out, statement{src: strings.TrimSpace(src[at:stop]), toks: append(part[:len(part):len(part)], token{s: t.s, at: t.at, stop: t.at}), ok: ok || t.kind != end})
		}
		from = i + 1
	}
	return out
}
