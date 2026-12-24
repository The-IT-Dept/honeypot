// Package py runs the everyday part of Python 3: enough that a person or a script trying it out finds what they
// expect. It touches nothing itself; files, commands and modules come from the Host. Everything it does is counted
// against a budget of steps and memory.
package py

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tok struct {
	k         byte // 'n'ame, 'k'eyword, 's'tring, 'f'-string, '0' number, 'o'perator, '\n', '>' indent, '<' dedent, 0 the end
	s         string
	v         any
	line      int
	c0, c1    int // columns, in bytes
	bytes, ok bool
}

// syntaxError is a mistake in the source.
type syntaxError struct {
	kind, msg string
	line      int
	c0, c1    int
}

var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield") {
		keywords[k] = true
	}
}

type lexer struct {
	src   string
	lines []string
	toks  []tok
	line  int
	start int // of the line in src
	open  []tok
}

func bad(line, c0, c1 int, format string, a ...any) {
	panic(&syntaxError{"SyntaxError", fmt.Sprintf(format, a...), line, c0, c1})
}

func letter(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func digit(c byte) bool { return c >= '0' && c <= '9' }

const (
	maxTokens = 150_000
	tokenCost = 200 // of each, and of the piece of the program it becomes
)

func (l *lexer) add(t tok) {
	if len(l.toks) >= maxTokens {
		bad(t.line, 0, 0, "source is too long")
	}
	l.toks = append(l.toks, t)
}

// ops, longest first.
var ops = []string{"**=", "//=", ">>=", "<<=", "...", "**", "//", ">>", "<<", "==", "!=", "<=", ">=", "->", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", ":=", "@=",
	"+", "-", "*", "/", "%", "@", "<", ">", "=", "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "&", "|", "^", "~"}

func lex(src string) *lexer {
	src = strings.TrimPrefix(strings.ReplaceAll(src, "\r\n", "\n"), "\ufeff")
	l := &lexer{src: src, lines: strings.Split(src, "\n"), line: 1}
	indent := []int{0}
	i, fresh := 0, true
	for i < len(src) {
		if fresh && len(l.open) == 0 {
			fresh = false
			n, j := 0, i
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\f') {
				if n++; src[j] == '\t' {
					n = (n + 7) / 8 * 8
				}
				j++
			}
			if j == len(src) || src[j] == '\n' || src[j] == '#' { // an empty line does not count
				for j < len(src) && src[j] != '\n' {
					j++
				}
				if i = j + 1; j < len(src) {
					l.line, l.start, fresh = l.line+1, i, true
				}
				continue
			}
			i = j
			t := tok{line: l.line, c0: i - l.start, c1: i - l.start}
			if n > indent[len(indent)-1] {
				if len(indent) > 100 {
					panic(&syntaxError{"IndentationError", "too many levels of indentation", l.line, 0, 0})
				}
				indent = append(indent, n)
				t.k = '>'
				l.add(t)
			}
			for n < indent[len(indent)-1] {
				indent = indent[:len(indent)-1]
				if t.k = '<'; n > indent[len(indent)-1] {
					panic(&syntaxError{"IndentationError", "unindent does not match any outer indentation level", l.line, len(l.lines[l.line-1]), len(l.lines[l.line-1])})
				}
				l.add(t)
			}
		}
		c := src[i]
		at := i - l.start
		t := tok{line: l.line, c0: at}
		switch {
		case c == ' ' || c == '\t' || c == '\f' || c == '\r':
			i++
			continue
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
			l.line, l.start = l.line+1, i
			continue
		case c == '\n':
			if len(l.open) == 0 {
				t.k, t.s, t.c1 = '\n', "\n", at+1
				l.add(t)
				fresh = true
			}
			i++
			l.line, l.start = l.line+1, i
			continue
		case digit(c) || c == '.' && i+1 < len(src) && digit(src[i+1]):
			i = l.number(i, &t)
		case letter(c) || c == '"' || c == '\'':
			if c >= 0x80 {
				if r, _ := utf8.DecodeRuneInString(src[i:]); !unicode.IsLetter(r) {
					bad(l.line, at, at+1, "invalid character '%c' (U+%04X)", r, r)
				}
			}
			j := i
			for j < len(src) && (letter(src[j]) || digit(src[j])) {
				j++
			}
			t.s = src[i:j]
			if j < len(src) && (src[j] == '"' || src[j] == '\'') && len(t.s) <= 2 && strings.Trim(strings.ToLower(t.s), "rbuf") == "" {
				i = l.str(j, strings.ToLower(t.s), &t)
			} else {
				t.k = 'n'
				if i = j; keywords[t.s] {
					t.k = 'k'
				}
			}
		default:
			for _, o := range ops {
				if strings.HasPrefix(src[i:], o) {
					t.k, t.s = 'o', o
					break
				}
			}
			switch {
			case t.k == 0:
				bad(l.line, at, at+1, "invalid syntax")
			case strings.Contains("([{", t.s):
				l.open = append(l.open, t)
				if len(l.open) > 200 {
					bad(l.line, at, at+1, "too many nested parentheses")
				}
			case strings.Contains(")]}", t.s):
				n := len(l.open)
				if n == 0 {
					bad(l.line, at, at+1, "unmatched '%s'", t.s)
				}
				if o := l.open[n-1]; strings.Index("([{", o.s) != strings.Index(")]}", t.s) {
					bad(l.line, at, at+1, "closing parenthesis '%s' does not match opening parenthesis '%s'", t.s, o.s)
				}
				l.open = l.open[:n-1]
			}
			i += len(t.s)
		}
		t.c1 = i - l.start
		l.add(t)
	}
	if n := len(l.open); n > 0 {
		o := l.open[n-1]
		bad(o.line, o.c0, o.c0+1, "'%s' was never closed", o.s)
	}
	end := tok{line: l.line, c0: max(0, len(src)-l.start), c1: max(0, len(src)-l.start)}
	if n := len(l.toks); n > 0 && l.toks[n-1].k != '\n' {
		t := end
		t.k = '\n'
		l.add(t)
	}
	for range indent[1:] {
		t := end
		t.k = '<'
		l.add(t)
	}
	l.toks = append(l.toks, end)
	return l
}

func (l *lexer) number(i int, t *tok) int {
	j := i
	src := l.src
	if src[i] == '0' && i+1 < len(src) && strings.IndexByte("xXoObB", src[i+1]) >= 0 {
		for j = i + 2; j < len(src) && (letter(src[j]) || digit(src[j])); j++ {
		}
		n, ok := new(big.Int).SetString(src[i:j], 0)
		if !ok {
			bad(l.line, i-l.start, j-l.start, "invalid syntax")
		}
		t.k, t.v = '0', norm(n)
		return j
	}
	float := false
	for ; j < len(src); j++ {
		switch c := src[j]; {
		case digit(c) || c == '_':
		case c == '.':
			float = true
		case (c == 'e' || c == 'E') && j+1 < len(src) && (digit(src[j+1]) || (src[j+1] == '-' || src[j+1] == '+') && j+2 < len(src) && digit(src[j+2])):
			float = true
			j++
		case c == 'j' || c == 'J': // complex numbers
			panic(giveUp{})
		default:
			if letter(c) && c != 'j' && c != 'J' && !(keywords[word(src[j:])]) {
				bad(l.line, i-l.start, j-l.start, "invalid decimal literal")
			}
			goto end
		}
	}
end:
	s := strings.ReplaceAll(src[i:j], "_", "")
	t.k = '0'
	if float {
		t.v, _ = strconv.ParseFloat(s, 64)
		return j
	}
	if len(s) > 1 && s[0] == '0' && strings.Trim(s, "0") != "" {
		bad(l.line, i-l.start, i-l.start+1, "leading zeros in decimal integer literals are not permitted; use an 0o prefix for octal integers")
	}
	if len(s) > 4300 {
		bad(l.line, i-l.start, j-l.start, "Exceeds the limit (4300 digits) for integer string conversion: value has %d digits; use sys.set_int_max_str_digits() to increase the limit - Consider hexadecimal for huge integer literals to avoid decimal conversion limits.", len(s))
	}
	n, _ := new(big.Int).SetString(s, 10)
	t.v = norm(n)
	return j
}

func word(s string) string {
	i := 0
	for i < len(s) && (letter(s[i]) || digit(s[i])) {
		i++
	}
	return s[:i]
}

// str reads a string literal whose quote is at i.
func (l *lexer) str(i int, prefix string, t *tok) int {
	src := l.src
	q := src[i : i+1]
	triple := strings.HasPrefix(src[i:], strings.Repeat(q, 3))
	if triple {
		q = strings.Repeat(q, 3)
	}
	line, c0 := l.line, i-l.start
	j := i + len(q)
	for ; ; j++ {
		if j >= len(src) || src[j] == '\n' && !triple {
			if triple {
				bad(line, c0, c0+1, "unterminated triple-quoted string literal (detected at line %d)", len(l.lines))
			}
			bad(line, c0, c0+1, "unterminated %sstring literal (detected at line %d)", map[bool]string{true: "f-"}[strings.Contains(prefix, "f")], l.line)
		}
		if strings.HasPrefix(src[j:], q) {
			break
		}
		if src[j] == '\\' && j+1 < len(src) {
			j++
		}
		if src[j] == '\n' {
			l.line, l.start = l.line+1, j+1
		}
	}
	body := src[i+len(q) : j]
	t.bytes = strings.Contains(prefix, "b")
	raw := strings.Contains(prefix, "r")
	t.k = 's'
	switch {
	case strings.Contains(prefix, "f"):
		t.k, t.s, t.ok = 'f', body, raw
	case raw:
		t.s = body
	default:
		t.s = unescape(body, t.bytes, line, c0)
	}
	return j + len(q)
}

func unescape(s string, bytes bool, line, c0 int) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		put := func(v uint64) {
			if bytes {
				b.WriteByte(byte(v))
			} else {
				b.WriteRune(rune(v))
			}
		}
		n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i]]
		if k := strings.IndexByte("\\'\"abfnrtv\n", s[i]); k >= 0 {
			b.WriteString([]string{"\\", "'", "\"", "\a", "\b", "\f", "\n", "\r", "\t", "\v", ""}[k])
			continue
		}
		switch {
		case n > 0 && (n == 2 || !bytes):
			var v uint64
			err := strconv.ErrSyntax
			if i+n < len(s) {
				v, err = strconv.ParseUint(s[i+1:i+1+n], 16, 32)
			}
			if err != nil {
				if bytes {
					bad(line, c0, c0+1, "(value error) invalid \\x escape at position %d", i-1)
				}
				bad(line, c0, c0+1, "(unicode error) 'unicodeescape' codec can't decode bytes in position %d-%d: truncated \\%cXX escape", i-1, i, s[i])
			}
			put(v)
			i += n
		case s[i] >= '0' && s[i] <= '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 32)
			put(v)
			i = j - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Incomplete says whether a prompt should go on asking for lines.
func Incomplete(src string) (more bool) {
	defer func() {
		if e, ok := recover().(*syntaxError); ok {
			more = strings.Contains(e.msg, "was never closed") || strings.HasPrefix(e.msg, "unterminated triple")
		}
	}()
	l := lex(src)
	lines := strings.Split(strings.TrimRight(src, "\n"), "\n")
	last := lines[len(lines)-1]
	if strings.HasSuffix(src, "\n\n") || strings.TrimSpace(last) == "" {
		return false
	}
	n := len(l.toks)
	for n > 0 && (l.toks[n-1].k == 0 || l.toks[n-1].k == '\n' || l.toks[n-1].k == '<') {
		n--
	}
	head := false
	if len(l.toks) > 0 {
		head = strings.Contains(" if for while def class try with ", " "+l.toks[0].s+" ") || l.toks[0].s == "@"
	}
	return n > 0 && (l.toks[n-1].s == ":" && l.toks[n-1].k == 'o' || head)
}
