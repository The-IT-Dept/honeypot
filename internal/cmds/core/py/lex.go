package py

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of token.
const (
	tEnd = iota
	tName
	tNum
	tStr
	tFstr
	tOp
	tNewline
	tIndent
	tDedent
)

type tok struct {
	k          uint8
	kw, bytes  bool // a keyword; a bytes literal
	s          string
	v          Value
	parts      []fpart
	line, c0   int // columns are in bytes
	eline, c1  int
	start, end int // in the source
}

// fpart is text of an f-string, or a field of it.
type fpart struct {
	text  string
	field bool
	toks  []tok
	conv  byte
	spec  []fpart
	has   bool   // a spec
	eq    string // the text before "=", which is shown
	tok   tok    // where it is
}

// syntaxError is a mistake in the source.
type syntaxError struct {
	kind, msg   string
	line, c0    int
	eline, c1   int
	noText      bool // the compiler found it, which has no text to show
	lexed       bool // the tokenizer found it, which knows where it starts and no more
	atEnd, open bool // the source ends too early: a prompt goes on asking
}

// wrong is bad for what the parser finds, or what is only looked at with it.
func wrong(line, c0, c1 int, format string, a ...any) {
	panic(&syntaxError{kind: "SyntaxError", msg: fmt.Sprintf(format, a...), line: line, c0: c0, eline: line, c1: c1})
}

func bad(line, c0, c1 int, format string, a ...any) {
	panic(&syntaxError{kind: "SyntaxError", msg: fmt.Sprintf(format, a...), line: line, c0: c0, eline: line, c1: c1, lexed: true})
}

var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield") {
		keywords[k] = true
	}
}

func letter(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func digit(c byte) bool { return c >= '0' && c <= '9' }

// lexer makes tokens as they are asked for.
type lexer struct {
	file   *source
	src    string
	i      int
	line   int
	start  int // of the line
	open   []tok
	indent []int
	narrow []int // the same with tabs one column wide
	fresh  bool  // at the start of a line
	ended  bool
	out    []tok
	made   int
	most   int // tokens
	warns  *warned
	within string // the quotes of the f-string this is in a field of
	field  int    // how deep in the field of an f-string this is, or 0
	fs     int    // f-strings around this
}

func newLexer(s *source) *lexer {
	return &lexer{file: s, src: strings.TrimPrefix(s.text, "\ufeff"), warns: s.warns, line: 1, indent: []int{0}, narrow: []int{0}, fresh: true, most: 600_000}
}

var ops3 = map[string]bool{"**=": true, "//=": true, ">>=": true, "<<=": true, "...": true}
var ops2 = map[string]bool{"**": true, "//": true, ">>": true, "<<": true, "==": true, "!=": true, "<>": true, "<=": true, ">=": true, "->": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "&=": true, "|=": true, "^=": true, ":=": true, "@=": true}

func (l *lexer) lineText(n int) string { return lineOf(l.src, n) }

// put adds a token. What a statement has been read from is thrown away, and its place used again.
func (l *lexer) put(t tok) {
	if l.file.look(64); l.file.t == nil || l.file.lib {
		l.out = append(l.out, t)
	} else {
		l.out = push(l.file.t, l.out, t)
	}
}

func (l *lexer) mixed() {
	panic(&syntaxError{kind: "TabError", msg: "inconsistent use of tabs and spaces in indentation", line: l.line, eline: l.line})
}

// next adds at least one token to out.
func (l *lexer) next() {
	src := l.src
	for {
		if l.fresh && len(l.open) == 0 && l.field == 0 {
			l.fresh = false
			n, alt, j := 0, 0, l.i // the column with tabs of eight and with tabs of one, which must agree
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\f') {
				switch src[j] {
				case ' ':
					n++
				case '\t':
					n = (n/8 + 1) * 8
				default:
					n, alt = 0, -1
				}
				alt++
				j++
			}
			if j < len(src) && (src[j] == '\n' || src[j] == '#' || src[j] == '\r' && j+1 < len(src) && src[j+1] == '\n') { // an empty line does not count
				for j < len(src) && src[j] != '\n' {
					j++
				}
				l.fresh = true
				if l.i = j; j < len(src) {
					l.i++
					l.line, l.start = l.line+1, l.i
				}
				continue
			}
			if l.i = j; j >= len(src) {
				l.fresh = true
			} else {
				t := tok{line: l.line, eline: l.line, c0: j - l.start, c1: j - l.start, start: j, end: j}
				if top := len(l.indent) - 1; n > l.indent[top] && alt <= l.narrow[top] || n == l.indent[top] && alt != l.narrow[top] {
					l.mixed()
				} else if n > l.indent[top] {
					if len(l.indent) > 99 {
						panic(&syntaxError{kind: "IndentationError", msg: "too many levels of indentation", line: l.line, eline: l.line})
					}
					l.indent, l.narrow = append(l.indent, n), append(l.narrow, alt)
					t.k = tIndent
					l.put(t)
					return
				}
				had := false
				for n < l.indent[len(l.indent)-1] {
					l.indent, l.narrow = l.indent[:len(l.indent)-1], l.narrow[:len(l.indent)-1]
					if t.k = tDedent; n > l.indent[len(l.indent)-1] {
						end := len(l.lineText(l.line))
						panic(&syntaxError{kind: "IndentationError", msg: "unindent does not match any outer indentation level", line: l.line, eline: l.line, c0: end, c1: end})
					}
					l.put(t)
					had = true
				}
				if had && alt != l.narrow[len(l.narrow)-1] {
					l.mixed()
				} else if had {
					return
				}
			}
		}
		if l.i >= len(src) {
			l.finish()
			return
		}
		switch c := src[l.i]; {
		case c == ' ' || c == '\t' || c == '\f' || c == '\r':
			l.i++
		case c == '#':
			for l.i < len(src) && src[l.i] != '\n' {
				l.i++
			}
		case c == '\\' && (strings.HasPrefix(src[l.i+1:], "\n") || strings.HasPrefix(src[l.i+1:], "\r\n")):
			l.i += strings.IndexByte(src[l.i:], '\n') + 1
			if l.line, l.start = l.line+1, l.i; l.i >= len(src) {
				panic(&syntaxError{kind: "SyntaxError", msg: "unexpected EOF while parsing", line: l.line - 1, eline: l.line - 1, atEnd: true})
			}
		case c == '\\':
			bad(l.line, l.i-l.start+1, l.i-l.start+1, "unexpected character after line continuation character")
		case c == '\n':
			t := l.tok()
			l.i++
			l.line, l.start = l.line+1, l.i
			if len(l.open) == 0 && l.field == 0 {
				t.k, t.s, t.c1, t.end = tNewline, "\n", t.c0+1, l.i
				l.fresh = true
				l.put(t)
				return
			}
		default:
			l.one()
			return
		}
	}
}

func (l *lexer) tok() tok {
	return tok{line: l.line, eline: l.line, c0: l.i - l.start, start: l.i}
}

func (l *lexer) finish() {
	if n := len(l.open); n > 0 {
		o := l.open[n-1]
		panic(&syntaxError{kind: "SyntaxError", msg: "'" + o.s + "' was never closed", line: o.line, eline: o.line, c0: o.c0, c1: o.c0 + 1, open: true})
	}
	end := l.tok()
	end.c1, end.end = end.c0, l.i
	if l.ended {
		l.put(end)
		return
	}
	l.ended = true
	if n := len(l.src); n > 0 && l.src[n-1] != '\n' && !l.fresh || l.field > 0 {
		t := end
		t.k = tNewline
		l.put(t)
		end.line, end.eline, end.c0, end.c1 = end.line+1, end.line+1, 0, 0
	}
	for range l.indent[1:] {
		t := end
		t.k = tDedent
		l.put(t)
	}
	l.indent = l.indent[:1]
	l.put(end)
}

func (l *lexer) add(t tok) {
	t.end, t.eline, t.c1 = l.i, l.line, l.i-l.start
	if l.made++; l.made > l.most {
		panic(&syntaxError{kind: "MemoryError", line: l.line, eline: l.line})
	}
	l.put(t)
}

// one reads a token that begins here.
func (l *lexer) one() {
	src := l.src
	t := l.tok()
	c := src[l.i]
	switch {
	case digit(c) || c == '.' && l.i+1 < len(src) && digit(src[l.i+1]):
		l.number(&t)
	case letter(c) || c == '"' || c == '\'':
		j := l.i
		for j < len(src) && (letter(src[j]) || digit(src[j])) {
			j++
		}
		t.s = src[l.i:j]
		if j < len(src) && (src[j] == '"' || src[j] == '\'') && len(t.s) <= 2 && prefix(t.s) {
			p := strings.ToLower(t.s)
			l.i = j
			if strings.Contains(p, "f") {
				l.fstring(&t, strings.Contains(p, "r"))
			} else {
				l.str(&t, p)
			}
			break
		}
		if c >= 0x80 || strings.IndexFunc(t.s, func(r rune) bool { return r >= 0x80 }) >= 0 {
			for i, r := range t.s {
				if r == utf8.RuneError {
					bad(t.line, t.c0+i, t.c0+i+1, "(unicode error) 'utf-8' codec can't decode byte 0x%x in position %d: invalid start byte", t.s[i], i)
				}
				if r >= 0x80 && !unicode.IsLetter(r) && (i == 0 || !unicode.IsDigit(r) && !unicode.IsMark(r)) {
					bad(t.line, t.c0+i, t.c0+i+1, "invalid character '%c' (U+%04X)", r, r)
				}
			}
		}
		t.k, t.kw = tName, keywords[t.s]
		l.i = j
	default:
		t.k = tOp
		switch rest := src[l.i:]; {
		case len(rest) >= 3 && ops3[rest[:3]]:
			t.s = rest[:3]
		case len(rest) >= 2 && ops2[rest[:2]]:
			t.s = rest[:2]
		case strings.IndexByte("+-*/%@<>=()[]{},:.;&|^~", c) >= 0 || c == '!' && l.field > 0:
			t.s = rest[:1]
		case c == '!' || c == '$' || c == '?' || c == '`':
			wrong(l.line, t.c0, t.c0+1, "invalid syntax")
		default:
			bad(l.line, t.c0, t.c0+1, "invalid non-printable character U+%04X", c)
		}
		switch t.s {
		case "(", "[", "{":
			if len(l.open) >= 200 {
				bad(l.line, t.c0, t.c0+1, "too many nested parentheses")
			}
			l.open = append(l.open, t)
		case ")", "]", "}":
			n := len(l.open)
			if n == 0 {
				if l.field > 0 {
					break // the end of the field
				}
				bad(l.line, t.c0, t.c0+1, "unmatched '%s'", t.s)
			}
			if o := l.open[n-1]; strings.Index("([{", o.s) != strings.Index(")]}", t.s) {
				if o.line != l.line {
					bad(l.line, t.c0, t.c0+1, "closing parenthesis '%s' does not match opening parenthesis '%s' on line %d", t.s, o.s, o.line)
				}
				bad(l.line, t.c0, t.c0+1, "closing parenthesis '%s' does not match opening parenthesis '%s'", t.s, o.s)
			}
			l.open = l.open[:n-1]
		}
		l.i += len(t.s)
	}
	l.add(t)
}

func prefix(s string) bool {
	switch strings.ToLower(s) {
	case "", "r", "b", "u", "f", "rb", "br", "rf", "fr":
		return true
	}
	return false
}

func word(s string) string {
	i := 0
	for i < len(s) && (letter(s[i]) || digit(s[i])) {
		i++
	}
	return s[:i]
}

func (l *lexer) number(t *tok) {
	i := l.i
	src := l.src
	t.k = tNum
	if src[i] == '0' && i+1 < len(src) && strings.IndexByte("xXoObB", src[i+1]) >= 0 {
		j := i + 2
		for ; j < len(src) && (letter(src[j]) || digit(src[j])); j++ {
		}
		n := l.integer(src[i:j], 0)
		if n == nil {
			kind, digits := "hexadecimal", "0123456789abcdefABCDEF_"
			switch src[i+1] {
			case 'o', 'O':
				kind, digits = "octal", "01234567_"
			case 'b', 'B':
				kind, digits = "binary", "01_"
			}
			k := i + 2
			for ; k < j; k++ {
				if strings.IndexByte(digits, src[k]) < 0 {
					if digit(src[k]) {
						bad(l.line, k-l.start, k-l.start+1, "invalid digit '%c' in %s literal", src[k], kind)
					}
					break
				}
			}
			bad(l.line, k-l.start-1, k-l.start, "invalid %s literal", kind)
		}
		t.v, l.i = norm(n), j
		return
	}
	float, j := false, i
loop:
	for ; j < len(src); j++ {
		switch c := src[j]; {
		case digit(c):
		case c == '_' && j+1 < len(src) && digit(src[j+1]):
		case c == '.' && !float:
			float = true
		case (c == 'e' || c == 'E') && j+1 < len(src) && (digit(src[j+1]) || (src[j+1] == '-' || src[j+1] == '+') && j+2 < len(src) && digit(src[j+2])):
			float = true
			for j += 2; j < len(src) && (digit(src[j]) || src[j] == '_'); j++ {
			}
			break loop
		default:
			break loop
		}
	}
	l.file.cost(j - i)
	s := strings.ReplaceAll(src[i:j], "_", "")
	l.i = j
	if j < len(src) && (src[j] == 'j' || src[j] == 'J') {
		f, _ := strconv.ParseFloat(s, 64)
		t.v = complex(0, f)
		l.i++
		return
	}
	if j < len(src) && letter(src[j]) && !keywords[word(src[j:])] {
		if src[j] == '_' {
			j++
		}
		bad(l.line, j-l.start-1, j-l.start, "invalid decimal literal")
	}
	if float {
		t.v, _ = strconv.ParseFloat(s, 64)
		return
	}
	if len(s) > 1 && s[0] == '0' && strings.Trim(s, "0") != "" {
		bad(l.line, i-l.start, i-l.start+1, "leading zeros in decimal integer literals are not permitted; use an 0o prefix for octal integers")
	}
	if len(s) > 4300 {
		bad(l.line, i-l.start, j-l.start, "Exceeds the limit (4300 digits) for integer string conversion: value has %d digits; use sys.set_int_max_str_digits() to increase the limit - Consider hexadecimal for huge integer literals to avoid decimal conversion limits.", len(s))
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		t.v = v
		return
	}
	t.v = norm(l.integer(s, 10))
}

// integer is SetString of a number, with 0 of one that says its base; or nil.
func (l *lexer) integer(s string, base int) *big.Int {
	if t := l.file.t; t != nil && len(s) > 1000 {
		if base == 0 {
			base = map[byte]int{'x': 16, 'o': 8, 'b': 2}[s[1]|0x20]
			d := s[2:]
			for i := range len(d) {
				if d[i] == '_' && (i+1 == len(d) || d[i+1] == '_') {
					return nil
				}
			}
			s = t.replaced(d, "_", "", -1)
		}
		return t.number(s, base)
	}
	n, ok := new(big.Int).SetString(s, base)
	if !ok {
		return nil
	}
	return n
}

// quote says what a string that begins here ends with.
func (l *lexer) quote() (q string) {
	q = l.src[l.i : l.i+1]
	if strings.HasPrefix(l.src[l.i:], q+q+q) {
		return q + q + q
	}
	return q
}

func (l *lexer) unterminated(line, c0 int, what string, triple bool) {
	if triple {
		n := strings.Count(l.src, "\n") + 1
		if strings.HasSuffix(l.src, "\n") {
			n--
		}
		panic(&syntaxError{kind: "SyntaxError", msg: fmt.Sprintf("unterminated triple-quoted %sstring literal (detected at line %d)", what, n), line: line, eline: line, c0: c0, c1: c0 + 1, open: true, lexed: true})
	}
	bad(line, c0, c0+1, "unterminated %sstring literal (detected at line %d)", what, l.line)
}

// str reads a string literal whose quote is here.
func (l *lexer) str(t *tok, prefix string) {
	src := l.src
	q := l.quote()
	j := l.i + len(q)
	from := j
	for ; ; j++ {
		if j >= len(src) || src[j] == '\n' && len(q) == 1 {
			if l.field > 0 && q == l.within {
				bad(l.line, t.c0, t.c0+1, "f-string: expecting '}'")
			}
			l.unterminated(t.line, t.c0, "", len(q) == 3)
		}
		if src[j] == q[0] && strings.HasPrefix(src[j:], q) {
			break
		}
		if src[j] == '\\' && j+1 < len(src) {
			if j++; src[j] == '\r' && j+1 < len(src) && src[j+1] == '\n' {
				j++
			}
		}
		if src[j] == '\n' {
			l.line, l.start = l.line+1, j+1
		}
	}
	l.file.cost(j - from)
	body := strings.ReplaceAll(src[from:j], "\r\n", "\n")
	l.i = j + len(q)
	t.k, t.bytes = tStr, strings.Contains(prefix, "b")
	if t.bytes {
		for i := range len(body) {
			if body[i] >= 0x80 {
				wrong(t.line, t.c0, l.i-l.start, "bytes can only contain ASCII literal characters")
			}
		}
	}
	if t.s = body; !strings.Contains(prefix, "r") {
		t.s = l.unescape(body, t.bytes, t.line, t.c0, l.i-l.start)
	}
}

const escapes = "\\'\"abfnrtv\n"

var escaped = []string{"\\", "'", "\"", "\a", "\b", "\f", "\n", "\r", "\t", "\v", ""}

func (l *lexer) unescape(s string, bytes bool, line, c0, c1 int) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	l.file.cost(len(s))
	var b strings.Builder
	b.Grow(len(s)) // an escape is never shorter than what it stands for
	for i := 0; i < len(s); i++ {
		if i&(1<<14-1) == 0 {
			l.file.look(1 << 14)
		}
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if k := strings.IndexByte(escapes, s[i]); k >= 0 {
			b.WriteString(escaped[k])
			continue
		}
		put := func(v uint64) {
			if bytes {
				b.WriteByte(byte(v))
			} else {
				b.WriteString(chr(rune(v)))
			}
		}
		n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i]]
		switch {
		case n > 0 && (n == 2 || !bytes):
			var v uint64
			err := strconv.ErrSyntax
			if i+n < len(s) {
				v, err = strconv.ParseUint(s[i+1:i+1+n], 16, 32)
			}
			if err != nil {
				if bytes {
					wrong(line, c0, max(c0+1, c1), "(value error) invalid \\x escape at position %d", i-1)
				}
				end := i
				for end+1 < len(s) && end < i+n && strings.IndexByte("0123456789abcdefABCDEF", s[end+1]) >= 0 {
					end++
				}
				wrong(line, c0, max(c0+1, c1), "(unicode error) 'unicodeescape' codec can't decode bytes in position %d-%d: truncated \\%c%s escape", i-1, end, s[i], strings.Repeat("X", n))
			}
			if v > unicode.MaxRune {
				wrong(line, c0, max(c0+1, c1), "(unicode error) 'unicodeescape' codec can't decode bytes in position %d-%d: illegal Unicode character", i-1, i+n)
			}
			put(v)
			i += n
		case s[i] >= '0' && s[i] <= '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 32)
			if v > 0o377 {
				l.warns.add(line, "invalid octal escape sequence '\\%s'", s[i:j])
			}
			put(v)
			i = j - 1
		case s[i] == 'N' && !bytes && i+1 < len(s) && s[i+1] == '{':
			j := strings.IndexByte(s[i:], '}')
			if j > 0 {
				l.file.look(20000 * 64)
				if r, ok := runeNamed(s[i+2 : i+j]); ok {
					b.WriteRune(r)
					i += j
					continue
				}
			}
			wrong(line, c0, max(c0+1, c1), "(unicode error) 'unicodeescape' codec can't decode bytes in position %d-%d: unknown Unicode character name", i-1, i+max(j, 0))
		default:
			r, _ := utf8.DecodeRuneInString(s[i:])
			l.warns.add(line, "invalid escape sequence '\\%c'", r)
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// fstring reads an f-string whose quote is here. The fields are lexed where they stand, so quotes may be used again in
// them.
func (l *lexer) fstring(t *tok, raw bool) {
	if l.fs++; l.fs > 150 {
		bad(l.line, l.i-l.start, l.i-l.start+1, "too many nested f-strings")
	}
	defer func() { l.fs-- }()
	q := l.quote()
	l.i += len(q)
	t.k = tFstr
	t.parts = l.fparts(*t, q, raw, false, 0)
	l.i += len(q)
}

func (l *lexer) fparts(t tok, q string, raw, spec bool, depth int) (out []fpart) {
	src := l.src
	from := l.i
	var text strings.Builder
	flush := func() {
		l.file.cost(3 * (l.i - from))
		lit := strings.ReplaceAll(src[from:l.i], "\r\n", "\n")
		if !raw {
			lit = l.unescape(lit, false, t.line, t.c0, t.c0+1)
		}
		text.WriteString(lit)
	}
	done := func() {
		if text.Len() > 0 {
			l.file.cost(600)
			out = append(out, fpart{text: text.String()})
			text.Reset()
		}
	}
	for {
		if l.i >= len(src) || src[l.i] == '\n' && len(q) == 1 {
			if spec {
				bad(l.line, l.i-l.start, l.i-l.start+1, "f-string: expecting '}'")
			}
			l.unterminated(t.line, t.c0, "f-", len(q) == 3)
		}
		switch c := src[l.i]; {
		case strings.HasPrefix(src[l.i:], q):
			flush()
			done()
			if spec {
				bad(l.line, l.i-l.start, l.i-l.start+1, "f-string: expecting '}'")
			}
			return out
		case c == '\n':
			l.i++
			l.line, l.start = l.line+1, l.i
		case c == '\\' && !raw && strings.HasPrefix(src[l.i:], `\N{`):
			if j := strings.IndexByte(src[l.i:], '}'); j > 0 {
				l.i += j
			}
			l.i++
		case c == '\\' && l.i+1 < len(src):
			if l.i++; src[l.i] == '\n' {
				l.i--
				l.i += 2
				l.line, l.start = l.line+1, l.i
			} else if src[l.i] != '{' && src[l.i] != '}' {
				l.i++
			}
		case (c == '{' || c == '}') && !spec && l.i+1 < len(src) && src[l.i+1] == c:
			l.i++
			flush()
			l.i++
			from = l.i
		case c == '}':
			flush()
			done()
			if spec {
				return out
			}
			bad(l.line, l.i-l.start, l.i-l.start+1, "f-string: single '}' is not allowed")
		case c == '{':
			flush()
			if depth > 1 {
				bad(l.line, l.i-l.start, l.i-l.start+1, "f-string: expressions nested too deeply")
			}
			f := l.ffield(t, q, raw, depth)
			text.WriteString(f.eq)
			done()
			l.file.cost(600)
			out = append(out, f)
			from = l.i
		default:
			l.i++
		}
	}
}

func (l *lexer) ffield(t tok, q string, raw bool, depth int) fpart {
	f := fpart{field: true, tok: l.tok()}
	f.tok.k, f.tok.s = tOp, "{"
	l.i++
	from := l.i
	out, open, field, within := l.out, l.open, l.field, l.within
	l.out, l.open, l.field, l.within = nil, nil, 1, q
	defer func() { l.out, l.open, l.field, l.within = out, open, field, within }()
	var end tok
	for {
		n := len(l.out)
		if len(q) == 1 && len(l.open) == 0 {
			j := l.i
			for j < len(l.src) && (l.src[j] == ' ' || l.src[j] == '\t') {
				j++
			}
			if j >= len(l.src) || l.src[j] == '\n' || l.src[j] == q[0] && n > 0 && l.out[n-1].k != tOp {
				bad(l.line, j-l.start, j-l.start+1, "f-string: expecting '}'")
			}
		}
		l.next()
		if end = l.out[n]; end.k == tEnd || end.k == tNewline {
			bad(f.tok.line, f.tok.c0, f.tok.c0+1, "'{' was never closed")
		}
		if len(l.open) > 0 {
			continue
		}
		if end.k != tOp {
			continue
		}
		if end.s == ":=" { // not a walrus here, but a format that begins with =
			l.i--
			end.s = ":"
			l.out[n] = end
		}
		if end.s == "}" || end.s == ":" || end.s == "!" {
			break
		}
	}
	f.toks = l.out[:len(l.out)-1]
	text := l.src[from:end.start]
	if n := len(f.toks); n > 0 && f.toks[n-1].k == tOp && f.toks[n-1].s == "=" {
		f.eq = text
		f.toks = f.toks[:n-1]
		f.conv = 'r'
	}
	if len(f.toks) == 0 {
		if f.eq != "" {
			wrong(end.line, end.c0, end.c1, "f-string: valid expression required before '='")
		}
		wrong(end.line, end.c0, end.c1, "f-string: valid expression required before '%s'", end.s)
	}
	last := f.toks[len(f.toks)-1]
	f.toks = append(f.toks, tok{k: tNewline, line: end.line, eline: end.line, c0: end.c0, c1: end.c1, s: end.s}, tok{line: last.eline, eline: last.eline, c0: last.c1, c1: last.c1})
	if end.s == "!" {
		w := word(l.src[l.i:])
		if w == "" {
			wrong(l.line, l.i-l.start, l.i-l.start+1, "f-string: conversion type must come right after the exclamation mark")
		}
		if w != "r" && w != "s" && w != "a" {
			wrong(l.line, l.i-l.start, l.i-l.start+len(w), "f-string: invalid conversion character '%s': expected 's', 'r', or 'a'", w)
		}
		f.conv = w[0]
		if l.i++; l.i >= len(l.src) || l.src[l.i] != ':' && l.src[l.i] != '}' {
			bad(l.line, l.i-l.start, l.i-l.start+1, "f-string: expecting ':' or '}'")
		}
		end.s = l.src[l.i : l.i+1]
		l.i++
	}
	if end.s == ":" {
		l.field = field
		if f.has = true; f.eq != "" && f.conv == 'r' && !strings.Contains(l.src[from:l.i], "!r") {
			f.conv = 0
		}
		f.spec = l.fparts(t, q, raw, true, depth+1)
		l.i++
	}
	f.tok.end = l.i
	f.tok.eline, f.tok.c1 = l.line, l.i-l.start
	return f
}

// skip passes over the lines of a block that is indented by more than indent, and says where it begins. The library's
// functions are read only when they are called.
func (l *lexer) skip(indent int) {
	src := l.src
	for l.i < len(src) {
		j := l.i
		n := 0
		for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
			if n++; src[j] == '\t' {
				n = (n + 7) / 8 * 8
			}
			j++
		}
		if j < len(src) && src[j] != '\n' && src[j] != '#' && n <= indent {
			break
		}
		depth := 0
		for j < len(src) {
			switch c := src[j]; c {
			case '\n':
				j++
				l.line, l.start = l.line+1, j
				if depth == 0 {
					goto line
				}
				continue
			case '#':
				for j < len(src) && src[j] != '\n' {
					j++
				}
				continue
			case '\\':
				if j++; j < len(src) && src[j] == '\n' {
					l.line, l.start = l.line+1, j+1
				}
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case '"', '\'':
				q := src[j : j+1]
				if strings.HasPrefix(src[j:], q+q+q) {
					q += q + q
				}
				for j += len(q); j < len(src) && !strings.HasPrefix(src[j:], q); j++ {
					if src[j] == '\\' {
						j++
					}
					if j < len(src) && src[j] == '\n' {
						l.line, l.start = l.line+1, j+1
					}
				}
				j += len(q) - 1
			}
			j++
		}
	line:
		l.i = min(j, len(src))
	}
	l.fresh, l.out = true, nil
}
