package js

import (
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"
)

// source is a text of a program and where it came from.
type source struct {
	file string
	text string
	from string // where the text was given to eval, for a trace
	raw  bool   // the message about an error in it shows the line
}

// unitCount is how long s is in UTF-16.
func unitCount(s string) (n int) {
	for _, r := range s {
		if n++; r > 0xffff {
			n++
		}
	}
	return n
}

// line is where a place in the text is: the line and the column, from 1, and the text of the line.
func (s *source) line(at int) (line, col int, text string) {
	at = max(0, min(at, len(s.text)))
	from := strings.LastIndexByte(s.text[:at], '\n') + 1
	text, _, _ = strings.Cut(s.text[from:], "\n")
	return strings.Count(s.text[:from], "\n") + 1, unitCount(s.text[from:at]) + 1, strings.TrimSuffix(text, "\r")
}

// The kinds of tokens.
const (
	tEnd = iota
	tName
	tWord // a name that is a word of the language
	tPrivate
	tNum
	tStr
	tTemplate
	tPunct
)

type token struct {
	kind   int
	s      string
	v      any // of a number
	at, to int
	nl     bool // there is a new line before it
	esc    bool // it has escapes that a word or a directive may not
}

// syntax is an error in the text.
type syntax struct {
	msg    string
	at, to int
	module bool // the text would be right as a module
}

const words = " break case catch class const continue debugger default delete do else enum export extends false finally for function if import in instanceof new null return super switch this throw true try typeof var void while with "

func isWord(s string) bool { return len(s) < 11 && strings.Contains(words, " "+s+" ") }

func nameStart(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '$' || r == '_' || r >= 0x80 && (unicode.IsLetter(r) || unicode.Is(unicode.Nl, r))
}

func namePart(r rune) bool {
	return nameStart(r) || r >= '0' && r <= '9' || r >= 0x80 && (unicode.In(r, unicode.Mn, unicode.Mc, unicode.Nd, unicode.Pc) || r == 0x200c || r == 0x200d)
}

func (p *parser) bad(msg string, at, to int) syntax {
	return syntax{msg: msg, at: at, to: max(to, at+1)}
}

// next reads a token.
func (p *parser) next() {
	p.last = p.t.to
	p.t = p.scan()
	p.n++
	p.in.step(8)
}

func (p *parser) blank() (nl bool) {
	s := p.src.text
	for p.i < len(s) {
		c := s[p.i]
		switch {
		case c == '\n':
			nl = true
			p.i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f':
			p.i++
		case c == '/' && p.i+1 < len(s) && s[p.i+1] == '/':
			n := strings.IndexByte(s[p.i:], '\n')
			if n < 0 {
				n = len(s) - p.i
			}
			p.i += n
		case c == '/' && p.i+1 < len(s) && s[p.i+1] == '*':
			n := strings.Index(s[p.i+2:], "*/")
			if n < 0 {
				panic(p.bad("Invalid or unexpected token", p.i, p.i+1))
			}
			nl = nl || strings.Contains(s[p.i:p.i+2+n], "\n")
			p.i += n + 4
		case c == '#' && p.i == 0 && strings.HasPrefix(s, "#!"):
			p.i = len(s)
			if n := strings.IndexByte(s, '\n'); n >= 0 {
				p.i = n
			}
		case c >= 0x80:
			r, n := utf8.DecodeRuneInString(s[p.i:])
			if !strings.ContainsRune(white, r) {
				return nl
			}
			nl = nl || r == 0x2028 || r == 0x2029
			p.i += n
		default:
			return nl
		}
	}
	return nl
}

var puncts = [...]string{">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**"}

func (p *parser) scan() (t token) {
	t.nl = p.blank()
	s := p.src.text
	t.at = p.i
	defer func() { t.to = p.i }()
	if p.i >= len(s) {
		return t
	}
	c := s[p.i]
	r, _ := utf8.DecodeRuneInString(s[p.i:])
	switch {
	case nameStart(r) || c == '\\':
		if t.s, t.esc = p.word(); t.kind == tEnd {
			t.kind = tName
			if isWord(t.s) {
				t.kind = tWord
			}
		}
		return t
	case c == '#':
		p.i++
		if p.i < len(s) {
			if r, _ := utf8.DecodeRuneInString(s[p.i:]); nameStart(r) || r == '\\' {
				t.s, _ = p.word()
				t.kind, t.s = tPrivate, "#"+t.s
				return t
			}
		}
		panic(p.bad("Invalid or unexpected token", t.at, p.i))
	case c >= '0' && c <= '9' || c == '.' && p.i+1 < len(s) && s[p.i+1] >= '0' && s[p.i+1] <= '9':
		t.kind = tNum
		t.v = p.number()
		t.s = s[t.at:p.i]
		return t
	case c == '"' || c == '\'':
		t.kind = tStr
		t.s, t.esc = p.text(c)
		return t
	case c == '`':
		t.kind = tTemplate
		p.i++
		return t
	}
	t.kind = tPunct
	for _, x := range puncts {
		if x[0] == c && strings.HasPrefix(s[p.i:], x) {
			if x == "?." && p.i+2 < len(s) && s[p.i+2] >= '0' && s[p.i+2] <= '9' {
				continue
			}
			t.s = x
			p.i += len(x)
			return t
		}
	}
	if strings.IndexByte("{}()[];,<>+-*/%&|^!~?:=.@", c) < 0 {
		panic(p.bad("Invalid or unexpected token", p.i, p.i+1))
	}
	t.s = s[p.i : p.i+1]
	p.i++
	return t
}

func (p *parser) word() (w string, esc bool) {
	s, from := p.src.text, p.i
	for p.i < len(s) {
		if s[p.i] == '\\' {
			break
		}
		r, n := utf8.DecodeRuneInString(s[p.i:])
		if !namePart(r) {
			return s[from:p.i], false
		}
		p.i += n
	}
	if p.i >= len(s) {
		return s[from:], false
	}
	b := []byte(s[from:p.i])
	for p.i < len(s) {
		if s[p.i] == '\\' {
			at := p.i
			p.i++
			if p.i >= len(s) || s[p.i] != 'u' {
				panic(p.bad("Invalid Unicode escape sequence", at, p.i))
			}
			r, ok := p.escape()
			if !ok || !namePart(r) {
				panic(p.bad("Invalid Unicode escape sequence", at, p.i))
			}
			b = utf8.AppendRune(b, r)
			continue
		}
		r, n := utf8.DecodeRuneInString(s[p.i:])
		if !namePart(r) {
			break
		}
		b = append(b, s[p.i:p.i+n]...)
		p.i += n
	}
	return string(b), true
}

// escape reads what follows a backslash and begins with x or u.
func (p *parser) escape() (r rune, ok bool) {
	s := p.src.text
	n := 2
	if s[p.i] == 'u' {
		n = 4
	}
	p.i++
	if n == 4 && p.i < len(s) && s[p.i] == '{' {
		end := strings.IndexByte(s[p.i:min(len(s), p.i+12)], '}')
		if end < 2 {
			return 0, false
		}
		f := digits(s[p.i+1:p.i+end], 16)
		p.i += end + 1
		return rune(f), f <= 0x10ffff
	}
	if p.i+n > len(s) {
		return 0, false
	}
	f := digits(s[p.i:p.i+n], 16)
	if f != f {
		return 0, false
	}
	p.i += n
	return rune(f), true
}

func (p *parser) number() any {
	s, from := p.src.text, p.i
	base := 10
	if s[p.i] == '0' && p.i+1 < len(s) {
		if b := map[byte]int{'x': 16, 'X': 16, 'b': 2, 'B': 2, 'o': 8, 'O': 8}[s[p.i+1]]; b > 0 {
			base = b
			p.i += 2
		}
	}
	for p.i < len(s) {
		c := s[p.i]
		if digit(c) < base || c == '_' || base == 10 && (c == '.' || c == 'e' || c == 'E' || (c == '+' || c == '-') && (s[p.i-1] == 'e' || s[p.i-1] == 'E')) {
			p.i++
			continue
		}
		break
	}
	n := strings.ReplaceAll(s[from:p.i], "_", "")
	if p.i < len(s) && s[p.i] == 'n' {
		p.i++
		x, ok := p.in.bigOf(n)
		if !ok {
			panic(p.bad("Invalid or unexpected token", from, p.i))
		}
		return x
	}
	if p.i < len(s) {
		if r, _ := utf8.DecodeRuneInString(s[p.i:]); nameStart(r) || r >= '0' && r <= '9' {
			panic(p.bad("Invalid or unexpected token", from, p.i+1))
		}
	}
	if len(n) > 1 && n[0] == '0' && strings.Trim(n, "01234567") == "" {
		return digits(n, 8)
	}
	f := parse(n)
	if f != f {
		panic(p.bad("Invalid or unexpected token", from, p.i))
	}
	return f
}

// text reads a string up to its quote.
func (p *parser) text(quote byte) (string, bool) {
	s, from := p.src.text, p.i
	p.i++
	for i := p.i; i < len(s); i++ {
		switch s[i] {
		case quote:
			t := s[p.i:i]
			p.i = i + 1
			return t, false
		case '\n':
			panic(p.bad("Invalid or unexpected token", from, i))
		case '\\':
			b := []byte(s[p.i:i])
			for p.i = i; p.i < len(s) && s[p.i] != quote && s[p.i] != '\n'; {
				if s[p.i] != '\\' {
					b = append(b, s[p.i])
					p.i++
					continue
				}
				var ok bool
				if b, ok = p.unescape(b, false); !ok {
					panic(p.bad("Invalid "+map[bool]string{true: "Unicode", false: "hexadecimal"}[s[min(len(s)-1, p.i-1)] == 'u']+" escape sequence", from, p.i))
				}
			}
			if p.i >= len(s) || s[p.i] == '\n' {
				panic(p.bad("Invalid or unexpected token", from, p.i))
			}
			p.i++
			return string(b), true
		}
	}
	p.i = len(s)
	panic(p.bad("Invalid or unexpected token", from, len(s)))
}

// unescape reads one escape and adds what it means to b.
func (p *parser) unescape(b []byte, template bool) ([]byte, bool) {
	s := p.src.text
	p.i++
	if p.i >= len(s) {
		return b, false
	}
	c := s[p.i]
	switch c {
	case 'x', 'u':
		r, ok := p.escape()
		if !ok {
			return b, false
		}
		if r < 0x10000 {
			return putUnit(b, uint16(r)), true //nolint:gosec // just looked
		}
		return utf8.AppendRune(b, r), true
	case '\r':
		p.i++
		if p.i < len(s) && s[p.i] == '\n' {
			p.i++
		}
		return b, true
	case '\n':
		p.i++
		return b, true
	}
	if c >= '0' && c <= '7' {
		n := 0
		from := p.i
		for p.i < len(s) && p.i < from+3 && s[p.i] >= '0' && s[p.i] <= '7' && n*8 < 256 {
			n = n*8 + int(s[p.i]-'0')
			p.i++
		}
		if template && (p.i-from > 1 || c != '0') {
			return b, false
		}
		return putUnit(b, uint16(n)), true //nolint:gosec // three digits
	}
	if i := strings.IndexByte("nrtbfv", c); i >= 0 {
		p.i++
		return append(b, "\n\r\t\b\f\v"[i]), true
	}
	_, n := utf8.DecodeRuneInString(s[p.i:])
	if r := s[p.i : p.i+n]; r != "\u2028" && r != "\u2029" {
		b = append(b, r...)
	}
	p.i += n
	return b, true
}

// chunk reads a piece of a template, up to its end or to what is to be filled in.
func (p *parser) chunk() (cooked any, raw string, end bool) {
	s, from := p.src.text, p.i
	var b []byte
	good := true
	for p.i < len(s) {
		switch c := s[p.i]; {
		case c == '`':
			raw = s[from:p.i]
			p.i++
			end = true
		case c == '$' && p.i+1 < len(s) && s[p.i+1] == '{':
			raw = s[from:p.i]
			p.i += 2
		case c == '\\':
			var ok bool
			at := p.i
			if b, ok = p.unescape(b, true); !ok {
				good = false
				p.i = max(p.i, at+1)
			}
			continue
		case c == '\r':
			p.i++
			if p.i < len(s) && s[p.i] == '\n' {
				p.i++
			}
			b = append(b, '\n')
			continue
		default:
			b = append(b, c)
			p.i++
			continue
		}
		p.in.charge(len(b))
		if good {
			cooked = string(b)
		}
		return cooked, strings.ReplaceAll(raw, "\r\n", "\n"), end
	}
	panic(p.bad("Unterminated template literal", from-1, len(s)))
}

// regex reads an expression whose first slash was read as an operator.
func (p *parser) regex() (body, flags string) {
	s := p.src.text
	from := p.t.at
	class := false
	for i := from + 1; i < len(s) && s[i] != '\n'; i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if class {
				continue
			}
			body = s[from+1 : i]
			j := i + 1
			for j < len(s) && namePart(rune(s[j])) {
				j++
			}
			p.i = j
			return body, s[i+1 : j]
		}
	}
	panic(p.bad("Invalid regular expression: missing /", from, len(s)))
}

func isBig(v any) bool { _, ok := v.(*big.Int); return ok }
