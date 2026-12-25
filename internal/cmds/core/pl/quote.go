package pl

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// quoteWords are the operators that take a text between delimiters of the program's choice, and how many parts it has.
var quoteWords = map[string]int{"q": 1, "qq": 1, "qw": 1, "qx": 1, "m": 1, "qr": 1, "s": 2, "tr": 2, "y": 2}

// delimited reads a quoted text from its opening delimiter on, and returns it as written.
func (p *parser) delimited() (string, byte) {
	open := p.src[p.i]
	shut, start, line := open, p.i+1, p.line()
	if i := strings.IndexByte("([{<", open); i >= 0 {
		shut = ")]}>"[i]
	}
	depth := 1
	for j := start; j < len(p.src); j++ {
		switch p.src[j] {
		case '\\':
			j++
		case shut:
			if depth--; depth == 0 {
				p.i = j + 1
				return p.src[start:j], open
			}
		case open: // which shut is too, when it has no pair
			depth++
		}
	}
	q := "'"
	if shut == '\'' {
		q = "\""
	}
	if shut == '"' {
		q = "'"
	}
	panic(&syntax{text: fmt.Sprintf("Can't find string terminator %s%c%s anywhere before EOF at %s line %d.", q, shut, q, p.file, line), whole: true})
}

func (p *parser) quoted(c byte, kind string) *node {
	line := p.line()
	s, open := p.delimited()
	switch kind {
	case "'", "q":
		return p.constant(strings.ReplaceAll(bared(s, open), `\\`, `\`))
	case "`", "qx":
		if open == '\'' {
			return p.at("bt", p.constant(s))
		}
		return p.at("bt", p.inside(bared(s, open), line, false))
	case "qw":
		n := p.at("list")
		for w := range strings.FieldsSeq(bared(s, open)) {
			n.a = append(n.a, p.constant(strings.ReplaceAll(w, `\\`, `\`)))
		}
		if p.space(); p.next(0) == '[' {
			p.i++
			return p.at("lslice", n, p.args("]"))
		}
		return p.at("paren", n)
	}
	return p.inside(bared(s, open), line, false)
}

// bared is a quoted text without the backslashes that only kept its delimiters from ending it. Perl takes them off
// before it reads the text, so "@{[ \"x\" ]}" holds a plain "x".
func bared(s string, open byte) string {
	shut := open
	if i := strings.IndexByte("([{<", open); i >= 0 {
		shut = ")]}>"[i]
	}
	if open == '\\' || strings.IndexByte(s, '\\') < 0 {
		return s
	}
	b := make([]byte, 0, min(len(s), 1<<20))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if i++; s[i] != open && s[i] != shut {
				b = append(b, '\\')
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// pattern is what a match, a substitution or a transliteration knows besides its texts.
type pattern struct {
	flags string
	tr    *trans
}

func (p *parser) regex(kind string) *node {
	line := p.line()
	part := func(what string) (string, byte) {
		defer func() {
			if e := recover(); e != nil {
				if s, ok := e.(*syntax); ok && strings.HasPrefix(s.text, "Can't find string") {
					s.text = fmt.Sprintf("%s not terminated at %s line %d.", what, p.file, line)
				}
				panic(e)
			}
		}()
		return p.delimited()
	}
	s, open := part(map[string]string{"m": "Search pattern", "qr": "Search pattern", "s": "Substitution pattern", "tr": "Transliteration pattern"}[kind])
	flags := func(all string) string {
		j := p.i
		for letter(p.next(0)) && strings.IndexByte(all, p.next(0)) >= 0 {
			p.i++
		}
		f := p.src[j:p.i]
		if w := p.nextWord(); w != "" && !strings.Contains(" x eq ne lt gt le ge cmp and or xor if unless while until for foreach isa ", " "+w+" ") {
			p.later("Unknown regexp modifier \"/%s\" at %s line %d, near \"%s\"", w[:1], p.file, p.line(), "=~ ")
		}
		return f
	}
	inside := func(s string) *node {
		if open == '\'' {
			return p.constant(s)
		}
		return p.inside(s, line, true)
	}
	if strings.IndexByte("([{<", open) < 0 {
		s = bared(s, open) // so m|a\|b| finds an a or a b, as it does in Perl
	}
	pat := &pattern{}
	if kind == "m" || kind == "qr" {
		pat.flags = flags("msixpodualngc")
		n := p.at("match", nil, inside(s))
		if n.v = pat; kind == "qr" {
			n.k = "qr"
		}
		return n
	}
	at := p.i
	if strings.IndexByte("([{<", open) >= 0 {
		p.space()
		if p.i >= len(p.src) {
			p.i = at
		}
	} else {
		p.i--
	}
	if p.i >= len(p.src) {
		panic(&syntax{text: fmt.Sprintf("%s not terminated at %s line %d.", map[string]string{"s": "Substitution replacement", "tr": "Transliteration replacement"}[kind], p.file, line), whole: true})
	}
	from := p.line()
	rep, by := part(map[string]string{"s": "Substitution replacement", "tr": "Transliteration replacement"}[kind])
	rep = bared(rep, by)
	if kind == "tr" {
		s = bared(s, open)
		pat.flags = flags("cdsr")
		pat.tr = p.translation(s, rep, pat.flags)
		n := p.at("tr", nil)
		n.v = pat
		return n
	}
	pat.flags = flags("msixpodualngcer")
	n := p.at("subst", nil, inside(s), nil)
	n.v = pat
	switch {
	case strings.Contains(pat.flags, "e"):
		p.within(rep, from, func() {
			b := p.at("block")
			p.scoped(func() {
				for p.space(); p.i < len(p.src); p.space() {
					if p.src[p.i] == '}' {
						p.fail()
					}
					if s := p.stmt(); s != nil {
						b.a = append(b.a, s)
					}
				}
			})
			n.a[2] = p.at("do", b)
		})
		if strings.Count(pat.flags, "e") > 1 {
			n.a[2] = p.evalOf(n.a[2])
		}
	case by == '\'' && open == '\'':
		n.a[2] = p.constant(rep)
	default:
		n.a[2] = p.inside(rep, from, false)
	}
	return n
}

// within reads another text as if it stood here.
func (p *parser) within(src string, line int, f func()) {
	old := *p
	p.src, p.i, p.first, p.seen, p.lines, p.docs, p.inText = src, 0, line, 0, 0, nil, false
	f()
	p.src, p.i, p.first, p.seen, p.lines, p.docs, p.inText = old.src, old.i, old.first, old.seen, old.lines, old.docs, old.inText
}

// inside reads a text in which variables stand for their values. In a pattern the backslashes are left alone.
func (p *parser) inside(s string, line int, pattern bool) (n *node) {
	defer p.enter()()
	p.within(s, line, func() {
		p.inText = true
		n = p.interpolate(pattern, line)
	})
	return n
}

// group is a part of a text that \U, \L, \Q, \u or \l is about.
type group struct {
	by  byte
	n   *node
	lit []byte
}

func (p *parser) interpolate(pattern bool, line int) *node {
	groups := []*group{{n: p.at("i")}}
	top := func() *group { return groups[len(groups)-1] }
	flush := func() {
		if g := top(); len(g.lit) > 0 {
			g.n.a = append(g.n.a, p.constant(string(g.lit)))
			g.lit = nil
		}
	}
	var pop func()
	add := func(x *node) {
		flush()
		g := top()
		if g.n.a = append(g.n.a, x); g.by == 'u' || g.by == 'l' {
			pop()
		}
	}
	pop = func() {
		flush()
		g := top()
		groups = groups[:len(groups)-1]
		add(p.op("fn", map[byte]string{'U': "uc", 'L': "lc", 'Q': "quotemeta", 'u': "ucfirst", 'l': "lcfirst", 'F': "fc"}[g.by], simple(g.n)))
	}
	push := func(by byte) {
		flush()
		groups = append(groups, &group{by: by, n: p.at("i")})
	}
	put := func(b ...byte) {
		g := top()
		g.lit = append(g.lit, b...)
		if g.by == 'u' || g.by == 'l' {
			pop()
		}
	}
	s := p.src
	for p.i < len(s) {
		c, next := s[p.i], p.next(1)
		switch {
		case c == '\\' && p.i+1 < len(s) && strings.IndexByte("ULQEulF", next) >= 0:
			p.i += 2
			switch {
			case next == 'E':
				if len(groups) > 1 {
					pop()
				}
			case (next == 'L' || next == 'U') && p.next(0) == '\\' && (p.next(1) == 'u' || p.next(1) == 'l'):
				push(p.next(1))
				p.i += 2
				push(next)
			default:
				if g := top(); (next == 'L' && g.by == 'U') || (next == 'U' && g.by == 'L') {
					pop()
				}
				push(next)
			}
		case c == '\\' && p.i+1 < len(s):
			if pattern {
				if top().by == 'Q' {
					put(c)
					p.i++
					continue
				}
				put(c, next)
				p.i += 2
				continue
			}
			b, w := p.escape(s[p.i:])
			put(b...)
			p.i += w
		case c == '$' && p.varAhead(pattern), c == '@' && (next == '{' || next == '$' || letter(next) || next == ':' && p.next(2) == ':' || (next == '-' || next == '+') && !pattern):
			add(p.embedded(pattern, line))
		default:
			put(c)
			p.i++
		}
	}
	for len(groups) > 1 {
		pop()
	}
	flush()
	return simple(groups[0].n)
}

func simple(n *node) *node {
	if len(n.a) == 0 {
		n.k, n.v = "c", ""
	} else if len(n.a) == 1 && n.a[0].k == "c" {
		n.k, n.v, n.a = "c", n.a[0].v, nil
	}
	return n
}

// varAhead says whether the $ here starts a variable.
func (p *parser) varAhead(pattern bool) bool {
	c, d := p.next(1), p.next(2)
	switch {
	case c == 0:
		return false
	case word(c), c == '{', c == ':' && d == ':' && letter(p.next(3)):
		return true
	case c == '$':
		return !pattern || word(d) || d == '{' || d == '$'
	case c == '#':
		return letter(d) || d == '{' || d == '$'
	case c == '^':
		return !pattern && d >= 'A' && d <= 'Z'
	case pattern:
		return c == '&' || c == ',' || c == ';' || c == '.' || c == '/'
	}
	return strings.IndexByte("&`'+@!,;./\\0?<>[]-(", c) >= 0
}

// embedded reads a variable in a text, with its subscripts.
func (p *parser) embedded(pattern bool, line int) *node {
	sigil := p.src[p.i : p.i+1]
	if p.i++; sigil == "$" && p.next(0) == '#' {
		p.i--
		return p.dollar()
	}
	x := p.variable(sigil)
	done := x.k == "el" || x.k == "hel" || x.k == "slice" || x.k == "hslice"
	open := func() bool {
		r := p.src[p.i:]
		if r == "" || r[0] != '[' && r[0] != '{' {
			return false
		}
		if r[0] == '{' {
			return !pattern || len(r) < 2 || !digit(r[1]) && r[1] != ','
		}
		if strings.IndexByte(r, ']') < 0 {
			if pattern {
				return false
			}
			p.bad("Missing right curly or square bracket at %s line %d, within string\nsyntax error at %s line %d, at EOF", p.file, line, p.file, line)
		}
		return sigil == "@" && !pattern || indexLike(r, pattern)
	}
	switch {
	case done:
	case open():
		x = p.subscript(x, sigil)
	default:
		p.named1(x, sigil)
		if sigil == "$" && !strings.HasPrefix(p.src[p.i:], "->[") && !strings.HasPrefix(p.src[p.i:], "->{") {
			return x
		}
	}
	if sigil == "@" {
		return p.at("joined", x)
	}
	for {
		r := p.src[p.i:]
		sub := x.k == "el" || x.k == "hel"
		if strings.HasPrefix(r, "->[") || strings.HasPrefix(r, "->{") {
			at := p.i
			if p.i += 2; !open() {
				p.i = at
				return x
			}
		} else if !sub || !open() {
			return x
		}
		c := p.src[p.i]
		p.i++
		p.inText = false
		if c == '[' {
			x = p.at("el", p.at("@*", x), p.expr())
			p.want("]")
		} else {
			x = p.at("hel", p.at("%*", x), p.key())
		}
		p.inText = true
	}
}

// indexLike tells an index from a class of characters.
func indexLike(r string, pattern bool) bool {
	i := strings.IndexByte(r, ']')
	if i < 2 {
		return false
	}
	s := r[1:i]
	if strings.Trim(strings.TrimPrefix(s, "-"), "0123456789") == "" {
		return s != "-"
	}
	if s[0] == '$' && len(s) > 1 {
		return !pattern || strings.Trim(s[1:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-#$") == ""
	}
	return !pattern && (letter(s[0]) || s[0] == '#' || s[0] == '-' && len(s) > 1 && s[1] == '$')
}

// chr is a character as a string of bytes: one for those up to 255, as UTF-8 for the others.
func chr(n int64) []byte {
	if n >= 0 && n < 256 {
		return []byte{byte(n)}
	}
	if n < 0 || n > utf8.MaxRune {
		n = utf8.RuneError
	}
	return utf8.AppendRune(nil, rune(n))
}

// escape is what a backslash and what follows it stand for, and how much of the text that is.
func (p *parser) escape(s string) ([]byte, int) {
	switch c := s[1]; c {
	case 'n':
		return []byte{'\n'}, 2
	case 't':
		return []byte{'\t'}, 2
	case 'r':
		return []byte{'\r'}, 2
	case 'a':
		return []byte{'\a'}, 2
	case 'e':
		return []byte{0x1b}, 2
	case 'f':
		return []byte{'\f'}, 2
	case 'b':
		return []byte{'\b'}, 2
	case 'c':
		if len(s) > 2 {
			return []byte{(s[2] &^ map[bool]byte{true: 0x20}[s[2] >= 'a' && s[2] <= 'z']) ^ 64}, 3
		}
		return nil, 2
	case 'x', 'o':
		base := map[byte]int{'x': 16, 'o': 8}[c]
		if strings.HasPrefix(s[2:], "{") {
			if i := strings.IndexByte(s, '}'); i > 0 {
				n, _ := strconv.ParseInt(strings.TrimSpace(s[3:i]), base, 32)
				return chr(n), i + 1
			}
		}
		j := 2
		for c == 'x' && j < len(s) && j < 4 && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
			j++
		}
		n, _ := strconv.ParseUint(s[2:j], 16, 8)
		return []byte{byte(n)}, j
	case 'N':
		if strings.HasPrefix(s, `\N{U+`) {
			if i := strings.IndexByte(s, '}'); i > 0 {
				n, _ := strconv.ParseInt(s[5:i], 16, 32)
				return chr(n), i + 1
			}
		}
		panic(giveUp{`\N{}`})
	case '0', '1', '2', '3', '4', '5', '6', '7':
		j := 1
		for j < len(s) && j < 4 && s[j] >= '0' && s[j] <= '7' {
			j++
		}
		n, _ := strconv.ParseUint(s[1:j], 8, 16)
		return chr(int64(n)), j //nolint:gosec // it has 9 bits
	default:
		return []byte{c}, 2
	}
}

// trans is what tr/// does with each byte: to is less than 0 for one that it leaves alone, and 256 for one that goes.
type trans struct {
	to      [256]int16
	squeeze bool
	ret     bool
	same    bool // nothing changes, it only counts
}

func (p *parser) translation(from, to, flags string) *trans {
	set := func(t string) []byte {
		var l []byte
		var esc []bool
		for i := 0; i < len(t); {
			if t[i] == '\\' && i+1 < len(t) {
				e, n := p.escape(t[i:])
				for _, b := range e {
					l, esc = append(l, b), append(esc, true)
				}
				i += n
				continue
			}
			l, esc = append(l, t[i]), append(esc, false)
			i++
		}
		var out []byte
		for i := 0; i < len(l); i++ {
			if i+2 < len(l) && l[i+1] == '-' && !esc[i+1] {
				if l[i] > l[i+2] {
					p.bad("Invalid range \"%c-%c\" in transliteration operator at %s line %d, at end of line", l[i], l[i+2], p.file, p.line())
				}
				for c := int(l[i]); c <= int(l[i+2]) && len(out) < 1<<12; c++ {
					out = append(out, byte(c))
				}
				i += 2
				continue
			}
			out = append(out, l[i])
		}
		return out
	}
	f, r := set(from), set(to)
	t := &trans{squeeze: strings.Contains(flags, "s"), ret: strings.Contains(flags, "r")}
	del := strings.Contains(flags, "d")
	var in [256]bool
	for _, c := range f {
		in[c] = true
	}
	if strings.Contains(flags, "c") {
		f = f[:0]
		for c := range 256 {
			if !in[c] {
				f = append(f, byte(c))
			}
		}
	}
	t.same = len(r) == 0 && !del
	if t.same {
		r = f
	}
	for i := range t.to {
		t.to[i] = -1
	}
	for i := len(f) - 1; i >= 0; i-- { // the first of the same counts
		switch {
		case i < len(r):
			t.to[f[i]] = int16(r[i])
		case del:
			t.to[f[i]] = 256
		default:
			t.to[f[i]] = int16(r[len(r)-1])
		}
	}
	return t
}
