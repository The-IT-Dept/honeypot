package cc

import "strings"

// place is where a token stands: caret, and how many columns it takes.
type place struct {
	file      int32
	line, col int32
	n         int32
}

type kind uint8

const (
	eof kind = iota
	name
	number
	text
	letter // a character constant
	punct
	newline // the end of a directive
	stray
)

// token is a word of the source. hide are the macros that made it, which do not expand it again.
type token struct {
	kind  kind
	space bool // before it
	first bool // on its line
	fixed bool // of a system header
	s     string
	at    place
	hide  *hidden
}

type hidden struct {
	m    *macro
	next *hidden
}

// hides reports whether m is among those of h. A macro can be the last of thousands.
func (p *prep) hides(h *hidden, m *macro) bool {
	n := 0
	for ; h != nil && h.m != m; h = h.next {
		n++
	}
	p.step(n)
	return h != nil
}

// hidden is h with m, for the lists that both and join make.
func (p *prep) hidden(m *macro, h *hidden) *hidden {
	p.take(16)
	return &hidden{m, h}
}

// both is what is hidden in h as well as in o.
func (p *prep) both(h, o *hidden) *hidden {
	var r *hidden
	for ; h != nil; h = h.next {
		if p.hides(o, h.m) {
			r = p.hidden(h.m, r)
		}
	}
	return r
}

func (p *prep) join(h, o *hidden) *hidden {
	if h == nil || h == o {
		return o
	}
	for ; o != nil; o = o.next {
		if !p.hides(h, o.m) {
			h = p.hidden(o.m, h)
		}
	}
	return h
}

// file is a source that is being read.
type file struct {
	name  string // as the messages have it
	src   string
	fixed bool
	i     int
	line  int32
	start int // of the line
	id    int32
	conds []cond
	bol   bool
}

type cond struct {
	at       place
	on, seen bool // whether this part is taken, and one was
	last     bool // after #else
	outer    bool
}

func alpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' || c >= 0x80
}
func digit(c byte) bool { return c >= '0' && c <= '9' }

var puncts = [256][]string{}

func init() {
	for _, s := range strings.Fields("%:%: ... <<= >>= -> ++ -- << >> <= >= == != && || += -= *= /= %= &= ^= |= ## <: :> <% %> %: [ ] ( ) { } . & * + - ~ ! / % < > ^ | ? : ; = , # @") {
		puncts[s[0]] = append(puncts[s[0]], s)
	}
}

var digraph = map[string]string{"<:": "[", ":>": "]", "<%": "{", "%>": "}", "%:": "#", "%:%:": "##"}

// joined skips lines that end in a backslash.
func (f *file) joined() {
	for f.i+1 < len(f.src) && f.src[f.i] == '\\' {
		n := 1
		for f.i+n < len(f.src) && (f.src[f.i+n] == ' ' || f.src[f.i+n] == '\r') {
			n++
		}
		if f.i+n >= len(f.src) || f.src[f.i+n] != '\n' {
			return
		}
		f.i += n + 1
		f.line++
		f.start = f.i
	}
}

func (f *file) here() place {
	return place{f.id, f.line, int32(f.i - f.start + 1), 1}
}

// token reads the next one. In a directive the end of the line is one.
func (f *file) token(p *prep, directive bool) token {
	t := token{fixed: f.fixed}
	begin := f.i
	defer func() { p.step(40 + (f.i-begin)/4) }()
	for {
		f.joined()
		if f.i >= len(f.src) {
			t.at, t.first = f.here(), true
			if directive {
				t.kind = newline
			}
			return t
		}
		switch c := f.src[f.i]; {
		case c == '\n':
			if directive {
				t.kind, t.at = newline, f.here()
				return t
			}
			f.i++
			f.line++
			f.start, f.bol = f.i, true
			t.space = true
			continue
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			f.i++
			t.space = true
			continue
		case c == '/' && f.i+1 < len(f.src) && f.src[f.i+1] == '/':
			for f.i < len(f.src) && f.src[f.i] != '\n' {
				if f.joined(); f.i < len(f.src) && f.src[f.i] != '\n' {
					f.i++
				}
			}
			t.space = true
			continue
		case c == '/' && f.i+1 < len(f.src) && f.src[f.i+1] == '*':
			at := f.here()
			end := strings.Index(f.src[f.i+2:], "*/")
			if end < 0 {
				p.say(at, "error", "unterminated comment")
				f.i = len(f.src)
				continue
			}
			for _, c := range f.src[f.i : f.i+end+4] {
				if f.i += len(string(c)); c == '\n' {
					f.line++
					f.start = f.i
				}
			}
			t.space = true
			continue
		}
		break
	}
	t.first, f.bol = f.bol, false
	t.at = f.here()
	start := f.i
	c := f.src[f.i]
	next := byte(0)
	if f.i+1 < len(f.src) {
		next = f.src[f.i+1]
	}
	quote := byte(0)
	switch {
	case c == '"' || c == '\'':
		quote = c
	case (c == 'L' || c == 'u' || c == 'U') && (next == '"' || next == '\''):
		quote = next
		f.i++
	case c == 'u' && next == '8' && f.i+2 < len(f.src) && f.src[f.i+2] == '"':
		quote = '"'
		f.i += 2
	case digit(c) || c == '.' && digit(next):
		t.kind = number
		f.words(func(c byte) bool {
			return alpha(c) || digit(c) || c == '.' || (c == '+' || c == '-') && strings.IndexByte("eEpP", f.src[f.i-1]) >= 0 && f.i > start
		})
	case alpha(c):
		t.kind = name
		f.words(func(c byte) bool { return alpha(c) || digit(c) })
	default:
		for _, s := range puncts[c] {
			if strings.HasPrefix(f.src[f.i:], s) {
				t.kind, t.s = punct, s
				f.i += len(s)
				t.at.n = int32(len(s))
				if d := digraph[s]; d != "" {
					t.s = d
				}
				return t
			}
		}
		t.kind, t.s = stray, string(c)
		f.i++
		return t
	}
	if quote != 0 {
		if t.kind = text; quote == '\'' {
			t.kind = letter
		}
		for f.i++; ; f.i++ {
			f.joined()
			if f.i >= len(f.src) || f.src[f.i] == '\n' {
				at := t.at
				at.n = int32(f.i - start)
				if !directive || p.live() {
					p.unclosed(at, quote)
				}
				t.kind = stray
				t.s = ""
				return t
			}
			if f.src[f.i] == '\\' && f.i+1 < len(f.src) && f.src[f.i+1] != '\n' {
				f.i++
			} else if f.src[f.i] == quote {
				f.i++
				break
			}
		}
	}
	t.s = f.src[start:f.i]
	if t.kind != text && len(t.s) > maxWord {
		panic(errTooLarge)
	}
	if strings.Contains(t.s, "\\\n") || strings.Contains(t.s, "\\\r\n") {
		t.s = p.joined(t.s)
	}
	t.at.n = int32(len(t.s))
	return t
}

// words goes on while the bytes are of a word, across joined lines.
func (f *file) words(of func(byte) bool) {
	for {
		f.i++
		if f.joined(); f.i >= len(f.src) || !of(f.src[f.i]) {
			return
		}
	}
}

// joined is a word without the ends of lines in it.
func (p *prep) joined(s string) string {
	b := p.text(maxText)
	for i := 0; i < len(s); i++ {
		if l := s[i:]; strings.HasPrefix(l, "\\\n") {
			i++
		} else if strings.HasPrefix(l, "\\\r\n") {
			i += 2
		} else {
			b.WriteByte(s[i])
		}
	}
	return p.kept(b)
}
