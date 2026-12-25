package pl

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// Perl's patterns, over bytes: with \G and pos, look-around, back-references, possessive and lazy repeats and named
// groups, none of which package regexp has. A pattern becomes instructions for a machine that backtracks. How many there
// are is limited, and the machine counts what it does as work of the program, so that a pattern that would take for ever
// ends with its visitor.

type set [4]uint64

func (s *set) has(c byte) bool { return s[c>>6]>>(c&63)&1 != 0 }
func (s *set) add(c byte)      { s[c>>6] |= 1 << (c & 63) }
func (s *set) join(o *set) {
	for i := range s {
		s[i] |= o[i]
	}
}

func (s *set) invert() {
	for i := range s {
		s[i] = ^s[i]
	}
}

func setOf(f func(c byte) bool) *set {
	s := &set{}
	for c := range 256 {
		if f(byte(c)) {
			s.add(byte(c))
		}
	}
	return s
}

var (
	digits   = setOf(digit)
	words    = setOf(func(c byte) bool { return word(c) && c < 0x80 })
	spaces   = setOf(func(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' })
	hspaces  = setOf(func(c byte) bool { return c == ' ' || c == '\t' })
	vspaces  = setOf(func(c byte) bool { return c >= '\n' && c <= '\r' })
	notNL    = setOf(func(c byte) bool { return c != '\n' })
	anyByte  = setOf(func(byte) bool { return true })
	posixSet = map[string]*set{
		"alpha": setOf(func(c byte) bool { return word(c) && c < 0x80 && !digit(c) && c != '_' }), "digit": digits, "alnum": setOf(func(c byte) bool { return word(c) && c < 0x80 && c != '_' }),
		"upper": setOf(func(c byte) bool { return c >= 'A' && c <= 'Z' }), "lower": setOf(func(c byte) bool { return c >= 'a' && c <= 'z' }), "space": spaces, "blank": hspaces,
		"punct": setOf(func(c byte) bool { return c > ' ' && c < 0x7f && (!word(c) || c == '_') }), "print": setOf(func(c byte) bool { return c >= ' ' && c < 0x7f }), "graph": setOf(func(c byte) bool { return c > ' ' && c < 0x7f }),
		"cntrl": setOf(func(c byte) bool { return c < ' ' || c == 0x7f }), "xdigit": setOf(func(c byte) bool { return digit(c) || c|0x20 >= 'a' && c|0x20 <= 'f' }), "word": words, "ascii": setOf(func(c byte) bool { return c < 0x80 }),
	}
	properties = map[string]string{"L": "alpha", "Letter": "alpha", "Alpha": "alpha", "Alphabetic": "alpha", "IsAlpha": "alpha", "Lu": "upper", "Upper": "upper", "Uppercase": "upper", "IsUpper": "upper", "Ll": "lower", "Lower": "lower", "IsLower": "lower",
		"N": "digit", "Nd": "digit", "Digit": "digit", "IsDigit": "digit", "P": "punct", "Punct": "punct", "IsPunct": "punct", "Space": "space", "IsSpace": "space", "Word": "word", "IsWord": "word", "Alnum": "alnum", "IsAlnum": "alnum", "XDigit": "xdigit", "ASCII": "ascii", "Print": "print", "IsPrint": "print", "Cntrl": "cntrl"}
)

const (
	rSet    = iota // one byte of set
	rStr           // the text s
	rFold          // the same in any case
	rRep           // x to y bytes of set
	rSplit         // go on at x, or else at y
	rJump          // go on at x
	rSave          // note the place in cap x
	rBack          // what group x was
	rAssert        // the condition c
	rCount         // begin to count loop x
	rLoop          // the end of the body of loop c, which is at x and goes from min to max
	rLook          // a look-around or an atomic group, up to x
	rEnd           // the end of one
	rCond          // go on at x unless group c is set
	rKeep          // \K
	rAccept
)

type rins struct {
	op       byte
	c        byte // of rAssert; for rLoop, rRep and rLook how: greedy, lazy, possessive; ahead, behind, atomic
	neg      bool
	fold     bool
	x, y     int
	min, max int
	set      *set
	s        string
}

// prog is a compiled pattern.
type prog struct {
	ins   []rins
	caps  int // groups, with the whole
	names []string
	loops int
	lit   string // what each match begins with
	first *set   // or what its first byte is one of, if it has one
	start bool   // it only matches at the start
	src   string
}

// size is about how many bytes p takes.
func (p *prog) size() int { return len(p.ins)*96 + len(p.names)*24 + len(p.src) + 160 }

type rnode struct {
	k        byte
	set      *set
	s        string
	fold     bool
	a        []*rnode
	min, max int
	how      byte
	n        int
	neg      bool
}

const (
	greedy = iota
	lazy
	possessive
)

type rparser struct {
	in    *Interp
	s     string
	i     int
	flags reflags
	caps  int
	names []string
	depth int
	nodes int
}

type reflags struct{ i, m, s, x, xx, n bool }

func (p *rparser) bad(what string, at int) {
	if what == "Trailing \\" {
		p.in.die(what + " in regex m/" + p.s + "/")
	}
	at = min(at, len(p.s))
	p.in.die(fmt.Sprintf("%s in regex; marked by <-- HERE in m/%s <-- HERE %s/", what, p.s[:at], p.s[at:]))
}

func (f *reflags) set(c byte, on bool) bool {
	switch c {
	case 'i':
		f.i = on
	case 'm':
		f.m = on
	case 's':
		f.s = on
	case 'x':
		f.xx = f.x && on
		f.x = on
	case 'X':
		f.x, f.xx = on, on
	case 'n':
		f.n = on
	case 'a', 'u', 'l', 'd', 'p':
	default:
		return false
	}
	return true
}

// regex is the program for a pattern, which is kept: most are used again.
func (in *Interp) regex(s, flags string) *prog {
	k := flags + "/" + s
	if p := in.cache[k]; p != nil {
		return p
	}
	if len(s) > 1<<18 {
		panic(outOfMemory{})
	}
	in.step(len(s)/8 + 50)
	p := &rparser{in: in, s: s, names: []string{""}, caps: 1}
	for i := range len(flags) {
		p.flags.set(flags[i], true)
	}
	n := p.alt()
	if p.i < len(s) {
		p.bad("Unmatched )", p.i+1)
	}
	c := &rcompiler{p: &prog{src: s}, in: in}
	c.node(n)
	c.put(rins{op: rAccept})
	r := c.p
	r.caps, r.names, r.loops = p.caps, p.names, c.loops
	r.lit, _ = prefix(n)
	if first := (&set{}); r.lit == "" && firsts(n, first) {
		r.first = first
	}
	r.start = startsAt(n)
	in.charge(r.size() + len(k))
	if in.cached += int64(r.size() + len(k)); len(in.cache) > 300 || in.cached > 2<<20 { // by itself it may be larger
		clear(in.cache)
		in.cached = int64(r.size() + len(k))
	}
	in.cache[k] = r
	return r
}

func (p *rparser) node(k byte) *rnode {
	if p.nodes++; p.nodes > rxsize.Max {
		p.in.die("Regexp too big")
	}
	return &rnode{k: k}
}

func (p *rparser) alt() *rnode {
	if p.depth++; p.depth > 200 {
		p.in.die("Too many nested open parens in regex; marked by <-- HERE in m/" + p.s[:p.i] + " <-- HERE " + p.s[p.i:] + "/")
	}
	defer func() { p.depth-- }()
	l := []*rnode{p.seq()}
	for p.i < len(p.s) && p.s[p.i] == '|' {
		p.i++
		l = append(l, p.seq())
	}
	if len(l) == 1 {
		return l[0]
	}
	n := p.node('|')
	n.a = l
	return n
}

func (p *rparser) skip() {
	for p.flags.x && p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case spaces.has(c):
			p.i++
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *rparser) seq() *rnode {
	n := p.node(',')
	for {
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] == '|' || p.s[p.i] == ')' {
			return n
		}
		x := p.atom()
		if x == nil {
			continue
		}
		x = p.repeat(x)
		if last := len(n.a) - 1; x.k == 'c' && last >= 0 && n.a[last].k == 'c' && n.a[last].fold == x.fold {
			n.a[last].s += x.s
			continue
		}
		n.a = append(n.a, x)
	}
}

func (p *rparser) repeat(x *rnode) *rnode {
	for {
		p.skip()
		if p.i >= len(p.s) {
			return x
		}
		lo, hi := 0, -1
		at := p.i
		switch p.s[p.i] {
		case '*':
			p.i++
		case '+':
			p.i++
			lo = 1
		case '?':
			p.i++
			hi = 1
		case '{':
			var ok bool
			if lo, hi, ok = p.braces(); !ok {
				return x
			}
		default:
			return x
		}
		if x.k == '*' {
			p.bad("Nested quantifiers", at+1)
		}
		n := p.node('*')
		n.a, n.min, n.max = []*rnode{x}, lo, hi
		if p.i < len(p.s) && p.s[p.i] == '?' {
			p.i++
			n.how = lazy
		} else if p.i < len(p.s) && p.s[p.i] == '+' {
			p.i++
			n.how = possessive
		}
		if hi >= 0 && lo > hi {
			n.a, n.min, n.max = []*rnode{p.class(&set{}, false)}, 1, 1 // {3,2} matches nothing
		}
		x = n
	}
}

// braces reads {n,m}. Anything else in braces is text.
func (p *rparser) braces() (lo, hi int, ok bool) {
	j := strings.IndexByte(p.s[p.i:], '}')
	if j < 0 {
		return 0, 0, false
	}
	s := strings.ReplaceAll(p.s[p.i+1:p.i+j], " ", "")
	a, b, two := strings.Cut(s, ",")
	if a == "" && b == "" || strings.Trim(a+b, "0123456789") != "" {
		return 0, 0, false
	}
	lo, _ = strconv.Atoi("0" + a)
	hi = lo
	if two {
		if hi = -1; b != "" {
			hi, _ = strconv.Atoi(b)
		}
	}
	if lo > 65534 || hi > 65534 {
		p.bad("Quantifier in {,} bigger than 65534", p.i+1)
	}
	p.i += j + 1
	return lo, hi, true
}

func (p *rparser) char(b ...byte) *rnode {
	n := p.node('c')
	n.s, n.fold = string(b), p.flags.i
	return n
}

func (p *rparser) class(s *set, neg bool) *rnode {
	n := p.node('s')
	if n.set = s; neg {
		t := *s
		t.invert()
		n.set = &t
	}
	return n
}

func (p *rparser) assert(c byte) *rnode {
	n := p.node('^')
	n.how = c
	return n
}

func (p *rparser) atom() *rnode {
	c := p.s[p.i]
	p.i++
	switch c {
	case '.':
		if p.flags.s {
			return p.class(anyByte, false)
		}
		return p.class(notNL, false)
	case '^':
		if p.flags.m {
			return p.assert('^')
		}
		return p.assert('A')
	case '$':
		if p.flags.m {
			return p.assert('$')
		}
		return p.assert('Z')
	case '(':
		return p.group()
	case '[':
		return p.brackets()
	case '*', '+', '?':
		p.bad("Quantifier follows nothing", p.i+1)
	case '\\':
		return p.escape()
	}
	return p.char(c)
}

func (p *rparser) capture(name string) *rnode {
	n := p.node('(')
	n.n = p.caps
	p.caps++
	p.names = append(p.names, name)
	return n
}

func (p *rparser) shut(at int) {
	if p.i >= len(p.s) {
		p.bad("Unmatched (", at+1)
	}
	p.i++
}

func (p *rparser) group() *rnode {
	at := p.i - 1
	flags := p.flags
	defer func() { p.flags = flags }()
	body := func(n *rnode) *rnode {
		n.a = []*rnode{p.alt()}
		p.shut(at)
		return n
	}
	r := p.s[p.i:]
	if !strings.HasPrefix(r, "?") {
		if strings.HasPrefix(r, "*") {
			panic(giveUp{"(*" + r[1:min(len(r), 9)]})
		}
		if p.flags.n {
			return body(p.node(','))
		}
		return body(p.capture(""))
	}
	look := func(how byte, neg bool, n int) *rnode {
		p.i += n
		x := p.node('=')
		x.how, x.neg = how, neg
		return body(x)
	}
	switch {
	case strings.HasPrefix(r, "?#"):
		j := strings.IndexByte(r, ')')
		if j < 0 {
			p.bad("Sequence (?#... not terminated", len(p.s))
		}
		p.i += j + 1
		return nil
	case strings.HasPrefix(r, "?="):
		return look('>', false, 2)
	case strings.HasPrefix(r, "?!"):
		return look('>', true, 2)
	case strings.HasPrefix(r, "?<="):
		return look('<', false, 3)
	case strings.HasPrefix(r, "?<!"):
		return look('<', true, 3)
	case strings.HasPrefix(r, "?>"):
		return look('1', false, 2)
	case strings.HasPrefix(r, "?|"):
		p.i += 2
		n := p.node('|')
		first, most := p.caps, p.caps
		for {
			p.caps = first
			names := p.names
			p.names = p.names[:first:first]
			n.a = append(n.a, p.seq())
			if len(names) > len(p.names) {
				p.names = names
			}
			most = max(most, p.caps)
			if p.i >= len(p.s) || p.s[p.i] != '|' {
				break
			}
			p.i++
		}
		p.caps = most
		for len(p.names) < most {
			p.names = append(p.names, "")
		}
		p.shut(at)
		return n
	case strings.HasPrefix(r, "?<"), strings.HasPrefix(r, "?P<"), strings.HasPrefix(r, "?'"):
		j := strings.IndexAny(r, "<'")
		end := strings.IndexAny(r[j+1:], ">'")
		if end < 0 {
			p.bad("Sequence (?<... not terminated", len(p.s))
		}
		name := r[j+1 : j+1+end]
		p.i += j + end + 2
		return body(p.capture(name))
	case strings.HasPrefix(r, "?("):
		j := strings.IndexByte(r, ')')
		if j < 0 {
			p.bad("Switch (?(condition)... not terminated", p.i)
		}
		n := p.node('?')
		s := strings.Trim(r[2:j], "<>'")
		if g, err := strconv.Atoi(s); err == nil {
			n.n = g
		} else if n.n = slices.Index(p.names, s); n.n <= 0 {
			panic(giveUp{"(?(" + s + ")"})
		}
		p.i += j + 1
		x := p.alt()
		if x.k == '|' && len(x.a) == 2 {
			n.a = x.a
		} else {
			n.a = []*rnode{x, p.node(',')}
		}
		p.shut(at)
		return n
	}
	p.i++ // flags
	on := true
	if p.i < len(p.s) && p.s[p.i] == '^' {
		p.flags = reflags{}
		p.i++
	}
	for ; p.i < len(p.s); p.i++ {
		switch c := p.s[p.i]; {
		case c == '-':
			on = false
		case c == ')':
			p.i++
			flags = p.flags // for the rest of the group around
			return nil
		case c == ':':
			p.i++
			return body(p.node(','))
		case !p.flags.set(c, on):
			if c == 'R' || digit(c) || c == '&' || c == '+' || c == '{' || c == '?' {
				panic(giveUp{"(?" + string([]byte{c})})
			}
			p.bad("Sequence (?"+string([]byte{c})+"...) not recognized", p.i+1)
		}
	}
	p.bad("Sequence (? incomplete", len(p.s))
	return nil
}

func classOf(c byte) (s *set, neg bool) {
	switch c {
	case 'd', 'D':
		return digits, c == 'D'
	case 'w', 'W':
		return words, c == 'W'
	case 's', 'S':
		return spaces, c == 'S'
	case 'h', 'H':
		return hspaces, c == 'H'
	case 'v', 'V':
		return vspaces, c == 'V'
	case 'N':
		return notNL, false
	}
	return nil, false
}

// number reads the digits of an escape in the pattern.
func (p *rparser) code(c byte) []byte {
	pr := parser{in: p.in}
	b, n := pr.escape(`\` + string([]byte{c}) + p.s[p.i:])
	p.i += n - 2
	return b
}

func (p *rparser) property(neg bool) *rnode {
	name := ""
	if p.i < len(p.s) && p.s[p.i] == '{' {
		j := strings.IndexByte(p.s[p.i:], '}')
		if j < 0 {
			p.bad("Missing right brace on \\p{}", p.i)
		}
		name = p.s[p.i+1 : p.i+j]
		p.i += j + 1
	} else if p.i < len(p.s) {
		name = p.s[p.i : p.i+1]
		p.i++
	}
	if strings.HasPrefix(name, "^") {
		name, neg = name[1:], !neg
	}
	s := posixSet[properties[name]]
	if s == nil {
		panic(giveUp{`\p{` + name + "}"})
	}
	return p.class(s, neg)
}

func (p *rparser) escape() *rnode {
	if p.i >= len(p.s) {
		p.bad("Trailing \\", p.i)
	}
	c := p.s[p.i]
	p.i++
	if s, neg := classOf(c); s != nil {
		return p.class(s, neg)
	}
	back := func(n int) *rnode {
		x := p.node('\\')
		x.n, x.fold = n, p.flags.i
		return x
	}
	named := func(open, shut string) *rnode {
		if p.i < len(p.s) && strings.IndexByte(open, p.s[p.i]) >= 0 {
			if j := strings.IndexAny(p.s[p.i+1:], shut); j >= 0 {
				name := strings.TrimSpace(p.s[p.i+1 : p.i+1+j])
				p.i += j + 2
				if n, err := strconv.Atoi(name); err == nil {
					if n < 0 {
						n += p.caps
					}
					return back(n)
				}
				if n := slices.Index(p.names, name); n > 0 {
					return back(n)
				}
				p.bad("Reference to nonexistent named group", p.i-1)
			}
		}
		p.bad("Sequence \\"+string([]byte{c})+"... not terminated", p.i)
		return nil
	}
	switch c {
	case 'b', 'B', 'A', 'z', 'Z', 'G':
		if c == 'b' && strings.HasPrefix(p.s[p.i:], "{") {
			panic(giveUp{`\b{`})
		}
		return p.assert(c)
	case 'K':
		return p.node('K')
	case 'R':
		n := p.node('|')
		n.a = []*rnode{p.char('\r', '\n'), p.class(vspaces, false)}
		return n
	case 'p', 'P':
		return p.property(c == 'P')
	case 'X', 'C':
		return p.class(anyByte, false)
	case 'k':
		return named("<'{", ">'}")
	case 'g':
		if p.i < len(p.s) && (digit(p.s[p.i]) || p.s[p.i] == '-') {
			j := p.i + 1
			for j < len(p.s) && digit(p.s[j]) {
				j++
			}
			n, _ := strconv.Atoi(p.s[p.i:j])
			if p.i = j; n < 0 {
				n += p.caps
			}
			return back(n)
		}
		return named("{", "}")
	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		j := p.i
		for j < len(p.s) && digit(p.s[j]) {
			j++
		}
		n, _ := strconv.Atoi(p.s[p.i-1 : j])
		if n < 10 || n < p.caps {
			if n >= p.caps && !strings.Contains(p.s[p.i:], "(") {
				p.bad("Reference to nonexistent group", j)
			}
			p.i = j
			return back(n)
		}
		return p.char(p.code(c)...)
	case '0', 'x', 'o', 'c', 'n', 't', 'r', 'f', 'e', 'a':
		return p.char(p.code(c)...)
	}
	return p.char(c)
}

func (p *rparser) brackets() *rnode {
	at := p.i - 1
	neg := false
	if p.i < len(p.s) && p.s[p.i] == '^' {
		neg = true
		p.i++
	}
	s := &set{}
	last, ranged := -1, false
	for first := true; ; first = false {
		if p.i >= len(p.s) {
			p.bad("Unmatched [", at+1)
		}
		c := p.s[p.i]
		p.i++
		if c == ']' && !first {
			break
		}
		if p.flags.xx && (c == ' ' || c == '\t') {
			continue
		}
		lit := int(c)
		switch {
		case c == '[' && p.i < len(p.s) && p.s[p.i] == ':':
			j := strings.Index(p.s[p.i:], ":]")
			if j < 0 {
				break
			}
			name := p.s[p.i+1 : p.i+j]
			not := strings.HasPrefix(name, "^")
			o := posixSet[strings.TrimPrefix(name, "^")]
			if o == nil {
				p.bad("POSIX class [:"+name+":] unknown", p.i+j+2)
			}
			t := *o
			if not {
				t.invert()
			}
			s.join(&t)
			p.i += j + 2
			lit = -1
		case c == '\\' && p.i < len(p.s):
			c = p.s[p.i]
			p.i++
			if o, not := classOf(c); o != nil {
				t := *o
				if not {
					t.invert()
				}
				s.join(&t)
				lit = -1
				break
			}
			switch c {
			case 'b':
				lit = '\b'
			case 'p', 'P':
				s.join(p.property(c == 'P').set)
				lit = -1
			case '0', '1', '2', '3', '4', '5', '6', '7', 'x', 'o', 'c', 'n', 't', 'r', 'f', 'e', 'a', 'N':
				b := p.code(c)
				if len(b) != 1 {
					for _, x := range b { // one of the bytes is as near as this comes
						s.add(x)
					}
					lit = -1
					break
				}
				lit = int(b[0])
			default:
				lit = int(c)
			}
		case c == '-' && last >= 0 && !ranged && p.i < len(p.s) && p.s[p.i] != ']':
			ranged = true
			continue
		}
		if ranged {
			ranged = false
			if lit < 0 {
				s.add('-')
				last = -1
				continue
			}
			if lit < last {
				p.bad(fmt.Sprintf("Invalid [] range \"%c-%c\"", last, lit), p.i)
			}
			for x := last; x <= lit; x++ {
				s.add(byte(x))
			}
			last = -1
			continue
		}
		if last = lit; lit >= 0 {
			s.add(byte(lit))
		}
	}
	if p.flags.i {
		for c := byte('a'); c <= 'z'; c++ {
			if s.has(c) || s.has(c-32) {
				s.add(c)
				s.add(c - 32)
			}
		}
	}
	return p.class(s, neg)
}

// single is the set that a node of exactly one byte stands for, or nil.
func (n *rnode) single() *set {
	switch {
	case n.k == 's':
		return n.set
	case n.k == 'c' && len(n.s) == 1:
		s := &set{}
		s.add(n.s[0])
		if c := n.s[0] | 0x20; n.fold && c >= 'a' && c <= 'z' {
			s.add(c)
			s.add(c - 32)
		}
		return s
	case n.k == ',' && len(n.a) == 1:
		return n.a[0].single()
	}
	return nil
}

// width is how many bytes a node matches at least and at most, or -1 for no limit.
func (n *rnode) width() (lo, hi int) {
	switch n.k {
	case 's':
		return 1, 1
	case 'c':
		return len(n.s), len(n.s)
	case ',', '(':
		for _, x := range n.a {
			l, h := x.width()
			if lo += l; h < 0 || hi < 0 {
				hi = -1
			} else {
				hi += h
			}
		}
		return lo, hi
	case '|', '?':
		for i, x := range n.a {
			l, h := x.width()
			if i == 0 {
				lo, hi = l, h
				continue
			}
			if lo = min(lo, l); h < 0 || hi < 0 {
				hi = -1
			} else {
				hi = max(hi, h)
			}
		}
		return lo, hi
	case '*':
		l, h := n.a[0].width()
		lo = l * n.min
		if hi = -1; h == 0 {
			hi = 0
		} else if h > 0 && n.max >= 0 {
			hi = h * n.max
		}
		return lo, hi
	case '=':
		if n.how == '1' {
			return n.a[0].width()
		}
	case '\\':
		return 0, -1
	}
	return 0, 0
}

// prefix is the text that whatever n matches begins with. all says that there is nothing more to it.
func prefix(n *rnode) (s string, all bool) {
	switch n.k {
	case 'c':
		if !n.fold {
			return n.s, true
		}
	case ',', '(':
		for _, x := range n.a {
			t, whole := prefix(x)
			if s += t; !whole {
				return s, false
			}
		}
		return s, true
	case '*':
		if n.min > 0 {
			s, _ = prefix(n.a[0])
		}
	}
	return s, false
}

// firsts adds what a match of n can begin with to s. It is false if a match may be empty.
func firsts(n *rnode, s *set) bool {
	switch n.k {
	case 'c', 's':
		if n.k == 's' {
			s.join(n.set)
			return true
		}
		x := *n
		if len(n.s) == 0 {
			return false
		}
		x.s = n.s[:1]
		s.join(x.single())
		return true
	case ',', '(':
		for _, x := range n.a {
			if firsts(x, s) {
				return true
			}
			if x.k == '\\' || x.k == '=' && x.how == '1' {
				s.join(anyByte)
				return true
			}
		}
	case '|':
		all := true
		for _, x := range n.a {
			all = firsts(x, s) && all
		}
		return all
	case '*':
		return firsts(n.a[0], s) && n.min > 0
	case '\\', '?':
		s.join(anyByte)
	}
	return false
}

func startsAt(n *rnode) bool {
	switch n.k {
	case '^':
		return n.how == 'A'
	case ',', '(':
		return len(n.a) > 0 && startsAt(n.a[0])
	case '|':
		return !slices.ContainsFunc(n.a, func(x *rnode) bool { return !startsAt(x) })
	}
	return false
}

type rcompiler struct {
	p     *prog
	in    *Interp
	loops int
}

func (c *rcompiler) put(i rins) int {
	if len(c.p.ins) >= rxsize.Max {
		c.in.die("Regexp too big")
	}
	c.p.ins = append(c.p.ins, i)
	return len(c.p.ins) - 1
}

func (c *rcompiler) at() int { return len(c.p.ins) }

func (c *rcompiler) node(n *rnode) {
	switch n.k {
	case ',':
		for _, x := range n.a {
			c.node(x)
		}
	case 'c':
		if n.s == "" {
			return
		}
		if n.fold {
			c.put(rins{op: rFold, s: strings.ToLower(n.s)})
		} else {
			c.put(rins{op: rStr, s: n.s})
		}
	case 's':
		c.put(rins{op: rSet, set: n.set})
	case '^':
		c.put(rins{op: rAssert, c: n.how})
	case 'K':
		c.put(rins{op: rKeep})
	case '\\':
		c.put(rins{op: rBack, x: n.n, fold: n.fold})
	case '(':
		c.put(rins{op: rSave, x: 2 * n.n})
		c.node(n.a[0])
		c.put(rins{op: rSave, x: 2*n.n + 1})
	case '|':
		var ends []int
		for i, x := range n.a {
			if i == len(n.a)-1 {
				c.node(x)
				break
			}
			s := c.put(rins{op: rSplit})
			c.p.ins[s].x = c.at()
			c.node(x)
			ends = append(ends, c.put(rins{op: rJump}))
			c.p.ins[s].y = c.at()
		}
		for _, e := range ends {
			c.p.ins[e].x = c.at()
		}
	case '?':
		i := c.put(rins{op: rCond, y: n.n})
		c.node(n.a[0])
		e := c.put(rins{op: rJump})
		c.p.ins[i].x = c.at()
		c.node(n.a[1])
		c.p.ins[e].x = c.at()
	case '=':
		lo, hi := n.a[0].width()
		if n.how == '<' && (hi < 0 || hi > 255) {
			c.in.die("Lookbehind longer than 255 not implemented in regex m/" + c.p.src + "/")
		}
		i := c.put(rins{op: rLook, c: n.how, neg: n.neg, min: lo, max: hi})
		c.node(n.a[0])
		c.put(rins{op: rEnd})
		c.p.ins[i].x = c.at()
	case '*':
		c.repeat(n)
	}
}

func (c *rcompiler) repeat(n *rnode) {
	if s := n.a[0].single(); s != nil {
		c.put(rins{op: rRep, c: n.how, min: n.min, max: n.max, set: s})
		return
	}
	if n.how == possessive {
		i := c.put(rins{op: rLook, c: '1'})
		m := *n
		m.how = greedy
		c.repeat(&m)
		c.put(rins{op: rEnd})
		c.p.ins[i].x = c.at()
		return
	}
	k := c.loops
	c.loops++
	c.put(rins{op: rCount, x: k})
	j := c.put(rins{op: rJump})
	body := c.at()
	c.node(n.a[0])
	c.p.ins[j].x = c.at()
	c.put(rins{op: rLoop, c: n.how, y: k, x: body, min: n.min, max: n.max})
}

// machine matches. It is used again, for the memory that it has.
type machine struct {
	in    *Interp
	p     *prog
	s     string
	from  int // for \G
	caps  []int
	count []int // for each loop how often, and where the last round began
	back  []way
	ticks int
}

// way is one that was not taken, or something to put back on the way to it.
type way struct {
	kind   byte
	pc     int
	pos    int
	lo, hi int
}

const (
	wGo   = iota // go on at pc from pos
	wCap         // cap pc was pos
	wLoop        // loop pc had lo rounds, from pos
	wLess        // go on at pc from pos with one byte less, down to lo
	wMore        // or with one more, up to hi, as long as they are in the set of the instruction before
	wWall        // no further back than here
)

func (m *machine) push(w way) {
	if len(m.back) >= 1<<20 {
		panic(outOfMemory{})
	}
	if len(m.back) == cap(m.back) {
		m.in.charge(40 * (cap(m.back) + 16))
	}
	m.back = append(m.back, w)
}

// find looks for the first match from start on.
func (m *machine) find(p *prog, s string, start int) bool {
	m.p, m.s = p, s
	if n := 2 * p.caps; cap(m.caps) < n {
		m.in.charge(8 * n)
		m.caps = make([]int, n)
	} else {
		m.caps = m.caps[:n]
	}
	if n := 2 * p.loops; cap(m.count) < n {
		m.in.charge(8 * n)
		m.count = make([]int, n)
	} else {
		m.count = m.count[:n]
	}
	for at := start; at <= len(s); at++ {
		switch {
		case p.lit != "":
			i := strings.Index(s[at:], p.lit)
			m.in.step(1 + max(i, 0)/256)
			if i < 0 {
				return false
			}
			at += i
		case p.first != nil:
			from := at
			for at < len(s) && !p.first.has(s[at]) {
				at++
			}
			if m.in.step(1 + (at-from)/64); at == len(s) {
				return false
			}
		}
		for i := range m.caps {
			m.caps[i] = -1
		}
		m.back = m.back[:0]
		m.caps[0] = at
		if end := m.run(0, at); end >= 0 {
			m.caps[1] = end
			m.in.step(m.ticks)
			m.ticks = 0
			return true
		}
		if p.start {
			break
		}
	}
	m.in.step(m.ticks)
	m.ticks = 0
	return false
}

func (m *machine) set(i, v int) {
	m.push(way{kind: wCap, pc: i, pos: m.caps[i]})
	m.caps[i] = v
}

// run goes from instruction pc and place pos to an end, and gives the place there, or -1.
func (m *machine) run(pc, pos int) int {
	s := m.s
	base := len(m.back)
	for {
		if m.ticks++; m.ticks >= 1024 {
			m.in.step(m.ticks)
			m.ticks = 0
		}
		i := &m.p.ins[pc]
		pc++
		ok := true
		switch i.op {
		case rSet:
			if ok = pos < len(s) && i.set.has(s[pos]); ok {
				pos++
			}
		case rStr:
			if ok = strings.HasPrefix(s[pos:], i.s); ok {
				pos += len(i.s)
			}
		case rFold:
			if ok = foldPrefix(s[pos:], i.s); ok {
				pos += len(i.s)
			}
		case rRep:
			end := len(s)
			if i.max >= 0 && i.max < end-pos {
				end = pos + i.max
			}
			if i.c == lazy {
				n := 0
				for n < i.min && pos < end && i.set.has(s[pos]) {
					n++
					pos++
				}
				if ok = n == i.min; ok && pos < end {
					m.push(way{kind: wMore, pc: pc, pos: pos, hi: end})
				}
				break
			}
			at := pos
			for pos < end && i.set.has(s[pos]) {
				pos++
			}
			m.ticks += (pos - at) / 16
			if ok = pos-at >= i.min; ok && i.c == greedy && pos-at > i.min {
				m.push(way{kind: wLess, pc: pc, pos: pos, lo: at + i.min})
			}
		case rSplit:
			m.push(way{kind: wGo, pc: i.y, pos: pos})
			pc = i.x
		case rJump:
			pc = i.x
		case rSave:
			m.set(i.x, pos)
		case rKeep:
			m.set(0, pos)
		case rBack:
			if 2*i.x+1 >= len(m.caps) || m.caps[2*i.x+1] < 0 {
				ok = false
				break
			}
			t := s[m.caps[2*i.x]:max(m.caps[2*i.x], m.caps[2*i.x+1])]
			m.ticks += len(t) / 64
			if i.fold {
				ok = len(s)-pos >= len(t) && strings.EqualFold(s[pos:pos+len(t)], t)
			} else {
				ok = strings.HasPrefix(s[pos:], t)
			}
			if ok {
				pos += len(t)
			}
		case rAssert:
			ok = m.holds(i.c, pos)
		case rCond:
			if 2*i.y+1 >= len(m.caps) || m.caps[2*i.y+1] < 0 {
				pc = i.x
			}
		case rCount:
			m.push(way{kind: wLoop, pc: i.x, lo: m.count[2*i.x], pos: m.count[2*i.x+1]})
			m.count[2*i.x], m.count[2*i.x+1] = -1, -1
		case rLoop: // which is also come to before the first round
			k := 2 * i.y
			n := m.count[k] + 1
			m.push(way{kind: wLoop, pc: i.y, lo: m.count[k], pos: m.count[k+1]})
			empty := m.count[k+1] == pos && n > i.min
			m.count[k], m.count[k+1] = n, pos
			switch {
			case n < i.min:
				pc = i.x
			case empty || i.max >= 0 && n >= i.max:
			case i.c == lazy:
				m.push(way{kind: wGo, pc: i.x, pos: pos})
			default:
				m.push(way{kind: wGo, pc: pc, pos: pos})
				pc = i.x
			}
		case rLook:
			pos, ok = m.look(i, pc, pos)
			pc = i.x
		case rEnd, rAccept:
			return pos
		}
		if ok {
			continue
		}
		if pc, pos = m.retreat(base); pc < 0 {
			return -1
		}
	}
}

// retreat goes back to the last way that was not taken.
func (m *machine) retreat(base int) (pc, pos int) {
	for len(m.back) > base {
		w := &m.back[len(m.back)-1]
		switch w.kind {
		case wCap:
			m.caps[w.pc] = w.pos
		case wLoop:
			m.count[2*w.pc], m.count[2*w.pc+1] = w.lo, w.pos
		case wGo:
			pc, pos = w.pc, w.pos
			m.back = m.back[:len(m.back)-1]
			return pc, pos
		case wLess:
			w.pos--
			pc, pos = w.pc, w.pos
			if next := &m.p.ins[pc]; next.op == rStr && pos > w.lo { // go to where what follows is
				j := strings.LastIndexByte(m.s[w.lo:pos+1], next.s[0])
				m.ticks += (pos - w.lo - max(j, 0)) / 64
				if j < 0 {
					m.back = m.back[:len(m.back)-1]
					continue
				} else {
					w.pos = w.lo + j
					pos = w.pos
				}
			}
			if pos <= w.lo {
				m.back = m.back[:len(m.back)-1]
			}
			return pc, pos
		case wMore:
			if !m.p.ins[w.pc-1].set.has(m.s[w.pos]) {
				m.back = m.back[:len(m.back)-1]
				continue
			}
			w.pos++
			pc, pos = w.pc, w.pos
			if pos >= w.hi {
				m.back = m.back[:len(m.back)-1]
			}
			return pc, pos
		}
		m.back = m.back[:len(m.back)-1]
	}
	return -1, 0
}

func (m *machine) look(i *rins, pc, pos int) (int, bool) {
	n := len(m.back)
	// what the inside notes stays only if it matched, and then the ways not taken in it do not count any more
	keep := func() {
		out := m.back[:n]
		for _, w := range m.back[n:] {
			if w.kind == wCap || w.kind == wLoop {
				out = append(out, w)
			}
		}
		m.back = out
	}
	drop := func() {
		for m.retreatOne(n) {
		}
	}
	if i.c == '<' {
		for w := i.min; w <= i.max && w <= pos; w++ {
			end := m.run(pc, pos-w)
			for end >= 0 && end != pos { // another way may end where it has to
				p, q := m.retreat(n)
				if p < 0 {
					end = -1
					break
				}
				end = m.runFrom(p, q, n)
			}
			if end == pos {
				if i.neg {
					drop()
					return pos, false
				}
				keep()
				return pos, true
			}
			drop()
		}
		return pos, i.neg
	}
	end := m.run(pc, pos)
	switch {
	case end < 0:
		return pos, i.neg
	case i.neg:
		drop()
		return pos, false
	}
	keep()
	if i.c == '1' {
		return end, true
	}
	return pos, true
}

// runFrom is run for one whose ways back to base are still there.
func (m *machine) runFrom(pc, pos, base int) int {
	for {
		if end := m.run(pc, pos); end >= 0 {
			return end
		}
		if pc, pos = m.retreat(base); pc < 0 {
			return -1
		}
	}
}

// retreatOne puts one thing back.
func (m *machine) retreatOne(base int) bool {
	if len(m.back) <= base {
		return false
	}
	switch w := m.back[len(m.back)-1]; w.kind {
	case wCap:
		m.caps[w.pc] = w.pos
	case wLoop:
		m.count[2*w.pc], m.count[2*w.pc+1] = w.lo, w.pos
	}
	m.back = m.back[:len(m.back)-1]
	return true
}

func (m *machine) holds(c byte, pos int) bool {
	s := m.s
	switch c {
	case 'A':
		return pos == 0
	case 'z':
		return pos == len(s)
	case 'Z':
		return pos == len(s) || pos == len(s)-1 && s[pos] == '\n'
	case '^':
		return pos == 0 || s[pos-1] == '\n' && pos < len(s)
	case '$':
		return pos == len(s) || s[pos] == '\n'
	case 'G':
		return pos == m.from
	}
	a := pos > 0 && words.has(s[pos-1])
	b := pos < len(s) && words.has(s[pos])
	return (a != b) == (c == 'b')
}

// foldPrefix says whether s begins with t, which is in small letters.
func foldPrefix(s, t string) bool {
	if len(s) < len(t) {
		return false
	}
	for i := range len(t) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != t[i] {
			return false
		}
	}
	return true
}
