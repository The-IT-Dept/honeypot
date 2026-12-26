package js

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Regular expressions: a program for each, which goes back to try another way as V8's does. Its steps count as those of
// the program that uses it, and what it remembers of the other ways is charged for.

const (
	maxPattern = 64 << 10
	maxInsts   = 20_000
	maxWays    = 2 << 20
)

const (
	rChar = iota
	rSet
	rAny
	rBegin
	rEnd
	rWord
	rNotWord
	rSplit // a first, then b
	rJump
	rSave
	rClear // groups a to b are forgotten: a loop begins again
	rRef
	rLook // a is the place behind it, b its kind
	rRun  // a set, from lo to hi times
	rMark
	rCheck // fails if nothing was read since rMark
	rMatch
)

type (
	rset struct {
		low    [2]uint64 // the characters below 128
		l      []rune    // pairs
		tables []*unicode.RangeTable
		none   []*unicode.RangeTable // everything but these
		neg    bool
	}
	rins struct {
		op, a, b int
		lo, hi   int
		lazy     bool
		back     bool
		r        rune
		set      *rset
	}
	rprog struct {
		ins    []rins
		groups int
		names  []string // of the groups, "" for none
		head   string   // every match begins with it
		icase  bool
		multi  bool
		dot    bool
		uni    bool
	}
	regex struct {
		src, flags string
		p          *rprog
	}
	rparser struct {
		in   *Interp
		s    string
		i    int
		p    *rprog
		back bool
		deep int
		refs []string
		all  int // groups in the whole expression
	}
	rnode struct {
		op     int // of rins, or below zero
		r      rune
		set    *rset
		l      []*rnode
		lo, hi int
		lazy   bool
		n      int
		neg    bool
		behind bool
		name   string
		g1, g2 int // the groups inside
	}
)

const (
	xSeq = -1 - iota
	xAlt
	xGroup
	xRepeat
	xLook
	xEmpty
	xRef
)

func (s *rset) add(lo, hi rune) {
	for r := lo; r <= hi && r < 128; r++ {
		s.low[r>>6] |= 1 << (r & 63)
	}
	if hi >= 128 {
		s.l = append(s.l, max(lo, 128), hi)
	}
}

func (s *rset) has(r rune) bool {
	if r < 128 {
		if s.low[r>>6]>>(r&63)&1 != 0 {
			return !s.neg
		}
		if len(s.tables)+len(s.none) == 0 {
			return s.neg
		}
	}
	for i := 0; i < len(s.l); i += 2 {
		if r >= s.l[i] && r <= s.l[i+1] {
			return !s.neg
		}
	}
	for _, t := range s.tables {
		if unicode.Is(t, r) {
			return !s.neg
		}
	}
	for _, t := range s.none {
		if !unicode.Is(t, r) {
			return !s.neg
		}
	}
	return s.neg
}

func (s *rset) join(o *rset) {
	if o.neg {
		for r := range rune(128) {
			if o.has(r) {
				s.add(r, r)
			}
		}
		last := rune(128)
		l := slices.Clone(o.l)
		for i := 0; i < len(l); i += 2 { // only our own classes are negative, whose ranges are in order
			if l[i] > last {
				s.l = append(s.l, last, l[i]-1)
			}
			last = l[i+1] + 1
		}
		s.l = append(s.l, last, unicode.MaxRune)
		return
	}
	s.low[0] |= o.low[0]
	s.low[1] |= o.low[1]
	s.l = append(s.l, o.l...)
	s.tables = append(s.tables, o.tables...)
	s.none = append(s.none, o.none...)
}

func classOf(c byte) *rset {
	s := &rset{neg: c < 'a'}
	switch c | 0x20 {
	case 'd':
		s.add('0', '9')
	case 'w':
		s.add('0', '9')
		s.add('a', 'z')
		s.add('A', 'Z')
		s.add('_', '_')
	default:
		for _, r := range white {
			s.add(r, r)
		}
		slices.Sort(s.l)
	}
	return s
}

// pattern compiles an expression, or says what is wrong with it.
func (in *Interp) pattern(body, flags string) (p *rprog, bad string) {
	if len(body) > maxPattern {
		return nil, "Regular expression too large"
	}
	id := flags + "/" + body
	if p := in.cache[id]; p != nil {
		return p, ""
	}
	in.step(len(body))
	p = &rprog{names: []string{""}, icase: strings.Contains(flags, "i"), multi: strings.Contains(flags, "m"), dot: strings.Contains(flags, "s"), uni: strings.ContainsAny(flags, "uv")}
	x := &rparser{in: in, s: body, p: p}
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			i++
		case '(':
			if !strings.HasPrefix(body[i:], "(?") || strings.HasPrefix(body[i:], "(?<") && !strings.HasPrefix(body[i:], "(?<=") && !strings.HasPrefix(body[i:], "(?<!") {
				x.all++
			}
		}
	}
	defer func() {
		if e := recover(); e != nil {
			s, ok := e.(patternError)
			if !ok {
				panic(e)
			}
			p, bad = nil, string(s)
		}
	}()
	n := x.alt()
	if x.i < len(x.s) {
		panic(patternError("Unmatched ')'"))
	}
	for _, r := range x.refs {
		if !slices.Contains(p.names, r) {
			panic(patternError("Invalid named capture referenced"))
		}
	}
	p.groups = len(p.names)
	x.compile(n, false)
	x.put(rins{op: rMatch})
	if !p.icase {
		p.head = headOf(n)
	}
	if in.cached += int64(len(p.ins))*96 + int64(len(id)); len(in.cache) > 200 || in.cached > 1<<20 {
		clear(in.cache)
		in.cached = int64(len(p.ins)) * 96
	}
	in.charge(len(p.ins) * 96)
	in.cache[id] = p
	return p, ""
}

type patternError string

func headOf(n *rnode) string {
	switch n.op {
	case rChar:
		return string(n.r)
	case xSeq:
		var b strings.Builder
		for _, x := range n.l {
			if x.op != rChar {
				break
			}
			b.WriteRune(x.r)
		}
		if b.Len() == 0 && len(n.l) > 0 && n.l[0].op == xGroup {
			return headOf(n.l[0].l[0])
		}
		return b.String()
	}
	return ""
}

func (p *rparser) node(op int) *rnode {
	p.in.charge(160)
	return &rnode{op: op, n: len(p.p.names)}
}

func (p *rparser) alt() *rnode {
	if p.deep++; p.deep > 200 {
		panic(patternError("Regular expression too large"))
	}
	defer func() { p.deep-- }()
	n := p.node(xAlt)
	for {
		n.l = append(n.l, p.seq())
		if p.i >= len(p.s) || p.s[p.i] != '|' {
			if len(n.l) == 1 {
				return n.l[0]
			}
			return n
		}
		p.i++
	}
}

func (p *rparser) seq() *rnode {
	n := p.node(xSeq)
	for p.i < len(p.s) && p.s[p.i] != '|' && p.s[p.i] != ')' {
		g := len(p.p.names)
		x := p.atom()
		n.l = append(n.l, p.repeat(x, g))
	}
	return n
}

func (p *rparser) repeat(x *rnode, g int) *rnode {
	if p.i >= len(p.s) {
		return x
	}
	lo, hi := 0, -1
	switch c := p.s[p.i]; c {
	case '*':
	case '+':
		lo = 1
	case '?':
		hi = 1
	case '{':
		n, a, b, ok := braces(p.s[p.i:])
		if !ok {
			if p.p.uni {
				panic(patternError("Incomplete quantifier"))
			}
			return x
		}
		if b >= 0 && b < a {
			panic(patternError("numbers out of order in {} quantifier"))
		}
		lo, hi = a, b
		p.i += n - 1
	default:
		return x
	}
	p.i++
	if x.op == rBegin || x.op == rEnd || x.op == rWord || x.op == rNotWord || x.op == xLook && x.behind {
		panic(patternError("Nothing to repeat"))
	}
	n := p.node(xRepeat)
	n.lo, n.hi, n.l, n.g1, n.g2 = lo, hi, []*rnode{x}, g, len(p.p.names)
	if p.i < len(p.s) && p.s[p.i] == '?' {
		n.lazy = true
		p.i++
	}
	if p.i < len(p.s) && (p.s[p.i] == '*' || p.s[p.i] == '+' || p.s[p.i] == '?') {
		panic(patternError("Nothing to repeat"))
	}
	return n
}

func braces(s string) (n, lo, hi int, ok bool) {
	end := strings.IndexByte(s[:min(len(s), 32)], '}')
	if end < 2 {
		return 0, 0, 0, false
	}
	a, b, two := strings.Cut(s[1:end], ",")
	num := func(s string) (int, bool) {
		if s == "" || strings.Trim(s, "0123456789") != "" {
			return 0, false
		}
		f, err := strconv.Atoi(s)
		if err != nil || f > 1<<30 {
			f = 1 << 30
		}
		return f, true
	}
	if lo, ok = num(a); !ok {
		return 0, 0, 0, false
	}
	hi = lo
	if two {
		if hi = -1; b != "" {
			if hi, ok = num(b); !ok {
				return 0, 0, 0, false
			}
		}
	}
	return end + 1, lo, hi, true
}

func (p *rparser) atom() *rnode {
	c := p.s[p.i]
	switch c {
	case '.':
		p.i++
		n := p.node(rSet)
		n.set = &rset{neg: true}
		if !p.p.dot {
			n.set.add('\n', '\n')
			n.set.add('\r', '\r')
			n.set.add(0x2028, 0x2029)
		}
		return n
	case '^', '$':
		p.i++
		if c == '^' {
			return p.node(rBegin)
		}
		return p.node(rEnd)
	case '[':
		p.i++
		n := p.node(rSet)
		n.set = p.brackets()
		return n
	case '(':
		return p.group()
	case '\\':
		return p.escape()
	case '*', '+', '?':
		panic(patternError("Nothing to repeat"))
	case '{':
		if _, _, _, ok := braces(p.s[p.i:]); ok || p.p.uni {
			panic(patternError("Nothing to repeat"))
		}
	case ']', '}':
		if p.p.uni {
			panic(patternError("Lone quantifier brackets"))
		}
	}
	r, w := decode(p.s[p.i:])
	p.i += w
	n := p.node(rChar)
	n.r = r
	return n
}

func (p *rparser) group() *rnode {
	p.i++
	rest := p.s[p.i:]
	n := p.node(xGroup)
	n.n = 0
	switch {
	case strings.HasPrefix(rest, "?:"):
		p.i += 2
	case strings.HasPrefix(rest, "?="), strings.HasPrefix(rest, "?!"):
		p.i += 2
		n.op, n.neg = xLook, rest[1] == '!'
	case strings.HasPrefix(rest, "?<="), strings.HasPrefix(rest, "?<!"):
		p.i += 3
		n.op, n.neg, n.behind = xLook, rest[2] == '!', true
	case strings.HasPrefix(rest, "?<"):
		end := strings.IndexByte(rest, '>')
		if end < 3 {
			panic(patternError("Invalid capture group name"))
		}
		name := rest[2:end]
		for i, r := range name {
			if !namePart(r) || i == 0 && !nameStart(r) {
				panic(patternError("Invalid capture group name"))
			}
		}
		if slices.Contains(p.p.names, name) {
			panic(patternError("Duplicate capture group name"))
		}
		p.i += end + 1
		n.n = len(p.p.names)
		p.p.names = append(p.p.names, name)
	case strings.HasPrefix(rest, "?"):
		panic(patternError("Invalid group"))
	default:
		n.n = len(p.p.names)
		p.p.names = append(p.p.names, "")
	}
	n.g1 = len(p.p.names)
	n.l = []*rnode{p.alt()}
	n.g2 = len(p.p.names)
	if p.i >= len(p.s) {
		panic(patternError("Unterminated group"))
	}
	p.i++
	return n
}

func (p *rparser) escape() *rnode {
	p.i++
	if p.i >= len(p.s) {
		panic(patternError("\\ at end of pattern"))
	}
	c := p.s[p.i]
	switch c {
	case 'b', 'B':
		p.i++
		if c == 'b' {
			return p.node(rWord)
		}
		return p.node(rNotWord)
	case 'k':
		if end := strings.IndexByte(p.s[p.i:], '>'); end > 3 && strings.HasPrefix(p.s[p.i:], "k<") {
			n := p.node(xRef)
			n.name = p.s[p.i+2 : p.i+end]
			p.refs = append(p.refs, n.name)
			p.i += end + 1
			return n
		}
		if p.p.uni || strings.Contains(p.s, "(?<") {
			panic(patternError("Invalid named reference"))
		}
	}
	if c >= '1' && c <= '9' {
		end := p.i
		for end < len(p.s) && end < p.i+5 && p.s[end] >= '0' && p.s[end] <= '9' {
			end++
		}
		if v, _ := strconv.Atoi(p.s[p.i:end]); v <= p.all {
			n := p.node(xRef)
			n.n = v
			p.i = end
			return n
		}
		if p.p.uni {
			panic(patternError("Invalid escape"))
		}
	}
	r, set := p.single(false)
	if set != nil {
		n := p.node(rSet)
		n.set = set
		return n
	}
	n := p.node(rChar)
	n.r = r
	return n
}

// single reads what follows a backslash: a character, or a class.
func (p *rparser) single(inside bool) (rune, *rset) {
	c := p.s[p.i]
	switch c {
	case 'd', 'D', 'w', 'W', 's', 'S':
		p.i++
		return 0, classOf(c)
	case 'p', 'P':
		if p.p.uni {
			end := strings.IndexByte(p.s[p.i:], '}')
			if end < 3 || p.s[p.i+1] != '{' {
				panic(patternError("Invalid property name"))
			}
			name := p.s[p.i+2 : p.i+end]
			p.i += end + 1
			t := property(name)
			if t == nil {
				panic(patternError("Invalid property name"))
			}
			if c == 'P' {
				return 0, &rset{none: t[:1]}
			}
			return 0, &rset{tables: t}
		}
	case 'c':
		if p.i+1 < len(p.s) && digit(p.s[p.i+1]) >= 10 && digit(p.s[p.i+1]) < 36 {
			p.i += 2
			return rune(p.s[p.i-1] & 31), nil
		}
		return '\\', nil
	case 'x', 'u':
		q := &parser{src: &source{text: p.s}, i: p.i}
		if r, ok := q.escape(); ok && (r < 0x110000) && (p.p.uni || !strings.HasPrefix(p.s[p.i:], "u{")) {
			p.i = q.i
			if r >= 0xd800 && r < 0xdc00 && strings.HasPrefix(p.s[p.i:], `\u`) {
				q.i++
				if lo, ok := q.escape(); ok && lo >= 0xdc00 && lo < 0xe000 {
					p.i = q.i
					return 0x10000 + (r-0xd800)<<10 + lo - 0xdc00, nil
				}
			}
			return r, nil
		}
		if p.p.uni {
			panic(patternError("Invalid Unicode escape"))
		}
	case '0', '1', '2', '3', '4', '5', '6', '7':
		n, from := 0, p.i
		for p.i < len(p.s) && p.i < from+3 && p.s[p.i] >= '0' && p.s[p.i] <= '7' && n < 32 {
			n = n*8 + int(p.s[p.i]-'0')
			p.i++
		}
		return rune(n), nil
	case 'b':
		if inside {
			p.i++
			return '\b', nil
		}
	}
	if i := strings.IndexByte("nrtfv", c); i >= 0 {
		p.i++
		return rune("\n\r\t\f\v"[i]), nil
	}
	if p.p.uni && !strings.ContainsRune(`^$\.*+?()[]{}|/-`, rune(c)) {
		panic(patternError("Invalid escape"))
	}
	r, w := decode(p.s[p.i:])
	p.i += w
	return r, nil
}

func property(name string) []*unicode.RangeTable {
	k, v, ok := strings.Cut(name, "=")
	if ok {
		if k == "Script" || k == "sc" || k == "Script_Extensions" || k == "scx" {
			if t := unicode.Scripts[v]; t != nil {
				return []*unicode.RangeTable{t}
			}
			return nil
		}
		k = v
	}
	if long := map[string]string{"Letter": "L", "Lowercase_Letter": "Ll", "Uppercase_Letter": "Lu", "Number": "N", "Decimal_Number": "Nd", "Punctuation": "P", "Symbol": "S", "Separator": "Z", "Mark": "M", "Other": "C", "Control": "Cc", "Space_Separator": "Zs"}[k]; long != "" {
		k = long
	}
	switch k {
	case "Alphabetic", "Alpha":
		return []*unicode.RangeTable{unicode.L, unicode.Nl, unicode.Other_Alphabetic}
	case "Lowercase":
		return []*unicode.RangeTable{unicode.Ll, unicode.Other_Lowercase}
	case "Uppercase":
		return []*unicode.RangeTable{unicode.Lu, unicode.Other_Uppercase}
	case "White_Space":
		return []*unicode.RangeTable{unicode.White_Space}
	case "Emoji", "Emoji_Presentation", "Extended_Pictographic":
		return []*unicode.RangeTable{{R16: []unicode.Range16{{0x203c, 0x203c, 1}, {0x2049, 0x2049, 1}, {0x231a, 0x231b, 1}, {0x23e9, 0x23fa, 1}, {0x2600, 0x27bf, 1}, {0x2b50, 0x2b55, 1}}, R32: []unicode.Range32{{0x1f000, 0x1faff, 1}}}}
	case "Any":
		return []*unicode.RangeTable{{R16: []unicode.Range16{{0, 0xffff, 1}}, R32: []unicode.Range32{{0x10000, 0x10ffff, 1}}}}
	}
	if t := unicode.Categories[k]; t != nil {
		return []*unicode.RangeTable{t}
	}
	return nil
}

func (p *rparser) brackets() *rset {
	s := &rset{}
	if p.i < len(p.s) && p.s[p.i] == '^' {
		s.neg = true
		p.i++
	}
	for {
		if p.i >= len(p.s) {
			panic(patternError("Unterminated character class"))
		}
		if p.s[p.i] == ']' {
			p.i++
			return s
		}
		p.in.charge(16)
		lo, set := p.one()
		if p.i+1 < len(p.s) && p.s[p.i] == '-' && p.s[p.i+1] != ']' {
			at := p.i
			p.i++
			hi, set2 := p.one()
			if set == nil && set2 == nil {
				if hi < lo {
					panic(patternError("Range out of order in character class"))
				}
				s.add(lo, hi)
				continue
			}
			p.i = at
		}
		if set != nil {
			s.join(set)
			continue
		}
		s.add(lo, lo)
	}
}

func (p *rparser) one() (rune, *rset) {
	if p.s[p.i] == '\\' {
		p.i++
		if p.i >= len(p.s) {
			panic(patternError("\\ at end of pattern"))
		}
		return p.single(true)
	}
	r, w := decode(p.s[p.i:])
	p.i += w
	return r, nil
}

func (p *rparser) put(i rins) int {
	if len(p.p.ins) >= maxInsts {
		panic(patternError("Regular expression too large"))
	}
	p.in.charge(96)
	i.back = p.back
	p.p.ins = append(p.p.ins, i)
	return len(p.p.ins) - 1
}

func (p *rparser) here() int { return len(p.p.ins) }

func (p *rparser) compile(n *rnode, _ bool) {
	switch n.op {
	case rChar, rSet, rBegin, rEnd, rWord, rNotWord:
		p.put(rins{op: n.op, r: n.r, set: n.set})
	case xSeq:
		if p.back {
			for _, x := range slices.Backward(n.l) {
				p.compile(x, false)
			}
			return
		}
		for _, x := range n.l {
			p.compile(x, false)
		}
	case xAlt:
		var ends []int
		for i, x := range n.l {
			if i == len(n.l)-1 {
				p.compile(x, false)
				break
			}
			s := p.put(rins{op: rSplit})
			p.p.ins[s].a = p.here()
			p.compile(x, false)
			ends = append(ends, p.put(rins{op: rJump}))
			p.p.ins[s].b = p.here()
		}
		for _, e := range ends {
			p.p.ins[e].a = p.here()
		}
	case xGroup:
		a, b := 2*n.n, 2*n.n+1
		if p.back {
			a, b = b, a
		}
		if n.n > 0 {
			p.put(rins{op: rSave, a: a})
		}
		p.compile(n.l[0], false)
		if n.n > 0 {
			p.put(rins{op: rSave, a: b})
		}
	case xRef:
		g := n.n
		if n.name != "" {
			g = slices.Index(p.p.names, n.name)
		}
		p.put(rins{op: rRef, a: g})
	case xLook:
		kind := 0
		if n.neg {
			kind = 1
		}
		l := p.put(rins{op: rLook, b: kind})
		back := p.back
		p.back = n.behind
		p.compile(n.l[0], false)
		p.put(rins{op: rMatch})
		p.back = back
		p.p.ins[l].a = p.here()
	case xRepeat:
		x := n.l[0]
		if x.op == rChar || x.op == rSet {
			hi := n.hi
			if hi < 0 {
				hi = 1 << 40
			}
			p.put(rins{op: rRun, a: x.op, r: x.r, set: x.set, lo: n.lo, hi: hi, lazy: n.lazy})
			return
		}
		again := func() {
			if n.g2 > n.g1 {
				p.put(rins{op: rClear, a: 2 * n.g1, b: 2 * n.g2})
			}
			p.compile(x, false)
		}
		for range n.lo {
			again()
		}
		split := func() int {
			s := p.put(rins{op: rSplit, lazy: n.lazy})
			p.p.ins[s].a = p.here()
			return s
		}
		if n.hi < 0 {
			s := split()
			m := p.put(rins{op: rMark})
			again()
			p.put(rins{op: rCheck, a: m})
			p.put(rins{op: rJump, a: s})
			p.p.ins[s].b = p.here()
			return
		}
		var all []int
		for range n.hi - n.lo {
			all = append(all, split())
			m := p.put(rins{op: rMark})
			again()
			p.put(rins{op: rCheck, a: m})
		}
		for _, s := range all {
			p.p.ins[s].b = p.here()
		}
	}
}

// way is another way that there was, or something to put back on the way there.
type way struct {
	pc, pos int
	kind    int // 0 a way, 1 slot pc was pos, 2 a run that may be shorter, 3 one that may be longer, 4 the end of a look
	least   int
}

type matcher struct {
	in    *Interp
	p     *rprog
	s     string
	caps  []int
	marks map[int]int
	ways  []way
}

func fold(r rune) rune {
	if r < 128 {
		if r >= 'a' && r <= 'z' {
			return r - 32
		}
		return r
	}
	return unicode.ToUpper(r)
}

func (m *matcher) is(i *rins, op int, r rune) bool {
	if op == rChar {
		return r == i.r || m.p.icase && fold(r) == fold(i.r)
	}
	if i.set.has(r) != i.set.neg {
		return !i.set.neg
	}
	if m.p.icase {
		if u, l := unicode.ToUpper(r), unicode.ToLower(r); i.set.has(u) != i.set.neg || i.set.has(l) != i.set.neg {
			return !i.set.neg
		}
	}
	return i.set.neg
}

func lastRune(s string) (rune, int) {
	if n := len(s); n >= 3 && s[n-3] == 0xed && s[n-2] >= 0xa0 {
		return decode(s[n-3:])
	}
	return utf8.DecodeLastRuneInString(s)
}

// step reads one character, or none.
func (m *matcher) step(i *rins, op, pos int) (int, bool) {
	if i.back {
		if pos == 0 {
			return pos, false
		}
		r, w := lastRune(m.s[:pos])
		return pos - w, m.is(i, op, r)
	}
	if pos >= len(m.s) {
		return pos, false
	}
	r, w := rune(m.s[pos]), 1
	if r >= 0x80 {
		r, w = decode(m.s[pos:])
	}
	return pos + w, m.is(i, op, r)
}

func (m *matcher) push(w way) {
	if len(m.ways) == cap(m.ways) {
		if len(m.ways) > maxWays {
			panic(outOfMemory{})
		}
		m.in.charge(32 * (len(m.ways) + 16))
		m.ways = slices.Grow(m.ways, len(m.ways)+16)
	}
	m.ways = append(m.ways, w)
}

func isWordAt(s string, i int) bool {
	return i >= 0 && i < len(s) && (s[i] == '_' || digit(s[i]) < 36)
}

// run goes from pc to a match, and gives where that ends or -1.
func (m *matcher) run(pc, pos int) int {
	base := len(m.ways)
	for {
		m.in.step(1)
		i := &m.p.ins[pc]
		ok := true
		switch i.op {
		case rChar, rSet:
			pos, ok = m.step(i, i.op, pos)
			pc++
		case rBegin:
			ok = pos == 0 || m.p.multi && (m.s[pos-1] == '\n' || m.s[pos-1] == '\r')
			pc++
		case rEnd:
			ok = pos == len(m.s) || m.p.multi && (m.s[pos] == '\n' || m.s[pos] == '\r')
			pc++
		case rWord, rNotWord:
			ok = (isWordAt(m.s, pos-1) != isWordAt(m.s, pos)) == (i.op == rWord)
			pc++
		case rSplit:
			a, b := i.a, i.b
			if i.lazy {
				a, b = b, a
			}
			m.push(way{pc: b, pos: pos})
			pc = a
		case rJump:
			pc = i.a
		case rSave:
			m.push(way{pc: i.a, pos: m.caps[i.a], kind: 1})
			m.caps[i.a] = pos
			pc++
		case rClear:
			for j := i.a; j < i.b; j++ {
				if m.caps[j] >= 0 {
					m.push(way{pc: j, pos: m.caps[j], kind: 1})
					m.caps[j] = -1
				}
			}
			pc++
		case rMark:
			m.push(way{pc: -1 - pc, pos: m.marks[pc], kind: 1})
			m.marks[pc] = pos
			pc++
		case rCheck:
			ok = m.marks[i.a] != pos
			pc++
		case rRef:
			a, b := m.caps[2*i.a], m.caps[2*i.a+1]
			pc++
			if a < 0 || b < 0 {
				break
			}
			t := m.s[a:b]
			m.in.step(len(t) / 16)
			at := pos
			if i.back {
				at = pos - len(t)
			}
			if at < 0 || at+len(t) > len(m.s) {
				ok = false
				break
			}
			if ok = m.s[at:at+len(t)] == t || m.p.icase && strings.EqualFold(m.s[at:at+len(t)], t); ok {
				if pos = at + len(t); i.back {
					pos = at
				}
			}
		case rLook:
			m.in.deep()
			before := len(m.ways)
			end := m.run(pc+1, pos)
			m.in.nest--
			if ok = (end >= 0) == (i.b == 0); end >= 0 {
				if i.b == 1 {
					m.undo(before)
				} else {
					m.keep(before)
				}
			}
			pc = i.a
		case rRun:
			from, n := pos, 0
			most := i.hi
			if i.lazy {
				most = i.lo
			}
			for n < most {
				next, good := m.step(i, i.a, pos)
				if !good {
					break
				}
				pos = next
				n++
				if n&31 == 0 {
					m.in.step(8)
				}
			}
			if ok = n >= i.lo; !ok {
				break
			}
			switch {
			case i.lazy && i.hi > i.lo:
				m.push(way{pc: pc, pos: pos, kind: 3, least: i.hi - i.lo})
			case !i.lazy && n > i.lo:
				least := from
				for range i.lo {
					least, _ = m.step(i, i.a, least)
				}
				m.push(way{pc: pc, pos: pos, kind: 2, least: least})
			}
			pc++
		case rMatch:
			return pos
		}
		if ok {
			continue
		}
		if pc, pos = m.back(base); pc < 0 {
			return -1
		}
	}
}

// back finds the last other way.
func (m *matcher) back(base int) (pc, pos int) {
	for len(m.ways) > base {
		m.in.step(1)
		w := &m.ways[len(m.ways)-1]
		switch w.kind {
		case 0:
			pc, pos = w.pc, w.pos
			m.ways = m.ways[:len(m.ways)-1]
			return pc, pos
		case 1:
			m.restore(w)
			m.ways = m.ways[:len(m.ways)-1]
		case 2:
			i := &m.p.ins[w.pc]
			if i.back {
				_, n := decode(m.s[w.pos:])
				w.pos += n
			} else {
				_, n := lastRune(m.s[:w.pos])
				w.pos -= n
			}
			pc, pos = w.pc+1, w.pos
			if w.pos == w.least {
				m.ways = m.ways[:len(m.ways)-1]
			}
			return pc, pos
		case 3:
			i := &m.p.ins[w.pc]
			next, ok := m.step(i, i.a, w.pos)
			if !ok {
				m.ways = m.ways[:len(m.ways)-1]
				continue
			}
			pc, pos = w.pc+1, next
			w.pos = next
			if w.least--; w.least == 0 {
				m.ways = m.ways[:len(m.ways)-1]
			}
			return pc, pos
		}
	}
	return -1, 0
}

func (m *matcher) restore(w *way) {
	if w.pc < 0 {
		m.marks[-1-w.pc] = w.pos
	} else {
		m.caps[w.pc] = w.pos
	}
}

func (m *matcher) undo(to int) {
	for len(m.ways) > to {
		if w := &m.ways[len(m.ways)-1]; w.kind == 1 {
			m.restore(w)
		}
		m.ways = m.ways[:len(m.ways)-1]
	}
}

// keep forgets the other ways since to, but not what to put back.
func (m *matcher) keep(to int) {
	l := m.ways[:to]
	for _, w := range m.ways[to:] {
		if w.kind == 1 {
			l = append(l, w)
		}
	}
	m.ways = l
}

// match looks for the expression in s from a place on. It gives where the match and its groups are, or nil.
func (in *Interp) match(p *rprog, s string, at int, sticky bool) []int {
	m := &matcher{in: in, p: p, s: s, caps: make([]int, 2*p.groups), marks: map[int]int{}}
	in.charge(16*p.groups + 200)
	for {
		if p.head != "" && !sticky {
			n := strings.Index(s[at:], p.head)
			in.step((len(s) - at) / 64)
			if n < 0 {
				return nil
			}
			at += n
		}
		for i := range m.caps {
			m.caps[i] = -1
		}
		m.ways = m.ways[:0]
		if end := m.run(0, at); end >= 0 {
			m.caps[0], m.caps[1] = at, end
			return m.caps
		}
		if sticky || at >= len(s) {
			return nil
		}
		_, w := decode(s[at:])
		at += w
	}
}
