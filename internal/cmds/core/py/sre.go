package py

import (
	"slices"
	"strings"
	"unicode"
)

// This file is the module _sre: it runs the patterns that the library's re compiles. Theirs is a code for a machine that
// calls itself; here it is made into one whose choices wait on a list, so that no pattern can use up the stack.

// The numbers of re/_constants.py.
const (
	sreFailure = iota
	sreSuccess
	sreAny
	sreAnyAll
	sreAssert
	sreAssertNot
	sreAt
	sreBranch
	sreCategory
	sreCharset
	sreBigCharset
	sreGroupref
	sreGrouprefExists
	sreIn
	sreInfo
	sreJump
	sreLiteral
	sreMark
	sreMaxUntil
	sreMinUntil
	sreNotLiteral
	sreNegate
	sreRange
	sreRepeat
	sreRepeatOne
	sreSubpattern
	sreMinRepeatOne
	sreAtomic
	srePossRepeat
	srePossRepeatOne
	sreGrouprefIgnore
	sreInIgnore
	sreLiteralIgnore
	sreNotLiteralIgnore
	sreGrouprefLoc
	sreInLoc
	sreLiteralLoc
	sreNotLiteralLoc
	sreGrouprefUni
	sreInUni
	sreLiteralUni
	sreNotLiteralUni
	sreRangeUni
)

const maxRepeat = 1<<32 - 1

type rxKind uint8

const (
	rxChar rxKind = iota
	rxNot
	rxAny
	rxAll
	rxSet
	rxCat
	rxAt
	rxMark
	rxSplit // goes on at a, or if that fails at b
	rxJump
	rxRef
	rxIfGroup
	rxOne  // a single character, many times
	rxInit // of a loop
	rxLoop
	rxSub   // atomic, or an assertion
	rxPoss  // possessive
	rxMatch // the end
)

type rxIns struct {
	kind     rxKind
	fold     int8 // 1 for ASCII, 2 for Unicode
	lazy     bool
	negate   bool
	poss     bool
	c        rune
	a, b     int
	lo, hi   int
	set      []uint32 // as re compiled it
	unit     *rxIns   // of rxOne
	sub      []rxIns
	behind   int
	look     bool
	nextChar rune // what must come after rxOne, or -1
}

type pattern struct {
	text    Value
	flags   int64
	ngroups int
	names   Value // groupindex
	index   []Value
	code    []uint32
	prog    []rxIns
	loops   int
	size    int // instructions, those inside others too
	bytes   bool
	first   rune // that every match begins with, or -1
	filter  *filter
}

type match struct {
	re      *pattern
	str     Value
	subj    *subject
	marks   []int
	pos     int
	end     int
	lastIdx int
}

type sreTemplate struct {
	parts []Value // text and numbers of groups in turns
}

var (
	patternT  = newType("re.Pattern")
	matchT    = newType("re.Match")
	scannerT  = newType("_sre.SRE_Scanner")
	templateT = newType("_sre.SRE_Template")
)

func (*pattern) pyType() *Type     { return patternT }
func (*match) pyType() *Type       { return matchT }
func (*sreTemplate) pyType() *Type { return templateT }

func (m *match) weight(w *weigher) int {
	w.add(m.str)
	w.add(m.subj)
	w.add(m.re)
	return 8*len(m.marks) + 80
}

func (p *pattern) weight(w *weigher) int {
	w.add(p.text)
	w.add(p.names)
	w.list(p.index)
	n := 4*len(p.code) + rxSize*p.size + 200
	if p.filter != nil {
		n += ahead * 256
	}
	return n
}
func (m *sreTemplate) weight(w *weigher) int { w.list(m.parts); return 0 }

// rxSize is about what an instruction takes, with the room that append leaves.
const rxSize = 200

// subject is a text whose characters can be had by number.
type subject struct {
	s   string // when each is a byte
	r   []rune
	n   int
	own bool // s is a copy
	mark
}

func (s *subject) weight(*weigher) int {
	n := 4 * cap(s.r)
	if s.own {
		n += len(s.s)
	}
	return n
}

func subjectOf(t *Thread, v Value) *subject {
	if s, ok := base(v).(string); ok {
		if isASCII(s) {
			return &subject{s: s, n: len(s)}
		}
		r := t.runes(s)
		return &subject{r: r, n: len(r)}
	}
	if !t.isBytes(v) {
		t.raise(TypeError, "expected string or bytes-like object, got '%s'", t.typeName(v))
	}
	if b, ok := base(v).(Bytes); ok {
		return &subject{s: string(b), n: len(b)}
	}
	b := t.bytesOf(v)
	return &subject{s: t.copied(b), n: len(b), own: true}
}

func (s *subject) at(i int) rune {
	if s.r != nil {
		return s.r[i]
	}
	return rune(s.s[i])
}

func (s *subject) cut(t *Thread, lo, hi int, raw bool) Value {
	if lo < 0 {
		return None
	}
	if raw {
		return Bytes(s.s[lo:hi])
	}
	if s.r != nil {
		return t.textOf(s.r[lo:hi])
	}
	return s.s[lo:hi]
}

func lowerOf(c rune, fold int8) rune {
	if fold == 1 || c < 0x80 {
		if c >= 'A' && c <= 'Z' {
			return c + 32
		}
		return c
	}
	return unicode.ToLower(c)
}

func isWord(c rune, uni bool) bool {
	if c < 0x80 || !uni {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	return unicode.IsLetter(c) || unicode.IsNumber(c)
}

func category(k int, c rune) bool {
	uni := k >= 10
	if uni {
		k -= 10
	} else if k >= 8 {
		k -= 4
	}
	r := false
	switch k &^ 1 {
	case 0:
		r = c >= '0' && c <= '9' || uni && c >= 0x80 && unicode.IsDigit(c)
	case 2:
		r = c == ' ' || c >= 9 && c <= 13 || uni && isSpace(c)
	case 4:
		r = isWord(c, uni)
	default:
		r = c == '\n' || uni && (c >= 0xb && c <= 0xd || c >= 0x1c && c <= 0x1e || c == 0x85 || c == 0x2028 || c == 0x2029)
	}
	return r != (k&1 != 0)
}

func inSet(set []uint32, c rune) bool {
	ok := true
	for i := 0; i < len(set); {
		op := set[i]
		i++
		switch op {
		case sreFailure:
			return !ok
		case sreLiteral:
			if rune(set[i]) == c {
				return ok
			}
			i++
		case sreCategory:
			if category(int(set[i]), c) {
				return ok
			}
			i++
		case sreCharset:
			if c < 256 && set[i+int(c>>5)]&(1<<(c&31)) != 0 {
				return ok
			}
			i += 8
		case sreRange:
			if rune(set[i]) <= c && c <= rune(set[i+1]) {
				return ok
			}
			i += 2
		case sreRangeUni:
			if rune(set[i]) <= c && c <= rune(set[i+1]) {
				return ok
			}
			if u := unicode.ToUpper(c); rune(set[i]) <= u && u <= rune(set[i+1]) {
				return ok
			}
			i += 2
		case sreNegate:
			ok = !ok
		case sreBigCharset:
			n := int(set[i])
			i++
			if c < 65536 {
				block := int(set[i+int(c>>10)] >> (8 * (c >> 8 & 3)) & 0xff)
				at := i + 64 + block*8
				if set[at+int(c>>5&7)]&(1<<(c&31)) != 0 {
					return ok
				}
			}
			i += 64 + n*8
		default:
			return false
		}
	}
	return false
}

func (x *rxIns) fits(c rune) bool {
	switch x.kind {
	case rxChar:
		return c == x.c || x.fold > 0 && lowerOf(c, x.fold) == x.c
	case rxNot:
		return c != x.c && (x.fold == 0 || lowerOf(c, x.fold) != x.c)
	case rxAny:
		return c != '\n'
	case rxAll:
		return true
	case rxCat:
		return category(x.a, c)
	}
	if x.fold > 0 {
		c = lowerOf(c, x.fold)
	}
	return inSet(x.set, c)
}

// rxMaker turns re's code into instructions.
type rxMaker struct {
	t     *Thread
	code  []uint32
	loops int
	size  int
	depth int
}

func (m *rxMaker) make(from, to int, out []rxIns) []rxIns {
	if m.depth++; m.depth > 1000 { // re's own parser would have given up before
		m.t.raise(RecursionError, "maximum recursion depth exceeded")
	}
	defer func() { m.depth-- }()
	c := m.code
	for i := from; i < to; {
		op := int(c[i])
		i++
		m.t.step(1)
		m.size++
		fold := int8(0)
		switch op {
		case sreGrouprefIgnore, sreInIgnore, sreLiteralIgnore, sreNotLiteralIgnore, sreGrouprefLoc, sreInLoc, sreLiteralLoc, sreNotLiteralLoc:
			fold = 1
		case sreGrouprefUni, sreInUni, sreLiteralUni, sreNotLiteralUni:
			fold = 2
		}
		switch op {
		case sreSuccess, sreFailure:
			if op == sreFailure {
				out = append(out, rxIns{kind: rxSet, set: []uint32{sreFailure}}, rxIns{kind: rxSet, set: []uint32{sreFailure}})
			}
			return out
		case sreAny:
			out = append(out, rxIns{kind: rxAny})
		case sreAnyAll:
			out = append(out, rxIns{kind: rxAll})
		case sreLiteral, sreLiteralIgnore, sreLiteralLoc, sreLiteralUni:
			out = append(out, rxIns{kind: rxChar, c: lowerIf(rune(c[i]), fold), fold: fold})
			i++
		case sreNotLiteral, sreNotLiteralIgnore, sreNotLiteralLoc, sreNotLiteralUni:
			out = append(out, rxIns{kind: rxNot, c: lowerIf(rune(c[i]), fold), fold: fold})
			i++
		case sreIn, sreInIgnore, sreInLoc, sreInUni:
			skip := int(c[i])
			out = append(out, rxIns{kind: rxSet, set: c[i+1 : i+skip], fold: fold})
			i += skip
		case sreCategory:
			out = append(out, rxIns{kind: rxCat, a: int(c[i])})
			i++
		case sreAt:
			out = append(out, rxIns{kind: rxAt, a: int(c[i])})
			i++
		case sreMark:
			out = append(out, rxIns{kind: rxMark, a: int(c[i])})
			i++
		case sreInfo:
			i += int(c[i])
		case sreJump:
			i += int(c[i]) // of a branch that make follows itself
		case sreGroupref, sreGrouprefIgnore, sreGrouprefLoc, sreGrouprefUni:
			out = append(out, rxIns{kind: rxRef, a: int(c[i]), fold: fold})
			i++
		case sreGrouprefExists:
			g, no := int(c[i]), i+1+int(c[i+1])
			at := len(out)
			out = append(out, rxIns{kind: rxIfGroup, a: g})
			yes := i + 2
			if no-2 >= yes && c[no-2] == sreJump && m.isElse(yes, no-2) {
				out = m.make(yes, no-2, out)
				j := len(out)
				out = append(out, rxIns{kind: rxJump})
				out[at].b = len(out)
				end := no - 1 + int(c[no-1])
				out = m.make(no, end, out)
				out[j].a = len(out)
				i = end
			} else {
				out = m.make(yes, no-1, out)
				out[at].b = len(out)
				i = no - 1
			}
		case sreBranch:
			var ends []int
			for {
				skip := int(c[i])
				if skip == 0 {
					i++
					break
				}
				next := i + skip
				split := -1
				if c[next] != 0 {
					split = len(out)
					out = append(out, rxIns{kind: rxSplit, a: split + 1})
				}
				out = m.make(i+1, next-2, out)
				ends = append(ends, len(out))
				out = append(out, rxIns{kind: rxJump})
				if split >= 0 {
					out[split].b = len(out)
				}
				i = next
			}
			for _, e := range ends {
				out[e].a = len(out)
			}
		case sreRepeatOne, sreMinRepeatOne, srePossRepeatOne:
			skip, lo, hi := int(c[i]), int(c[i+1]), int(c[i+2])
			unit := m.make(i+3, i+skip, nil)
			out = append(out, rxIns{kind: rxOne, lo: lo, hi: hi, lazy: op == sreMinRepeatOne, poss: op == srePossRepeatOne, unit: &unit[0], nextChar: -1})
			i += skip
		case sreRepeat:
			skip, lo, hi := int(c[i]), int(c[i+1]), int(c[i+2])
			k := m.loops
			m.loops++
			out = append(out, rxIns{kind: rxInit, a: k})
			j := len(out)
			out = append(out, rxIns{kind: rxLoop, a: k, lo: lo, hi: hi, lazy: c[i+skip] == sreMinUntil})
			out = m.make(i+3, i+skip, out)
			out = append(out, rxIns{kind: rxJump, a: j})
			out[j].b = len(out)
			i += skip + 1
		case srePossRepeat:
			skip, lo, hi := int(c[i]), int(c[i+1]), int(c[i+2])
			out = append(out, rxIns{kind: rxPoss, lo: lo, hi: hi, sub: append(m.make(i+3, i+skip, nil), rxIns{kind: rxMatch, look: true})})
			i += skip + 1
		case sreAtomic:
			skip := int(c[i])
			out = append(out, rxIns{kind: rxSub, sub: append(m.make(i+1, i+skip, nil), rxIns{kind: rxMatch, look: true})})
			i += skip
		case sreAssert, sreAssertNot:
			skip := int(c[i])
			out = append(out, rxIns{kind: rxSub, look: true, negate: op == sreAssertNot, behind: int(c[i+1]), sub: append(m.make(i+2, i+skip, nil), rxIns{kind: rxMatch, look: true})})
			i += skip
		default:
			return append(out, rxIns{kind: rxSet, set: []uint32{sreFailure}})
		}
	}
	return out
}

// isElse reports whether the JUMP at end is one between the parts of a condition, not the end of something in the first.
func (m *rxMaker) isElse(from, end int) bool {
	c := m.code
	for i := from; i < end; {
		m.t.step(1)
		switch int(c[i]) {
		case sreAny, sreAnyAll, sreMaxUntil, sreMinUntil, sreSuccess, sreFailure:
			i++
		case sreIn, sreInIgnore, sreInLoc, sreInUni, sreRepeatOne, sreMinRepeatOne, srePossRepeatOne, sreAtomic, sreAssert, sreAssertNot, sreInfo:
			i += 1 + int(c[i+1])
		case sreRepeat, srePossRepeat:
			i += 2 + int(c[i+1])
		case sreBranch:
			i++
			for c[i] != 0 {
				i += int(c[i])
			}
			i++
		case sreGrouprefExists:
			no := i + 2 + int(c[i+2])
			if no-2 >= i+3 && c[no-2] == sreJump && m.isElse(i+3, no-2) {
				i = no - 1 + int(c[no-1])
			} else {
				i = no - 1
			}
		default:
			i += 2
		}
		if i == end {
			return true
		}
	}
	return from == end
}

func lowerIf(c rune, fold int8) rune {
	if fold > 0 {
		return lowerOf(c, fold)
	}
	return c
}

type rxBack struct {
	kind    uint8 // 0 a choice, 1 a mark, 2 a loop, 3 a greedy run, 4 a lazy one, 5 the last group
	pc, pos int
	x, y    int
}

type rxRun struct {
	t      *Thread
	s      *subject
	end    int
	marks  []int
	last   int
	loops  [][2]int
	back   []rxBack
	whole  bool
	moved  int // where an empty match may not be, or -1
	pinned int
	steps  int
}

func (r *rxRun) weight(w *weigher) int {
	w.add(r.s)
	return 8*cap(r.marks) + 16*cap(r.loops) + 200
}

// step counts n characters that were looked at.
func (r *rxRun) step(n int) {
	if r.steps += n; r.steps >= 1024 {
		r.t.step(min(r.steps, 1<<30) / 5)
		r.steps = 0
	}
}

func (r *rxRun) mark(i, pos int) {
	r.push(rxBack{kind: 1, x: i, y: r.marks[i]})
	r.marks[i] = pos
}

func (r *rxRun) push(b rxBack) {
	if k := len(r.back); k == cap(r.back) {
		l := r.back
		n := 2 * max(32, k)
		if n > 2*maxOne/40 {
			r.t.raise(MemoryError, "")
		}
		r.t.keep(40 * n)
		r.pinned += 40 * n
		r.back = make([]rxBack, k, n)
		copy(r.back, l)
		r.t.keep(-40 * k)
		r.pinned -= 40 * k
	}
	r.back = append(r.back, b)
}

// done lets go of the choices.
func (r *rxRun) done() {
	if r.pinned > 0 {
		r.t.keep(-r.pinned)
		r.pinned = 0
	}
	r.back = nil
}

// keep forgets the choices since base, but not what is to be undone.
func (r *rxRun) keep(base int) {
	l := r.back[:base]
	r.step(len(r.back) - base)
	for _, b := range r.back[base:] {
		if b.kind == 1 || b.kind == 2 || b.kind == 5 {
			l = append(l, b)
		}
	}
	r.back = l
}

// undo takes everything back to base.
func (r *rxRun) undo(base int) {
	for len(r.back) > base {
		b := r.back[len(r.back)-1]
		r.back = r.back[:len(r.back)-1]
		switch b.kind {
		case 1:
			r.marks[b.x] = b.y
		case 2:
			r.loops[b.pc] = [2]int{b.x, b.y}
		case 5:
			r.last = b.x
		}
	}
}

func (r *rxRun) try(p []rxIns, pos int) (int, bool) {
	base := len(r.back)
	pc := 0
	for {
		if r.steps++; r.steps >= 1024 {
			r.step(0)
		}
		x := &p[pc]
		ok := true
		switch x.kind {
		case rxChar:
			ok = pos < r.end && (r.s.at(pos) == x.c || x.fold > 0 && x.fits(r.s.at(pos)))
			pos++
			pc++
		case rxNot, rxAny, rxAll, rxSet, rxCat:
			ok = pos < r.end && x.fits(r.s.at(pos))
			r.steps += len(x.set) / 16
			pos++
			pc++
		case rxAt:
			ok = r.place(x.a, pos)
			pc++
		case rxMark:
			r.mark(x.a, pos)
			if x.a&1 == 1 {
				r.push(rxBack{kind: 5, x: r.last})
				r.last = x.a/2 + 1
			}
			pc++
		case rxSplit:
			r.push(rxBack{pc: x.b, pos: pos})
			pc = x.a
		case rxJump:
			pc = x.a
		case rxRef:
			lo, hi := r.marks[2*x.a], r.marks[2*x.a+1]
			if ok = lo >= 0 && hi >= lo && pos+hi-lo <= r.end; ok {
				for i := lo; i < hi && ok; i++ {
					ok = lowerIf(r.s.at(i), x.fold) == lowerIf(r.s.at(pos+i-lo), x.fold)
				}
				r.step((hi - lo) / 4)
				pos += hi - lo
			}
			pc++
		case rxIfGroup:
			if lo, hi := r.marks[2*x.a], r.marks[2*x.a+1]; lo >= 0 && hi >= lo {
				pc++
			} else {
				pc = x.b
			}
		case rxOne:
			n, most := 0, min(x.hi, r.end-pos)
			if x.hi == maxRepeat {
				most = r.end - pos
			}
			if x.lazy {
				most = min(most, x.lo)
			}
			for every := 1023 >> min(len(x.unit.set)/64, 10); n < most && x.unit.fits(r.s.at(pos+n)); {
				if n++; n&every == 0 {
					r.t.step(100)
				}
			}
			if ok = n >= x.lo; ok {
				switch {
				case x.lazy:
					if x.hi > n {
						r.push(rxBack{kind: 4, pc: pc, pos: pos + n, x: n})
					}
				case !x.poss && n > x.lo:
					r.push(rxBack{kind: 3, pc: pc + 1, pos: pos + n, x: n - x.lo})
				}
				pos += n
			}
			pc++
		case rxInit:
			l := r.loops[x.a]
			r.push(rxBack{kind: 2, pc: x.a, x: l[0], y: l[1]})
			r.loops[x.a] = [2]int{0, -1}
			pc++
		case rxLoop: // about to do the body once more
			l := r.loops[x.a]
			switch more := l[0] < x.hi || x.hi == maxRepeat; {
			case l[0] < x.lo:
				r.push(rxBack{kind: 2, pc: x.a, x: l[0], y: l[1]})
				r.loops[x.a] = [2]int{l[0] + 1, pos}
				pc++
			case !more || l[1] == pos && l[0] > 0:
				pc = x.b
			case x.lazy:
				r.push(rxBack{pc: pc, pos: pos, x: 1})
				pc = x.b
			default:
				r.push(rxBack{pc: x.b, pos: pos})
				r.push(rxBack{kind: 2, pc: x.a, x: l[0], y: l[1]})
				r.loops[x.a] = [2]int{l[0] + 1, pos}
				pc++
			}
		case rxSub:
			at := pos - x.behind
			here := len(r.back)
			to := 0
			if ok = at >= 0; ok {
				to, ok = r.try(x.sub, at)
			}
			switch {
			case x.negate:
				if ok {
					r.undo(here)
				}
				ok = !ok
			case ok:
				r.keep(here)
				if !x.look {
					pos = to
				}
			}
			pc++
		case rxPoss:
			n := 0
			for ; n < x.hi || x.hi == maxRepeat; n++ {
				here := len(r.back)
				to, good := r.try(x.sub, pos)
				if !good {
					break
				}
				r.keep(here)
				if to == pos {
					n = max(n, x.lo)
					break
				}
				pos = to
			}
			ok = n >= x.lo
			pc++
		case rxMatch:
			if x.look || (!r.whole || pos == r.end) && (r.moved < 0 || pos != r.moved) {
				return pos, true
			}
			ok = false
		}
		if ok {
			continue
		}
		for !ok {
			if len(r.back) == base {
				return 0, false
			}
			b := &r.back[len(r.back)-1]
			switch b.kind {
			case 0:
				if b.x == 1 { // a lazy loop does its body after all
					l := &p[b.pc]
					k := r.loops[l.a]
					pc, pos = b.pc+1, b.pos
					*b = rxBack{kind: 2, pc: l.a, x: k[0], y: k[1]}
					r.loops[l.a] = [2]int{k[0] + 1, pos}
				} else {
					pc, pos = b.pc, b.pos
					r.back = r.back[:len(r.back)-1]
				}
				ok = true
			case 3:
				b.pos--
				b.x--
				pc, pos = b.pc, b.pos
				if b.x == 0 {
					r.back = r.back[:len(r.back)-1]
				}
				ok = true
			case 4:
				l := &p[b.pc]
				if (b.x < l.hi || l.hi == maxRepeat) && b.pos < r.end && l.unit.fits(r.s.at(b.pos)) {
					b.pos++
					b.x++
					pc, pos = b.pc+1, b.pos
					ok = true
				} else {
					r.back = r.back[:len(r.back)-1]
				}
			default:
				r.undo(len(r.back) - 1)
			}
		}
	}
}

// place is a test that takes no character.
func (r *rxRun) place(k, pos int) bool {
	word := func(uni bool) bool {
		a := pos > 0 && isWord(r.s.at(pos-1), uni)
		b := pos < r.end && isWord(r.s.at(pos), uni)
		return a != b
	}
	switch k {
	case 0, 2: // AT_BEGINNING, AT_BEGINNING_STRING
		return pos == 0
	case 1:
		return pos == 0 || r.s.at(pos-1) == '\n'
	case 3, 8:
		return r.s.n > 0 && word(false)
	case 4, 9:
		return r.s.n > 0 && !word(false)
	case 5:
		return pos == r.end || pos == r.end-1 && r.s.at(pos) == '\n'
	case 6:
		return pos == r.end || r.s.at(pos) == '\n'
	case 7:
		return pos == r.end
	case 10:
		return r.s.n > 0 && word(true)
	case 11:
		return r.s.n > 0 && !word(true)
	}
	return false
}

func (p *pattern) run(t *Thread, s *subject, end int) *rxRun {
	return &rxRun{t: t, s: s, end: min(end, s.n), marks: some[int](t, 2*p.ngroups), loops: some[[2]int](t, p.loops), moved: -1}
}

// at tries to match at one place.
func (p *pattern) at(r *rxRun, pos int) (int, bool) {
	for i := range r.marks {
		r.marks[i] = -1
	}
	r.last = 0
	r.step(len(r.marks) / 4)
	r.back = r.back[:0]
	return r.try(p.prog, pos)
}

// find looks for the first match from pos on.
func (p *pattern) find(r *rxRun, pos int) (from, to int, ok bool) {
	for ; pos <= r.end; pos++ {
		if p.first >= 0 {
			if r.s.r == nil {
				if p.first >= 0x100 {
					return 0, 0, false
				}
				i := strings.IndexByte(r.s.s[pos:r.end], byte(p.first))
				if i < 0 {
					return 0, 0, false
				}
				pos += i
			} else {
				i := slices.Index(r.s.r[pos:r.end], p.first)
				if i < 0 {
					return 0, 0, false
				}
				pos += i
			}
			if f := p.filter; f != nil && pos+ahead <= r.end && !f.here(r.s, pos) {
				if pos&255 == 0 {
					r.t.step(16)
				}
				continue
			}
		} else if p.filter != nil {
			at := pos
			if pos = p.filter.skip(r, pos); pos > at {
				r.moved = -1
			}
		}
		if to, ok := p.at(r, pos); ok {
			return pos, to, true
		}
		r.moved = -1
		if pos&63 == 0 {
			r.t.step(16)
		}
	}
	return 0, 0, false
}

func (p *pattern) match(v Value, r *rxRun, pos, end, from, to int) *match {
	m := &match{re: p, str: v, subj: r.s, pos: pos, end: end, lastIdx: r.last}
	m.marks = some[int](r.t, 2+len(r.marks))
	m.marks[0], m.marks[1] = from, to
	copy(m.marks[2:], r.marks)
	for i := 2; i < len(m.marks); i += 2 {
		if m.marks[i] < 0 || m.marks[i+1] < 0 {
			m.marks[i], m.marks[i+1] = -1, -1
		}
	}
	r.t.charge(160)
	return m
}

// subjectFor checks that a pattern of text is used on text, and one of bytes on bytes.
func (p *pattern) subject(t *Thread, v Value) *subject {
	_, text := base(v).(string)
	if !text && !t.isBytes(v) {
		t.raise(TypeError, "expected string or bytes-like object, got '%s'", t.typeName(v))
	}
	if text == p.bytes && p.text != None {
		if p.bytes {
			t.raise(TypeError, "cannot use a bytes pattern on a string-like object")
		}
		t.raise(TypeError, "cannot use a string pattern on a bytes-like object")
	}
	return subjectOf(t, v)
}

func (t *Thread) spanArgs(a, b Value, n int) (lo, hi int) {
	hi = n
	if a != nil {
		lo = int(min(max(t.index(a), 0), int64(n)))
	}
	if b != nil {
		hi = int(min(max(t.index(b), 0), int64(n)))
	}
	return lo, hi
}

// all calls f for each match, as finditer finds them. As with each, what f makes is dropped or in a root.
func (p *pattern) all(t *Thread, r *rxRun, pos int, f func(from, to int) bool) {
	defer r.done()
	making, roots := t.making, len(t.roots)
	for pos <= r.end {
		from, to, ok := p.find(r, pos)
		if !ok || !f(from, to) {
			return
		}
		t.round(making, roots)
		r.moved = -1
		if from == to {
			r.moved = to
		}
		pos = to
		if from == to && to == r.end {
			return
		}
	}
}

func (m *match) group(t *Thread, v Value) int {
	if n, ok := base(v).(int64); ok {
		if n < 0 || int(n) > m.re.ngroups {
			t.raise(IndexError, "no such group")
		}
		return int(n)
	}
	if n := t.intOf(v); n != nil {
		return m.group(t, n)
	}
	if d, ok := base(m.re.names).(*Dict); ok {
		if n, ok := t.get(d, v); ok {
			return int(t.index(n))
		}
	}
	t.raise(IndexError, "no such group")
	return 0
}

func (m *match) get(t *Thread, i int, def Value) Value {
	if m.marks[2*i] < 0 {
		return def
	}
	return m.subj.cut(t, m.marks[2*i], m.marks[2*i+1], m.re.bytes)
}

func (tm *sreTemplate) expand(t *Thread, m *match) Value {
	b := t.text()
	for _, p := range tm.parts {
		switch x := p.(type) {
		case string:
			b.add(x)
		case Bytes:
			b.add(string(x))
		case int64:
			if x < 0 || int(x) > m.re.ngroups {
				t.raise(IndexError, "invalid group reference")
			}
			switch v := m.get(t, int(x), None).(type) {
			case string:
				b.add(v)
			case Bytes:
				b.add(string(v))
			}
		}
	}
	if m.re.bytes {
		return Bytes(b.String())
	}
	return b.String()
}

func (p *pattern) template(t *Thread, repl Value) *sreTemplate {
	s := ""
	if x, ok := base(repl).(string); ok {
		s = x
	} else {
		s = t.copied(t.bytesOf(repl))
	}
	if strings.IndexByte(s, '\\') < 0 {
		return &sreTemplate{parts: []Value{base(repl)}}
	}
	tm, ok := t.method(t.module("re"), "_compile_template", p, repl).(*sreTemplate)
	if !ok {
		t.raise(TypeError, "invalid template")
	}
	return tm
}

func (p *pattern) sub(t *Thread, a []Value) (Value, int64) {
	s := p.subject(t, a[2])
	most := t.flag(a[3])
	var tm *sreTemplate
	call := t.callable(a[1])
	if !call {
		if _, ok := base(a[1]).(string); !ok && !t.isBytes(a[1]) {
			t.raise(TypeError, "expected str instance, %s found", t.typeName(a[1]))
		}
		tm = p.template(t, a[1])
	}
	b := t.text()
	at, n := 0, int64(0)
	put := func(v Value) {
		switch x := base(v).(type) {
		case string:
			b.add(x)
		case Bytes:
			b.add(string(x))
		}
	}
	r := p.run(t, s, s.n)
	p.all(t, r, 0, func(from, to int) bool {
		put(s.cut(t, at, from, p.bytes))
		m := p.match(a[2], r, 0, s.n, from, to)
		if call {
			v := t.call1(a[1], m)
			if _, ok := base(v).(string); v != None && ok == p.bytes {
				t.raise(TypeError, "sequence item %d: expected %s instance, %s found", 2*n+1, map[bool]string{true: "a bytes-like object,", false: "str"}[p.bytes], t.typeName(v))
			}
			put(v)
		} else {
			put(tm.expand(t, m))
		}
		at = to
		n++
		return most <= 0 || n < most
	})
	put(s.cut(t, at, s.n, p.bytes))
	if n == 0 && !p.bytes {
		return base(a[2]), 0
	}
	if p.bytes {
		return Bytes(b.String()), n
	}
	return b.String(), n
}

func init() {
	c := patternT
	c.final = true
	self := func(v Value) *pattern { return v.(*pattern) }
	c.attr("pattern", func(_ *Thread, v Value) Value { return self(v).text })
	c.attr("flags", func(_ *Thread, v Value) Value { return self(v).flags })
	c.attr("groups", func(_ *Thread, v Value) Value { return int64(self(v).ngroups) })
	c.attr("groupindex", func(_ *Thread, v Value) Value {
		if d, ok := self(v).names.(*Dict); ok {
			return &mapProxy{d: d}
		}
		return self(v).names
	})
	one := func(name string, whole, anywhere bool) {
		c.def(name, "string, pos=, endpos=", func(t *Thread, a []Value) Value {
			p := self(a[0])
			s := p.subject(t, a[1])
			lo, hi := t.spanArgs(a[2], a[3], s.n)
			r := p.run(t, s, hi)
			r.whole = whole
			defer r.done()
			from, to, ok := lo, 0, false
			if lo <= hi {
				if anywhere {
					from, to, ok = p.find(r, lo)
				} else {
					to, ok = p.at(r, lo)
				}
			}
			if !ok {
				return None
			}
			return p.match(a[1], r, lo, hi, from, to)
		})
	}
	one("match", false, false)
	one("fullmatch", true, false)
	one("search", false, true)
	c.def("findall", "string, pos=, endpos=", func(t *Thread, a []Value) Value {
		p := self(a[0])
		s := p.subject(t, a[1])
		lo, hi := t.spanArgs(a[2], a[3], s.n)
		out := &List{}
		t.root(out)
		empty := Value("")
		if p.bytes {
			empty = Bytes("")
		}
		r := p.run(t, s, hi)
		get := func(i int) Value {
			if r.marks[i] < 0 || r.marks[i+1] < 0 {
				return empty
			}
			return s.cut(t, r.marks[i], r.marks[i+1], p.bytes)
		}
		p.all(t, r, lo, func(from, to int) bool {
			var v Value
			switch p.ngroups {
			case 0:
				v = s.cut(t, from, to, p.bytes)
			case 1:
				v = get(0)
			default:
				l := t.values(p.ngroups)
				for i := range l {
					l[i] = get(2 * i)
				}
				v = &Tuple{l: l}
			}
			out.l = t.put(out.l, v)
			return true
		})
		return out
	})
	matches := func(t *Thread, a []Value) (*rxRun, func(t *Thread) (Value, bool)) {
		p := self(a[0])
		s := p.subject(t, a[1])
		lo, hi := t.spanArgs(a[2], a[3], s.n)
		r := p.run(t, s, hi)
		pos, first := lo, lo
		return r, func(t *Thread) (Value, bool) {
			if pos > hi {
				return nil, false
			}
			r.t = t
			defer r.done()
			from, to, ok := p.find(r, pos)
			if !ok {
				pos = hi + 1
				return nil, false
			}
			m := p.match(a[1], r, first, hi, from, to)
			r.moved = -1
			if from == to {
				r.moved = to
			}
			if pos = to; from == to && to == hi {
				pos = hi + 1
			}
			return m, true
		}
	}
	c.def("finditer", "string, pos=, endpos=", func(t *Thread, a []Value) Value {
		r, next := matches(t, a)
		return newIter(callIterT, NewTuple(a[0], a[1], r), next)
	})
	c.def("scanner", "string, pos=, endpos=", func(t *Thread, a []Value) Value {
		p := self(a[0])
		s := p.subject(t, a[1])
		lo, hi := t.spanArgs(a[2], a[3], s.n)
		return &scanner{p: p, v: a[1], r: p.run(t, s, hi), pos: lo, end: hi}
	})
	c.def("sub", "repl, string, count=", func(t *Thread, a []Value) Value { v, _ := self(a[0]).sub(t, a); return v })
	c.def("subn", "repl, string, count=", func(t *Thread, a []Value) Value { v, n := self(a[0]).sub(t, a); return NewTuple(v, n) })
	c.def("split", "string, maxsplit=", func(t *Thread, a []Value) Value {
		p := self(a[0])
		s := p.subject(t, a[1])
		most, n, at := t.flag(a[2]), int64(0), 0
		out := &List{}
		t.root(out)
		r := p.run(t, s, s.n)
		if most >= 0 {
			p.all(t, r, 0, func(from, to int) bool {
				out.l = t.put(out.l, s.cut(t, at, from, p.bytes))
				for i := range p.ngroups {
					if r.marks[2*i] < 0 || r.marks[2*i+1] < 0 {
						out.l = t.put(out.l, None)
					} else {
						out.l = t.put(out.l, s.cut(t, r.marks[2*i], r.marks[2*i+1], p.bytes))
					}
				}
				at = to
				n++
				return most == 0 || n < most
			})
		}
		out.l = t.put(out.l, s.cut(t, at, s.n, p.bytes))
		return out
	})
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		p := self(a[0])
		fl := make([]string, 0, 9)
		f := p.flags
		if !p.bytes && f&(4|256|32) == 32 {
			f &^= 32
		}
		for _, x := range []struct {
			n int64
			s string
		}{{1, "TEMPLATE"}, {2, "IGNORECASE"}, {4, "LOCALE"}, {8, "MULTILINE"}, {16, "DOTALL"}, {32, "UNICODE"}, {64, "VERBOSE"}, {128, "DEBUG"}, {256, "ASCII"}} {
			if f&x.n != 0 {
				fl = push(t, fl, t.cat("re.", x.s))
			}
		}
		s := t.repr(p.text)
		i, _ := t.first(s, 200)
		if s = s[:i]; len(fl) > 0 {
			return t.cat("re.compile(", s, ", ", t.joinedBy(fl, "|"), ")")
		}
		return t.cat("re.compile(", s, ")")
	})
	c.def("__eq__", "other, /", func(t *Thread, a []Value) Value {
		x, y := self(a[0]), (*pattern)(nil)
		y, ok := a[1].(*pattern)
		if !ok {
			return NotImplemented
		}
		return x == y || x.flags == y.flags && t.eq(x.text, y.text)
	})
	c.def("__hash__", "", func(t *Thread, a []Value) Value { return t.hashOf(self(a[0]).text) ^ self(a[0]).flags })
	for _, s := range []string{"__copy__", "__deepcopy__"} {
		c.def(s, "memo=, /", func(_ *Thread, a []Value) Value { return a[0] })
		matchT.def(s, "memo=, /", func(_ *Thread, a []Value) Value { return a[0] })
	}
	c.class("__class_getitem__", "item, /", func(t *Thread, a []Value) Value { return t.makeAlias(a[0], a[1]) })
	matchT.class("__class_getitem__", "item, /", func(t *Thread, a []Value) Value { return t.makeAlias(a[0], a[1]) })

	c = matchT
	c.final = true
	of := func(v Value) *match { return v.(*match) }
	group := func(t *Thread, a []Value) Value {
		m, l := of(a[0]), a[1].(*Tuple).l
		switch len(l) {
		case 0:
			return m.get(t, 0, None)
		case 1:
			return m.get(t, m.group(t, l[0]), None)
		}
		out := &Tuple{}
		for _, v := range l {
			out.l = t.push(out.l, m.get(t, m.group(t, v), None))
		}
		return out
	}
	c.def("group", "*groups", group)
	c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value { return of(a[0]).get(t, of(a[0]).group(t, a[1]), None) })
	c.def("groups", "default=", func(t *Thread, a []Value) Value {
		m := of(a[0])
		out := t.values(m.re.ngroups)
		for i := range out {
			out[i] = m.get(t, i+1, orNone(a[1]))
		}
		return &Tuple{l: out}
	})
	c.def("groupdict", "default=", func(t *Thread, a []Value) Value {
		m, out := of(a[0]), NewDict()
		t.eachItem(m.re.names, func(k, v Value) { t.set(out, k, m.get(t, int(t.index(v)), orNone(a[1]))) })
		return out
	})
	num := func(t *Thread, a []Value) int {
		if a[1] == nil {
			return 0
		}
		return of(a[0]).group(t, a[1])
	}
	c.def("start", "group=, /", func(t *Thread, a []Value) Value { return int64(of(a[0]).marks[2*num(t, a)]) })
	c.def("end", "group=, /", func(t *Thread, a []Value) Value { return int64(of(a[0]).marks[2*num(t, a)+1]) })
	c.def("span", "group=, /", func(t *Thread, a []Value) Value {
		i := 2 * num(t, a)
		return NewTuple(int64(of(a[0]).marks[i]), int64(of(a[0]).marks[i+1]))
	})
	c.def("expand", "template", func(t *Thread, a []Value) Value { return of(a[0]).re.template(t, a[1]).expand(t, of(a[0])) })
	c.attr("string", func(_ *Thread, v Value) Value { return of(v).str })
	c.attr("re", func(_ *Thread, v Value) Value { return of(v).re })
	c.attr("pos", func(_ *Thread, v Value) Value { return int64(of(v).pos) })
	c.attr("endpos", func(_ *Thread, v Value) Value { return int64(of(v).end) })
	c.attr("lastindex", func(_ *Thread, v Value) Value {
		if n := of(v).lastIdx; n > 0 {
			return int64(n)
		}
		return None
	})
	c.attr("lastgroup", func(_ *Thread, v Value) Value {
		if m := of(v); m.lastIdx > 0 && m.lastIdx < len(m.re.index) {
			return m.re.index[m.lastIdx]
		}
		return None
	})
	c.attr("regs", func(t *Thread, v Value) Value {
		m := of(v).marks
		out := t.values(len(m) / 2)
		for i := range out {
			out[i] = t.pair(int64(m[2*i]), int64(m[2*i+1]))
		}
		return &Tuple{l: out}
	})
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		m := of(a[0])
		s := t.repr(m.get(t, 0, None))
		i, _ := t.first(s, 50)
		s = s[:i]
		return t.sprintf("<re.Match object; span=(%d, %d), match=%s>", m.marks[0], m.marks[1], s)
	})

	for _, name := range []string{"match", "search"} {
		scannerT.def(name, "", func(t *Thread, a []Value) Value {
			x := a[0].(*scanner)
			if x.pos > x.end {
				return None
			}
			x.r.t = t
			from, to, ok := x.pos, 0, false
			if name == "match" {
				to, ok = x.p.at(x.r, x.pos)
			} else {
				from, to, ok = x.p.find(x.r, x.pos)
			}
			defer x.r.done()
			if !ok {
				x.pos = x.end + 1
				return None
			}
			m := x.p.match(x.v, x.r, 0, x.end, from, to)
			x.r.moved = -1
			if from == to {
				x.r.moved = to
			}
			x.pos = to
			return m
		})
	}
	scannerT.attr("pattern", func(_ *Thread, v Value) Value { return v.(*scanner).p })

	m := library("_sre", nil)
	m.ints(map[string]int64{"MAGIC": 20221023, "CODESIZE": 4, "MAXREPEAT": maxRepeat, "MAXGROUPS": 1073741823})
	m.fn("getcodesize", "", func(*Thread, []Value) Value { return int64(4) })
	m.fn("ascii_iscased", "character, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		return n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z'
	})
	m.fn("unicode_iscased", "character, /", func(t *Thread, a []Value) Value {
		r := rune(t.index(a[0]))
		return unicode.ToLower(r) != r || unicode.ToUpper(r) != r
	})
	m.fn("ascii_tolower", "character, /", func(t *Thread, a []Value) Value { return int64(lowerOf(rune(t.index(a[0])), 1)) })
	m.fn("unicode_tolower", "character, /", func(t *Thread, a []Value) Value { return int64(lowerOf(rune(t.index(a[0])), 2)) })
	m.fn("compile", "pattern, flags, code, groups, groupindex, indexgroup", func(t *Thread, a []Value) Value {
		l := t.list(a[2])
		p := &pattern{text: a[0], flags: t.index(a[1]), ngroups: int(t.index(a[3])), names: a[4], index: t.list(a[5]), code: some[uint32](t, len(l)), first: -1}
		t.charge(rxSize * len(l))
		for i, v := range l {
			p.code[i] = uint32(t.index(v))
		}
		if a[0] != None {
			_, text := base(a[0]).(string)
			p.bytes = !text
		}
		mk := &rxMaker{t: t, code: p.code}
		p.prog = append(mk.make(0, len(p.code), nil), rxIns{kind: rxMatch})
		p.loops, p.size = mk.loops, mk.size
		for _, x := range p.prog {
			if x.kind == rxMark {
				continue
			}
			if x.kind == rxChar && x.fold == 0 {
				p.first = x.c
			}
			break
		}
		if p.filter = filterOf(p.prog); p.filter != nil {
			t.charge(ahead * 256)
		}
		return p
	})
	m.fn("template", "pattern, template, /", func(t *Thread, a []Value) Value {
		return &sreTemplate{parts: t.list(a[1])}
	})
}

type scanner struct {
	p        *pattern
	v        Value
	r        *rxRun
	pos, end int
}

func (*scanner) pyType() *Type { return scannerT }

func (x *scanner) weight(w *weigher) int { w.add(x.p); w.add(x.v); w.add(x.r); return 64 }
