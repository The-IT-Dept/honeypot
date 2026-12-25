package pl

import (
	"math"
	"math/bits"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
)

// strbuf is a long string that a program goes on adding to. Only a variable holds one.
type strbuf struct {
	b []byte
	s string // b as it was when somebody last read it
}

func (b *strbuf) String() string {
	if len(b.s) != len(b.b) {
		b.s = string(b.b)
	}
	return b.s
}

// get is what a variable holds.
func (in *Interp) get(c *cell) any {
	if c.x != nil && c.x.m != nil {
		return in.magicGet(c)
	}
	if b, ok := c.v.(*strbuf); ok {
		if len(b.s) != len(b.b) {
			in.charge(len(b.b))
		}
		return b.String()
	}
	return c.v
}

func (in *Interp) set(c *cell, v any) {
	if c.x != nil {
		if c.x.ro {
			in.die("Modification of a read-only value attempted")
		}
		c.x.pos = 0
		if c.x.m != nil {
			in.magicSet(c, v)
			return
		}
	}
	c.v = v
}

// Variables.

func (in *Interp) padCell(i int) *cell {
	p := in.f.pad
	if c, ok := p[i].(*cell); ok {
		return c
	}
	c := &cell{}
	in.charge(56)
	p[i] = c
	return c
}

func opPad(in *Interp, i *ins)     { in.push(in.get(in.padCell(i.a))) }
func opPadCell(in *Interp, i *ins) { in.push(in.padCell(i.a)) }

func opPadArr(in *Interp, i *ins) {
	if in.f.pad[i.a] == nil {
		in.f.pad[i.a] = &arr{}
	}
	in.push(in.f.pad[i.a])
}

func opPadHash(in *Interp, i *ins) {
	if in.f.pad[i.a] == nil {
		in.f.pad[i.a] = newHash()
	}
	in.push(in.f.pad[i.a])
}

// opMy makes a new variable, except where a sub that was read before has taken it already.
func opMy(in *Interp, i *ins) {
	in.charge(56)
	p := &in.f.pad[i.a]
	switch v := (*p).(type) {
	case *cell:
		if v.fresh {
			v.fresh = false
			return
		}
	case *arr:
		if v.fresh {
			v.fresh = false
			return
		}
	case *hash:
		if v.fresh {
			v.fresh = false
			return
		}
	}
	switch i.b {
	case '@':
		*p = &arr{}
	case '%':
		*p = newHash()
	default:
		*p = &cell{}
	}
}

func opVar(in *Interp, i *ins)  { in.push(in.get(in.glob(i.s).scalar())) }
func opCell(in *Interp, i *ins) { in.push(in.glob(i.s).scalar()) }

func opVarList(in *Interp, i *ins) {
	c := in.glob(i.s).scalar()
	if c.x != nil && c.x.m != nil {
		in.push(in.get(c))
		return
	}
	in.push(c)
}

func opGet(in *Interp, _ *ins)  { in.push(in.value()) }
func opTemp(in *Interp, _ *ins) { in.charge(56); in.push(&cell{v: in.value()}) }

func opGlobArr(in *Interp, i *ins) {
	a := in.glob(i.s).array()
	if len(i.s) == 7 && (i.s == "main::-" || i.s == "main::+") {
		in.offsets(a, i.s[6] == '+')
	}
	in.push(a)
}

func opGlobHash(in *Interp, i *ins) {
	h := in.glob(i.s).hash()
	if i.s == "main::+" {
		in.namedGroups(h)
	}
	in.push(h)
}

func opArgs(in *Interp, _ *ins) {
	if in.f.args != nil {
		in.push(in.f.args)
		return
	}
	in.push(in.glob("main::_").array())
}

func opArr(in *Interp, i *ins) {
	a := in.pop().(*arr)
	if in.want(i.b) != wList {
		in.push(int64(len(a.l)))
		return
	}
	in.step(len(a.l) / 8)
	in.charge(16 * len(a.l))
	for _, c := range a.l {
		if c == nil {
			in.push(nil)
		} else {
			in.push(c)
		}
	}
}

// opCells is opArr for who may change the elements.
func opCells(in *Interp, _ *ins) {
	a := in.pop().(*arr)
	in.step(len(a.l) / 8)
	in.charge(16 * len(a.l))
	for i := range a.l {
		in.push(in.elem(a, i))
	}
}

// elem is the element i, which is there.
func (in *Interp) elem(a *arr, i int) *cell {
	if a.l[i] == nil {
		in.charge(48)
		a.l[i] = &cell{}
	}
	return a.l[i]
}

func opHash(in *Interp, i *ins) {
	h := in.pop().(*hash)
	if in.want(i.b) != wList {
		in.push(int64(h.live))
		return
	}
	in.step(len(h.ents) / 4)
	in.charge(48 * len(h.ents))
	for _, e := range h.ents {
		if e.c != nil {
			in.stack = append(in.stack, e.k, e.c)
		}
	}
}

func opValues(in *Interp, _ *ins) {
	h := in.pop().(*hash)
	in.step(len(h.ents) / 4)
	in.charge(16 * len(h.ents))
	for _, e := range h.ents {
		if e.c != nil {
			in.push(e.c)
		}
	}
}

func opLast(in *Interp, _ *ins) { in.push(int64(len(in.pop().(*arr).l) - 1)) }

func opLastCell(in *Interp, _ *ins) {
	in.push(&cell{x: &extra{m: &magic{kind: '#', a: in.pop().(*arr)}}})
}

func (in *Interp) resize(a *arr, n int64) {
	switch {
	case n < 0:
		n = 0
	case n > maxSlots:
		panic(outOfMemory{})
	}
	if int(n) <= len(a.l) {
		clear(a.l[n:])
		a.l = a.l[:n]
		return
	}
	in.charge(8 * (int(n) - len(a.l)))
	a.l = append(a.l, make([]*cell, int(n)-len(a.l))...)
}

func opElConst(in *Interp, i *ins) {
	a := in.pop().(*arr)
	in.element(a, int64(i.a), i.b)
}

func opEl(in *Interp, i *ins) {
	k := in.int(in.pop())
	in.element(in.pop().(*arr), k, i.b)
}

func (in *Interp) element(a *arr, k int64, want int) {
	if k < 0 {
		k += int64(len(a.l))
	}
	if k < 0 || k >= int64(len(a.l)) || a.l[k] == nil {
		in.push(nil)
		return
	}
	if want == int(wList) && a.l[k].x == nil {
		in.push(a.l[k])
		return
	}
	in.push(in.get(a.l[k]))
}

func opElCell(in *Interp, _ *ins) {
	k := in.int(in.pop())
	in.push(in.slot(in.pop().(*arr), k))
}

// slot is the element k, which comes into being if there is none.
func (in *Interp) slot(a *arr, k int64) *cell {
	if k < 0 {
		if k += int64(len(a.l)); k < 0 {
			in.die("Modification of non-creatable array value attempted, subscript " + in.str(k-int64(len(a.l))))
		}
	}
	if k >= int64(len(a.l)) {
		in.resize(a, k+1)
	}
	return in.elem(a, int(k))
}

func opHelConst(in *Interp, i *ins) { in.member(in.pop().(*hash), i.s, i.b) }

func opHel(in *Interp, i *ins) {
	k := in.str(in.pop())
	in.member(in.pop().(*hash), k, i.b)
}

func (in *Interp) member(h *hash, k string, want int) {
	c := h.find(k)
	if c == nil {
		in.push(nil)
		return
	}
	if want == int(wList) && c.x == nil {
		in.push(c)
		return
	}
	in.push(in.get(c))
}

func opHelCell(in *Interp, _ *ins) {
	k := in.str(in.pop())
	in.push(in.place1(in.pop().(*hash), k))
}

// place1 is the value for k, which comes into being if there is none.
func (in *Interp) place1(h *hash, k string) *cell {
	c := h.find(k)
	if c == nil {
		in.charge(140 + len(k))
		if c = (&cell{}); h.sig {
			c.x = &extra{m: &magic{kind: 'S', s: k}}
		}
		h.put(k, c)
	}
	return c
}

func (in *Interp) hashDelete(h *hash, k string) any {
	c := h.del(k)
	if c == nil {
		return nil
	}
	v := in.get(c)
	if h.sig {
		in.handle(k, nil)
	}
	return v
}

// changed is told of what local puts back into a hash.
func (in *Interp) changed(h *hash, k string) {
	if h.sig {
		in.handle(k, in.get(h.find(k)))
	}
}

func opSlice(in *Interp, i *ins) {
	l := in.list()
	a := in.pop().(*arr)
	in.charge(16 * len(l))
	out := make([]any, 0, len(l))
	for _, v := range l {
		k := in.int(v)
		if i.a == 1 {
			out = append(out, in.slot(a, k))
			continue
		}
		if k < 0 {
			k += int64(len(a.l))
		}
		if k >= 0 && k < int64(len(a.l)) && a.l[k] != nil {
			out = append(out, a.l[k])
		} else {
			out = append(out, nil)
		}
	}
	in.give(lst(out), in.want(i.b))
}

func opHashSlice(in *Interp, i *ins) {
	l := in.list()
	h := in.pop().(*hash)
	in.charge(16 * len(l))
	out := make([]any, 0, len(l))
	for _, v := range l {
		k := in.str(v)
		if i.a == 1 {
			out = append(out, in.place1(h, k))
		} else if c := h.find(k); c != nil {
			out = append(out, c)
		} else {
			out = append(out, nil)
		}
	}
	in.give(lst(out), in.want(i.b))
}

func opKVSlice(in *Interp, i *ins) {
	l := in.keep(in.list())
	of := in.pop()
	in.charge(32 * len(l))
	out := make([]any, 0, 2*len(l))
	for _, v := range l {
		var c *cell
		v = in.plain(v)
		if h, ok := of.(*hash); ok {
			c = h.find(in.str(v))
		} else if a, k := of.(*arr), in.int(v); k >= 0 && k < int64(len(a.l)) {
			c = a.l[k]
		}
		if c == nil {
			out = append(out, v, nil)
		} else {
			out = append(out, v, c)
		}
	}
	in.give(lst(out), in.want(i.b))
}

func opListSlice(in *Interp, i *ins) {
	at := in.list()
	n := in.marks[len(in.marks)-1]
	l := in.stack[n:len(in.stack)]
	in.charge(16 * len(at))
	out := make([]any, 0, len(at))
	for _, v := range at {
		k := in.int(v)
		if k < 0 {
			k += int64(len(l))
		}
		if k >= 0 && k < int64(len(l)) {
			out = append(out, l[k])
		} else if len(l) > 0 {
			out = append(out, nil)
		}
	}
	in.list()
	in.give(lst(out), in.want(i.b))
}

func opJoined(in *Interp, _ *ins) {
	sep := in.scalarNow(`main::"`)
	l := in.list()
	if len(l) == 1 {
		in.push(in.str(l[0]))
		return
	}
	in.push(in.join(l, sep))
}

func (in *Interp) scalarNow(name string) string { return in.str(in.get(in.glob(name).scalar())) }

func opConcat(in *Interp, i *ins) {
	n := len(in.stack) - i.a
	l := in.stack[n:]
	if i.a == 2 && len(in.over) > 0 && (blessed(l[0]) != "" || blessed(l[1]) != "") {
		if r, ok := in.overBin(".", l[0], l[1]); ok {
			in.stack = in.stack[:n]
			in.push(r)
			return
		}
	}
	var s string
	switch i.a {
	case 1:
		s = in.str(l[0])
	case 2:
		a, b := in.str(l[0]), in.str(l[1])
		in.sized(len(a) + len(b))
		s = a + b
	default:
		s = in.join(l, "")
	}
	clear(l)
	in.stack = in.stack[:n]
	in.push(s)
}

// join puts the text of values together.
func (in *Interp) join(l []any, sep string) string {
	b := in.build()
	for i, v := range l {
		if i > 0 {
			_, _ = b.WriteString(sep)
		}
		_, _ = b.WriteString(in.str(v))
	}
	in.step(len(l) / 4)
	return in.built(b)
}

// Assignments.

func opAssign(in *Interp, _ *ins) {
	c := in.popCell()
	v := in.value()
	in.store(c, v)
	in.push(c)
}

func (in *Interp) store(c *cell, v any) {
	switch v.(type) {
	case int64, float64, uint64:
		in.charge(8)
	case string:
		in.charge(16)
	}
	if c.x == nil {
		c.v = v
		return
	}
	in.set(c, v)
}

func opAssignTo(in *Interp, _ *ins) {
	v := in.value()
	in.store(in.top().(*cell), v)
}

func opInitialized(in *Interp, i *ins) {
	c := in.top().(*cell)
	if c.init {
		in.f.pc = i.a
	}
	c.init = true
}

func opListAssign(in *Interp, i *ins) {
	to := in.keep(in.list())
	from := in.keep(in.list())
	for k, v := range from { // before any of them changes
		if c, ok := v.(*cell); ok {
			from[k] = in.get(c)
		}
	}
	count := len(from)
	rest := from
	for _, t := range to {
		switch t := t.(type) {
		case *arr:
			in.refill(t, rest)
			rest = nil
		case *hash:
			in.fillHash(t, rest)
			rest = nil
		case *cell:
			if len(rest) > 0 {
				in.store(t, rest[0])
			} else {
				in.set(t, nil)
			}
			rest = rest[min(1, len(rest)):]
		case globVal:
			if len(rest) > 0 {
				in.assignGlob(t, rest[0])
			}
			rest = rest[min(1, len(rest)):]
		default:
			rest = rest[min(1, len(rest)):]
		}
	}
	switch in.want(i.b) {
	case wScalar:
		in.push(int64(count))
	case wList:
		for _, t := range to {
			switch t := t.(type) {
			case *arr:
				for k := range t.l {
					in.push(in.elem(t, k))
				}
			case *hash:
				for _, e := range t.ents {
					if e.c != nil {
						in.stack = append(in.stack, e.k, e.c)
					}
				}
			default:
				in.push(t)
			}
		}
	}
}

func (in *Interp) refill(a *arr, l []any) {
	in.step(len(l) / 4)
	in.charge(64 * len(l))
	n := make([]*cell, len(l))
	cells := make([]cell, min(len(l), 16)) // a few at once
	for i, v := range l {
		if i < len(cells) {
			n[i] = &cells[i]
		} else {
			n[i] = &cell{}
		}
		n[i].v = v
	}
	a.l = n
}

func (in *Interp) fillHash(h *hash, l []any) {
	in.step(len(l) / 2)
	if h.sig {
		for _, e := range h.ents {
			if e.c != nil {
				in.handle(e.k, nil)
			}
		}
	}
	h.clear()
	for i := 0; i < len(l); i += 2 {
		var v any
		if i+1 < len(l) {
			v = l[i+1]
		}
		c := in.place1(h, in.str(l[i]))
		in.store(c, v)
	}
}

func opAnonArr(in *Interp, _ *ins) {
	l := in.list()
	for i, v := range l {
		if c, ok := v.(*cell); ok {
			l[i] = in.get(c)
		}
	}
	a := &arr{}
	in.charge(64)
	in.refill(a, l)
	in.push(a)
}

func opAnonHash(in *Interp, _ *ins) {
	l := in.list()
	for i, v := range l {
		if c, ok := v.(*cell); ok {
			l[i] = in.get(c)
		}
	}
	h := newHash()
	in.charge(160)
	in.fillHash(h, l)
	in.push(h)
}

func opOpAssign(in *Interp, i *ins) {
	v := in.value()
	c := in.top().(*cell)
	if i.s == "." && len(in.over) == 0 {
		in.appendTo(c, in.str(v))
		return
	}
	in.store(c, i.x.(func(*Interp, any, any) any)(in, in.get(c), v))
}

// appendTo adds to a string where it is, as long as it is long: a program may do so a million times.
func (in *Interp) appendTo(c *cell, s string) {
	if b, ok := c.v.(*strbuf); ok && c.x == nil {
		if len(b.b)+len(s) > cap(b.b) {
			in.charge(cap(b.b) + len(s))
		}
		if len(b.b)+len(s) > maxText {
			panic(outOfMemory{})
		}
		b.b = append(b.b, s...)
		return
	}
	old := in.str(in.get(c))
	in.sized(len(old) + len(s))
	if len(old)+len(s) < 256 || c.x != nil {
		in.set(c, old+s)
		return
	}
	in.charge(2 * (len(old) + len(s)))
	b := &strbuf{b: make([]byte, 0, 2*(len(old)+len(s)))}
	b.b = append(append(b.b, old...), s...)
	c.v = b
}

func opTrueCell(in *Interp, i *ins) {
	if in.truth(in.top()) {
		in.f.pc = i.a
	}
}

func opFalseCell(in *Interp, i *ins) {
	if !in.truth(in.top()) {
		in.f.pc = i.a
	}
}

func opDefinedCell(in *Interp, i *ins) {
	if in.plain(in.top()) != nil {
		in.f.pc = i.a
	}
}

// Operators.

func opNot(in *Interp, _ *ins) {
	v := in.pop()
	if len(in.over) > 0 && blessed(v) != "" {
		if r, ok := in.overload(v, "!"); ok {
			in.push(r)
			return
		}
	}
	in.push(boolean(!in.truth(v)))
}

func opXor(in *Interp, _ *ins) {
	b, a := in.truth(in.pop()), in.truth(in.pop())
	in.push(boolean(a != b))
}

func opNeg(in *Interp, _ *ins) {
	v := in.value()
	if s, ok := v.(string); ok && s != "" {
		if letter(s[0]) {
			in.push("-" + s)
			return
		}
		if n, all := parseNum(s); !all && s[0] == '-' && len(s) > 1 && letter(s[1]) {
			in.push("+" + s[1:])
			return
		} else if n == int64(0) && !all && s[0] == '+' {
			in.push("-" + s[1:])
			return
		}
	}
	if len(in.over) > 0 {
		if r, ok := in.overload(v, "neg"); ok {
			in.push(r)
			return
		}
	}
	switch n := in.num(v).(type) {
	case int64:
		if n == math.MinInt64 {
			in.push(-float64(n))
		} else {
			in.push(-n)
		}
	case uint64:
		if n == 1<<63 {
			in.push(int64(math.MinInt64))
		} else {
			in.push(-float64(n))
		}
	case float64:
		in.push(-n)
	}
}

func opInv(in *Interp, _ *ins) {
	v := in.value()
	if s, ok := v.(string); ok {
		if _, all := parseNum(s); !all && s != "" {
			in.sized(len(s))
			b := []byte(s)
			for i := range b {
				b[i] = ^b[i]
			}
			in.push(string(b))
			return
		}
	}
	in.push(unsigned(^in.bits(v)))
}

func (in *Interp) add(c *cell, by int64) any {
	v := in.get(c)
	if s, ok := v.(string); ok && by > 0 && s != "" {
		if _, all := parseNum(s); !all && incrementable(s) {
			in.sized(len(s))
			return successor(s)
		}
	}
	if n, ok := v.(int64); ok && n < math.MaxInt64 && n > math.MinInt64 {
		return n + by
	}
	return binaries["+"](in, v, by)
}

// incrementable says whether ++ takes a string as letters and digits.
func incrementable(s string) bool {
	t := strings.TrimLeft(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	return strings.Trim(t, "0123456789") == "" && len(t) < len(s)
}

func successor(s string) string {
	b := []byte(s)
	for i := len(b) - 1; i >= 0; i-- {
		switch b[i] {
		case 'z':
			b[i] = 'a'
		case 'Z':
			b[i] = 'A'
		case '9':
			b[i] = '0'
		default:
			b[i]++
			return string(b)
		}
	}
	return string([]byte{map[byte]byte{'0': '1', 'a': 'a', 'A': 'A'}[b[0]]}) + string(b)
}

func opPre(in *Interp, i *ins) {
	c := in.popCell()
	by := int64(1)
	if i.s == "-" {
		by = -1
	}
	in.store(c, in.add(c, by))
	switch in.want(i.b) {
	case wVoid:
	case wList:
		in.push(c)
	default:
		in.push(in.get(c))
	}
}

func opPost(in *Interp, i *ins) {
	c := in.popCell()
	old := in.get(c)
	by := int64(1)
	if i.s == "-" {
		by = -1
	}
	in.store(c, in.add(c, by))
	if in.want(i.b) != wVoid {
		if old == nil && by > 0 {
			old = int64(0)
		}
		in.push(old)
	}
}

func opBin(in *Interp, i *ins) {
	b, a := in.value(), in.value()
	in.push(i.x.(func(*Interp, any, any) any)(in, a, b))
}

func opAdd(in *Interp, i *ins) {
	n := len(in.stack)
	if a, ok := in.stack[n-2].(int64); ok {
		if b, ok := in.stack[n-1].(int64); ok {
			if r := a + b; (r > a) == (b > 0) {
				in.stack = in.stack[:n-1]
				in.stack[n-2] = r
				return
			}
		}
	}
	opBin(in, i)
}

func opMinus(in *Interp, i *ins) {
	n := len(in.stack)
	if a, ok := in.stack[n-2].(int64); ok {
		if b, ok := in.stack[n-1].(int64); ok {
			if r := a - b; (r < a) == (b > 0) {
				in.stack = in.stack[:n-1]
				in.stack[n-2] = r
				return
			}
		}
	}
	opBin(in, i)
}

func opLess(in *Interp, i *ins) {
	n := len(in.stack)
	if a, ok := in.stack[n-2].(int64); ok {
		if b, ok := in.stack[n-1].(int64); ok {
			in.stack = in.stack[:n-1]
			in.stack[n-2] = boolean(a < b)
			return
		}
	}
	opBin(in, i)
}

func opEq(in *Interp, i *ins) {
	n := len(in.stack)
	if a, ok := in.stack[n-2].(int64); ok {
		if b, ok := in.stack[n-1].(int64); ok {
			in.stack = in.stack[:n-1]
			in.stack[n-2] = boolean(a == b)
			return
		}
	}
	opBin(in, i)
}

// compare gives -1, 0 or 1, or 2 where one of them is not a number.
func (in *Interp) compare(a, b any) int {
	x, y := in.num(a), in.num(b)
	if i, ok := x.(int64); ok {
		if j, ok := y.(int64); ok {
			switch {
			case i < j:
				return -1
			case i > j:
				return 1
			}
			return 0
		}
	}
	if i, ok := x.(uint64); ok {
		if j, ok := y.(uint64); ok && i == j {
			return 0
		}
	}
	f, g := in.float(x), in.float(y)
	switch {
	case f < g:
		return -1
	case f > g:
		return 1
	case f == g:
		return 0
	}
	return 2
}

// size is a whole number without its sign.
func size(v any) (n uint64, neg, ok bool) {
	switch v := v.(type) {
	case int64:
		if v < 0 {
			return -uint64(v), true, true //nolint:gosec // that is its size
		}
		return uint64(v), false, true
	case uint64:
		return v, false, true
	case float64:
		if v == math.Trunc(v) && v > -1<<63 && v < 1<<64 {
			return uint64(math.Abs(v)), v < 0, true
		}
	}
	return 0, false, false
}

// exactly does sums whose result is whole and has room in 64 bits, or gives nil.
func exactly(op string, x, y any) any {
	if i, ok := x.(int64); ok { // most of them
		if j, ok := y.(int64); ok && i < 1<<31 && i > -1<<31 && j < 1<<31 && j > -1<<31 {
			switch op {
			case "+":
				return i + j
			case "-":
				return i - j
			}
			return i * j
		}
	}
	i, n, ok := size(x)
	j, m, is := size(y)
	if !ok || !is {
		return nil
	}
	var r, over uint64
	switch {
	case op == "*":
		over, r = bits.Mul64(i, j)
		n = n != m
	case n == (m != (op == "-")): // both the same way
		r, over = bits.Add64(i, j, 0)
	case i >= j:
		r = i - j
	default:
		r, n = j-i, !n
	}
	switch {
	case over != 0 || n && r > 1<<63:
		return nil
	case n:
		return -int64(r) //nolint:gosec // it fits
	}
	return unsigned(r)
}

var binaries map[string]func(in *Interp, a, b any) any

func init() {
	type bin = func(in *Interp, a, b any) any
	arith := func(op string, floats func(a, b float64) float64) bin {
		return func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin(op, a, b); ok {
					return r
				}
			}
			x, y := in.num(a), in.num(b)
			if r := exactly(op, x, y); r != nil {
				return r
			}
			return whole(floats(in.float(x), in.float(y)))
		}
	}
	cmp := func(op string, f func(int) bool) bin {
		return func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin(op, a, b); ok {
					return r
				}
			}
			return boolean(f(in.compare(a, b)))
		}
	}
	text := func(op string, f func(int) bool) bin {
		return func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin(op, a, b); ok {
					return r
				}
			}
			x, y := in.str(a), in.str(b)
			in.step(min(len(x), len(y)) / 1024)
			return boolean(f(strings.Compare(x, y)))
		}
	}
	bitwise := func(f func(a, b uint64) uint64, g func(a, b byte) byte, longest bool) bin {
		return func(in *Interp, a, b any) any {
			x, ok := a.(string)
			y, ok2 := b.(string)
			if !ok || !ok2 {
				return unsigned(f(in.bits(a), in.bits(b)))
			}
			if len(x) < len(y) {
				x, y = y, x
			}
			n := len(y)
			if longest {
				n = len(x)
			}
			in.sized(n)
			r := make([]byte, n)
			for i := range r {
				var c byte
				if i < len(y) {
					c = y[i]
				}
				r[i] = g(x[i], c)
			}
			return string(r)
		}
	}
	binaries = map[string]bin{
		"+": arith("+", func(a, b float64) float64 { return a + b }),
		"-": arith("-", func(a, b float64) float64 { return a - b }),
		"*": arith("*", func(a, b float64) float64 { return a * b }),
		"/": func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin("/", a, b); ok {
					return r
				}
			}
			x, y := in.num(a), in.num(b)
			if in.float(y) == 0 {
				in.die("Illegal division by zero")
			}
			if i, ok := x.(int64); ok {
				if j, ok := y.(int64); ok && (i > 1<<53 || i < -1<<53) && i%j == 0 && i != math.MinInt64 {
					return i / j
				}
			}
			return whole(in.float(x) / in.float(y))
		},
		"%": func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin("%", a, b); ok {
					return r
				}
			}
			x, y := in.num(a), in.num(b)
			if u, ok := x.(uint64); ok && in.float(y) > 0 {
				return unsigned(u % in.bits(y))
			}
			i, j := in.int(x), in.int(y)
			if j == 0 {
				in.die("Illegal modulus zero")
			}
			if j == -1 {
				return int64(0)
			}
			r := i % j
			if r != 0 && (r < 0) != (j < 0) {
				r += j
			}
			return r
		},
		"**": func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin("**", a, b); ok {
					return r
				}
			}
			x, y := in.num(a), in.num(b)
			if i, neg, ok := size(x); ok && i&(i-1) != 0 { // whole as long as Perl is sure that it fits
				if j, ok := y.(int64); ok && j >= 0 && int64(bits.Len64(i))*j <= 64 {
					r := uint64(1)
					for range j {
						r *= i
					}
					if !neg || j%2 == 0 {
						return unsigned(r)
					} else if r <= 1<<63 {
						return -int64(r) //nolint:gosec // it fits
					}
				}
			}
			return whole(libm.Pow(in.float(x), in.float(y)))
		},
		".":  func(in *Interp, a, b any) any { return in.join([]any{a, b}, "") },
		"x":  func(in *Interp, a, b any) any { return in.times(in.str(a), in.int(b)) },
		"==": cmp("==", func(c int) bool { return c == 0 }),
		"!=": cmp("!=", func(c int) bool { return c != 0 }),
		"<":  cmp("<", func(c int) bool { return c == -1 }),
		">":  cmp(">", func(c int) bool { return c == 1 }),
		"<=": cmp("<=", func(c int) bool { return c == -1 || c == 0 }),
		">=": cmp(">=", func(c int) bool { return c == 1 || c == 0 }),
		"eq": text("eq", func(c int) bool { return c == 0 }),
		"ne": text("ne", func(c int) bool { return c != 0 }),
		"lt": text("lt", func(c int) bool { return c < 0 }),
		"gt": text("gt", func(c int) bool { return c > 0 }),
		"le": text("le", func(c int) bool { return c <= 0 }),
		"ge": text("ge", func(c int) bool { return c >= 0 }),
		"<=>": func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin("<=>", a, b); ok {
					return r
				}
			}
			if c := in.compare(a, b); c != 2 {
				return int64(c)
			}
			return nil
		},
		"cmp": func(in *Interp, a, b any) any {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				if r, ok := in.overBin("cmp", a, b); ok {
					return r
				}
			}
			return int64(strings.Compare(in.str(a), in.str(b)))
		},
		"&": bitwise(func(a, b uint64) uint64 { return a & b }, func(a, b byte) byte { return a & b }, false),
		"|": bitwise(func(a, b uint64) uint64 { return a | b }, func(a, b byte) byte { return a | b }, true),
		"^": bitwise(func(a, b uint64) uint64 { return a ^ b }, func(a, b byte) byte { return a ^ b }, true),
		"<<": func(in *Interp, a, b any) any {
			n := in.int(b)
			if n < 0 {
				return unsigned(in.bits(a) >> min(uint64(-n), 64)) //nolint:gosec // it is positive
			}
			return unsigned(in.bits(a) << min(uint64(n), 64))
		},
		">>": func(in *Interp, a, b any) any {
			n := in.int(b)
			if n < 0 {
				return unsigned(in.bits(a) << min(uint64(-n), 64)) //nolint:gosec // it is positive
			}
			return unsigned(in.bits(a) >> min(uint64(n), 64))
		},
		"isa": func(in *Interp, a, b any) any { p := blessed(a); return boolean(p != "" && in.isa(p, in.str(b))) },
		"i+":  func(in *Interp, a, b any) any { return in.int(a) + in.int(b) },
		"i-":  func(in *Interp, a, b any) any { return in.int(a) - in.int(b) },
		"i*":  func(in *Interp, a, b any) any { return in.int(a) * in.int(b) },
		"i/": func(in *Interp, a, b any) any {
			if in.int(b) == 0 {
				in.die("Illegal division by zero")
			}
			return in.int(a) / in.int(b)
		},
		"i%": func(in *Interp, a, b any) any {
			if in.int(b) == 0 {
				in.die("Illegal modulus zero")
			}
			return in.int(a) % in.int(b)
		},
	}
}

func (in *Interp) times(s string, n int64) string {
	if n <= 0 || s == "" {
		return ""
	}
	if n > maxText {
		panic(outOfMemory{})
	}
	in.sized(len(s) * int(n))
	return strings.Repeat(s, int(n))
}

func opRepeat(in *Interp, i *ins) {
	n := in.int(in.pop())
	l := in.list()
	if in.want(i.b) == wScalar {
		s := ""
		if len(l) > 0 {
			s = in.str(l[len(l)-1])
		}
		in.push(in.times(s, n))
		return
	}
	if n <= 0 || len(l) == 0 {
		return
	}
	if n*int64(len(l)) > maxSlots {
		panic(outOfMemory{})
	}
	in.charge(16 * int(n) * len(l))
	l = in.keep(l)
	for i, v := range l {
		l[i] = in.plain(v)
	}
	for range n {
		in.stack = append(in.stack, l...)
	}
}

func (in *Interp) rangeInts(a, b any) (lo, hi int64, ok bool) {
	if s, is := a.(string); is && s != "" {
		if _, all := parseNum(s); !all || len(s) > 1 && s[0] == '0' {
			return 0, 0, false
		}
	}
	if f := in.float(a); f >= math.MaxInt64 || f < math.MinInt64 {
		in.die("Range iterator outside integer range")
	}
	if f := in.float(b); f >= math.MaxInt64 || f < math.MinInt64 {
		in.die("Range iterator outside integer range")
	}
	return in.int(a), in.int(b), true
}

func opRange(in *Interp, _ *ins) {
	b, a := in.value(), in.value()
	lo, hi, ok := in.rangeInts(a, b)
	if !ok {
		in.stack = append(in.stack, in.letters(in.str(a), in.str(b))...)
		return
	}
	if hi < lo {
		return
	}
	if hi-lo >= maxSlots {
		panic(outOfMemory{})
	}
	in.charge(24 * int(hi-lo+1))
	for ; lo <= hi; lo++ {
		in.push(lo)
	}
}

func (in *Interp) letters(a, b string) (l []any) {
	for s := a; len(s) <= len(b) && len(l) < maxSlots; s = successor(s) {
		in.charge(48 + len(s))
		in.step(1)
		l = append(l, s)
		if s == b || !incrementable(s) && strings.Trim(s, "0123456789") != "" {
			break
		}
	}
	return l
}

func opFlip(in *Interp, i *ins) {
	if in.flips[i.a] > 0 {
		in.flips[i.a]++
		in.f.pc = i.b
	}
}

func opFlipOn(in *Interp, i *ins) {
	if !in.truth(in.pop()) {
		in.push("")
		in.f.pc = i.b
		return
	}
	in.flips[i.a] = 1
	if i.s == "..." {
		in.push(int64(1))
		in.f.pc = i.b
	}
}

func opFlipOff(in *Interp, i *ins) {
	n := in.flips[i.a]
	if in.truth(in.pop()) {
		in.flips[i.a] = 0
		in.push(in.str(n) + "E0")
		return
	}
	in.push(n)
}

// References.

func opRef(in *Interp, _ *ins) {
	in.charge(16)
	switch v := in.pop().(type) {
	case *cell:
		in.push(sref{v})
	default:
		in.push(sref{&cell{v: v}})
	}
}

func opRefs(in *Interp, i *ins) {
	l := in.keep(in.list())
	for k, v := range l {
		c, ok := v.(*cell)
		if !ok {
			c = &cell{v: v}
		}
		l[k] = sref{c}
	}
	in.give(lst(l), in.want(i.b))
}

func opGlobRef(in *Interp, _ *ins) {
	switch v := in.value().(type) {
	case globVal:
		in.push(v.g)
	default:
		in.push(v)
	}
}

func opGlob(in *Interp, i *ins) { in.push(globVal{in.glob(i.s)}) }

func opGlobOf(in *Interp, i *ins) {
	switch v := in.value().(type) {
	case globVal:
		in.push(v)
	case *glob:
		in.push(globVal{v})
	default:
		in.push(globVal{in.glob(qualify(strings.TrimPrefix(in.str(v), "*"), i.s))})
	}
}

func opGlobPart(in *Interp, _ *ins) {
	k := in.str(in.pop())
	g, ok := in.pop().(globVal)
	if !ok {
		in.push(nil)
		return
	}
	switch k {
	case "SCALAR":
		in.push(sref{g.g.scalar()})
	case "ARRAY":
		if g.g.av == nil {
			in.push(nil)
			return
		}
		in.push(g.g.av)
	case "HASH":
		if g.g.hv == nil {
			in.push(nil)
			return
		}
		in.push(g.g.hv)
	case "CODE":
		if g.g.cv == nil {
			in.push(nil)
			return
		}
		in.push(g.g.cv)
	case "IO", "FILEHANDLE", "GLOB":
		if g.g.io == nil && k != "GLOB" {
			in.push(nil)
			return
		}
		in.push(g.g)
	case "NAME":
		in.push(g.g.name)
	case "PACKAGE":
		in.push(g.g.pkg)
	default:
		in.push(nil)
	}
}

func opGlobAssign(in *Interp, _ *ins) {
	to := in.value()
	v := in.value()
	g, ok := to.(globVal)
	if !ok {
		in.die("Can't modify glob")
	}
	in.assignGlob(g, v)
	in.push(g)
}

func (in *Interp) assignGlob(g globVal, v any) {
	switch v := v.(type) {
	case *code:
		g.g.cv = v
		if in.f.pkg != g.g.pkg {
			in.imports[g.g.full()] = true
		}
	case *arr:
		g.g.av = v
	case *hash:
		g.g.hv = v
	case sref:
		g.g.sv = v.c
	case *glob:
		*g.g = globOf(g.g, v)
	case globVal:
		*g.g = globOf(g.g, v.g)
	default:
		*g.g = globOf(g.g, in.glob(qualify(strings.TrimPrefix(in.str(v), "*"), in.f.pkg)))
	}
}

// globOf makes g another name of from.
func globOf(g, from *glob) glob {
	from.scalar()
	from.array()
	from.hash()
	n := *from
	n.pkg, n.name, n.mark = g.pkg, g.name, g.mark
	return n
}

func opSub(in *Interp, i *ins) {
	c := in.declare(i.s)
	in.push(c)
}

var refNames = map[int]string{'@': "an ARRAY", '%': "a HASH", '$': "a SCALAR", '&': "a CODE"}

// opDeref follows a reference. With a variable that has nothing yet, what is asked for comes into being.
func opDeref(in *Interp, i *ins) {
	v := in.pop()
	c, isCell := v.(*cell)
	if isCell {
		v = in.get(c)
	}
	strict := i.x == true
	switch r := v.(type) {
	case *arr:
		if i.a == '@' {
			in.push(r)
			return
		}
	case *hash:
		if i.a == '%' {
			in.push(r)
			return
		}
	case sref:
		if i.a == '$' {
			in.push(r.c)
			return
		}
	case *code:
		if i.a == '&' {
			in.push(r)
			return
		}
	case *glob:
		if in.globPart(r, i.a) {
			return
		}
	case globVal:
		if in.globPart(r.g, i.a) {
			return
		}
	case nil:
		if i.b == 1 {
			var n any
			switch i.a {
			case '@':
				n = &arr{}
			case '%':
				n = newHash()
			case '$':
				n = sref{&cell{}}
			}
			in.charge(80)
			if isCell && n != nil {
				in.set(c, n)
			}
			if s, ok := n.(sref); ok {
				n = s.c
			}
			if n != nil {
				in.push(n)
				return
			}
		}
		if strict || i.b == 1 || i.a == '&' {
			in.die("Can't use an undefined value as " + refNames[i.a] + " reference")
		}
		switch i.a {
		case '@':
			in.push(&arr{})
		case '%':
			in.push(newHash())
		default:
			in.push(&cell{})
		}
		return
	}
	if isRef(v) {
		op := map[int]string{'@': "@{}", '%': "%{}", '$': "${}", '&': "&{}"}[i.a]
		if len(in.over) > 0 {
			if r, ok := in.overload(v, op); ok && r != v {
				in.push(r)
				opDeref(in, i)
				return
			}
		}
		in.die("Not " + refNames[i.a] + " reference")
	}
	s := in.str(v)
	if strict {
		short := s
		if len(s) > 32 {
			short = s[:32] + "\"..."
		} else {
			short += "\""
		}
		what := refNames[i.a]
		if i.a == '&' {
			what = "a subroutine"
		}
		in.die("Can't use string (\"" + short + ") as " + what + " ref while \"strict refs\" in use")
	}
	g := in.glob(qualify(s, i.s))
	switch i.a {
	case '@':
		in.push(g.array())
	case '%':
		in.push(g.hash())
	case '$':
		in.push(g.scalar())
	default:
		in.push(in.codeOf(s, i.s))
	}
}

func (in *Interp) globPart(g *glob, kind int) bool {
	switch kind {
	case '@':
		in.push(g.array())
	case '%':
		in.push(g.hash())
	case '$':
		in.push(g.scalar())
	default:
		if g.cv == nil {
			return false
		}
		in.push(g.cv)
	}
	return true
}

// codeOf is the sub that a value stands for.
func (in *Interp) codeOf(v any, pkg string) *code {
	switch v := v.(type) {
	case *code:
		if v.forward {
			if g := in.globs[v.pkg+"::"+v.name]; g != nil && g.cv != nil && !g.cv.forward {
				return g.cv
			}
			return in.missingSub(v.pkg + "::" + v.name)
		}
		return v
	case *glob:
		if v.cv != nil {
			return v.cv
		}
	case globVal:
		if v.g.cv != nil {
			return v.g.cv
		}
	case nil:
		in.die("Can't use an undefined value as a subroutine reference")
	case string:
		name := qualify(strings.TrimPrefix(v, "&"), pkg)
		if g := in.globs[name]; g != nil && g.cv != nil && !g.cv.forward {
			return g.cv
		}
		return in.missingSub(name)
	}
	if len(in.over) > 0 {
		if r, ok := in.overload(v, "&{}"); ok && r != v {
			return in.codeOf(r, pkg)
		}
	}
	in.die("Not a CODE reference")
	return nil
}

// local.

func (in *Interp) save(u undo) {
	in.charge(100)
	in.undo = append(in.undo, u)
}

func opLocal(in *Interp, i *ins) {
	g := in.glob(i.s)
	switch i.a {
	case '$':
		c := g.scalar()
		if c.x != nil && c.x.m != nil {
			in.save(undo{kind: 'v', c: c, v: in.get(c)})
			if c.x.m.kind != '!' && c.x.m.kind != '0' {
				in.set(c, nil)
			}
			return
		}
		in.save(undo{kind: '$', g: g, c: c})
		g.sv = &cell{}
	case '@':
		in.save(undo{kind: '@', g: g, v: g.array()})
		g.av = &arr{}
	case '%':
		in.save(undo{kind: '%', g: g, v: g.hash()})
		g.hv = newHash()
	case '*':
		old := *g
		in.save(undo{kind: '*', g: g, v: &old})
		g.io, g.sv, g.av, g.hv, g.cv = nil, nil, nil, nil, nil
	}
}

func opLocalGlob(in *Interp, _ *ins) {
	if g, ok := in.pop().(globVal); ok {
		old := *g.g
		in.save(undo{kind: '*', g: g.g, v: &old})
	}
}

func (in *Interp) localHel(h *hash, k string) {
	in.save(undo{kind: 'h', h: h, k: k, c: h.find(k)})
	n := &cell{}
	if h.sig {
		n.x = &extra{m: &magic{kind: 'S', s: k}}
	}
	h.put(k, n)
}

func opLocalHel(in *Interp, _ *ins) {
	k := in.str(in.pop())
	in.localHel(in.pop().(*hash), k)
}

func opLocalSlice(in *Interp, _ *ins) {
	l := in.keep(in.list())
	h := in.pop().(*hash)
	for _, k := range l {
		in.localHel(h, in.str(k))
	}
}

func opLocalEl(in *Interp, _ *ins) {
	k := in.int(in.pop())
	a := in.pop().(*arr)
	c := in.slot(a, k)
	if k < 0 {
		k += int64(len(a.l))
	}
	in.save(undo{kind: 'a', v: a, i: int(k), c: c})
	a.l[k] = &cell{}
}

// Loops.

func (in *Interp) forLoop(l *loopInfo, it *iter) {
	in.block(block{loop: l, it: it})
	it.slot = l.v.slot
	in.charge(120)
	if it.slot >= 0 {
		in.save(undo{kind: 'p', pad: in.f.pad, i: it.slot, v: in.f.pad[it.slot]})
		return
	}
	it.g = in.glob(l.v.name)
	in.save(undo{kind: '$', g: it.g, c: it.g.scalar()})
}

func opForeach(in *Interp, i *ins) {
	l := in.keep(in.list())
	in.forLoop(i.x.(*loopInfo), &iter{l: l})
}

func opForArr(in *Interp, i *ins) {
	in.forLoop(i.x.(*loopInfo), &iter{of: in.pop().(*arr)})
}

func opForRange(in *Interp, i *ins) {
	b, a := in.value(), in.value()
	if lo, hi, ok := in.rangeInts(a, b); ok {
		in.forLoop(i.x.(*loopInfo), &iter{rng: true, lo: lo, hi: hi})
		return
	}
	in.forLoop(i.x.(*loopInfo), &iter{l: in.letters(in.str(a), in.str(b))})
}

// next is the variable for the next round, or nil after the last.
func (in *Interp) nextOf(it *iter) *cell {
	switch {
	case it.rng:
		if it.lo > it.hi {
			return nil
		}
		in.charge(56)
		it.lo++
		return &cell{v: it.lo - 1}
	case it.of != nil:
		if it.i >= len(it.of.l) {
			return nil
		}
		it.i++
		return in.elem(it.of, it.i-1)
	case it.i >= len(it.l):
		return nil
	}
	v := it.l[it.i]
	it.i++
	if c, ok := v.(*cell); ok {
		return c
	}
	in.charge(56)
	return &cell{v: v}
}

func (in *Interp) alias(it *iter, c *cell) {
	if it.slot >= 0 {
		in.f.pad[it.slot] = c
	} else {
		it.g.sv = c
	}
}

func opIter(in *Interp, i *ins) {
	it := in.f.blocks[len(in.f.blocks)-1].it
	c := in.nextOf(it)
	if c == nil {
		in.f.pc = i.a
		return
	}
	in.alias(it, c)
}

func opEach(in *Interp, _ *ins) {
	l := in.keep(in.list())
	it := &iter{l: l, slot: -1, g: in.glob("main::_")}
	in.block(block{it: it})
	in.save(undo{kind: '$', g: it.g, c: it.g.scalar()})
}

func opEachNext(in *Interp, i *ins) { opIter(in, i) }

func opMapDone(in *Interp, i *ins) {
	it := in.f.blocks[len(in.f.blocks)-1].it
	l := in.list()
	in.charge(16 * len(l))
	for _, v := range l {
		if c, ok := v.(*cell); ok && c.x != nil && c.x.m != nil {
			v = in.get(c)
		}
		it.out = append(it.out, v)
	}
	in.f.pc = i.a
}

func opGrepDone(in *Interp, i *ins) {
	it := in.f.blocks[len(in.f.blocks)-1].it
	if in.truth(in.pop()) {
		in.charge(16)
		it.out = append(it.out, it.l[it.i-1])
	}
	in.f.pc = i.a
}

func opEachEnd(in *Interp, i *ins) {
	b := len(in.f.blocks) - 1
	it := in.f.blocks[b].it
	in.unwind(b)
	switch in.want(i.b) {
	case wList:
		in.stack = append(in.stack, it.out...)
	case wScalar:
		in.push(int64(len(it.out)))
	}
}

func opSort(in *Interp, i *ins) {
	l := in.keep(in.list())
	for k, v := range l {
		l[k] = in.plain(v)
	}
	n := len(in.undo)
	var less func(a, b any) int
	switch i.s {
	case "cmp", "-cmp":
		s := in.keep(l)
		for k, v := range s {
			s[k] = in.str(v)
		}
		in.sortText(l, s, i.s[0] == '-')
	case "<=>", "-<=>":
		less = func(a, b any) int {
			if len(in.over) > 0 && (blessed(a) != "" || blessed(b) != "") {
				return int(max(-1, min(1, in.int(binaries["<=>"](in, a, b)))))
			}
			return in.compare(a, b) % 2
		}
		if up := less; i.s[0] == '-' {
			less = func(a, b any) int { return up(b, a) }
		}
	default:
		pkg := in.str(i.x)
		a, b := in.glob(pkg+"::a"), in.glob(pkg+"::b")
		in.save(undo{kind: '$', g: a, c: a.scalar()})
		in.save(undo{kind: '$', g: b, c: b.scalar()})
		x, y := &cell{}, &cell{}
		less = func(v, w any) int {
			x.v, y.v = v, w
			a.sv, b.sv = x, y
			r := in.int(in.inline(i.a))
			return int(max(-1, min(1, r)))
		}
	}
	if less != nil {
		in.sortBy(l, func(a, b any) int { in.step(2); return less(a, b) })
	}
	in.restore(n)
	in.give(sorted(l, in.want(i.b)), in.want(i.b))
}

func sorted(l []any, want byte) any {
	if want == wScalar {
		return int64(len(l))
	}
	return lst(l)
}

// sortBy puts l in order. The comparison is the program's own, which may be of any kind.
func (in *Interp) sortBy(l []any, less func(a, b any) int) {
	in.charge(16 * len(l))
	slices.SortStableFunc(l, less)
}

// sortText puts l in the order of the texts in by.
func (in *Interp) sortText(l, by []any, down bool) {
	in.charge(48 * len(l))
	type pair struct {
		s string
		v any
	}
	p := make([]pair, 0, 16)
	for i, v := range l {
		p = append(p, pair{by[i].(string), v})
	}
	slices.SortStableFunc(p, func(a, b pair) int {
		if in.step(1); down {
			return strings.Compare(b.s, a.s)
		}
		return strings.Compare(a.s, b.s)
	})
	for i := range p {
		l[i] = p[i].v
	}
}
