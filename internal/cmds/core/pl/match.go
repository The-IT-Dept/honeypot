package pl

import (
	"strconv"
	"strings"
)

// found is what $1, $& and the like are about: a text, and where in it the groups of a pattern were.
type found struct {
	s   string
	pos []int
	p   *prog
}

func (in *Interp) group(name string) any {
	m := in.m
	if m == nil {
		return nil
	}
	switch name {
	case "&":
		return in.part(m.s, m.pos[0], m.pos[1])
	case "`":
		return in.part(m.s, 0, m.pos[0])
	case "'":
		return in.part(m.s, m.pos[1], len(m.s))
	case "+":
		for i := len(m.pos)/2 - 1; i > 0; i-- {
			if m.pos[2*i+1] >= 0 {
				return in.part(m.s, m.pos[2*i], m.pos[2*i+1])
			}
		}
		return nil
	}
	n, _ := strconv.Atoi(name)
	return m.group(in, n)
}

func (m *found) group(in *Interp, n int) any {
	if n < 0 || 2*n+1 >= len(m.pos) || m.pos[2*n+1] < 0 || m.pos[2*n] < 0 {
		return nil
	}
	return in.part(m.s, m.pos[2*n], max(m.pos[2*n], m.pos[2*n+1]))
}

// offsets fills @- or @+.
func (in *Interp) offsets(a *arr, ends bool) {
	if a.l = nil; in.m == nil {
		return
	}
	for i := 0; i+1 < len(in.m.pos); i += 2 {
		c := &cell{}
		at := in.m.pos[i]
		if ends {
			at = in.m.pos[i+1]
		}
		if in.m.pos[i+1] >= 0 {
			c.v = int64(at)
		}
		a.l = append(a.l, c)
	}
}

// namedGroups fills %+.
func (in *Interp) namedGroups(h *hash) {
	h.clear()
	if in.m == nil {
		return
	}
	for i, n := range in.m.p.names {
		if v := in.m.group(in, i); n != "" && v != nil && h.find(n) == nil {
			h.put(n, &cell{v: v})
		}
	}
}

// search looks for a match from a place on, and has $& and the like be about it if there is one.
func (in *Interp) search1(p *prog, s string, from int) bool {
	m := in.mach
	if m == nil {
		m = &machine{}
		in.mach = m
	}
	if m.in = in; from > len(s) {
		return false
	}
	m.from = from
	if !m.find(p, s, from) {
		return false
	}
	in.charge(64 + 8*len(m.caps))
	in.m = &found{s: s, pos: append([]int(nil), m.caps...), p: p}
	in.last = p
	if cap(m.back) > 1<<12 {
		m.back = nil
	}
	return true
}

// progOf is the pattern that an instruction is to use: its own, or one that is on the stack as text or made by qr.
func (in *Interp) progOf(m *matcher) *prog {
	if m.prog != nil {
		if m.empty && in.last != nil {
			return in.last
		}
		return m.prog
	}
	v := in.value()
	if r, ok := v.(*regex); ok && m.flags == "" {
		return r.p
	}
	s := in.str(v)
	if s == "" && in.last != nil {
		return in.last
	}
	return in.regex(s, m.flags)
}

func opQr(in *Interp, i *ins) {
	m := i.x.(*matcher)
	p := m.prog
	src := ""
	if p == nil {
		v := in.value()
		if r, ok := v.(*regex); ok && m.flags == "" {
			in.push(r)
			return
		}
		src = in.str(v)
		p = in.regex(src, m.flags)
	} else {
		src = p.src
	}
	in.sized(len(src) + 60)
	flags := ""
	for _, c := range "msixxn" {
		if strings.ContainsRune(m.flags, c) && !strings.ContainsRune(flags, c) {
			flags += string(c)
		}
	}
	end := ")"
	if strings.Contains(flags, "x") && strings.Contains(strings.ReplaceAll(src, "(?#", ""), "#") {
		end = "\n)"
	}
	in.push(&regex{p: p, src: "(?^" + flags + ":" + src + end, bless: "Regexp"})
}

// opMatch tries a pattern.
func opMatch(in *Interp, i *ins) {
	m := i.x.(*matcher)
	p := in.progOf(m)
	target := in.pop()
	c, _ := target.(*cell)
	s := in.str(target)
	want := in.want(i.b)
	if !m.all {
		ok := in.search1(p, s, 0)
		if want != wList {
			in.give(boolean(ok), want)
			return
		}
		if ok {
			in.groups(1)
		}
		return
	}
	from := 0
	if c != nil && c.x != nil && c.x.pos > 0 {
		from = c.x.pos - 1
	}
	note := func(pos int) {
		if c == nil {
			return
		}
		if c.x == nil {
			if pos == 0 {
				return
			}
			in.charge(48)
			c.x = &extra{}
		}
		c.x.pos = pos
	}
	if want != wList {
		empty := from > 0 && in.m != nil && in.m.s == s && in.m.pos[0] == in.m.pos[1] && in.m.pos[1] == from
		ok := in.search1(p, s, from)
		if ok && empty && in.m.pos[0] == in.m.pos[1] && in.m.pos[1] == from { // not the same place again
			ok = in.search1(p, s, from+1)
		}
		if ok {
			note(in.m.pos[1] + 1)
		} else if !m.keep {
			note(0)
		}
		in.give(boolean(ok), want)
		return
	}
	last := -1
	for from <= len(s) && in.search1(p, s, from) {
		at := in.m.pos
		if at[0] == at[1] && at[1] == last {
			from = at[1] + 1
			continue
		}
		in.groups(0)
		from, last = at[1], at[1]
		if at[0] == at[1] {
			from++
		}
	}
	if m.keep && last >= 0 {
		note(last + 1)
	} else {
		note(0)
	}
}

// groups puts what the groups matched on the stack: without any, the whole, or 1 if that is not asked for.
func (in *Interp) groups(one int) {
	m := in.m
	n := len(m.pos) / 2
	in.charge(16 * n)
	if n == 1 {
		if one == 1 {
			in.push(int64(1))
		} else {
			in.push(m.group(in, 0))
		}
		return
	}
	for k := 1; k < n; k++ {
		in.push(m.group(in, k))
	}
}

func opSubst(in *Interp, i *ins) {
	m := i.x.(*matcher)
	p := in.progOf(m)
	target := in.pop()
	c, _ := target.(*cell)
	s := in.str(target)
	b := in.build()
	count, from, done := int64(0), 0, 0
	last := -1
	for from <= len(s) && in.search1(p, s, from) {
		at := in.m.pos
		if at[0] == at[1] && at[1] == last {
			from = at[1] + 1
			continue
		}
		count++
		_, _ = b.WriteString(s[done:at[0]])
		if i.a > 0 {
			_, _ = b.WriteString(in.str(in.inline(i.a)))
		} else {
			_, _ = b.WriteString(i.s)
		}
		done, from, last = at[1], at[1], at[1]
		if at[0] == at[1] {
			from++
		}
		if !m.all {
			break
		}
	}
	if count == 0 {
		_ = b.String()
		if m.ret {
			in.push(s)
		} else {
			in.push("")
		}
		return
	}
	_, _ = b.WriteString(s[done:])
	out := in.built(b)
	if m.ret {
		in.push(out)
		return
	}
	if c != nil {
		in.store(c, out)
	}
	in.push(count)
}

func opTr(in *Interp, i *ins) {
	t := i.x.(*trans)
	target := in.pop()
	s := in.str(target)
	in.step(len(s) / 64)
	count := int64(0)
	if t.same && !t.squeeze && !t.ret {
		for k := range len(s) {
			if t.to[s[k]] >= 0 {
				count++
			}
		}
		in.push(count)
		return
	}
	in.sized(len(s))
	out := make([]byte, 0, len(s))
	last := int16(-1)
	for k := range len(s) {
		r := t.to[s[k]]
		if r < 0 {
			last = -1
			out = append(out, s[k])
			continue
		}
		count++
		if r == 256 {
			continue
		}
		if t.squeeze && r == last {
			continue
		}
		last = r
		out = append(out, byte(r))
	}
	if t.ret {
		in.push(string(out))
		return
	}
	if c, ok := target.(*cell); ok && string(out) != s {
		in.store(c, string(out))
	}
	in.push(count)
}

// splitUp is split.
func (in *Interp) splitUp(p *prog, s string, limit int64, awk bool) []any {
	if awk {
		i := 0
		for i < len(s) && spaces.has(s[i]) {
			i++
		}
		s = s[i:]
	}
	if s == "" {
		return nil
	}
	var l []any
	add := func(v any) {
		in.charge(40)
		l = append(l, v)
	}
	keep := in.m
	last := in.last
	done, from := 0, 0
	for fields := int64(1); (limit <= 0 || fields < limit) && from <= len(s) && in.search1(p, s, from); {
		at := in.m.pos
		if at[0] == at[1] { // it splits after a character, not before the first
			if at[0] >= len(s) {
				break
			}
			if at[0] == done {
				from = at[0] + 1
				continue
			}
		}
		add(in.part(s, done, at[0]))
		for k := 1; k < len(at)/2; k++ {
			add(in.m.group(in, k))
		}
		done, from = at[1], at[1]
		fields++
	}
	in.m, in.last = keep, last
	add(in.part(s, done, len(s)))
	if limit == 0 {
		for len(l) > 0 && (l[len(l)-1] == nil || l[len(l)-1] == "") {
			l = l[:len(l)-1]
		}
	}
	return l
}
