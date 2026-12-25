package cc

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// heap is where malloc takes memory from. Small pieces come one after the other, large ones are mappings.
type heap struct {
	at, next, end uint64
	free          map[uint64][]uint64
	sizes         map[uint64]uint64
	gone          map[uint64]bool // freed, to tell of a second time
}

const (
	large     = 128 << 10
	pieceSize = 96 // of the tables for one
)

func (m *machine) alloc(n uint64) uint64 {
	if !m.fits(n) {
		return 0
	}
	if n >= large {
		m.purse.take(pieceSize)
		p := m.mapping((n+16+pageSize-1)&^(pageSize-1), 3, nil) + 16
		m.heap.sizes[p] = n
		return p
	}
	size := max((n+8+15)&^15, 32)
	if l := m.heap.free[size]; len(l) > 0 {
		p := l[len(l)-1]
		m.heap.free[size] = l[:len(l)-1]
		m.heap.sizes[p] = n
		delete(m.heap.gone, p)
		return p
	}
	h := &m.heap
	if h.next+size > h.end {
		h.end = h.next + max(size, 132<<10)
		h.end = (h.end + pageSize - 1) &^ (pageSize - 1)
		m.area(h.at).end = h.end
	}
	m.purse.take(pieceSize)
	p := h.next + 16
	h.next += size
	h.sizes[p] = n
	return p
}

func (m *machine) free(p uint64) {
	n, ok := m.heap.sizes[p]
	if !ok {
		return
	}
	delete(m.heap.sizes, p)
	if n >= large {
		m.unmap(p-16, (n+16+pageSize-1)&^(pageSize-1))
		m.purse.give(pieceSize)
		return
	}
	size := max((n+8+15)&^15, 32)
	m.heap.free[size] = append(m.heap.free[size], p)
	if len(m.heap.gone) < 1<<16 {
		m.heap.gone[p] = true
	}
}

func (m *machine) realloc(p, n uint64) uint64 {
	if p == 0 {
		return m.alloc(n)
	}
	old, ok := m.heap.sizes[p]
	if !ok {
		return 0
	}
	if old < large && n < large && max((n+8+15)&^15, 32) == max((old+8+15)&^15, 32) {
		m.heap.sizes[p] = n
		return p
	}
	q := m.alloc(n)
	if q == 0 {
		return 0
	}
	m.copy(q, p, min(old, n))
	m.free(p)
	return q
}

// fits is whether there are addresses for n bytes more.
func (m *machine) fits(n uint64) bool { return n <= 1<<46 && m.spare > n+1<<40 }

// mapping makes an area of memory below the last one.
func (m *machine) mapping(n uint64, prot uint8, group *common) uint64 {
	if !m.fits(n) {
		panic(outOfMemory{})
	}
	m.spare -= n
	m.areaAt(m.spare, n, prot, group)
	return m.spare
}

func (m *machine) areaAt(at, n uint64, prot uint8, group *common) {
	if len(m.areas) > 60_000 {
		panic(outOfMemory{})
	}
	m.purse.take(areaSize)
	m.work(len(m.areas))
	if group != nil && group.join(m.purse) != nil {
		panic(outOfMemory{})
	}
	m.add(&area{at: at, end: at + n, prot: prot, shared: group != nil, group: group})
}

func (m *machine) unmap(at, n uint64) {
	end := at + n
	from := sort.Search(len(m.areas), func(i int) bool { return m.areas[i].end > at })
	to := from
	var keep []*area
	var groups []*common
	for ; to < len(m.areas) && m.areas[to].at < end; to++ {
		a := m.areas[to]
		if a.at < at {
			b := *a
			b.end = at
			keep = append(keep, &b)
		}
		if a.end > end {
			b := *a
			b.at = end
			keep = append(keep, &b)
		}
		if a.group != nil {
			groups = append(groups, a.group)
		}
	}
	m.purse.take(areaSize * len(keep))
	m.purse.give(areaSize * (to - from))
	m.work(len(m.areas))
	m.areas = slices.Replace(m.areas, from, to, keep...)
	m.drop(at, end)
	if len(groups) > 0 {
		m.work(16 * len(m.areas))
		left := m.groups()
		for _, g := range groups {
			if !left[g] {
				g.leave(m.purse)
			}
		}
	}
}

// start lays the memory of a new process out and makes its first thread.
func (m *machine) start() *thread {
	m.purse.take(4 * pageSize)
	r := func(bits uint) uint64 { return m.seed.Uint64() >> (64 - bits) << 12 }
	m.base = 0x550000000000 + r(28)
	x := m.x
	m.add(&area{at: m.base, end: m.base + textAt, prot: 1})
	m.add(&area{at: m.base + textAt, end: m.base + uint64(x.split), prot: 1})
	m.add(&area{at: m.base + uint64(x.split), end: m.base + uint64(up(x.size, pageSize)) + pageSize, prot: 3})
	h := m.base + uint64(up(x.size, pageSize)) + pageSize + r(13)
	m.heap = heap{at: h, next: h + 0x290, end: h + 132<<10, free: map[uint64][]uint64{}, sizes: map[uint64]uint64{}, gone: map[uint64]bool{}}
	m.add(&area{at: h, end: m.heap.end, prot: 3, name: "[heap]"})
	m.lib = 0x7f0000000000 + r(27)
	m.spare = m.lib - 0x200000
	m.stack = 0x7ffc00000000 + r(22)
	m.add(&area{at: m.stack - 8<<20, end: m.stack, prot: 3, name: "[stack]"})
	for _, a := range m.areas[:3] {
		a.prot |= 2
	}
	for _, d := range x.datas {
		m.place(m.base+uint64(d.at), d.b)
	}
	for i, f := range x.rel {
		if i%1024 == 0 {
			m.trod()
		}
		to := m.base + uint64(f.to)
		if f.far {
			to = m.lib + uint64(f.to)
		}
		m.s64(m.base+uint64(f.at), to)
	}
	for _, a := range m.areas[:2] {
		a.prot = 1
	}
	m.forget()
	m.canary = m.seed.Uint64()&^255 | 1<<40
	t := m.thread(m.stack-8<<20, m.stack)
	sp := m.stack - 16
	for _, s := range slices.Concat(m.opt.Argv, m.opt.Env) {
		sp -= uint64(len(s)) + 1
	}
	top := sp
	push := func(l []string) []uint64 {
		var at []uint64
		for _, s := range l {
			m.puts(top, s)
			at = append(at, top)
			top += uint64(len(s)) + 1
		}
		return append(at, 0)
	}
	argv := push(m.opt.Argv)
	m.args = [2]uint64{sp, top}
	env := push(m.opt.Env)
	list := append(append([]uint64{}, argv...), env...)
	sp = (sp - uint64(8*len(list))) &^ 15
	for i, p := range list {
		m.s64(sp+uint64(8*i), p)
	}
	t.fp = sp - 256
	t.grow(64)
	copy(t.regs[1:], []int64{int64(len(m.opt.Argv)), int64(sp), int64(sp + uint64(8*len(argv)))})
	t.id = int64(m.os.Sh.PID)
	m.threads[t.id] = t
	m.show()
	t.push(x.fns[x.entry], 0, -1)
	return t
}

// show lets the others see what the program calls itself: ps and /proc read its name and its arguments from the
// process, which can write over both.
func (m *machine) show() {
	a, end := m.args[0], m.args[1]
	if end-a > 64<<10 || end == a {
		return
	}
	for at := a / pageSize; at <= end/pageSize; at++ {
		if _, ok := m.pages[at]; !ok {
			return // given back
		}
	}
	defer m.settleTo(m.lent)
	s := string(m.read(a, end-a))
	if s[len(s)-1] != 0 { // it wrote on into the environment
		s = string(m.read(a, m.length(a, 64<<10))) + "\x00"
	}
	if s != m.shown || m.title != "" {
		first := m.shown == "" && m.title == ""
		if m.shown = s; !first {
			m.os.Sh.Rename(m.outer, m.title, strings.SplitN(s[:len(s)-1], "\x00", 4096))
		}
	}
}

const maxShown = 8000 // areas, a megabyte of text

// own is what the program's part of /proc has of its memory: the addresses that it prints itself.
func (m *machine) own(name string) (string, bool) {
	if name != "maps" {
		return "", false
	}
	was, err := m.os.FS().ReadFile("/proc/self/maps")
	if err != nil {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	type line struct {
		at   uint64
		text string
	}
	var l []line
	add := func(at, end uint64, rest string) {
		if end > at {
			l = append(l, line{at, strings.TrimRight(fmt.Sprintf("%012x-%012x %s", at, end, rest), " ")})
		}
	}
	mode := func(a *area) string {
		b := []byte("---p")
		for i, c := range "rwx" {
			if a.prot&(1<<i) != 0 {
				b[i] = byte(c)
			}
		}
		if a.shared {
			b[3] = 's'
		}
		return string(b)
	}
	const libText, noFile = 0x28000, " 00000000 00:00 0"
	var program string
	first := map[string]uint64{}
	for s := range strings.Lines(string(was)) {
		var at, end uint64
		if n, _ := fmt.Sscanf(s, "%x-%x", &at, &end); n != 2 || len(s) < 50 {
			continue
		}
		rest := strings.TrimSuffix(s[strings.IndexByte(s, ' ')+1:], "\n")
		file := strings.Join(strings.Fields(rest)[4:], " ")
		if first[file] == 0 {
			first[file] = at
		}
		switch {
		case strings.HasSuffix(file, "/libc.so.6"):
			add(at-first[file]+m.lib-libText, end-first[file]+m.lib-libText, rest)
		case strings.HasPrefix(file, "/") && program == "":
			program = rest[strings.IndexByte(rest, ' ')+9:] // after the mode and the offset
		case file == "[stack]":
			add(m.stack-0x21000, m.stack, rest)
		case file == "[vvar]" || file == "[vdso]":
			add(at-first["[stack]"]+m.stack-0x21000, end-first["[stack]"]+m.stack-0x21000, rest)
		case file == "[vsyscall]":
			l = append(l, line{at, strings.TrimSuffix(s, "\n")})
		}
	}
	x, pages := m.x, uint64(up(m.x.size, pageSize))
	for _, a := range []struct {
		at, end uint64
		mode    string
	}{{0, textAt, "r--p"}, {textAt, uint64(x.text), "r-xp"}, {uint64(x.text), uint64(x.split), "r--p"}, {uint64(x.split), pages, "rw-p"}} {
		add(m.base+a.at, m.base+a.end, fmt.Sprintf("%s %08x%s", a.mode, a.at, program))
	}
	for i, a := range m.areas {
		if i == maxShown {
			break
		}
		switch {
		case a.at >= m.base && a.end <= m.base+pages+pageSize || a.name == "[stack]":
		case a.name == "[heap]":
			add(a.at, a.end, fmt.Sprintf("%-46s %s", mode(a)+noFile, a.name))
		default:
			add(a.at, a.end, mode(a)+noFile+" ")
		}
	}
	slices.SortStableFunc(l, func(a, b line) int { return cmp.Compare(a.at, b.at) })
	b := budget.NewText(m.outer, 4<<20, nil)
	for _, x := range l {
		b.WriteString(x.text + "\n")
	}
	return b.String(), b.Err() == nil
}

// place writes the first value of something, but for the zeros that are there.
func (m *machine) place(at uint64, b []byte) {
	for len(b) > 0 {
		k := min(len(b), int(pageSize-at%pageSize))
		if m.trod(); !bytes.Equal(b[:k], zeros[:k]) {
			m.write(at, b[:k])
		}
		at, b = at+uint64(k), b[k:]
	}
}

const threadSize = 16 << 10 // with the stack of ours that runs it

// thread makes one with the stack given.
func (m *machine) thread(low, top uint64) *thread {
	m.purse.take(threadSize)
	t := &thread{m: m, low: low, fp: top - 64, done: make(chan struct{})}
	t.errno = m.alloc(uint64(up(m.x.own, 16)) + 64)
	m.fill(t.errno, uint64(up(m.x.own, 16))+64, 0)
	t.own = t.errno + 16
	for _, d := range m.x.tls {
		m.place(t.own+uint64(d.at), d.b)
	}
	m.count++
	return t
}

func (m *machine) environ() []string {
	if at := m.stdVar[3]; at != 0 {
		return m.strings(m.l64(at))
	}
	return nil
}

func (m *machine) arg0() string {
	if len(m.opt.Argv) == 0 {
		return ""
	}
	return m.opt.Argv[0]
}

func (m *machine) short() string { return path.Base(m.arg0()) }

func (t *thread) leave(status int64) int64 {
	f := t.m.x.fns[t.m.x.ending] // exit, which calls what atexit was given
	top := &t.frames[len(t.frames)-1]
	base := top.base + top.f.regs + 1
	t.grow(int(base) + int(f.regs) + 8)
	t.regs[base+1] = status
	t.push(f, base, -1)
	return 0
}

// line is as much of the command line as ps has.
func (m *machine) line() string {
	var b []byte
	for i, s := range m.opt.Argv {
		if i > 0 {
			b = append(b, ' ')
		}
		if b = append(b, s[:min(len(s), 4096)]...); len(b) > 4096 {
			break
		}
	}
	return string(b)
}

// fork makes a copy of the process. ready, if there is one, is the first thing that it does.
func (t *thread) fork(ready func(q *unix.Proc)) int64 {
	m := t.m
	c := *t
	bulk := m.bulk() + 8*len(t.regs) + frameSize*len(t.frames)
	hold := m.purse.hold                 // which m lets go of when it ends, perhaps before the child has begun
	if hold.Charge(int64(bulk)) != nil { // until the child pays for itself
		return t.fail(syscall.ENOMEM)
	}
	n := m.twin()
	c.m, c.frames, c.regs, c.keys = n, slices.Clone(t.frames), slices.Clone(t.regs), maps.Clone(t.keys)
	c.done, c.woken = make(chan struct{}), false
	if t.ret >= 0 {
		c.regs[t.ret] = 0
	}
	m.show()
	pid, err := m.os.Fork(m.line(), func(q *unix.Proc) int {
		n.outer = q.Ctx
		n.ctx, n.stop = context.WithCancel(q.Ctx) //nolint:gosec // live calls it
		q.Ctx, q.Own, n.os = n.ctx, n.own, q
		if ready != nil {
			ready(q)
		}
		n.purse = newToll(q.Ctx, broke)
		return n.live(func() *thread {
			hold.Release(int64(bulk))
			n.purse.take(bulk)
			for g := range n.groups() {
				if g.join(n.purse) != nil {
					panic(outOfMemory{})
				}
			}
			c.id = int64(q.Sh.PID)
			n.threads[c.id] = &c
			for sig, a := range n.caught {
				how := shell.SignalCatch
				if a.f == 1 {
					how = shell.SignalIgnore
				}
				shell.Handle(n.outer, sig, how)
			}
			return &c
		})
	})
	if err != nil {
		hold.Release(int64(bulk))
		return t.fail(syscall.EAGAIN)
	}
	return int64(pid)
}

// bulk is what a child has of all this, which stays when this process ends.
func (m *machine) bulk() int {
	n := 4*pageSize + m.x.weight + m.weight() + pieceSize*(len(m.heap.sizes)+len(m.heap.gone))
	for _, s := range m.streams {
		n += streamSize + len(s.in) + len(s.out) + len(s.memo)
	}
	for _, d := range m.dirs {
		n += d.weight()
	}
	for _, r := range m.regs {
		n += r.size
	}
	m.work(32 * (len(m.pages) + len(m.heap.sizes)))
	return n
}

// twin is the copy that a child begins with. It is made before the parent goes on.
func (m *machine) twin() *machine {
	n := &machine{x: m.x, opt: m.opt, base: m.base, lib: m.lib, stack: m.stack, spare: m.spare, canary: m.canary, masked: m.masked, title: m.title, args: m.args, shown: m.shown, std: m.std, stdVar: m.stdVar, random: random{m.random.i, slices.Clone(m.random.r)}, count: 1,
		streams: map[uint64]*stream{}, threads: map[int64]*thread{}, waits: map[uint64][]chan struct{}{}, caught: maps.Clone(m.caught), told: maps.Clone(m.told), kept: maps.Clone(m.kept)}
	n.heap = heap{at: m.heap.at, next: m.heap.next, end: m.heap.end, free: map[uint64][]uint64{}, sizes: maps.Clone(m.heap.sizes), gone: maps.Clone(m.heap.gone)}
	for k, l := range m.heap.free {
		n.heap.free[k] = slices.Clone(l)
	}
	n.memory = m.copied()
	n.dirs, n.polls, n.regs, n.born = maps.Clone(m.dirs), maps.Clone(m.polls), slices.Clone(m.regs), time.Now()
	n.seed = rand.New(rand.NewPCG(m.seed.Uint64(), m.seed.Uint64())) //nolint:gosec // as that of the parent
	for p, d := range m.dirs {
		c := *d
		n.dirs[p] = &c
	}
	for p, s := range m.streams {
		c := *s
		c.in, c.out, c.memo = slices.Clone(s.in), slices.Clone(s.out), slices.Clone(s.memo)
		n.streams[p] = &c
	}
	return n
}

// random is rand of the C library, which adds two of the last 31 numbers up.
type random struct {
	i int
	r []int32
}

func (r *random) seed(s uint32) {
	if s == 0 {
		s = 1
	}
	l := make([]int32, 34)
	l[0] = int32(s)
	for i := 1; i < 31; i++ {
		w := 16807 * int64(l[i-1]) % 2147483647
		if w < 0 {
			w += 2147483647
		}
		l[i] = int32(w)
	}
	for i := 31; i < 34; i++ {
		l[i] = l[i-31]
	}
	for len(l) < 344 {
		n := len(l)
		l = append(l, l[n-31]+l[n-3])
	}
	r.r = slices.Clone(l[344-31:])
	r.i = 0
}

func (r *random) next() int64 {
	if r.r == nil {
		r.seed(1)
	}
	// r.r is a ring of the last 31
	v := r.r[r.i] + r.r[(r.i+28)%31]
	r.r[r.i] = v
	r.i = (r.i + 1) % 31
	return int64(uint32(v) >> 1)
}
