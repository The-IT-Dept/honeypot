package cc

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const pageSize = 4096

type page = [pageSize]byte

// leaf is a page of a process. After a fork both have it until one of them writes.
type leaf struct {
	b      *page
	cow    bool
	shared *sync.Mutex // for memory that several processes see
}

// area is a part of the address space that is there.
type area struct {
	at, end uint64
	prot    uint8 // 1 to read, 2 to write, 4 to run
	name    string
	shared  bool
	group   *common
}

// common is memory that stays shared after a fork. Each process that can see it pays for all of it, for any of them may be the
// last.
type common struct {
	sync.Mutex
	pages map[uint64]*page
	users map[*toll]int // and how many pages each paid
}

// grow has all users pay for n pages more.
func (c *common) grow(n int) error {
	for u := range c.users {
		if err := u.hold.Charge(int64(n) * pageSize); err != nil {
			return err
		}
		c.users[u] += n
	}
	return nil
}

func (c *common) join(u *toll) error {
	c.Lock()
	defer c.Unlock()
	if _, ok := c.users[u]; ok {
		return nil
	}
	if err := u.hold.Charge(int64(len(c.pages)) * pageSize); err != nil {
		return err
	}
	c.users[u] = len(c.pages)
	return nil
}

func (c *common) leave(u *toll) {
	c.Lock()
	defer c.Unlock()
	u.hold.Release(int64(c.users[u]) * pageSize)
	delete(c.users, u)
}

// groups are those that m sees.
func (m *memory) groups() map[*common]bool {
	l := map[*common]bool{}
	for _, a := range m.areas {
		if a.group != nil {
			l[a.group] = true
		}
	}
	return l
}

type entry struct {
	n uint64
	b *page
}

// memory is what a program can reach: bytes of pages that are made when they are first touched.
type memory struct {
	areas  []*area
	pages  map[uint64]leaf
	rd, wr [64]entry
	purse  *toll // what pays for all of it
	lent   int   // of that, until the call of the library is over
	even   [256]*page
	toil   int    // bytes gone over since the last rest
	rest   func() // ends what nobody waits for any more
}

// fault is an address that is not there, or not for this.
type fault struct{ at uint64 }

type outOfMemory struct{}

const here = 1 << 63

func (m *memory) area(a uint64) *area {
	i := sort.Search(len(m.areas), func(i int) bool { return m.areas[i].end > a })
	if i < len(m.areas) && m.areas[i].at <= a {
		return m.areas[i]
	}
	return nil
}

func (m *memory) add(a *area) {
	i := sort.Search(len(m.areas), func(i int) bool { return m.areas[i].at > a.at })
	m.areas = slices.Insert(m.areas, i, a)
}

func (m *memory) forget() { m.rd, m.wr = [64]entry{}, [64]entry{} }

// drop takes the pages from at to end away.
func (m *memory) drop(at, end uint64) {
	if n := (end - at) / pageSize; n < uint64(len(m.pages)) {
		for p := at / pageSize; p < (end+pageSize-1)/pageSize; p++ {
			if l, ok := m.pages[p]; ok {
				m.purse.give(m.size(l))
				delete(m.pages, p)
			}
		}
	} else {
		m.work(32 * len(m.pages))
		for p, l := range m.pages {
			if p >= at/pageSize && p < (end+pageSize-1)/pageSize {
				m.purse.give(m.size(l))
				delete(m.pages, p)
			}
		}
	}
	m.forget()
}

func (m *memory) fresh() *page {
	m.purse.take(pageSize + pageEntry)
	return new(page)
}

// size is what a page is counted as. A page that was filled with one value is only one for all of them.
func (m *memory) size(l leaf) int {
	if l.b == m.even[l.b[0]] {
		return evenSize + pageEntry
	}
	return pageSize + pageEntry
}

const (
	evenSize  = 100
	areaSize  = 160
	pageEntry = 48       // in the table
	maxOnce   = maxPrint // of what one call of the library takes out of the memory
)

// lend counts n bytes that are gone when the call of the library is over.
func (m *memory) lend(n int) {
	if n > maxOnce {
		panic(outOfMemory{})
	}
	if n > pageSize {
		m.purse.take(n)
		m.lent += n
	}
}

// settle gives back what was lent.
func (m *memory) settle() {
	if m.lent > 0 {
		m.purse.give(m.lent)
		m.lent = 0
	}
}

// buffer is n bytes that a call of the library needs for itself.
func (m *memory) buffer(n uint64) []byte {
	if n > maxOnce {
		panic(outOfMemory{})
	}
	m.lend(int(n))
	return make([]byte, n)
}

// more is b with s behind it. What b takes is counted, until less gives it back.
func (m *memory) more(b []byte, s ...[]byte) []byte {
	n := len(b)
	for _, x := range s {
		n += len(x)
	}
	if n > cap(b) {
		if n > maxPrint {
			panic(outOfMemory{})
		}
		size := min(max(2*cap(b), n, 64), maxPrint)
		m.purse.take(size)
		l := make([]byte, len(b), size)
		copy(l, b)
		m.less(b)
		b = l
	}
	for _, x := range s {
		b = append(b, x...)
		m.work(len(x))
	}
	return b
}

func (m *memory) less(b []byte) { m.purse.give(cap(b)) }

// page finds the page of an address, or ends in a fault.
func (m *memory) page(a uint64, write bool) leaf {
	n := a / pageSize
	r := m.area(a)
	if r == nil || r.prot == 0 || write && r.prot&2 == 0 {
		panic(fault{a})
	}
	if r.shared {
		r.group.Lock()
		b := r.group.pages[n]
		if b == nil {
			if r.group.grow(1) != nil {
				r.group.Unlock()
				panic(outOfMemory{})
			}
			b = new(page)
			r.group.pages[n] = b
		}
		r.group.Unlock()
		return leaf{b: b, shared: &r.group.Mutex}
	}
	l, ok := m.pages[n]
	if !ok {
		if !write {
			return leaf{b: &zeros}
		}
		l.b = m.fresh()
		m.pages[n] = l
	}
	if write {
		if l.cow {
			b := m.fresh()
			*b = *l.b
			m.purse.give(m.size(l))
			l = leaf{b: b}
			m.pages[n] = l
		}
		m.wr[n&63] = entry{n | here, l.b}
	}
	m.rd[n&63] = entry{n | here, l.b}
	return l
}

var zeros page

func (m *memory) look(a uint64) *page {
	if e := &m.rd[a>>12&63]; e.n == a>>12|here {
		return e.b
	}
	return nil
}

func (m *memory) edit(a uint64) *page {
	if e := &m.wr[a>>12&63]; e.n == a>>12|here {
		return e.b
	}
	return nil
}

// load reads n bytes as a number.
func (m *memory) load(a uint64, n uint64) uint64 {
	if a&(pageSize-1)+n > pageSize {
		v := uint64(0)
		for i := range n {
			v |= m.load(a+i, 1) << (8 * i)
		}
		return v
	}
	l := m.page(a, false)
	if l.shared != nil {
		l.shared.Lock()
		defer l.shared.Unlock()
	}
	b := l.b[a&(pageSize-1):]
	switch n {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(binary.LittleEndian.Uint16(b))
	case 4:
		return uint64(binary.LittleEndian.Uint32(b))
	}
	return binary.LittleEndian.Uint64(b)
}

func (m *memory) store(a uint64, n uint64, v uint64) {
	if a&(pageSize-1)+n > pageSize {
		m.page(a+n-1, true)
		for i := range n {
			m.store(a+i, 1, v>>(8*i))
		}
		return
	}
	l := m.page(a, true)
	if l.shared != nil {
		l.shared.Lock()
		defer l.shared.Unlock()
	}
	b := l.b[a&(pageSize-1):]
	switch n {
	case 1:
		b[0] = byte(v)
	case 2:
		binary.LittleEndian.PutUint16(b, uint16(v))
	case 4:
		binary.LittleEndian.PutUint32(b, uint32(v))
	default:
		binary.LittleEndian.PutUint64(b, v)
	}
}

func (m *memory) l64(a uint64) uint64 {
	if p := m.look(a); p != nil && a&(pageSize-1) <= pageSize-8 {
		return binary.LittleEndian.Uint64(p[a&(pageSize-1):])
	}
	return m.load(a, 8)
}

func (m *memory) s64(a, v uint64) {
	if p := m.edit(a); p != nil && a&(pageSize-1) <= pageSize-8 {
		binary.LittleEndian.PutUint64(p[a&(pageSize-1):], v)
		return
	}
	m.store(a, 8, v)
}

func (m *memory) s32(a uint64, v int64) { m.store(a, 4, uint64(v)) }
func (m *memory) l32(a uint64) int64    { return int64(int32(m.load(a, 4))) }

// work counts what one call of the library goes over, which may be all there is, in bytes.
func (m *memory) work(n int) {
	if m.toil += n; (m.toil >= 1<<20 || budget.Tight()) && m.rest != nil {
		m.toil = 0
		m.rest()
	}
}

func (m *memory) trod() { m.work(pageSize) }

// each goes over n bytes page by page.
func (m *memory) each(a, n uint64, write bool, f func(b []byte) bool) {
	for n > 0 {
		at := a & (pageSize - 1)
		k := min(n, pageSize-at)
		m.work(int(k) + 64)
		l := m.page(a, write)
		on := false
		if l.shared != nil {
			func() {
				l.shared.Lock()
				defer l.shared.Unlock()
				on = f(l.b[at : at+k])
			}()
		} else {
			on = f(l.b[at : at+k])
		}
		if !on {
			return
		}
		a, n = a+k, n-k
	}
}

// read copies n bytes out, for the rest of a call of the library. Memory that was never touched costs nothing, so a program can
// name a terabyte of it.
func (m *memory) read(a, n uint64) []byte {
	b := m.buffer(n)[:0]
	m.each(a, n, false, func(p []byte) bool { b = append(b, p...); return true })
	return b
}

// slab is what is at a, up to the end of the page or for n bytes: a copy, if other processes may change it.
func (m *memory) slab(a, n uint64) []byte {
	at := a & (pageSize - 1)
	n = min(n, pageSize-at)
	if p := m.look(a); p != nil {
		return p[at : at+n]
	}
	l := m.page(a, false)
	if l.shared == nil {
		return l.b[at : at+n]
	}
	l.shared.Lock()
	defer l.shared.Unlock()
	return append([]byte(nil), l.b[at:at+n]...)
}

func (m *memory) write(a uint64, s []byte) {
	m.each(a, uint64(len(s)), true, func(p []byte) bool { s = s[copy(p, s):]; return true })
}

func (m *memory) fill(a, n uint64, c byte) {
	for ; n >= pageSize && a%pageSize == 0; a, n = a+pageSize, n-pageSize { // whole pages of one value are one page
		if m.trod(); m.area(a) == nil || m.area(a).shared || m.area(a).prot&2 == 0 {
			break
		}
		p := a / pageSize
		if _, there := m.pages[p]; !there && c == 0 {
			continue
		} else if !there {
			m.purse.take(evenSize + pageEntry)
		}
		if m.even[c] == nil {
			m.even[c] = m.fresh()
			for i := range m.even[c] {
				m.even[c][i] = c
			}
		}
		if l, there := m.pages[p]; there {
			m.purse.give(m.size(l))
			m.purse.take(evenSize + pageEntry)
		}
		m.pages[p] = leaf{b: m.even[c], cow: true}
		if m.wr[p&63].n == p|here {
			m.wr[p&63] = entry{}
		}
		if m.rd[p&63].n == p|here {
			m.rd[p&63] = entry{}
		}
	}
	m.each(a, n, true, func(p []byte) bool {
		if c == 0 {
			clear(p)
			return true
		}
		for i := range p {
			p[i] = c
		}
		return true
	})
}

func (m *memory) copy(to, from, n uint64) {
	if n == 0 || to == from {
		return
	}
	if n <= pageSize {
		var small [256]byte
		b := small[:0]
		if n > 256 {
			b = m.buffer(n)[:0]
		}
		m.each(from, n, false, func(p []byte) bool { b = append(b, p...); return true })
		m.write(to, b)
		return
	}
	const part = 32 << 10
	was := m.lent                 // it may be terabytes, a piece at a time
	if to > from && to < from+n { // from the end, since they overlap
		for n > 0 {
			k := min(n, part)
			n -= k
			m.write(to+n, m.read(from+n, k))
			m.settleTo(was)
		}
		return
	}
	for at := uint64(0); at < n; at += part {
		k := min(n-at, part)
		m.write(to+at, m.read(from+at, k))
		m.settleTo(was)
	}
}

// length is strlen, or most if there is no end before.
func (m *memory) length(a, most uint64) uint64 {
	n := uint64(0)
	for n < most {
		b := m.slab(a+n, most-n)
		i := bytes.IndexByte(b, 0)
		if i >= 0 {
			m.work(i + 32)
			return n + uint64(i)
		}
		m.work(len(b) + 32)
		n += uint64(len(b))
	}
	return n
}

// text makes a string of n bytes, for the rest of a call of the library.
func (m *memory) text(a, n uint64) string {
	if n > maxOnce {
		panic(outOfMemory{})
	}
	if p := m.look(a); p != nil && a&(pageSize-1)+n <= pageSize { // most are short
		m.work(int(n) + 32)
		return string(p[a&(pageSize-1):][:n])
	}
	m.lend(int(n))
	var b strings.Builder
	b.Grow(int(n))
	m.each(a, n, false, func(p []byte) bool { b.Write(p); return true })
	return b.String()
}

func (m *memory) str(a uint64) string { return m.text(a, m.length(a, all)) }

func (m *memory) puts(a uint64, s string) {
	for ; len(s) > piece; a, s = a+piece, s[piece:] {
		m.write(a, []byte(s[:piece]))
	}
	m.write(a, []byte(s))
	m.store(a+uint64(len(s)), 1, 0)
}

// name reads a text of which more than a path can have makes no difference.
func (m *memory) name(a uint64) string { return m.text(a, m.length(a, maxName+1)) }

// settleTo gives back what was lent since it was that much.
func (m *memory) settleTo(was int) {
	if m.lent > was {
		m.purse.give(m.lent - was)
		m.lent = was
	}
}

// copied is the memory of a child.
func (m *memory) copied() memory {
	c := memory{pages: make(map[uint64]leaf, len(m.pages)), even: m.even}
	for n, l := range m.pages {
		l.cow = true
		m.pages[n] = l
		c.pages[n] = l
	}
	for _, a := range m.areas {
		b := *a
		c.areas = append(c.areas, &b)
	}
	m.forget()
	return c
}

// weight is what the memory takes. A child pays for all that it has from its parent as well, which may end before it.
func (m *memory) weight() int {
	n := areaSize * len(m.areas)
	for _, l := range m.pages {
		n += m.size(l)
	}
	return n
}
