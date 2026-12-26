package vfs

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// The files of somebody who is gone need not be in memory: they are in the state directory anyway, so what is there can
// stand for them until he, or anything that runs for him, looks at one again. He cannot tell, except by the wait.

// idleAfter is how long nobody must have looked at an overlay for settle to put it away. Much sooner, and one of hundreds
// that take turns would always be on its way.
const idleAfter = time.Minute

// littleState is how much an overlay may have of State for that to stay in memory. It is asked for more often than files.
const littleState = 16 << 10

// stays reports whether a file remains in memory when its overlay is put away, since it cannot be written down as it is:
// it is made whenever it is read, or it is another machine's.
func (f *inode) stays() bool { return f != nil && (f.far || f.n.Gen != nil || f.n.more().derived) }

// Rest puts away what nobody has looked at for idle, of these overlays and of those within, until all of them hold no more
// than most. Who has held most for longest goes first. It returns how many bytes are gone from memory.
func (h *Homes) Rest(idle time.Duration, most int64) int64 { return h.rest(nil, idle, most) }

// Lie lets go of the trees that can be made again and that nobody has looked at for idle, of those within too, and
// returns how many files were in them.
func (h *Homes) Lie(idle time.Duration) (files int) {
	files = h.lie(idle)
	for _, x := range h.within() {
		files += x.Lie(idle)
	}
	return files
}

func (h *Homes) within() (l []*Homes) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.of {
		if x := p.Value(); x != nil {
			l = append(l, x)
		}
	}
	return l
}

func (h *Homes) rest(not *Overlay, idle time.Duration, most int64) (freed int64) {
	type one struct {
		h     *Homes
		key   string
		o     *Overlay
		n     int64
		score float64
	}
	var l []one
	now := time.Now()
	add := func(h *Homes) {
		if h.keeper == nil {
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		for k, o := range h.m {
			if since := now.Sub(time.Unix(0, o.used.Load())); o != not && since >= idle && !o.away.Load() {
				n := o.Bytes()
				l = append(l, one{h, k, o, n, float64(n+1) * (since.Seconds() + 1)})
			}
		}
	}
	if h.total.Load() <= most {
		return 0
	}
	add(h)
	for _, x := range h.within() {
		add(x)
	}
	slices.SortFunc(l, func(a, b one) int { return cmp.Compare(b.score, a.score) })
	for _, x := range l {
		if h.total.Load() <= most {
			break
		}
		if x.h.sleep(x.key, x.o) {
			freed += x.n - x.o.Bytes()
		}
	}
	return freed
}

func (h *Homes) lie(idle time.Duration) int {
	t := h.base.Load()
	if h.again == nil || t == nil || time.Since(time.Unix(0, h.asked.Load())) < idle {
		return 0
	}
	h.mu.Lock()
	all := maps.Clone(h.m)
	h.mu.Unlock()
	for _, o := range all {
		if time.Since(time.Unix(0, o.used.Load())) < idle {
			return 0
		}
	}
	for k, o := range all {
		if !o.away.Load() && !h.sleep(k, o) {
			return 0
		}
	}
	h.base.Store(nil)
	h.mu.Lock()
	all = maps.Clone(h.m)
	h.mu.Unlock()
	for _, o := range all { // whoever has asked for a file as it came has it again: all are to have the same one
		o.mu.Lock()
		o.tree.Store(nil)
		o.mu.Unlock()
	}
	return t.Len()
}

// sleep puts away one overlay, and reports whether it did.
func (h *Homes) sleep(key string, o *Overlay) bool {
	rev := o.rev.Load()
	if o.away.Load() || !h.save(key, o, true) {
		return false
	}
	tell := o.putAway(rev, h.again != nil)
	if tell == nil {
		return false
	}
	tell()
	return true
}

// putAway forgets the files of an overlay that have been saved, and its tree if that can be made again. What it returns
// is to be called without the lock. It is nil if the overlay has changed since rev.
func (o *Overlay) putAway(rev uint64, tree bool) (tell func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.away.Load() || o.rev.Load() != rev || o.homes == nil { // somebody is there
		return nil
	}
	tell = o.handOver()
	files, state := o.files, int64(0)
	for _, v := range o.state {
		state += int64(len(v))
	}
	o.charge(-o.bytes)
	o.files, o.kids = map[string]*inode{}, map[string]map[string]struct{}{}
	if o.light = state <= littleState; o.light {
		o.charge(state)
	} else {
		o.state = nil
	}
	for p := range o.moved {
		o.charge(entryCost + int64(len(p)))
	}
	o.quiet = true
	seen := map[*inode]bool{}
	for p, f := range files {
		if !f.stays() {
			continue
		}
		if o.note(p, f); !seen[f] {
			seen[f] = true
			o.charge(f.held)
		}
	}
	o.quiet, o.slept = false, true
	if tree {
		o.tree.Store(nil)
	}
	o.away.Store(true)
	return tell
}

// wake has the files of an overlay that was put away be there again.
func (o *Overlay) wake() {
	if !o.away.Load() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.away.Load() {
		return
	}
	lim := o.lim
	o.lim.Bytes, o.lim.Nodes = lim.Bytes+lim.Bytes/2, lim.Nodes+lim.Nodes/2 // what it had fits again, however the sum is made
	o.quiet = true
	disk, mem := o.disk, o.mem
	o.from.fill(o.key, o)
	if o.slept { // it is still known which inode numbers have been given out
		o.disk, o.mem = disk, mem
	}
	if o.quiet, o.lim = false, lim; o.bytes > small {
		o.woke.Store(time.Now().UnixNano())
	}
	o.saved.Store(o.rev.Load())
	o.away.Store(false)
}
