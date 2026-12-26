package vfs

import (
	"cmp"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Homes keeps an overlay for each source, dropping the least recently used when there are too many or when all of them
// together hold too much.
type Homes struct {
	base  *Tree
	max   int
	total atomic.Int64
	limit atomic.Int64
	in    *Homes // what these hold counts towards its limit too, if any
	mu    sync.Mutex
	m     map[string]*Overlay

	keeper Keeper // nil: nothing outlives the process

	// OnKeys, if set, is told of every change to a file that says whose SSH keys or passwords are let in, whichever service
	// or command made it: the key of the overlay, the path, and what the file holds now. It is called without locks held.
	OnKeys func(key, path string, data []byte)
	// Mark, if set, gives the overlay for a key the mark of what is made for it: see Maker.
	Mark func(key string) uint64
}

// DefaultTotal is how much memory all of a Homes' overlays may hold.
const DefaultTotal = 256 << 20

// NewHomes keeps at most n overlays over base, and at most DefaultTotal bytes in them.
func NewHomes(base *Tree, n int) *Homes {
	h := &Homes{base: base, max: n, m: map[string]*Overlay{}}
	h.limit.Store(DefaultTotal)
	return h
}

// Base is what all the overlays lie over.
func (h *Homes) Base() *Tree { return h.base }

// Limit changes how many bytes the overlays may hold together.
func (h *Homes) Limit(bytes int64) { h.limit.Store(bytes) }

// Within makes what the overlays hold count towards the limit of other too, whose own give way to them. It is called
// before there are any.
func (h *Homes) Within(other *Homes) { h.in = other }

func (h *Homes) add(n int64) {
	for ; h != nil; h = h.in {
		h.total.Add(n)
	}
}

// Bytes is how much memory the overlays hold.
func (h *Homes) Bytes() int64 { return h.total.Load() }

// For returns the overlay for key, usually a source address.
func (h *Homes) For(key string) *Overlay {
	h.mu.Lock()
	o := h.m[key]
	var old *Overlay
	var k string
	if o == nil {
		if len(h.m) >= h.max {
			if k, old = h.oldest(nil, -1); old != nil {
				delete(h.m, k)
			}
		}
		o = NewOverlay(h.base, DefaultLimits)
		o.homes, o.key = h, key
		if h.Mark != nil {
			o.mark = h.Mark(key)
		}
		h.restore(key, o)
		h.m[key] = o
	} else if o.away.CompareAndSwap(true, false) {
		h.restore(key, o)
	}
	o.used.Store(time.Now().UnixNano())
	h.mu.Unlock()
	if old != nil {
		h.save(k, old)
		old.retire()
	}
	return o
}

// Loaded is the overlay for key if it is in memory, or nil.
func (h *Homes) Loaded(key string) *Overlay {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.m[key]; o != nil && !o.away.Load() {
		return o
	}
	return nil
}

// oldest finds the overlay that has gone longest without use, other than not, among those that hold more than least.
func (h *Homes) oldest(not *Overlay, least int64) (key string, o *Overlay) {
	first := int64(math.MaxInt64)
	for k, x := range h.m {
		if u := x.used.Load(); x != not && u < first && x.Bytes() > least {
			first, key, o = u, k, x
		}
	}
	return key, o
}

// small is what an overlay may hold and still be put away as it is.
const small = 1 << 20

// settle makes overlays give up what they hold, the least recently used first, until the total is within the limit. One
// that holds much loses its big files for good: to put them away and bring them back at each command, for hundreds of
// sources, would take all of the processor. One that holds little is emptied, and read back when it is next asked for.
// The one just written to is left alone: its own limit bounds it. No overlay may be locked by the caller.
func (h *Homes) settle(not *Overlay) {
	if h.in != nil {
		defer h.in.settle(not)
	}
	for h.total.Load() > h.limit.Load() {
		h.mu.Lock()
		k, o := h.oldest(not, small)
		if o == nil {
			k, o = h.oldest(not, 0)
		}
		h.mu.Unlock()
		if o == nil {
			return
		}
		if o.trim(small) {
			continue
		}
		h.save(k, o)
		o.mu.Lock()
		tell := o.handOver()
		o.empty()
		o.mu.Unlock()
		tell()
		o.away.Store(h.keeper != nil)
	}
}

// retire empties an overlay that no new session will find. A session that still has it may go on, with little room.
func (o *Overlay) retire() {
	o.mu.Lock()
	tell := o.handOver()
	o.empty()
	o.homes = nil
	o.lim.Bytes = min(o.lim.Bytes, 1<<20)
	o.mu.Unlock()
	tell()
}

// trim removes the biggest of the visitor's own files until most bytes are left, and reports whether it removed any.
func (o *Overlay) trim(most int64) bool {
	o.mu.Lock()
	names := map[*inode][]string{}
	var big []*inode
	if o.bytes > most {
		for p, f := range o.files {
			if f != nil && f.held > 64<<10 && o.base.nodes[p] == nil {
				if names[f] == nil {
					big = append(big, f)
				}
				names[f] = append(names[f], p)
			}
		}
	}
	slices.SortFunc(big, func(a, b *inode) int { return cmp.Compare(b.held, a.held) })
	did := false
	for _, f := range big {
		if o.bytes <= most {
			break
		}
		for _, p := range names[f] {
			o.drop(p)
		}
		did = true
	}
	tell := o.lostNow()
	o.mu.Unlock()
	tell()
	return did
}
