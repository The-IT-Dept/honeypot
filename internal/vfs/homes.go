package vfs

import (
	"cmp"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"weak"
)

// Homes keeps an overlay for each source, dropping the least recently used when there are too many or when all of them
// together hold too much.
type Homes struct {
	base  atomic.Pointer[Tree] // nil while nobody uses it, if again can make it
	last  uint64               // its highest inode number
	asked atomic.Int64         // when it was last asked for, in Unix nanoseconds
	again func() *Tree         // see Remake
	build sync.Mutex           // held while it does
	max   int
	total atomic.Int64
	limit atomic.Int64
	in    *Homes                // what these hold counts towards its limit too, if any
	of    []weak.Pointer[Homes] // those within this one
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
	h := &Homes{last: base.last, max: n, m: map[string]*Overlay{}}
	h.base.Store(base)
	h.limit.Store(DefaultTotal)
	return h
}

// Base is what all the overlays lie over.
func (h *Homes) Base() *Tree {
	h.asked.Store(time.Now().UnixNano())
	if t := h.base.Load(); t != nil {
		return t
	}
	h.build.Lock()
	defer h.build.Unlock()
	if t := h.base.Load(); t != nil {
		return t
	}
	t := h.again()
	h.base.Store(t)
	return t
}

// Remake says how the base can be made once more just as it is, so that Lie may let go of it.
func (h *Homes) Remake(f func() *Tree) { h.again = f }

// Limit changes how many bytes the overlays may hold together.
func (h *Homes) Limit(bytes int64) { h.limit.Store(bytes) }

// Within makes what the overlays hold count towards the limit of other too, whose own give way to them. It is called
// before there are any.
func (h *Homes) Within(other *Homes) {
	h.in = other
	other.mu.Lock()
	defer other.mu.Unlock()
	other.of = append(slices.DeleteFunc(other.of, func(p weak.Pointer[Homes]) bool { return p.Value() == nil }), weak.Make(h))
}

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
			if k, old = h.oldest(nil, everyone); old != nil {
				delete(h.m, k)
			}
		}
		o = &Overlay{from: h, homes: h, key: key, lim: DefaultLimits}
		o.empty()
		if h.Mark != nil {
			o.mark = h.Mark(key)
		}
		o.away.Store(h.keeper != nil) // so that it is read when somebody looks, and others make room then
		h.m[key] = o
	}
	o.used.Store(time.Now().UnixNano())
	h.mu.Unlock()
	if old != nil {
		h.save(k, old, true)
		old.retire()
	}
	return o
}

// Loaded is the overlay for key if somebody has used it lately, or nil.
func (h *Homes) Loaded(key string) *Overlay {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[key]
}

// first is oldest for these overlays and those within.
func (h *Homes) first(not *Overlay, least int64) (key string, o *Overlay) {
	for _, x := range append(h.within(), h) {
		x.mu.Lock()
		k, y := x.oldest(not, least)
		x.mu.Unlock()
		if y != nil && (o == nil || y.used.Load() < o.used.Load()) {
			key, o = k, y
		}
	}
	return key, o
}

// everyone has oldest look at those that are put away too.
const everyone = -1

// oldest finds the overlay that has gone longest without use, other than not, among those that hold more than least.
func (h *Homes) oldest(not *Overlay, least int64) (key string, o *Overlay) {
	first := int64(math.MaxInt64)
	for k, x := range h.m {
		if u := x.used.Load(); x != not && u < first && (least == everyone || !x.away.Load() && x.Bytes() > least) {
			first, key, o = u, k, x
		}
	}
	return key, o
}

// tiny is what is not worth putting away: it is little more than what stays.
const tiny = 4 << 10

// maxBusy is how often settle may find somebody with few files in the middle of something before it leaves it at that.
const maxBusy = 16

// small is what an overlay may hold and still be put away as it is.
const small = 1 << 20

// settle makes overlays give up what they hold, those within too, until the total is within the limit. What nobody has
// looked at for a while is put away as it is. If that is not enough the least recently used go too, but one who changes
// them at that moment, or was only just brought back, loses his big files for good: to put them away and bring them back at
// each command, for hundreds of sources, would take all of the processor. The one just written to is left alone: its own
// limit bounds it. No overlay may be locked by the caller.
func (h *Homes) settle(not *Overlay) {
	if h.in != nil {
		defer h.in.settle(not)
	}
	if h.total.Load() <= h.limit.Load() {
		return
	}
	h.rest(not, idleAfter, h.limit.Load())
	for busy := 0; h.total.Load() > h.limit.Load() && busy < maxBusy; {
		k, o := h.first(not, small)
		if o == nil {
			if k, o = h.first(not, tiny); o == nil {
				return
			}
		}
		if time.Since(time.Unix(0, o.woke.Load())) < idleAfter && o.trim(small) {
			continue
		}
		rev := o.rev.Load()
		if o.from.sleep(k, o) || o.trim(small) {
			continue
		}
		if o.rev.Load() != rev || o.away.Load() { // somebody else is at it, so another will do
			o.used.Store(time.Now().UnixNano())
			busy++
			continue
		}
		o.mu.Lock() // there is no room on the disk either
		tell := o.handOver()
		o.empty()
		o.light = false
		o.away.Store(o.from.keeper != nil)
		o.mu.Unlock()
		tell()
	}
}

// retire empties an overlay that no new session will find. A session that still has it may go on, with little room.
func (o *Overlay) retire() {
	o.mu.Lock()
	tell := o.handOver()
	o.empty()
	o.away.Store(false)
	o.homes = nil
	o.lim.Bytes = min(o.lim.Bytes, 1<<20)
	o.mu.Unlock()
	tell()
}

// trim removes the biggest of the visitor's own files until most bytes are left, and reports whether it removed any.
func (o *Overlay) trim(most int64) bool {
	o.mu.Lock()
	if o.away.Load() {
		o.mu.Unlock()
		return false
	}
	o.rev.Add(1)
	names := map[*inode][]string{}
	var big []*inode
	if o.bytes > most {
		for p, f := range o.files {
			if f != nil && f.held > 64<<10 && o.base().nodes[p] == nil {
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
