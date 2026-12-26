package vfs

import (
	"bytes"
	"hash/fnv"
	"hash/maphash"
	"slices"
	"strings"
)

// The overlay notes which files the writes of a visitor have made, so that each can be recorded once, when it is whole.
// Bots send programs a few hundred bytes at a time with "printf … >> file": what matters is the file at the end, not
// each stage of it. And they delete what they brought in the same breath, so a file is handed over before it goes.

// Written is a file with content that a visitor gave it.
type Written struct {
	Path string
	*Node
}

// entry is a file that nobody has recorded yet.
type entry struct {
	path  string
	lines int  // that have passed since it changed
	ready bool // it was given a mode or a new name: whoever did that thinks it is whole
	tell  func(Written)
}

// loss is a file that is gone, and who wants to know.
type loss struct {
	Written
	tell func(Written)
}

// When says how much a call of Settled takes.
type When int

// A Line has been run; the visit is at its End; or only what is Ready now.
const (
	Ready When = iota
	Line
	End
)

// Unsettled reports whether Settled has anything left to give for by.
func (o *Overlay) Unsettled(by any) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.fresh[by]) > 0
}

// Settled returns the files that by wrote and has finished with, by path, and does not return them again until they
// change. That is so when a whole line went by without a change, or when it was given a mode or another name.
func (o *Overlay) Settled(by any, when When) []Written {
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.fresh[by]
	var out []Written
	for f, e := range l {
		if when == Line {
			e.lines++
		}
		if when != End && e.lines < 2 && !e.ready {
			continue
		}
		delete(l, f)
		f.told = digestOf(f.n)
		out = append(out, Written{e.path, f.n})
	}
	if len(l) == 0 {
		delete(o.fresh, by)
	}
	slices.SortFunc(out, func(a, b Written) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Recorded says that the content of the file at a clean path needs no more recording: the caller has done it.
func (o *Overlay) Recorded(p string) {
	o.hold()
	defer o.mu.Unlock()
	if f := o.files[p]; f != nil {
		o.forget(f)
		f.told = digestOf(f.n)
	}
}

// digest tells when the same content is written again, as editors do.
type digest struct {
	n int
	h uint64
}

var seed = maphash.MakeSeed()

func digestOf(n *Node) digest {
	return digest{len(n.Data) + len(n.Tail()), maphash.Bytes(seed, n.Data) ^ maphash.Bytes(seed, n.Tail())<<1}
}

func (o *Overlay) forget(f *inode) *entry {
	e := o.fresh[f.by][f]
	if e == nil {
		return nil
	}
	if delete(o.fresh[f.by], f); len(o.fresh[f.by]) == 0 {
		delete(o.fresh, f.by)
	}
	return e
}

// wrote notes that by gave f its content. A nil by is the machine itself.
func (o *Overlay) wrote(p string, f *inode, by any) {
	o.forget(f)
	f.by = by
	size := len(f.n.Data) + len(f.n.Tail())
	if by == nil || !f.n.Mode.IsRegular() || size == 0 || size == f.told.n && digestOf(f.n) == f.told {
		return
	}
	if o.fresh == nil {
		o.fresh = map[any]map[*inode]*entry{}
	}
	if o.fresh[by] == nil {
		o.fresh[by] = map[*inode]*entry{}
	}
	o.fresh[by][f] = &entry{path: p, tell: o.tell}
}

// rested marks f, which is at p now, as whole.
func (o *Overlay) rested(p string, f *inode) {
	if e := o.fresh[f.by][f]; e != nil {
		e.path, e.ready = p, true
	}
}

// lose hands over f's content if nobody has recorded it and next, if there is one, does not go on from it.
func (o *Overlay) lose(f *inode, next *Node) {
	e := o.fresh[f.by][f]
	if e == nil || next != nil && (o.grows || bytes.HasPrefix(next.Data, f.n.Data)) {
		return
	}
	o.lost = append(o.lost, loss{Written{e.path, f.n}, e.tell})
	o.forget(f)
}

// handOver gives up all that nobody has recorded, since the overlay is about to be emptied. Call what it returns once
// the lock is free.
func (o *Overlay) handOver() (tell func()) {
	for _, l := range o.fresh {
		for f, e := range l {
			o.lost = append(o.lost, loss{Written{e.path, f.n}, e.tell})
		}
	}
	o.fresh = nil
	return o.lostNow()
}

// lostNow takes the list of what is gone. Call what it returns once the lock is free.
func (o *Overlay) lostNow() (tell func()) {
	lost := o.lost
	o.lost = nil
	return func() {
		for _, x := range lost {
			if x.tell != nil {
				x.tell(x.Written)
			}
		}
	}
}

// maxNews is how many lines an overlay remembers having told of.
const maxNews = 8192

// News returns the lines of data, what the file at a clean path holds now, that the machine did not have there itself
// and that News has not returned before.
func (o *Overlay) News(p string, data []byte) (out [][]byte) {
	had := map[string]int{} // a line that is there once more than it was is one of somebody's own
	if n := o.Original(p); n != nil {
		for l := range bytes.Lines(n.Data) {
			had[string(bytes.TrimSpace(l))]++
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.told == nil || len(o.told) > maxNews {
		o.told = map[uint64]struct{}{}
	}
	for l := range bytes.Lines(data) {
		l = bytes.TrimSpace(l)
		if had[string(l)]--; len(l) == 0 || had[string(l)] >= 0 {
			continue
		}
		h := fnv.New64a()
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(l)
		if _, ok := o.told[h.Sum64()]; !ok {
			o.told[h.Sum64()] = struct{}{}
			out = append(out, l)
		}
	}
	return out
}
