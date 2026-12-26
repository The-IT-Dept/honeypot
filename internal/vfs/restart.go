package vfs

import (
	"path"
	"sort"
	"strings"
	"time"
)

// MaxState is how many bytes State keeps under one key, and maxStates how many keys.
const (
	MaxState  = 256 << 10
	maxStates = 64
)

// State is what the visitor did to the machine that is not a file, such as the containers it stopped: whatever a
// package stored under key, or nil. It is kept beside the files, where ls would show it, and lasts as long as they do.
// The caller must not change it.
func (o *Overlay) State(key string) []byte {
	o.know()
	defer o.mu.RUnlock()
	return o.state[key]
}

// SetState keeps b under key; nil forgets it.
func (o *Overlay) SetState(key string, b []byte) {
	o.write()
	defer o.mu.Unlock()
	old, had := o.state[key]
	switch {
	case len(b) > MaxState || b != nil && !had && len(o.state) >= maxStates:
		return
	case b == nil:
		delete(o.state, key)
	case o.state == nil:
		o.state = map[string][]byte{}
		fallthrough
	default:
		o.state[key] = b
	}
	o.used.Store(time.Now().UnixNano())
	o.charge(int64(len(b) - len(old)))
}

// Restart is what starting the machine again at boot does to the files: what was in memory or in /tmp is gone, and what
// the machine makes there is back. States named in lost are forgotten too. It went down at down, a little before unless it was
// turned off.
func (o *Overlay) Restart(down, boot time.Time, lost ...string) {
	for _, k := range lost {
		o.SetState(k, nil)
	}
	o.write()
	var gone []string
	for p := range o.files {
		if volatile(p) {
			gone = append(gone, p)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(gone))) // what is in a directory before it
	for _, p := range gone {
		o.reset(p)
	}
	o.down, o.boot = down, boot
	tell := o.lostNow()
	o.mu.Unlock()
	tell()
}

// reset has a file be as it came with the machine. The caller holds mu, and has done it with what is in a directory.
func (o *Overlay) reset(p string) {
	o.drop(p)
	if o.base().nodes[p] == nil {
		return
	}
	o.charge(-entryCost - int64(len(p)))
	delete(o.files, p)
	dir := path.Dir(p)
	if delete(o.kids[dir], path.Base(p)); len(o.kids[dir]) == 0 {
		delete(o.kids, dir)
	}
}

// Restarted is when Restart said that the machine went down and was started, or zero.
func (o *Overlay) Restarted() (down, boot time.Time) {
	o.know()
	defer o.mu.RUnlock()
	return o.down, o.boot
}

// Restarted is Overlay.Restarted for the source called key, if its files are at hand.
func (h *Homes) Restarted(key string) (down, boot time.Time) {
	h.mu.Lock()
	o := h.m[key]
	h.mu.Unlock()
	if o == nil {
		return down, boot
	}
	return o.Restarted()
}

// volatile reports whether a file does not survive a restart.
func volatile(p string) bool {
	m := Mount(p)
	return memory(m) && p != m || m == "/proc" || m == "/sys" || strings.HasPrefix(p, "/tmp/")
}

// now is a node as it is since the machine was started again.
func (o *Overlay) now(p string, n *Node) *Node {
	if o.boot.IsZero() || n == nil || n.more().Again == nil && (!volatile(p) || n != o.base().nodes[p]) {
		return n
	}
	c := *n
	if again := n.more().Again; again != nil {
		down, boot := o.down, o.boot
		c.Gen = func(now time.Time) []byte { return again(down, boot, now) }
		if Mount(p) == "/" && n.Gen == nil {
			c.Size, c.MTime = Measured, boot
		}
	}
	if volatile(p) {
		c.MTime = o.boot
	}
	return &c
}

// Derive has a file that the machine writes itself say what f makes of what it would say for everybody: a log in which
// the visitor is too. A file that somebody has changed since, or removed, is left alone: then it reports false. f must
// not use the overlay.
func (o *Overlay) Derive(p string, f func(was []byte) []byte) bool {
	return o.DeriveAt(p, time.Time{}, f)
}

// DeriveAt is Derive for a file that was last written at a time, unless that is zero.
func (o *Overlay) DeriveAt(p string, at time.Time, f func(was []byte) []byte) bool {
	o.hold()
	defer o.mu.Unlock()
	base, n := o.base().nodes[p], o.get(p)
	if base == nil || n == nil || n.Gen == nil && n != base && !n.more().derived {
		return false
	}
	c := *n
	c.Data, c.Size = nil, Measured
	if !at.IsZero() {
		c.MTime = at
	}
	c.Gen = func(now time.Time) []byte {
		if base.Gen != nil {
			return f(base.Gen(now))
		}
		return f(base.Data)
	}
	c.with(func(m *More) {
		m.derived = true
		if again := base.more().Again; again != nil {
			m.Again = func(down, boot, now time.Time) []byte { return f(again(down, boot, now)) }
		}
	})
	x := o.own(p)
	x.n = &c
	return true
}
