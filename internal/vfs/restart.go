package vfs

import (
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
func (o *Overlay) State(key string) []byte { o.mu.RLock(); defer o.mu.RUnlock(); return o.state[key] }

// SetState keeps b under key; nil forgets it.
func (o *Overlay) SetState(key string, b []byte) {
	o.mu.Lock()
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
// the machine makes there is back. States named in lost are forgotten too.
func (o *Overlay) Restart(boot time.Time, lost ...string) {
	for _, k := range lost {
		o.SetState(k, nil)
	}
	o.mu.Lock()
	var gone []string
	for p := range o.files {
		if volatile(p) {
			gone = append(gone, p)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(gone))) // what is in a directory before it
	for _, p := range gone {
		o.drop(p)
		if o.base.nodes[p] != nil { // it is as it was
			o.charge(-entryCost - int64(len(p)))
			delete(o.files, p)
			dir := p[:max(1, strings.LastIndexByte(p, '/'))]
			if delete(o.kids[dir], p[strings.LastIndexByte(p, '/')+1:]); len(o.kids[dir]) == 0 {
				delete(o.kids, dir)
			}
		}
	}
	o.boot = boot
	tell := o.lostNow()
	o.mu.Unlock()
	tell()
}

// Restarted is when Restart said that the machine was started, or zero.
func (o *Overlay) Restarted() time.Time { o.mu.RLock(); defer o.mu.RUnlock(); return o.boot }

// Restarted is Overlay.Restarted for the source called key, if its files are at hand.
func (h *Homes) Restarted(key string) time.Time {
	h.mu.Lock()
	o := h.m[key]
	h.mu.Unlock()
	if o == nil {
		return time.Time{}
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
	if o.boot.IsZero() || n == nil || n.Again == nil && (!volatile(p) || n != o.base.nodes[p]) {
		return n
	}
	c := *n
	if n.Again != nil {
		boot := o.boot
		c.Gen = func(now time.Time) []byte { return n.Again(boot, now) }
		if Mount(p) == "/" && n.Gen == nil {
			c.Size, c.MTime = Measured, boot
		}
	}
	if volatile(p) {
		c.MTime = o.boot
	}
	return &c
}
