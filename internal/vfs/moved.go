package vfs

import (
	"slices"
	"sort"
	"strings"
)

// maxMoved is how many changes to a shared directory are remembered until they are asked for.
const maxMoved = 2000

// Watch has the changes below these directories kept for Moved, and those below others no longer. They are such as a
// network mount shows, whose files other machines have too.
func (o *Overlay) Watch(dirs ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !slices.Equal(o.watch, dirs) {
		o.watch = slices.Clone(dirs)
	}
}

// news remembers a change at p. The caller holds mu.
func (o *Overlay) news(p string) {
	if o.quiet || len(o.watch) == 0 || len(o.moved) >= maxMoved || !slices.ContainsFunc(o.watch, func(d string) bool { return strings.HasPrefix(p, d) && len(p) > len(d) && p[len(d)] == '/' }) {
		return
	}
	o.remember(p)
}

// remember counts what it keeps as memory of the source's: a file that is made and removed leaves its name here.
func (o *Overlay) remember(p string) {
	if o.moved == nil {
		o.moved = map[string]struct{}{}
	}
	if _, ok := o.moved[p]; !ok {
		o.moved[p] = struct{}{}
		o.charge(entryCost + int64(len(p)))
	}
}

// Unmoved reports whether Moved has nothing to say.
func (o *Overlay) Unmoved() bool { o.know(); defer o.mu.RUnlock(); return len(o.moved) == 0 }

// Moved hands over the paths below the watched directories at which something has changed or gone since it was last asked,
// a directory before what is in it.
func (o *Overlay) Moved() []string {
	if o.Unmoved() {
		return nil
	}
	o.write()
	defer o.mu.Unlock()
	l := make([]string, 0, len(o.moved))
	for p := range o.moved {
		l = append(l, p)
		o.charge(-entryCost - int64(len(p)))
	}
	o.moved = nil
	sort.Strings(l)
	return l
}
