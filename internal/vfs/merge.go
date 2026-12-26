package vfs

import (
	"bytes"
	"path"
	"slices"
	"sort"
	"strings"
)

// Merge adds to o what from has changed and o has not, for two sources that turn out to be one party. Of a file that both
// have changed o keeps its own, but for lists of keys, jobs and accounts, which get the entries of the other. Nobody is
// told of it: it was recorded when it was made.
func (o *Overlay) Merge(from *Overlay) {
	if o == from {
		return
	}
	type change struct {
		p string
		f *inode
		n *Node
	}
	var l []change
	from.read()
	for p, f := range from.files {
		if f == nil {
			l = append(l, change{p, nil, nil})
		} else if !f.quiet && !f.n.more().derived {
			l = append(l, change{p, f, f.n})
		}
	}
	from.mu.RUnlock()
	sort.Slice(l, func(i, j int) bool { return l[i].p < l[j].p }) // a directory before what is in it

	o.write()
	defer o.mu.Unlock()
	made := map[*inode]*inode{}
	for _, c := range l {
		if m := Mount(c.p); m == "/proc" || m == "/sys" {
			continue
		}
		mine, changed := o.files[c.p]
		up := o.get(path.Dir(c.p))
		switch {
		case up == nil || !up.Mode.IsDir():
		case c.f == nil:
			if !changed && o.base().nodes[c.p] != nil && len(o.kids[c.p]) == 0 && o.room(1, 0) {
				o.note(c.p, nil)
			}
		case changed && mine == nil: // which o has removed
		case changed && !mine.quiet:
			if key := listed(c.p); key != nil && mine.n.Mode.IsRegular() && c.n.Mode.IsRegular() {
				o.extend(mine, missing(mine.n.Data, c.n.Data, key))
			}
		case made[c.f] != nil:
			made[c.f].names++
			o.note(c.p, made[c.f])
		case o.room(1, content(c.n)):
			f := &inode{n: c.n, names: 1, held: content(c.n)}
			o.note(c.p, f)
			o.charge(f.held)
			made[c.f] = f
		}
	}
}

// extend adds lines to a file that o holds. The caller holds the lock.
func (o *Overlay) extend(f *inode, more []byte) {
	if len(more) == 0 || !o.room(0, int64(len(more))) || f.n.Size > 0 {
		return
	}
	c := *f.n
	c.Data = slices.Concat(c.Data, more)
	c.with(func(m *More) { m.used = nil })
	f.n = &c
	f.held += int64(len(more))
	o.charge(int64(len(more)))
}

// listed gives what tells the lines of a file apart that is a list, or nil for any other file.
func listed(p string) func(line []byte) string {
	switch {
	case p == "/etc/passwd" || p == "/etc/shadow" || p == "/etc/group" || p == "/etc/gshadow":
		return func(l []byte) string { name, _, _ := bytes.Cut(l, []byte(":")); return string(name) }
	case strings.HasPrefix(path.Base(p), "authorized_keys") || strings.HasPrefix(p, "/var/spool/cron/"):
		return func(l []byte) string { return string(bytes.TrimSpace(l)) }
	}
	return nil
}

// missing are the lines of theirs that mine has none like.
func missing(mine, theirs []byte, key func([]byte) string) []byte {
	have := map[string]bool{"": true}
	for l := range bytes.Lines(mine) {
		have[key(l)] = true
	}
	var out []byte
	for l := range bytes.Lines(theirs) {
		if k := key(l); !have[k] {
			have[k] = true
			if len(out) == 0 && len(mine) > 0 && mine[len(mine)-1] != '\n' {
				out = append(out, '\n')
			}
			out = append(append(out, bytes.TrimRight(l, "\n")...), '\n')
		}
	}
	return out
}
