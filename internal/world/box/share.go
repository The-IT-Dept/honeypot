package box

import (
	"hash/maphash"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Every machine has a copy of what it mounts from the file server, so that reading it costs nothing. What a source
// writes to one of them is carried to the file server, and from there to the others, when it next does something there.

// carried is what has changed in the exports, by path on the file server: the number of the change. It is kept with the
// machine that visitors reach first.
type carried struct {
	N  int
	At map[string]int
}

const maxCarried = 2000

// seen says up to which change a machine has what is at a mount point.
type seen map[string]int

// link is a directory of the file server's on another machine.
type link struct{ at, of string }

// shareLocks let one source's changes be carried at a time, and hardly ever have another wait for that.
var (
	shareLocks [64]sync.Mutex
	shareSeed  = maphash.MakeSeed()
)

// links are those of a machine, with what the source has mounted and unmounted.
func links(d svc.Deps, o *vfs.Overlay) (l []link) {
	var st MountState
	Load(o, "mounts", &st)
	for _, x := range append(world.Mounts(d.Machine), st.Added...) {
		_, dir, ok := strings.Cut(x.Source, ":")
		if ok && strings.HasPrefix(x.FS, "nfs") && !slices.Contains(st.Gone, x.Target) {
			l = append(l, link{x.Target, path.Clean("/" + dir)})
		}
	}
	return l
}

func below(p, dir string) (rest string, ok bool) {
	rest, ok = strings.CutPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	return rest, ok && rest != ""
}

// Shared brings the directories that d's machine has from the file server up to date for src. With all, what was written
// here is carried away too, although nobody else has asked for it.
func Shared(d svc.Deps, src netip.Addr, all bool) {
	d = Outside(d)
	if d.Homes == nil || d.Machine == nil {
		return
	}
	main, key := Home(d), shell.HomeKey(src)
	if main.Machine == nil || main.Homes == nil {
		return
	}
	server, mine := d.Machine.Role == "storage", d.Homes.For(key)
	here := links(d, mine)
	watch(mine, here, server)
	if len(here) == 0 && !server {
		return
	}
	type side struct {
		o *vfs.Overlay
		l []link // none on the file server
	}
	var others []side
	for _, x := range known(main) {
		if o := x.Homes.Loaded(key); o != nil && x.Homes != d.Homes && !o.Unmoved() {
			others = append(others, side{o, links(x, o)})
		}
	}
	var n int
	var had seen
	Load(main.Homes.For(key), "exports.n", &n)
	Load(mine, "nfs", &had)
	behind := func(l link) bool { return had[l.at] < n }
	if len(others) == 0 && (server || !slices.ContainsFunc(here, behind)) && (server || !all || mine.Unmoved()) {
		return
	}
	store := Peer(d, world.Peers(main.Machine)[world.Storage].IP)
	if store == nil {
		return
	}
	turn := &shareLocks[maphash.String(shareSeed, key)%uint64(len(shareLocks))]
	turn.Lock()
	defer turn.Unlock()
	record, there := main.Homes.For(key), store.Homes.For(key)
	var c carried
	if Load(record, "exports", &c); c.At == nil {
		c.At = map[string]int{}
	}
	was := c.N
	files := func(o *vfs.Overlay) *vfs.FS { f := o.As(0, 0); f.Quiet = true; return f }
	note := func(p string) { c.N++; c.At[p] = c.N }
	carry := func(from *vfs.Overlay, l []link) {
		for _, p := range from.Moved() {
			for _, x := range l {
				if rest, ok := below(p, x.at); ok {
					same(files(there), path.Join(x.of, rest), files(from), p)
					note(path.Join(x.of, rest))
				}
			}
			if l == nil {
				note(p)
			}
		}
	}
	if there != mine {
		carry(there, nil)
	}
	for _, x := range others {
		if x.o != there {
			carry(x.o, x.l)
		}
	}
	if !server {
		carry(mine, here) // last, for this is where he is
	} else {
		carry(mine, nil)
	}
	for p, at := range c.At {
		if at <= c.N-maxCarried {
			delete(c.At, p)
		}
	}
	if had == nil {
		had = seen{}
	}
	for _, x := range here {
		var l []string
		for p, at := range c.At {
			if _, ok := below(p, x.of); ok && at > had[x.at] {
				l = append(l, p)
			}
		}
		slices.Sort(l)
		for _, p := range l {
			rest, _ := below(p, x.of)
			same(files(mine), path.Join(x.at, rest), files(there), p)
		}
		had[x.at] = c.N
	}
	if len(here) > 0 {
		Store(mine, "nfs", had)
	}
	if c.N != was {
		Store(record, "exports", c)
		Store(record, "exports.n", c.N)
	}
}

// Mounted notes that a directory of the file server's has just been put at a mount point as it is now.
func Mounted(d svc.Deps, src netip.Addr, at string) {
	var n int
	var had seen
	o := Outside(d).Homes.For(shell.HomeKey(src))
	Load(Home(d).Homes.For(shell.HomeKey(src)), "exports.n", &n)
	if Load(o, "nfs", &had); had == nil {
		had = seen{}
	}
	had[at] = n
	Store(o, "nfs", had)
	watch(o, append(links(Outside(d), o), link{at: at}), false)
}

// Remounted has what is always mounted at a directory be there again after it was not.
func Remounted(d svc.Deps, src netip.Addr, at string) {
	o := Outside(d).Homes.For(shell.HomeKey(src))
	o.Forget(at)
	var had seen
	Load(o, "nfs", &had)
	delete(had, at)
	Store(o, "nfs", had)
}

// unshare is what a restart does to the mounts of a source: its own are gone and the others back.
func unshare(d svc.Deps, src netip.Addr, o *vfs.Overlay) {
	mine := links(d, o)
	var usual []string
	for _, x := range world.Mounts(d.Machine) {
		if !strings.HasPrefix(x.FS, "nfs") {
			continue
		}
		usual = append(usual, x.Target)
		if !slices.ContainsFunc(mine, func(l link) bool { return l.at == x.Target }) {
			Remounted(d, src, x.Target)
		}
	}
	for _, x := range mine {
		if !slices.Contains(usual, x.at) {
			Shared(d, src, true)
			o.As(0, 0).Unshow(x.at)
		}
	}
}

// same makes the file at p what the one at q of another machine is, or takes it away if that is gone.
func same(f *vfs.FS, p string, from *vfs.FS, q string) {
	i, err := from.Lstat(q)
	mine, none := f.Lstat(p)
	switch {
	case err != nil:
		_ = f.RemoveAll(p)
		return
	case none == nil && mine.Node == i.Node:
		return
	case none == nil && mine.Mode.Type() != i.Mode.Type():
		_ = f.RemoveAll(p)
	}
	Put(f, p, i)
}

// watch has the changes to what others have too remembered.
func watch(o *vfs.Overlay, l []link, server bool) {
	var dirs []string
	if server {
		dirs = []string{"/export"}
	}
	for _, x := range l {
		dirs = append(dirs, x.at)
	}
	o.Watch(dirs...)
}

// known are the machines of the site that somebody has been to, and the first.
func known(main svc.Deps) []svc.Deps {
	peers.Lock()
	defer peers.Unlock()
	l := []svc.Deps{main}
	for k, p := range peers.m {
		if k.main == main.Homes && p.ready {
			l = append(l, p.deps)
		}
	}
	return l
}
