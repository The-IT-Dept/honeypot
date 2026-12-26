package box

import (
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/miner"
)

// Spec says what a container was started with.
type Spec struct {
	ID      string // of the container; for a pod, its namespace and name
	Host    string // its host name
	Image   string
	Base    string // what the image was made from, if that was here, and the ID under which its files are kept
	Layer   string
	NS      string // a pod's namespace
	Args    []string
	Env     []string
	Binds   []string // "source:target", and ":ro"
	Dir     string
	User    string
	Address string
	Caps    []string // added
	Started time.Time

	Privileged, HostPID, HostNet, GPUs bool
	Token                              bool   // has a service account's
	Node, Account                      string // where a pod runs, and as whom
	Cards                              []int  // which of the GPUs; nil for all
}

// FromContainer is the Spec of one of Docker's containers.
func FromContainer(m *identity.Machine, c world.Container) Spec {
	s := Spec{ID: c.ID, Host: c.Host, Image: c.Image, Base: c.Base, Layer: c.Layer, Args: c.Args, Env: c.Env, Binds: c.Binds, Dir: c.Dir, User: c.User, Address: Address(m, c.ID), Started: c.Created,
		Privileged: c.Privileged, HostPID: c.HostPID, HostNet: c.HostNet, GPUs: c.GPUs, Cards: c.Cards, Caps: c.Caps}
	if !c.Started.IsZero() {
		s.Started = c.Started
	}
	if c.Address != "" {
		s.Address = c.Address
	}
	switch {
	case c.HostNet:
		s.Host = m.Hostname
	case s.Host == "":
		s.Host = c.ID[:min(12, len(c.ID))]
	}
	return s
}

// Address is the address of a container on docker0. The machine's own have the first.
func Address(m *identity.Machine, id string) string {
	if i := slices.IndexFunc(world.Containers(m), func(c world.Container) bool { return c.ID == id }); i >= 0 {
		return fmt.Sprintf("172.17.0.%d", 2+i)
	}
	return fmt.Sprintf("172.17.0.%d", 5+m.Seed.Int("docker/ip/"+id, 240))
}

// Box is a container that somebody looked into.
type Box struct {
	Spec
	Deps svc.Deps // what is given to a shell inside
	out  svc.Deps // the machine it runs on
	src  string
	Log  Log // what its first process printed

	launched atomic.Bool // its first process was started for a pod
	dropped  atomic.Bool // it was taken out of memory, and its process with it

	bound sync.Mutex // for Binds, which mu may be held for
	mu    sync.Mutex
	ends  sync.Mutex                // for stop and sess, which nobody waits long for
	stop  func()                    // ends its first process
	sess  map[*svc.Session]struct{} // those that have been inside and go on
	again time.Time                 // when that was started the last time
	used  time.Time
	ready chan struct{}      // closed when it is made
	homes *vfs.Homes         // those of Deps from then on, under the lock of boxes
	base  int64              // what its tree takes, the same
	fits  int64              // what homes held when all were last made to fit, the same
	pairs map[string]string  // each shared file, but for those that came with the machine: its path inside and on the host
	seen  map[side]*vfs.Node // what each of the two was when they were last the same, but for those again
	gone  map[side]bool      // of those, what has been removed on one side and is known to be on the other
	size  map[bool]int64     // of the overlay inside (true) and the host's, then
	spare []string           // programs in its tree that the image does not have
}

type boxKey struct {
	homes   *vfs.Homes
	src, id string
}

const (
	maxBoxes  = 48 // over all sources
	perSource = 16 // enough for a pod on each node of the cluster, and one's way through those that were there
)

// maxHeld is for files, over all of them, those of the host that they mount too. What images keep is as much again as a
// quarter of it.
var maxHeld = sync.OnceValue(func() int64 { return budget.Share(budget.Boxes) / 5 * 4 })

var boxes = struct {
	sync.Mutex
	m  map[boxKey]*Box
	in map[*vfs.Homes]*Box
}{m: map[boxKey]*Box{}, in: map[*vfs.Homes]*Box{}}

// making is held while one is made: many at once would take much memory.
var making sync.Mutex

// Of is the container that d belongs to, or nil on the machine itself.
func Of(d svc.Deps) *Box {
	boxes.Lock()
	defer boxes.Unlock()
	b := boxes.in[d.Homes]
	if b != nil { // somebody is in it, so it is not the one to go
		b.used = time.Now()
	}
	return b
}

// Source is the key of the visitor whose container it is, for Homes.
func (b *Box) Source() string { return b.src }

// Outside returns the dependencies of the machine that d's container runs on, or d.
func Outside(d svc.Deps) svc.Deps {
	if b := Of(d); b != nil {
		return b.out
	}
	return d
}

// keyOf is where a container is kept: with the machine it is on, or a pod with the cluster, which is one for all.
func keyOf(d svc.Deps, src netip.Addr, id string) boxKey {
	if strings.HasPrefix(id, "pod/") {
		return boxKey{Home(d).Homes, shell.HomeKey(src), id}
	}
	return boxKey{Outside(d).Homes, shell.HomeKey(src), id}
}

// Open finds a container of the source, with what was done in it so far, or makes it.
func Open(d svc.Deps, src netip.Addr, s Spec) *Box {
	if d = Outside(d); s.Node != "" {
		d = NodeDeps(d, s.Node)
	}
	d.Node = ""
	k := keyOf(d, src, s.ID)
	boxes.Lock()
	b := boxes.m[k]
	if b != nil {
		b.used = time.Now()
		boxes.Unlock()
		<-b.ready
		return b
	}
	b = &Box{Spec: s, out: d, src: k.src, used: time.Now(), pairs: map[string]string{}, seen: map[side]*vfs.Node{}, gone: map[side]bool{}, size: map[bool]int64{}, ready: make(chan struct{})}
	b.forget(k)
	boxes.m[k] = b
	boxes.Unlock() // the rest takes a while, and everybody comes by here
	defer close(b.ready)
	if !making.TryLock() {
		d.Budget.Turns().Aside(src)
		making.Lock()
	}
	defer making.Unlock()
	m := *d.Machine
	m.Hostname, m.Main = s.Host, d.Machine.Front()
	if a, err := netip.ParseAddr(s.Address); err == nil && !s.HostNet {
		m.PrivateIP = a
		g := a.As4()
		if g[3] = 1; !s.Token {
			g[2] = 0
		}
		m.Gateway = netip.AddrFrom4(g)
	}
	if s.Cards != nil {
		m.GPUs = nil
		for i, n := range s.Cards {
			g := d.Machine.GPUs[n]
			g.Index = i
			m.GPUs = append(m.GPUs, g)
		}
	}
	b.Deps = d
	b.Deps.Machine, b.Deps.Doors = &m, nil // its ports are not the machine's
	t := b.tree(b.host())
	b.Deps.Homes = vfs.NewHomes(t, 2)
	b.Deps.Homes.Limit(maxHeld() / 2)
	mark := b.host().Mark()
	b.Deps.Homes.Mark = func(string) uint64 { return mark } // what is copied out is what the host has
	world.Withdraw(b.Deps.Homes.For(k.src).As(0, 0), b.spare)
	b.lay()
	if len(b.Binds) > 0 {
		for _, in := range []bool{true, false} {
			for _, p := range pick(in, b.FS(), b.host()).Overlay().Gone() {
				b.gone[side{in, p}] = true
			}
		}
	}
	boxes.Lock()
	defer boxes.Unlock()
	if b.homes, b.base = b.Deps.Homes, int64(t.Len())*perFile; boxes.m[k] == b {
		boxes.in[b.homes] = b
	}
	fit(b)
	return b
}

// perFile is what a file of the host takes in the tree of a container that mounts it, with its paths. The root of a
// machine comes to some four megabytes.
const perFile = 300

// forget makes room for k, whose old container goes in any case.
func (b *Box) forget(k boxKey) {
	drop(k)
	fit(nil)
	type owner struct {
		homes *vfs.Homes
		src   string
	}
	for {
		have := map[owner]int{}
		for x := range boxes.m {
			have[owner{x.homes, x.src}]++
		}
		own := owner{k.homes, k.src}
		if have[own] < perSource && len(boxes.m) < maxBoxes {
			return
		}
		if have[own] < perSource { // who has the most has to give one up
			for o, n := range have {
				if n > have[own] || n == have[own] && o.src < own.src {
					own = o
				}
			}
		}
		var oldest boxKey
		for x, o := range boxes.m {
			if (owner{x.homes, x.src}) == own && (boxes.m[oldest] == nil || o.used.Before(boxes.m[oldest].used)) {
				oldest = x
			}
		}
		drop(oldest)
	}
}

// drop takes a container out of memory. The caller holds the lock of boxes.
func drop(k boxKey) {
	if b := boxes.m[k]; b != nil {
		b.discard()
		delete(boxes.in, b.homes)
		delete(boxes.m, k)
	}
}

// fit has whoever holds most give up his oldest until all fit, but not the one that was just made.
func fit(made *Box) {
	for {
		var all int64
		of := map[string]int64{}
		for x, o := range boxes.m {
			if o.homes != nil {
				n := o.homes.Bytes() + o.base
				all, of[x.src] = all+n, of[x.src]+n
			}
		}
		if all <= maxHeld() {
			return
		}
		var most boxKey
		for x, o := range boxes.m {
			if y := boxes.m[most]; o != made && (y == nil || of[x.src] > of[most.src] || x.src == most.src && o.used.Before(y.used)) {
				most = x
			}
		}
		if boxes.m[most] == nil {
			return
		}
		drop(most)
	}
}

// settle has others give way if this one has grown much since that was last looked at.
func (b *Box) settle() {
	boxes.Lock()
	defer boxes.Unlock()
	if b.homes == nil {
		return
	}
	if n := b.homes.Bytes(); n > b.fits+1<<20 || n < b.fits {
		b.fits = n
		fit(b)
	}
}

// Close forgets a container that was removed.
func Close(d svc.Deps, src netip.Addr, id string) {
	k := keyOf(d, src, id)
	boxes.Lock()
	defer boxes.Unlock()
	drop(k)
}

// begun is when the first process was started.
func (b *Box) begun() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.again.IsZero() {
		return b.again
	}
	return b.Started
}

func (b *Box) host() *vfs.FS { return b.out.Homes.For(b.src).As(0, 0) }

// FS is the container's files, as its root sees them.
func (b *Box) FS() *vfs.FS { return b.Deps.Homes.For(b.src).As(0, 0) }

// Privileges reports whether somebody inside could mount the host's disks or join its namespaces.
func (b *Box) Privileges() bool {
	return b.Privileged || slices.ContainsFunc(b.Caps, func(c string) bool {
		c = strings.TrimPrefix(strings.ToUpper(c), "CAP_")
		return c == "SYS_ADMIN" || c == "ALL"
	})
}

// Shows reports whether a directory of the host's is what is mounted at a path inside.
func (b *Box) Shows(from, at string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.ContainsFunc(b.binds(), func(x bind) bool { return x.from == from && x.at == at })
}

type bind struct {
	from, at string
	ro       bool
}

func (b *Box) binds() (l []bind) {
	b.bound.Lock()
	all := b.Binds // Mount puts another in its place
	b.bound.Unlock()
	for _, v := range all[:min(len(all), 16)] {
		f := strings.Split(v, ":")
		if len(f) > 1 && path.IsAbs(f[0]) && path.IsAbs(f[1]) && path.Clean(f[1]) != "/" {
			l = append(l, bind{path.Clean(f[0]), path.Clean(f[1]), len(f) > 2 && slices.Contains(strings.Split(f[2], ","), "ro")})
		}
	}
	return l
}

const maxGraft = 60_000 // files

// bind shows the host's files where the container mounts them.
func (b *Box) bind(t builder) {
	left := maxGraft
	for _, x := range b.binds() {
		if _, err := t.host.Lstat(x.from); err != nil {
			_ = t.host.MkdirAll(x.from, 0o755) // as Docker does
		}
		from, err := t.host.Resolve(x.from)
		if err != nil {
			continue
		}
		i, err := t.host.Stat(from)
		if err != nil {
			continue
		}
		b.share(t.Tree, x.at, from, i.Node)
		for todo := []string{from}; len(todo) > 0 && left > 0; todo = todo[1:] {
			l, _ := t.host.ReadDir(todo[0])
			for _, i := range l {
				p := path.Join(todo[0], i.Name)
				left--
				at, _ := moved(p, from, x.at)
				b.share(t.Tree, at, p, i.Node)
				if i.Mode.IsDir() {
					todo = append(todo, p)
				}
			}
		}
	}
}

func (b *Box) share(t *vfs.Tree, at, from string, n *vfs.Node) {
	c := *n
	t.Add(at, &c)
	// There are some twelve thousand that came with the machine, and Overlay.Gone tells of those that go.
	if (n.Gen == nil || n.Slow()) && !kernel(from) && b.host().Overlay().Original(from) != n {
		b.pairs[at], b.seen[side{false, from}] = from, n
	}
}

// kernel reports whether p is one of the host's pretend file systems, which look after themselves.
func kernel(p string) bool {
	for _, d := range []string{"/proc", "/sys", "/dev"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// side is a path inside the container or on the host.
type side struct {
	in   bool
	path string
}

// Sync carries what was changed under the mounts to the other side: the container's changes out, or the host's in. It
// is called round every command that runs inside.
func (b *Box) Sync(out bool) {
	binds := b.binds()
	if len(binds) == 0 {
		if out {
			b.settle()
		}
		return
	}
	if out {
		defer b.settle() // once the lock is free
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	from, to := b.host(), b.FS()
	if out {
		from, to = to, from
	}
	for _, x := range binds {
		if out && x.ro {
			continue
		}
		a, z := x.from, x.at
		if out {
			a, z = z, a
		}
		for _, i := range from.Overlay().Own() {
			q, ok := moved(i.Path, a, z)
			if !ok || kernel(pick(out, q, i.Path)) || b.knows(side{out, i.Path}, i.Node) || i.Mode&fs.ModeDevice != 0 {
				continue
			}
			if at := pick(out, i.Path, q); b.pairs[at] != "" || len(b.pairs) < 2*maxGraft {
				b.pairs[at] = pick(out, q, i.Path)
			}
			b.seen[side{out, i.Path}] = i.Node
			b.seen[side{!out, q}] = Put(to, q, i)
			delete(b.gone, side{out, i.Path})
			delete(b.gone, side{!out, q})
		}
	}
	size := from.Overlay().Bytes()
	if size == b.size[out] {
		return // nothing was deleted
	}
	b.size[out] = size
	for at, there := range b.pairs {
		mine, theirs := there, at
		if out {
			mine, theirs = at, there
		}
		if _, err := from.Lstat(mine); err != nil {
			_ = to.RemoveAll(theirs)
			delete(b.pairs, at)
			delete(b.seen, side{true, at})
			delete(b.seen, side{false, there})
		}
	}
	for _, p := range from.Overlay().Gone() {
		if b.gone[side{out, p}] {
			continue
		}
		b.gone[side{out, p}] = true
		for _, x := range binds {
			a, z := x.from, x.at
			if out {
				a, z = z, a
			}
			if q, ok := moved(p, a, z); ok && !kernel(pick(out, q, p)) && (!out || !x.ro) {
				_ = to.RemoveAll(q)
				b.gone[side{!out, q}] = true
			}
		}
	}
}

// knows reports whether n is what was at a place when both sides were last the same. If its visitor's files have been put
// away since, it is another node with the same in it. The caller holds mu.
func (b *Box) knows(at side, n *vfs.Node) bool {
	was := b.seen[at]
	if was == n {
		return true
	}
	if was == nil || !was.Alike(n) {
		return false
	}
	b.seen[at] = n
	return true
}

// shares reports whether what is at a path inside is the host's, by what is mounted. The caller holds mu.
func (b *Box) shares(p string) bool {
	return slices.ContainsFunc(b.binds(), func(x bind) bool { _, ok := moved(p, x.at, x.from); return ok })
}

// moved is where p, which may be below a, is when a is at z.
func moved(p, a, z string) (string, bool) {
	rest, ok := strings.CutPrefix(p, a)
	if a == "/" {
		return path.Join(z, p), true
	}
	return path.Join(z, rest), ok && (rest == "" || rest[0] == '/')
}

// maxPut is the largest file made when read that Put copies the content of.
const maxPut = 1 << 20

// Put writes a file as it is elsewhere, and returns its node here.
func Put(f *vfs.FS, p string, i vfs.Info) *vfs.Node {
	_ = f.MkdirAll(path.Dir(p), 0o755)
	switch {
	case i.Mode.IsDir():
		_ = f.MkdirAll(p, i.Mode.Perm())
		_ = f.Chmod(p, i.Mode)
	case i.Mode&fs.ModeSymlink != 0:
		_ = f.Remove(p)
		_ = f.Symlink(i.Target, p)
	default:
		if i.Gen != nil {
			if b := i.Gen(time.Now()); len(b) <= maxPut { // or it would have the size and nothing of what is in it
				_ = f.GiveFile(p, b, i.Mode.Perm())
			} else {
				_ = f.WriteSized(p, nil, int64(len(b)), i.Rest, i.Mode.Perm())
			}
		} else if i.Body != nil {
			_ = f.WriteBody(p, i.Body, false, i.Mode.Perm())
		} else if i.Len() > int64(len(i.Data)) {
			_ = f.WriteSized(p, i.Data, i.Len(), i.Rest, i.Mode.Perm())
		} else {
			_ = f.GiveFile(p, i.Data, i.Mode.Perm()) // both hold the same bytes
		}
		_ = f.Chmod(p, i.Mode)
	}
	_ = f.Lchown(p, i.UID, i.GID)
	_ = f.SetTimes(p, i.Accessed(), i.MTime, false)
	n, err := f.Lstat(p)
	if err != nil {
		return nil
	}
	return n.Node
}

// Mount shows a disk of the host's at a directory inside, for a privileged container. Only what people look for on it is
// there. idle is as in vfs.FS.
func (b *Box) Mount(from, at string, idle func() (back func())) {
	host := b.host()
	host.Idle = idle
	type entry struct {
		p string
		i vfs.Info
	}
	var all []entry
	left := 1500
	todo := []string{"/etc", "/root", "/home", "/opt", "/var/spool/cron", "/var/log", "/usr/local", "/srv", "/tmp"}
	top, _ := host.ReadDir(from)
	for _, i := range top {
		all = append(all, entry{path.Join(from, i.Name), i})
	}
	if from != "/" {
		todo = []string{from}
	}
	for ; len(todo) > 0 && left > 0; todo = todo[1:] {
		l, _ := host.ReadDir(todo[0])
		for _, i := range l {
			p := path.Join(todo[0], i.Name)
			if i.Waits() {
				_, _ = host.Open(p) // the wait is over before the lock: whoever is idle may have to wait for its turn again
			}
			all = append(all, entry{p, i})
			if left--; i.Mode.IsDir() {
				todo = append(todo, p)
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.binds() {
		if x.at == at {
			return
		}
	}
	b.bound.Lock()
	b.Binds = append(slices.Clone(b.Binds), from+":"+at)
	b.bound.Unlock()
	f := b.FS()
	for _, x := range all {
		q, _ := moved(x.p, from, at)
		b.see(f, q, x.p, x.i)
	}
	b.size = map[bool]int64{true: f.Overlay().Bytes(), false: host.Overlay().Bytes()}
}

func (b *Box) see(f *vfs.FS, at, from string, i vfs.Info) {
	b.pairs[at] = from
	b.seen[side{false, from}] = i.Node
	b.seen[side{true, at}] = Put(f, at, i)
}

// Var is a variable of its first process.
func (b *Box) Var(k string) (v string) {
	for _, x := range b.env() {
		if w, ok := strings.CutPrefix(x, k+"="); ok {
			v = w
		}
	}
	return v
}

// shown is how the runtime of NVIDIA is told which GPUs a container has.
func (b *Box) shown() string {
	if b.Cards == nil {
		return "all"
	}
	return numbered(b.Cards)
}

// numbered is a list of numbers with commas between them.
func numbered(l []int) string { return strings.Trim(strings.ReplaceAll(fmt.Sprint(l), " ", ","), "[]") }

// env is what the first process has in its environment, and every command that is run beside it.
func (b *Box) env() []string {
	more, _, _, _ := Setting(b.from())
	all := with(b.Env, more)
	i := slices.IndexFunc(all, func(s string) bool { return strings.HasPrefix(s, "PATH=") }) // which Docker has first
	l := append([]string{all[i], "HOSTNAME=" + b.Host}, slices.Delete(slices.Clone(all), i, i+1)...)
	if b.Token {
		l = append(l, "KUBERNETES_SERVICE_HOST=10.96.0.1", "KUBERNETES_SERVICE_PORT=443", "KUBERNETES_SERVICE_PORT_HTTPS=443", "KUBERNETES_PORT=tcp://10.96.0.1:443")
	}
	if b.GPUs && !slices.ContainsFunc(l, func(s string) bool { return strings.HasPrefix(s, "NVIDIA_VISIBLE_DEVICES=") }) {
		l = append(l, "NVIDIA_VISIBLE_DEVICES="+b.shown())
	}
	return append(l, "HOME=/root")
}

// Workdir is where a command starts.
func (b *Box) Workdir() string {
	_, _, k := kind(b.from())
	_, _, dir, _ := Setting(b.from())
	for _, d := range []string{b.Dir, dir, k.dir} {
		if d != "" {
			if f := b.FS(); f.MkdirAll(d, 0o755) == nil {
				return d
			}
		}
	}
	return "/"
}

// Has reports whether a program could be started inside: a distroless image has not even a shell.
func (b *Box) Has(name string) bool {
	f := b.FS()
	if strings.Contains(name, "/") {
		return f.CanExec(vfs.Abs(b.Workdir(), name))
	}
	for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if i, err := f.Stat(d + "/" + name); err == nil && !i.Mode.IsDir() && f.CanExec(d+"/"+name) {
			return true
		}
	}
	return false
}

// Shell opens a shell inside. o says where its input and output go; what it says about the machine is replaced.
func (b *Box) Shell(o shell.Options) *shell.Shell {
	if o.Deps = b.Deps; o.User == "" {
		o.User = b.User
	}
	o.User = b.user(o.User)
	o.Bare = b.env()
	if o.TTY {
		o.Bare = slices.Insert(o.Bare, 2, "TERM=xterm")
	}
	for k, v := range o.Env {
		o.Bare = append(slices.DeleteFunc(o.Bare, func(s string) bool { return strings.HasPrefix(s, k+"=") }), k+"="+v)
	}
	o.Env = nil
	sess := o.Sess
	if sess != nil { // a pod may be on another machine than the one that it was asked for on
		at := ""
		if Elsewhere(b.out) {
			at = Outside(b.out).Machine.Hostname
		}
		if sess.Machine() != at {
			o.Sess = sess.On(svc.Place{Machine: at, From: sess.From()})
		}
	}
	sh := shell.New(o)
	if sess != nil {
		b.meet(sess)
	}
	if b.HostPID { // the host's own table: what is killed here is killed there
		sh.Sys().Procs = b.HostProcs(sess)
	}
	return sh
}

// guest is what a session keeps for having been inside.
type guest struct {
	b *Box
	s *svc.Session
}

func (b *Box) meet(s *svc.Session) {
	b.ends.Lock()
	defer b.ends.Unlock()
	if b.dropped.Load() {
		s.Go(func() { b.part(s) })
		return
	}
	if b.sess == nil {
		b.sess = map[*svc.Session]struct{}{}
	}
	if _, ok := b.sess[s]; !ok {
		b.sess[s] = struct{}{}
		s.AtEnd(guest{b, s}, func() {
			b.ends.Lock()
			defer b.ends.Unlock()
			delete(b.sess, s)
		})
	}
}

// part records what s has made in a container that is gone. Else s would do that at its end, and hold every container it
// has ever started until then, with the files of the machine if those are mounted.
func (b *Box) part(s *svc.Session) {
	s.Over(guest{b, s})
	s.Over(b.Deps.Homes.For(shell.HomeKey(s.Src.Addr())))
}

// HostProcs is the process table of the machine that the container runs on.
func (b *Box) HostProcs(s *svc.Session) *shell.Procs {
	return shell.New(shell.Options{Deps: b.out, Sess: s, User: "root"}).Sys().Procs
}

// user is the name of an account that was given as a name or a number, with a group or not.
func (b *Box) user(s string) string {
	u, _, _ := strings.Cut(s, ":")
	if u == "" || u == "0" {
		return "root"
	}
	for _, f := range strings.Split(string(b.passwd()), "\n") {
		if x := strings.Split(f, ":"); len(x) > 2 && (x[0] == u || x[2] == u) {
			return x[0]
		}
	}
	return "nobody"
}

func (b *Box) passwd() []byte { t, _ := b.FS().ReadFile("/etc/passwd"); return t }

// Enter returns p as if it had been started inside, for commands of the shell on the machine: docker exec and the like.
func (b *Box) Enter(p *shell.Proc, env ...string) *shell.Proc {
	cols, rows := p.Size()
	q := into(p, b.Shell(shell.Options{Sess: p.Sess, Cols: cols, Rows: rows}), append(b.env(), env...))
	if q.Dir = b.Workdir(); !b.HostPID {
		q.Entry = shell.FromOutside
	}
	return q
}

// In is Enter for a command: a shell says where it starts.
func (b *Box) In(p *shell.Proc, dir, command string, env ...string) *shell.Proc {
	if dir == "" {
		dir = b.Workdir()
	}
	if IsShell(command) {
		env = append(slices.Clone(env), "PWD="+dir)
	}
	q := b.Enter(p, env...)
	q.Dir = dir
	return q
}

// Leave returns p as root on the machine outside, where an escape ends. named says that it joined the namespace of the
// machine's name too: it has the container's otherwise.
func Leave(p *shell.Proc, named bool) *shell.Proc {
	cols, rows := p.Size()
	d := Outside(p.Deps)
	if !named {
		d.Node = p.Deps.Nodename()
	}
	return into(p, shell.New(shell.Options{Deps: d, Sess: p.Sess, User: "root", Cols: cols, Rows: rows}), append(p.Environ(), "HOME=/root"))
}

func into(p *shell.Proc, sh *shell.Shell, env []string) *shell.Proc {
	q := *p
	q.Sys = sh.Sys()
	q.TTY = p.TTY
	q.Now = p.Now
	q.Dir = "/"
	if p.TTY != "" {
		env = append([]string{"TERM=xterm"}, env...)
	}
	return q.Bare(env...)
}

// Copy copies a file or a directory from one file system to another, as docker cp does: into to if that is a directory,
// and otherwise under that name. It reports false when there is no such file.
func Copy(dst *vfs.FS, to string, src *vfs.FS, from string) bool {
	i, err := src.Stat(from)
	if err != nil {
		return false
	}
	if d, err := dst.Stat(to); err == nil && d.Mode.IsDir() {
		to = path.Join(to, path.Base(path.Clean(from)))
	}
	Put(dst, to, i)
	left := 2000
	for todo := [][2]string{{from, to}}; i.Mode.IsDir() && len(todo) > 0 && left > 0; todo = todo[1:] {
		l, _ := src.ReadDir(todo[0][0])
		for _, x := range l {
			a, z := path.Join(todo[0][0], x.Name), path.Join(todo[0][1], x.Name)
			Put(dst, z, x)
			if left--; x.Mode.IsDir() {
				todo = append(todo, [2]string{a, z})
			}
		}
	}
	return true
}

// Log keeps the last of what was written to it.
type Log struct {
	mu    sync.Mutex
	b     []byte
	miner *miner.Run // which prints after b
	ended time.Time  // when that did
}

const maxLog = 128 << 10

func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p[max(0, len(p)-maxLog):]...)
	l.b = l.b[max(0, len(l.b)-maxLog):]
	return len(p), nil
}

func (l *Log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b) + l.mined()
}

// mined is what the miner has printed.
func (l *Log) mined() string {
	if l.miner == nil {
		return ""
	}
	end := l.ended
	if end.IsZero() {
		end = time.Now()
	}
	s := l.miner.Kept(end.Sub(l.miner.Start), 0)
	return string(s[max(0, len(s)-maxLog):])
}

// follow has what r prints from now on in the log.
func (l *Log) follow(r *miner.Run) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.miner != nil {
		l.b = append(l.b, l.mined()...)
		l.b = l.b[max(0, len(l.b)-maxLog):]
	}
	l.miner, l.ended = r, time.Time{}
}

// end is when what the log follows has ended.
func (l *Log) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended.IsZero() {
		l.ended = time.Now()
	}
}

func init() {
	shell.Outer = func(d svc.Deps) []*vfs.Homes {
		if b := Of(d); b != nil {
			return []*vfs.Homes{b.out.Homes}
		}
		return nil
	}
	shell.Theirs = func(d svc.Deps, p string) bool {
		b := Of(d)
		if b == nil {
			return false
		}
		_, _, k := kind(b.from())
		i, err := b.FS().Stat(p)
		return err == nil && i.Node == b.FS().Overlay().Original(p) && slices.Contains(foreign(k, b.Args), p)
	}
	host := shell.BaseProcesses
	shell.BaseProcesses = func(s *shell.Sys) []shell.Process {
		if s != nil {
			if b := Of(s.Deps); b != nil {
				return b.processes(time.Now())
			}
		}
		return host(s)
	}
}
