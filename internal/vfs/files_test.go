package vfs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func root(t *testing.T) *FS {
	t.Helper()
	b := NewTree(at)
	for p, n := range map[string]*Node{"/usr/bin/ls": {Mode: 0o755, MTime: at, Data: []byte("\x7fELF ls"), Size: 142312},
		"/usr/bin/cat": {Mode: 0o755, MTime: at, Data: []byte("\x7fELF cat"), Size: 39384}, "/raid/model": {Mode: 0o644, MTime: at, Size: 5 << 30},
		"/var/log/syslog": {Mode: 0o640, MTime: at, Size: Measured, Gen: func(time.Time) []byte { return []byte("one\ntwo\n") }}} {
		b.Add(p, n)
	}
	b.Dir("/tmp", 0o777|fs.ModeSticky, at)
	b.Dir("/dev/shm", 0o777|fs.ModeSticky, at)
	b.Dir("/etc", 0o755, at)
	b.File("/etc/passwd", 0o644, at, "root:x:0:0\n")
	b.File("/usr/bin/perl", 0o755, at, "perl")
	b.HardLink("/usr/bin/perl5.38.2", "/usr/bin/perl")
	b.Gen("/proc/uptime", 0o444, at, func(time.Time) []byte { return []byte("1.0 2.0\n") })
	b.File("/proc/42/comm", 0o644, at, "sleep\n")
	b.File("/sys/class/x", 0o444, at, "1\n")
	b.Add("/dev/null", &Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, MTime: at, Target: "1, 3"})
	f := NewOverlay(b.Freeze(), DefaultLimits).As(0, 0)
	now := at
	f.Now = func() time.Time { now = now.Add(time.Second); return now }
	return f
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func stat(t *testing.T, f *FS, p string) Info {
	t.Helper()
	i, err := f.Lstat(p)
	ok(t, err)
	return i
}

func sum(t *testing.T, f *FS, p string) [32]byte {
	t.Helper()
	r, err := f.Open(p)
	ok(t, err)
	h := sha256.New()
	n, err := io.Copy(h, r)
	ok(t, err)
	if want := stat(t, f, p).Len(); n != want {
		t.Fatalf("%s: read %d bytes of %d", p, n, want)
	}
	return [32]byte(h.Sum(nil))
}

func TestDirectoryTimesFollowTheirEntries(t *testing.T) {
	f := root(t)
	for _, c := range []struct {
		dir string
		do  func() error
		yes bool
	}{
		{"/tmp", func() error { return f.WriteFile("/tmp/a", nil, 0o644) }, true},
		{"/tmp", func() error { return f.WriteFile("/tmp/a", []byte("more"), 0o644) }, false},
		{"/tmp", func() error { return f.Chmod("/tmp/a", 0o700) }, false},
		{"/etc", func() error { return f.Rename("/tmp/a", "/etc/a") }, true},
		{"/tmp", func() error { return f.Mkdir("/tmp/d", 0o755) }, true},
		{"/tmp", func() error { return f.WriteFile("/tmp/d/x", nil, 0o644) }, false},
		{"/tmp/d", func() error { return f.Remove("/tmp/d/x") }, true},
		{"/etc", func() error { return f.Symlink("/x", "/etc/l") }, true},
		{"/usr/bin", func() error { return f.Remove("/usr/bin/ls") }, true},
	} {
		was := stat(t, f, c.dir).MTime
		ok(t, c.do())
		if now := stat(t, f, c.dir); now.MTime.After(was) != c.yes {
			t.Errorf("%s: %v then %v", c.dir, was, now.MTime)
		}
	}
	for _, i := range f.o.Own() {
		if i.Path == "/usr/bin" || i.Path == "/etc" {
			t.Errorf("%s counts as the attacker's own", i.Path)
		}
	}
}

func TestHardLinks(t *testing.T) {
	f := root(t)
	ok(t, f.WriteFile("/tmp/a", []byte("1"), 0o644))
	ok(t, f.Link("/tmp/a", "/tmp/b"))
	a, b := stat(t, f, "/tmp/a"), stat(t, f, "/tmp/b")
	if a.Ino != b.Ino || f.Links(a) != 2 || f.Links(b) != 2 {
		t.Fatalf("inodes %d %d, links %d", a.Ino, b.Ino, f.Links(a))
	}
	ok(t, f.AppendFile("/tmp/b", []byte("2"), 0o644))
	ok(t, f.Chmod("/tmp/b", 0o711))
	if d, _ := f.ReadFile("/tmp/a"); string(d) != "12" || stat(t, f, "/tmp/a").Mode != 0o711 {
		t.Fatalf("the other name has %q", d)
	}
	ok(t, f.Rename("/tmp/a", "/tmp/b")) // two names of one file: nothing happens
	ok(t, f.Remove("/tmp/a"))
	if d, _ := f.ReadFile("/tmp/b"); string(d) != "12" || f.Links(stat(t, f, "/tmp/b")) != 1 {
		t.Fatalf("after removing one: %q", d)
	}
	// The machine's own.
	p := stat(t, f, "/usr/bin/perl")
	if f.Links(p) != 2 || stat(t, f, "/usr/bin/perl5.38.2").Ino != p.Ino {
		t.Fatal("perl has one name")
	}
	ok(t, f.WriteFile("/usr/bin/perl", []byte("evil"), 0o755))
	if d, _ := f.ReadFile("/usr/bin/perl5.38.2"); string(d) != "evil" {
		t.Fatalf("the base's other name has %q", d)
	}
	ok(t, f.Remove("/usr/bin/perl"))
	if f.Links(stat(t, f, "/usr/bin/perl5.38.2")) != 1 {
		t.Fatal("a removed name still counts")
	}
	want(t, f.Link("/tmp", "/tmp/d"), syscall.EPERM)
	want(t, f.Link("/etc/passwd", "/dev/shm/p"), syscall.EXDEV)
	want(t, f.Link("/etc/passwd", "/tmp/b"), syscall.EEXIST)
	u := *f
	u.UID, u.GID = 1000, 1000
	want(t, u.Link("/etc/passwd", "/tmp/p"), syscall.EPERM)
}

func TestInodesAreUniqueAndStable(t *testing.T) {
	seen := map[string]string{}
	f, again := root(t), root(t)
	for i := range 50 {
		ok(t, f.WriteFile(fmt.Sprintf("/tmp/%d", i), nil, 0o644))
		ok(t, f.WriteFile(fmt.Sprintf("/dev/shm/%d", i), nil, 0o644))
	}
	for _, p := range append([]string{"/"}, f.under("/")...) {
		i := stat(t, f, p)
		k := fmt.Sprint(Mount(p), i.Ino)
		if o := seen[k]; o != "" && !strings.Contains(p, "perl") {
			t.Errorf("%s and %s are both %s", p, o, k)
		}
		seen[k] = p
		if j, err := again.Lstat(p); err == nil && i.Ino != j.Ino || i.Ino == 0 {
			t.Errorf("%s: %d, then %d", p, i.Ino, j.Ino)
		}
	}
	was := stat(t, f, "/tmp/1").Ino
	ok(t, f.WriteFile("/tmp/1", []byte("x"), 0o644))
	ok(t, f.Rename("/tmp/1", "/tmp/z"))
	if stat(t, f, "/tmp/z").Ino != was || stat(t, f, "/").Ino != 2 {
		t.Error("a file's number changed")
	}
}

func TestClaimedSizesReadAsLongAsTheyLook(t *testing.T) {
	f := root(t)
	ls := sum(t, f, "/usr/bin/ls")
	if ls != sum(t, f, "/usr/bin/ls") || ls == sum(t, f, "/usr/bin/cat") {
		t.Fatal("a program's hash is not its own")
	}
	if b, _ := f.ReadFile("/usr/bin/ls"); len(b) != 142312 || sha256.Sum256(b) != ls {
		t.Fatalf("ReadFile gives %d bytes", len(b))
	}
	ok(t, f.Copy("/usr/bin/ls", "/tmp/ls", 0o755))
	if sum(t, f, "/tmp/ls") != ls || !Same(stat(t, f, "/tmp/ls").Node, stat(t, f, "/usr/bin/ls").Node) {
		t.Fatal("a copy differs")
	}
	b, _ := f.ReadFile("/usr/bin/ls") // cat ls > c
	ok(t, f.WriteFile("/tmp/c", b, 0o755))
	if !Same(stat(t, f, "/tmp/c").Node, stat(t, f, "/usr/bin/ls").Node) || Same(stat(t, f, "/tmp/c").Node, stat(t, f, "/usr/bin/cat").Node) {
		t.Fatal("Same is wrong about a copy that is held")
	}
	ok(t, f.AppendFile("/tmp/ls", []byte("junk"), 0o755))
	if g, _ := f.ReadFile("/tmp/ls"); !bytes.Equal(g, append(b, "junk"...)) {
		t.Fatalf("appending gave %d bytes", len(g))
	}
	// Any part of a big file reads the same as when all of it is read.
	r, err := f.Open("/raid/model")
	ok(t, err)
	all := make([]byte, 5000)
	_, _ = r.ReadAt(all, 1<<32)
	for _, c := range [][2]int{{0, 1}, {3, 11}, {4090, 20}, {7, 4000}} {
		p := make([]byte, c[1])
		if n, err := r.ReadAt(p, 1<<32+int64(c[0])); n != c[1] || err != nil || !bytes.Equal(p, all[c[0]:c[0]+c[1]]) {
			t.Fatalf("%v: %d %v", c, n, err)
		}
	}
	held := f.o.Bytes()
	ok(t, f.Copy("/raid/model", "/tmp/m", 0o644))
	ok(t, f.AppendFile("/tmp/m", []byte("end"), 0o644))
	r, _ = f.Open("/tmp/m")
	_, _ = r.Seek(-5, io.SeekEnd)
	if b, _ := io.ReadAll(r); r.Size() != 5<<30+3 || string(b[2:]) != "end" || f.o.Bytes()-held > 2000 {
		t.Fatalf("%d bytes ending %q, %d held", r.Size(), b, f.o.Bytes()-held)
	}
}

func TestTruncateAndFallocateHoldNothing(t *testing.T) {
	f := root(t)
	held := f.o.Bytes()
	ok(t, f.Truncate("/tmp/hole", 9<<40, false, 0o644))
	ok(t, f.Truncate("/tmp/full", 100<<30, true, 0o644))
	want(t, f.Truncate("/tmp/x", 100<<40, true, 0o644), syscall.EFBIG)
	want(t, f.Truncate("/tmp/x", 2<<40, true, 0o644), syscall.ENOSPC)
	want(t, f.WriteSized("/tmp/x", nil, 1000<<30, Made, 0o644), syscall.ENOSPC) // with 100 GiB taken already
	if n := f.o.Bytes() - held; n > 3000 {
		t.Fatalf("%d bytes held", n)
	}
	if h, a := stat(t, f, "/tmp/hole"), stat(t, f, "/tmp/full"); h.Len() != 9<<40 || h.Blocks() != 0 || a.Blocks() != 100<<30/512 {
		t.Fatalf("%d in %d blocks, %d in %d", h.Len(), h.Blocks(), a.Len(), a.Blocks())
	}
	if n := f.o.Used("/"); n != 100<<30 {
		t.Fatalf("%d used", n)
	}
	ok(t, f.WriteFile("/tmp/s", []byte("hello"), 0o644))
	ok(t, f.Truncate("/tmp/s", 8, false, 0o644))
	ok(t, f.AppendFile("/tmp/s", []byte("!"), 0o644))
	if b, _ := f.ReadFile("/tmp/s"); string(b) != "hello\x00\x00\x00!" {
		t.Fatalf("%q", b)
	}
	ok(t, f.Truncate("/tmp/s", 6, false, 0o644))
	if b, _ := f.ReadFile("/tmp/s"); string(b) != "hello\x00" {
		t.Fatalf("%q", b)
	}
	ok(t, f.Truncate("/tmp/s", 2, false, 0o644))
	if b, _ := f.ReadFile("/tmp/s"); string(b) != "he" {
		t.Fatalf("%q", b)
	}
}

func TestAttributesHoldEvenAgainstRoot(t *testing.T) {
	f := root(t)
	ok(t, f.WriteFile("/tmp/i", []byte("x"), 0o644))
	ok(t, f.WriteFile("/tmp/a", []byte("x"), 0o644))
	ok(t, f.Mkdir("/tmp/d", 0o755))
	ok(t, f.WriteFile("/tmp/d/in", []byte("x"), 0o644))
	ok(t, f.SetAttr("/tmp/i", Immutable))
	ok(t, f.SetAttr("/tmp/a", AppendOnly))
	ok(t, f.SetAttr("/tmp/d", Immutable))
	for what, err := range map[string]error{
		"write": f.WriteFile("/tmp/i", nil, 0o644), "append": f.AppendFile("/tmp/i", nil, 0o644), "remove": f.Remove("/tmp/i"),
		"rename": f.Rename("/tmp/i", "/tmp/j"), "chmod": f.Chmod("/tmp/i", 0), "chown": f.Chown("/tmp/i", 1, 1), "link": f.Link("/tmp/i", "/tmp/k"),
		"over": f.Rename("/tmp/a", "/tmp/i"), "truncate": f.Truncate("/tmp/a", 0, false, 0o644), "rewrite": f.WriteFile("/tmp/a", nil, 0o644), "remove a": f.Remove("/tmp/a"),
		"create in": f.WriteFile("/tmp/d/new", nil, 0o644), "remove in": f.Remove("/tmp/d/in"), "mkdir in": f.Mkdir("/tmp/d/e", 0o755), "ask": f.MayWrite("/tmp/a", false), "ask in": f.MayWrite("/tmp/d/q", true),
	} {
		if err == nil || Errno(err) != "Operation not permitted" {
			t.Errorf("%s: %v", what, err)
		}
	}
	ok(t, f.AppendFile("/tmp/a", []byte("y"), 0o644))
	ok(t, f.MayWrite("/tmp/a", true))
	ok(t, f.WriteFile("/tmp/d/in", []byte("changed"), 0o644)) // the directory's attribute guards only its entries
	if err := f.RemoveAll("/tmp"); err == nil {
		t.Error("removed a tree with fixed files in it")
	}
	ok(t, f.SetAttr("/tmp/i", 0))
	ok(t, f.Remove("/tmp/i"))
	u := *f
	u.UID = 1000
	want(t, u.SetAttr("/tmp/a", 0), syscall.EPERM)
}

func TestTimes(t *testing.T) {
	f := root(t)
	ok(t, f.WriteFile("/tmp/a", []byte("x"), 0o644))
	born := stat(t, f, "/tmp/a").Born()
	ok(t, f.Symlink("a", "/tmp/l"))
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	ok(t, f.SetTimes("/tmp/l", old, old, false))
	if stat(t, f, "/tmp/a").MTime.Equal(old) || !stat(t, f, "/tmp/l").MTime.Equal(old) {
		t.Fatal("touch -h changed the wrong file")
	}
	ok(t, f.Chtimes("/tmp/l", old))
	i := stat(t, f, "/tmp/a")
	if !i.MTime.Equal(old) || !i.Accessed().Equal(old) || !i.Changed().After(born) || !i.Born().Equal(born) {
		t.Fatalf("%v %v %v %v", i.MTime, i.Accessed(), i.Changed(), i.Born())
	}
	ok(t, f.SetTimes("/tmp/a", time.Time{}, at, true))
	if i := stat(t, f, "/tmp/a"); !i.Accessed().Equal(old) || !i.MTime.Equal(at) {
		t.Fatal("one time only")
	}
	ok(t, f.Lchown("/tmp/l", 5, 5))
	if stat(t, f, "/tmp/l").UID != 5 || stat(t, f, "/tmp/a").UID != 0 {
		t.Fatal("chown -h")
	}
}

func TestSizesInOddPlaces(t *testing.T) {
	f := root(t)
	ok(t, f.WriteFile("/dev/shm/x", []byte("x"), 0o644))
	for p, n := range map[string]int64{"/proc/uptime": 0, "/proc/42/comm": 0, "/proc": 0, "/proc/42": 0, "/sys/class": 0, "/sys/class/x": 4096,
		"/dev/shm": 60, "/dev": 80, "/dev/null": 0, "/etc": 4096, "/var/log/syslog": 8} {
		if i := stat(t, f, p); i.Len() != n {
			t.Errorf("%s: %d, want %d", p, i.Len(), n)
		}
	}
	if b, _ := f.ReadFile("/proc/uptime"); string(b) != "1.0 2.0\n" {
		t.Errorf("uptime %q", b)
	}
	if ma, mi, ok := stat(t, f, "/dev/null").Device(); ma != 1 || mi != 3 || !ok {
		t.Error(ma, mi)
	}
	l, _ := f.ReadDir("/var/log")
	if len(l) != 1 || l[0].Len() != 8 {
		t.Error("ls of a log")
	}
	ok(t, f.AppendFile("/var/log/syslog", []byte("three\n"), 0o640))
	if b, _ := f.ReadFile("/var/log/syslog"); string(b) != "one\ntwo\nthree\n" {
		t.Errorf("%q", b)
	}
	ok(t, f.Copy("/proc/uptime", "/tmp/u", 0o644))
	if i := stat(t, f, "/tmp/u"); i.Len() != 8 {
		t.Errorf("a copy of a /proc file is %d long", i.Len())
	}
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("program-%d", i)
	}
	if n := diskDir(names); n != 36864 {
		t.Error("a full directory is", n)
	}
}

func TestTheKernelsFilesStay(t *testing.T) {
	f := root(t)
	for what, c := range map[string]struct {
		err  error
		want syscall.Errno
	}{
		"rm":       {f.Remove("/proc/uptime"), syscall.EPERM},
		"rm -r":    {f.RemoveAll("/proc/42"), syscall.EPERM},
		"mv":       {f.Rename("/proc/uptime", "/tmp/u"), syscall.EPERM},
		"touch":    {f.WriteFile("/proc/foo", nil, 0o644), syscall.ENOENT},
		"mkdir":    {f.Mkdir("/proc/foo", 0o755), syscall.ENOENT},
		"sys":      {f.WriteFile("/sys/foo", nil, 0o644), syscall.EACCES},
		"sysdir":   {f.Mkdir("/sys/foo", 0o755), syscall.EPERM},
		"mount":    {f.RemoveAll("/dev/shm"), syscall.EBUSY},
		"readonly": {f.AppendFile("/proc/uptime", []byte("x"), 0), syscall.EIO},
	} {
		if err := c.err; err == nil || Errno(err) != Errno(c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	f.Hide("/proc/42")
	if _, err := f.Stat("/proc/42/comm"); err == nil {
		t.Error("a process that ended is still there")
	}
}

func TestNodes(t *testing.T) {
	f := root(t)
	ok(t, f.Mknod("/tmp/p", fs.ModeNamedPipe|0o644, 0, 0))
	ok(t, f.Mknod("/tmp/n", fs.ModeDevice|fs.ModeCharDevice|0o666, 1, 3))
	if ma, mi, _ := stat(t, f, "/tmp/n").Device(); ma != 1 || mi != 3 || stat(t, f, "/tmp/p").Mode&fs.ModeNamedPipe == 0 {
		t.Fatal(ma, mi)
	}
	u := *f
	u.UID = 1000
	want(t, u.Mknod("/tmp/q", fs.ModeDevice|0o666, 8, 0), syscall.EPERM)
	ok(t, f.Mkdir("/tmp/g", 0o775|fs.ModeSetgid))
	ok(t, f.Chown("/tmp/g", 0, 44))
	ok(t, f.WriteFile("/tmp/g/x", nil, 0o644))
	if stat(t, f, "/tmp/g/x").GID != 44 {
		t.Fatal("a set-group-ID directory")
	}
	u.GID, u.Groups = 1000, []int{44}
	ok(t, u.WriteFile("/tmp/g/y", nil, 0o644))
}

type live struct{}

func (live) Lookup(p string) (*Node, bool) {
	switch p {
	case "/proc/self":
		return &Node{Mode: fs.ModeSymlink | 0o777, Target: "99"}, true
	case "/proc/99":
		return &Node{Mode: fs.ModeDir | 0o555}, true
	case "/proc/99/comm":
		return &Node{Mode: 0o644, Gen: func(time.Time) []byte { return []byte("miner\n") }}, true
	case "/proc/42":
		return nil, true
	}
	return nil, strings.HasPrefix(p, "/proc/99/")
}

func (live) List(dir string, names []string) []string {
	switch dir {
	case "/proc":
		names = slices.DeleteFunc(names, func(s string) bool { return s == "42" })
		return append(names, "99", "self")
	case "/proc/99":
		return []string{"comm"}
	}
	return names
}

func TestLiveProcesses(t *testing.T) {
	f := root(t)
	f.Live = live{}
	if b, err := f.ReadFile("/proc/self/comm"); string(b) != "miner\n" {
		t.Fatal(string(b), err)
	}
	var names []string
	l, _ := f.ReadDir("/proc")
	for _, i := range l {
		names = append(names, i.Name)
	}
	if !slices.Equal(names, []string{"uptime", "99", "self"}) {
		t.Fatal(names)
	}
	if l, _ := f.ReadDir("/proc/self/"); len(l) != 1 {
		t.Fatal("/proc/self lists", len(l))
	}
	_, err := f.Stat("/proc/42/comm")
	want(t, err, syscall.ENOENT)
	want(t, f.RemoveAll("/proc/99"), syscall.EPERM)
	want(t, f.WriteFile("/proc/99/new", nil, 0o644), syscall.ENOENT)
	want(t, f.Link("/proc/99/comm", "/tmp/c"), syscall.EXDEV)
	ok(t, f.WriteFile("/proc/99/comm", []byte("kworker"), 0o644))
	ok(t, f.Chmod("/proc/99/comm", 0o600))
	if len(f.o.files) != 0 {
		t.Fatal("something was kept")
	}
}

func TestOnWriteHearsOfEveryWayToChangeAFile(t *testing.T) {
	f := root(t)
	var got []string
	f.OnWrite = func(p string, n *Node) {
		_, err := f.Stat(p) // it may use the file system
		ok(t, err)
		got = append(got, p+"="+string(n.Data))
	}
	ok(t, f.WriteFile("/tmp/a", []byte("1"), 0o644))
	ok(t, f.AppendFile("/tmp/a", nil, 0o644))
	ok(t, f.AppendFile("/tmp/a", []byte("2"), 0o644))
	ok(t, f.Copy("/tmp/a", "/tmp/b", 0o644))
	ok(t, f.Rename("/tmp/b", "/etc/ld.so.preload"))
	ok(t, f.Link("/tmp/a", "/tmp/c"))
	ok(t, f.Chmod("/tmp/a", 0o600))
	_ = f.WriteFile("/nowhere/a", []byte("1"), 0o644)
	if s := strings.Join(got, " "); s != "/tmp/a=1 /tmp/a=12 /tmp/b=12 /etc/ld.so.preload=12 /tmp/c=12" {
		t.Fatal(s)
	}
}

func TestHomesHoldNoMoreThanTheirLimit(t *testing.T) {
	b := base()
	h := NewHomes(b, 100)
	h.Limit(10 << 20)
	for i := range 20 {
		f := h.For(fmt.Sprint(i)).As(0, 0)
		ok(t, f.WriteFile("/tmp/x", make([]byte, 1<<20), 0o644))
		_, _ = h.For("0").As(0, 0).Stat("/tmp/x") // in use all the time
		if h.Bytes() > 10<<20 {
			t.Fatalf("%d bytes held", h.Bytes())
		}
	}
	for k, there := range map[string]bool{"0": true, "1": false, "19": true} {
		if _, err := h.For(k).As(0, 0).Stat("/tmp/x"); (err == nil) != there {
			t.Errorf("%s: %v", k, err)
		}
	}
	// What others hold can count too: these give way to them.
	in := NewHomes(b, 100)
	in.Within(h)
	ok(t, in.For("other").As(0, 0).WriteFile("/tmp/x", make([]byte, 6<<20), 0o644))
	if n := h.Bytes(); n > 10<<20 || n < 6<<20 || in.Bytes() < 6<<20 {
		t.Errorf("%d bytes held, %d of them in the others", n, in.Bytes())
	}
	// Too many: the oldest goes, and a session that still has it can go on but no longer counts.
	h = NewHomes(b, 2)
	old := h.For("a").As(0, 0)
	ok(t, old.WriteFile("/tmp/x", make([]byte, 5<<20), 0o644))
	h.For("b")
	h.For("c")
	if h.Bytes() != 0 {
		t.Errorf("%d bytes counted for a home that is gone", h.Bytes())
	}
	ok(t, old.WriteFile("/tmp/x", []byte("still works"), 0o644))
	want(t, old.WriteFile("/tmp/x", make([]byte, 2<<20), 0o644), syscall.ENOSPC)
	if h.Bytes() != 0 {
		t.Error("it counts again")
	}
}

func TestAppendsShareTheirRoomSafely(t *testing.T) {
	f := root(t)
	put := func(p, s string) {
		if err := f.AppendFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := f.ReadFile(p); return string(b) }
	base := strings.Repeat("x", 1000)
	put("/a", base)
	put("/a", "1")
	before, _ := f.Stat("/a")
	_ = f.Copy("/a", "/b", 0o644)
	_ = f.Link("/a", "/c")
	put("/b", "B")
	put("/a", "A")
	put("/b", "B")
	if read("/a") != base+"1A" || read("/b") != base+"1BB" || read("/c") != base+"1A" || string(before.Data) != base+"1" {
		t.Errorf("%q %q %q", read("/a")[1000:], read("/b")[1000:], read("/c")[1000:])
	}
	put("/d", base+"1")
	put("/d", "D")
	put("/e", base)
	put("/e", "1E") // as long as /d, with room of its own
	_ = f.Copy("/d", "/e", 0o644)
	put("/e", "E")
	put("/d", "D")
	if d, _ := f.ReadFile("/d"); read("/e") != base+"1DE" || string(append(d, "x"...)) != base+"1DDx" || cap(d) != len(d) {
		t.Errorf("%q %q", read("/d")[1000:], read("/e")[1000:])
	}
	n := testing.AllocsPerRun(1000, func() { put("/a", "z") })
	i, _ := f.Stat("/a")
	if len(i.Data) != 2003 || n > 40 {
		t.Errorf("%d bytes, %v allocations", len(i.Data), n)
	}
}

// When everybody together holds too much, big files go, the rest stays, and whoever wrote what goes is told.
func TestCrowdedHomesLoseTheirBigFiles(t *testing.T) {
	h := NewHomes(NewTree(at).Freeze(), 100)
	h.Limit(8 << 20)
	var lost []string
	for i := range 20 {
		f := h.For(fmt.Sprint(i)).As(0, 0)
		f.By, f.OnLost = i, func(w Written) { lost = append(lost, fmt.Sprintf("%d%s:%d", i, w.Path, len(w.Data))) }
		_ = f.WriteFile("/small", []byte("small"), 0o644)
		_ = f.WriteFile("/big", make([]byte, 3<<20), 0o644)
		time.Sleep(time.Millisecond)
	}
	if h.Bytes() > 8<<20 {
		t.Errorf("%d bytes held", h.Bytes())
	}
	f := h.For("0").As(0, 0)
	if b, _ := f.ReadFile("/small"); string(b) != "small" {
		t.Error("the small file is gone too")
	}
	if _, err := f.Stat("/big"); err == nil {
		t.Error("the big file is still there")
	}
	if len(lost) < 17 || lost[0] != "0/big:3145728" {
		t.Errorf("told of %q", lost)
	}
}

// A program goes on writing to a file: what it says is made for whoever reads it, until somebody else writes there.
func TestGrow(t *testing.T) {
	f := root(t)
	ok(t, f.WriteFile("/tmp/log", []byte("before\n"), 0o600))
	born := f.Now()
	more := func(now time.Time) []byte { return bytes.Repeat([]byte("x\n"), int(now.Sub(born)/time.Second)) }
	ok(t, f.Grow("/tmp/log", 0o644, more, func(now time.Time) time.Time { return now }))
	one, err := f.ReadFile("/tmp/log")
	ok(t, err)
	two, err := f.ReadFile("/tmp/log")
	ok(t, err)
	if !bytes.HasPrefix(one, []byte("before\nx\n")) || !bytes.HasPrefix(two, one) || len(two) <= len(one) {
		t.Errorf("%q and then %q", one, two)
	}
	if i := stat(t, f, "/tmp/log"); i.Len() < int64(len(two)) || i.Mode.Perm() != 0o600 {
		t.Errorf("%d bytes, %v", i.Len(), i.Mode)
	}
	ok(t, f.AppendFile("/tmp/log", []byte("mine\n"), 0o644))
	one, _ = f.ReadFile("/tmp/log")
	two, _ = f.ReadFile("/tmp/log")
	if !bytes.Equal(one, two) || !bytes.HasSuffix(one, []byte("x\nmine\n")) {
		t.Errorf("after another wrote: %q and %q", one, two)
	}
	ok(t, f.WriteSized("/tmp/large", []byte("a"), 5<<20, Hole, 0o644))
	if err := f.Grow("/tmp/large", 0o644, more, nil); err == nil {
		t.Error("a file of 5 MB grows")
	}
	if err := f.Overlay().As(1000, 1000).Grow("/etc/passwd", 0o644, more, nil); err == nil {
		t.Error("anybody adds to /etc/passwd")
	}
	// Each such file holds what makes it, which its owner pays for until it is an ordinary one or gone.
	had, n := f.Overlay().Bytes(), 0
	for ; n < 5000 && f.Grow(fmt.Sprintf("/tmp/%d", n), 0o644, more, nil) == nil; n++ { //nolint:revive // it counts
	}
	if n == 5000 {
		t.Error("there is no end to them")
	}
	for i := range n {
		ok(t, f.Remove(fmt.Sprintf("/tmp/%d", i)))
	}
	if now := f.Overlay().Bytes(); now > had+int64(n)*1000 {
		t.Errorf("%d bytes are held after they are gone, and %d before", now, had)
	}
}
