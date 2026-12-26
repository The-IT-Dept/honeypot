package vfs

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"testing"
	"time"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func base() *Tree {
	t := NewTree(at)
	t.File("/etc/passwd", 0o644, at, "root:x:0:0\n")
	t.File("/etc/shadow", 0o640, at, "secret\n")
	t.Dir("/root", 0o700, at)
	t.File("/root/a/b/c", 0o600, at, "deep")
	t.Dir("/tmp", 0o777|fs.ModeSticky, at)
	t.Link("/bin", "usr/bin", at)
	t.File("/usr/bin/ls", 0o755, at, "\x7fELF")
	t.Gen("/proc/now", 0o444, at, func(n time.Time) []byte { return []byte(n.Format(time.RFC3339)) })
	t.Link("/loop", "/loop", at)
	return t.Freeze()
}

func want(t *testing.T, err error, e syscall.Errno) {
	t.Helper()
	if !errors.Is(err, e) {
		t.Fatalf("got %v, want %v", err, e)
	}
}

func TestOverlaysAreSeparateAndTheBaseIsNeverChanged(t *testing.T) {
	b := base()
	x, y := NewOverlay(b, DefaultLimits).As(0, 0), NewOverlay(b, DefaultLimits).As(0, 0)
	if err := x.WriteFile("/etc/passwd", []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := x.RemoveAll("/root/a"); err != nil {
		t.Fatal(err)
	}
	if got, _ := y.ReadFile("/etc/passwd"); string(got) != "root:x:0:0\n" {
		t.Fatalf("another overlay sees %q", got)
	}
	if got, _ := y.ReadFile("/root/a/b/c"); string(got) != "deep" {
		t.Fatal("another overlay lost a file")
	}
	if _, err := x.Stat("/root/a/b/c"); err == nil {
		t.Fatal("removed tree still there")
	}
	if err := x.MkdirAll("/root/a", 0o755); err != nil {
		t.Fatal(err)
	}
	if l, _ := x.ReadDir("/root/a"); len(l) != 0 {
		t.Fatalf("a recreated directory still lists %v", l[0].Name)
	}
}

func TestPermissions(t *testing.T) {
	u := NewOverlay(base(), DefaultLimits).As(1000, 1000)
	_, err := u.ReadFile("/etc/shadow")
	want(t, err, syscall.EACCES)
	_, err = u.ReadDir("/root")
	want(t, err, syscall.EACCES)
	_, err = u.Stat("/root/a")
	want(t, err, syscall.EACCES)
	want(t, u.WriteFile("/etc/x", nil, 0o644), syscall.EACCES)
	if err := u.WriteFile("/tmp/x", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	want(t, u.Remove("/etc/passwd"), syscall.EACCES)
}

func TestSymlinksAndMissingPaths(t *testing.T) {
	f := NewOverlay(base(), DefaultLimits).As(0, 0)
	if !f.CanExec("/bin/ls") {
		t.Fatal("/bin/ls through the /bin link")
	}
	if r, _ := f.Resolve("/bin/ls"); r != "/usr/bin/ls" {
		t.Fatal(r)
	}
	_, err := f.Stat("/loop")
	want(t, err, syscall.ELOOP)
	_, err = f.Stat("/nope/deeper")
	want(t, err, syscall.ENOENT)
	want(t, f.WriteFile("/nope/deeper", nil, 0o644), syscall.ENOENT)
	_, err = f.Stat("/etc/passwd/x")
	want(t, err, syscall.ENOTDIR)
	if i, err := f.Stat("/../../etc/passwd"); err != nil || i.Path != "/etc/passwd" {
		t.Fatal(i.Path, err)
	}
}

func TestQuota(t *testing.T) {
	o := NewOverlay(base(), Limits{Bytes: 20_000, Nodes: 10})
	f := o.As(0, 0)
	want(t, f.WriteFile("/tmp/a", make([]byte, 20_001), 0o644), syscall.ENOSPC)
	for range 50 { // rewriting must not leak quota
		if err := f.WriteFile("/tmp/a", make([]byte, 15_000), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want(t, f.AppendFile("/tmp/a", make([]byte, 5_000), 0o644), syscall.ENOSPC)
	if err := f.Remove("/tmp/a"); err != nil {
		t.Fatal(err)
	}
	if o.Bytes() > 1000 { // the directory's new time
		t.Fatalf("%d bytes held after removal", o.Bytes())
	}
	var err error
	for i := range 20 {
		if err = f.WriteFile("/tmp/f"+strings.Repeat("x", i), nil, 0o644); err != nil {
			break
		}
	}
	want(t, err, syscall.ENOSPC)
}

func TestRenameMovesTrees(t *testing.T) {
	f := NewOverlay(base(), DefaultLimits).As(0, 0)
	if err := f.Rename("/root/a", "/tmp/z"); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile("/tmp/z/b/c"); err != nil || string(got) != "deep" {
		t.Fatal(string(got), err)
	}
	if _, err := f.Stat("/root/a"); err == nil {
		t.Fatal("source still there")
	}
	want(t, f.Rename("/tmp/z", "/tmp/z/b/q"), syscall.EINVAL)
}

// Random operations must never panic, miscount what is held or leave a file without its parent.
func FuzzOps(f *testing.F) {
	f.Add([]byte("0/etc/passwd\x001/tmp/a\x002/tmp/a\x003/root\x004/tmp/b"))
	f.Add([]byte("0/tmp/a\x008/tmp/b\x008/tmp/c\x002/tmp/b\x003/root/a\x00b/etc/two"))
	b := base()
	f.Fuzz(func(t *testing.T, in []byte) {
		lim := Limits{Bytes: 8192, Nodes: 64, Disk: 1 << 40}
		o := NewOverlay(b, lim)
		x := o.As(0, 0)
		last := "/tmp/last"
		for _, op := range bytes.Split(in, []byte{0}) {
			if len(op) < 2 {
				continue
			}
			p := string(op[1:])
			switch op[0] % 14 {
			case 0:
				_ = x.WriteFile(p, op, 0o644)
			case 1:
				_ = x.MkdirAll(p, 0o755)
			case 2:
				_ = x.RemoveAll(p)
			case 3:
				_ = x.Rename(last, p)
			case 4:
				_ = x.Symlink(last, p)
			case 5:
				_ = x.AppendFile(p, op, 0o600)
			case 6:
				_ = x.Chmod(p, 0o700)
			case 7:
				_, _ = x.ReadDir(p)
			case 8:
				_ = x.Link(last, p)
			case 9:
				_ = x.Truncate(p, int64(len(op))<<(op[1]%40), op[1] > 128, 0o644)
			case 10:
				_ = x.Copy(last, p, 0o644)
			case 11:
				_ = x.Remove(p)
			case 12:
				_ = x.SetAttr(p, Attr(op[1])&(Immutable|AppendOnly))
			case 13:
				x.Hide(p)
			}
			last = p
		}
		var sum int64
		names := map[*inode]int{}
		live := 0
		for p, n := range o.files {
			sum += entryCost + int64(len(p))
			if n == nil {
				continue
			}
			live++
			if names[n]++; names[n] == 1 {
				sum += n.held
			}
			if o.get(path.Dir(p)) == nil {
				t.Fatalf("%q has no parent", p)
			}
		}
		for i, n := range names {
			if i.names != n {
				t.Fatalf("a file with %d names counts %d", n, i.names)
			}
		}
		if sum != o.bytes || live > lim.Nodes+len(b.nodes) {
			t.Fatalf("holds %d bytes, counted %d; %d files", sum, o.bytes, live)
		}
	})
}

func TestOwnListsOnlyTheAttackersFiles(t *testing.T) {
	o := NewOverlay(base(), DefaultLimits)
	f := o.As(0, 0)
	_ = f.WriteFile("/tmp/x", []byte("mine"), 0o644)
	_ = f.Remove("/etc/passwd")
	if own := o.Own(); len(own) != 1 || own[0].Path != "/tmp/x" || string(own[0].Data) != "mine" {
		t.Fatalf("%+v", own)
	}
}

// Names cost nothing: a file that is made when read is made when somebody asks how long it is, and then once.
func TestSizesAreMadeWhenAskedFor(t *testing.T) {
	made, slow, waits := 0, true, 0
	tr := NewTree(time.Unix(0, 0))
	tr.Add("/keys/one", &Node{Mode: 0o600, Size: Measured, More: &More{Slow: func() bool { return slow }}, Gen: func(time.Time) []byte { made++; slow = false; return []byte("a key\n") }})
	tr.Gen("/keys/log", 0o644, time.Unix(0, 0), func(time.Time) []byte { made++; return []byte("a line\n") })
	f := NewOverlay(tr.Freeze(), DefaultLimits).As(0, 0)
	f.Idle = func() func() { waits++; return func() { waits += 10 } }
	l, err := f.ReadDir("/keys")
	if err != nil || len(l) != 2 || made != 0 {
		t.Fatal(l, err, made)
	}
	if i, err := f.Stat("/keys/one"); err != nil || !i.Mode.IsRegular() || made != 0 {
		t.Fatal(i, err, made)
	}
	if l[0].Len() != 7 || l[1].Len() != 6 || l[1].Len() != 6 || l[1].Blocks() != 8 || made != 2 {
		t.Errorf("%d and %d long, made %d times", l[0].Len(), l[1].Len(), made)
	}
	if waits != 11 {
		t.Errorf("the wait for the key was noted as %d", waits)
	}
	if b, err := f.ReadFile("/keys/one"); string(b) != "a key\n" || err != nil || waits != 11 {
		t.Errorf("%q %v %d", b, err, waits)
	}
	slow = true
	if b, err := f.ReadFile("/keys/one"); string(b) != "a key\n" || err != nil || waits != 22 {
		t.Errorf("%q %v %d", b, err, waits)
	}
}
