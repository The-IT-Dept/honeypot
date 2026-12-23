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
	o := NewOverlay(base(), Limits{Bytes: 100, Nodes: 10})
	f := o.As(0, 0)
	want(t, f.WriteFile("/tmp/a", make([]byte, 101), 0o644), syscall.ENOSPC)
	for range 50 { // rewriting must not leak quota
		if err := f.WriteFile("/tmp/a", make([]byte, 90), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want(t, f.AppendFile("/tmp/a", make([]byte, 20), 0o644), syscall.ENOSPC)
	if err := f.Remove("/tmp/a"); err != nil {
		t.Fatal(err)
	}
	if o.Bytes() != 0 {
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

// Random operations must never panic, break the quota or leave a file without its parent.
func FuzzOps(f *testing.F) {
	f.Add([]byte("0/etc/passwd\x001/tmp/a\x002/tmp/a\x003/root\x004/tmp/b"))
	b := base()
	f.Fuzz(func(t *testing.T, in []byte) {
		o := NewOverlay(b, Limits{Bytes: 4096, Nodes: 64})
		x := o.As(0, 0)
		last := "/tmp/last"
		for _, op := range bytes.Split(in, []byte{0}) {
			if len(op) < 2 {
				continue
			}
			p := string(op[1:])
			switch op[0] % 8 {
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
			}
			last = p
		}
		var sum int64
		for p, n := range o.nodes {
			sum += cost(n)
			if n != nil && o.get(path.Dir(p)) == nil {
				t.Fatalf("%q has no parent", p)
			}
		}
		if sum != o.bytes || sum > 4096 {
			t.Fatalf("holds %d bytes, counted %d", sum, o.bytes)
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
