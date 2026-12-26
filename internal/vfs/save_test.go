package vfs

import (
	"bytes"
	"io"
	"io/fs"
	"slices"
	"testing"
	"time"
)

type shelf map[string][]byte

func (s shelf) Load(k string) []byte    { return s[k] }
func (s shelf) Save(k string, b []byte) { s[k] = b }

func savedTree() *Tree {
	at := time.Unix(1700000000, 0).UTC()
	t := NewTree(at)
	t.File("/etc/passwd", 0o644, at, "root:x:0:0\n")
	t.File("/etc/motd", 0o644, at, "hello\n")
	t.File("/usr/bin/ls", 0o755, at, "\x7fELFls")
	t.Dir("/tmp", 0o777, at)
	t.Gen("/var/log/syslog", 0o640, at, func(now time.Time) []byte { return []byte(now.Format(time.Kitchen)) })
	return t.Freeze()
}

// What a visitor did is there after a restart, whatever kind of thing it was.
func TestKept(t *testing.T) {
	disk := shelf{}
	h := NewHomes(savedTree(), 8)
	h.Keep(disk)
	f := h.For("a").As(0, 0)
	for _, err := range []error{f.MkdirAll("/root/.ssh", 0o700), f.WriteFile("/root/.ssh/authorized_keys", []byte("ssh-rsa \xff\xfe key"), 0o600), f.Remove("/etc/motd"),
		f.Symlink("/bin/sh", "/tmp/l"), f.Link("/root/.ssh/authorized_keys", "/tmp/hard"), f.Chmod("/usr/bin/ls", 0o4755), f.Chmod("/var/log/syslog", 0o600),
		f.WriteSized("/tmp/big", []byte("head"), 1<<30, Zeros, 0o644), f.Rename("/usr/bin/ls", "/tmp/ls"), f.WriteFile("/tmp/\xffodd", []byte("x"), 0o644), f.Chown("/tmp/big", 5, 6)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	before := h.For("a").Own()
	h.Save()

	h = NewHomes(savedTree(), 8)
	h.Keep(disk)
	o := h.For("a")
	f = o.As(0, 0)
	after := o.Own()
	if len(before) != len(after) {
		t.Fatalf("%d entries became %d", len(before), len(after))
	}
	for i, b := range before {
		a := after[i]
		if a.Path != b.Path || a.Mode != b.Mode || a.UID != b.UID || !a.MTime.Equal(b.MTime) || a.Ino != b.Ino || a.Target != b.Target || a.Len() != b.Len() || (b.Gen == nil) != (a.Gen == nil) {
			t.Errorf("%+v became %+v", b, a)
		}
	}
	if b, err := f.ReadFile("/root/.ssh/authorized_keys"); err != nil || string(b) != "ssh-rsa \xff\xfe key" {
		t.Errorf("%q %v", b, err)
	}
	if err := f.AppendFile("/tmp/hard", []byte("+"), 0); err != nil {
		t.Error(err)
	}
	if b, _ := f.ReadFile("/root/.ssh/authorized_keys"); string(b) != "ssh-rsa \xff\xfe key+" {
		t.Errorf("the hard link is another file now: %q", b)
	}
	if _, err := f.Stat("/etc/motd"); err == nil {
		t.Error("a deleted file is back")
	}
	if x := h.For("b").Own(); len(x) != 0 {
		t.Errorf("another visitor has %v", x)
	}
}

// Room is made by writing the oldest away, not by losing it.
func TestEvictedIsKept(t *testing.T) {
	disk := shelf{}
	h := NewHomes(savedTree(), 2)
	h.Keep(disk)
	for _, k := range []string{"a", "b", "c", "d"} {
		if err := h.For(k).As(0, 0).WriteFile("/tmp/mine", []byte(k), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"a", "b", "c", "d"} {
		if b, err := h.For(k).As(0, 0).ReadFile("/tmp/mine"); string(b) != k {
			t.Errorf("%s: %q %v", k, b, err)
		}
	}
	h = NewHomes(savedTree(), 8)
	h.Keep(disk)
	h.Limit(2 << 20)
	for _, k := range []string{"e", "f", "g"} {
		if err := h.For(k).As(0, 0).WriteFile("/tmp/mine", slices.Repeat([]byte(k), 900<<10), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := h.For("e").As(0, 0).ReadFile("/tmp/mine"); len(b) != 900<<10 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
}

func FuzzRestore(f *testing.F) {
	h := NewHomes(savedTree(), 1)
	d := shelf{}
	h.Keep(d)
	x := h.For("a").As(0, 0)
	_ = x.WriteFile("/tmp/a", []byte("b"), 0o644)
	_ = x.Link("/tmp/a", "/tmp/c")
	_ = x.Remove("/etc/motd")
	h.Save()
	f.Add(d["a"])
	f.Add([]byte(`[{"Path":"L3RtcC9hL2I=","Mode":420,"Data":"eA=="},{"Path":"L3RtcC9h","Mode":2147484159,"Size":-5,"Rest":200},{"Path":"Lw==","Gone":true}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		o := NewOverlay(h.Base(), Limits{Bytes: 1 << 20, Nodes: 100, Disk: 1 << 30})
		o.fill(bytes.NewReader(b))
		if o.Bytes() > 1<<20 || len(o.files) > 100 {
			t.Error("more than the limits allow")
		}
		s := o.As(0, 0)
		if i, err := s.Stat("/"); err != nil || !i.Mode.IsDir() {
			t.Fatal("the root is gone")
		}
		for _, i := range o.Own() {
			if p, err := s.Stat(i.Path); err == nil && p.Mode&^(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky|kinds) != 0 {
				t.Errorf("%s has mode %v", i.Path, p.Mode)
			}
			_, _ = s.ReadFile(i.Path)
			_ = s.RemoveAll(i.Path)
		}
		if s, _ := o.snapshot(); s.write(io.Discard) != nil {
			t.Error("it cannot be saved again")
		}
	})
}
