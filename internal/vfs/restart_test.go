package vfs

import (
	"testing"
	"time"
)

func TestRestart(t *testing.T) {
	was := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	b := NewTree(was)
	b.File("/etc/x", 0o644, was, "x")
	b.File("/run/x.pid", 0o644, was, "1")
	b.File("/tmp/.X11", 0o644, was, "")
	b.Add("/proc/uptime", &Node{Mode: 0o444, MTime: was, Gen: func(time.Time) []byte { return []byte("long") }, More: &More{Again: func(_, boot, _ time.Time) []byte { return []byte(boot.Format("15:04")) }}})
	b.Freeze()
	h := NewHomes(b, 4)
	k := shelf{}
	h.Keep(k)
	o := h.For("a")
	f := o.As(0, 0)
	for _, p := range []string{"/etc/mine", "/tmp/mine", "/run/mine", "/dev/shm/mine", "/tmp/d/mine"} {
		_ = f.MkdirAll("/tmp/d", 0o755)
		_ = f.MkdirAll("/dev/shm", 0o755)
		if err := f.WriteFile(p, []byte("m"), 0o644); err != nil {
			t.Fatal(p, err)
		}
	}
	if f.Remove("/run/x.pid") != nil || f.Remove("/etc/x") != nil {
		t.Fatal("not removed")
	}
	o.SetState("keep", []byte(`1`))
	o.SetState("lose", []byte(`2`))
	boot := time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)
	o.Restart(boot.Add(-time.Minute), boot, "lose")

	check := func(o *Overlay) {
		t.Helper()
		f := o.As(0, 0)
		for p, want := range map[string]bool{"/etc/mine": true, "/tmp/mine": false, "/tmp/d": false, "/run/mine": false, "/dev/shm/mine": false, "/run/x.pid": true, "/etc/x": false, "/tmp/.X11": true} {
			if _, err := f.Lstat(p); (err == nil) != want {
				t.Errorf("%s: %v", p, err)
			}
		}
		if s, _ := f.ReadFile("/proc/uptime"); string(s) != "05:06" {
			t.Errorf("uptime %q", s)
		}
		if i, _ := f.Lstat("/run/x.pid"); !i.MTime.Equal(boot) {
			t.Error("its file in /run is older than the machine", i.MTime)
		}
		if down, up := o.Restarted(); string(o.State("keep")) != "1" || o.State("lose") != nil || !up.Equal(boot) || !down.Equal(boot.Add(-time.Minute)) {
			t.Errorf("state %q %q %s %s", o.State("keep"), o.State("lose"), down, up)
		}
	}
	check(o)
	h.Save()
	h = NewHomes(b, 4)
	h.Keep(k)
	check(h.For("a"))
	other := h.For("b")
	if _, up := other.Restarted(); !up.IsZero() || other.State("keep") != nil {
		t.Error("another source's machine was restarted too")
	}
	held := o.Bytes()
	o.SetState("keep", nil)
	if held-o.Bytes() != 1 {
		t.Errorf("%d bytes given back", held-o.Bytes())
	}
}
