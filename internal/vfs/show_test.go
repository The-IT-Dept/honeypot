package vfs

import (
	"testing"
	"time"
)

func TestShow(t *testing.T) {
	at := time.Unix(1700000000, 0)
	far := NewTree(at)
	far.File("/x/a/f", 0o644, at, "far")
	far.Add("/x/big", &Node{Mode: 0o644, MTime: at, Size: 1 << 40})
	near := NewTree(at)
	near.Dir("/m", 0o755, at)
	o := NewOverlay(near.Freeze(), Limits{Bytes: 1 << 20, Nodes: 100, Disk: 1 << 30})
	from, f := NewOverlay(far.Freeze(), Limits{Bytes: 1 << 20, Nodes: 100, Disk: 1 << 30}).As(0, 0), o.As(0, 0)
	if err := f.Show("/m", from, "/x", 50, false); err != nil {
		t.Fatal(err)
	}
	if b, err := f.ReadFile("/m/a/f"); string(b) != "far" {
		t.Errorf("read %q, %v", b, err)
	}
	if n := o.Used("/"); n != 0 || len(o.Own()) != 0 {
		t.Errorf("another machine's files take %d bytes here, and %d are the visitor's", n, len(o.Own()))
	}
	if err := f.WriteFile("/m/a/f", []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if l := f.Unshow("/m"); len(l) != 1 || string(l[0].Data) != "mine" {
		t.Errorf("wrote %v", l)
	}
	if l, _ := f.ReadDir("/m"); len(l) != 0 {
		t.Errorf("%d files are left", len(l))
	}
	if b, _ := from.ReadFile("/x/a/f"); string(b) != "far" {
		t.Errorf("the other machine has %q", b)
	}
	if err := f.Show("/m", from, "/x", 50, true); err != nil || f.RemoveAll("/m/a") == nil {
		t.Errorf("%v, and what is read only can be removed", err)
	}
}
