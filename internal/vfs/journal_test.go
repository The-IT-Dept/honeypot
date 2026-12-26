package vfs

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"weak"
)

// visit is a visitor's view, and what is recorded of their files.
func visit(t *testing.T) (f *FS, settled func(When) string, lost func() string) {
	t.Helper()
	f = root(t)
	f.By = "visitor"
	var gone []Written
	f.OnLost = func(w Written) {
		_, _ = f.Stat(w.Path) // it may use the file system
		gone = append(gone, w)
	}
	say := func(l []Written) string {
		var out []string
		for _, w := range l {
			out = append(out, w.Path+"="+string(w.Data))
		}
		return strings.Join(out, " ")
	}
	return f, func(when When) string { return say(f.o.Settled(f.By, when)) }, func() string {
		s := say(gone)
		gone = nil
		return s
	}
}

func same(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAFileThatGrowsIsRecordedOnceWhole(t *testing.T) {
	f, settled, lost := visit(t)
	for i := range 5 {
		ok(t, f.AppendFile("/tmp/a", []byte{byte('0' + i)}, 0o644))
		same(t, settled(Line), "")
	}
	same(t, settled(Ready), "")
	same(t, settled(Line), "/tmp/a=01234") // a line that did not touch it
	same(t, settled(End), "")
	ok(t, f.AppendFile("/tmp/a", []byte("5"), 0o644))
	ok(t, f.Chmod("/tmp/a", 0o755))
	same(t, settled(Ready), "/tmp/a=012345")
	ok(t, f.Chmod("/tmp/a", 0o700))
	same(t, settled(End), "")
	ok(t, f.WriteFile("/tmp/b", []byte("b"), 0o644))
	ok(t, f.Rename("/tmp/b", "/tmp/c"))
	same(t, settled(Ready), "/tmp/c=b")
	ok(t, f.WriteFile("/tmp/d", []byte("d"), 0o644))
	same(t, settled(End), "/tmp/d=d")
	same(t, lost(), "")
}

func TestAFileThatGoesAgainIsHandedOver(t *testing.T) {
	f, settled, lost := visit(t)
	ok(t, f.WriteFile("/tmp/a", []byte("a"), 0o755))
	ok(t, f.Remove("/tmp/a"))
	same(t, lost(), "/tmp/a=a")
	ok(t, f.WriteFile("/tmp/b", []byte("one"), 0o755))
	ok(t, f.WriteFile("/tmp/b", []byte("one two"), 0o755)) // it goes on
	same(t, lost(), "")
	ok(t, f.WriteFile("/tmp/b", nil, 0o755))
	same(t, lost(), "/tmp/b=one two")
	ok(t, f.Mkdir("/tmp/d", 0o755))
	ok(t, f.WriteFile("/tmp/d/c", []byte("c"), 0o755))
	ok(t, f.Link("/tmp/d/c", "/tmp/e"))
	ok(t, f.RemoveAll("/tmp/d"))
	same(t, lost(), "") // it has another name
	ok(t, f.WriteFile("/tmp/g", []byte("g"), 0o755))
	ok(t, f.Rename("/tmp/g", "/tmp/e")) // which now goes
	same(t, lost(), "/tmp/d/c=c")
	same(t, settled(End), "/tmp/e=g")
}

func TestTheMachinesOwnFilesAreNotRecorded(t *testing.T) {
	f, settled, lost := visit(t)
	own := f.o.As(0, 0)
	ok(t, own.WriteFile("/etc/shadow", []byte("x"), 0o600))
	ok(t, f.WriteFile("/tmp/a", []byte("a"), 0o644))
	f.o.Recorded("/tmp/a") // by the caller
	ok(t, f.Mkdir("/tmp/d", 0o755))
	ok(t, f.WriteFile("/tmp/empty", nil, 0o755))
	ok(t, f.Remove("/tmp/a"))
	same(t, settled(End)+lost(), "")
}

func TestDirectoriesThatAreGoneCostNothing(t *testing.T) {
	f, _, _ := visit(t)
	f.OnLost = nil
	used := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	bytes, before := f.o.bytes, used()
	for i := range 10_000 {
		d := fmt.Sprintf("/tmp/%0100d/%0100d", i, i)
		ok(t, f.MkdirAll(d, 0o755))
		ok(t, f.WriteFile(d+"/x", []byte("x"), 0o644))
		ok(t, f.RemoveAll(d[:105]))
		f.o.Settled(f.By, End)
	}
	if n := int64(used()) - int64(before); n > 1<<20 || len(f.o.kids) > 5 {
		t.Errorf("%d bytes and %d lists are left", n, len(f.o.kids))
	}
	if f.o.bytes > bytes+1000 {
		t.Errorf("%d bytes are still charged", f.o.bytes-bytes)
	}
}

// The files of a visitor are kept for longer than his processes, which OnLost leads to.
func TestAnOverlayForgetsWhoWrote(t *testing.T) {
	o := root(t).o
	writer := func() weak.Pointer[[4096]byte] {
		procs := new([4096]byte)
		f := o.As(0, 0)
		f.By, f.OnLost = "visitor", func(Written) { procs[0]++ }
		if err := f.Mkdir("/tmp/a", 0o755); err != nil {
			t.Fatal(err)
		}
		return weak.Make(procs)
	}()
	runtime.GC()
	if writer.Value() != nil {
		t.Error("it is still in memory")
	}
	runtime.KeepAlive(o)
}
