package box

import (
	"bytes"
	"fmt"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Whoever fills his containers loses his own oldest, and what was about to start in one that went does not go on.
func TestContainersGiveWay(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	big, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	open := func(src netip.Addr, id string) *Box {
		return Open(d, src, Spec{ID: id, Host: "h", Image: "alpine", Started: time.Now()})
	}
	theirs := open(other, "theirs")
	var first *Box
	for i := range perSource - 1 {
		b := open(big, fmt.Sprint("b", i))
		if first == nil {
			first = b
		}
		if err := b.FS().WriteFile("/tmp/x", bytes.Repeat([]byte("x"), 24<<20), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if peek(d, big, "b0") != nil || peek(d, big, fmt.Sprint("b", perSource-2)) == nil || peek(d, other, "theirs") != theirs {
		t.Error("the wrong container went")
	}
	ended := make(chan int, 1)
	first.Start(svc.NewSession(d.Bus, "docker", netip.AddrPortFrom(big, 4000), 2375), shell.Options{}, []string{"sh", "-c", "while :; do sleep 1; done"}, func(code int) { ended <- code })
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Error("it runs in a container that is gone")
	}
}

// Each container that mounts the root of the machine has a tree with all of its files. Forty-eight of them, which a few
// DaemonSets make, took half a gigabyte that nobody had counted.
func TestMountedRootsAreCounted(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	src := netip.MustParseAddr("192.0.2.3")
	live := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC() // what pools hold goes with the second
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc) //nolint:gosec // far below the limit
	}
	open := func(id string) *Box {
		t.Cleanup(func() { Close(d, src, id) })
		return Open(d, src, Spec{ID: id, Host: "h", Image: "alpine", Binds: []string{"/:/host"}, Started: time.Now()})
	}
	open("first")
	before := live()
	one := open("second").base
	if took := live() - before; one < 1<<20 || took > one*5/4 || took < one/2 {
		t.Errorf("a container took %d and counts as %d", took, one)
	}
	for i := range perSource {
		open(fmt.Sprint("r", i))
	}
	if peek(d, src, fmt.Sprint("r", perSource-1)) == nil {
		t.Error("the newest went")
	}
	boxes.Lock()
	defer boxes.Unlock()
	var all int64
	for _, b := range boxes.m {
		all += b.base
	}
	if all > maxHeld() {
		t.Errorf("%d bytes of trees are held", all)
	}
}

// A login that started one container after another held all of them until it was over.
func TestAContainerThatWentIsForgotten(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	src := netip.MustParseAddr("192.0.2.4")
	sess := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(src, 4000), 22)
	var kept atomic.Int64
	defer func(f func(*shell.Sys, vfs.Written)) { shell.OnFile = f }(shell.OnFile)
	shell.OnFile = func(_ *shell.Sys, w vfs.Written) {
		if string(w.Data) == "mark\n" {
			kept.Add(1)
		}
	}
	var gone []weak.Pointer[vfs.Homes] // which hold the most, and sessions knew them
	for i := range 3 {
		id := fmt.Sprint("g", i)
		b := Open(d, src, Spec{ID: id, Host: "h", Image: "alpine", Started: time.Now()})
		over := make(chan int, 1)
		b.Start(sess, shell.Options{}, []string{"sh", "-c", "(echo mark; cat) > /tmp/x"}, func(code int) { over <- code })
		<-over
		gone = append(gone, weak.Make(b.Deps.Homes))
		Close(d, src, id)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		runtime.GC()
		left := 0
		for _, b := range gone {
			if b.Value() != nil {
				left++
			}
		}
		if left == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d containers are still there", left)
		}
	}
	if n := kept.Load(); n != 3 {
		t.Errorf("%d files were recorded", n)
	}
	sess.End()
	if n := kept.Load(); n != 3 {
		t.Errorf("%d files were recorded in the end", n)
	}
}

// Containers that grow after they were made give way too, and so do images.
func TestContainersThatGrowGiveWay(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	src := netip.MustParseAddr("192.0.2.4")
	var l []*Box
	for i := range 9 {
		b := Open(d, src, Spec{ID: fmt.Sprint("g", i), Host: "h", Image: "alpine", Started: time.Now()})
		t.Cleanup(func() { Close(d, src, b.ID) })
		l = append(l, b)
	}
	for i, b := range l {
		if err := b.FS().WriteFile("/tmp/x", bytes.Repeat([]byte("x"), 7<<20), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := b.FS().WriteFile("/tmp/y", bytes.Repeat([]byte("y"), 12<<20), 0o644); err != nil {
			t.Fatal(err)
		}
		b.Keep(fmt.Sprint("image", i))
		b.Sync(true)
	}
	var all int64
	boxes.Lock()
	for _, b := range boxes.m {
		all += b.homes.Bytes() + b.base
	}
	boxes.Unlock()
	if all > maxHeld() {
		t.Errorf("%d bytes in containers", all)
	}
	if peek(d, src, "g8") == nil || peek(d, src, "g0") != nil {
		t.Error("the wrong ones went")
	}
	for i := range 40 {
		l[8].Keep(fmt.Sprint("more", i))
	}
	l[8].Keep("more39")
	layers.Lock()
	defer layers.Unlock()
	sum := int64(0)
	for _, n := range layers.bytes {
		sum += n
	}
	if layers.all > maxHeld()/4 || layers.all != sum || len(layers.files) != len(layers.order) || len(layers.files) != len(layers.bytes) || len(layers.files["more39"]) == 0 {
		t.Errorf("%d bytes in images, by another count %d", layers.all, sum)
	}
}
