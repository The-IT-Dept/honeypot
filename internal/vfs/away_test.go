package vfs

import (
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"
)

type noise int

func (n noise) Fill(b []byte, off int64, mark uint64) { made(uint64(n)+mark).Fill(b, off, 0) } //nolint:gosec // it is small

// manyKinds has a file of every kind that restoring has to tell apart.
func manyKinds() *Tree {
	at := time.Unix(1700000000, 0).UTC()
	t := NewTree(at)
	t.File("/etc/passwd", 0o644, at, "root:x:0:0\n")
	t.File("/usr/bin/ls", 0o755, at, "\x7fELFls")
	t.File("/usr/bin/perl", 0o755, at, "\x7fELFperl")
	t.HardLink("/usr/bin/perl5", "/usr/bin/perl")
	t.Dir("/tmp", 0o777, at)
	t.Dir("/dev/shm", 0o777, at)
	t.Dir("/run/x", 0o777, at)
	t.Gen("/var/log/syslog", 0o640, at, func(now time.Time) []byte { return []byte(now.Format(time.Kitchen)) })
	t.Add("/raid/long", &Node{Mode: 0o644, MTime: at, Size: 1 << 20, Body: NewBody("/raid/long", noise(5), 1<<20)})
	t.Add("/raid/short", &Node{Mode: 0o644, MTime: at, Size: 300, Body: NewBody("/raid/short", noise(6), 300)})
	return t.Freeze()
}

// Two visitors do the same things, whatever comes to mind. The files of one are put away again and again, and the machine
// under them is made again. Neither he nor any command of his finds anything that the other does not.
func TestNobodyCanTell(t *testing.T) {
	seeds := uint64(60)
	if testing.Short() {
		seeds = 10
	}
	for seed := range seeds {
		if s := tell(t, rand.New(rand.NewPCG(seed, 1))); s != "" { //nolint:gosec // the same each time
			t.Fatalf("%d: %s", seed, s)
		}
	}
}

func tell(t *testing.T, r *rand.Rand) string {
	t.Helper()
	now := time.Unix(1700001234, 567)
	var hs [2]*Homes
	var who [2]*FS
	for i := range hs {
		hs[i] = NewHomes(manyKinds(), 8)
		hs[i].Keep(&cabinet{})
		hs[i].Remake(manyKinds)
		hs[i].Mark = func(string) uint64 { return 99 }
		who[i] = hs[i].For("a").As(0, 0)
		who[i].Now = func() time.Time { return now }
		who[i].o.Watch("/tmp")
	}
	paths := strings.Fields("/tmp/a /tmp/b /tmp/\xff /tmp/d /tmp/d/e /tmp/d/f /dev/shm/x /dev/shm/y /run/x/k /etc/passwd /usr/bin/ls /usr/bin/perl /usr/bin/perl5 /var/log/syslog /raid/long /raid/short /raid/n /usr/bin /tmp /etc /raid")
	var did []string
	for range 60 {
		now = now.Add(time.Duration(r.IntN(5000)) * time.Millisecond)
		op, a, b, n, m := r.IntN(20), paths[r.IntN(len(paths))], paths[r.IntN(len(paths))], r.IntN(400), r.IntN(1<<30)
		did = append(did, fmt.Sprintf("%d %q %q %d %d", op, a, b, n, m))
		var said [2]string
		for i, f := range who {
			said[i] = fmt.Sprint(one(f, now, op, a, b, n, m))
		}
		if r.IntN(3) == 0 {
			hs[1].Rest(0, 0)
			if r.IntN(2) == 0 {
				hs[1].Lie(0)
			}
		}
		for i, f := range who {
			said[i] += fmt.Sprintf("\n%d used, %q gone, %d his own, %q moved, %d of state\n", f.o.Used("/"), f.o.Gone(), len(f.o.Own()), f.o.Moved(), len(f.o.State(fmt.Sprint(m%5)))) + everything(t, f)
		}
		if said[0] == said[1] {
			continue
		}
		x, y := strings.Split(said[0], "\n"), strings.Split(said[1], "\n")
		for i := range min(len(x), len(y)) {
			if x[i] != y[i] {
				return fmt.Sprintf("one has\n%s\nand the other\n%s\nafter\n%s", x[i], y[i], strings.Join(did, "\n"))
			}
		}
		return "one has more than the other after\n" + strings.Join(did, "\n")
	}
	return ""
}

// some are what touch can set that is not of this century, or none at all.
func some(n int) time.Time {
	return []time.Time{time.Unix(0, 0), time.Date(1901, 12, 31, 0, 0, 0, 0, time.UTC), time.Date(2440, 1, 1, 0, 0, 0, 5, time.UTC), time.Unix(1600000000, 5)}[n%4]
}

func one(f *FS, now time.Time, op int, a, b string, n, m int) error {
	switch op {
	case 0:
		return f.WriteFile(a, []byte(strings.Repeat("x", n)), 0o644)
	case 1:
		return f.AppendFile(a, []byte(strings.Repeat("y", n)), 0o644)
	case 2:
		return f.Remove(a)
	case 3:
		return f.RemoveAll(a)
	case 4:
		return f.Rename(a, b)
	case 5:
		return f.Link(a, b)
	case 6:
		return f.Symlink(a, b)
	case 7:
		return f.Mkdir(a, 0o755)
	case 8:
		return f.Chmod(a, 0o600)
	case 9:
		return f.Chown(a, n, 5)
	case 10:
		return f.Truncate(a, int64(m>>(n%31)), n%2 == 0, 0o644)
	case 11:
		return f.WriteSized(a, []byte("head"), int64(n), Rest(n%3), 0o644) //nolint:gosec // at most 2
	case 12:
		return f.Copy(a, b, 0o644)
	case 13:
		return f.SetTimes(a, some(n), some(m), n%7 != 0)
	case 14:
		return f.SetAttr(a, Attr(n)&^(Immutable|AppendOnly)) //nolint:gosec // it is small
	case 15:
		return f.Mknod(a, 0o666|fs.ModeDevice|fs.ModeCharDevice, n, m)
	case 16: // pieces of big files, with a text before them
		x, err := f.Open(a)
		if err != nil || x.Body == nil || len(x.Body.parts) == 0 {
			return err
		}
		return f.WriteBody(b, Held([]byte("abc")[:1+n%3]).Join(x.Body.Slice(int64(n), int64(m%200))), n%2 == 0, 0o644)
	case 17:
		return f.Grow(a, 0o644, func(now time.Time) []byte { return []byte(now.Format(time.Kitchen)) }, func(now time.Time) time.Time { return now.Truncate(time.Minute) })
	case 18:
		f.o.Restart(now.Add(-time.Minute), now)
	default:
		f.o.SetState(fmt.Sprint(m%5), []byte(strings.Repeat("s", n*60)))
		if !f.o.Derive(a, func(was []byte) []byte { return append([]byte("more"), was...) }) {
			return errors.New("not derived")
		}
	}
	return nil
}

// What was written once may have had to make room on the disk for others since. It is written again before the files go.
func TestWhatIsNotOnTheDiskStays(t *testing.T) {
	c := &cabinet{}
	h := NewHomes(savedTree(), 8)
	h.Keep(c)
	f := h.For("a").As(0, 0)
	ok(t, f.WriteFile("/tmp/x", []byte("x"), 0o644))
	h.Save()
	delete(c.m, "a")
	h.Rest(0, 0)
	if b, err := f.ReadFile("/tmp/x"); string(b) != "x" {
		t.Errorf("%q, %v", b, err)
	}
}

// Who asks what a file was when the machine came does not keep a machine of his own by it.
func TestAllAreOnTheSameMachine(t *testing.T) {
	h := NewHomes(savedTree(), 8)
	h.Keep(&cabinet{})
	h.Remake(savedTree)
	a, b := h.For("a"), h.For("b")
	_, _ = a.As(0, 0).Stat("/etc/motd")
	h.Rest(0, 0)
	h.Lie(0)
	_ = a.Original("/etc/motd") // which is no visit
	h.Lie(0)
	if a.Original("/etc/motd") != b.Original("/etc/motd") {
		t.Error("there are two")
	}
}

// Whoever comes in is not to wait until the files of another are read back, which may take long.
func TestNobodyWaitsForAnothersFiles(t *testing.T) {
	h := NewHomes(savedTree(), 8)
	h.Keep(&cabinet{})
	o := h.For("a")
	ok(t, o.As(0, 0).WriteFile("/tmp/x", []byte("x"), 0o644))
	o.mu.Lock() // as wake has it
	var rest sync.WaitGroup
	rest.Go(func() { h.Rest(0, 0) })
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { h.For("b"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("he waits")
	}
	o.mu.Unlock()
	rest.Wait()
}
