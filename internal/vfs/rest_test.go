package vfs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cabinet is a shelf that is read and written piece by piece, by many at once, and may be full.
type cabinet struct {
	mu   sync.Mutex
	m    map[string][]byte
	full bool
}

func (c *cabinet) Load(string) []byte  { panic("all at once") }
func (c *cabinet) Save(string, []byte) { panic("all at once") }

func (c *cabinet) Write(k string, put func(io.Writer) error) bool {
	var b bytes.Buffer
	if c.full || put(&b) != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string][]byte{}
	}
	c.m[k] = b.Bytes()
	return true
}

func (c *cabinet) Read(k string) io.ReadCloser {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.m[k]; b != nil {
		return io.NopCloser(bytes.NewReader(b))
	}
	return nil
}

// everything is all that can be found out about the files.
func everything(t *testing.T, f *FS) string {
	t.Helper()
	var b strings.Builder
	var in func(dir string)
	in = func(dir string) {
		l, err := f.ReadDir(dir)
		if err != nil {
			t.Fatal(dir, err)
		}
		for _, i := range l {
			c, err := f.ReadFile(i.Path)
			if err != nil {
				c = nil
			}
			_, _ = fmt.Fprintln(&b, i.Path, i.Mode, i.UID, i.GID, i.Ino, f.Links(i), i.Len(), i.Blocks(), i.MTime.UnixNano(), i.Accessed().UnixNano(), i.CTime.Time().UnixNano(), i.BTime.Time().UnixNano(), i.Target, i.Attr, len(c), digestOf(&Node{Data: c}))
			if i.Mode.IsDir() {
				in(i.Path)
			}
		}
	}
	in("/")
	return b.String()
}

// The files of somebody who has gone are on the disk only, and he finds all of it as it was: so does a session that he
// has left open.
func TestWhatRestsIsWhatItWas(t *testing.T) {
	c := &cabinet{}
	h := NewHomes(savedTree(), 8)
	h.Keep(c)
	made := 0
	h.Remake(func() *Tree { made++; return savedTree() })
	o := h.For("a")
	f := o.As(0, 0)
	f.Now = func() time.Time { return time.Unix(1700001234, 567) }
	ok(t, errors.Join(f.MkdirAll("/root/.ssh", 0o700), f.WriteFile("/root/.ssh/authorized_keys", []byte("ssh-rsa \xff\xfe key"), 0o600), f.Remove("/etc/motd"),
		f.Symlink("/bin/sh", "/tmp/l"), f.Link("/root/.ssh/authorized_keys", "/tmp/hard"), f.Chmod("/usr/bin/ls", 0o4755), f.Chmod("/var/log/syslog", 0o600),
		f.WriteSized("/tmp/large", []byte("head"), 1<<30, Zeros, 0o644), f.Truncate("/tmp/large", 1000, false, 0o644), f.AppendFile("/tmp/large", []byte("tail"), 0o644), f.Rename("/usr/bin/ls", "/tmp/ls"), f.WriteFile("/tmp/big", bytes.Repeat([]byte("big "), 1<<20), 0o644)))
	if !o.Derive("/etc/passwd", func(was []byte) []byte { return append(bytes.Clone(was), "more\n"...) }) {
		t.Fatal("not derived")
	}
	o.SetState("docker", []byte("some"))
	was, used, last := everything(t, f), o.Used("/"), f.o.disk
	base := h.Base()

	for range 2 {
		if n := h.Rest(time.Hour, 0); n != 0 || o.away.Load() {
			t.Fatal("it was put away while in use")
		}
		if n := h.Rest(0, 0); n < 4<<20 || h.Bytes() > 4000 || h.Bytes() != o.Bytes() {
			t.Fatalf("%d bytes went and %d stay", n, h.Bytes())
		}
		if h.Lie(time.Hour) != 0 || h.Lie(0) != base.Len() || h.base.Load() != nil {
			t.Fatal("the tree stays")
		}
		if string(o.State("docker")) != "some" || !o.away.Load() || h.For("a") != o || h.Loaded("a") != o || !o.away.Load() {
			t.Fatal("its state is not at hand")
		}
		if now := everything(t, f); now != was || h.For("a").Used("/") != used {
			t.Fatalf("it is\n%s\nand was\n%s", now, was)
		}
		if h.Bytes() < 4<<20 || made == 0 {
			t.Fatalf("%d bytes counted, %d trees made", h.Bytes(), made)
		}
		h.Save() // nothing has changed
	}
	ok(t, f.WriteFile("/tmp/new", nil, 0o644))
	if i, _ := f.Stat("/tmp/new"); i.Ino <= last {
		t.Error("an inode number is given out again")
	}
	for _, p := range []string{"/tmp/new", "/tmp/big", "/root/.ssh/authorized_keys"} {
		ok(t, f.Remove(p))
	}
	was = everything(t, f)
	h.Rest(0, 0)
	if now := everything(t, f); now != was {
		t.Errorf("what was removed is back:\n%s", now)
	}
	c.full = true
	ok(t, f.WriteFile("/tmp/new", []byte("x"), 0o644))
	if h.Rest(0, 0) != 0 || h.Lie(0) != 0 {
		t.Error("it was put away where there is no room")
	}
	if b, _ := f.ReadFile("/tmp/new"); string(b) != "x" {
		t.Error("and is lost")
	}
}

// Who holds most for longest goes first, and nobody more than need be.
func TestTheLargestRestsFirst(t *testing.T) {
	h, in := NewHomes(savedTree(), 8), NewHomes(savedTree(), 8)
	h.Keep(&cabinet{})
	in.Keep(&cabinet{})
	in.Within(h)
	put := func(h *Homes, k string, mb int, ago time.Duration) *Overlay {
		o := h.For(k)
		ok(t, o.As(0, 0).WriteFile("/tmp/x", make([]byte, mb<<20), 0o644))
		o.used.Store(time.Now().Add(-ago).UnixNano())
		return o
	}
	small, now, other, big := put(h, "small", 1, time.Hour), put(h, "now", 9, 0), put(in, "other", 3, time.Hour), put(h, "big", 5, time.Hour)
	h.Rest(time.Minute, 14<<20)
	if !big.away.Load() || other.away.Load() || small.away.Load() {
		t.Error("not the biggest")
	}
	h.Rest(time.Minute, 11<<20)
	if !other.away.Load() || small.away.Load() {
		t.Error("not the next")
	}
	h.Rest(time.Minute, 0)
	if !small.away.Load() || now.away.Load() {
		t.Error("not the last")
	}
	// At the limit the idle go to the disk before anybody loses a file.
	h.Limit(12 << 20)
	_, _ = big.As(0, 0).ReadFile("/tmp/x")
	big.used.Store(time.Now().Add(-time.Hour).UnixNano())
	put(h, "now", 10, 0)
	for _, o := range []*Overlay{small, now, other, big} {
		if i, err := o.As(0, 0).Stat("/tmp/x"); err != nil || i.Len() == 0 {
			t.Error("a file is gone", err)
		}
	}
}

// Whatever goes on meanwhile, nothing is lost.
func TestRestingAmongTheBusy(t *testing.T) {
	h := NewHomes(savedTree(), 8)
	h.Keep(&cabinet{})
	h.Remake(savedTree)
	var work, rest sync.WaitGroup
	done := make(chan struct{})
	for range 4 { // who all want to put away the same
		rest.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					h.Rest(0, 0)
					h.Lie(0)
					h.Save()
					h.Limit(1) // everybody holds too much
					h.settle(nil)
					h.Limit(DefaultTotal)
				}
			}
		})
	}
	idle := h.For("idle")
	ok(t, idle.As(0, 0).WriteFile("/tmp/x", make([]byte, 100<<10), 0o644))
	idle.used.Store(1) // so that he goes first
	for i := range 6 {
		work.Go(func() {
			f, p := h.For(fmt.Sprint(i/2)).As(0, 0), fmt.Sprint("/tmp/", i)
			for n := range 200 {
				if err := f.AppendFile(p, []byte{byte(n)}, 0o644); err != nil {
					t.Error(err)
				}
				f.o.SetState(p, []byte{byte(n)})
				if b, err := f.ReadFile(p); err != nil || len(b) != n+1 || b[n] != byte(n) || f.o.State(p)[0] != byte(n) {
					t.Errorf("%d of %d bytes, %v", len(b), n+1, err)
					return
				}
				if b, _ := f.ReadFile("/etc/motd"); string(b) != "hello\n" {
					t.Error("the machine's own file is gone")
				}
			}
		})
	}
	work.Wait()
	close(done)
	rest.Wait()
	if i, err := idle.As(0, 0).Stat("/tmp/x"); err != nil || i.Len() != 100<<10 {
		t.Error("who was not there has lost what he had", err)
	}
}

// What older versions wrote is still read.
func TestTheOldListIsRead(t *testing.T) {
	d := shelf{"a": []byte(`[{"Path":"L3RtcC9h","Mode":420,"Times":[1700000000000000000,0,0,0],"Data":"eHl6","Ino":77},{"Path":"L2V0Yy9tb3Rk","Gone":true,"Times":[0,0,0,0]},{"Path":null,"Times":[0,0,0,0],"State":{"k":"dg=="}}]`)}
	h := NewHomes(savedTree(), 8)
	h.Keep(d)
	o := h.For("a")
	if b, err := o.As(0, 0).ReadFile("/tmp/a"); string(b) != "xyz" || string(o.State("k")) != "v" {
		t.Errorf("%q %v %q", b, err, o.State("k"))
	}
	if _, err := o.As(0, 0).Stat("/etc/motd"); err == nil {
		t.Error("what was removed is back")
	}
}

// In a crowd that is there all at once everybody's files go to the disk in turn. Who would have his go there and back all
// the time loses the big ones.
func TestACrowdTakesTurns(t *testing.T) {
	h := NewHomes(savedTree(), 100)
	h.Keep(&cabinet{})
	h.Limit(8 << 20)
	for i := range 20 {
		f := h.For(fmt.Sprint(i)).As(0, 0)
		ok(t, errors.Join(f.WriteFile("/small", []byte("small"), 0o644), f.WriteFile("/big", make([]byte, 3<<20), 0o644)))
		if h.Bytes() > 8<<20 {
			t.Fatalf("%d bytes held", h.Bytes())
		}
	}
	there := func() (small, big int) {
		for i := range 20 {
			f := h.For(fmt.Sprint(i)).As(0, 0)
			if b, _ := f.ReadFile("/small"); string(b) == "small" {
				small++
			}
			if i, err := f.Stat("/big"); err == nil && i.Len() == 3<<20 {
				big++
			}
			if h.Bytes() > 8<<20 {
				t.Fatalf("%d bytes held", h.Bytes())
			}
		}
		return small, big
	}
	if small, big := there(); small != 20 || big != 20 {
		t.Errorf("%d small files and %d big ones are left", small, big)
	}
	if small, big := there(); small != 20 || big > 10 {
		t.Errorf("%d small files and %d big ones are left when they all come again at once", small, big)
	}
}

// When there are too many, the one that goes is he who has been away for longest, and not one who is there.
func TestWhoRestsMakesRoom(t *testing.T) {
	h := NewHomes(savedTree(), 3)
	h.Keep(&cabinet{})
	var l []*Overlay
	for i := range 3 {
		o := h.For(fmt.Sprint(i))
		ok(t, o.As(0, 0).WriteFile("/tmp/x", []byte("x"), 0o644))
		if i < 2 {
			h.Rest(0, 0)
			o.used.Store(time.Now().Add(-time.Hour).UnixNano())
		}
		l = append(l, o)
	}
	h.For("new")
	if h.Loaded("2") != l[2] || (h.Loaded("0") == nil) == (h.Loaded("1") == nil) {
		t.Error("the wrong one went")
	}
	for i := range 3 {
		if b, _ := h.For(fmt.Sprint(i)).As(0, 0).ReadFile("/tmp/x"); string(b) != "x" {
			t.Errorf("%d has lost what he had", i)
		}
	}
}

// Two that want room can come upon the same visitor. The second must not write down how empty he is by then: that was once
// all that was left of him.
func TestNothingIsSavedOfWhoRests(t *testing.T) {
	h := NewHomes(savedTree(), 3)
	h.Keep(&cabinet{})
	o := h.For("a")
	ok(t, o.As(0, 0).WriteFile("/tmp/x", make([]byte, 2<<20), 0o644))
	h.Rest(0, 0)
	rev := o.rev.Load()
	if o.trim(0) || o.rev.Load() != rev {
		t.Error("it has changed though it is not there")
	}
	if s, ok := o.snapshot(); ok {
		t.Errorf("%d files would be written", len(s.l))
	}
	if i, err := o.As(0, 0).Stat("/tmp/x"); err != nil || i.Len() != 2<<20 {
		t.Error("the file is gone", err)
	}
}

// However many write at the same time, all of them together keep to the limit.
func TestTheBusyKeepToTheLimit(t *testing.T) {
	h, in := NewHomes(savedTree(), 100), NewHomes(savedTree(), 100)
	h.Keep(&cabinet{})
	in.Keep(&cabinet{})
	in.Within(h)
	h.Limit(16 << 20)
	var wg sync.WaitGroup
	var most atomic.Int64
	for i := range 12 {
		wg.Go(func() {
			f := []*Homes{h, in}[i%2].For(fmt.Sprint(i)).As(0, 0)
			for range 300 {
				_ = f.AppendFile("/tmp/x", make([]byte, 64<<10), 0o644)
				most.Store(max(most.Load(), h.Bytes()))
			}
		})
	}
	wg.Wait()
	if n := most.Load(); n > 18<<20 {
		t.Errorf("%d MB held", n>>20)
	}
}
