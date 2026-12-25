package x11

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

const hello = "l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00"

// display is a client that has been let in.
func display(t *testing.T, s any) *wiretest.Client {
	t.Helper()
	c := wiretest.Dial(t, s, "x11")
	c.Ask(hello, "\x01\x00\x0b\x00\x00\x00")
	h := c.Read(2)
	if b := c.Read(4 * (int(h[0]) + int(h[1])<<8)); !strings.Contains(string(b), "The X.Org Foundation") {
		t.Fatalf("%q", b)
	}
	return c
}

func stroke(shift bool, code byte) string {
	fake := func(kind, code byte) string {
		return "\x84\x02\x09\x00" + string([]byte{kind, code}) + strings.Repeat("\x00", 30)
	}
	k := fake(2, code) + fake(3, code)
	if shift {
		k = fake(2, 50) + k + fake(3, 50)
	}
	return k
}

func keys(text string) string {
	var b strings.Builder
	for _, r := range text {
		for code, two := range keyboard {
			if r == '\n' && code == 36 || uint32(r) == two[0] || uint32(r) == two[1] {
				b.WriteString(stroke(uint32(r) != two[0] && r != '\n', byte(code)))
				break
			}
		}
	}
	return b.String()
}

func TestTyping(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	s := wiretest.With(t, New, d)
	c := display(t, s)
	c.Ask("\x62\x00\x04\x00\x05\x00\x00\x00XTEST\x00\x00\x00", "\x01\x00\x01\x00\x00\x00\x00\x00\x01\x84\x00\x00")
	c.Read(20)
	// Alt and F2 ask for a program; then the terminal is there to type in. The client goes at once.
	c.Send("\x84\x02\x09\x00\x02\x40" + strings.Repeat("\x00", 30) + stroke(false, 68) + "\x84\x02\x09\x00\x03\x40" + strings.Repeat("\x00", 30))
	c.Send(keys("xterm\necho \"Who|$USER\" | tr a-z A-Z > /tmp/made; cat /tmp/made\n") + "\x2b\x00\x01\x00")
	c.Read(32)
	ev := c.End()
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "xterm" && e.Data["via"] == "Alt+F2" })
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool {
		return e.User == "root" && strings.HasPrefix(e.Command, "echo \"Who|$USER\"")
	})
	// What came of it is on the display of whoever comes from the same address.
	k, got := s.(*service).desks.For(ev[0].SrcIP), ""
	for _, l := range k.g {
		got += strings.TrimSpace(string(l[:])) + "\n"
	}
	if !strings.Contains(got, "\nWHO|ROOT\n") || strings.Contains(got, "Welcome") {
		t.Errorf("on the display:\n%s", got)
	}
}

// A capital in the box for the name of a program has a Shift before it, which is a key without a text.
func TestCapitalsInTheBox(t *testing.T) {
	c := display(t, wiretest.Make(t, New))
	c.Send("\x84\x02\x09\x00\x02\x40" + strings.Repeat("\x00", 30) + stroke(false, 68) + "\x84\x02\x09\x00\x03\x40" + strings.Repeat("\x00", 30))
	c.Send(keys("bash -c \"echo $HOME > /tmp/A_b\"\n") + "\x2b\x00\x01\x00")
	c.Read(32)
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool {
		return e.Command == `bash -c "echo $HOME > /tmp/A_b"` && e.Data["via"] == "Alt+F2"
	})
}

// A title may end with a bell, or with what the standard has for it.
func TestTitles(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	k := wiretest.With(t, New, d).(*service).desks.For(netip.MustParseAddr("198.51.100.7"))
	k.clear()
	_, _ = k.Write([]byte("\x1b]0;one\x07A\x1b]2;two\x1b\\B"))
	if got := strings.TrimSpace(string(k.g[k.y][:])); got != "AB" {
		t.Errorf("%q", got)
	}
}

func TestPicture(t *testing.T) {
	c := display(t, wiretest.Make(t, New))
	c.Ask("\x49\x02\x05\x00\x0a\x05\x00\x00\x00\x00\x00\x00\x00\x04\x00\x03\xff\xff\xff\xff", "\x01\x18\x01\x00\x00\x00\x0c\x00")
	c.Read(24)
	if b := c.Read(wide * high * 4); bytes.Count(b, []byte{255, 255, 255, 0}) < termW*termH*9/10 || !bytes.HasSuffix(b, make([]byte, 1000)) {
		t.Error("no terminal on the display")
	}
	c.Ask("\x49\x02\x05\x00\x0a\x05\x00\x00\x01\x00\x00\x00\x00\x04\x00\x03\xff\xff\xff\xff", "\x00\x08\x02\x00")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == "GetImage" })
}

func TestOrder(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "x11")
	c.Ask("B\x00\x00\x0b\x00\x00\x00\x12\x00\x10\x00\x00MIT-MAGIC-COOKIE-1\x00\x00"+strings.Repeat("k", 16), "\x01\x00\x00\x0b\x00\x00")
	h := c.Read(2)
	c.Read(4 * (int(h[1]) + int(h[0])<<8))
	c.Ask("\x0e\x00\x00\x02\x00\x00\x05\x0a", "\x01\x18\x00\x01\x00\x00\x00\x00\x00\x00\x05\x0a\x00\x00\x00\x00\x04\x00\x03\x00")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Data["auth"] == "MIT-MAGIC-COOKIE-1" })
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "l\x00\x0b\x00\x00\x00\xff\xff\xff\xff\x00\x00", "l\x00\x0b\x00\x00\x00\x01\x00\x00\x00\x00\x00a", hello+"\x01\x00\x00\x00", hello+"\x12\x00\x02\x00\x01\x00\x00\x00", hello+"\x64\xff\x02\x00\xff\xff\x00\x00")
}

func TestTyped(t *testing.T) {
	in := newTyped()
	in.add("early")
	got := make(chan string)
	go func() { b, _ := io.ReadAll(in); got <- string(b) }()
	select {
	case <-got:
		t.Fatal("it did not wait")
	case <-time.After(20 * time.Millisecond):
	}
	_, _ = prompt{io.Discard, in}.Write([]byte("root@host:~# "))
	in.close()
	in.add("late")
	if s := <-got; s != "early" {
		t.Errorf("%q", s)
	}
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("l\x00\x0b\x00\x00\x00\x01\x00\x02\x00\x00\x00a\x00\x00\x00bc\x00\x00"))
	f.Add([]byte(hello + "\x14\x00\x06\x00\x0a\x05\x00\x00\x45\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00\x87\x08\x01\x00"))
	f.Add([]byte(hello + "\x12\x00\x07\x00\x0a\x05\x00\x00\x09\x00\x00\x00\x1f\x00\x00\x00\x10\x00\x00\x00\x02\x00\x00\x00abcd\x10\x00\x03\x00\x02\x00\x00\x00ab\x00\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
