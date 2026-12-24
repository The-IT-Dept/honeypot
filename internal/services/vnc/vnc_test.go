package vnc

import (
	"bytes"
	"encoding/hex"
	"image"
	"image/color"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

type client struct {
	t    *testing.T
	c    net.Conn
	log  *event.Memory
	wait func()
	img  *image.RGBA
}

func dial(t *testing.T) *client {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	c, log, wait := svc.ServeTest(s.(svc.Service), "vnc")
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return &client{t: t, c: c, log: log, wait: wait, img: image.NewRGBA(image.Rect(0, 0, width, height))}
}

func (c *client) take(n int) []byte {
	c.t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(c.c, b); err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *client) say(b ...byte) { _, _ = c.c.Write(b) }

func (c *client) enter(password string) {
	c.t.Helper()
	if v := c.take(12); string(v) != "RFB 003.008\n" {
		c.t.Fatalf("%q", v)
	}
	c.say([]byte("RFB 003.008\n")...)
	if b := c.take(2); !bytes.Equal(b, []byte{1, 2}) {
		c.t.Fatalf("% x", b)
	}
	c.say(2)
	r := answer([16]byte(c.take(16)), password)
	c.say(r[:]...)
	if b := c.take(4); !bytes.Equal(b, make([]byte, 4)) {
		c.t.Fatalf("% x", b)
	}
	c.say(1)
	b := c.take(24)
	if be.Uint16(b) != width || be.Uint16(b[2:]) != height || !bytes.Equal(b[4:20], own) {
		c.t.Fatalf("% x", b)
	}
	c.take(int(be.Uint32(b[20:])))
}

func (c *client) ask(changed byte) {
	c.say(3, changed, 0, 0, 0, 0, width>>8, width&0xff, height>>8, height&0xff)
}

// update reads one into the picture, in 32 bit colour.
func (c *client) update() (n int) {
	c.t.Helper()
	pixel := func(b []byte) color.RGBA { return color.RGBA{b[2], b[1], b[0], 255} }
	fill := func(x, y, w, h int, p color.RGBA) {
		for i := y; i < y+h; i++ {
			for k := x; k < x+w; k++ {
				c.img.SetRGBA(k, i, p)
			}
		}
	}
	h := c.take(4)
	for range be.Uint16(h[2:]) {
		r := c.take(12)
		x0, y0, w, h := int(be.Uint16(r)), int(be.Uint16(r[2:])), int(be.Uint16(r[4:])), int(be.Uint16(r[6:]))
		n += w * h
		raw := func(x, y, w, h int) {
			b := c.take(w * h * 4)
			for i := range w * h {
				c.img.SetRGBA(x+i%w, y+i/w, pixel(b[4*i:]))
			}
		}
		if be.Uint32(r[8:]) == encRaw {
			raw(x0, y0, w, h)
			continue
		}
		for y := y0; y < y0+h; y += 16 {
			for x := x0; x < x0+w; x += 16 {
				tw, th := min(16, x0+w-x), min(16, y0+h-y)
				m := c.take(1)[0]
				if m&1 != 0 {
					raw(x, y, tw, th)
					continue
				}
				fill(x, y, tw, th, pixel(c.take(4)))
				if m&8 != 0 {
					for range c.take(1)[0] {
						s := c.take(6)
						fill(x+int(s[4]>>4), y+int(s[4]&15), 1+int(s[5]>>4), 1+int(s[5]&15), pixel(s))
					}
				}
			}
		}
	}
	return n
}

func (c *client) typing(s string) {
	for _, r := range s {
		k := uint32(r)
		if r == '\n' {
			k = 0xff0d
		}
		c.key(k)
	}
}

func (c *client) key(k uint32) {
	c.say(be.AppendUint32([]byte{4, 1, 0, 0}, k)...)
	c.say(be.AppendUint32([]byte{4, 0, 0, 0}, k)...)
}

// text reads the console off the picture, as a person would.
func (c *client) text() string {
	var b strings.Builder
	for y := range rows {
		var line []byte
		for x := range cols {
			var g [8]byte
			for i := range 128 {
				if p := c.img.RGBAAt(conX+x*8+i%8, conY+y*16+i/8); (p != color.RGBA{12, 12, 12, 255}) && i/8%2 == 0 {
					g[i/16] |= 1 << (i % 8)
				}
			}
			r := byte('?')
			for i := range glyphs {
				if glyphs[i] == g {
					r = byte(' ' + i)
					break
				}
			}
			line = append(line, r)
		}
		b.WriteString(strings.TrimRight(string(line), " ") + "\n")
	}
	return b.String()
}

// until reads updates until the console shows something.
func (c *client) until(s string) {
	c.t.Helper()
	for range 100 {
		if strings.Contains(c.text(), s) {
			return
		}
		c.ask(1)
		c.update()
	}
	c.t.Fatalf("no %q in\n%s", s, c.text())
}

func (c *client) events() []event.Event {
	_ = c.c.Close()
	c.wait()
	return c.log.Events()
}

func TestSomebodyTypesACommand(t *testing.T) {
	c := dial(t)
	c.enter("letmein")
	c.say(2, 0, 0, 2, 0, 0, 0, 16, 0, 0, 0, encHextile)
	c.ask(0)
	if n := c.update(); n != width*height {
		t.Errorf("the first update has %d pixels", n)
	}
	c.until(`C:\Users\Administrator>`)
	c.typing("echo {ok} & whoami\n")
	c.until("{ok}")
	c.until(`\administrator`)
	c.say(append([]byte{6, 0, 0, 0, 0, 0, 0, 9}, "echo clip"...)...)
	c.say(4, 1, 0, 0, 0, 0, 0xff, 0xe3)
	c.key('v')
	c.say(4, 0, 0, 0, 0, 0, 0xff, 0xe3)
	c.key(0xff0d)
	c.until("\nclip\n")
	// What changed since is little, and a client that starts again sees the same.
	hextile := *c.img
	hextile.Pix = bytes.Clone(c.img.Pix)
	c.say(2, 0, 0, 0)
	c.ask(0)
	c.update()
	for i := range rows * 16 {
		o := hextile.PixOffset(conX, conY+i)
		if !bytes.Equal(hextile.Pix[o:o+cols*32], c.img.Pix[o:o+cols*32]) {
			t.Fatalf("row %d is not the same in both encodings", i)
		}
	}
	c.typing("exit\n")
	for strings.Contains(c.text(), "Microsoft") { // until the window has gone
		c.ask(1)
		c.update()
	}
	var typed, commands []string
	for _, e := range c.events() {
		switch e.Kind {
		case event.Login:
			if e.Password != "letmein" || e.Data["response"] == "" {
				t.Errorf("%+v", e)
			}
		case "vnc.keys":
			typed = append(typed, e.Data["text"].(string))
		case event.Command:
			commands = append(commands, e.Command)
		case event.Internal:
			t.Errorf("%+v", e)
		}
	}
	if got := strings.Join(typed, "|"); got != "echo {ok} & whoami|<Ctrl-V>|exit" {
		t.Errorf("typed %q", got)
	}
	if got := strings.Join(commands, "|"); got != "echo {ok} & whoami|echo clip|exit" {
		t.Errorf("commands %q", got)
	}
}

func TestAKnownAnswer(t *testing.T) {
	// Made with OpenSSL: the key's bits are the wrong way round, which is easy to miss.
	c := [16]byte([]byte("0123456789abcdef"))
	a := answer(c, "password")
	if b := answer(c, "password1"); a != b {
		t.Error("only eight characters count")
	}
	if got := hex.EncodeToString(a[:]); got != "5645abeb5f1e6475e8feb11beb66ea19" {
		t.Errorf("got %s", got)
	}
}

func TestOldClientsAndUnknownPasswords(t *testing.T) {
	c := dial(t)
	c.take(12)
	c.say([]byte("RFB 003.003\n")...)
	if b := c.take(4); b[3] != 2 {
		t.Fatalf("% x", b)
	}
	c.take(16)
	c.say(bytes.Repeat([]byte{7}, 16)...)
	c.take(4)
	for _, e := range c.events() {
		if e.Kind == event.Login && (e.Password != "" || e.Data["response"] != strings.Repeat("07", 16)) {
			t.Errorf("%+v", e)
		}
	}
}

func TestSmallPixels(t *testing.T) {
	c := dial(t)
	c.enter("x")
	c.say(append([]byte{0, 0, 0, 0}, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)...) // palette
	c.say(3, 0, 0, 5, 0, 5, 0, 2, 0, 1)
	want := colourMap()
	if got := c.take(len(want)); !bytes.Equal(got, want) {
		t.Errorf("palette % x", got)
	}
	if got := c.take(4 + 12 + 2); got[0] != 0 || got[17] != sky {
		t.Errorf("% x", got)
	}
}

func TestHostileClients(t *testing.T) {
	for name, in := range map[string][]byte{
		"a clipboard of 4 GB":   {6, 0, 0, 0, 0xff, 0xff, 0xff, 0xff},
		"too many encodings":    {2, 0, 0xff, 0xff},
		"a shift out of range":  {0, 0, 0, 0, 32, 24, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 99, 99, 99, 0, 0, 0},
		"three byte pixels":     {0, 0, 0, 0, 24, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0},
		"no such message":       {250},
		"a place off the edge":  {3, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"half of a key":         {4, 1, 0},
		"requests by the score": bytes.Repeat([]byte{3, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, 5000),
		"keys by the score":     bytes.Repeat([]byte{4, 1, 0, 0, 0, 0, 0, 'a'}, 20000),
	} {
		c := dial(t)
		c.enter("x")
		go func() { _, _ = c.c.Write(in); _ = c.c.(*net.TCPConn).CloseWrite() }()
		_, _ = io.Copy(io.Discard, c.c)
		for _, e := range c.events() {
			if e.Kind == event.Internal {
				t.Errorf("%s: %+v", name, e)
			}
		}
	}
	c := dial(t)
	c.say([]byte("GET / HTTP/1.0\r\n\r\n")...)
	_, _ = io.Copy(io.Discard, c.c)
	c.events()
}

func FuzzScreen(f *testing.F) {
	f.Add([]byte("\x1b]0;t\x07a\x1b[31mb\x1b[m\x1b[2J\x1b[999;999Hx\b\t\r\n\x1b[5A"))
	format, _ := parseFormat(own)
	f.Fuzz(func(_ *testing.T, b []byte) {
		s := newScreen()
		s.show(true)
		_, _ = s.Write(b)
		p, r := s.take(rect{conX, conY, 400, 64}, true)
		_ = update(io.Discard, p, &format, encHextile, r)
	})
}

func FuzzClient(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 9, 0, 9, 4, 1, 0, 0, 0, 0, 0, 'a'})
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		nc := &script{Reader: bytes.NewReader(b)}
		x := &conn{server: &server{d}, ctx: t.Context(), c: svc.NewConn(nc, svc.NewSession(d.Bus, "vnc", netip.MustParseAddrPort("198.51.100.7:1"), 5900), svc.DefaultLimits), s: newScreen(), wants: make(chan struct{}, 1), starts: maxStarts}
		x.format, _ = parseFormat(own)
		x.read()
		if p, r := x.s.take(x.want, x.whole); p != nil {
			_ = update(io.Discard, p, &x.format, x.encoding, r)
		}
	})
}

// script is a client whose every word is known.
type script struct {
	net.Conn
	io.Reader
}

func (s *script) Read(p []byte) (int, error)       { return s.Reader.Read(p) }
func (s *script) Write(p []byte) (int, error)      { return len(p), nil }
func (s *script) SetReadDeadline(time.Time) error  { return nil }
func (s *script) SetWriteDeadline(time.Time) error { return nil }

// Scripts open the Run box, because it is there whatever the screen shows.
func TestTheRunBox(t *testing.T) {
	c := dial(t)
	c.enter("letmein")
	c.ask(0)
	c.update()
	c.until(`C:\Users\Administrator>`)
	hold := func(k byte, down byte) { c.say(4, down, 0, 0, 0, 0, 0xff, k) }
	c.typing("half")
	hold(0xeb, 1)
	c.key('r')
	hold(0xeb, 0)
	c.typing("whoamx\b")
	c.key(0xff08)
	c.typing("i")
	hold(0xe9, 1)
	c.key('q')
	hold(0xe9, 0)
	c.typing("\n")
	c.until(`\administrator`)
	c.typing("exit\n")
	var commands, typed []string
	for _, e := range c.events() {
		switch e.Kind {
		case event.Command:
			commands = append(commands, e.Command)
		case "vnc.keys":
			typed = append(typed, e.Data["text"].(string))
		}
	}
	if got := strings.Join(commands, "|"); !strings.HasPrefix(got, "whoami") {
		t.Errorf("ran %q after %q", got, typed)
	}
}

func TestOnePasswordOpensIt(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	s, _ := New(d)
	try := func(pass string) (byte, int) {
		nc, _, wait := svc.ServeTest(s.(svc.Service), "vnc")
		c := &client{t: t, c: nc}
		c.take(12)
		c.say([]byte("RFB 003.008\n")...)
		c.take(2)
		c.say(2)
		r := answer([16]byte(c.take(16)), pass)
		c.say(r[:]...)
		b := c.take(4)
		n := 0
		if b[3] != 0 {
			n = int(be.Uint32(c.take(4)))
		}
		_ = nc.Close()
		wait()
		return b[3], n
	}
	for _, x := range []struct {
		pass string
		want byte
	}{{"letmein", 0}, {"qwerty", 1}, {"FELDTECH", 1}, {"nobody-guesses", 1}, {"letmein", 0}} {
		if got, why := try(x.pass); got != x.want || got != 0 && why != 21 {
			t.Errorf("%s: %d, a reason of %d bytes", x.pass, got, why)
		}
	}
}
