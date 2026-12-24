package router

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func open(hold byte) string {
	b := wiretest.Hex("04 fde9 0000 c0000201 08 0206 4104 0000fde9")
	b[4] = hold
	return string(bgpMessage(1, b...))
}

func TestBGP(t *testing.T) {
	x, _, stop := testkit.Deps()
	name := Name(x.Machine)
	stop()
	c := wiretest.Dial(t, wiretest.Make(t, NewBGP), "bgp")
	h := c.Read(bgpHeader)
	b := c.Read(int(h[17]) - bgpHeader)
	p, ok := parseOpen(b)
	if h[18] != 1 || !ok || p.as < 64512 || p.as > 65534 || p.hold != bgpHold || p.name != name {
		t.Fatalf("%+v", p)
	}
	keep := string(bgpMessage(4))
	c.Ask(open(3)+keep, keep+keep)
	c.Send(string(bgpMessage(2, wiretest.Hex("0000 000d 40010100 40020602010000fde9 18cb0071")...)))
	c.Ask("", string(bgpMessage(3, 4, 0))) // nothing for three seconds
	ev := c.End()
	if e := wiretest.Find(t, ev, "bgp.update", nil); strings.Join(e.Data["announced"].([]string), "") != "203.0.113.0/24" || e.Data["as_path"].([]uint32)[0] != 65001 {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Find(t, ev, "client.hello", func(e event.Event) bool { return e.Data["as"] == uint32(65001) && e.Data["router_id"] == "192.0.2.1" })
	wiretest.Junk(t, wiretest.Make(t, NewBGP), strings.Repeat("\xff", 16)+"\x00\x00\x01", strings.Repeat("\xff", 16)+"\xff\xff\x01", string(bgpMessage(1)), open(1), open(90)+string(bgpMessage(2, 0xff, 0xff)), open(90)+string(bgpMessage(2, 0, 0, 0, 0, 33)), open(90)+string(bgpMessage(9)))
}

func TestWinbox(t *testing.T) {
	s := wiretest.Make(t, NewWinbox)
	c := wiretest.Dial(t, s, "winbox")
	c.Send("\x27\x06admin\x00" + strings.Repeat("k", 33))
	if b := c.Read(51); b[0] != 0x31 || b[1] != 6 {
		t.Errorf("%x", b)
	}
	wiretest.Login(t, c.End(), "admin", "")
	c = wiretest.Dial(t, s, "winbox")
	c.Send("\x22\x06" + strings.Repeat("\x00", 34))
	if b := c.Read(35); b[0] != 0x21 {
		t.Errorf("%x", b)
	}
	c.End()
	c = wiretest.Dial(t, s, "winbox")
	c.Send("\x68\x01\x00\x66\x4d\x32\x05\x00\xff\x01\x06\x00\xff\x09\x05\x07\x00\xff")
	if e := wiretest.Find(t, c.End(), event.ConnClose, nil); len(e.Tags) != 1 || e.Tags[0] != "winbox-exploit" {
		t.Errorf("%v", e.Tags)
	}
	wiretest.Junk(t, s, "\x00\x06", "\xf8\x05"+strings.Repeat("a", 248), "\x01\x06a")
}

func fuzz(f *testing.F, make svc.Factory, seeds ...string) {
	f.Helper()
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := make(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}

func FuzzBGP(f *testing.F) {
	fuzz(f, NewBGP, open(90)+string(bgpMessage(2, wiretest.Hex("0000 000d 40010100 40020602010000fde9 18cb0071")...))+string(bgpMessage(3, 6, 2)))
}

func FuzzWinbox(f *testing.F) {
	fuzz(f, NewWinbox, "\x27\x06admin\x00"+strings.Repeat("k", 33)+"\x01\x06a", "\x01\x05a")
}
