package ipmi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

func TestBeforeASession(t *testing.T) {
	s := wiretest.Make(t, New)
	ping := "0600ff06 000011be 80 07 0000"
	if b, _ := wiretest.Packet(t, s, wiretest.Hex(ping)); b != nil {
		t.Errorf("a pong of %d bytes to a ping of 12", len(b))
	}
	if b, _ := wiretest.Reply(t, s, wiretest.Hex(ping), 36); len(b) != 28 || b[9] != 7 {
		t.Errorf("%x to an address known to be real", b)
	}
	const able = "0600ff07 00 00000000 00000000 09 2018c8 81 00 38 8e 04 b5"
	b, ev := wiretest.Packet(t, s, wiretest.Hex(able))
	if b != nil {
		t.Errorf("30 bytes for 23 to somebody who may not be there: %x", b)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "get channel authentication capabilities" })
	if b, _ := wiretest.Reply(t, s, wiretest.Hex(able), 70); hex.EncodeToString(b) != "0600ff07"+"000000000000000000"+"10"+"811c63"+"200038"+"00"+"0190040200000000"+"11" {
		t.Errorf("what the channel can do: %x", b)
	}
	rakp := "0600ff07 06 12 00000000 00000000 2100 00000000 a0a1a2a3 000102030405060708090a0b0c0d0e0f 14 0000 05 41444d494e"
	_, ev = wiretest.Packet(t, s, wiretest.Hex(rakp))
	wiretest.Login(t, ev, "ADMIN", "")
}

// client is a console, as ipmitool is one.
type client struct {
	t     *testing.T
	s     *service
	x     *session // the same as the other side's, from this end
	log   *event.Memory
	bus   *event.Bus
	sends chan []byte
	src   netip.AddrPort
}

func newClient(t *testing.T, s *service) *client {
	c := &client{t: t, s: s, log: &event.Memory{}, sends: make(chan []byte, 100), src: netip.MustParseAddrPort("198.51.100.7:4000")}
	c.bus = event.NewBus("test", c.log)
	return c
}

// events are what was recorded. Nothing more is, after that.
func (c *client) events() []event.Event { c.bus.Close(); return c.log.Events() }

func (c *client) packet(b []byte) []byte {
	p := &svc.Packet{Sess: svc.NewSession(c.bus, "ipmi", c.src, 623), Data: b, Room: len(b) + more, Send: func(b []byte) { c.sends <- bytes.Clone(b) }}
	reply := c.s.Packet(context.Background(), p)
	if len(reply) > p.Room {
		c.t.Errorf("a reply of %d bytes where there is room for %d", len(reply), p.Room)
	}
	return reply
}

func (c *client) setup(kind byte, b []byte) []byte {
	reply := c.packet(append(append(wiretest.Hex("0600ff07 06"), kind, 0, 0, 0, 0, 0, 0, 0, 0, byte(len(b)), 0), b...))
	if len(reply) < 16 {
		c.t.Fatalf("no answer to %#x", kind)
	}
	return reply[16:]
}

// open goes through the handshake, and returns the status that it ended with.
func (c *client) open(auth, seal, cipher byte, user, pass string) byte {
	c.t.Helper()
	b := wiretest.Hex(fmt.Sprintf("00000000 a4a3a2a0 00000008 %02x000000 01000008 %02x000000 02000008 %02x000000", auth, seal, cipher))
	r := c.setup(0x10, b)
	if r[1] != 0 {
		return r[1]
	}
	x := &session{console: le.Uint32(r[8:]), own: le.Uint32(r[4:]), auth: auth, seal: seal, cipher: cipher, key: pad(pass, 20), role: append([]byte{0x14, byte(len(user))}, user...)}
	theirs := []byte("0123456789abcdef")
	own := le.AppendUint32(nil, x.console)
	r = c.setup(0x12, append(append(append([]byte{0, 0, 0, 0}, own...), theirs...), append([]byte{0x14, 0, 0, byte(len(user))}, user...)...))
	if r[1] != 0 {
		return r[1]
	}
	ours, id := r[8:24], r[24:40]
	mine := le.AppendUint32(nil, x.own)
	proof := []byte{}
	if auth != 0 {
		if want := sign(x.hash(), x.key, mine, own, theirs, ours, id, x.role); !hmac.Equal(want, r[40:]) {
			return 0xff // the password is another
		}
		proof = sign(x.hash(), x.key, ours, mine, x.role)
	}
	r = c.setup(0x14, append(append([]byte{0, 0, 0, 0}, own...), proof...))
	if r[1] != 0 {
		return r[1]
	}
	if auth != 0 {
		x.sik = sign(x.hash(), x.key, theirs, ours, x.role)
		x.k1, x.k2 = sign(x.hash(), x.sik, bytes.Repeat([]byte{1}, 20)), sign(x.hash(), x.sik, bytes.Repeat([]byte{2}, 20))
	}
	c.x = x
	return 0
}

func (c *client) payload(b []byte) []byte {
	if b == nil {
		return nil
	}
	b = b[4:]
	m := b[12:][:le.Uint16(b[10:])]
	if b[1]&0x80 != 0 {
		m = c.x.unseal(m)
	}
	return m
}

// ask gives a command and returns the status and the rest of the answer.
func (c *client) ask(fn, cmd byte, data ...byte) (byte, []byte) {
	c.t.Helper()
	m := append([]byte{0x20, fn << 2, 0, 0x81, 0, cmd}, data...)
	m = append(m, 0)
	r := c.payload(c.packet(append(wiretest.Hex("0600ff07"), c.x.wrap(0, m)...)))
	if len(r) < 8 {
		c.t.Fatalf("no answer to %#x/%#x", fn, cmd)
	}
	return r[6], r[7 : len(r)-1]
}

func with(t *testing.T, zero bool) (*service, svc.Deps) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	v, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	s := v.(*service)
	s.zero = zero
	return s, d
}

func TestSessions(t *testing.T) {
	s, d := with(t, false)
	pass := world.Bait(d.Machine).IPMI
	own := bmc.See(d, netip.MustParseAddr("198.51.100.7"), s.u)
	own.AddUser("ops", "Example1", "Administrator")
	own.AddUser("viewer", "Example1", "ReadOnly")
	for _, x := range []struct {
		name               string
		auth, seal, cipher byte
		user, pass         string
		want               byte
	}{
		{"suite 3", 1, 1, 1, "admin", pass, 0},
		{"suite 17", 3, 4, 1, "admin", pass, 0},
		{"suite 17 and a short name", 3, 4, 1, "ops", "Example1", 0},
		{"more than the user may do", 1, 1, 1, "viewer", "Example1", 0x0a},
		{"signed alone", 1, 1, 0, "admin", pass, 0},
		{"a wrong password", 1, 1, 1, "admin", "nope", 0xff},
		{"no such user", 1, 1, 1, "ADMIN", pass, 0x0d},
		{"no proof", 0, 0, 0, "admin", "", 0x11},
		{"MD5", 2, 2, 1, "admin", pass, 0x11},
	} {
		c := newClient(t, s)
		if got := c.open(x.auth, x.seal, x.cipher, x.user, x.pass); got != x.want {
			t.Errorf("%s: status %#x, want %#x", x.name, got, x.want)
			continue
		}
		if x.want != 0 {
			continue
		}
		if st, b := c.ask(6, 1); st != 0 || len(b) != 15 || int(b[6])|int(b[7])<<8 != 5703 {
			t.Errorf("%s: device %#x %x", x.name, st, b)
		}
		wiretest.Login(t, c.events(), x.user, x.pass)
	}
	s.zero = true
	c := newClient(t, s)
	if got := c.open(0, 0, 0, "admin", ""); got != 0 {
		t.Fatalf("cipher zero: %#x", got)
	}
	if st, b := c.ask(6, 0x46, 2); st != 0 || text(b) != "admin" {
		t.Errorf("user 2: %#x %q", st, b)
	}
}

// Where a first guess was accepted over the web, that and the password that lies about both open sessions: the second
// time at the latest.
func TestTwoPasswords(t *testing.T) {
	s, d := with(t, false)
	noted := world.Bait(d.Machine).IPMI
	if _, ok := bmc.See(d, netip.MustParseAddr("198.51.100.7"), s.u).Login("admin", "guess"); !ok {
		t.Fatal("the first guess is refused")
	}
	for _, pass := range []string{noted, noted, noted, "guess", "guess", "guess"} {
		first := newClient(t, s).open(3, 4, 1, "admin", pass)
		if again := newClient(t, s).open(3, 4, 1, "admin", pass); again != 0 && first != 0 {
			t.Errorf("%s: %#x and %#x", pass, first, again)
		}
	}
	for range 3 {
		if newClient(t, s).open(3, 4, 1, "admin", "third") == 0 {
			t.Error("a third password")
		}
	}
}

// Sensors read the same as in the web interface, and an account made here is there as well.
func TestCommands(t *testing.T) {
	s, d := with(t, true)
	c := newClient(t, s)
	c.open(0, 0, 0, "admin", "")
	own := bmc.See(d, c.src.Addr(), s.u)
	l := own.Sensors(time.Now())
	st, b := c.ask(10, 0x23, 0, 0, 1, 0, 0, 255)
	if st != 0 || !strings.HasSuffix(string(b), l[0].Name) {
		t.Errorf("record: %#x %q", st, b)
	}
	if st, b = c.ask(4, 0x2d, 1); st != 0 || float64(b[0]) != l[0].Value {
		t.Errorf("%s reads %d, want %v", l[0].Name, b[0], l[0].Value)
	}
	if st, _ = c.ask(4, 0x2d, 200); st != absent {
		t.Errorf("a sensor that is not there: %#x", st)
	}
	gate := world.SwitchAddr(d.Machine, 0).As4()
	if st, b = c.ask(12, 2, 1, 12, 0, 0); st != 0 || !bytes.HasSuffix(b, gate[:]) {
		t.Errorf("the way out: %#x % x", st, b)
	}
	fru := []byte{}
	for at := 0; ; at += 16 {
		st, b := c.ask(10, 0x11, 0, byte(at), byte(at>>8), 16)
		if st != 0 {
			break
		}
		fru = append(fru, b[1:]...)
	}
	if !bytes.Contains(fru, []byte(d.Machine.Serial)) || sum(fru[:8]) != 0 {
		t.Errorf("fru %q", fru)
	}
	c.ask(6, 0x45, append([]byte{4}, pad("svcadm", 16)...)...)
	c.ask(6, 0x47, append([]byte{4, 2}, pad("Example1", 16)...)...)
	c.ask(6, 0x43, 0x91, 4, 4, 0)
	c.ask(6, 0x47, append([]byte{4, 1}, pad("", 16)...)...)
	if u, ok := own.Login("svcadm", "Example1"); !ok || u.Role != "Administrator" {
		t.Errorf("the new account: %+v", u)
	}
	n := newClient(t, s)
	if got := n.open(3, 4, 1, "svcadm", "Example1"); got != 0 {
		t.Errorf("it does not get in: %#x", got)
	}
	if st, _ = c.ask(0, 2, 0); st != 0 || !d.Away(c.src.Addr()) || own.Powered() {
		t.Error("the server is not off")
	}
	if st, _ = c.ask(0, 2, 2); st != notNow {
		t.Errorf("a cycle of a server that is off: %#x", st)
	}
	wiretest.Find(t, c.events(), "persistence.account", func(e event.Event) bool { return e.User == "svcadm" && e.Password == "Example1" })
}

// What a user may do is what the web interface says, and no session gets more by asking.
func TestPrivilege(t *testing.T) {
	s, d := with(t, false)
	own := bmc.See(d, netip.MustParseAddr("198.51.100.7"), s.u)
	own.AddUser("oper", "Example1", "Operator")
	own.AddUser("chief", "Example1", "Administrator")
	c := newClient(t, s)
	if st := c.open(1, 1, 1, "chief", "Example1"); st != 0 {
		t.Fatalf("%#x", st)
	}
	if st, b := c.ask(6, 0x3b, 4); st != 0 || b[0] != 4 {
		t.Errorf("an administrator as one: %#x %x", st, b)
	}
	id, _ := own.State().Find("chief")
	own.ChangeUser(id.ID, func(u *bmc.User) { u.Role = "Operator" })
	if st, _ := c.ask(6, 0x3b, 4); st != 0x81 {
		t.Errorf("an operator as an administrator: %#x", st)
	}
	if st, b := c.ask(6, 0x3b, 3); st != 0 || b[0] != 3 {
		t.Errorf("an operator as one: %#x %x", st, b)
	}
	if st, _ := c.ask(6, 0x47, append([]byte{4, 2}, pad("Example2", 16)...)...); st != denied {
		t.Errorf("an operator sets a password: %#x", st)
	}
}

// A challenge of version 1.5 does not open the door that cipher zero does.
func TestOldChallengeIsNoCipherZero(t *testing.T) {
	s, _ := with(t, false)
	c := newClient(t, s)
	b := c.packet(append(append(wiretest.Hex("0600ff07 00 00000000 00000000 18 2018c8 81 00 39 04"), pad("admin", 16)...), 0))
	id := b[21:25]
	r := c.setup(0x12, append(append(append([]byte{0, 0, 0, 0}, id...), "0123456789abcdef"...), append([]byte{0x14, 0, 0, 5}, "admin"...)...))
	if r[1] != 2 {
		t.Errorf("RAKP 1 for it: %x", r)
	}
	if b := c.packet(append(wiretest.Hex("0600ff07 06 14 00000000 00000000 0800 00000000"), id...)); b != nil {
		t.Errorf("RAKP 3 for it: %x", b)
	}
}

func TestVersion1(t *testing.T) {
	s, _ := with(t, false)
	c := newClient(t, s)
	b := c.packet(append(append(wiretest.Hex("0600ff07 00 00000000 00000000 18 2018c8 81 00 39 04"), pad("admin", 16)...), 0))
	if len(b) != 4+10+7+20+1 {
		t.Fatalf("challenge: %x", b)
	}
	id := b[21:25]
	b = c.packet(append(append(append(wiretest.Hex("0600ff07 04 00000000"), id...), pad("first-tried", 16)...), wiretest.Hex("08 2018c8 81003a 0445")...))
	wiretest.Login(t, c.events(), "admin", "first-tried")
	if len(b) < 38 || b[4] != 4 || b[36] != 0 {
		t.Errorf("activate: %x", b)
	}
}

func TestSerialConsole(t *testing.T) {
	s, d := with(t, true)
	c := newClient(t, s)
	c.open(0, 0, 0, "admin", "")
	if st, b := c.ask(6, 0x48, 1, 1, 0xc0, 0, 0, 0); st != 0 || b[8] != 0x6f || b[9] != 2 {
		t.Fatalf("activate: %#x %x", st, b)
	}
	seq := byte(0)
	key := func(l string) {
		seq = seq%15 + 1
		r := c.payload(c.packet(append(wiretest.Hex("0600ff07"), c.x.wrap(1, append([]byte{seq, 0, 0, 0}, l...))...)))
		if len(r) != 4 || r[1] != seq || int(r[2]) != len(l) {
			t.Errorf("the answer to %q: %x", l, r)
		}
	}
	until := func(want string) {
		t.Helper()
		got := ""
		for !strings.Contains(got, want) {
			select {
			case b := <-c.sends:
				m := c.payload(b)
				got += string(m[4:])
				c.packet(append(wiretest.Hex("0600ff07"), c.x.wrap(1, []byte{0, m[0], byte(len(m) - 4), 0})...))
			case <-time.After(10 * time.Second):
				t.Fatalf("waiting for %q after %q", want, got)
			}
		}
	}
	key("\r")
	until(d.Machine.Hostname + " login: ")
	key("root\r")
	until("Password: ")
	key("console-pass\r")
	until("# ")
	key("echo $((6*7))x\r")
	until("42x")
	if st, _ := c.ask(6, 0x48, 1, 1, 0xc0, 0, 0, 0); st != 0x80 {
		t.Errorf("a second console: %#x", st)
	}
	key("tty; echo hi > /dev/ttyS0; w | grep -c ' ttyS0 '\r")
	until("/dev/ttyS0\r\nhi\r\n1\r\n")
	key("w -h | tr -s ' ' | cut -d' ' -f3; who | grep -c '()'\r")
	until("-\r\n0\r\n") // it comes from nowhere
	// There is one port: another session cannot have it before it ends this one.
	n := newClient(t, s)
	n.open(0, 0, 0, "admin", "")
	if st, _ := n.ask(6, 0x48, 1, 1, 0xc0, 0, 0, 0); st != 0x80 {
		t.Errorf("a console in another session: %#x", st)
	}
	if st, _ := n.ask(6, 0x49, 1, 1, 0, 0, 0, 0); st != 0 {
		t.Errorf("deactivate: %#x", st)
	}
	if st, _ := c.ask(6, 0x49, 1, 1, 0, 0, 0, 0); st != 0x80 {
		t.Errorf("deactivate what is not active: %#x", st)
	}
}

func TestSessionsAreBounded(t *testing.T) {
	s, _ := with(t, false)
	for i := range 3 * maxSessions {
		s.keep(&session{src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 1), own: uint32(i + 1)})
	}
	if n := len(s.m); n > maxSessions {
		t.Errorf("%d sessions are kept", n)
	}
	for i := range 20 {
		s.keep(&session{src: netip.MustParseAddrPort("198.51.100.9:1"), own: uint32(10_000 + i)})
	}
	n := 0
	for _, x := range s.m {
		if x.src.Addr() == netip.MustParseAddr("198.51.100.9") {
			n++
		}
	}
	if n > maxEach {
		t.Errorf("%d sessions of one source", n)
	}
}

func FuzzPackets(f *testing.F) {
	f.Add(wiretest.Hex("0600ff07 06 12 00000000 00000000 2100 00000000 a0a1a2a3 000102030405060708090a0b0c0d0e0f 14 0000 05 41444d494e"))
	f.Add(wiretest.Hex("0600ff07 00 00000000 00000000 09 2018c8 81 00 38 8e 04 b5"))
	f.Add(wiretest.Hex("0600ff07 06 10 00000000 00000000 2000 00000000 a4a3a2a0 00000008 01000000 01000008 01000000 02000008 01000000"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Packet(t, s, b) })
}

// Whatever comes in a session, there is an answer to it or none.
func FuzzCommands(f *testing.F) {
	f.Add(byte(6), byte(0x47), []byte{4, 2, 'x'})
	f.Add(byte(10), byte(0x23), []byte{0, 0, 1, 0, 0, 255})
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	v, _ := New(d)
	s := v.(*service)
	f.Fuzz(func(t *testing.T, fn, cmd byte, data []byte) {
		if fn == 6 && cmd == 0x48 || len(data) > 200 {
			return // which starts something that goes on
		}
		p := &svc.Packet{Sess: svc.NewSession(event.NewBus("test"), "ipmi", netip.MustParseAddrPort("198.51.100.7:4000"), 623), Room: maxRoom}
		if out := s.do(p, &session{user: "admin", level: 4}, fn&0x3f, cmd, data); len(out) > maxRoom {
			t.Errorf("%d bytes", len(out))
		}
	})
}

const maxRoom = 1400
