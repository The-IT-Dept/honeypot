package udp

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // the protocol's
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func get(version int64, kind byte, oid string, value []byte) []byte {
	return wire.BER(0x30, wire.BERInt(2, version), wire.BER(4, []byte("public")), wire.BER(kind, wire.BERInt(2, 77), wire.BERInt(2, 0), wire.BERInt(2, 0), wire.BER(0x30, wire.BER(0x30, wire.BER(6, wire.OID(oid)), value))))
}

func TestSNMP(t *testing.T) {
	s := wiretest.Make(t, NewSNMP)
	null := []byte{5, 0}
	b, ev := wiretest.Packet(t, s, wiretest.Hex("3029 020101 0406 7075626c6963 a01c 020400000001 020100 020100 300e 300c 0608 2b06010201010100 0500"))
	if string(b) != string(wiretest.Hex("301b 020101 0406 7075626c6963 a20e 020400000001 020101 020100 3000")) { // the true answer is longer than the question
		t.Errorf("%x", b)
	}
	wiretest.Login(t, ev, "", "public")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "GET 1.3.6.1.2.1.1.1.0" })
	// An address known to be real gets it.
	full := wiretest.Hex("3029 020101 0406 7075626c6963 a01c 020400000001 020100 020100 300e 300c 0608 2b06010201010100 0500")
	if b, _ := wiretest.Reply(t, s, full, 3*len(full)); !strings.Contains(string(b), "Linux ") || len(b) > 3*len(full) {
		t.Errorf("%q", b)
	}
	// Where there is room, the value comes.
	b, _ = wiretest.Packet(t, s, get(1, 0xa1, "1.3.6.1.2.1.1.4.0", wire.BER(4, make([]byte, 40))))
	if !strings.Contains(string(b), string(wire.OID("1.3.6.1.2.1.1.5.0"))+"\x04") {
		t.Errorf("GETNEXT %q", b)
	}
	b, _ = wiretest.Packet(t, s, get(0, 0xa0, "1.3.6.1.9", null))
	if b[23] != noSuchName && !strings.Contains(string(b), "\x02\x01\x02\x02\x01\x01") {
		t.Errorf("no such name: %x", b)
	}
	if b, _ = wiretest.Packet(t, s, get(1, 0xa1, "1.9", null)); !strings.HasSuffix(string(b), "\x82\x00") {
		t.Errorf("end of the tree: %x", b)
	}
	wiretest.Packet(t, s, get(-128, 0xa5, "1.3.6", null))
	wiretest.Packet(t, s, get(1, 0xa3, "1.3.6.1.2.1.1.5.0", wire.BER(4, []byte("x"))))
}

func TestIPMI(t *testing.T) {
	s := wiretest.Make(t, NewIPMI)
	ping := "0600ff06 000011be 80 07 0000"
	if b, _ := wiretest.Packet(t, s, wiretest.Hex(ping)); b != nil {
		t.Errorf("a pong of %d bytes to a ping of 12", len(b))
	}
	if b, _ := wiretest.Reply(t, s, wiretest.Hex(ping), 36); len(b) != 28 {
		t.Errorf("%d bytes to an address known to be real", len(b))
	}
	if b, _ := wiretest.Packet(t, s, append(wiretest.Hex(ping), make([]byte, 16)...)); len(b) != 28 || b[9] != 7 {
		t.Errorf("%x", b)
	}
	rakp := "0600ff07 06 12 00000000 00000000 2100 00000000 a0a1a2a3 000102030405060708090a0b0c0d0e0f 14 0000 05 41444d494e"
	_, ev := wiretest.Packet(t, s, wiretest.Hex(rakp))
	wiretest.Login(t, ev, "ADMIN", "")
	// A version 1.5 client told to send its password in clear.
	_, ev = wiretest.Packet(t, s, append(append(wiretest.Hex("0600ff07 04 00000000 11223344"), "calvin\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"...), wiretest.Hex("08 2018c881083a043a")...))
	wiretest.Login(t, ev, "", "calvin")
	_, ev = wiretest.Packet(t, s, wiretest.Hex("0600ff07 00 00000000 00000000 09 2018c8 81 00 38 8e 04 b5"))
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "get channel authentication capabilities" })
}

// A client of version 2 gets as far as a hash made with the password in the notes on the machine. What it is told is longer
// than what it says, so that an address nobody knows to be real is told nothing.
func TestIPMISession(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	v, _ := NewIPMI(d)
	ask := func(room int, hexes ...string) (string, []event.Event) {
		b, ev := wiretest.Reply(t, v, wiretest.Hex(strings.Join(hexes, "")), room*len(wiretest.Hex(strings.Join(hexes, ""))))
		return hex.EncodeToString(b), ev
	}
	const able = "0600ff07 00 00000000 00000000 09 2018c8 81 00 38 8e 04 b5"
	if b, _ := ask(1, able); b != "" {
		t.Errorf("30 bytes for 23 to somebody who may not be there: %s", b)
	}
	if b, _ := ask(3, able); b != "0600ff07"+"000000000000000000"+"10"+"811c63"+"200038"+"00"+"0190040200000000"+"11" {
		t.Errorf("what the channel can do: %s", b)
	}
	const open = "0600ff07 06 10 00000000 00000000 2000 00 00 0000 a4a3a2a0 00000008 %02x000000 01000008 01000000 02000008 01000000"
	if b, _ := ask(3, fmt.Sprintf(open, 0)); !strings.HasSuffix(b, "0800"+"00110000"+"a4a3a2a0") {
		t.Errorf("without a proof: %s", b)
	}
	b, _ := ask(3, fmt.Sprintf(open, 1))
	if len(b) != 2*52 || b[32:48] != "00000400a4a3a2a0" {
		t.Fatalf("open: %s", b)
	}
	own := b[48:56]
	const random = "000102030405060708090a0b0c0d0e0f"
	first := func(user string) string {
		return fmt.Sprintf("0600ff07 06 12 00000000 00000000 %02x00 00000000 %s %s 14 0000 %02x %x", 28+len(user), own, random, len(user), user)
	}
	if b, _ := ask(3, first("ADMIN")); !strings.HasSuffix(b, "000d0000a4a3a2a0") {
		t.Errorf("no such user: %s", b)
	}
	b, ev := ask(3, first("admin"))
	wiretest.Login(t, ev, "admin", "")
	if len(b) != 2*(16+40+20) {
		t.Fatalf("hash: %s", b)
	}
	sign := func(parts string) string {
		m := hmac.New(sha1.New, []byte(world.Bait(d.Machine).IPMI))
		_, _ = m.Write(wiretest.Hex(parts))
		return hex.EncodeToString(m.Sum(nil))
	}
	who := "1405" + hex.EncodeToString([]byte("admin"))
	theirs, id := b[48:80], b[80:112]
	if b[112:] != sign("a4a3a2a0"+own+random+theirs+id+who) {
		t.Errorf("the hash is not of the password: %s", b)
	}
	third := "0600ff07 06 14 00000000 00000000 1c00 00000000" + own
	if b, _ := ask(3, third, sign("00")); !strings.HasSuffix(b, "000f0000a4a3a2a0") {
		t.Errorf("a wrong proof: %s", b)
	}
	b, ev = ask(3, third, sign(theirs+"a4a3a2a0"+who))
	if wiretest.Login(t, ev, "admin", world.Bait(d.Machine).IPMI); !strings.HasSuffix(b, "00010000a4a3a2a0") {
		t.Errorf("a right proof: %s", b)
	}
	// Version 1.5: a challenge, and then the password in clear.
	b, _ = ask(3, "0600ff07 00 00000000 00000000 18 2018c8 81 00 39 04", hex.EncodeToString([]byte("root")), strings.Repeat("00", 12), "00")
	if len(b) != 2*(14+7+20+1) {
		t.Errorf("challenge: %s", b)
	}
	_, ev = ask(3, "0600ff07 04 00000000 11223344", hex.EncodeToString([]byte("calvin")), strings.Repeat("00", 10), "08 2018c881083a043a")
	wiretest.Login(t, ev, "root", "calvin")
	for i := range 2 * maxHandshakes {
		v.(*ipmi).keep(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i)), new(handshake))
	}
	if n := len(v.(*ipmi).m); n > maxHandshakes {
		t.Errorf("%d handshakes are kept", n)
	}
}

func TestTFTP(t *testing.T) {
	s := wiretest.Make(t, NewTFTP)
	if b, _ := wiretest.Packet(t, s, []byte("\x00\x01startup-config\x00octet\x00")); string(b) != "\x00\x05\x00\x01File not found\x00" {
		t.Errorf("%q", b)
	}
	if b, _ := wiretest.Packet(t, s, []byte("\x00\x01a\x00octet\x00")); string(b) != "\x00\x05\x00\x01\x00" {
		t.Errorf("%q", b)
	}
	step := func(send, want string) []event.Event {
		b, ev := wiretest.Packet(t, s, []byte(send))
		if string(b) != want {
			t.Errorf("sent %q, got %q", send[:4], b)
		}
		return ev
	}
	block := strings.Repeat("x", 512)
	step("\x00\x02bot.mips\x00octet\x00", "\x00\x04\x00\x00")
	step("\x00\x03\x00\x01"+block, "\x00\x04\x00\x01")
	step("\x00\x03\x00\x01"+block, "\x00\x04\x00\x01") // sent twice, kept once
	ev := step("\x00\x03\x00\x02end", "\x00\x04\x00\x02")
	if e := wiretest.Find(t, ev, event.FileUpload, nil); e.File != "bot.mips" || e.Size != 515 {
		t.Errorf("%+v", e)
	}
	step("\x00\x03\x00\x03more", "\x00\x05\x00\x05\x00")
}

// Forged sources cannot fill the memory: there is room for so many transfers and no more.
func TestTFTPLimits(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	v, _ := NewTFTP(d)
	s := v.(*tftp)
	send := func(a string, port int, data string) string {
		src := netip.AddrPortFrom(netip.MustParseAddr(a), uint16(port))
		return string(s.Packet(context.Background(), &svc.Packet{Sess: svc.NewSession(d.Bus, "tftp", src, 69), Room: 6, Data: []byte(data)}))
	}
	const ask, ok = "\x00\x02a\x00b\x00", "\x00\x04\x00\x00"
	block := strings.Repeat("x", 512)
	if send("203.0.113.1", 1, ask) != ok || send("203.0.113.1", 1, "\x00\x03\x00\x01"+block) == "" {
		t.Error("the first is not let in")
	}
	for i := range 1000 {
		send("198.51.100.1", i+1, ask)
	}
	if len(s.m) != 1+maxFrom {
		t.Errorf("%d transfers, most from one source", len(s.m))
	}
	for i := range 1000 {
		if got := send(fmt.Sprintf("198.51.%d.%d", i/250, i%250), 9, ask); got != ok {
			t.Fatalf("source %d got %q", i, got)
		}
	}
	if len(s.m) != maxTransfers || s.m[netip.MustParseAddrPort("203.0.113.1:1")] == nil {
		t.Errorf("%d transfers, or the one that had data is gone", len(s.m))
	}
	for i := range 12 { // forged ones can guess the answers, so they can send data too
		a := fmt.Sprintf("192.0.2.%d", i)
		send(a, 9, ask)
		for n := 1; n < 8000; n++ {
			send(a, 9, "\x00\x03"+string([]byte{byte(n >> 8), byte(n)})+block)
		}
	}
	if n := s.held(); n > maxHeld {
		t.Errorf("%d bytes held", n)
	}
}

func TestSSDP(t *testing.T) {
	b, ev := wiretest.Packet(t, wiretest.Make(t, NewSSDP), []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"))
	if b != nil {
		t.Errorf("%q", b)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Data["st"] == "ssdp:all" })
}

func FuzzPackets(f *testing.F) {
	f.Add(get(0, 0xa5, "1.3.6.1.2.1.1", []byte{5, 0}))
	f.Add(wiretest.Hex("0600ff07 06 12 00000000 00000000 2100 00000000 a0a1a2a3 000102030405060708090a0b0c0d0e0f 14 0000 05 41444d494e"))
	f.Add(wiretest.Hex("0600ff07 00 00000000 00000000 09 2018c8 81 00 38 8e 04 b5"))
	f.Add([]byte("\x00\x02bot.mips\x00octet\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	var all []any
	for _, n := range []svc.Factory{NewSNMP, NewIPMI, NewTFTP, NewSSDP} {
		s, _ := n(d)
		all = append(all, s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range all {
			wiretest.Packet(t, s, b)
		}
	})
}
