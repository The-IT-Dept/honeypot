package udp

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/box"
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

// The agent began when the machine did, also for whoever has started that again.
func TestSNMPAfterARestart(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	box.Restart(d, netip.MustParseAddr("198.51.100.7"), time.Now().Add(-300*time.Second), time.Now().Add(-240*time.Second))
	b, _ := wiretest.Packet(t, wiretest.With(t, NewSNMP, d), get(1, 0xa0, "1.3.6.1.2.1.1.3.0", wire.BER(4, make([]byte, 40))))
	_, ticks, ok := strings.Cut(string(b), string(wire.OID("1.3.6.1.2.1.1.3.0"))+"\x43")
	if !ok || len(ticks) != 3 || int(ticks[1])<<8|int(ticks[2]) > 30_000 {
		t.Errorf("%x", b)
	}
}

// Those who speak version 3 learn which agent it is.
func TestSNMPEngine(t *testing.T) {
	s := wiretest.Make(t, NewSNMP)
	ask := wiretest.Hex("303a 020103 300f 02024a69 0203 00ffe3 0401 04 020103 0410 300e 0400 020100 020100 0400 0400 0400 3012 0400 0400 a00c 020237f0 020100 020100 3000")
	b, _ := wiretest.Reply(t, s, ask, 3*len(ask))
	tag, body, _, err := wire.TLV(b)
	top, err2 := wire.Seq(body, 8)
	if tag != 0x30 || err != nil || err2 != nil || len(top) != 4 || top[0].Int() != 3 || !strings.Contains(string(b), "\x80\x00\x1f\x88\x80") {
		t.Errorf("%x: %v %v", b, err, err2)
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
	f.Add([]byte("\x00\x02bot.mips\x00octet\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	var all []any
	for _, n := range []svc.Factory{NewSNMP, NewTFTP, NewSSDP} {
		s, _ := n(d)
		all = append(all, s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range all {
			wiretest.Packet(t, s, b)
		}
	})
}
