package ics

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func hex(s string) string { return string(wiretest.Hex(s)) }

func did(what string) func(event.Event) bool {
	return func(e event.Event) bool { return e.Command == what }
}

func TestModbus(t *testing.T) {
	s := wiretest.Make(t, NewModbus)
	c := wiretest.Dial(t, s, "modbus")
	c.Ask(hex("0001 0000 0005 01 2b0e0100"), hex("0001 0000 0033 01 2b0e01010000030012")+"Schneider Electric\x01\x0aTM221CE40R\x02\x09V1.10.2.2")
	c.Ask(hex("0002 0000 0002 01 11"), hex("0002 0000 0009 01 110601ff")+"M221")
	c.Ask(hex("0003 0000 0006 01 03 0002 0001"), hex("0003 0000 0005 01 03 02 00b4"))
	c.Ask(hex("0004 0000 0006 01 06 0002 01f4"), hex("0004 0000 0006 01 06 0002 01f4"))
	c.Ask(hex("0005 0000 000b 01 10 0010 0002 04 00010002"), hex("0005 0000 0006 01 10 0010 0002"))
	c.Ask(hex("0006 0000 0006 01 03 0000 007e"), hex("0006 0000 0003 01 83 03"))
	c.Ask(hex("0007 0000 0003 01 6301"), hex("0007 0000 0003 01 e301"))
	wiretest.Find(t, c.End(), event.Command, did("write register 2 = 500"))
	c = wiretest.Dial(t, s, "modbus")
	c.Ask(hex("0001 0000 0006 01 03 0002 0001"), hex("0001 0000 0005 01 03 02 01f4")) // what they set stays set
	c.End()
	wiretest.Junk(t, s, hex("0001 0000 ffff 01"), hex("0001 0000 0002 01"), hex("0001 0000 0006 01 01 ffff ffff"), hex("0001 0000 0007 01 0f 0000 0008 05"), hex("0001 0000 0006 01 04 ffff 0002"), hex("0001 0000 0006 01 10 ffff 0002"))
}

const (
	s7Connect = "03000016 11 e0 0000 0014 00 c1020100 c2020102 c0010a"
	s7Setup   = "03000019 02f080 32010000 0000 0008 0000 f0000001000101e0"
)

func TestS7(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, NewS7), "s7comm")
	c.Ask(hex(s7Connect), hex("03000016 11 d0 0014 4431 00 c0010a c1020100 c2020102"))
	c.Ask(hex(s7Setup), hex("0300001b 02f080 32030000 0000 0008 0000 0000 f0000001000100f0"))
	szl := func(id string) string {
		c.Send(hex("03000021 02f080 32070000 0000 0008 0008 0001120411440100 ff090004" + id + "0001"))
		h := c.Read(4)
		return string(h) + string(c.Read(int(h[3])-4))
	}
	// The offsets are the ones that nmap's s7-info reads.
	b := szl("0011")
	if b[43:62] != s7Order || b[71:90] != s7Order || b[122] != 3 || b[123] != 3 || b[124] != 10 {
		t.Errorf("module identification %q", b)
	}
	b = szl("001c")
	for at, want := range map[int]string{39: "SIMATIC 300(1)", 73: "CRAH-PUMPS-", 107: "Hall 1 cooling", 141: "Original Siemens Equipment"} {
		if !strings.HasPrefix(b[at+4:], want) {
			t.Errorf("at %d: %q", at, b[at+4:])
		}
	}
	c.Ask(hex("03000024 02f080 32010000 0001 000e 0005 0501 120a1002 0001 0001 84 000000 00040008 63"), hex("03000016 02f080 32030000 0001 0002 0001 0000 0501 ff"))
	c.Ask(hex("0300001f 02f080 32010000 0002 000e 0000 0401 120a1002 0001 0001 84 000000"), hex("0300001a 02f080 32030000 0002 0002 0005 0000 0401 ff040008 63"))
	c.Ask(hex("03000021 02f080 32010000 0003 0010 0000 29000000000009 505f50524f4752414d"), hex("03000014 02f080 32030000 0003 0001 0000 0000 29"))
	ev := c.End()
	wiretest.Find(t, ev, event.Command, did("write DB1.DBB0+1"))
	c = wiretest.Dial(t, wiretest.Make(t, NewS7), "s7comm")
	c.Send(hex("0300001611e00000000400c1020100c2020102c0010a")) // the scan that finds Conpot
	if got := c.Read(22); string(got[11:]) != hex("c0010ac1020100c2020102") {
		t.Errorf("%x", got)
	}
	c.End()
}

func TestS7Junk(t *testing.T) {
	in := s7Connect + s7Setup
	wiretest.Junk(t, wiretest.Make(t, NewS7), "\x03\x00\xff\xff", hex("03000007 ff f0 80"), hex("03000016 00 e0 0000 0014 00 c1020100 c2020102 c0010a"), hex(in+"03000011 02f080 3201 0000 0000 ffff ffff"), hex(in+"03000013 02f080 32010000 0000 0002 0000 04ff"), hex(in+"0300001f 02f080 32010000 0002 000e 0000 0401 120a1002 ffff 0001 84 ffffff"), hex(in+"03000019 02f080 32070000 0000 0008 0000 0001120411450100"), hex("0300000b 06 e0 0000 0014 00 c1"))
}

func fuzz(f *testing.F, make svc.Factory, seeds ...string) {
	f.Helper()
	for _, s := range seeds {
		f.Add(wiretest.Hex(s))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := make(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}

func FuzzModbus(f *testing.F) {
	fuzz(f, NewModbus, "0001 0000 0005 01 2b0e0100 0003 0000 0006 01 03 0000 0008", "0005 0000 000b 01 10 0010 0002 04 00010002", "0005 0000 0008 01 0f 0010 0002 01 03 0005 0000 0006 01 01 0010 0002")
}

func FuzzS7(f *testing.F) {
	in := s7Connect + s7Setup
	fuzz(f, NewS7, in+"03000021 02f080 32070000 0000 0008 0008 0001120411440100 ff090004001c0001", in+"03000024 02f080 32010000 0001 000e 0005 0501 120a1002 0001 0001 84 000000 00040008 63 0300001f 02f080 32010000 0002 000e 0000 0401 120a1002 0001 0001 84 000000", in+"0300001d 02f080 32070000 0000 0008 000c 0001120411450100 ff090008 1122334455667788")
}
