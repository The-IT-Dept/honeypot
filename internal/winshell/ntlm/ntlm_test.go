package ntlm

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

// type3 is a client's last message, laid out as Windows does.
func type3(domain, user, ws string, nt int) []byte {
	d, u, w := encode(domain), encode(user), encode(ws)
	b := append([]byte(magic), 3, 0, 0, 0)
	off := 72
	field := func(n int) {
		b = binary.LittleEndian.AppendUint16(b, uint16(n))
		b = binary.LittleEndian.AppendUint16(b, uint16(n))
		b = binary.LittleEndian.AppendUint32(b, uint32(off))
		off += n
	}
	field(0)
	field(nt)
	field(len(d))
	field(len(u))
	field(len(w))
	field(0)
	b = binary.LittleEndian.AppendUint32(b, flagUnicode|flagVersion)
	b = append(b, 10, 0, 0x65, 0x4a, 0, 0, 0, 15)
	b = append(b, bytes.Repeat([]byte{0xee}, nt)...)
	return append(append(append(b, d...), u...), w...)
}

func TestAuthenticate(t *testing.T) {
	m, ok := Parse(Find(append([]byte("spnego"), type3("CORP", "Zoë", "KALI", 24)...)))
	if want := (Message{Kind: 3, User: "Zoë", Domain: "CORP", Workstation: "KALI", Version: "10.0.19045"}); !ok || m != want {
		t.Errorf("got %+v, want %+v", m, want)
	}
	if m, _ := Parse(type3("", "", "", 0)); !m.Anonymous {
		t.Error("an anonymous login is not seen as one")
	}
}

func TestChallengeNamesTheMachine(t *testing.T) {
	d, _, end := testkit.Deps()
	defer end()
	c := Challenge(d.Machine)
	if bytes.Equal(c[24:32], Challenge(d.Machine)[24:32]) {
		t.Error("the challenge repeats")
	}
	n, off := int(binary.LittleEndian.Uint16(c[40:])), int(binary.LittleEndian.Uint32(c[44:]))
	if off+n != len(c) {
		t.Fatalf("target info at %d+%d of %d bytes", off, n, len(c))
	}
	got := map[uint16][]byte{}
	for p := c[off:]; len(p) >= 4; {
		id, l := binary.LittleEndian.Uint16(p), int(binary.LittleEndian.Uint16(p[2:]))
		got[id], p = p[4:4+l], p[4+l:]
	}
	if wide(got[1]) != d.Machine.WinHostname || wide(got[2]) != d.Machine.WinDomain || wide(got[3]) != winshell.FQDN(d.Machine) {
		t.Errorf("names: %q %q %q", wide(got[1]), wide(got[2]), wide(got[3]))
	}
	at := time.Unix(int64(binary.LittleEndian.Uint64(got[7])/10_000_000)-11644473600, 0)
	if time.Since(at).Abs() > time.Minute {
		t.Errorf("clock is %v", at)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(type3("A", "B", "C", 24))
	f.Add(append([]byte(magic), make([]byte, 60)...))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if m := Find(b); m != nil {
			Parse(m)
		}
		Parse(b)
	})
}
