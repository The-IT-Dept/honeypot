package ntlm

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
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
	if !ok || m.Kind != 3 || m.User != "Zoë" || m.Domain != "CORP" || m.Workstation != "KALI" || m.Version != "10.0.19045" || m.Anonymous {
		t.Errorf("got %+v", m)
	}
	if m, _ := Parse(type3("", "", "", 0)); !m.Anonymous {
		t.Error("an anonymous login is not seen as one")
	}
}

func TestChallengeNamesTheMachine(t *testing.T) {
	d, _, end := testkit.Deps()
	defer end()
	c := Start(d, netip.Addr{}).Challenge(Message{flags: flags})
	if bytes.Equal(c[24:32], Start(d, netip.Addr{}).Challenge(Message{flags: flags})[24:32]) {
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
	if wide(got[1]) != d.Machine.WinHostname || wide(got[2]) != d.Machine.WinDomain || wide(got[3]) != d.Machine.WinHostname+"."+d.Machine.WinDNSDomain {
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

// The numbers are those of the examples in MS-NLMP 4.2.
func TestKnownAnswers(t *testing.T) {
	hx := func(s string) []byte { b, _ := hex.DecodeString(strings.ReplaceAll(s, " ", "")); return b }
	e := &Exchange{challenge: [8]byte(hx("0123456789abcdef"))}
	random := bytes.Repeat([]byte{0x55}, 16)

	v1 := Message{User: "User", Domain: "Domain", lm: hx("98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13"), nt: hx("67c43011f30298a2ad35ece64f16331c44bdbed927841f94")}
	if k := e.matcher(&v1)(NTHash("Password")); !bytes.Equal(k, hx("d87262b0cde4b1cb7499becccdf10784")) {
		t.Errorf("NTLMv1: %x", k)
	}
	mixed := Message{User: "User", Domain: "Domain", flags: flagExtended, lm: hx("aaaaaaaaaaaaaaaa00000000000000000000000000000000"), nt: hx("7537f803ae367128ca458204bde7caf81e97ed2683267232")}
	if k := e.matcher(&mixed)(NTHash("Password")); !bytes.Equal(k, hx("eb93429a8bd952f8b89c55b87f475edc")) {
		t.Errorf("NTLMv1 with extended security: %x", k)
	}
	temp := hx("01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000")
	v2 := Message{User: "User", Domain: "Domain", flags: flagKeyExchange | flagExtended | flag128, nt: append(hx("68cd0ab851e51c96aabc927bebef6a1c"), temp...), key: hx("c5dad2544fc9799094ce1ce90bc9d03e")}
	k := e.matcher(&v2)(NTHash("Password"))
	if !bytes.Equal(k, hx("8de40ccadbc14a82f15cb0ad0de95ca3")) {
		t.Errorf("NTLMv2: %x", k)
	}
	if e.matcher(&v2)(NTHash("password")) != nil {
		t.Error("a wrong password explains the answer")
	}
	if k = v2.session(k); !bytes.Equal(k, random) {
		t.Errorf("session key: %x", k)
	}
	s := newSealer(random, v2.flags)
	msg := encode("Plaintext")
	s.in, s.out = s.out, s.in // the example is of the client's side
	sig := s.Seal(msg, msg)
	if !bytes.Equal(msg, hx("54e50165bf1936dc996020c1811b0f06fb5f")) || !bytes.Equal(sig, hx("010000007fb38ec5c55d497600000000")) {
		t.Errorf("sealed: %x %x", msg, sig)
	}
	s = newSealer(random, v2.flags)
	if !s.Open(msg, msg, sig) || wide(msg) != "Plaintext" {
		t.Errorf("opened: %q", wide(msg))
	}
}

// client answers a challenge as a real one does.
func client(challenge []byte, user, domain, pass string) []byte {
	var e Exchange
	copy(e.challenge[:], challenge[24:])
	blob := append(append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, make([]byte, 24)...), 0, 0, 0, 0)
	k := mac(NTHash(pass), encode(strings.ToUpper(user)+domain))
	nt := append(mac(k, e.challenge[:], blob), blob...)
	b := type3(domain, user, "KALI", len(nt))
	copy(b[72:], nt)
	return b
}

func TestLogin(t *testing.T) {
	d, _, end := testkit.Deps()
	defer end()
	src := netip.MustParseAddr("198.51.100.7")
	try := func(user, pass string, need bool) Login {
		e := Start(d, src)
		m, _ := Parse(client(e.Challenge(Message{flags: flags}), user, "CORP", pass))
		return e.Finish(m, need)
	}
	if l := try("bob", "a password nobody can guess", true); l.OK || !strings.HasPrefix(l.Hash, "bob::CORP:") || strings.Count(l.Hash, ":") != 5 {
		t.Errorf("one that cannot be guessed: %+v", l)
	}
	if l := try("bob", "Welcome1", true); !l.OK || l.Password != "Welcome1" || len(l.Key) != 16 {
		t.Errorf("a common one after that: %+v", l)
	}
	if l := try("bob", "123456", true); l.OK {
		t.Error("a second password works")
	}
	searching.last = time.Time{}
	if l := try("ann", "Dragon!", false); !l.OK || l.Password != "Dragon!" {
		t.Errorf("a common one with an ending: %+v", l)
	}
	d.Access.Set(src, "cy", "a password nobody can guess")
	if l := try("cy", "a password nobody can guess", true); !l.OK || l.Key == nil {
		t.Errorf("one that was set elsewhere: %+v", l)
	}
}

func TestSPNEGOSignsTheMechanisms(t *testing.T) {
	d, _, end := testkit.Deps()
	defer end()
	a := Accept(d, netip.MustParseAddr("198.51.100.7"), true)
	list := DER(0x30, []byte{6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2}, oid)
	r, l, ok := a.Step(DER(0x60, []byte{6, 6, 0x2b, 6, 1, 5, 5, 2}, DER(0xa0, DER(0x30, DER(0xa0, list), DER(0xa2, DER(4, []byte("ticket")))))))
	if !ok || l != nil || !bytes.Contains(r, oid) {
		t.Fatalf("Kerberos: %x", r)
	}
	r, _, _ = a.Step(DER(0xa1, DER(0x30, DER(0xa2, DER(4, append([]byte(magic), 1, 0, 0, 0, 0, 0, 0, 0)))))) // short, but enough
	if !ok || Find(r) == nil {
		t.Fatalf("challenge: %x", r)
	}
	r, l, ok = a.Step(DER(0xa1, DER(0x30, DER(0xa2, DER(4, client(Find(r), "administrator", "", "admin"))), DER(0xa3, DER(4, make([]byte, 16))))))
	if !ok || l == nil || !l.OK {
		t.Fatalf("login: %+v", l)
	}
	got := Field(Field(Field(Field(r, 0xa1), 0x30), 0xa3), 4)
	s := newSealer(l.Key, l.flags)
	if want := s.Sign(list); !bytes.Equal(got, want) {
		t.Errorf("signature %x, want %x", got, want)
	}
	if l.Sealer().out.n != 1 {
		t.Error("the count begins again")
	}
}

func FuzzStep(f *testing.F) {
	d, _, end := testkit.Deps()
	defer end()
	f.Add(Offer(), type3("A", "B", "C", 40))
	f.Fuzz(func(_ *testing.T, a, b []byte) {
		x := Accept(d, netip.MustParseAddr("198.51.100.7"), true)
		x.Step(a)
		x.Step(append([]byte(magic), 1, 0, 0, 0, 0, 0, 0, 0))
		x.Step(b)
	})
}
