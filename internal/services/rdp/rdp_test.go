package rdp

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func start(t *testing.T, options map[string]string) (net.Conn, *event.Memory, func()) {
	t.Helper()
	d, _, end := testkit.Deps()
	t.Cleanup(end)
	d.Options = options
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	c, log, wait := svc.ServeTest(s.(svc.Service), "rdp")
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	return c, log, wait
}

func u16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func hello(cookie string, protocols byte) []byte {
	b := append([]byte{0, 0xe0, 0, 0, 0, 0, 0}, cookie...)
	b = append(b, 1, 0, 8, 0, protocols, 0, 0, 0)
	b[0] = byte(len(b) - 1)
	return b
}

func pad(b []byte, n int) []byte { return append(b, make([]byte, n-len(b))...) }

func initial(name string, channels ...string) []byte {
	le := binary.LittleEndian
	core := le.AppendUint32([]byte{1, 0xc0, 0, 0}, 0x00080004)
	core = append(core, 0x80, 7, 0x38, 4, 1, 0xca, 3, 0xaa) // 1920x1080
	core = le.AppendUint32(le.AppendUint32(core, 0x419), 19045)
	core = append(core, pad(u16(name), 32)...)
	core = pad(core, 216)
	le.PutUint16(core[2:], uint16(len(core)))
	nets := le.AppendUint32([]byte{3, 0xc0, byte(8 + 12*len(channels)), 0}, uint32(len(channels)))
	for _, c := range channels {
		nets = append(append(nets, pad([]byte(c), 8)...), 0, 0, 0, 0x80)
	}
	data := append(core, nets...)
	gcc := append([]byte{0, 5, 0, 0x14, 0x7c, 0, 1, 0x81, 0, 0, 8, 0, 0x10, 0, 1, 0xc0, 0, 'D', 'u', 'c', 'a'}, 0x80|byte(len(data)>>8), byte(len(data)))
	gcc = append(gcc, data...)
	lim := ntlm.DER(0x30, []byte{2, 1, 34, 2, 1, 2, 2, 1, 0, 2, 1, 1, 2, 1, 0, 2, 1, 1, 2, 2, 0xff, 0xff, 2, 1, 2})
	return append([]byte{0x7f}, ntlm.DER(0x65, []byte{4, 1, 1, 4, 1, 1, 1, 1, 0xff}, lim, lim, lim, ntlm.DER(4, gcc))...)
}

func clientInfo(domain, user, pw string) []byte {
	le := binary.LittleEndian
	b := []byte{0x40, 0, 0, 0, 0, 0, 0, 0, 0x33, 1, 0, 0}
	for _, s := range []string{domain, user, pw, "", ""} {
		b = le.AppendUint16(b, uint16(2*len(s)))
	}
	for _, s := range []string{domain, user, pw, "", ""} {
		b = append(append(b, u16(s)...), 0, 0)
	}
	b = append(b, 2, 0)
	for _, s := range []string{"192.168.1.50\x00", "C:\\Windows\\System32\\mstscax.dll\x00"} {
		b = append(le.AppendUint16(b, uint16(2*len(s))), u16(s)...)
	}
	b = append(append(b, 0, 0, 0, 0), pad(u16("Russian Standard Time"), 172)...)
	return append([]byte{0x64, 0, 6, 3, 0xeb, 0x70, 0x80 | byte(len(b)>>8), byte(len(b))}, b...)
}

func put(t *testing.T, c io.Writer, b []byte) {
	t.Helper()
	if err := writeTPKT(c, b); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, c io.Reader) []byte {
	t.Helper()
	b, err := readTPKT(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// login plays a client from the MCS connect to the end.
func login(t *testing.T, c io.ReadWriter) {
	t.Helper()
	dt := func(b ...byte) []byte { return append([]byte{2, 0xf0, 0x80}, b...) }
	put(t, c, dt(initial("DESKTOP-7", "rdpdr", "cliprdr", "MS_T120")...))
	if r := get(t, c); r[3] != 0x7f || r[4] != 0x66 || !bytes.Contains(r, []byte{0xeb, 3, 3, 0, 0xec, 3, 0xed, 3, 0xee, 3}) {
		t.Fatalf("connect response % x", r)
	}
	put(t, c, dt(4, 1, 0, 1, 0))
	put(t, c, dt(0x28))
	if r := get(t, c); !bytes.Equal(r, dt(0x2e, 0, 0, 6)) {
		t.Fatalf("attach confirm % x", r)
	}
	for _, ch := range []uint16{1007, 1003} {
		put(t, c, dt(0x38, 0, 6, byte(ch>>8), byte(ch)))
		if r := get(t, c); !bytes.Equal(r, dt(0x3e, 0, 0, 6, byte(ch>>8), byte(ch), byte(ch>>8), byte(ch))) {
			t.Fatalf("join confirm % x", r)
		}
	}
	put(t, c, dt(clientInfo("CORP", "administrator", "Winter2026")...))
	get(t, c) // the licence
	if r := get(t, c); r[len(r)-4] != 9 {
		t.Errorf("error info % x", r)
	}
	if r := get(t, c); !bytes.Equal(r, dt(0x21, 0x80)) {
		t.Errorf("last packet % x", r)
	}
}

func one(t *testing.T, log *event.Memory, k event.Kind) event.Event {
	t.Helper()
	var out []event.Event
	for _, e := range log.Events() {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d events of kind %s in %+v", len(out), k, log.Events())
	}
	return out[0]
}

func TestTLSLoginGivesThePassword(t *testing.T) {
	c, log, wait := start(t, nil)
	put(t, c, hello("Cookie: mstshash=admin.gpu\r\n", 3))
	if r := get(t, c); !bytes.Equal(r, []byte{14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 1, 0, 0, 0}) {
		t.Fatalf("confirm % x", r)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // our own server
	login(t, tc)
	x := tc.ConnectionState().PeerCertificates[0]
	d, _, _ := testkit.Deps()
	k, _ := x.PublicKey.(*rsa.PublicKey)
	if life := x.NotAfter.Sub(x.NotBefore); x.Subject.CommonName != winshell.FQDN(d.Machine) || k == nil || k.N.BitLen() != 2048 || life != 183*24*time.Hour ||
		time.Now().Before(x.NotBefore) || time.Now().After(x.NotAfter) || len(x.DNSNames) > 0 || x.IsCA || len(x.ExtKeyUsage) != 1 {
		t.Errorf("certificate for %q: %T, %v to %v", x.Subject.CommonName, x.PublicKey, x.NotBefore, x.NotAfter)
	}
	wait()
	e := one(t, log, event.Login)
	if e.User != "administrator" || e.Password != "Winter2026" || e.Data["domain"] != "CORP" || e.Host != "DESKTOP-7" || e.Data["client_address"] != "192.168.1.50" || e.Data["timezone"] != "Russian Standard Time" {
		t.Errorf("login %+v", e)
	}
	if e := one(t, log, "rdp.client"); e.Data["keyboard_name"] != "Russian" || e.Client != "build 19045" || e.Data["screen"] != "1920x1080" {
		t.Errorf("client %+v", e)
	}
	if e := one(t, log, "rdp.connect"); e.User != "admin.gpu" {
		t.Errorf("connect %+v", e)
	}
	if e := one(t, log, event.ConnClose); len(e.Tags) != 1 || e.Tags[0] != "bluekeep" {
		t.Errorf("tags %v", e.Tags)
	}
}

func TestOldClientLogsInWithoutTLS(t *testing.T) {
	c, log, wait := start(t, nil)
	put(t, c, []byte{6, 0xe0, 0, 0, 0, 0, 0})
	if r := get(t, c); !bytes.Equal(r, []byte{6, 0xd0, 0, 0, 0x12, 0x34, 0}) {
		t.Fatalf("confirm % x", r)
	}
	login(t, c)
	wait()
	if e := one(t, log, event.Login); e.Password != "Winter2026" {
		t.Errorf("login %+v", e)
	}
}

// nla logs in over CredSSP and returns whether that worked. wrong is for a client that sees another server's key.
func nla(t *testing.T, pass string, version byte, wrong bool) (*event.Memory, bool) {
	t.Helper()
	c, log, wait := start(t, map[string]string{"security": "nla"})
	put(t, c, hello("", 11))
	if r := get(t, c); r[11] != 2 {
		t.Fatalf("confirm % x", r)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // our own server
	send := func(fields ...[]byte) {
		_, _ = tc.Write(ntlm.DER(0x30, append([][]byte{ntlm.DER(0xa0, []byte{2, 1, version})}, fields...)...))
	}
	defer wait()
	defer func() { _ = c.Close() }()
	n := &ntlm.Client{User: "bob", Domain: "CORP", Pass: pass}
	send(tokens(n.Hello()))
	b, err := readDER(tc)
	if err != nil || ntlm.Find(b) == nil {
		t.Fatalf("challenge %q %v", b, err)
	}
	key := x509.MarshalPKCS1PublicKey(tc.ConnectionState().PeerCertificates[0].PublicKey.(*rsa.PublicKey))
	if wrong {
		key[9] ^= 1
	}
	answer := n.Answer(b)
	k := n.Sealer()
	nonce := bytes.Repeat([]byte{7}, 32)
	hash := func(way string) []byte {
		h := sha256.Sum256(append(append([]byte("CredSSP "+way+" Binding Hash\x00"), nonce...), key...))
		return h[:]
	}
	seal := func(b []byte) []byte { b = bytes.Clone(b); s := k.Seal(b, b); return append(s, b...) }
	want := bytes.Clone(key)
	want[0]++
	if version >= 5 {
		want = hash("Server-To-Client")
		send(tokens(answer), ntlm.DER(0xa3, ntlm.DER(4, seal(hash("Client-To-Server")))), ntlm.DER(0xa5, ntlm.DER(4, nonce)))
	} else {
		send(tokens(answer), ntlm.DER(0xa3, ntlm.DER(4, seal(key))))
	}
	if b, err = readDER(tc); err != nil {
		return log, false
	}
	ts, ok := parseTSRequest(b)
	if !ok || ts.key == nil {
		if !bytes.HasSuffix(b, []byte{2, 4, 0xc0, 0, 0, 0x6d}) {
			t.Errorf("refused with % x", b)
		}
		return log, false
	}
	if got := open(k, ts.key); !bytes.Equal(got, want) {
		t.Errorf("version %d: the server proves % x, want % x", version, got, want)
	}
	str := func(tag byte, s string) []byte { return ntlm.DER(tag, ntlm.DER(4, u16(s))) }
	creds := ntlm.DER(0x30, ntlm.DER(0xa0, []byte{2, 1, 1}), ntlm.DER(0xa1, ntlm.DER(4, ntlm.DER(0x30, str(0xa0, "CORP"), str(0xa1, "bob"), str(0xa2, "other")))))
	send(ntlm.DER(0xa2, ntlm.DER(4, seal(creds))))
	return log, true
}

func TestNLA(t *testing.T) {
	for _, version := range []byte{2, 6} {
		log, ok := nla(t, "Password1", version, false)
		if !ok {
			t.Errorf("version %d: refused", version)
		}
		var got []string
		for _, e := range log.Events() {
			if e.Kind == event.Login {
				got = append(got, fmt.Sprint(e.User, " ", e.Password, " ", e.Data["accepted"]))
			}
		}
		// What the client sends in the end is what counts, and it is kept too if it is something else.
		if want := []string{"bob Password1 true", "bob other true"}; !slices.Equal(got, want) {
			t.Errorf("version %d: logins %q, want %q", version, got, want)
		}
	}
	if _, ok := nla(t, "Password1", 6, true); ok {
		t.Error("a client between which and the server somebody sits gets in")
	}
	log, ok := nla(t, "kX93,,ldP1\u00e4", 6, false)
	if e := one(t, log, event.Login); ok || e.User != "bob" || e.Data["accepted"] != false || e.Data["netntlmv2"] == nil {
		t.Errorf("a password that cannot be guessed: in %v, %+v", ok, e)
	}
}

// Hydra asks once, under its own name, whether a server wants CredSSP. Other clients get TLS, which shows the password.
func TestHydraIsNotSentAway(t *testing.T) {
	for user, want := range map[string]byte{"hydra": 2, "bob": 1} {
		c, _, wait := start(t, nil)
		put(t, c, hello("Cookie: mstshash="+user+"\r\n", 11))
		if r := get(t, c); r[11] != want {
			t.Errorf("%s is told % x", user, r)
		}
		_ = c.Close()
		wait()
	}
}

func TestNLARefusesOlderClients(t *testing.T) {
	c, _, wait := start(t, map[string]string{"security": "nla"})
	put(t, c, hello("", 1))
	if r := get(t, c); !bytes.Equal(r[7:], []byte{3, 0, 8, 0, 5, 0, 0, 0}) {
		t.Fatalf("answer % x", r)
	}
	wait()
}

func TestUnknownOption(t *testing.T) {
	for _, o := range []map[string]string{{"security": "none"}, {"port": "1"}} {
		if _, err := New(svc.Deps{Options: o}); err == nil {
			t.Errorf("%v is accepted", o)
		}
	}
}

func TestRubbishIsRecorded(t *testing.T) {
	for _, in := range []string{"GET / HTTP/1.0\r\n\r\n", "\x03\x00\x00\x05\x00", "\x03\x00\xff\xff\xffshort", "\x03\x00\x00\x08\x03\x00\x00\x00"} {
		c, log, wait := start(t, nil)
		_, _ = io.WriteString(c, in)
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c)
		wait()
		one(t, log, event.Payload)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(hello("Cookie: mstshash=a\r\n", 3))
	f.Add(initial("X", "rdpdr"))
	f.Add(clientInfo("a", "b", "c"))
	f.Add(ntlm.DER(0x30, ntlm.DER(0xa0, []byte{2, 1, 6}), ntlm.DER(0xa1, ntlm.DER(0x30, ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(4, []byte("x"))))))))
	f.Fuzz(func(_ *testing.T, b []byte) {
		parseRequest(b)
		parseConnect(b)
		parseInfo(b)
		parseTSRequest(b)
		_, _ = readDER(bytes.NewReader(b))
	})
}
