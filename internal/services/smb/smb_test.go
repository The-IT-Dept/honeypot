package smb

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/msrpc"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// client is just enough of one to prove the server.
type client struct {
	t       *testing.T
	c       net.Conn
	log     *event.Memory
	wait    func()
	id      uint64
	login   uint64
	tree    uint32
	dialect uint16
	secret  bool   // it encrypts
	keys    *login // its session's, once it has one: in is what it seals with
}

func dial(t *testing.T) *client { return dialTo(t, serve(t)) }

func serve(t *testing.T) svc.Deps {
	t.Helper()
	d, _, end := testkit.Deps()
	t.Cleanup(end)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	return d
}

func dialTo(t *testing.T, d svc.Deps) *client {
	t.Helper()
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return dialServer(t, s.(svc.Service))
}

func dialServer(t *testing.T, s svc.Service) *client {
	t.Helper()
	c, log, wait := svc.ServeTest(s, "smb")
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return &client{t: t, c: c, log: log, wait: wait, dialect: 0x0302}
}

func (c *client) request(cmd uint16, body []byte) []byte {
	h := make([]byte, headLen)
	copy(h, "\xfeSMB")
	le.PutUint16(h[4:], headLen)
	le.PutUint16(h[12:], cmd)
	le.PutUint16(h[14:], 31)
	le.PutUint64(h[24:], c.id)
	le.PutUint32(h[36:], c.tree)
	le.PutUint64(h[40:], c.login)
	c.id++
	return append(h, body...)
}

func (c *client) send(b []byte) {
	c.t.Helper()
	if c.keys != nil {
		if c.secret {
			b = (&login{out: c.keys.in}).encrypt(b)
		} else {
			c.keys.sign(b)
		}
	}
	if err := writeFrame(c.c, b); err != nil {
		c.t.Fatal(err)
	}
}

// receive reads a reply and checks what protects it.
func (c *client) receive() []byte {
	c.t.Helper()
	_, b, err := readFrame(c.c, maxFrame)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.keys == nil {
		return b
	}
	if c.secret {
		x := &conn{logins: map[uint64]*login{c.login: {in: c.keys.out}}}
		if _, b = x.unseal(b); b == nil {
			c.t.Fatal("a reply does not decrypt")
		}
	} else if le.Uint32(b[8:]) != pending && !c.keys.signed(b) {
		c.t.Fatalf("the signature of a reply is wrong: % x", b[:headLen])
	}
	return b
}

func (c *client) call(cmd uint16, body []byte) (status uint32, reply []byte) {
	c.t.Helper()
	c.send(c.request(cmd, body))
	b := c.receive()
	if le.Uint64(b[24:]) != c.id-1 || le.Uint16(b[12:]) != cmd || b[16]&1 == 0 {
		c.t.Fatalf("reply header % x", b[:headLen])
	}
	c.login, c.tree = le.Uint64(b[40:]), le.Uint32(b[36:])
	return le.Uint32(b[8:]), b[headLen:]
}

func (c *client) must(cmd uint16, body []byte) []byte {
	c.t.Helper()
	s, b := c.call(cmd, body)
	if s != ok {
		c.t.Fatalf("command %d: status %08x", cmd, s)
	}
	return b
}

// at puts a variable part after a fixed body, with its offset and length written in.
func at(fixed []byte, off int, data []byte) []byte {
	le.PutUint16(fixed[off:], uint16(headLen+len(fixed)))
	le.PutUint16(fixed[off+2:], uint16(len(data)))
	return append(fixed, data...)
}

func fixed(n int, first uint16) []byte { b := make([]byte, n); le.PutUint16(b, first); return b }

// try logs in and returns how that ended.
func (c *client) try(user, domain, pass string) uint32 {
	c.t.Helper()
	b := fixed(36, 36)
	list := []uint16{0x0202, 0x0210, 0x0302, 0x0311}
	list = list[:slices.Index(list, c.dialect)+1]
	b[2], b[4], b[8] = byte(len(list)), 1, 0x7f
	for _, d := range list {
		b = le.AppendUint16(b, d)
	}
	if c.dialect == 0x0311 {
		for (len(b)+headLen)%8 != 0 {
			b = append(b, 0)
		}
		le.PutUint32(b[28:], uint32(headLen+len(b)))
		b[32] = 2
		b = append(b, 1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0)
		b = append(b, 2, 0, 6, 0, 0, 0, 0, 0, 2, 0, 2, 0, 1, 0)
	}
	var hash [64]byte
	// step is a call whose two messages go into the hash, but not the reply that ends the login.
	step := func(cmd uint16, body []byte) (uint32, []byte) {
		q := c.request(cmd, body)
		c.send(q)
		r := c.receive()
		hash = sha512.Sum512(append(hash[:], q...))
		if c.login = le.Uint64(r[40:]); cmd == 0 || le.Uint32(r[8:]) == more {
			hash = sha512.Sum512(append(hash[:], r...))
			return le.Uint32(r[8:]), r[headLen:]
		}
		return le.Uint32(r[8:]), r
	}
	if s, r := step(0, b); s != ok || le.Uint16(r[4:]) != c.dialect {
		c.t.Fatalf("negotiation: %08x, dialect %04x", s, le.Uint16(r[4:]))
	}
	n := &ntlm.Client{User: user, Domain: domain, Pass: pass}
	s, r := step(1, at(fixed(24, 25), 12, n.Hello()))
	if m := ntlm.Find(r); s != more || m == nil || m[8] != 2 {
		c.t.Fatalf("challenge: %08x %q", s, r)
	}
	if s, r = step(1, at(fixed(24, 25), 12, n.Answer(r))); s != ok || le.Uint16(r[headLen+2:]) != 0 {
		return s
	}
	c.keys = &login{dialect: c.dialect, hash: hash, cipher: map[uint16]uint16{0x0302: ccm, 0x0311: gcm}[c.dialect]}
	c.keys.keys(n.Key)
	if !c.keys.signed(r) {
		c.t.Fatal("the last reply of the login is not signed")
	}
	return s
}

func (c *client) enter(user, domain string) {
	c.t.Helper()
	if s := c.try(user, domain, "Password1"); s != ok || c.keys == nil {
		c.t.Fatalf("login: %08x, keys %v", s, c.keys)
	}
}

// anonymous logs in as nobody.
func (c *client) anonymous() {
	c.t.Helper()
	b := fixed(38, 36)
	b[2] = 1
	le.PutUint16(b[36:], 0x0210)
	c.must(0, b)
	c.call(1, at(fixed(24, 25), 12, (&ntlm.Client{}).Hello()))
	m := append([]byte("NTLMSSP\x00\x03\x00\x00\x00"), make([]byte, 52)...)
	c.must(1, at(fixed(24, 25), 12, m))
}

func (c *client) share(name string) uint32 {
	s, _ := c.call(3, at(fixed(8, 9), 4, wide(`\\198.51.100.1\`+name)))
	return s
}

func (c *client) open(name string, disposition, options uint32) (uint32, []byte) {
	b := fixed(56, 57)
	le.PutUint32(b[24:], 0x0012019f)
	le.PutUint32(b[36:], disposition)
	le.PutUint32(b[40:], options)
	s, r := c.call(5, at(b, 44, wide(name)))
	if s != ok {
		return s, nil
	}
	return s, r[64:80]
}

func (c *client) write(id, data []byte, off uint64) uint32 {
	b := fixed(48, 49)
	le.PutUint16(b[2:], headLen+48)
	le.PutUint32(b[4:], uint32(len(data)))
	le.PutUint64(b[8:], off)
	copy(b[16:], id)
	s, _ := c.call(9, append(b, data...))
	return s
}

func (c *client) read(id []byte, n uint32, off uint64) (uint32, []byte) {
	b := fixed(49, 49)
	le.PutUint32(b[4:], n)
	le.PutUint64(b[8:], off)
	copy(b[16:], id)
	s, r := c.call(8, b)
	if s == pending { // the answer comes later
		b := c.receive()
		s, r = le.Uint32(b[8:]), b[headLen:]
	}
	if s != ok && s != bufferOverflow {
		return s, nil
	}
	return s, r[16:]
}

func (c *client) shut(id []byte) { b := fixed(24, 24); copy(b[8:], id); c.must(6, b) }

func (c *client) names(dir string) (names []string) {
	c.t.Helper()
	s, id := c.open(dir, 1, 1)
	if s != ok {
		c.t.Fatalf("opening %q: %08x", dir, s)
	}
	defer c.shut(id)
	for {
		b := fixed(32, 33)
		b[2] = 37
		copy(b[8:], id)
		le.PutUint32(b[28:], 1024)
		s, r := c.call(14, at(b, 24, wide("*")))
		if s == noMoreFiles {
			return names
		}
		if s != ok {
			c.t.Fatalf("listing: %08x", s)
		}
		for r = r[8:]; ; r = r[le.Uint32(r):] {
			n := le.Uint32(r[60:])
			names = append(names, text(r[104:104+n]))
			if le.Uint32(r) == 0 {
				break
			}
		}
	}
}

func (c *client) kinds(k event.Kind) (out []event.Event) {
	_ = c.c.Close()
	c.wait()
	for _, e := range c.log.Events() {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

func TestDropAFile(t *testing.T) {
	c := dial(t)
	c.enter("bob", "CORP")
	if s := c.share("nosuch"); s != badShare {
		t.Errorf("unknown share: %08x", s)
	}
	if s := c.share("ADMIN$"); s != ok {
		t.Fatalf("ADMIN$: %08x", s)
	}
	s, id := c.open(`Temp\evil.exe`, 5, 0x40)
	if s != ok {
		t.Fatalf("create: %08x", s)
	}
	payload := append([]byte("MZ"), bytes.Repeat([]byte("payload "), 20_000)...)
	for off := 0; off < len(payload); off += 60_000 {
		if s := c.write(id, payload[off:min(off+60_000, len(payload))], uint64(off)); s != ok {
			t.Fatalf("write: %08x", s)
		}
	}
	c.shut(id)
	if got := c.names("Temp"); !slices.Contains(got, "evil.exe") || got[0] != "." {
		t.Errorf("listing %q", got)
	}
	_, id = c.open(`TEMP\EVIL.EXE`, 1, 0)
	if _, b := c.read(id, 1<<20, 60_000); !bytes.Equal(b, payload[60_000:]) {
		t.Errorf("read back %d bytes", len(b))
	}
	if s, _ := c.read(id, 10, uint64(len(payload))); s != endOfFile {
		t.Errorf("past the end: %08x", s)
	}
	e := c.kinds(event.FileUpload)
	if len(e) != 1 || e[0].File != `C:\Windows\Temp\evil.exe` || e[0].Size != int64(len(payload)) || e[0].Data["saved"] != true {
		t.Errorf("recorded %+v", e)
	}
	l := c.kinds(event.Login)
	if len(l) != 1 || l[0].User != "bob" || l[0].Data["domain"] != "CORP" || l[0].Data["workstation"] != "KALI" {
		t.Errorf("login %+v", l)
	}
	if h, _ := l[0].Data["netntlmv2"].(string); !strings.HasPrefix(h, "bob::CORP:") || l[0].Password != "Password1" || l[0].Data["accepted"] != true {
		t.Errorf("what the login proves: %q, %+v", l[0].Password, l[0].Data)
	}
}

func TestTheBaitIsThere(t *testing.T) {
	c := dial(t)
	c.enter("a", "")
	c.share("C$")
	if got := c.names(`Users\Administrator\Desktop`); !slices.Contains(got, "passwords.txt") {
		t.Errorf("desktop %q", got)
	}
	if s, _ := c.open(`..\..\etc\passwd`, 1, 0); s != nameInvalid {
		t.Errorf("climbing out: %08x", s)
	}
	if s, _ := c.open(`nowhere\x`, 1, 0); s != pathNotFound {
		t.Errorf("missing directory: %08x", s)
	}
}

// The transfer syntax, and two interfaces with their versions.
var (
	ndr    = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60}
	svcctl = []byte{0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3, 2, 0, 0, 0}
	srvsvc = []byte{0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0}
)

// appendStr adds a string as calls have them.
func appendStr(b []byte, s string) []byte {
	w := append(wide(s), 0, 0)
	b = le.AppendUint32(le.AppendUint32(le.AppendUint32(b, uint32(len(w)/2)), 0), uint32(len(w)/2))
	for b = append(b, w...); len(b)%4 != 0; {
		b = append(b, 0)
	}
	return b
}

// request to a pipe, as impacket makes them.
func pdu(kind byte, op uint16, stub []byte) []byte {
	var iface []byte
	if kind == 11 {
		iface, stub = stub, nil
	}
	b := []byte{5, 0, kind, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	if kind == 0 {
		b = le.AppendUint16(append(b, 0, 0, 0, 0, 0, 0), op)
	} else {
		b = append(b, 0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0)
		b = append(append(append(b, iface...), ndr...), 2, 0, 0, 0)
	}
	b = append(b, stub...)
	le.PutUint16(b[8:], uint16(len(b)))
	return b
}

func (c *client) rpc(id, b []byte) []byte {
	c.t.Helper()
	f := fixed(56, 57)
	le.PutUint32(f[4:], 0x0011c017)
	copy(f[8:], id)
	le.PutUint32(f[24:], headLen+56)
	le.PutUint32(f[28:], uint32(len(b)))
	le.PutUint32(f[44:], 64<<10)
	return c.must(11, append(f, b...))[48:]
}

func TestShareList(t *testing.T) {
	c := dial(t)
	c.anonymous()
	c.share("IPC$")
	s, id := c.open("srvsvc", 1, 0)
	if s != ok {
		t.Fatalf("pipe: %08x", s)
	}
	if r := c.rpc(id, pdu(11, 0, srvsvc)); r[2] != 12 || !bytes.Contains(r, append([]byte{0, 0, 0, 0}, ndr...)) {
		t.Fatalf("bind: % x", r)
	}
	r := c.rpc(id, pdu(0, 15, []byte{0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}))
	for _, n := range []string{"ADMIN$", "Data", "IPC$"} {
		if !bytes.Contains(r, wide(n)) {
			t.Errorf("no %s in % x", n, r)
		}
	}
	if r := c.rpc(id, pdu(0, 99, nil)); r[2] != 3 {
		t.Errorf("unknown call: % x", r)
	}
}

// install makes a service and starts it, over an open pipe to the service manager.
func (c *client) install(id []byte, name, line string) {
	c.t.Helper()
	stub := bytes.Clone(c.rpc(id, pdu(0, 15, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x3f, 0, 0xf, 0}))[24:44])
	stub = append(appendStr(stub, name), 0, 0, 0, 0)
	for _, v := range []uint32{0xf01ff, 0x10, 3, 0} {
		stub = le.AppendUint32(stub, v)
	}
	r := c.rpc(id, pdu(0, 12, append(appendStr(stub, line), make([]byte, 28)...)))
	if s := le.Uint32(r[48:]); s != 0 {
		c.t.Fatalf("create: %d", s)
	}
	c.rpc(id, pdu(0, 19, append(bytes.Clone(r[28:48]), make([]byte, 8)...)))
}

// psexec and smbexec: install a service, start it, and read what it wrote.
func TestServiceRunsInTheFakeShell(t *testing.T) {
	c := dial(t)
	c.enter("administrator", "")
	c.share("IPC$")
	_, id := c.open("svcctl", 1, 0)
	c.rpc(id, pdu(11, 0, svcctl))
	c.install(id, "XYZ", `%COMSPEC% /Q /c echo whoami ^> \\127.0.0.1\C$\__output 2^>^&1 > %TEMP%\e.bat & %COMSPEC% /Q /c %TEMP%\e.bat`)
	c.share("C$")
	s, id := c.open("__output", 1, 0)
	if s != ok {
		t.Fatalf("output: %08x", s)
	}
	if _, b := c.read(id, 1000, 0); string(b) != "nt authority\\system\r\n" {
		t.Errorf("output %q", b)
	}
	if e := c.kinds("service.create"); len(e) != 1 || !strings.Contains(e[0].Command, "whoami") {
		t.Errorf("recorded %+v", e)
	}
}

func TestCompound(t *testing.T) {
	c := dial(t)
	c.enter("a", "")
	c.share("Data")
	b := fixed(56, 57)
	le.PutUint32(b[24:], 0x81)
	le.PutUint32(b[36:], 1)
	open := c.request(5, at(b, 44, nil))
	for len(open)%8 != 0 {
		open = append(open, 0)
	}
	le.PutUint32(open[20:], uint32(len(open)))
	q := fixed(40, 41)
	q[2], q[3] = 1, 5
	le.PutUint32(q[4:], 100)
	copy(q[24:], bytes.Repeat([]byte{0xff}, 16))
	query := c.request(16, q)
	query[16] = 4
	if err := writeFrame(c.c, append(open, query...)); err != nil {
		t.Fatal(err)
	}
	_, r, err := readFrame(c.c, maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	next := le.Uint32(r[20:])
	if next%8 != 0 || int(next) >= len(r) || le.Uint32(r[next+8:]) != ok || r[int(next)+headLen+8+21] != 1 {
		t.Errorf("reply % x", r)
	}
}

func smb1(cmd byte, body string) []byte {
	b := append([]byte("\xffSMB"), cmd)
	b = append(b, make([]byte, 27)...)
	return append(b, body...)
}

func TestSMB1(t *testing.T) {
	c := dial(t)
	_ = writeFrame(c.c, smb1(0x72, "\x00\x22\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"))
	_, r, err := readFrame(c.c, maxFrame)
	if err != nil || string(r[:4]) != "\xfeSMB" || le.Uint16(r[headLen+4:]) != 0x02ff {
		t.Fatalf("answer %q %v", r, err)
	}
	c.enter("a", "") // and on in SMB2
}

// ask is a request in SMB1 and its answer: the status, and all of the message.
func (c *client) ask(cmd byte, words, data []byte) (uint32, []byte) {
	c.t.Helper()
	b := smb1(cmd, string(append([]byte{byte(len(words) / 2)}, words...))+string(le.AppendUint16(nil, uint16(len(data))))+string(data))
	le.PutUint16(b[30:], 64)
	if err := writeFrame(c.c, b); err != nil {
		c.t.Fatal(err)
	}
	_, r, err := readFrame(c.c, maxFrame)
	if err != nil || len(r) < 35 || r[4] != cmd {
		c.t.Fatalf("no reply to %02x: %v % x", cmd, err, r)
	}
	return le.Uint32(r[5:]), r
}

// knock is DoublePulsar's request: op is the sum of the bytes of the timeout.
func (c *client) knock(op byte, args, data []byte) (r []byte) {
	w := make([]byte, 30)
	w[12], w[28] = op, 0x0e
	at := uint16(oldHead + 1 + 30 + 2)
	le.PutUint16(w[20:], at)
	le.PutUint16(w[22:], uint16(len(data)))
	le.PutUint16(w[24:], at+uint16(len(args)))
	_, r = c.ask(0x32, w, append(bytes.Clone(args), data...))
	return r
}

// The whole way of a worm: is the hole there, blow it, is the door open, and hand it the payload.
func TestEternalBlueLeavesItsPayload(t *testing.T) {
	d := serve(t)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	old := func() *client {
		c := dialServer(t, s.(svc.Service))
		if s, r := c.ask(0x72, nil, []byte("\x02NT LM 0.12\x00")); s != 0 || r[32] != 17 {
			t.Fatalf("negotiation % x", r)
		}
		if s, _ := c.ask(0x73, make([]byte, 26), nil); s != 0 {
			t.Fatalf("nobody logs in: %08x", s)
		}
		if s, r := c.ask(0x75, make([]byte, 8), []byte("\\\\198.51.100.1\\IPC$\x00?????\x00")); s != 0 || le.Uint16(r[24:]) == 0 {
			t.Fatalf("IPC$: % x", r)
		}
		return c
	}
	c := old()
	peek := make([]byte, 32)
	peek[26], peek[28] = 2, 0x23
	if s, _ := c.ask(0x25, peek, nil); s != 0xc0000205 {
		t.Errorf("the test for MS17-010: %08x", s)
	}
	if r := c.knock(0x23, nil, nil); le.Uint16(r[30:]) != 64 {
		t.Error("the door is open before anybody made it")
	}
	c = dialServer(t, s.(svc.Service))
	// A message that never ends, which is how the exploit places its first program.
	_, _ = c.c.Write(append([]byte{0, 0, 0xff, 0xf7, 0xfe, 'S', 'M', 'B'}, make([]byte, 4096)...))
	if e := c.kinds(event.Payload); len(e) != 1 || e[0].Data["protocol"] != "unfinished message" || e[0].Size != 4100 {
		t.Errorf("the unfinished message: %+v", e)
	}

	c = old()
	r := c.knock(0x23, nil, nil)
	if le.Uint16(r[30:]) != 64+16 {
		t.Fatalf("the door does not answer: % x", r)
	}
	key := doorKey(le.Uint32(r[14:]))
	payload := append([]byte("\x31\xc9shellcode"), bytes.Repeat([]byte("MZ worm "), 700)...)
	for at := 0; at < len(payload); at += 4096 {
		part := bytes.Clone(payload[at:min(at+4096, len(payload))])
		args := le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, uint32(len(payload))^key), uint32(len(part))^key), uint32(at)^key)
		for i := range part {
			part[i] ^= byte(key >> (8 * (i % 4)))
		}
		if r := c.knock(0xc8, args, part); le.Uint16(r[30:]) != 64+16 {
			t.Fatalf("part at %d refused: % x", at, r[:oldHead])
		}
	}
	e := c.kinds(event.Payload)
	if sum := fmt.Sprintf("%x", sha256.Sum256(payload)); len(e) != 1 || e[0].SHA256 != sum || e[0].Data["saved"] != true {
		t.Errorf("the payload: %+v, want %s", e, sum)
	}
	if e := c.kinds(event.ConnClose); len(e) != 1 || !slices.Contains(e[0].Tags, "doublepulsar") || !slices.Contains(e[0].Tags, "smb1") {
		t.Errorf("tags %v", e)
	}
}

func TestSMB1Off(t *testing.T) {
	d := serve(t)
	d.Options = map[string]string{"smb1": "false"}
	c := dialTo(t, d)
	_ = writeFrame(c.c, smb1(0x72, "\x00\x0c\x00\x02NT LM 0.12\x00"))
	if b, _ := io.ReadAll(c.c); len(b) != 0 {
		t.Errorf("answered: % x", b)
	}
	d.Options = map[string]string{"smb1": "yes"}
	if _, err := New(d); err == nil {
		t.Error("a bad option is taken")
	}
}

// Every dialect signs its own way, and the newer ones encrypt.
func TestDialects(t *testing.T) {
	for _, dialect := range []uint16{0x0202, 0x0210, 0x0302, 0x0311} {
		for _, secret := range []bool{false, true} {
			if secret && dialect < 0x0300 {
				continue
			}
			c := dial(t)
			c.dialect, c.secret = dialect, secret
			c.enter("administrator", "")
			if s := c.share("C$"); s != ok {
				t.Errorf("%04x, encrypted %v: %08x", dialect, secret, s)
			}
			if got := c.names(""); !slices.Contains(got, "Windows") {
				t.Errorf("%04x, encrypted %v: listing %q", dialect, secret, got)
			}
			b := c.request(3, at(fixed(8, 9), 4, wide(`\\h\C$`)))
			if c.keys.sign(b); secret {
				continue
			}
			b[50] ^= 1
			_ = writeFrame(c.c, b)
			if _, r, err := readFrame(c.c, maxFrame); err != nil || le.Uint32(r[8:]) != denied {
				t.Errorf("%04x: a wrong signature is taken", dialect)
			}
		}
	}
}

// The checksum of RFC 4493, and AES-CCM there and back.
func TestCiphers(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	b, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for n, want := range map[int]string{0: "bb1d6929e95937287fa37d129b756746", 16: "070a16b46b4d4144f79bdd9dd04a287c", 40: "dfa66747de9ae63030ca32611497c827", 64: "51f0bebf7e3b9d92fc49741779363cfe"} {
		if got := hex.EncodeToString(cmac(key, b[:n])); got != want {
			t.Errorf("%d bytes: %s, want %s", n, got, want)
		}
	}
	c, _ := aes.NewCipher(key)
	k := &counter{c}
	out := k.Seal(nil, b[:11], b[:40], b[:32])
	if in, err := k.Open(nil, b[:11], out, b[:32]); err != nil || !bytes.Equal(in, b[:40]) {
		t.Errorf("what is sealed does not open: %v", err)
	}
	if out[3] ^= 1; true {
		if _, err := k.Open(nil, b[:11], out, b[:32]); err == nil {
			t.Error("a changed message opens")
		}
	}
}

func TestOnlyTheFirstPasswordIsRight(t *testing.T) {
	d := serve(t)
	c := dialTo(t, d)
	c.enter("administrator", "")
	c = dialTo(t, d)
	if s := c.try("Administrator", "CORP", "123456"); s != badLogin {
		t.Errorf("a second password: %08x", s)
	}
	c = dialTo(t, d)
	c.enter("ADMINISTRATOR", ".")
	c = dialTo(t, d)
	if s := c.try("backup", "", "aeR8\u00a7kfi2,,xQz"); s != ok || c.keys != nil {
		t.Errorf("a password that cannot be guessed: %08x, keys %v", s, c.keys)
	}
	if s := c.share("IPC$"); s != ok {
		t.Errorf("and the session: %08x", s)
	}
}

// A file too large to hold is kept whole all the same.
func TestLargeFile(t *testing.T) {
	c := dial(t)
	c.enter("administrator", "")
	c.share("C$")
	_, id := c.open("big.exe", 5, 0)
	h := sha256.New()
	const parts = 9
	for i := range parts {
		b := bytes.Repeat([]byte{byte(i), 'x', 'y', 'z'}, 1<<18)
		_, _ = h.Write(b)
		if s := c.write(id, b, uint64(i)<<20); s != ok {
			t.Fatalf("part %d: %08x", i, s)
		}
	}
	c.shut(id)
	e := c.kinds(event.FileUpload)
	if len(e) != 1 || e[0].Size != parts<<20 || e[0].SHA256 != fmt.Sprintf("%x", h.Sum(nil)) || e[0].Data["truncated"] != nil {
		t.Errorf("recorded %+v", e)
	}
}

// psexec of impacket: a service that takes a command over a pipe and gives it three more.
func TestCommandOverPipes(t *testing.T) {
	c := dial(t)
	c.enter("administrator", "")
	c.share("ADMIN$")
	_, id := c.open("xyz.exe", 5, 0)
	c.write(id, []byte("MZ RemCom_communicaton"), 0) //nolint:misspell // its own
	c.shut(id)
	c.share("IPC$")
	if s, _ := c.open("RemCom_communicaton", 1, 0); s != nameNotFound { //nolint:misspell // its own
		t.Errorf("the pipe is there before the service: %08x", s)
	}
	_, id = c.open("svcctl", 1, 0)
	c.rpc(id, pdu(11, 0, svcctl))
	c.install(id, "xyz", `C:\Windows\xyz.exe`)
	s, id := c.open("RemCom_communicaton", 1, 0) //nolint:misspell // its own
	if s != ok {
		t.Fatalf("pipe: %08x", s)
	}
	b := make([]byte, order)
	copy(b, "whoami")
	le.PutUint32(b[4360:], 7)
	copy(b[4364:], "abcd")
	c.write(id, b, 0)
	var out []byte
	for _, n := range []string{"stdin", "stdout", "stderr"} {
		if s, out = c.open("RemCom_"+n+"abcd7", 1, 0); s != ok {
			t.Fatalf("%s: %08x", n, s)
		}
		if n == "stdout" {
			defer func(id []byte) {
				_, r := c.read(id, 100, 0)
				if string(r) != "nt authority\\system\r\n" {
					t.Errorf("output %q", r)
				}
				if e := c.kinds(event.ConnClose); len(e) != 1 || !slices.Contains(e[0].Tags, "psexec") {
					t.Errorf("tags %+v", e)
				}
			}(out)
		}
	}
}

// A client may log in as somebody else while its command runs, and the command is still recorded as the first one's.
func TestLoginWhileCommandRuns(t *testing.T) {
	c := dial(t)
	c.enter("administrator", "")
	c.share("ADMIN$")
	_, id := c.open("xyz.exe", 5, 0)
	c.write(id, []byte("MZ RemCom_communicaton"), 0) //nolint:misspell // its own
	c.shut(id)
	c.share("IPC$")
	_, id = c.open("svcctl", 1, 0)
	c.rpc(id, pdu(11, 0, svcctl))
	c.install(id, "xyz", `C:\Windows\xyz.exe`)
	_, id = c.open("RemCom_communicaton", 1, 0) //nolint:misspell // its own
	b := make([]byte, order)
	copy(b, "cmd")
	le.PutUint32(b[4360:], 8)
	copy(b[4364:], "abcd")
	c.write(id, b, 0)
	pipe := func(n string) []byte {
		s, id := c.open("RemCom_"+n+"abcd8", 1, 0)
		if s != ok {
			t.Fatalf("%s: %08x", n, s)
		}
		return id
	}
	pipe("stdin")
	out := pipe("stdout")
	n := &ntlm.Client{User: "bob", Pass: "Password1"}
	keys, login, tree := c.keys, c.login, c.tree
	c.keys, c.login = nil, 0
	c.send(c.request(1, at(fixed(24, 25), 12, n.Hello())))
	r := c.receive()
	c.login = le.Uint64(r[40:])
	c.send(c.request(1, at(fixed(24, 25), 12, n.Answer(r[headLen:]))))
	c.receive()
	c.keys, c.login, c.tree = keys, login, tree
	pipe("stderr") // with which it begins
	c.read(out, 100, 0)
	for _, e := range c.kinds(event.Command) {
		if e.Command == "cmd" {
			if !strings.Contains(strings.ToLower(e.User), "administrator") {
				t.Errorf("recorded as %q", e.User)
			}
			return
		}
	}
	t.Error("the command is not recorded")
}

func TestLimits(t *testing.T) {
	c := dial(t)
	c.enter("a", "")
	c.share("C$")
	_, id := c.open("big.bin", 5, 0)
	if s := c.write(id, []byte("x"), 1<<41); s != diskFull {
		t.Errorf("a write at 1 TB: %08x", s)
	}
	for range maxHandles + 1 {
		if s, _ := c.open("Windows", 1, 0); s != ok {
			if s != noResources {
				t.Errorf("too many files: %08x", s)
			}
			return
		}
	}
	t.Error("there is no limit on open files")
}

func TestRubbish(t *testing.T) {
	for _, in := range []string{"GET / HTTP/1.0\r\n\r\n", "\x00\xff\xff\xff", "\x00\x00\x00\x04abcd", "\x00\x00\x00\x40\xfeSMB" + strings.Repeat("\x00", 60), "\x00\x00\x00\x22" + "\xffSMB\x72" + strings.Repeat("\x00", 29)} {
		c := dial(t)
		_, _ = io.WriteString(c.c, in)
		_ = c.c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c.c)
		if e := c.kinds(event.Internal); len(e) != 0 {
			t.Errorf("%q: %+v", in, e)
		}
	}
}

func FuzzServer(f *testing.F) {
	d, _, end := testkit.Deps()
	f.Cleanup(end)
	s, err := New(d)
	if err != nil {
		f.Fatal(err)
	}
	c := &client{}
	f.Add(uint16(5), c.request(5, at(fixed(56, 57), 44, wide("a.txt")))[headLen:], []byte{1, 2})
	f.Add(uint16(14), at(fixed(32, 33), 24, wide("*")), pdu(11, 0, srvsvc))
	f.Add(uint16(17), fixed(60, 33), pdu(0, 12, make([]byte, 80)))
	f.Add(uint16(0), append(fixed(36, 36), 2, 2, 0x11, 3), pdu(0, 15, nil))
	f.Fuzz(func(t *testing.T, cmd uint16, body, rpc []byte) {
		x := &conn{server: s.(*server), c: svc.NewConn(nil, svc.NewSession(event.NewBus("t"), "smb", netip.MustParseAddrPort("198.51.100.7:1"), 445), svc.DefaultLimits), ctx: t.Context(), dialect: 0x0302,
			view: winshell.NewView(d, netip.MustParseAddr("198.51.100.7")), logins: map[uint64]*login{1: {done: true}}, trees: map[uint32]*tree{1: {"C$", `C:\`}, 2: {"IPC$", ""}}, files: map[uint64]*file{}}
		x.peer = &msrpc.Peer{D: d, Sess: x.c.Sess, Ctx: t.Context(), Run: func(f func()) { f() }}
		x.files[1] = &file{tree: x.trees[1], path: `C:\Windows`, dir: true}
		x.files[2] = &file{tree: x.trees[1], path: `C:\Users\Administrator\Desktop\passwords.txt`}
		for _, n := range []string{"srvsvc", "svcctl"} {
			p := openPipe(x, n)
			p.Write(rpc)
			x.files[3] = &file{tree: x.trees[2], pipe: p}
		}
		m := message{head: make([]byte, headLen), body: body, cmd: cmd % 20, tree: 1, login: 1, file: 2}
		x.answer(&m)
		x.compound(append(append([]byte("\xfeSMB\x40"), make([]byte, 59)...), body...), nil)
		x.smb1(append([]byte("\xffSMB"), body...))
		x.closeAll()
	})
}
