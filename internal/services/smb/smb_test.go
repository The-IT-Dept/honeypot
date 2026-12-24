package smb

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// client is just enough of one to prove the server.
type client struct {
	t     *testing.T
	c     net.Conn
	log   *event.Memory
	wait  func()
	id    uint64
	login uint64
	tree  uint32
}

func dial(t *testing.T) *client {
	t.Helper()
	d, _, end := testkit.Deps()
	t.Cleanup(end)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	c, log, wait := svc.ServeTest(s.(svc.Service), "smb")
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return &client{t: t, c: c, log: log, wait: wait}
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

func (c *client) call(cmd uint16, body []byte) (status uint32, reply []byte) {
	c.t.Helper()
	if err := writeFrame(c.c, c.request(cmd, body)); err != nil {
		c.t.Fatal(err)
	}
	_, b, err := readFrame(c.c, maxFrame)
	if err != nil || len(b) < headLen {
		c.t.Fatalf("no reply to command %d: %v", cmd, err)
	}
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

func (c *client) enter(user, domain string) {
	c.t.Helper()
	b := fixed(36, 36)
	b[2] = 3
	for _, d := range []uint16{0x0202, 0x0210, 0x0302} {
		b = le.AppendUint16(b, d)
	}
	if r := c.must(0, b); le.Uint16(r[4:]) != 0x0302 {
		c.t.Fatalf("dialect %04x", le.Uint16(r[4:]))
	}
	s, r := c.call(1, at(fixed(24, 25), 12, append([]byte("NTLMSSP\x00\x01\x00\x00\x00"), make([]byte, 28)...)))
	if m := ntlm.Find(r); s != more || m == nil || m[8] != 2 {
		c.t.Fatalf("challenge: %08x %q", s, r)
	}
	m := append([]byte("NTLMSSP\x00\x03\x00\x00\x00"), make([]byte, 52)...)
	m[60] = 1
	for off, v := range map[int]string{28: domain, 36: user, 44: "KALI"} {
		le.PutUint16(m[off:], uint16(2*len(v)))
		le.PutUint32(m[off+4:], uint32(len(m)))
		m = append(m, wide(v)...)
	}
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
	for _, e := range c.log.Events() {
		for k := range e.Data {
			if strings.Contains(k, "hash") || strings.Contains(k, "response") {
				t.Errorf("%s holds %s", e.Kind, k)
			}
		}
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

// request to a pipe, as impacket makes them.
func pdu(kind byte, op uint16, stub []byte) []byte {
	b := []byte{5, 0, kind, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	if kind == 0 {
		b = le.AppendUint16(append(b, 0, 0, 0, 0, 0, 0), op)
	} else {
		b = append(b, 0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0)
		b = append(append(append(b, make([]byte, 20)...), ndr...), 2, 0, 0, 0)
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
	c.enter("", "")
	c.share("IPC$")
	s, id := c.open("srvsvc", 1, 0)
	if s != ok {
		t.Fatalf("pipe: %08x", s)
	}
	if r := c.rpc(id, pdu(11, 0, nil)); r[2] != 12 || !bytes.Contains(r, append([]byte{0, 0, 0, 0}, ndr...)) {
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

// psexec and smbexec: install a service, start it, and read what it wrote.
func TestServiceRunsInTheFakeShell(t *testing.T) {
	c := dial(t)
	c.enter("administrator", "")
	c.share("IPC$")
	_, id := c.open("svcctl", 1, 0)
	c.rpc(id, pdu(11, 0, nil))
	h := c.rpc(id, pdu(0, 15, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x3f, 0, 0xf, 0}))[24:44]
	stub := append([]byte{}, h...)
	stub = appendStr(stub, "XYZ")
	stub = append(stub, 0, 0, 0, 0)
	for _, v := range []uint32{0xf01ff, 0x10, 3, 0} {
		stub = le.AppendUint32(stub, v)
	}
	stub = appendStr(stub, `%COMSPEC% /Q /c echo whoami ^> \\127.0.0.1\C$\__output 2^>^&1 > %TEMP%\e.bat & %COMSPEC% /Q /c %TEMP%\e.bat`)
	r := c.rpc(id, pdu(0, 12, append(stub, make([]byte, 28)...)))
	if s := le.Uint32(r[48:]); s != 0 {
		t.Fatalf("create: %d", s)
	}
	if r = c.rpc(id, pdu(0, 19, append(bytes.Clone(r[28:48]), make([]byte, 8)...))); le.Uint32(r[24:]) != 1053 {
		t.Errorf("start: % x", r[24:])
	}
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

	c = dial(t)
	_ = writeFrame(c.c, smb1(0x72, "\x00\x0c\x00\x02NT LM 0.12\x00"))
	words := make([]byte, 30)
	words[28] = 0x0e
	_ = writeFrame(c.c, smb1(0x32, "\x0f"+string(words)+"\x00\x00"))
	_ = c.c.(*net.TCPConn).CloseWrite()
	if b, _ := io.ReadAll(c.c); len(b) != 0 {
		t.Errorf("an SMB1 client is answered: % x", b)
	}
	e := c.kinds(event.ConnClose)
	if len(e) != 1 || !slices.Contains(e[0].Tags, "doublepulsar") || !slices.Contains(e[0].Tags, "smb1") {
		t.Errorf("tags %v", e)
	}
}

func TestLimits(t *testing.T) {
	c := dial(t)
	c.enter("a", "")
	c.share("C$")
	_, id := c.open("big.bin", 5, 0)
	if s := c.write(id, []byte("x"), 1<<40); s != diskFull {
		t.Errorf("a write at 1 TB: %08x", s)
	}
	if s := c.write(id, make([]byte, 1<<20), maxPending-100); s != diskFull {
		t.Errorf("a write past the limit: %08x", s)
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
	f.Add(uint16(14), at(fixed(32, 33), 24, wide("*")), pdu(11, 0, nil))
	f.Add(uint16(17), fixed(60, 33), pdu(0, 12, make([]byte, 80)))
	f.Add(uint16(0), append(fixed(36, 36), 2, 2, 0x11, 3), pdu(0, 15, nil))
	f.Fuzz(func(t *testing.T, cmd uint16, body, rpc []byte) {
		x := &conn{server: s.(*server), c: svc.NewConn(nil, svc.NewSession(event.NewBus("t"), "smb", netip.MustParseAddrPort("198.51.100.7:1"), 445), svc.DefaultLimits), ctx: t.Context(), dialect: 0x0302,
			view: winshell.NewView(d, netip.MustParseAddr("198.51.100.7")), logins: map[uint64]*login{1: {done: true}}, trees: map[uint32]*tree{1: {"C$", `C:\`}, 2: {"IPC$", ""}}, files: map[uint64]*file{}, svcs: map[[20]byte]string{}}
		x.files[1] = &file{tree: x.trees[1], path: `C:\Windows`, dir: true}
		x.files[2] = &file{tree: x.trees[1], path: `C:\Users\Administrator\Desktop\passwords.txt`}
		for _, n := range []string{"srvsvc", "svcctl"} {
			p := openPipe(x, n)
			p.write(rpc)
			x.files[3] = &file{tree: x.trees[2], pipe: p}
		}
		m := message{head: make([]byte, headLen), body: body, cmd: cmd % 20, tree: 1, login: 1, file: 2}
		x.answer(&m)
		x.compound(append(append([]byte("\xfeSMB\x40"), make([]byte, 59)...), body...))
		x.smb1(append([]byte("\xffSMB"), body...))
		x.closeAll()
	})
}
