// Package smb is a Windows file server. Anybody logs in, sees the shares of the Windows machine, and may read, write
// and install services over it; what they leave is kept, and what they install runs in winshell and nowhere else.
package smb

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() { svc.Register("smb", New) }

type server struct {
	d    svc.Deps
	guid []byte
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	for k := range d.Options {
		return nil, fmt.Errorf("smb: there is no option %q", k)
	}
	g := make([]byte, 16)
	for i := range g {
		g[i] = byte(d.Machine.Seed.Int(fmt.Sprint("smb/guid/", i), 256))
	}
	return &server{d: d, guid: g}, nil
}

var le = binary.LittleEndian

const (
	maxIO      = 1 << 20          // one read or write
	maxFrame   = maxIO + 64<<10   // one message
	maxHello   = 64 << 10         // one message before a login
	maxHandles = 256              // open at once on a connection
	maxTrees   = 64               // likewise
	maxPending = 16 << 20         // written and not yet closed, on a connection
	headLen    = 64               // of an SMB2 message
	idle       = 90 * time.Second // between messages
)

var errFrame = errors.New("not an SMB message")

// readFrame reads a message, growing its buffer as bytes come, whatever length is claimed.
func readFrame(r io.Reader, limit int) (kind byte, b []byte, err error) {
	var h [4]byte
	if n, err := io.ReadFull(r, h[:]); err != nil {
		return 0, h[:n], err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if h[0] != 0 && h[0] != 0x81 && h[0] != 0x85 || n > limit {
		return 0, h[:], errFrame
	}
	var buf bytes.Buffer
	_, err = io.CopyN(&buf, r, int64(n))
	return h[0], buf.Bytes(), err
}

func writeFrame(w io.Writer, b []byte) error {
	n := len(b)
	_, err := w.Write(append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, b...)) //nolint:gosec // our own replies are below 16 MiB
	return err
}

// conn is one client's connection.
type conn struct {
	*server
	c       *svc.Conn
	ctx     context.Context
	dialect uint16
	view    *winshell.View
	logins  map[uint64]*login
	trees   map[uint32]*tree
	files   map[uint64]*file
	lastID  uint64
	lastT   uint32
	pending int
	in      bool            // somebody has logged in
	sh      *winshell.Shell // for services, made when first wanted
	svcs    map[[20]byte]string
}

type login struct {
	user string
	done bool
}

type tree struct {
	name string
	root string // `C:\Windows`, or "" for IPC$
}

func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	c.SetIdle(idle)
	x := &conn{server: s, c: c, ctx: ctx, view: winshell.NewView(s.d, c.Sess.Src.Addr()), logins: map[uint64]*login{}, trees: map[uint32]*tree{}, files: map[uint64]*file{}, svcs: map[[20]byte]string{}}
	defer x.closeAll()
	for {
		limit := maxHello
		if x.in {
			limit = maxFrame
		}
		kind, b, err := readFrame(c, limit)
		if err != nil {
			if errors.Is(err, errFrame) {
				c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": append(b, svc.Sniff(c, 512, time.Second)...)}})
			}
			return
		}
		switch {
		case kind == 0x81: // NetBIOS session request, on port 139
			if _, err := c.Write([]byte{0x82, 0, 0, 0}); err != nil {
				return
			}
			continue
		case kind == 0x85: // keep-alive
			continue
		case bytes.HasPrefix(b, []byte("\xffSMB")):
			if !x.smb1(b) {
				return
			}
			continue
		case len(b) < headLen || !bytes.HasPrefix(b, []byte("\xfeSMB")):
			c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 512)]}})
			return
		}
		reply, more := x.compound(b)
		if len(reply) > 0 && writeFrame(c, reply) != nil || !more {
			return
		}
	}
}

// smb1 answers a client that starts in SMB1 and also knows SMB2. For one that does not, the machine is what every new
// Windows is, one without SMB1: nothing answers. What such clients try blindly is recorded, never acted on.
func (x *conn) smb1(b []byte) (ok bool) {
	if len(b) < 35 {
		return false
	}
	switch cmd := b[4]; cmd {
	case 0x72: // negotiate
		var names []string
		for _, d := range bytes.Split(b[35:], []byte{2}) {
			if d = bytes.TrimRight(d, "\x00"); len(d) > 0 && len(names) < 32 {
				names = append(names, strings.ToValidUTF8(string(d), "\uFFFD"))
			}
		}
		x.log("negotiate", map[string]any{"smb1": true, "dialects": names})
		var pick uint16
		for _, n := range names {
			switch n {
			case "SMB 2.002":
				pick = max(pick, 0x0202)
			case "SMB 2.???":
				pick = 0x02ff
			}
		}
		if pick != 0 {
			h := make([]byte, headLen)
			copy(h, "\xfeSMB")
			if pick == 0x0202 {
				x.dialect = pick
			}
			return writeFrame(x.c, reply(h, 0, x.hello(pick, nil))) == nil
		}
		x.c.Sess.Tag("smb1")
	case 0x32, 0x33: // Trans2, and its secondary
		x.c.Sess.Tag("smb1")
		sub := transaction(b, 14)
		x.log("trans2", map[string]any{"smb1": true, "subcommand": fmt.Sprintf("0x%04x", sub), "raw": b[:min(len(b), 256)]})
		if sub == 0x0e { // SESSION_SETUP, which no client uses, is how EternalBlue's back door is knocked on
			x.c.Sess.Tag("doublepulsar")
			x.c.Sess.Tag("eternalblue")
		}
	case 0x25: // Trans
		x.c.Sess.Tag("smb1")
		sub := transaction(b, 14)
		if sub == 0x23 { // PeekNamedPipe on nothing: the usual test for MS17-010
			x.c.Sess.Tag("eternalblue")
		}
		x.log("trans", map[string]any{"smb1": true, "subcommand": fmt.Sprintf("0x%04x", sub), "raw": b[:min(len(b), 256)]})
	case 0xa0: // NT Trans, of a wrong size: EternalBlue itself
		x.c.Sess.Tag("smb1")
		x.c.Sess.Tag("eternalblue")
		x.log("nt trans", map[string]any{"smb1": true, "raw": b[:min(len(b), 256)]})
	default:
		x.c.Sess.Tag("smb1")
		x.log(fmt.Sprintf("smb1 0x%02x", cmd), map[string]any{"smb1": true, "raw": b[:min(len(b), 256)]})
	}
	x.c.SetIdle(5 * time.Second) // it gets no answer, but may go on
	x.lastID++
	return x.lastID < 16
}

// transaction is the first setup word of an SMB1 transaction, whose fixed words are n.
func transaction(b []byte, n int) uint16 {
	at := 33 + 2*n
	if int(b[32]) <= n || at+2 > len(b) {
		return 0xffff
	}
	return le.Uint16(b[at:])
}

func (x *conn) log(what string, data map[string]any) {
	x.c.Sess.Log(event.Event{Kind: event.Command, Command: what, User: x.user(), Data: data})
}

func (x *conn) user() string {
	for _, l := range x.logins {
		if l.done {
			return l.user
		}
	}
	return ""
}

// Statuses.
const (
	ok             = 0
	more           = 0xc0000016
	bufferOverflow = 0x80000005
	noMoreFiles    = 0x80000006
	invalidClass   = 0xc0000003
	invalidParam   = 0xc000000d
	invalidRequest = 0xc0000010
	endOfFile      = 0xc0000011
	denied         = 0xc0000022
	nameInvalid    = 0xc0000033
	nameNotFound   = 0xc0000034
	nameTaken      = 0xc0000035
	pathNotFound   = 0xc000003a
	inUse          = 0xc0000043
	diskFull       = 0xc000007f
	noResources    = 0xc000009a
	isDirectory    = 0xc00000ba
	notSupported   = 0xc00000bb
	treeGone       = 0xc00000c9
	badShare       = 0xc00000cc
	notEmpty       = 0xc0000101
	notDirectory   = 0xc0000103
	fileClosed     = 0xc0000128
	sessionGone    = 0xc0000203
	notFound       = 0xc0000225
	bufferTooSmall = 0xc0000023
)

// message is a request, its header read.
type message struct {
	head   []byte
	body   []byte
	cmd    uint16
	tree   uint32
	login  uint64
	status uint32 // of the reply
	file   uint64 // what a related request after this one means
}

// compound answers every request in a frame.
func (x *conn) compound(b []byte) (out []byte, ok bool) {
	var last message
	var parts [][]byte
	for n := 0; len(b) >= headLen && n < 32; n++ {
		if string(b[:4]) != "\xfeSMB" || le.Uint16(b[4:]) != headLen {
			return nil, false
		}
		next := int(le.Uint32(b[20:]))
		req := b
		if next != 0 {
			if next < headLen || next > len(b) || next%8 != 0 {
				return nil, false
			}
			req = b[:next]
		}
		m := message{head: req[:headLen], body: req[headLen:], cmd: le.Uint16(req[12:]), tree: le.Uint32(req[36:]), login: le.Uint64(req[40:])}
		if le.Uint32(req[16:])&4 != 0 { // related: it means the one before
			m.tree, m.login, m.file = last.tree, last.login, last.file
		}
		body, open := x.answer(&m)
		if body != nil {
			h := bytes.Clone(m.head)
			le.PutUint32(h[36:], m.tree)
			le.PutUint64(h[40:], m.login)
			parts = append(parts, reply(h, m.status, body))
		}
		if !open {
			ok = false
			break
		}
		last, ok = m, true
		if next == 0 {
			break
		}
		b = b[next:]
	}
	for i, p := range parts {
		if i < len(parts)-1 {
			for len(p)%8 != 0 {
				p = append(p, 0)
			}
			le.PutUint32(p[20:], uint32(len(p))) //nolint:gosec // below maxFrame
		}
		out = append(out, p...)
	}
	return out, ok
}

// reply makes a response of a request's header.
func reply(h []byte, status uint32, body []byte) []byte {
	le.PutUint16(h[4:], headLen)
	le.PutUint32(h[8:], status)
	le.PutUint16(h[14:], min(max(le.Uint16(h[14:]), 1), 512)) // credits
	le.PutUint32(h[16:], 1|le.Uint32(h[16:])&4)
	le.PutUint32(h[20:], 0)
	copy(h[48:64], make([]byte, 16))
	return append(h[:headLen:headLen], body...)
}

// failed is the body of every error.
var failed = []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}

// answer handles one request. A nil body means no reply; open is false when the connection is over.
func (x *conn) answer(m *message) (body []byte, open bool) {
	fail := func(status uint32) ([]byte, bool) { m.status = status; return failed, true }
	if m.cmd == 0 {
		return x.negotiate(m)
	}
	if x.dialect == 0 || m.cmd > 18 {
		return nil, false
	}
	switch m.cmd {
	case 1:
		return x.setup(m)
	case 12: // cancel
		return nil, true
	case 13: // echo
		return []byte{4, 0, 0, 0}, true
	}
	l := x.logins[m.login]
	if l == nil || !l.done {
		return fail(sessionGone)
	}
	switch m.cmd {
	case 2:
		x.closeAll()
		delete(x.logins, m.login)
		return []byte{4, 0, 0, 0}, true
	case 3:
		return x.connect(m)
	}
	t := x.trees[m.tree]
	if t == nil {
		return fail(treeGone)
	}
	do := map[uint16]func(*message, *tree) (uint32, []byte){5: x.create, 6: x.close, 8: x.read, 9: x.write, 11: x.control, 14: x.list, 16: x.query, 17: x.set}[m.cmd]
	switch {
	case m.cmd == 4:
		for id, f := range x.files {
			if f.tree == t {
				x.done(id)
			}
		}
		delete(x.trees, m.tree)
		return []byte{4, 0, 0, 0}, true
	case m.cmd == 7 || m.cmd == 10: // flush, lock
		return []byte{4, 0, 0, 0}, true
	case do == nil: // change notifications, oplocks
		return fail(notSupported)
	}
	status, body := do(m, t)
	if body == nil {
		return fail(status)
	}
	m.status = status
	return body, true
}

// negotiate picks the newest dialect the client has.
func (x *conn) negotiate(m *message) ([]byte, bool) {
	n := int(num16(m.body, 2))
	list, has := cut(m.body, 36, 2*n)
	if !has || n == 0 || n > 64 || x.dialect != 0 {
		return nil, false
	}
	var pick uint16
	var names []string
	for i := range n {
		d := le.Uint16(list[2*i:])
		names = append(names, fmt.Sprintf("0x%04x", d))
		switch d {
		case 0x0202, 0x0210, 0x0300, 0x0302, 0x0311:
			pick = max(pick, d)
		}
	}
	x.log("negotiate", map[string]any{"dialects": names, "client_guid": fmt.Sprintf("%x", num(m.body, 12, 16)), "signing_required": num16(m.body, 4)&2 != 0})
	if pick == 0 {
		m.status = notSupported
		return failed, true
	}
	x.dialect = pick
	return x.hello(pick, m), true
}

// hello is the answer to a negotiation, m being the request if it was in SMB2.
func (x *conn) hello(dialect uint16, m *message) []byte {
	var contexts []byte
	count := uint16(0)
	add := func(kind uint16, data []byte) {
		for len(contexts)%8 != 0 {
			contexts = append(contexts, 0)
		}
		contexts = le.AppendUint16(contexts, kind)
		contexts = le.AppendUint16(contexts, uint16(len(data))) //nolint:gosec // short
		contexts = append(append(contexts, 0, 0, 0, 0), data...)
		count++
	}
	if dialect == 0x0311 {
		salt := make([]byte, 32)
		_, _ = rand.Read(salt)
		add(1, append([]byte{1, 0, 32, 0, 1, 0}, salt...)) // SHA-512
		for _, k := range contextKinds(m.body) {
			switch k {
			case 2:
				add(2, []byte{1, 0, 2, 0}) // AES-128-GCM
			case 8:
				add(8, []byte{1, 0, 1, 0}) // AES-CMAC
			}
		}
	}
	caps := map[uint16]uint32{0x0202: 1, 0x0210: 7, 0x02ff: 7, 0x0300: 0x2f, 0x0302: 0x2f, 0x0311: 0x2f}[dialect]
	size := uint32(maxIO)
	if dialect == 0x0202 {
		size = 64 << 10
	}
	blob := ntlm.Offer()
	b := le.AppendUint16([]byte{65, 0, 1, 0}, dialect)
	b = append(le.AppendUint16(b, count), x.guid...)
	b = le.AppendUint32(b, caps)
	for range 3 {
		b = le.AppendUint32(b, size)
	}
	b = le.AppendUint64(b, ntlm.FileTime(time.Now()))
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 0, headLen+64, 0)
	b = le.AppendUint16(b, uint16(len(blob))) //nolint:gosec // short
	at := (headLen + 64 + len(blob) + 7) &^ 7
	if count == 0 {
		return append(append(b, 0, 0, 0, 0), blob...)
	}
	b = append(le.AppendUint32(b, uint32(at)), blob...) //nolint:gosec // short
	for len(b)+headLen < at {
		b = append(b, 0)
	}
	return append(b, contexts...)
}

// contextKinds lists the negotiate contexts in a request.
func contextKinds(b []byte) (kinds []uint16) {
	at := int(num32(b, 28)) - headLen
	for range min(num16(b, 32), 16) {
		h, has := cut(b, at, 8)
		if !has {
			break
		}
		kinds = append(kinds, le.Uint16(h))
		at += (8 + int(le.Uint16(h[2:])) + 7) &^ 7
	}
	return kinds
}

// setup is the login: any will do. The session is a guest's, which spares it signing: that takes the password.
func (x *conn) setup(m *message) ([]byte, bool) {
	blob, has := cut(m.body, int(num16(m.body, 12))-headLen, int(num16(m.body, 14)))
	if !has {
		m.status = invalidParam
		return failed, true
	}
	respond := func(flags uint16, blob []byte) []byte {
		b := le.AppendUint16([]byte{9, 0}, flags)
		b = append(b, headLen+8, 0)
		return append(le.AppendUint16(b, uint16(len(blob))), blob...) //nolint:gosec // short
	}
	if m.login == 0 || x.logins[m.login] == nil {
		if len(x.logins) >= 32 {
			m.status = noResources
			return failed, true
		}
		x.lastID++
		m.login = 0x0000_4000_0000_0000 | uint64(x.d.Machine.Seed.Int("smb/session", 1<<20))<<20 | x.lastID<<2 | 1 //nolint:gosec // small
		x.logins[m.login] = &login{}
	}
	raw := bytes.HasPrefix(blob, []byte("NTLMSSP"))
	msg, isNTLM := ntlm.Parse(ntlm.Find(blob))
	switch {
	case !isNTLM: // Kerberos: ask for NTLM
		m.status = more
		return respond(0, ntlm.DER(0xa1, ntlm.DER(0x30, []byte{0xa0, 3, 10, 1, 1, 0xa1, 12, 6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}))), true
	case msg.Kind == ntlm.Negotiate:
		m.status = more
		c := ntlm.Challenge(x.d.Machine)
		if !raw {
			c = ntlm.WrapChallenge(c)
		}
		return respond(0, c), true
	}
	l := x.logins[m.login]
	l.user, l.done, x.in = msg.User, true, true
	x.c.Sess.Log(event.Event{Kind: event.Login, User: msg.User, Client: msg.Version, Data: map[string]any{"accepted": true, "method": "ntlm", "domain": msg.Domain, "workstation": msg.Workstation, "anonymous": msg.Anonymous, "dialect": fmt.Sprintf("0x%04x", x.dialect)}})
	flags := uint16(1) // guest
	if msg.Anonymous {
		flags = 2
	}
	var end []byte
	if !raw {
		end = ntlm.Done()
	}
	return respond(flags, end), true
}

func (x *conn) connect(m *message) ([]byte, bool) {
	name, has := cut(m.body, int(num16(m.body, 4))-headLen, int(num16(m.body, 6)))
	p := text(name)
	share := p[strings.LastIndexByte(p, '\\')+1:]
	root := winshell.ShareRoot(share)
	x.log("connect "+share, map[string]any{"path": p})
	if !has || root == "" && !strings.EqualFold(share, "IPC$") {
		m.status = badShare
		return failed, true
	}
	if len(x.trees) >= maxTrees {
		m.status = noResources
		return failed, true
	}
	x.lastT++
	m.tree = x.lastT<<2 | 1
	x.trees[m.tree] = &tree{share, root}
	b := []byte{16, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1, 0x1f, 0}
	if root == "" {
		b[2], b[4] = 2, 0x30
	}
	return b, true
}

// The rest read numbers that may not be there; a request too short is all zeros.

func cut(b []byte, at, n int) ([]byte, bool) {
	if at < 0 || n < 0 || at > len(b) || n > len(b)-at {
		return nil, false
	}
	return b[at : at+n], true
}

func num(b []byte, at, n int) []byte {
	if v, has := cut(b, at, n); has {
		return v
	}
	return make([]byte, n)
}

func num16(b []byte, at int) uint16 { return le.Uint16(num(b, at, 2)) }
func num32(b []byte, at int) uint32 { return le.Uint32(num(b, at, 4)) }
func num64(b []byte, at int) uint64 { return le.Uint64(num(b, at, 8)) }

func text(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func wide(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, u)
	}
	return b
}
