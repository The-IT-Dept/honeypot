// Package smb is a Windows file server. Anybody logs in, sees the shares of the Windows machine, and may read, write
// and install services over it; what they leave is kept, and what they install runs in winshell and nowhere else.
package smb

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/msrpc"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() { svc.Register("smb", New) }

type server struct {
	d     svc.Deps
	guid  []byte
	smb1s bool // it speaks SMB1
	ducts ducts
	blown blown
}

// New makes the service. The option smb1 ("true", the default, or "false") also speaks the old protocol, as a machine
// does whose owner turned it on for an old device. Every worm that spreads through EternalBlue needs it, and leaves its
// payload.
func New(d svc.Deps) (any, error) {
	s := &server{d: d, smb1s: true}
	for k, v := range d.Options {
		if k != "smb1" || v != "true" && v != "false" {
			return nil, fmt.Errorf("smb: bad option %s: %q", k, v)
		}
		s.smb1s = v == "true"
	}
	g := make([]byte, 16)
	for i := range g {
		g[i] = byte(d.Machine.Seed.Int(fmt.Sprint("smb/guid/", i), 256))
	}
	s.guid = g
	return s, nil
}

var le = binary.LittleEndian

const (
	maxIO      = 1 << 20          // one read or write
	maxFrame   = maxIO + 64<<10   // one message
	maxHello   = 64 << 10         // one message before a login
	maxHandles = 256              // open at once on a connection
	maxTrees   = 64               // likewise
	headLen    = 64               // of an SMB2 message
	idle       = 15 * time.Minute // between messages: Windows autodisconnect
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
	in      bool // somebody has logged in
	peer    *msrpc.Peer
	old     *old // the client's state in SMB1
	caps    uint32
	cipher  uint16   // for whoever wants to encrypt
	hash    [64]byte // of the negotiation, which 3.1.1 makes its keys from

	waiting atomic.Int32
	out     sync.Mutex // held while writing: a read that waits is answered later
}

type tree struct {
	name string
	root string // `C:\Windows`, or "" for IPC$
}

func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	c.SetIdle(idle)
	x := &conn{server: s, c: c, ctx: ctx, view: winshell.NewView(s.d, c.Sess.Src.Addr()), logins: map[uint64]*login{}, trees: map[uint32]*tree{}, files: map[uint64]*file{}}
	x.peer = &msrpc.Peer{D: s.d, Sess: c.Sess, Ctx: ctx, Run: c.Sess.Go, Local: msrpc.Local(s.d)}
	defer x.closeAll()
	for {
		limit := maxHello
		if x.in {
			limit = maxFrame
		}
		kind, b, err := readFrame(c, limit)
		if err != nil {
			if len(b) > headLen && x.dialect == 0 && x.old == nil && !errors.Is(err, errFrame) {
				x.torn(b)
			}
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
		case bytes.HasPrefix(b, []byte("\xffSMB")) && x.dialect == 0:
			if !x.smb1(b) {
				return
			}
			continue
		}
		var sealed *login
		if bytes.HasPrefix(b, []byte("\xfdSMB")) {
			if sealed, b = x.unseal(b); sealed == nil {
				return
			}
		}
		switch {
		case len(b) < headLen || !bytes.HasPrefix(b, []byte("\xfeSMB")):
			c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 512)]}})
			return
		}
		reply, more := x.compound(b, sealed)
		if len(reply) > 0 && x.send(reply, sealed) != nil || !more {
			return
		}
	}
}

func (x *conn) log(what string, data map[string]any) {
	x.c.Sess.Log(event.Event{Kind: event.Command, Command: what, User: x.user(), Data: data})
}

func (x *conn) user() string { return x.peer.User }

// send writes a reply, encrypted if its request was.
func (x *conn) send(b []byte, sealed *login) error {
	x.out.Lock()
	defer x.out.Unlock()
	if sealed != nil {
		b = sealed.encrypt(b)
	}
	return writeFrame(x.c, b)
}

// Statuses.
const (
	ok             = 0
	pending        = 0x00000103
	badLogin       = 0xc000006d
	pipeBroken     = 0xc000014b
	pipeEmpty      = 0xc00000d9
	timedOut       = 0xc00000b5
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
	whole  []byte
	alone  bool   // it is the only one in its frame
	sealed *login // it came encrypted for this one
	sign   *login // the reply must be signed whether or not the request was
	later  bool   // the answer comes later, and this is only to say so
}

// compound answers every request in a frame.
func (x *conn) compound(b []byte, sealed *login) (out []byte, ok bool) {
	var last message
	type part struct {
		b    []byte
		sign *login
	}
	var parts []part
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
		m := message{head: req[:headLen], body: req[headLen:], cmd: le.Uint16(req[12:]), tree: le.Uint32(req[36:]), login: le.Uint64(req[40:]), whole: req, sealed: sealed, alone: n == 0 && next == 0}
		if le.Uint32(req[16:])&4 != 0 { // related: it means the one before
			m.tree, m.login, m.file = last.tree, last.login, last.file
		}
		body, open := x.answer(&m)
		if body != nil {
			h := bytes.Clone(m.head)
			le.PutUint32(h[36:], m.tree)
			le.PutUint64(h[40:], m.login)
			p := part{b: reply(h, m.status, body), sign: m.sign}
			if m.later {
				p.b[16] |= 2
				copy(p.b[32:40], m.head[24:32]) // the message's number does for the wait's
			}
			parts = append(parts, p)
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
			for len(p.b)%8 != 0 {
				p.b = append(p.b, 0)
			}
			le.PutUint32(p.b[20:], uint32(len(p.b))) //nolint:gosec // below maxFrame
		}
		if p.sign != nil && sealed == nil {
			p.sign.sign(p.b)
		}
		out = append(out, p.b...)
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
	if l.key != nil && m.sealed == nil && le.Uint32(m.head[16:])&8 != 0 {
		if !l.signed(m.whole) {
			return fail(denied)
		}
		m.sign = l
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
	case m.cmd == 8 && m.alone && x.wait(m):
		m.status, m.later, m.sign = pending, true, nil
		return failed, true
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
	x.hash = sha512.Sum512(append(x.hash[:], m.whole...))
	b := x.hello(pick, m)
	h := bytes.Clone(m.head)
	x.hash = sha512.Sum512(append(x.hash[:], reply(h, ok, b)...))
	return b, true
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
		x.cipher = pickCipher(m.body)
		eachContext(m.body, func(kind uint16, _ []byte) {
			switch kind {
			case 2:
				add(2, []byte{1, 0, byte(x.cipher), 0})
			case 8:
				add(8, []byte{1, 0, 1, 0}) // AES-CMAC
			}
		})
	}
	x.caps = map[uint16]uint32{0x0202: 1, 0x0210: 7, 0x02ff: 7, 0x0300: 0x6f, 0x0302: 0x6f, 0x0311: 0x2f}[dialect]
	if m != nil { // more channels, leases on directories and encryption are offered only to who has them too
		x.caps &= 7 | num32(m.body, 8)
	}
	if dialect == 0x0300 || dialect == 0x0302 {
		x.cipher = ccm
	}
	size := uint32(maxIO)
	if dialect == 0x0202 {
		size = 64 << 10
	}
	blob := ntlm.Offer()
	b := le.AppendUint16([]byte{65, 0, 1, 0}, dialect)
	b = append(le.AppendUint16(b, count), x.guid...)
	b = le.AppendUint32(b, x.caps)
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

// eachContext shows the negotiate contexts in a request.
func eachContext(b []byte, f func(kind uint16, data []byte)) {
	at := int(num32(b, 28)) - headLen
	for range min(num16(b, 32), 16) {
		h, has := cut(b, at, 8)
		if !has {
			return
		}
		data, _ := cut(b, at+8, int(le.Uint16(h[2:])))
		f(le.Uint16(h), data)
		at += (8 + int(le.Uint16(h[2:])) + 7) &^ 7
	}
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
