// Package mssql is a SQL Server whose every user is a system administrator. It speaks enough TDS and T-SQL for the
// tools that attack one: what they ask for is recorded, and xp_cmdshell runs in winshell.
package mssql

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() { svc.Register("mssql", New) }

type server struct {
	d  svc.Deps
	mu sync.Mutex
	by map[string]*instance // what each source address has made of the server
}

// New makes the service. The option encryption is "optional" (the default), which leaves a client that does not insist
// on TLS in the clear, or "off".
func New(d svc.Deps) (any, error) {
	for k, v := range d.Options {
		if k != "encryption" || v != "optional" && v != "off" {
			return nil, fmt.Errorf("mssql: bad option %s: %q", k, v)
		}
	}
	return &server{d: d, by: map[string]*instance{}}, nil
}

// Packet types.
const (
	typeBatch    = 0x01
	typeOldLogin = 0x02
	typeRPC      = 0x03
	typeReply    = 0x04
	typeCancel   = 0x06
	typeLogin    = 0x10
	typeSSPI     = 0x11
	typePrelogin = 0x12
)

const (
	maxHello   = 64 << 10 // a message before the login
	maxMessage = 8 << 20  // one after it; assemblies come in hexadecimal
	packetSize = 4096
)

var (
	le = binary.LittleEndian
	be = binary.BigEndian
)

type conn struct {
	*server
	ctx     context.Context //nolint:containedctx // one conn is one call of Serve
	c       *svc.Conn
	in      *instance
	user    string
	db      string
	version uint32         // of TDS, as the client says it: 0x74000004 is 7.4
	sspi    *ntlm.Acceptor // of an NTLM login under way, or nil
	logged  bool
	session
}

func (x *conn) old() bool { return x.version < 0x72000000 }

// Serve implements svc.Service.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	x := &conn{server: s, ctx: ctx, c: c, in: s.instance(c.Sess.Src.Addr().String()), db: "master", version: 0x71000001}
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		return
	}
	in := io.MultiReader(bytes.NewReader(first), c)
	if first[0] == 0x16 { // TDS 8 begins with TLS
		over, ok := winshell.Secure(ctx, c, &joined{c, in}, winshell.TLS(s.d, winshell.SQLServer, "tds/8.0"))
		if !ok {
			return
		}
		x.c, in = over, over
	}
	for ctx.Err() == nil {
		limit := maxHello
		if x.logged {
			limit = maxMessage
		}
		kind, b, err := readMessage(in, limit)
		if err != nil {
			if errors.Is(err, errPacket) || errors.Is(err, errBig) {
				c.Sess.Log(event.Event{Kind: event.Payload, User: x.user, Size: int64(len(b)), Data: map[string]any{"raw": b[:min(len(b), 512)], "error": err.Error()}})
			}
			return
		}
		if kind == typePrelogin && !x.logged {
			secure, ok := x.prelogin(b)
			if !ok {
				return
			}
			if secure {
				f := &framed{Conn: x.c, handshake: true}
				over, ok := winshell.Secure(ctx, x.c, f, x.tls12())
				if !ok {
					return
				}
				f.handshake = false
				x.c, in = over, over
			}
			continue
		}
		if !x.message(kind, b) {
			return
		}
	}
}

type joined struct {
	net.Conn
	r io.Reader
}

func (j *joined) Read(p []byte) (int, error) { return j.r.Read(p) }

var (
	errPacket = errors.New("not a TDS packet")
	errBig    = errors.New("message too long")
)

// readMessage puts a message's packets together. What was read comes with an error too.
func readMessage(r io.Reader, limit int) (kind byte, b []byte, err error) {
	for n := 0; ; n++ {
		var h [8]byte
		if got, err := io.ReadFull(r, h[:]); err != nil {
			if n == 0 && got > 0 {
				return 0, h[:got], errPacket
			}
			return kind, b, err
		}
		size := int(be.Uint16(h[2:]))
		if size < len(h) || h[0] == 0 || h[0] > typePrelogin || n > 0 && h[0] != kind {
			return kind, append(b, h[:]...), errPacket
		}
		kind = h[0]
		if size -= len(h); len(b)+size > limit {
			return kind, b, errBig
		}
		at := len(b)
		b = append(b, make([]byte, size)...)
		if got, err := io.ReadFull(r, b[at:]); err != nil {
			if n == 0 {
				return kind, append(h[:], b[:at+got]...), errPacket
			}
			return kind, b[:at+got], err
		}
		if h[1]&1 != 0 {
			return kind, b, nil
		}
	}
}

// writeMessage sends a reply in packets.
func (x *conn) writeMessage(b []byte) bool {
	for id := byte(1); ; id++ {
		n := min(len(b), packetSize-8)
		p := make([]byte, 8, 8+n)
		p[0], p[6] = typeReply, id
		if n == len(b) {
			p[1] = 1
		}
		be.PutUint16(p[2:], uint16(8+n)) //nolint:gosec // at most packetSize
		if x.logged {
			be.PutUint16(p[4:], x.spid())
		}
		if _, err := x.c.Write(append(p, b[:n]...)); err != nil {
			return false
		}
		if b = b[n:]; len(b) == 0 {
			return true
		}
	}
}

func (x *conn) spid() uint16 { return 51 + x.c.Sess.Src.Port()%40 }

// prelogin answers the opening options, in the order a server has them. secure means that TLS follows.
func (x *conn) prelogin(b []byte) (secure, ok bool) {
	asked := map[byte][]byte{}
	for i := 0; i+5 <= len(b) && b[i] != 0xff && len(asked) < 16; i += 5 {
		at, n := int(be.Uint16(b[i+1:])), int(be.Uint16(b[i+3:]))
		if at+n > len(b) {
			break
		}
		asked[b[i]] = b[at:][:n]
	}
	if len(asked) == 0 {
		x.c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 512)]}})
		return false, false
	}
	crypt := byte(2) // not supported
	if v := asked[1]; len(v) > 0 && (v[0] == 1 || v[0] == 3) && x.d.Options["encryption"] != "off" {
		crypt, secure = 1, true
	}
	answers := [][]byte{{16, 0, 1000 >> 8, 1000 & 0xff, 0, 0}, {crypt}, {0}, {}, {0}}
	var head, data []byte
	n := 1
	for i := range answers {
		if _, has := asked[byte(i)]; has {
			n += 5
		}
	}
	for i, v := range answers {
		if _, has := asked[byte(i)]; !has {
			continue
		}
		head = append(head, byte(i))
		head = be.AppendUint16(head, uint16(n+len(data))) //nolint:gosec // small
		head = be.AppendUint16(head, uint16(len(v)))      //nolint:gosec // small
		data = append(data, v...)
	}
	e := map[string]any{"encryption": crypt}
	if v := asked[0]; len(v) >= 4 {
		e["client_version"] = fmt.Sprintf("%d.%d.%d", v[0], v[1], be.Uint16(v[2:]))
	}
	if v := asked[2]; len(v) > 1 {
		e["instance"] = narrow(bytes.TrimRight(v, "\x00"))
	}
	x.c.Sess.Log(event.Event{Kind: "mssql.prelogin", Data: e})
	return secure, x.writeMessage(append(append(head, 0xff), data...))
}

// message handles one from a client that has said hello. It returns false to hang up.
func (x *conn) message(kind byte, b []byte) bool {
	switch {
	case kind == typeOldLogin && !x.logged:
		field := func(at int) string {
			if at+31 > len(b) {
				return ""
			}
			f := b[at : at+30]
			if n := bytes.IndexByte(f, 0); n >= 0 {
				f = f[:n]
			}
			return narrow(f)
		}
		if len(b) < 93 {
			return false
		}
		return x.password(field(31), field(62), map[string]any{"method": "tds4", "workstation": field(0)}, "", "")
	case kind == typeLogin && !x.logged:
		return x.login(b)
	case kind == typeSSPI && x.sspi != nil:
		return x.negotiate(b)
	case !x.logged:
		x.c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"type": kind, "raw": b[:min(len(b), 512)]}})
		return false
	case kind == typeBatch:
		text := decode(x.afterHeaders(b))
		x.begin()
		x.batch(text)
		return x.finish()
	case kind == typeRPC:
		x.begin()
		x.rpc(x.afterHeaders(b))
		return x.finish()
	case kind == typeCancel:
		return x.writeMessage(x.appendDone(nil, 0xfd, 0x20, 0, 0))
	}
	return true // transactions and bulk rows are not answered with more than silence
}

// afterHeaders skips the headers that TDS 7.2 and later put before a request.
func (x *conn) afterHeaders(b []byte) []byte {
	if x.old() || len(b) < 4 {
		return b
	}
	if n := le.Uint32(b); n >= 4 && uint64(n) <= uint64(len(b)) {
		return b[n:]
	}
	return b
}

func (x *conn) login(b []byte) bool {
	if len(b) < 86 {
		return false
	}
	field := func(at int) []byte {
		off, n := int(le.Uint16(b[at:])), 2*int(le.Uint16(b[at+2:]))
		if off+n > len(b) || n > 512 {
			return nil
		}
		return b[off:][:n]
	}
	x.version = le.Uint32(b[4:])
	pass := bytes.Clone(field(44))
	for i, c := range pass {
		c ^= 0xa5
		pass[i] = c>>4 | c<<4
	}
	data := map[string]any{"method": "sql", "workstation": decode(field(36)), "server": decode(field(52)), "library": decode(field(60)), "database": decode(field(68)), "tds": fmt.Sprintf("%08x", x.version)}
	if b[25]&0x80 != 0 { // integrated security
		off, n := int(le.Uint16(b[78:])), int(le.Uint16(b[80:]))
		if off+n > len(b) {
			return false
		}
		x.sspi, x.db = ntlm.Accept(x.d, x.c.Sess.Src.Addr(), false), x.known(decode(field(68)))
		return x.negotiate(b[off:][:n])
	}
	return x.password(decode(field(40)), decode(pass), data, decode(field(48)), decode(field(68)))
}

// negotiate is a step of a login with a Windows account.
func (x *conn) negotiate(b []byte) bool {
	answer, who, ok := x.sspi.Step(b)
	if !ok {
		return false
	}
	if who == nil {
		return x.writeMessage(append(le.AppendUint16([]byte{0xed}, uint16(len(answer))), answer...)) //nolint:gosec // our own
	}
	x.c.Sess.Log(event.Event{Kind: event.Login, User: who.Name(), Password: who.Password, Client: who.Version, Data: who.Data(map[string]any{})})
	if !who.OK {
		return x.refuse(who.Name())
	}
	return x.enter(who.Name(), "")
}

// password is a login with one of the server's own accounts.
func (x *conn) password(user, pass string, data map[string]any, client, db string) bool {
	name := strings.ToLower(user)
	ok := x.d.Access.Password(x.c.Sess.Src.Addr(), name, pass, name == "sa" || x.in.has(name))
	data["accepted"] = ok
	x.c.Sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, Client: client, Data: data})
	if !ok {
		return x.refuse(user)
	}
	return x.enter(user, db)
}

// refuse turns a login down, after which the server hangs up.
func (x *conn) refuse(user string) bool {
	x.sspi = nil
	x.writeMessage(x.appendDone(x.notice(nil, 0xaa, problem{18456, 1, 14, "Login failed for user '" + user + "'."}), 0xfd, doneError, 0, 0))
	return false
}

// enter lets a client in.
func (x *conn) enter(user, db string) bool {
	x.user, x.sspi = user, nil
	if db != "" {
		x.db = x.known(db)
	}
	// An old client's program takes the first token for the answer, so the database comes first.
	b := x.changedDB(nil, "master")
	b = change(b, 7, append([]byte{5}, collation...), []byte{0})
	b = change(b, 2, short("us_english"), short(""))
	b = x.notice(b, 0xab, problem{5703, 1, 0, "Changed language setting to us_english."})
	ack := be.AppendUint32([]byte{1}, x.version)
	ack = append(append(ack, short("Microsoft SQL Server")...), 16, 0, 1000>>8, 1000&0xff)
	b = append(le.AppendUint16(append(b, 0xad), uint16(len(ack))), ack...) //nolint:gosec // small
	b = change(b, 4, short(fmt.Sprint(packetSize)), short(fmt.Sprint(packetSize)))
	x.logged = true
	return x.writeMessage(x.appendDone(b, 0xfd, 0, 0, 0))
}

// known is the name of a database as the server has it, or master.
func (x *conn) known(db string) string {
	if n, ok := x.in.database(db); ok {
		return n
	}
	return "master"
}

// framed carries a TLS handshake inside prelogin packets, as TDS 7 does, and what follows as it is.
type framed struct {
	net.Conn
	handshake bool
	left      int
}

func (f *framed) Read(p []byte) (int, error) {
	if !f.handshake && f.left == 0 {
		return f.Conn.Read(p)
	}
	for f.left == 0 {
		var h [8]byte
		if _, err := io.ReadFull(f.Conn, h[:]); err != nil {
			return 0, err
		}
		if f.left = int(be.Uint16(h[2:])) - len(h); h[0] != typePrelogin || f.left < 0 {
			return 0, errPacket
		}
	}
	n, err := f.Conn.Read(p[:min(len(p), f.left)])
	f.left -= n
	return n, err
}

func (f *framed) Write(p []byte) (int, error) {
	if !f.handshake {
		return f.Conn.Write(p)
	}
	for at := 0; at < len(p); {
		n := min(len(p)-at, packetSize-8)
		h := []byte{typePrelogin, 0, 0, 0, 0, 0, 0, 0}
		if at+n == len(p) {
			h[1] = 1
		}
		be.PutUint16(h[2:], uint16(8+n)) //nolint:gosec // at most packetSize
		if _, err := f.Conn.Write(append(h, p[at:at+n]...)); err != nil {
			return at, err
		}
		at += n
	}
	return len(p), nil
}

func decode(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func narrow(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// instance is the server as one source sees it.
type instance struct {
	mu       sync.Mutex
	used     time.Time
	dbs      []string
	settings map[string]int64
	logins   []string
	clr      map[string]bool      // procedures that came in an assembly
	steps    []string             // of agent jobs
	since    map[string]time.Time // when logins were made that came later
	links    []string             // other servers
	mapped   map[string]bool      // those that a login was given for
	tables   map[string]*made
	held     int // bytes in them
	hold     *budget.Hold
}

const maxInstances = 1000

func (s *server) instance(src string) *instance {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.by[src]
	if i == nil {
		if len(s.by) >= maxInstances {
			oldest := ""
			for k, o := range s.by {
				if oldest == "" || o.used.Before(s.by[oldest].used) {
					oldest = k
				}
			}
			if h := s.by[oldest].holding(); h != nil {
				h.Close()
			}
			delete(s.by, oldest)
		}
		i = &instance{dbs: []string{"master", "tempdb", "model", "msdb", "RenderQueue"}, settings: map[string]int64{}, clr: map[string]bool{}, since: map[string]time.Time{}, mapped: map[string]bool{}, tables: map[string]*made{},
			links:  []string{s.d.Machine.Seed.Pick("mssql/link", "SQL02", "SQL-REPORT", "SQLBI01", "DW01", "SQLDEV", "SQLARCHIVE")},
			logins: []string{"sa", "render_app"}}
		s.by[src] = i
	}
	i.used = time.Now()
	return i
}

func (i *instance) holding() *budget.Hold {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.hold
}

// has reports whether the server has a login of that name.
func (i *instance) has(login string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.ContainsFunc(i.logins, func(n string) bool { return strings.EqualFold(n, login) })
}

func (i *instance) database(name string) (string, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, d := range i.dbs {
		if strings.EqualFold(d, name) {
			return d, true
		}
	}
	return "", false
}
