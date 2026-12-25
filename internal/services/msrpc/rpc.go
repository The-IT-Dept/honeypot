// Package msrpc is the remote procedure calls of a Windows machine, over TCP and over the named pipes of its file
// server: the endpoint mapper, services, accounts, registry, tasks and WMI. What a caller changes is changed in winshell,
// and what it runs runs there and nowhere else.
package msrpc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

const (
	maxCall    = 1 << 20 // one call, in however many fragments
	maxAnswers = 2 << 20 // replies that the client has not collected
	maxHandles = 512
	maxLogins  = 16 // security contexts on one association
	fragment   = 5840
)

// Peer is a client, on one connection. The pipes it opens there share it.
type Peer struct {
	D    svc.Deps
	Sess *svc.Session
	Ctx  context.Context //nolint:containedctx // it is that of the connection
	User string          // who is logged in, or ""
	Run  func(func())    // starts work that a call does not wait for

	Local netip.Addr // the end of the connection that is here

	sh      *winshell.Shell
	handles map[handle]any
	runs    map[string]time.Time // of the scheduled tasks
}

// Shell is the machine as the services with which a client talks act on it.
func (p *Peer) Shell() *winshell.Shell {
	if p.sh == nil {
		p.sh = winshell.New(shell.Options{Deps: p.D, Sess: p.Sess, User: `NT AUTHORITY\SYSTEM`, Stdin: strings.NewReader("")}, false)
	}
	return p.sh
}

// newShell is a shell of its own for somebody, which writes to out unless that is nil.
func (p *Peer) newShell(user string, out io.Writer) *winshell.Shell {
	if out == nil {
		out = io.Discard
	}
	return winshell.New(shell.Options{Deps: p.D, Sess: p.Sess, User: user, Stdin: strings.NewReader(""), Stdout: out, Stderr: out}, false)
}

// address is the one that clients reach the machine at.
func (p *Peer) address() netip.Addr {
	if a := p.D.Machine.PublicIP.Unmap(); a.Is4() {
		return a
	}
	if a := p.Local.Unmap(); a.Is4() {
		return a
	}
	return p.D.Machine.PrivateIP
}

func (p *Peer) log(what string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	p.Sess.Log(event.Event{Kind: event.Command, Command: what, User: p.User, Data: data})
}

// open makes a handle for v, or the zero one when there are too many.
func (p *Peer) open(v any) (h handle) {
	if len(p.handles) < maxHandles {
		_, _ = rand.Read(h[4:])
		p.put(h, v)
	}
	return h
}

func (p *Peer) put(h handle, v any) {
	if p.handles == nil {
		p.handles = map[handle]any{}
	}
	if len(p.handles) < maxHandles {
		p.handles[h] = v
	}
}

// use returns what a handle is for, if it is of the kind wanted.
func use[T any](p *Peer, h handle) (v T, ok bool) { v, ok = p.handles[h].(T); return v, ok }

// Faults.
const (
	faultProtocol = 0x1c01000b
	faultOp       = 0x1c010002
	faultNDR      = 0x000006f7
	faultDenied   = 5
	faultContext  = 0x1c00001a
)

// iface is an interface: a set of calls. do returns the answer, or a fault.
type iface struct {
	name    string
	uuid    string
	version uint16
	pipes   string // the named pipes it is on, for the endpoint mapper
	tcp     bool   // it is on the dynamic port as well
	note    string // in the endpoint mapper
	do      func(c *call) (*writer, uint32)
}

// ifaces are all of them, by their identifiers as they are sent.
var ifaces = map[[16]byte]*iface{}

func register(i *iface) { ifaces[uuid(i.uuid)] = i }

// call is one request.
type call struct {
	*Peer
	a      *Assoc
	op     uint16
	object [16]byte
	r      *reader
	level  byte // of protection
}

// uuid packs an identifier the way it is sent.
func uuid(s string) (u [16]byte) {
	var d1 uint32
	var d2, d3 uint16
	var rest []byte
	_, _ = fmt.Sscanf(strings.ReplaceAll(s, "-", " "), "%x %x %x", &d1, &d2, &d3)
	_, _ = fmt.Sscanf(strings.ReplaceAll(s[min(19, len(s)):], "-", ""), "%x", &rest)
	le.PutUint32(u[:], d1)
	le.PutUint16(u[4:], d2)
	le.PutUint16(u[6:], d3)
	copy(u[8:], rest)
	return u
}

func showUUID(u []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%x", le.Uint32(u), le.Uint16(u[4:]), le.Uint16(u[6:]), binary.BigEndian.Uint16(u[8:]), u[10:16])
}

// Assoc is a conversation: the client binds interfaces and calls them. Write takes what it sends, Read gives what it is
// answered.
type Assoc struct {
	p     *Peer
	pipe  string   // "" over TCP
	in    []byte   // a fragment that has not all come
	stub  []byte   // of a call so far
	out   [][]byte // answers, a packet each
	rest  []byte   // of the one that is being read
	held  int      // bytes in both
	max   int
	bound map[uint16]*iface
	auth  map[uint32]*login
	group uint32
	wrong bool // the client does not speak this
}

// login is a security context.
type login struct {
	a     *ntlm.Acceptor
	kind  byte
	level byte
	seal  *ntlm.Sealer
	ok    bool
	user  string
}

// Open begins a conversation on a named pipe, or over TCP when that is "".
func Open(p *Peer, pipe string) *Assoc {
	return &Assoc{p: p, pipe: pipe, max: fragment, bound: map[uint16]*iface{}, auth: map[uint32]*login{}, group: uint32(0x10000 + p.D.Machine.Seed.Int("win/assoc", 1<<20))} //nolint:gosec // small
}

// Pipes are the names of the pipes that calls come over.
func Pipes(name string) bool {
	switch name {
	case "srvsvc", "svcctl", "wkssvc", "samr", "lsarpc", "netlogon", "winreg", "atsvc", "spoolss", "eventlog", "browser", "epmapper", "ntsvcs", "lsass":
		return true
	}
	return false
}

// Read takes up to n bytes of the answers, but never from more than one packet: a pipe carries messages.
func (a *Assoc) Read(n int) []byte {
	if len(a.rest) == 0 && len(a.out) > 0 {
		a.rest, a.out = a.out[0], a.out[1:]
	}
	n = min(n, len(a.rest))
	b := a.rest[:n]
	a.rest = a.rest[n:]
	a.held -= n
	return b
}

// Waiting is how much is left of the packet that is being read.
func (a *Assoc) Waiting() int { return len(a.rest) }

// Write takes what the client sent. It returns false when that is no RPC.
func (a *Assoc) Write(b []byte) bool {
	if a.wrong || len(a.in)+len(b) > maxCall {
		a.in = nil
		return false
	}
	a.in = append(a.in, b...)
	for len(a.in) >= 16 {
		n := int(le.Uint16(a.in[8:]))
		if a.in[0] != 5 || n < 16 || a.in[4] != 0x10 { // little-endian only: no client is anything else
			a.p.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"pipe": a.pipe, "raw": a.in[:min(len(a.in), 512)]}})
			a.wrong, a.in = true, nil
			return false
		}
		if len(a.in) < n {
			break
		}
		a.packet(a.in[:n:n])
		a.in = a.in[n:]
	}
	return true
}

// The transfer syntaxes a client may offer: NDR, and features to be settled while binding.
var (
	ndr      = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60}
	features = []byte{0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45}
)

const (
	pduRequest  = 0
	pduResponse = 2
	pduFault    = 3
	pduBind     = 11
	pduBindNak  = 13
	pduAlter    = 14
	pduAuth3    = 16

	first, last, signs, object = 1, 2, 4, 0x80

	levelConnect   = 2
	levelIntegrity = 5
	levelPrivacy   = 6
)

// trailer splits a packet's security trailer from it. ok is false when it cannot be right.
func trailer(b []byte) (head, sec, token []byte, ok bool) {
	n := int(le.Uint16(b[10:]))
	if n == 0 {
		return b, nil, nil, true
	}
	at := len(b) - n - 8
	if at < 16 {
		return nil, nil, nil, false
	}
	return b[:at], b[at : at+8], b[at+8:], true
}

func (a *Assoc) packet(b []byte) {
	id := le.Uint32(b[12:])
	body, sec, token, ok := trailer(b)
	if !ok {
		a.fault(id, 0, faultProtocol)
		return
	}
	switch b[2] {
	case pduRequest:
		a.request(b, body, sec, token)
	case pduBind, pduAlter:
		a.bind(b[2], b[3], id, body, sec, token)
	case pduAuth3:
		if len(sec) == 8 {
			a.login(sec, token)
		}
	}
}

// login takes a client's token and returns the answer to it.
func (a *Assoc) login(sec, token []byte) []byte {
	ctx := le.Uint32(sec[4:])
	l := a.auth[ctx]
	if l == nil {
		if len(a.auth) >= maxLogins || sec[0] != 10 && sec[0] != 9 {
			return nil
		}
		l = &login{a: ntlm.Accept(a.p.D, a.p.Sess.Src.Addr(), sec[1] >= levelIntegrity), kind: sec[0], level: sec[1]}
		a.auth[ctx] = l
	}
	answer, who, ok := l.a.Step(token)
	if !ok || who == nil {
		return answer
	}
	l.ok, l.seal, l.user = who.OK, who.Sealer(), who.Name()
	if who.Anonymous {
		l.ok = true
	} else if a.p.User == "" || !who.OK {
		a.p.Sess.Log(event.Event{Kind: event.Login, User: who.User, Password: who.Password, Client: who.Version, Data: who.Data(map[string]any{"protocol": "rpc", "level": sec[1]})})
	}
	if who.OK {
		a.p.User = l.user
	}
	return answer
}

func (a *Assoc) bind(kind, flags byte, id uint32, b, sec, token []byte) {
	r := &reader{b: b, at: 16}
	r.u16()
	a.max = min(max(int(r.u16()), 1024), fragment)
	r.u32()
	n := int(min(r.take(1)[0], 32))
	r.align(4)
	res := &writer{}
	var names []string
	for range n {
		ctx, k := r.u16(), int(r.take(1)[0])
		r.align(4)
		which := [16]byte(r.take(16))
		r.u32()
		i := ifaces[which]
		if r.left() == 0 {
			break
		}
		code := []byte{2, 0, 1, 0} // refused: no such interface
		if i != nil {
			code = []byte{2, 0, 2, 0} // refused: no such transfer syntax
		}
		syntax := make([]byte, 20)
		for range k {
			s := r.take(20)
			switch {
			case string(s[:8]) == string(features):
				code, syntax = []byte{3, 0, 3, 0}, make([]byte, 20)
			case i != nil && string(s[:16]) == string(ndr) && code[0] == 2:
				code, syntax = []byte{0, 0, 0, 0}, append([]byte{}, s...)
				a.bound[ctx] = i
			}
		}
		if code[0] != 3 {
			if i != nil {
				names = append(names, i.name)
			} else {
				names = append(names, showUUID(which[:]))
			}
		}
		res.raw(code).raw(syntax)
	}
	if len(names) > 0 {
		a.p.log("bind "+strings.Join(names, ", "), nil)
	}
	var answer []byte
	if len(sec) == 8 {
		answer = a.login(sec, token)
	}
	w := (&writer{}).u16(fragment, fragment).u32(a.group)
	addr := ""
	if kind == pduBind {
		if addr = `\PIPE\` + a.pipe + "\x00"; a.pipe == "" {
			addr = fmt.Sprint(a.p.Sess.DstPort) + "\x00"
		}
	}
	w.u16(uint16(len(addr))).raw([]byte(addr)).align(4) //nolint:gosec // short
	w.u8(byte(len(res.b)/24), 0, 0, 0).raw(res.b)       //nolint:gosec // at most 32
	a.send(kind+1, first|last|flags&signs, id, w.b, sec, answer)
}

// send puts a packet in the answers, or drops it if the client does not collect them. A token goes with the trailer of the request it answers.
func (a *Assoc) send(kind, flags byte, id uint32, body, sec, token []byte) {
	h := []byte{5, 0, kind, flags, 0x10, 0, 0, 0}
	n := 16 + len(body)
	if len(token) > 0 {
		n += 8 + len(token)
	}
	h = le.AppendUint16(le.AppendUint16(h, uint16(n)), uint16(len(token))) //nolint:gosec // at most a fragment
	h = append(le.AppendUint32(h, id), body...)
	if len(token) > 0 {
		h = append(append(append(h, sec[0], sec[1], 0, 0), sec[4:8]...), token...)
	}
	if a.held+len(h) <= maxAnswers {
		a.out = append(a.out, h)
		a.held += len(h)
	}
}

func (a *Assoc) fault(id uint32, ctx uint16, code uint32) {
	w := (&writer{}).u32(0).u16(ctx).u8(0, 0).u32(code, 0)
	a.send(pduFault, first|last|0x20, id, w.b, nil, nil)
}

func (a *Assoc) request(whole, b, sec, token []byte) {
	id := le.Uint32(b[12:])
	at := 24
	if b[3]&object != 0 {
		at += 16
	}
	if len(b) < at {
		a.fault(id, 0, faultProtocol)
		return
	}
	ctx := le.Uint16(b[20:])
	var l *login
	if len(sec) == 8 {
		l = a.auth[le.Uint32(sec[4:])]
		if l == nil || !l.ok {
			a.fault(id, ctx, faultDenied)
			return
		}
		signed := whole[:len(whole)-len(token)]
		good := true
		switch {
		case sec[1] >= levelPrivacy:
			good = l.seal != nil && l.seal.Open(signed, b[at:], token)
		case sec[1] >= levelIntegrity-1:
			good = l.seal != nil && l.seal.Check(signed, token)
		}
		pad := int(sec[2])
		if !good || pad > len(b)-at {
			a.fault(id, ctx, faultDenied)
			return
		}
		b = b[:len(b)-pad]
	}
	if b[3]&first != 0 {
		a.stub = nil
	}
	if len(a.stub)+len(b)-at > maxCall {
		a.stub = nil
		a.fault(id, ctx, faultProtocol)
		return
	}
	a.stub = append(a.stub, b[at:]...)
	if b[3]&last == 0 {
		return
	}
	i := a.bound[ctx]
	if i == nil {
		a.fault(id, ctx, faultContext)
		return
	}
	c := &call{Peer: a.p, a: a, op: le.Uint16(b[22:]), r: &reader{b: a.stub}}
	if at == 40 {
		c.object = [16]byte(b[24:40])
	}
	if l != nil {
		c.level = sec[1]
	}
	a.stub = nil
	w, fault := i.do(c)
	if fault != 0 || w == nil {
		if fault == 0 || fault == faultOp {
			fault = faultOp
			a.p.log(fmt.Sprintf("%s call %d", i.name, c.op), map[string]any{"raw": c.r.b[:min(len(c.r.b), 256)]})
		}
		a.fault(id, ctx, fault)
		return
	}
	a.respond(id, ctx, w.flush().b, l, sec)
}

// respond sends an answer in fragments, protected as the request was.
func (a *Assoc) respond(id uint32, ctx uint16, stub []byte, l *login, sec []byte) {
	level := byte(0)
	if l != nil && l.seal != nil && sec[1] >= levelIntegrity-1 {
		level = sec[1]
	}
	room := a.max - 24
	if level > 0 {
		room = (room - 24) &^ 15
	}
	for flags := byte(first); ; flags = 0 {
		n := min(len(stub), room)
		if n == len(stub) {
			flags |= last
		}
		body := (&writer{}).n(len(stub)).u16(ctx).u8(0, 0).raw(stub[:n])
		stub = stub[n:]
		if level == 0 {
			a.send(pduResponse, flags, id, body.b, nil, nil)
		} else {
			pad := (16 - n%16) % 16
			body.raw(make([]byte, pad))
			mark := len(a.out)
			t := []byte{sec[0], sec[1], byte(pad), 0, sec[4], sec[5], sec[6], sec[7]}
			a.send(pduResponse, flags, id, body.b, t, make([]byte, 16))
			if mark == len(a.out) { // there was no room
				return
			}
			p := a.out[mark]
			p[len(p)-16-8+2] = byte(pad)
			signed, sig := p[:len(p)-16], p[len(p)-16:]
			if level >= levelPrivacy {
				copy(sig, l.seal.Seal(signed, signed[24:len(signed)-8]))
			} else {
				copy(sig, l.seal.Sign(signed))
			}
		}
		if flags&last != 0 {
			return
		}
	}
}

// Local is the address of this end of a connection as the machine would have it: the one that the connection really has is
// that of the host this runs on.
func Local(d svc.Deps) netip.Addr {
	if d.Machine.PublicIP.IsValid() {
		return d.Machine.PublicIP
	}
	return d.Machine.WinIP
}

// idle is how long a connection may be silent.
const idle = 5 * time.Minute

func init() { svc.Register("msrpc", New) }

type server struct{ d svc.Deps }

// New makes the service for port 135 and for the dynamic port that the endpoint mapper sends clients to. It has no
// options.
func New(d svc.Deps) (any, error) {
	for k := range d.Options {
		return nil, fmt.Errorf("msrpc: there is no option %q", k)
	}
	return &server{d: d}, nil
}

// Serve implements svc.Service.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	p := &Peer{D: s.d, Sess: c.Sess, Ctx: ctx, Run: c.Sess.Go, Local: Local(s.d)}
	a := Open(p, "")
	b := make([]byte, 16<<10)
	for {
		n, err := c.Read(b)
		if n > 0 {
			good := a.Write(b[:n])
			for {
				answer := a.Read(64 << 10)
				if len(answer) == 0 {
					break
				}
				if _, err := c.Write(answer); err != nil {
					return
				}
			}
			if !good {
				return
			}
			c.SetIdle(idle)
		}
		if err != nil {
			return
		}
	}
}
