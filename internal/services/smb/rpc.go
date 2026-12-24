package smb

import (
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	maxCall    = 1 << 20 // one remote call, in however many fragments
	maxAnswers = 1 << 20 // unread replies on a pipe
	fragment   = 4280
)

// pipe is an open named pipe with a DCE/RPC server behind it.
type pipe struct {
	x    *conn
	name string
	in   []byte // a fragment that has not all come
	call []byte // the stub of a call so far
	out  []byte
	max  int // the client's largest fragment
}

// openPipe opens a pipe the machine has, or returns nil.
func openPipe(x *conn, name string) *pipe {
	name = strings.TrimPrefix(strings.ToLower(name), `pipe\`)
	switch name {
	case "srvsvc", "svcctl", "wkssvc", "samr", "lsarpc", "netlogon", "winreg", "atsvc", "spoolss", "eventlog", "browser", "epmapper", "ntsvcs", "lsass":
		return &pipe{x: x, name: name, max: fragment}
	}
	return nil
}

func (p *pipe) take(n int) []byte {
	n = min(n, len(p.out))
	b := p.out[:n]
	p.out = p.out[n:]
	return b
}

func (p *pipe) write(b []byte) {
	if len(p.in)+len(b) > maxCall {
		p.in = nil
		return
	}
	p.in = append(p.in, b...)
	for len(p.in) >= 16 {
		n := int(le.Uint16(p.in[8:]))
		if p.in[0] != 5 || n < 16 {
			p.x.c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"pipe": p.name, "raw": p.in[:min(len(p.in), 512)]}})
			p.in = nil
			return
		}
		if len(p.in) < n {
			return
		}
		p.packet(p.in[:n])
		p.in = p.in[n:]
	}
}

// The transfer syntaxes a client may offer: NDR, and features to be settled while binding.
var (
	ndr      = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60}
	features = []byte{0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45}
)

func (p *pipe) packet(b []byte) {
	id := le.Uint32(b[12:])
	switch b[2] {
	case 0: // request
		skip := 24
		if b[3]&0x80 != 0 { // an object
			skip += 16
		}
		end := len(b) - int(le.Uint16(b[10:]))
		if le.Uint16(b[10:]) != 0 {
			end -= 8
		}
		if end < skip || len(p.call)+end-skip > maxCall {
			p.fault(id, 0x1c00000b) // protocol error
			return
		}
		if b[3]&1 != 0 {
			p.call = nil
		}
		p.call = append(p.call, b[skip:end]...)
		if b[3]&2 == 0 {
			return
		}
		stub, op := p.call, le.Uint16(b[22:])
		p.call = nil
		answer := p.dispatch(op, &ndrReader{b: stub})
		if answer == nil {
			p.fault(id, 0x1c010002) // no such operation
			return
		}
		p.respond(id, answer)
	case 11, 14: // bind, alter context
		p.max = min(max(int(num16(b, 18)), 1024), fragment)
		var results []byte
		count, at := num(b, 24, 1)[0], 28
		for range min(count, 16) {
			head, has := cut(b, at, 24)
			if !has {
				break
			}
			res := append([]byte{2, 0, 2, 0}, make([]byte, 20)...)
			for k := range int(head[2]) {
				s, has := cut(b, at+24+20*k, 20)
				if !has {
					break
				}
				if string(s[:16]) == string(ndr) {
					res = append([]byte{0, 0, 0, 0}, s...)
				} else if string(s[:8]) == string(features) {
					res = append([]byte{3, 0, 0, 0}, make([]byte, 20)...)
				}
			}
			results = append(results, res...)
			at += 24 + 20*int(head[2])
		}
		out := []byte{0xb8, 0x10, 0xb8, 0x10, 0xf0, 0x53, 0, 0}
		addr := `\PIPE\` + p.name + "\x00"
		if b[2] == 14 {
			addr = ""
		}
		out = append(le.AppendUint16(out, uint16(len(addr))), addr...) //nolint:gosec // short
		for (16+len(out))%4 != 0 {
			out = append(out, 0)
		}
		out = append(append(out, byte(len(results)/24), 0, 0, 0), results...) //nolint:gosec // at most 16
		p.send(b[2]+1, 3, id, out)
	}
}

func (p *pipe) send(kind, flags byte, id uint32, body []byte) {
	if len(p.out) > maxAnswers {
		return
	}
	h := []byte{5, 0, kind, flags, 0x10, 0, 0, 0}
	h = le.AppendUint16(h, uint16(16+len(body))) //nolint:gosec // at most a fragment
	h = le.AppendUint32(append(h, 0, 0), id)
	p.out = append(append(p.out, h...), body...)
}

func (p *pipe) fault(id, code uint32) {
	p.send(3, 3|0x20, id, le.AppendUint32(append(make([]byte, 8), le.AppendUint32(nil, code)...), 0))
}

func (p *pipe) respond(id uint32, stub []byte) {
	for first := byte(1); ; first = 0 {
		n := min(len(stub), p.max-24)
		last := byte(0)
		if n == len(stub) {
			last = 2
		}
		body := le.AppendUint32(nil, uint32(len(stub))) //nolint:gosec // bounded by what the calls below make
		p.send(2, first|last, id, append(append(body, 0, 0, 0, 0), stub[:n]...))
		if stub = stub[n:]; last != 0 {
			return
		}
	}
}

// ndrReader reads a call's arguments. Past the end everything is zero.
type ndrReader struct {
	b  []byte
	at int
}

func (r *ndrReader) u32() uint32 {
	r.at = (r.at + 3) &^ 3
	v := num32(r.b, r.at)
	r.at += 4
	return v
}

func (r *ndrReader) handle() (h [20]byte) {
	r.at = (r.at + 3) &^ 3
	copy(h[:], num(r.b, r.at, 20))
	r.at += 20
	return h
}

// str is a string that is there: its size, offset and length come before it.
func (r *ndrReader) str() string {
	r.u32()
	r.u32()
	n := int(min(r.u32(), 64<<10))
	v, has := cut(r.b, r.at, 2*n)
	if !has {
		r.at = len(r.b)
		return ""
	}
	r.at += 2 * n
	return strings.TrimRight(text(v), "\x00")
}

// ptr is a string that may not be there.
func (r *ndrReader) ptr() string {
	if r.u32() == 0 {
		return ""
	}
	return r.str()
}

func appendStr(b []byte, s string) []byte {
	w := append(wide(s), 0, 0)
	n := uint32(len(w) / 2) //nolint:gosec // short
	b = append(le.AppendUint32(le.AppendUint32(le.AppendUint32(b, n), 0), n), w...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func (p *pipe) dispatch(op uint16, r *ndrReader) []byte {
	switch p.name {
	case "srvsvc":
		return p.shares(op, r)
	case "svcctl":
		return p.services(op, r)
	}
	p.x.log(p.name+" call", map[string]any{"operation": op})
	return nil
}

// shares is the server service: who are you, and what have you got?
func (p *pipe) shares(op uint16, r *ndrReader) []byte {
	m := p.x.d.Machine
	switch op {
	case 15: // NetrShareEnum
		r.ptr()
		level := r.u32()
		p.x.log("list shares", map[string]any{"level": level})
		b := le.AppendUint32(le.AppendUint32(nil, level), level)
		if level > 1 {
			return le.AppendUint32(append(b, make([]byte, 12)...), 0x7c) // invalid level
		}
		all := []struct {
			name, remark string
			kind         uint32
		}{{"ADMIN$", "Remote Admin", 1 << 31}, {"C$", "Default share", 1 << 31}, {"D$", "Default share", 1 << 31}, {"Data", "Render projects", 0}, {"IPC$", "Remote IPC", 1<<31 | 3}}
		n := uint32(len(all)) //nolint:gosec // five
		for _, v := range []uint32{0x20000, n, 0x20004, n} {
			b = le.AppendUint32(b, v)
		}
		for i, s := range all {
			b = le.AppendUint32(b, 0x20008+uint32(8*i)) //nolint:gosec // five
			if level == 1 {
				b = le.AppendUint32(le.AppendUint32(b, s.kind), 0x2000c+uint32(8*i)) //nolint:gosec // five
			}
		}
		for _, s := range all {
			if b = appendStr(b, s.name); level == 1 {
				b = appendStr(b, s.remark)
			}
		}
		return le.AppendUint32(le.AppendUint32(le.AppendUint32(b, n), 0), 0)
	case 21: // NetrServerGetInfo
		r.ptr()
		level := r.u32()
		b := le.AppendUint32(nil, level)
		if level != 100 && level != 101 {
			return le.AppendUint32(le.AppendUint32(b, 0), 0x7c)
		}
		b = le.AppendUint32(le.AppendUint32(le.AppendUint32(b, 0x20000), 500), 0x20004)
		if level == 101 {
			for _, v := range []uint32{10, 0, 0x9003 | 4, 0x20008} { // workstation, server, SQL, NT
				b = le.AppendUint32(b, v)
			}
		}
		if b = appendStr(b, m.WinHostname); level == 101 {
			b = appendStr(b, "")
		}
		return le.AppendUint32(b, 0)
	}
	return nil
}

// services is the service manager, the way psexec and smbexec run commands.
func (p *pipe) services(op uint16, r *ndrReader) []byte {
	const (
		notThere  = 1060
		badHandle = 6
		timeout   = 1053
	)
	x := p.x
	open := func(name string) []byte {
		var h [20]byte
		if len(x.svcs) < maxHandles {
			_, _ = rand.Read(h[4:])
			x.svcs[h] = name
		}
		return h[:]
	}
	with := func(h [20]byte) (string, bool) { n, has := x.svcs[h]; return n, has && n != "" }
	state := func(b []byte, name string) []byte {
		now := uint32(1)
		if _, running := x.shell().ServiceStatus(name); running {
			now = 4
		}
		for _, v := range []uint32{0x10, now, 0, 0, 0, 0, 0} {
			b = le.AppendUint32(b, v)
		}
		return b
	}
	none := make([]byte, 20)
	switch op {
	case 0: // close
		delete(x.svcs, r.handle())
		return le.AppendUint32(none, 0)
	case 1, 6: // control, query status
		name, has := with(r.handle())
		if !has {
			return le.AppendUint32(make([]byte, 28), badHandle)
		}
		if op == 1 && r.u32() == 1 {
			x.shell().StopService(x.ctx, name)
		}
		return le.AppendUint32(state(nil, name), 0)
	case 2: // delete
		name, has := with(r.handle())
		if !has {
			return le.AppendUint32(nil, badHandle)
		}
		x.log("delete service "+name, nil)
		x.shell().DeleteService(name)
		return le.AppendUint32(nil, 0)
	case 12: // create
		r.handle()
		name, display := r.str(), r.ptr()
		r.u32()
		r.u32()
		boot := r.u32()
		r.u32()
		run := r.str()
		if name == "" || len(name) > 256 {
			return le.AppendUint32(append(le.AppendUint32(nil, 0), none...), 123) // invalid name
		}
		x.shell().AddService(name, display, run, boot == 2)
		x.c.Sess.Tag("lateral-movement")
		return le.AppendUint32(append(le.AppendUint32(nil, 0), open(name)...), 0)
	case 15: // open the manager
		x.log("open service manager", nil)
		return le.AppendUint32(open("\x00"), 0)
	case 16: // open a service
		r.handle()
		name := r.str()
		if known, _ := x.shell().ServiceStatus(name); !known {
			return le.AppendUint32(none, notThere)
		}
		return le.AppendUint32(open(name), 0)
	case 19: // start
		name, has := with(r.handle())
		if !has {
			return le.AppendUint32(nil, badHandle)
		}
		x.log("start service "+name, nil)
		if x.shell().StartService(x.ctx, name) {
			return le.AppendUint32(nil, 0)
		}
		return le.AppendUint32(nil, timeout)
	}
	x.log("svcctl call", map[string]any{"operation": op, "stub": hex.EncodeToString(r.b[:min(len(r.b), 128)])})
	return nil
}

// shell is the machine as the service manager acts on it.
func (x *conn) shell() *winshell.Shell {
	if x.sh == nil {
		x.sh = winshell.New(shell.Options{Deps: x.d, Sess: x.c.Sess, User: `NT AUTHORITY\SYSTEM`, Stdin: strings.NewReader("")}, false)
	}
	return x.sh
}
