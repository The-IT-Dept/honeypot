package msrpc

import (
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

func init() {
	register(&iface{name: "lsarpc", uuid: "12345778-1234-abcd-ef00-0123456789ab", pipes: "lsarpc", do: authority})
}

// policy is what a handle to the security authority is for.
type policy struct{}

// Statuses of NT.
const (
	statusHandle     = 0xc0000008
	statusParam      = 0xc000000d
	statusDenied     = 0xc0000022
	statusClass      = 0xc0000003
	statusNoUser     = 0xc0000064
	statusNoAlias    = 0xc0000151
	statusNoDomain   = 0xc00000df
	statusNoneMapped = 0xc0000073
	statusSomeMapped = 0x00000107
	statusNoMore     = 0x8000001a
	statusNotFound   = 0xc0000034
)

const maxNames = 20480 // that one call may ask for, as in Windows

// sids reads LSAPR_SID_ENUM_BUFFER.
func (r *reader) sids() []string {
	n := r.u32()
	if r.u32() == 0 {
		return nil
	}
	n = min(n, uint32(r.count(4)), maxNames) //nolint:gosec // bounded by the call
	r.take(4 * int(n))
	out := make([]string, 0, n)
	for range n {
		out = append(out, r.sid())
	}
	return out
}

// names reads an array of RPC_UNICODE_STRING after its number.
func (r *reader) names(n uint32) []string {
	n = min(n, maxNames, uint32(r.left()/8)) //nolint:gosec // as above
	there := make([]bool, n)
	for i := range there {
		r.u32()
		there[i] = r.u32() != 0
	}
	out := make([]string, n)
	for i := range out {
		if there[i] {
			out[i] = r.str()
		}
	}
	return out
}

// domains collects those that the answer to a lookup refers to.
type domains struct{ names, sids []string }

func (d *domains) at(name, sid string) uint32 {
	for i, s := range d.sids {
		if s == sid {
			return uint32(i) //nolint:gosec // short
		}
	}
	d.names, d.sids = append(d.names, name), append(d.sids, sid)
	return uint32(len(d.sids) - 1) //nolint:gosec // short
}

func (w *writer) domains(d *domains) *writer {
	return w.ref(func() {
		w.n(len(d.sids)).array(len(d.sids), func(i int) { w.ustr(d.names[i]).psid(d.sids[i]) }).u32(32)
	}).flush()
}

func mapped(found, all int) uint32 {
	switch {
	case found == 0:
		return statusNoneMapped
	case found < all:
		return statusSomeMapped
	}
	return 0
}

func authority(c *call) (*writer, uint32) {
	w, r, m := &writer{}, c.r, c.D.Machine
	switch c.op {
	case 6, 44: // open
		h := c.open(policy{})
		return w.raw(h[:]).u32(0), 0
	case 45: // who am I?
		user := path.Base(strings.ReplaceAll(c.User, `\`, "/"))
		dom := m.WinHostname
		if c.User == "" {
			user, dom = "ANONYMOUS LOGON", "NT AUTHORITY"
		}
		r.ptr()
		if r.u32() != 0 {
			r.ustr()
		}
		if w.ref(func() { w.ustr(user) }).flush(); r.u32() == 0 { // the domain was not asked for
			return w.u32(0, 0), 0
		}
		return w.ref(func() { w.ref(func() { w.ustr(dom) }) }).flush().u32(0), 0
	}
	var h handle
	if c.op != 76 && c.op != 77 {
		h = r.handle()
		if _, ok := use[policy](c.Peer, h); !ok {
			return nil, 0x1c00001a // no such context
		}
	}
	sh := c.Shell()
	switch c.op {
	case 0:
		delete(c.handles, h)
		return w.raw(make([]byte, 20)).u32(0), 0
	case 7, 46:
		class := r.u16()
		info := map[uint16]func(){
			3: func() { w.ustr(m.WinDomain).psid(winshell.DomainSID(m)) },
			5: func() { w.ustr(m.WinHostname).psid(winshell.MachineSID(m)) },
			6: func() { w.u32(3) }, // a server that is no backup
			12: func() {
				w.ustr(m.WinDomain).ustr(winshell.Domain(m)).ustr(winshell.Domain(m))
				id := uuid(m.Seed.UUID("win/domain"))
				w.raw(id[:]).psid(winshell.DomainSID(m))
			},
		}[class]
		if info == nil {
			return w.u32(0, statusParam), 0
		}
		return w.ref(func() {
			w.u16(class).align(4)
			info()
		}).flush().u32(0), 0
	case 15, 57, 76: // names of identifiers
		ids := r.sids()
		c.log("look up identifiers", map[string]any{"count": len(ids), "sids": ids[:min(len(ids), 8)]})
		d := &domains{}
		type name struct {
			kind, domain uint32
			text         string
		}
		var out []name
		found := 0
		for _, id := range ids {
			dom, text, base, kind := sh.Named(id)
			n := name{uint32(kind), 0xffffffff, text} //nolint:gosec // one of a few
			if kind == winshell.KindUnknown {
				n.text = id
				if i := strings.LastIndexByte(id, '-'); i > 0 && id[:i] == winshell.MachineSID(m) { // the machine it does know
					n.text, n.domain = strings.ToUpper(hex8(number(id[i+1:]))), d.at(m.WinHostname, id[:i])
				}
			} else {
				n.domain = d.at(dom, base)
				found++
			}
			out = append(out, n)
		}
		w.domains(d).n(len(out)).array(len(out), func(i int) {
			w.u32(out[i].kind).ustr(out[i].text).u32(out[i].domain)
			if c.op != 15 {
				w.u32(0)
			}
		}).flush()
		return w.n(found).u32(mapped(found, len(ids))), 0
	case 14, 58, 68, 77: // identifiers of names
		n := r.u32()
		r.u32()
		names := r.names(n)
		c.log("look up names", map[string]any{"names": names[:min(len(names), 32)]})
		d := &domains{}
		type id struct {
			kind, domain uint32
			sid          string
		}
		var out []id
		found := 0
		for _, n := range names {
			x := id{winshell.KindUnknown, 0xffffffff, ""}
			if x.sid = sh.SID(n); x.sid != "" {
				dom, _, base, kind := sh.Named(x.sid)
				x.kind, x.domain = uint32(kind), d.at(dom, base) //nolint:gosec // one of a few
				found++
			}
			out = append(out, x)
		}
		w.domains(d).n(len(out)).array(len(out), func(i int) {
			w.u32(out[i].kind)
			switch {
			case c.op >= 68 && out[i].sid == "":
				w.u32(0)
			case c.op >= 68:
				w.psid(out[i].sid)
			default:
				w.u32(number(out[i].sid[strings.LastIndexByte(out[i].sid, '-')+1:]))
			}
			w.u32(out[i].domain)
			if c.op != 14 {
				w.u32(0)
			}
		}).flush()
		return w.n(found).u32(mapped(found, len(names))), 0
	case 11, 13, 18, 35, 42, 43: // accounts with rights, trusts, secrets
		c.log("lsarpc call", map[string]any{"operation": c.op})
		if c.op == 11 || c.op == 13 {
			return w.u32(0, 0, 0, statusNoMore), 0
		}
	}
	return nil, faultOp
}

func hex8(n uint32) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 8)
	for i := range b {
		b[i] = digits[n>>(28-4*i)&15]
	}
	return string(b)
}
