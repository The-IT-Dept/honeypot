package msrpc

import (
	"encoding/binary"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	register(&iface{name: "epmapper", uuid: "e1af8308-5d1f-11c9-91a4-08002b14a0fa", version: 3, pipes: "epmapper", tcp: true, do: endpoints})
}

const epmNone = 0x16c9a0d6 // no more endpoints

// endpoint is an interface with where it is found.
type endpoint struct {
	i    *iface
	uuid [16]byte
	pipe string // or over TCP if ""
}

// known are the interfaces that a machine tells of and that have nothing to say here.
var known = []struct{ uuid, note string }{
	{"d95afe70-a6d5-4259-822e-2c84da1ddb0d", ""}, {"76f226c3-ec14-4325-8a99-6a46348418af", ""}, {"f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "Event log TCPIP"},
	{"3a9ef155-691d-4449-8d05-09ad57031823", ""}, {"12345678-1234-abcd-ef00-0123456789ab", ""}, {"0b1c2170-5732-4e0e-8cd3-d9b16f3b84d7", "RemoteAccessCheck"},
	{"b25a52bf-e5dd-4f4a-aea6-8ca7272a0e86", "KeyIso"}, {"51a227ae-825b-41f2-b4a9-1ac9557a1018", "Ngc Pop Key Service"}, {"ae33069b-a2a8-46ee-a235-ddfd339be281", "Spooler base remote object endpoint"},
}

func init() {
	for _, k := range known {
		note := k.note
		register(&iface{name: k.uuid, uuid: k.uuid, version: 1, tcp: true, note: note, do: func(*call) (*writer, uint32) { return nil, faultDenied }})
	}
}

// port is where the interfaces are that have no port of their own: the high port that is open here, or this one.
func (p *Peer) port() uint16 {
	best := uint16(135)
	tcp, _ := svc.Listening(p.D.Bus)
	for port, name := range tcp {
		if name == "msrpc" && port > best {
			best = port
		}
	}
	return best
}

func (p *Peer) endpoints() []endpoint {
	var out []endpoint
	for id, i := range ifaces {
		if i.name == "epmapper" {
			continue
		}
		if i.tcp {
			out = append(out, endpoint{i, id, ""})
		}
		if i.pipes != "" {
			out = append(out, endpoint{i, id, i.pipes})
		}
	}
	slices.SortFunc(out, func(a, b endpoint) int { return strings.Compare(string(a.uuid[:])+a.pipe, string(b.uuid[:])+b.pipe) })
	return out
}

// tower is an endpoint in layers: the interface, how calls are written, over which protocol, and where.
func (p *Peer) tower(e endpoint) []byte {
	var b []byte
	floor := func(left, right []byte) {
		b = append(binary.LittleEndian.AppendUint16(b, uint16(len(left))), left...)   //nolint:gosec // short
		b = append(binary.LittleEndian.AppendUint16(b, uint16(len(right))), right...) //nolint:gosec // short
	}
	id := func(u []byte, v uint16) []byte {
		return binary.LittleEndian.AppendUint16(append([]byte{0x0d}, u...), v)
	}
	floors := byte(5)
	b = append(b, floors, 0)
	floor(id(e.uuid[:], e.i.version), []byte{0, 0})
	floor(id(ndr, 2), []byte{0, 0})
	floor([]byte{0x0b}, []byte{0, 0})
	if e.pipe != "" {
		floor([]byte{0x0f}, []byte(`\pipe\`+e.pipe+"\x00"))
		floor([]byte{0x11}, []byte(`\\`+p.D.Machine.WinHostname+"\x00"))
		return b
	}
	floor([]byte{0x07}, binary.BigEndian.AppendUint16(nil, p.port()))
	addr := p.address().As4()
	floor([]byte{0x09}, addr[:])
	return b
}

func (w *writer) tower(b []byte) { w.n(len(b)).n(len(b)).raw(b).align(4) }

func endpoints(c *call) (*writer, uint32) {
	w, r := &writer{}, c.r
	all := c.endpoints()
	switch c.op {
	case 2: // list
		c.log("list endpoints", nil)
		r.u32()
		r.optional(16)
		r.optional(20)
		r.u32()
		h := r.handle()
		most := int(min(r.u32(), 500))
		from := 0
		if h != (handle{}) {
			from = int(min(le.Uint32(h[4:]), uint32(len(all)))) //nolint:gosec // short
		}
		part := all[from:]
		next := handle{}
		if len(part) > most {
			part = part[:most]
			le.PutUint32(next[4:], uint32(from+most)) //nolint:gosec // short
			next[8] = 1
		}
		if len(part) == 0 {
			return w.raw(next[:]).u32(0).n(most).u32(0, 0, epmNone), 0
		}
		w.raw(next[:]).n(len(part)).n(most).u32(0).n(len(part))
		for _, e := range part {
			w.raw(make([]byte, 16)).ref(func() { w.tower(c.tower(e)) }).u32(0).n(len(e.i.note) + 1).raw([]byte(e.i.note + "\x00")).align(4)
		}
		return w.flush().u32(0), 0
	case 3: // find one
		r.optional(16)
		if r.u32() == 0 {
			return w.raw(make([]byte, 20)).u32(0, 1, 0, 0, epmNone), 0
		}
		r.u32()
		want := r.blob()
		r.align(4)
		r.handle()
		most := max(1, r.u32())
		var id [16]byte
		if len(want) >= 23 {
			id = [16]byte(want[5:21])
		}
		tcp := slices.Contains(want, 7)
		i := slices.IndexFunc(all, func(e endpoint) bool { return e.uuid == id && (e.pipe == "") == tcp })
		c.log("map endpoint", map[string]any{"interface": showUUID(id[:]), "found": i >= 0})
		if i < 0 {
			return w.raw(make([]byte, 20)).u32(0).u32(most, 0, 0, epmNone), 0
		}
		w.raw(make([]byte, 20)).u32(1).u32(most, 0, 1).ref(func() { w.tower(c.tower(all[i])) }).flush()
		return w.u32(0), 0
	case 4:
		return w.raw(make([]byte, 20)).u32(0), 0
	}
	return nil, faultOp
}
