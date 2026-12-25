package udp

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// object is one value of the tree, at an encoded OID.
type object struct {
	oid []byte
	get func() []byte // the value, encoded
}

type snmp struct {
	d    svc.Deps
	tree []object
}

// communities is the name under which the right ones are kept with the passwords.
const communities = "snmp community"

// NewSNMP makes the SNMP service, for versions 1 and 2c, posing as net-snmp. It has no options. The community
// "public" is right, and the first other one that a source tries. An answer that there is no room for is "too big", which SNMP provides for.
func NewSNMP(d svc.Deps) (any, error) {
	m := d.Machine
	s := &snmp{d: d}
	d.Access.Own(communities, "public")
	add := func(oid string, get func() []byte) { s.tree = append(s.tree, object{wire.OID(oid), get}) }
	text := func(oid, v string) { add(oid, func() []byte { return wire.BER(4, []byte(v)) }) }
	ticks := func() []byte { return wire.BERInt(0x43, m.Uptime(time.Now()).Milliseconds()/10&0x7fffffff) }
	procs := sync.OnceValue(func() int { return len(world.Processes(m, time.Now())) }) // as many as ps shows, counted when the first asks
	text("1.3.6.1.2.1.1.1.0", "Linux "+m.Hostname+" "+m.Versions.Kernel+" x86_64")
	add("1.3.6.1.2.1.1.2.0", func() []byte { return wire.BER(6, wire.OID("1.3.6.1.4.1.8072.3.2.10")) })
	add("1.3.6.1.2.1.1.3.0", ticks)
	text("1.3.6.1.2.1.1.4.0", world.Contact(m))
	text("1.3.6.1.2.1.1.5.0", m.Hostname)
	text("1.3.6.1.2.1.1.6.0", m.Story.Hall())
	add("1.3.6.1.2.1.1.7.0", func() []byte { return wire.BERInt(2, 72) })
	add("1.3.6.1.2.1.25.1.1.0", ticks)
	add("1.3.6.1.2.1.25.1.6.0", func() []byte { return wire.BERInt(0x42, int64(procs())) })
	return s, wire.Options(d, "snmp")
}

const (
	tooBig     = 1
	noSuchName = 2
	noAccess   = 6
)

func (s *snmp) Packet(_ context.Context, p *svc.Packet) []byte {
	bad := func() []byte { wire.Payload(p.Sess, p.Data, "not SNMP"); return nil }
	tag, body, _, err := wire.TLV(p.Data)
	if err != nil || tag != 0x30 {
		return bad()
	}
	top, err := wire.Seq(body, 8)
	if err != nil || len(top) < 3 || top[0].Tag != 2 {
		return bad()
	}
	version := top[0].Int()
	if version == 3 {
		wire.Command(p.Sess, "SNMPv3 discovery", "raw", p.Data)
		return nil
	}
	pdu := top[2]
	f, err := wire.Seq(pdu.Val, 4)
	if version < 0 || version > 1 || top[1].Tag != 4 || err != nil || len(f) != 4 || pdu.Tag == 0xa2 {
		return bad()
	}
	verb := map[byte]string{0xa0: "GET", 0xa1: "GETNEXT", 0xa3: "SET", 0xa5: "GETBULK"}[pdu.Tag]
	binds, err := wire.Seq(f[3].Val, 64)
	if verb == "" || err != nil {
		return bad()
	}
	community := string(top[1].Val)
	var oids []string
	var out [][]byte
	code, at := int64(0), int64(0)
	for i, b := range binds {
		kv, err := wire.Seq(b.Val, 2)
		if err != nil || len(kv) != 2 || kv[0].Tag != 6 {
			return bad()
		}
		oids = append(oids, wire.OIDString(kv[0].Val))
		oid, v := kv[0].Val, []byte(nil)
		if verb == "SET" {
			code, at = noAccess, 1
			if version == 0 {
				code = noSuchName
			}
			continue
		}
		n, found := slices.BinarySearchFunc(s.tree, oid, func(o object, want []byte) int { return bytes.Compare(o.oid, want) })
		if verb != "GET" {
			if found {
				n++
			}
			found = n < len(s.tree)
		}
		switch {
		case found:
			oid, v = s.tree[n].oid, s.tree[n].get()
		case version == 0:
			if code == 0 {
				code, at = noSuchName, int64(i+1)
			}
			continue
		case verb == "GET":
			v = []byte{0x80, 0}
		default:
			v = []byte{0x82, 0}
		}
		out = append(out, wire.BER(0x30, wire.BER(6, oid), v))
	}
	ok := s.d.Access.Password(p.Sess.Src.Addr(), communities, community, true)
	wire.Login(p.Sess, "", community, ok, "method", fmt.Sprintf("SNMPv%s", []string{"1", "2c"}[version]))
	wire.Command(p.Sess, verb+" "+strings.Join(oids, " "))
	if !ok { // an agent says nothing to a stranger, or every word on a list would seem right
		return nil
	}
	reply := func(code, at int64, list []byte) []byte {
		return wire.BER(0x30, wire.BER(2, top[0].Val), wire.BER(4, top[1].Val), wire.BER(0xa2, wire.BER(2, f[0].Val), wire.BERInt(2, code), wire.BERInt(2, at), wire.BER(0x30, list)))
	}
	if code != 0 {
		return fit(p, reply(code, at, f[3].Val))
	}
	if b := reply(0, 0, bytes.Join(out, nil)); len(b) <= p.Room {
		return b
	}
	if version == 0 {
		return fit(p, reply(tooBig, 0, f[3].Val))
	}
	return fit(p, reply(tooBig, 0, nil))
}
