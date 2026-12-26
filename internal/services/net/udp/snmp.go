package udp

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// object is one value of the tree, at an encoded OID.
type object struct {
	oid []byte
	get func(*identity.Machine) []byte // the value, encoded, on the machine as who asks sees it
	// brief is a shorter one for an answer that there is little room for, so that scanners learn what it is.
	brief []byte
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
	add := func(oid string, get func(*identity.Machine) []byte) {
		s.tree = append(s.tree, object{oid: wire.OID(oid), get: get})
	}
	text := func(oid, v string) { add(oid, func(*identity.Machine) []byte { return wire.BER(4, []byte(v)) }) }
	ticks := func(m *identity.Machine) []byte {
		return wire.BERInt(0x43, m.Uptime(time.Now()).Milliseconds()/10&0x7fffffff)
	}
	procs := sync.OnceValue(func() int { return len(world.Processes(m, time.Now())) }) // as many as ps shows, counted when the first asks
	number := func(oid string, tag byte, n int64) {
		add(oid, func(*identity.Machine) []byte { return wire.BERInt(tag, n) })
	}
	text("1.3.6.1.2.1.1.1.0", "Linux "+m.Hostname+" "+m.Versions.Kernel+" "+world.KernelBuild+" x86_64")
	s.tree[0].brief = wire.BER(4, []byte("Linux "+m.Hostname+" "+m.Versions.Kernel+" x86_64"))
	add("1.3.6.1.2.1.1.2.0", func(*identity.Machine) []byte { return wire.BER(6, wire.OID("1.3.6.1.4.1.8072.3.2.10")) })
	add("1.3.6.1.2.1.1.3.0", ticks)
	text("1.3.6.1.2.1.1.4.0", world.Contact(m))
	text("1.3.6.1.2.1.1.5.0", m.Hostname)
	text("1.3.6.1.2.1.1.6.0", m.Story.Hall())
	// What follows is the rest of the view "systemonly", which is all that Debian's configuration shows.
	number("1.3.6.1.2.1.1.7.0", 2, 72)
	number("1.3.6.1.2.1.1.8.0", 0x43, 2)
	for i, x := range parts {
		add(fmt.Sprint("1.3.6.1.2.1.1.9.1.2.", i+1), func(*identity.Machine) []byte { return wire.BER(6, wire.OID(x[0])) })
	}
	for i, x := range parts {
		text(fmt.Sprint("1.3.6.1.2.1.1.9.1.3.", i+1), x[1])
	}
	for i := range parts {
		number(fmt.Sprint("1.3.6.1.2.1.1.9.1.4.", i+1), 0x43, int64(1+i/8))
	}
	add("1.3.6.1.2.1.25.1.1.0", ticks)
	add("1.3.6.1.2.1.25.1.2.0", func(*identity.Machine) []byte {
		t := time.Now().UTC()
		return wire.BER(4, []byte{byte(t.Year() >> 8), byte(t.Year()), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), 0, '+', 0, 0}) //nolint:gosec // DateAndTime has a byte for each
	})
	number("1.3.6.1.2.1.25.1.3.0", 2, 393216)
	text("1.3.6.1.2.1.25.1.4.0", world.CmdLine(m)+"\n")
	number("1.3.6.1.2.1.25.1.5.0", 0x42, 0)
	add("1.3.6.1.2.1.25.1.6.0", func(*identity.Machine) []byte { return wire.BERInt(0x42, int64(procs())) })
	number("1.3.6.1.2.1.25.1.7.0", 2, 0)
	return s, wire.Options(d, "snmp")
}

// parts are the modules that net-snmp's agent lists.
var parts = [][2]string{
	{"1.3.6.1.6.3.10.3.1.1", "The SNMP Management Architecture MIB."}, {"1.3.6.1.6.3.11.3.1.1", "The MIB for Message Processing and Dispatching."},
	{"1.3.6.1.6.3.15.2.1.1", "The management information definitions for the SNMP User-based Security Model."}, {"1.3.6.1.6.3.1", "The MIB module for SNMPv2 entities"},
	{"1.3.6.1.6.3.16.2.2.1", "View-based Access Control Model for SNMP."}, {"1.3.6.1.2.1.49", "The MIB module for managing TCP implementations"},
	{"1.3.6.1.2.1.50", "The MIB module for managing UDP implementations"}, {"1.3.6.1.2.1.4", "The MIB module for managing IP and ICMP implementations"},
	{"1.3.6.1.6.3.13.3.1.3", "The MIB modules for managing SNMP Notification, plus filtering."}, {"1.3.6.1.2.1.92", "The MIB module for logging SNMP Notifications."},
}

// engine is who the agent is to those who speak version 3. Nobody has an account there.
func (s *snmp) engine(p *svc.Packet, top []wire.Element) []byte {
	head, err := wire.Seq(top[1].Val, 4)
	if err != nil || len(head) < 1 || head[0].Tag != 2 {
		return nil
	}
	m := s.d.Seen(p.Sess.Src.Addr()).Machine
	id := wire.BER(4, append([]byte{0x80, 0, 0x1f, 0x88, 0x80}, m.Seed.Hex("snmp/engine", 12)...))
	none := wire.BER(4, nil)
	join := func(l ...[]byte) []byte { return bytes.Join(l, nil) }
	report := wire.BER(0xa8, join(wire.BERInt(2, 0), wire.BERInt(2, 0), wire.BERInt(2, 0), wire.BER(0x30, wire.BER(0x30, join(wire.BER(6, wire.OID("1.3.6.1.6.3.15.1.1.4.0")), wire.BERInt(0x41, 1))))))
	return wire.BER(0x30, join(wire.BERInt(2, 3), wire.BER(0x30, join(wire.BERInt(2, head[0].Int()), wire.BERInt(2, 65507), wire.BER(4, []byte{0}), wire.BERInt(2, 3))),
		wire.BER(4, wire.BER(0x30, join(id, wire.BERInt(2, 7), wire.BERInt(2, int64(m.Uptime(time.Now()).Seconds())), none, none, none))), wire.BER(0x30, join(id, none, report))))
}

const (
	tooBig     = 1
	noSuchName = 2
	noAccess   = 6
)

// Rate lets one source walk the whole tree, which takes a question for every value.
func (s *snmp) Rate() (per, burst float64) { return 20, 300 }

// Over is what is above that.
func (s *snmp) Over(*svc.Packet) []byte { return nil }

func (s *snmp) Packet(_ context.Context, p *svc.Packet) []byte {
	bad := func() []byte { wire.Payload(p.Sess, p.Data, "not SNMP"); return nil }
	seen := s.d.Seen(p.Sess.Src.Addr()).Machine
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
		return fit(p, s.engine(p, top))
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
			oid, v = s.tree[n].oid, s.tree[n].get(seen)
			if b := s.tree[n].brief; b != nil && len(p.Data)+len(v) > p.Room {
				v = b
			}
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
