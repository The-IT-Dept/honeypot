// Package router is the pretend network gear: a BGP speaker that will talk to anybody and believes nothing it hears, and
// the port that MikroTik's Winbox connects to.
package router

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	svc.Register("bgp", NewBGP)
	svc.Register("winbox", NewWinbox)
}

type bgp struct {
	d  svc.Deps
	as uint32
}

// Name is what the router beside the machine is called.
func Name(m *identity.Machine) string {
	n := 1 + m.Seed.Int("router/number", 4)
	return m.Seed.Pick("router/name", "edge", "rtr", "core", "gw", "border", "br", "er", "spine", "leaf", "wan", "bgp", m.Story.Site.Code+"-edge", m.Story.Site.Code+"-rtr") +
		m.Seed.Pick("router/shape", fmt.Sprintf("%02d", n), fmt.Sprintf("-%d", n), fmt.Sprint(n), fmt.Sprintf("-%02d", n))
}

// NewBGP makes the BGP service, posing as FRR in a private autonomous system. It has no options.
func NewBGP(d svc.Deps) (any, error) {
	return &bgp{d, 64512 + uint32(d.Machine.Seed.Int("bgp/as", 1000))}, wire.Options(d, "bgp")
}

const (
	bgpHold   = 180
	maxBGP    = 4096
	bgpHeader = 19
)

func bgpMessage(kind byte, body ...byte) []byte {
	b := slices.Repeat([]byte{0xff}, 16)
	b = binary.BigEndian.AppendUint16(b, uint16(bgpHeader+len(body)))
	return append(append(b, kind), body...)
}

func (s *bgp) open() []byte {
	be := binary.BigEndian
	id := s.d.Machine.Gateway.As4()
	var caps []byte
	add := func(code byte, v ...byte) { caps = append(append(caps, 2, byte(len(v)+2), code, byte(len(v))), v...) }
	name := Name(s.d.Machine)
	add(1, 0, 1, 0, 1) // IPv4 unicast
	add(128)
	add(2) // route refresh
	add(70)
	add(65, be.AppendUint32(nil, s.as)...)
	add(6)
	add(69, 0, 1, 1, 1)
	add(73, append(append([]byte{byte(len(name))}, name...), 0)...)
	add(64, 0xc0, 0x78)
	b := be.AppendUint16([]byte{4}, uint16(s.as))
	b = append(be.AppendUint16(b, bgpHold), id[:]...)
	return bgpMessage(1, append(append(b, byte(len(caps))), caps...)...)
}

func (s *bgp) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	be := binary.BigEndian
	if _, err := c.Write(s.open()); err != nil {
		return
	}
	bye := func(code, sub byte, more ...byte) {
		if _, err := c.Write(bgpMessage(3, append([]byte{code, sub}, more...)...)); err == nil {
			wire.Linger(c)
		}
	}
	opened, updates := false, 0
	for ctx.Err() == nil {
		h, err := r.Next(bgpHeader, bgpHeader)
		if err != nil {
			if t := net.Error(nil); opened && errors.As(err, &t) && t.Timeout() { // it stopped keeping the session alive
				bye(4, 0)
			} else {
				wire.Payload(c.Sess, h, "too short")
			}
			return
		}
		n, kind := int(be.Uint16(h[16:])), h[18]
		if string(h[:16]) != strings.Repeat("\xff", 16) {
			wire.Payload(c.Sess, append(h, r.Rest()...), "not BGP")
			bye(1, 1)
			return
		}
		if n < bgpHeader || n > maxBGP {
			wire.Payload(c.Sess, append(h, r.Rest()...), "bad length")
			bye(1, 2, h[16], h[17])
			return
		}
		b, err := r.Next(n-bgpHeader, maxBGP)
		if err != nil {
			return
		}
		switch {
		case kind == 1 && !opened:
			p, ok := parseOpen(b)
			if !ok {
				wire.Payload(c.Sess, b, "bad OPEN")
				bye(2, 0)
				return
			}
			wire.Note(c.Sess, "client.hello", "protocol", "BGP", "version", b[0], "as", p.as, "hold", p.hold, "router_id", p.id.String(), "name", p.name, "capabilities", p.caps)
			if b[0] != 4 {
				bye(2, 1, 0, 4)
				return
			}
			if p.hold == 1 || p.hold == 2 {
				bye(2, 6)
				return
			}
			opened = true
			hold := min(p.hold, bgpHold)
			if hold == 0 { // no timer at all: do not wait for ever
				hold = bgpHold
			}
			c.SetIdle(time.Duration(hold) * time.Second)
			if _, err := c.Write(bgpMessage(4)); err != nil {
				return
			}
		case kind == 1 || !opened:
			bye(5, 0)
			return
		case kind == 2:
			gone, new, path, ok := parseUpdate(b)
			if !ok {
				wire.Payload(c.Sess, b, "bad UPDATE")
				bye(3, 1)
				return
			}
			if updates++; updates <= 200 {
				c.Sess.Tag("bgp-announce")
				wire.Note(c.Sess, "bgp.update", "announced", new, "withdrawn", gone, "as_path", path)
			}
		case kind == 3:
			if len(b) >= 2 {
				wire.Command(c.Sess, fmt.Sprintf("NOTIFICATION %d/%d", b[0], b[1]))
			}
			return
		case kind == 4:
			if _, err := c.Write(bgpMessage(4)); err != nil {
				return
			}
		case kind == 5:
			wire.Command(c.Sess, "ROUTE-REFRESH")
		default:
			bye(1, 3, kind)
			return
		}
	}
}

type peer struct {
	as   uint32
	hold int
	id   netip.Addr
	name string
	caps []string
}

func parseOpen(b []byte) (p peer, ok bool) {
	be := binary.BigEndian
	if len(b) < 10 || len(b) != 10+int(b[9]) {
		return p, false
	}
	p.as, p.hold, p.id = uint32(be.Uint16(b[1:])), int(be.Uint16(b[3:])), netip.AddrFrom4([4]byte(b[5:9]))
	for b = b[10:]; len(b) >= 2; {
		kind, n := b[0], int(b[1])
		if n > len(b)-2 {
			return p, false
		}
		c := b[2:][:n]
		b = b[2+n:]
		for kind == 2 && len(c) >= 2 && int(c[1]) <= len(c)-2 {
			v := c[2:][:c[1]]
			p.caps = append(p.caps, fmt.Sprint(c[0]))
			switch {
			case c[0] == 65 && len(v) == 4:
				p.as = be.Uint32(v)
			case c[0] == 73 && len(v) > 1 && int(v[0]) < len(v):
				p.name = string(v[1:][:v[0]])
			}
			c = c[2+len(v):]
		}
	}
	return p, true
}

const maxPrefixes = 64 // that are kept of one update

func prefixes(b []byte) (out []string, ok bool) {
	for len(b) > 0 {
		bits := int(b[0])
		n := (bits + 7) / 8
		if bits > 32 || n > len(b)-1 {
			return nil, false
		}
		var a [4]byte
		copy(a[:], b[1:][:n])
		if len(out) < maxPrefixes {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(a), bits).String())
		}
		b = b[1+n:]
	}
	return out, true
}

func parseUpdate(b []byte) (gone, new []string, path []uint32, ok bool) {
	be := binary.BigEndian
	cut := func() []byte {
		if len(b) < 2 || int(be.Uint16(b)) > len(b)-2 {
			ok = false
			return nil
		}
		v := b[2:][:be.Uint16(b)]
		b = b[2+len(v):]
		return v
	}
	ok = true
	w := cut()
	attrs := cut()
	if !ok {
		return nil, nil, nil, false
	}
	for len(attrs) >= 3 {
		at, n := 3, int(attrs[2])
		if attrs[0]&0x10 != 0 {
			if len(attrs) < 4 {
				return nil, nil, nil, false
			}
			at, n = 4, int(be.Uint16(attrs[2:]))
		}
		if n > len(attrs)-at {
			return nil, nil, nil, false
		}
		if v := attrs[at:][:n]; attrs[1] == 2 { // segments: kind, count, numbers of four bytes, as we both offered
			for len(v) >= 2 && int(v[1])*4 <= len(v)-2 && len(path) < 64 {
				for i := range int(v[1]) {
					path = append(path, be.Uint32(v[2+4*i:]))
				}
				v = v[2+4*int(v[1]):]
			}
		}
		attrs = attrs[at+n:]
	}
	gone, ok = prefixes(w)
	if !ok {
		return nil, nil, nil, false
	}
	new, ok = prefixes(b)
	return gone, new, path, ok
}
