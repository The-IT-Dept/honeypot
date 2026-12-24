// Package ics is the plant that keeps the pretend machine room cool: a Modbus controller on the air handlers and a
// Siemens PLC on the pumps. Both take orders, remember them for whoever gave them, and move nothing.
package ics

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() {
	svc.Register("modbus", NewModbus)
	svc.Register("s7comm", NewS7)
}

// plant is what one source has set: values by address, of coils and of registers.
type plant struct {
	mu  sync.Mutex
	set map[uint32]uint16
}

const maxSet = 4096

func (p *plant) put(at uint32, v uint16) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.set[at]; ok || len(p.set) < maxSet {
		p.set[at] = v
	}
}

func (p *plant) get(at uint32) (uint16, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.set[at]
	return v, ok
}

func newPlant(*wire.Quota) *plant { return &plant{set: map[uint32]uint16{}} }

type modbus struct {
	d       svc.Deps
	sources wire.Sources[*plant]
}

// NewModbus makes the Modbus/TCP service. It has no options.
func NewModbus(d svc.Deps) (any, error) {
	return &modbus{d: d, sources: wire.Sources[*plant]{New: newPlant}}, wire.Options(d, "modbus")
}

func (s *modbus) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	st := s.sources.For(c.Sess.Src.Addr())
	for ctx.Err() == nil {
		h, err := r.Next(7, 7)
		if err != nil {
			wire.Payload(c.Sess, h, "too short")
			return
		}
		n := int(binary.BigEndian.Uint16(h[4:]))
		if h[2]|h[3] != 0 || n < 2 || n > 254 {
			wire.Payload(c.Sess, append(h, r.Rest()...), "not Modbus")
			return
		}
		q, err := r.Next(n-1, 254)
		if err != nil {
			wire.Payload(c.Sess, append(h, q...), "cut short")
			return
		}
		a := s.answer(c.Sess, st, h[6], q)
		out := binary.BigEndian.AppendUint16(append([]byte(nil), h[:4]...), uint16(len(a)+1))
		if _, err := c.Write(append(append(out, h[6]), a...)); err != nil {
			return
		}
	}
}

// Coils are kept apart from registers in a plant by this bit.
const coil = 1 << 16

// register is what a holding or input register reads: the first few mean something.
func (s *modbus) register(st *plant, at uint16) uint16 {
	if v, ok := st.get(uint32(at)); ok {
		return v
	}
	g := telemetry.Read(s.d.Machine, time.Now())
	heat, watts := 0, 0.0
	for _, x := range g {
		heat, watts = heat+x.TempC, watts+x.PowerW
	}
	mean := heat / len(g)
	switch at {
	case 0: // tenths of a degree
		return uint16(175 + mean/4)
	case 1:
		return uint16(240 + mean*10/6)
	case 2:
		return 180
	case 3: // tenths of a per cent
		return uint16(442 + mean%7)
	case 4:
		return uint16(400 + mean*5)
	case 5: // watts of heat, in hundreds
		return uint16(watts / 100)
	case 6, 7: // hours run, high word first
		return uint16(uint32(s.d.Machine.Uptime(time.Now()).Hours()+9000) >> (16 * (7 - at)))
	}
	if at < 128 && at%4 == 0 {
		return uint16(s.d.Machine.Seed.Int(fmt.Sprintf("modbus/%d", at), 1000))
	}
	return 0
}

func (s *modbus) coil(st *plant, at uint16) bool {
	if v, ok := st.get(coil | uint32(at)); ok {
		return v != 0
	}
	return at < 6 && at != 4 // fans and pumps on, no alarm
}

const (
	badFunction = 1
	badAddress  = 2
	badValue    = 3
)

func (s *modbus) answer(sess *svc.Session, st *plant, unit byte, q []byte) []byte {
	fc := q[0]
	no := func(code byte) []byte { return []byte{fc | 0x80, code} }
	say := func(what string, more ...any) {
		wire.Command(sess, what, append(more, "unit", unit, "function", fc)...)
	}
	be := binary.BigEndian
	var at, n uint16
	if len(q) >= 5 {
		at, n = be.Uint16(q[1:]), be.Uint16(q[3:])
	}
	switch fc {
	case 1, 2, 3, 4:
		kind, most := "registers", uint16(125)
		if fc < 3 {
			kind, most = "coils", 2000
		}
		say(fmt.Sprintf("read %s %d+%d", kind, at, n))
		if len(q) != 5 || n == 0 || n > most {
			return no(badValue)
		}
		if int(at)+int(n) > 1<<16 {
			return no(badAddress)
		}
		if fc < 3 {
			b := make([]byte, (n+7)/8)
			for i := range n {
				if s.coil(st, at+i) {
					b[i/8] |= 1 << (i % 8)
				}
			}
			return append([]byte{fc, byte(len(b))}, b...)
		}
		b := []byte{fc, byte(2 * n)}
		for i := range n {
			b = be.AppendUint16(b, s.register(st, at+i))
		}
		return b
	case 5, 6:
		if len(q) != 5 {
			return no(badValue)
		}
		sess.Tag("ics-write")
		if fc == 5 {
			say(fmt.Sprintf("write coil %d = %t", at, n != 0))
			if n != 0 && n != 0xff00 {
				return no(badValue)
			}
			st.put(coil|uint32(at), n)
		} else {
			say(fmt.Sprintf("write register %d = %d", at, n))
			st.put(uint32(at), n)
		}
		return q
	case 15, 16:
		size := 2 * int(n)
		if fc == 15 {
			size = (int(n) + 7) / 8
		}
		sess.Tag("ics-write")
		say(fmt.Sprintf("write %s %d+%d", map[byte]string{15: "coils", 16: "registers"}[fc], at, n), "data", q[min(6, len(q)):])
		if len(q) < 6 || n == 0 || int(q[5]) != size || len(q) != 6+size || int(at)+int(n) > 1<<16 {
			return no(badValue)
		}
		for i := range n {
			if fc == 15 {
				st.put(coil|uint32(at+i), uint16(q[6+i/8]>>(i%8)&1))
			} else {
				st.put(uint32(at+i), be.Uint16(q[6+2*i:]))
			}
		}
		return q[:5]
	case 8:
		say("diagnostics")
		return q
	case 17:
		say("report server ID")
		return []byte{fc, 6, 1, 0xff, 'M', '2', '2', '1'}
	case 43:
		if len(q) != 4 || q[1] != 14 {
			say("encapsulated interface", "data", q[1:])
			return no(badFunction)
		}
		say("read device identification", "level", q[2])
		b := []byte{fc, 14, q[2], 1, 0, 0, 3}
		for i, v := range []string{"Schneider Electric", "TM221CE40R", "V1.10.2.2"} {
			b = append(append(b, byte(i), byte(len(v))), v...)
		}
		return b
	}
	say(fmt.Sprintf("function %d", fc), "data", q[1:])
	return no(badFunction)
}
