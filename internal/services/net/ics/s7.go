package ics

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	s7Order    = "6ES7 314-6EH04-0AB0"
	s7Type     = "CPU 314C-2 PN/DP"
	maxTPKT    = 1024
	maxPDU     = 240
	s7Firmware = "\x56\x03\x03\x0a" // V3.3.10
)

type s7 struct {
	d       svc.Deps
	sources wire.Sources[*plant]
}

// NewS7 makes the S7comm service, an S7-300 on the cooling pumps. It has no options.
func NewS7(d svc.Deps) (any, error) {
	return &s7{d: d, sources: wire.Sources[*plant]{New: newPlant}}, wire.Options(d, "s7comm")
}

// tpkt reads one frame and returns what is after its four bytes.
func tpkt(r *wire.Reader) ([]byte, error) {
	h, err := r.Next(4, 4)
	if err != nil {
		return h, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if h[0] != 3 || n < 7 || n > maxTPKT {
		return append(h, r.Rest()...), wire.ErrTooBig
	}
	b, err := r.Next(n-4, maxTPKT)
	if err == nil && int(b[0]) >= len(b) {
		err = wire.ErrTooBig
	}
	return b, err
}

func frame(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{3, 0}, uint16(len(b)+4)), b...)
}

func (s *s7) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	b, err := tpkt(r)
	if err != nil || len(b) < 7 || b[0] < 6 || b[1]&0xf0 != 0xe0 {
		wire.Payload(c.Sess, b, "not a COTP connection request")
		return
	}
	// The confirmation repeats the caller's reference and the addresses it called from and to.
	cc := []byte{0, 0xd0, b[4], b[5], 0x44, 0x31, b[6] & 0xf0}
	size := []byte{0xc0, 1, 0x0a}
	var ends []byte
	rack := ""
	for p := b[7 : int(b[0])+1]; len(p) >= 2 && int(p[1]) <= len(p)-2; p = p[2+int(p[1]):] {
		v := p[:2+int(p[1])]
		switch {
		case p[0] == 0xc0 && p[1] == 1:
			size = []byte{0xc0, 1, min(max(p[2], 7), 0x0a)}
		case (p[0] == 0xc1 || p[0] == 0xc2) && p[1] <= 32:
			ends = append(ends, v...)
			if p[0] == 0xc2 && p[1] == 2 {
				rack = fmt.Sprintf("rack %d slot %d", p[3]>>5, p[3]&31)
			}
		}
	}
	cc = append(append(cc, size...), ends[:min(len(ends), 68)]...)
	cc[0] = byte(len(cc) - 1)
	wire.Command(c.Sess, "connect", "to", rack, "tsap", ends)
	if _, err := c.Write(frame(cc)); err != nil {
		return
	}
	st := s.sources.For(c.Sess.Src.Addr())
	for ctx.Err() == nil {
		b, err := tpkt(r)
		if err != nil {
			wire.Payload(c.Sess, b, "not S7")
			return
		}
		if b[1]&0xf0 == 0x80 { // disconnect
			return
		}
		q := b[int(b[0])+1:]
		if b[1] != 0xf0 || len(q) < 10 || q[0] != 0x32 {
			wire.Payload(c.Sess, b, "not S7")
			return
		}
		a := s.answer(c.Sess, st, q)
		if a == nil {
			return
		}
		if _, err := c.Write(frame(append([]byte{2, 0xf0, 0x80}, a...))); err != nil {
			return
		}
	}
}

// reply builds an S7 message in answer to the one with reference ref.
func reply(kind byte, ref, param, data []byte) []byte {
	b := append([]byte{0x32, kind, 0, 0}, ref...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(param)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	if kind == 3 {
		b = append(b, 0, 0) // no error
	}
	return append(append(b, param...), data...)
}

func (s *s7) answer(sess *svc.Session, st *plant, q []byte) []byte {
	be := binary.BigEndian
	np, nd := int(be.Uint16(q[6:])), int(be.Uint16(q[8:]))
	if np == 0 || 10+np+nd > len(q) {
		wire.Payload(sess, q, "cut short")
		return nil
	}
	param, data, ref := q[10:10+np], q[10+np:10+np+nd], q[4:6]
	switch q[1] {
	case 7:
		return s.userdata(sess, ref, param, data)
	case 1:
	default:
		wire.Payload(sess, q, "not a request")
		return nil
	}
	switch param[0] {
	case 0xf0:
		wire.Command(sess, "setup communication", "data", param[1:])
		return reply(3, ref, []byte{0xf0, 0, 0, 1, 0, 1, 0, maxPDU}, nil)
	case 4, 5:
		return s.vars(sess, st, ref, param, data)
	case 0x28, 0x29:
		what := map[byte]string{0x28: "start", 0x29: "stop"}[param[0]]
		sess.Tag("ics-write")
		wire.Command(sess, "PLC "+what, "data", param[1:])
		return reply(3, ref, param[:1], nil)
	case 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f:
		names := []string{"request download", "download block", "download ended", "start upload", "upload", "end upload"}
		sess.Tag("ics-write")
		wire.Command(sess, names[param[0]-0x1a], "data", param[1:])
		b := reply(3, ref, param[:1], nil)
		b[10], b[11] = 0xd2, 0x41 // the block is protected
		return b
	}
	wire.Command(sess, fmt.Sprintf("function %#x", param[0]), "data", param[1:])
	b := reply(3, ref, param[:1], nil)
	b[10], b[11] = 0x81, 0x04 // not implemented
	return b
}

var areas = map[byte]string{0x81: "I", 0x82: "Q", 0x83: "M", 0x84: "DB", 0x1c: "C", 0x1d: "T"}

// vars reads or writes the variables that the parameters list.
func (s *s7) vars(sess *svc.Session, st *plant, ref, param, data []byte) []byte {
	be := binary.BigEndian
	write := param[0] == 5
	if len(param) < 2 {
		return nil
	}
	count := int(param[1])
	if count == 0 || count > 20 || len(param) != 2+12*count {
		wire.Payload(sess, param, "a list that does not add up")
		return nil
	}
	var out []byte
	for i := range count {
		p := param[2+12*i:][:12]
		n, db, area, at := int(be.Uint16(p[4:])), be.Uint16(p[6:]), p[8], (uint32(p[9])<<16|uint32(p[10])<<8|uint32(p[11]))>>3
		width := map[byte]int{1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 6: 4, 7: 4, 8: 4}[p[3]]
		size := n * width
		name := areas[area]
		if area == 0x84 {
			name = fmt.Sprintf("DB%d.DBB", db)
		}
		key := func(k int) uint32 { return uint32(area)<<24 ^ uint32(db)<<12 ^ (at + uint32(k)) }
		if write {
			sess.Tag("ics-write")
			var v []byte
			if len(data) >= 4 {
				k := int(be.Uint16(data[2:]))
				if data[1] == 4 || data[1] == 5 || data[1] == 3 { // counted in bits
					k = (k + 7) / 8
				}
				v = data[4:][:min(k, len(data)-4)]
				data = data[4+len(v)+min(k%2, len(data)-4-len(v)):]
			}
			wire.Command(sess, fmt.Sprintf("write %s%d+%d", name, at, size), "data", v)
			for k, x := range v {
				st.put(key(k), uint16(x))
			}
			out = append(out, 0xff)
			continue
		}
		wire.Command(sess, fmt.Sprintf("read %s%d+%d", name, at, size))
		if name == "" || width == 0 || size == 0 || len(out)+size+5 > maxPDU-14 {
			out = append(out, 0x05, 0, 0, 0) // no such address
			continue
		}
		if len(out)%2 == 1 {
			out = append(out, 0)
		}
		kind := byte(4)
		bits := size * 8
		if p[3] == 1 {
			kind, bits = 3, 1
		}
		out = be.AppendUint16(append(out, 0xff, kind), uint16(bits))
		for k := range size {
			v, ok := st.get(key(k))
			if !ok && at+uint32(k) < 32 {
				v = uint16(s.d.Machine.Seed.Int(fmt.Sprintf("s7/%d/%d/%d", area, db, at+uint32(k)), 200))
			}
			out = append(out, byte(v))
		}
	}
	return reply(3, ref, param[:2], out)
}

// userdata answers the requests that ask what kind of PLC this is.
func (s *s7) userdata(sess *svc.Session, ref, param, data []byte) []byte {
	be := binary.BigEndian
	if len(param) < 8 {
		wire.Payload(sess, param, "cut short")
		return nil
	}
	group, fn, seq := param[5]&15, param[6], param[7]
	head := []byte{0, 1, 0x12, 8, 0x12, 0x80 | group, fn, seq, 0, 0, 0, 0}
	if group == 7 && fn == 1 { // its clock
		wire.Command(sess, "read clock")
		bcd := func(n int) byte { return byte(n/10%10<<4 | n%10) }
		t := time.Now().UTC()
		return reply(7, ref, head, []byte{0xff, 9, 0, 10, 0, 0x19, bcd(t.Year()), bcd(int(t.Month())), bcd(t.Day()), bcd(t.Hour()), bcd(t.Minute()), bcd(t.Second()), 0, byte(t.Weekday()) + 1})
	}
	if group != 4 || fn != 1 || len(data) < 8 {
		wire.Command(sess, fmt.Sprintf("userdata %d/%d", group, fn), "data", data)
		if group == 5 { // a password, scrambled: each byte with 0x55 and the one two before it
			if len(data) >= 12 {
				p := append([]byte(nil), data[4:12]...)
				for i := 7; i >= 0; i-- {
					if p[i] ^= 0x55; i >= 2 {
						p[i] ^= data[4+i-2]
					}
				}
				if !wire.Shared.Password(s.d, sess, "s7", strings.TrimRight(string(p), " \x00"), true) {
					head[10], head[11] = 0xd6, 0x02 // it is wrong
				}
			}
			return reply(7, ref, head, []byte{0x0a, 0, 0, 0})
		}
		head[10], head[11] = 0x81, 0x04
		return reply(7, ref, head, []byte{0x0a, 0, 0, 0})
	}
	id, index := be.Uint16(data[4:]), be.Uint16(data[6:])
	wire.Command(sess, fmt.Sprintf("read SZL %#04x/%d", id, index))
	pad := func(s string, n int) string { return (s + strings.Repeat("\x00", n))[:n] }
	m := s.d.Machine
	var recs []string
	switch id {
	case 0x11:
		for _, k := range [][2]string{{"\x00\x01", "\x00\x00\x00\x04\x00\x01"}, {"\x00\x06", "\x00\x00\x00\x04\x00\x01"}, {"\x00\x07", "\x00\x00" + s7Firmware}} {
			recs = append(recs, k[0]+(s7Order + " ")[:20]+k[1])
		}
	case 0x1c:
		site, _, _ := strings.Cut(m.Domain, ".")
		for i, v := range []string{"SIMATIC 300(1)", "CRAH-PUMPS-" + strings.ToUpper(site), "Hall 1 cooling", "Original Siemens Equipment", "S C-" + strings.ToUpper(m.Seed.Hex("s7/serial", 8)) + m.Seed.Digits("s7/serial/n", 4), "", s7Type} {
			if v != "" {
				recs = append(recs, string([]byte{0, byte(i + 1)})+pad(v, 32))
			}
		}
	default:
		head[10], head[11] = 0xd4, 0x01 // no such list
		return reply(7, ref, head, []byte{0x0a, 0, 0, 0})
	}
	b := be.AppendUint16(be.AppendUint16(nil, id), index)
	b = be.AppendUint16(be.AppendUint16(b, uint16(len(recs[0]))), uint16(len(recs)))
	b = append(b, strings.Join(recs, "")...)
	return reply(7, ref, head, append(be.AppendUint16([]byte{0xff, 9}, uint16(len(b))), b...))
}
