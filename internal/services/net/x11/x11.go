// Package x11 is a pretend X server without access control. On its display is a terminal of root's, in which whoever
// connects can type and read, as the published attacks on open displays do.
package x11

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("x11", New) }

type service struct {
	d     svc.Deps
	desks *wire.Sources[*desk]
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	return &service{d, wire.SourcesOf(d, "x11", func(q *wire.Quota) *desk { return newDesk(d.Machine.Hostname, q) })}, wire.Options(d, "x11")
}

const (
	maxRequest = 256 << 10 // of a request, this much is looked at
	longest    = 16 << 20  // what the server says that a request may be
	linger     = 20 * time.Second
)

// client is one connection.
type client struct {
	d     svc.Deps
	c     *svc.Conn
	desk  *desk
	order binary.ByteOrder
	seq   uint16
	bad   error // of writing
	held  [32]byte
	caps  bool
	keys  map[byte][2]uint32 // what this client has put on the keyboard
	own   map[uint32][4]uint16
	term  *term
	seen  map[string]bool // which things have been recorded
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	h, err := r.Next(12, 12)
	if err != nil || h[0] != 'l' && h[0] != 'B' {
		wire.Payload(c.Sess, append(h, r.Rest()...), "not X11")
		return
	}
	var src netip.Addr
	if c.Sess.Src.IsValid() {
		src = c.Sess.Src.Addr()
	}
	x := &client{d: s.d, c: c, desk: s.desks.For(src), order: binary.LittleEndian, keys: map[byte][2]uint32{}, own: map[uint32][4]uint16{}, seen: map[string]bool{}}
	if h[0] == 'B' {
		x.order = binary.BigEndian
	}
	n, k := int(x.order.Uint16(h[6:])), int(x.order.Uint16(h[8:]))
	auth, err := r.Next(pad(n)+pad(k), 1024)
	if err != nil {
		wire.Payload(c.Sess, append(h, auth...), "cut short")
		return
	}
	more := []any{"version", x.order.Uint16(h[2:])}
	if n+k > 0 {
		more = append(more, "auth", string(auth[:n]), "cookie", auth[pad(n):][:k])
	}
	wire.Command(c.Sess, "connect", more...)
	if _, err := c.Write(x.setup()); err != nil {
		return
	}
	defer x.end()
	big := false
	for x.bad == nil && ctx.Err() == nil {
		h, err := r.Next(4, 4)
		if err != nil {
			return
		}
		op, arg, size := h[0], h[1], int64(x.order.Uint16(h[2:]))*4-4
		if size < 0 && big {
			if h, err = r.Next(4, 4); err != nil {
				return
			}
			size = int64(x.order.Uint32(h))*4 - 8
		}
		x.seq++
		if size < 0 || size > longest {
			x.fail(badLength, 0, op, 0)
			return
		}
		b, err := r.Next(int(min(size, maxRequest)), maxRequest)
		if err != nil || r.Skip(size-int64(len(b))) != nil {
			return
		}
		big = big || op == bigRequests && arg == 0
		x.do(ctx, op, arg, b)
	}
}

func pad(n int) int { return (n + 3) &^ 3 }

// end lets what was typed run, though whoever typed it has gone: most do not wait to see what comes of it.
func (x *client) end() {
	if x.term == nil {
		return
	}
	x.term.in.close()
	select {
	case <-x.term.done:
	case <-time.After(linger):
	}
	x.term.stop()
	<-x.term.done
}

// pack is a piece of a message, in the client's byte order. Strings are padded.
func (x *client) pack(v ...any) []byte {
	var b []byte
	for _, v := range v {
		switch v := v.(type) {
		case byte:
			b = append(b, v)
		case bool:
			b = append(b, map[bool]byte{true: 1}[v])
		case uint16:
			b = append(b, 0, 0)
			x.order.PutUint16(b[len(b)-2:], v)
		case uint32:
			b = append(b, 0, 0, 0, 0)
			x.order.PutUint32(b[len(b)-4:], v)
		case int: // so many empty bytes
			b = append(b, make([]byte, v)...)
		case string:
			b = append(append(b, v...), make([]byte, pad(len(v))-len(v))...)
		case []byte:
			b = append(b, v...)
		}
	}
	return b
}

// The display. A machine with a graphics card for a screen shows the size that its board makes up for itself.
const (
	wide, high   = 1024, 768
	root         = uint32(0x50a)
	colours      = uint32(0x20)
	visual       = uint32(0x21)
	outer, inner = uint32(0x20000c), uint32(0x200012) // root's terminal, and what it draws in
	base, mask   = uint32(0x400000), uint32(0x1fffff)
)

func (x *client) setup() []byte {
	const vendor = "The X.Org Foundation"
	b := x.pack(uint32(12101011), base, mask, uint32(256), uint16(len(vendor)), uint16(65535), byte(1), byte(6), byte(0), byte(0), byte(32), byte(32), byte(8), byte(255), 4, vendor)
	for _, f := range [][3]byte{{1, 1, 32}, {4, 8, 32}, {8, 8, 32}, {16, 16, 32}, {24, 32, 32}, {32, 32, 32}} {
		b = append(b, x.pack(f[:], 5)...)
	}
	b = append(b, x.pack(root, colours, uint32(0xffffff), uint32(0), uint32(0), uint16(wide), uint16(high), uint16(260), uint16(195), uint16(1), uint16(1), visual, byte(1), false, byte(24), byte(6))...)
	of := func(id uint32, class byte) []byte {
		return x.pack(id, class, byte(8), uint16(256), uint32(0xff0000), uint32(0xff00), uint32(0xff), 4)
	}
	b = append(b, x.pack(byte(24), byte(0), uint16(2), 4, of(visual, 4), of(visual+1, 5))...)
	for _, d := range []byte{1, 4, 8, 16} {
		b = append(b, x.pack(d, 7)...)
	}
	b = append(b, x.pack(byte(32), byte(0), uint16(1), 4, of(0x40, 4))...)
	return append(x.pack(true, byte(0), uint16(11), uint16(0), uint16(len(b)/4)), b...)
}
