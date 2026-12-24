// Package x11 is a pretend X server that lets nobody in.
package x11

import (
	"context"
	"encoding/binary"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("x11", New) }

type service struct{}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) { return service{}, wire.Options(d, "x11") }

func (service) Serve(_ context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	h, err := r.Next(12, 12)
	if err != nil || h[0] != 'l' && h[0] != 'B' {
		wire.Payload(c.Sess, append(h, r.Rest()...), "not X11")
		return
	}
	var order binary.ByteOrder = binary.LittleEndian
	if h[0] == 'B' {
		order = binary.BigEndian
	}
	pad := func(n int) int { return (n + 3) &^ 3 }
	n, k := int(order.Uint16(h[6:])), int(order.Uint16(h[8:]))
	auth, err := r.Next(pad(n)+pad(k), 1024)
	if err != nil {
		wire.Payload(c.Sess, append(h, auth...), "cut short")
		return
	}
	more := []any{"version", order.Uint16(h[2:])}
	if n+k > 0 {
		more = append(more, "auth", string(auth[:n]), "cookie", auth[pad(n):][:k])
	}
	wire.Command(c.Sess, "connect", more...)
	const why = "No protocol specified\n"
	b := []byte{0, byte(len(why)), 0, 0, 0, 0, 0, 0}
	order.PutUint16(b[2:], 11)
	order.PutUint16(b[6:], uint16(pad(len(why))/4))
	_, _ = c.Write(append(append(b, why...), 0, 0))
}
