// Package proxy is a pretend SOCKS server and a pretend Squid. Each records where it was asked to go, and goes nowhere:
// something in this process answers for the other side.
package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	svc.Register("socks5", NewSOCKS)
	svc.Register("http-proxy", NewHTTP)
}

type socks struct {
	d      svc.Deps
	answer bool
}

// NewSOCKS makes the SOCKS service, which speaks versions 4, 4a and 5. With the option "targets" set to "refuse", every
// connection it is asked for fails.
func NewSOCKS(d svc.Deps) (any, error) {
	a, err := answers(d, "socks5")
	return &socks{d, a}, err
}

func (s *socks) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer r.Release()
	h, err := r.Peek(2)
	if err != nil {
		wire.Payload(c.Sess, r.Rest(), "too short")
		return
	}
	ok := false
	switch h[0] {
	case 5:
		ok = s.socks5(ctx, c, r)
	case 4:
		ok = s.socks4(ctx, c, r)
	}
	if !ok {
		wire.Payload(c.Sess, r.Rest(), "not SOCKS")
	}
}

var verbs = map[byte]string{1: "connect", 2: "bind", 3: "udp associate"}

func (s *socks) socks5(ctx context.Context, c *svc.Conn, r *wire.Reader) bool {
	h, err := r.Next(2, 2)
	if err != nil {
		return false
	}
	methods, err := r.Next(int(h[1]), 255)
	if err != nil {
		return false
	}
	wire.Note(c.Sess, "client.hello", "protocol", "SOCKS5", "methods", methods)
	switch {
	case slices.Contains(methods, 2): // a password is worth asking for whenever it is offered
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return true
		}
		h, err := r.Next(2, 2)
		if err != nil || h[0] != 1 {
			return err != nil
		}
		user, err := r.Next(int(h[1]), 255)
		if err != nil {
			return false
		}
		n, err := r.Next(1, 1)
		if err != nil {
			return false
		}
		pw, err := r.Next(int(n[0]), 255)
		if err != nil {
			return false
		}
		if !wire.Shared.Password(s.d, c.Sess, string(user), string(pw), wire.Known(s.d, c.Sess, string(user)), "method", "SOCKS5") {
			_, _ = c.Write([]byte{1, 1})
			return true
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return true
		}
	case slices.Contains(methods, 0):
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return true
		}
	default:
		_, _ = c.Write([]byte{5, 0xff})
		return true
	}
	q, err := r.Next(4, 4)
	if err != nil {
		return len(q) == 0 // they only wanted to know whether we would let them in
	}
	host := ""
	switch q[3] {
	case 1, 4:
		b, err := r.Next(map[byte]int{1: 4, 4: 16}[q[3]], 16)
		if err != nil {
			return false
		}
		a, _ := netip.AddrFromSlice(b)
		host = a.String()
	case 3:
		n, err := r.Next(1, 1)
		if err != nil {
			return false
		}
		b, err := r.Next(int(n[0]), 255)
		if err != nil {
			return false
		}
		host = string(b)
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return false
	}
	p, err := r.Next(2, 2)
	if err != nil {
		return false
	}
	to := forward(c, host, p, "SOCKS5 "+verbs[q[1]])
	fail := func(code byte) bool { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}); return true }
	switch {
	case verbs[q[1]] == "":
		return fail(7)
	case q[1] != 1 || !s.answer:
		return fail(5)
	}
	nc, err := dial(ctx, s.d, c, host, to)
	switch {
	case err == nil:
	case errors.Is(err, syscall.ECONNREFUSED):
		return fail(5)
	default: // no such name, no way there, or no answer
		return fail(4)
	}
	if _, err := c.Write(s.from([]byte{5, 0, 0, 1})); err != nil {
		_ = nc.Close()
		return true
	}
	join(c, r, nc)
	return true
}

// from adds the address that a connection would have been made from.
func (s *socks) from(b []byte) []byte {
	a := s.d.Machine.PrivateIP.As4()
	return binary.BigEndian.AppendUint16(append(b, a[:]...), uint16(32768+rand.IntN(28000))) //nolint:gosec // only looks
}

func forward(c *svc.Conn, host string, port []byte, via string) uint16 {
	c.Sess.Tag("proxy")
	p := binary.BigEndian.Uint16(port)
	wire.Forward(c.Sess, net.JoinHostPort(host, strconv.Itoa(int(p))), via)
	return p
}

func (s *socks) socks4(ctx context.Context, c *svc.Conn, r *wire.Reader) bool {
	q, err := r.Next(8, 8)
	if err != nil {
		return false
	}
	text := func() (string, bool) {
		b, err := r.ReadSlice(0)
		if err != nil || len(b) > 256 {
			return "", false
		}
		return string(b[:len(b)-1]), true
	}
	user, ok := text()
	if !ok {
		return false
	}
	host := netip.AddrFrom4([4]byte(q[4:])).String()
	if q[4]|q[5]|q[6] == 0 && q[7] != 0 { // 4a: the name follows
		if host, ok = text(); !ok {
			return false
		}
	}
	if user != "" {
		wire.Login(c.Sess, user, "", true, "method", "SOCKS4")
	}
	to := forward(c, host, q[2:4], "SOCKS4 "+verbs[q[1]])
	var nc net.Conn
	if q[1] == 1 && s.answer {
		nc, _ = dial(ctx, s.d, c, host, to)
	}
	if nc == nil {
		_, _ = c.Write([]byte{0, 0x5b, 0, 0, 0, 0, 0, 0})
		return true
	}
	if _, err := c.Write([]byte{0, 0x5a, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = nc.Close()
		return true
	}
	join(c, r, nc)
	return true
}
