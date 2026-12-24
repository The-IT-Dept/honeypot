// Package proxy is a pretend SOCKS server and a pretend Squid. Each records where it was asked to go, and goes nowhere.
package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	svc.Register("socks5", NewSOCKS)
	svc.Register("http-proxy", NewHTTP)
}

type socks struct{}

// NewSOCKS makes the SOCKS service, which speaks versions 4, 4a and 5. It has no options.
func NewSOCKS(d svc.Deps) (any, error) { return socks{}, wire.Options(d, "socks5") }

func (socks) Serve(_ context.Context, c *svc.Conn) {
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
		ok = socks5(c, r)
	case 4:
		ok = socks4(c, r)
	}
	if !ok {
		wire.Payload(c.Sess, r.Rest(), "not SOCKS")
	}
}

var verbs = map[byte]string{1: "connect", 2: "bind", 3: "udp associate"}

func socks5(c *svc.Conn, r *wire.Reader) bool {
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
		wire.Login(c.Sess, string(user), string(pw), true)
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
	forward(c, host, p, "SOCKS5 "+verbs[q[1]])
	code := byte(5) // connection refused
	if verbs[q[1]] == "" {
		code = 7
	}
	_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return true
}

func forward(c *svc.Conn, host string, port []byte, via string) {
	c.Sess.Tag("proxy")
	wire.Forward(c.Sess, net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), via)
}

func socks4(c *svc.Conn, r *wire.Reader) bool {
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
	forward(c, host, q[2:4], "SOCKS4 "+verbs[q[1]])
	_, _ = c.Write([]byte{0, 0x5b, 0, 0, 0, 0, 0, 0})
	return true
}
