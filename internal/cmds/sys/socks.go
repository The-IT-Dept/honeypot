package sys

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// SOCKS, between the visitor's own programs: ssh -D speaks one half of it, and curl and nc the other. What ssh is asked
// for goes over its connection, as with -L.

const (
	socksPort = 1080             // where a client looks for a proxy that has no port
	socksWait = 20 * time.Second // for a client to say what it wants
	proxyWait = 5 * time.Minute  // for a proxy to answer, as curl has it
)

// Why throughSocks failed, in words that others than curl have to replace.
const (
	socksClosed = "connection to proxy closed"
	socksSilent = "timed out"
)

// socksOf is the proxy that curl goes through, if that is one for any protocol: from its own options or among those that
// proxyFor knows.
func socksOf(p *shell.Proc, o *opts, u *url.URL) *url.URL {
	given := proxyGiven(p, o.get("x", ""), u)
	for _, k := range []string{"socks5-hostname", "socks5", "socks4a", "socks4"} {
		if o.has(k) {
			given = pick(k == "socks5-hostname", "socks5h", k) + "://" + o.get(k, "")
		}
	}
	if !strings.HasPrefix(strings.ToLower(given), "socks") {
		return nil
	}
	x, port, err := parseURL(given)
	if err != nil {
		return nil
	}
	x.Host = net.JoinHostPort(x.Hostname(), strconv.Itoa(pick(x.Port() == "", socksPort, port)))
	return x
}

// proxy is the one that r goes through, of either kind.
func (r request) proxy() *url.URL {
	if r.socks != nil {
		return r.socks
	}
	return r.via
}

// throughSocks asks the proxy at the other end of c for a way to a host, and waits for limit, or as long as curl if that is
// 0. why is what curl says when it does not get one.
func throughSocks(ctx context.Context, p *shell.Proc, c net.Conn, via *url.URL, host string, at netip.Addr, port int, limit time.Duration) (why string) {
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	end := time.Now().Add(pick(limit > 0, limit, proxyWait))
	_ = c.SetDeadline(end)
	defer shell.Idle(ctx)()
	defer func() {
		_ = c.SetDeadline(time.Time{})
		if why == socksClosed && !time.Now().Before(end) {
			why = socksSilent
		}
	}()
	send := func(b []byte) { p.Sess.Go(func() { _, _ = c.Write(b) }) }
	name := host
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		at, name = a, ""
	} else if !strings.HasSuffix(via.Scheme, "h") && !strings.HasSuffix(via.Scheme, "a") { // it looks the name up itself
		if name = ""; !at.IsValid() {
			return fmt.Sprintf("Failed to resolve \"%s\" for %s connect.", host, strings.ToUpper(via.Scheme[:6]))
		}
	}
	n := uint16(port) //nolint:gosec // that of a URL
	if strings.HasPrefix(via.Scheme, "socks4") {
		b := binary.BigEndian.AppendUint16([]byte{4, 1}, n)
		if name == "" && at.Is4() {
			b = append(append(b, at.AsSlice()...), 0)
		} else {
			b = append(append(append(b, 0, 0, 0, 1, 0), name...), 0)
		}
		send(b)
		r := make([]byte, 8)
		if _, err := io.ReadFull(c, r); err != nil {
			return socksClosed
		}
		if r[0] != 0 {
			return "SOCKS4 reply has wrong version, version should be 0."
		}
		if r[1] != 90 {
			return fmt.Sprintf("[SOCKS] cannot complete SOCKS4 connection to %s:%d. (%d), request rejected or failed.", pick(name == "", at.String(), host), port, r[1])
		}
		return ""
	}
	pass, secret := via.User.Password()
	send(pick(secret, []byte{5, 2, 0, 2}, []byte{5, 1, 0}))
	r := make([]byte, 256+8)
	if _, err := io.ReadFull(c, r[:2]); err != nil {
		return socksClosed
	}
	switch {
	case r[0] != 5:
		return "Received invalid version in initial SOCKS5 response."
	case r[1] == 2 && secret:
		user := clip(via.User.Username(), 255)
		pass = clip(pass, 255)
		send(append(append(append([]byte{1, byte(len(user))}, user...), byte(len(pass))), pass...))
		if _, err := io.ReadFull(c, r[:2]); err != nil {
			return socksClosed
		}
		if r[1] != 0 {
			return fmt.Sprintf("User was rejected by the SOCKS5 server (%d %d).", r[0], r[1])
		}
	case r[1] != 0:
		return "No authentication method was acceptable."
	}
	b := []byte{5, 1, 0}
	switch {
	case name != "":
		b = append(append(b, 3, byte(len(clip(name, 255)))), clip(name, 255)...)
	case at.Is4():
		b = append(append(b, 1), at.AsSlice()...)
	default:
		b = append(append(b, 4), at.AsSlice()...)
	}
	send(binary.BigEndian.AppendUint16(b, n))
	if _, err := io.ReadFull(c, r[:5]); err != nil {
		return socksClosed
	}
	if r[1] != 0 {
		return fmt.Sprintf("cannot complete SOCKS5 connection to %s. (%d)", pick(name == "", at.String(), host), r[1])
	}
	left := map[byte]int{1: 4 + 2 - 1, 3: int(r[4]) + 2, 4: 16 + 2 - 1}[r[3]]
	if _, err := io.ReadFull(c, r[:left]); err != nil || left == 0 {
		return socksClosed
	}
	return ""
}

// socksAsked reads what a client of ssh -D wants, and agrees to it before it has tried, as ssh does.
func socksAsked(c net.Conn) (to string, ok bool) {
	_ = c.SetDeadline(time.Now().Add(socksWait))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	r := make([]byte, 256)
	read := func(n int) []byte {
		if _, err := io.ReadFull(c, r[:n]); err != nil {
			return nil
		}
		return r[:n]
	}
	word := func() (s string, ok bool) { // up to a zero
		for len(s) < 255 {
			b := read(1)
			if b == nil || b[0] == 0 {
				return s, b != nil
			}
			s += string(b)
		}
		return "", false
	}
	b := read(2)
	if b == nil {
		return "", false
	}
	version, second := b[0], b[1]
	host := ""
	port := uint16(0)
	switch version {
	case 4:
		b := read(6)
		if second != 1 || b == nil {
			return "", false
		}
		port = binary.BigEndian.Uint16(b)
		a := netip.AddrFrom4([4]byte(b[2:]))
		host = a.String()
		if _, ok := word(); !ok {
			return "", false
		}
		if x := a.As4(); x[0]|x[1]|x[2] == 0 && x[3] != 0 { // the name comes after
			if host, ok = word(); !ok {
				return "", false
			}
		}
		_, err := c.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0})
		return net.JoinHostPort(host, strconv.Itoa(int(port))), err == nil
	case 5:
		if n := int(second); n == 0 || !strings.Contains(string(read(n)), "\x00") { // it asks for no password
			return "", false
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return "", false
		}
		b := read(4)
		if b == nil || b[1] != 1 {
			return "", false
		}
		n := map[byte]int{1: 4, 4: 16}[b[3]]
		if b[3] == 3 {
			if b = read(1); b == nil {
				return "", false
			}
			if b = read(int(b[0])); b == nil {
				return "", false
			}
			host = string(b)
		} else if a, ok := netip.AddrFromSlice(read(max(n, 1))); ok {
			host = a.String()
		}
		b = read(2)
		if host == "" || b == nil {
			return "", false
		}
		port = binary.BigEndian.Uint16(b)
		_, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		return net.JoinHostPort(host, strconv.Itoa(int(port))), err == nil
	}
	return "", false
}
