// Package wire is what the hand-written protocols share: reading frames without trusting a length, logging credentials
// the same way everywhere, moving to TLS, and keeping a little state for each source within a common limit.
package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/taken"
)

// ErrTooBig means a client announced or sent more than the protocol, or our patience, allows.
var ErrTooBig = errors.New("wire: message too big")

// maxHeld is what connections that no memory is accounted for may hold together in large messages: those inside TLS. The
// others are charged to their source. A client past either is cut off.
const maxHeld = 64 << 20

// small messages are not counted against maxHeld.
const small = 16 << 10

var held atomic.Int64

// Reader reads frames and lines. Release it after each message, and when done.
type Reader struct {
	*bufio.Reader
	mine int64
	hold *budget.Hold
}

// NewReader reads from r.
func NewReader(r io.Reader) *Reader {
	n := &Reader{Reader: bufio.NewReaderSize(r, 4096)}
	if c, ok := r.(*svc.Conn); ok {
		n.hold = c.Hold
	}
	return n
}

func (r *Reader) charge(n int) bool {
	if r.hold != nil {
		if r.hold.Charge(int64(n)) != nil {
			return false
		}
	} else if held.Add(int64(n)) > maxHeld {
		held.Add(int64(-n))
		return false
	}
	r.mine += int64(n)
	return true
}

// Release gives back what the messages read so far were charged.
func (r *Reader) Release() {
	if r.hold != nil {
		r.hold.Release(r.mine)
	} else {
		held.Add(-r.mine)
	}
	r.mine = 0
}

// Next reads exactly n bytes, refusing more than limit. Memory grows only as the bytes arrive, so a claimed length costs
// nothing.
func (r *Reader) Next(n, limit int) ([]byte, error) {
	if n < 0 || n > limit {
		return nil, ErrTooBig
	}
	b := make([]byte, 0, min(n, small))
	for len(b) < n {
		if len(b) == cap(b) {
			grow := min(cap(b), n-cap(b))
			if !r.charge(grow) {
				return nil, ErrTooBig
			}
			b = append(make([]byte, 0, cap(b)+grow), b...)
		}
		k, err := io.ReadFull(r.Reader, b[len(b):cap(b)])
		b = b[:len(b)+k]
		if err != nil {
			return b, err
		}
	}
	return b, nil
}

// Line reads up to a line feed and returns the line without its ending. More than limit bytes is ErrTooBig, with what was
// read; the rest of that line is still to come.
func (r *Reader) Line(limit int) (string, error) {
	var l []byte
	for {
		b, err := r.ReadSlice('\n')
		if len(l)+len(b) > limit+2 {
			return string(append(l, b...)[:limit]), ErrTooBig
		}
		l = append(l, b...)
		if err == nil {
			return string(bytes.TrimSuffix(l[:len(l)-1], []byte("\r"))), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return string(l), err
		}
	}
}

// Dot reads a mail message up to the line that holds only a full stop, taking off the stops that were added. Only CRLF
// ends a line. When the message is longer than limit the rest is thrown away and the error is ErrTooBig.
func (r *Reader) Dot(limit int) ([]byte, error) {
	var msg []byte
	big, start := false, true // whether this is the start of a line
	for {
		b, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return msg, err
		}
		if start {
			if string(b) == ".\r\n" {
				if big {
					return nil, ErrTooBig
				}
				return msg, nil
			}
			if b[0] == '.' {
				b = b[1:]
			}
		}
		start = err == nil && bytes.HasSuffix(b, []byte("\r\n"))
		if big = big || len(msg)+len(b) > limit; big {
			msg = nil
			continue
		}
		if len(msg)+len(b) > cap(msg) {
			grow := max(cap(msg), small)
			if !r.charge(grow) {
				big, msg = true, nil
				continue
			}
			msg = append(make([]byte, 0, cap(msg)+grow), msg...)
		}
		msg = append(msg, b...)
	}
}

// Skip discards n bytes.
func (r *Reader) Skip(n int64) error { _, err := io.CopyN(io.Discard, r.Reader, n); return err }

// Login records a credential. more are names and values for Data.
func Login(s *svc.Session, user, password string, accepted bool, more ...any) {
	s.Log(event.Event{Kind: event.Login, User: user, Password: password, Data: data(more, "accepted", accepted)})
}

func data(kv []any, more ...any) map[string]any {
	kv = append(slices.Clone(more), kv...)
	d := make(map[string]any, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		d[fmt.Sprint(kv[i])] = kv[i+1]
	}
	return d
}

// Command records a protocol command.
func Command(s *svc.Session, cmd string, more ...any) {
	s.Log(event.Event{Kind: event.Command, Command: cmd, Data: data(more)})
}

// Note records an event of the service's own kind.
func Note(s *svc.Session, k event.Kind, more ...any) { s.Log(event.Event{Kind: k, Data: data(more)}) }

// Dumped records that somebody has read all of a table, or of a database. how is what they did it with.
func Dumped(s *svc.Session, name, how string, size int) {
	s.Took(taken.Part{Path: "database " + name, Size: int64(size), N: int64(size), How: how})
}

// Forward records a request to connect to somewhere else. It is never made.
func Forward(s *svc.Session, target, via string, more ...any) {
	s.Log(event.Event{Kind: event.Forward, Data: data(more, "target", target, "via", via)})
}

// Payload records bytes that are not the service's protocol.
func Payload(s *svc.Session, b []byte, why string) {
	if len(b) == 0 {
		return
	}
	d := map[string]any{"raw": b[:min(len(b), 4096)]}
	if why != "" {
		d["reason"] = why
	}
	if g := Guess(b); g != "" {
		d["looks_like"] = g
	}
	s.Log(event.Event{Kind: event.Payload, Size: int64(len(b)), Data: d})
}

// evidence is how big a value has to be to be kept for its own sake.
const evidence = 64 << 10

// Keep puts a big value that a client stores in the quarantine. It comes before anything that can refuse to store it.
func Keep(d svc.Deps, s *svc.Session, v, where string) {
	if len(v) <= evidence || d.Quarantine == nil {
		return
	}
	sum, saved := d.Quarantine.Put([]byte(v))
	s.Log(event.Event{Kind: event.Payload, SHA256: sum, Size: int64(len(v)), Data: map[string]any{"via": where, "saved": saved, "raw": []byte(v[:256])}})
}

// Rest is what has arrived and not been read, for a payload that did not parse.
func (r *Reader) Rest() []byte { b, _ := r.Peek(r.Buffered()); return bytes.Clone(b) }

// Guess names the protocol that starts with b, or returns "".
func Guess(b []byte) string {
	s := string(b[:min(len(b), 512)])
	has := func(p ...string) bool {
		return slices.ContainsFunc(p, func(p string) bool { return strings.HasPrefix(s, p) })
	}
	first, _, _ := strings.Cut(s, "\n")
	switch {
	case has("\x16\x03"):
		return "tls"
	case strings.Contains(first, " HTTP/1.") || has("GET ", "POST ", "HEAD ", "PRI * HTTP/2"):
		return "http"
	case strings.Contains(first, " RTSP/1."):
		return "rtsp"
	case strings.Contains(first, " SIP/2.0"):
		return "sip"
	case has("SSH-"):
		return "ssh"
	case len(b) >= 6 && has("\x03\x00") && b[5]&0xf0 == 0xe0:
		return "rdp"
	case len(b) >= 8 && (string(b[4:8]) == "\xffSMB" || string(b[4:8]) == "\xfeSMB"):
		return "smb"
	case has("*1\r\n", "*2\r\n", "*3\r\n", "PING\r\n", "INFO\r\n"):
		return "redis"
	case strings.Contains(s, `"mining.`) || strings.Contains(s, `"eth_submitLogin"`) || strings.Contains(s, `"login"`) && strings.Contains(s, `"params"`):
		return "stratum"
	case has("{") && strings.Contains(s, `"method"`):
		return "json-rpc"
	case has("CNXN"):
		return "adb"
	case has("JDWP-Handshake"):
		return "jdwp"
	case has("MGLNDD_"):
		return "magellan"
	case has("LEAKIX"):
		return "leakix"
	case has(".NET\x01"):
		return "dotnet-remoting"
	case has("JRMI"):
		return "java-rmi"
	case has("GIOP\x01"):
		return "corba"
	case has("t3 "):
		return "t3"
	case has("\x12\x34"):
		return "ajp"
	case len(b) >= 8 && b[0] == 1 && b[1] > 0 && b[1] <= 11 && b[7] == 0 && (b[1] == 9 || b[1] == 1 && b[4] == 0 && b[5] == 8):
		return "fastcgi" // it begins with a request, or asks what the server can do
	case len(b) >= 3 && b[0] == 5 && int(b[1]) == len(b)-2 && b[1] > 0:
		return "socks5"
	case len(b) >= 9 && b[0] == 4 && (b[1] == 1 || b[1] == 2) && b[len(b)-1] == 0:
		return "socks4"
	}
	return ""
}

// Sleep waits, and reports false if ctx ended first.
func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Linger ends a conversation politely: it says there is no more, then reads what the client had still to send for a
// moment. Closing with input unread would reset the connection and lose the last reply.
func Linger(c *svc.Conn) {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		_ = h.CloseWrite()
	}
	c.SetIdle(time.Second)
	_, _ = io.CopyN(io.Discard, c, 64<<10)
}

type buffered struct {
	net.Conn
	r io.Reader
}

func (b buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b buffered) CloseWrite() error {
	if c, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Unread returns a connection that reads what r has buffered first.
func Unread(c *svc.Conn, r *Reader) *svc.Conn {
	return c.Upgrade(func(nc net.Conn) net.Conn { return buffered{nc, r} })
}

// StartTLS serves TLS on c, whose client may have sent the first of it into r already.
func StartTLS(ctx context.Context, c *svc.Conn, r *Reader, d svc.Deps) (*svc.Conn, *Reader, error) {
	kind := certs.Snakeoil // what most programs of an Ubuntu are set up with
	if c.Sess.Service == "mysql" {
		kind = certs.MySQL
	}
	cfg := certs.As(d.TLS, certs.Of(d.Machine, kind))
	var tc *tls.Conn
	up := c.Upgrade(func(nc net.Conn) net.Conn {
		tc = tls.Server(buffered{nc, r}, cfg)
		return tc
	})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		Note(c.Sess, "tls.failed", "error", err.Error())
		return nil, nil, err
	}
	st := tc.ConnectionState()
	c.Sess.Log(event.Event{Kind: "tls.hello", Host: st.ServerName, Data: map[string]any{"version": tls.VersionName(st.Version)}})
	return up, NewReader(up), nil
}

// Implicit reports whether TLS starts at once: on the protocol's TLS port, or wherever the option "tls" is "implicit".
func Implicit(d svc.Deps, c *svc.Conn, port uint16) bool {
	return c.Sess.DstPort == port || d.Options["tls"] == "implicit"
}

// Options refuses options a service does not have.
func Options(d svc.Deps, service string, known ...string) error {
	for k := range d.Options {
		if !slices.Contains(known, k) {
			return fmt.Errorf("%s: option %s: is not an option", service, k)
		}
	}
	return nil
}

// Choice returns an option that has a fixed set of values, the first of them the default.
func Choice(d svc.Deps, service, name string, values ...string) (string, error) {
	v := d.Options[name]
	if v == "" {
		return values[0], nil
	}
	if !slices.Contains(values, v) {
		return "", fmt.Errorf("%s: option %s: %q is not one of %s", service, name, v, strings.Join(values, ", "))
	}
	return v, nil
}

// OneLine makes text safe to put in a line of a reply.
func OneLine(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), n)]
}

// Addr is the address of the machine for a client: the public one when it is known, or else its own in the pretend
// network. That of the connection is never told, since it is the one of the host this runs on.
func Addr(d svc.Deps) netip.Addr {
	if d.Machine.PublicIP.IsValid() {
		return d.Machine.PublicIP
	}
	return d.Machine.PrivateIP
}
