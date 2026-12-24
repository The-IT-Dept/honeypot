// Package sip is a pretend Asterisk, over UDP and TCP. It lets every phone register, and connects no call: the numbers
// that people try to dial through it are the point.
package sip

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("sip", New) }

const (
	server  = "Asterisk PBX 20.6.0~dfsg+~cs6.13.40431414-2build5"
	allow   = "OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PUBLISH, INVITE, ACK, BYE, CANCEL, UPDATE, PRACK, INFO, MESSAGE, REFER"
	maxHead = 16 << 10
	maxBody = 64 << 10
)

type service struct{ d svc.Deps }

// New makes the service. The option "tls" set to "implicit" starts TLS at once, as port 5061 always does over TCP.
func New(d svc.Deps) (any, error) {
	if _, err := wire.Choice(d, "sip", "tls", "auto", "implicit"); err != nil {
		return nil, err
	}
	return &service{d}, wire.Options(d, "sip", "tls")
}

type message struct {
	method, uri string
	h           wire.Headers
	body        []byte
}

func parse(start string, h wire.Headers) (*message, bool) {
	f := strings.Fields(start)
	if len(f) != 3 || f[2] != "SIP/2.0" { // which leaves out responses
		return nil, false
	}
	return &message{method: f[0], uri: f[1], h: h}, true
}

// Packet implements svc.PacketService.
func (s *service) Packet(_ context.Context, p *svc.Packet) []byte {
	r := wire.NewReader(bytes.NewReader(p.Data))
	defer r.Release()
	start, h, err := r.Head(maxHead)
	m, ok := parse(start, h)
	if err != nil || !ok {
		wire.Payload(p.Sess, p.Data, "not a SIP request")
		return nil
	}
	m.body, _ = io.ReadAll(r)
	for _, terse := range []int{0, 1, 2} {
		b := s.answer(p.Sess, m, "UDP", terse)
		if len(b) <= len(p.Data) {
			return b
		}
	}
	return nil
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	proto := "TCP"
	if wire.Implicit(s.d, c, 5061) {
		nc, nr, err := wire.StartTLS(ctx, c, r, s.d)
		if err != nil {
			return
		}
		c, r, proto = nc, nr, "TLS"
	}
	for ctx.Err() == nil {
		r.Release()
		start, h, err := r.Head(maxHead)
		if err != nil && start == "" {
			return
		}
		m, ok := parse(start, h)
		if err != nil || !ok {
			wire.Payload(c.Sess, append([]byte(start+"\r\n"), r.Rest()...), "not a SIP request")
			return
		}
		n, err := strconv.Atoi(m.h.Get("Content-Length", "l"))
		if err != nil {
			n = 0
		}
		if m.body, err = r.Next(n, maxBody); err != nil {
			return
		}
		if _, err := c.Write(s.answer(c.Sess, m, proto, 0)); err != nil {
			return
		}
	}
}

// answer records a request and returns the response to it, nil for none. Over UDP a response must be no longer than the
// request, so it can be made terser: 1 uses the short names of headers, 2 leaves out all that the client can do without.
func (s *service) answer(sess *svc.Session, m *message, proto string, terse int) []byte {
	h := m.h
	from, to, cred := h.Get("From", "f"), h.Get("To", "t"), h.Get("Authorization", "Proxy-Authorization")
	agent := h.Get("User-Agent")
	number := user(m.uri)
	if terse == 0 { // the first time round
		wire.Command(sess, m.method+" "+m.uri, "from", from, "to", to, "user_agent", agent, "body", m.body[:min(len(m.body), 2048)])
		if l := strings.ToLower(agent); strings.Contains(l, "friendly-scanner") || strings.Contains(l, "sipvicious") || strings.Contains(l, "sipcli") || strings.Contains(l, "pplsip") {
			sess.Tag("scanner")
		}
		if m.method == "INVITE" || m.method == "REFER" {
			sess.Tag("toll-fraud")
			wire.Forward(sess, number, "SIP "+m.method, "from", user(from))
		}
	}
	d, authed := wire.ParseDigest(cred)
	if authed && terse == 0 {
		d.Log(sess, m.method)
	}
	switch m.method {
	case "ACK":
		return nil
	case "OPTIONS":
		return s.response(sess, m, proto, terse, 200, "OK", "Allow", allow, "Supported", "replaces, timer", "Accept", "application/sdp")
	case "BYE", "CANCEL":
		return s.response(sess, m, proto, terse, 481, "Call/Transaction Does Not Exist")
	}
	if !authed {
		seed := sess.ID + time.Now().String()
		challenge := fmt.Sprintf(`Digest realm="asterisk",nonce="%d/%s",opaque="%s",algorithm=MD5,qop="auth"`, time.Now().Unix(), wire.MD5(seed), wire.MD5(seed + "o")[:16])
		if terse == 2 {
			challenge = fmt.Sprintf(`Digest realm="asterisk",nonce="%s"`, wire.MD5(seed)[:16])
		}
		return s.response(sess, m, proto, terse, 401, "Unauthorized", "WWW-Authenticate", challenge)
	}
	switch m.method {
	case "REGISTER":
		contact := h.Get("Contact", "m")
		if contact == "" {
			return s.response(sess, m, proto, terse, 200, "OK")
		}
		if !strings.Contains(strings.ToLower(contact), "expires=") {
			contact += ";expires=60"
		}
		return s.response(sess, m, proto, terse, 200, "OK", "Contact", contact)
	case "INVITE":
		return s.response(sess, m, proto, terse, 503, "Service Unavailable")
	case "MESSAGE":
		return s.response(sess, m, proto, terse, 202, "Accepted")
	case "SUBSCRIBE", "NOTIFY", "PUBLISH":
		return s.response(sess, m, proto, terse, 489, "Bad Event")
	}
	return s.response(sess, m, proto, terse, 405, "Method Not Allowed", "Allow", allow)
}

// user is the part of an address before the @.
func user(uri string) string {
	i := strings.Index(uri, "sip:")
	if j := strings.Index(uri, "sips:"); j >= 0 {
		i = j + 1
	}
	if i < 0 {
		return ""
	}
	u := uri[i+4:]
	if j := strings.IndexAny(u, "@>;"); j >= 0 {
		return u[:j]
	}
	return u
}

func (s *service) response(sess *svc.Session, m *message, proto string, terse, code int, reason string, more ...string) []byte {
	var b strings.Builder
	short := map[string]string{"Via": "v", "Call-ID": "i", "From": "f", "To": "t", "Contact": "m", "Content-Length": "l", "Supported": "k"}
	put := func(k, v string) {
		if n := short[k]; n != "" && terse > 0 {
			k = n
		}
		b.WriteString(k + ": " + v + "\r\n")
	}
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", code, reason)
	first := true
	for _, f := range m.h {
		if !strings.EqualFold(f[0], "Via") && !strings.EqualFold(f[0], "v") {
			continue
		}
		v := f[1]
		if first { // where it really came from
			if i := strings.Index(v, ";rport"); i >= 0 && (len(v) == i+6 || v[i+6] == ';') {
				v = v[:i] + ";rport=" + strconv.Itoa(int(sess.Src.Port())) + ";received=" + sess.Src.Addr().String() + v[i+6:]
			} else if terse < 2 {
				v += ";received=" + sess.Src.Addr().String()
			}
			first = false
		}
		put("Via", v)
	}
	to := m.h.Get("To", "t")
	if !strings.Contains(strings.ToLower(to), ";tag=") {
		tag := wire.MD5(sess.ID)
		if terse > 0 {
			tag = tag[:8]
		}
		to += ";tag=" + tag
	}
	put("Call-ID", m.h.Get("Call-ID", "i"))
	put("From", m.h.Get("From", "f"))
	put("To", to)
	put("CSeq", m.h.Get("CSeq"))
	for i := 0; i+1 < len(more); i += 2 {
		if terse < 2 || more[i] == "WWW-Authenticate" || more[i] == "Contact" {
			put(more[i], more[i+1])
		}
	}
	if terse == 0 {
		put("Server", server)
	}
	if terse == 0 || proto != "UDP" {
		put("Content-Length", " 0")
	}
	return []byte(b.String() + "\r\n")
}
