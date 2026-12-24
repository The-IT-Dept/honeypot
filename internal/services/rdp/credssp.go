package rdp

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// shy remembers the sources that left when they were offered no more than TLS. They are after a server that wants
// CredSSP, and next time this is one.
type shy struct {
	mu sync.Mutex
	m  map[netip.Prefix]time.Time
}

func (s *shy) set(a netip.Addr, is bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !is {
		delete(s.m, source.Of(a))
		return
	}
	if s.m == nil || len(s.m) >= 4096 {
		s.m = map[netip.Prefix]time.Time{}
	}
	s.m[source.Of(a)] = time.Now()
}

func (s *shy) has(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.m[source.Of(a)]) < 24*time.Hour
}

// begun is a connection whose first byte has been read already.
type begun struct {
	net.Conn
	first []byte
}

func (b *begun) Read(p []byte) (int, error) {
	if len(b.first) > 0 {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

// peek reads the first byte that c gets and returns it with a connection that still has it.
func peek(c *svc.Conn) (byte, *svc.Conn, error) {
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		return 0, c, err
	}
	return b[0], c.Upgrade(func(nc net.Conn) net.Conn { return &begun{nc, b} }), nil
}

// credSSP takes a client through its login. With a password that can be found from its answer all goes on: the client
// proves that it sees the right server, and sends the password itself. It returns whether the client is in.
func (s *server) credSSP(c *svc.Conn) bool {
	a := ntlm.Accept(s.d, c.Sess.Src.Addr(), true)
	var who *ntlm.Login
	var seal *ntlm.Sealer
	for range 6 {
		b, err := readDER(c)
		if err != nil {
			stray(c, b, err)
			return false
		}
		ts, ok := parseTSRequest(b)
		if !ok {
			stray(c, b, errors.New("not a TSRequest"))
			return false
		}
		version := ntlm.DER(0xa0, ntlm.DER(2, []byte{byte(min(max(ts.version, 2), 6))}))
		var answer []byte
		if len(ts.token) > 0 && who == nil {
			var ok bool
			if answer, who, ok = a.Step(ts.token); !ok {
				c.Sess.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": false, "method": "credssp", "raw": ts.token[:min(len(ts.token), 256)]}})
				return false
			}
			if who == nil {
				if _, err := c.Write(ntlm.DER(0x30, version, tokens(answer))); err != nil {
					return false
				}
				continue
			}
			c.Sess.Log(event.Event{Kind: event.Login, User: who.User, Password: who.Password, Client: who.Version, Data: who.Data(map[string]any{"credssp": ts.version})})
			if !who.OK {
				if ts.version >= 3 && ts.version != 5 { // the others have no room for a reason
					_, _ = c.Write(ntlm.DER(0x30, version, ntlm.DER(0xa4, ntlm.DER(2, []byte{0xc0, 0, 0, 0x6d}))))
				}
				return false
			}
			seal = who.Sealer()
		}
		switch {
		case seal == nil:
			return false
		case ts.auth != nil:
			user, pass, ok := credentials(open(seal, ts.auth))
			if ok && pass != who.Password {
				c.Sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, Data: map[string]any{"accepted": true, "method": "credssp"}})
			}
			return ok
		case ts.key != nil:
			mine := s.bind(open(seal, ts.key), ts.nonce)
			if mine == nil {
				return false
			}
			sig := seal.Seal(mine, mine)
			parts := [][]byte{version}
			if len(answer) > 0 {
				parts = append(parts, tokens(answer))
			}
			if _, err := c.Write(ntlm.DER(0x30, append(parts, ntlm.DER(0xa3, ntlm.DER(4, sig, mine)))...)); err != nil {
				return false
			}
		}
	}
	return false
}

func tokens(b []byte) []byte {
	return ntlm.DER(0xa1, ntlm.DER(0x30, ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(4, b)))))
}

// open decrypts a message with its signature before it, or returns nil.
func open(s *ntlm.Sealer, b []byte) []byte {
	if len(b) < 16 {
		return nil
	}
	text := bytes.Clone(b[16:])
	if !s.Open(text, text, b[:16]) {
		return nil
	}
	return text
}

// bind checks that the client saw this server's own key and returns the answer that proves the same of the server.
func (s *server) bind(theirs, nonce []byte) []byte {
	cert, err := winshell.TLS(s.d, winshell.RemoteDesktop).GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil
	}
	key := x509.MarshalPKCS1PublicKey(pub)
	hash := func(way string) []byte {
		h := sha256.Sum256(slices.Concat([]byte("CredSSP "+way+" Binding Hash\x00"), nonce, key))
		return h[:]
	}
	switch {
	case len(nonce) == 32 && bytes.Equal(theirs, hash("Client-To-Server")):
		return hash("Server-To-Client")
	case bytes.Equal(theirs, key):
		key[0]++
		return key
	}
	return nil
}

// credentials reads TSCredentials with a password in them.
func credentials(b []byte) (user, pass string, ok bool) {
	c := ntlm.Field(ntlm.Field(ntlm.Field(b, 0x30), 0xa1), 4)
	p := ntlm.Field(c, 0x30)
	if p == nil {
		return "", "", false
	}
	return wide(ntlm.Field(ntlm.Field(p, 0xa1), 4)), wide(ntlm.Field(ntlm.Field(p, 0xa2), 4)), true
}

type tsRequest struct {
	version          int
	token            []byte
	auth, key, nonce []byte
}

func parseTSRequest(b []byte) (t tsRequest, ok bool) {
	tag, seq, _, ok := ntlm.Next(b)
	if !ok || tag != 0x30 {
		return t, false
	}
	for len(seq) > 0 {
		tag, v, rest, ok := ntlm.Next(seq)
		if !ok {
			return t, false
		}
		seq = rest
		switch tag {
		case 0xa0:
			if n := ntlm.Field(v, 2); len(n) == 1 {
				t.version = int(n[0])
			}
		case 0xa1: // SEQUENCE OF SEQUENCE { [0] OCTET STRING }
			t.token = v
			for _, want := range []byte{0x30, 0x30, 0xa0, 4} {
				tag, v, _, ok := ntlm.Next(t.token)
				if !ok || tag != want {
					return t, false
				}
				t.token = v
			}
		case 0xa2:
			t.auth = ntlm.Field(v, 4)
		case 0xa3:
			t.key = ntlm.Field(v, 4)
		case 0xa5:
			t.nonce = ntlm.Field(v, 4)
		}
	}
	return t, t.version > 0
}
