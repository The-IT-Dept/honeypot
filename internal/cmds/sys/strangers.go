package sys

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/pool"
)

// This file is what answers at an address outside that is open and that has no pages here: a mining pool, an SSH server
// that lets nobody in, a web server that takes a request and has nothing to say to it.

// secured is what comes in and goes out of c, behind the TLS that the client may begin with. done ends that. ok is false
// where there was nothing, or no agreement.
func (s *site) secured(ctx context.Context, c net.Conn) (head *headed, in *bufio.Reader, out net.Conn, done func(), ok bool) {
	head = &headed{c, 1 << 30}
	in = bufio.NewReader(head)
	first, err := in.Peek(1)
	if err != nil {
		return nil, nil, nil, nil, false
	}
	out, done = &ahead{c, in}, func() {}
	if first[0] != 0x16 {
		return head, in, out, done, true
	}
	t := tls.Server(out, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		s.name = strings.ToLower(h.ServerName)
		return certificateOf(cmp.Or(s.name, s.meant, cmp.Or(append(names.Of(s.at), s.at.String())...)), s.p.Now())
	}})
	if t.HandshakeContext(ctx) != nil {
		return nil, nil, nil, nil, false
	}
	s.secret = true
	head = &headed{r: t, left: 1 << 30}
	return head, bufio.NewReader(head), t, func() {
		// The client may be saying goodbye as well, and in a pipe neither gets it said unless the other listens.
		if s.p.Sess != nil {
			s.p.Sess.Go(func() { _, _ = io.Copy(io.Discard, c) })
		}
		_ = t.CloseWrite()
	}, true
}

// mine is a pool's side of a connection. Some have a page there for those who come with a browser, and so may whoever
// else has the port.
func (s *site) mine(ctx context.Context, c net.Conn, x pool.Pool) {
	s.meant = x.Host
	head, in, out, done, ok := s.secured(ctx, c)
	if !ok {
		return
	}
	defer done()
	if pool.Named(s.name) {
		x, _ = pool.Of(s.name, s.port)
	}
	if b, err := in.Peek(4); err == nil && names.Fetches(s.p.Deps, x.Host, s.port) && isVerb(b) {
		s.pool = &x
		s.pages(ctx, c, head, in, out)
		return
	}
	d, seed := deadlined{out, c}, s.p.Deps.Machine.Seed
	if i, ok := c.(idler); ok {
		_ = c.SetDeadline(time.Time{})
		pool.Serve(ctx, seed, s.p.Sess, &idling{d, i}, in, x)
		return
	}
	pool.Serve(ctx, seed, s.p.Sess, &d, in, x)
}

type idler interface{ SetIdle(time.Duration) }

// deadlined is a connection inside another, whose time is that of the outer one.
type deadlined struct {
	net.Conn
	outer net.Conn
}

func (d *deadlined) SetDeadline(t time.Time) error { return d.outer.SetDeadline(t) }

// idling is one that counts how long it was silent by itself.
type idling struct {
	deadlined
	idler
}

// key is that of the SSH server at the site.
func (s *site) key() (gossh.Signer, error) {
	return gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(s.p.Deps.Machine.Seed.Of("outside/ssh/" + s.at.String())))
}

// shut is an SSH server that lets nobody in, whatever is shown to it. What it was shown is recorded.
func (s *site) shut(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(graceTime))
	k, err := s.key()
	if err != nil {
		return
	}
	denied := errors.New("denied")
	note := func(user, password, key string) {
		s.p.Sess.Log(event.Event{Kind: Connect, Host: s.at.String(), User: clip(user, 256), Password: clip(password, 1024), Key: key, Data: map[string]any{"tool": "ssh", "port": s.port, "outcome": "not let in"}})
	}
	version, open := s.greets()
	conf := &gossh.ServerConfig{ServerVersion: version, MaxAuthTries: 6,
		PublicKeyCallback: func(m gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
			note(m.User(), "", gossh.FingerprintSHA256(k))
			return nil, denied
		}}
	if open {
		conf.PasswordCallback = func(m gossh.ConnMetadata, b []byte) (*gossh.Permissions, error) {
			note(m.User(), string(b), "")
			s.p.Sleep(ctx, 1600*time.Millisecond) // pam_unix
			return nil, denied
		}
	}
	conf.AddHostKey(k)
	if x, _, _, err := gossh.NewServerConn(c, conf); err == nil {
		_ = x.Close()
	}
}

// greets is the first line of the SSH server at the site, and whether it takes passwords.
func (s *site) greets() (version string, passwords bool) {
	name := s.meant
	if name == "" {
		name = strings.Join(names.Of(s.at), " ")
	}
	switch seed := s.p.Deps.Machine.Seed; {
	case strings.Contains(name, "github.com") || s.at.Is4() && s.at.As4()[0] == 140 && s.at.As4()[1] == 82:
		return "SSH-2.0-" + seed.Hex("outside/github/"+s.p.Now().UTC().Format("2006-01-02"), 7), false // the release of the day
	case strings.Contains(name, "gitlab.com"):
		return "SSH-2.0-GitLab-SSHD", false
	case strings.Contains(name, "bitbucket.org"):
		return "SSH-2.0-conker_" + seed.Hex("outside/bitbucket", 10), false
	default:
		l := []string{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.14", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.13", "OpenSSH_9.2p1 Debian-2+deb12u7", "OpenSSH_8.4p1 Debian-5+deb11u5", "OpenSSH_8.0", "OpenSSH_7.4", "OpenSSH_8.7", "OpenSSH_10.0p2 Debian-7"}
		return "SSH-2.0-" + l[seed.Int("outside/openssh/"+s.at.String(), len(l))], true
	}
}

// dull is what a server says that is there and has nothing for anybody: those of the large networks that they have been
// asked for too much. All others hang up, for which the page is empty.
func (s *site) dull(host, date string) page {
	if s.pool != nil {
		if s.pool.Coin.Dialect == pool.Login || s.pool.Coin.Dialect == pool.Pearl || s.pool.Coin.Dialect == "" {
			return page{status: "200 OK", head: []string{"Content-Type: text/plain"}, body: "Mining Pool Online"}
		}
		return page{}
	}
	switch {
	case strings.HasSuffix(host, "githubusercontent.com") && host != "raw.githubusercontent.com":
		return page{status: "503 Egress is over the account limit.", head: []string{"Content-Type: application/xml", "Server: Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0", "x-ms-request-id: " + randomHex(4) + "-" + randomHex(2) + "-" + randomHex(2) + "-" + randomHex(2) + "-" + randomHex(6), date},
			body: "\ufeff<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>ServerBusy</Code><Message>Egress is over the account limit.</Message></Error>"}
	case host == "raw.githubusercontent.com" || host == "codeload.github.com":
		return page{status: "429 Too Many Requests", head: []string{"Connection: keep-alive", "Content-Type: text/plain; charset=utf-8", "Retry-After: 60", date, "X-GitHub-Request-Id: " + githubID()}, body: "429: Too Many Requests\n"}
	case len(names.Of(s.at)) > 0 && host != s.at.String():
		return page{status: "503 " + http.StatusText(http.StatusServiceUnavailable), head: []string{date, "Content-Type: text/html", "Retry-After: 120"}, body: "<html><head><title>503 Service Temporarily Unavailable</title></head><body><center><h1>503 Service Temporarily Unavailable</h1></center></body></html>\n"}
	}
	return page{}
}

// strange reports whether nobody here knows whose server it is.
func (s *site) strange() bool {
	return len(names.Of(s.at)) == 0 && names.Site(cmpOr(s.name, "-")) == ""
}

func isVerb(b []byte) bool {
	return strings.Contains(" GET HEAD POST PUT  PATC DELE OPTI CONN TRAC PROP MKCO", " "+string(b))
}

// scraps is what somebody sends to a stranger's port that is no request.
func (s *site) scraps(in *bufio.Reader) {
	if s.p.Sess == nil {
		return
	}
	b, _ := io.ReadAll(io.LimitReader(in, 64<<10)) // of every one of them at once
	n, _ := io.CopyN(io.Discard, in, 1<<30)
	if len(b) == 0 {
		return
	}
	e := event.Event{Kind: event.Payload, Host: s.at.String(), Size: int64(len(b)) + n, Data: map[string]any{"raw": event.Printable(b[:min(len(b), 4096)]), "port": s.port, "outcome": "it only seemed to go"}}
	if q := s.p.Deps.Quarantine; q != nil && len(b) > 4096 {
		e.SHA256, _ = q.PutFor(s.p.Sess.Src.Addr(), b)
	}
	s.p.Sess.Log(e)
}
