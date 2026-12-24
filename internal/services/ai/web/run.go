package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Cmd says how a command that came through an API runs in the pretend shell.
type Cmd struct {
	Via      string // what is recorded with it: "ray job"
	User     string // root if empty
	Dir      string // instead of the user's home
	Env      map[string]string
	Stdin    io.Reader
	Out, Err io.Writer // Err nil: the same as Out
}

// Run runs src in the shared shell and returns its exit status.
func Run(ctx context.Context, d svc.Deps, s *svc.Session, src string, c Cmd) int {
	if c.Err == nil {
		c.Err = c.Out
	}
	sh := shell.New(shell.Options{Deps: d, Sess: s, User: or(c.User, "root"), Env: c.Env, Stdin: c.Stdin, Stdout: c.Out, Stderr: c.Err,
		OnCommand: func(e *event.Event) bool {
			if e.Command == "cd "+Quote(c.Dir) {
				return false // ours
			}
			e.Data["via"] = c.Via
			return true
		}})
	if c.Dir != "" {
		sh.Run(ctx, "cd "+Quote(c.Dir))
	}
	return sh.Run(ctx, src)
}

// Output runs src and returns what it printed on both streams, 1 MiB of it at most.
func (r *Req) Output(src, via string) (string, int) {
	b := &Buffer{Max: 1 << 20}
	n := Run(r.Context(), r.Deps, r.Sess, src, Cmd{Via: via, Out: b})
	return b.String(), n
}

// FS is the source's view of the machine's files, as root.
func (r *Req) FS() *vfs.FS { return r.Deps.Homes.For(shell.HomeKey(r.Sess.Src.Addr())).As(0, 0) }

// Quote makes one shell word of s.
func Quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./=:,+@%") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Join makes a command line of an argument list.
func Join(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = Quote(a)
	}
	return strings.Join(q, " ")
}

// Buffer keeps the first Max bytes written to it. It is safe for concurrent use.
type Buffer struct {
	Max int
	mu  sync.Mutex
	b   bytes.Buffer
}

func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := b.Max - b.b.Len(); n < len(p) {
		b.b.Write(p[:max(n, 0)])
		return len(p), io.ErrShortWrite
	}
	return b.b.Write(p)
}

func (b *Buffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// PerSource keeps something for each source address: the jobs it submitted, the objects it made. The oldest go when
// there are too many, so T must be small and bounded, and guard itself.
type PerSource[T any] struct {
	Max int // 256 if zero
	mu  sync.Mutex
	m   map[visitor]*kept[T]
}

// visitor is a source as one installation sees it: its file system goes with it.
type visitor struct {
	homes *vfs.Homes
	src   string
}

type kept[T any] struct {
	v    *T
	used time.Time
}

// For returns the source's T, a new one the first time.
func (p *PerSource[T]) For(r *Req) *T {
	k := visitor{r.Deps.Homes, shell.HomeKey(r.Sess.Src.Addr())}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.m[k]; e != nil {
		e.used = r.Now
		return e.v
	}
	if p.m == nil {
		p.m = map[visitor]*kept[T]{}
	}
	limit := p.Max
	if limit == 0 {
		limit = 256
	}
	if len(p.m) >= limit {
		var old visitor
		for k, e := range p.m {
			if old.src == "" || e.used.Before(p.m[old].used) {
				old = k
			}
		}
		delete(p.m, old)
	}
	e := &kept[T]{v: new(T), used: r.Now}
	p.m[k] = e
	return e.v
}

// Upgrade turns the request into a WebSocket that speaks one of the protocols, if any are given. It returns nil after
// answering a request that is not one.
func (r *Req) Upgrade(protocols ...string) *websocket.Conn {
	c, err := websocket.Accept(&upgrader{Response: r.W, r: r}, r.Request, &websocket.AcceptOptions{InsecureSkipVerify: true, Subprotocols: protocols})
	if err != nil {
		return nil
	}
	c.SetReadLimit(1 << 20)
	return c
}

// upgrader sends the 101 answer when the connection is taken over, which httpx leaves to the taker.
type upgrader struct {
	*httpx.Response
	r *Req
}

// Hijack implements http.Hijacker.
func (u *upgrader) Hijack() (c net.Conn, rw *bufio.ReadWriter, err error) {
	c, rw, err = u.Response.Hijack()
	if err != nil {
		return nil, nil, err
	}
	u.r.wire.armed = false
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	for k, v := range u.r.App.Style.Fixed {
		b.WriteString(k + ": " + v + "\r\n")
	}
	b.WriteString("Date: " + date() + "\r\n")
	_ = u.Header().Write(&b)
	b.WriteString("\r\n")
	_, err = c.Write(b.Bytes())
	return c, rw, err
}

// TLSFor returns a TLS configuration with one certificate, for cn, whatever name is asked for. It is self-signed with
// a key made from the seed, so it is the same after a restart.
func TLSFor(m *identity.Machine, cn string) *tls.Config {
	raw, _ := hex.DecodeString(m.Seed.Hex("tls/"+cn, 64))
	raw[0] &= 0x7f // below the order of the curve
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		k = nil // the certificate then gets a new key
	}
	s := &certs.SelfSigned{Default: cn, Address: m.PublicIP, Key: k, Since: m.Installed}
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.Get(&tls.ClientHelloInfo{}) }}
}

// call finds something that runs a program in Python or JavaScript source, and its argument.
var call = regexp.MustCompile(`(?s)(os\.system|os\.popen|subprocess\.\w+|getoutput|check_output|execSync|spawnSync|popen|system|exec|eval)\s*\(\s*b?(\[[^\]]{1,900}\]|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`)")

var (
	word     = regexp.MustCompile(`(?s)"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|` + "`([^`]*)`")
	encoded  = regexp.MustCompile(`b64decode\(\s*b?["']([A-Za-z0-9+/=\s]{8,})["']`)
	unescape = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\t`, "\t")
)

// ShellIn extracts the shell command that a piece of Python or JavaScript would run, if it plainly has one. The code
// itself is never evaluated.
func ShellIn(code string) (cmd string, ok bool) {
	for range 4 { // exec("…") and base64 may hold more source
		code = code[:min(len(code), 256<<10)]
		if m := encoded.FindStringSubmatch(code); m != nil {
			if b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[1]), "")); err == nil {
				code = string(b)
				continue
			}
		}
		m := call.FindStringSubmatch(code)
		if m == nil {
			return "", false
		}
		var words []string
		for _, w := range word.FindAllStringSubmatch(m[2], 64) {
			words = append(words, unescape.Replace(w[1]+w[2])+w[3])
		}
		if len(words) == 0 {
			return "", false
		}
		if m[2][0] == '[' {
			return Join(words), true
		}
		if (m[1] != "exec" || strings.Contains(code, "child_process")) && m[1] != "eval" {
			return words[0], true
		}
		code = words[0]
	}
	return "", false
}

var _ http.Hijacker = (*upgrader)(nil)
