// Package ssh is the pretend OpenSSH server. Everybody gets in, with whatever password or key they try first, and what
// they do is recorded.
package ssh

import (
	"context"
	"crypto/md5" //nolint:gosec // HASSH is defined over MD5
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
	"github.com/the-it-dept/honeypot/internal/xcrypto/ssh"
)

func init() { svc.Register("ssh", New) }

// Kinds only this service records.
const (
	// Kex is a client's key exchange offer: Client, Data["hassh"] and the lists it is made of.
	Kex event.Kind = "ssh.kex"
	// Env is a variable a client asked for: Data["name"], ["value"], ["accepted"].
	Env event.Kind = "ssh.env"
)

const (
	loginGrace  = 2 * time.Minute // sshd's LoginGraceTime
	idle        = 5 * time.Minute
	maxSessions = 10 // sshd's MaxSessions
	maxAuth     = 6  // sshd's MaxAuthTries
)

type service struct {
	d       svc.Deps
	keys    []gossh.Signer
	persona string // linux, windows or auto
	version string
	methods []string
	pause   func() time.Duration // before a password is accepted
}

// New makes the service. Options:
//
//	persona   auto (the default): Windows for administrator and DOMAIN\user, Linux for everyone else; or linux, or windows
//	keyboard  true also advertises keyboard-interactive, which is accepted either way
func New(d svc.Deps) (any, error) {
	s := &service{d: d, persona: "auto", methods: []string{"publickey", "password"}}
	for k, v := range d.Options {
		var err error
		switch k {
		case "persona":
			if s.persona = v; v != "auto" && v != "linux" && v != "windows" {
				err = errors.New("is not auto, linux or windows")
			}
		case "keyboard":
			var on bool
			if on, err = strconv.ParseBool(v); on {
				s.methods = append(s.methods, "keyboard-interactive")
			}
		default:
			err = errors.New("is not an option")
		}
		if err != nil {
			return nil, fmt.Errorf("ssh: option %s: %q: %w", k, v, err)
		}
	}
	s.version = "SSH-2.0-" + world.OpenSSH(d.Machine)
	if s.persona == "windows" {
		s.version = "SSH-2.0-OpenSSH_for_Windows_9.5"
	}
	s.pause = func() time.Duration {
		return 20*time.Millisecond + time.Duration(time.Now().UnixNano()%int64(60*time.Millisecond))
	}
	var err error
	s.keys, err = hostkey.Signers(d.Machine)
	return s, err
}

var errRefused = errors.New("permission denied")

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.SetIdle(idle)
	l := &login{s: s, sess: c.Sess, ctx: ctx}
	grace := time.AfterFunc(loginGrace, func() { _ = c.Close() })
	conn, err := ssh.NewServerConn(c, &ssh.ServerConfig{Version: s.version, HostKeys: s.keys, Methods: s.methods, MaxAuthTries: maxAuth,
		Password: l.password, Keyboard: l.keyboard, PublicKey: l.key, ClientInit: l.offer, Go: c.Sess.Go, Memory: c.Hold,
		Panicked: func(v any, stack []byte) {
			c.Sess.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(v), "stack": string(stack)}})
		}})
	grace.Stop()
	if err != nil {
		if bad := (*ssh.IdentError)(nil); errors.As(err, &bad) && len(bad.Got) > 0 {
			c.Sess.Tag("scanner")
			c.Sess.Log(event.Event{Kind: event.Payload, Size: int64(len(bad.Got)), Data: map[string]any{"raw": event.Printable(bad.Got)}})
		}
		return
	}
	defer func() { _ = conn.Close() }()
	l.serve(conn)
}

// login is one connection.
type login struct {
	s     *service
	sess  *svc.Session
	conn  *ssh.Conn
	ctx   context.Context
	hassh string // set before any login callback runs

	name    string // as given
	windows bool
	how     string // the method that was accepted
	with    string // and the key, as sshd logs it
	user    shell.User
	visitor box.Visit // on Linux
	watch   *capture.Watch
	wg      sync.WaitGroup

	mu     sync.Mutex
	open   int  // sessions
	opened bool // there has been one
	closed bool // the client said it needs no more sessions
	envs   int  // variables recorded
}

// offer records what the client can do. The library calls it once, before the login starts.
func (l *login) offer(i ssh.ClientInit) {
	list := func(s []string) string { return strings.Join(s, ",") }
	h := md5.Sum([]byte(strings.Join([]string{list(i.Kex), list(i.Ciphers), list(i.MACs), list(i.Compression)}, ";"))) //nolint:gosec // see the import
	l.hassh = hex.EncodeToString(h[:])
	l.sess.Log(event.Event{Kind: Kex, Data: map[string]any{"hassh": l.hassh, "kex": list(i.Kex), "host_keys": list(i.HostKeys),
		"ciphers": list(i.Ciphers), "macs": list(i.MACs), "compression": list(i.Compression), "languages": list(i.Languages)}})
}

func (l *login) offered(c *ssh.Conn, e event.Event, method string, more map[string]any) error {
	a, src, name := l.s.d.Access, l.sess.Src.Addr(), c.User()
	known := box.Known(l.over(), name)
	if l.s.persona == "windows" || l.s.persona == "auto" && windowsUser(name) {
		name, known = access.Windows(name)
	}
	no := false
	if e.Key != "" {
		l.planted(name)
		no = !a.Key(src, name, e.Key, known)
	} else {
		no = !a.Password(src, name, e.Password, known)
	}
	l.log(c, e, method, !no, more)
	l.how, l.with = method, ""
	if kind, _ := more["key_type"].(string); kind != "" {
		kind, _, _ = strings.Cut(strings.TrimPrefix(kind, "ssh-"), "-sha2")
		l.with = strings.ToUpper(kind) + " " + e.Key
	}
	wait := l.s.pause()
	if no && method != "publickey" {
		wait = l.s.failure(c.User())
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
	case <-l.ctx.Done():
		return l.ctx.Err()
	}
	if no {
		if method != "publickey" {
			l.visit(c.User(), true)
		}
		return errRefused
	}
	return nil
}

// over is what the source sees of the Linux machine.
func (l *login) over() *vfs.Overlay {
	return l.s.d.Homes.For(shell.HomeKey(l.sess.Src.Addr()))
}

// visit tells the machine's logs of this connection.
func (l *login) visit(name string, failed bool) box.Visit {
	v := box.Visit{User: name, UID: l.user.UID, From: l.sess.Src.Addr().String(), Port: l.sess.Src.Port(), Method: l.how, Key: l.with, In: time.Now(), Failed: failed}
	if failed && !box.Known(l.over(), name) {
		v.UID = -1
	}
	return box.Arrive(l.s.d.Seen(l.sess.Src.Addr()).Machine, l.over(), v)
}

// failure is how long PAM takes to refuse a password. Part of it depends on the user, as in sshd.
func (s *service) failure(user string) time.Duration {
	return time.Duration(1800+s.d.Machine.Seed.Int("ssh/delay/"+user, 400))*time.Millisecond +
		time.Duration(time.Now().UnixNano()%int64(time.Second))
}

func (l *login) log(c *ssh.Conn, e event.Event, method string, accepted bool, more map[string]any) {
	e.Kind, e.User, e.Client = event.Login, c.User(), c.ClientVersion()
	e.Data = map[string]any{"accepted": accepted, "method": method, "hassh": l.hassh}
	for k, v := range more {
		e.Data[k] = v
	}
	l.sess.Log(e)
}

func (l *login) password(c *ssh.Conn, p string) error {
	return l.offered(c, event.Event{Password: p}, "password", nil)
}

func (l *login) keyboard(c *ssh.Conn, ask func(string, bool) (string, error)) error {
	p, err := ask("Password: ", false)
	if err != nil {
		return err
	}
	return l.offered(c, event.Event{Password: p}, "keyboard-interactive", nil)
}

// key answers the question "would this key do?", so the client goes on to sign with it.
func (l *login) key(c *ssh.Conn, algo string, blob []byte) error {
	k, err := gossh.ParsePublicKey(blob)
	if err != nil {
		l.log(c, event.Event{}, "publickey", false, map[string]any{"key_type": algo, "raw": event.Printable(blob)})
		return errRefused
	}
	return l.offered(c, event.Event{Key: gossh.FingerprintSHA256(k)}, "publickey", map[string]any{"key_type": k.Type(), "algorithm": algo,
		"authorized_key": strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))})
}

// planted lets in the keys that this source has put in the user's authorized_keys, by whatever way: the shell, SFTP,
// another service. The keys the machine came with are not counted, since then nobody's first key would do.
func (l *login) planted(user string) {
	fs := l.over().As(0, 0)
	b, _ := fs.ReadFile("/etc/passwd")
	i := strings.Index("\n"+string(b), "\n"+user+":")
	if i < 0 {
		return
	}
	row, _, _ := strings.Cut(string(b)[i:], "\n")
	f := strings.Split(row, ":")
	if len(f) < 7 {
		return
	}
	for _, name := range []string{"/.ssh/authorized_keys", "/.ssh/authorized_keys2"} {
		b, err := fs.ReadFile(f[5] + name)
		if n := fs.Overlay().Original(f[5] + name); err != nil || len(b) > 64<<10 || n != nil && string(n.Data) == string(b) {
			continue
		}
		for len(b) > 0 {
			var k gossh.PublicKey
			if k, _, _, b, err = gossh.ParseAuthorizedKey(b); err != nil {
				break
			}
			l.s.d.Access.AddKey(l.sess.Src.Addr(), user, gossh.FingerprintSHA256(k))
		}
	}
}

// windowsUser reports whether a name belongs on a Windows server.
func windowsUser(name string) bool {
	n := strings.ToLower(name)
	return n == "administrator" || n == "admin.win" || strings.Contains(n, `\`)
}

// serve is everything after the login.
func (l *login) serve(conn *ssh.Conn) {
	l.conn, l.name = conn, conn.User()
	l.windows = l.s.persona == "windows" || l.s.persona == "auto" && windowsUser(l.name)
	if l.windows {
		l.sess.SetPersona("windows")
		l.user = shell.User{Name: l.name}
	} else {
		l.sess.SetPersona("linux")
		l.user = shell.Account(l.s.d, l.sess.Src.Addr(), l.name)
	}
	if !l.windows {
		l.visitor = l.visit(l.user.Name, false)
		defer func() { box.Depart(l.over(), l.visitor.ID, time.Now()) }()
	}
	l.watch = capture.Start(l.s.d, l.sess)
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()

	l.start(func() { l.requests() })
	_ = conn.SendRequest("hostkeys-00@openssh.com", l.hostKeys())
	for nc := range conn.Channels {
		l.channel(ctx, nc)
	}
	done := make(chan struct{})
	l.sess.Go(func() { defer close(done); l.wg.Wait() })
	for range 2 { // what was typed before the client left is still worth a moment, then everything is told to stop
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
		cancel()
	}
}

func (l *login) start(f func()) {
	l.wg.Add(1)
	l.sess.Go(func() { defer l.wg.Done(); f() })
}

func (l *login) channel(ctx context.Context, nc ssh.NewChannel) {
	switch nc.ChannelType() {
	case "session":
		l.mu.Lock()
		// Requests and channels arrive separately, so a "no more" may overtake the session sent just before it.
		closed, full := l.closed && l.opened, l.open >= maxSessions
		if !closed && !full {
			l.open++
			l.opened = true
		}
		l.mu.Unlock()
		if closed {
			_ = l.conn.Disconnect(2, "Possible attack: attempt to open a session after additional sessions disabled")
			return
		}
		if full {
			break
		}
		l.start(func() {
			defer func() { l.mu.Lock(); l.open--; l.mu.Unlock() }()
			l.session(ctx, nc)
		})
		return
	case "direct-tcpip", "direct-streamlocal@openssh.com":
		l.start(func() { l.forward(ctx, nc) })
		return
	}
	_ = nc.Reject(ssh.ConnectionFailed, "open failed")
}

// hostKeys is the list of keys a client may want to remember.
func (l *login) hostKeys() []byte {
	var b []byte
	for _, k := range l.s.keys {
		b = appendString(b, k.PublicKey().Marshal())
	}
	return b
}

func appendString[T string | []byte](b []byte, s T) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // everything sent is far shorter
	return append(b, s...)
}

// takeString cuts a string off the front of b.
func takeString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// requests answers the requests that are about the whole connection.
func (l *login) requests() {
	proofs := 0
	for r := range l.conn.Requests {
		switch r.Type {
		case "hostkeys-prove-00@openssh.com":
			var sigs []byte
			if proofs++; proofs <= 3 { // each costs an RSA signature
				sigs = l.prove(r.Payload)
			}
			_ = r.Reply(sigs != nil, sigs)
		case "no-more-sessions@openssh.com":
			l.mu.Lock()
			l.closed = true
			l.mu.Unlock()
			_ = r.Reply(true, nil)
		case "tcpip-forward", "streamlocal-forward@openssh.com":
			l.listen(r)
		case "cancel-tcpip-forward", "cancel-streamlocal-forward@openssh.com":
			_ = r.Reply(true, nil)
		default:
			_ = r.Reply(false, nil)
		}
	}
}

// prove signs the session with the host keys the client asks about.
func (l *login) prove(blobs []byte) []byte {
	var sigs []byte
	for n := 0; len(blobs) > 0; n++ {
		blob, rest, ok := takeString(blobs)
		if !ok || n == len(l.s.keys) {
			return nil
		}
		blobs = rest
		i := slices.IndexFunc(l.s.keys, func(k gossh.Signer) bool { return string(k.PublicKey().Marshal()) == string(blob) })
		if i < 0 {
			return nil
		}
		data := appendString(nil, "hostkeys-prove-00@openssh.com")
		data = appendString(data, l.conn.SessionID())
		data = appendString(data, blob)
		sig, err := sign(l.s.keys[i], data)
		if err != nil {
			return nil
		}
		sigs = appendString(sigs, gossh.Marshal(sig))
	}
	return sigs
}

func sign(k gossh.Signer, data []byte) (*gossh.Signature, error) {
	if a, ok := k.(gossh.AlgorithmSigner); ok && k.PublicKey().Type() == gossh.KeyAlgoRSA {
		return a.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA512)
	}
	return k.Sign(rand.Reader, data)
}
