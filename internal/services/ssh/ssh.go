// Package ssh is the pretend OpenSSH server. Everybody gets in, with whatever password or key they try first, and what
// they do is recorded.
package ssh

import (
	"context"
	"crypto/md5" //nolint:gosec // HASSH is defined over MD5
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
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
	// Fault is a client that was cut off for something in its messages before it had logged in: Data["why"], and
	// Data["method"] if it was logging in. It never gets to a login that would show it, and the fault may be ours.
	Fault event.Kind = "ssh.fault"
)

const (
	loginGrace  = 2 * time.Minute // sshd's LoginGraceTime
	maxSessions = 10              // sshd's MaxSessions
	maxAuth     = 6               // sshd's MaxAuthTries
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
//	keyboard  true also takes keyboard-interactive, which Ubuntu's sshd_config turns off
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
	if box.Elsewhere(d) {
		s.persona = "linux"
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
	c.SetIdle(0) // sshd has no limit but the one for a login
	l := &login{s: s, sess: c.Sess, ctx: ctx}
	grace := time.AfterFunc(loginGrace, func() { _ = c.Close() })
	conn, err := ssh.NewServerConn(c, &ssh.ServerConfig{Version: s.version, HostKeys: s.keys, Methods: s.methods, MaxAuthTries: maxAuth,
		Password: l.password, Garbled: l.garbled, Keyboard: l.keyboard, PublicKey: l.key, Signed: l.verified, Fault: l.fault, ClientInit: l.offer, Banner: l.banner, Go: c.Sess.Go, Memory: c.Hold,
		Panicked: func(v any, stack []byte) {
			c.Sess.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(v), "stack": string(stack)}})
		}})
	grace.Stop()
	l.unsigned()
	if err != nil {
		if bad := (*ssh.IdentError)(nil); errors.As(err, &bad) && len(bad.Got) > 0 {
			c.Sess.Tag("scanner")
			c.Sess.Log(event.Event{Kind: event.Payload, Size: int64(len(bad.Got)), Data: map[string]any{"raw": event.Printable(bad.Got)}})
		}
		if l.name != "" { // sshd names him even if he only asked how he may log in
			l.refused(box.Visit{Closed: true, Many: l.tries >= maxAuth})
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
	how     string                              // the method that was accepted
	with    string                              // and the key, as sshd logs it
	signed  func()                              // tells Access that the client has its private half, which it shows after it offered it
	asked   func(accepted bool, outcome string) // records the key that would do; nil if there is none, or it has been told of
	told    func(accepted bool, outcome string) // the same, once it has been told of
	tries   int                                 // that were refused
	pid     int                                 // of the process that the machine's log names for them
	user    shell.User
	visitor box.Visit // on Linux
	watch   *capture.Watch
	wg      sync.WaitGroup

	mu    sync.Mutex
	open  int  // sessions
	envs  int  // variables recorded
	agent bool // it has asked for its keys to be passed on

	listens map[string]func() // the ends of tunnels that it has asked for, and what closes each
	shell   func() *shell.Shell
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
	no := c.Nowhere()
	if no { // the password of nobody
	} else if box.Elsewhere(l.s.d) {
		no = !box.Admits(l.s.d, l.over(), src, name, e.Password, e.Key)
	} else if e.Key != "" {
		no = !a.Key(src, name, e.Key, known)
	} else {
		no = !a.Password(src, name, e.Password, known)
	}
	l.how, l.with, l.signed = method, "", func() {}
	if l.unsigned(); e.Key != "" && !no { // it is in when it has signed, and not everybody goes on to that
		l.asked = func(accepted bool, outcome string) {
			about := maps.Clone(more)
			if outcome != "" {
				about["outcome"] = outcome
			}
			l.log(c, e, method, accepted, about)
		}
	} else {
		l.log(c, e, method, !no, more)
	}
	if e.Key != "" {
		l.signed = func() { a.Signed(src, name, e.Key) }
	}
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
		l.name = c.User()
		if l.tries++; method != "publickey" || l.tries > maxAuth/2 { // sshd says nothing of the first keys, for clients offer all they have
			l.refused(box.Visit{})
		}
		return errRefused
	}
	return nil
}

// verified records a login with a key once the signature has been checked.
func (l *login) verified(_ *ssh.Conn, right bool) {
	tell := l.asked
	if tell == nil && right { // it signed wrongly before
		tell = l.told
	}
	if tell != nil {
		l.asked, l.told = nil, tell
		tell(right, map[bool]string{false: "the signature was wrong"}[right])
	}
}

// unsigned records a key that the client only asked about, when it goes on to something else or away.
func (l *login) unsigned() {
	if l.asked != nil {
		l.asked(false, "it only asked whether the key would do")
	}
	l.asked, l.told = nil, nil
}

// fault records why a client was cut off that never got to log in.
func (l *login) fault(c *ssh.Conn, why, method string) {
	d := map[string]any{"why": event.Cut(why, 300)}
	if method != "" {
		d["method"] = event.Cut(method, 100)
	}
	if l.hassh != "" {
		d["hassh"] = l.hassh
	}
	l.sess.Log(event.Event{Kind: Fault, User: c.User(), Client: c.ClientVersion(), Data: d})
}

// over is what the source sees of the Linux machine.
func (l *login) over() *vfs.Overlay {
	return l.s.d.Homes.For(shell.HomeKey(l.sess.Src.Addr()))
}

const maxBanner = 16 << 10

// banner notes who wants to log in, and is what sshd's configuration has it say before a login, on the machines that nobody reaches from outside.
func (l *login) banner(user string) string {
	l.name = user
	if !box.Elsewhere(l.s.d) {
		return ""
	}
	files := l.over().As(0, 0)
	conf, _ := files.ReadFile("/etc/ssh/sshd_config.d/10-banner.conf")
	f := strings.Fields(string(conf[:min(len(conf), maxBanner)]))
	if len(f) < 2 || !strings.EqualFold(f[0], "Banner") {
		return ""
	}
	b, _ := files.ReadFile(f[1])
	return string(b[:min(len(b), maxBanner)])
}

// refused tells the machine's logs of a try that failed, or of the end of a connection with nothing but those.
func (l *login) refused(v box.Visit) {
	if l.s.persona == "windows" || l.s.persona == "auto" && windowsUser(l.name) {
		return
	}
	v.Failed, v.PID = true, l.pid
	l.pid = l.arrive(l.name, v).PID
}

// visit tells the machine's logs of this connection.
func (l *login) visit(name string) box.Visit { return l.arrive(name, box.Visit{PID: l.pid}) }

func (l *login) arrive(name string, v box.Visit) box.Visit {
	if v.PID == 0 {
		v.PID = shell.NextPID(l.s.d, l.sess.Src.Addr(), time.Now())
	}
	v.User, v.UID, v.From, v.Port, v.To, v.Method, v.Key, v.In = name, l.user.UID, l.sess.From().String(), l.sess.FromPort(), l.sess.DstPort, l.how, l.with, time.Now()
	if v.Failed && !box.Known(l.over(), name) {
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

// maxPassword is the longest that sshd passes on to PAM.
const maxPassword = 1024

func (l *login) password(c *ssh.Conn, p ssh.Password) error {
	if p.Change || p.Text == "" || len(p.Text) > maxPassword { // refused before PAM hears of it, which takes no time
		more := map[string]any{}
		if p.Change {
			more["new_password"] = p.New
		}
		l.log(c, event.Event{Password: p.Text}, "password", false, more)
		return errRefused
	}
	return l.offered(c, event.Event{Password: p.Text}, "password", nil)
}

// garbled records a password that came in a message which sshd hangs up on.
func (l *login) garbled(c *ssh.Conn, p string) {
	l.log(c, event.Event{Password: p}, "password", false, map[string]any{"garbled": true})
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
	e := event.Event{Key: gossh.FingerprintSHA256(k)}
	more := map[string]any{"key_type": k.Type(), "algorithm": algo, "authorized_key": strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))}
	if !usable(k, algo) {
		l.log(c, e, "publickey", false, more)
		return errRefused
	}
	return l.offered(c, e, "publickey", more)
}

// usable reports whether sshd would look for a key at all: not for one that is too short, or to be used in a way that
// it does not offer or that is another kind's.
func usable(k gossh.PublicKey, algo string) bool {
	if k.Type() == gossh.KeyAlgoRSA {
		ck, ok := k.(gossh.CryptoPublicKey)
		if !ok {
			return false
		}
		r, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		return ok && r.N.BitLen() >= 1024 && (algo == gossh.KeyAlgoRSASHA256 || algo == gossh.KeyAlgoRSASHA512)
	}
	return algo == k.Type() && slices.Contains(ssh.SignatureAlgorithms(), algo)
}

// windowsUser reports whether a name belongs on a Windows server.
func windowsUser(name string) bool {
	n := strings.ToLower(name)
	return n == "administrator" || n == "admin.win" || strings.Contains(n, `\`)
}

// serve is everything after the login.
func (l *login) serve(conn *ssh.Conn) {
	l.conn, l.name = conn, conn.User()
	l.signed()
	l.windows = l.s.persona == "windows" || l.s.persona == "auto" && windowsUser(l.name)
	if l.windows {
		l.sess.SetPersona("windows")
		l.user = shell.User{Name: l.name}
	} else {
		l.sess.SetPersona("linux")
		l.user = shell.Account(l.s.d, l.sess.Src.Addr(), l.name)
	}
	if !l.windows {
		l.visitor = l.visit(l.user.Name)
		defer func() { box.Depart(l.over(), l.visitor.ID, time.Now()) }()
	}
	l.watch = capture.Start(l.s.d, l.sess)
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()

	l.shell = sync.OnceValue(func() *shell.Shell {
		return shell.New(shell.Options{Deps: l.s.d, Sess: l.sess, User: l.name, Remote: l.remote()})
	})
	l.start(func() { l.requests() })
	_ = conn.SendRequest("hostkeys-00@openssh.com", l.hostKeys())
	if !l.windows && l.how == "publickey" {
		l.tellKey(conn)
	}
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

// tellKey sends what sshd does after a login with a key, for a client that is verbose: where it found the key, as often
// as it looked.
func (l *login) tellKey(conn *ssh.Conn) {
	file := l.user.Home + "/.ssh/authorized_keys"
	b, _ := l.over().As(0, 0).ReadFile(file)
	at := 1
	for line := range strings.Lines(string(b)) {
		if k, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line)); err == nil && strings.HasSuffix(l.with, " "+gossh.FingerprintSHA256(k)) {
			break
		}
		at++ // past the end if somebody has taken it out since
	}
	for range conn.Keys() {
		_ = conn.Debug(fmt.Sprintf("%s:%d: key options: agent-forwarding port-forwarding pty user-rc x11-forwarding", file, at))
	}
}

func (l *login) start(f func()) {
	l.wg.Add(1)
	l.sess.Go(func() { defer l.wg.Done(); f() })
}

func (l *login) channel(ctx context.Context, nc ssh.NewChannel) {
	switch nc.ChannelType() {
	case "session":
		if len(nc.ExtraData()) > 0 {
			_ = l.conn.Close()
			return
		}
		l.mu.Lock()
		full := l.open >= maxSessions
		if !full {
			l.open++
		}
		l.mu.Unlock()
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
	if nc.ChannelType() == "tun@openssh.com" {
		mode, _, _ := takeNumber(nc.ExtraData())
		if mode == 1 || mode == 2 { // point to point, or Ethernet
			_ = l.conn.Debug("Server has rejected tunnel device forwarding")
		} else {
			_ = l.conn.Debug("Unsupported tunnel device mode.")
		}
	}
	_ = nc.Reject(ssh.ConnectionFailed, "open failed")
}

func takeNumber(b []byte) (n uint32, rest []byte, ok bool) {
	if len(b) < 4 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(b), b[4:], true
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
			ok := len(r.Payload) == 0
			if proofs++; !ok && proofs <= 3 { // each costs an RSA signature
				sigs = l.prove(r.Payload)
				ok = sigs != nil
			}
			_ = r.Reply(ok, sigs)
		case "no-more-sessions@openssh.com":
			_ = r.Reply(true, nil)
		case "tcpip-forward", "streamlocal-forward@openssh.com":
			l.listen(r)
		case "cancel-tcpip-forward", "cancel-streamlocal-forward@openssh.com":
			l.unlisten(r)
		default:
			_ = r.Reply(false, nil)
		}
	}
	for _, closes := range l.listens {
		closes()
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
