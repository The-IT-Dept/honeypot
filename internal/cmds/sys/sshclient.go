package sys

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // what known_hosts is hashed with
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// ssh speaks the real protocol, in memory, with the SSH server of this machine or of another of the site. Whoever has
// one of the keys that lie about gets in where its public half is, and nobody else does.

// passKey is the password that sshpass types.
type passKey struct{}

// target is where ssh was told to go, with what its configuration says of it.
type target struct {
	name, user, host string // as given, and where that is
	port             int
	keys             []string
	jump             string
	check            string // StrictHostKeyChecking
	known            string // UserKnownHostsFile
	batch, noPass    bool
	noKey            bool
	strict           bool // ExitOnForwardFailure
	quiet            bool // it says nothing of its own but errors, and does not show the banner
	changed          bool // the host has another key than it had
	limit            time.Duration
	tries            int // at the password, 0 is 3
}

const (
	maxSSHConfig = 256 << 10
	maxJumps     = 3
)

// configured fills in what -o and the configuration files say. What is said first counts, as in ssh.
func (t *target) configured(p *shell.Proc, given []string, file string) {
	seen := map[string]bool{}
	set := func(k, v string) {
		k, v = strings.ToLower(k), strings.TrimSpace(strings.Trim(strings.TrimSpace(v), `"`))
		if v == "" || seen[k] && k != "identityfile" {
			return
		}
		seen[k] = true
		no := strings.EqualFold(v, "no")
		switch k {
		case "hostname":
			t.host = strings.ReplaceAll(v, "%h", t.host)
		case "user":
			if t.user == "" {
				t.user = v
			}
		case "port":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 && t.port == 0 {
				t.port = n
			}
		case "identityfile":
			if len(t.keys) < 16 {
				t.keys = append(t.keys, v)
			}
		case "proxyjump":
			if t.jump == "" && v != "none" {
				t.jump = v
			}
		case "stricthostkeychecking":
			t.check = strings.ToLower(v)
		case "userknownhostsfile":
			t.known = strings.Fields(v)[0]
		case "numberofpasswordprompts":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 10 {
				t.tries = n
			}
		case "loglevel":
			t.quiet = t.quiet || slices.Contains([]string{"QUIET", "FATAL", "ERROR"}, strings.ToUpper(v))
		case "exitonforwardfailure":
			t.strict = strings.EqualFold(v, "yes")
		case "batchmode":
			t.batch = strings.EqualFold(v, "yes")
		case "passwordauthentication":
			t.noPass = no
		case "pubkeyauthentication":
			t.noKey = no
		case "preferredauthentications":
			t.noPass, t.noKey = !strings.Contains(v, "password"), !strings.Contains(v, "publickey")
		case "connecttimeout":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 3600 {
				t.limit = time.Duration(n) * time.Second
			}
		}
	}
	split := func(l string) (k, v string) {
		l = strings.TrimSpace(l)
		if i := strings.IndexAny(l, "= \t"); i > 0 {
			return l[:i], strings.TrimLeft(l[i:], "= \t")
		}
		return l, ""
	}
	for _, x := range given {
		set(split(x))
	}
	files := []string{p.User.Home + "/.ssh/config", "/etc/ssh/ssh_config"}
	if file != "" {
		files = []string{p.Path(file)}
	}
	for _, f := range files {
		b, err := p.FS.ReadFile(f)
		if err != nil || len(b) > maxSSHConfig {
			continue
		}
		on := true
		for l := range strings.Lines(string(b)) {
			k, v := split(l)
			switch {
			case k == "" || strings.HasPrefix(k, "#"):
			case strings.EqualFold(k, "Host"):
				on = matches(strings.Fields(v), t.name)
			case strings.EqualFold(k, "Match"):
				on = strings.EqualFold(v, "all")
			case on:
				set(k, v)
			}
		}
	}
	if t.user == "" {
		t.user = p.User.Name
	}
	if t.port == 0 {
		t.port = 22
	}
}

// matches is how a Host line applies: one of its patterns does, and none of those with "!".
func matches(patterns []string, host string) (yes bool) {
	for _, x := range patterns[:min(len(patterns), 256)] {
		not := strings.HasPrefix(x, "!")
		if ok, _ := path.Match(strings.TrimPrefix(x, "!"), host); ok && not {
			return false
		} else if ok {
			yes = true
		}
	}
	return yes
}

// fileOf puts the user's directory in the place of "~".
func fileOf(p *shell.Proc, f string) string {
	f = strings.ReplaceAll(f, "%d", p.User.Home)
	if rest, ok := strings.CutPrefix(f, "~/"); ok {
		return p.User.Home + "/" + rest
	}
	return p.Path(f)
}

// signers are the keys that ssh offers: those it was given and that somebody may use, or the user's own.
func (t *target) signers(p *shell.Proc) (l []gossh.Signer) {
	files, own := t.keys, len(t.keys) == 0
	if own {
		for _, n := range []string{"id_rsa", "id_ecdsa", "id_ed25519"} {
			files = append(files, "~/.ssh/"+n)
		}
	}
	for _, f := range files {
		f = clip(f, 1024)
		at := fileOf(p, f)
		i, err := p.FS.Stat(at)
		if err != nil || i.Mode.IsDir() {
			if !own {
				warn(p, "Warning: Identity file %s not accessible: No such file or directory.", f)
			}
			continue
		}
		if !private(p, i, at) {
			continue
		}
		b, err := p.FS.ReadFile(at)
		if err != nil {
			warn(p, "Load key \"%s\": Permission denied", at)
			continue
		}
		k, err := gossh.ParsePrivateKey(b[:min(len(b), 64<<10)])
		if err != nil {
			if !own || len(b) > 0 {
				warn(p, "Load key \"%s\": error in libcrypto", at)
			}
			continue
		}
		l = append(l, k)
	}
	return l[:min(len(l), 5)]
}

// private reports whether nobody else may read a key, and says so if they may: then ssh does not use it.
func private(p *shell.Proc, i vfs.Info, at string) bool {
	if i.Mode.Perm()&0o077 == 0 || i.UID != p.User.UID {
		return true
	}
	warn(p, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nPermissions %04o for '%s' are too open.\nIt is required that your private key files are NOT accessible by others.\nThis private key will be ignored.\nLoad key \"%[2]s\": bad permissions", i.Mode.Perm(), at)
	return false
}

var errUnknownHost = errors.New("host key verification failed")

// trust is what ssh does about the key of a server: it looks in known_hosts, asks or adds it there.
func (t *target) trust(p *shell.Proc, a netip.Addr, k gossh.PublicKey) error {
	name := t.host
	if t.port != 22 {
		name = fmt.Sprintf("[%s]:%d", t.host, t.port)
	}
	file := fileOf(p, pick(t.known == "", "~/.ssh/known_hosts", t.known))
	line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))
	other := "" // where another key is
	for _, f := range []string{file, "/etc/ssh/ssh_known_hosts"} {
		b, _ := p.FS.ReadFile(f)
		n := 0
		for l := range bytes.Lines(b[:min(len(b), 1<<20)]) {
			n++
			names, key, ok := strings.Cut(strings.TrimSpace(string(l)), " ")
			switch {
			case !ok || !strings.HasPrefix(key, k.Type()+" ") || !knownAs(names, name):
			case strings.HasPrefix(key, line):
				return nil
			case other == "":
				other = fmt.Sprintf("%s:%d", f, n)
			}
		}
	}
	mark := gossh.FingerprintSHA256(k)
	if other != "" {
		warn(p, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nIT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\nSomeone could be eavesdropping on you right now (man-in-the-middle attack)!\nIt is also possible that a host key has just been changed.\nThe fingerprint for the ED25519 key sent by the remote host is\n%s.\nPlease contact your system administrator.\nAdd correct host key in %s to get rid of this message.\nOffending ED25519 key in %s", mark, file, other)
		if t.check == "no" || t.check == "off" {
			warn(p, "Password authentication is disabled to avoid man-in-the-middle attacks.")
			t.changed = true
			return nil
		}
		warn(p, "Host key for %s has changed and you have requested strict checking.\nHost key verification failed.", name)
		return errUnknownHost
	}
	switch {
	case t.check == "no" || t.check == "off" || t.check == "accept-new":
	case t.check == "yes":
		warn(p, "No ED25519 host key is known for %s and you have requested strict checking.\nHost key verification failed.", name)
		return errUnknownHost
	case t.batch || !p.IsTTY(0):
		warn(p, "Host key verification failed.")
		return errUnknownHost
	default:
		say(p, "The authenticity of host '%s (%s)' can't be established.\nED25519 key fingerprint is %s.\nThis key is not known by any other names.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ", name, a, mark)
		for {
			l, err := p.ReadLine()
			if l = strings.TrimSpace(l); err != nil || strings.EqualFold(l, "no") {
				warn(p, "Host key verification failed.")
				return errUnknownHost
			} else if strings.EqualFold(l, "yes") || l == mark {
				break
			}
			put(p, "Please type 'yes', 'no' or the fingerprint: ")
		}
	}
	if !t.quiet {
		warn(p, "Warning: Permanently added '%s' (ED25519) to the list of known hosts.", name)
	}
	if file != "/dev/null" {
		if _, err := p.FS.Stat(path.Dir(file)); err != nil {
			_ = p.FS.MkdirAll(path.Dir(file), 0o700)
		}
		_ = ownFS(p).AppendFile(file, []byte(hashed(p, name)+" "+line+"\n"), 0o600)
	}
	return nil
}

// hashed is a host's name as HashKnownHosts writes it.
func hashed(p *shell.Proc, name string) string {
	r := p.Deps.Machine.Seed.Rand(fmt.Sprint("salt/", name, p.Now().UnixNano()))
	salt := make([]byte, sha1.Size)
	for i := range salt {
		salt[i] = byte(r.Uint32())
	}
	return hashWith(salt, name)
}

func hashWith(salt []byte, name string) string {
	m := hmac.New(sha1.New, salt)
	_, _ = io.WriteString(m, name)
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// knownAs reports whether the first field of a line of known_hosts is about a host.
func knownAs(names, host string) bool {
	if f := strings.Split(names, "|"); len(f) == 4 && f[1] == "1" {
		salt, err := base64.StdEncoding.DecodeString(f[2])
		return err == nil && hashWith(salt, host) == names
	}
	return matches(strings.Split(names, ","), host)
}

// posted is a connection whose writes do not wait for the reader: a pipe in memory holds nothing, and both ends of SSH
// speak first.
type posted struct {
	net.Conn
	out  chan []byte
	over chan struct{}
	once sync.Once
}

func post(ctx context.Context, p *shell.Proc, c net.Conn) *posted {
	x := &posted{Conn: c, out: make(chan []byte, 16), over: make(chan struct{})}
	p.Sess.Go(func() {
		c := svc.Apart(c)
		for {
			select {
			case b := <-x.out:
				if _, err := c.Write(b); err != nil {
					_ = x.Close()
				}
			case <-ctx.Done(): // a shell that ends does not close what it had open
				_ = x.Close()
			case <-x.over: // what was written before arrives, if the other end reads it before long
				for len(x.out) > 0 {
					if _, err := c.Write(<-x.out); err != nil {
						break
					}
				}
				_ = c.Close()
				return
			}
		}
	})
	return x
}

func (x *posted) Write(b []byte) (int, error) {
	select {
	case x.out <- bytes.Clone(b):
		return len(b), nil
	case <-x.over:
		return 0, net.ErrClosed
	}
}

func (x *posted) Close() error {
	x.once.Do(func() {
		_ = x.SetWriteDeadline(time.Now().Add(time.Second))
		close(x.over)
	})
	_ = x.SetReadDeadline(time.Now())
	return nil
}

var errDenied = errors.New("permission denied")

// login connects and logs in. What went wrong has been said when it returns an error.
func (t *target) login(ctx context.Context, p *shell.Proc, c net.Conn, a netip.Addr) (*gossh.Client, error) {
	c = post(ctx, p, c)
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	conf := &gossh.ClientConfig{User: t.user, ClientVersion: "SSH-2.0-" + world.OpenSSH(p.Deps.Machine), HostKeyAlgorithms: []string{gossh.KeyAlgoED25519}}
	conf.HostKeyCallback = func(_ string, _ net.Addr, k gossh.PublicKey) error { return t.trust(p, a, k) }
	if !t.quiet {
		conf.BannerCallback = func(s string) error { _, err := io.WriteString(p.Stderr, s); return err }
	}
	if l := t.signers(p); len(l) > 0 && !t.noKey {
		conf.Auth = append(conf.Auth, gossh.PublicKeys(l...))
	}
	typed, piped := ctx.Value(passKey{}).(string)
	tries := 0
	ask := func() (string, error) {
		if t.changed {
			return "", errDenied
		}
		if tries++; piped {
			if tries > 1 {
				return "", errDenied
			}
			return typed, nil
		}
		if tries > 1 {
			warn(p, "Permission denied, please try again.")
		}
		say(p, "%s@%s's password: ", t.user, t.host)
		restore := p.Terminal(false, false)
		pw, err := p.ReadLine()
		restore()
		put(p, "\n")
		return pw, err
	}
	if !t.noPass && (piped || p.IsTTY(0) && !t.batch) {
		conf.Auth = append(conf.Auth, gossh.RetryableAuthMethod(gossh.PasswordCallback(ask), cmp.Or(t.tries, 3)))
	}
	x, chans, reqs, err := gossh.NewClientConn(c, net.JoinHostPort(t.host, strconv.Itoa(t.port)), conf)
	switch {
	case err == nil:
		return gossh.NewClient(x, chans, reqs), nil
	case strings.Contains(err.Error(), "unable to authenticate") || strings.Contains(err.Error(), errDenied.Error()):
		how := "publickey,password"
		if locate(p, a) == outside {
			if _, passwords := (&site{p: p, at: a}).greets(); !passwords {
				how = "publickey"
			}
		}
		warn(p, "%s@%s: Permission denied (%s).", t.user, t.host, how)
	case !strings.Contains(err.Error(), errUnknownHost.Error()):
		warn(p, "kex_exchange_identification: read: Connection reset by peer\r\nConnection reset by %s port %d", a, t.port)
	}
	_ = c.Close()
	return nil, errDenied
}

// dial reaches the server and logs in there, by way of others if it was told so.
func (t *target) dial(ctx context.Context, p *shell.Proc, given []string, file string, depth int) (*gossh.Client, error) {
	if t.jump == "" || depth >= maxJumps {
		a, e := reach(ctx, p, t.host, t.port, t.limit)
		switch {
		case e == noName:
			warn(p, "ssh: Could not resolve hostname %s: %s", t.host, unresolved(p, t.host))
			return nil, errDenied
		case e != fine:
			warn(p, "ssh: connect to host %s port %d: %s", t.host, t.port, e)
			return nil, errDenied
		}
		if m := box.Outside(p.Deps).Machine; locate(p, a) == here {
			ctx = svc.At(ctx, svc.Place{Machine: pick(m.Role == "", "", m.Hostname), From: a, Long: true})
		}
		c, e := join(ctx, p, a, t.port)
		if e != fine {
			warn(p, "ssh: connect to host %s port %d: %s", t.host, t.port, e)
			return nil, errDenied
		}
		return t.login(ctx, p, c, a)
	}
	by, err := t.by(ctx, p, given, file, depth)
	if err != nil {
		return nil, err
	}
	c, err := by.DialContext(ctx, "tcp", net.JoinHostPort(t.host, strconv.Itoa(t.port)))
	if err != nil {
		_ = by.Close()
		warn(p, "channel 0: open failed: connect failed: Connection refused\nstdio forwarding failed\nConnection closed by UNKNOWN port 65535")
		return nil, errDenied
	}
	a, _ := lookup(p, t.host)
	return t.login(ctx, p, c, a)
}

// by logs in to the machine that t is to be reached from.
func (t *target) by(ctx context.Context, p *shell.Proc, given []string, file string, depth int) (*gossh.Client, error) {
	first, rest, _ := strings.Cut(t.jump, ",")
	j := &target{jump: rest, check: t.check, batch: t.batch, limit: t.limit, tries: t.tries}
	j.parse(first)
	j.configured(p, given, file)
	return j.dial(ctx, p, given, file, depth+1)
}

// parse takes [user@]host[:port] apart, as given to -J, or a URL.
func (t *target) parse(s string) {
	s = clip(strings.TrimSuffix(strings.TrimPrefix(s, "ssh://"), "/"), 512)
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		t.user, s = s[:i], s[i+1:]
	}
	if h, n, err := net.SplitHostPort(s); err == nil {
		s = h
		if v, err := strconv.Atoi(n); err == nil && t.port == 0 {
			t.port = v
		}
	}
	t.name, t.host = s, s
}

// session runs a command at the other end, or a shell when there is none.
func (t *target) session(ctx context.Context, p *shell.Proc, c *gossh.Client, command string, tty bool, in io.Reader) int {
	s, err := c.NewSession()
	if err != nil {
		return 255
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	s.Stdout, s.Stderr = p.Stdout, p.Stderr
	if tty {
		cols, rows := p.Size()
		_ = s.RequestPty("xterm-256color", max(rows, 1), max(cols, 1), gossh.TerminalModes{})
		if s.Stderr = p.Stdout; p.IsTTY(1) {
			s.Stdout, s.Stderr = &cooked{w: p.Stdout}, &cooked{w: p.Stdout}
		}
		defer p.Terminal(true, false)()
		if f, err := p.Open(ctx, "/dev/tty"); err == nil {
			in = f
			defer func() { _ = f.Close() }()
		}
	}
	w, err := s.StdinPipe()
	if err != nil {
		return 255
	}
	if in != nil {
		p.Thread(ctx, func() { // one of ours, or the turn it gives up while it reads would be that of the wait below
			_, _ = io.Copy(w, in)
			_ = w.Close()
		})
	} else {
		_ = w.Close()
	}
	if command == "" {
		err = s.Shell()
	} else {
		err = s.Start(command)
	}
	if err == nil {
		err = s.Wait()
	}
	if exit := (*gossh.ExitError)(nil); errors.As(err, &exit) {
		if exit.Signal() != "" {
			return 255
		}
		return exit.ExitStatus()
	} else if err != nil {
		if ctx.Err() == nil {
			warn(p, "Connection to %s closed by remote host.", t.host)
		}
		return 255
	}
	return 0
}

// cooked takes away the carriage returns that the far terminal put before its line ends: this one adds its own.
type cooked struct {
	w    io.Writer
	held bool // the last piece ended with one
}

func (c *cooked) Write(b []byte) (int, error) {
	out := b
	if c.held {
		out = append([]byte("\r"), b...)
	}
	if c.held = bytes.HasSuffix(out, []byte("\r")); c.held {
		out = out[:len(out)-1]
	}
	if _, err := c.w.Write(bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n"))); err != nil {
		return 0, err
	}
	return len(b), nil
}

const (
	maxCopied = 2000      // files of one scp
	maxCopy   = 256 << 20 // and what of their bytes crosses the wire
	maxWired  = 8 << 20   // of one file: a longer one is copied from disk to disk
	wireSpeed = 1100 << 20
)

// copier moves files between this machine and the other end.
type copier struct {
	ctx   context.Context //nolint:containedctx // it lives as long as the command
	p     *shell.Proc
	c     *sftp.Client
	far   *vfs.FS // the disk at the other end, as whoever logged in may use it; nil if it is not one of ours
	files int
	left  int64
	moved int64
	quiet bool
	said  func(name string) // is told of each file, by its name at the other end or here
}

func newCopier(ctx context.Context, p *shell.Proc, c *gossh.Client, t *target, quiet bool) (*copier, error) {
	x, err := sftp.NewClient(c)
	return &copier{ctx: ctx, p: p, c: x, far: t.disk(ctx, p), left: maxCopy, quiet: quiet, said: func(string) {}}, err
}

// machine is the one that t is, as root there; nil if it is not one of ours.
func (t *target) machine(ctx context.Context, p *shell.Proc) *shell.Proc {
	a, ok := lookup(p, t.host)
	switch {
	case ok && locate(p, a) == neighbour:
		return onPeer(ctx, p, a)
	case !ok || locate(p, a) != here || box.Of(p.Deps) != nil:
		return nil
	}
	return p
}

// disk is that of the same machine, as whoever logged in there may use it.
func (t *target) disk(ctx context.Context, p *shell.Proc) *vfs.FS {
	q := t.machine(ctx, p)
	if q == nil {
		return nil
	}
	u, ok := q.LookupUser(t.user)
	if !ok {
		return nil
	}
	return q.Deps.Homes.For(shell.HomeKey(p.Sess.Src.Addr())).As(u.UID, u.GID)
}

// long copies a file of which only the beginning crossed the wire from one disk to the other, in the time that all of it
// would have taken.
func (x *copier) long(from *vfs.FS, name string, to *vfs.FS, at string, i vfs.Info) error {
	if !x.p.Sleep(x.ctx, time.Duration(float64(i.Len())/wireSpeed*float64(time.Second))) {
		return x.ctx.Err()
	}
	return to.CopyFrom(from, name, at, i.Mode.Perm())
}

func (x *copier) progress(name string, n int64) {
	if x.p.IsTTY(1) && !x.quiet {
		size := fmt.Sprintf("%d", n)
		if n >= 10_000 {
			size = fmt.Sprintf("%dKB", n>>10)
		}
		if n >= 10_000<<10 {
			size = fmt.Sprintf("%dMB", n>>20)
		}
		if n >= 10_000<<20 {
			size = fmt.Sprintf("%dGB", n>>30)
		}
		speed, took := fmt.Sprintf("%5.1fMB/s", 1+float64(n%97)/3), 0
		if n > maxWired {
			speed, took = "  1.1GB/s", int(min(n/wireSpeed, 60))
		}
		say(x.p, "%-50s 100%% %5s %s   %02d:%02d    \n", clip(name, 50), size, speed, took/60, took%60)
	}
}

func (x *copier) put(from, to string, deep bool) bool {
	i, err := x.p.FS.Stat(from)
	if x.files++; err != nil || x.files > maxCopied {
		warn(x.p, "scp: stat local \"%s\": No such file or directory", from)
		return false
	}
	if i.Mode.IsDir() {
		if !deep {
			warn(x.p, "scp: local \"%s\" is not a regular file\nscp: failed to upload file %[1]s to %s", from, to)
			return false
		}
		x.said(from + "/")
		_ = x.c.Mkdir(to)
		l, _ := x.p.FS.ReadDir(from)
		ok := true
		for _, y := range l {
			ok = x.put(from+"/"+y.Name, to+"/"+y.Name, deep) && ok
		}
		return ok
	}
	x.said(from)
	src, err := x.p.FS.Open(from)
	wired := int64(0)
	if err == nil {
		wired = min(src.Size(), maxWired)
	}
	if x.left -= wired; err != nil || x.left < 0 {
		warn(x.p, "scp: local open \"%s\": Permission denied", from)
		return false
	}
	f, err := x.c.Create(to)
	if err == nil {
		_, err = f.ReadFrom(io.NewSectionReader(src, 0, wired)) // a packet at a time
		_ = f.Close()
		_ = x.c.Chmod(to, i.Mode.Perm())
	}
	if err == nil && src.Size() > wired && x.far != nil {
		if at, e := x.c.RealPath(to); e == nil {
			err = x.long(x.p.FS, from, x.far, at, i)
		}
	}
	if err != nil {
		warn(x.p, "scp: dest open \"%s\": %s\nscp: failed to upload file %s to %[1]s", to, sftpError(err), from)
		return false
	}
	x.moved += i.Len()
	x.progress(path.Base(from), i.Len())
	return true
}

func (x *copier) get(from, to string, deep bool) bool {
	i, err := x.c.Stat(from)
	if x.files++; err != nil || x.files > maxCopied {
		warn(x.p, "scp: %s: No such file or directory", from)
		return false
	}
	if i.IsDir() {
		if !deep {
			warn(x.p, "scp: download %s: not a regular file", from)
			return false
		}
		x.said(from + "/")
		_ = x.p.FS.MkdirAll(to, 0o755)
		l, _ := x.c.ReadDir(from)
		ok := true
		for _, y := range l {
			ok = x.get(from+"/"+y.Name(), to+"/"+y.Name(), deep) && ok
		}
		return ok
	}
	x.said(from)
	most := i.Size()
	var big vfs.Info
	if most > maxWired && x.far != nil {
		if at, e := x.c.RealPath(from); e == nil {
			big, _ = x.far.Stat(at)
		}
	}
	if big.Node != nil {
		most = 64 << 10 // which is enough for the log
	}
	f, err := x.c.Open(from)
	var b []byte
	if err == nil {
		h := budget.From(x.ctx)
		b, err = h.ReadAll(f, min(most, maxWired, max(x.left, 0)))
		defer func() { h.Release(int64(len(b))) }() // which the file has then
		_ = f.Close()
	}
	if err != nil {
		warn(x.p, "scp: remote open \"%s\": %s", from, sftpError(err))
		return false
	}
	if x.left -= int64(len(b)); x.left <= 0 {
		warn(x.p, "scp: Connection closed")
		return false
	}
	if big.Node != nil {
		err = x.long(x.far, big.Path, x.p.FS, to, big)
	} else {
		err = x.p.FS.GiveFile(to, b, i.Mode().Perm())
	}
	if err != nil {
		if x.ctx.Err() == nil {
			warn(x.p, "scp: open local \"%s\": %s", to, pick(errors.Is(err, fs.ErrNotExist), "No such file or directory", pick(errors.Is(err, syscall.ENOSPC), "No space left on device", "Permission denied")))
		}
		return false
	}
	x.moved += i.Size()
	x.progress(path.Base(from), i.Size())
	return true
}

func sftpError(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	}
	return "Failure"
}

// remotePath takes host:path apart. A name with a slash before the colon is a file here.
func remotePath(s string) (host, file string, ok bool) {
	if r, is := strings.CutPrefix(s, "scp://"); is {
		host, file, _ = strings.Cut(r, "/")
		return host, file, true
	}
	host, file, ok = strings.Cut(s, ":")
	return host, file, ok && host != "" && !strings.Contains(host, "/")
}

// isDir reports whether there is a directory of that name at the other end.
func (x *copier) isDir(name string) bool {
	i, err := x.c.Stat(name)
	return err == nil && i.IsDir()
}

// copy is one source of scp, or of rsync, to or from the other end.
func (x *copier) copy(from, to string, up, deep, inside bool) bool {
	if up {
		to = pick(to == "", ".", to)
		if x.isDir(to) && !inside {
			to = path.Join(to, path.Base(from))
		}
		return x.put(x.p.Path(from), to, deep)
	}
	at := x.p.Path(to)
	if i, err := x.p.FS.Stat(at); err == nil && i.Mode.IsDir() && !inside {
		at = path.Join(at, path.Base(from))
	}
	l := []string{from}
	if strings.ContainsAny(from, "*?[") {
		if l, _ = x.c.Glob(from); len(l) == 0 {
			warn(x.p, "scp: %s: No such file or directory", from)
			return false
		}
	}
	ok := true
	for _, f := range l[:min(len(l), maxCopied)] {
		if len(l) > 1 {
			at = path.Join(x.p.Path(to), path.Base(f))
		}
		ok = x.get(f, at, deep) && ok
	}
	return ok
}

// prompt is sftp's own language, as much of it as people use.
func (x *copier) prompt(ctx context.Context, name string) int {
	put(x.p, "Connected to "+name+".\n")
	dir, _ := x.c.Getwd()
	abs := func(s string) string {
		if s == "" {
			return dir
		} else if path.IsAbs(s) {
			return path.Clean(s)
		}
		return path.Join(dir, s)
	}
	in := bufio.NewReader(io.LimitReader(&byKey{x.p}, 1<<20))
	for ctx.Err() == nil {
		put(x.p, "sftp> ")
		l, err := in.ReadString('\n')
		if !x.p.IsTTY(0) && l != "" {
			put(x.p, strings.TrimRight(l, "\n")+"\n")
		}
		f := append(strings.Fields(l), "", "")
		deep := slices.Contains(f, "-r")
		f = slices.DeleteFunc(f, func(s string) bool { return strings.HasPrefix(s, "-") })
		switch f[0] {
		case "":
		case "bye", "exit", "quit":
			return 0
		case "pwd":
			put(x.p, "Remote working directory: "+dir+"\n")
		case "lpwd":
			put(x.p, "Local working directory: "+x.p.Path(".")+"\n")
		case "cd":
			if d := abs(f[1]); x.isDir(d) {
				dir = d
			} else {
				warn(x.p, "stat %s: No such file or directory", d)
			}
		case "ls", "dir":
			list, err := x.c.ReadDir(abs(f[1]))
			if err != nil {
				warn(x.p, "Can't ls: \"%s\" not found", abs(f[1]))
			}
			for _, i := range list {
				if strings.HasPrefix(i.Name(), ".") {
					continue
				}
				if strings.Contains(l, "-l") {
					say(x.p, "%s    ? %-8d %-8d %8d %s %s\n", i.Mode(), 0, 0, i.Size(), i.ModTime().UTC().Format("Jan _2 15:04"), i.Name())
				} else {
					put(x.p, i.Name()+"\n")
				}
			}
		case "get":
			say(x.p, "Fetching %s to %s\n", abs(f[1]), pick(f[2] == "", path.Base(f[1]), f[2]))
			x.copy(abs(f[1]), pick(f[2] == "", path.Base(f[1]), f[2]), false, deep, false)
		case "put":
			say(x.p, "Uploading %s to %s\n", f[1], abs(pick(f[2] == "", path.Base(f[1]), f[2])))
			x.copy(f[1], abs(pick(f[2] == "", path.Base(f[1]), f[2])), true, deep, false)
		case "rm":
			say(x.p, "Removing %s\n", abs(f[1]))
			if err := x.c.Remove(abs(f[1])); err != nil {
				warn(x.p, "remote delete %s: %s", abs(f[1]), sftpError(err))
			}
		case "mkdir":
			if err := x.c.Mkdir(abs(f[1])); err != nil {
				warn(x.p, "remote mkdir \"%s\": %s", abs(f[1]), sftpError(err))
			}
		case "chmod":
			if n, err := strconv.ParseUint(f[1], 8, 12); err == nil && len(f) > 2 {
				say(x.p, "Changing mode on %s\n", abs(f[2]))
				_ = x.c.Chmod(abs(f[2]), fs.FileMode(n))
			}
		default:
			warn(x.p, "Invalid command.")
		}
		if err != nil {
			return 0
		}
	}
	return 255
}

// byKey reads p's input a line at a time, so that what comes after the last command is left.
type byKey struct{ p *shell.Proc }

func (t *byKey) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	return t.p.Stdin.Read(b[:1])
}

// copyID is ssh-copy-id: a public key that does not open the other end yet goes to the end of authorized_keys there. It
// tries that with everything else that ssh was told to use, so a key given with -o IdentityFile that opens it has the new
// one skipped, unless -f says not to look.
func copyID(ctx context.Context, p *shell.Proc, t *target, o *opts, file string) int {
	const me = "/usr/bin/ssh-copy-id: "
	b, err := p.FS.ReadFile(file)
	if err != nil {
		warn(p, "\n"+me+"ERROR: failed to open ID file '%s': No such file\n", file)
		return 1
	}
	put(p, me+"INFO: Source of key(s) to be installed: \""+file+"\"\n")
	if !o.has("f") {
		put(p, me+"INFO: attempting to log in with the new key(s), to filter out any that are already installed\n")
		with := *t
		with.noPass = true
		if mine := strings.TrimSuffix(file, ".pub"); exists(p, mine) {
			with.keys = append([]string{mine}, t.keys...)
		}
		var said bytes.Buffer
		q := *p
		q.Stderr = &said
		c, err := with.dial(ctx, &q, o.all("o"), o.get("F", ""), 0)
		switch {
		case err == nil:
			_ = c.Close()
			put(p, "\n"+me+"WARNING: All keys were skipped because they already exist on the remote system.\n\t\t(if you think this is a mistake, you may want to use -f option)\n\n")
			return 0
		case !strings.Contains(said.String(), "Permission denied"):
			warn(p, "\n"+me+"ERROR: %s\n", strings.ReplaceAll(strings.TrimSpace(said.String()), "\n", "\nERROR: "))
			return 1
		}
		put(p, me+"INFO: 1 key(s) remain to be installed -- if you are prompted now it is to install the new keys\n")
	}
	c, err := t.dial(ctx, p, o.all("o"), o.get("F", ""), 0)
	if err != nil {
		return 1
	}
	defer func() { _ = c.Close() }()
	line := append(bytes.TrimSpace(b[:min(len(b), 16<<10)]), '\n')
	if st := t.session(ctx, p, c, "exec sh -c 'cd ; umask 077 ; mkdir -p .ssh && cat >> .ssh/authorized_keys || exit 1'", false, bytes.NewReader(line)); st != 0 {
		return st
	}
	say(p, "\nNumber of key(s) added: 1\n\nNow try logging into the machine, with:   \"ssh '%s@%s'\"\nand check to make sure that only the key(s) you wanted were added.\n\n", t.user, t.host)
	return 0
}

// newestKey is the public key that ssh-copy-id takes when it is told none.
func newestKey(p *shell.Proc) (file string) {
	var at time.Time
	l, _ := p.FS.ReadDir(p.User.Home + "/.ssh")
	for _, i := range l {
		if strings.HasPrefix(i.Name, "id") && strings.HasSuffix(i.Name, ".pub") && i.MTime.After(at) {
			file, at = p.User.Home+"/.ssh/"+i.Name, i.MTime
		}
	}
	return file
}

// near reports whether a host is this machine or another of the site, whose servers answer.
func near(p *shell.Proc, host string) bool {
	a, ok := lookup(p, host)
	return ok && (locate(p, a) == here || locate(p, a) == neighbour)
}

// serverKeys are the public keys, without comments, of the server at an address.
func serverKeys(ctx context.Context, p *shell.Proc, a netip.Addr) (l []string) {
	if locate(p, a) == outside {
		k, err := (&site{p: p, at: a}).key()
		if err != nil {
			return nil
		}
		return []string{strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k.PublicKey())))}
	}
	if m := box.Outside(p.Deps).Machine; isDevice(m, a) {
		return []string{strings.TrimSpace(gearKey(m, a))}
	}
	q := p
	if locate(p, a) == neighbour {
		q = onPeer(ctx, p, a)
	}
	if q == nil {
		return nil
	}
	f := q.Deps.Homes.For(shell.HomeKey(p.Sess.Src.Addr())).As(0, 0)
	if box.Of(q.Deps) == nil {
		for _, k := range []string{"ed25519", "rsa", "ecdsa"} {
			b, _ := f.ReadFile("/etc/ssh/ssh_host_" + k + "_key.pub")
			if f := strings.Fields(string(b)); len(f) > 1 {
				l = append(l, f[0]+" "+f[1])
			}
		}
	}
	return l
}
