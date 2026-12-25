package ssh

import (
	"context"
	"encoding/binary"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/xcrypto/ssh"
)

// terminal is a shell of either kind.
type terminal interface {
	Run(ctx context.Context, src string) int
	Interactive(ctx context.Context) int
	Resize(cols, rows int)
}

// session is one session channel: at most one program, and the requests that set it up.
type session struct {
	l    *login
	ch   ssh.Channel
	env  map[string]string
	tty  bool
	cols int
	rows int

	x11     bool // it has asked for its display to be used
	started bool
	done    chan struct{} // closed when the program has ended
	mu      sync.Mutex
	sh      terminal // nil until it runs, and for programs that are not shells
	rec     svc.Recording
	kill    context.CancelCauseFunc
	signal  string // that ended the program
}

func (l *login) session(ctx context.Context, nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	s := &session{l: l, ch: seen{ch, l.sess}, env: map[string]string{}, kill: cancel, done: make(chan struct{})}
	for r := range reqs {
		s.request(ctx, r)
	}
	if s.started { // what was typed before the client left is still worth a moment
		select {
		case <-s.done:
		case <-ctx.Done():
		case <-time.After(parting):
		}
	}
}

// seen is a channel whose session is told what goes to the visitor, since on the wire it is encrypted.
type seen struct {
	ssh.Channel
	sess *svc.Session
}

func (s seen) Write(p []byte) (int, error) {
	s.sess.Sent(p)
	return s.Channel.Write(p)
}

// parting is how long sshd waits for a program whose client has gone. A Linux shell goes on by itself after that, the rest
// end.
const parting = 3 * time.Second

func (s *session) request(ctx context.Context, r *ssh.Request) {
	ok := false
	parsed := func(m any) bool { // sshd hangs up on a request that is cut short, or goes on past its end
		if gossh.Unmarshal(r.Payload, m) == nil {
			return true
		}
		_ = s.l.conn.Close()
		return false
	}
	var run func(context.Context) int
	switch r.Type {
	case "pty-req":
		var m struct {
			Term                      string
			Cols, Rows, Width, Height uint32
			Modes                     string
		}
		if ok = !s.tty && !s.started && parsed(&m); ok {
			s.tty, s.cols, s.rows = true, size(m.Cols, 80), size(m.Rows, 24)
			if len(m.Term) < 64 && plain(m.Term) {
				s.env["TERM"] = m.Term
			}
		}
	case "env":
		var m struct{ Name, Value string }
		ok = !s.started && parsed(&m) && s.setenv(m.Name, m.Value)
	case "window-change":
		var m struct{ Cols, Rows, Width, Height uint32 }
		if ok = parsed(&m); ok && s.tty {
			s.resize(size(m.Cols, 80), size(m.Rows, 24))
		}
	case "signal":
		var m struct{ Name string }
		if parsed(&m) {
			ok = s.sendSignal(m.Name)
		}
	case "shell":
		if len(r.Payload) > 0 {
			_ = s.l.conn.Close()
			return
		}
		if ok = !s.started; ok {
			run = func(ctx context.Context) int { return s.shell(ctx, "", true) }
		}
	case "exec":
		var m struct{ Command string }
		if ok = !s.started && parsed(&m); ok {
			run = func(ctx context.Context) int { return s.exec(ctx, m.Command) }
		}
	case "subsystem":
		var m struct{ Name string }
		if ok = !s.started && parsed(&m) && m.Name == "sftp"; ok {
			run = s.sftp
		}
	case "auth-agent-req@openssh.com":
		s.l.mu.Lock()
		ok = !s.started && !s.l.agent // once for a connection
		s.l.agent = s.l.agent || ok
		s.l.mu.Unlock()
		if ok {
			s.l.sess.Log(event.Event{Kind: event.Forward, Data: map[string]any{"target": "agent", "type": r.Type}})
		}
	case "x11-req":
		ok = !s.started && !s.x11
		s.x11 = s.x11 || ok
	}
	if run != nil {
		_ = s.ch.Start() // sshd does so before it answers
	}
	_ = r.Reply(ok, nil)
	if run == nil {
		return
	}
	s.started = true
	s.l.start(func() {
		defer close(s.done)
		defer func() { _ = s.ch.Close() }()
		status := run(ctx)
		_ = s.ch.CloseWrite()
		s.mu.Lock()
		sig := s.signal
		s.mu.Unlock()
		if sig != "" {
			_ = s.ch.SendRequest("exit-signal", gossh.Marshal(struct {
				Name          string
				Core          bool
				Message, Lang string
			}{Name: sig}))
			return
		}
		_ = s.ch.SendRequest("exit-status", binary.BigEndian.AppendUint32(nil, uint32(status))) //nolint:gosec // an exit status
	})
}

func size(n uint32, d int) int {
	if n == 0 || n > 1000 {
		return d
	}
	return int(n)
}

func plain(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// setenv takes the variables Ubuntu's sshd_config does: LANG and LC_*.
func (s *session) setenv(name, value string) bool {
	ok := (name == "LANG" || strings.HasPrefix(name, "LC_")) && plain(name) && len(name) < 64 && len(value) < 4096 &&
		utf8.ValidString(value) && !strings.Contains(value, "\x00") && len(s.env) < 32
	if ok {
		s.env[name] = value
	}
	s.l.mu.Lock()
	s.l.envs++
	record := s.l.envs <= 50
	s.l.mu.Unlock()
	if record {
		s.l.sess.Log(event.Event{Kind: Env, Data: map[string]any{"name": name, "value": value, "accepted": ok}})
	}
	return ok
}

func (s *session) resize(cols, rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cols, s.rows = cols, rows
	if s.sh != nil {
		s.sh.Resize(cols, rows)
	}
	if s.rec != nil {
		s.rec.Resize(cols, rows)
	}
}

// sendSignal ends the program, as every signal sshd passes on does by default. An interactive bash ignores the gentle
// ones. For root there is no monitor process that could pass them on, so sshd refuses.
func (s *session) sendSignal(name string) bool {
	if !s.l.windows && s.l.user.UID == 0 {
		return false
	}
	if !s.started || !slices.Contains([]string{"ABRT", "ALRM", "FPE", "HUP", "ILL", "INT", "KILL", "PIPE", "QUIT", "SEGV", "TERM", "USR1", "USR2"}, name) {
		return false
	}
	if s.tty && slices.Contains([]string{"INT", "QUIT", "TERM"}, name) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signal == "" {
		s.signal = name
	}
	s.kill(shell.ErrKilled)
	return true
}

func (s *session) exec(ctx context.Context, src string) int {
	if args, ok := scpArgs(src); ok {
		return s.scp(ctx, src, args)
	}
	return s.shell(ctx, src, false)
}

// shell runs src, or an interactive shell.
func (s *session) shell(ctx context.Context, src string, interactive bool) int {
	l := s.l
	in, out, errs := io.Reader(s.ch), io.Writer(s.ch), io.Writer(untilKilled{s.ch.Stderr(), s})
	s.mu.Lock()
	if s.tty {
		in, out, s.rec = capture.Record(l.s.d, l.sess, s.cols, s.rows, s.ch, s.ch)
		errs = out
		defer s.rec.Close()
	} else {
		var end func()
		out, errs, end = capture.Exec(l.s.d, l.sess, src, out, errs)
		defer end()
	}
	o := shell.Options{Deps: l.s.d, Sess: l.sess, User: l.name, Env: s.env, TTY: s.tty, Cols: s.cols, Rows: s.rows,
		Stdin: in, Stdout: out, Stderr: errs, Remote: l.remote(), Paced: true}
	var sh terminal
	if l.windows {
		sh = winshell.New(o, false)
	} else {
		sh = s.linux(o, src)
	}
	s.sh = sh
	s.mu.Unlock()
	if interactive {
		return sh.Interactive(ctx)
	}
	status := sh.Run(ctx, src)
	if u, ok := sh.(interface{ Signalled() int }); ok {
		s.mu.Lock()
		if n := u.Signalled(); n != 0 && s.signal == "" {
			s.signal = signalName(n)
		}
		s.mu.Unlock()
	}
	return status
}

// signalName is what sshd tells the client that a program died of.
func signalName(n int) string {
	if name := map[int]string{1: "HUP", 2: "INT", 3: "QUIT", 4: "ILL", 6: "ABRT", 8: "FPE", 9: "KILL", 10: "USR1", 11: "SEGV", 12: "USR2",
		13: "PIPE", 14: "ALRM", 15: "TERM"}[n]; name != "" {
		return name
	}
	return "SIG@openssh.com"
}

// untilKilled is a program's standard error. What the shell says of its end is not for the client.
type untilKilled struct {
	io.Writer
	s *session
}

func (u untilKilled) Write(p []byte) (int, error) {
	u.s.mu.Lock()
	dead := u.s.signal != ""
	u.s.mu.Unlock()
	if dead {
		return len(p), nil
	}
	return u.Writer.Write(p)
}

// linux opens a shell that the machine's logs know of.
func (s *session) linux(o shell.Options, src string) *shell.Shell {
	l, tty := s.l, ""
	o.Env["XDG_SESSION_ID"], o.PID = strconv.Itoa(l.visitor.ID), l.visitor.PID
	if s.tty {
		tty = box.Sit(l.s.d.Machine, l.over(), l.visitor.ID)
		o.Env["SSH_TTY"], o.Last = "/dev/"+tty, box.Previous(l.over(), l.visitor.ID)
	}
	o.Stays = true
	in := &visited{Reader: o.Stdin}
	o.Stdin = in
	logs := func(first bool) {
		box.Authlog(l.s.d, l.over(), time.Now(), first)
		box.Accesslog(l.s.d, l.sess.Src.Addr(), l.over(), time.Now())
	}
	o.OnCommand = func(*event.Event) bool { logs(false); return true }
	o.Line = tty
	var sh *shell.Shell
	if src != "" {
		o.OnStart = func() {
			box.Settle(l.over(), sh.Sys().Procs) // or the logs would have another number than ps
			logs(strings.Contains(src, "log") || strings.Contains(src, "/var"))
		}
	}
	sh = shell.New(o)
	in.first = func() {
		box.Settle(l.over(), sh.Sys().Procs)
		logs(true)
	}
	return sh
}

// visited is input that does something before the first of it is handed over: by then the shell is running, and nothing
// that was typed is.
type visited struct {
	io.Reader
	once  sync.Once
	first func()
}

func (v *visited) Read(p []byte) (int, error) {
	n, err := v.Reader.Read(p)
	if n > 0 {
		v.once.Do(v.first)
	}
	return n, err
}

// remote is both ends of the connection, as SSH_CONNECTION has them.
func (l *login) remote() string {
	m := l.s.d.Machine
	to := m.PrivateIP
	if l.windows {
		to = m.WinIP
	}
	return strings.Join([]string{l.sess.Src.Addr().String(), itoa(l.sess.Src.Port()), to.String(), itoa(l.sess.DstPort)}, " ")
}
