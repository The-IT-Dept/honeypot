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

	started bool
	done    chan struct{} // closed when the program has ended
	mu      sync.Mutex
	sh      terminal // nil until it runs, and for programs that are not shells
	rec     svc.Recording
	kill    context.CancelFunc
	signal  string // that ended the program
}

func (l *login) session(ctx context.Context, nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &session{l: l, ch: ch, env: map[string]string{}, kill: cancel, done: make(chan struct{})}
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

// parting is how long a program may go on with what it was given when its client has gone.
const parting = 3 * time.Second

func (s *session) request(ctx context.Context, r *ssh.Request) {
	ok := false
	var run func(context.Context) int
	switch r.Type {
	case "pty-req":
		var m struct {
			Term                      string
			Cols, Rows, Width, Height uint32
			Modes                     string
		}
		if ok = !s.tty && !s.started && gossh.Unmarshal(r.Payload, &m) == nil; ok {
			s.tty, s.cols, s.rows = true, size(m.Cols, 80), size(m.Rows, 24)
			if len(m.Term) < 64 && plain(m.Term) {
				s.env["TERM"] = m.Term
			}
		}
	case "env":
		ok = s.setenv(r.Payload)
	case "window-change":
		var m struct{ Cols, Rows, Width, Height uint32 }
		if ok = s.tty && gossh.Unmarshal(r.Payload, &m) == nil; ok {
			s.resize(size(m.Cols, 80), size(m.Rows, 24))
		}
	case "signal":
		var m struct{ Name string }
		if gossh.Unmarshal(r.Payload, &m) == nil {
			ok = s.sendSignal(m.Name)
		}
	case "shell":
		if ok = !s.started; ok {
			run = func(ctx context.Context) int { return s.shell(ctx, "") }
		}
	case "exec":
		var m struct{ Command string }
		if ok = !s.started && gossh.Unmarshal(r.Payload, &m) == nil; ok {
			run = func(ctx context.Context) int { return s.exec(ctx, m.Command) }
		}
	case "subsystem":
		var m struct{ Name string }
		if ok = !s.started && gossh.Unmarshal(r.Payload, &m) == nil && m.Name == "sftp"; ok {
			run = s.sftp
		}
	case "auth-agent-req@openssh.com":
		ok = true
		s.l.sess.Log(event.Event{Kind: event.Forward, Data: map[string]any{"target": "agent", "type": r.Type}})
	case "x11-req":
		ok = true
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
func (s *session) setenv(payload []byte) bool {
	var m struct{ Name, Value string }
	if gossh.Unmarshal(payload, &m) != nil {
		return false
	}
	ok := !s.started && (m.Name == "LANG" || strings.HasPrefix(m.Name, "LC_")) && plain(m.Name) && len(m.Name) < 64 && len(m.Value) < 4096 &&
		utf8.ValidString(m.Value) && !strings.Contains(m.Value, "\x00") && len(s.env) < 32
	if ok {
		s.env[m.Name] = m.Value
	}
	s.l.mu.Lock()
	s.l.envs++
	record := s.l.envs <= 50
	s.l.mu.Unlock()
	if record {
		s.l.sess.Log(event.Event{Kind: Env, Data: map[string]any{"name": m.Name, "value": m.Value, "accepted": ok}})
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

// sendSignal ends the program, as every signal sshd passes on does by default. An interactive bash ignores the gentle ones.
func (s *session) sendSignal(name string) bool {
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
	s.kill()
	return true
}

func (s *session) exec(ctx context.Context, src string) int {
	if src == "" { // sshd starts a login shell
		return s.shell(ctx, "")
	}
	if args, ok := scpArgs(src); ok {
		return s.scp(ctx, src, args)
	}
	return s.shell(ctx, src)
}

// shell runs src, or an interactive shell when it is empty.
func (s *session) shell(ctx context.Context, src string) int {
	l := s.l
	in, out, errs := io.Reader(s.ch), io.Writer(s.ch), s.ch.Stderr()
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
		Stdin: in, Stdout: out, Stderr: errs, Remote: l.remote()}
	var sh terminal
	if l.windows {
		sh = winshell.New(o, false)
	} else {
		sh = s.linux(o, src)
	}
	s.sh = sh
	s.mu.Unlock()
	if src == "" {
		return sh.Interactive(ctx)
	}
	return sh.Run(ctx, src)
}

// linux opens a shell that the machine's logs know of.
func (s *session) linux(o shell.Options, src string) *shell.Shell {
	l, tty := s.l, ""
	o.Env["XDG_SESSION_ID"] = strconv.Itoa(l.visitor.ID)
	if s.tty {
		tty = box.Sit(l.s.d.Machine, l.over(), l.visitor.ID)
		o.Env["SSH_TTY"] = "/dev/" + tty
	}
	in := &visited{Reader: o.Stdin}
	o.Stdin = in
	o.OnCommand = func(*event.Event) bool { box.Authlog(l.s.d, l.over(), time.Now(), false); return true }
	sh := shell.New(o)
	sh.Sys().TTY = tty
	in.first = func() {
		box.Settle(l.over(), sh.Sys().Procs)
		box.Authlog(l.s.d, l.over(), time.Now(), true)
	}
	if src != "" && (strings.Contains(src, "log") || strings.Contains(src, "/var")) {
		in.once.Do(in.first)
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
