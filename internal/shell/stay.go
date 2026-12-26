package shell

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A server does not stop what somebody started because they hung up: sshd loses its client, and the script it was given
// goes on, and so does whatever that put in the background. Loaders count on it, and their later stages are what is
// worth seeing. So the context of what a login starts is not that of the connection. It has a life of its own, which
// ends after leftLife, or later if one of its programs listens, and there is room for so many logins that go on without
// anybody.

const (
	leftLife    = 10 * time.Minute // how long what a visitor left goes on
	maxLeft     = 512              // logins, cron's jobs and so on that go on by themselves
	maxLeftEach = 32               // of one source
	maxUnread   = 200              // lines typed ahead that are recorded although they were not run
)

// ErrKilled as the cause of the end of a context given to Run or Interactive ends the login too. With any other the
// client has only gone.
var ErrKilled = errors.New("killed by its host")

// room is what is left of the places for those that go on by themselves.
var room = struct {
	sync.Mutex
	all  int
	each map[string]int
}{each: map[string]int{}}

// berth takes one for src. The function gives it back.
func berth(src netip.Addr) (free func(), ok bool) {
	k := HomeKey(src)
	room.Lock()
	defer room.Unlock()
	if room.all >= maxLeft || room.each[k] >= maxLeftEach {
		return nil, false
	}
	room.all++
	room.each[k]++
	return sync.OnceFunc(func() {
		room.Lock()
		defer room.Unlock()
		room.all--
		if room.each[k]--; room.each[k] == 0 {
			delete(room.each, k)
		}
	}), true
}

// alive is the context of what the login starts.
func (s *Shell) alive(ctx context.Context) context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	root := context.WithoutCancel(ctx)
	switch {
	case s.o.Life != nil:
		root = s.o.Life
	case s.o.Bare != nil:
		root, s.life = ctx, nil
	}
	if s.life == nil || s.life.Err() != nil {
		s.life, s.die = context.WithCancelCause(root)
	}
	return s.life
}

func (s *Shell) kill() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.die(errKilled)
}

// leave lets what the login started go on without it, if there is a place for that: until all of it is over, or for
// leftLife. Without one it ends now.
func (s *Shell) leave() bool {
	l := s.lim
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users == 0 || l.over != nil {
		return true
	}
	free, ok := berth(s.sys.Sess.Src.Addr())
	if ok {
		s.last(free)
	}
	return ok
}

// last says what happens when nothing of the login goes on any more, and sees to it that this comes. The caller holds
// the lock of the limits.
func (s *Shell) last(free func()) {
	since := time.Now()
	s.lim.left.CompareAndSwap(0, since.UnixNano())
	var t *time.Timer
	t = time.AfterFunc(leftLife, func() {
		if !s.longer(since) {
			s.kill()
			return
		}
		s.lim.mu.Lock()
		defer s.lim.mu.Unlock()
		if s.lim.over != nil {
			t.Reset(leftLife)
		}
	})
	s.lim.alone.CompareAndSwap(0, s.lim.work.Load()+int64(aloneWork))
	s.lim.over = func() {
		t.Stop()
		free()
		s.release()
		s.sys.settleAll()
	}
}

func (s *Shell) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease != nil {
		s.lease()
		s.lease = nil
	}
}

// settleAll tells OnFile of every file that the visitor has not finished with. When hundreds leave at once, that is a
// lot of work.
func (s *Sys) settleAll() {
	if !s.overlay().Unsettled(s.Sess) { // as nearly always, and a turn may take seconds to come
		return
	}
	turn := s.Deps.Budget.Turns().Runner(s.Sess.Src.Addr())
	turn.Enter(context.Background())
	defer turn.Leave()
	s.Settle(vfs.End)
}

// stay runs f, which is all that the login does. With Options.Stays f goes on by itself when its client has gone.
func (s *Shell) stay(ctx context.Context, f func(context.Context) int) int {
	if !s.o.Stays {
		return f(ctx)
	}
	done := make(chan int, 1)
	life := s.alive(ctx)
	s.sys.Sess.Go(func() {
		st := 255
		defer func() { done <- st }()
		st = f(life)
	})
	select {
	case st := <-done:
		return st
	case <-ctx.Done():
	}
	if errors.Is(context.Cause(ctx), ErrKilled) || !s.leave() {
		s.kill()
		select {
		case <-done:
		case <-time.After(2 * time.Second): // a command that ignores its context
		}
	}
	s.depart()
	return 255
}

// depart takes the client away: nothing is written to it any more, and sshd's process for it has ended.
func (s *Shell) depart() {
	s.screen.away.Store(true)
	s.mu.Lock()
	hang := s.hangUp
	if !isClosed(s.gone) {
		close(s.gone)
	}
	s.mu.Unlock()
	hang()
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// ends makes standard output and error anew for one Run, so that it can tell when nothing holds them any more.
func (s *Shell) ends() {
	if s.tty != nil {
		return
	}
	for fd, w := range map[int]io.Writer{1: s.o.Stdout, 2: s.o.Stderr} {
		s.login.fds.set(fd, newFile(&screenEnd{s: s.screen, w: w, stays: s.o.Stays, paced: s.o.Paced, closed: make(chan struct{})}))
	}
}

// linger closes the login's own standard output and error, and waits for background jobs that still have them, as sshd
// keeps a channel open until its pipes are closed. A terminal is taken away from them instead.
func (s *Shell) linger(ctx context.Context) {
	if s.tty != nil {
		s.screen.away.Store(true)
		return
	}
	wait := lingerWait
	if s.o.Stays {
		wait = stayWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	var mine []*screenEnd
	for _, fd := range []int{1, 2} {
		if f := s.login.fds[fd]; f != nil {
			if e, ok := f.device.(*screenEnd); ok {
				mine = append(mine, e)
			}
		}
		s.login.fds.set(fd, nil)
	}
wait:
	for _, e := range mine {
		select {
		case <-e.closed:
		case <-s.gone:
			break wait
		case <-ctx.Done():
			break wait
		case <-t.C:
			break wait
		}
	}
	s.screen.mu.Lock()
	defer s.screen.mu.Unlock()
	for _, e := range mine {
		e.muted = true
	}
}

// unread records what was typed ahead of a shell that has ended: it was never run, but it was meant to be.
func (s *Shell) unread() {
	var b []byte
	if s.tty != nil {
		b = s.tty.rest()
	} else if in, ok := s.stdin.device.(*input); ok {
		b = in.p.rest()
	}
	n := 0
	for l := range strings.FieldsFuncSeq(string(b), func(c rune) bool { return c == '\r' || c == '\n' }) {
		l = strings.TrimSpace(strings.Map(func(c rune) rune {
			if c < ' ' && c != '\t' || c == 0x7f {
				return -1
			}
			return c
		}, strings.NewReplacer("\x1b[200~", "", "\x1b[201~", "").Replace(strings.ToValidUTF8(l, "\uFFFD"))))
		if l == "" {
			continue
		}
		if n++; n > maxUnread {
			break
		}
		s.login.mark(l)
		e := event.Event{Kind: event.Command, User: s.sys.User.Name, Command: l, Data: map[string]any{"ran": false}}
		if s.o.TTY {
			e.Data["tty"] = true
		}
		if s.o.OnCommand == nil || s.o.OnCommand(&e) {
			s.sys.Sess.Log(e)
		}
	}
}

// rest takes what nobody has read.
func (t *tty) rest() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.keys
	for _, l := range t.lines {
		b = append(b, l...)
	}
	b = append(b, t.line...)
	t.keys, t.lines, t.size, t.line = nil, nil, 0, nil
	t.changed()
	return b
}

func (p *pipe) rest() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.buf
	p.buf = nil
	p.changed()
	return b
}

// Apart runs f after a while as something that belongs to no login: a job of cron's, a unit, a session of screen. It
// goes on when the command that asked for it has returned and the visitor has left, until f and all that it started are
// over, for at most leftLife unless something of it listens. The Proc that f gets is p with nothing to read and nobody to see what it prints. over is
// closed when f has returned; stop ends it all. ok is false when the source has too many of these.
func (p *Proc) Apart(after time.Duration, f func(context.Context, *Proc)) (over <-chan struct{}, stop func(), ok bool) {
	free, ok := berth(p.Sess.Src.Addr())
	done := make(chan struct{})
	if !ok {
		close(done)
		return done, func() {}, false
	}
	o := Options{Deps: p.Deps, Sess: p.Sess}
	if p.Sh != nil {
		o.Commands, o.CPU, o.Life = p.Sh.o.Commands, p.Sh.o.CPU, p.Sh.o.Life
	}
	s := attach(p.Sys, o)
	life := s.alive(context.Background())
	q := *p
	q.Sh, q.fds = s, nil
	q.Stdin, q.Stdout, q.Stderr = strings.NewReader(""), io.Discard, io.Discard
	p.Sess.Go(func() {
		defer close(done)
		wait := time.NewTimer(after)
		defer wait.Stop()
		select {
		case <-wait.C:
		case <-life.Done():
			free()
			return
		}
		b := newQuota(life, s.lim)
		s.lim.mu.Lock()
		s.last(free)
		s.lim.mu.Unlock()
		defer b.release()
		b.enter()
		defer b.leave()
		f(withFrame(b.ctx, frame{b: b}), &q)
	})
	return done, s.kill, true
}

// Serve is how init runs a service: argv becomes a process of its own whose parent is PID 1, and began is told its
// number. It returns when the process has ended, with its status or the signal that killed it. A program that the
// visitor brought does not go into the background here: it is what the service is, so it stays until somebody kills it.
// p is one that Apart gave.
func (p *Proc) Serve(ctx context.Context, began func(pid int), file string, argv ...string) (status, sig int) {
	r, end, ok := p.runner(ctx)
	if !ok {
		return 254, 0
	}
	defer end()
	r.guard(func() {
		x := r.process(strings.Join(argv, " "))
		x.PPID, x.Stat, x.TTY = 1, "Ss", "?"
		proc, over := r.sys.Procs.live(r.context(ctx), r.sys, x, r.b, nil, nil)
		defer over()
		proc.unit = p.Unit
		r.proc, r.pid, r.direct, r.serves = proc, proc.pid, instead, true
		began(proc.pid)
		status = r.execute(proc.ctx, file, argv)
		sig = died(proc.ctx)
	})
	return status, sig
}

// lasts is what a program that the visitor brought does as a service, for all that they see.
func (r *runner) lasts(ctx context.Context, p *Proc, mines bool) int {
	p.Procs.change(p.PID, func(x *Process) {
		if x.Stat, x.CPU, x.VSZ, x.RSS = "Ssl", 97.3, 2_437_120, 14_336; mines {
			r.mines(x)
		}
	})
	pause(ctx, r.b, 2*leftLife)
	return 0
}
