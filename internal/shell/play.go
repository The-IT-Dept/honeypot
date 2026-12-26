package shell

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Brought is a program that the visitor brought, as it is started.
type Brought struct {
	File string // its path
	Data []byte
	Sum  string // SHA-256
	Args []string
}

// Known acts out a program that the visitor brought, or is nil for one that nobody here knows. p is of the shell that
// starts it. The package that knows such programs sets it. It must not run any of the program.
var Known = func(p *Proc, b Brought) *Play { return nil }

// Play is what the user of a program sees of it. Its times are since the start.
type Play struct {
	Says string // it says this and ends, with Code
	Code int
	Over bool // it ends at once

	Text    func(from, to time.Duration) string    // what it prints after from until to; all is after -1
	Next    func(at time.Duration) time.Duration   // when it prints something again
	Kept    func(at time.Duration, sig int) []byte // all of it, for a file, when signal sig ended it at that time or 0
	Last    func(at time.Duration, sig int) string // what it prints when it gets the signal
	Logs    []string                               // the files that it writes besides
	Back    bool                                   // it goes into the background by itself
	CPU     float64                                // per cent
	VSZ     int64                                  // KiB
	RSS     int64                                  // KiB
	Threads int
	Hold    func(pid int)                         // gives it what it has of the GPUs
	API     Ear                                   // where it listens, if that has a port
	Call    func(c net.Conn, since time.Duration) // answers one who calls there
	Peer    netip.AddrPort                        // the server that it is connected with, if that is valid

	start time.Time
	mu    sync.Mutex
	end   time.Time
	sig   int
	deaf  *time.Timer // closes what it listens on
}

// maxPlays is how many programs that are acted out one table of processes has, and with that how many files they write.
const maxPlays = 32

// over ends it, unless something has already.
func (y *Play) over(sig int) {
	y.mu.Lock()
	defer y.mu.Unlock()
	if y.end.IsZero() {
		y.end, y.sig = time.Now(), sig
		if y.deaf != nil {
			y.deaf.Reset(0) // now, and not under this lock
		}
	}
}

// ended reports whether it is over.
func (y *Play) ended() bool {
	y.mu.Lock()
	defer y.mu.Unlock()
	return !y.end.IsZero()
}

// at is how long it had run by now, and the signal that ended it if one has.
func (y *Play) at(now time.Time) (t time.Duration, sig int) {
	y.mu.Lock()
	defer y.mu.Unlock()
	if !y.end.IsZero() && now.After(y.end) {
		return y.end.Sub(y.start), y.sig
	}
	return max(0, now.Sub(y.start)), 0
}

// kept adds to the file at p what the program writes to it.
func (y *Play) kept(f *vfs.FS, p string) error {
	err := f.Grow(p, 0o644, func(now time.Time) []byte { return y.Kept(y.at(now)) }, func(now time.Time) time.Time {
		t, _ := y.at(now)
		return y.start.Add(t)
	})
	if full, bad := f.Resolve(p); err == nil && bad == nil {
		f.Overlay().Recorded(full) // it is ours, and no file that they left
	}
	return err
}

// perform puts y with process pid, with which it ends. It reports whether there is room.
func (ps *Procs) perform(pid int, y *Play) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if len(ps.plays) >= maxPlays {
		return false
	}
	if ps.plays == nil {
		ps.plays = map[int]*Play{}
	}
	ps.plays[pid] = y
	return true
}

// playing is how many programs are acted out.
func (ps *Procs) playing() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.plays)
}

// Peers are the servers that those of the programs that are acted out are connected with, by the process.
func (ps *Procs) Peers() map[int]netip.AddrPort {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	l := map[int]netip.AddrPort{}
	for pid, y := range ps.plays {
		if y.Peer.IsValid() {
			l[pid] = y.Peer
		}
	}
	return l
}

// Played reports whether a process is a program that is acted out.
func (ps *Procs) Played(pid int) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.plays[pid] != nil
}

// Told is for a process that nothing here runs, before it is killed: the signal that it ends of.
func (ps *Procs) Told(pid, sig int) {
	ps.mu.Lock()
	y := ps.plays[pid]
	ps.mu.Unlock()
	if y != nil {
		y.over(sig)
	}
}

// Filed is a writer that adds what it gets to a file.
type Filed interface{ File() string }

// sink says where standard output goes: to a file, to nobody, or else to somebody who may be looking.
func (s *stream) sink() (file string, nobody bool) {
	if s.f == nil {
		return "", true
	}
	switch d := s.f.device.(type) {
	case *output:
		return d.path, false
	case special:
		return "", d.name == "null"
	case foreign:
		if x, ok := d.w.(Filed); ok {
			return x.File(), false
		}
		return "", d.s == nil && (d.w == nil || d.w == io.Discard)
	}
	return "", false
}

// act is a Command that does what y says.
func (r *runner) act(ctx context.Context, p *Proc, y *Play, file string) int {
	out, _ := p.Stdout.(*stream)
	if y.Over {
		_, _ = io.WriteString(p.Stdout, y.Says)
		return y.Code
	}
	f, _ := frameOf(ctx)
	proc := f.proc
	y.start = p.Now()
	x, _, ok := p.Procs.find(p.PID)
	if out == nil || proc == nil || !ok || !p.Procs.perform(p.PID, y) {
		return 1
	}
	proc.mu.Lock()
	job := proc.job
	proc.mu.Unlock()
	state := x.Stat
	x.CPU, x.VSZ, x.RSS, x.Threads, x.Exe, x.Dir, x.Start = y.CPU, y.VSZ, y.RSS, y.Threads, file, p.Dir, y.start
	x.Stat = "Sl"
	if strings.HasSuffix(state, "+") && !job {
		x.Stat = "Sl+"
	}
	if r.serves {
		x.Stat = "Ssl"
	}
	p.Procs.change(p.PID, func(q *Process) {
		q.Stat, q.CPU, q.VSZ, q.RSS, q.Threads, q.Exe, q.Dir = x.Stat, x.CPU, x.VSZ, x.RSS, x.Threads, x.Exe, x.Dir
	})
	name, nobody := out.sink()
	if y.Back {
		// The one that was started ends, and its child goes on.
		x.PPID, x.PID, x.TTY, x.Stat = 1, 0, "?", "Ssl"
		p.Procs.unplay(p.PID)
		if x.PID = p.Procs.spawn(p.Sys, x, nil); !p.Procs.perform(x.PID, y) {
			return 1
		}
		nobody, name = true, ""
	}
	y.begin(p, x.PID)
	if name != "" {
		if o, ok := out.f.device.(*output); ok {
			o.sync()
		}
		if y.kept(p.FS, name) != nil {
			_, _ = p.Stdout.Write(y.Kept(0, 0))
		}
	}
	for _, l := range y.Logs {
		_ = y.kept(p.FS, l)
	}
	if y.Back {
		return 0
	}
	quiet := nobody || name != ""
	x.PPID, x.Stat = 1, "Sl"
	if !r.serves { // a service stays with who runs it
		proc.mu.Lock()
		proc.stays = &x
		proc.mu.Unlock()
	}
	if job && quiet { // whoever started it has its number in $!, and nobody has to wait for it
		if pause(ctx, r.b, launchPause); ctx.Err() == nil && r.sh.tty != nil {
			pause(ctx, r.b, leftLife*99/100) // jobs has it as running; before that is the end of it
		}
		return 0
	}
	return y.runs(ctx, p, proc, r, quiet, x.TTY != "?")
}

// unplay takes the play from a process without ending it.
func (ps *Procs) unplay(pid int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	delete(ps.plays, pid)
}

// begin gives the program all but its output.
func (y *Play) begin(p *Proc, pid int) {
	if y.Hold != nil {
		y.Hold(pid)
		y.Hold = nil // it knows the shell, which need not stay for as long as a log does
	}
	if y.Call != nil && y.API.Addr.Port() != 0 {
		p.answers(pid, y)
	}
}

// runs prints what there is to print, when it is due, until something ends the program.
func (y *Play) runs(ctx context.Context, p *Proc, proc *process, r *runner, quiet, seated bool) int {
	proc.mu.Lock()
	for _, sig := range []int{sigHUP, sigINT, sigTERM} {
		if proc.ignored&bit(sig) == 0 {
			proc.caught |= bit(sig)
		}
	}
	mortal := seated && proc.ignored&bit(sigHUP) == 0
	proc.mu.Unlock()
	if !quiet { // whoever has the terminal may come back to it
		r.sh.lim.acts.Add(1)
		defer r.sh.lim.acts.Add(-1)
	}
	gone := r.sh.gone
	if r.sh.tty == nil || r.sh.o.Window {
		gone = nil // no terminal goes away
	}
	done := time.Duration(-1)
	until := time.Now().Add(2 * leftLife)
	if !quiet {
		until = until.Add(servedLife)
	}
	sig := 0
	for ctx.Err() == nil && sig == 0 && time.Now().Before(until) {
		wake, called := proc.waiting()
		if called {
			break
		}
		now, wait := time.Since(y.start), 5*time.Minute
		if !quiet {
			if s := y.Text(done, now); s != "" {
				if _, err := io.WriteString(p.Stdout, s); err != nil {
					break
				}
			}
			done = now
			wait = max(50*time.Millisecond, y.Next(now)-time.Since(y.start))
		}
		func() {
			defer task{ctx, r.b}.idle()()
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-wake:
			case <-t.C:
			case <-gone:
				if gone = nil; mortal {
					sig = sigHUP
				}
			}
		}()
	}
	if l := proc.take(); len(l) > 0 {
		sig = l[0]
	} else if errors.Is(context.Cause(ctx), ErrTimeUp) {
		sig = sigTERM
	}
	if sig == 0 { // it goes on in name
		return 0
	}
	at := time.Since(y.start)
	y.over(sig)
	proc.mu.Lock()
	proc.stays = nil
	proc.mu.Unlock()
	if s := y.Last(at, sig); s != "" && !quiet {
		_, _ = io.WriteString(p.Stdout, s)
	}
	return 0
}

// ErrTimeUp is the cause of the end of a context when a command such as timeout ends its program.
var ErrTimeUp = errors.New("its time is up")

// answers has y listen as process pid, without anything that waits for callers. The port is only open to the visitor's
// own programs.
func (p *Proc) answers(pid int, y *Play) {
	home := p.overlay()
	ears.Lock()
	defer ears.Unlock()
	l := there(home)
	if len(l) >= maxListeners || slices.ContainsFunc(l, func(x *Listener) bool { return x.Path == "" && x.Addr.Port() == y.API.Addr.Port() }) {
		return
	}
	sess := p.Sess
	x := &Listener{Ear: y.API, pids: []int{pid}, node: 30_000 + pid*3 + y.API.FD, over: make(chan struct{}), rang: make(chan struct{}), play: y}
	var calls atomic.Int32
	x.serve = func(c net.Conn) {
		if calls.Add(1) > maxCalls {
			calls.Add(-1)
			_ = c.Close()
			return
		}
		sess.Go(func() {
			defer calls.Add(-1)
			t, _ := y.at(time.Now())
			y.Call(c, t)
		})
	}
	x.close = sync.OnceFunc(func() {
		ears.Lock()
		defer ears.Unlock()
		x.late = true
		there(home)
	})
	ears.of[home] = append(l, x)
	y.mu.Lock()
	defer y.mu.Unlock()
	life := answersFor
	if !y.end.IsZero() {
		life = 0
	}
	y.deaf = time.AfterFunc(life, x.close) // which nothing else may ever do, and the files of the visitor stay for it
}

const (
	// answersFor is how long one that nothing runs can be called.
	answersFor = 12 * time.Hour
	// maxCalls is how many may be talking to one at a time.
	maxCalls = 16
)

// there are the listeners of a visitor, less those of programs that were acted out and are over. The caller holds the lock.
func there(home *vfs.Overlay) []*Listener {
	l := ears.of[home]
	if slices.ContainsFunc(l, (*Listener).ended) {
		l = slices.DeleteFunc(slices.Clone(l), (*Listener).ended)
		if ears.of[home] = l; len(l) == 0 {
			delete(ears.of, home)
		}
	}
	return l
}

func (l *Listener) ended() bool { return l.play != nil && (l.late || l.play.ended()) }
