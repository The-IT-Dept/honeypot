package winrm

import (
	"context"
	"encoding/binary"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	maxShells    = 256 // in all
	maxPerSource = 5   // for one address
	maxCommands  = 8   // in one shell, finished ones counting until they are signalled
	maxHeld      = 256 << 10
	maxStdin     = 256 << 10 // waiting for a command to read it
	shellLife    = 30 * time.Minute
	afterLast    = time.Minute // how long a shell waits for its client to connect again
)

// shells are the open ones. A client may use a new connection for each request, so they outlive the connection.
type shells struct {
	mu sync.Mutex
	m  map[string]*remote
}

// remote is a shell in the protocol's sense: a place to run commands, each on its own.
type remote struct {
	id     string
	user   string
	dir    string
	env    map[string]string
	source string
	ctx    context.Context //nolint:containedctx // it ends with the shell, not with a request
	cancel context.CancelFunc

	pool *pool // it is PowerShell, or nil

	mu       sync.Mutex
	last     *svc.Session // whose connection used it last
	commands map[string]*command
}

func (s *shells) add(r *remote) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, o := range s.m {
		if o.ctx.Err() != nil {
			delete(s.m, id)
		} else if o.source == r.source {
			n++
		}
	}
	if len(s.m) >= maxShells || n >= maxPerSource {
		return false
	}
	if s.m == nil {
		s.m = map[string]*remote{}
	}
	s.m[r.id] = r
	return true
}

// get finds a shell for the source that made it.
func (s *shells) get(id string, by *svc.Session) *remote {
	s.mu.Lock()
	r := s.m[strings.ToUpper(id)]
	s.mu.Unlock()
	if r == nil || r.source != by.Src.Addr().String() || r.ctx.Err() != nil {
		return nil
	}
	r.mu.Lock()
	r.last = by
	r.mu.Unlock()
	return r
}

func (s *shells) drop(r *remote) {
	r.cancel()
	s.mu.Lock()
	delete(s.m, r.id)
	s.mu.Unlock()
}

// leave ends, in a while, the shells that a connection now closed was the last to use.
func (s *shells) leave(by *svc.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.m {
		if r.usedBy(by) {
			time.AfterFunc(afterLast, func() {
				if r.usedBy(by) {
					s.drop(r)
				}
			})
		}
	}
}

func (r *remote) usedBy(by *svc.Session) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.last == by }

// command is a running or finished command line.
type command struct {
	ctx    context.Context //nolint:containedctx // it ends with the command
	cancel context.CancelFunc
	job    *job // a pipeline that has not all come
	whole  bool // its output goes out in whole pieces only

	mu        sync.Mutex
	wake      chan struct{} // closed and replaced at every change
	in        []byte
	eof       bool // no more of it will come
	out, errs []byte
	done      bool
	code      int
}

func (c *command) changed() { close(c.wake); c.wake = make(chan struct{}) }

// pipe is one output of a command. It holds the command up while the client is not collecting.
type pipe struct {
	c    *command
	ctx  context.Context //nolint:containedctx // of the command
	errs bool
}

func (p *pipe) Write(b []byte) (int, error) {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	to := &p.c.out
	if p.errs {
		to = &p.c.errs
	}
	for done := 0; done < len(b); {
		if room := maxHeld - len(*to); room > 0 {
			n := min(room, len(b)-done)
			*to = append(*to, b[done:done+n]...)
			done += n
			p.c.changed()
			continue
		}
		wake := p.c.wake
		p.c.mu.Unlock()
		select {
		case <-wake:
		case <-p.ctx.Done():
		}
		p.c.mu.Lock()
		if err := p.ctx.Err(); err != nil {
			return done, err
		}
	}
	return len(b), nil
}

// input is a command's standard input.
type input struct {
	c   *command
	ctx context.Context //nolint:containedctx // of the command
}

func (i *input) Read(p []byte) (int, error) {
	i.c.mu.Lock()
	defer i.c.mu.Unlock()
	for len(i.c.in) == 0 {
		if err := i.ctx.Err(); err != nil {
			return 0, err
		}
		if i.c.eof {
			return 0, io.EOF
		}
		wake := i.c.wake
		i.c.mu.Unlock()
		select {
		case <-wake:
		case <-i.ctx.Done():
		}
		i.c.mu.Lock()
	}
	n := copy(p, i.c.in)
	i.c.in = i.c.in[n:]
	return n, nil
}

// typed adds to the input. It returns false when the command has not read what it had.
func (c *command) typed(b []byte, last bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.in)+len(b) > maxStdin {
		return false
	}
	c.in = append(c.in, b...)
	c.eof = c.eof || last
	c.changed()
	return true
}

// take returns the output that is waiting, and whether that is all there will be. It waits for some until ctx ends.
func (c *command) take(ctx context.Context, most int) (out, errs []byte, done bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.has() && !c.done && ctx.Err() == nil {
		wake := c.wake
		c.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
		}
		c.mu.Lock()
	}
	cut := func(b *[]byte) []byte {
		n := min(len(*b), most)
		if c.whole {
			n = 0
			for n+pieceHead <= len(*b) {
				k := pieceHead + int(binary.BigEndian.Uint32((*b)[n+17:]))
				if n+k > len(*b) || n > 0 && n+k > most {
					break
				}
				n += k
			}
		}
		x := (*b)[:n:n]
		*b = (*b)[n:]
		return x
	}
	out, errs = cut(&c.out), cut(&c.errs)
	c.changed()
	return out, errs, c.done && len(c.out)+len(c.errs) == 0
}

// has reports whether there is output to give. The lock is held.
func (c *command) has() bool {
	if c.whole {
		return len(c.out) >= pieceHead && len(c.out) >= pieceHead+int(binary.BigEndian.Uint32(c.out[17:]))
	}
	return len(c.out)+len(c.errs) > 0
}

// start runs a command line in r. It returns false when there are too many.
func (r *remote) start(d svc.Deps, sess *svc.Session, id, line string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.commands) >= maxCommands || r.commands[id] != nil {
		return false
	}
	ctx, cancel := context.WithCancel(r.ctx)
	c := &command{ctx: ctx, cancel: cancel, wake: make(chan struct{})}
	r.commands[id] = c
	sess.Go(func() {
		code := 1
		defer func() {
			cancel()
			c.mu.Lock()
			c.done, c.code = true, code
			c.changed()
			c.mu.Unlock()
		}()
		o := shell.Options{Deps: d, Sess: sess, User: r.user, Env: r.env, Stdin: &input{c, ctx}, Stdout: &pipe{c, ctx, false}, Stderr: &pipe{c, ctx, true}}
		sh := winshell.New(o, false)
		sh.Chdir(r.dir)
		code = run(ctx, sess, r.user, sh, line)
	})
	return true
}

// run runs a line. An interpreter alone is a session that the client types into.
func run(ctx context.Context, sess *svc.Session, user string, sh *winshell.Shell, line string) int {
	if n := strings.TrimSuffix(strings.ToLower(strings.Trim(line, `" `)), ".exe"); n == "cmd" {
		sess.Log(event.Event{Kind: event.Command, User: user, Command: line})
		return sh.Interactive(ctx)
	}
	return sh.Run(ctx, line)
}

func (r *remote) command(id string) *command {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" && r.pool != nil {
		return r.pool.events
	}
	return r.commands[strings.ToUpper(id)]
}

// signal ends a command and forgets it, or only interrupts it.
func (r *remote) signal(id string, forget bool) {
	c := r.command(id)
	if c == nil {
		return
	}
	c.cancel()
	if forget {
		r.mu.Lock()
		delete(r.commands, strings.ToUpper(id))
		r.mu.Unlock()
	}
}
