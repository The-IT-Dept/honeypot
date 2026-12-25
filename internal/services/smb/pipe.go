package smb

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/msrpc"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

// pipe is an open named pipe: a remote call server's, or that of a program which the attacker brought.
type pipe interface {
	Write(b []byte) bool // false when it takes no more
	Read(n int) []byte
	Waiting() int
}

// maxDuct is what waits in a pipe before whoever fills it is held up.
const maxDuct = 256 << 10

// duct is one direction of a program's pipe. Two connections share it: the client has one for each.
type duct struct {
	mu     sync.Mutex
	b      []byte
	closed bool
	opened bool          // the client has been there
	wake   chan struct{} // closed and replaced at every change
}

func newDuct() *duct { return &duct{wake: make(chan struct{})} }

func (d *duct) changed() { close(d.wake); d.wake = make(chan struct{}) }

func (d *duct) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.changed()
}

// put adds all of b, waiting for room while ctx lasts.
func (d *duct) put(ctx context.Context, b []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(b) > 0 {
		switch n := min(maxDuct-len(d.b), len(b)); {
		case d.closed:
			return io.ErrClosedPipe
		case n > 0:
			d.b = append(d.b, b[:n]...)
			b = b[n:]
			d.changed()
		default:
			d.sleep(ctx)
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}
	return nil
}

// sleep waits for a change. The lock is held before and after.
func (d *duct) sleep(ctx context.Context) {
	wake := d.wake
	d.mu.Unlock()
	select {
	case <-wake:
	case <-ctx.Done():
	}
	d.mu.Lock()
}

// get takes up to n bytes, waiting for the first. It returns none at the end.
func (d *duct) get(ctx context.Context, n int) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.b) == 0 && !d.closed && ctx.Err() == nil {
		d.sleep(ctx)
	}
	b := bytes.Clone(d.b[:min(n, len(d.b))])
	d.b = d.b[len(b):]
	d.changed()
	return b
}

// open marks that the client has its end.
func (d *duct) open() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened = true
	d.changed()
}

// met waits for the client to open its end.
func (d *duct) met(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for !d.opened && ctx.Err() == nil {
		d.sleep(ctx)
	}
}

func (d *duct) idle() bool { d.mu.Lock(); defer d.mu.Unlock(); return len(d.b) == 0 && !d.closed }

// end is one that a client has open.
type end struct {
	*duct
	x    *conn
	drop func() // what happens when the client closes it, if anything
}

func (e *end) Write(b []byte) bool {
	e.mu.Lock()
	full := e.closed || len(e.b)+len(b) > maxDuct
	e.mu.Unlock()
	return !full && e.put(e.x.ctx, b) == nil
}

func (e *end) Read(n int) []byte {
	done, cancel := context.WithCancel(e.x.ctx)
	cancel()
	return e.get(done, n)
}

func (e *end) Waiting() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.b) }

// reader and writer are how the program sees its pipes.
type reader struct {
	d   *duct
	ctx context.Context //nolint:containedctx // of the program
}

func (r reader) Read(p []byte) (int, error) {
	b := r.d.get(r.ctx, len(p))
	if len(b) == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return copy(p, b), nil
}

type writer reader

func (w writer) Write(b []byte) (int, error) { return len(b), w.d.put(w.ctx, b) }

func pipeName(name string) string { return strings.TrimPrefix(strings.ToLower(name), `pipe\`) }

// hasPipe reports whether openPipe would find one.
func hasPipe(x *conn, name string) bool {
	name = pipeName(name)
	return msrpc.Pipes(name) || name == comm && x.shell().ServiceHolds("RemCom_communicat") || x.ducts.find(x, name) != nil
}

// openPipe opens a pipe the machine has, or returns nil.
func openPipe(x *conn, name string) pipe {
	name = pipeName(name)
	switch {
	case msrpc.Pipes(name):
		return msrpc.Open(x.peer, name)
	case name == comm && x.shell().ServiceHolds("RemCom_communicat"):
		ctx, cancel := context.WithCancel(x.ctx)
		return &command{end: end{duct: newDuct(), x: x, drop: cancel}, ctx: ctx}
	}
	if d := x.ducts.find(x, name); d != nil {
		e := &end{duct: d, x: x}
		d.open()
		if strings.HasPrefix(name, "remcom_stdin") {
			e.drop = d.close
		}
		return e
	}
	return nil
}

func (x *conn) shell() *winshell.Shell { return x.peer.Shell() }

// The program that impacket's psexec installs as a service, RemCom, takes a command over one pipe and gives it three more
// for its input, output and errors. It does not run here, so this answers in its place.

const (
	comm      = "remcom_communicaton" //nolint:misspell // its own spelling
	order     = 4096 + 260 + 4 + 4 + 260 + 4
	maxDucts  = 3 * 64
	stdinWait = 10 * time.Minute // for more to be typed
	openWait  = 10 * time.Second // for the client to open the other three
)

// ducts are the pipes of all the commands that run.
type ducts struct {
	mu sync.Mutex
	m  map[string]*duct
}

func (d *ducts) find(x *conn, name string) *duct {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m[x.c.Sess.Src.Addr().String()+" "+name]
}

func (d *ducts) add(x *conn, name string, v *duct) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]*duct{}
	}
	k := x.c.Sess.Src.Addr().String() + " " + name
	if len(d.m) >= maxDucts || d.m[k] != nil {
		return false
	}
	d.m[k] = v
	return true
}

func (d *ducts) remove(x *conn, name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, x.c.Sess.Src.Addr().String()+" "+name)
}

// command is the pipe that takes one.
type command struct {
	end
	ctx  context.Context //nolint:containedctx // it ends when the client closes the pipe
	in   []byte
	runs bool
}

func (c *command) Write(b []byte) bool {
	if c.runs || len(c.in)+len(b) > 2*order {
		return false
	}
	if c.in = append(c.in, b...); len(c.in) < order {
		return true
	}
	text := func(at, n int) string {
		s, _, _ := strings.Cut(string(c.in[at:at+n]), "\x00")
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	line, dir, id := text(0, 4096), text(4096, 260), le.Uint32(c.in[4360:])
	suffix := strings.ToLower(text(4364, 260)) + number(id)
	in, out, errs := newDuct(), newDuct(), newDuct()
	names := map[string]*duct{"remcom_stdin" + suffix: in, "remcom_stdout" + suffix: out, "remcom_stderr" + suffix: errs}
	for n, d := range names {
		if !c.x.ducts.add(c.x, n, d) {
			return false
		}
	}
	c.runs = true
	x, user := c.x, c.x.user() // who it is may change while the program runs
	x.c.Sess.Tag("psexec")
	x.c.Sess.Go(func() {
		defer func() {
			for n, d := range names {
				d.close()
				x.ducts.remove(x, n)
			}
		}()
		soon, cancel := context.WithTimeout(c.ctx, openWait) // the program starts once the client has all three
		in.met(soon)
		out.met(soon)
		errs.met(soon)
		cancel()
		sh := winshell.New(shell.Options{Deps: x.d, Sess: x.c.Sess, User: `NT AUTHORITY\SYSTEM`, Stdin: reader{in, c.ctx}, Stdout: writer{out, c.ctx}, Stderr: writer{errs, c.ctx}}, false)
		if sh.Chdir(dir); dir == "" {
			sh.Chdir(`C:\Windows\System32`)
		}
		code := 0
		if n := strings.TrimSuffix(strings.ToLower(strings.Trim(line, `" `)), ".exe"); n == "cmd" {
			x.c.Sess.Log(event.Event{Kind: event.Command, Command: line, User: user, Data: map[string]any{"via": "psexec"}})
			code = sh.Interactive(c.ctx)
		} else {
			code = sh.Run(c.ctx, line)
		}
		answer := le.AppendUint32(make([]byte, 4), uint32(code)) //nolint:gosec // an exit code
		_ = c.put(c.ctx, answer)
	})
	return true
}

func number(n uint32) string {
	b := []byte{}
	for ok := true; ok; ok = n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ductOf is what a client's pipe waits for, or nil if it never waits.
func ductOf(p pipe) *duct {
	switch p := p.(type) {
	case *end:
		return p.duct
	case *command:
		return p.duct
	}
	return nil
}

// wait answers a read of a pipe that is empty later, when there is something. It returns false when it need not wait.
func (x *conn) wait(m *message) bool {
	_, f := x.open(m, 16)
	if f == nil || f.pipe == nil {
		return false
	}
	d := ductOf(f.pipe)
	if d == nil || !d.idle() || x.waiting.Load() >= 16 {
		return false
	}
	x.waiting.Add(1)
	h, n, sign := bytes.Clone(m.head), int(min(num32(m.body, 4), maxIO)), m.sign
	x.c.SetIdle(stdinWait)
	x.c.Sess.Go(func() {
		defer x.waiting.Add(-1)
		data := d.get(x.ctx, n)
		status, body := uint32(ok), readReply(data)
		if len(data) == 0 {
			status, body = pipeBroken, failed
		}
		b := reply(bytes.Clone(h), status, body)
		b[16] |= 2
		copy(b[32:40], h[24:32])
		le.PutUint16(b[14:], 0) // the first answer gave the credits
		if sign != nil && m.sealed == nil {
			sign.sign(b)
		}
		_ = x.send(b, m.sealed)
	})
	return true
}

func readReply(data []byte) []byte {
	b := append([]byte{17, 0, headLen + 16, 0}, make([]byte, 12)...)
	le.PutUint32(b[4:], uint32(len(data))) //nolint:gosec // at most maxIO
	return append(b, data...)
}
