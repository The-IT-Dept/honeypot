package shell

import (
	"context"
	"errors"
	"io"
	"sync"
	"syscall"
	"unicode/utf8"
)

// tty is the terminal's line discipline: what the kernel does to typing before a program sees it. While the line
// editor is reading, bytes go to it untouched. Otherwise they are echoed and handed over a line at a time, and Ctrl-C
// ends the command that is running, even if it is not reading.
type tty struct {
	s   *Shell
	src io.Reader

	mu    sync.Mutex
	wake  chan struct{}
	keys  []byte   // for the line editor
	lines [][]byte // for commands; an empty one is Ctrl-D's end of file
	size  int      // bytes in lines
	line  []byte   // being typed
	edit  int      // line editors reading
	raw   bool
	echo  bool
	eof   bool // the client will send no more
	intr  context.CancelCauseFunc
	late  error // Ctrl-C or Ctrl-Z typed ahead of the command it is for
}

// maxTyped is how much may be typed ahead before the client is made to wait.
const maxTyped = 256 << 10

func newTTY(s *Shell, in io.Reader, _ io.Writer) *tty {
	return &tty{s: s, src: in, echo: true, wake: make(chan struct{})}
}

func (t *tty) changed() {
	close(t.wake)
	t.wake = make(chan struct{})
}

// begin starts reading from the client. The goroutine ends when the client's stream does, or with ctx.
func (t *tty) begin(ctx context.Context) {
	if t.src == nil {
		t.eof = true
		return
	}
	t.s.sys.Sess.Go(func() {
		buf := make([]byte, 4096)
		for {
			n, err := t.src.Read(buf)
			if n > 0 && !t.typed(ctx, buf[:n]) {
				return
			}
			if err != nil {
				t.mu.Lock()
				t.eof = true
				t.changed()
				t.mu.Unlock()
				return
			}
		}
	})
}

// typed takes bytes from the client, waiting while too many are unread.
func (t *tty) typed(ctx context.Context, p []byte) bool {
	t.mu.Lock()
	for len(t.keys)+t.size > maxTyped {
		wake := t.wake
		t.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return false
		}
		t.mu.Lock()
	}
	var echo []byte
	if t.edit > 0 {
		t.keys = append(t.keys, p...)
	} else {
		echo = t.cook(p, false)
	}
	t.changed()
	t.mu.Unlock()
	t.show(ctx, echo)
	return true
}

func (t *tty) show(ctx context.Context, echo []byte) {
	if len(echo) > 0 {
		_, _ = t.s.stdout.write(task{ctx: ctx}, echo)
	}
}

// cook is canonical mode. It returns what to echo. The caller holds mu. ahead says that p was typed before the command
// that is to read it started.
func (t *tty) cook(p []byte, ahead bool) (echo []byte) {
	say := func(s string) {
		if t.echo {
			echo = append(echo, s...)
		}
	}
	for _, c := range p {
		if c == '\r' {
			c = '\n'
		}
		switch {
		case c == 3 || c == 28 || c == 26:
			say("^" + string(rune(c+64)))
			t.lines, t.size, t.line = nil, 0, nil
			why := errInterrupt
			if c == 26 {
				why = errStop
			}
			switch {
			case ahead:
				t.late = why
			case t.intr != nil:
				t.intr(why)
			}
		case t.raw:
			t.push([]byte{c})
			say(string([]byte{c}))
		case c == '\n':
			t.push(append(t.line, c))
			t.line = nil
			say("\n")
		case c == 4:
			t.push(t.line) // Ctrl-D hands over what there is, which is an end of file when that is nothing
			t.line = nil
		case c == 8 || c == 127:
			if n := len(t.line); n > 0 {
				_, size := utf8.DecodeLastRune(t.line)
				say(rubOut(t.line[n-size:]))
				t.line = t.line[:n-size]
			}
		case c == 21: // ^U
			say(rubOut(t.line))
			t.line = nil
		case c == 23: // ^W
			n := len(t.line)
			for n > 0 && t.line[n-1] == ' ' {
				n--
			}
			for n > 0 && t.line[n-1] != ' ' {
				n--
			}
			say(rubOut(t.line[n:]))
			t.line = t.line[:n]
		default:
			if len(t.line) >= maxTyped {
				continue
			}
			t.line = append(t.line, c)
			if c < 32 && c != '\t' {
				say("^" + string(rune(c+64)))
			} else {
				say(string([]byte{c}))
			}
		}
	}
	return echo
}

func (t *tty) push(p []byte) {
	t.lines = append(t.lines, p)
	t.size += len(p) + 1
}

// rubOut is what takes text off the screen again.
func rubOut(p []byte) string {
	n := 0
	for len(p) > 0 {
		c, size := utf8.DecodeRune(p)
		if p = p[size:]; c == utf8.RuneError && size == 1 {
			continue
		}
		n += cellWidth(c)
	}
	out := make([]byte, 0, n*3)
	for range n {
		out = append(out, "\b \b"...)
	}
	return string(out)
}

// editing gives what is typed to the line editor until the function it returns is called. What the editor has not used
// by then goes to the command about to run. It is not echoed: it was typed while the editor had echo off.
func (t *tty) editing() func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.edit++; t.edit == 1 {
		for _, l := range t.lines {
			if len(l) == 0 {
				l = []byte{4}
			}
			t.keys = append(t.keys, l...)
		}
		t.keys = append(t.keys, t.line...)
		t.lines, t.size, t.line, t.late = nil, 0, nil, nil
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.edit--; t.edit == 0 {
			keys := t.keys
			t.keys = nil
			_ = t.cook(keys, true)
			t.changed()
		}
	}
}

// foreground makes Ctrl-C and Ctrl-Z call cancel until the function it returns is called.
func (t *tty) foreground(cancel context.CancelCauseFunc) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.intr
	t.intr = cancel
	if t.late != nil {
		cancel(t.late)
		t.late = nil
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.intr = old
	}
}

// setMode changes how typing is treated until the function it returns is called.
func (t *tty) setMode(raw, echo bool) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	oldRaw, oldEcho := t.raw, t.echo
	t.raw, t.echo = raw, echo
	if raw && len(t.line) > 0 {
		t.push(t.line)
		t.line = nil
		t.changed()
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.raw, t.echo = oldRaw, oldEcho
	}
}

// read is a command reading its terminal.
func (t *tty) read(k task, p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		switch {
		case t.edit > 0: // a background job, or the editor's own shell asking
			return 0, syscall.EIO
		case len(t.lines) > 0:
			l := t.lines[0]
			n := copy(p, l)
			if t.size -= n; n == len(l) {
				t.lines = t.lines[1:]
				t.size--
			} else {
				t.lines[0] = l[n:]
			}
			t.changed()
			if n == 0 {
				return 0, io.EOF
			}
			return n, nil
		case t.eof:
			return 0, io.EOF
		}
		if err := t.wait(k); err != nil {
			return 0, err
		}
	}
}

func (t *tty) wait(k task) error {
	wake := t.wake
	t.mu.Unlock()
	defer t.mu.Lock()
	if k.b != nil {
		defer k.b.idle()()
	}
	select {
	case <-wake:
		return nil
	case <-k.ctx.Done():
		return context.Cause(k.ctx)
	}
}

var errHangup = errors.New("hang up")

// key returns the next byte for the line editor. idle is called first if there is none yet.
func (t *tty) key(ctx context.Context, idle func()) (byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	for first := true; len(t.keys) == 0; first = false {
		if first && idle != nil {
			t.mu.Unlock()
			idle()
			t.mu.Lock()
			continue
		}
		if t.eof {
			return 0, errHangup
		}
		if err := t.wait(task{ctx: ctx}); err != nil {
			return 0, err
		}
	}
	c := t.keys[0]
	if t.keys = t.keys[1:]; len(t.keys) == 0 {
		t.keys = nil
	}
	if len(t.keys) == maxTyped {
		t.changed()
	}
	return c, nil
}
