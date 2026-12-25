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

	mu      sync.Mutex
	wake    chan struct{}
	keys    []byte   // for the line editor
	lines   [][]byte // for commands; an empty one is Ctrl-D's end of file
	size    int      // bytes in lines
	line    []byte   // being typed
	edit    int      // line editors reading
	raw     bool
	isigOff bool // Ctrl-C and its kin are keys, not signals: full-screen programs
	echo    bool
	cr      bool // Return is a carriage return and no line feed
	eof     bool // the client will send no more
	began   bool
	fg      func(sig int) // the process group in the foreground
	late    int           // a signal typed ahead of the command it is for
	owed    []byte        // echo while Ctrl-S holds the output; only for the goroutine that reads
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
	t.mu.Lock()
	again := t.began
	t.began = true
	t.eof = t.eof || t.src == nil
	t.mu.Unlock()
	if again || t.src == nil {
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
		t.keyed(p)
	} else {
		echo = t.cook(p, false)
	}
	t.changed()
	t.mu.Unlock()
	if t.owed = append(t.owed, echo...); !t.s.screen.isHeld() {
		t.show(ctx, t.owed)
		t.owed = nil
	}
	t.owed = t.owed[:min(len(t.owed), 4096)]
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
		if c == '\r' && !t.cr {
			c = '\n'
		}
		switch {
		case !t.isigOff && (c == 17 || c == 19):
			t.s.screen.hold(c == 19)
		case !t.isigOff && (c == 3 || c == 28 || c == 26):
			t.s.screen.hold(false)
			say("^" + string(rune(c+64)))
			t.lines, t.size, t.line = nil, 0, nil
			sig := map[byte]int{3: sigINT, 28: sigQUIT, 26: sigTSTP}[c]
			switch {
			case ahead:
				t.late = sig
			case t.fg != nil:
				t.fg(sig)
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
		t.lines, t.size, t.line, t.late = nil, 0, nil, 0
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

// foreground sends the signals that are typed to signal until the function it returns is called.
func (t *tty) foreground(signal func(sig int)) func() {
	t.mu.Lock()
	old, late := t.fg, t.late
	t.fg, t.late = signal, 0
	t.mu.Unlock()
	if late != 0 {
		signal(late)
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.fg = old
	}
}

// setMode changes how typing is treated until the function it returns is called. With keys the signals are keys too.
func (t *tty) setMode(raw, keys, echo bool) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	oldRaw, oldKeys, oldEcho := t.raw, t.isigOff, t.echo
	t.raw, t.isigOff, t.echo = raw, keys, echo
	if raw && len(t.line) > 0 {
		t.push(t.line)
		t.line = nil
		t.changed()
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.raw, t.isigOff, t.echo = oldRaw, oldKeys, oldEcho
	}
}

// reset gives the shell its terminal back after a job was stopped. What it returns restores the job's settings.
func (t *tty) reset() func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	raw, keys, echo := t.raw, t.isigOff, t.echo
	t.raw, t.isigOff, t.echo = false, false, true
	return func() { t.setMode(raw, keys, echo) }
}

// read is a command reading its terminal.
func (t *tty) read(k task, p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if f, ok := frameOf(k.ctx); ok && f.proc != nil && t.edit > 0 { // a job in the background: the kernel stops it
			t.mu.Unlock()
			f.proc.signal(sigTTIN)
			k.b.park(k.ctx)
			t.mu.Lock()
			if err := k.ctx.Err(); err != nil {
				return 0, context.Cause(k.ctx)
			}
			if t.edit > 0 && !f.proc.stops() {
				return 0, syscall.EIO
			}
			continue
		}
		switch {
		case t.edit > 0: // the editor's own shell asking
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
	defer k.idle()()
	select {
	case <-wake:
		return nil
	case <-k.ctx.Done():
		return context.Cause(k.ctx)
	}
}

var errHangup = errors.New("hang up")

// key waits for the next byte for the line editor.
func (t *tty) key(ctx context.Context) (byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	for len(t.keys) == 0 {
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

// peek returns the byte that is next, if there is one yet.
func (t *tty) peek() (byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.keys) == 0 {
		return 0, false
	}
	return t.keys[0], true
}

// keyed adds what was typed to the keys for the editor. The keys that send signals throw away what is not read yet, as
// the kernel does; the shell itself only listens to Ctrl-C.
func (t *tty) keyed(p []byte) {
	for _, c := range p {
		switch c {
		case 17, 19:
			t.s.screen.hold(c == 19)
		case 3, 26, 28:
			t.s.screen.hold(false)
			if t.keys = nil; c == 3 {
				t.keys = []byte{c}
			}
		default:
			t.keys = append(t.keys, c)
		}
	}
}
