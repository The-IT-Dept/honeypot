package winshell

import (
	"context"
	"io"
	"strings"
	"sync"
	"unicode/utf8"
)

// console is the login's input. A goroutine reads it from the first time it is wanted, so that Ctrl-C ends a command
// that is not reading.
type console struct {
	s   *Shell
	src io.Reader
	tty bool

	mu         sync.Mutex
	wake       chan struct{}
	started    bool
	buf        []byte
	eof        bool
	editing    bool
	intr       func()
	cols, rows int
	history    []string
	skipLF     bool // the last line ended in CR
}

func (c *console) resize(cols, rows int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cols, c.rows = cols, rows
}

func (c *console) size() (cols, rows int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cols == 0 {
		return 120, 30
	}
	return c.cols, c.rows
}

// interrupts makes Ctrl-C call f until the function it returns is called.
func (c *console) interrupts(f func()) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.intr
	c.intr = f
	return func() { c.mu.Lock(); c.intr = old; c.mu.Unlock() }
}

func (c *console) changed() { close(c.wake); c.wake = make(chan struct{}) }

// start begins reading. The goroutine ends when the client's stream does, or with ctx.
func (c *console) start(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return
	}
	c.started = true
	if c.src == nil {
		c.eof = true
		return
	}
	c.s.sess.Go(func() {
		defer func() {
			c.mu.Lock()
			c.eof = true
			c.changed()
			c.mu.Unlock()
		}()
		b := make([]byte, 4096)
		for {
			n, err := c.src.Read(b)
			if n > 0 && !c.typed(ctx, b[:n]) || err != nil {
				return
			}
		}
	})
}

func (c *console) typed(ctx context.Context, p []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) > maxTyped {
		wake := c.wake
		c.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
		}
		c.mu.Lock()
		if ctx.Err() != nil {
			return false
		}
	}
	if c.tty && !c.editing {
		for i, x := range p {
			if x == 3 && c.intr != nil {
				c.buf = nil
				c.intr()
				p = p[i+1:]
				break
			}
		}
	}
	c.buf = append(c.buf, p...)
	c.changed()
	return true
}

// next takes a byte from the input.
func (c *console) next(ctx context.Context) (byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if len(c.buf) > 0 {
			b := c.buf[0]
			c.buf = c.buf[1:]
			if len(c.buf)%4096 == 0 {
				c.changed()
			}
			return b, nil
		}
		if c.eof {
			return 0, io.EOF
		}
		wake := c.wake
		c.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
		}
		c.mu.Lock()
		if ctx.Err() != nil {
			return 0, context.Cause(ctx)
		}
	}
}

// readLine reads a line, without its end. On a terminal it is edited and echoed; keep puts it in the history. At the
// end of input it returns what there was with io.EOF.
func (c *console) readLine(ctx context.Context, keep bool) (string, error) {
	c.start(ctx)
	if !c.tty {
		var b []byte
		for {
			x, err := c.next(ctx)
			if err != nil {
				return text(b), err
			}
			if x == '\n' && c.skipLF && len(b) == 0 {
				c.skipLF = false
				continue
			}
			c.skipLF = false
			if x == '\n' || x == '\r' {
				c.skipLF = x == '\r'
				return text(b), nil
			}
			if len(b) < maxText {
				b = append(b, x)
			}
		}
	}
	c.mu.Lock()
	c.editing = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.editing = false; c.mu.Unlock() }()
	e := &editor{c: c, at: len(c.history)}
	line, err := e.run(ctx)
	if keep && strings.TrimSpace(line) != "" && len(line) < 8192 && (len(c.history) == 0 || c.history[len(c.history)-1] != line) {
		if c.history = append(c.history, line); len(c.history) > 200 {
			c.history = c.history[1:]
		}
	}
	return line, err
}

func text(b []byte) string { return strings.ToValidUTF8(string(b), "\uFFFD") }

// Read lets a program read the console, a line at a time. Ctrl-Z at the start of a line is the end.
func (c *console) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ctx := c.s.b.ctx
	c.start(ctx)
	if !c.tty {
		b, err := c.next(ctx)
		if err != nil {
			return 0, c.over(err)
		}
		p[0] = b
		c.mu.Lock()
		n := copy(p[1:], c.buf)
		c.buf = c.buf[n:]
		c.changed()
		c.mu.Unlock()
		return n + 1, nil
	}
	l, err := c.readLine(ctx, false)
	if err != nil && l == "" {
		return 0, c.over(err)
	}
	if strings.HasPrefix(l, "\x1a") {
		return 0, io.EOF
	}
	l += "\r\n"
	n := copy(p, l)
	if n < len(l) {
		c.mu.Lock()
		c.buf = append([]byte(l[n:]), c.buf...)
		c.mu.Unlock()
	}
	return n, nil
}

// over ends the line if the read failed because the line is ended.
func (c *console) over(err error) error {
	if c.s.b.ctx.Err() != nil {
		panic(halt{context.Cause(c.s.b.ctx)})
	}
	return err
}

// editor is a line being typed.
type editor struct {
	c    *console
	line []rune
	cur  int
	at   int // in the history
	kept []rune
}

func (e *editor) put(s string) bool { return !e.c.s.say(s) }

func (e *editor) run(ctx context.Context) (string, error) {
	var part []byte
	for {
		b, err := e.c.next(ctx)
		if err != nil {
			return string(e.line), err
		}
		if b == '\n' && e.c.skipLF && len(e.line) == 0 {
			e.c.skipLF = false
			continue
		}
		e.c.skipLF = false
		ok := true
		switch {
		case b == '\r' || b == '\n':
			e.c.skipLF = b == '\r'
			e.put(strings.Repeat("\x1b[C", len(e.line)-e.cur) + "\r\n")
			return string(e.line), nil
		case b == 3:
			return "", errInterrupt
		case b == 4 && len(e.line) == 0 && e.c.s.top.ps != nil:
			return "", io.EOF
		case b == 8 || b == 127:
			if e.cur > 0 {
				e.cur--
				e.line = append(e.line[:e.cur], e.line[e.cur+1:]...)
				ok = e.put("\b") && e.tail(1)
			}
		case b == 27:
			ok = e.escape(ctx)
		case b == 1:
			ok = e.move(0)
		case b == 5:
			ok = e.move(len(e.line))
		case b == 21:
			ok = e.set(nil)
		case b == '\t':
			ok = e.complete()
		case b == 26:
			ok = e.insert(26)
		case b < ' ':
		default:
			part = append(part, b)
			if !utf8.FullRune(part) && len(part) < 4 {
				continue
			}
			r, _ := utf8.DecodeRune(part)
			part = part[:0]
			ok = e.insert(r)
		}
		if !ok {
			return "", errGone
		}
	}
}

func (e *editor) insert(r rune) bool {
	if len(e.line) >= 32<<10 {
		return true
	}
	e.line = append(e.line, 0)
	copy(e.line[e.cur+1:], e.line[e.cur:])
	e.line[e.cur] = r
	e.cur++
	show := string(r)
	if r < ' ' {
		show = "^" + string(r+64)
	}
	return e.put(show) && (e.cur == len(e.line) || e.tail(0))
}

// tail draws what is right of the cursor and blanks n columns after it.
func (e *editor) tail(n int) bool {
	rest := string(e.line[e.cur:])
	back := len(e.line) - e.cur + n
	return e.put(rest + strings.Repeat(" ", n) + strings.Repeat("\b", back))
}

func (e *editor) move(to int) bool {
	var s string
	if to < e.cur {
		s = strings.Repeat("\b", e.cur-to)
	} else {
		s = strings.Repeat("\x1b[C", to-e.cur)
	}
	e.cur = to
	return s == "" || e.put(s)
}

func (e *editor) set(l []rune) bool {
	n := len(e.line)
	s := strings.Repeat("\b", e.cur) + string(l)
	if d := n - len(l); d > 0 {
		s += strings.Repeat(" ", d) + strings.Repeat("\b", d)
	}
	e.line = append([]rune(nil), l...)
	e.cur = len(l)
	return e.put(s)
}

// escape reads the rest of a key's sequence.
func (e *editor) escape(ctx context.Context) bool {
	b, err := e.c.next(ctx)
	if err != nil || b != '[' && b != 'O' {
		return e.set(nil)
	}
	arg := ""
	for range 16 {
		if b, err = e.c.next(ctx); err != nil {
			return true
		}
		if b >= '@' && b <= '~' {
			break
		}
		arg += string(rune(b))
	}
	switch {
	case b == 'A' || b == 'B':
		return e.recall(b == 'A')
	case b == 'C' && e.cur < len(e.line):
		return e.move(e.cur + 1)
	case b == 'D' && e.cur > 0:
		return e.move(e.cur - 1)
	case b == 'H' || b == '~' && arg == "1":
		return e.move(0)
	case b == 'F' || b == '~' && arg == "4":
		return e.move(len(e.line))
	case b == '~' && arg == "3" && e.cur < len(e.line):
		e.line = append(e.line[:e.cur], e.line[e.cur+1:]...)
		return e.tail(1)
	}
	return true
}

func (e *editor) recall(up bool) bool {
	h := e.c.history
	to := e.at + 1
	if up {
		to = e.at - 1
	}
	if to < 0 || to > len(h) {
		return true
	}
	if e.at == len(h) {
		e.kept = append([]rune(nil), e.line...)
	}
	e.at = to
	if to == len(h) {
		return e.set(e.kept)
	}
	return e.set([]rune(h[to]))
}

// complete finishes a file name, taking the first that fits, as cmd.exe does.
func (e *editor) complete() bool {
	from := e.cur
	for from > 0 && e.line[from-1] != ' ' && e.line[from-1] != '"' {
		from--
	}
	word := string(e.line[from:e.cur])
	cut := strings.LastIndexAny(word, `\/`) + 1
	f := e.c.s.top
	dir, _, err := e.c.s.disk.Find(f.path(word[:cut] + "."))
	if err != nil {
		return e.put("\a")
	}
	for _, i := range e.c.s.disk.List(dir) {
		if len(i.Name) >= len(word)-cut && strings.EqualFold(i.Name[:len(word)-cut], word[cut:]) && i.GID&attrHidden == 0 {
			full := word[:cut] + i.Name
			if strings.Contains(full, " ") && (from == 0 || e.line[from-1] != '"') {
				full = `"` + full + `"`
			}
			l := append([]rune(nil), e.line[:from]...)
			l = append(l, []rune(full)...)
			return e.set(append(l, e.line[e.cur:]...))
		}
	}
	return e.put("\a")
}
