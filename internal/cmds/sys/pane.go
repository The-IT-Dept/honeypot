package sys

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// glass is what a terminal shows: as much of one as a shell, its editor and simple programs need.
type glass struct {
	cols, rows int
	lines      [][]rune // the last rows of them are on the screen, those before have gone off the top
	x, y       int      // of the cursor, from the top of the screen
	held       []byte   // the start of a sequence or a character whose end has not come
}

const maxScroll = 500 // lines that a pane remembers, as many as it has room for

func (g *glass) top() int { return max(0, len(g.lines)-g.rows) }

// line is that of the cursor.
func (g *glass) line() *[]rune {
	for g.y >= len(g.lines)-g.top() {
		g.lines = append(g.lines, nil)
		if len(g.lines) > g.rows {
			break
		}
	}
	return &g.lines[min(g.top()+g.y, len(g.lines)-1)]
}

func (g *glass) down() {
	if g.y < g.rows-1 {
		g.y++
		return
	}
	g.line()
	if g.lines = append(g.lines, nil); len(g.lines) > maxScroll+g.rows {
		g.lines = append([][]rune(nil), g.lines[len(g.lines)-maxScroll-g.rows:]...)
	}
}

func (g *glass) put(r rune) {
	if g.x >= g.cols {
		g.x = 0
		g.down()
	}
	l := g.line()
	for len(*l) <= g.x {
		*l = append(*l, ' ')
	}
	(*l)[g.x] = r
	g.x++
}

func (g *glass) Write(b []byte) (int, error) {
	n := len(b)
	b = append(g.held, b...)
	g.held = nil
	for len(b) > 0 {
		switch c := b[0]; {
		case c == 0x1b:
			end := escapeEnd(b)
			if end == 0 {
				if len(b) < 256 {
					g.held = append([]byte(nil), b...)
					return n, nil
				}
				end = 1
			}
			g.escape(string(b[1:end]))
			b = b[end:]
			continue
		case c == '\n':
			g.down()
		case c == '\r':
			g.x = 0
		case c == '\b':
			g.x = max(0, min(g.x, g.cols)-1)
		case c == '\t':
			g.x = min(g.cols-1, g.x/8*8+8)
		case c >= ' ' && c != 0x7f:
			if !utf8.FullRune(b) {
				g.held = append([]byte(nil), b...)
				return n, nil
			}
			r, size := utf8.DecodeRune(b)
			g.put(r)
			b = b[size:]
			continue
		}
		b = b[1:]
	}
	return n, nil
}

// escapeEnd is how long the sequence at the start of b is, or 0 when it is not whole.
func escapeEnd(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	switch b[1] {
	case '[':
		for i := 2; i < len(b); i++ {
			if b[i] >= '@' && b[i] <= '~' {
				return i + 1
			}
		}
		return 0
	case ']':
		for i := 2; i < len(b); i++ {
			if b[i] == 7 {
				return i + 1
			}
			if b[i] == '\\' && b[i-1] == 0x1b {
				return i + 1
			}
		}
		return 0
	case '(', ')':
		return pick(len(b) > 2, 3, 0)
	}
	return 2
}

func (g *glass) escape(s string) {
	if len(s) < 2 || s[0] != '[' {
		return
	}
	arg := strings.Split(s[1:len(s)-1], ";")
	num := func(i, def int) int {
		if i < len(arg) {
			if n, err := strconv.Atoi(arg[i]); err == nil && n > 0 {
				return min(n, 10000)
			}
		}
		return def
	}
	g.x = min(g.x, g.cols)
	switch l := g.line(); s[len(s)-1] {
	case 'A':
		g.y = max(0, g.y-num(0, 1))
	case 'B':
		g.y = min(g.rows-1, g.y+num(0, 1))
	case 'C':
		g.x = min(g.cols-1, g.x+num(0, 1))
	case 'D':
		g.x = max(0, g.x-num(0, 1))
	case 'G':
		g.x = min(g.cols, num(0, 1)) - 1
	case 'H', 'f':
		g.y, g.x = min(g.rows, num(0, 1))-1, min(g.cols, num(1, 1))-1
	case 'K':
		if arg[0] == "2" {
			*l = nil
		} else if arg[0] != "1" && g.x < len(*l) {
			*l = (*l)[:g.x]
		}
	case 'P':
		if g.x < len(*l) {
			*l = append((*l)[:g.x], (*l)[min(len(*l), g.x+num(0, 1)):]...)
		}
	case '@':
		if n := min(num(0, 1), g.cols); g.x < len(*l) {
			*l = append((*l)[:g.x], append([]rune(strings.Repeat(" ", n)), (*l)[g.x:]...)...)
			*l = (*l)[:min(len(*l), g.cols)]
		}
	case 'J':
		if arg[0] == "2" || arg[0] == "3" || g.x == 0 && g.y == 0 {
			g.lines = g.lines[:g.top()]
			for range g.rows { // what was on the screen is gone, and what comes begins below what had gone off it
				g.lines = append(g.lines, nil)
			}
			return
		}
		if g.x < len(*l) {
			*l = (*l)[:g.x]
		}
		g.lines = g.lines[:min(len(g.lines), g.top()+g.y+1)]
	}
}

// text is what lies from line from to the end, where 0 is the first on the screen and those before it are negative.
func (g *glass) text(from int) string {
	var b strings.Builder
	l := g.lines[min(len(g.lines), max(0, g.top()+from)):]
	for _, x := range l {
		b.WriteString(strings.TrimRight(string(x), " ") + "\n")
	}
	return b.String()
}

// pane is a program on a terminal that people come to and go from.
type pane struct {
	desk *shell.Desk
	keys *typing
	over chan struct{} // closed when there is nothing on it any more

	mu     sync.Mutex
	g      glass
	client io.Writer     // who is watching, if anybody
	gone   chan struct{} // closed when another takes their place
}

// Write is what the program shows.
func (n *pane) Write(b []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, _ = n.g.Write(b)
	if n.client != nil {
		_, _ = n.client.Write(b) // one who has gone does not end the program
	}
	return len(b), nil
}

// typing is what has been typed and not read yet.
type typing struct {
	mu   sync.Mutex
	b    []byte
	more chan struct{}
	over chan struct{}
}

const maxTyped = 64 << 10

func (t *typing) push(b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, b[:min(len(b), maxTyped-len(t.b))]...)
	select {
	case t.more <- struct{}{}:
	default:
	}
}

func (t *typing) Read(b []byte) (int, error) {
	for {
		t.mu.Lock()
		n := copy(b, t.b)
		t.b = t.b[n:]
		t.mu.Unlock()
		if n > 0 {
			return n, nil
		}
		select {
		case <-t.more:
		case <-t.over:
			return 0, io.EOF
		}
	}
}

// panes are those that go on, by the files of their source and the PID of their server.
var panes sync.Map

type paneKey struct {
	of  *vfs.Overlay
	pid int
}

func paneOf(p *shell.Proc, pid int) *pane {
	if x, ok := panes.Load(paneKey{p.FS.Overlay(), pid}); ok {
		return x.(*pane)
	}
	return nil
}

// text is what it shows, from a line on.
func (n *pane) text(from int) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.g.text(from)
}

// leave sends away whoever is watching.
func (n *pane) leave() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.client != nil {
		n.client = nil
		n.desk.Watched(false)
		close(n.gone)
	}
}

// open starts line on a new pane that belongs to process server, and calls ended when its shell has. That
// reports false when something goes on without it, and then the pane stays for a while.
func open(p *shell.Proc, k paneKey, server int, tty string, cols, rows int, line string, env map[string]string, ended func() bool) *pane {
	cols, rows = min(max(cols, 10), 500), min(max(rows, 3), 200)
	n := &pane{over: make(chan struct{}), keys: &typing{more: make(chan struct{}, 1), over: make(chan struct{})}, g: glass{cols: cols, rows: rows}}
	q := *p
	q.PID = server
	d, ok := q.Desk(n.keys, n, tty, cols, rows, line, env)
	if !ok {
		return nil
	}
	n.desk = d
	panes.Store(k, n)
	p.Sess.Go(func() {
		<-d.Over()
		close(n.keys.over)
		end := func() { panes.Delete(k); close(n.over) }
		if ended() {
			end()
		} else {
			time.AfterFunc(10*time.Minute, end)
		}
	})
	return n
}

// attend shows the pane to the visitor and hands it what they type, until they press prefix and then d, the program
// ends, or they go. key is the one after the prefix, 'd' when they have gone and 0 when the program has ended. status draws a last line that the program does not have; it is nil where there is none.
func (n *pane) attend(ctx context.Context, p *shell.Proc, prefix byte, status func(cols int) string) (key byte) {
	defer p.Terminal(true, false)()
	cols, rows := p.Size()
	cols, rows = min(max(cols, 10), 500), min(max(rows, 4), 200)
	h := pick(status == nil, rows, rows-1)
	gone := make(chan struct{})
	n.mu.Lock()
	if n.client != nil { // another takes their place
		close(n.gone)
	}
	n.g.cols = cols
	if n.g.rows != h {
		n.g.y = min(max(0, n.g.y+h-n.g.rows), h-1)
		n.g.rows = h
	}
	s := "\x1b[?1049h\x1b[H\x1b[2J"
	if status != nil {
		s += fmt.Sprintf("\x1b[1;%dr\x1b[%d;1H\x1b[30m\x1b[42m%s\x1b[m\x1b[H", h, rows, status(cols))
	}
	s += strings.ReplaceAll(strings.TrimRight(n.g.text(0), "\n"), "\n", "\r\n")
	s += fmt.Sprintf("\x1b[%d;%dH", n.g.y+1, min(n.g.x, cols-1)+1)
	put(p, s)
	n.client, n.gone = p.Stdout, gone
	n.mu.Unlock()
	n.desk.Resize(cols, h)
	n.desk.Watched(true)
	watch, stop := context.WithCancel(ctx)
	defer stop()
	p.Sess.Go(func() {
		defer stop()
		select {
		case <-n.over:
		case <-gone:
		case <-watch.Done():
		}
	})
	if in, err := p.Open(watch, "/dev/tty"); err == nil {
		key = n.follow(in, prefix)
		_ = in.Close()
	}
	select {
	case <-n.over:
		key = 0
	default:
		key = pick(key == 0, 'd', key)
	}
	n.mu.Lock()
	if n.gone == gone {
		n.client = nil
		n.desk.Watched(false)
	}
	n.mu.Unlock()
	put(p, "\x1b[r\x1b[?1049l")
	return key
}

// follow hands on what is typed, a key at a time, until the reader ends or a command of the prefix comes, which it
// returns.
func (n *pane) follow(in io.Reader, prefix byte) byte {
	b := make([]byte, 1)
	for held := false; ; {
		k, err := in.Read(b)
		switch {
		case err != nil:
			return 0
		case k == 0:
		case !held && b[0] == prefix:
			held = true
		case !held:
			n.keys.push(b)
		case b[0] == 'd' || b[0] == 4:
			return 'd'
		case strings.IndexByte("cnp 0123456789", b[0]) >= 0:
			return b[0]
		default: // another command of the prefix does nothing here, but the prefix twice is the key itself
			if held = false; b[0] == prefix || prefix == 1 && b[0] == 'a' {
				n.keys.push([]byte{prefix})
			}
		}
	}
}
