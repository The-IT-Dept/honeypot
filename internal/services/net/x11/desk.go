package x11

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // what somebody who types runs
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/services/vnc"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

const (
	cols, rows          = 80, 24
	cellW, cellH        = 8, 16
	margin              = 2
	termW, termH        = cols*cellW + 2*margin, rows*cellH + 2*margin
	maxAtoms            = 512
	maxProps            = 64
	white        uint32 = 0xffffff
)

// desk is the display as one source has left it.
type desk struct {
	mu    sync.Mutex
	host  string
	q     *wire.Quota
	g     [rows][cols]byte
	x, y  int
	esc   []byte
	atoms []string // after those that every server has
	props map[prop]value
	ask   bool   // the box for the name of a program is there
	line  string // in it
}

type prop struct{ window, atom uint32 }

type value struct {
	kind   uint32
	format byte
	b      []byte // numbers with their first byte last
}

func newDesk(host string, q *wire.Quota) *desk {
	k := &desk{host: host, q: q, atoms: slices.Clone(usual), props: map[prop]value{}}
	k.clear()
	text := func(w uint32, name, v string) { k.props[prop{w, k.atom(name)}] = value{31, 8, []byte(v)} }
	text(root, "_XKB_RULES_NAMES", "evdev\x00pc105\x00us\x00\x00\x00")
	text(outer, "WM_NAME", "root@"+host+": ~")
	text(outer, "WM_ICON_NAME", "root@"+host+": ~")
	text(outer, "WM_CLASS", "xterm\x00XTerm\x00")
	text(outer, "WM_CLIENT_MACHINE", host)
	text(outer, "WM_LOCALE_NAME", "C.UTF-8")
	_, _ = k.Write([]byte("root@" + host + ":~# "))
	return k
}

// atom is the number of a name, or 0 if there is no room for one more.
func (k *desk) atom(name string) uint32 {
	if i := slices.Index(predefined, name); i >= 0 {
		return uint32(i + 1)
	}
	if i := slices.Index(k.atoms, name); i >= 0 {
		return uint32(i + 1 + len(predefined))
	}
	if len(k.atoms) >= maxAtoms || !k.q.Add(len(name)+16) {
		return 0
	}
	k.atoms = append(k.atoms, strings.Clone(name))
	return uint32(len(k.atoms) + len(predefined))
}

func (k *desk) name(a uint32) (string, bool) {
	switch n := int(a) - 1; {
	case n >= 0 && n < len(predefined):
		return predefined[n], true
	case n >= len(predefined) && n < len(predefined)+len(k.atoms):
		return k.atoms[n-len(predefined)], true
	}
	return "", false
}

func (k *desk) clear() {
	for y := range k.g {
		k.g[y] = blank
	}
	k.x, k.y = 0, 0
}

var blank = func() (l [cols]byte) {
	for i := range l {
		l[i] = ' '
	}
	return l
}()

// Write takes what the terminal is to show.
func (k *desk) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range p {
		k.put(c)
	}
	return len(p), nil
}

func (k *desk) put(c byte) {
	switch {
	case len(k.esc) > 0:
		k.escape(c)
	case c == 27:
		k.esc = append(k.esc, c)
	case c == '\r':
		k.x = 0
	case c == '\n':
		k.down()
	case c == '\b':
		k.x = max(0, k.x-1)
	case c == '\t':
		k.x = min(cols-1, k.x/8*8+8)
	case c < ' ' || c >= 0x80 && c < 0xc0: // the rest of a character that is not ASCII
	default:
		if k.x == cols {
			k.x = 0
			k.down()
		}
		if c >= 0x7f {
			c = '?'
		}
		k.g[k.y][k.x] = c
		k.x++
	}
}

func (k *desk) down() {
	if k.y < rows-1 {
		k.y++
		return
	}
	copy(k.g[:], k.g[1:])
	k.g[rows-1] = blank
}

func (k *desk) escape(c byte) {
	k.esc = append(k.esc, c)
	title := k.esc[1] == ']'
	switch {
	case len(k.esc) > 256, len(k.esc) == 2 && c != '[' && !title, title && (c == 7 || strings.HasSuffix(string(k.esc[2:]), "\x1b\\")):
		k.esc = k.esc[:0]
		return
	case len(k.esc) == 2, title, c < '@' || c > '~':
		return
	}
	var n [2]int
	for i, a := range strings.SplitN(string(k.esc[2:len(k.esc)-1]), ";", 3) {
		if i < len(n) {
			v, _ := strconv.Atoi(a)
			n[i] = min(max(v, 0), 9999)
		}
	}
	k.esc = k.esc[:0]
	k.x = min(k.x, cols-1)
	switch c {
	case 'A':
		k.y = max(0, k.y-max(n[0], 1))
	case 'B':
		k.y = min(rows-1, k.y+max(n[0], 1))
	case 'C':
		k.x = min(cols-1, k.x+max(n[0], 1))
	case 'D':
		k.x = max(0, k.x-max(n[0], 1))
	case 'H':
		k.y, k.x = min(rows, max(n[0], 1))-1, min(cols, max(n[1], 1))-1
	case 'K':
		copy(k.g[k.y][k.x:], blank[:])
	case 'J':
		if n[0] == 0 {
			copy(k.g[k.y][k.x:], blank[:])
			for y := k.y + 1; y < rows; y++ {
				k.g[y] = blank
			}
			return
		}
		x, y := k.x, k.y
		k.clear()
		k.x, k.y = x, y
	}
}

// pixel is what is at a place of the display.
func (k *desk) pixel(x, y int) uint32 {
	x, y = x-1-margin, y-1-margin // the border of the window, which is in the corner
	if x < -margin || y < -margin || x >= termW-margin || y >= termH-margin {
		return 0
	}
	if x < 0 || y < 0 || x >= cols*cellW || y >= rows*cellH {
		return white
	}
	c, r := x/cellW, y/cellH
	ink := vnc.Lit(k.g[r][c], x%cellW, y%cellH)
	if r == k.y && c == min(k.x, cols-1) {
		ink = !ink
	}
	if ink {
		return 0
	}
	return white
}

// typed holds what has been typed until the shell reads it.
type typed struct {
	mu     sync.Mutex
	more   *sync.Cond
	b      []byte
	closed bool
	ready  bool // the shell has shown its prompt: what is typed before is echoed after it
}

const maxTyped = 64 << 10

func newTyped() *typed {
	t := &typed{}
	t.more = sync.NewCond(&t.mu)
	return t
}

func (t *typed) add(s string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed && len(t.b)+len(s) <= maxTyped {
		t.b = append(t.b, s...)
		t.more.Broadcast()
	}
}

func (t *typed) close() { t.mu.Lock(); defer t.mu.Unlock(); t.closed = true; t.more.Broadcast() }

// prompt passes on what the shell writes, and lets it read when that is a prompt.
type prompt struct {
	io.Writer
	t *typed
}

func (p prompt) Write(b []byte) (int, error) {
	n, err := p.Writer.Write(b)
	if bytes.Contains(b, []byte("# ")) {
		p.t.start()
	}
	return n, err
}

func (t *typed) start() { t.mu.Lock(); defer t.mu.Unlock(); t.ready = true; t.more.Broadcast() }

func (t *typed) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for (len(t.b) == 0 || !t.ready) && !t.closed {
		t.more.Wait()
	}
	if len(t.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, t.b)
	t.b = t.b[n:]
	return n, nil
}

// term is root's shell, from the first key that a client presses.
type term struct {
	in   *typed
	stop context.CancelFunc
	done chan struct{}
}

func (x *client) terminal(ctx context.Context) *term {
	if x.term != nil {
		select {
		case <-x.term.done: // it was told to exit, and the window with it: there is another
		default:
			return x.term
		}
	}
	ctx, stop := context.WithCancel(ctx)
	t := &term{newTyped(), stop, make(chan struct{})}
	x.term = t
	context.AfterFunc(ctx, t.in.close)
	time.AfterFunc(3*time.Second, t.in.start) // whatever its prompt is
	_, _ = io.WriteString(x.desk, "\r\x1b[K")
	x.c.Sess.Go(func() {
		defer close(t.done)
		defer stop()
		d := x.d
		files := d.Homes.For(shell.HomeKey(x.c.Sess.Src.Addr()))
		u := shell.Account(d, x.c.Sess.Src.Addr(), "root")
		v := box.Arrive(d.Machine, files, box.Visit{User: u.Name, UID: u.UID, From: ":0", Method: box.Window, In: time.Now()})
		defer func() { box.Depart(files, v.ID, time.Now()) }()
		in, out, rec := capture.Record(d, x.c.Sess, cols, rows, t.in, prompt{x.desk, t.in})
		defer rec.Close()
		o := shell.Options{Deps: d, Sess: x.c.Sess, User: "root", Env: map[string]string{"TERM": "xterm-256color", "DISPLAY": ":0"}, TTY: true, Window: true, Cols: cols, Rows: rows, Stdin: in, Stdout: out, Stderr: out}
		o.Line = box.Sit(d.Machine, files, v.ID)
		shell.New(o).Interactive(ctx)
	})
	return t
}
