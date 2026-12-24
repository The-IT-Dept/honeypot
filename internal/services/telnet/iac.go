package telnet

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"time"
)

// The telnet protocol's bytes (RFC 854).
const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	se   = 240

	optTerm = 24
	optSize = 31
)

// decoder takes the telnet commands out of a stream.
type decoder struct {
	state byte // the command byte being read, or 0
	esc   bool // after an IAC
	cr    bool // after a carriage return
	sub   []byte

	command func(verb, option byte)
	option  func(data []byte) // of a subnegotiation
}

const maxSub = 512 // bytes kept of a subnegotiation

// decode returns the data in p. It keeps its place between calls. A line end becomes one "\r", or "\n" if that is what
// was sent.
func (d *decoder) decode(p []byte) []byte {
	out := make([]byte, 0, len(p))
	for _, b := range p {
		switch {
		case d.state == sb && !d.esc:
			if d.esc = b == iac; !d.esc && len(d.sub) < maxSub {
				d.sub = append(d.sub, b)
			}
		case d.state == sb:
			d.esc = false
			switch b {
			case iac:
				if len(d.sub) < maxSub {
					d.sub = append(d.sub, b)
				}
			case se:
				d.option(d.sub)
				d.state, d.sub = 0, d.sub[:0]
			default: // a client that forgot to end it
				d.state, d.sub = 0, d.sub[:0]
			}
		case d.state != 0:
			d.command(d.state, b)
			d.state = 0
		case d.esc:
			d.esc = false
			switch b {
			case iac:
				out = append(out, iac)
			case do, dont, will, wont, sb:
				d.state = b
			}
		case b == iac:
			d.esc = true
		case d.cr && (b == '\n' || b == 0):
			d.cr = false
		default:
			d.cr = b == '\r'
			out = append(out, b)
		}
	}
	return out
}

// terminal is the client's end, with telnet taken off.
type terminal struct {
	ctx      context.Context
	in       chan []byte
	have     []byte
	answered chan struct{} // the client took part in the negotiation

	mu     sync.Mutex // of everything below, and of writes
	w      io.Writer
	we     [256]bool // options we said WILL to
	they   [256]bool // options we said DO to
	said   [256]bool // refusals sent
	asked  bool      // for the terminal's name
	cols   int
	rows   int
	name   string
	resize func(cols, rows int)
}

func newTerminal(ctx context.Context, w io.Writer) *terminal {
	return &terminal{ctx: ctx, in: make(chan []byte, 4), answered: make(chan struct{}, 1), w: w, cols: 80, rows: 24}
}

// pump reads r until it ends.
func (t *terminal) pump(r io.Reader) {
	defer close(t.in)
	d := &decoder{command: t.command, option: t.option}
	for {
		b := make([]byte, 4096)
		n, err := r.Read(b)
		if p := d.decode(b[:n]); len(p) > 0 {
			select {
			case t.in <- p:
			case <-t.ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// Read implements io.Reader.
func (t *terminal) Read(p []byte) (int, error) {
	for len(t.have) == 0 {
		var ok bool
		select {
		case t.have, ok = <-t.in:
			if !ok {
				return 0, io.EOF
			}
		case <-t.ctx.Done():
			return 0, io.EOF
		}
	}
	n := copy(p, t.have)
	t.have = t.have[n:]
	return n, nil
}

func (t *terminal) readByte() (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(t, b[:])
	return b[0], err
}

// pending is what arrives within d.
func (t *terminal) pending(d time.Duration) []byte {
	out := t.have
	t.have = nil
	end := time.After(d)
	for len(out) < 4096 {
		select {
		case p, ok := <-t.in:
			if !ok {
				return out
			}
			out = append(out, p...)
		case <-end:
			return out
		}
	}
	return out
}

// Write implements io.Writer.
func (t *terminal) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.w.Write(bytes.ReplaceAll(p, []byte{iac}, []byte{iac, iac})); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *terminal) print(s string) error { _, err := t.Write([]byte(s)); return err }

// offer sends commands of three bytes each, and remembers them.
func (t *terminal) offer(cmds string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i+2 < len(cmds); i += 3 {
		if cmds[i+1] == will {
			t.we[cmds[i+2]] = true
		} else {
			t.they[cmds[i+2]] = true
		}
	}
	_, err := io.WriteString(t.w, cmds)
	return err
}

// command answers the client's side of the negotiation: what we did not offer is refused, once, so that no two sides
// can talk for ever.
func (t *terminal) command(verb, opt byte) {
	select {
	case t.answered <- struct{}{}:
	default:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case verb == will && t.they[opt]:
		if opt == optTerm && !t.asked {
			t.asked = true
			_, _ = t.w.Write([]byte{iac, sb, optTerm, 1, iac, se})
		}
	case verb == do && t.we[opt], verb == wont, verb == dont, t.said[opt]:
	case verb == will:
		t.said[opt] = true
		_, _ = t.w.Write([]byte{iac, dont, opt})
	default:
		t.said[opt] = true
		_, _ = t.w.Write([]byte{iac, wont, opt})
	}
}

func (t *terminal) option(b []byte) {
	t.mu.Lock()
	resize := t.resize
	changed := false
	switch {
	case len(b) == 5 && b[0] == optSize:
		cols, rows := int(b[1])<<8|int(b[2]), int(b[3])<<8|int(b[4])
		if cols > 0 && rows > 0 && cols <= 1000 && rows <= 1000 {
			changed = cols != t.cols || rows != t.rows
			t.cols, t.rows = cols, rows
		}
	case len(b) > 2 && len(b) < 42 && b[0] == optTerm && b[1] == 0:
		name := strings.ToLower(string(b[2:]))
		if !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			t.name = name
		}
	}
	cols, rows := t.cols, t.rows
	t.mu.Unlock()
	if changed && resize != nil {
		resize(cols, rows)
	}
}

func (t *terminal) kind() string     { t.mu.Lock(); defer t.mu.Unlock(); return t.name }
func (t *terminal) size() (int, int) { t.mu.Lock(); defer t.mu.Unlock(); return t.cols, t.rows }

func (t *terminal) onResize(f func(cols, rows int)) { t.mu.Lock(); t.resize = f; t.mu.Unlock() }
