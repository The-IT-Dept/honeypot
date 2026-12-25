package pl

import (
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// magic is what makes a variable more than a place for a value.
type magic struct {
	kind byte
	s    string
	a    *arr
	c    *cell
	i, n int
}

// errnum is the value of $!: a number, and the text for it.
type errnum int64

func (e errnum) text() string {
	if e == 0 {
		return ""
	}
	return unix.Strerror(int64(e))
}

func numberOf(err error) int64 { return unix.Number(err) }

// magicKind is the kind of a variable of the package main, or 0.
func magicKind(name string) byte {
	switch name {
	case "&", "`", "'", "+":
		return 'm'
	case "!", "^E":
		return '!'
	case "0", "|", ".":
		return name[0]
	case "^I":
		return 'I'
	}
	if digit(name[0]) {
		return 'm'
	}
	return 0
}

func (in *Interp) magicGet(c *cell) any {
	switch m := c.x.m; m.kind {
	case 'm':
		return in.group(m.s)
	case '!':
		return in.errn
	case 'E':
		if in.errn == errnum(m.i) {
			return int64(m.i)
		}
		return int64(0)
	case '|':
		if in.out != nil && in.out.io != nil && in.out.io.auto {
			return int64(1)
		}
		return int64(0)
	case '.':
		if in.read != nil && in.read.io != nil {
			return in.read.io.lines
		}
		return nil
	case '#':
		return int64(len(m.a.l) - 1)
	case 's':
		s := in.str(in.get(m.c))
		from := min(m.i, len(s))
		return in.part(s, from, min(from+m.n, len(s)))
	case 'v':
		return in.vec(in.str(in.get(m.c)), int64(m.i), int64(m.n))
	case 'p':
		if x := m.c.x; x != nil && x.pos > 0 {
			return int64(x.pos - 1)
		}
		return nil
	}
	return c.v
}

func (in *Interp) magicSet(c *cell, v any) {
	switch m := c.x.m; m.kind {
	case 'm':
		in.die("Modification of a read-only value attempted")
	case '!':
		in.errn = errnum(in.int(v))
	case '|':
		if in.out != nil && in.out.io != nil {
			if in.out.io.auto = in.truth(v); in.out.io.auto {
				in.flush(in.out.io)
			}
		}
	case '.':
		if in.read != nil && in.read.io != nil {
			in.read.io.lines = in.int(v)
		}
	case '#':
		in.resize(m.a, in.int(v)+1)
	case 's':
		s, r := in.str(in.get(m.c)), in.str(v)
		from := min(m.i, len(s))
		to := min(from+m.n, len(s))
		in.sized(len(s) + len(r))
		in.set(m.c, s[:from]+r+s[to:])
		m.n = len(r)
	case 'v':
		in.vecSet(m, v)
	case 'p':
		if m.c.x == nil {
			m.c.x = &extra{}
		}
		if v == nil {
			m.c.x.pos = 0
			return
		}
		n, size := in.int(v), int64(len(in.str(in.get(m.c))))
		if n < 0 {
			n = max(0, n+size)
		}
		m.c.x.pos = int(min(n, size)) + 1
	case 'S':
		c.v = v
		in.handle(m.s, v)
	case '0':
		c.v = v
		in.rename(in.str(v))
	case 'I': // what -i does
		if c.v = v; v == nil {
			in.inPlace = nil
		} else {
			in.inPlace = &inPlace{backup: in.str(v)}
		}
	default:
		c.v = v
	}
}

// rename is what $0 = does: the list of processes shows it.
func (in *Interp) rename(s string) {
	s, _, _ = strings.Cut(s[:min(len(s), 4096)], "\x00")
	if s == "" {
		s = " "
	}
	in.Sh.Rename(in.os.Ctx, s, []string{s})
}

func opSubstrCell(in *Interp, i *ins) {
	var n any
	if i.a > 1 {
		n = in.value()
	}
	from := in.int(in.value())
	c := in.popCell()
	s := in.str(in.get(c))
	lo, hi, ok := span(len(s), from, n, in)
	if !ok {
		in.die("substr outside of string")
	}
	in.push(&cell{x: &extra{m: &magic{kind: 's', c: c, i: lo, n: hi - lo}}})
}

func opPosCell(in *Interp, _ *ins) {
	in.push(&cell{x: &extra{m: &magic{kind: 'p', c: in.popCell()}}})
}

func opVecCell(in *Interp, _ *ins) {
	n, at := in.int(in.value()), in.int(in.value())
	c := in.popCell()
	if at < 0 || n < 1 || n > 64 || n&(n-1) != 0 {
		in.die("Illegal number of bits in vec")
	}
	in.push(&cell{x: &extra{m: &magic{kind: 'v', c: c, i: int(min(at, 1<<40)), n: int(n)}}})
}

func (in *Interp) vecSet(m *magic, v any) {
	s := in.str(in.get(m.c))
	from, to := m.i*m.n/8, ((m.i+1)*m.n+7)/8
	in.sized(2 * max(to, len(s)))
	b := make([]byte, max(to, len(s)))
	copy(b, s)
	x := in.bits(v)
	if m.n < 8 {
		at := m.i * m.n % 8
		mask := byte(1<<m.n - 1)
		b[from] = b[from]&^(mask<<at) | byte(x)&mask<<at
	} else {
		for i := to - 1; i >= from; i-- {
			b[i] = byte(x)
			x >>= 8
		}
	}
	in.set(m.c, string(b))
}

// span is the part of a string of n bytes that substr means.
func span(size int, from int64, n any, in *Interp) (lo, hi int, ok bool) {
	s := int64(size)
	if from < 0 {
		from += s
	}
	end := s
	if n != nil {
		if l := in.int(n); l < 0 {
			end = s + l
		} else if l < s {
			end = from + l
		} else {
			end = max(s, from)
		}
	}
	if from > s || from < 0 && end < 0 {
		return 0, 0, false
	}
	from = max(from, 0)
	end = min(max(end, from), s)
	return int(from), int(end), true
}

var (
	signalNames = map[int]string{1: "HUP", 2: "INT", 3: "QUIT", 4: "ILL", 5: "TRAP", 6: "ABRT", 7: "BUS", 8: "FPE", 9: "KILL", 10: "USR1", 11: "SEGV", 12: "USR2", 13: "PIPE", 14: "ALRM", 15: "TERM", 16: "STKFLT", 17: "CHLD", 18: "CONT", 19: "STOP", 20: "TSTP", 21: "TTIN", 22: "TTOU", 23: "URG", 24: "XCPU", 25: "XFSZ", 26: "VTALRM", 27: "PROF", 28: "WINCH", 29: "IO", 30: "PWR", 31: "SYS"}
	signalNums  = map[string]int{"CLD": 17, "IOT": 6, "POLL": 29, "ZERO": 0}
)

func init() {
	for n, s := range signalNames {
		signalNums[s] = n
	}
}

// signalOf is the number of a signal given by name or number, or -1.
func signalOf(s string) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	if n, ok := signalNums[strings.TrimPrefix(s, "SIG")]; ok {
		return n
	}
	return -1
}

// handle is told of what is put into %SIG.
func (in *Interp) handle(name string, v any) {
	n, ok := signalNums[name]
	if !ok || n == 0 {
		return
	}
	how := shell.SignalCatch
	switch s := v.(type) {
	case nil:
		how = shell.SignalDefault
	case string:
		switch s {
		case "", "DEFAULT":
			how = shell.SignalDefault
		case "IGNORE":
			how = shell.SignalIgnore
		}
	}
	shell.Handle(in.os.Ctx, n, how)
	if in.caught == nil {
		in.caught = shell.Signalled(in.os.Ctx)
	}
}

// handler is what %SIG has for a signal, or nil.
func (in *Interp) handler(name string) any {
	if c := in.sig.find(name); c != nil {
		return in.get(c)
	}
	return nil
}

// allSignals puts every name in %SIG, for a program that goes through all of them.
func (in *Interp) allSignals() {
	for i := range 65 {
		k := signalNames[i]
		if i > 31 {
			k = "NUM" + strconv.Itoa(i)
		}
		if k != "" && in.sig.find(k) == nil {
			in.charge(160)
			in.sig.put(k, &cell{x: &extra{m: &magic{kind: 'S', s: k}}})
		}
	}
}

// allErrors fills %!, which has a true value for the name of the error that $! is.
func (in *Interp) allErrors() {
	h := in.glob("main::!").hash()
	if len(h.ents) > 0 {
		return
	}
	for k, n := range errnos {
		in.charge(160)
		h.put(k, &cell{x: &extra{m: &magic{kind: 'E', i: int(n)}}})
	}
}

func (in *Interp) waiting() bool {
	select {
	case <-in.caught:
		return true
	default:
		return false
	}
}

func (in *Interp) arrived() []int {
	l := shell.Caught(in.os.Ctx)
	in.caught = shell.Signalled(in.os.Ctx)
	return l
}
