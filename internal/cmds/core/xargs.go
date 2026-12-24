package core

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(xargs, "xargs") }

// The room for a command line: what xargs uses unless told otherwise, and what the system allows.
const (
	argRoom = 128 << 10
	argMost = 2 << 20
)

// xargsDelim reads the argument of -d: a character or an escape sequence.
func xargsDelim(p *shell.Proc, s string) (delim byte, ok bool) {
	if len(s) == 1 {
		return s[0], true
	}
	if len(s) < 2 || s[0] != '\\' {
		errf(p, `Invalid input delimiter specification %s: the delimiter must be either a single character or an escape sequence starting with \.`, s)
		return 0, false
	}
	if i := strings.IndexByte(`abfnrtv\`, s[1]); i >= 0 && len(s) == 2 {
		return "\a\b\f\n\r\t\v\\"[i], true
	}
	digits, radix := s[1:], 8
	if s[1] == 'x' {
		digits, radix = s[2:], 16
	}
	if strings.IndexByte("0123456789x", s[1]) < 0 {
		errf(p, "Invalid escape sequence %s in input delimiter specification.", s)
		return 0, false
	}
	n, err := strconv.ParseUint(digits, radix, 8)
	if err != nil {
		errf(p, "Invalid escape sequence %s in input delimiter specification; trailing characters %s not recognised.", s, digits)
		return 0, false
	}
	return byte(n), true
}

// xargsRun is one run of xargs.
type xargsRun struct {
	p      *shell.Proc
	f      *flags
	argv   []string
	most   int // arguments of a command
	room   int // bytes of a command
	batch  []string
	used   int
	status int
	stop   bool
	runs   int
}

func (x *xargsRun) call(ctx context.Context, args []string) {
	p := x.p
	x.runs++
	if x.f.has("p") {
		_, _ = fmt.Fprint(p.Stderr, strings.Join(args, " "))
		x.status, x.stop = errf(p, "failed to open /dev/tty for reading: No such device or address"), true
		return
	}
	if x.f.has("t") {
		warn(p, "%s", strings.Join(args, " "))
	}
	if m, st := lookPath(p, args[0]); st != 0 {
		errf(p, "%s: %s", args[0], m)
		x.status, x.stop = st, true
		return
	}
	q := with(p, empty(), nil, nil)
	if v := x.f.get("process-slot-var", ""); v != "" {
		q = q.With(v + "=0")
	}
	switch st := q.Exec(ctx, args[0], args[1:]...); {
	case st == 255:
		errf(p, "%s: exited with status 255; aborting", args[0])
		x.status, x.stop = 124, true
	case st > 128 && killedBy(st-128) != "":
		errf(p, "%s: terminated by signal %d", args[0], st-128)
		x.status, x.stop = 125, true
	case st != 0:
		x.status = 123
	}
}

func (x *xargsRun) flush(ctx context.Context) {
	if len(x.batch) > 0 && !x.stop {
		x.call(ctx, append(append([]string(nil), x.argv...), x.batch...))
	}
	x.batch, x.used = nil, 0
}

// take adds an argument, running the command first when there is no room for one more.
func (x *xargsRun) take(ctx context.Context, item string) {
	if x.stop {
		return
	}
	base := 0
	for _, a := range x.argv {
		base += len(a) + 1
	}
	if base+len(item)+1 > x.room {
		if base > x.room {
			x.status = errf(x.p, "cannot fit single argument within argument list size limit")
		} else {
			x.status = errf(x.p, "argument line too long")
		}
		x.stop = true
		return
	}
	if base+x.used+len(item)+1 > x.room {
		if x.f.has("x") {
			x.status, x.stop = errf(x.p, "argument list too long"), true
			return
		}
		x.flush(ctx)
	}
	x.batch = append(x.batch, item)
	if x.used += len(item) + 1; x.most > 0 && len(x.batch) >= x.most {
		x.flush(ctx)
	}
}

// swap runs the command with item in the place of repl.
func (x *xargsRun) swap(ctx context.Context, repl, item string) {
	args, total := make([]string, len(x.argv)), 0
	for i, a := range x.argv {
		n := len(a)
		if i > 0 {
			n += strings.Count(a, repl) * (len(item) - len(repl))
		}
		if total += n + 1; total > x.room {
			x.status, x.stop = errf(x.p, "command too long"), true
			return
		}
		if args[i] = a; i > 0 {
			args[i] = strings.ReplaceAll(a, repl, item)
		}
	}
	x.call(ctx, args)
}

func xargs(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+0,null a:,arg-file d:,delimiter E: e? ,eof? I: i? ,replace? L: l? ,max-lines? n:,max-args P:,max-procs p,interactive r,no-run-if-empty s:,max-chars t,verbose x,exit ,process-slot-var: ,show-limits o,open-tty", 1)
	if f == nil {
		return st
	}
	x := &xargsRun{p: p, f: f, argv: f.args, room: argRoom}
	if len(x.argv) == 0 {
		x.argv = []string{"echo"}
	}
	repl, end, perLine := "", "", 0
	delim, byDelim := byte(0), false
	environ := 0
	for _, kv := range p.Environ() {
		environ += len(kv) + 1
	}
	// Of the options which do not go together the last one counts.
	drop := func(now, was string, isSet bool) {
		if isSet {
			warn(p, "%s: warning: options %s and %s are mutually exclusive, ignoring previous %s value", p.Name, was, now, strings.SplitN(was, "/", 2)[0])
		}
	}
	for _, o := range f.seq {
		num := func(least, def int) (n int, ok bool) {
			if o.val == "" && def > 0 {
				return def, true
			}
			n, err := strconv.Atoi(o.val)
			switch {
			case err != nil:
				errf(p, "invalid number \"%s\" for -%.1s option", o.val, o.key)
			case n < least:
				if errf(p, "value %s for -%.1s option should be >= %d", o.val, o.key, least); o.key == "s" {
					return least, true
				}
			default:
				return n, true
			}
			mistake(p, 1)
			return 0, false
		}
		ok := true
		switch o.key {
		case "n":
			n, k := num(1, 0)
			if ok = k; n == 1 && repl != "" { // -n 1 changes nothing about -I
				break
			}
			drop("--max-args/-n", "--replace", repl != "")
			drop("--max-args/-n", "--max-lines", perLine > 0)
			x.most, repl, perLine = n, "", 0
		case "L", "l", "max-lines":
			perLine, ok = num(1, map[bool]int{true: 0, false: 1}[o.key == "L"])
			drop("-L", "--replace", repl != "")
			drop("-L", "--max-args", x.most > 0)
			x.most, repl = 0, ""
		case "I", "i", "replace":
			repl = or(o.val, "{}")
			drop("--replace/-I/-i", "--max-args", x.most > 0)
			drop("--replace/-I/-i", "--max-lines", perLine > 0)
			x.most, perLine = 0, 0
		case "P":
			_, ok = num(0, 0)
		case "s":
			if x.room, ok = num(1, 0); ok && x.room > argMost-2048-environ {
				warn(p, "%s: value %s for -s option should be <= %d", p.Name, o.val, argMost-2048-environ)
				x.room = argMost - 2048 - environ
			}
		case "E", "e", "eof":
			end = o.val
		case "0":
			delim, byDelim = 0, true
		case "d":
			if delim, ok = xargsDelim(p, o.val); !ok {
				return 1
			}
			byDelim = true
		}
		if !ok {
			return 1
		}
	}
	in := p.Stdin
	if name := f.get("a", ""); name != "" {
		r, err := open(ctx, p, name)
		if err != nil && !isDir(p, name) {
			return errf(p, "Cannot open input file %s: %s", curly(name), errno(err))
		}
		if in = r; err != nil {
			in = empty()
		}
	}
	if f.has("show-limits") {
		warn(p, "Your environment variables take up %d bytes", environ)
		warn(p, "POSIX upper limit on argument length (this system): %d", argMost-2048-environ)
		warn(p, "POSIX smallest allowable upper limit on argument length (all systems): 4096")
		warn(p, "Maximum length of command we could actually use: %d", argMost-2048-2*environ)
		warn(p, "Size of command buffer we are actually using: %d", x.room)
		warn(p, "Maximum parallelism (--max-procs must be no greater): 2147483647")
	}
	l := newLines(ctx, in, nil)
	if byDelim {
		l.delim = delim
		for !x.stop {
			b, ended, ok := l.next()
			if !ok || !ended && len(b) == 0 {
				break
			}
			if repl != "" {
				x.swap(ctx, repl, string(b))
			} else {
				x.take(ctx, string(b))
			}
		}
	} else if !x.words(ctx, l, end, perLine, repl) {
		x.status = 1
	}
	x.flush(ctx)
	if x.runs == 0 && !x.stop && x.status == 0 && !f.has("r") && repl == "" {
		x.call(ctx, x.argv)
	}
	if ctx.Err() != nil {
		return 130
	}
	return x.status
}

// words splits the input at blanks, or for -I into lines, minding quotes. It reports false for a quote without an end.
func (x *xargsRun) words(ctx context.Context, l *lines, eof string, perLine int, repl string) bool {
	var word []byte
	have, had, quoted, warned := false, false, byte(0), false
	line := 0
	for !x.stop {
		b, ended, ok := l.next()
		if !ok {
			break
		}
		if i := bytes.IndexByte(b, 0); i >= 0 {
			if !warned {
				errf(x.p, "WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?")
				warned = true
			}
			j := bytes.IndexAny(b[i:], " \t\n\v\f\r") // the rest of the word is lost
			if j < 0 {
				j = len(b) - i
			}
			b = append(append([]byte(nil), b[:i]...), bytes.ReplaceAll(b[i+j:], []byte{0}, nil)...)
		}
		blank := len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t')
		if repl != "" && !have {
			b = bytes.TrimLeft(b, " \t")
		}
		done := func() bool {
			if !have {
				return true
			}
			item := string(word)
			word, have, had = word[:0], false, true
			if eof != "" && item == eof {
				return false
			}
			if repl != "" {
				x.swap(ctx, repl, item)
			} else {
				x.take(ctx, item)
			}
			return !x.stop
		}
		escaped := false
		for i := 0; i < len(b); i++ {
			switch c := b[i]; {
			case quoted != 0:
				if c == quoted {
					quoted = 0
				} else {
					word = append(word, c)
				}
			case c == '\'' || c == '"':
				quoted, have = c, true
			case c == '\\':
				have = true
				if i++; i < len(b) {
					word = append(word, b[i])
				} else if escaped = ended; ended {
					word = append(word, '\n')
				}
			case (c == ' ' || c == '\t') && repl == "":
				if !done() {
					return true
				}
			default:
				word, have = append(word, c), true
			}
		}
		if quoted != 0 && ended || quoted != 0 && len(word) > x.room {
			kind := map[byte]string{'\'': "single", '"': "double"}[quoted]
			errf(x.p, "unmatched %s quote; by default quotes are special to xargs unless you use the -0 option", kind)
			return false
		}
		if escaped && len(word) < x.room {
			continue
		}
		if !done() {
			return true
		}
		if had && !blank {
			if line++; perLine > 0 && line%perLine == 0 {
				x.flush(ctx)
			}
		}
		had = false
	}
	if quoted != 0 {
		return true
	}
	if have && !x.stop && (eof == "" || string(word) != eof) {
		if repl != "" {
			x.swap(ctx, repl, string(word))
		} else {
			x.take(ctx, string(word))
		}
	}
	return true
}
