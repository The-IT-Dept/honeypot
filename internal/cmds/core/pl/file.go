package pl

import (
	"bytes"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// file is what is behind a file handle: a descriptor with what was read ahead and what is still to be written, an open
// directory, or a string.
type file struct {
	fd      int
	r, w    bool
	buf     []byte
	out     []byte
	eof     bool
	lines   int64
	auto    bool
	std     bool
	mine    bool // of a variable, which closes it when it goes
	pid     int
	names   []string
	at      int
	dir     string
	mem     bool
	to      *cell
	closed  bool
	path    string
	crlf    bool
	tty     bool
	slack   bool // it does not wait
	cleanup *runtime.Cleanup
}

const (
	bufSize   = 8192
	manyFiles = 200
)

func (in *Interp) opened(fd int, r, w bool) *file {
	return &file{fd: fd, r: r, w: w, tty: in.os.Isatty(fd), auto: fd == 2, path: in.os.PathOf(fd)}
}

// memory is a file whose content is a text.
func (in *Interp) memory(s string) *file {
	in.sized(len(s))
	return &file{fd: -1, r: true, mem: true, buf: []byte(s)}
}

// watch closes the descriptor of a file once nobody has the file any more. Real Perl counts references, so a file that a
// program lets go of is closed at once; here the garbage collector finds it.
func (in *Interp) watch(f *file) {
	if f.std || f.fd < 0 || f.closed {
		return
	}
	was, err := in.os.File(f.fd)
	if err != nil {
		return
	}
	os, same := in.reach, weak.Make(was) // no more than that: what the collector keeps for f must not lead to f
	c := runtime.AddCleanup(f, func(fd int) {
		os := os.Load()
		if os == nil {
			return
		}
		os.Sh.Sess.Go(func() {
			if now, err := os.File(fd); err == nil && now == same.Value() {
				_ = os.Close(fd)
			}
		})
	}, f.fd)
	f.cleanup = &c
}

// spare makes place for one more descriptor.
func (in *Interp) spare() {
	if n := len(in.os.Fds()); n >= max(in.sweepAt, manyFiles) {
		in.sweep()
		in.sweepAt = 2 * len(in.os.Fds())
	}
}

// sweep closes what the program has let go of.
func (in *Interp) sweep() {
	in.flushAll()
	collecting.Lock()
	defer collecting.Unlock()
	done := make(chan struct{})
	func() { runtime.AddCleanup(new([64]byte), func(c chan struct{}) { close(c) }, done) }()
	runtime.GC()
	select {
	case <-done:
		time.Sleep(time.Millisecond) // the others are done beside it
	case <-time.After(100 * time.Millisecond):
	}
}

// settle is for a program that is about to wait: what it holds without need goes back, and what it let go of is closed.
func (in *Interp) settle(long bool) {
	in.flushDirty()
	if in.waits++; long || in.waits&15 == 1 { // most bots wait for a moment, again and again
		in.rest()
	}
	if n := len(in.os.Fds()); n >= max(in.idleAt, 12) {
		in.sweep()
		in.idleAt = len(in.os.Fds()) + 8
	}
}

// handleOf is the glob that a value names a file handle by, or nil. With make a variable without a value gets a new one.
func (in *Interp) handleOf(v any, make bool) *glob {
	switch v := v.(type) {
	case *cell:
		x := in.get(v)
		if x == nil && make {
			in.charge(260)
			g := &glob{pkg: "main", name: in.name}
			in.set(v, g)
			return g
		}
		return in.handleOf(x, make)
	case globVal:
		return v.g
	case *glob:
		return v
	case sref:
		return in.handleOf(v.c, false)
	case *hash:
		if c := v.find("fh"); c != nil {
			return in.handleOf(c, false)
		}
	case nil:
	case string:
		if v == "" {
			return nil
		}
		pkg := "main"
		if in.f != nil {
			pkg = in.f.pkg
		}
		name := qualify(strings.TrimPrefix(v, "*"), pkg)
		if g := in.globs[name]; g != nil {
			return g
		}
		if make {
			return in.glob(name)
		}
	}
	return nil
}

func (in *Interp) fileOf(v any) *file {
	if g := in.handleOf(v, false); g != nil && g.io != nil && !g.io.closed {
		return g.io
	}
	in.errn = 9
	return nil
}

// put on a glob what was opened.
func (in *Interp) attach(g *glob, f *file) {
	if old := g.io; old != nil {
		if f.auto = f.auto || old.auto; !old.closed && old.fd >= 0 && old.fd <= 2 && f.fd > 2 { // STDOUT stays number 1, for what is started
			in.flush(old)
			if in.os.Dup2(f.fd, old.fd, true) == nil {
				_ = in.os.Close(f.fd)
				f.fd, f.std, old.fd = old.fd, true, -1
			}
		}
		in.close(old)
	}
	if f.fd >= 0 && f.fd <= 2 && !f.std { // STDIN closed and opened again: what is started gets it
		in.os.Keep(f.fd, true)
	}
	f.mine = in.globs[g.full()] != g
	g.io = f
	if f.pid > 0 {
		in.files[f] = true
	}
	in.watch(f)
}

// open is open, with the mode split off already.
func (in *Interp) open(g *glob, mode string, args []any) bool {
	mode, layers, _ := strings.Cut(strings.TrimSpace(mode), ":")
	mode = strings.TrimSpace(mode)
	in.spare()
	in.flushDirty()
	if mode == "-|" || mode == "|-" {
		in.settle(false)
		words := make([]string, 0, 8)
		for _, a := range args {
			in.charge(16)
			words = append(words, in.str(a))
		}
		return in.openPipe(g, mode == "-|", words, len(words) == 1)
	}
	if len(args) == 0 {
		in.die("Unknown open() mode '" + mode + "'")
	}
	if strings.HasPrefix(mode, "+>") || strings.HasPrefix(mode, "+<") || mode == ">" || mode == "<" || mode == ">>" || strings.HasSuffix(mode, "&") || strings.HasSuffix(mode, "&=") {
	} else {
		in.die("Unknown open() mode '" + mode + "'")
	}
	if base, ok := strings.CutSuffix(strings.TrimSuffix(mode, "="), "&"); ok {
		return in.openDup(g, base, args[0], strings.HasSuffix(mode, "="))
	}
	if r, ok := in.plain(args[0]).(sref); ok {
		f := &file{fd: -1, mem: true, r: mode == "<" || mode[0] == '+', w: mode != "<", to: r.c}
		if s := in.str(in.get(r.c)); f.r && mode != "+>" {
			in.sized(len(s))
			f.buf = []byte(s)
		}
		if mode == ">" {
			in.set(r.c, "")
		}
		in.attach(g, f)
		return true
	}
	name := in.str(args[0])
	if args[0] == nil { // a file without a name
		name = "/tmp/PerlIO_" + strconv.FormatUint(in.random()%0xffffff, 36)
	}
	flags := map[string]int{"<": unix.ORdonly, ">": unix.OWronly | unix.OCreat | unix.OTrunc, ">>": unix.OWronly | unix.OCreat | unix.OAppend, "+<": unix.ORdwr, "+>": unix.ORdwr | unix.OCreat | unix.OTrunc, "+>>": unix.ORdwr | unix.OCreat | unix.OAppend}[mode]
	return in.openFile(g, name, flags, 0o666, strings.Contains(layers, "crlf"))
}

func (in *Interp) openFile(g *glob, name string, flags int, perm fs.FileMode, crlf bool) bool {
	fd, err := in.os.Open(name, flags, perm)
	if err != nil {
		in.errno(err)
		return false
	}
	f := in.opened(fd, flags&3 != unix.OWronly, flags&3 != unix.ORdonly)
	f.crlf = crlf
	if f.path == "" {
		f.path = name
	}
	in.attach(g, f)
	if !f.tty {
		in.errn = 25 // Perl has asked whether it is a terminal, and programs die with it
	}
	return true
}

func (in *Interp) openDup(g *glob, mode string, what any, same bool) bool {
	var fd int
	if s := in.str(what); s != "" && strings.Trim(s, "0123456789") == "" {
		fd, _ = strconv.Atoi(s)
	} else {
		h := in.handleOf(what, false)
		if h == nil || h.io == nil || h.io.closed || h.io.fd < 0 {
			in.errn = 9
			return false
		}
		in.flush(h.io)
		fd = h.io.fd
	}
	r, w := strings.HasPrefix(mode, "<") || strings.HasPrefix(mode, "+"), !strings.HasPrefix(mode, "<")
	if !same {
		least := 0
		if old := g.io; old != nil && !old.closed && old.fd >= 0 && old.fd <= 2 { // STDOUT stays number 1
			in.flush(old)
			to := old.fd
			if err := in.os.Dup2(fd, to, true); err != nil {
				in.errno(err)
				return false
			}
			f := in.opened(to, r, w)
			f.std = true
			f.auto = old.auto
			g.io = f
			return true
		}
		if g.name == "STDIN" || g.name == "STDOUT" || g.name == "STDERR" {
			least = map[string]int{"STDIN": 0, "STDOUT": 1, "STDERR": 2}[g.name]
		}
		n, err := in.os.Dup(fd, least)
		if err != nil {
			in.errno(err)
			return false
		}
		fd = n
	} else if _, err := in.os.File(fd); err != nil {
		in.errno(err)
		return false
	}
	f := in.opened(fd, r, w)
	if g.pkg == "main" && (g.name == "STDIN" || g.name == "STDOUT" || g.name == "STDERR") {
		f.std = true
	}
	in.attach(g, f)
	if same { // two handles for one descriptor: the first that goes must not take it along
		if f.cleanup != nil {
			f.cleanup.Stop()
			f.cleanup = nil
		}
	}
	return true
}

// openText is open with two arguments, where the mode is part of the name.
func (in *Interp) openText(g *glob, s string) bool {
	s = strings.TrimSpace(s)
	switch {
	case s == "-":
		return in.openDup(g, "<", "0", true)
	case s == ">-":
		return in.openDup(g, ">", "1", true)
	case strings.HasPrefix(s, "|"):
		return in.openPipe(g, false, []string{strings.TrimSpace(s[1:])}, true)
	case strings.HasSuffix(s, "|"):
		return in.openPipe(g, true, []string{strings.TrimSpace(s[:len(s)-1])}, true)
	}
	for _, m := range []string{"+>>", "+>", "+<", ">>&=", ">>&", ">&=", ">&", "<&=", "<&", ">>", ">", "<"} {
		if r, ok := strings.CutPrefix(s, m); ok {
			return in.open(g, m, []any{strings.TrimSpace(r)})
		}
	}
	return in.open(g, "<", []any{s})
}

// readable has more of the file in its buffer, or says that there is no more.
func (in *Interp) fill(f *file) bool {
	if f.mem || f.eof && !f.tty || f.fd < 0 {
		return false
	}
	if f.std && in.out.io != nil { // a prompt is to be seen before the answer
		if o := in.stdout.io; o != nil && o.tty {
			in.flush(o)
		}
	}
	if f.path == "" || f.tty {
		in.settle(false)
	} else { // a file on the disk has no one to wait for, and who looks for miners reads one for each process
		in.flushDirty()
	}
	for {
		b, err := in.os.Read(f.fd, bufSize)
		if err == syscall.EINTR { //nolint:errorlint // those of unix are not wrapped
			in.interrupted()
			continue
		}
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err != nil {
			in.errno(err)
			return false
		}
		if len(b) == 0 {
			f.eof, in.errn = true, 0
			return false
		}
		in.sized(len(f.buf) + len(b))
		f.buf = append(f.buf, b...)
		return true
	}
}

// interrupted has the handlers of signals run that came while a function waited.
func (in *Interp) interrupted() {
	if in.caught == nil || !in.waiting() {
		return
	}
	for _, s := range in.arrived() {
		switch v := in.handler(signalNames[s]).(type) {
		case *code:
			in.call(v, []any{signalNames[s]}, wVoid)
		case string:
			if g := in.globs[qualify(v, "main")]; g != nil && g.cv != nil {
				in.call(g.cv, []any{signalNames[s]}, wVoid)
			}
		}
	}
}

func (f *file) take(n int) string {
	s := string(f.buf[:n])
	if f.buf = f.buf[n:]; len(f.buf) == 0 {
		f.buf = nil
	}
	return s
}

// readLine is one line, as $/ says what that is.
func (in *Interp) readLine(f *file) (string, bool) {
	if !f.r {
		return "", false
	}
	rs := in.get(in.glob("main::/").scalar())
	sep := in.str(rs)
	seen := 0
	para := rs != nil && sep == ""
	if r, ok := rs.(sref); ok { // records of a size
		n := int(max(1, min(in.int(in.get(r.c)), maxText)))
		for len(f.buf) < n && in.fill(f) {
		}
		if len(f.buf) == 0 {
			return "", false
		}
		f.lines++
		return f.take(min(n, len(f.buf))), true
	}
	if para {
		for sep = "\n\n"; ; {
			for len(f.buf) > 0 && f.buf[0] == '\n' {
				f.buf = f.buf[1:]
			}
			if len(f.buf) > 0 || !in.fill(f) {
				break
			}
		}
	}
	for {
		if rs != nil {
			i := 0
			if len(sep) == 1 {
				i = bytes.IndexByte(f.buf[seen:], sep[0])
			} else {
				i = bytes.Index(f.buf[seen:], []byte(sep))
			}
			if i >= 0 {
				f.lines++
				s := f.take(seen + i + len(sep))
				for para && len(f.buf) > 0 && f.buf[0] == '\n' {
					f.buf = f.buf[1:]
				}
				in.sized(len(s))
				return s, true
			}
			seen = max(0, len(f.buf)-len(sep)+1)
		}
		if !in.fill(f) {
			break
		}
	}
	if len(f.buf) == 0 {
		return "", false
	}
	f.lines++
	in.sized(len(f.buf))
	return f.take(len(f.buf)), true
}

func opReadLine(in *Interp, i *ins) {
	h := in.pop()
	want := in.want(i.b)
	var next func() (string, bool)
	if h == nil && i.s != "STDIN" && (i.s == "" || i.s == "ARGV") || i.s == "ARGV" {
		in.argvOpen()
		next = in.nextArg
	} else {
		g := in.handleOf(h, false)
		if g == in.argv {
			next = in.nextArg
		} else {
			if g != nil {
				in.read = g
			}
			f := in.fileOf(h)
			if f == nil {
				in.give(lst{}, want)
				return
			}
			next = func() (string, bool) { return in.readLine(f) }
		}
	}
	in.lines(next, want)
}

func (in *Interp) lines(next func() (string, bool), want byte) {
	if want != wList {
		if s, ok := next(); want == wVoid {
			return
		} else if ok {
			in.push(s)
		} else {
			in.push(nil)
		}
		return
	}
	for {
		s, ok := next()
		if !ok {
			return
		}
		in.charge(48)
		in.held += 48
		in.push(s)
	}
}

// inPlace is what -i does with the files that <> reads.
type inPlace struct {
	backup string
	out    *glob
}

// argvOpen begins with the files that the program was given, or with its standard input.
func (in *Interp) argvOpen() {
	if in.argv.io == nil && !in.argvOn {
		in.argvOn = true
		if a := in.argv.array(); len(a.l) == 0 {
			a.l = []*cell{{v: "-"}}
		}
	}
	in.read = in.argv
}

func (in *Interp) nextArg() (string, bool) {
	for {
		if f := in.argv.io; f != nil && !f.closed {
			if s, ok := in.readLine(f); ok {
				return s, true
			}
			lines := f.lines
			if !f.std {
				in.close(f)
			}
			in.argv.io = &file{closed: true, fd: -1, lines: lines}
			in.placeEnd()
		}
		a := in.argv.array()
		if len(a.l) == 0 {
			in.argvOn = false
			return "", false
		}
		name := in.str(in.get(in.elem(a, 0)))
		a.l = a.l[1:]
		lines := int64(0)
		if in.argv.io != nil {
			lines = in.argv.io.lines
		}
		in.argv.scalar().v = name
		in.argv.io = nil
		if name == "-" {
			in.argv.io = in.glob("main::STDIN").io
			if in.argv.io == nil {
				return "", false
			}
			in.argv.io.eof = false
			continue
		}
		if !in.openText(in.argv, name) {
			at := in.where()
			if in.looped && lines == 0 { // no statement of the program has run
				at = ".\n"
			}
			in.warn("Can't open " + name + ": " + in.errn.text() + at)
			in.argv.io = &file{closed: true, fd: -1, lines: lines}
			continue
		}
		in.argv.io.lines = lines
		in.placeBegin(name)
	}
}

func (in *Interp) placeBegin(name string) {
	p := in.inPlace
	if p == nil {
		return
	}
	perm := fs.FileMode(0o644)
	if i, err := in.os.FS().Stat(in.os.Path(name)); err == nil {
		if !i.Mode.IsRegular() {
			return
		}
		perm = i.Mode.Perm()
	}
	if p.backup != "" {
		to := name + p.backup
		if strings.Contains(p.backup, "*") {
			to = path.Join(path.Dir(name), strings.ReplaceAll(p.backup, "*", path.Base(name)))
		}
		_ = in.os.FS().Rename(in.os.Path(name), in.os.Path(to))
	} else {
		_ = in.os.FS().Remove(in.os.Path(name))
	}
	g := &glob{pkg: "main", name: "ARGVOUT"}
	if in.openFile(g, name, unix.OWronly|unix.OCreat|unix.OTrunc, perm, false) {
		p.out = g
		in.out = g
	}
}

func (in *Interp) placeEnd() {
	if p := in.inPlace; p != nil && p.out != nil {
		in.close(p.out.io)
		p.out = nil
		in.out = in.stdout
	}
}

// Writing.

func (in *Interp) write(f *file, s string) bool {
	switch {
	case f.closed || !f.w:
		in.errn = 9
		return false
	case f.to != nil:
		in.appendTo(f.to, s)
		return true
	}
	if f.crlf {
		in.sized(2 * len(s))
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	in.step(len(s) / 256)
	if len(s) > bufSize && len(f.out) == 0 {
		in.sized(len(s))
		return in.send(f, []byte(s))
	}
	if cap(f.out) == 0 {
		in.charge(256)
	}
	f.out = append(f.out, s...)
	in.dirty[f] = true
	if f.auto || len(f.out) >= bufSize || f.tty && strings.IndexByte(s, '\n') >= 0 {
		return in.flush(f)
	}
	return true
}

func (in *Interp) flush(f *file) bool {
	b := f.out
	f.out = nil
	delete(in.dirty, f)
	if len(b) == 0 || f.closed {
		return true
	}
	return in.send(f, b)
}

func (in *Interp) send(f *file, b []byte) bool {
	for len(b) > 0 {
		n, err := in.os.Write(f.fd, b)
		if err != nil {
			if in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
			if err == syscall.EINTR { //nolint:errorlint // those of unix are not wrapped
				in.interrupted()
				continue
			}
			in.errno(err)
			in.broken()
			return false
		}
		b = b[max(n, 1):]
	}
	return true
}

// broken ends the program as SIGPIPE does, unless it wants to know.
func (in *Interp) broken() {
	if in.errn != 32 {
		return
	}
	switch v := in.handler("PIPE").(type) {
	case nil:
		panic(gone{141})
	case string:
		if v == "" || v == "DEFAULT" {
			panic(gone{141})
		}
		if g := in.globs[qualify(v, "main")]; v != "IGNORE" && g != nil && g.cv != nil {
			in.call(g.cv, []any{"PIPE"}, wVoid)
			in.errn = 32
		}
	case *code:
		in.call(v, []any{"PIPE"}, wVoid)
		in.errn = 32
	}
}

func (in *Interp) flushAll() {
	for _, f := range slices.SortedFunc(func(yield func(*file) bool) {
		for f := range in.dirty {
			if !yield(f) {
				return
			}
		}
	}, func(a, b *file) int { return a.fd - b.fd }) {
		in.flush(f)
	}
}

// flushOut has what was printed go out before a message that goes elsewhere, if both are seen on one terminal.
func (in *Interp) flushOut() {
	if o := in.stdout; o != nil && o.io != nil && o.io.tty {
		in.flush(o.io)
	}
}

// close is close. That of a pipe waits for the program at its other end.
func (in *Interp) close(f *file) bool {
	if f == nil || f.closed {
		in.errn = 9
		return false
	}
	ok := in.flush(f)
	f.closed, f.lines, f.buf = true, 0, nil
	if f.cleanup != nil {
		f.cleanup.Stop()
		f.cleanup = nil
	}
	if f.fd >= 0 {
		if err := in.os.Close(f.fd); err != nil {
			in.errno(err)
			ok = false
		}
	}
	if f.pid > 0 {
		pid := f.pid
		f.pid = 0
		delete(in.files, f)
		_, st := in.wait(pid, false)
		in.setStatus(st)
		if st != 0 {
			in.errn = 0
			return false
		}
	}
	return ok
}

func opPrint(in *Interp, i *ins) {
	l := in.list()
	g := in.out
	if i.a == 1 {
		g = in.handleOf(l[0], false)
		l = l[1:]
	}
	if g == nil || g.io == nil {
		in.errn = 9
		in.push(nil)
		return
	}
	f := g.io
	var s string
	switch i.s {
	case "printf":
		if len(l) == 0 {
			in.push(int64(1))
			return
		}
		l = in.keep(l)
		s = in.sprintf(in.str(l[0]), l[1:])
	default:
		sep, end := in.get(in.glob("main::,").scalar()), in.get(in.glob(`main::\`).scalar())
		if len(l) == 1 {
			s = in.str(l[0])
		} else {
			s = in.join(in.keep(l), in.str(sep))
		}
		if i.s == "say" {
			end = "\n"
		}
		if e := in.str(end); e != "" {
			in.sized(len(s) + len(e))
			s += e
		}
	}
	if in.write(f, s) {
		in.push(int64(1))
	} else {
		in.push(nil)
	}
}

// warn writes a message where warn does.
func (in *Interp) warn(s string) {
	if c, ok := in.handler("__WARN__").(*code); ok && !in.warning {
		in.warning = true
		defer func() { in.warning = false }()
		in.call(c, []any{s}, wVoid)
		return
	}
	in.say(s)
}

// Tests and names of files.

type statted struct {
	i    vfs.Info
	ok   bool
	none bool
}

// look finds out about a file, given by name or handle.
func (in *Interp) statOf(v any, link bool) statted {
	if _, ok := v.(lastStat); ok {
		return in.stat
	}
	in.flushDirty()
	var i vfs.Info
	var err error
	g := (*glob)(nil)
	switch x := in.plain(v).(type) {
	case globVal, *glob:
		g = in.handleOf(x, false)
	case string:
	}
	switch {
	case g != nil && g.name == "_" && g.io == nil:
		return in.stat
	case g != nil && (g.io == nil || g.io.closed):
		err = syscall.EBADF
	case g != nil && g.io.dir != "":
		i, err = in.os.FS().Stat(g.io.dir)
	case g != nil:
		i, err = in.os.Stat(g.io.fd)
	default:
		name := in.str(v)
		if name == "" || strings.IndexByte(name, 0) >= 0 {
			err = syscall.ENOENT
			break
		}
		if link {
			i, err = in.os.FS().Lstat(in.os.Path(name))
		} else {
			i, err = in.os.FS().Stat(in.os.Path(name))
		}
	}
	if err != nil {
		in.errno(unix.Err(err))
	}
	in.stat = statted{i: i, ok: err == nil}
	return in.stat
}

// flushDirty writes out what variables that may have gone were still to write: real Perl has closed them by now.
func (in *Interp) flushDirty() {
	for f := range in.dirty {
		if f.mine {
			in.flush(f)
		}
	}
}

func opTestAgain(in *Interp, _ *ins) {
	if v := in.pop(); in.truth(v) {
		in.push(lastStat{})
	} else {
		in.stat = statted{none: true}
		in.push(lastStat{})
	}
}

func opFileTest(in *Interp, i *ins) {
	v := in.value()
	op := i.s[0]
	if op == 't' {
		g := in.handleOf(v, false)
		in.push(boolean(g != nil && g.io != nil && g.io.fd >= 0 && in.os.Isatty(g.io.fd)))
		return
	}
	in.push(in.fileTest(op, v))
}

func (in *Interp) fileTest(op byte, v any) any {
	s := in.statOf(v, op == 'l')
	if s.none {
		return ""
	}
	if !s.ok {
		return nil
	}
	i := s.i
	me := in.Sh.User
	may := func(bit fs.FileMode) bool {
		if me.UID == 0 {
			return bit != 1 || i.Mode.IsDir() || i.Mode.Perm()&0o111 != 0
		}
		switch {
		case i.UID == me.UID:
			bit <<= 6
		case i.GID == me.GID:
			bit <<= 3
		}
		return i.Mode.Perm()&bit != 0
	}
	switch op {
	case 'e':
		return int64(1)
	case 'r', 'R':
		return boolean(may(4))
	case 'w', 'W':
		return boolean(may(2))
	case 'x', 'X':
		return boolean(may(1))
	case 'o', 'O':
		return boolean(i.UID == me.UID)
	case 'f':
		return boolean(i.Mode.IsRegular())
	case 'd':
		return boolean(i.Mode.IsDir())
	case 'l':
		return boolean(i.Mode&fs.ModeSymlink != 0)
	case 'p':
		return boolean(i.Mode&fs.ModeNamedPipe != 0)
	case 'S':
		return boolean(i.Mode&fs.ModeSocket != 0)
	case 'b':
		return boolean(i.Mode&fs.ModeDevice != 0 && i.Mode&fs.ModeCharDevice == 0)
	case 'c':
		return boolean(i.Mode&fs.ModeCharDevice != 0)
	case 'u':
		return boolean(i.Mode&fs.ModeSetuid != 0)
	case 'g':
		return boolean(i.Mode&fs.ModeSetgid != 0)
	case 'k':
		return boolean(i.Mode&fs.ModeSticky != 0)
	case 'z':
		return boolean(i.Len() == 0)
	case 's':
		if n := i.Len(); n > 0 {
			return n
		}
		return ""
	case 'M', 'A', 'C':
		at := map[byte]time.Time{'M': i.MTime, 'A': i.Accessed(), 'C': i.Changed()}[op]
		return in.began.Sub(at).Seconds() / 86400
	case 'T', 'B':
		if i.Mode.IsDir() {
			return boolean(op == 'B')
		}
		b, _ := in.head(i)
		odd := 0
		for _, c := range b {
			if c == 0 {
				odd = len(b)
			} else if c < 32 && !spaces.has(c) && c != 27 && c != 8 {
				odd++
			}
		}
		text := len(b) == 0 || odd*3 < len(b)
		return boolean(len(b) == 0 || text == (op == 'T'))
	}
	return ""
}

func (in *Interp) head(i vfs.Info) ([]byte, error) {
	fd, err := in.os.Open(i.Path, unix.ORdonly, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.os.Close(fd) }()
	return in.os.Read(fd, 512)
}

func (in *Interp) statList(s statted) any {
	if !s.ok {
		return lst{}
	}
	i := s.i
	dev, rdev := unix.Device(i)
	links := 1
	if i.Path != "" {
		links = in.os.FS().Links(i)
	}
	return lst{dev, int64(i.Ino), int64(unix.ModeBits(i.Mode)), int64(links), int64(i.UID), int64(i.GID), rdev, i.Len(), i.Accessed().Unix(), i.MTime.Unix(), i.Changed().Unix(), int64(4096), i.Blocks()}
}

// globFiles is glob: each word a pattern, with braces.
func (in *Interp) globFiles(s string) (l []any) {
	in.errn = 0
	if len(s) > 1<<16 {
		return nil
	}
	words := []string{}
	for i := 0; i < len(s); {
		for i < len(s) && spaces.has(s[i]) {
			i++
		}
		j := i
		var w []byte
		for q := byte(0); j < len(s) && (q != 0 || !spaces.has(s[j])); j++ {
			if (s[j] == '"' || s[j] == '\'') && (q == 0 || q == s[j]) {
				q ^= s[j]
				continue
			}
			w = append(w, s[j])
		}
		if i = j; len(w) > 0 {
			words = append(words, string(w))
		}
	}
	for _, w := range words {
		for _, p := range in.braces(w, 0) {
			if strings.HasPrefix(p, "~") {
				if home := in.environs().find("HOME"); home != nil && (len(p) == 1 || p[1] == '/') {
					p = in.str(in.get(home)) + p[1:]
				}
			}
			if !strings.ContainsAny(p, "*?[") {
				l = append(l, p)
				continue
			}
			in.step(10)
			for _, f := range in.expand(p) {
				in.charge(40 + len(f))
				l = append(l, f)
			}
		}
	}
	return l
}

func (in *Interp) braces(s string, depth int) []string {
	i := strings.IndexByte(s, '{')
	if i < 0 || depth > 20 {
		return []string{s}
	}
	n, from := 0, i+1
	var parts []string
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '{':
			n++
		case ',':
			if n == 1 {
				parts = append(parts, s[from:j])
				from = j + 1
			}
		case '}':
			if n--; n == 0 {
				parts = append(parts, s[from:j])
				var out []string
				for _, p := range parts {
					for _, x := range in.braces(p+s[j+1:], depth+1) {
						in.charge(len(s) + 16)
						if out = append(out, s[:i]+x); len(out) > 10_000 {
							return out
						}
					}
				}
				return out
			}
		}
	}
	return []string{s}
}

func (in *Interp) expand(p string) []string {
	at := []string{""}
	if strings.HasPrefix(p, "/") {
		at = []string{"/"}
	}
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	for k, part := range parts {
		var next []string
		for _, d := range at {
			in.step(10)
			if !strings.ContainsAny(part, "*?[") {
				if _, err := in.os.FS().Lstat(in.os.Path(d + part)); err == nil {
					next = append(next, d+part)
				}
				continue
			}
			dir := d
			if dir == "" {
				dir = "."
			}
			l, _ := in.os.FS().ReadDir(in.os.Path(dir))
			for _, i := range l {
				if i.Name[0] == '.' && part[0] != '.' {
					continue
				}
				if ok, _ := path.Match(part, i.Name); ok && len(next) < 20_000 {
					next = append(next, d+i.Name)
				}
			}
		}
		slices.Sort(next)
		if at = next; k < len(parts)-1 {
			for i := range at {
				at[i] += "/"
			}
		}
	}
	return at
}
