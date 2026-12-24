package py

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Host is where the program runs. Nothing in this package reaches further than these.
type Host struct {
	Ctx      context.Context
	Out, Err func(s string) error
	In       func() (string, error) // a line, with its end
	Sleep    func(d time.Duration) bool
	Now      func() time.Time
	Load     func(name string) (any, bool)                        // a module
	Read     func(name string) (string, error)                    // a file
	Save     func(name, data string, end bool) error              // to a file, at its end or in its place
	Exec     func(in *Interp, src string)                         // told of code made at run time
	Missing  func(in *Interp, m *Module, name string) (any, bool) // an attribute the module's Get does not have
	TTY      func(fd int) bool
	Held     bool        // output waits for a block of it, as it does when it goes to a pipe
	Broken   func() bool // says that Ctrl-C ended the context
}

type env struct {
	vars    map[string]any
	up      *env
	globals map[string]bool // names declared so here
	outer   map[string]bool // and nonlocal
	locals  map[string]bool // of the function
}

type source struct {
	file  string
	lines []string // shown in a traceback, unless nil
}

type frame struct {
	name string
	src  *source
	at   *node
	home *Class
	self any
	out  *[]any // what a generator has made
	text string // the lines below it in a traceback, for code in the library
}

// Interp is one running program.
type Interp struct {
	Host
	Argv   []string
	global *env
	mods   map[string]any
	excs   map[string]*Class
	frames []*frame
	caught []*Obj
	files  []*File
	depth  int
	steps  int
	room   int // bytes it may still take
	meter  budget.Meter
	random *rnd
	stars  []any  // the modules everything was imported from
	held   []byte // printed, but not written yet
	broken bool   // KeyboardInterrupt has been raised
	after  int    // steps since, in thousands
}

type (
	raised struct{ e *Obj }
	leave  struct { // the program ends
		status int
		now    bool // and what it had printed is lost
	}
	giveUp   struct{} // something this package does not know
	loopEnd  struct{}
	loopNext struct{}
)

// Stop ends the program without a word, for what is not understood.
func (in *Interp) Stop() { panic(giveUp{}) }

// Exit ends the program.
func (in *Interp) Exit(status int) { panic(leave{status: status}) }

// Replace ends the program where nobody writes out what it still held, as os._exit and os.exec do.
func (in *Interp) Replace(status int) { panic(leave{status, true}) }

// Cancelled ends the program because its context has, by KeyboardInterrupt if that was the reason.
func (in *Interp) Cancelled() {
	if !in.broken && in.Broken != nil && in.Broken() {
		in.broken = true
		in.throw(in.newErr(in.excs["KeyboardInterrupt"]))
	}
	in.Replace(130)
}

// flushOut writes what was held.
func (in *Interp) flushOut() error {
	s := string(in.held)
	in.held = in.held[:0]
	if s == "" {
		return nil
	}
	return in.Out(s)
}

// put writes to the standard output.
func (in *Interp) put1(s string) error {
	if !in.Held {
		return in.Out(s)
	}
	if in.held = append(in.held, s...); len(in.held) <= 8192 {
		return nil
	}
	return in.flushOut()
}

const (
	memory   = 96 << 20
	maxDepth = 999
	freely   = 3_000_000 // steps before a program is slowed down
)

func New(h Host) *Interp {
	in := &Interp{Host: h, global: &env{vars: map[string]any{"__name__": "__main__", "__doc__": nil}}, mods: map[string]any{}, excs: map[string]*Class{}, room: memory}
	for _, l := range strings.Split(hierarchy, "\n") {
		up, names, _ := strings.Cut(l, ": ")
		for _, n := range strings.Fields(names) {
			c := &Class{Name: n, attrs: map[string]any{}}
			if b := in.excs[up]; b != nil {
				c.bases = []*Class{b}
			}
			in.excs[n] = c
		}
	}
	return in
}

const hierarchy = `: BaseException object
BaseException: Exception SystemExit KeyboardInterrupt GeneratorExit
Exception: ArithmeticError AssertionError AttributeError BufferError EOFError ImportError LookupError MemoryError NameError OSError ReferenceError RuntimeError StopIteration SyntaxError SystemError TypeError ValueError Warning
ArithmeticError: FloatingPointError OverflowError ZeroDivisionError
ImportError: ModuleNotFoundError
LookupError: IndexError KeyError
NameError: UnboundLocalError
OSError: BlockingIOError ChildProcessError ConnectionError FileExistsError FileNotFoundError InterruptedError IsADirectoryError NotADirectoryError PermissionError ProcessLookupError TimeoutError
ConnectionError: BrokenPipeError ConnectionAbortedError ConnectionRefusedError ConnectionResetError
RuntimeError: NotImplementedError RecursionError
SyntaxError: IndentationError
ValueError: UnicodeError
UnicodeError: UnicodeDecodeError UnicodeEncodeError
Warning: DeprecationWarning UserWarning RuntimeWarning`

// Class is an exception by name; one with a dot in it is a module's own, below the one given.
func (in *Interp) class(name, below string) *Class {
	if c := in.excs[name]; c != nil {
		return c
	}
	c := &Class{Name: name, bases: []*Class{in.excs[below]}, attrs: map[string]any{}}
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		c.mod, c.Name = name[:i], name[i+1:]
	}
	in.excs[name] = c
	return c
}

// Exception gives the class of a module's own exception.
func (in *Interp) Exception(name, below string) any { return in.class(name, below) }

func (in *Interp) newErr(c *Class, args ...any) *Obj {
	return &Obj{c, map[string]any{"args": Tuple(args)}}
}

func (in *Interp) Raise(class, format string, a ...any) {
	e := in.newErr(in.class(class, "Exception"))
	if s := fmt.Sprintf(format, a...); s != "" {
		e.Attrs["args"] = Tuple{s}
	}
	in.throw(e)
}

func (in *Interp) throw(e *Obj) {
	if n := len(in.caught); n > 0 && in.caught[n-1] != e && e.Attrs["__context__"] == nil {
		e.Attrs["__context__"] = in.caught[n-1]
	}
	panic(&raised{e})
}

// OSErr raises what an error of the file system is in Python.
func (in *Interp) OSErr(err error, name any, within ...string) {
	class, no, text := "OSError", syscall.EIO, "Input/output error"
	for _, x := range []struct {
		e     syscall.Errno
		c, s  string
		linux int
	}{{syscall.ENOENT, "FileNotFoundError", "No such file or directory", 2}, {syscall.EACCES, "PermissionError", "Permission denied", 13}, {syscall.EEXIST, "FileExistsError", "File exists", 17},
		{syscall.ENOTDIR, "NotADirectoryError", "Not a directory", 20}, {syscall.EISDIR, "IsADirectoryError", "Is a directory", 21}, {syscall.EROFS, "OSError", "Read-only file system", 30},
		{syscall.ENOSPC, "OSError", "No space left on device", 28}, {syscall.EPERM, "PermissionError", "Operation not permitted", 1}, {syscall.ENOTEMPTY, "OSError", "Directory not empty", 39},
		{syscall.ELOOP, "OSError", "Too many levels of symbolic links", 40}, {syscall.ECONNREFUSED, "ConnectionRefusedError", "Connection refused", 111}, {syscall.ETIMEDOUT, "TimeoutError", "Connection timed out", 110}} {
		if errors.Is(err, x.e) {
			class, no, text = x.c, syscall.Errno(x.linux), x.s
			break
		}
	}
	e := in.newErr(in.excs[class], int64(no), text)
	e.Attrs["errno"], e.Attrs["strerror"] = int64(no), text
	if name != nil {
		e.Attrs["filename"] = name
	}
	in.Within(e, within...)
	in.throw(e)
}

func (in *Interp) step(n int) {
	if in.steps += n; in.steps < freely && in.steps&1023 > n {
		return
	}
	if in.Ctx != nil && budget.Rest(in.Ctx) != nil {
		if in.broken && in.after < 100 { // time to say so, and for what the program does about it
			in.after++
			return
		}
		in.Cancelled()
	}
	if in.steps > freely && in.Sleep != nil { // a loop without end goes on, but costs next to nothing
		in.steps = freely - 20_000
		if !in.Sleep(50 * time.Millisecond) {
			in.Cancelled()
		}
	}
}

func (in *Interp) charge(n int) {
	in.step(1 + n/256)
	if in.room -= n; in.room < 0 || !in.meter.Take(in.Ctx, n) {
		in.room = 1 << 20 // enough to say so
		in.Raise("MemoryError", "")
	}
}

func (in *Interp) big(s string) string {
	if len(s) > maxText {
		in.Raise("MemoryError", "")
	}
	in.charge(len(s))
	return s
}

func (in *Interp) deeper() {
	if in.depth++; in.depth > maxDepth {
		in.depth -= 20
		defer func() { in.depth += 20 }()
		in.Raise("RecursionError", "maximum recursion depth exceeded")
	}
}
func (in *Interp) up() { in.depth-- }

func (in *Interp) frame() *frame { return in.frames[len(in.frames)-1] }

// Run runs source, and says whether the program goes on after it. With show, the values of expressions are printed.
func (in *Interp) Run(src, file string, show bool) (status int, more bool) {
	s := &source{file: file}
	if strings.HasPrefix(file, "/") || strings.HasSuffix(file, ".py") {
		s.lines = strings.Split(src, "\n")
	}
	in.depth, in.caught = 0, nil
	in.frames = []*frame{{name: "<module>", src: s}}
	status, more = in.guard(func() { in.exec(in.load(src, s), in.global, show) }, src)
	if !more || !show {
		in.FlushFiles()
		_ = in.flushOut()
	}
	return status, more
}

// FlushFiles writes what files still hold, before somebody else looks at them.
func (in *Interp) FlushFiles() {
	for _, f := range in.files {
		if f.held.Len() > 0 {
			_ = in.Save(f.path, f.held.String(), true)
			f.held.Reset()
		}
	}
}

func (in *Interp) load(src string, s *source) *node {
	in.charge(len(src)*2 + min(len(src)/10, maxTokens)*tokenCost)
	b, _ := parse(src)
	return b
}

func (in *Interp) guard(f func(), src string) (status int, more bool) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case giveUp:
			more = true
		case leave:
			if status, more = e.status, false; e.now {
				in.held = nil
			}
		case *syntaxError:
			in.syntax(e, in.frames[0].src.file, src)
			status, more = 1, true
		case *raised:
			status, more = in.uncaught(e.e)
		default:
			panic(e)
		}
	}()
	f()
	return 0, true
}

func (in *Interp) syntax(e *syntaxError, file, src string) { _ = in.Err(syntaxText(e, file, src)) }

// columns counts the characters before a byte of a line, or up to one past its end.
func columns(l string, at int) int {
	return utf8.RuneCountInString(l[:min(max(at, 0), len(l))]) + min(max(0, at-len(l)), 1)
}

func syntaxText(e *syntaxError, file, src string) string {
	lines := strings.Split(src, "\n")
	s := fmt.Sprintf("  File \"%s\", line %d\n", file, e.line)
	l := strings.TrimRight(lines[min(max(e.line, 1), len(lines))-1], "\r")
	if strings.HasPrefix(file, "<") && (strings.HasSuffix(e.msg, "outside function") || strings.HasSuffix(e.msg, " loop")) { // found by the compiler, which has no text
		l = ""
	}
	cut := len(l) - len(strings.TrimLeft(l, " \t"))
	if l != "" {
		s += "    " + l[cut:] + "\n    " + strings.Repeat(" ", max(0, columns(l, e.c0)-cut)) + strings.Repeat("^", max(1, columns(l, e.c1)-columns(l, e.c0))) + "\n"
		if e.msg == "unexpected indent" {
			s = fmt.Sprintf("  File \"%s\", line %d\n    %s\n", file, e.line, l[cut:])
		}
	}
	return s + e.kind + ": " + e.msg + "\n"
}

func (in *Interp) uncaught(e *Obj) (int, bool) {
	in.caught = nil
	if tb, _ := e.Attrs["__traceback__"].(*[]frame); len(in.frames) > 0 && (tb == nil || (*tb)[len(*tb)-1].name != "<module>") {
		in.frames = in.frames[:1]
		in.trace(e)
	}
	if e.Cls.is("SystemExit") {
		a, _ := e.Attrs["args"].(Tuple)
		if len(a) == 0 || a[0] == nil {
			return 0, false
		}
		if n, ok := toInt(a[0]); ok {
			return int(n & 255), false
		}
		_ = in.Err(in.Str(a[0]) + "\n")
		return 1, false
	}
	text := ""
	if _, more := in.guard(func() { text = in.Traceback(e) }, ""); more {
		if len(in.frames) > 0 && in.frames[0].src.file != "<string>" { // for -c the output comes after
			_ = in.flushOut()
		}
		_ = in.Err(text)
	}
	if e.Cls.is("KeyboardInterrupt") {
		return 130, false
	}
	return 1, true
}

// Traceback is what Python prints about an exception.
func (in *Interp) Traceback(e *Obj) string {
	s := ""
	if c, _ := e.Attrs["__cause__"].(*Obj); c != nil && in.depth < 10 {
		in.depth++
		s = in.Traceback(c) + "\nThe above exception was the direct cause of the following exception:\n\n"
		in.depth--
	} else if c, _ := e.Attrs["__context__"].(*Obj); c != nil && c != e && e.Attrs["__cause__"] == nil && in.depth < 10 {
		in.depth++
		s = in.Traceback(c) + "\nDuring handling of the above exception, another exception occurred:\n\n"
		in.depth--
	}
	tb, _ := e.Attrs["__traceback__"].(*[]frame)
	if tb != nil {
		s += "Traceback (most recent call last):\n"
		same, last := 0, ""
		for i := len(*tb) - 1; i >= 0; i-- {
			f := (*tb)[i]
			l := f.show()
			if l == last {
				if same++; same > 2 {
					continue
				}
			} else {
				if same > 2 {
					s += fmt.Sprintf("  [Previous line repeated %d more times]\n", same-2)
				}
				same, last = 0, l
			}
			s += l
		}
		if same > 2 {
			s += fmt.Sprintf("  [Previous line repeated %d more times]\n", same-2)
		}
	}
	name := e.Cls.Name
	if at, ok := e.Attrs["__at__"].(string); ok { // a syntax error in code made at run time
		return s + at
	}
	if e.Cls.mod != "" {
		name = e.Cls.mod + "." + name
	}
	if t := in.Str(e); t != "" {
		name += ": " + t
	}
	return s + name + "\n"
}

func (f *frame) show() string {
	line := 1
	if f.at != nil {
		line = f.at.line
	}
	if f.text != "" {
		return f.text
	}
	s := fmt.Sprintf("  File \"%s\", line %d, in %s\n", f.src.file, line, f.name)
	if f.src.lines == nil || f.at == nil || line > len(f.src.lines) {
		return s
	}
	l := strings.TrimRight(f.src.lines[line-1], " \t\r")
	cut := len(l) - len(strings.TrimLeft(l, " \t"))
	s += "    " + l[cut:] + "\n"
	n := f.at
	c0, c1 := n.c0, n.c1
	if n.multiline {
		c1 = len(l)
	}
	if c1 <= c0 || c1 > len(l) || c0 < cut {
		return s
	}
	if len(l) != utf8.RuneCountInString(l) {
		return s + "    " + strings.Repeat(" ", columns(l, c0)-cut) + strings.Repeat("^", columns(l, c1)-columns(l, c0)) + "\n"
	}
	marks := []byte(strings.Repeat("^", c1-c0))
	if n.k == "bin" && n.m0 >= c0 && n.m1 <= c1 || n.k == "index" && n.m0 >= c0 {
		for i := range marks {
			if c0+i < n.m0 || n.k == "bin" && c0+i >= n.m1 {
				marks[i] = '~'
			}
		}
	} else if c0 == cut && c1 == len(l) {
		return s
	}
	return s + "    " + strings.Repeat(" ", c0-cut) + string(marks) + "\n"
}

// trace adds where the running frame is to an exception on its way up.
func (in *Interp) trace(e *Obj) {
	tb, _ := e.Attrs["__traceback__"].(*[]frame)
	if tb == nil {
		tb = &[]frame{}
		e.Attrs["__traceback__"] = tb
	}
	if len(*tb) < 1000 {
		*tb = append(*tb, *in.frame())
	}
}

// Within notes that an exception came through code of the library, the innermost line first. The lines of code
// are those of Python 3.12, with the part that was running between two bars where Python marks one.
func (in *Interp) Within(e *Obj, lines ...string) {
	if len(lines) == 0 {
		return
	}
	tb := &[]frame{}
	for _, l := range lines {
		where, code, _ := strings.Cut(l, "\t")
		f := strings.Split(where, ":")
		s := "  File \"/usr/lib/python3.12/" + f[0] + "\", line " + f[1] + ", in " + f[2] + "\n    " + strings.ReplaceAll(code, "|", "") + "\n"
		if code == "" { // frozen
			s = "  File \"" + f[0] + "\", line " + f[1] + ", in " + f[2] + "\n"
		}
		if before, rest, ok := strings.Cut(code, "|"); ok {
			marked, _, _ := strings.Cut(rest, "|")
			s += "    " + strings.Repeat(" ", len(before)) + strings.Repeat("^", len(marked)) + "\n"
		}
		*tb = append(*tb, frame{name: f[2], text: s})
	}
	e.Attrs["__traceback__"] = tb
}

func (in *Interp) exec(b *node, e *env, show bool) {
	if b == nil {
		return
	}
	for _, n := range b.a {
		if n.k == "expr" && show {
			if v := in.eval(n.a[0], e); v != nil {
				_ = in.put1(in.Repr(v) + "\n")
			}
			continue
		}
		in.stmt(n, e)
	}
}

type returned struct{ v any }

func (in *Interp) stmt(n *node, e *env) {
	in.step(1)
	f := in.frame()
	f.at = n
	switch n.k {
	case "expr":
		in.eval(n.a[0], e)
	case "assign":
		v := in.eval(n.a[0], e)
		for _, t := range n.a[1:] {
			f.at = n
			in.assign(t, v, e)
		}
	case "aug":
		in.augment(n, e)
	case "if":
		if truth(in.eval(n.a[0], e)) {
			in.exec(n.a[1], e, false)
		} else if n.a[2] != nil && n.a[2].k == "if" {
			in.stmt(n.a[2], e)
		} else {
			in.exec(n.a[2], e, false)
		}
	case "while":
		for truth(in.eval(n.a[0], e)) {
			in.step(1)
			if in.body(n.a[1], e) {
				return
			}
			f.at = n
		}
		in.exec(n.a[2], e, false)
	case "for":
		next := in.iter(in.eval(n.a[1], e))
		for {
			f.at = n.a[1]
			v, ok := next()
			if !ok {
				break
			}
			in.step(1)
			in.assign(n.a[0], v, e)
			if in.body(n.a[2], e) {
				return
			}
		}
		in.exec(n.a[3], e, false)
	case "break":
		panic(loopEnd{})
	case "continue":
		panic(loopNext{})
	case "pass":
	case "return":
		var v any
		if n.a != nil {
			v = in.eval(n.a[0], e)
		}
		panic(returned{v})
	case "def":
		in.set(e, n.s, in.function(n, e))
	case "decorated":
		d := in.eval(n.a[0], e)
		in.stmt(n.a[1], e)
		v, _ := in.lookup(e, n.a[1].s)
		in.set(e, n.a[1].s, in.Call(d, []any{v}, nil))
	case "class":
		in.classDef(n, e)
	case "try":
		in.try(n, e)
	case "with":
		in.with(n, n.a, e)
	case "raise":
		in.raise(n, e)
	case "assert":
		if !truth(in.eval(n.a[0], e)) {
			f.at = n.a[0]
			x := in.newErr(in.excs["AssertionError"])
			if len(n.a) > 1 {
				x.Attrs["args"] = Tuple{in.eval(n.a[1], e)}
			}
			in.throw(x)
		}
	case "del":
		in.del(n.a[0], e)
	case "global", "nonlocal":
		m := &e.globals
		if n.k == "nonlocal" {
			m = &e.outer
		}
		if *m == nil {
			*m = map[string]bool{}
		}
		for _, s := range n.x.([]string) {
			(*m)[s] = true
		}
	case "import":
		for _, a := range n.a {
			m := in.module(a.s)
			name, _ := a.v.(string)
			if name == "" {
				if name, _, _ = strings.Cut(a.s, "."); name != a.s {
					m = in.module(name)
				}
			}
			in.set(e, name, m)
		}
	case "from":
		m := in.module(n.s)
		if n.a == nil {
			in.stars = append(in.stars, m)
		}
		for _, a := range n.a {
			v, ok := in.attr(m, a.s)
			if !ok {
				where := "unknown location"
				if s := in.Repr(m); strings.Contains(s, "from '") {
					where = strings.TrimSuffix(s[strings.Index(s, "from '")+6:], "'>")
				}
				in.Raise("ImportError", "cannot import name '%s' from '%s' (%s)", a.s, n.s, where)
			}
			name, _ := a.v.(string)
			in.set(e, or(name, a.s), v)
		}
	default:
		in.Stop()
	}
}

// body runs the inside of a loop once and says whether to leave the loop.
func (in *Interp) body(b *node, e *env) (stop bool) {
	depth, frames := in.depth, len(in.frames)
	defer func() {
		switch r := recover().(type) {
		case nil:
		case loopEnd:
			stop = true
			in.depth, in.frames = depth, in.frames[:frames]
		case loopNext:
			in.depth, in.frames = depth, in.frames[:frames]
		default:
			panic(r)
		}
	}()
	in.exec(b, e, false)
	return false
}

func (in *Interp) module(name string) any {
	if m, ok := in.mods[name]; ok {
		return m
	}
	m, ok := in.builtinModule(name)
	if !ok && in.Load != nil {
		m, ok = in.Load(name)
	}
	if !ok {
		top, _, sub := strings.Cut(name, ".")
		if sub && in.known(top) {
			why := ""
			if !strings.Contains(" json urllib http collections os.path xml email logging importlib concurrent multiprocessing asyncio ctypes torch numpy requests yaml psutil unittest html curses sqlite3 ", " "+top+" ") {
				why = "; '" + top + "' is not a package"
			}
			in.Raise("ModuleNotFoundError", "No module named '%s'%s", name, why)
		}
		in.Raise("ModuleNotFoundError", "No module named '%s'", map[bool]string{true: top, false: name}[sub])
	}
	if len(in.mods) > 500 {
		in.Raise("MemoryError", "")
	}
	in.mods[name] = m
	return m
}

// known says whether there is a module of that name.
func (in *Interp) known(name string) bool {
	if _, ok := in.builtinModule(name); ok || in.Load == nil {
		return ok
	}
	_, ok := in.Load(name)
	return ok
}

func (in *Interp) function(n *node, e *env) *Func {
	p := n.x.(*params)
	f := &Func{name: n.s, par: p, body: n.a[0], env: e, src: in.frame().src, yields: n.v == true, home: in.frame().home}
	in.charge(100)
	for _, d := range p.defs {
		if d == nil {
			f.defs = append(f.defs, giveUp{})
		} else {
			f.defs = append(f.defs, in.eval(d, e))
		}
	}
	return f
}

func (in *Interp) classDef(n *node, e *env) {
	c := &Class{Name: n.s, attrs: map[string]any{}}
	for _, b := range n.a {
		if b.k == "kw" {
			continue
		}
		switch v := in.eval(b, e).(type) {
		case *Class:
			c.bases = append(c.bases, v)
		case *Native: // a built-in type
			in.Stop()
		}
	}
	if c.bases == nil {
		c.bases = []*Class{in.excs["object"]}
	}
	f := in.frame()
	was := f.home
	f.home = c
	in.exec(n.x.(*node), &env{vars: c.attrs, up: e}, false)
	f.home = was
	in.set(e, n.s, c)
}

func (in *Interp) raise(n *node, e *env) {
	if n.a == nil {
		if k := len(in.caught); k > 0 {
			panic(&raised{in.caught[k-1]})
		}
		in.Raise("RuntimeError", "No active exception to reraise")
	}
	v := in.eval(n.a[0], e)
	if c, ok := v.(*Class); ok {
		v = in.Call(c, nil, nil)
	}
	x, ok := v.(*Obj)
	if !ok || !x.Cls.is("BaseException") {
		in.Raise("TypeError", "exceptions must derive from BaseException")
	}
	if len(n.a) > 1 {
		x.Attrs["__cause__"] = in.eval(n.a[1], e)
	}
	in.frame().at = n
	in.throw(x)
}

func (in *Interp) try(n *node, e *env) {
	if n.a[2] != nil {
		done := false
		defer func() {
			if !done { // on the way out: the block runs, then the way goes on
				r := recover()
				switch r.(type) {
				case leave, giveUp, nil:
				default:
					frames, depth := in.frames, in.depth
					in.exec(n.a[2], e, false)
					in.frames, in.depth = frames, depth
				}
				panic(r)
			}
		}()
		in.catch(n, e)
		done = true
		in.exec(n.a[2], e, false)
		return
	}
	in.catch(n, e)
}

func (in *Interp) catch(n *node, e *env) {
	frames, depth, caught := len(in.frames), in.depth, len(in.caught)
	x := func() (x *Obj) {
		defer func() {
			switch r := recover().(type) {
			case nil:
			case *raised:
				in.frames, in.depth = in.frames[:frames], depth
				in.trace(r.e)
				x = r.e
			default:
				panic(r)
			}
		}()
		in.exec(n.a[0], e, false)
		return nil
	}()
	if x == nil {
		in.exec(n.a[1], e, false)
		return
	}
	for _, h := range n.x.([]handler) {
		if h.typ != nil && !in.matches(x, in.eval(h.typ, e)) {
			continue
		}
		in.caught = append(in.caught[:caught], x)
		defer func() { in.caught = in.caught[:caught] }()
		if h.name != "" {
			in.set(e, h.name, x)
		}
		in.exec(h.body, e, false)
		if h.name != "" {
			delete(e.vars, h.name)
		}
		return
	}
	panic(&raised{x})
}

func (in *Interp) matches(x *Obj, t any) bool {
	switch t := t.(type) {
	case Tuple:
		for _, y := range t {
			if in.matches(x, y) {
				return true
			}
		}
		return false
	case *Class:
		return slices.Contains(x.Cls.order(), t)
	}
	in.Raise("TypeError", "catching classes that do not inherit from BaseException is not allowed")
	return false
}

func (in *Interp) with(n *node, items []*node, e *env) {
	if len(items) == 0 {
		in.exec(n.x.(*node), e, false)
		return
	}
	v := in.eval(items[0].a[0], e)
	bound := v
	o, _ := v.(*Obj)
	if o != nil && o.Cls.find("__enter__") != nil {
		bound = in.Call(in.bind(o, o.Cls.find("__enter__")), nil, nil)
	}
	switch v.(type) {
	case *File, *Obj:
	default:
		in.Raise("TypeError", "'%s' object does not support the context manager protocol", typeName(v))
	}
	if items[0].a[1] != nil {
		in.assign(items[0].a[1], bound, e)
	}
	defer func() {
		r := recover()
		if f, ok := v.(*File); ok {
			f.close(in)
		}
		if x := r; o != nil && o.Cls.find("__exit__") != nil {
			a := []any{nil, nil, nil}
			if e, ok := x.(*raised); ok {
				a = []any{e.e.Cls, e.e, nil}
			}
			if truth(in.Call(in.bind(o, o.Cls.find("__exit__")), a, nil)) {
				r = nil
			}
		}
		if r != nil {
			panic(r)
		}
	}()
	in.with(n, items[1:], e)
}

func (in *Interp) set(e *env, name string, v any) {
	if e.globals[name] {
		e = in.global
	} else if e.outer[name] {
		for u := e.up; u != nil; u = u.up {
			if _, ok := u.vars[name]; ok {
				e = u
				break
			}
		}
	}
	if _, ok := e.vars[name]; !ok {
		in.charge(48 + len(name))
	}
	e.vars[name] = v
}

func (in *Interp) lookup(e *env, name string) (any, bool) {
	for u := e; u != nil; u = u.up {
		if v, ok := u.vars[name]; ok {
			return v, true
		}
		if u == e && u.locals[name] && !u.locals[" "+name] {
			in.Raise("UnboundLocalError", "cannot access local variable '%s' where it is not associated with a value", name)
		}
	}
	if v, ok := in.global.vars[name]; ok {
		return v, true
	}
	if c, ok := in.excs[name]; ok {
		return c, true
	}
	v, ok := in.builtin(name)
	for i := len(in.stars) - 1; i >= 0 && !ok && name[0] != '_'; i-- {
		v, ok = in.attr(in.stars[i], name)
	}
	return v, ok
}

func (in *Interp) assign(t *node, v any, e *env) {
	switch t.k {
	case "name":
		in.set(e, t.s, v)
	case "attr":
		o := in.eval(t.a[0], e)
		switch o := o.(type) {
		case *Obj:
			in.charge(48)
			o.Attrs[t.s] = v
		case *Class:
			in.charge(48)
			o.attrs[t.s] = v
		case *Module:
		default:
			in.Raise("AttributeError", "'%s' object has no attribute '%s'", typeName(o), t.s)
		}
	case "index":
		o, k := in.eval(t.a[0], e), in.eval(t.a[1], e)
		in.frame().at = t
		in.setIndex(o, k, v)
	case "tuple", "list":
		if _, ok := in.tryIter(v); !ok {
			in.Raise("TypeError", "cannot unpack non-iterable %s object", typeName(v))
		}
		l := in.all(v)
		star := -1
		for i, x := range t.a {
			if x.k == "star" {
				star = i
			}
		}
		if star < 0 && len(l) != len(t.a) || star >= 0 && len(l) < len(t.a)-1 {
			if len(l) > len(t.a) {
				in.Raise("ValueError", "too many values to unpack (expected %d)", len(t.a))
			}
			in.Raise("ValueError", "not enough values to unpack (expected %s%d, got %d)", map[bool]string{true: "at least "}[star >= 0], len(t.a)-map[bool]int{true: 1}[star >= 0], len(l))
		}
		for i, x := range t.a {
			switch {
			case i == star:
				in.assign(x.a[0], &List{slices.Clone(l[i : i+len(l)-len(t.a)+1])}, e)
			case star >= 0 && i > star:
				in.assign(x, l[len(l)-len(t.a)+i], e)
			default:
				in.assign(x, l[i], e)
			}
		}
	default:
		in.Stop()
	}
}

func (in *Interp) setIndex(o, k, v any) {
	switch o := o.(type) {
	case *Dict:
		in.put(o, k, v)
		return
	case *List:
		if s, ok := k.(*Slice); ok {
			from, to, step := in.slice(s, len(o.L))
			if step != 1 {
				in.Stop()
			}
			in.charge(16 * len(o.L))
			o.L = slices.Concat(o.L[:from], in.all(v), o.L[max(from, to):])
			return
		}
		n, ok := toInt(k)
		if !ok {
			in.Raise("TypeError", "list indices must be integers or slices, not %s", typeName(k))
		}
		if n < 0 {
			n += int64(len(o.L))
		}
		if n < 0 || n >= int64(len(o.L)) {
			in.Raise("IndexError", "list assignment index out of range")
		}
		o.L[n] = v
		return
	case *Obj:
		if f := o.Cls.find("__setitem__"); f != nil {
			in.Call(in.bind(o, f), []any{k, v}, nil)
			return
		}
	}
	in.Raise("TypeError", "'%s' object does not support item assignment", typeName(o))
}

func (in *Interp) augment(n *node, e *env) {
	t := n.a[0]
	var o, k any
	var old any
	switch t.k {
	case "index":
		o, k = in.eval(t.a[0], e), in.eval(t.a[1], e)
		in.frame().at = t
		old = in.index(o, k)
	case "attr":
		o = in.eval(t.a[0], e)
		old = in.getattr(o, t.s)
	default:
		old = in.eval(t, e)
	}
	v := in.eval(n.a[1], e)
	in.frame().at = n
	if l, ok := old.(*List); ok && n.s == "+" {
		more := in.all(v)
		in.charge(16 * len(more))
		l.L = append(l.L, more...)
		v = l
	} else {
		v = in.augmented(n.s, old, v)
	}
	switch t.k {
	case "index":
		in.setIndex(o, k, v)
	case "attr":
		if o, ok := o.(*Obj); ok {
			o.Attrs[t.s] = v
		}
	default:
		in.assign(t, v, e)
	}
}

func (in *Interp) augmented(op string, a, b any) any {
	if v, ok := in.numbers(op, a, b); ok {
		return v
	}
	switch a.(type) {
	case nil, bool, int64, float64, *big.Int: // the complaint names the operator as written
		in.Raise("TypeError", "unsupported operand type(s) for %s=: '%s' and '%s'", op, typeName(a), typeName(b))
	}
	return in.binary(op, a, b)
}

func (in *Interp) del(t *node, e *env) {
	switch t.k {
	case "tuple", "list":
		for _, x := range t.a {
			in.del(x, e)
		}
	case "name":
		if _, ok := e.vars[t.s]; !ok {
			in.Raise("NameError", "name '%s' is not defined", t.s)
		}
		delete(e.vars, t.s)
	case "attr":
		if o, ok := in.eval(t.a[0], e).(*Obj); ok {
			delete(o.Attrs, t.s)
		}
	case "index":
		o, k := in.eval(t.a[0], e), in.eval(t.a[1], e)
		in.frame().at = t
		switch o := o.(type) {
		case *Dict:
			if _, ok := in.remove(o, k); !ok {
				in.throw(in.newErr(in.excs["KeyError"], k))
			}
		case *List:
			if s, ok := k.(*Slice); ok {
				from, to, step := in.slice(s, len(o.L))
				if step != 1 {
					in.Stop()
				}
				o.L = slices.Delete(o.L, from, max(from, to))
				return
			}
			n, _ := toInt(k)
			if n < 0 {
				n += int64(len(o.L))
			}
			if n < 0 || n >= int64(len(o.L)) {
				in.Raise("IndexError", "list assignment index out of range")
			}
			o.L = slices.Delete(o.L, int(n), int(n)+1)
		default:
			in.Raise("TypeError", "'%s' object doesn't support item deletion", typeName(o))
		}
	}
}

func (in *Interp) eval(n *node, e *env) any {
	in.step(1)
	f := in.frame()
	switch n.k {
	case "const":
		return n.v
	case "name":
		v, ok := in.lookup(e, n.s)
		if !ok {
			f.at = n
			in.Raise("NameError", "name '%s' is not defined%s", n.s, in.hint(n.s))
		}
		return v
	case "walrus":
		v := in.eval(n.a[0], e)
		in.set(e, n.s, v)
		return v
	case "tuple", "list", "set":
		l := make([]any, 0, len(n.a))
		for _, x := range n.a {
			if x.k == "star" {
				l = append(l, in.all(in.eval(x.a[0], e))...)
				continue
			}
			l = append(l, in.eval(x, e))
		}
		in.charge(16 * len(l))
		switch n.k {
		case "tuple":
			return Tuple(l)
		case "list":
			return &List{l}
		}
		s := &Set{}
		for _, x := range l {
			in.put(&s.Dict, x, nil)
		}
		return s
	case "dict":
		d := &Dict{}
		for i := 0; i < len(n.a); i += 2 {
			if n.a[i] == nil {
				if m, ok := in.eval(n.a[i+1], e).(*Dict); ok {
					m.each(func(k, v any) { in.put(d, k, v) })
				}
				continue
			}
			k := in.eval(n.a[i], e)
			in.put(d, k, in.eval(n.a[i+1], e))
		}
		return d
	case "listcomp", "setcomp", "gen", "dictcomp":
		return in.comp(n, e)
	case "tern":
		if truth(in.eval(n.a[0], e)) {
			return in.eval(n.a[1], e)
		}
		return in.eval(n.a[2], e)
	case "bool":
		v := in.eval(n.a[0], e)
		if truth(v) == (n.s == "or") {
			return v
		}
		return in.eval(n.a[1], e)
	case "not":
		return !truth(in.eval(n.a[0], e))
	case "cmp":
		a := in.eval(n.a[0], e)
		for i, op := range n.x.([]string) {
			b := in.eval(n.a[i+1], e)
			f.at = n
			if !in.compare(op, a, b) {
				return false
			}
			a = b
		}
		return true
	case "bin":
		a, b := in.eval(n.a[0], e), in.eval(n.a[1], e)
		f.at = n
		return in.binary(n.s, a, b)
	case "un":
		v := in.eval(n.a[0], e)
		f.at = n
		return in.negate(n.s, v)
	case "attr":
		o := in.eval(n.a[0], e)
		f.at = n
		return in.getattr(o, n.s)
	case "index":
		o := in.eval(n.a[0], e)
		k := in.eval(n.a[1], e)
		f.at = n
		return in.index(o, k)
	case "slice":
		var s [3]any
		for i, x := range n.a {
			if x != nil {
				s[i] = in.eval(x, e)
			}
		}
		return &Slice{s[0], s[1], s[2]}
	case "call":
		return in.callNode(n, e)
	case "lambda":
		return in.function(n, e)
	case "fstr":
		var b strings.Builder
		for _, x := range n.a {
			if x.k == "const" {
				b.WriteString(x.v.(string))
				continue
			}
			v := in.eval(x.a[0], e)
			switch x.s {
			case "r":
				v = in.Repr(v)
			case "s":
				v = in.Str(v)
			}
			spec := ""
			if x.a[1] != nil {
				spec = in.eval(x.a[1], e).(string)
			}
			f.at = n
			if b.WriteString(in.format(v, spec)); b.Len() > maxText {
				in.Raise("MemoryError", "")
			}
		}
		return in.big(b.String())
	case "yield":
		if f.out == nil {
			in.Stop()
		}
		var v any
		if n.a != nil {
			v = in.eval(n.a[0], e)
		}
		if n.s == "from" {
			*f.out = append(*f.out, in.all(v)...)
			return nil
		}
		in.charge(32)
		if *f.out = append(*f.out, v); len(*f.out) > 200_000 { // one without end
			in.Stop()
		}
		return nil
	}
	in.Stop()
	return nil
}

// hint is Python's guess at what was meant.
func (in *Interp) hint(name string) string {
	if known := " os sys time re json math random socket subprocess platform base64 hashlib struct shutil "; strings.Contains(known, " "+name+" ") {
		return ". Did you forget to import '" + name + "'?"
	}
	for _, w := range strings.Fields("print len range open input str int float list dict set sum max min sorted type True False None exit") {
		if len(name) > 2 && close1(name, w) {
			return ". Did you mean: '" + w + "'?"
		}
	}
	return ""
}

// close1 says whether one letter more, less or other, or two swapped, make a of b.
func close1(a, b string) bool {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	x, y := a[i:], b[i:]
	return x != "" && x[1:] == y || y != "" && y[1:] == x || x != "" && y != "" && x[1:] == y[1:] && a != b || len(x) > 1 && len(y) > 1 && x[0] == y[1] && x[1] == y[0] && x[2:] == y[2:]
}

func (in *Interp) compare(op string, a, b any) bool {
	switch op {
	case "==":
		return in.equal(a, b)
	case "!=":
		return !in.equal(a, b)
	case "<":
		return in.less(a, b, op)
	case ">":
		return in.less(b, a, op)
	case "<=":
		return in.equal(a, b) || in.less(a, b, op)
	case ">=":
		return in.equal(a, b) || in.less(b, a, op)
	case "is", "is not":
		same := false
		switch a.(type) {
		case *List, *Dict, *Set, *Obj, *Class, *Func, *Native, *Module, *File, *Iter:
			same = a == b
		case Tuple, Bytes, *Slice, *big.Int:
		default:
			same = typeName(a) == typeName(b) && in.equal(a, b)
		}
		return same == (op == "is")
	}
	return in.contains(b, a) == (op == "in")
}

func (in *Interp) contains(c, v any) bool {
	switch c := c.(type) {
	case string:
		s, ok := v.(string)
		if !ok {
			in.Raise("TypeError", "'in <string>' requires string as left operand, not %s", typeName(v))
		}
		in.charge(0)
		return strings.Contains(c, s)
	case Bytes:
		if s, ok := v.(Bytes); ok {
			return strings.Contains(string(c), string(s))
		}
		n, _ := toInt(v)
		return strings.IndexByte(string(c), byte(n)) >= 0
	case *Dict:
		return c.find(in.key(v)) >= 0
	case *Set:
		return c.find(in.key(v)) >= 0
	case Range:
		n, ok := toInt(v)
		return ok && (c.step > 0 && n >= c.from && n < c.to || c.step < 0 && n <= c.from && n > c.to) && (n-c.from)%c.step == 0
	case *Obj:
		if f := c.Cls.find("__contains__"); f != nil {
			return truth(in.Call(in.bind(c, f), []any{v}, nil))
		}
	}
	next, ok := in.tryIter(c)
	if !ok {
		in.Raise("TypeError", "argument of type '%s' is not iterable", typeName(c))
	}
	for x, ok := next(); ok; x, ok = next() {
		if in.equal(x, v) {
			return true
		}
	}
	return false
}

func (in *Interp) negate(op string, v any) any {
	if n, ok := toBig(v); ok {
		switch op {
		case "-":
			return norm(new(big.Int).Neg(n))
		case "~":
			return norm(new(big.Int).Not(n))
		}
		return norm(n)
	}
	if f, ok := v.(float64); ok && op != "~" {
		if op == "-" {
			return -f
		}
		return f
	}
	in.Raise("TypeError", "bad operand type for unary %s: '%s'", op, typeName(v))
	return nil
}

func (in *Interp) comp(n *node, e *env) any {
	inner := &env{vars: map[string]any{}, up: e}
	l := &List{}
	d := &Dict{}
	cs := n.x.([]clause)
	var run func(i int)
	run = func(i int) {
		if i == len(cs) {
			v := in.eval(n.a[0], inner)
			switch n.k {
			case "dictcomp":
				in.put(d, v, in.eval(n.a[1], inner))
			case "setcomp":
				in.put(d, v, nil)
			default:
				in.charge(16)
				if l.L = append(l.L, v); len(l.L) > 2_000_000 {
					in.Raise("MemoryError", "")
				}
			}
			return
		}
		next := in.iter(in.eval(cs[i].in, inner))
	each:
		for v, ok := next(); ok; v, ok = next() {
			in.step(1)
			in.assign(cs[i].to, v, inner)
			for _, c := range cs[i].ifs {
				if !truth(in.eval(c, inner)) {
					continue each
				}
			}
			run(i + 1)
		}
	}
	run(0)
	switch n.k {
	case "dictcomp":
		return d
	case "setcomp":
		return &Set{*d}
	case "gen":
		return &Iter{name: "generator", l: l.L}
	}
	return l
}

func (in *Interp) callNode(n *node, e *env) any {
	fn := in.eval(n.a[0], e)
	args := make([]any, 0, len(n.a)-1)
	var kw map[string]any
	put := func(k string, v any) {
		if kw == nil {
			kw = map[string]any{}
		}
		kw[k] = v
	}
	for _, a := range n.a[1:] {
		switch a.k {
		case "star":
			args = append(args, in.all(in.eval(a.a[0], e))...)
		case "kw":
			put(a.s, in.eval(a.a[0], e))
		case "kwstar":
			if d, ok := in.eval(a.a[0], e).(*Dict); ok {
				d.each(func(k, v any) { put(in.Str(k), v) })
			}
		default:
			args = append(args, in.eval(a, e))
		}
	}
	in.frame().at = n
	if b, ok := fn.(*Native); ok && b.Name == "super" && len(args) == 0 {
		f := in.frame()
		if f.home == nil {
			in.Raise("RuntimeError", "super(): no arguments")
		}
		return &super{f.home, f.self}
	}
	if b, ok := fn.(*Native); ok && (b.Name == "locals" || b.Name == "globals" || b.Name == "vars" && len(args) == 0) {
		if b.Name == "globals" {
			e = in.global
		}
		d := &Dict{}
		for k, v := range e.vars {
			in.put(d, k, v)
		}
		return d
	}
	return in.Call(fn, args, kw)
}

type super struct {
	home *Class
	self any
}

// bind makes a method of a function found in a class.
func (in *Interp) bind(self, f any) any {
	fn, ok := f.(*Func)
	if !ok {
		return f
	}
	switch fn.wrapKind {
	case "staticmethod":
		return fn
	case "property":
		return in.Call(&Func{name: fn.name, par: fn.par, defs: fn.defs, body: fn.body, env: fn.env, yields: fn.yields, home: fn.home, src: fn.src, self: self, bound: true}, nil, nil)
	case "classmethod":
		if o, ok := self.(*Obj); ok {
			self = o.Cls
		}
	}
	g := *fn
	g.self, g.bound, g.wrapKind = self, true, ""
	return &g
}

// Call calls whatever can be called.
func (in *Interp) Call(fn any, args []any, kw map[string]any) any {
	in.deeper()
	defer in.up()
	switch f := fn.(type) {
	case *Native:
		return f.F(&Call{in, args, kw})
	case *Func:
		return in.callFunc(f, args, kw)
	case *Class:
		if f.make != nil {
			return f.make(&Call{in, args, kw})
		}
		o := &Obj{f, map[string]any{}}
		in.charge(100)
		isErr := f.is("BaseException")
		if isErr {
			o.Attrs["args"] = Tuple(args)
			if n, ok := toInt(append(slices.Clone(args), nil)[0]); ok && f.is("OSError") && len(args) >= 2 {
				o.Attrs["errno"], o.Attrs["strerror"] = n, args[1]
			}
			if f.is("SystemExit") && len(args) > 0 {
				o.Attrs["code"] = args[0]
			}
		}
		if i := f.find("__init__"); i != nil {
			in.Call(in.bind(o, i), args, kw)
		} else if !isErr && len(args)+len(kw) > 0 {
			in.Raise("TypeError", "%s() takes no arguments", f.Name)
		}
		return o
	case *Obj:
		if c := f.Cls.find("__call__"); c != nil {
			return in.Call(in.bind(f, c), args, kw)
		}
	}
	in.Raise("TypeError", "'%s' object is not callable", typeName(fn))
	return nil
}

func (in *Interp) callFunc(f *Func, args []any, kw map[string]any) (v any) {
	if f.bound {
		args = append([]any{f.self}, args...)
	}
	if f.locals == nil {
		f.locals = map[string]bool{}
		bound(f.body, f.locals)
	}
	e := &env{vars: make(map[string]any, len(args)), up: f.env, locals: f.locals}
	in.arguments(f, e, args, kw)
	fr := &frame{name: f.name, src: f.src, home: f.home}
	if len(args) > 0 {
		fr.self = args[0]
	}
	var out []any
	if f.yields {
		fr.out = &out
	}
	in.frames = append(in.frames, fr)
	frames, depth := len(in.frames)-1, in.depth
	defer func() {
		r := recover()
		switch x := r.(type) {
		case nil:
		case returned:
			v = x.v
		case *raised:
			in.frames = in.frames[:frames+1]
			in.trace(x.e)
			in.frames, in.depth = in.frames[:frames], depth
			panic(r)
		case loopEnd, loopNext: // outside a loop
			in.frames = in.frames[:frames]
			panic(giveUp{})
		default:
			in.frames = in.frames[:frames]
			panic(r)
		}
		in.frames, in.depth = in.frames[:frames], depth
		if f.yields {
			v = &Iter{name: "generator", l: out}
		}
	}()
	in.exec(f.body, e, false)
	return nil
}

func (in *Interp) arguments(f *Func, e *env, args []any, kw map[string]any) {
	p := f.par
	name := f.name
	if f.home != nil && f.bound {
		name = f.home.Name + "." + name
	}
	most := len(p.names)
	if p.only >= 0 {
		most = p.only
	}
	for i, a := range args[:min(len(args), most)] {
		e.vars[p.names[i]] = a
	}
	if len(args) > most {
		if p.star == "" {
			verb := "were"
			if len(args) == 1 {
				verb = "was"
			}
			least := most
			for _, d := range f.defs[:most] {
				if _, none := d.(giveUp); !none {
					least--
				}
			}
			takes := pyInt(most)
			if least < most {
				takes = fmt.Sprintf("from %d to %d", least, most)
			}
			in.Raise("TypeError", "%s() takes %s positional argument%s but %d %s given", name, takes, map[bool]string{false: "s"}[most == 1], len(args), verb)
		}
	}
	if p.star != "" {
		e.vars[p.star] = Tuple(slices.Clone(args[min(len(args), most):]))
	}
	var rest *Dict
	if p.kw != "" {
		rest = &Dict{}
		e.vars[p.kw] = rest
	}
	keys := make([]string, 0, len(kw))
	for k := range kw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if i := slices.Index(p.names, k); i >= 0 {
			if _, ok := e.vars[k]; ok {
				in.Raise("TypeError", "%s() got multiple values for argument '%s'", name, k)
			}
			e.vars[k] = kw[k]
		} else if rest != nil {
			in.put(rest, k, kw[k])
		} else {
			in.Raise("TypeError", "%s() got an unexpected keyword argument '%s'", name, k)
		}
	}
	kind := "positional"
	var lack []string
	for i, n := range p.names {
		if _, ok := e.vars[n]; ok {
			continue
		}
		if _, none := f.defs[i].(giveUp); none {
			if lack = append(lack, "'"+n+"'"); p.only >= 0 && i >= p.only {
				kind = "keyword-only"
			}
			continue
		}
		e.vars[n] = f.defs[i]
	}
	if n := len(lack); n > 0 {
		s := lack[0]
		if n > 1 {
			s = strings.Join(lack[:n-1], ", ") + map[bool]string{true: ",", false: ""}[n > 2] + " and " + lack[n-1]
		}
		in.Raise("TypeError", "%s() missing %d required %s argument%s: %s", name, n, kind, map[bool]string{false: "s"}[n == 1], s)
	}
}

// iter goes over anything Python can.
func (in *Interp) iter(v any) func() (any, bool) {
	next, ok := in.tryIter(v)
	if !ok {
		in.Raise("TypeError", "'%s' object is not iterable", typeName(v))
	}
	return next
}

func (in *Interp) tryIter(v any) (func() (any, bool), bool) {
	i := 0
	v = plain(v)
	over := func(l []any) (func() (any, bool), bool) {
		return func() (any, bool) {
			if i++; i > len(l) {
				return nil, false
			}
			return l[i-1], true
		}, true
	}
	switch v := v.(type) {
	case *List: // which may grow under way
		return func() (any, bool) {
			if i++; i > len(v.L) {
				return nil, false
			}
			return v.L[i-1], true
		}, true
	case Tuple:
		return over(v)
	case *view:
		return over(v.L)
	case *Dict:
		return over(v.keys())
	case *Set:
		return over(v.members())
	case Range:
		n := v.len()
		at := v.from
		return func() (any, bool) {
			if n--; n < 0 {
				return nil, false
			}
			x := at
			at += v.step
			return x, true
		}, true
	case string:
		return func() (any, bool) {
			if v == "" {
				return nil, false
			}
			n := 1
			for n < len(v) && v[n]&0xc0 == 0x80 {
				n++
			}
			c := v[:n]
			v = v[n:]
			return c, true
		}, true
	case Bytes:
		return func() (any, bool) {
			if i++; i > len(v) {
				return nil, false
			}
			return int64(v[i-1]), true
		}, true
	case *Iter:
		return v.take, true
	case *File:
		return func() (any, bool) {
			l := v.line(in)
			return v.kind(l), l != ""
		}, true
	case *Obj:
		if f := v.Cls.find("__iter__"); f != nil {
			w := in.Call(in.bind(v, f), nil, nil)
			if o, ok := w.(*Obj); ok && o.Cls.find("__next__") != nil {
				return func() (any, bool) { return in.next(o) }, true
			}
			if w != any(v) {
				return in.tryIter(w)
			}
		}
		if f := v.Cls.find("__getitem__"); f != nil {
			in.Stop()
		}
	}
	return nil, false
}

// next asks an object with __next__, for which StopIteration is the end.
func (in *Interp) next(o *Obj) (v any, ok bool) {
	frames, depth := len(in.frames), in.depth
	defer func() {
		switch r := recover().(type) {
		case nil:
		case *raised:
			if !r.e.Cls.is("StopIteration") {
				panic(r)
			}
			in.frames, in.depth = in.frames[:frames], depth
			v, ok = nil, false
		default:
			panic(r)
		}
	}()
	return in.Call(in.bind(o, o.Cls.find("__next__")), nil, nil), true
}

func (i *Iter) take() (any, bool) {
	if i.next != nil {
		return i.next()
	}
	if len(i.l) == 0 {
		return nil, false
	}
	v := i.l[0]
	i.l = i.l[1:]
	return v, true
}

// all makes a list of it.
func (in *Interp) all(v any) []any {
	v = plain(v)
	switch v := v.(type) {
	case *List:
		return v.L
	case Tuple:
		return v
	}
	var l []any
	next := in.iter(v)
	for x, ok := next(); ok; x, ok = next() {
		in.charge(16)
		if l = append(l, x); len(l) > 2_000_000 {
			in.Raise("MemoryError", "")
		}
	}
	return l
}

func (in *Interp) slice(s *Slice, n int) (from, to, step int) {
	num := func(v any, def int) int {
		if v == nil {
			return def
		}
		x, ok := toInt(v)
		if !ok {
			in.Raise("TypeError", "slice indices must be integers or None or have an __index__ method")
		}
		return int(max(-1<<40, min(x, 1<<40)))
	}
	step = num(s.c, 1)
	if step == 0 {
		in.Raise("ValueError", "slice step cannot be zero")
	}
	lo, hi := 0, n
	if step < 0 {
		lo, hi = -1, n-1
	}
	bound := func(v any, def int) int {
		if v == nil {
			return def
		}
		x := num(v, 0)
		if x < 0 {
			x += n
		}
		return max(lo, min(x, hi))
	}
	if step < 0 {
		return bound(s.a, hi), bound(s.b, lo), step
	}
	return bound(s.a, lo), bound(s.b, hi), step
}

func cut[T any](l []T, from, to, step int) []T {
	if step == 1 {
		return slices.Clone(l[from:max(from, to)])
	}
	r := []T{}
	for i := from; step > 0 && i < to || step < 0 && i > to; i += step {
		r = append(r, l[i])
	}
	return r
}

func (in *Interp) index(o, k any) any {
	at := func(n int, what string) int {
		i, ok := toInt(k)
		if !ok {
			in.Raise("TypeError", "%s indices must be integers%s, not %s", what, map[bool]string{true: " or slices"}[what != "string" && what != "byte"], map[bool]string{true: "'" + typeName(k) + "'", false: typeName(k)}[what == "string"])
		}
		if i < 0 {
			i += int64(n)
		}
		if i < 0 || i >= int64(n) {
			if what == "byte" {
				what = ""
				in.Raise("IndexError", "index out of range")
			}
			in.Raise("IndexError", "%s index out of range", what)
		}
		return int(i)
	}
	s, sliced := k.(*Slice)
	o = plain(o)
	switch o := o.(type) {
	case string:
		if isASCII(o) {
			if sliced {
				from, to, step := in.slice(s, len(o))
				if step == 1 {
					return in.big(o[from:max(from, to)])
				}
				return in.big(string(cut([]byte(o), from, to, step)))
			}
			i := at(len(o), "string")
			return o[i : i+1]
		}
		in.charge(4 * len(o))
		r := []rune(o)
		if sliced {
			from, to, step := in.slice(s, len(r))
			return string(cut(r, from, to, step))
		}
		return string(r[at(len(r), "string")])
	case Bytes:
		if sliced {
			from, to, step := in.slice(s, len(o))
			return Bytes(in.big(string(cut([]byte(o), from, to, step))))
		}
		return int64(o[at(len(o), "byte")])
	case *List:
		if sliced {
			from, to, step := in.slice(s, len(o.L))
			in.charge(16 * (max(0, to-from)/step + 1))
			return &List{cut(o.L, from, to, step)}
		}
		return o.L[at(len(o.L), "list")]
	case Tuple:
		if sliced {
			from, to, step := in.slice(s, len(o))
			return Tuple(cut(o, from, to, step))
		}
		return o[at(len(o), "tuple")]
	case Range:
		if !sliced {
			return o.from + int64(at(int(min(o.len(), 1<<40)), "range object"))*o.step
		}
	case *Dict:
		v, ok := in.get(o, k)
		if ok {
			return v
		}
		if o.Miss != nil {
			v = in.Call(o.Miss, nil, nil)
			in.put(o, k, v)
			return v
		}
		if o.name == "Counter" {
			return int64(0)
		}
		if o.name == "environ" {
			e := in.newErr(in.excs["KeyError"], k)
			in.Within(e, "<frozen os>:685:__getitem__")
			in.throw(e)
		}
		in.throw(in.newErr(in.excs["KeyError"], k))
	case *Obj:
		if f := o.Cls.find("__getitem__"); f != nil {
			return in.Call(in.bind(o, f), []any{k}, nil)
		}
	case *Native: // list[int]
		return o
	}
	in.Raise("TypeError", "'%s' object is not subscriptable", typeName(o))
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (in *Interp) getattr(o any, name string) any {
	v, ok := in.attr(o, name)
	if !ok {
		switch o := o.(type) {
		case *Module:
			hint := ""
			for _, w := range map[bool][]string{false: {"_" + name, name + "s", strings.TrimSuffix(name, "s"), strings.TrimPrefix(name, "_")}}[strings.HasPrefix(name, "_") || in.Missing == nil || attributes[o.Name] == ""] {
				if _, ok := in.attr(o, w); ok && w != name {
					hint = ". Did you mean: '" + w + "'?"
					break
				}
			}
			in.Raise("AttributeError", "module '%s' has no attribute '%s'%s", o.Name, name, hint)
		case *Class:
			in.Raise("AttributeError", "type object '%s' has no attribute '%s'", o.Name, name)
		}
		in.Raise("AttributeError", "'%s' object has no attribute '%s'", typeName(o), name)
	}
	return v
}

func (in *Interp) attr(o any, name string) (any, bool) {
	switch o := o.(type) {
	case *Module:
		if v, ok := o.Get(name); ok {
			return v, true
		}
		if name == "__name__" {
			return o.Name, true
		}
		if l := attributes[o.Name]; l != "" && !strings.Contains(l, " "+name+" ") && !strings.HasPrefix(name, "__") {
			return nil, false
		}
		if m, ok := in.mods[o.Name+"."+name]; ok {
			return m, true
		}
		if in.Missing != nil {
			in.FlushFiles() // what it is asked for may look at them
			return in.Missing(in, o, name)
		}
		return nil, false
	case *Obj:
		if v, ok := o.Attrs[name]; ok {
			return v, true
		}
		if v := o.Cls.find(name); v != nil {
			return in.bind(o, v), true
		}
		switch name {
		case "__class__":
			return o.Cls, true
		case "__dict__":
			d := &Dict{}
			for k, v := range o.Attrs {
				in.put(d, k, v)
			}
			return d, true
		case "with_traceback", "add_note":
			return &Native{name, func(*Call) any { return o }}, true
		case "code":
			if o.Cls.is("SystemExit") {
				return append(slices.Clone(o.Attrs["args"].(Tuple)), nil)[0], true
			}
		case "output", "returncode", "stderr", "stdout", "cmd":
			if o.Cls.is("Exception") {
				return nil, true
			}
		}
	case *Class:
		if v := o.find(name); v != nil {
			if f, ok := v.(*Func); ok && f.wrapKind == "classmethod" {
				return in.bind(o, f), true
			}
			return v, true
		}
		if name == "__name__" || name == "__qualname__" {
			return o.Name, true
		}
	case *Func:
		switch name {
		case "__name__", "__qualname__":
			return o.name, true
		case "__doc__":
			if b := o.body; b != nil && len(b.a) > 0 && b.a[0].k == "expr" && b.a[0].a[0].k == "const" {
				if s, ok := b.a[0].a[0].v.(string); ok {
					return s, true
				}
			}
			return nil, true
		}
	case *Named:
		if i := slices.Index(o.Fields, name); i >= 0 {
			return o.Tuple[i], true
		}
		if o.Name == "ParseResult" && (name == "hostname" || name == "port") {
			u := url.URL{Host: in.Str(o.Tuple[1])}
			if name == "hostname" {
				return u.Hostname(), true
			}
			n, err := strconv.ParseInt(u.Port(), 10, 32)
			if err != nil {
				return nil, true
			}
			return n, true
		}
	case *super:
		self, _ := o.self.(*Obj)
		if self == nil {
			return nil, false
		}
		l := self.Cls.order()
		i := slices.Index(l, o.home)
		for _, c := range l[i+1:] {
			if v, ok := c.attrs[name]; ok {
				return in.bind(self, v), true
			}
		}
		if name == "__init__" {
			return &Native{"__init__", func(c *Call) any {
				if self.Cls.is("BaseException") {
					self.Attrs["args"] = Tuple(c.A)
				}
				return nil
			}}, true
		}
	}
	return in.method(o, name)
}
