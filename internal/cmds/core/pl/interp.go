// Package pl runs Perl 5 programs on a pretend machine: those that people and scripts try one out with, and the bots that
// they leave. Files, processes and the network are those of package unix, so nothing of it reaches the real ones. A program
// is compiled to instructions whose state is all data, because fork has to copy a program in the middle of what it does.
// What the package does not know ends the program as if there were no memory left, and the Host is told what it was.
package pl

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// Interp is a program and all that it has.
type Interp struct {
	Host
	os    *unix.Proc
	file  string // the name of the program
	argv0 string
	globs map[string]*glob
	units map[*fnState][]any // the variables of files

	// what runs
	f      *frame
	frames []*frame
	stack  []any
	marks  []int
	undo   []undo
	m      *found
	done   bool
	nest   int
	flips  []int64
	consts []*cell // texts in the program that a pattern goes through

	// memory and time, see mem.go
	ticks        int
	steps        int64
	used, room   int64
	making, held int64
	charged      int64
	fixed        int64
	kin          bool
	parsed       int
	placed       uint32

	protos  map[string]string // prototypes, by the name of the sub
	imports map[string]bool   // names that came from another package
	over    map[string]map[string]any
	ends    []*code
	inits   []*code
	evals   int
	cache   map[string]*prog
	mach    *machine
	last    *prog // the pattern that matched last

	at, bang, stdout, argv  *glob
	sig                     *hash
	caught                  <-chan struct{}
	out                     *glob // what print writes to
	read                    *glob // what was read last
	errn                    errnum
	name                    string // of the variable that is to get a file handle
	dirty                   map[*file]bool
	files                   map[*file]bool
	stat                    statted
	inPlace                 *inPlace
	begun                   map[int][]string
	rnd                     uint64
	began                   time.Time
	alarm                   *alarm
	idleAt, sweepAt, waits  int
	cached                  int64 // bytes in cache
	calls                   map[string]bool
	told                    *sync.Mutex                // for calls
	reach                   *atomic.Pointer[unix.Proc] // os, for as long as the program runs
	hosts                   map[string]string
	loads                   int
	argvOn, warning, looped bool
	forked, pwent, syms     int
	fname                   string // of the function that runs
	globbing                map[int][]any
}

// Options is how the program is run.
type Options struct {
	Loop, Print, Split bool   // -n, -p, -a
	Sep                string // -F
	Lines              bool   // -l
	Slurp              bool   // -0777
	Paragraph          bool   // -00
	NUL                bool   // -0
	InPlace            bool   // -i
	Backup             string // what -i adds to the name
	Check              bool   // -c
	Modules            []string
	Say                bool // -E
	Switches           bool // -s
}

const inc = "/etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.38.2 /usr/local/share/perl/5.38.2 /usr/lib/x86_64-linux-gnu/perl5/5.38 /usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl-base /usr/lib/x86_64-linux-gnu/perl/5.38 /usr/share/perl/5.38 /usr/local/lib/site_perl"

// New makes the interpreter for a program of that name.
func New(h Host, name string, argv []string) *Interp {
	in := &Interp{
		Host: h, os: unix.New(h.Ctx, h.Sh), file: name, argv0: name, globs: map[string]*glob{}, units: map[*fnState][]any{}, imports: map[string]bool{},
		cache: map[string]*prog{}, dirty: map[*file]bool{}, files: map[*file]bool{}, begun: map[int][]string{}, rnd: h.Seed, began: h.Now(), calls: map[string]bool{}, told: &sync.Mutex{},
	}
	in.at, in.bang, in.stdout, in.argv = in.glob("main::@"), in.glob("main::!"), in.glob("main::STDOUT"), in.glob("main::ARGV")
	in.sig = in.glob("main::SIG").hash()
	in.sig.sig = true
	for _, e := range h.Sh.Environ() {
		if k, v, ok := strings.Cut(e, "="); ok {
			in.charge(len(e) + 140)
			in.environs().put(k, &cell{v: v})
		}
	}
	for _, a := range argv {
		in.charge(len(a) + 56)
		in.argv.array().l = append(in.argv.array().l, &cell{v: a})
	}
	for d := range strings.FieldsSeq(inc) {
		in.glob("main::INC").array().l = append(in.glob("main::INC").array().l, &cell{v: d})
	}
	for k, v := range map[string]any{"/": "\n", `"`: " ", ";": "\x1c", "@": "", "?": int64(0), "$": int64(h.Sh.PID), "]": 5.038002, "^O": "linux", "^T": in.began.Unix(), "^W": int64(0), "^X": "/usr/bin/perl", "^V": "v5.38.2", "^I": nil, "<": int64(h.Sh.User.UID), ">": int64(h.Sh.User.UID), "(": in.gids(), ")": in.gids(), "^S": int64(0), "^H": int64(256), "^R": nil, "^A": "", "^L": "\f", "^F": int64(2), "0": name} {
		in.glob("main::" + k).scalar().v = v
	}
	for i, s := range []string{"STDIN", "STDOUT", "STDERR"} {
		f := in.opened(i, i == 0, i > 0)
		f.std = true
		in.glob("main::" + s).io = f
	}
	in.out = in.stdout
	in.os.Calls = in.reached
	in.reach = &atomic.Pointer[unix.Proc]{}
	in.reach.Store(in.os)
	in.libs()
	return in
}

// environs is %ENV, which the program may have put another in place of with local.
func (in *Interp) environs() *hash { return in.glob("main::ENV").hash() }

func (in *Interp) gids() string {
	g := strconv.Itoa(in.Sh.User.GID)
	return g + " " + g
}

// Run runs the program and gives its exit status.
func (in *Interp) Run(src string, o Options) int {
	defer in.free()
	var prog *proto
	var fn *fnState
	st, how := in.guard(func() {
		p := in.parser(src, in.file, "main")
		fn = p.fn
		p.say, p.state = o.Say, true
		for _, m := range o.Modules {
			p.within(m+";", 0, func() {
				w := "use"
				if r, ok := strings.CutPrefix(p.src, "-"); ok {
					w, p.src = "no", r
				}
				p.use(w)
			})
		}
		if o.Loop {
			in.looped, p.src = true, in.wrapped(src, o)
		}
		prog = p.in.compile(p, p.program())
	})
	if how != ran {
		in.flushAll()
		return st
	}
	in.fixed = 0 // what is left of the source is the instructions, which weigh counts
	if o.Check {
		in.say(in.file + " syntax OK\n")
		return 0
	}
	if o.Lines {
		in.glob(`main::\`).scalar().v = "\n"
	}
	switch rs := in.glob("main::/").scalar(); {
	case o.Slurp:
		rs.v = nil
	case o.Paragraph:
		rs.v = ""
	case o.NUL:
		rs.v = "\x00"
	}
	if a := in.argv.array(); o.Switches { // -name and -name=value before the arguments are variables
		for len(a.l) > 0 {
			k, v, ok := strings.Cut(in.str(a.l[0].v), "=")
			if len(k) < 2 || k[0] != '-' {
				break
			}
			a.l = a.l[1:]
			if k == "--" {
				break
			}
			c := in.glob(qualify(k[1:], "main")).scalar()
			if c.v = int64(1); ok {
				c.v = v
			}
		}
	}
	if o.InPlace {
		in.inPlace = &inPlace{backup: o.Backup}
	}
	st, how = in.guard(func() {
		if len(in.inits) > 0 {
			in.reset()
			for _, c := range in.inits {
				in.call(c, nil, wVoid)
			}
			in.dropFrame()
			in.done = false
		}
		in.enterUnit(prog, fn, wVoid)
		in.run(0)
	})
	return in.end(st, how)
}

// wrapped is the program within the loop that -n and -p mean. It stays on its lines.
func (in *Interp) wrapped(src string, o Options) string {
	var b strings.Builder
	b.WriteString("LINE: while (defined($_ = readline ARGV)) { ")
	if o.Lines {
		b.WriteString("chomp; ")
	}
	if o.Split {
		sep := "' '"
		if s := o.Sep; s != "" {
			if len(s) > 1 && (s[0] == '/' || s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
				sep = s
			} else {
				sep = "\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, `@`, `\@`).Replace(s) + "\""
				if len(s) > 1 {
					sep = "/" + strings.ReplaceAll(s, "/", `\/`) + "/"
				}
			}
		}
		b.WriteString("our @F = split(" + sep + "); ")
	}
	b.WriteString(src)
	b.WriteString(";}")
	if o.Print {
		b.WriteString(" continue { die \"-p destination: $!\\n\" unless print $_; }")
	}
	b.WriteString("\n")
	return b.String()
}

func (in *Interp) parser(src, file, pkg string) *parser {
	in.charge(len(src))
	p := &parser{in: in, src: strings.TrimPrefix(src, "\xef\xbb\xbf"), file: file, first: 1, fn: &fnState{once: true}}
	p.pkg = pkg
	return p
}

// enterUnit begins a file, or the text of an eval.
func (in *Interp) enterUnit(p *proto, fn *fnState, want byte) *frame {
	in.units[fn] = fn.pad
	f := &frame{p: p, want: want, unit: true, pad: fn.pad, pkg: p.pkg}
	if in.f != nil {
		f.args, f.line = in.f.args, in.f.line
	}
	in.enter(f)
	return f
}

// How a program ended.
const (
	ran   = iota // to its end
	left         // by exit or a die
	spent        // for want of memory: what it printed is there, but no END runs
	over         // there is to be nothing more
)

// guard runs f, and says what the program ended with if it did.
func (in *Interp) guard(f func()) (status, how int) {
	defer func() {
		switch e := recover().(type) {
		case nil:
			how = ran
		case leave:
			status, how = e.status, left
		case gone:
			status, how = e.status, over
		default:
			status, how = in.wentWrong(e)
		}
	}()
	f()
	return 0, ran
}

// wentWrong says what went wrong, which may go wrong too: where nobody reads it, or where there is no memory left.
func (in *Interp) wentWrong(e any) (status, how int) {
	defer func() {
		switch x := recover().(type) {
		case nil:
		case gone:
			status, how = x.status, over
		case leave:
			status, how = x.status, left
		case *died, outOfMemory, giveUp:
			status, how = 255, left
		default:
			panic(x)
		}
	}()
	switch e := e.(type) {
	case *syntax:
		return in.wrong(e), left
	case *died:
		return in.fatal(e.v), left
	case giveUp:
		in.missing(e.what)
	case outOfMemory:
	case runtime.Error: // a mistake of this package's
		in.missing(e.Error())
	default:
		panic(e)
	}
	in.noMemory()
	return 1, spent
}

// fatal says what the program died of, and gives the status that comes of it.
func (in *Interp) fatal(v any) int {
	st := int(in.errn)
	in.say(in.safely(v))
	if st == 0 {
		st = int(in.int(in.glob("main::?").scalar().v) >> 8 & 255)
	}
	if st &= 255; st == 0 {
		st = 255
	}
	return st
}

// safely is the text of what somebody died with, whose own way to make it may die in turn.
func (in *Interp) safely(v any) (s string) {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(*died); !ok {
				panic(e)
			}
			s = in.address(v)
		}
	}()
	return in.str(v)
}

// noMemory asks for none.
func (in *Interp) noMemory() {
	const s = "Out of memory in perl:util:safesysmalloc\n"
	in.flushOut()
	if g := in.globs["main::STDERR"]; g == nil || g.io == nil {
		_, _ = in.os.Write(2, []byte(s))
	} else if f := g.io; f.fd >= 0 && !f.closed {
		_ = in.flush(f) && in.send(f, []byte(s))
	}
}

// say writes an error.
func (in *Interp) say(s string) {
	in.flushOut()
	if g := in.globs["main::STDERR"]; g != nil && g.io != nil {
		in.write(g.io, s)
		return
	}
	in.sized(len(s))
	_, _ = in.os.Write(2, []byte(s))
}

// missing tells the Host of what is not here, with the line of the program.
func (in *Interp) missing(what string) {
	if in.Unknown != nil {
		line := 0
		if in.f != nil {
			line = in.f.line
		}
		in.Unknown(fmt.Sprintf("%s, line %d", what, line))
	}
}

// text is the whole message of an error found while reading.
func (e *syntax) text1(file string) string {
	s := e.text
	if !e.whole {
		s = strings.TrimSuffix(s, "\n") + "\nExecution of " + file + " aborted due to compilation errors."
	}
	return s + "\n"
}

func (in *Interp) wrong(e *syntax) int {
	if in.Unknown != nil {
		in.Unknown(e.text) // it may be the program's mistake, or this package's
	}
	in.say(e.text1(in.file))
	if e.code != 0 {
		return e.code
	}
	return 255
}

// end does what is to be done when the program has ended: its END blocks, and what was not written yet.
func (in *Interp) end(st, how int) int {
	if how == over {
		return st
	}
	if how == spent {
		_, _ = in.guard(in.flushAll)
		return st
	}
	q := in.glob("main::?").scalar()
	q.v = int64(st)
	for len(in.ends) > 0 {
		c := in.ends[len(in.ends)-1]
		in.ends = in.ends[:len(in.ends)-1]
		if s, h := in.guard(func() { in.reset(); in.call(c, nil, wVoid) }); h >= spent {
			return s
		} else if h == left {
			q.v = int64(s)
		}
	}
	st = int(in.int(q.v)) & 255
	last, how := in.guard(func() {
		in.reset()
		in.flushAll()
		for f := range in.files {
			if f.pid > 0 {
				in.close(f)
			}
		}
	})
	if how == over {
		return last
	}
	return st
}

// reset leaves whatever the program was in the middle of.
func (in *Interp) reset() {
	in.f, in.frames, in.stack, in.marks, in.undo, in.done, in.nest = nil, nil, nil, nil, nil, false, 0
	in.enter(&frame{p: &proto{file: in.file, pkg: "main"}, pkg: "main", line: 1})
}

// free gives back what the program had.
func (in *Interp) free() {
	if in.alarm != nil {
		in.alarm.stop()
	}
	in.reach.Store(nil)
	in.os.End()
	budget.From(in.os.Ctx).Release(in.charged)
	in.charged, in.room = 0, 0
}

// Names.

func (in *Interp) glob(full string) *glob {
	if g := in.globs[full]; g != nil {
		return g
	}
	i := strings.LastIndex(full, "::")
	if i < 0 {
		full, i = "main::"+full, 4
	}
	in.charge(200 + len(full))
	g := &glob{pkg: full[:i], name: full[i+2:]}
	in.globs[full] = g
	if g.pkg == "main" && g.name != "" {
		if k := magicKind(g.name); k != 0 {
			g.sv = &cell{x: &extra{m: &magic{kind: k, s: g.name}}}
		}
	}
	return g
}

// sub is the sub of that name, which may only be declared, or nil.
func (in *Interp) sub(full string) *code {
	if g := in.globs[full]; g != nil {
		return g.cv
	}
	return nil
}

// declare makes sure that there is a sub of that name to refer to. What it does may come later.
func (in *Interp) declare(full string) *code {
	g := in.glob(full)
	if g.cv == nil {
		in.charge(120)
		g.cv = &code{name: g.name, pkg: g.pkg, forward: true}
	}
	return g.cv
}

func (in *Interp) isPackage(name string) bool {
	return in.globs[name+"::ISA"] != nil || in.sub(name+"::new") != nil || in.globs[name+"::VERSION"] != nil
}

// imported says whether a variable came with a module, so that strict lets it pass.
func (in *Interp) imported(pkg, sigil, name string) bool {
	return in.imports[sigil+pkg+"::"+name]
}

// export makes a variable known in a package.
func (in *Interp) export(pkg, sigil, name string) {
	if sigil == "&" {
		in.imports[pkg+"::"+name] = true
		return
	}
	in.imports[sigil+pkg+"::"+name] = true
}

func (in *Interp) flip() int {
	in.flips = append(in.flips, 0)
	in.charge(8)
	return len(in.flips) - 1
}

func (in *Interp) data(pkg, text string) {
	f := in.memory(text)
	f.lines = 0
	in.glob(pkg + "::DATA").io = f
}

// special takes a BEGIN, an END or one of the like.
func (in *Interp) special(w string, p *parser, f *proto) {
	c := &code{name: w, pkg: p.pkg, p: f, caps: in.captured(f, p.fn.pad)}
	switch w {
	case "BEGIN":
		in.begin(p, func() { in.call(c, nil, wVoid) })
	case "END":
		in.ends = append(in.ends, c)
	default:
		in.inits = append(in.inits, c)
	}
}

// begin runs something while the program is still being read.
func (in *Interp) begin(p *parser, f func()) {
	line, file := p.line(), p.file
	if p.first == 0 {
		file = ""
	}
	in.enter(&frame{p: &proto{file: file, pkg: p.pkg}, line: line, pad: p.fn.pad, pkg: p.pkg})
	n := len(in.frames)
	defer func() {
		if e := recover(); e != nil {
			d, ok := e.(*died)
			if !ok {
				panic(e)
			}
			for len(in.frames) >= n {
				in.dropFrame()
			}
			in.done = false
			at := fmt.Sprintf("BEGIN failed--compilation aborted at %s line %d.", p.file, line)
			if p.first == 0 {
				at = "BEGIN failed--compilation aborted."
			}
			st := int(in.errn) & 255
			if strings.HasPrefix(in.safely(d.v), "Can't locate ") {
				st = 2
			}
			panic(&syntax{text: strings.TrimSuffix(in.safely(d.v), "\n") + "\n" + at, whole: true, code: st})
		}
	}()
	f()
	in.dropFrame()
	in.done = false
}

// now gives what an expression in a use is, while the program is being read.
func (in *Interp) now(p *parser, x *node) (l []any) {
	outer := p.fn
	p.fn = &fnState{outer: outer}
	// what the expression names has been found already, for the sub outside
	f := &fnState{outer: outer, n: outer.n}
	q, pr := *p, p.pragmas
	q.fn = f
	c := in.compile(&q, &node{k: "block", v: &pr, a: []*node{x}, line: x.line})
	p.fn = outer
	in.begin(p, func() {
		g := &frame{p: c, want: wList, line: p.line(), pad: outer.pad, nested: true, pkg: p.pkg}
		if len(g.pad) < outer.n { // a sub that is not running
			g.pad = make([]any, outer.n)
		}
		in.nested(func() { in.enter(g) })
		l = in.taken(in.f.sp)
	})
	for i, v := range l {
		l[i] = in.plain(v)
	}
	return l
}

// Packages.

// isa says whether a package is another one or inherits from it.
func (in *Interp) isa(pkg, of string) bool {
	return in.search(pkg, 0, func(p string) bool { return p == of })
}

// search goes through a package and those that it inherits from until f says yes.
func (in *Interp) search(pkg string, depth int, f func(pkg string) bool) bool {
	if in.step(1); f(pkg) {
		return true
	}
	if depth > 100 {
		in.die("Recursive inheritance detected in package '" + pkg + "'")
	}
	if g := in.globs[pkg+"::ISA"]; g != nil && g.av != nil {
		for _, c := range g.av.l {
			if c != nil && in.search(in.str(in.get(c)), depth+1, f) {
				return true
			}
		}
	}
	return false
}

// method is the sub that a method call on a package means, or nil.
func (in *Interp) method(pkg, name string) (c *code) {
	look := func(p string) bool {
		if g := in.globs[p+"::"+name]; g != nil && g.cv != nil && !g.cv.forward {
			c = g.cv
		}
		return c != nil
	}
	if !in.search(pkg, 0, look) {
		look("UNIVERSAL")
	}
	return c
}

func opMethod(in *Interp, i *ins) {
	m := in.marks[len(in.marks)-1]
	inv := in.plain(in.stack[m])
	in.stack[m] = inv
	name, pkg := i.s, ""
	if i.a == 1 {
		switch v := in.plain(in.stack[m-1]).(type) {
		case *code:
			in.callOn(v, i, false, 1)
			return
		default:
			name = in.str(v)
		}
	}
	if pkg = blessed(inv); pkg == "" {
		switch v := inv.(type) {
		case nil:
			in.die("Can't call method \"" + name + "\" on an undefined value")
		case *glob:
			pkg = "IO::File"
			in.require("IO/File.pm")
		case globVal:
			pkg = "IO::File"
			in.require("IO/File.pm")
			in.stack[m] = v.g
		case *regex:
			pkg = "Regexp"
		default:
			if isRef(inv) {
				in.die("Can't call method \"" + name + "\" on unblessed reference")
			}
			if pkg = in.str(inv); pkg == "" {
				in.die("Can't call method \"" + name + "\" without a package or object reference")
			}
			if g := in.globs[qualify(pkg, i.x.(string))]; g != nil && g.io != nil && !in.isPackage(pkg) {
				pkg = "IO::File"
				in.require("IO/File.pm")
				in.stack[m] = g
			}
			pkg = strings.TrimPrefix(pkg, "main::")
		}
	}
	from := pkg
	var c *code
	if r, ok := strings.CutPrefix(name, "SUPER::"); ok {
		name = r
		in.search(i.x.(string), 0, func(p string) bool {
			if g := in.globs[p+"::"+name]; g != nil && g.cv != nil && !g.cv.forward && p != i.x.(string) {
				c = g.cv
			}
			return c != nil
		})
		if c == nil {
			c = in.method("UNIVERSAL", name)
		}
	} else if at := strings.LastIndex(name, "::"); at > 0 {
		from, name = name[:at], name[at+2:]
		c = in.method(from, name)
	} else {
		c = in.method(pkg, name)
	}
	if c == nil && (name == "import" || name == "unimport") {
		c = &code{native: func(*Interp, []any, byte) any { return lst{} }}
	}
	if c == nil {
		c = in.autoload(from + "::" + name)
	}
	if c == nil {
		s := "Can't locate object method \"" + name + "\" via package \"" + from + "\""
		if !in.known(from) {
			s += " (perhaps you forgot to load \"" + from + "\"?)"
		}
		in.die(s)
	}
	in.callOn(c, i, false, i.a)
}

// known says whether anything has been put into a package.
func (in *Interp) known(pkg string) bool {
	for name := range in.globs {
		if strings.HasPrefix(name, pkg+"::") {
			return true
		}
	}
	return false
}

// overload has what overload.pm was told do the first of some operations that a package has. If it has none of them, ok
// is false.
func (in *Interp) overload(v any, ops ...string) (r any, ok bool) {
	pkg := blessed(v)
	if pkg == "" {
		return nil, false
	}
	for _, o := range ops {
		if c := in.overloaded(pkg, o); c != nil {
			return in.scalarOf(c, v, nil, ""), true
		}
	}
	return nil, false
}

func (in *Interp) overloaded(pkg, op string) (c *code) {
	in.search(pkg, 0, func(p string) bool {
		switch f := in.over[p][op].(type) {
		case *code:
			c = f
		case string:
			c = in.method(pkg, f)
		}
		return c != nil
	})
	return c
}

func (in *Interp) overBin(op string, a, b any) (any, bool) {
	a, b = in.plain(a), in.plain(b)
	try := func(op string) (any, bool) {
		if p := blessed(a); p != "" {
			if c := in.overloaded(p, op); c != nil {
				return in.scalarOf(c, a, b, ""), true
			}
		}
		if p := blessed(b); p != "" {
			if c := in.overloaded(p, op); c != nil {
				return in.scalarOf(c, b, a, int64(1)), true
			}
		}
		return nil, false
	}
	if r, ok := try(op); ok {
		return r, true
	}
	if by := map[string]string{"==": "<=>", "!=": "<=>", "<": "<=>", ">": "<=>", "<=": "<=>", ">=": "<=>", "eq": "cmp", "ne": "cmp", "lt": "cmp", "gt": "cmp", "le": "cmp", "ge": "cmp"}[op]; by != "" {
		if r, ok := try(by); ok {
			n := in.int(r)
			switch op {
			case "==", "eq":
				return boolean(n == 0), true
			case "!=", "ne":
				return boolean(n != 0), true
			case "<", "lt":
				return boolean(n < 0), true
			case ">", "gt":
				return boolean(n > 0), true
			case "<=", "le":
				return boolean(n <= 0), true
			}
			return boolean(n >= 0), true
		}
	}
	return nil, false
}

// opEvalText runs a text.
func opEvalText(in *Interp, i *ins) {
	src := in.str(in.pop())
	pl := i.x.(*place)
	in.evals++
	file := "(eval " + strconv.Itoa(in.evals) + ")"
	if in.Code != nil {
		in.Code(src)
	}
	want := in.want(i.b)
	p := in.parser(src, file, pl.pkg)
	p.pragmas, p.scope = pl.pragmas, pl.scope
	p.fn.outer = pl.fn
	var prog *proto
	in.parsed = min(in.parsed, maxNodes*3/4)
	before, fixed := in.parsed, in.fixed
	depth := len(in.frames)
	msg := in.trying(func() {
		n := p.program()
		at := in.compiler(p, n)
		at.put(opEval).b = int(wDyn)
		at.block(n, wDyn)
		at.put(opEvalEnd)
		at.p.ins[0].a = at.at()
		at.put(opRet)
		at.p.n, at.p.caps = p.fn.n, p.fn.caps
		at.weighed(p)
		p.fn.closed = true // evals in it run in more than one process, if it forks
		prog = at.p
	})
	in.parsed = before + (in.parsed-before)/8 // most of it is garbage when the eval has ended
	in.fixed = fixed                          // and weigh counts what is not
	if msg != nil {
		for len(in.frames) > depth {
			in.dropFrame()
			in.done = false
		}
		in.set(in.at.scalar(), msg)
		in.give(lst{}, want)
		return
	}
	for k, c := range in.captured(prog, in.f.pad) {
		p.fn.pad[prog.caps[k].to] = c
	}
	keep := len(p.fn.pad) > len(prog.caps) // subs in it may take what it declares
	f := in.enterUnit(prog, p.fn, want)
	if !keep {
		delete(in.units, p.fn)
	}
	f.unit = true
	if in.loads++; in.loads > 64 { // the variables of earlier ones: subs have those that they took
		in.loads = 0
		for u := range in.units {
			if u.outer != nil && u != p.fn {
				delete(in.units, u)
			}
		}
	}
}

// trying is for reading a text: it gives the message of an error in it, or nil.
func (in *Interp) trying(f func()) (msg any) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case *syntax:
			if in.Unknown != nil {
				in.Unknown(e.text)
			}
			msg = strings.TrimSuffix(e.text, "\n") + "\n"
		case *died:
			msg = e.v
		default:
			panic(e)
		}
	}()
	f()
	return nil
}
