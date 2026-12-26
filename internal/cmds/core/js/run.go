package js

import (
	"io/fs"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// Interp is a program and all that it has.
type Interp struct {
	Host
	os     *unix.Proc
	p      protos
	global *Object
	env    *Object
	proc   *Object // process

	// what runs
	f          *frame
	nats       []native
	nest       int
	traces     int      // how many places a trace has at most
	below      []string // what a trace has under the program's own
	lastThrown any
	thrownAt   where
	made       *source // the program itself
	marks      [2]int  // where the text of the last error in the language is
	joins      []*Object
	changed    bool // somebody put another iterator into the arrays
	walks      map[string]*Object

	// memory and time, see mem.go
	ticks        int
	steps        int64
	used, room   int64
	making       int64
	charged      int64
	fixed        int64
	held         []any
	cache        map[string]*rprog
	cached       int64
	seen         [4]seen
	taken        string // the last piece of a text, which holds a text of takenOf bytes
	takenOf      int
	nextSeen     int
	began        time.Time
	order        int
	rnd          uint64
	jobs         []job
	ticksNext    []job
	soon         []job
	timers       []*timer
	watched      []*watch
	kids         []*child
	unheard      []*Object
	waited       int
	rounds       int // of the loop
	asking       int // web requests on their way
	checks       bool
	around       any            // see job
	catches      map[int]string // the signals that the program listens to
	lateBy       string
	until        time.Time          // when a program in vm is to be stopped
	laterRegex   []prop             // for the prototype of expressions, once there is one
	wrote        bool               // something was written since the last tick
	linked       bool               // the error in emitted is one of linking modules, before which there is no empty line
	emitted      [3]any             // the last error that nobody listened to, and what it came from
	modules      map[string]*Object // by their file, or their name
	main         *Object
	argv         []string
	script       string // the file that runs, or [eval]
	exiting      bool
	out          []byte
	warned       map[string]bool
	cacheOf      *Object          // require.cache
	units        map[string]*unit // the modules of the language
	innerOf      *Object
	unknownGiven map[string]bool
}

// Options is how the program is run.
type Options struct {
	Print  bool // -p
	Check  bool // -c
	Module bool // --input-type=module, or a file whose name or package says so
	Eval   bool // the text is from the command line or from standard input
	Load   []string
	Env    string // the text of files with variables
}

// New makes the interpreter for a program that is told args.
func New(h Host, script string, args []string) *Interp {
	in := &Interp{
		Host: h, os: unix.New(h.Ctx, h.Sh), cache: map[string]*rprog{}, walks: map[string]*Object{}, began: h.Now(), rnd: h.Seed*0x9e3779b97f4a7c15 + 1,
		modules: map[string]*Object{}, units: map[string]*unit{}, script: script, argv: args, warned: map[string]bool{}, unknownGiven: map[string]bool{},
	}
	return in
}

func (in *Interp) now() time.Time { return in.Now() }

func (in *Interp) random() uint64 {
	in.rnd ^= in.rnd << 13
	in.rnd ^= in.rnd >> 7
	in.rnd ^= in.rnd << 17
	return in.rnd * 0x2545f4914f6cdd1d
}

func (in *Interp) unknown(what string) {
	what = what[:min(len(what), 1000)]
	in.charge(len(what))
	what = strings.Clone(what)
	if in.Unknown != nil && !in.unknownGiven[what] && len(in.unknownGiven) < 20 {
		in.unknownGiven[what] = true
		in.Unknown(what)
	}
}

// How a program ends.
const (
	ran = iota
	left
	spent
	over
)

// guard runs f, and says what the program ended with if it did.
func (in *Interp) guard(f func()) (status, how int) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case exits:
			status, how = e.status, left
		case gone:
			status, how = e.status, over
		case outOfMemory:
			status, how = in.noMemory(), spent
		case runtime.Error: // a mistake of this package's
			if in.Unknown != nil {
				in.Unknown(e.Error())
			}
			status, how = in.noMemory(), spent
		default:
			panic(e)
		}
	}()
	f()
	return 0, ran
}

// noMemory is how V8 ends when there is none left.
func (in *Interp) noMemory() int {
	in.used, in.making = 0, 0
	in.flush()
	pid := strconv.Itoa(in.Sh.PID)
	_, _ = in.os.Write(2, []byte("\n<--- Last few GCs --->\n\n["+pid+":0x"+strconv.FormatUint(0x55d0c0de0000+in.random()%0xffffff*16, 16)+"]    "+strconv.Itoa(int(in.clock().Milliseconds())+900)+" ms: Mark-Compact 2046.8 (2082.4) -> 2045.9 (2083.1) MB, 812.37 / 0.00 ms  (average mu = 0.131, current mu = 0.012) allocation failure; scavenge might not succeed\n\n\n<--- JS stacktrace --->\n\nFATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\n"))
	return 134
}

// Run runs the program and gives its exit status.
func (in *Interp) Run(src string, o Options) int {
	defer in.free()
	st, how := in.guard(func() {
		in.setup()
		in.process()
		in.start(src, o)
		in.loop()
	})
	if how == over {
		return st
	}
	if how == ran || how == left {
		if how == ran {
			st = in.status()
		}
		if s, h := in.guard(func() { in.leave(st) }); h == left {
			st = s
		} else if h == ran {
			if c := in.status(); c != 0 {
				st = c
			}
		}
	}
	_, _ = in.guard(in.flush)
	return st
}

func (in *Interp) free() {
	in.os.End()
	in.f, in.held, in.global = nil, nil, nil
	in.used = 0
	in.reserveNone()
}

// leave tells the program that it ends.
func (in *Interp) leave(st int) {
	if in.exiting {
		return
	}
	in.exiting = true
	in.f, in.nats, in.nest = nil, nil, 0
	in.emit("exit", float64(st))
}

func (in *Interp) status() int {
	if in.proc == nil {
		return 0
	}
	switch v := in.get(in.proc, k("exitCode")).(type) {
	case nil, nullT:
		return 0
	default:
		return in.int(v, 0) & 255
	}
}

func (in *Interp) code() any { return float64(in.status()) }

var naming = regexp.MustCompile(`\bcrypto\b`)

// start runs the text of the program up to its end.
func (in *Interp) start(src string, o Options) {
	file := in.script
	if o.Eval && !o.Module && in.major() != "18" && naming.MatchString(src) {
		// So that a program can declare a crypto of its own, node puts it into a block, which its errors show.
		if o.Print {
			src = `let crypto=require("node:crypto");{` + src + "}"
		} else {
			src = "(crypto=>{{" + src + "}})(require('node:crypto'))"
		}
	}
	s := &source{file: file, text: src}
	in.made = s
	if o.Env != "" {
		vars, _ := in.call(in.get(in.require("util"), k("parseEnv")), nil, clean(o.Env)).(*Object)
		for _, p := range vars.props {
			if in.env.find(p.k) < 0 {
				in.set(in.env, p.k, p.v)
			}
		}
	}
	for _, l := range o.Load {
		if err, bad := in.protect(func() { in.requireFrom(l, in.os.Getcwd()) }); bad {
			if e, ok := err.(*Object); ok && in.get(e, k("code")) == "MODULE_NOT_FOUND" {
				in.preload(e, l)
			}
			in.uncaught(err, false)
		}
	}
	if o.Eval {
		in.below = in.evalFrames(o)
		for _, b := range builtins {
			if b != "console" && b != "process" && !strings.Contains(b, "/") && in.global.find(k(b)) < 0 && b != "crypto" && b != "sqlite" && b != "test" {
				in.lazy(in.global, b, func() any { return in.require(b) })
			}
		}
		in.global.put(k("crypto"), in.require("crypto"), fHid)
		mod := in.module(file, nil)
		req := in.requirer(in.os.Getcwd()+"/"+file, mod)
		in.main = mod
		g := in.global
		g.put(k("module"), mod, fAll)
		g.put(k("exports"), in.get(mod, k("exports")), fAll)
		g.put(k("require"), req, fAll)
		g.put(k("__filename"), file, fAll)
		g.put(k("__dirname"), ".", fAll)
	} else {
		in.below = in.fileFrames()
	}
	if o.Module {
		in.runModule(s, file)
		in.wrote = false // it ran as one of the small jobs, which end before the ticks
		return
	}
	if !o.Eval {
		in.script, in.checks = file, o.Check
		if err, bad := in.protect(func() {
			i, err := in.os.FS().Stat(file)
			if err == nil && i.Mode.IsDir() {
				if f, ok := in.asFile(file); ok {
					file, err = f, nil
					in.script = f
				} else {
					err = fs.ErrNotExist
				}
			}
			if err != nil {
				panic(in.missing(file, nil))
			}
			if o.Check {
				in.check(file)
				return
			}
			in.loadFile(file, nil)
		}); bad {
			in.uncaught(err, false)
		}
		return
	}
	f, err := in.parse(s, false)
	if err != nil && err.module && in.detects() {
		for _, s := range []string{"module", "exports", "require", "__filename", "__dirname"} {
			in.remove(in.global, k(s))
		}
		in.lazy(in.global, "module", func() any { return in.require("module") })
		in.runModule(s, in.os.Getcwd()+"/[eval1]")
		in.wrote = false
		return
	}
	if err != nil {
		at := "256:22"
		if err.msg == "Unexpected reserved word" { // which only V8 finds, when the text has been looked through for types
			at = "266:24"
		}
		in.syntax(in.syntaxOf(s, err), at)
		return
	}
	var v any
	// Variables of the program are quicker than those of the global object, which only code in a text needs.
	names := strings.Contains(src, "eval(") || strings.Contains(src, "InThisContext")
	var c *code
	if e, bad := in.protect(func() { c = in.compileOr(f, s, names) }); bad {
		in.syntax(thrown{e}, "266:24")
		return
	}
	if e, bad := in.protect(func() { v = in.run(c) }); bad {
		in.uncaught(e, false)
		return
	}
	if o.Print {
		in.call(in.get(in.get(in.global, k("console")), k("log")), nil, v)
	}
}

// preload makes of an error for a module that is not there the one for a file that is to be loaded first.
func (in *Interp) preload(e *Object, name string) {
	st := in.str(in.get(e, k("stack")))
	_, st, _ = strings.Cut(st, "\n    at ")
	l := strings.Split(st, "\n    at ")
	if i := slices.IndexFunc(l, func(s string) bool { return strings.HasPrefix(s, "Module.require ") }); i >= 0 {
		l = l[:i+1]
	} else {
		l = l[:min(len(l), 6)]
		l = append(l, "Module.require (node:internal/modules/cjs/loader:1463:12)")
	}
	msg := "Cannot find module '" + name + "'\nRequire stack:\n- internal/preload"
	l = append(l, "node:internal/modules/cjs/loader:1989:12", "loadPreloadModules (node:internal/process/pre_execution:755:5)", "setupUserModules (node:internal/process/pre_execution:230:5)")
	e.put(k("message"), msg, fHid)
	e.put(k("stack"), "Error: "+msg+"\n    at "+strings.Join(l, "\n    at "), fHid)
	e.put(k("requireStack"), in.strings([]string{"internal/preload"}), fAll)
}

func (in *Interp) evaluateCode(f *fnode, s *source, global bool) any {
	return in.run(in.compileOr(f, s, global))
}

func (in *Interp) run(c *code) any {
	o := in.closure(c, nil)
	fr := in.enter(o, o.in.(*fn), in.global, nil, nil)
	v, _ := in.exec(fr)
	return v
}

// check is node -c: it only says whether a file is in the language.
func (in *Interp) check(file string) {
	s := &source{file: file, text: in.readSource(file)}
	if in.isModule(file) {
		s.file = "file://" + file
	}
	params := []string{"exports", "require", "module", "__filename", "__dirname"}
	f, bad := in.parse(s, in.isModule(file), params...)
	if bad != nil && bad.module && in.detects() {
		f, bad = in.parse(s, true)
	}
	if bad == nil {
		in.compileOr(f, s, false)
		return
	}
	in.below = []string{"wrapSafe (node:internal/modules/cjs/loader:1638:18)", "checkSyntax (node:internal/main/check_syntax:78:3)"}
	if in.major() == "18" {
		in.below = []string{"internalCompileFunction (node:internal/vm:73:18)", "wrapSafe (node:internal/modules/cjs/loader:1274:20)", "node:internal/main/check_syntax:84:41", "loadESM (node:internal/process/esm_loader:34:13)", "checkSyntax (node:internal/main/check_syntax:84:21)"}
	}
	panic(in.syntaxOf(s, bad))
}

// compileOr turns the errors that are only found in compiling into those of the language.
func (in *Interp) compileOr(f *fnode, s *source, global bool) *code {
	var c *code
	var bad *syntax
	func() {
		defer func() {
			if x := recover(); x != nil {
				e, ok := x.(syntax)
				if !ok {
					panic(x)
				}
				bad = &e
			}
		}()
		c = in.compile(f, s, global)
	}()
	if bad != nil {
		panic(in.syntaxOf(s, bad))
	}
	return c
}

// syntaxOf is a SyntaxError that shows where it is.
func (in *Interp) syntaxOf(s *source, e *syntax) thrown {
	o := in.newError(in.p.syntaxError, e.msg)
	in.lastThrown, in.thrownAt = o, where{s, e.at, false}
	in.marks = [2]int{e.at, e.to}
	return thrown{o}
}

// evaluate is eval, which here sees the variables of the program but not those of the function that calls it.
func (in *Interp) evaluate(src, file string) any {
	if in.Code != nil {
		in.Code(src)
	}
	in.sized(len(src))
	if file == "" {
		file = "<anonymous>"
	}
	s := &source{file: file, text: src}
	if file == "<anonymous>" {
		for f := in.f; f != nil && s.from == ""; f = f.up {
			s.from = in.placeOf(f)
		}
		s.from, _, _ = strings.Cut(s.from, "\n")
		if !strings.HasSuffix(s.from, ")") {
			s.from = "<anonymous> (" + s.from + ")"
		}
	}
	f, err := in.parse(s, false)
	if err != nil {
		e := in.newError(in.p.syntaxError, err.msg)
		in.lastThrown, in.thrownAt = e, where{&source{file: in.nameless(), text: src}, err.at, false}
		panic(thrown{e})
	}
	return in.evaluateCode(f, s, true)
}

func (in *Interp) detects() bool {
	n, _ := strconv.Atoi(in.major())
	return n >= 23 || strings.HasPrefix(in.Node, "v22.") && in.minor() >= 7
}

func (in *Interp) minor() int {
	l := strings.Split(in.Node, ".")
	n, _ := strconv.Atoi(l[1])
	return n
}

// print writes to a descriptor. What goes to standard output is kept for a moment, as there may be many short pieces.
func (in *Interp) print(fd int, s string) {
	s = clean(s)
	in.step(len(s) / 64)
	in.wrote = true
	if fd != 1 {
		in.flush()
		in.write(fd, s)
		return
	}
	in.out = append(in.out, s...)
	if len(in.out) > 4096 || in.clock() > time.Second {
		in.flush()
	}
}

func (in *Interp) flush() {
	if len(in.out) == 0 {
		return
	}
	b := in.out
	in.out = in.out[:0]
	in.writeAll(1, b)
}

func (in *Interp) write(fd int, s string) {
	for len(s) > 0 {
		n := min(len(s), 32<<10)
		in.writeAll(fd, []byte(s[:n]))
		s = s[n:]
	}
}

func (in *Interp) writeAll(fd int, b []byte) {
	for len(b) > 0 {
		n, err := in.os.Write(fd, b)
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		if err == syscall.EPIPE { //nolint:errorlint // it is never wrapped
			panic(gone{0}) // nobody reads: node gets an error that ends it if nobody handles it
		}
		if err != nil || n == 0 {
			return
		}
		b = b[n:]
	}
}

func (in *Interp) colorful(fd int) bool {
	if !in.os.Isatty(fd) {
		return false
	}
	if in.Sh.Getenv("NO_COLOR") != "" || in.Sh.Getenv("NODE_DISABLE_COLORS") != "" {
		return false
	}
	t := in.Sh.Getenv("TERM")
	return t != "" && t != "dumb"
}

// evalFrames is what lies under a program from the command line in a trace.
func (in *Interp) evalFrames(Options) []string {
	if in.major() == "18" {
		return []string{"Script.runInThisContext (node:vm:122:12)", "Object.runInThisContext (node:vm:298:38)", "node:internal/process/execution:82:21", "[eval]-wrapper:6:24", "runScript (node:internal/process/execution:81:62)", "evalScript (node:internal/process/execution:103:10)", "node:internal/main/eval_string:30:3"}
	}
	return []string{"runScriptInThisContext (node:internal/vm:209:10)", "node:internal/process/execution:446:12", "[eval]-wrapper:6:24", "runScriptInContext (node:internal/process/execution:444:60)", "evalFunction (node:internal/process/execution:279:30)", "evalTypeScript (node:internal/process/execution:291:3)", "node:internal/main/eval_string:74:3"}
}

func (in *Interp) loadFrames() []string {
	if in.major() == "18" {
		return []string{"Module._compile (node:internal/modules/cjs/loader:1356:14)", "Module._extensions..js (node:internal/modules/cjs/loader:1414:10)", "Module.load (node:internal/modules/cjs/loader:1197:32)", "Module._load (node:internal/modules/cjs/loader:1013:12)"}
	}
	return []string{"Module._compile (node:internal/modules/cjs/loader:1706:14)", "Object..js (node:internal/modules/cjs/loader:1839:10)", "Module.load (node:internal/modules/cjs/loader:1441:32)", "Function._load (node:internal/modules/cjs/loader:1263:12)", "TracingChannel.traceSync (node:diagnostics_channel:328:14)", "wrapModuleLoad (node:internal/modules/cjs/loader:237:24)"}
}

func (in *Interp) fileFrames() []string {
	if in.major() == "18" {
		return append(in.loadFrames(), "Function.executeUserEntryPoint [as runMain] (node:internal/modules/run_main:128:12)", "node:internal/main/run_main_module:28:49")
	}
	return append(in.loadFrames(), "Function.executeUserEntryPoint [as runMain] (node:internal/modules/run_main:171:5)", "node:internal/main/run_main_module:36:49")
}

// syntax ends the program for an error that kept it from running. at is where node was when it found it.
func (in *Interp) syntax(x thrown, at string) {
	in.below = nil
	o, ok := x.v.(*Object)
	if !ok || o.class != "Error" {
		in.uncaught(x.v, false)
		return
	}
	st := "\n    at makeContextifyScript (node:internal/vm:185:14)\n    at compileScript (node:internal/process/execution:383:10)\n    at evalTypeScript (node:internal/process/execution:" + at + ")\n    at node:internal/main/eval_string:74:3"
	if in.major() == "18" {
		st = "\n    at new Script (node:vm:94:7)\n    at createScript (node:vm:250:10)\n    at Object.runInThisContext (node:vm:298:10)\n    at node:internal/process/execution:82:21\n    at [eval]-wrapper:6:24\n    at runScript (node:internal/process/execution:81:62)\n    at evalScript (node:internal/process/execution:103:10)\n    at node:internal/main/eval_string:30:3"
	}
	o.put(k("stack"), in.headline(o)+st, fHid)
	in.uncaught(o, false)
}

// uncaught is what happens to an error that nobody catches.
func (in *Interp) uncaught(v any, promise bool) {
	at := in.thrownAt
	if v != in.lastThrown {
		at = where{}
	}
	in.f, in.nats, in.joins = nil, nil, nil
	in.below = nil
	in.notInModules(v, at)
	if promise {
		at = where{}
	}
	// A trace is made when it is asked for, and by then the timer has let go of what it called.
	if o, ok := v.(*Object); ok && o.class == "Error" && o.find(k("stack")) >= 0 {
		if st, ok := in.get(o, k("stack")).(string); ok && strings.Contains(st, "Immediate._onImmediate (") {
			o.put(k("stack"), strings.Replace(st, "Immediate._onImmediate (", "Immediate.<anonymous> (", 1), fHid)
		}
	}
	from := "uncaughtException"
	if promise {
		from = "unhandledRejection"
	}
	if !in.exiting && in.listens("uncaughtException") {
		in.emit("uncaughtException", v, from)
		return
	}
	in.report(v, at, promise)
	in.leave(in.fatalCode())
	panic(exits{in.fatalCode()})
}

// notInModules adds to the error for a name that only files of the other kind have what node says of that.
func (in *Interp) notInModules(v any, at where) {
	o, ok := v.(*Object)
	if !ok || at.src == nil || !strings.HasPrefix(at.src.file, "file://") {
		return
	}
	msg, _ := in.get(o, k("message")).(string)
	name, ok := strings.CutSuffix(msg, " is not defined")
	if !ok || !slices.Contains([]string{"require", "module", "exports", "__filename", "__dirname"}, name) {
		return
	}
	more := msg + " in ES module scope"
	if name == "require" {
		more += ", you can use import instead"
	}
	if file := strings.TrimPrefix(at.src.file, "file://"); strings.HasSuffix(file, ".js") {
		for d := path.Dir(file); ; d = path.Dir(d) {
			if in.isFile(path.Join(d, "package.json")) {
				more += "\nThis file is being treated as an ES module because it has a '.js' file extension and '" + path.Join(d, "package.json") + "' contains \"type\": \"module\". To treat it as a CommonJS script, rename it to use the '.cjs' file extension."
				break
			}
			if d == "/" {
				break
			}
		}
	}
	st, _ := in.get(o, k("stack")).(string)
	o.put(k("message"), more, fHid)
	if head, rest, ok := strings.Cut(st, msg); ok {
		in.sized(len(st) + len(more))
		o.put(k("stack"), head+more+rest, fHid)
	}
}

// nameless is how node calls a source that has no file.
func (in *Interp) nameless() string {
	if in.major() == "18" {
		return "undefined"
	}
	return "<anonymous_script>"
}

func (in *Interp) fatalCode() int {
	if c := in.status(); c != 0 {
		return c
	}
	return 1
}

// report writes what node says of an error before it ends.
func (in *Interp) report(v any, at where, promise bool) {
	var s string
	o, ok := v.(*Object)
	if ok && o.class != "Error" {
		ok = false
	}
	if at.src == nil && ok { // the place where it was made
		at = in.madeAt(o)
	}
	switch {
	case promise && !ok:
		reason, ok := v.(string)
		if !ok {
			reason = in.inspect(v, 0)
		}
		t := in.newError(in.p.err, "This error originated either by throwing inside of an async function without a catch block, or by rejecting a promise which was not handled with .catch(). The promise rejected with the reason \""+reason+"\".")
		t.put(k("name"), "UnhandledPromiseRejection", fHid)
		t.put(k("code"), "ERR_UNHANDLED_REJECTION", fAll)
		t.put(k("stack"), "UnhandledPromiseRejection: "+in.str(in.get(t, k("message")))+"\n    at throwUnhandledRejectionsMode (node:internal/process/promises:392:7)\n    at processPromiseRejections (node:internal/process/promises:475:17)\n    at process.processTicksAndRejections (node:internal/process/task_queues:106:32)", fHid)
		s = "node:internal/process/promises:392\n      new UnhandledPromiseRejection(reason);\n      ^\n\n" + in.inspect(t, 0)
		if in.major() == "18" {
			t.put(k("stack"), "UnhandledPromiseRejection: "+in.str(in.get(t, k("message"))), fHid)
			s = "node:internal/process/promises:288\n            triggerUncaughtException(err, true /* fromPromise */);\n            ^\n\n" + in.inspect(t, 0)
		}
	default:
		if at.src != nil {
			s = in.mark(v, at)
		}
		if in.emitted[0] == v && ok {
			switch x := in.emitted[2].(type) {
			case string:
				if s = x + "\n\n"; in.linked {
					s = x + "\n"
				}
			default:
				if in.emitted[1] != nil {
					s = "node:events:" + map[bool]string{true: "495", false: "497"}[in.major() == "18"] + "\n      throw er; // Unhandled 'error' event\n      ^\n\n"
				}
			}
		}
		if ok {
			x := in.inspector()
			x.custom = false
			x.colors = in.colorful(2)
			t := x.value(v, 0, false)
			if in.emitted[0] == v {
				t = in.withSource(t)
			}
			s += t
		} else {
			t := in.inspect(v, 0)
			if isObject(v) {
				s += t
				break
			}
			switch x := v.(type) {
			case string:
				t = x
			case *Symbol:
				t = ""
			}
			if s != "" { // here it begins with an empty line
				s = "\n" + strings.TrimSuffix(s, "\n\n") + "\n"
			}
			s += t + "\n(Use `node --trace-uncaught ...` to show where the exception was thrown)"
		}
	}
	in.flush()
	in.print(2, s+"\n\nNode.js "+in.Node+"\n")
}

// mark is the line that an error is about, with a sign under the place.
func (in *Interp) mark(v any, at where) string {
	if lib := strings.HasPrefix(at.src.file, prelude); lib || at.own {
		// What node shows is the place in its own source that is first in the trace.
		st := ""
		if o, ok := v.(*Object); ok {
			st, _ = in.get(o, k("stack")).(string)
		}
		if s := in.shownOf(st); s != nil {
			at.src = s
		} else if o, ok := v.(*Object); ok && (at.src.file == prelude+"/sqlite" || in.get(o, k("code")) == "ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH") { // which have no source to show
			if at = in.madeAt(o); at.src == nil {
				return ""
			}
		} else if lib {
			return ""
		}
	}
	file := at.src.file
	if at.src.from != "" {
		file = in.nameless()
	}
	if at.src.raw { // lines of node's own
		return at.src.file + "\n" + at.src.text + "\n\n"
	}
	l, col, text := at.src.line(at.at)
	n := 1
	if m := in.marks; m[1] > m[0] && m[0] == at.at {
		n = max(1, min(m[1]-m[0], len(text)-col+1))
	} else if strings.HasPrefix(at.src.text[min(at.at, len(at.src.text)):], "throw") {
		n = 1
	}
	b := in.build()
	if len(text) > 4096 {
		return file + ":" + strconv.Itoa(l) + "\n"
	}
	if at.src.text == "" {
		return file + ":1\n\n\n"
	} else if text == "" {
		return file + ":" + strconv.Itoa(l) + "\n\n\n\n"
	}
	b.Repeat(" ", col-1)
	b.Repeat("^", n)
	return file + ":" + strconv.Itoa(l) + "\n" + text + "\n" + b.String() + "\n\n"
}

// neglected is a promise that was broken without anybody listening.
func (in *Interp) neglected(o *Object, v any) {
	if in.listens("unhandledRejection") {
		in.emit("unhandledRejection", v, o)
		return
	}
	in.uncaught(v, true)
}

func (in *Interp) warn(class, msg string) {
	if in.warned[msg] || len(in.warned) > 100 {
		return
	}
	in.warned[msg] = true
	if in.Sh.Getenv("NODE_NO_WARNINGS") == "1" {
		return
	}
	in.charge(200)
	in.ticksNext = append(in.ticksNext, job{f: in.func_("", 0, func(any, []any) any {
		in.print(2, "(node:"+strconv.Itoa(in.Sh.PID)+") "+class+": "+msg+"\n(Use `node --trace-"+map[bool]string{true: "deprecation", false: "warnings"}[class == "DeprecationWarning"]+" ...` to show where the warning was created)\n")
		return nil
	})})
}

// listens reports whether the program has something to say to an event of process.
func (in *Interp) listens(name string) bool {
	if in.proc == nil {
		return false
	}
	l, ok := in.get(in.proc, k("_events")).(*Object)
	return ok && l.find(k(name)) >= 0
}

func (in *Interp) emit(name string, a ...any) {
	if in.listens(name) {
		in.top(func() { in.call(in.get(in.proc, k("emit")), in.proc, append([]any{name}, a...)...) })
	}
}

func (in *Interp) reserveNone() {
	if in.charged > 0 {
		budget.From(in.Ctx).Release(in.charged)
		in.charged = 0
	}
}

// madeAt is the place in the program where an error was made, from its trace.
func (in *Interp) madeAt(o *Object) (w where) {
	st, _ := in.get(o, k("stack")).(string)
	_, st, _ = strings.Cut(st, "\n    at ")
	st, _, _ = strings.Cut(st, "\n")
	st = strings.TrimSuffix(st[strings.LastIndexByte(st, '(')+1:], ")")
	if s := in.made; s != nil && strings.HasPrefix(st, s.file+":") {
		l, c, _ := strings.Cut(st[len(s.file)+1:], ":")
		line, _ := strconv.Atoi(l)
		col, _ := strconv.Atoi(c)
		at := 0
		for ; line > 1; line-- {
			i := strings.IndexByte(s.text[at:], '\n')
			if i < 0 {
				return w
			}
			at += i + 1
		}
		return where{s, min(len(s.text), at+max(0, col-1)), false}
	}
	return w
}

// withSource puts into the text of an error from which emitter it came.
func (in *Interp) withSource(t string) string {
	s := in.str(in.emitted[1])
	tick := "\n    at process.processTicksAndRejections (node:internal/process/task_queues:90:21)"
	late := "\n    at emitErrorNT (node:internal/streams/destroy:170:8)\n    at emitErrorCloseNT (node:internal/streams/destroy:129:3)" + tick
	at := "\nEmitted 'error' event on " + s + " instance at:"
	switch s {
	case "ClientRequest":
		at += "\n    at emitErrorEvent (node:_http_client:107:11)\n    at Socket.socketErrorListener (node:_http_client:574:5)\n    at Socket.emit (node:events:519:28)" + late
	case "Server":
		at += "\n    at emitErrorNT (node:net:1976:8)" + tick
	case "ChildProcess":
		at += "\n    at ChildProcess._handle.onexit (node:internal/child_process:291:12)\n    at onErrorNT (node:internal/child_process:483:16)" + tick
	case "Socket", "ReadStream", "WriteStream", "Readable", "Writable", "Duplex", "Transform", "PassThrough", "TLSSocket", "Gunzip", "Gzip", "Decipheriv":
		at += late
	default:
		return t
	}
	at = in.aged(at)
	st := strings.TrimSuffix(strings.TrimPrefix(in.str(in.get(in.emitted[0], k("stack"))), "["), "]")
	if rest, ok := strings.CutPrefix(t, "["+st+"]"); ok { // it has no trace
		return st + at + rest
	}
	if rest, ok := strings.CutPrefix(t, st); ok {
		return st + at + rest
	}
	return t
}
