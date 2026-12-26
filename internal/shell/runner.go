package shell

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// flow is a jump out of the statements being run.
type flow uint8

const (
	flowNone flow = iota
	flowBreak
	flowContinue
	flowReturn
	flowDiscard // an error that abandons the rest of the line
	flowExit
)

// mode is where the commands come from; it decides how errors are worded.
type mode uint8

const (
	modeString mode = iota // sh -c
	modeStdin
	modeFile
	modePrompt
	modeProgram // a builtin run as a program, which names itself in errors
)

// place is where an external command runs: in a process of its own, in this one, or in this one with SHLVL one less,
// which is how bash leaves itself out of the count when it has nothing more to do.
type place uint8

const (
	apart place = iota
	inPlace
	instead
)

type function struct {
	body               *stmt
	size               int64
	offset             int
	source             string // BASH_SOURCE while it runs
	exported, readonly bool
}

// show is the function as "declare -f" prints it.
func (f *function) show(name string) string { return showFunc(name, f.body) }

// options are the switches of set and shopt.
type options struct {
	interactive, login                                           bool
	errexit, nounset, xtrace, noglob, noexec, noclobber, verbose bool
	pipefail, allexport, noHistory, noBang, errtrace, functrace  bool
	monitor, noBrace, restricted, physical                       bool
	globstar, dotglob, nocaseglob, nullglob, failglob            bool
	nocasematch, extglob, expandAlias, inheritErrexit, lastpipe  bool
	shopts                                                       map[string]bool // the ones that change nothing here, where they differ from bash's defaults
}

// runner is one shell process: the login's, a subshell, or a script. Each runs on one goroutine at a time, and copies
// of it (fork) share nothing that changes.
type runner struct {
	sh  *Shell
	sys *Sys
	b   *quota

	proc      *process // nil only in a shell made for a single builtin
	group     *group   // what this shell starts belongs to it; nil for the shell's own
	pid, ppid int
	top       int // $$: the shell this is a subshell of, 0 when it is not one
	topPPID   int
	level     int // subshells deep
	mode      mode
	name      string   // $0
	title     string   // the process's command line
	script    string   // the file whose first line names the program that is about to start
	wide      bool     // characters are UTF-8, not bytes
	nowhere   bool     // started in a directory that was gone
	unknown   []string // locales that the machine turned out not to have
	hushed    bool     // a value is for a program, not for this shell
	dash      bool     // invoked as sh: plain POSIX syntax and dash's messages
	given     []string // the environment of what is started, as it is
	entry     Entrance // of the next program it starts
	applet    bool     // it runs a program for the applet of the same name
	ash       bool     // busybox's, a dash whose messages have no line numbers
	opts      options

	vars    *scope
	funcs   map[string]*function
	aliases map[string]string
	shared  bool // funcs and aliases belong to a parent too: copy before writing
	mem     int64
	copied  int64 // what the fork that made it cost
	words   int64 // of the statements that run
	paid    int64 // of these, what the login was charged
	argSize int64 // of args, in mem
	args    []string
	dir     string
	dirs    []string // pushd's stack, without the current directory
	fds     fdTable
	umask   uint32
	traps   map[string]string
	outer   map[string]string // the parent's traps, which a subshell still lists
	jobs    *jobs
	hashed  map[string]hashed
	started time.Time

	in       string // "eval" or "command substitution": where source text came from, for syntax errors
	line     int    // the line being run
	offset   int    // from the lines of the parsed text to those it goes by: see parser.renumber
	status   int
	pipes    []int
	subst    int // status of the last command substitution, -1 for none
	flow     flow
	doing    string // the builtin dash is running, for errors
	broken   bool   // flowExit is for an error that ended dash
	count    int    // loops left to break or continue
	loops    int
	calls    []call // functions and files being run, innermost first
	quiet    int    // inside a condition, where errexit does not apply
	depth    int
	nest     int
	indent   int // how many + set -x puts before a command, less one
	lastBg   int
	optpos   int
	inTrap   string // the trap being run
	running  string // $BASH_COMMAND
	starting bool   // running startup files
	disabled map[string]bool
	ulimit   map[byte]string
	temps    []func() // undoes process substitutions
	last     *stmt    // the command being run, for the text of its job
	under    string   // the path of the program being started, for its $_
	direct   place    // whether the next external command takes the place of this process
	serves   bool     // this is the process of a unit, see Serve
	oneShot  bool     // running the text of -c, the last command of which is such a one
	tail     *stmt    // that command
	only     *stmt    // what this process is there for, when that is a single command
	came     []string // the environment this shell was given
	entries  int      // command lines typed
	warned   int      // the one after which it was no surprise that jobs are stopped: jobs, or exit that said so

	completing map[string]completion // copied before it is changed
	tabbing    bool                  // a function of complete -F is running for the line editor
	typed      int                   // lines read at the prompt
	bangs      bangState
	sought     string // by ^R
	seed       uint32
	seeded     int
	lastRandom int
	lost       map[string]bool // RANDOM and the like that were unset, and are ordinary now
	inherited  *jobs           // what "jobs | cat" shows
}

func (s *Shell) newRunner(sys *Sys, env map[string]string) *runner {
	r := &runner{sh: s, sys: sys, vars: &scope{vars: map[string]variable{}}, funcs: map[string]*function{},
		aliases: map[string]string{}, traps: map[string]string{}, jobs: &jobs{},
		fds: fdTable{0: s.stdin.dup(), 1: s.stdout.dup(), 2: s.stderr.dup()},
		dir: "/", umask: sys.umask(), subst: -1, started: sys.Now(), name: "bash"}
	for k, v := range env {
		if validName(k) {
			r.vars.vars[k] = variable{Set: true, Exported: true, Kind: kindString, Str: v}
		}
	}
	for k, v := range map[string]string{"PATH": loginPath, "IFS": " \t\n", "OPTIND": "1", "PS4": "+ ", "BASH": "/bin/bash", "BASH_VERSION": bashVersion,
		"BASH_LOADABLES_PATH": "/usr/local/lib/bash:/usr/lib/bash:/opt/local/lib/bash:/usr/pkg/lib/bash:/opt/pkg/lib/bash:.",
		"OPTERR":              "1", "TERM": "dumb", "_": "bash", "HOSTTYPE": "x86_64", "OSTYPE": "linux-gnu", "MACHTYPE": "x86_64-pc-linux-gnu", "HOSTNAME": sys.Deps.Nodename()} {
		if _, ok := r.vars.vars[k]; !ok || k == "IFS" {
			r.vars.vars[k] = str(v)
		}
	}
	if _, ok := r.vars.vars["OLDPWD"]; !ok {
		r.vars.vars["OLDPWD"] = variable{Exported: true}
	}
	v := list([]string{"5", "2", "21", "1", "release", "x86_64-pc-linux-gnu"})
	v.ReadOnly = true
	r.vars.vars["BASH_VERSINFO"] = v
	r.relocate()
	return r
}

// importFuncs defines the functions an outer bash exported.
func (r *runner) importFuncs(env []string) {
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		name, ok := strings.CutPrefix(k, "BASH_FUNC_")
		if name, ok2 := strings.CutSuffix(name, "%%"); ok && ok2 && strings.HasPrefix(v, "() {") {
			l, _, err := r.parser(name+" "+v, 1).next()
			if err != nil || len(l) != 1 {
				continue
			}
			if d, ok := l[0].cmd.(*funcDef); ok {
				r.define(d)
				if f := r.funcs[name]; f != nil {
					f.exported = true
				}
			}
		}
	}
}

const bashVersion = "5.2.21(1)-release"

// fork copies the process for a subshell. Call end when it is over, and live to make it a process.
func (r *runner) fork() *runner {
	c := *r
	c.vars = r.vars.clone()
	if c.copied = r.vars.count() * copyCost; c.copied < stageCost {
		c.copied = 0
	} else if !r.sh.lim.charge(c.copied) {
		c.copied = 0
		r.b.kill("memory")
	}
	r.shared, c.shared = true, true
	c.args = slices.Clone(r.args)
	c.dirs = slices.Clone(r.dirs)
	c.fds = r.fds.clone()
	c.outer, c.traps = maps.Clone(r.traps), map[string]string{} // the parent goes on to change its own
	if r.outer != nil {                                         // a subshell that has set none lists those of the shell it came from
		c.outer = maps.Clone(r.outer)
		maps.Copy(c.outer, r.traps)
	}
	for k, v := range r.traps {
		if v == "" || k == "ERR" && r.opts.errtrace || (k == "DEBUG" || k == "RETURN") && r.opts.functrace {
			c.traps[k] = v
		}
	}
	c.jobs, c.inherited = &jobs{}, nil
	c.calls = slices.Clone(r.calls)
	c.hashed = maps.Clone(r.hashed)
	c.pipes, c.temps = nil, nil
	c.level++
	if c.top == 0 {
		c.top, c.topPPID = r.pid, r.ppid
	}
	c.loops, c.direct, c.mem = 0, apart, 0
	c.words, c.paid, c.argSize = 0, 0, 0
	c.tail, c.only, c.oneShot = nil, nil, false
	c.ppid = r.pid
	return &c
}

func (r *runner) end() {
	r.fds.closeAll()
	r.sh.lim.vars.Add(-r.mem)
	r.sh.lim.charge(-r.mem - r.copied - r.paid)
	r.mem, r.copied, r.words, r.paid, r.argSize = 0, 0, 0, 0, 0
}

func (r *runner) unshare() {
	if r.shared {
		r.funcs, r.aliases = maps.Clone(r.funcs), maps.Clone(r.aliases)
		r.shared = false
	}
}

// live runs f in c, a fresh fork, as a process of its own. It returns the signal that ended it, or 0.
func (c *runner) live(ctx context.Context, g *group, f func(context.Context)) (sig int) {
	defer c.birth(ctx, g)()
	c.within(f)(c.proc.ctx)
	return c.finish(c.proc.ctx)
}

// birth makes c a process, in group g or its parent's. What it returns ends it.
func (c *runner) birth(ctx context.Context, g *group) func() {
	p, end := c.sys.Procs.live(ctx, c.sys, c.process(c.title), c.b, c.proc, g)
	p.describe(c, "/usr/bin/bash", []string{c.title})
	if c.dash {
		p.describe(c, "/usr/bin/dash", []string{c.title})
	}
	for k, v := range c.traps {
		if n := signal(k); n > 0 {
			p.trapped(n, v, true)
		}
	}
	c.proc, c.pid = p, p.pid
	c.sys = c.sys.forProcess(p, c.umask)
	return end
}

// within wraps what a new process runs: its frame, a net for panics, and its EXIT trap.
func (c *runner) within(f func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		c.guard(func() {
			ctx = c.framed(ctx)
			f(ctx)
			c.exitTrap(ctx)
		})
	}
}

// framed puts what commands and waits need to know about this process in ctx.
func (r *runner) framed(ctx context.Context) context.Context {
	return withFrame(ctx, frame{b: r.b, depth: r.depth, nest: r.nest, proc: r.proc})
}

// finish works out the status of a process that has ended.
func (r *runner) finish(ctx context.Context) (sig int) {
	if sig = died(ctx); sig != 0 {
		r.status = 128 + sig
	}
	return sig
}

func (r *runner) task(ctx context.Context) task { return task{ctx: ctx, b: r.b} }

func (r *runner) stream(ctx context.Context, fd int) *stream {
	return &stream{f: r.fds[fd], t: r.task(ctx)}
}

// print writes a builtin's output, saying so when that fails.
func (r *runner) print(ctx context.Context, name, s string) int {
	if s == "" {
		return 0
	}
	if _, err := r.stream(ctx, 1).Write([]byte(s)); err != nil {
		if ctx.Err() == nil && !errors.Is(err, errOutput) {
			switch {
			case r.dash:
				r.errorf("%s: I/O error", name)
			default:
				r.errorf("%s: write error: %s", name, errText(err))
			}
		}
		return 1
	}
	return 0
}

func (r *runner) printErr(s string) {
	if f := r.fds[2]; f != nil {
		_, _ = f.write(task{ctx: context.Background(), b: r.b}, []byte(s))
	}
}

// errorf prints an error the way this shell words it: "bash: line 1: …", "-bash: …" at a prompt, "sh: 1: …".
func (r *runner) errorf(format string, a ...any) {
	r.printErr(r.prefix() + fmt.Sprintf(format, a...) + "\n")
}

// source is the file the running commands came from, or $0.
func (r *runner) source() string {
	if len(r.calls) > 0 && r.calls[0].source != "" {
		return r.calls[0].source
	}
	return r.name
}

func (r *runner) prefix() string {
	switch {
	case r.mode == modeProgram:
		return ""
	case r.ash && r.mode != modeFile:
		return r.name + ": "
	case r.ash:
		return fmt.Sprintf("%s: line %d: ", r.name, max(r.line, 1))
	case r.dash:
		in := ""
		if r.in == "eval" {
			in = "eval: "
		} else if len(r.calls) > 0 && r.calls[0].source != "" {
			in = r.calls[0].source + ": "
		}
		return fmt.Sprintf("%s: %d: %s", r.name, max(r.line, 1), in)
	case r.mode == modePrompt:
		return path.Base(r.name) + ": "
	}
	return fmt.Sprintf("%s: line %d: ", r.source(), max(r.line, 1))
}

func errText(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		switch e {
		case syscall.EBADF:
			return "Bad file descriptor"
		case syscall.EPIPE:
			return "Broken pipe"
		case syscall.ENXIO:
			return "No such device or address"
		case syscall.ETIMEDOUT:
			return "Connection timed out"
		case syscall.ECONNREFUSED:
			return "Connection refused"
		case syscall.EHOSTUNREACH:
			return "No route to host"
		case syscall.EAGAIN:
			return "Resource temporarily unavailable"
		case syscall.ENOMEM:
			return "Cannot allocate memory"
		}
	}
	return vfs.Errno(err)
}

// stopped reports whether to unwind: a jump is under way, or the line or the process is over.
func (r *runner) stopped(ctx context.Context) bool { return r.flow != flowNone || ctx.Err() != nil }

// discard abandons the line after an error in it. It ends dash.
func (r *runner) discard(status int) {
	r.status = status
	if r.flow == flowNone {
		r.flow = flowDiscard
		if r.dash && r.mode != modePrompt {
			r.status, r.flow, r.broken = 2, flowExit, true
		}
	}
}

// abandon is discard for a bad number in an assignment or a subscript, which ends the whole text of bash -c.
func (r *runner) abandon() {
	if r.discard(1); r.mode == modeString && !r.dash {
		r.flow = flowExit
	}
}

func (r *runner) stmts(ctx context.Context, l []*stmt) {
	for _, st := range l {
		if r.stopped(ctx) {
			return
		}
		r.stmt(ctx, st)
	}
}

// commandText is how $BASH_COMMAND and the job table show a command.
func commandText(st *stmt) string { return showStmt(st) }

func (r *runner) stmt(ctx context.Context, st *stmt) {
	if !r.b.step(ctx, 1) || r.stopped(ctx) {
		return
	}
	if r.nest++; r.nest > maxNest {
		r.nest--
		r.crash()
		return
	}
	defer func(words int64) { r.nest--; r.repay(words) }(r.words)
	if r.signals(ctx); r.stopped(ctx) {
		return
	}
	switch {
	case st.bg:
		r.background(ctx, st)
		return
	case r.opts.noexec && !r.opts.interactive:
		return
	}
	r.last = st
	switch c := st.cmd.(type) {
	case *simple:
		r.line = st.line + r.offset
		if st == r.tail && len(r.traps) == 0 {
			r.direct = instead
		}
		r.call(ctx, st, c)
		r.failed(ctx)
	case *both:
		r.quiet++
		r.stmt(ctx, c.x)
		r.quiet--
		if !r.stopped(ctx) && (r.status == 0) != c.or {
			r.stmt(ctx, c.y)
		}
	case *pipeline:
		r.pipeline(ctx, st, c)
	default:
		for _, rd := range st.redirs {
			r.line = rd.line + r.offset
		}
		undo, ok := r.redirect(ctx, st)
		if !ok {
			undo(false)
			r.status = r.redirStatus()
			r.failed(ctx)
			return
		}
		r.line = st.line + r.offset
		r.compound(ctx, st)
		undo(false)
	}
	if !r.stopped(ctx) {
		r.signals(ctx)
	}
	r.notices()
}

// signals runs the traps of signals that have come.
func (r *runner) signals(ctx context.Context) {
	if r.proc == nil {
		return
	}
	if _, some := r.proc.waiting(); !some || r.inTrap != "" && r.inTrap != "ERR" && r.inTrap != "DEBUG" {
		return
	}
	for _, sig := range r.proc.take() {
		if t := r.traps[signalName(sig)]; t != "" {
			r.trap(ctx, signalName(sig), t)
		}
	}
}

// ps4 is what set -x puts before a command, its first character once for every eval or $(…) around it.
func (r *runner) ps4(ctx context.Context) string {
	s := r.getVar("PS4")
	if strings.ContainsAny(s, "$`\\") {
		x := r.opts.xtrace
		r.opts.xtrace = false
		if r.dash {
			s, _ = r.document(ctx, s)
		} else {
			s = r.expandPrompt(ctx, s, false)
		}
		r.opts.xtrace = x
	}
	if s == "" || r.dash {
		return s
	}
	_, n := utf8.DecodeRuneInString(s)
	return strings.Repeat(s[:n], r.indent) + s
}

func (r *runner) traceText(ctx context.Context, s string) {
	if r.opts.xtrace && !r.dash {
		r.printErr(r.ps4(ctx) + s + "\n")
	}
}

// crash ends the line as a stack overflow does.
func (r *runner) crash() {
	if r.flow == flowNone {
		r.printErr("Segmentation fault (core dumped)\n")
	}
	r.status, r.flow = 139, flowDiscard
}

func (r *runner) redirStatus() int {
	if r.dash {
		return 2
	}
	return 1
}

// failed applies errexit and the ERR trap after a command.
func (r *runner) failed(ctx context.Context) {
	if r.status == 0 || r.quiet > 0 || r.flow != flowNone || ctx.Err() != nil {
		return
	}
	if t := r.traps["ERR"]; t != "" && r.inTrap != "ERR" && (r.opts.errtrace || !r.inFunction()) {
		r.trap(ctx, "ERR", t)
	}
	if r.opts.errexit && r.flow == flowNone {
		r.flow = flowExit
	}
}

func (r *runner) inFunction() bool {
	for _, c := range r.calls {
		if c.name != "source" {
			return true
		}
	}
	return false
}

// debug is the DEBUG trap, which runs before each command.
func (r *runner) debug(ctx context.Context, text string) {
	if r.inTrap == "" {
		r.running = text
	}
	if t := r.traps["DEBUG"]; t != "" && r.inTrap == "" && (r.opts.functrace || !r.inFunction()) {
		r.trap(ctx, "DEBUG", t)
	}
}

func (r *runner) compound(ctx context.Context, st *stmt) {
	switch c := st.cmd.(type) {
	case *braced:
		r.status = 0
		r.stmts(ctx, c.list)
	case *subshell:
		if r.inTrap == "" {
			r.running = commandText(&stmt{cmd: c})
		}
		r.wait(ctx, st, func(ctx context.Context, s *runner) {
			s.tail = r.lastOf(c.list)
			s.stmts(ctx, c.list)
		})
		r.failed(ctx)
	case *ifCmd:
		r.condition(ctx, c.cond)
		switch {
		case r.stopped(ctx):
		case r.status == 0:
			r.stmts(ctx, c.then)
		default:
			r.status = 0
			r.stmts(ctx, c.alt)
		}
	case *whileCmd:
		r.loop(ctx, func() bool {
			r.condition(ctx, c.cond)
			return !r.stopped(ctx) && (r.status == 0) != c.until
		}, c.body)
	case *forCmd:
		r.forClause(ctx, c)
	case *cforCmd:
		r.cStyleFor(ctx, c)
	case *caseCmd:
		r.caseClause(ctx, c)
	case *funcDef:
		r.define(c)
		r.failed(ctx)
	case *arithCmd:
		r.debug(ctx, "(("+c.expr.src+"))")
		r.subst = -1
		n, ok := r.arithTraced(ctx, c.expr)
		r.status = b2i(!ok || n == 0)
		r.pipes = nil
		r.failed(ctx)
	case *condCmd:
		r.debug(ctx, "[[ "+c.x.show()+" ]]")
		r.testClause(ctx, c.x)
		r.pipes = nil
		r.failed(ctx)
	case *coproc:
		r.coprocess(ctx, st, c)
	}
}

// arithTraced evaluates an expression of ((…)) or for ((…)), showing it under set -x.
func (r *runner) arithTraced(ctx context.Context, w *word) (int64, bool) {
	defer r.cleanup(len(r.temps))
	s, ok := r.literal(ctx, w)
	if !ok {
		return 0, false
	}
	r.traceText(ctx, "(( "+strings.TrimSpace(s)+" ))")
	n, e := r.evaluate(ctx, s)
	if e != nil {
		r.arithErr("((", e)
		return 0, false
	}
	return n, true
}

func (r *runner) condition(ctx context.Context, l []*stmt) {
	r.quiet++
	r.stmts(ctx, l)
	r.quiet--
}

// wait runs f in a copy of this shell and waits for it. At a prompt that is a job, which can be stopped.
func (r *runner) wait(ctx context.Context, st *stmt, f func(context.Context, *runner)) {
	if r.controls() {
		if j := r.launch(ctx, commandText(st), true, f); j != nil {
			r.attend(ctx, j)
		}
		return
	}
	c := r.fork()
	defer c.end()
	sig := c.live(ctx, nil, func(ctx context.Context) { f(ctx, c) })
	r.status = c.status
	r.pipes = nil
	r.tellDeath(sig, c.pid, st)
}

// tellDeath is what a shell without job control says when a command it waited for was killed.
func (r *runner) tellDeath(sig, pid int, st *stmt) {
	switch {
	case sig == 0, sig == sigINT, sig == sigPIPE, st == nil, r.proc != nil && r.proc.ctx.Err() != nil: // st is nil for what a program ran, and not a shell
	case r.dash, r.mode == modePrompt, sig == sigTERM, r.traps[signalName(sig)] != "":
		r.printErr(death(sig) + "\n")
	default:
		r.errorf("%5d %s%s", pid, deathRow(sig), commandText(st))
	}
}

// pipeline runs each stage in a copy of the shell: the last on this goroutine, the others on their own.
func (r *runner) pipeline(ctx context.Context, st *stmt, c *pipeline) {
	if c.timed {
		defer r.clock(ctx, c.posix)()
	}
	if c.negatedOnly {
		r.status = b2i(c.negated)
		return
	}
	if c.negated {
		r.quiet++
		defer func() {
			r.quiet--
			if r.flow == flowNone {
				r.status = b2i(r.status == 0)
			}
		}()
	}
	switch {
	case len(c.stages) == 1:
		r.stmt(ctx, c.stages[0])
		return
	case r.controls():
		bare := &stmt{cmd: &pipeline{stages: c.stages}, line: st.line}
		if j := r.launch(ctx, commandText(bare), false, func(ctx context.Context, s *runner) { s.stages(ctx, c.stages) }); j != nil {
			r.attend(ctx, j)
		}
	default:
		r.stages(ctx, c.stages)
	}
	r.failed(ctx)
}

func (r *runner) stages(ctx context.Context, ss []*stmt) {
	if r.dash {
		r.prehash(ss)
	}
	status := make([]int, len(ss))
	type result struct{ i, status int }
	done := make(chan result, len(ss))
	b, started := r.b, 0
	var in *file
	sig, pid := 0, 0
	g := r.group
	ctx, giveUp := context.WithCancel(ctx) // its processes go when there is no room for all of them
	defer giveUp()
	for i, s := range ss {
		if here := i > 0 && i == len(ss)-1 && r.opts.lastpipe && !r.opts.monitor; here {
			was := r.fds[0]
			if was != nil {
				was.dup()
			}
			r.fds.set(0, in)
			r.stmt(ctx, s)
			r.fds.set(0, was)
			status[i] = r.status
			break
		}
		sub := r.fork()
		if in != nil {
			sub.fds.set(0, in)
			in = nil
		}
		if c, ok := s.cmd.(*simple); ok && len(c.words) > 0 && c.words[0].src == "jobs" {
			sub.inherited = r.jobs
		}
		run := func() int {
			return sub.live(ctx, g, func(ctx context.Context) {
				if isExternal(s) {
					sub.direct = inPlace
				}
				sub.only = s
				sub.stmt(ctx, s)
			})
		}
		if i == len(ss)-1 {
			sig = run()
			status[i], pid = sub.status, sub.pid
			sub.end()
			break
		}
		p := newPipe(64 << 10)
		sub.fds.set(1, newFile(writeEnd{p: p}))
		in = newFile(readEnd{p: p})
		if r.stage(ctx) != nil {
			sub.end()
			in.drop()
			giveUp()
			status[len(ss)-1] = r.status
			break
		}
		started++
		r.sys.Sess.Go(func() {
			defer func() { done <- result{i, sub.status} }()
			defer b.unstage()
			b.enter()
			defer b.leave()
			defer sub.end()
			run()
		})
	}
	wake := r.b.idle()
	var late <-chan time.Time
	stop := ctx.Done()
	for started > 0 {
		select {
		case d := <-done:
			status[d.i] = d.status
			started--
		case <-stop:
			stop, late = nil, time.After(2*time.Second)
		case <-late: // a command that ignores its context
			started = 0
		}
	}
	wake()
	if len(ss) > 0 && r.inTrap == "" && isExternal(ss[len(ss)-1]) {
		r.running = commandText(ss[len(ss)-1])
	}
	r.pipes = status
	r.status = status[len(status)-1]
	if r.opts.pipefail {
		for _, s := range status {
			if s != 0 {
				r.status = s
			}
		}
	}
	if len(ss) > 0 {
		r.tellDeath(sig, pid, ss[len(ss)-1])
	}
}

// lastOf is the command that ends a list, if a shell that has nothing more to do may become it: a simple one, in
// bash without redirections.
func (r *runner) lastOf(l []*stmt) *stmt {
	if len(l) == 0 {
		return nil
	}
	st := l[len(l)-1]
	for !st.bg {
		b, ok := st.cmd.(*both)
		if !ok {
			break
		}
		st = b.y
	}
	if st.bg || len(st.redirs) > 0 && !r.dash || !isExternal(st) {
		return nil
	}
	return st
}

// isExternal reports whether a command is a simple one, so that a subshell for it alone may become it.
func isExternal(st *stmt) bool {
	c, ok := st.cmd.(*simple)
	return ok && len(c.words) > 0
}

// loop runs body while next says so, minding break and continue.
func (r *runner) loop(ctx context.Context, next func() bool, body []*stmt) {
	r.loops++
	defer func() { r.loops-- }()
	last := 0
	for r.b.step(ctx, 1) && next() {
		r.stmts(ctx, body)
		last = r.status
		if r.flow == flowBreak || r.flow == flowContinue {
			if r.count--; r.count > 0 {
				return // for an outer loop
			}
			stop := r.flow == flowBreak
			r.flow = flowNone
			if stop {
				break
			}
		}
		if r.stopped(ctx) {
			return
		}
	}
	if !r.stopped(ctx) {
		r.status = last
	}
}

func (r *runner) cStyleFor(ctx context.Context, c *cforCmd) {
	r.status = 0
	eval := func(w *word) (int64, bool) {
		if w.src == "" {
			return 1, true
		}
		r.line = c.line + r.offset
		return r.arithTraced(ctx, w)
	}
	if _, ok := eval(c.init); !ok {
		r.status = 1
		return
	}
	first, bad := true, false
	r.loop(ctx, func() bool {
		if !first {
			if _, ok := eval(c.post); !ok {
				bad = true
				return false
			}
		}
		first = false
		n, ok := eval(c.cond)
		bad = !ok
		return ok && n != 0
	}, c.body)
	if bad && r.flow == flowNone {
		r.status = 1
	}
}

func (r *runner) forClause(ctx context.Context, c *forCmd) {
	defer r.cleanup(len(r.temps))
	if !validName(c.name) {
		r.errorf("`%s': not a valid identifier", c.name)
		r.status = 1
		return
	}
	items, shown := r.args, `"$@"`
	if c.in {
		var ok bool
		if items, ok = r.fields(ctx, c.words); !ok {
			return
		}
		shown = words(c.words)
	}
	r.status = 0
	if c.choose {
		r.traceText(ctx, "select "+c.name+" in "+shown)
		r.selectLoop(ctx, c.name, items, c.body)
		return
	}
	i, bad := 0, false
	r.loop(ctx, func() bool {
		if i == len(items) {
			return false
		}
		r.line = c.line + r.offset
		text := "for " + c.name + " in " + shown
		r.debug(ctx, text)
		r.traceText(ctx, text)
		if !r.setVar(c.name, items[i]) {
			bad = true
			return false
		}
		i++
		return true
	}, c.body)
	if bad && !r.stopped(ctx) {
		r.status = 1
	}
}

func digits(n int) int { return len(itoa(n)) }

// menu lays out the choices of select in columns, as bash does: with tabs, down and then across.
func menu(items []string, cols int) string {
	wide := 0
	for _, s := range items {
		wide = max(wide, textWidth(s))
	}
	num := digits(len(items))
	wide += num + 4
	across := max(1, cols/wide)
	rows := (len(items) + across - 1) / across
	across = (len(items) + rows - 1) / rows
	if rows == 1 {
		rows = across
	}
	var b strings.Builder
	for y := range rows {
		n := digits(rows)
		for x, at := y, 0; ; at += wide {
			fmt.Fprintf(&b, "%*d) %s", n, x+1, items[x])
			from := at + textWidth(items[x]) + n + 2
			n = num
			if x += rows; x >= len(items) {
				break
			}
			for to := at + wide; from < to; {
				if to/8 > from/8 {
					b.WriteByte('\t')
					from += 8 - from%8
				} else {
					b.WriteByte(' ')
					from++
				}
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func (r *runner) selectLoop(ctx context.Context, name string, items []string, body []*stmt) {
	if len(items) == 0 {
		return
	}
	cols := atoi(r.getVar("COLUMNS"))
	if cols <= 0 || cols > 1000 {
		cols = 80
	}
	show, ended := true, false
	defer func() {
		if ended && !r.stopped(ctx) {
			r.status = 1
		}
	}()
	r.loop(ctx, func() bool {
		for {
			if show {
				r.printErr(menu(items[:min(len(items), 1000)], cols))
			}
			prompt := "#? "
			if v := r.get("PS3"); v.Set {
				prompt = v.Str
			}
			r.printErr(prompt)
			line, eof := r.readLine(ctx, 0, '\n', maxValue)
			if eof && line == "" {
				r.printErr("\n")
				ended = true
				return false
			}
			r.setVar("REPLY", line)
			show = line == ""
			if show {
				if !r.b.step(ctx, 1) {
					return false
				}
				continue
			}
			choice := ""
			if n := atoi(strings.TrimSpace(line)); n > 0 && n <= len(items) {
				choice = items[n-1]
			}
			return r.setVar(name, choice)
		}
	}, body)
}

func (r *runner) caseClause(ctx context.Context, c *caseCmd) {
	defer r.cleanup(len(r.temps))
	r.debug(ctx, "case "+c.word.src+" in ")
	r.traceText(ctx, "case "+c.word.src+" in")
	r.subst = -1
	w, ok := r.literal(ctx, c.word)
	if !ok {
		return
	}
	r.status = 0
	hit := false
	for _, it := range c.items {
		for i := 0; i < len(it.pats) && !hit; i++ {
			pat, ok := r.pattern(ctx, it.pats[i])
			if !ok {
				return
			}
			m := r.matcher(r.opts.extglob)
			hit = m.match(pat, w)
		}
		if !hit {
			continue
		}
		r.stmts(ctx, it.body)
		switch it.op {
		case ";&": // runs the next item whatever its pattern
		case ";;&": // goes on testing
			hit = false
		default:
			return
		}
		if r.stopped(ctx) {
			return
		}
	}
}

func (r *runner) define(c *funcDef) {
	r.status = 1
	old := r.funcs[c.name]
	if old != nil && old.readonly {
		r.errorf("%s: readonly function", c.name)
		return
	}
	f := &function{body: c.body, size: int64(c.size)*4 + 512, source: "environment", offset: r.offset}
	switch {
	case len(r.calls) > 0 && r.calls[0].source != "":
		f.source = r.calls[0].source
	case r.mode == modeFile:
		f.source = r.name
	case r.mode == modeStdin, r.mode == modePrompt:
		f.source = "main"
	}
	if r.dash {
		f.source = ""
	}
	r.unshare()
	if old != nil {
		r.charge(-old.size)
		f.exported = old.exported
	}
	if !r.charge(f.size) {
		return
	}
	r.funcs[c.name] = f
	r.status = 0
}

// function calls f with its own positional parameters and local variables.
func (r *runner) function(ctx context.Context, name string, f *function, args []string) {
	if n := atoi(r.getVar("FUNCNEST")); n > 0 && len(r.calls) >= n && !r.dash {
		r.errorf("%s: maximum function nesting level exceeded (%d)", name, n)
		r.discard(1)
		return
	}
	if r.depth++; r.depth > maxDepth {
		r.depth--
		r.crash()
		return
	}
	saved := *r
	ret := r.traps["RETURN"]
	if ret != "" && !r.opts.functrace {
		delete(r.traps, "RETURN")
	}
	r.args, r.argSize, r.optpos, r.direct = args, 0, 0, apart
	r.calls = append([]call{{name: name, source: f.source, line: r.line}}, r.calls...)
	r.vars = &scope{vars: map[string]variable{}, up: r.vars, function: true}
	r.loops, r.offset = 0, f.offset
	r.stmt(ctx, f.body)
	if r.flow == flowReturn {
		r.flow = flowNone
	}
	if t := r.traps["RETURN"]; t != "" && r.inTrap == "" && r.flow == flowNone {
		r.trap(ctx, "RETURN", t)
	}
	if ret != "" && r.traps["RETURN"] == "" && !r.opts.functrace {
		r.traps["RETURN"] = ret
	}
	r.dropScope()
	r.charge(-r.argSize)
	r.args, r.argSize, r.optpos = saved.args, saved.argSize, saved.optpos
	r.calls, r.loops, r.line, r.offset = saved.calls, saved.loops, saved.line, saved.offset
	r.depth--
}

// clock measures a command for time. The function it returns prints the result.
func (r *runner) clock(ctx context.Context, posix bool) func() {
	start := time.Now()
	used := r.b.spentTime()
	return func() {
		if ctx.Err() != nil && died(ctx) == 0 {
			return
		}
		real, cpu := time.Since(start), r.b.spentTime()-used
		cpu = min(cpu, real)
		user, system := cpu*7/10, cpu*3/10
		format := "\nreal\t%3lR\nuser\t%3lU\nsys\t%3lS"
		if v := r.get("TIMEFORMAT"); v.Set {
			format = v.Str
		}
		if posix {
			format = "real %2R\nuser %2U\nsys %2S"
		}
		if format != "" {
			if s, ok := timeFormat(format, real, user, system, r.errorf); ok {
				r.printErr(s + "\n")
			}
		}
	}
}

// timeFormat is $TIMEFORMAT: %R, %U and %S with a precision and l for minutes, and %P.
func timeFormat(f string, real, user, system time.Duration, fail func(string, ...any)) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		if f[i] == '%' {
			b.WriteByte('%')
			continue
		}
		if f[i] == 'P' {
			share := 0.0
			if real > 0 {
				share = float64(user+system) * 100 / float64(real)
			}
			fmt.Fprintf(&b, "%.2f", share)
			continue
		}
		prec, long := 3, false
		if f[i] >= '0' && f[i] <= '9' {
			prec = min(int(f[i]-'0'), 3)
			i++
		}
		if i < len(f) && f[i] == 'l' {
			long = true
			i++
		}
		if i == len(f) {
			break
		}
		d := time.Duration(0)
		switch f[i] {
		case 'R':
			d = real
		case 'U':
			d = user
		case 'S':
			d = system
		default:
			fail("TIMEFORMAT: `%c': invalid format character", f[i])
			return "", false
		}
		d -= d % (time.Second / time.Duration([]int{1, 10, 100, 1000}[prec])) // cut off, not rounded
		if long {
			fmt.Fprintf(&b, "%dm%.*fs", int(d.Minutes()), prec, (d % time.Minute).Seconds())
		} else {
			fmt.Fprintf(&b, "%.*f", prec, d.Seconds())
		}
	}
	return b.String(), true
}

// trap runs a trap's commands, keeping the status.
func (r *runner) trap(ctx context.Context, name, src string) {
	st, pipes, line, in, running := r.status, r.pipes, r.line, r.inTrap, r.running
	r.inTrap = name
	if name != "ERR" && name != "DEBUG" && name != "RETURN" {
		r.line = 1
	}
	last := r.last
	r.eval(ctx, src, map[string]string{"EXIT": "exit trap", "ERR": "error trap", "DEBUG": "debug trap", "RETURN": "return trap"}[name])
	r.inTrap, r.last, r.running = in, last, running
	if r.flow != flowExit {
		r.status = st
	}
	r.pipes, r.line = pipes, line
}

// exitTrap runs the EXIT trap. A process that a signal ended still runs it, unless that was KILL.
func (r *runner) exitTrap(ctx context.Context) {
	t := r.traps["EXIT"]
	if t == "" {
		return
	}
	if sig := died(ctx); sig != 0 && sig != sigKILL && r.proc != nil && r.proc.outer.Err() == nil {
		r.status = 128 + sig
		ctx = r.framed(r.proc.outer)
	}
	if ctx.Err() != nil {
		return
	}
	delete(r.traps, "EXIT")
	r.flow, r.loops, r.calls = flowNone, 0, nil
	r.trap(ctx, "EXIT", t)
	r.flow = flowExit
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// atoi is 0 for anything that is not a small number.
func atoi(s string) int {
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' || n > 1<<30 {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}
