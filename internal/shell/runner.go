package shell

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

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

type function struct {
	body *syntax.Stmt
	src  string // what the body was parsed from
	size int64
}

// options are the switches of set and shopt.
type options struct {
	interactive, login                                              bool
	errexit, nounset, xtrace, noglob, noexec, noclobber, verbose    bool
	pipefail, allexport, noHistory, noBang                          bool
	globstar, dotglob, nocaseglob, nullglob, nocasematch, noextglob bool
	checkwinsize, expandAlias                                       bool
}

// runner is one shell process: the login's, a subshell, or a script. Each runs on one goroutine at a time, and copies
// of it (fork) share nothing that changes.
type runner struct {
	sh  *Shell
	sys *Sys
	b   *budget

	pid, ppid int
	top       int // $$: the shell this is a subshell of, 0 when it is not one
	level     int // subshells deep
	mode      mode
	name      string // $0
	dash      bool   // invoked as sh: plain POSIX syntax and dash's messages
	opts      options

	vars    *scope
	attrs   map[string]string // integer, lower and upper case marks, by variable
	funcs   map[string]*function
	aliases map[string]string
	shared  bool // funcs, aliases and attrs belong to a parent too: copy before writing
	mem     int64
	args    []string
	dir     string
	dirs    []string // pushd's stack, without the current directory
	fds     fdTable
	umask   uint32
	traps   map[string]string
	jobs    *jobs
	hashed  map[string]int
	started time.Time

	src      string
	raw      bool   // src was not UTF-8: see encode
	in       string // "eval", or the file being sourced
	line     int    // the line being run
	base     int    // added to line numbers in src
	status   int
	pipes    []int
	subst    int // status of the last command substitution, -1 for none
	flow     flow
	count    int // loops left to break or continue
	loops    int
	calls    []string // functions being run, innermost first
	quiet    int      // inside a condition, where errexit does not apply
	depth    int
	nest     int
	lastBg   int
	optpos   int
	inTrap   bool
	sourced  int             // files being sourced
	starting bool            // running startup files
	disabled map[string]bool // builtins turned off with enable -n
	ulimit   map[byte]string // limits the attacker set
	temps    []func()        // undoes process substitutions
	word     *syntax.Word    // being expanded, for error messages
	aliased  map[string]bool // aliases being expanded
	direct   int             // the PID to use for an external command that is all this process does
}

func (s *Shell) newRunner(sys *Sys, env map[string]string) *runner {
	r := &runner{sh: s, sys: sys, vars: &scope{vars: map[string]expand.Variable{}}, funcs: map[string]*function{},
		aliases: map[string]string{}, attrs: map[string]string{}, traps: map[string]string{}, jobs: &jobs{},
		fds: fdTable{0: s.stdin.dup(), 1: s.stdout.dup(), 2: s.stderr.dup()},
		dir: "/", umask: 0o022, subst: -1, started: sys.Now(), name: "bash"}
	r.opts.checkwinsize = true
	for k, v := range env {
		if syntax.ValidName(k) {
			r.vars.vars[k] = expand.Variable{Set: true, Exported: true, Kind: expand.String, Str: v}
		}
	}
	for k, v := range map[string]string{"PATH": loginPath, "IFS": " \t\n", "OPTIND": "1", "PS4": "+ ", "BASH": "/bin/bash", "BASH_VERSION": bashVersion,
		"HOSTTYPE": "x86_64", "OSTYPE": "linux-gnu", "MACHTYPE": "x86_64-pc-linux-gnu", "HOSTNAME": sys.Deps.Machine.Hostname} {
		if _, ok := r.vars.vars[k]; !ok || k == "IFS" {
			r.vars.vars[k] = expand.Variable{Set: true, Kind: expand.String, Str: v}
		}
	}
	r.vars.vars["BASH_VERSINFO"] = expand.Variable{Set: true, ReadOnly: true, Kind: expand.Indexed, List: []string{"5", "2", "21", "1", "release", "x86_64-pc-linux-gnu"}}
	return r
}

const bashVersion = "5.2.21(1)-release"

// fork copies the process for a subshell. Call end when it is over.
func (r *runner) fork() *runner {
	c := *r
	c.vars = r.vars.clone()
	r.shared, c.shared = true, true
	c.args = slices.Clone(r.args)
	c.dirs = slices.Clone(r.dirs)
	c.fds = r.fds.clone()
	c.traps = map[string]string{}
	c.jobs = &jobs{}
	c.hashed, c.aliased = nil, nil
	c.calls = slices.Clone(r.calls)
	c.pipes, c.temps = nil, nil
	c.level++
	if c.top == 0 {
		c.top = r.pid
	}
	c.loops, c.direct, c.mem = 0, 0, 0
	c.ppid = r.pid
	return &c
}

func (r *runner) end() {
	r.fds.closeAll()
	r.sh.lim.vars.Add(-r.mem)
	r.mem = 0
}

func (r *runner) unshare() {
	if r.shared {
		r.funcs, r.aliases, r.attrs = maps.Clone(r.funcs), maps.Clone(r.aliases), maps.Clone(r.attrs)
		r.shared = false
	}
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
		if !errors.Is(err, syscall.EPIPE) && ctx.Err() == nil && !errors.Is(err, errOutput) {
			r.errorf("%s: write error: %s", name, errText(err))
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

func (r *runner) prefix() string {
	switch {
	case r.mode == modeProgram:
		return ""
	case r.dash:
		return fmt.Sprintf("%s: %d: ", r.name, max(r.line, 1))
	case r.mode == modePrompt:
		return r.name + ": "
	}
	name := r.name
	if r.in != "" && r.in != "eval" {
		name = r.in
	}
	return fmt.Sprintf("%s: line %d: ", name, max(r.line, 1))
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
		}
	}
	return vfs.Errno(err)
}

// stopped reports whether to unwind: a jump is under way, or the line is over.
func (r *runner) stopped(ctx context.Context) bool { return r.flow != flowNone || ctx.Err() != nil }

// discard abandons the line after an error in it. It ends dash.
func (r *runner) discard(status int) {
	r.status = status
	if r.flow == flowNone {
		r.flow = flowDiscard
		if r.dash && r.mode != modePrompt {
			r.status, r.flow = 2, flowExit
		}
	}
}

func (r *runner) stmts(ctx context.Context, l []*syntax.Stmt) {
	for _, st := range l {
		if r.stopped(ctx) {
			return
		}
		r.stmt(ctx, st)
	}
}

func (r *runner) stmt(ctx context.Context, st *syntax.Stmt) {
	if !r.b.step(ctx, 1) || r.stopped(ctx) {
		return
	}
	if r.nest++; r.nest > maxNest {
		r.crash()
		return
	}
	defer func() { r.nest-- }()
	if n := st.Pos().Line(); n > 0 {
		r.line = r.base + int(n)
	}
	switch {
	case st.Background, st.Coprocess:
		r.background(ctx, st)
		return
	case r.opts.noexec && !r.opts.interactive:
		return
	}
	if st.Negated {
		r.quiet++
		defer func() {
			r.quiet--
			if r.flow == flowNone {
				r.status = b2i(r.status == 0)
			}
		}()
	}
	if ce, ok := st.Cmd.(*syntax.CallExpr); ok {
		r.call(ctx, st, ce)
		r.failed(ctx)
		return
	}
	undo, ok := r.redirect(ctx, st.Redirs)
	if !ok {
		undo()
		r.status = r.redirStatus()
		r.failed(ctx)
		return
	}
	defer undo()
	r.command(ctx, st.Cmd)
}

// traceText is set -x for what is not a simple command.
func (r *runner) traceText(n syntax.Node) {
	if !r.opts.xtrace {
		return
	}
	s := strings.TrimSpace(strings.TrimRight(r.text(n), "; \n"))
	if _, ok := n.(syntax.Loop); ok {
		s = "for " + s
	}
	if x, ok := strings.CutPrefix(s, "(("); ok {
		s = "(( " + strings.TrimSpace(strings.TrimSuffix(x, "))")) + " ))"
	}
	r.printErr(r.getVar("PS4") + s + "\n")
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
	if r.status == 0 || r.quiet > 0 || r.flow != flowNone {
		return
	}
	if t := r.traps["ERR"]; t != "" && !r.inTrap {
		r.trap(ctx, t)
	}
	if r.opts.errexit && r.flow == flowNone {
		r.flow = flowExit
	}
}

func (r *runner) command(ctx context.Context, cmd syntax.Command) {
	switch c := cmd.(type) {
	case nil:
		r.status = 0
	case *syntax.Block:
		r.stmts(ctx, c.Stmts)
	case *syntax.Subshell:
		r.subshell(ctx, func(s *runner) { s.stmts(ctx, c.Stmts) })
		r.failed(ctx)
	case *syntax.BinaryCmd:
		r.binary(ctx, c)
	case *syntax.IfClause:
		r.ifClause(ctx, c)
	case *syntax.WhileClause:
		r.loop(ctx, func() bool {
			r.quiet++
			r.stmts(ctx, c.Cond)
			r.quiet--
			return !r.stopped(ctx) && (r.status == 0) != c.Until
		}, c.Do)
	case *syntax.ForClause:
		r.forClause(ctx, c)
	case *syntax.CaseClause:
		r.caseClause(ctx, c)
	case *syntax.FuncDecl:
		r.declare(c)
	case *syntax.ArithmCmd:
		r.traceText(c)
		n, ok := r.arithm(ctx, "((", c.X)
		r.status = b2i(!ok || n == 0)
		r.failed(ctx)
	case *syntax.LetClause:
		r.status = 1
		for _, x := range c.Exprs {
			n, ok := r.arithm(ctx, "let", x)
			r.status = b2i(!ok || n == 0)
			if !ok {
				break
			}
		}
		r.failed(ctx)
	case *syntax.TestClause:
		r.testClause(ctx, c)
		r.failed(ctx)
	case *syntax.DeclClause:
		r.declClause(ctx, c)
		r.failed(ctx)
	case *syntax.TimeClause:
		r.timeClause(ctx, c)
	case *syntax.CoprocClause:
		r.background(ctx, c.Stmt)
	default:
		r.errorf("syntax error")
		r.status = 2
	}
}

// subshell runs f in a copy of the process, on this goroutine.
func (r *runner) subshell(ctx context.Context, f func(*runner)) {
	c := r.fork()
	defer c.end()
	c.guard(func() {
		f(c)
		c.exitTrap(ctx)
	})
	r.status = c.status
}

func (r *runner) binary(ctx context.Context, c *syntax.BinaryCmd) {
	switch c.Op {
	case syntax.AndStmt, syntax.OrStmt:
		r.quiet++
		r.stmt(ctx, c.X)
		r.quiet--
		if !r.stopped(ctx) && (r.status == 0) == (c.Op == syntax.AndStmt) {
			r.stmt(ctx, c.Y)
		}
	default:
		r.pipeline(ctx, c)
		r.failed(ctx)
	}
}

type stage struct {
	st   *syntax.Stmt
	errs bool // |&
}

// stages flattens a | b | c, which parses as ((a | b) | c).
func stages(c *syntax.BinaryCmd) []stage {
	out := []stage{{st: c.Y}}
	for {
		errs := c.Op == syntax.PipeAll
		x, ok := c.X.Cmd.(*syntax.BinaryCmd)
		if !ok || x.Op != syntax.Pipe && x.Op != syntax.PipeAll || len(c.X.Redirs) > 0 || c.X.Negated || c.X.Background {
			out = append(out, stage{st: c.X, errs: errs})
			slices.Reverse(out)
			return out
		}
		out = append(out, stage{st: x.Y, errs: errs})
		c = x
	}
}

// pipeline runs each stage in a copy of the shell: the last on this goroutine, the others on their own.
func (r *runner) pipeline(ctx context.Context, c *syntax.BinaryCmd) {
	ss := stages(c)
	status := make([]int, len(ss))
	type result struct{ i, status int }
	done := make(chan result, len(ss))
	b, started := r.b, 0
	var in *file
	for i, s := range ss {
		sub := r.fork()
		if in != nil {
			sub.fds.set(0, in)
			in = nil
		}
		if i == len(ss)-1 {
			sub.guard(func() { sub.stmt(ctx, s.st); sub.exitTrap(ctx) })
			status[i] = sub.status
			sub.end()
			break
		}
		p := newPipe(64 << 10)
		sub.fds.set(1, newFile(writeEnd{p: p}))
		if s.errs {
			sub.fds.set(2, sub.fds[1].dup())
		}
		in = newFile(readEnd{p: p})
		if !r.b.stage(ctx) {
			sub.end()
			in.drop()
			if ctx.Err() == nil {
				r.errorf("fork: retry: Resource temporarily unavailable")
			}
			status[len(ss)-1] = 254
			break
		}
		started++
		sub.pid = r.pid + 1 + i
		r.sys.Sess.Go(func() {
			defer func() { done <- result{i, sub.status} }()
			defer b.unstage()
			b.enter()
			defer b.leave()
			defer sub.end()
			sub.guard(func() { sub.stmt(ctx, s.st); sub.exitTrap(ctx) })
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
	r.pipes = status
	r.status = status[len(status)-1]
	if r.opts.pipefail {
		for _, s := range status {
			if s != 0 {
				r.status = s
			}
		}
	}
}

func (r *runner) ifClause(ctx context.Context, c *syntax.IfClause) {
	for c != nil {
		if len(c.Cond) > 0 {
			r.quiet++
			r.stmts(ctx, c.Cond)
			r.quiet--
			if r.stopped(ctx) {
				return
			}
		} else {
			r.status = 0 // else
		}
		if r.status == 0 {
			r.stmts(ctx, c.Then)
			return
		}
		r.status = 0
		c = c.Else
	}
}

// loop runs body while next says so, minding break and continue.
func (r *runner) loop(ctx context.Context, next func() bool, body []*syntax.Stmt) {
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

func (r *runner) forClause(ctx context.Context, c *syntax.ForClause) {
	if l, ok := c.Loop.(*syntax.CStyleLoop); ok {
		eval := func(x syntax.ArithmExpr) (int, bool) {
			if x == nil {
				return 1, true
			}
			return r.arithm(ctx, "((", x)
		}
		if _, ok := eval(l.Init); !ok {
			r.status = 1
			return
		}
		first, bad := true, false
		r.loop(ctx, func() bool {
			if !first {
				if _, ok := eval(l.Post); !ok {
					bad = true
					return false
				}
			}
			first = false
			n, ok := eval(l.Cond)
			bad = !ok
			return ok && n != 0
		}, c.Do)
		if bad && r.flow == flowNone {
			r.status = 1
		}
		return
	}
	l, ok := c.Loop.(*syntax.WordIter)
	if !ok || l.Name == nil {
		return
	}
	name := l.Name.Value
	if !syntax.ValidName(name) {
		if r.dash {
			r.errorf("Syntax error: Bad for loop variable")
			r.status, r.flow = 2, flowExit
			return
		}
		r.errorf("`%s': not a valid identifier", name)
		r.status = 1
		return
	}
	items := r.args
	if l.InPos.IsValid() {
		if items, ok = r.fields(ctx, l.Items); !ok {
			return
		}
	}
	r.status = 0
	if c.Select {
		r.selectLoop(ctx, name, items, c.Do)
		return
	}
	i := 0
	r.loop(ctx, func() bool {
		if i == len(items) {
			return false
		}
		r.traceText(l)
		if !r.setVar(name, items[i]) {
			r.status = 1
			return false
		}
		i++
		return true
	}, c.Do)
}

func (r *runner) selectLoop(ctx context.Context, name string, items []string, body []*syntax.Stmt) {
	if len(items) == 0 {
		return
	}
	menu := true
	r.loop(ctx, func() bool {
		if menu {
			for i, s := range items[:min(len(items), 1000)] {
				r.printErr(fmt.Sprintf("%d) %s\n", i+1, s))
			}
		}
		prompt := "#? "
		if v := r.getVar("PS3"); v != "" {
			prompt = v
		}
		r.printErr(prompt)
		line, eof := r.readLine(ctx, 0, '\n', maxValue)
		if eof && line == "" {
			r.printErr("\n")
			r.status = 1
			return false
		}
		r.setVar("REPLY", line)
		menu = line == ""
		choice := ""
		if n := atoi(strings.TrimSpace(line)); n > 0 && n <= len(items) {
			choice = items[n-1]
		}
		return r.setVar(name, choice)
	}, body)
}

func (r *runner) caseClause(ctx context.Context, c *syntax.CaseClause) {
	if r.opts.xtrace {
		r.printErr(r.getVar("PS4") + "case " + r.text(c.Word) + " in\n")
	}
	word, ok := r.literal(ctx, c.Word)
	if !ok {
		return
	}
	r.status = 0
	hit := false
	for _, it := range c.Items {
		for i := 0; i < len(it.Patterns) && !hit; i++ {
			pat, ok := r.pattern(ctx, it.Patterns[i])
			if !ok {
				return
			}
			hit = r.match(pat, word)
		}
		if !hit {
			continue
		}
		r.stmts(ctx, it.Stmts)
		switch it.Op {
		case syntax.Fallthrough: // ;& runs the next item whatever its pattern
		case syntax.Resume: // ;;& goes on testing
			hit = false
		default:
			return
		}
		if r.stopped(ctx) {
			return
		}
	}
}

func (r *runner) declare(c *syntax.FuncDecl) {
	if c.Name == nil || c.Body == nil {
		r.status = 1
		return
	}
	name := r.decode(c.Name.Value)
	f := &function{body: c.Body, src: r.src, size: int64(c.Body.End().Offset()-c.Body.Pos().Offset())*4 + 512}
	r.unshare()
	if old := r.funcs[name]; old != nil {
		r.charge(-old.size)
	}
	if !r.charge(f.size) {
		return
	}
	r.funcs[name] = f
	r.status = 0
}

// function calls f with its own positional parameters and local variables.
func (r *runner) function(ctx context.Context, name string, f *function, args []string) {
	if r.depth++; r.depth > maxDepth {
		r.depth--
		r.crash()
		return
	}
	saved := *r
	r.args, r.src, r.base, r.optpos = args, f.src, 0, 0
	r.calls = append([]string{name}, r.calls...)
	r.vars = &scope{vars: map[string]expand.Variable{}, up: r.vars, function: true}
	r.loops = 0
	r.stmt(ctx, f.body)
	if r.flow == flowReturn {
		r.flow = flowNone
	}
	r.dropScope()
	r.args, r.src, r.base, r.optpos = saved.args, saved.src, saved.base, saved.optpos
	r.calls, r.loops, r.line = saved.calls, saved.loops, saved.line
	r.depth--
}

func (r *runner) timeClause(ctx context.Context, c *syntax.TimeClause) {
	start := time.Now()
	r.b.mu.Lock()
	r.b.advance()
	used := r.b.used
	r.b.mu.Unlock()
	r.status = 0
	if c.Stmt != nil {
		r.stmt(ctx, c.Stmt)
	}
	real := time.Since(start)
	r.b.mu.Lock()
	r.b.advance()
	used = r.b.used - used
	r.b.mu.Unlock()
	user, system := used*7/10, used*3/10
	if c.PosixFormat || r.dash {
		r.printErr(fmt.Sprintf("real %.2f\nuser %.2f\nsys %.2f\n", real.Seconds(), user.Seconds(), system.Seconds()))
		return
	}
	show := func(d time.Duration) string {
		return fmt.Sprintf("%dm%.3fs", int(d.Minutes()), (d % time.Minute).Seconds())
	}
	r.printErr(fmt.Sprintf("\nreal\t%s\nuser\t%s\nsys\t%s\n", show(real), show(user), show(system)))
}

// trap runs a trap's commands, keeping the status.
func (r *runner) trap(ctx context.Context, src string) {
	st, pipes := r.status, r.pipes
	r.inTrap = true
	r.eval(ctx, src)
	r.inTrap = false
	if r.flow != flowExit {
		r.status = st
	}
	r.pipes = pipes
}

func (r *runner) exitTrap(ctx context.Context) {
	t := r.traps["EXIT"]
	if t == "" || ctx.Err() != nil {
		return
	}
	delete(r.traps, "EXIT")
	r.flow = flowNone
	r.trap(ctx, t)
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
