package sys

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The units that a visitor writes are run as systemd would: this is how what they bring starts again, and its script is
// what is worth seeing. The machine's own units only have an entry in the process table.

// unitFile is what matters of a unit's file.
type unitFile struct {
	desc, kind, user, dir, restart, out string
	oom                                 string // OOMPolicy
	docs, wanted                        []string
	env, envFiles                       []string
	pre, start, post                    []string
	wait                                time.Duration // RestartSec
	after                               time.Duration // for a timer: when it first elapses
	remain                              bool
	loose                               bool // KillMode: what the unit started may outlive it
}

// parseUnit reads a unit file. What is not known is left alone, as systemd does.
func parseUnit(b []byte) (f unitFile) {
	f.wait = 100 * time.Millisecond
	text := strings.ReplaceAll(clip(string(b), 64<<10), "\\\n", " ")
	n, section := 0, ""
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if n++; n > 500 {
			break
		}
		if l[0] == '[' {
			section = l
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), clip(strings.TrimSpace(v), 8192)
		list := func(l *[]string, add ...string) {
			if v == "" {
				*l = nil // an empty value starts the list again
			} else if len(*l) < 32 {
				*l = append(*l, add...)
			}
		}
		switch section + k {
		case "[Unit]Description":
			f.desc = clip(v, 300)
		case "[Unit]Documentation":
			list(&f.docs, strings.Fields(v)...)
		case "[Install]WantedBy":
			list(&f.wanted, strings.Fields(v)...)
		case "[Service]Type":
			f.kind = v
		case "[Service]User":
			f.user = v
		case "[Service]WorkingDirectory":
			f.dir = v
		case "[Service]Restart":
			f.restart = v
		case "[Service]StandardOutput":
			f.out = v
		case "[Service]KillMode":
			f.loose = v == "process" || v == "none"
		case "[Service]OOMPolicy":
			f.oom = v
		case "[Service]RemainAfterExit":
			f.remain = truth(v)
		case "[Service]RestartSec":
			if d, ok := span(v); ok {
				f.wait = d
			}
		case "[Service]Environment":
			w, _ := words(v, nil)
			list(&f.env, w...)
		case "[Service]EnvironmentFile":
			list(&f.envFiles, v)
		case "[Service]ExecStartPre":
			list(&f.pre, v)
		case "[Service]ExecStart":
			list(&f.start, v)
		case "[Service]ExecStartPost":
			list(&f.post, v)
		case "[Timer]OnActiveSec", "[Timer]OnBootSec", "[Timer]OnStartupSec", "[Timer]OnUnitActiveSec":
			if d, ok := span(v); ok && (f.after == 0 || d < f.after) {
				f.after = max(d, time.Second)
			}
		case "[Timer]OnCalendar":
			if f.after == 0 {
				f.after = time.Minute
			}
		}
	}
	return f
}

func truth(s string) bool {
	return slices.Contains([]string{"1", "yes", "y", "true", "t", "on"}, strings.ToLower(s))
}

var spanUnits = map[string]time.Duration{"": time.Second, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second, "ms": time.Millisecond, "msec": time.Millisecond,
	"us": time.Microsecond, "usec": time.Microsecond, "m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute, "h": time.Hour, "hr": time.Hour, "hour": time.Hour,
	"hours": time.Hour, "d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour, "w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour}

// span reads "5", "1min 30s" or "2h".
func span(s string) (d time.Duration, ok bool) {
	for s = strings.ReplaceAll(s, " ", ""); s != ""; ok = true {
		i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if i < 0 {
			i = len(s)
		}
		n, err := strconv.ParseFloat(s[:i], 64)
		s = s[i:]
		j := strings.IndexAny(s, "0123456789")
		if j < 0 {
			j = len(s)
		}
		u, known := spanUnits[s[:j]]
		if err != nil || !known || n > 1e6 {
			return 0, false
		}
		d += time.Duration(n * float64(u))
		s = s[j:]
	}
	return d, ok
}

// words splits a command line as systemd does: quotes of both kinds, C's escapes, $VAR on its own as words and ${VAR}
// inside one. A nil env leaves variables alone. ok is false for a line that systemd would not take.
func words(s string, env func(string) string) (l []string, ok bool) {
	for i := 0; i < len(s); {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		var w strings.Builder
		start, quoted, quote := i, false, byte(0)
		for ; i < len(s); i++ {
			c := s[i]
			switch {
			case quote != 0 && c == quote:
				quote = 0
				continue
			case quote == 0 && (c == ' ' || c == '\t'):
			case quote == 0 && (c == '"' || c == '\'') && w.Len() == 0 && !quoted:
				quote, quoted = c, true
				continue
			case c == '\\' && i+1 < len(s):
				i++
				if at := strings.IndexByte(`abfnrtv\"'s`, s[i]); at >= 0 {
					w.WriteByte("\a\b\f\n\r\t\v\\\"' "[at])
				} else {
					w.WriteByte('\\')
					w.WriteByte(s[i])
				}
				continue
			case c == '$' && env != nil && i+1 < len(s) && s[i+1] == '$':
				i++
				w.WriteByte('$')
				continue
			case c == '$' && env != nil && i+1 < len(s) && s[i+1] == '{':
				if n := strings.IndexByte(s[i:], '}'); n > 0 {
					w.WriteString(env(s[i+2 : i+n]))
					i += n
					continue
				}
				w.WriteByte(c)
				continue
			default:
				w.WriteByte(c)
				continue
			}
			break
		}
		if quote != 0 {
			return nil, false
		}
		if len(l) >= 1024 {
			return l, true
		}
		if name, is := strings.CutPrefix(s[start:i], "$"); is && env != nil && name != "" && name[0] != '$' && name[0] != '{' {
			l = append(l, strings.Fields(env(name))...)
			continue
		}
		l = append(l, w.String())
	}
	return l, true
}

// ran is what became of a process of a unit.
type ran struct {
	PID        int
	Which      string // ExecStart and the like
	Line       string
	Code, Sig  int
	Over       bool
	Terminated bool // by a signal, Sig
}

// text is the end of a process as systemctl and the journal put it.
func (r ran) text(status bool) string {
	if r.Terminated {
		n := shell.SignalName(r.Sig)
		return fmt.Sprintf("code=killed, %s=%s", pick(status, "signal", "status"), pick(status, n, fmt.Sprintf("%d/%s", r.Sig, n)))
	}
	n := map[int]string{0: "SUCCESS", 1: "FAILURE", 2: "INVALIDARGUMENT", 3: "NOTIMPLEMENTED", 4: "NOPERMISSION", 5: "NOTINSTALLED", 6: "NOTCONFIGURED", 7: "NOTRUNNING", 200: "CHDIR", 203: "EXEC", 217: "USER"}[r.Code]
	if n == "" || status && r.Code > 1 && r.Code < 200 {
		return fmt.Sprintf("code=exited, status=%d", r.Code) + pick(status || n != "", "", "/n/a")
	}
	return fmt.Sprintf("code=exited, status=%d/%s", r.Code, n)
}

func (r ran) failed() bool {
	return r.Terminated && r.Sig != 1 && r.Sig != 2 && r.Sig != 13 && r.Sig != 15 || !r.Terminated && r.Code != 0
}

// The states of the visitor's units are one record in the overlay that several sessions may write.
var unitLock sync.Mutex

const maxUnits = 128

// setUnit stores what became of one unit.
func setUnit(p *shell.Proc, st map[string]unitState, name string, s unitState) {
	unitLock.Lock()
	defer unitLock.Unlock()
	all := loadUnits(p)
	if _, had := all[name]; !had && len(all) >= maxUnits {
		return
	}
	all[name] = s
	if s == (unitState{}) {
		delete(all, name)
	}
	store(p, "units", all)
	if st != nil {
		st[name] = s
	}
}

// logUnit writes a line to the journal. An empty prog is systemd itself.
func logUnit(p *shell.Proc, unit, prog string, pid int, f string, a ...any) {
	if prog == "" {
		prog, pid = "systemd", 1
	}
	box.Note(p.Deps, p.FS.Overlay(), world.LogLine{At: p.Now(), Unit: unit, Prog: prog, PID: pid, Text: clip(fmt.Sprintf(f, a...), 500)})
}

// jobs are the units that run here, by the files of whose they are.
var jobs = struct {
	sync.Mutex
	m map[jobKey]*job
}{m: map[jobKey]*job{}}

type jobKey struct {
	of   *vfs.Overlay
	unit string
}

type job struct {
	stop func()
	off  bool // it was stopped
	over bool // nothing of it runs any more, or will
}

// goes reports whether a unit runs or is about to again, which its state does not say in the moment between the two.
func (k jobKey) goes() bool {
	jobs.Lock()
	defer jobs.Unlock()
	j := jobs.m[k]
	return j != nil && !j.over
}

// end stops what runs of a unit. It reports whether anything did.
func (k jobKey) end() bool {
	jobs.Lock()
	j := jobs.m[k]
	delete(jobs.m, k)
	if j != nil {
		j.off = true
	}
	jobs.Unlock()
	if j != nil && j.stop != nil {
		j.stop()
	}
	return j != nil
}

// endJobs stops all units of a source: its machine starts again.
func endJobs(o *vfs.Overlay) {
	jobs.Lock()
	var l []jobKey
	for k := range jobs.m {
		if k.of == o {
			l = append(l, k)
		}
	}
	jobs.Unlock()
	for _, k := range l {
		k.end()
	}
}

// mine reports whether j is still what the unit runs as.
func (k jobKey) mine(j *job) bool {
	jobs.Lock()
	defer jobs.Unlock()
	return jobs.m[k] == j
}

const (
	settles   = 150 * time.Millisecond // for a service that ends at once to be seen to
	startWait = 90 * time.Second       // DefaultTimeoutStartSec
	maxRuns   = 20                     // of a unit that starts again whenever it ends
)

// supervisor runs one unit.
type supervisor struct {
	p    *shell.Proc
	u    unit
	f    unitFile
	k    jobKey
	j    *job
	s    unitState
	up   chan bool // whether it started, once that is known
	told sync.Once
	idle bool // its main process is only an entry in the table, which ends when somebody kills it
}

func (v *supervisor) report(ok bool) { v.told.Do(func() { v.up <- ok }) }

func (v *supervisor) save() {
	if v.k.mine(v.j) {
		setUnit(v.p, nil, v.u.name, v.s)
	}
}

func (v *supervisor) log(f string, a ...any) {
	if v.k.mine(v.j) {
		logUnit(v.p, v.u.name, "", 0, f, a...)
	}
}

// title is how the journal names a unit.
func (u unit) title() string {
	if u.desc == u.full() {
		return u.full()
	}
	return u.full() + " - " + u.desc
}

func (u unit) full() string { return u.name + pick(strings.Contains(u.name, "."), "", ".service") }

// launchUnit has a unit of the visitor's run, and waits until systemctl start would return.
func launchUnit(ctx context.Context, p *shell.Proc, u unit, st map[string]unitState, wait bool) bool {
	v := &supervisor{p: p, u: u, f: u.unitFile, k: jobKey{p.FS.Overlay(), u.name}, j: &job{}, s: st[u.name], up: make(chan bool, 1)}
	v.k.end()
	v.s = unitState{Masked: v.s.Masked, On: true, Since: p.Now().Unix(), Sub: "start"}
	jobs.Lock()
	jobs.m[v.k] = v.j
	jobs.Unlock()
	after := time.Duration(0)
	if strings.HasSuffix(u.name, ".timer") {
		v.s.Sub = "waiting"
		after = min(max(v.f.after, time.Second), 2*time.Minute)
		v.log("Started %s.", u.title())
	}
	v.save()
	over, stop, ok := p.Apart(after, v.run)
	if !ok { // too much goes on already, so it only looks as if
		jobs.Lock()
		delete(jobs.m, v.k)
		jobs.Unlock()
		pretend(p, u, st)
		return true
	}
	jobs.Lock()
	if v.j.stop = stop; v.j.off {
		defer stop()
	}
	jobs.Unlock()
	good := true
	if after == 0 && wait {
		select {
		case good = <-v.up:
		case <-ctx.Done():
		case <-time.After(startWait):
		}
		if good && v.f.simple() {
			select {
			case <-over:
			case <-time.After(settles):
			}
		}
	}
	st[u.name] = loadUnits(p)[u.name]
	return good
}

func (f unitFile) simple() bool { return f.kind != "oneshot" && f.kind != "forking" }

// run is systemd's part: it starts the unit, sees it end, and starts it again if the file says so.
func (v *supervisor) run(ctx context.Context, p *shell.Proc) {
	defer v.report(true)
	defer func() {
		jobs.Lock()
		defer jobs.Unlock()
		v.j.over = v.s.Sub != "running" && v.s.Sub != "exited"
	}()
	if name, is := strings.CutSuffix(v.u.name, ".timer"); is {
		if u := findUnit(p, name, loadUnits(p)); u.found && u.base == nil && len(u.start) > 0 {
			recordUnit(p, "timer", u)
			launchUnit(ctx, p, u, loadUnits(p), true)
		}
		return
	}
	v.p = p
	var starts []time.Time
	for n := range maxRuns {
		if v.f.simple() {
			v.s.Sub = "running"
		} else {
			v.log("Starting %s...", v.u.title())
		}
		ok := v.once(ctx, n)
		if ctx.Err() != nil || !v.k.mine(v.j) {
			v.outlive(ctx)
			return
		}
		if v.idle {
			return
		}
		again := map[string]bool{"always": true, "on-failure": !ok, "on-success": ok, "on-abnormal": v.s.Main.Terminated && !ok, "on-abort": v.s.Main.Terminated && !ok}[v.f.restart]
		if v.s.Sub == "exited" || !again {
			return
		}
		if v.s.Sub = "auto-restart"; ok {
			v.s.Result = ""
		}
		v.save()
		if !p.Sleep(ctx, v.f.wait) || !v.k.mine(v.j) {
			return
		}
		v.log("Scheduled restart job, restart counter is at %d.", n+1)
		starts = append(starts, time.Now())
		if len(starts) >= 5 && time.Since(starts[len(starts)-5]) < 10*time.Second {
			v.log("Start request repeated too quickly.")
			v.log("Failed with result '%s'.", pick(v.s.Result == "", "start-limit-hit", v.s.Result))
			v.log("Failed to start %s.", v.u.title())
			v.s.Sub, v.s.Result = "failed", pick(v.s.Result == "", "start-limit-hit", v.s.Result)
			v.save()
			return
		}
	}
}

// outlive keeps a service in the process table when it has had its time here: it would still run.
func (v *supervisor) outlive(ctx context.Context) {
	if ctx.Err() == nil || !v.k.mine(v.j) || v.s.Sub != "running" {
		return
	}
	u := v.u
	if v.f.kind == "forking" && v.s.Main.Line != "" {
		u.exec = v.s.Main.Line // the daemon, not what started it
	}
	pretend(v.p, u, map[string]unitState{u.name: v.s})
}

// once runs the unit's programs and says how it went. The state is the one that the unit is left in.
func (v *supervisor) once(ctx context.Context, n int) bool {
	v.s.Since, v.s.Result, v.s.Main, v.s.Pre, v.s.PID = v.p.Now().Unix(), "", ran{}, ran{}, 0
	begun := time.Now()
	have := map[int]bool{}
	for _, x := range v.p.Procs.List() {
		have[x.PID] = true
	}
	fail := func(r ran, control bool) bool {
		who := v.u.full()
		v.log("%s: %s process exited, %s", who, pick(control, "Control", "Main"), r.text(false))
		v.s.Result = pick(r.Terminated, "signal", "exit-code")
		v.log("%s: Failed with result '%s'.", who, v.s.Result)
		if v.s.Sub != "running" {
			v.log("Failed to start %s.", v.u.title())
		}
		v.s.Sub, v.s.PID, v.s.Since, v.s.Took = "failed", 0, v.p.Now().Unix(), time.Since(begun).Milliseconds()
		v.save()
		v.report(false)
		return false
	}
	for _, l := range v.f.pre {
		if r, soft := v.exec(ctx, "ExecStartPre", l, nil); !soft && r.failed() {
			v.s.Pre = r
			return fail(r, true)
		}
	}
	simple := v.f.simple()
	var last ran
	for _, l := range v.f.start {
		if n == 0 {
			record(v.p, event.Event{Kind: Service, Command: l, File: v.u.file, Data: map[string]any{"unit": v.u.name, "action": "run"}})
		}
		r, soft := v.exec(ctx, "ExecStart", l, func(pid int) {
			if v.s.PID = pid; simple {
				v.s.Main = ran{PID: pid, Which: "ExecStart", Line: l}
				v.log("Started %s.", v.u.title())
				v.save()
				v.report(true)
				return
			}
			v.save()
		})
		if last = r; ctx.Err() != nil || !v.k.mine(v.j) {
			return false
		}
		if v.s.PID = 0; v.f.kind != "forking" {
			v.s.Main = r
		}
		if !soft && r.failed() {
			v.s.Pre = r
			if simple {
				v.report(true) // it did start
			}
			return fail(r, v.f.kind == "forking")
		}
	}
	for _, l := range v.f.post {
		v.exec(ctx, "ExecStartPost", l, nil)
	}
	v.s.Pre, v.s.Took = last, time.Since(begun).Milliseconds()
	if v.f.kind == "forking" {
		for _, x := range v.p.Procs.List() {
			if !have[x.PID] && x.PPID == 1 && x.TTY == "?" && !strings.HasPrefix(x.Args, "sshd: ") {
				v.s.PID, v.s.Sub = x.PID, "running"
				if !v.u.sysv {
					v.s.Main = ran{PID: x.PID, Line: x.Args}
				}
				break
			}
		}
		if v.s.PID != 0 {
			v.log("Started %s.", v.u.title())
			v.save()
			v.report(true)
			return v.lives(ctx, fail)
		}
	}
	if v.s.Since = v.p.Now().Unix(); !v.f.remain {
		v.log("%s: Deactivated successfully.", v.u.full())
	}
	if !simple {
		v.log("%s %s.", pick(v.f.kind == "oneshot", "Finished", "Started"), v.u.title())
	}
	v.s.Sub = pick(v.f.remain, "exited", "dead")
	v.save()
	return true
}

// lives waits for the end of the process that a forking unit left behind, which is what the unit is from then on.
func (v *supervisor) lives(ctx context.Context, fail func(ran, bool) bool) bool {
	r := &v.s.Main
	if v.u.sysv {
		r = &ran{PID: v.s.PID}
	}
	ok := false
	if r.Code, r.Sig, ok = v.p.Procs.Over(ctx, v.s.PID); !ok || !v.k.mine(v.j) {
		v.idle = ctx.Err() == nil
		return true
	}
	if r.Over, r.Terminated = true, r.Sig != 0; !v.f.loose {
		v.p.Sweep()
	}
	if r.failed() {
		return fail(*r, false)
	}
	v.log("%s: Deactivated successfully.", v.u.full())
	v.s.Sub, v.s.PID, v.s.Since = "dead", 0, v.p.Now().Unix()
	v.save()
	return true
}

// exec runs one line of the file. soft is for one that may fail: it begins with "-".
func (v *supervisor) exec(ctx context.Context, which, line string, began func(int)) (r ran, soft bool) {
	line, soft = commandOf(line)
	r = ran{Which: which, Line: clip(line, 1024), Over: true}
	p, u := v.p, shell.User{Name: "root"}
	fails := func(code int) (ran, bool) { // systemd's own child, before it becomes the program
		r.PID = p.Procs.Add(shell.Process{PPID: 1, User: u.Name, TTY: "?", Stat: "Ss", Start: p.Now(), Cgroup: groupOf(p, v.u.full()), Args: "(" + clip(path.Base(strings.Fields(line + " x")[0]), 8) + ")"})
		p.Procs.Kill(r.PID)
		if r.Code = code; began != nil {
			began(r.PID)
		}
		return r, soft
	}
	if v.f.user != "" {
		var ok bool
		if u, ok = userOf(p, v.f.user); !ok {
			return fails(217)
		}
	} else {
		u, _ = p.LookupUser("root")
	}
	q := p.As(u)
	env := []string{"PATH=" + unitPath}
	if b, err := rootFS(p).ReadFile("/etc/default/locale"); err == nil {
		for l := range strings.Lines(string(b)) {
			if strings.HasPrefix(l, "LANG=") {
				env = append(env, "LANG="+strings.Trim(strings.TrimSpace(l[5:]), `"`))
			}
		}
	}
	if v.f.user != "" {
		env = append(env, "HOME="+u.Home, "LOGNAME="+u.Name, "USER="+u.Name, "SHELL="+u.Shell)
	}
	id := p.Deps.Machine.Seed.Hex(fmt.Sprint("invocation/", v.u.name, v.s.Since), 32)
	env = append(append(env, "INVOCATION_ID="+id), v.f.env...)
	for _, f := range v.f.envFiles {
		b, _ := rootFS(p).ReadFile(strings.TrimPrefix(f, "-"))
		for l := range strings.Lines(clip(string(b), 16<<10)) {
			if k, x, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k != "" && k[0] != '#' {
				env = append(env, k+"="+strings.Trim(x, `"'`))
			}
		}
	}
	q = q.Bare(env...)
	argv, _ := words(specifiers(p, v.u, line), q.Getenv)
	if len(argv) == 0 {
		return fails(203)
	}
	q.Dir = "/"
	if d := strings.TrimPrefix(v.f.dir, "-"); d == "~" {
		q.Dir = u.Home
	} else if d != "" {
		if i, err := q.FS.Stat(d); err == nil && i.Mode.IsDir() {
			q.Dir = d
		} else if d == v.f.dir {
			return fails(200)
		}
	}
	file := program(q, argv[0])
	if i, err := q.FS.Stat(file); file == "" || err != nil || !i.Mode.IsRegular() || i.Mode&0o111 == 0 {
		return fails(203)
	}
	out := &journalWriter{v: v, prog: path.Base(argv[0]), mute: v.f.out == "null"}
	q.Stdout, q.Stderr, q.Unit = out, out, v.u.name
	r.Code, r.Sig = q.Serve(ctx, func(pid int) {
		r.PID, out.pid = pid, pid
		if began != nil {
			began(pid)
		}
	}, file, argv...)
	r.Terminated = r.Sig != 0
	out.flush()
	return r, soft
}

const unitPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// commandOf takes the characters off a line that say how to run it.
func commandOf(l string) (line string, soft bool) {
	line = strings.TrimLeft(l, "-@+!:|")
	return line, strings.Contains(l[:len(l)-len(line)], "-")
}

// program finds an absolute path, or a name in systemd's own path.
func program(p *shell.Proc, name string) string {
	if strings.HasPrefix(name, "/") {
		return name
	}
	for d := range strings.SplitSeq(unitPath, ":") {
		if i, err := p.FS.Stat(d + "/" + name); err == nil && i.Mode.IsRegular() {
			return d + "/" + name
		}
	}
	return ""
}

// specifiers replaces %n and its like.
func specifiers(p *shell.Proc, u unit, s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	_, inst, _ := strings.Cut(u.name, "@")
	base, _, _ := strings.Cut(u.name, "@")
	return strings.NewReplacer("%%", "%", "%n", u.full(), "%N", u.name, "%p", base, "%i", inst, "%I", inst, "%H", hostName(p), "%h", "/root", "%u", "root", "%U", "0", "%t", "/run", "%T", "/tmp", "%S", "/var/lib").Replace(s)
}

// journalWriter is what a unit prints on, a line of the journal at a time.
type journalWriter struct {
	mu   sync.Mutex
	v    *supervisor
	prog string
	pid  int
	mute bool
	b    []byte
	n    int
}

func (w *journalWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, b[:min(len(b), 4096)]...)
	for {
		i := bytes.IndexByte(w.b, '\n')
		if i < 0 {
			break
		}
		w.line(w.b[:i])
		w.b = w.b[i+1:]
	}
	if len(w.b) > 2048 {
		w.line(w.b)
		w.b = nil
	}
	return len(b), nil
}

func (w *journalWriter) line(b []byte) {
	if w.n++; w.mute || w.n > 100 || len(b) == 0 || !w.v.k.mine(w.v.j) {
		return
	}
	logUnit(w.v.p, w.v.u.name, w.prog, w.pid, "%s", event.Printable(b))
}

func (w *journalWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.b) > 0 {
		w.line(w.b)
		w.b = nil
	}
}

// sysv makes the unit that systemd's generator makes of a script in /etc/init.d.
func sysv(p *shell.Proc, u *unit) bool {
	f := "/etc/init.d/" + u.name
	b, err := rootFS(p).ReadFile(f)
	if i, bad := rootFS(p).Stat(f); err != nil || bad != nil || i.Mode&0o111 == 0 {
		return false
	}
	u.file, u.found, u.sysv, u.docs = f, true, true, "man:systemd-sysv-generator(8)"
	u.unitFile = unitFile{kind: "forking", remain: true, start: []string{f + " start"}}
	u.exec = f + " start"
	in := false
	for l := range strings.Lines(clip(string(b), 16<<10)) {
		if strings.HasPrefix(l, "### BEGIN INIT INFO") {
			in = true
		} else if strings.HasPrefix(l, "### END INIT INFO") {
			break
		} else if s, ok := strings.CutPrefix(l, "# Short-Description:"); ok && in {
			u.desc = "LSB: " + clip(strings.TrimSpace(s), 200)
		}
	}
	links, _ := rootFS(p).ReadDir("/etc/rc5.d")
	for _, x := range links {
		if len(x.Name) > 3 && x.Name[0] == 'S' && x.Name[3:] == u.name {
			u.enabled = true
		}
	}
	return true
}

// rcLinks makes or removes the links that start a script of /etc/init.d with the machine.
func rcLinks(p *shell.Proc, name string, on bool) {
	r := rootFS(p)
	for _, l := range "0123456" {
		dir := "/etc/rc" + string(l) + ".d"
		have, _ := r.ReadDir(dir)
		for _, x := range have {
			if len(x.Name) > 3 && (x.Name[0] == 'S' || x.Name[0] == 'K') && x.Name[3:] == name {
				_ = r.Remove(dir + "/" + x.Name)
			}
		}
		_ = r.MkdirAll(dir, 0o755)
		_ = r.Symlink("../init.d/"+name, dir+"/"+pick(on && l >= '2' && l <= '5', "S01", "K01")+name)
	}
}

func updateRC(_ context.Context, p *shell.Proc) int {
	o, _ := getopt("f n", p.Args)
	if o == nil || len(o.args) < 2 {
		warn(p, "update-rc.d: error: not enough arguments\nusage: update-rc.d [-f] <basename> remove\n       update-rc.d [-f] <basename> defaults\n       update-rc.d [-f] <basename> defaults-disabled\n       update-rc.d <basename> disable|enable [S|2|3|4|5]")
		return 1
	}
	name, verb := path.Base(clip(o.args[0], 200)), o.args[1]
	if _, err := rootFS(p).Stat("/etc/init.d/" + name); err != nil && verb != "remove" {
		if findUnit(p, name, loadUnits(p)).found {
			return 0
		}
		warn(p, "update-rc.d: error: unable to read /etc/init.d/%s", name)
		return 1
	}
	switch verb {
	case "remove":
		for _, l := range "0123456" {
			dir := "/etc/rc" + string(l) + ".d/"
			have, _ := p.FS.ReadDir(dir)
			for _, x := range have {
				if len(x.Name) > 3 && x.Name[3:] == name {
					_ = p.FS.Remove(dir + x.Name)
				}
			}
		}
		return 0
	case "defaults", "enable", "defaults-disabled", "disable":
		if !root(p) {
			warn(p, "insserv: Permission denied\nupdate-rc.d: error: insserv rejected the script header")
			return 1
		}
		on := verb == "defaults" || verb == "enable"
		rcLinks(p, name, on)
		if u := (unit{name: name}); on && sysv(p, &u) {
			recordUnit(p, "enable", u)
		}
		return 0
	}
	warn(p, "update-rc.d: error: usage: update-rc.d [-f] <basename> remove")
	return 1
}

func (u unit) static() bool {
	return u.base == nil && u.file != "" && !u.sysv && !u.enabled && len(u.unitFile.wanted) == 0 && len(u.start) > 0
}

// filed is the state of the unit's file.
func (u unit) filed() string {
	switch {
	case u.masked:
		return "masked"
	case u.sysv:
		return "generated"
	case u.static():
		return "static"
	case u.enabled:
		return "enabled"
	}
	return "disabled"
}

// bad says why systemd would not have the file at all: "none" for a reason that it does not log like the others.
func (u unit) bad(p *shell.Proc) string {
	if u.base != nil || u.file == "" || quietOn(p.Deps.Machine)[u.name] != "" || strings.HasSuffix(u.name, ".timer") || strings.Contains(u.name, ".") && !strings.HasSuffix(u.name, ".service") {
		return ""
	}
	if len(u.start) == 0 {
		return "none"
	}
	for _, l := range u.start {
		line, _ := commandOf(l)
		w, ok := words(line, nil)
		if !ok || len(w) == 0 {
			return u.file + ": Invalid syntax, ignoring: " + clip(l, 200)
		}
		if strings.Contains(w[0], "/") && w[0][0] != '/' && w[0][0] != '%' {
			b, _ := rootFS(p).ReadFile(u.file)
			n := 1 + strings.Count(string(b[:max(0, bytes.Index(b, []byte("ExecStart")))]), "\n")
			return fmt.Sprintf("%s:%d: Neither a valid executable name nor an absolute path: %s", u.file, n, clip(w[0], 200))
		}
	}
	return ""
}

const noInstall = "The unit files have no installation config (WantedBy=, RequiredBy=, UpheldBy=,\nAlso=, or Alias= settings in the [Install] section, and DefaultInstance= for\n" +
	"template units). This means they are not meant to be enabled or disabled using systemctl.\n \nPossible reasons for having these kinds of units are:\n" +
	"• A unit may be statically enabled by being symlinked from another unit's\n  .wants/, .requires/, or .upholds/ directory.\n" +
	"• A unit's purpose may be to act as a helper for some other unit which has\n  a requirement dependency on it.\n" +
	"• A unit may be started when needed via activation (socket, path, timer,\n  D-Bus, udev, scripted systemctl call, ...).\n" +
	"• In case of template units, the unit is meant to be enabled with some\n  instance name specified."

// status is what systemctl status says of a unit, without its journal.
func (u unit) status(p *shell.Proc) string {
	active, sub := u.state()
	dot := map[string]string{"active": "●", "activating": "●", "failed": "×"}[active]
	if dot == "" {
		dot = "○"
	}
	if active == "failed" {
		sub = "Result: " + u.now.Result
	} else if u.now.Result != "" && active != "inactive" {
		sub += ") (Result: " + u.now.Result
	}
	sub += ")"
	if color := map[string]string{"active": "\x1b[0;1;32m", "failed": "\x1b[0;1;31m", "activating": "\x1b[0;1;33m"}[active]; p.IsTTY(1) && color != "" {
		dot, active = color+dot+"\x1b[0m", color+active
		sub += "\x1b[0m"
	}
	var b strings.Builder
	name := dot + " " + u.full()
	if u.desc != u.full() {
		name += " - " + u.desc
	}
	loaded := fmt.Sprintf("loaded (%s; %s; preset: enabled)", u.file, u.filed())
	switch why := u.bad(p); {
	case why != "":
		loaded = "bad-setting (Reason: Unit " + u.full() + " has a bad unit file setting.)"
	case u.masked:
		loaded = "masked (Reason: Unit " + u.full() + " is masked.)"
	case u.static() || u.sysv:
		loaded = fmt.Sprintf("loaded (%s; %s)", u.file, u.filed())
	}
	fmt.Fprintf(&b, "%s\n     Loaded: %s\n", name, loaded)
	for i, f := range dropIns(p, u) {
		if i == 0 {
			b.WriteString("    Drop-In: " + path.Dir(f) + "\n             └─")
		} else {
			b.WriteString(", ")
		}
		b.WriteString(path.Base(f))
	}
	if strings.HasSuffix(b.String(), ".conf") {
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "     Active: %s (%s", active, sub)
	if !u.since.IsZero() {
		fmt.Fprintf(&b, " since %s; %s ago", u.since.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(p.Now().Sub(u.since)))
	}
	b.WriteByte('\n')
	if a, _ := u.state(); (a == "inactive" || a == "failed") && u.now.Main.PID != 0 && u.kind != "oneshot" {
		fmt.Fprintf(&b, "   Duration: %s\n", tookText(u.now.Took))
	}
	if name, is := strings.CutSuffix(u.name, ".timer"); is && u.active {
		at := u.since.Add(max(u.after, time.Second))
		for now := p.Now(); !at.After(now); {
			at = at.Add(max(u.after, time.Second) * (1 + now.Sub(at)/max(u.after, time.Second)))
		}
		fmt.Fprintf(&b, "    Trigger: %s; %s left\n   Triggers: ● %s.service\n", at.UTC().Format("Mon 2006-01-02 15:04:05 MST"), sinceText(at.Sub(p.Now())), name)
	}
	if u.docs != "" {
		b.WriteString("       Docs: " + u.docs + "\n")
	}
	if r := u.now.Pre; r.PID != 0 && (u.now.Sub != "running" || u.kind == "forking") {
		fmt.Fprintf(&b, "    Process: %d %s=%s (%s)\n", r.PID, r.Which, r.Line, r.text(true))
	}
	switch r := u.now.Main; {
	case u.active && !u.oneshot && u.now.Sub != "waiting":
		if !u.sysv {
			name := world.Comm(u.exec)
			if u.kind == "forking" { // it is not what the file starts
				for _, x := range p.Procs.List() {
					if x.PID == u.pid {
						name = world.Name(x)
					}
				}
			}
			fmt.Fprintf(&b, "   Main PID: %d (%s)\n", u.pid, name)
		}
		mem := float64(u.rss) / 1024
		used := cmp.Or(memoryText(p, groupOf(p, u.full())), fmt.Sprintf("     Memory: %.1fM (peak: %.1fM)\n", mem, mem*1.4))
		tasks, spent := u.tasks, u.spent()
		if p.Procs.Played(u.pid) {
			for _, x := range everyone(p) {
				if x.PID == u.pid {
					tasks, spent = x.Threads, cpuText(x.Time)
				}
			}
		}
		fmt.Fprintf(&b, "      Tasks: %d (limit: 629145)\n%s        CPU: %s\n     CGroup: /system.slice/%s\n             └─%d %s\n", tasks, used, spent, u.full(), u.pid, u.shows(p))
	case r.PID != 0 && u.now.Sub != "start" && u.now.Sub != "waiting":
		fmt.Fprintf(&b, "   Main PID: %d (%s)\n        CPU: %dms\n", r.PID, r.text(true), 1+r.PID%4)
	case u.now.Pre.PID != 0:
		fmt.Fprintf(&b, "        CPU: %dms\n", 1+u.now.Pre.PID%4)
	}
	return b.String()
}

// spent is the CPU time of what runs.
func (u unit) spent() string {
	if u.now.Sub == "running" {
		return fmt.Sprintf("%dms", 1+u.pid%4)
	}
	return cpuText(u.cpu)
}

// shows is the unit's process in the tree below it.
func (u unit) shows(p *shell.Proc) string {
	if u.now.Sub != "" {
		for _, x := range p.Procs.List() {
			if x.PID == u.pid {
				return x.Args
			}
		}
	}
	if strings.HasPrefix(u.exec, "sshd:") {
		return `"` + u.exec + `"`
	}
	return strings.TrimPrefix(u.exec, "@")
}

// tookText is how long something took, the way systemd says it: "1d 2h 3min 4.005s".
func tookText(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", max(1, ms))
	}
	var b strings.Builder
	for _, u := range []struct {
		ms   int64
		name string
	}{{31557600000, "y"}, {2629800000, "month"}, {604800000, "w"}, {86400000, "d"}, {3600000, "h"}, {60000, "min"}} {
		if n := ms / u.ms; n > 0 {
			fmt.Fprintf(&b, "%d%s ", n, u.name)
			ms %= u.ms
		}
	}
	switch {
	case ms%1000 != 0:
		fmt.Fprintf(&b, "%.3fs", float64(ms)/1000)
	case ms > 0:
		fmt.Fprintf(&b, "%ds", ms/1000)
	}
	return strings.TrimSpace(b.String())
}
