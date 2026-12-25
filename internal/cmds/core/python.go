package core

import (
	"context"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	boxes "github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/raylet"
)

func init() {
	bin(python, "python3.12", "python3", "python")
}

const (
	pyVersion = "3.12.3"
	pyBuild   = "main, Nov  6 2025, 13:44:16"
	maxSource = 1 << 20
)

// scriptEvent describes source code handed to an interpreter.
func scriptEvent(p *shell.Proc, interpreter, src string) event.Event {
	e := event.Event{Kind: ScriptRun, User: p.User.Name, Command: src, Size: int64(len(src)), Data: map[string]any{"interpreter": interpreter}}
	if urls := urlIn.FindAllString(src, 16); urls != nil {
		e.Data["urls"] = urls
	}
	if m := hostPort.FindStringSubmatch(src); m != nil {
		e.Data["target"] = m[1] + ":" + m[2]
	}
	if len(src) > event.MaxField { // the event has only the start of it
		e.SHA256, _ = p.Deps.Quarantine.Put([]byte(src))
	}
	return e
}

var (
	urlIn    = regexp.MustCompile(`(?:https?|ftp|tftp)://[^\s"'<>\\)]{3,500}`)
	hostPort = regexp.MustCompile(`["'/=]([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-z0-9.-]{3,100}\.[a-z]{2,10})["']?\s*(?:,|/|:)\s*(?:port\s*=\s*)?([0-9]{1,5})`)
)

const pyHelp = `usage: %s [option] ... [-c cmd | -m mod | file | -] [arg] ...
Options (and corresponding environment variables):
-b     : issue warnings about converting bytes/bytearray to str and comparing
         bytes/bytearray with str or bytes with int (-bb: issue errors)
-B     : don't write .pyc files on import; also PYTHONDONTWRITEBYTECODE=x
-c cmd : program passed in as string (terminates option list)
-d     : turn on parser debugging output (for experts only, only works on
         debug builds); also PYTHONDEBUG=x
-E     : ignore PYTHON* environment variables (such as PYTHONPATH)
-h     : print this help message and exit (also -? or --help)
-i     : inspect interactively after running script (forces a prompt even
         if stdin does not appear to be a terminal); also PYTHONINSPECT=x
-I     : isolate Python from the user's environment (implies -E and -s)
-m mod : run library module as a script (terminates option list)
-O     : remove assert and __debug__-dependent statements; add .opt-1 before
         .pyc extension; also PYTHONOPTIMIZE=x
-OO    : do -O changes and also discard docstrings; add .opt-2 before
         .pyc extension
-P     : don't prepend a potentially unsafe path to sys.path; also
         PYTHONSAFEPATH
-q     : don't print version and copyright messages on interactive startup
-s     : don't add user site directory to sys.path; also PYTHONNOUSERSITE=x
-S     : don't imply 'import site' on initialization
-u     : force the stdout and stderr streams to be unbuffered;
         this option has no effect on stdin; also PYTHONUNBUFFERED=x
-v     : verbose (trace import statements); also PYTHONVERBOSE=x
         can be supplied multiple times to increase verbosity
-V     : print the Python version number and exit (also --version)
         when given twice, print more information about the build
-W arg : warning control; arg is action:message:category:module:lineno
         also PYTHONWARNINGS=arg
-x     : skip first line of source, allowing use of non-Unix forms of #!cmd
-X opt : set implementation-specific option
--check-hash-based-pycs always|default|never:
         control how Python invalidates hash-based .pyc files
--help-env      : print help about Python environment variables and exit
--help-xoptions : print help about implementation-specific -X options and exit
--help-all      : print complete help information and exit
Arguments:
file   : program read from script file
-      : program read from stdin (default; interactive mode if a tty)
arg ...: arguments passed to program in sys.argv[1:]
`

// pyRun is one start of python3: its options and what it is to run.
type pyRun struct {
	ctx   context.Context
	p     *shell.Proc
	flags map[string]int64
	argv  []string
	path  string // the first of sys.path
	stay  bool   // -i
	warn  []string
}

// pyFlags are the options without an argument, with their names in sys.flags.
var pyFlags = map[rune]string{'b': "bytes_warning", 'B': "dont_write_bytecode", 'd': "debug", 'E': "ignore_environment", 'i': "inspect", 'I': "isolated", 'O': "optimize", 'P': "safe_path", 'q': "quiet", 's': "no_user_site", 'S': "no_site", 'v': "verbose", 'u': "unbuffered", 'x': "", 'R': ""}

func python(ctx context.Context, p *shell.Proc) int {
	r := &pyRun{ctx: ctx, p: p, flags: map[string]int64{}}
	usage := func(format string, a ...any) int {
		warn(p, format+"\nusage: "+p.Name+" [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.", a...)
		return 2
	}
	args := p.Args
	version := 0
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		switch a {
		case "--version":
			version++
			continue
		case "--help", "-?":
			_, _ = io.WriteString(p.Stdout, strings.Replace(pyHelp, "%s", p.Name, 1))
			return 0
		case "--":
		}
		if strings.HasPrefix(a, "--") {
			if a == "--" {
				break
			}
			return usage("unknown option %s", a)
		}
		for i, c := range a[1:] {
			rest := a[2+i:]
			with := func() (string, bool) {
				if rest != "" || len(args) == 0 {
					return rest, rest != ""
				}
				s := args[0]
				args = args[1:]
				return s, true
			}
			switch c {
			case 'V':
				version++
				continue
			case 'h':
				_, _ = io.WriteString(p.Stdout, strings.Replace(pyHelp, "%s", p.Name, 1))
				return 0
			case 'c', 'm':
				s, ok := with()
				if !ok {
					return usage("Argument expected for the -%c option", c)
				}
				if version > 0 {
					return pyVersionLine(p, version)
				}
				if r.argv = append([]string{"-" + string(c)}, args...); c == 'm' {
					return r.module(s, args)
				}
				return r.source(s+"\n", "<string>")
			case 'W', 'X':
				v, ok := with()
				if !ok {
					return usage("Argument expected for the -%c option", c)
				}
				if c == 'W' {
					r.warn = append(r.warn, v)
				}
			default:
				name, ok := pyFlags[c]
				if !ok {
					return usage("Unknown option: -%c", c)
				}
				if r.flags[name]++; c == 'I' {
					r.flags["ignore_environment"], r.flags["no_user_site"], r.flags["safe_path"] = 1, 1, 1
				}
				r.stay = r.stay || c == 'i'
				continue
			}
			break
		}
		if a == "--" {
			break
		}
	}
	if version > 0 {
		return pyVersionLine(p, version)
	}
	if len(args) > 0 && args[0] != "-" {
		full := loc(p, args[0])
		b, err := slurpFile(ctx, p, args[0]) // which knows the pipe of python3 <(…)
		if err != nil {
			if isDir(p, args[0]) {
				if b, err := p.FS.ReadFile(full + "/__main__.py"); err == nil {
					r.argv, r.path = args, full
					return r.source(string(b[:min(len(b), maxSource)]), full+"/__main__.py")
				}
				return errf(p, "can't find '__main__' module in '%s'", full)
			}
			why := "[Errno 2] No such file or directory"
			if !isNotExist(err) {
				why = "[Errno 13] Permission denied"
			}
			errf(p, "can't open file '%s': %s", full, why)
			return 2
		}
		if len(b) > maxSource {
			b = b[:maxSource]
		}
		r.argv, r.path = args, full[:max(1, strings.LastIndexByte(full, '/'))]
		if dir, err := p.FS.Resolve(full); err == nil {
			r.path = dir[:max(1, strings.LastIndexByte(dir, '/'))]
		}
		return r.source(string(b), full)
	}
	r.argv = []string{""}
	if len(args) > 0 {
		r.argv = args
	}
	if !p.IsTTY(0) && !r.stay {
		b, _ := slurp(ctx, p.Stdin)
		return r.source(string(b[:min(len(b), maxSource)]), "<stdin>")
	}
	return r.repl(r.start(true))
}

func pyVersionLine(p *shell.Proc, n int) int {
	s := "Python " + pyVersion
	if n > 1 {
		s += " (" + pyBuild + ") [GCC 13.3.0]"
	}
	_, _ = io.WriteString(p.Stdout, s+"\n")
	return 0
}

// start makes the interpreter.
func (r *pyRun) start(prompt bool) *py.Interp {
	r.flags["interactive"] = 0
	if prompt {
		r.flags["interactive"] = 1
	}
	return py.New(unix.New(r.ctx, r.p), pyOptions(r.p, py.Options{
		Argv: r.argv, Path: r.path, Bare: r.flags["safe_path"] > 0, Verbose: r.flags, Warn: r.warn, Unbuffered: r.flags["unbuffered"] > 0 || r.p.Getenv("PYTHONUNBUFFERED") != "", Interactive: prompt,
	}))
}

// pyOptions tell a program about the machine, and the log about the program.
func pyOptions(p *shell.Proc, o py.Options) py.Options {
	m := p.Deps.Machine
	o.Whole = append([]string{p.Name}, p.Args...)
	o.Arch, o.Build = "x86_64", pyBuild
	o.Kernel = []string{"Linux", p.Deps.Nodename(), m.Versions.Kernel, world.KernelBuild, "x86_64"}
	o.Driver = m.Versions.Driver
	o.CUDA = m.Versions.CUDA
	o.Now = func() time.Time { return now(p) }
	o.Up = func() time.Duration { return now(p).Sub(m.Boot) }
	o.Cards = func() []py.Card { return cards(p) }
	o.Hold = boxes.Hold
	o.Model = newModel(p)
	o.Fetched = func(tool, name string) {
		note(p, event.Event{Kind: event.Download, User: p.User.Name, URL: "https://huggingface.co/" + event.Cut(strings.TrimPrefix(name, "/"), 300), Data: map[string]any{"tool": tool, "outcome": "pretended"}})
	}
	o.Ray = rayHere
	o.Room = clusterRoom(p)
	o.Shared = func(p *shell.Proc) *raylet.Cluster {
		return raylet.Shared(p.Deps.Homes, shell.HomeKey(srcOf(p)), clusterRoom(p))
	}
	o.Exec = func(src string) { note(p, scriptEvent(p, "python", src)) }
	o.Unknown = func(what, line string) { // so that the operator learns what to add
		e := scriptEvent(p, "python", strings.TrimSpace(line))
		e.Data["unsupported"] = what
		note(p, e)
	}
	o.Fetch = func(ctx context.Context, method, url string, head map[string]string, body []byte) (a unix.Answer) {
		if method == "" {
			note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": url, "via": "python"}})
			return a
		}
		a = unix.Far(ctx, p, method, url, head, body)
		e := event.Event{Kind: event.Download, User: p.User.Name, Method: method, URL: loot.Masked(url), SHA256: a.SHA256, Data: map[string]any{"tool": "python", "outcome": a.Outcome}}
		if a.SHA256 != "" {
			e.Size = a.Size
		}
		if len(head) > 0 {
			e.Data["headers"] = head
		}
		if len(body) > 0 {
			e.Data["body"] = string(body[:min(len(body), event.MaxField)])
			if len(body) > event.MaxField {
				e.Data["body_sha256"], _ = p.Deps.Quarantine.Put(body)
			}
		}
		note(p, e)
		return a
	}
	return o
}

func (r *pyRun) module(mod string, args []string) int {
	ctx, p := r.ctx, r.p
	if mod == "ipykernel_launcher" {
		if st := kernelMain(ctx, p); st >= 0 {
			return st
		}
	}
	note(p, event.Event{Kind: ScriptRun, User: p.User.Name, Command: strings.Join(append([]string{"-m", mod}, args...), " "), Data: map[string]any{"interpreter": "python"}})
	switch mod {
	case "pip", "pip3":
		if p.Has("pip3") {
			return child(p).Exec(ctx, "pip3", args...)
		}
	case "venv":
		if i := slices.IndexFunc(args, func(s string) bool { return !strings.HasPrefix(s, "-") }); i >= 0 && !slices.Contains(args, "--without-pip") {
			dir := args[len(args)-1]
			warn(p, "The virtual environment was not created successfully because ensurepip is not\navailable.  On Debian/Ubuntu systems, you need to install the python3-venv\npackage using the following command.\n\n    apt install python3.12-venv\n\n"+
				"You may need to use sudo with that command.  After installing the python3-venv\npackage, recreate your virtual environment.\n\nFailing command: %s/bin/python3\n", loc(p, dir))
			return 1
		}
	}
	return r.ended(r.start(false), func(in *py.Interp) int { return in.RunModule(mod) })
}

// source records a program and runs it.
func (r *pyRun) source(src, file string) int {
	note(r.p, scriptEvent(r.p, "python", src))
	return r.ended(r.start(false), func(in *py.Interp) int { return in.Run(src, file) })
}

// ended is the end of a program, after which -i asks for more.
func (r *pyRun) ended(in *py.Interp, f func(in *py.Interp) int) int {
	st := f(in)
	if r.stay && r.p.IsTTY(0) {
		return r.repl(in)
	}
	return st
}

// repl is the prompt.
func (r *pyRun) repl(in *py.Interp) int {
	p := r.p
	if r.flags["quiet"] == 0 && !r.stay {
		_, _ = io.WriteString(p.Stdout, "Python "+pyVersion+" ("+pyBuild+") [GCC 13.3.0] on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n")
	}
	src := ""
	for r.ctx.Err() == nil {
		if _, err := io.WriteString(p.Stdout, map[bool]string{true: ">>> ", false: "... "}[src == ""]); err != nil {
			break
		}
		l, err := p.ReadLine()
		if err != nil {
			_, _ = io.WriteString(p.Stdout, "\n")
			break
		}
		if src += strings.TrimSuffix(l, "\r") + "\n"; len(src) < maxSource && py.Incomplete(r.ctx, src) {
			continue
		}
		if strings.TrimSpace(src) != "" {
			note(p, scriptEvent(p, "python", strings.TrimRight(src, "\n")))
			if st, more := in.Prompt(src); !more {
				return st
			}
		}
		src = ""
	}
	in.Close()
	return 0
}

// cards are the GPUs that a program here finds, as the other tools read them.
func cards(p *shell.Proc) (l []py.Card) {
	if b := boxes.Of(p.Deps); b != nil && !b.GPUs { // nothing in there knows how to talk to them
		return nil
	}
	m := p.Deps.Machine
	a, fw := world.AcceleratorOf(m), world.FirmwareOf(m)
	for _, g := range boxes.Cards(p, now(p)) {
		c := py.Card{
			Name: m.GPUName, UUID: g.UUID, Serial: g.Serial, Bus: g.BusID, Total: int64(m.GPUMemMiB) << 20, Used: int64(g.MemUsedMiB) << 20, Major: 10, Minor: a.Minor, Units: a.Units,
			Temperature: g.TempC, Draw: int(g.PowerW * 1000), Limit: m.GPUPowerW, Load: g.UtilPct, Clock: g.SMClockMHz, Kept: int64(a.Kept) << 20, Number: g.Minor, Busy: g.MemUtilPct, Hot: g.MemTempC,
			MaxClock: a.MaxMHz, MemClock: a.MemMHz, PCIe: a.PCIe, Device: "0x" + strings.ToUpper(m.GPUPCI[5:]) + "10DE", Sub: "0x" + a.Subsystem + "10DE", VBIOS: fw.VBIOS, FP64: a.FP64, FP32: a.FP32, FP16: a.FP16, Rate: a.Memory, Host: a.Host, Links: a.Links,
		}
		if b := boxes.Of(p.Deps); b == nil || b.HostPID {
			for _, u := range g.Users {
				c.Users = append(c.Users, py.User{PID: u.PID, MiB: u.MiB, Name: u.Name})
			}
		}
		l = append(l, c)
	}
	return l
}

// rayHere is the cluster that this machine is the head of, as the source has left it.
func rayHere(p *shell.Proc) (*raylet.Cluster, []py.Fact) {
	m := p.Deps.Machine
	r := world.RayOf(m)
	ip := m.PrivateIP.String()
	facts := []py.Fact{
		{Key: "version", Value: r.Version}, {Key: "commit", Value: r.Commit}, {Key: "node", Value: r.Node}, {Key: "session", Value: r.Session}, {Key: "cluster", Value: r.Cluster}, {Key: "head", Value: r.Head}, {Key: "ip", Value: ip}, {Key: "host", Value: p.Deps.Nodename()}, {Key: "accelerator", Value: r.Accelerator},
		{Key: "node_port", Value: int64(r.NodePort)}, {Key: "object_port", Value: int64(r.ObjectPort)}, {Key: "metrics_port", Value: int64(r.MetricsPort)}, {Key: "env_port", Value: int64(r.EnvPort)}, {Key: "agent_port", Value: int64(r.AgentPort)}, {Key: "dashboard", Value: ip + ":" + strconv.Itoa(r.Dashboard)}, {Key: "memory", Value: float64(r.Memory)}, {Key: "store", Value: float64(r.Store)}, {Key: "cpus", Value: int64(r.CPUs)}, {Key: "gpus", Value: int64(r.GPUs)},
	}
	source := shell.HomeKey(srcOf(p))
	if b := boxes.Of(p.Deps); b != nil {
		source += " " + b.ID
	}
	if !there(p, world.RayDir+"ray_current_cluster") { // nor did the visitor stop it
		return nil, facts
	}
	return raylet.Of(p.Deps.Homes, source, clusterRoom(p), r.Total()), facts
}

// clusterRoom is where a cluster charges what the source of p keeps in it. It outlives p, and must not hold it.
func clusterRoom(p *shell.Proc) raylet.Open {
	by, src, inside := p.Deps.Budget, srcOf(p), p.Sess != nil && p.Sess.Inside()
	return func() (context.Context, *budget.Hold) {
		ctx, h := by.Open(context.Background(), src)
		if !inside {
			h.Guest()
		}
		return ctx, h
	}
}

func srcOf(p *shell.Proc) netip.Addr {
	if p.Sess == nil {
		return netip.Addr{}
	}
	return p.Sess.Src.Addr()
}

func there(p *shell.Proc, path string) bool { _, err := p.FS.Stat(path); return err == nil }
