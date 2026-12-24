package core

import (
	"context"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Kernel is the Python of a notebook. It lives from one cell to the next, as IPython does.
type Kernel struct {
	mu   sync.Mutex
	drop atomic.Bool
	in   *py.Interp
	h    *pyHost
	dir  string
	c    *Cell // which it runs
}

// Cell is a cell that a Kernel runs, and what came of it.
type Cell struct {
	Src, Name string // "In[3]"
	// Shell runs the commands of a cell: those after "!", and those of its magics.
	Shell func(ctx context.Context, src, dir string, out, err io.Writer) int
	// Saw, if set, is told of each command that the Python of the cell started, and its status.
	Saw func(line string, status int)

	Value string // of its last line, if Shown
	Shown bool
	Bad   *py.Fault
}

type cellKey struct{}

type cellRun struct {
	k *Kernel
	c *Cell
}

// KernelLine is the command that runs the kernel, as ps shows it.
func KernelLine(id string) string {
	return "python3 -m ipykernel_launcher -f /root/.local/share/jupyter/runtime/kernel-" + id + ".json"
}

// Run returns a context in which KernelLine runs c.
func (k *Kernel) Run(ctx context.Context, c *Cell) context.Context {
	return context.WithValue(ctx, cellKey{}, &cellRun{k, c})
}

// Drop forgets what the kernel holds, after its cell if one runs.
func (k *Kernel) Drop() {
	k.drop.Store(true)
	if k.mu.TryLock() {
		k.empty()
		k.mu.Unlock()
	}
}

func (k *Kernel) empty() {
	k.in, k.h, k.dir, k.c = nil, nil, "", nil
	k.drop.Store(false)
}

const kernelRoom = 4 << 20 // bytes of values it may keep between cells

// kernelMain is ipykernel_launcher.
func kernelMain(ctx context.Context, p *shell.Proc) int {
	x, _ := ctx.Value(cellKey{}).(*cellRun)
	if x == nil {
		return -1
	}
	k := x.k
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.drop.Load() {
		k.empty()
	}
	ctx = context.WithValue(ctx, cellKey{}, (*cellRun)(nil)) // a Python that the cell starts is another one
	if k.dir != "" {
		q := *p
		q.Dir = k.dir
		p = &q
	}
	if k.in == nil {
		k.h = &pyHost{ctx: ctx, p: p}
		k.in = py.New(k.h.host())
		k.in.Argv = []string{"/usr/local/lib/python3.12/dist-packages/ipykernel_launcher.py"}
	}
	k.h.ctx, k.h.p, k.h.saw = ctx, p, x.c.Saw
	k.in.Host = k.h.host()
	k.in.Set("get_ipython", &py.Native{Name: "get_ipython", F: func(*py.Call) any { return k.shellObj() }})
	c := x.c
	k.c = c
	c.Value, c.Shown, c.Bad = k.in.Cell(ipython(c.Src), c.Name)
	k.dir, k.c = k.h.p.Dir, nil
	if k.drop.Load() || k.in.Weight(kernelRoom) > kernelRoom { // the kernel died, and starts again
		k.empty()
	}
	return 0
}

var (
	bang     = regexp.MustCompile(`^(\s*)(?:([A-Za-z_][\w, ]*?)\s*=\s*)?(!!?|%)\s*(.*)$`)
	question = regexp.MustCompile(`^\s*\??\??([A-Za-z_][\w.]*)\?\??\s*$`)
)

// ipython turns what is not Python in a cell into what is, as IPython does.
func ipython(src string) string {
	src = strings.TrimRight(src, " \t\n")
	if first, body, _ := strings.Cut(strings.TrimLeft(src, "\n"), "\n"); strings.HasPrefix(first, "%%") {
		name, line, _ := strings.Cut(strings.TrimPrefix(first, "%%"), " ")
		return "get_ipython().run_cell_magic(" + strconv.Quote(name) + ", " + strconv.Quote(line) + ", " + pyQuote(body+"\n") + ")"
	}
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		if m := question.FindStringSubmatch(lines[i]); m != nil {
			lines[i] = "get_ipython().run_line_magic('pinfo', '" + m[1] + "')"
			continue
		}
		m := bang.FindStringSubmatch(lines[i])
		if m == nil || i > 0 && py.Incomplete(strings.Join(lines[:i], "\n")) && m[1] == "" {
			continue
		}
		for n := i + 1; strings.HasSuffix(m[4], "\\") && n < len(lines); n = i + 1 { // the command goes on
			m[4] = strings.TrimSuffix(m[4], "\\") + strings.TrimSpace(lines[n])
			lines = slices.Delete(lines, n, n+1)
		}
		call := ""
		switch {
		case m[3] == "%":
			name, line, _ := strings.Cut(m[4], " ")
			call = "get_ipython().run_line_magic(" + strconv.Quote(name) + ", " + pyQuote(strings.TrimSpace(line)) + ")"
		case m[2] != "" || m[3] == "!!":
			call = "get_ipython().getoutput(" + pyQuote(m[4]) + ")"
		default:
			call = "get_ipython().system(" + pyQuote(m[4]) + ")"
		}
		if m[2] != "" {
			call = m[2] + " = " + call
		}
		lines[i] = m[1] + call
	}
	return strings.Join(lines, "\n")
}

func pyQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\r", `\r`).Replace(s) + "'"
}

// shellObj is what get_ipython returns.
func (k *Kernel) shellObj() any {
	return k.h.obj(k.in, "ipykernel.zmqshell.ZMQInteractiveShell", nil, map[string]func(c *py.Call) any{
		"system": func(c *py.Call) any { k.system(c, c.Text(0), false); return nil },
		"getoutput": func(c *py.Call) any {
			return k.lines(k.system(c, c.Text(0), true))
		},
		"run_line_magic": func(c *py.Call) any { return k.magic(c, c.Text(0), c.Text(1)) },
		"run_cell_magic": func(c *py.Call) any { return k.cellMagic(c, c.Text(0), c.Text(1), c.Text(2)) },
		"magic": func(c *py.Call) any {
			name, line, _ := strings.Cut(strings.TrimPrefix(c.Text(0), "%"), " ")
			return k.magic(c, name, line)
		},
		"run_cell": func(c *py.Call) any {
			if e, ok := k.in.Builtin("exec"); ok {
				k.in.Call(e, []any{ipython(c.Text(0))}, nil)
			}
			return nil
		},
	})
}

func (k *Kernel) lines(s string) any {
	l := &py.List{}
	if s = strings.TrimSuffix(strings.ReplaceAll(s, "\r\n", "\n"), "\n"); s != "" {
		for x := range strings.SplitSeq(s, "\n") {
			l.L = append(l.L, x)
		}
	}
	return l
}

var inBraces = regexp.MustCompile(`\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)`)

// system runs a command with the values of the notebook's names put in, and returns what it printed if that is wanted.
func (k *Kernel) system(c *py.Call, src string, keep bool) string {
	src = inBraces.ReplaceAllStringFunc(src, func(s string) string {
		if v, ok := k.in.Get(strings.Trim(s, "{}$")); ok {
			return k.in.Str(v)
		}
		return s
	})
	k.in.FlushFiles()
	var b strings.Builder
	var out io.Writer = &b
	if !keep {
		out = writerFunc(func(p []byte) (int, error) { return len(p), k.in.Out(strings.ReplaceAll(string(p), "\n", "\r\n")) }) // it runs on a terminal of its own
	}
	st := k.c.Shell(k.h.ctx, src, k.h.p.Dir, out, out)
	k.in.Set("_exit_code", int64(st))
	return b.String()
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func (k *Kernel) magic(c *py.Call, name, line string) any {
	in, p := k.in, k.h.p
	switch name {
	case "cd":
		if line == "" {
			line = "~"
		}
		dir := loc(p, strings.Replace(strings.Trim(line, `"'`), "~", p.User.Home, 1))
		if !isDir(p, dir) {
			_ = in.Out("[Errno 2] No such file or directory: " + in.Repr(line) + "\n")
			dir = p.Dir
		}
		q := *p
		q.Dir = dir
		k.h.p = &q
		_ = in.Out(dir + "\n")
	case "pwd":
		return p.Dir
	case "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "ll", "ps", "head", "man", "more", "less":
		k.system(c, strings.TrimSpace(strings.Replace(name, "ll", "ls -l", 1)+" "+line), false)
	case "pip", "conda", "uv":
		k.system(c, name+" "+line, false)
		_ = in.Out("Note: you may need to restart the kernel to use updated packages.\n")
	case "system", "sx":
		return k.lines(k.system(c, line, true))
	case "env", "set_env":
		environ := in.Attr(in.Module("os"), "environ")
		if key, v, ok := strings.Cut(line, "="); ok {
			in.SetItem(environ, strings.TrimSpace(key), strings.TrimSpace(v))
			_ = in.Out("env: " + strings.TrimSpace(key) + "=" + strings.TrimSpace(v) + "\n")
			return nil
		}
		if line != "" {
			return in.Item(environ, line)
		}
		return environ
	case "who", "whos", "who_ls":
		l := slices.DeleteFunc(in.Names(), func(s string) bool { return s == "get_ipython" })
		slices.Sort(l)
		if name == "who_ls" {
			return k.lines(strings.Join(l, "\n"))
		}
		if len(l) == 0 {
			_ = in.Out("Interactive namespace is empty.\n")
			return nil
		}
		_ = in.Out(strings.Join(l, "\t ") + "\t \n")
	case "time", "timeit":
		from := in.Now()
		var v any
		if e, ok := in.Builtin("eval"); ok && line != "" {
			v = in.Call(e, []any{line}, nil)
		}
		if name == "timeit" {
			_ = in.Out("38.2 ns ± 0.914 ns per loop (mean ± std. dev. of 7 runs, 10,000,000 loops each)\n")
			return nil
		}
		took := max(in.Now().Sub(from), 3*time.Microsecond)
		_ = in.Out("CPU times: user 2 μs, sys: 1 μs, total: 3 μs\nWall time: " + strings.Replace(took.Round(100*time.Nanosecond).String(), "µ", "μ", 1) + "\n")
		return v
	case "run":
		b, err := p.FS.ReadFile(loc(p, strings.Fields(line + " ''")[0]))
		if err != nil {
			in.Raise("Exception", "File `%s` not found.", in.Repr(strings.Fields(line + " ''")[0]))
		}
		if e, ok := in.Builtin("exec"); ok {
			in.Call(e, []any{string(b[:min(len(b), maxSource)])}, nil)
		}
	case "matplotlib", "load_ext", "reload_ext", "autoreload", "config", "reset", "reset_selective", "colors", "precision", "pylab", "store", "alias", "history", "pdb", "xmode":
	case "pinfo", "pinfo2":
		v, ok := in.Get(line)
		if !ok {
			if v, ok = in.Builtin(line); !ok {
				_ = in.Out("Object `" + line + "` not found.\n")
				return nil
			}
		}
		_ = in.Out("Type:        " + py.TypeName(v) + "\nString form: " + in.Str(v) + "\n")
	default:
		_ = in.Err("UsageError: Line magic function `%" + name + "` not found.\n")
		in.Raise("UsageError", "Line magic function `%%%s` not found.", name)
	}
	return nil
}

func (k *Kernel) cellMagic(c *py.Call, name, line, body string) any {
	in := k.in
	switch name {
	case "bash", "sh", "script", "!", "sx", "system":
		k.in.FlushFiles()
		say := func(to func(string) error) io.Writer {
			return writerFunc(func(p []byte) (int, error) { return len(p), to(string(p)) })
		}
		st := k.c.Shell(k.h.ctx, strings.TrimSuffix(body, "\n"), k.h.p.Dir, say(in.Out), say(in.Err))
		if st != 0 && name != "!" {
			in.Raise("CalledProcessError", "Command 'b%s' returned non-zero exit status %d.", in.Repr(body), st)
		}
	case "writefile", "file":
		name := strings.TrimPrefix(line, "-a ")
		_ = in.Out(map[bool]string{true: "Overwriting ", false: "Writing "}[isFile(k.h.p, name)] + name + "\n")
		if err := in.Save(name, body, name != line); err != nil {
			in.OSErr(err, name)
		}
	case "time", "capture", "timeit", "python", "python3", "prun":
		if e, ok := in.Builtin("exec"); ok {
			in.Call(e, []any{ipython(body)}, nil)
		}
		if name == "time" {
			_ = in.Out("CPU times: user 2 μs, sys: 1 μs, total: 3 μs\nWall time: 5.72 μs\n")
		}
	case "html", "HTML", "javascript", "js", "markdown", "latex", "svg":
	default:
		_ = in.Err("UsageError: Cell magic `%%" + name + "` not found.\n")
		in.Raise("UsageError", "Cell magic `%%%%%s` not found.", name)
	}
	return nil
}
