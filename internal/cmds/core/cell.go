package core

import (
	"context"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Kernel is the Python of a notebook. It lives from one cell to the next, as IPython does.
type Kernel struct {
	// Args, if set before the first cell, is the command line of the program whose Python it is, in place of a notebook's.
	Args []string

	mu   sync.Mutex
	drop atomic.Bool
	in   *py.Interp
	os   *unix.Proc
	dir  string
}

// Cell is a cell that a Kernel runs, and what came of it.
type Cell struct {
	Src, Name string // "In[3]"
	// Shell runs the commands of a cell: those after "!", and those of its magics.
	Shell func(ctx context.Context, src, dir string, out, err io.Writer) int
	// Saw, if set, is told of each command that the Python of the cell started, and its status.
	Saw func(line string, status int)

	// Show, if set, is told of what the cell shows on its way, as Interp.Cell says.
	Show func(kind, id string, data []py.Shown)

	Value []py.Shown // of its last line, if that has one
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

// Empty reports whether nothing of an earlier cell is left.
func (k *Kernel) Empty() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.in == nil || k.drop.Load()
}

func (k *Kernel) empty() {
	if k.os != nil {
		k.os.End()
	}
	k.in, k.os, k.dir = nil, nil, ""
	k.drop.Store(false)
}

const kernelRoom = 4 << 20 // bytes of values it may keep between cells

// kernelMain is ipykernel_launcher.
func kernelMain(ctx context.Context, p *shell.Proc) int {
	x, _ := ctx.Value(cellKey{}).(*cellRun)
	if x == nil {
		return -1
	}
	k, c := x.k, x.c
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
	argv := []string{"/usr/local/lib/python3.12/dist-packages/ipykernel_launcher.py"}
	if len(k.Args) > 1 {
		p.Pose(ctx, path.Base(k.Args[1]), k.Args)
		argv = k.Args[1:]
	}
	o := pyOptions(p, py.Options{Argv: argv, Started: func(argv []string, status int) {
		if c.Saw != nil {
			c.Saw(startedLine(argv), status)
		}
	}})
	if k.in == nil {
		k.os = unix.New(ctx, p)
		k.in = py.New(k.os, o)
	} else {
		k.os.Move(ctx, p)
		k.in.Move(o)
	}
	spent := false
	c.Value, c.Bad, spent = k.in.Cell(ipython(ctx, c.Src), c.Name, func(src, dir string, out, err io.Writer) int { return c.Shell(ctx, src, dir, out, err) }, c.Show)
	k.in.Unwaited()
	k.dir = k.os.Getcwd()
	if spent || k.drop.Load() || k.in.Weight(kernelRoom+pyLibrary) > kernelRoom+pyLibrary { // the kernel died, and starts again
		k.empty()
	}
	return 0
}

// pyLibrary is what the modules that a notebook uses weigh.
const pyLibrary = 12 << 20

// startedLine is a command as somebody would type it.
func startedLine(argv []string) string {
	if len(argv) == 3 && argv[1] == "-c" { // the shell's own form says more
		return argv[2]
	}
	return strings.Join(argv, " ")
}

var (
	bang     = regexp.MustCompile(`^(\s*)(?:([A-Za-z_][\w, ]*?)\s*=\s*)?(!!?|%)\s*(.*)$`)
	question = regexp.MustCompile(`^\s*\??\??([A-Za-z_][\w.]*)\?\??\s*$`)
)

// ipython turns what is not Python in a cell into what is, as IPython does.
func ipython(ctx context.Context, src string) string {
	src = strings.TrimRight(src, " \t\n")
	if first, body, _ := strings.Cut(strings.TrimLeft(src, "\n"), "\n"); strings.HasPrefix(first, "%%") {
		name, line, _ := strings.Cut(strings.TrimPrefix(first, "%%"), " ")
		return "get_ipython().run_cell_magic(" + strconv.Quote(name) + ", " + strconv.Quote(line) + ", " + pyQuote(body+"\n") + ")"
	}
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines) && budget.Rest(ctx) == nil; i++ {
		if m := question.FindStringSubmatch(lines[i]); m != nil {
			out = append(out, "get_ipython().run_line_magic('pinfo', '"+m[1]+"')")
			continue
		}
		m := bang.FindStringSubmatch(lines[i])
		if m == nil || len(out) > 0 && m[1] == "" && py.Incomplete(ctx, strings.Join(out, "\n")) {
			out = append(out, lines[i])
			continue
		}
		line := []string{m[4]}
		for ; strings.HasSuffix(line[len(line)-1], "\\") && i+1 < len(lines); i++ { // the command goes on
			line[len(line)-1] = strings.TrimSuffix(line[len(line)-1], "\\")
			line = append(line, strings.TrimSpace(lines[i+1]))
		}
		text, call := strings.Join(line, ""), ""
		switch {
		case m[3] == "%":
			name, line, _ := strings.Cut(text, " ")
			call = "get_ipython().run_line_magic(" + strconv.Quote(name) + ", " + pyQuote(strings.TrimSpace(line)) + ")"
		case m[2] != "" || m[3] == "!!":
			call = "get_ipython().getoutput(" + pyQuote(text) + ")"
		default:
			call = "get_ipython().system(" + pyQuote(text) + ")"
		}
		if m[2] != "" {
			call = m[2] + " = " + call
		}
		out = append(out, m[1]+call)
	}
	return strings.Join(out, "\n")
}

func pyQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\r", `\r`).Replace(s) + "'"
}
