package py

import (
	"io"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Fault is an exception that ended a notebook's cell.
type Fault struct {
	Name, Text string
	Places     []Place // the first is where the cell called
	Mark       string  // for a syntax error, the line and the mark below it
	Exit       bool    // it is SystemExit
}

// Place is a line of a traceback: a file whose text is known, or, with Text, a line as Python prints it.
type Place struct {
	File, Func string
	Line       int
	Lines      []string
	Text       string
}

// Notebook is what the shell object of a notebook can do besides Python: run a command, whose output goes to out and
// err, and be told where that is.
type Notebook func(src, dir string, out, err io.Writer) int

// Shown is what something is worth in one of the ways that a notebook can show it.
type Shown struct{ Kind, Data string }

// Cell runs a notebook's cell and returns what its last line is worth, if anything, as IPython shows it: as plain text
// first. show is told of what the cell shows on its way: the kind of the message, the id of what is shown, and its data.
// spent says that a thread of the cell does not end, and that there can be no other cell.
func (in *Interp) Cell(src, file string, shell Notebook, show func(kind, id string, data []Shown)) (value []Shown, bad *Fault, spent bool) {
	in.notebook, in.show = shell, show
	in.steps = 0
	in.os.Ctx = in.scope(in.os.Ctx)
	t := in.first
	in.lock <- struct{}{}
	defer func() {
		in.stop(nil)
		in.release(false)
		spent = !in.alone()
	}()
	st := 0
	in.enter(t, func() {
		d := in.main.d
		if _, ok := d.Str("get_ipython"); !ok {
			t.catch(func() { d.SetStr("get_ipython", t.getattr(t.module("_notebook"), "get_ipython")) })
		}
		s := &source{name: file, text: src, shown: true}
		if o := t.catch(func() {
			t.charge(len(src))
			var head, last *Code
			t.parsing(s, func() { head, last = compileCell(s) })
			t.runCode(head, d, nil)
			if last == nil {
				return
			}
			if v := t.runCode(last, d, nil); v != None {
				d.SetStr("_", v)
				value = t.shown(t.method(t.module("_notebook"), "rich", v))
			}
		}); o != nil {
			bad = &Fault{Name: o.cls.name, Exit: o.cls.is(SystemExit)}
			t.catch(func() { bad = t.fault(o, src) }) // which may want memory that is not there, or run what the cell defined
		}
		t.catch(t.sync)
		for _, s := range []string{"stdout", "stderr"} {
			t.catch(func() { t.method(first2(in.sys.d.Str(s)), "flush") })
		}
	}, &st)
	return value, bad, false
}

// shown reads what the rich of the notebook gives.
func (t *Thread) shown(v Value) (l []Shown) {
	for _, x := range t.list(v) {
		p := t.list(x)
		l = push(t, l, Shown{t.str(p[0]), t.str(p[1])})
	}
	return l
}

// compileCell compiles the last line of a cell apart from the rest, if it is an expression.
func compileCell(s *source) (head, last *Code) {
	n, p := parseSource(s, false)
	if k := len(n.l); k > 0 && n.l[k-1].k == kExpr && !strings.HasSuffix(strings.TrimSpace(s.text), ";") {
		x := &Node{k: kModule, l: n.l[k-1:], at: n.at}
		n.l = n.l[:k-1]
		return compileNode(s, n, p, "exec"), compileNode(s, x, p, "cell")
	}
	return compileNode(s, n, p, "exec"), nil
}

func (t *Thread) fault(o *Object, src string) *Fault {
	f := &Fault{Name: o.cls.name, Exit: o.cls.is(SystemExit)}
	if t.catch(func() { f.Text = t.str(o) }, ExceptionT) != nil {
		f.Text = "<exception str() failed>"
	}
	x := o.exc()
	if o.cls.is(SyntaxError) && x.tb == nil {
		f.Text = t.str(orNone(x.f["msg"]))
		lines := t.parts(strings.TrimSuffix(t.syntaxText(o), "\n"), "\n", -1)
		n, _ := x.f["lineno"].(int64)
		f.Mark = " "
		if len(lines) > 1 {
			f.Mark = t.joinedBy(lines[1:], "\n")
		}
		f.Places = []Place{{File: t.str(orNone(x.f["filename"])), Line: int(n)}}
		return f
	}
	if o.cls.is(KeyError) {
		f.Text = t.excText(x)
	}
	var of *source // the last whose lines these are
	var lines []string
	for tb := x.tb; tb != nil && len(f.Places) < 24; tb = tb.next {
		t.step(8)
		c := tb.frame.code
		if c.src.name == "" || c.src.lib && strings.HasSuffix(c.src.name, "/_notebook.py") {
			continue
		}
		p := Place{File: c.src.name, Func: c.name, Line: int(tb.pos.line)}
		if c.src.text != "" && !c.src.frozen {
			if lines == nil || c.src != of {
				of, lines = c.src, t.parts(c.src.text, "\n", -1)
			}
			p.Lines = lines
		} else {
			p.Text = t.cat("File ", p.File, ":", formatInt(int64(p.Line)), ", in ", p.Func)
		}
		f.Places = push(t, f.Places, p)
	}
	return f
}

// Weight is about how many bytes the program's values take, or something over most.
func (in *Interp) Weight(most int64) int64 { return in.weigh(most) }

func init() {
	m := library("_cell", nil)
	m.fn("unknown", "what, /", func(t *Thread, a []Value) Value { t.unknown(t.str(a[0])); return None })
	m.fn("zone", "name, /", func(t *Thread, a []Value) Value { return orNone(zoneFile(t.str(a[0]))) })
	m.fn("rename", "name, /", func(t *Thread, a []Value) Value {
		t.in.os.Sh.Rename(t.in.os.Ctx, t.str(a[0]), nil)
		return None
	})
	m.fn("show", "kind, id, data, /", func(t *Thread, a []Value) Value {
		if t.in.show != nil {
			t.catch(func() { t.method(first2(t.in.sys.d.Str("stdout")), "flush") })
			t.sync()
			show, kind, id, l := t.in.show, t.str(a[0]), t.str(a[1]), t.shown(a[2])
			t.away(func() { show(kind, id, l) })
		}
		return None
	})
	m.fn("run", "src, how, /", func(t *Thread, a []Value) Value {
		if t.in.notebook == nil {
			t.raise(RuntimeError, "there is no shell")
		}
		t.sync()
		for _, s := range []string{"stdout", "stderr"} {
			t.catch(func() { t.method(first2(t.in.sys.d.Str(s)), "flush") })
		}
		src, how := t.str(a[0]), t.str(a[1])
		b := budget.NewText(t.in.os.Ctx, maxOne, nil)
		to := func(fd int) io.Writer {
			return writerFunc(func(p []byte) (int, error) {
				s := string(p)
				if how == "tty" { // it runs on a terminal of its own
					s = strings.ReplaceAll(s, "\n", "\r\n")
				}
				_, err := t.in.os.Write(fd, []byte(s))
				return len(p), err
			})
		}
		out, err := to(1), to(2)
		switch how {
		case "tty":
			err = out
		case "keep":
			out, err = b, b
		}
		st := 0
		dir, run := t.in.os.Getcwd(), t.in.notebook
		t.away(func() { st = run(src, dir, out, err) })
		t.stopped()
		t.sized(b.Len())
		return NewTuple(int64(st), b.String())
	})
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
