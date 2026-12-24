package py

import (
	"math/big"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Fault is an exception that ended a notebook's cell.
type Fault struct {
	Name, Text string
	Places     []Place // where it was raised last
	Mark       string  // for a syntax error, the line and the mark below it
	Exit       bool    // it is SystemExit
}

// Place is a line of a traceback: a file whose text is known, or lines of the library's as Python prints them.
type Place struct {
	File, Func string
	Line       int
	Lines      []string
	Text       string
}

// Cell runs a notebook's cell and returns what its last line is worth, as IPython shows it.
func (in *Interp) Cell(src, file string) (value string, shown bool, bad *Fault) {
	s := &source{file: file, lines: strings.Split(src, "\n")}
	in.depth, in.caught, in.steps, in.room, in.meter = 0, nil, 0, memory, budget.Meter{}
	in.frames = []*frame{{name: "<module>", src: s}}
	defer func() {
		switch e := recover().(type) {
		case nil:
		case giveUp:
		case leave:
			bad = &Fault{Exit: true}
		case *syntaxError:
			lines := strings.Split(strings.TrimSuffix(syntaxText(e, file, src), "\n"), "\n")
			bad = &Fault{Name: e.kind, Text: e.msg, Places: []Place{{File: file, Line: e.line}}, Mark: strings.Join(lines[1:len(lines)-1], "\n")}
		case *raised:
			bad = in.fault(e.e)
		default:
			panic(e)
		}
		in.FlushFiles()
		_ = in.flushOut()
	}()
	b := in.load(src, s)
	if b == nil || len(b.a) == 0 {
		return "", false, nil
	}
	last := b.a[len(b.a)-1]
	if last.k != "expr" || strings.HasSuffix(strings.TrimSpace(src), ";") {
		in.exec(b, in.global, false)
		return "", false, nil
	}
	head := *b
	head.a = b.a[:len(b.a)-1]
	in.exec(&head, in.global, false)
	in.step(1)
	in.frame().at = last
	v := in.eval(last.a[0], in.global)
	if v == nil {
		return "", false, nil
	}
	in.global.vars["_"] = v
	return in.Repr(v), true, nil
}

func (in *Interp) fault(e *Obj) (f *Fault) {
	in.caught = nil
	if tb, _ := e.Attrs["__traceback__"].(*[]frame); len(in.frames) > 0 && (tb == nil || (*tb)[len(*tb)-1].name != "<module>") {
		in.frames = in.frames[:1]
		in.trace(e)
	}
	f = &Fault{Name: e.Cls.Name, Exit: e.Cls.is("SystemExit")}
	defer func() {
		switch x := recover().(type) {
		case nil, giveUp, leave, *syntaxError, *raised: // its own __str__ failed
		default:
			panic(x)
		}
	}()
	tb, _ := e.Attrs["__traceback__"].(*[]frame)
	for i := len(*tb) - 1; i >= 0 && len(f.Places) < 24; i-- {
		x := (*tb)[i]
		p := Place{Func: x.name, Line: 1, Text: x.text}
		if x.src != nil {
			p.File, p.Lines = x.src.file, x.src.lines
		}
		if x.at != nil {
			p.Line = x.at.line
		}
		f.Places = append(f.Places, p)
	}
	f.Text = in.Str(e)
	return f
}

// Set gives a name a value, for the host.
func (in *Interp) Set(name string, v any) { in.global.vars[name] = v }

// Get is the value of a name.
func (in *Interp) Get(name string) (any, bool) { v, ok := in.global.vars[name]; return v, ok }

// Names are those that the program has given.
func (in *Interp) Names() (l []string) {
	for k := range in.global.vars {
		if !strings.HasPrefix(k, "_") {
			l = append(l, k)
		}
	}
	return l
}

// Weight is about how many bytes the program's values take, or something over most.
func (in *Interp) Weight(most int) (n int) {
	seen := map[any]bool{}
	todo := []any{in.global}
	add := func(l ...any) { n += 16 * len(l); todo = append(todo, l...) }
	for len(todo) > 0 && n <= most {
		v := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		switch x := v.(type) {
		case string:
			n += len(x)
			continue
		case Bytes:
			n += len(x)
			continue
		case Tuple:
			add(x...)
			continue
		case nil, bool, int64, float64, *big.Int, Range:
			n += 8
			continue
		case *List, *Dict, *Set, *Obj, *Class, *Func, *Iter, *File, *Named, *env, *Module:
			if seen[v] {
				continue
			}
			seen[v] = true
			n += 64
		default:
			n += 64
			continue
		}
		attrs := func(m map[string]any) {
			for k, y := range m {
				n += len(k)
				add(y)
			}
		}
		dict := func(d *Dict) {
			for _, i := range d.items {
				add(i.k, i.v)
			}
		}
		switch x := v.(type) {
		case *List:
			add(x.L...)
		case *Dict:
			dict(x)
		case *Set:
			dict(&x.Dict)
		case *Obj:
			attrs(x.Attrs)
			add(x.Cls)
		case *Class:
			attrs(x.attrs)
		case *Func:
			add(x.defs...)
			add(x.env)
			if x.src != nil {
				for _, l := range x.src.lines {
					n += 4 * len(l)
				}
			}
		case *Iter:
			add(x.l...)
		case *File:
			n += len(x.data) + x.held.Len()
		case *Named:
			add(x.Tuple...)
		case *env:
			if x != nil {
				attrs(x.vars)
				add(x.up)
			}
		}
	}
	return n
}
