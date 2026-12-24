package cc

import (
	"context"
	"errors"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Host is where a program runs. It reaches no further than these.
type Host struct {
	Out, Err  func(s string) error
	In        func() (string, error) // a line, with its end
	Sleep     func(d time.Duration) bool
	Now       func() time.Time
	Getenv    func(name string) string
	System    func(command string) int // through the shell
	Read      func(name string) (string, error)
	Write     func(name, data string, end bool) error
	Name      string // of the machine
	UID, GID  int
	PID, PPID int
	CPUs      int
	Args      []string
	Missing   func(name string) // told of a function that is not there
}

const (
	maxCells = 200_000    // of memory, 32 bytes each
	maxSteps = 60_000_000 // then it is one that runs for ever
	maxDepth = 2000       // calls in calls: the real stack holds more, and overflows as well
)

// Program is one that has been read.
type Program struct {
	funcs map[string]*function
	inits []stmt
	sizes []int // of the global variables
}

// Parse reads a source, or says that it is beyond what this package knows.
func Parse(src string) (_ *Program, err error) {
	l, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{l: l, funcs: map[string]*function{}}
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(error); !ok || !errors.Is(e, errUnknown) {
				panic(r)
			}
			err = errUnknown
		}
	}()
	p.program()
	if m := p.funcs["main"]; m == nil || m.body == nil {
		return nil, errUnknown
	}
	for name, f := range p.funcs {
		if f.body == nil && library[name] == nil {
			return nil, errUnknown
		}
	}
	x := &Program{funcs: p.funcs, inits: p.inits}
	for _, g := range p.global {
		x.sizes = append(x.sizes, len(g.v))
	}
	return x, nil
}

type machine struct {
	Host
	ctx    context.Context
	funcs  map[string]*function
	global []*mem
	errno  val
	cells  int
	steps  int
	depth  int
	seed   uint32
	files  []*file
	in     file
}

type exit int

// Run follows the program and returns its status, and what the shell says if it crashed.
func (x *Program) Run(ctx context.Context, h Host) (status int, said string) {
	m := &machine{Host: h, ctx: ctx, funcs: x.funcs, errno: integer(0), seed: 1}
	f := &frame{machine: m}
	defer m.closeAll()
	defer func() {
		switch r := recover().(type) {
		case nil:
		case exit:
			status = int(r) & 255
		case crash:
			status, said = r.status, r.msg
		case error:
			if !errors.Is(r, errUnknown) {
				panic(r)
			}
			status, said = segv.status, segv.msg
		default:
			panic(r)
		}
	}()
	for _, n := range x.sizes {
		m.global = append(m.global, m.room(n, tInt))
	}
	for _, s := range x.inits {
		s(f)
	}
	argv := m.room(len(h.Args)+1, tText)
	for i, a := range h.Args {
		argv.v[i] = m.text(a)
	}
	main := x.funcs["main"]
	args := []val{integer(len(h.Args)), {m: argv, t: pointer(tText)}, {t: pointer(tText)}}
	return int(m.enter(main, args[:min(len(args), len(main.params))]).i) & 255, ""
}

// at is where a variable is kept.
func (f *frame) at(v variable) *mem {
	if v.global {
		return f.global[v.at]
	}
	return f.vars[v.at]
}

// room makes an array.
func (m *machine) room(n int, t ctype) *mem {
	if m.cells += n; m.cells > 4*maxCells {
		panic(segv)
	}
	if budget.From(m.ctx).Charge(int64(n)*32+48) != nil {
		panic(crash{"Killed", 137})
	}
	x := &mem{v: make([]val, n)}
	for i := range x.v {
		x.v[i].t = t
	}
	return x
}

func (m *machine) text(s string) val {
	v := val{m: m.room(len(s)+1, ctype{size: 1}), t: tText}
	v.put(s)
	return v
}

// step counts the work, and ends it with its process.
func (m *machine) step() {
	if m.steps++; m.steps&1023 == 0 && m.ctx.Err() != nil {
		panic(exit(130))
	}
	if m.steps > maxSteps {
		<-m.ctx.Done()
		panic(exit(130))
	}
}

func (m *machine) enter(g *function, args []val) val {
	if m.depth++; m.depth > maxDepth || len(args) < len(g.params) {
		panic(segv)
	}
	m.step()
	f := &frame{machine: m, vars: make([]*mem, g.vars)}
	cells := make([]mem, g.vars)
	one := make([]val, g.vars)
	for i := range f.vars {
		cells[i].v = one[i : i+1 : i+1]
		f.vars[i] = &cells[i]
	}
	for i, at := range g.params {
		one[at] = args[i].as(g.types[i])
	}
	g.body(f)
	m.depth--
	if g.ret.size == 0 && g.ret.ptr == 0 {
		return val{t: tInt}
	}
	return f.ret.as(g.ret)
}

func (m *machine) missing(name string) {
	if m.Missing != nil {
		m.Missing(name)
	}
	panic(segv)
}
