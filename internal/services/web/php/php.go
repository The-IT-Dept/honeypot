// Package php interprets the PHP that attackers send and leave behind: checks that print a hash, one-line shells, and
// what the managers of such shells send them. It is written for that much of the language, not for all of it. A script
// sees only what Env gives it: the pretend machine's files, and its shell for commands. Steps, nesting, memory and
// output are bounded.
package php

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	maxSteps  = 3_000_000
	maxCalls  = 100 // functions in functions
	maxOut    = 4 << 20
	maxString = 8 << 20
	maxMade   = 48 << 20 // of everything a script makes, whether it still holds it or not
	block     = 1 << 20  // how much is charged at a time
)

// File is one the client sent in a form.
type File struct {
	Field, Name, Type string
	Data              []byte
}

// Env is the world of a script.
type Env struct {
	Version                   string
	FS                        *vfs.FS
	Script                    string // the path of the file on the pretend machine
	Get, Post, Cookie, Server *Array
	Files                     []File
	Body                      []byte
	Uname                     map[string]string // by the letters of php_uname
	Session                   string            // the path of the file that $_SESSION is kept in
	Now                       func() time.Time
	Hold                      *budget.Hold
	Run                       func(line string) (out string, status int) // a command
	Wrote                     func(path string, data []byte)             // is told of a file written
	Moved                     func(dir string)                           // is told where commands run from now on
	Dialled                   func(target string)                        // is told of a connection that was asked for
	Info                      func() string                              // the page of phpinfo
	Disk                      func() (total, free float64)
	PID                       int
}

// Result is what a script came to.
type Result struct {
	Out    string
	Status int
	Header [][2]string
	Fault  string // why it stopped early
}

type (
	fatal  struct{ why string }
	halt   struct{}
	thrown struct{ o *object }
)

type ctl int

const (
	onward ctl = iota
	breaking
	continuing
	returning
)

// frame is one call of a function.
type frame struct {
	vars map[string]*slot
	this *object
	in   *class // where self is
	late *class // where static is, if there is no this
	name string
	args []any
	ret  any
	more int64 // loops still to leave
}

type vm struct {
	Env
	ctx     context.Context
	global  *frame
	super   map[string]*slot // $_GET and its like
	funcs   map[string]*function
	classes map[string]*class
	consts  map[string]any
	out     []*strings.Builder // the last is the innermost buffer
	res     Result
	steps   int
	went    int // bytes gone over since the last look at the context
	calls   int
	made    int64
	paid    int64
	next    int64 // the number of the next object or stream
	loaded  map[string]bool
	cwd     string
	streams []*stream
	temp    map[string][]byte // files sent in the form, not yet moved
	at      []func()          // register_shutdown_function
	random  uint64
	session bool
	late    *class // for the next function entered
}

// maxTime is what PHP gives a script by itself.
const maxTime = 30 * time.Second

// Run runs a page: what is outside the tags is printed.
func Run(ctx context.Context, e Env, src string) (r Result) {
	budget.Work(ctx, maxTime, func(ctx context.Context) {
		if run := e.Run; run != nil {
			e.Run = func(line string) (string, int) { defer budget.Away(ctx)(); return run(line) }
		}
		r = page(ctx, e, src)
	})
	return r
}

func page(ctx context.Context, e Env, src string) Result {
	m := &vm{Env: e, ctx: ctx, super: map[string]*slot{}, funcs: map[string]*function{}, classes: map[string]*class{}, consts: map[string]any{}, out: []*strings.Builder{{}}, loaded: map[string]bool{}, temp: map[string][]byte{}, next: 3, random: uint64(e.Now().UnixNano()), cwd: dir(e.Script)}
	defer func() { m.Hold.Release(m.paid) }()
	m.res.Status = 200
	m.global = &frame{vars: map[string]*slot{}}
	req := &Array{}
	for _, a := range []*Array{e.Get, e.Post} {
		if a != nil {
			a.each(func(k, v any) bool { req.Set(k, share(v)); return true })
		}
	}
	for n, a := range map[string]*Array{"_GET": e.Get, "_POST": e.Post, "_COOKIE": e.Cookie, "_SERVER": e.Server, "_REQUEST": req, "_FILES": m.sent(), "_SESSION": nil, "_ENV": nil} {
		if a == nil {
			a = &Array{}
		}
		m.super[n] = &slot{v: a}
	}
	m.guard(func() { m.source(src, m.global, false) })
	// A shell manager waits for its marks round the output, whatever became of the script between them.
	if f := m.funcs["asoutput"]; f != nil && m.res.Fault != "" {
		why := m.res.Fault
		m.steps = 0
		m.guard(func() { m.call(f, nil, nil) })
		m.res.Fault = why
	}
	for _, f := range m.at {
		m.guard(f)
	}
	if m.session {
		m.guard(m.saveSession)
	}
	m.guard(func() {
		for _, s := range m.streams {
			m.close(s)
		}
	})
	for len(m.out) > 1 {
		m.flush()
	}
	m.res.Out = m.out[0].String()
	return m.res
}

// guard runs f and catches what ends a script.
func (m *vm) guard(f func()) {
	defer func() {
		switch x := recover().(type) {
		case nil, halt:
		case fatal:
			m.res.Fault = x.why
		case thrown:
			msg, _ := x.o.props.get("message")
			m.res.Fault = "Uncaught " + x.o.class.name + ": " + str(msg)
		default:
			panic(x)
		}
	}()
	f()
}

func (m *vm) step(n int) {
	if m.steps += n; m.steps > maxSteps {
		panic(fatal{"Maximum execution time of 30 seconds exceeded"})
	}
	if (m.steps&1023 < n || budget.Tight()) && budget.Rest(m.ctx) != nil {
		panic(fatal{"Maximum execution time of 30 seconds exceeded"})
	}
}

// over is for work that is one step and yet goes over n bytes. It does not count against the steps, which are those of
// the script's author, but is no longer than what is left of its time.
func (m *vm) over(n int) {
	if m.went += n; m.went > 256<<10 || budget.Tight() {
		m.went = 0
		if budget.Rest(m.ctx) != nil {
			panic(fatal{"Maximum execution time of 30 seconds exceeded"})
		}
	}
}

// build makes a string that may turn out to be too long, or too long in the making.
func (m *vm) build() *budget.Text {
	return budget.NewText(m.ctx, maxString, func(err error) {
		switch {
		case errors.Is(err, budget.ErrLong):
			panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
		case errors.Is(err, budget.ErrSpent):
			panic(fatal{"Out of memory"})
		}
		panic(fatal{"Maximum execution time of 30 seconds exceeded"})
	})
}

// charge accounts for memory a script has made. None is given back before it ends: it is a bound, not a measure.
func (m *vm) charge(n int) {
	if m.made += int64(n); m.made > maxMade {
		panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
	}
	if m.made > m.paid {
		if m.Hold.Charge(block+m.made-m.paid) != nil {
			panic(fatal{"Out of memory"})
		}
		m.paid = m.made + block
	}
}

// text accounts for a string.
func (m *vm) text(s string) string {
	if len(s) > maxString {
		panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
	}
	m.over(len(s))
	m.charge(len(s) + 16)
	return s
}

func (m *vm) print(s string) {
	b := m.out[len(m.out)-1]
	n := 0
	for i := range m.out {
		n += m.out[i].Len()
	}
	b.WriteString(s[:min(len(s), max(0, maxOut-n))])
}

// flush gives the innermost buffer to the one outside it.
func (m *vm) flush() {
	s := m.out[len(m.out)-1].String()
	m.out = m.out[:len(m.out)-1]
	m.print(s)
}

// source runs a program in f. As eval's it begins inside the tags, and may return something.
func (m *vm) source(src string, f *frame, code bool) any {
	if m.calls++; m.calls > maxCalls {
		panic(fatal{"Maximum function nesting level reached"})
	}
	defer func() { m.calls-- }()
	m.charge(len(src) * 8) // the tree of a program is several times its text
	p := &parser{lexer: lexer{src: src, code: code}, step: m.step}
	b := p.program()
	m.declare(b)
	f.ret = nil
	if m.run(b, f) == returning {
		return f.ret
	}
	return nil
}

// declare makes known the functions and classes of a block before it runs.
func (m *vm) declare(b *node) {
	for _, n := range b.kids {
		switch {
		case n == nil:
		case n.op == opFunction && m.funcs[lower(n.f.name)] == nil:
			m.funcs[lower(n.f.name)] = n.f
		case n.op == opClass && m.classes[lower(n.c.name)] == nil:
			m.addClass(n.c)
		}
	}
}

func (m *vm) addClass(c *class) {
	m.classes[lower(c.name)] = c
	f := &frame{vars: map[string]*slot{}, in: c}
	for _, s := range c.statics {
		if n, ok := s.v.(*node); ok {
			s.v = nil
			s.v = m.eval(n.kids[0], f)
		}
	}
}

func (m *vm) block(l []*node, f *frame) ctl {
	for _, n := range l {
		if c := m.run(n, f); c != onward {
			return c
		}
	}
	return onward
}

// after says whether a loop ends, given how its body did.
func (f *frame) after(c ctl) (stop bool, _ ctl) {
	switch c {
	case returning:
		return true, c
	case breaking, continuing:
		if f.more--; f.more > 0 {
			return true, c
		}
		return c == breaking, onward
	}
	return false, onward
}

// run runs a statement.
func (m *vm) run(n *node, f *frame) ctl {
	m.step(1)
	switch n.op {
	case opNone, opClass, opFunction:
		if n.op == opFunction && m.funcs[lower(n.f.name)] == nil {
			m.funcs[lower(n.f.name)] = n.f
		} else if n.op == opClass && m.classes[lower(n.c.name)] == nil {
			m.addClass(n.c)
		}
	case opEcho:
		for _, k := range n.kids {
			m.print(m.str(m.eval(k, f)))
		}
	case opBlock:
		return m.block(n.kids, f)
	case opIf:
		if truth(m.eval(n.kids[0], f)) {
			return m.run(n.kids[1], f)
		} else if len(n.kids) > 2 {
			return m.run(n.kids[2], f)
		}
	case opWhile, opDo:
		for first := n.op == opDo; first || truth(m.eval(n.kids[0], f)); first = false {
			m.step(1)
			if stop, c := f.after(m.run(n.kids[1], f)); stop {
				return c
			}
		}
	case opFor:
		m.all(n.kids[0], f)
		for {
			m.step(1)
			if v, some := m.all(n.kids[1], f); some && !truth(v) {
				return onward
			}
			if stop, c := f.after(m.run(n.kids[3], f)); stop {
				return c
			}
			m.all(n.kids[2], f)
		}
	case opForeach:
		return m.foreach(n, f)
	case opSwitch:
		v := m.eval(n.kids[0], f)
		from := -1
		for i, c := range n.kids[1:] {
			if c.kids[0] == nil {
				if from < 0 {
					from = i
				}
			} else if m.equal(v, m.eval(c.kids[0], f)) {
				from = i
				break
			}
		}
		for i := from; i >= 0 && i < len(n.kids)-1; i++ {
			if c := m.block(n.kids[1+i].kids[1:], f); c != onward {
				_, c = f.after(c)
				return c
			}
		}
	case opBreak, opContinue:
		f.more, _ = n.v.(int64)
		if n.op == opBreak {
			return breaking
		}
		return continuing
	case opReturn:
		f.ret = nil
		if len(n.kids) > 0 {
			f.ret = share(m.eval(n.kids[0], f))
		}
		return returning
	case opTry:
		return m.try(n, f)
	case opGlobal:
		for _, k := range n.kids {
			f.vars[k.s] = m.slot(k.s, m.global)
		}
	case opStaticVar:
		for _, k := range n.kids {
			s, _ := k.v.(*slot)
			if len(k.kids) > 0 {
				s.set(m.eval(k.kids[0], f))
				k.kids = nil
			}
			f.vars[k.s] = s
		}
	case opUnset:
		for _, k := range n.kids {
			m.unset(k, f)
		}
	default:
		m.eval(n, f)
	}
	return onward
}

func (m *vm) all(b *node, f *frame) (v any, some bool) {
	for _, k := range b.kids {
		v, some = m.eval(k, f), true
	}
	return v, some
}

func (m *vm) foreach(n *node, f *frame) (c ctl) {
	over := m.eval(n.kids[0], f)
	if o, ok := over.(*object); ok {
		over = o.props
	}
	a, ok := over.(*Array)
	if !ok {
		return onward
	}
	a.shared = true // the loop goes over it as it is now
	a.each(func(k, v any) bool {
		m.step(1)
		if n.kids[1] != nil {
			m.assign(n.kids[1], k, f)
		}
		m.assign(n.kids[2], v, f)
		var stop bool
		stop, c = f.after(m.run(n.kids[3], f))
		if n.s == "&" && !stop { // what the body did to the value, it did to the array
			m.assign(&node{op: opIndex, kids: []*node{n.kids[0], {op: opConst, v: k}}}, m.eval(n.kids[2], f), f)
		}
		return !stop
	})
	return c
}

func (m *vm) try(n *node, f *frame) (c ctl) {
	if n.kids[1] != nil {
		defer func() {
			if d := m.run(n.kids[1], f); d != onward {
				c = d
			}
		}()
	}
	depth := m.calls
	var o *object
	c = func() (c ctl) {
		defer func() {
			if x := recover(); x != nil {
				t, ok := x.(thrown)
				if !ok {
					if why, is := x.(fatal); is && strings.HasPrefix(why.why, "Call to undefined") {
						t.o, ok = m.exception("Error", why.why), true
					}
				}
				if !ok {
					panic(x)
				}
				o = t.o
			}
		}()
		return m.run(n.kids[0], f)
	}()
	if o == nil {
		return c
	}
	m.calls = depth
	for _, k := range n.kids[2:] {
		types, _ := k.v.([]string)
		for _, t := range types {
			if t == "throwable" || m.isA(o.class, t) {
				if k.s != "" {
					m.slot(k.s, f).set(o)
				}
				return m.run(k.kids[0], f)
			}
		}
	}
	panic(thrown{o})
}

func (m *vm) exception(kind, text string) *object {
	o := &object{class: m.class(kind, nil), props: &Array{}, id: m.id()}
	for _, p := range []struct {
		k string
		v any
	}{{"message", text}, {"code", int64(0)}, {"file", m.Script}, {"line", int64(1)}} {
		o.props.Set(p.k, p.v)
	}
	return o
}

func (m *vm) id() int64 { m.next++; return m.next }

// The classes PHP comes with that a script can do without its extensions.
var builtin = map[string]string{"exception": "", "error": "", "stdclass": "", "curlfile": "", "errorexception": "exception", "typeerror": "error", "valueerror": "error", "runtimeexception": "exception", "logicexception": "exception", "invalidargumentexception": "logicexception"}

var spelled = map[string]string{"exception": "Exception", "error": "Error", "stdclass": "stdClass", "curlfile": "CURLFile", "errorexception": "ErrorException", "typeerror": "TypeError", "valueerror": "ValueError", "runtimeexception": "RuntimeException", "logicexception": "LogicException", "invalidargumentexception": "InvalidArgumentException"}

func (m *vm) class(name string, f *frame) *class {
	low := lower(name[strings.LastIndexByte(name, '\\')+1:])
	if f != nil && f.in != nil {
		switch low {
		case "self", "static":
			switch {
			case low == "static" && f.this != nil:
				return f.this.class
			case low == "static" && f.late != nil:
				return f.late
			}
			return f.in
		case "parent":
			return m.class(f.in.parent, nil)
		}
	}
	if c := m.classes[low]; c != nil {
		return c
	}
	if parent, ok := builtin[low]; ok {
		c := &class{name: spelled[low], parent: parent}
		m.classes[low] = c
		return c
	}
	panic(fatal{"Call to undefined class: Class \"" + name + "\" not found"})
}

// up calls f with c and those above it until f says it has what it wants.
func (m *vm) up(c *class, f func(*class) bool) bool {
	for range maxDepth {
		if f(c) {
			return true
		}
		if c.parent == "" {
			return false
		}
		c = m.class(c.parent, nil)
	}
	return false
}

func (m *vm) isA(c *class, name string) bool {
	name = lower(name)
	return m.up(c, func(c *class) bool { return lower(c.name) == name })
}

func (m *vm) method(c *class, name string) (f *function) {
	m.up(c, func(c *class) bool { f = c.methods[lower(name)]; return f != nil })
	return f
}

// slot is the variable of that name, made if need be.
func (m *vm) slot(name string, f *frame) *slot {
	if s := m.super[name]; s != nil {
		return s
	}
	s := f.vars[name]
	if s == nil {
		m.charge(96)
		s = &slot{}
		f.vars[name] = s
	}
	return s
}

func (m *vm) str(v any) string {
	if o, ok := v.(*object); ok {
		if f := m.method(o.class, "__toString"); f != nil {
			return str(m.call(f, o, nil))
		}
		if m.isA(o.class, "exception") || m.isA(o.class, "error") {
			t, _ := o.props.get("message")
			return o.class.name + ": " + str(t)
		}
		panic(fatal{"Object of class " + o.class.name + " could not be converted to string"})
	}
	return str(v)
}

// eval gives the value of an expression.
func (m *vm) eval(n *node, f *frame) any {
	m.step(1)
	switch n.op {
	case opConst:
		return n.v
	case opVar:
		switch n.s {
		case "this":
			if f.this != nil {
				return f.this
			}
			return nil
		case "GLOBALS":
			return m.globals()
		}
		return m.read(n.s, f)
	case opVarVar:
		return m.read(m.str(m.eval(n.kids[0], f)), f)
	case opIndex:
		return m.index(n, f)
	case opProp:
		if o, ok := m.eval(n.kids[0], f).(*object); ok {
			v, _ := o.props.get(m.str(m.eval(n.kids[1], f)))
			return v
		}
	case opStatic:
		if s := m.static(n, f); s != nil {
			return s.get()
		}
	case opClassVal:
		return m.classConst(n, f)
	case opName:
		return m.constant(n.s, f)
	case opJoin:
		if len(n.kids) == 1 {
			return m.text(m.str(m.eval(n.kids[0], f)))
		}
		b := m.build()
		for _, k := range n.kids {
			_, _ = b.WriteString(m.str(m.eval(k, f)))
		}
		return m.text(b.String())
	case opShell:
		return m.shell(str(m.eval(n.kids[0], f)))
	case opArray:
		return m.array(n, f)
	case opPair:
		return m.eval(n.kids[1], f)
	case opCall:
		return m.callNode(n, f)
	case opMethod, opStaticCall:
		return m.methodNode(n, f)
	case opNew:
		return m.create(n, f)
	case opAssign:
		if v := n.kids[1]; n.s == "&" && n.kids[0].op == opVar && v.op == opVar {
			f.vars[n.kids[0].s] = m.slot(v.s, f)
			return m.read(v.s, f)
		}
		v := m.eval(n.kids[1], f)
		m.assign(n.kids[0], v, f)
		return v
	case opAssignOp:
		return m.assignOp(n, f)
	case opRef, opSilence:
		return m.eval(n.kids[0], f)
	case opStep:
		var was, is any
		m.modify(n.kids[0], f, func(old any) any {
			was, is = old, m.stepped(old, strings.Contains(n.s, "++"))
			return is
		})
		if n.s[0] == 'x' {
			return was
		}
		return is
	case opBinary:
		return m.binary(n.s, m.eval(n.kids[0], f), m.eval(n.kids[1], f))
	case opAnd:
		return truth(m.eval(n.kids[0], f)) && truth(m.eval(n.kids[1], f))
	case opOr:
		return truth(m.eval(n.kids[0], f)) || truth(m.eval(n.kids[1], f))
	case opCoalesce:
		if v := m.eval(n.kids[0], f); v != nil {
			return v
		}
		return m.eval(n.kids[1], f)
	case opIf3:
		v := m.eval(n.kids[0], f)
		switch {
		case !truth(v):
			return m.eval(n.kids[2], f)
		case n.kids[1] == nil:
			return v
		}
		return m.eval(n.kids[1], f)
	case opNot:
		return !truth(m.eval(n.kids[0], f))
	case opNegate:
		return m.binary("*", m.eval(n.kids[0], f), int64(-1))
	case opInvert:
		v := m.eval(n.kids[0], f)
		if s, ok := v.(string); ok {
			defer m.lend(len(s))()
			b := []byte(s)
			for i := range b {
				b[i] = ^b[i]
			}
			return m.text(string(b))
		}
		return ^integer(v)
	case opCast:
		return m.cast(n.s, m.eval(n.kids[0], f))
	case opIsset:
		for _, k := range n.kids {
			if m.eval(k, f) == nil {
				return false
			}
		}
		return true
	case opEmpty:
		return !truth(m.eval(n.kids[0], f))
	case opExit:
		if len(n.kids) > 0 {
			if s, ok := m.eval(n.kids[0], f).(string); ok {
				m.print(s)
			}
		}
		panic(halt{})
	case opPrint:
		m.print(m.str(m.eval(n.kids[0], f)))
		return int64(1)
	case opInclude:
		return m.include(m.str(m.eval(n.kids[0], f)), n.s, f)
	case opClosure:
		return m.closure(n.f, f)
	case opInstanceof:
		o, ok := m.eval(n.kids[0], f).(*object)
		if !ok {
			return false
		}
		name := n.s
		if len(n.kids) > 1 {
			name = m.str(m.eval(n.kids[1], f))
		}
		return strings.EqualFold(name, "Throwable") && (m.isA(o.class, "exception") || m.isA(o.class, "error")) || m.isA(o.class, name)
	case opThrow:
		if o, ok := m.eval(n.kids[0], f).(*object); ok {
			panic(thrown{o})
		}
		panic(fatal{"Can only throw objects"})
	case opClone:
		if o, ok := m.eval(n.kids[0], f).(*object); ok {
			return &object{class: o.class, props: m.dup(o.props), id: m.id()}
		}
	case opMatch:
		v := m.eval(n.kids[0], f)
		for _, arm := range n.kids[1:] {
			if len(arm.kids) == 1 {
				return m.eval(arm.kids[0], f)
			}
			for _, k := range arm.kids[1:] {
				if m.same(v, m.eval(k, f), 0) {
					return m.eval(arm.kids[0], f)
				}
			}
		}
		panic(fatal{"Unhandled match case"})
	default:
		m.run(n, f)
	}
	return nil
}

func (m *vm) dup(a *Array) *Array {
	m.step(a.len())
	m.charge(a.len() * 64)
	return a.copy()
}

func (m *vm) read(name string, f *frame) any {
	s := m.super[name]
	if s == nil {
		s = f.vars[name]
	}
	if s == nil {
		return nil
	}
	if s.stale {
		m.charge(len(s.buf))
	}
	return s.get()
}

func (m *vm) globals() *Array {
	a := &Array{}
	for _, n := range sorted(m.global.vars) {
		a.Set(n, share(m.global.vars[n].get()))
	}
	return a
}

// subscript is what stands in brackets. $_POST[cmd] is an error to PHP 8 and "cmd" to those before it, for which half of
// all shells were written: they get what they want.
func (m *vm) subscript(n *node, f *frame) any {
	if n.op == opName {
		if _, known := numbers[n.s]; !known && m.consts[n.s] == nil {
			return n.s
		}
	}
	return m.eval(n, f)
}

func (m *vm) index(n *node, f *frame) any {
	base := n.kids[0]
	if n.kids[1] == nil {
		panic(fatal{"Cannot use [] for reading"})
	}
	k := m.subscript(n.kids[1], f)
	var of any
	if base.op == opVar {
		if base.s == "GLOBALS" {
			return m.read(str(k), m.global)
		}
		if s := f.vars[base.s]; s != nil && s.buf != nil {
			if i := integer(k); i >= 0 && i < int64(len(s.buf)) {
				return string(s.buf[i : i+1])
			}
		}
	}
	switch of = m.eval(base, f); of := of.(type) {
	case *Array:
		v, _ := of.get(k)
		return v
	case string:
		i := integer(k)
		if s, ok := k.(string); ok {
			if _, whole := numeric(s); !whole {
				return nil
			}
		}
		if i < 0 {
			i += int64(len(of))
		}
		if i >= 0 && i < int64(len(of)) {
			return of[i : i+1]
		}
	}
	return nil
}

func (m *vm) array(n *node, f *frame) *Array {
	a := &Array{}
	for _, k := range n.kids {
		switch {
		case k == nil:
		case k.s == "...":
			if b, ok := m.eval(k.kids[1], f).(*Array); ok {
				m.dup(b).each(func(k, v any) bool {
					if _, ok := k.(string); ok {
						a.Set(k, v)
					} else {
						a.push(v)
					}
					return true
				})
			}
		case k.kids[0] == nil:
			a.push(share(m.eval(k.kids[1], f)))
		default:
			i := m.eval(k.kids[0], f)
			a.Set(i, share(m.eval(k.kids[1], f)))
		}
		m.charge(64)
	}
	return a
}

// assign puts a value where an expression says: a variable, an element, a property, or several of them at once.
func (m *vm) assign(n *node, v any, f *frame) {
	if n.op == opArray {
		a, _ := v.(*Array)
		if a == nil {
			a = &Array{}
		}
		a.shared = true
		i := int64(0)
		for _, k := range n.kids {
			if k == nil {
				i++
				continue
			}
			var from any = i
			if k.kids[0] != nil {
				from = m.eval(k.kids[0], f)
			}
			e, _ := a.get(from)
			m.assign(k.kids[1], e, f)
			i++
		}
		return
	}
	m.modify(n, f, func(any) any { return share(v) })
}

// modify changes the value of a place.
func (m *vm) modify(n *node, f *frame, change func(old any) any) {
	m.step(1)
	switch n.op {
	case opVar, opVarVar:
		name := n.s
		if n.op == opVarVar {
			name = m.str(m.eval(n.kids[0], f))
		}
		s := m.slot(name, f)
		s.set(change(s.get()))
	case opIndex:
		m.modifyIndex(n, f, change)
	case opProp:
		o, ok := m.eval(n.kids[0], f).(*object)
		if !ok {
			panic(fatal{"Attempt to assign property on null"})
		}
		k := m.str(m.eval(n.kids[1], f))
		old, _ := o.props.get(k)
		m.charge(64)
		o.props.Set(k, change(old))
	case opStatic:
		s := m.static(n, f)
		if s == nil {
			panic(fatal{"Access to undeclared static property"})
		}
		s.set(change(s.get()))
	default:
		change(m.eval(n, f)) // the result of a call, which is nobody's
	}
}

func (m *vm) modifyIndex(n *node, f *frame, change func(old any) any) {
	var k any
	if n.kids[1] != nil {
		k = m.subscript(n.kids[1], f)
	}
	base := n.kids[0]
	if base.op == opVar {
		if base.s == "GLOBALS" && k != nil {
			s := m.slot(str(k), m.global)
			s.set(change(s.get()))
			return
		}
		s := m.slot(base.s, f)
		if t, ok := s.v.(string); ok && (t != "" || s.buf != nil) && k != nil { // a byte of a string
			b, i := s.bytes(), integer(k)
			if i < 0 {
				i += int64(len(b))
			}
			if i < 0 || i >= maxString {
				return
			}
			for int64(len(b)) <= i {
				b = append(b, ' ')
			}
			if c := str(change(string(b[i : i+1]))); c != "" {
				b[i] = c[0]
			}
			m.charge(1)
			s.buf, s.stale = b, true
			return
		}
	}
	m.modify(base, f, func(old any) any {
		a, ok := old.(*Array)
		switch {
		case ok && a.shared:
			a = m.dup(a)
		case ok:
		case old == nil || old == "" || old == false:
			a = &Array{}
		default:
			panic(fatal{"Cannot use a scalar value as an array"})
		}
		m.charge(64)
		if n.kids[1] == nil {
			a.push(change(nil))
		} else {
			was, _ := a.get(k)
			a.Set(k, change(was))
		}
		return a
	})
}

func (m *vm) unset(n *node, f *frame) {
	switch n.op {
	case opVar:
		delete(f.vars, n.s)
	case opIndex:
		if n.kids[1] == nil || m.eval(n.kids[0], f) == nil {
			return
		}
		k := m.eval(n.kids[1], f)
		m.modify(n.kids[0], f, func(old any) any {
			a, ok := old.(*Array)
			if !ok {
				return old
			}
			if a.shared {
				a = m.dup(a)
			}
			a.del(k)
			return a
		})
	case opProp:
		if o, ok := m.eval(n.kids[0], f).(*object); ok {
			o.props.del(m.str(m.eval(n.kids[1], f)))
		}
	}
}

func (m *vm) assignOp(n *node, f *frame) any {
	to := n.kids[0]
	if n.s == "??" {
		if v := m.eval(to, f); v != nil {
			return v
		}
		v := m.eval(n.kids[1], f)
		m.assign(to, v, f)
		return v
	}
	v := m.eval(n.kids[1], f)
	if n.s == "." && to.op == opVar {
		s, t := m.slot(to.s, f), m.str(v)
		b := s.bytes()
		if len(b)+len(t) > maxString {
			panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
		}
		if len(b)+len(t) > cap(b) {
			m.charge(2 * (len(b) + len(t)))
		}
		s.buf, s.stale = append(b, t...), true
		return nil // the whole string is hardly ever wanted from this
	}
	var out any
	m.modify(to, f, func(old any) any { out = m.binary(n.s, old, v); return out })
	return out
}

func (m *vm) stepped(v any, up bool) any {
	switch v := v.(type) {
	case nil:
		if up {
			return int64(1)
		}
		return nil
	case string:
		if _, whole := numeric(v); !whole && v != "" {
			if !up {
				return v
			}
			m.charge(len(v) + 1)
			b := []byte(v) // "az" becomes "ba"
			for i := len(b) - 1; i >= 0; i-- {
				switch b[i] {
				case 'z':
					b[i] = 'a'
				case 'Z':
					b[i] = 'A'
				case '9':
					b[i] = '0'
				default:
					if isName(b[i]) && b[i] < 0x80 && b[i] != '_' {
						b[i]++
					}
					return string(b)
				}
			}
			first := map[byte]string{'a': "a", 'A': "A", '0': "1"}[b[0]]
			return first + string(b)
		}
	case bool, *Array, *object:
		return v
	}
	if up {
		return m.binary("+", v, int64(1))
	}
	return m.binary("-", v, int64(1))
}

func (m *vm) binary(o string, a, b any) any {
	switch o {
	case ".":
		x, y := m.str(a), m.str(b)
		if len(x)+len(y) > maxString {
			panic(fatal{"Allowed memory size of 134217728 bytes exhausted"})
		}
		return m.text(x + y)
	case "==":
		return m.equal(a, b)
	case "!=", "<>":
		return !m.equal(a, b)
	case "===":
		return m.same(a, b, 0)
	case "!==":
		return !m.same(a, b, 0)
	case "xor":
		return truth(a) != truth(b)
	case "<", "<=", ">", ">=", "<=>":
		c, ok := m.compare(a, b, 0)
		switch o {
		case "<":
			return ok && c < 0
		case "<=":
			return ok && c <= 0
		case ">":
			return ok && c > 0
		case ">=":
			return ok && c >= 0
		}
		return int64(c)
	case "&", "|", "^":
		x, okX := a.(string)
		y, okY := b.(string)
		if okX && okY {
			defer m.lend(max(len(x), len(y)))()
			return m.text(bitwise(o, x, y))
		}
		i, j := integer(a), integer(b)
		switch o {
		case "&":
			return i & j
		case "|":
			return i | j
		}
		return i ^ j
	case "<<", ">>":
		i, j := integer(a), integer(b)
		if j < 0 {
			m.throw("ArithmeticError", "Bit shift by negative number")
		}
		if o == "<<" {
			return i << uint64(j)
		}
		return i >> uint64(j)
	case "%":
		i, j := integer(a), integer(b)
		if j == 0 {
			m.throw("DivisionByZeroError", "Modulo by zero")
		}
		if j == -1 {
			return int64(0)
		}
		return i % j
	}
	if x, ok := a.(*Array); ok && o == "+" {
		if y, ok := b.(*Array); ok {
			x = m.dup(x)
			m.step(y.len())
			y.each(func(k, v any) bool {
				if _, there := x.get(k); !there {
					x.Set(k, share(v))
				}
				return true
			})
			return x
		}
	}
	for _, v := range []any{a, b} {
		if _, bad := v.(*Array); bad {
			m.throw("TypeError", "Unsupported operand types: "+typeName(a)+" "+o+" "+typeName(b))
		}
		if s, ok := v.(string); ok && s != "" {
			if _, whole := numeric(s); !whole && span(strings.TrimLeft(s, " +-."), isDigit) == 0 {
				m.throw("TypeError", "Unsupported operand types: string "+o+" int")
			}
		}
	}
	return arithmetic(m, o, num(a), num(b))
}

func arithmetic(m *vm, o string, a, b any) any {
	i, okI := a.(int64)
	j, okJ := b.(int64)
	x, y := float(a), float(b)
	if okI && okJ {
		switch o {
		case "+":
			if s := i + j; (s > i) == (j > 0) {
				return s
			}
		case "-":
			if s := i - j; (s < i) == (j > 0) {
				return s
			}
		case "*":
			if s := i * j; math.Abs(x*y) < 1<<62 {
				return s
			}
		case "/":
			if j != 0 && j != -1 && i%j == 0 {
				return i / j
			}
		}
	}
	switch o {
	case "+":
		return x + y
	case "-":
		return x - y
	case "*":
		return x * y
	case "**":
		if v := math.Pow(x, y); okI && okJ && j >= 0 && math.Abs(v) < 1<<53 {
			return int64(v)
		}
		return math.Pow(x, y)
	}
	if y == 0 {
		m.throw("DivisionByZeroError", "Division by zero")
	}
	return x / y
}

func (m *vm) throw(kind, text string) {
	low := lower(kind)
	if _, ok := builtin[low]; !ok && m.classes[low] == nil {
		m.classes[low] = &class{name: kind, parent: "error"}
	}
	panic(thrown{m.exception(kind, text)})
}

func bitwise(o, x, y string) string {
	if o == "|" && len(x) < len(y) {
		x, y = y, x
	}
	b := []byte(x)
	if o != "|" {
		b = b[:min(len(x), len(y))]
	}
	for i := range min(len(b), len(y)) {
		switch o {
		case "&":
			b[i] &= y[i]
		case "|":
			b[i] |= y[i]
		default:
			b[i] ^= y[i]
		}
	}
	return string(b)
}

func (m *vm) cast(to string, v any) any {
	switch to {
	case "int":
		return integer(v)
	case "bool":
		return truth(v)
	case "float":
		return float(v)
	case "string":
		return m.str(v)
	case "array":
		switch v := v.(type) {
		case *Array:
			return v
		case nil:
			return &Array{}
		case *object:
			return m.dup(v.props)
		}
		return NewArray(v)
	case "object":
		if o, ok := v.(*object); ok {
			return o
		}
		o := &object{class: m.class("stdClass", nil), props: &Array{}, id: m.id()}
		if a, ok := v.(*Array); ok {
			o.props = m.dup(a)
		} else if v != nil {
			o.props.Set("scalar", v)
		}
		return o
	}
	return nil
}

func (m *vm) constant(s string, f *frame) any {
	if v, ok := m.consts[s]; ok {
		return v
	}
	switch strings.ToUpper(s) {
	case "PHP_VERSION":
		return m.Version
	case "PHP_OS", "PHP_OS_FAMILY":
		return "Linux"
	case "PHP_EOL":
		return "\n"
	case "DIRECTORY_SEPARATOR":
		return "/"
	case "PATH_SEPARATOR":
		return ":"
	case "PHP_INT_MAX":
		return int64(math.MaxInt64)
	case "PHP_INT_SIZE":
		return int64(8)
	case "PHP_SAPI":
		return "fpm-fcgi"
	case "__FILE__":
		return m.Script
	case "__DIR__":
		return dir(m.Script)
	case "__LINE__":
		return int64(1)
	case "__FUNCTION__", "__METHOD__":
		return f.name
	case "__CLASS__":
		if f.in != nil {
			return f.in.name
		}
		return ""
	case "M_PI":
		return math.Pi
	case "INF":
		return math.Inf(1)
	case "NAN":
		return math.NaN()
	}
	if n, ok := numbers[strings.ToUpper(s)]; ok {
		return n
	}
	panic(fatal{"Call to undefined constant: Undefined constant \"" + s + "\""})
}

func (m *vm) static(n *node, f *frame) (s *slot) {
	name, _ := n.v.(string)
	m.up(m.classOf(n, f), func(c *class) bool { s = c.statics[name]; return s != nil })
	return s
}

// classOf is the class before "::".
func (m *vm) classOf(n *node, f *frame) *class {
	if n.s != "" {
		return m.class(n.s, f)
	}
	switch v := m.eval(n.kids[0], f).(type) {
	case *object:
		return v.class
	case string:
		return m.class(v, f)
	}
	panic(fatal{"Cannot use value as class name"})
}

func (m *vm) classConst(n *node, f *frame) (v any) {
	name, _ := n.v.(string)
	c := m.classOf(n, f)
	if strings.EqualFold(name, "class") {
		return c.name
	}
	if m.up(c, func(c *class) bool {
		e := c.consts[name]
		if e != nil {
			if m.calls++; m.calls > maxCalls {
				panic(fatal{"Maximum function nesting level reached"})
			}
			v = m.eval(e, &frame{vars: map[string]*slot{}, in: c})
			m.calls--
		}
		return e != nil
	}) {
		return v
	}
	panic(fatal{"Call to undefined constant " + c.name + "::" + name})
}

func (m *vm) closure(fn *function, f *frame) *closure {
	c := &closure{f: fn, this: f.this, vars: map[string]*slot{}}
	m.charge(128)
	if fn.arrow {
		m.charge(len(f.vars) * 32)
		c.vars = maps.Clone(f.vars)
		return c
	}
	for _, u := range fn.uses {
		if u.byRef {
			c.vars[u.name] = m.slot(u.name, f)
		} else {
			c.vars[u.name] = &slot{v: share(m.read(u.name, f))}
		}
	}
	return c
}

// create makes an object and calls its constructor.
func (m *vm) create(n *node, f *frame) any {
	var c *class
	switch {
	case n.c != nil:
		if c = n.c; m.classes[lower(c.name)] != c {
			m.addClass(c)
		}
	case n.s != "":
		c = m.class(n.s, f)
	default:
		c = m.class(m.str(m.eval(n.kids[0], f)), f)
	}
	o := &object{class: c, props: &Array{}, id: m.id()}
	m.charge(256)
	m.up(c, func(c *class) bool {
		for _, p := range c.props {
			if _, there := o.props.get(p.s); !there {
				o.props.Set(p.s, share(m.eval(p.kids[0], &frame{vars: map[string]*slot{}, in: c})))
			}
		}
		return false
	})
	if fn := m.method(c, "__construct"); fn != nil {
		args, _ := m.arguments(n.kids[1:], f, func(i int) bool { return byRef(fn, i) })
		m.call(fn, o, args)
		for i, p := range fn.params {
			if p.prop && i < len(args) {
				o.props.Set(p.name, args[i])
			}
		}
	} else if m.isA(c, "curlfile") {
		args, _ := m.arguments(n.kids[1:], f, nil)
		o.file(m, args)
	} else if m.isA(c, "exception") || m.isA(c, "error") {
		args, _ := m.arguments(n.kids[1:], f, nil)
		args = append(args, "", int64(0))
		text, code := args[0], args[1]
		if len(n.kids) == 2 {
			code = int64(0)
		}
		e := m.exception("Exception", m.str(text))
		e.props.each(func(k, v any) bool { o.props.Set(k, v); return true })
		o.props.Set("code", code)
	}
	return o
}

func byRef(f *function, i int) bool {
	if n := len(f.params); n > 0 && i >= n && f.params[n-1].rest {
		return f.params[n-1].byRef
	}
	return i < len(f.params) && f.params[i].byRef
}

// arguments evaluates them. Those that ref asks for come as slots, and back puts what became of them where they were.
func (m *vm) arguments(l []*node, f *frame, ref func(int) bool) (args []any, back func()) {
	var again []func()
	for i, n := range l {
		if n.op == opPair && n.s == "..." {
			if a, ok := m.eval(n.kids[1], f).(*Array); ok {
				m.step(a.len())
				for _, v := range a.values() {
					args = append(args, share(v))
				}
			}
			continue
		}
		if ref == nil || !ref(i) {
			args = append(args, share(m.eval(n, f)))
			continue
		}
		if n.op == opVar {
			args = append(args, m.slot(n.s, f))
			continue
		}
		var s *slot
		if n.op == opIndex && n.kids[1] == nil {
			s = &slot{}
		} else {
			s = &slot{v: m.eval(n, f)}
		}
		args = append(args, s)
		if n.op == opIndex || n.op == opProp || n.op == opStatic || n.op == opVarVar {
			again = append(again, func() { m.assign(n, s.get(), f) })
		}
	}
	return args, func() {
		for _, a := range again {
			a()
		}
	}
}

func (m *vm) callNode(n *node, f *frame) any {
	what := n.kids[0]
	if what.op != opName {
		return m.callValue(m.eval(what, f), n.kids[1:], f)
	}
	return m.callNamed(what.s, n.kids[1:], f)
}

func (m *vm) callNamed(name string, l []*node, f *frame) any {
	low := lower(name[strings.LastIndexByte(name, '\\')+1:])
	if fn := m.funcs[low]; fn != nil {
		args, back := m.arguments(l, f, func(i int) bool { return byRef(fn, i) })
		v := m.call(fn, nil, args)
		back()
		return v
	}
	if low == "strlen" && len(l) == 1 && l[0].op == opVar { // without making the string of its bytes
		if s := f.vars[l[0].s]; s != nil && s.buf != nil {
			return int64(len(s.buf))
		}
	}
	if v, ok := m.special(low, l, f); ok {
		return v
	}
	fn := functions[low]
	if fn == nil {
		panic(fatal{"Call to undefined function " + name + "()"})
	}
	refs := references[low]
	args, back := m.arguments(l, f, func(i int) bool { return strings.IndexByte(refs, byte('0'+min(i, 9))) >= 0 })
	for _, v := range args {
		m.over(size(plain(v)))
	}
	v := fn(m, args)
	back()
	return v
}

// callValue calls what a variable holds: a name, a closure, an object, or an object with the name of its method.
func (m *vm) callValue(v any, l []*node, f *frame) any {
	if s, ok := v.(string); ok && !strings.Contains(s, "::") {
		return m.callNamed(s, l, f)
	}
	fn, o, vars := m.callable(v)
	if fn == nil {
		if c, ok := v.(*closure); ok && c.name != "" {
			return m.callNamed(c.name, l, f)
		}
		panic(fatal{"Value not callable"})
	}
	args, back := m.arguments(l, f, func(i int) bool { return byRef(fn, i) })
	r := m.enter(fn, o, args, vars)
	back()
	return r
}

func (m *vm) callable(v any) (fn *function, o *object, vars map[string]*slot) {
	switch v := v.(type) {
	case *closure:
		return v.f, v.this, v.vars
	case *object:
		return m.method(v.class, "__invoke"), v, nil
	case string:
		if c, name, ok := strings.Cut(v, "::"); ok {
			return m.method(m.class(c, nil), name), nil, nil
		}
		return m.funcs[lower(strings.TrimPrefix(v, `\`))], nil, nil
	case *Array:
		first, _ := v.get(int64(0))
		second, _ := v.get(int64(1))
		if o, ok := first.(*object); ok {
			return m.method(o.class, m.str(second)), o, nil
		}
		if s, ok := first.(string); ok {
			return m.method(m.class(s, nil), m.str(second)), nil, nil
		}
	}
	return nil, nil, nil
}

// apply calls a value with values, as call_user_func does.
func (m *vm) apply(v any, args ...any) any {
	l := make([]*node, len(args))
	for i, a := range args {
		l[i] = &node{op: opConst, v: a}
	}
	return m.callValue(v, l, m.global)
}

func (m *vm) call(fn *function, o *object, args []any) any { return m.enter(fn, o, args, nil) }

// enter runs a function's body with its own variables.
func (m *vm) enter(fn *function, o *object, args []any, vars map[string]*slot) any {
	if m.calls++; m.calls > maxCalls {
		panic(fatal{"Maximum function nesting level reached"})
	}
	defer func() { m.calls-- }()
	m.charge(256)
	f := &frame{vars: map[string]*slot{}, this: o, in: fn.class, late: m.late, name: fn.name}
	m.late = nil
	if o != nil && f.in == nil {
		f.in = o.class
	}
	maps.Copy(f.vars, vars)
	for i, p := range fn.params {
		switch {
		case p.rest:
			rest := &Array{}
			for ; i < len(args); i++ {
				rest.push(plain(args[i]))
			}
			f.vars[p.name] = &slot{v: rest}
		case i < len(args):
			s, ok := args[i].(*slot)
			if !ok || !p.byRef {
				s = &slot{v: plain(args[i])}
			}
			f.vars[p.name] = s
		case p.preset != nil:
			f.vars[p.name] = &slot{v: m.eval(p.preset, f)}
		default:
			m.throw("ArgumentCountError", fmt.Sprintf("Too few arguments to function %s(), %d passed", fn.name, len(args)))
		}
	}
	for _, a := range args {
		f.args = append(f.args, plain(a))
	}
	m.declare(fn.body)
	if m.run(fn.body, f) == returning {
		return f.ret
	}
	return nil
}

func plain(v any) any {
	if s, ok := v.(*slot); ok {
		return share(s.get())
	}
	return v
}

func (m *vm) methodNode(n *node, f *frame) any {
	name := m.str(m.eval(n.kids[1], f))
	var o *object
	var c *class
	if n.op == opMethod {
		of := m.eval(n.kids[0], f)
		if fn, ok := of.(*closure); ok {
			if low := lower(name); low == "__invoke" || low == "call" {
				return m.callValue(fn, n.kids[2:], f)
			}
		}
		if o, _ = of.(*object); o == nil {
			panic(fatal{"Call to a member function " + name + "() on " + lower(typeName(of))})
		}
		c = o.class
	} else {
		c = m.classOf(n, f)
		if f.this != nil && m.isA(f.this.class, c.name) {
			o = f.this // parent::x()
		}
	}
	fn := m.method(c, name)
	if fn == nil {
		if o != nil {
			if v, ok := m.thrownMethod(o, name, n, f); ok {
				return v
			}
			if magic := m.method(c, "__call"); magic != nil {
				args, _ := m.arguments(n.kids[2:], f, nil)
				return m.enter(magic, o, []any{name, NewArray(args...)}, nil)
			}
		}
		if magic := m.method(c, "__callStatic"); magic != nil {
			args, _ := m.arguments(n.kids[2:], f, nil)
			return m.enter(magic, nil, []any{name, NewArray(args...)}, nil)
		}
		panic(fatal{"Call to undefined method " + c.name + "::" + name + "()"})
	}
	if fn.static {
		o = nil
	}
	args, back := m.arguments(n.kids[2:], f, func(i int) bool { return byRef(fn, i) })
	m.late = c
	v := m.enter(fn, o, args, nil)
	back()
	return v
}

// thrownMethod is the methods of exceptions.
func (m *vm) thrownMethod(o *object, name string, n *node, f *frame) (any, bool) {
	if !m.isA(o.class, "exception") && !m.isA(o.class, "error") {
		return nil, false
	}
	switch low := lower(name); low {
	case "getmessage", "getcode", "getfile", "getline":
		v, _ := o.props.get(low[3:])
		return v, true
	case "gettraceasstring":
		return "#0 {main}", true
	case "gettrace":
		return &Array{}, true
	case "getprevious":
		return nil, true
	case "__construct": // parent::__construct($message)
		if args, _ := m.arguments(n.kids[2:], f, nil); len(args) > 0 {
			o.props.Set("message", args[0])
		}
		return nil, true
	}
	return nil, false
}
