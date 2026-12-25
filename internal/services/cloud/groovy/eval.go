package groovy

import (
	"context"
	"io/fs"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// Host is the pretend machine and program that a script sees.
type Host struct {
	Ctx   context.Context
	Out   func(s string) error
	Run   func(argv []string, dir string) (out, err string, status int)
	Dial  func(host string, port int64) (problem string)     // never "" for a host that is not there
	Fetch func(url string) (body string, ok bool)            // new URL(url).text
	Prop  func(name string) (string, bool)                   // System.getProperty
	Env   map[string]string                                  // System.getenv
	Class func(class, member string, args []any) (any, bool) // the program's own classes, by their last name
	Read  func(path string) ([]byte, error)                  // and the rest of its files
	Stat  func(path string) (Stat, error)
	List  func(path string) ([]string, error)
	Write func(path string, data []byte, add bool) error
	Del   func(path string) error
	Now   func() time.Time
}

// Stat is what a script may ask about a file.
type Stat struct {
	Mode fs.FileMode
	Size int64
	Time time.Time
}

// Obj is an object of the host's: what it is written as, and its members.
type Obj struct {
	Class, Str string
	Props      map[string]any // by the name of the property
	Call       func(name string, args []any) (any, bool)
}

// List is a list that can change.
type List struct{ L []any }

// Map keeps its order.
type Map struct {
	keys []string
	m    map[string]any
	k    map[string]any
}

type (
	class string // with its package, if that was written
	dec   struct {
		r     *big.Rat
		scale int
	}
	file   struct{ path string }
	buffer struct{ b []byte } // a StringBuilder, a StringWriter or a ByteArrayOutputStream
	stream struct {
		b     []byte
		split string // a Scanner's
		file  string // where what is written goes
		sink  bool
		shut  bool
	}
	process struct {
		out, err string
		status   int
		pid      int
		argv     []string
		shut     bool
	}
	builder struct {
		argv  []string
		dir   string
		merge bool
	}
	closure struct {
		params []*node
		body   *node
		env    *scope
		it     bool
		method bool
	}
	socket  struct{ host string }
	pattern struct{ re *regexp.Regexp }
	matcher struct {
		re string
		s  string
		m  [][]string
		at int
	}
	method struct {
		of   any
		name string
	}
	rng struct{ from, to int64 }
)

// Thrown is an exception.
type Thrown struct {
	Class, Msg string
	Line       int
}

func (t *Thrown) String() string {
	if t.Msg == "" {
		return t.Class
	}
	return t.Class + ": " + t.Msg
}

type scope struct {
	vars map[string]any
	up   *scope
}

func (s *scope) find(name string) *scope {
	for ; s != nil; s = s.up {
		if _, ok := s.vars[name]; ok {
			return s
		}
	}
	return nil
}

type (
	breaks    struct{}
	continues struct{}
	returns   struct{ v any }
	stopped   struct{} // by the context or a limit
)

const (
	maxSteps = 400_000
	maxRoom  = 32 << 20
)

type run struct {
	h           Host
	global      *scope
	steps, room int
	touched     int
	meter       budget.Meter
	deep        int
	line        int
	pid         int
}

// Result is what came of a script.
type Result struct {
	Value string // of its last statement, if Shown
	Shown bool
	Bad   *Thrown // what it ended with
	Gave  bool    // it uses something that is not known here, and ended there
}

// Run runs src.
func Run(h Host, src string) (res Result) {
	r := &run{h: h, global: &scope{vars: map[string]any{}}, pid: 20000 + int(h.Now().Unix()%9000)}
	defer r.meter.Done(h.Ctx)
	defer func() {
		switch e := recover().(type) {
		case nil, stopped, breaks, continues:
		case *Thrown:
			res.Bad = e
		case giveUp:
			res.Gave = true
		case syntaxError:
			res.Bad = &Thrown{Class: "org.codehaus.groovy.control.MultipleCompilationErrorsException", Msg: startup(src, e)}
		default:
			panic(e)
		}
	}()
	if len(src) > maxSource {
		panic(giveUp{"size"})
	}
	p := parse(src, 1)
	for _, n := range p.a { // methods are known before they are written
		if n.k == "method" {
			r.exec(n, r.global)
		}
	}
	res.set(r, r.result(p))
	return res
}

// result is the value of a script: of its last statement, or what it returns.
func (r *run) result(p *node) (v any) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case returns:
			v = e.v
		default:
			panic(e)
		}
	}()
	return r.exec(p, r.global)
}

// startup is the compiler's message, with a piece of the line and a mark below it.
func startup(src string, e syntaxError) string {
	e.pos = min(e.pos, len(src))
	from := strings.LastIndexByte(src[:e.pos], '\n') + 1
	line, _, _ := strings.Cut(src[from:], "\n")
	col, sample, mark := e.pos-from+1, line, e.pos-from
	if col > 40 {
		start := col - 31
		sample, mark = line[start:max(start, min(len(line), col+9))], col-1-start
	}
	n := strconv.Itoa(strings.Count(src[:e.pos], "\n") + 1)
	return "startup failed:\nScript1.groovy: " + n + ": " + e.msg + " @ line " + n + ", column " + strconv.Itoa(col) + ".\n   " + strings.ToValidUTF8(sample, "?") + "\n   " + strings.Repeat(" ", mark) + "^\n\n1 error\n"
}

func (res *Result) set(r *run, v any) {
	if v != nil {
		res.Value, res.Shown = r.str(v), true
	}
}

func (r *run) step(n int) {
	r.steps += n
	if r.touched += 64; r.steps > maxSteps {
		panic(stopped{})
	}
	r.touch(0)
}

// touch is for work on n bytes, which one step can have many of.
func (r *run) touch(n int) {
	if r.touched += n; r.touched >= 64<<10 || budget.Tight() {
		if r.touched = 0; budget.Rest(r.h.Ctx) != nil {
			panic(stopped{})
		}
	}
}

// hold counts bytes that the script makes, before it does.
func (r *run) hold(n int) {
	r.touch(n)
	if r.room += n; n < 0 || r.room > maxRoom || !r.meter.Take(r.h.Ctx, n) {
		panic(&Thrown{Class: "java.lang.OutOfMemoryError", Msg: "Java heap space", Line: r.line})
	}
}

// list makes a list with room for n values.
func (r *run) list(n int) *List {
	r.hold(24 + 16*n)
	return &List{L: make([]any, 0, n)}
}

func (r *run) throw(class, msg string) { panic(&Thrown{class, msg, r.line}) }

func (r *run) exec(n *node, s *scope) any {
	r.step(1)
	if r.deep++; r.deep > 400 {
		r.throw("java.lang.StackOverflowError", "")
	}
	defer func() { r.deep-- }()
	r.line = n.line
	switch n.k {
	case "block":
		in := s
		if s != r.global || n.line > 0 && r.deep > 1 {
			in = &scope{vars: map[string]any{}, up: s}
		}
		var v any
		for _, x := range n.a {
			v = r.exec(x, in)
		}
		return v
	case "defs":
		var v any
		for _, x := range n.a {
			v = r.exec(x, s)
		}
		return v
	case "def":
		var v any
		if len(n.a) > 0 {
			v = r.exec(n.a[0], s)
			if k := str2(n.v); k != "def" && k != "var" && k != "Object" && v != nil {
				v = r.convert(v, k, false)
			}
		} else if strings.Contains(" int long short byte ", " "+str2(n.v)+" ") {
			v = int32(0)
		}
		s.vars[n.s] = v
		return v
	case "unpack":
		l := r.all(r.exec(n.a[len(n.a)-1], s))
		for i, x := range n.a[:len(n.a)-1] {
			s.vars[x.s] = nil
			if i < len(l) {
				s.vars[x.s] = l[i]
			}
		}
		return nil
	case "method":
		r.global.vars[n.s] = &closure{params: n.a[:len(n.a)-1], body: n.a[len(n.a)-1], env: r.global, method: true}
		return nil
	case "if":
		if truth(r.exec(n.a[0], s)) {
			return r.exec(n.a[1], s)
		}
		if len(n.a) > 2 {
			return r.exec(n.a[2], s)
		}
		return nil
	case "while":
		for truth(r.exec(n.a[0], s)) {
			if !r.turn(n.a[1], s) {
				break
			}
		}
		return nil
	case "for":
		for _, v := range r.all(r.exec(n.a[0], s)) {
			if !r.turn(n.a[1], &scope{vars: map[string]any{n.s: v}, up: s}) {
				break
			}
		}
		return nil
	case "loop":
		in := &scope{vars: map[string]any{}, up: s}
		if x := n.a[0]; x.k == "block" || x.k == "defs" {
			for _, y := range x.a {
				r.exec(y, in)
			}
		} else {
			r.exec(x, in)
		}
		for truth(r.exec(n.a[1], in)) {
			if !r.turn(n.a[3], in) {
				break
			}
			r.exec(n.a[2], in)
		}
		return nil
	case "try":
		return r.try(n, s)
	case "switch":
		v, on := r.exec(n.a[0], s), false
		r.turn(&node{k: "do", line: n.line, v: func() {
			for _, d := range []bool{false, true} { // the default comes last, wherever it stands
				for _, c := range n.a[1:] {
					if !on && len(c.a) == 2 && !d {
						x := r.exec(c.a[0], s)
						if l, ok := x.(*List); ok {
							on = truth(r.ofList(l, "contains", []any{v}))
						} else if k, ok := x.(class); ok {
							on = r.isA(v, string(k))
						} else {
							on = r.same(x, v)
						}
					} else if !on && len(c.a) == 1 && d {
						on = true
					}
					if on {
						r.exec(c.a[len(c.a)-1], s)
					}
				}
				if on {
					return
				}
			}
		}}, s)
		return nil
	case "do":
		n.v.(func())()
		return nil
	case "return":
		var v any
		if len(n.a) > 0 {
			v = r.exec(n.a[0], s)
		}
		panic(returns{v})
	case "throw":
		if e, ok := r.exec(n.a[0], s).(*Thrown); ok {
			panic(e)
		}
		r.throw("java.lang.NullPointerException", "Cannot throw exception")
	case "break":
		panic(breaks{})
	case "continue":
		panic(continues{})
	case "assert":
		if !truth(r.exec(n.a[0], s)) {
			panic(giveUp{"a failed assertion draws a picture"})
		}
		return nil
	}
	return r.eval(n, s)
}

// turn runs the body of a loop once, and reports whether to go on.
func (r *run) turn(n *node, s *scope) (more bool) {
	deep := r.deep
	defer func() {
		switch e := recover().(type) {
		case nil:
		case breaks:
			more, r.deep = false, deep
		case continues:
			more, r.deep = true, deep
		default:
			panic(e)
		}
	}()
	r.exec(n, s)
	return true
}

func (r *run) try(n *node, s *scope) (v any) {
	rest := n.a[1:]
	if k := len(rest); k > 0 && rest[k-1].k == "finally" {
		last := rest[k-1]
		rest = rest[:k-1]
		defer func() {
			if e := recover(); e != nil {
				switch e.(type) {
				case stopped, giveUp:
				default:
					r.exec(last.a[0], s)
				}
				panic(e)
			}
			r.exec(last.a[0], s)
		}()
	}
	deep := r.deep
	var bad *Thrown
	func() {
		defer func() {
			if e := recover(); e != nil {
				t, ok := e.(*Thrown)
				if !ok || len(rest) == 0 {
					panic(e)
				}
				bad, r.deep = t, deep
			}
		}()
		v = r.exec(n.a[0], s)
	}()
	if bad != nil {
		c := rest[0]
		return r.exec(c.a[0], &scope{vars: map[string]any{c.s: bad}, up: s})
	}
	return v
}

func truth(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int32:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case dec:
		return x.r.Sign() != 0
	case *big.Int:
		return x.Sign() != 0
	case *List:
		return len(x.L) > 0
	case *Map:
		return len(x.keys) > 0
	case []byte:
		return len(x) > 0
	case *matcher:
		return len(x.m) > 0
	}
	return true
}

func (r *run) eval(n *node, s *scope) any {
	switch n.k {
	case "const":
		return n.v
	case "group":
		return r.exec(n.a[0], s)
	case "text":
		var b strings.Builder
		for _, x := range n.a {
			b.WriteString(r.str(r.exec(x, s)))
			r.hold(b.Len())
		}
		return b.String()
	case "list":
		l := r.list(len(n.a))
		for _, x := range n.a {
			l.L = append(l.L, r.exec(x, s))
		}
		return l
	case "map":
		m := NewMap()
		for i := 0; i+1 < len(n.a); i += 2 {
			r.put1(m, r.exec(n.a[i], s), r.exec(n.a[i+1], s))
		}
		return m
	case "array":
		k := r.whole(r.exec(n.a[0], s))
		if k < 0 {
			r.throw("java.lang.NegativeArraySizeException", strconv.FormatInt(k, 10))
		}
		r.hold(int(min(k, maxRoom+1)) * 16)
		if n.s == "byte" {
			return make([]byte, k)
		}
		return &List{L: make([]any, k)}
	case "closure":
		return &closure{params: n.a[:len(n.a)-1], body: n.a[len(n.a)-1], env: s, it: n.s == ""}
	case "name":
		return r.name(n, s)
	case "get":
		if path, ok := r.path(n, s); ok {
			return path
		}
		o := r.exec(n.a[0], s)
		r.line = n.line
		return r.spread(o, str2(n.v), func(o any) any { return r.get(o, n.s) })
	case "index":
		return r.index(r.exec(n.a[0], s), r.exec(n.a[1], s))
	case "call":
		args := r.args(n.a, s)
		r.line = n.line
		return r.global1(n.s, args, s)
	case "method call":
		var o any
		if path, ok := r.path(n.a[0], s); ok {
			o = path
		} else {
			o = r.exec(n.a[0], s)
		}
		args := r.args(n.a[1:], s)
		r.line = n.line
		return r.spread(o, str2(n.v), func(o any) any { return r.call(o, n.s, args) })
	case "new":
		return r.create(n, r.args(n.a, s))
	case "set":
		return r.set(n, s)
	case "p++", "p--", "u++", "u--":
		old := r.exec(n.a[0], s)
		v := r.math(n.k[1:2], old, int32(1))
		r.put(n.a[0], v, s)
		if n.k[0] == 'p' {
			return old
		}
		return v
	case "u!":
		return !truth(r.exec(n.a[0], s))
	case "u-":
		v := r.exec(n.a[0], s)
		if d, ok := v.(dec); ok {
			return dec{new(big.Rat).Neg(d.r), d.scale}
		}
		return r.math("*", v, int32(-1))
	case "u+":
		return r.exec(n.a[0], s)
	case "u~":
		switch x := r.exec(n.a[0], s).(type) {
		case string:
			return &pattern{r.regexp(x)}
		case int32:
			return ^x
		}
		panic(giveUp{"~"})
	case "&&":
		return truth(r.exec(n.a[0], s)) && truth(r.exec(n.a[1], s))
	case "||":
		return truth(r.exec(n.a[0], s)) || truth(r.exec(n.a[1], s))
	case "?":
		if truth(r.exec(n.a[0], s)) {
			return r.exec(n.a[1], s)
		}
		return r.exec(n.a[2], s)
	case "?:":
		if v := r.exec(n.a[0], s); truth(v) {
			return v
		}
		return r.exec(n.a[1], s)
	case "as":
		return r.convert(r.exec(n.a[0], s), n.s, n.v == nil)
	case "instanceof":
		return r.isA(r.exec(n.a[0], s), n.s)
	}
	if len(n.a) != 2 {
		panic(giveUp{n.k})
	}
	return r.binary(n.k, r.exec(n.a[0], s), r.exec(n.a[1], s))
}

func (r *run) args(l []*node, s *scope) []any {
	out := make([]any, len(l))
	for i, x := range l {
		if path, ok := r.path(x, s); ok {
			out[i] = path
		} else {
			out[i] = r.exec(x, s)
		}
	}
	return out
}

func (r *run) spread(o any, how string, f func(any) any) any {
	switch {
	case how == "?." && o == nil:
		return nil
	case how == "*.":
		all := r.all(o)
		l := r.list(len(all))
		for _, x := range all {
			l.L = append(l.L, f(x))
		}
		return l
	}
	return f(o)
}

// path is the class that a name, with or without its package, stands for.
func (r *run) path(n *node, s *scope) (class, bool) {
	var words []string
	for x := n; ; x = x.a[0] {
		words = append(words, x.s)
		if x.k == "name" {
			if s.find(x.s) != nil || x.s == "" {
				return "", false
			}
			break
		}
		if x.k != "get" || x.v != "." {
			return "", false
		}
	}
	slices.Reverse(words)
	last := words[len(words)-1]
	if last == "class" && len(words) > 1 {
		words = words[:len(words)-1]
		last = words[len(words)-1]
	}
	if last == "" || last[0] < 'A' || last[0] > 'Z' || last == "PATH" && len(words) == 1 {
		return "", false
	}
	for _, w := range words[:len(words)-1] {
		if w == "" || w[0] >= 'A' && w[0] <= 'Z' && !strings.Contains(" Map Thread ", " "+w+" ") { // a constant of a class
			return "", false
		}
	}
	return class(strings.Join(words, ".")), true
}

func (r *run) name(n *node, s *scope) any {
	if e := s.find(n.s); e != nil {
		return e.vars[n.s]
	}
	if c, ok := r.path(n, s); ok {
		return c
	}
	switch n.s {
	case "out":
		return class("System.out")
	case "this":
		return &Obj{Class: "Script1", Str: "Script1@" + strconv.FormatInt(int64(r.pid)*7919, 16)}
	case "java", "javax", "groovy", "hudson", "jenkins", "org", "com", "net":
		panic(giveUp{n.s}) // a package without a class that we could read
	}
	r.throw("groovy.lang.MissingPropertyException", "No such property: "+n.s+" for class: Script1")
	return nil
}

func (r *run) set(n *node, s *scope) any {
	l := n.a[0]
	v := r.exec(n.a[1], s)
	if n.s != "" {
		v = r.binary(n.s, r.exec(l, s), v)
	}
	r.put(l, v, s)
	return v
}

func (r *run) put(l *node, v any, s *scope) {
	r.line = l.line
	switch l.k {
	case "name":
		if e := s.find(l.s); e != nil {
			e.vars[l.s] = v
			return
		}
		r.global.vars[l.s] = v
	case "index":
		o, i := r.exec(l.a[0], s), r.exec(l.a[1], s)
		switch x := o.(type) {
		case *Map:
			r.put1(x, i, v)
		case *List:
			k := r.whole(i)
			if k < 0 {
				k += int64(len(x.L))
			}
			if k < 0 || k > 1<<16 {
				r.throw("java.lang.ArrayIndexOutOfBoundsException", "Negative array index ["+r.str(i)+"] too large for array size "+strconv.Itoa(len(x.L)))
			}
			for int(k) >= len(x.L) {
				r.hold(16)
				x.L = append(x.L, nil)
			}
			x.L[k] = v
		case []byte:
			if k := r.whole(i); k >= 0 && k < int64(len(x)) {
				x[k] = byte(r.whole(v))
			}
		default:
			panic(giveUp{"index"})
		}
	case "get":
		o := r.exec(l.a[0], s)
		switch x := o.(type) {
		case *Map:
			r.put1(x, l.s, v)
		case *file:
			if l.s != "text" && l.s != "bytes" {
				panic(giveUp{l.s})
			}
			r.write(x.path, r.bytes(v), false)
		default:
			panic(giveUp{"." + l.s})
		}
	}
}

func (r *run) invoke(f any, args ...any) (v any) {
	c, ok := f.(*closure)
	if !ok {
		if m, ok := f.(*method); ok {
			return r.call(m.of, m.name, args)
		}
		panic(giveUp{"call"})
	}
	r.step(1)
	in := &scope{vars: map[string]any{}, up: c.env}
	if c.it && len(args) > 0 {
		in.vars["it"] = args[0]
	} else if c.it {
		in.vars["it"] = nil
	}
	if len(args) == 1 && len(c.params) > 1 {
		if l, ok := args[0].(*List); ok {
			args = l.L
		}
	}
	for i, p := range c.params {
		switch {
		case i < len(args):
			in.vars[p.s] = args[i]
		case len(p.a) > 0:
			in.vars[p.s] = r.exec(p.a[0], in)
		case c.method:
			r.throw("groovy.lang.MissingMethodException", "No signature of method: Script1.call() is applicable for argument types: () values: []")
		default:
			in.vars[p.s] = nil
		}
	}
	deep := r.deep
	defer func() {
		if e := recover(); e != nil {
			x, ok := e.(returns)
			if !ok {
				panic(e)
			}
			v, r.deep = x.v, deep
		}
	}()
	return r.exec(c.body, in)
}

// NewMap returns an empty map.
func NewMap() *Map { return &Map{m: map[string]any{}, k: map[string]any{}} }

func keyOf(k any) string {
	switch x := k.(type) {
	case string:
		return "s" + x
	case nil:
		return "null"
	}
	return "v" + plain(k)
}

// Set adds or changes an entry.
func (m *Map) Set(k, v any) {
	s := keyOf(k)
	if _, ok := m.m[s]; !ok {
		m.keys = append(m.keys, s)
		m.k[s] = k
	}
	m.m[s] = v
}

func (m *Map) get(k any) (any, bool) { v, ok := m.m[keyOf(k)]; return v, ok }

// all lists what a loop goes over.
func (r *run) all(v any) []any {
	switch x := v.(type) {
	case nil:
		return nil
	case *List:
		return x.L
	case *Map:
		l := make([]any, len(x.keys))
		for i, k := range x.keys {
			t := r.str(x.k[k]) + "=" + r.str(x.m[k])
			r.hold(200 + len(t))
			l[i] = &Obj{Class: "java.util.LinkedHashMap$Entry", Str: t, Props: map[string]any{"key": x.k[k], "value": x.m[k]}}
		}
		return l
	case rng:
		n := x.to - x.from
		if n < 0 {
			n = -n
		}
		r.step(int(min(n, maxSteps+1)))
		r.hold(int(min(n, maxRoom)) * 16)
		l := make([]any, 0, n+1)
		for i := x.from; ; {
			l = append(l, int32(i))
			if i == x.to {
				return l
			}
			if i < x.to {
				i++
			} else {
				i--
			}
		}
	case string:
		r.hold(16 * len(x))
		l := make([]any, 0, len(x))
		for _, c := range x {
			l = append(l, string(c))
		}
		return l
	case []byte:
		r.hold(16 * len(x))
		l := make([]any, len(x))
		for i, c := range x {
			l[i] = int32(int8(c))
		}
		return l
	case *matcher:
		r.hold(16 * len(x.m))
		l := make([]any, len(x.m))
		for i := range x.m {
			l[i] = groups(x.m[i])
		}
		return l
	case *file, *stream:
		return r.linesOf(string(r.bytes(v)))
	}
	return []any{v}
}

func groups(m []string) any {
	if len(m) == 1 {
		return m[0]
	}
	l := &List{}
	for _, s := range m {
		l.L = append(l.L, s)
	}
	return l
}

func (r *run) linesOf(s string) (l []any) {
	if s = strings.TrimSuffix(s, "\n"); s == "" {
		return nil
	}
	for x := range strings.SplitSeq(s, "\n") {
		r.hold(40)
		l = append(l, strings.TrimSuffix(x, "\r"))
	}
	return l
}

func (r *run) whole(v any) int64 {
	switch x := v.(type) {
	case int32:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case dec:
		f, _ := x.r.Float64()
		return int64(f)
	case *big.Int:
		return x.Int64()
	case string:
		if n, err := strconv.ParseInt(x, 10, 64); err == nil {
			return n
		}
		r.throw("java.lang.NumberFormatException", "For input string: \""+x+"\"")
	}
	r.throw("org.codehaus.groovy.runtime.typehandling.GroovyCastException", "Cannot cast object '"+r.str(v)+"' with class '"+className(v)+"' to class 'int'")
	return 0
}

func (r *run) index(o, i any) any {
	at := func(n int) int {
		k := r.whole(i)
		if k < 0 {
			k += int64(n)
		}
		if k < 0 || k >= int64(n) {
			return -1
		}
		return int(k)
	}
	switch x := o.(type) {
	case nil:
		r.throw("java.lang.NullPointerException", "Cannot invoke method getAt() on null object")
	case *Map:
		v, _ := x.get(i)
		return v
	case *List:
		if _, many := i.(*List); many || isRange(i) {
			all := r.all(i)
			l := r.list(len(all))
			for _, k := range all {
				l.L = append(l.L, r.index(o, k))
			}
			return l
		}
		if k := at(len(x.L)); k >= 0 {
			return x.L[k]
		}
		return nil
	case *matcher:
		if k := at(len(x.m)); k >= 0 {
			return groups(x.m[k])
		}
		r.throw("java.lang.IndexOutOfBoundsException", "index is out of range "+r.str(i)+"..-1 (index = "+r.str(i)+")")
	case string:
		r.step(1 + len(x)/256)
		n := utf8.RuneCountInString(x)
		if g, ok := i.(rng); ok {
			a, b := g.from, g.to
			i = int32(b)
			if a < 0 {
				a += int64(n)
			}
			if b < 0 {
				b += int64(n)
			}
			if a >= 0 && b < int64(n) && a <= b {
				c, _ := between(x, a, b+1)
				return c
			}
		} else if k := int64(at(n)); k >= 0 {
			c, _ := between(x, k, k+1)
			return c
		}
		r.throw("java.lang.StringIndexOutOfBoundsException", "String index out of range: "+strconv.FormatInt(r.whole(i)+1, 10))
	case []byte:
		if k := at(len(x)); k >= 0 {
			return int32(int8(x[k]))
		}
	}
	panic(giveUp{"index"})
}

func isRange(v any) bool { _, ok := v.(rng); return ok }

// rank orders the kinds of number by what a sum of two of them is.
func rank(v any) int {
	switch v.(type) {
	case int32:
		return 1
	case int64:
		return 2
	case *big.Int:
		return 3
	case dec:
		return 4
	case float64:
		return 5
	}
	return 0
}

func ratOf(v any) *big.Rat {
	switch x := v.(type) {
	case int32:
		return new(big.Rat).SetInt64(int64(x))
	case int64:
		return new(big.Rat).SetInt64(x)
	case *big.Int:
		return new(big.Rat).SetInt(x)
	case dec:
		return x.r
	case float64:
		if r := new(big.Rat).SetFloat64(x); r != nil && math.Abs(x) < 1e60 {
			return r
		}
	}
	return new(big.Rat)
}

func floatOf(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	f, _ := ratOf(v).Float64()
	return f
}

func scaleOf(v any) int {
	if d, ok := v.(dec); ok {
		return d.scale
	}
	return 0
}

func (r *run) math(op string, a, b any) any {
	k := max(rank(a), rank(b))
	if rank(a) == 0 || rank(b) == 0 {
		if op == "+" || op == "-" || op == "*" || op == "/" || op == "%" || op == "**" {
			r.missing(a, map[string]string{"+": "plus", "-": "minus", "*": "multiply", "/": "div", "%": "mod", "**": "power"}[op], []any{b})
		}
		panic(giveUp{op})
	}
	if op == "**" {
		n := floatOf(b)
		if k <= 3 && n >= 0 && n < 4096 && math.Abs(floatOf(a)) < 1<<62 {
			return shrink(new(big.Int).Exp(ratOf(a).Num(), big.NewInt(int64(n)), nil))
		}
		return math.Pow(floatOf(a), n)
	}
	if k == 5 {
		x, y := floatOf(a), floatOf(b)
		switch op {
		case "+":
			return x + y
		case "-":
			return x - y
		case "*":
			return x * y
		case "/":
			return x / y
		case "%":
			return math.Mod(x, y)
		}
	}
	x, y := ratOf(a), ratOf(b)
	if (op == "/" || op == "%") && y.Sign() == 0 {
		r.throw("java.lang.ArithmeticException", map[bool]string{true: "Division by zero", false: "/ by zero"}[op == "/"])
	}
	if op == "/" { // whole numbers too become a BigDecimal
		q := new(big.Rat).Quo(x, y)
		if q.IsInt() && scaleOf(a) == 0 && scaleOf(b) == 0 {
			return dec{q, 0}
		}
		s := strings.TrimRight(q.FloatString(10), "0")
		z, _ := new(big.Rat).SetString(s)
		_, after, _ := strings.Cut(s, ".")
		return dec{z, len(after)}
	}
	if k == 4 {
		z, n := new(big.Rat), max(scaleOf(a), scaleOf(b))
		switch op {
		case "+":
			z.Add(x, y)
		case "-":
			z.Sub(x, y)
		case "*":
			z.Mul(x, y)
			n = scaleOf(a) + scaleOf(b)
		case "%":
			r.throw("java.lang.UnsupportedOperationException", "Cannot use mod() on this number type: "+className(a)+" with value: "+plain(a))
		default:
			panic(giveUp{op})
		}
		if n > 60 || z.Num().BitLen() > 4096 {
			panic(giveUp{"size"})
		}
		return dec{z, n}
	}
	p, q, z := x.Num(), y.Num(), new(big.Int)
	switch op {
	case "+":
		z.Add(p, q)
	case "-":
		z.Sub(p, q)
	case "*":
		z.Mul(p, q)
	case "%":
		z.Rem(p, q)
	case "&":
		z.And(p, q)
	case "|":
		z.Or(p, q)
	case "^":
		z.Xor(p, q)
	case "<<", ">>":
		n := uint(q.Int64()) & 63
		if k == 1 {
			n &= 31
		}
		if z.Lsh(p, n); op == ">>" {
			z.Rsh(p, n)
		}
	default:
		panic(giveUp{op})
	}
	switch k { // Integer and Long go round
	case 1:
		return int32(new(big.Int).And(z, big.NewInt(math.MaxUint32)).Uint64())
	case 2:
		return int64(new(big.Int).And(z, new(big.Int).SetUint64(math.MaxUint64)).Uint64())
	}
	if z.BitLen() > 1<<14 {
		panic(giveUp{"size"})
	}
	return z
}

func shrink(z *big.Int) any {
	if z.IsInt64() {
		if n := z.Int64(); n == int64(int32(n)) {
			return int32(n)
		} else {
			return n
		}
	}
	return z
}

func (r *run) compare(a, b any) int {
	if rank(a) > 0 && rank(b) > 0 {
		if rank(a) == 5 || rank(b) == 5 {
			x, y := floatOf(a), floatOf(b)
			if x < y {
				return -1
			}
			return map[bool]int{true: 1}[x > y]
		}
		return ratOf(a).Cmp(ratOf(b))
	}
	if x, ok := a.(string); ok {
		y := r.str(b)
		r.touch(min(len(x), len(y)))
		return strings.Compare(x, y)
	}
	if a == nil || b == nil {
		return map[bool]int{true: -1, false: 1}[a == nil]
	}
	return strings.Compare(r.str(a), r.str(b))
}

func (r *run) same(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if rank(a) > 0 && rank(b) > 0 {
		return r.compare(a, b) == 0
	}
	switch a.(type) {
	case string, bool, *List, *Map, class, []byte, rng:
		if rank(b) > 0 {
			return false
		}
		x, y := r.str(a), r.str(b)
		r.touch(min(len(x), len(y)))
		return x == y
	}
	return a == b
}

func (r *run) binary(op string, a, b any) any {
	switch op {
	case "==":
		return r.same(a, b)
	case "!=":
		return !r.same(a, b)
	case "===", "!==":
		return r.same(a, b) == (op == "===")
	case "<=>":
		return int32(r.compare(a, b))
	case "<":
		return r.compare(a, b) < 0
	case ">":
		return r.compare(a, b) > 0
	case "<=":
		return r.compare(a, b) <= 0
	case ">=":
		return r.compare(a, b) >= 0
	case "in":
		return truth(r.call(b, "contains", []any{a}))
	case "..", "..<":
		g := rng{r.whole(a), r.whole(b)}
		if op == "..<" {
			g.to--
		}
		return g
	case "=~", "==~":
		re, ok := b.(*pattern)
		if !ok {
			re = &pattern{r.regexp(r.str(b))}
		}
		s := r.str(a)
		r.search(re.re, s)
		if op == "==~" {
			m := re.re.FindStringIndex(s)
			return m != nil && m[0] == 0 && m[1] == len(s)
		}
		r.hold(10_000 * 16)
		return &matcher{re: re.re.String(), s: s, m: re.re.FindAllStringSubmatch(s, r.ask(re.re, s, 10_000)), at: -1}
	case "+":
		switch x := a.(type) {
		case string:
			s := r.str(b)
			r.hold(len(x) + len(s))
			return x + s
		case *List:
			more := []any{b}
			if y, ok := b.(*List); ok {
				more = y.L
			}
			r.hold(16 * (len(x.L) + len(more)))
			return &List{L: slices.Concat(x.L, more)}
		case *Map:
			if y, ok := b.(*Map); ok {
				m := NewMap()
				for _, z := range []*Map{x, y} {
					for _, k := range z.keys {
						r.put1(m, z.k[k], z.m[k])
					}
				}
				return m
			}
		}
		if y, ok := b.(string); ok {
			s := r.str(a)
			r.hold(len(s) + len(y))
			return s + y
		}
	case "-":
		if x, ok := a.(string); ok {
			r.hold(len(x))
			return strings.Replace(x, r.str(b), "", 1)
		}
		if x, ok := a.(*List); ok {
			l, not := &List{}, r.all(b)
			for _, v := range x.L {
				r.hold(16)
				if !slices.ContainsFunc(not, func(y any) bool { r.step(1); return r.same(v, y) }) {
					l.L = append(l.L, v)
				}
			}
			return l
		}
	case "*":
		if x, ok := a.(string); ok {
			n := r.whole(b)
			if n < 0 {
				r.throw("java.lang.IllegalArgumentException", "multiply() should be called with a number of 0 or greater not: "+r.str(b))
			}
			r.hold(int(min(n, maxRoom+1)) * max(len(x), 1))
			return strings.Repeat(x, int(n))
		}
	case "|":
		if x, ok := a.(*process); ok {
			if y, ok := b.(*process); ok { // the second ran without the first one's output; run them again as one line
				return r.start([]string{"/bin/sh", "-c", shellLine(x.argv) + " | " + shellLine(y.argv)}, "", false)
			}
		}
		if x, ok := a.(bool); ok {
			return x || truth(b)
		}
	case "&":
		if x, ok := a.(bool); ok {
			return x && truth(b)
		}
	case "<<":
		if rank(a) > 0 {
			break
		}
		return r.call(a, "leftShift", []any{b})
	}
	if a == nil {
		r.throw("java.lang.NullPointerException", "Cannot invoke method "+map[string]string{"+": "plus", "-": "minus", "*": "multiply", "/": "div"}[op]+"() on null object")
	}
	return r.math(op, a, b)
}

func shellLine(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// NewList returns a list of l.
func NewList(l ...any) *List { return &List{L: l} }

// search is called before a pattern is held against a text, which cannot be stopped once it runs.
func (r *run) search(re *regexp.Regexp, s string) {
	r.touch((len(s) + 1000) * (len(re.String()) + 1) / 16)
	if len(rxsize.Within(re, s)) < len(s) {
		panic(stopped{})
	}
}

// ask is how many of n matches to look for.
func (r *run) ask(re *regexp.Regexp, s string, n int) int {
	n, _ = rxsize.Ask(re, s, n)
	return n
}

// put1 adds an entry to a map of the script.
func (r *run) put1(m *Map, k, v any) {
	if _, ok := k.(string); ok || rank(k) > 0 {
		r.hold(100 + len(plain(k)))
	} else {
		r.hold(100)
	}
	m.Set(k, v)
}

func (r *run) regexp(s string) *regexp.Regexp {
	if len(s) > 4096 {
		panic(giveUp{"a long pattern"})
	}
	re, err := rxsize.Compile(s)
	if err != nil {
		panic(giveUp{"a pattern that only Java knows"})
	}
	return re
}
