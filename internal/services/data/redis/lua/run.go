package lua

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Table is Lua's only structure. The values are nil, bool, float64, string, *Table, *closure and Native.
type Table struct {
	at map[any]int // where a key is in e
	e  []entry
	n  int // 1 to n are there
}

type entry struct{ k, v any }

// Native is a function of the host's.
type Native func(vm *VM, a []any) []any

type closure struct {
	f *function
	s *scope
}

// Get returns the value of a key, or nil.
func (t *Table) Get(k any) any {
	if _, ok := k.(Native); ok { // which cannot be one
		return nil
	}
	if i, ok := t.at[k]; ok {
		return t.e[i].v
	}
	return nil
}

// Set changes or removes one.
func (t *Table) Set(k, v any) {
	if _, ok := k.(Native); ok {
		return
	}
	i, ok := t.at[k]
	switch {
	case ok:
		t.e[i].v = v
	case v == nil:
		return
	default:
		if t.at == nil {
			t.at = map[any]int{}
		}
		t.at[k] = len(t.e)
		t.e = append(t.e, entry{k, v})
	}
	n, isNum := k.(float64)
	switch {
	case !isNum:
	case v != nil && n == float64(t.n+1):
		for t.Get(float64(t.n+1)) != nil {
			t.n++
		}
	case v == nil && n >= 1 && n <= float64(t.n) && n == math.Trunc(n):
		t.n = int(n) - 1
	}
}

// Len is the number of values from 1 on.
func (t *Table) Len() int { return t.n }

// Each calls f for all that is in the table, in the order it was put there.
func (t *Table) Each(f func(k, v any)) {
	for _, e := range t.e {
		if e.v != nil {
			f(e.k, e.v)
		}
	}
}

// List makes a table of values from 1 on.
func List(l ...any) *Table {
	t := &Table{}
	for i, v := range l {
		t.Set(float64(i+1), v)
	}
	return t
}

type scope struct {
	up   *scope
	vars map[string]*any
	rest []any // what ... stands for
}

func (s *scope) find(n string) *any {
	for ; s != nil; s = s.up {
		if v := s.vars[n]; v != nil {
			return v
		}
	}
	return nil
}

func (s *scope) let(n string, v any) {
	if s.vars == nil {
		s.vars = map[string]*any{}
	}
	s.vars[n] = &v
}

// VM runs one script. Steps and Bytes are what it may still use, and it ends with Ctx.
type VM struct {
	Ctx     context.Context //nolint:containedctx // it is one script's
	went    int             // bytes gone over since the last look at Ctx
	Globals *Table
	Steps   int
	Bytes   int
	line    int
	depth   int
}

// Killed is the error of a script that used up its budget.
var Killed = &Error{"Script killed by user with SCRIPT KILL..."}

func (vm *VM) spend(steps, bytes int) {
	if vm.Steps, vm.Bytes = vm.Steps-steps, vm.Bytes-bytes; vm.Steps < 0 || vm.Bytes < 0 {
		vm.Steps = -1
		panic(Killed)
	}
	if vm.went += 64*steps + bytes; vm.went > 128<<10 || budget.Tight() {
		vm.went = 0
		if budget.Rest(vm.Ctx) != nil {
			vm.Steps = -1
			panic(Killed)
		}
	}
}

// place is what a value takes in a table.
const place = 128

// over pays for going over a value once, which takes long if it is a long text.
func (vm *VM) over(v any) {
	if s, ok := v.(string); ok && len(s) > 256 {
		vm.spend(len(s)/256, 0)
	}
}

// Fail ends the script with an error that says where it was.
func (vm *VM) Fail(format string, a ...any) {
	panic(fail("user_script:"+strconv.Itoa(vm.line)+": "+format, a...))
}

// Line is the one being run.
func (vm *VM) Line() int { return vm.line }

// Run runs a script and returns the first thing it returns.
func (vm *VM) Run(s *Script) (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(*Error)
			if !ok {
				panic(r)
			}
			err = e
		}
	}()
	return one(vm.call(&closure{s.f, nil}, nil)), nil
}

func one(l []any) any {
	if len(l) == 0 {
		return nil
	}
	return l[0]
}

const maxDepth = 180

func (vm *VM) call(f any, a []any) []any {
	vm.spend(1, 0)
	if vm.depth++; vm.depth > maxDepth {
		vm.Fail("stack overflow")
	}
	defer func() { vm.depth-- }()
	switch f := f.(type) {
	case Native:
		return f(vm, a)
	case *closure:
		s := &scope{up: f.s}
		for i, p := range f.f.params {
			s.let(p, arg(a, i))
		}
		if f.f.rest && len(a) > len(f.f.params) {
			s.rest = a[len(f.f.params):]
		}
		_, r := vm.block(f.f.body, s)
		return r
	}
	vm.Fail("attempt to call a %s value", kind(f))
	return nil
}

func arg(a []any, i int) any {
	if i < len(a) {
		return a[i]
	}
	return nil
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "nil"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case *Table:
		return "table"
	}
	return "function"
}

func truth(v any) bool { return v != nil && v != false }

// How a block ended.
const (
	through = iota
	broken
	returned
)

func (vm *VM) block(l []stmt, s *scope) (how int, r []any) {
	for _, st := range l {
		if how, r = vm.run(st, s); how != through {
			return how, r
		}
	}
	return through, nil
}

func (vm *VM) run(st stmt, s *scope) (int, []any) {
	vm.spend(1, 0)
	inner := func() *scope { return &scope{up: s} }
	loop := func(b []stmt, s *scope) (bool, int, []any) {
		switch how, r := vm.block(b, s); how {
		case broken:
			return true, through, nil
		case returned:
			return true, how, r
		}
		return false, through, nil
	}
	switch st := st.(type) {
	case call:
		vm.values(st, s)
	case local:
		for i, v := range vm.fill(st.vals, s, len(st.names)) {
			s.let(st.names[i], v)
		}
	case localFun:
		s.let(st.name, nil)
		*s.vars[st.name] = &closure{st.f, s}
	case assign:
		vals := vm.fill(st.vals, s, len(st.to))
		vm.line = st.line
		for i, to := range st.to {
			vm.assign(to, vals[i], s)
		}
	case do:
		return vm.block(st.body, inner())
	case while:
		for truth(vm.eval(st.cond, s)) {
			if end, how, r := loop(st.body, inner()); end {
				return how, r
			}
			vm.spend(1, 0)
		}
	case repeat:
		for {
			in := inner()
			if end, how, r := loop(st.body, in); end {
				return how, r
			}
			if vm.spend(1, 0); truth(vm.eval(st.cond, in)) {
				break
			}
		}
	case branch:
		for i, c := range st.conds {
			if truth(vm.eval(c, s)) {
				return vm.block(st.bodies[i], inner())
			}
		}
		if len(st.bodies) > len(st.conds) {
			return vm.block(st.bodies[len(st.conds)], inner())
		}
	case count:
		var n [3]float64
		for i, e := range []expr{st.from, st.to, st.step} {
			v, ok := number(vm.eval(e, s))
			if vm.line = st.line; !ok {
				vm.Fail("'for' %s must be a number", []string{"initial value", "limit", "step"}[i])
			}
			n[i] = v
		}
		for i := n[0]; n[2] > 0 && i <= n[1] || n[2] <= 0 && i >= n[1]; i += n[2] {
			in := inner()
			in.let(st.v, i)
			if end, how, r := loop(st.body, in); end {
				return how, r
			}
			vm.spend(1, 0)
		}
	case each:
		c := vm.fill(st.in, s, 3)
		for {
			vm.line = st.line
			r := vm.call(c[0], []any{c[1], c[2]})
			if c[2] = one(r); c[2] == nil {
				break
			}
			in := inner()
			for i, n := range st.names {
				in.let(n, arg(r, i))
			}
			if end, how, r := loop(st.body, in); end {
				return how, r
			}
		}
	case ret:
		return returned, vm.list(st.vals, s)
	case stop:
		return broken, nil
	}
	return through, nil
}

func (vm *VM) assign(to expr, v any, s *scope) {
	switch to := to.(type) {
	case name:
		if p := s.find(to.s); p != nil {
			*p = v
			return
		}
		if vm.Globals.Get(to.s) == nil {
			panic(fail("user_script:%d: Attempt to modify a readonly table", vm.line))
		}
		vm.Globals.Set(to.s, v)
	case index:
		t, ok := vm.eval(to.of, s).(*Table)
		k := vm.eval(to.key, s)
		if vm.line = to.line; !ok {
			vm.Fail("attempt to index %s", describe(to.of, vm.eval(to.of, s), s))
		}
		if n, isNum := k.(float64); k == nil || isNum && math.IsNaN(n) {
			vm.Fail("table index is %s", map[bool]string{true: "nil", false: "NaN"}[k == nil])
		}
		vm.over(k)
		vm.spend(1, place)
		t.Set(k, v)
	}
}

// describe names a value that something cannot be done with.
func describe(e expr, v any, s *scope) string {
	switch e := e.(type) {
	case name:
		if s.find(e.s) != nil {
			return "local '" + e.s + "' (a " + kind(v) + " value)"
		}
		return "global '" + e.s + "' (a " + kind(v) + " value)"
	case index:
		if k, ok := e.key.(constant); ok {
			if n, ok := k.v.(string); ok {
				return "field '" + n + "' (a " + kind(v) + " value)"
			}
		}
		return "field '?' (a " + kind(v) + " value)"
	}
	return "a " + kind(v) + " value"
}

// fill is list, made n long.
func (vm *VM) fill(l []expr, s *scope, n int) []any {
	v := vm.list(l, s)
	for len(v) < n {
		v = append(v, nil)
	}
	return v[:n]
}

// list works out expressions, of which the last may give several values.
func (vm *VM) list(l []expr, s *scope) []any {
	var out []any
	for i, e := range l {
		if i == len(l)-1 {
			more := vm.values(e, s)
			vm.spend(len(more)/16, 0)
			return append(out, more...)
		}
		out = append(out, vm.eval(e, s))
	}
	return out
}

func (vm *VM) values(e expr, s *scope) []any {
	switch e := e.(type) {
	case varargs:
		for ; s != nil; s = s.up {
			if s.rest != nil {
				return s.rest
			}
		}
		return nil
	case call:
		return vm.invoke(e, s)
	}
	return []any{vm.eval(e, s)}
}

func (vm *VM) invoke(e call, s *scope) []any {
	f := vm.eval(e.f, s)
	var a []any
	what := e.f
	if e.method != "" {
		a = []any{f}
		what = index{e.f, constant{e.method}, e.line}
		vm.line = e.line
		f = vm.index(what.(index), f, e.method, s)
	}
	more := vm.list(e.args, s)
	vm.spend(len(more)/16, 0)
	a = append(a, more...)
	vm.line = e.line
	switch f.(type) {
	case Native, *closure:
	default:
		d := describe(what, f, s)
		if e.method != "" {
			d = "method '" + e.method + "' (a " + kind(f) + " value)"
		}
		vm.Fail("attempt to call %s", d)
	}
	return vm.call(f, a)
}

func (vm *VM) index(e index, of, k any, s *scope) any {
	switch t := of.(type) {
	case *Table:
		vm.over(k)
		return t.Get(k)
	case string:
		return vm.Globals.Get("string").(*Table).Get(k)
	}
	vm.Fail("attempt to index %s", describe(e.of, of, s))
	return nil
}

func (vm *VM) eval(e expr, s *scope) any {
	vm.spend(1, 0)
	switch e := e.(type) {
	case constant:
		return e.v
	case name:
		if p := s.find(e.s); p != nil {
			return *p
		}
		v := vm.Globals.Get(e.s)
		if v == nil {
			panic(fail("user_script:%d: Script attempted to access nonexistent global variable '%s'", max(vm.line, 1), e.s))
		}
		return v
	case index:
		of := vm.eval(e.of, s)
		k := vm.eval(e.key, s)
		vm.line = e.line
		return vm.index(e, of, k, s)
	case call, varargs:
		return one(vm.values(e, s))
	case paren:
		return vm.eval(e.e, s)
	case *function:
		vm.spend(1, 64)
		return &closure{e, s}
	case table:
		t := &Table{}
		n := 1.0
		for i, x := range e.vals {
			vm.spend(1, place)
			switch {
			case e.keys[i] != nil:
				k := vm.eval(e.keys[i], s)
				if k == nil {
					vm.Fail("table index is nil")
				}
				vm.over(k)
				t.Set(k, vm.eval(x, s))
			case i == len(e.vals)-1:
				for _, v := range vm.values(x, s) {
					vm.spend(1, place)
					t.Set(n, v)
					n++
				}
			default:
				t.Set(n, vm.eval(x, s))
				n++
			}
		}
		return t
	case unary:
		a := vm.eval(e.a, s)
		vm.line = e.line
		switch e.op {
		case "not":
			return !truth(a)
		case "#":
			switch a := a.(type) {
			case string:
				return float64(len(a))
			case *Table:
				return float64(a.n)
			}
			vm.Fail("attempt to get length of %s", describe(e.a, a, s))
		}
		n, ok := number(a)
		if !ok {
			vm.Fail("attempt to perform arithmetic on %s", describe(e.a, a, s))
		}
		return -n
	case binary:
		return vm.binary(e, s)
	}
	return nil
}

func (vm *VM) binary(e binary, s *scope) any {
	a := vm.eval(e.a, s)
	switch {
	case e.op == "and" && !truth(a), e.op == "or" && truth(a):
		return a
	case e.op == "and", e.op == "or":
		return vm.eval(e.b, s)
	}
	b := vm.eval(e.b, s)
	vm.line = e.line
	switch e.op {
	case "==":
		vm.either(a, b)
		return same(a, b)
	case "~=":
		vm.either(a, b)
		return !same(a, b)
	case "<":
		return vm.less(a, b)
	case ">":
		return vm.less(b, a)
	case "<=":
		return !vm.less(b, a)
	case ">=":
		return !vm.less(a, b)
	case "..":
		for i, v := range []any{a, b} {
			if k := kind(v); k != "string" && k != "number" {
				vm.Fail("attempt to concatenate %s", describe([]expr{e.a, e.b}[i], v, s))
			}
		}
		x, y := text(a), text(b)
		vm.spend(1, len(x)+len(y))
		return x + y
	}
	x, ok := number(a)
	y, ok2 := number(b)
	if !ok || !ok2 {
		if !ok {
			vm.Fail("attempt to perform arithmetic on %s", describe(e.a, a, s))
		}
		vm.Fail("attempt to perform arithmetic on %s", describe(e.b, b, s))
	}
	switch e.op {
	case "+":
		return x + y
	case "-":
		return x - y
	case "*":
		return x * y
	case "/":
		return x / y
	case "^":
		return math.Pow(x, y)
	}
	return x - math.Floor(x/y)*y
}

// either pays for comparing two values.
func (vm *VM) either(a, b any) {
	if x, ok := a.(string); ok {
		if y, ok := b.(string); ok {
			vm.over(x[:min(len(x), len(y))])
		}
	}
}

func same(a, b any) bool {
	if _, ok := a.(Native); ok {
		return false
	}
	if _, ok := b.(Native); ok {
		return false
	}
	return a == b
}

func (vm *VM) less(a, b any) bool {
	vm.either(a, b)
	switch x := a.(type) {
	case float64:
		if y, ok := b.(float64); ok {
			return x < y
		}
	case string:
		if y, ok := b.(string); ok {
			return x < y
		}
	}
	if k, l := kind(a), kind(b); k != l {
		vm.Fail("attempt to compare %s with %s", k, l)
	}
	vm.Fail("attempt to compare two %s values", kind(a))
	return false
}

func number(v any) (float64, bool) {
	switch v := v.(type) {
	case float64:
		return v, true
	case string:
		return toNumber(v)
	}
	return 0, false
}

// text is a value as tostring has it.
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return "nil"
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return Format(v, 14)
	case string:
		return v
	case *Table:
		return "table: 0x7f3a5c41d2c0"
	}
	return "function: 0x7f3a5c40b1e0"
}

// Format is a number as C's %.<digits>g has it.
func Format(n float64, digits int) string {
	switch {
	case math.IsNaN(n):
		return "-nan"
	case math.IsInf(n, 0):
		return map[bool]string{true: "inf", false: "-inf"}[n > 0]
	case n == math.Trunc(n) && math.Abs(n) < 1e14:
		return strconv.FormatFloat(n, 'f', 0, 64)
	}
	s := strconv.FormatFloat(n, 'e', digits-1, 64)
	m, x, _ := strings.Cut(s, "e")
	e, _ := strconv.Atoi(x)
	if e < -4 || e >= digits {
		if strings.Contains(m, ".") {
			m = strings.TrimRight(strings.TrimRight(m, "0"), ".")
		}
		return m + "e" + x
	}
	s = strconv.FormatFloat(n, 'f', digits-1-e, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}

func (vm *VM) sort(t *Table, less any) {
	vm.spend(t.n, 16*t.n)
	l := make([]any, t.n)
	for i := range l {
		l[i] = t.Get(float64(i + 1))
	}
	slices.SortStableFunc(l, func(a, b any) int {
		vm.spend(2, 0)
		lt := func(a, b any) bool {
			if less != nil {
				return truth(one(vm.call(less, []any{a, b})))
			}
			return vm.less(a, b)
		}
		switch {
		case lt(a, b):
			return -1
		case lt(b, a):
			return 1
		}
		return 0
	})
	for i, v := range l {
		t.Set(float64(i+1), v)
	}
}

// Charge takes from the budget what a function of the host's costs.
func (vm *VM) Charge(steps, bytes int) { vm.spend(steps, bytes) }

// Raise ends the script with an error as it is.
func Raise(v any) { panic(&Error{v}) }
