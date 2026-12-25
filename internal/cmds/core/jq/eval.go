// Package jq runs the programs of jq 1.7. It has an evaluator of its own: the ones there are for Go sort the keys of objects,
// say other things than jq does, and take as much memory as a program wants.
package jq

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Env is what a program sees of the machine.
type Env struct {
	Now    func() time.Time
	Zone   *time.Location
	Get    func() []string
	Input  func() (v any, ok bool, bad string)
	Place  func() (file any, line int) // of the input
	Debug  func(line string)
	Unsure func(what string) // something that this package does not have
	Paid   int               // bytes that the caller has charged for the input
}

// failure is an error that a program can catch, or, when fatal is set, one that ends it.
type failure struct {
	v     any
	fatal string
	halt  bool
	code  int
	quiet bool // break, with no label
}

func (e *failure) Error() string {
	if e.fatal != "" {
		return e.fatal
	}
	if s, ok := e.v.(string); ok {
		return s
	}
	return text(e.v, 1<<16) + " (not a string)"
}

func fails(format string, a ...any) error { return &failure{v: fmt.Sprintf(format, a...)} }

// leaving goes to a label.
type leaving struct{ to *env }

func (*leaving) Error() string { return "break" }

// env is what names mean: each has one thing, and those outside.
type env struct {
	up   *env
	name string // $x, f/1, or *x for a label
	v    any
	fn   *closure
	all  map[string]*env // of the library, which is the outermost
}

type closure struct {
	*function
	env *env
}

// item is a value and, while paths are looked for, where it was found.
type item struct {
	v any
	p *step
}

type step struct {
	up  *step
	key any
}

var (
	start   = &step{} // of a path
	nowhere = &step{} // a value that is not at any path
)

func (i item) made(v any) item {
	if i.p != nil {
		return item{v, nowhere}
	}
	return item{v: v}
}

func (i item) below(key, v any) item {
	if i.p != nil {
		return item{v, &step{i.p, key}}
	}
	return item{v: v}
}

func (s *step) path() *array {
	var l []any
	for ; s != nil && s.up != nil; s = s.up {
		l = append(l, s.key)
	}
	slices.Reverse(l)
	return list(l...)
}

type interp struct {
	*Env
	ctx   context.Context
	hold  *budget.Hold
	steps int
	depth int
	live  int // about how many bytes what waits holds
	paid  int
	root  *env
}

type out = func(item) error

func (in *interp) step(n int) error {
	was := in.steps
	if in.steps += n + 1; was>>12 != in.steps>>12 || budget.Tight() {
		if budget.Rest(in.ctx) != nil {
			return &failure{halt: true, code: 137}
		}
	}
	return nil
}

// room makes sure that n bytes more than what waits are paid for, before they are taken. What was paid for once stays so
// until the end: many values come and go in the same room.
func (in *interp) room(n int) error {
	more := in.live + n - in.paid
	if more <= 0 || n < 4096 {
		return nil
	}
	more += min(in.live+n, 1<<20)
	if in.live+n > 4*maxWeight || in.hold.Charge(int64(more)) != nil {
		return tooBig
	}
	in.paid += more
	return nil
}

// keep counts v as held while f runs.
func (in *interp) keep(v any, f func() error) error {
	n := weigh(v)
	if n < 4096 {
		return f()
	}
	if n > maxWeight {
		return tooBig
	}
	if err := in.room(n); err != nil {
		return err
	}
	in.live += n
	err := f()
	in.live -= n
	return err
}

// build begins a string that grows, and built ends it.
func (in *interp) build() *budget.Text { return budget.NewText(in.ctx, maxText, nil) }

func (in *interp) built(b *budget.Text) (string, error) {
	if b.Err() != nil {
		if in.ctx.Err() != nil {
			return "", &failure{halt: true, code: 137}
		}
		return "", tooBig
	}
	return b.String(), in.room(b.Len())
}

// text is the JSON of a value.
func (in *interp) text(v any) (string, error) {
	b := in.build()
	s := style{}
	s.spill = func(p []byte) []byte {
		if _, err := b.Write(p); err != nil {
			s.limit = 1 // which ends it
		}
		return p[:0]
	}
	_, _ = b.Write(s.write(nil, v, 0))
	return in.built(b)
}

// cost is how many steps it takes to compare a and b.
func cost(a, b any) int { return min(weigh(a), weigh(b)) / 64 }

func (e *env) find(name string) *env {
	for ; e != nil; e = e.up {
		if e.name == name {
			return e
		}
		if e.all != nil {
			return e.all[name]
		}
	}
	return nil
}

func (in *interp) eval(n *node, e *env, x item, out out) error {
	if err := in.step(0); err != nil {
		return err
	}
	if in.depth++; in.depth > 20_000 {
		in.depth--
		return tooBig
	}
	defer func() { in.depth-- }()
	switch n.op {
	case opIdentity:
		return out(x)
	case opRecurse:
		return in.recurse(x, out)
	case opLiteral:
		return out(x.made(n.v))
	case opFormat:
		s, err := in.format(n.s, x.v)
		if err != nil {
			return err
		}
		return out(x.made(s))
	case opString:
		return in.str(n, len(n.l)-1, e, x, "", out)
	case opIndex:
		return in.vals(n.b, e, x.v, func(k any) error {
			return in.keep(k, func() error {
				return in.eval(n.a, e, x, func(y item) error {
					v, err := in.index(y, k)
					if err != nil {
						return err
					}
					return out(y.below(k, v))
				})
			})
		})
	case opSlice:
		none := &node{op: opLiteral}
		return in.vals(pick(n.c == nil, none, n.c), e, x.v, func(to any) error {
			return in.vals(pick(n.b == nil, none, n.b), e, x.v, func(from any) error {
				return in.keep(list(from, to), func() error {
					return in.eval(n.a, e, x, func(y item) error {
						k := newObject()
						k.put("start", from)
						k.put("end", to)
						v, err := in.index(y, k)
						if err != nil {
							return err
						}
						return out(y.below(k, v))
					})
				})
			})
		})
	case opEach:
		return in.eval(n.a, e, x, func(y item) error { return in.each(y, out) })
	case opArray:
		a, err := in.collect(n.a, e, x.v)
		if err != nil {
			return err
		}
		return out(x.made(a))
	case opObject:
		return in.object(n.l, e, x, newObject(), out)
	case opVar:
		if n.s == "ENV" {
			return out(x.made(in.environ()))
		}
		return out(x.made(e.find("$" + n.s).v))
	case opCall:
		return in.call(n, e, x, out)
	case opPipe:
		return in.eval(n.a, e, x, func(y item) error {
			return in.keep(y.v, func() error { return in.eval(n.b, e, y, out) })
		})
	case opComma:
		if err := in.eval(n.a, e, x, out); err != nil {
			return err
		}
		return in.eval(n.b, e, x, out)
	case opBinary:
		return in.vals(n.b, e, x.v, func(b any) error {
			return in.keep(b, func() error {
				return in.vals(n.a, e, x.v, func(a any) error {
					v, err := in.binary(n.s, a, b)
					if err != nil {
						return err
					}
					return out(x.made(v))
				})
			})
		})
	case opNeg:
		return in.vals(n.a, e, x.v, func(v any) error {
			f, ok := toFloat(v)
			if !ok {
				return fails("%s cannot be negated", in.named(v))
			}
			return out(x.made(-f))
		})
	case opAnd, opOr:
		return in.vals(n.a, e, x.v, func(a any) error {
			if truth(a) == (n.op == opOr) {
				return out(x.made(n.op == opOr))
			}
			return in.vals(n.b, e, x.v, func(b any) error { return out(x.made(truth(b))) })
		})
	case opAlt:
		some := false
		err := in.eval(n.a, e, x, func(y item) error {
			if !truth(y.v) {
				return nil
			}
			some = true
			return out(y)
		})
		if err != nil || some {
			return err
		}
		return in.eval(n.b, e, x, out)
	case opAssign:
		return in.assign(n, e, x, out)
	case opIf:
		return in.vals(n.a, e, x.v, func(v any) error { return in.eval(pick(truth(v), n.b, n.c), e, x, out) })
	case opTry:
		return in.guard(func(out func(item) error) error { return in.eval(n.a, e, x, out) }, out, func(err error) error {
			var f *failure
			if !errors.As(err, &f) {
				return err
			}
			if n.b == nil || f.quiet {
				return nil
			}
			return in.eval(n.b, e, item{v: f.v, p: pick(x.p != nil, nowhere, nil)}, out)
		})
	case opReduce:
		v := x.v
		end := 0
		err := in.vals(n.b, e, x.v, func(first any) error {
			v, end = first, end+1
			err := in.eval(n.a, e, item{v: x.v}, func(y item) error {
				return in.bind(n.l, 0, e, y.v, func(e *env) error {
					var last any
					err := in.keep(v, func() error { return in.vals(n.c, e, v, func(w any) error { last = w; return nil }) })
					v = last
					return err
				})
			})
			if err != nil {
				return err
			}
			return out(x.made(v))
		})
		return err
	case opForeach:
		return in.vals(n.b, e, x.v, func(v any) error {
			return in.eval(n.a, e, item{v: x.v}, func(y item) error {
				return in.bind(n.l, 0, e, y.v, func(e *env) error {
					return in.keep(v, func() error {
						return in.eval(n.c, e, x.made(v), func(w item) error {
							if v = w.v; n.f == nil {
								return out(w)
							}
							return in.eval(n.f.body, e, w, out)
						})
					})
				})
			})
		})
	case opBind:
		return in.vals(n.a, e, x.v, func(v any) error {
			return in.bind(n.l, 0, e, v, func(e *env) error {
				return in.keep(v, func() error { return in.eval(n.b, e, x, out) })
			})
		})
	case opLabel:
		here := &env{up: e, name: "*" + n.s}
		err := in.eval(n.a, here, x, out)
		if l, ok := err.(*leaving); ok && l.to == here { //nolint:errorlint // never wrapped
			return nil
		}
		return err
	case opBreak:
		return &leaving{e.find("*" + n.s)}
	case opDef:
		d := &env{up: e, name: n.f.name}
		d.fn = &closure{n.f, d}
		return in.eval(n.a, d, x, out)
	}
	return fails("jq: internal error")
}

// guard runs f, and hands an error of its own, not one of those that take what it gives, to caught.
func (in *interp) guard(f func(func(item) error) error, out out, caught func(error) error) error {
	var after error
	err := f(func(y item) error {
		after = out(y)
		return after
	})
	if e, ok := err.(*failure); ok && err != after && e.fatal == "" && !e.halt { //nolint:errorlint // never wrapped
		return caught(e)
	}
	return err
}

// vals gives the values of n, wherever they are from.
func (in *interp) vals(n *node, e *env, v any, out func(any) error) error {
	switch n.op {
	case opLiteral:
		return out(n.v)
	case opIdentity:
		return out(v)
	}
	return in.eval(n, e, item{v: v}, func(y item) error { return out(y.v) })
}

func (in *interp) collect(n *node, e *env, v any) (*array, error) {
	a := list()
	was := in.live
	err := in.vals(n, e, v, func(y any) error {
		a.l = append(a.l, y)
		*a.last = len(a.l)
		w := 16 + weigh(y)
		if a.weight, a.deep = heavier(a.weight, a.deep, 16, y); a.weight > maxWeight {
			return tooBig
		}
		in.live += w + 24 // the list grows by moving
		if in.live > 3*maxWeight {
			return tooBig
		}
		if in.live > in.paid {
			return in.room(4096)
		}
		return nil
	})
	in.live = was
	return a, err
}

// str makes a string of its parts, the last of them first: that is the order in which jq goes through several values.
func (in *interp) str(n *node, i int, e *env, x item, after string, out out) error {
	if i < 0 {
		return out(x.made(after))
	}
	if p := n.l[i]; p.op == opLiteral {
		return in.str(n, i-1, e, x, p.v.(string)+after, out)
	}
	return in.vals(n.l[i], e, x.v, func(v any) error {
		s, err := in.format(pick(n.s == "", "text", n.s), v)
		if err != nil {
			return err
		}
		if len(after)+len(s) > maxText {
			return tooBig
		}
		if err := in.room(3 * (len(after) + len(s))); err != nil {
			return err
		}
		both := s + after
		return in.keep(both, func() error { return in.str(n, i-1, e, x, both, out) })
	})
}

func (in *interp) object(l []*node, e *env, x item, o *object, out out) error {
	if len(l) == 0 { // the others go on with o
		if err := in.room(160 * len(o.keys)); err != nil {
			return err
		}
		return out(x.made(o.clone()))
	}
	return in.vals(l[0], e, x.v, func(k any) error {
		return in.vals(l[1], e, x.v, func(v any) error {
			s, ok := k.(string)
			if !ok {
				return fails("Cannot use %s as object key", in.named(k))
			}
			old, had := o.m[s]
			weight, depth := o.weight, o.deep
			if o.put(s, v); o.weight > maxWeight {
				return tooBig
			}
			grew := max(0, o.weight-weight)
			if err := in.room(grew); err != nil {
				return err
			}
			in.live += grew
			err := in.object(l[2:], e, x, o, out)
			in.live -= grew
			if had {
				o.m[s] = old
			} else {
				delete(o.m, s)
				o.keys = o.keys[:len(o.keys)-1]
			}
			o.weight, o.deep = weight, depth
			return err
		})
	})
}

func (in *interp) each(x item, out out) error {
	if x.p == nowhere {
		return fails("Invalid path expression near attempt to iterate through %s", short(x.v))
	}
	switch v := x.v.(type) {
	case *array:
		for i, y := range v.l {
			if err := in.step(0); err != nil {
				return err
			}
			if err := out(x.below(float64(i), y)); err != nil {
				return err
			}
		}
		return nil
	case *object:
		for _, k := range v.keys {
			if err := in.step(0); err != nil {
				return err
			}
			if err := out(x.below(k, v.m[k])); err != nil {
				return err
			}
		}
		return nil
	}
	return fails("Cannot iterate over %s", in.named(x.v))
}

func (in *interp) recurse(x item, out out) error {
	if err := out(x); err != nil {
		return err
	}
	switch x.v.(type) {
	case *array, *object:
		return in.each(x, func(y item) error { return in.recurse(y, out) })
	}
	return nil
}

func (in *interp) index(x item, k any) (any, error) {
	if x.p == nowhere {
		return nil, fails("Invalid path expression near attempt to access element %s of %s", short(k), short(x.v))
	}
	return in.get(x.v, k)
}

func (in *interp) named(v any) string {
	if v == nil {
		return "null (null)"
	}
	return kind(v) + " (" + short(v) + ")"
}

// get is v[k].
func (in *interp) get(v, k any) (any, error) {
	switch x := v.(type) {
	case *object:
		if s, ok := k.(string); ok {
			return x.m[s], nil
		}
	case *array:
		switch y := k.(type) {
		case float64, number:
			f, _ := toFloat(y)
			if math.IsNaN(f) {
				return nil, nil
			}
			i := int(math.Floor(max(-1e9, min(f, 1e9))))
			if i < 0 {
				i += len(x.l)
			}
			if i < 0 || i >= len(x.l) {
				return nil, nil
			}
			return x.l[i], nil
		case *object:
			from, to, err := slice(y, len(x.l))
			if err != nil {
				return nil, err
			}
			if 2*(to-from) < len(x.l) { // or all of x would be kept with it
				if err := in.room(16 * (to - from)); err != nil {
					return nil, err
				}
				return list(slices.Clone(x.l[from:to])...), in.step((to - from) / 64)
			}
			return list(slices.Clip(x.l[from:to])...), in.step((to - from) / 64)
		case *array:
			return in.indices(x, y)
		}
	case string:
		if y, ok := k.(*object); ok {
			if err := in.step(len(x) / 256); err != nil {
				return nil, err
			}
			from, to, err := slice(y, utf8.RuneCountInString(x))
			if err != nil {
				return nil, err
			}
			i := after(x, from)
			return part(x[i:i+after(x[i:], to-from)], len(x)), nil
		}
	case nil:
		switch k.(type) {
		case string, float64, number, nil, *object:
			return nil, nil
		}
	}
	if s, ok := k.(string); ok {
		return nil, fails("Cannot index %s with string \"%s\"", kind(v), s)
	}
	return nil, fails("Cannot index %s with %s", kind(v), kind(k))
}

// after is where the first n characters of s end.
func after(s string, n int) int {
	for i := range s {
		if n--; n < 0 {
			return i
		}
	}
	return len(s)
}

func slice(k *object, n int) (from, to int, err error) {
	_, a := k.m["start"]
	_, b := k.m["end"]
	if !a || !b {
		return 0, 0, fails("Array/string slice indices must be integers")
	}
	at := func(v any, none int, round func(float64) float64) int {
		f, ok := toFloat(v)
		if v == nil {
			return none
		}
		if !ok {
			err = fails("Array/string slice indices must be integers")
		}
		if math.IsNaN(f) {
			return none
		}
		if f < 0 {
			f += float64(n)
		}
		return int(max(0, min(round(f), float64(n))))
	}
	from, to = at(k.m["start"], 0, math.Floor), at(k.m["end"], n, math.Ceil)
	return from, max(from, to), err
}

func (in *interp) bind(l []*node, i int, e *env, v any, then func(*env) error) error {
	if len(l) > 1 { // the names of all the patterns are there, whichever fits
		for _, p := range l {
			e = names(p, e)
		}
	}
	try := func(p *node) error { return in.fit(p, e, v, then) }
	if i == len(l)-1 {
		return try(l[i])
	}
	return in.guard(func(func(item) error) error { return try(l[i]) }, nil, func(error) error { return in.bind(l, i+1, e, v, then) })
}

// names gives every variable of a pattern null.
func names(p *node, e *env) *env {
	if p == nil {
		return e
	}
	if p.op == opPatVar {
		return &env{up: e, name: "$" + p.s}
	}
	for _, x := range p.l {
		if x != nil && x.op >= opPatVar {
			e = names(x, e)
		}
	}
	return e
}

func (in *interp) fit(p *node, e *env, v any, then func(*env) error) error {
	switch p.op {
	case opPatVar:
		return then(&env{up: e, name: "$" + p.s, v: v})
	case opPatArray:
		if _, ok := v.(*array); !ok && v != nil {
			return fails("Cannot index %s with number", kind(v))
		}
		var next func(i int, e *env) error
		next = func(i int, e *env) error {
			if i == len(p.l) {
				return then(e)
			}
			x, err := in.get(v, float64(i))
			if err != nil {
				return err
			}
			return in.fit(p.l[i], e, x, func(e *env) error { return next(i+1, e) })
		}
		return next(0, e)
	}
	var next func(i int, e *env) error
	next = func(i int, e *env) error {
		if i == len(p.l) {
			return then(e)
		}
		key, sub := p.l[i], p.l[i+1]
		if key.op == opPatVar {
			x, err := in.get(v, key.s)
			if err != nil {
				return err
			}
			e = &env{up: e, name: "$" + key.s, v: x}
			if sub == nil {
				return next(i+2, e)
			}
			return in.fit(sub, e, x, func(e *env) error { return next(i+2, e) })
		}
		return in.vals(key, e, v, func(k any) error {
			if _, ok := k.(string); !ok {
				return fails("Cannot index %s with %s", kind(v), kind(k))
			}
			x, err := in.get(v, k)
			if err != nil {
				return err
			}
			return in.fit(sub, e, x, func(e *env) error { return next(i+2, e) })
		})
	}
	return next(0, e)
}

// call runs a function of the program, of the prelude or of Go's.
func (in *interp) call(n *node, e *env, x item, out out) error {
	if d := e.find(n.s); d != nil {
		return in.apply(d.fn, n.l, e, x, out)
	}
	if f := special[n.s]; f != nil {
		return f(in, n.l, e, x, out)
	}
	f := natives[n.s]
	args := make([]any, len(n.l))
	var next func(i int) error
	next = func(i int) error {
		if i < 0 {
			n := weigh(x.v) // what it makes is not much larger, or it asks for itself
			for _, a := range args {
				n += weigh(a)
			}
			if err := in.room(2 * n); err != nil {
				return err
			}
			v, err := f(in, x.v, args)
			if err != nil {
				return err
			}
			if weigh(v) > maxWeight {
				return tooBig
			}
			return out(x.made(v))
		}
		return in.vals(n.l[i], e, x.v, func(v any) error {
			args[i] = v
			return in.keep(v, func() error { return next(i - 1) })
		})
	}
	return next(len(n.l) - 1)
}

func (in *interp) apply(f *closure, args []*node, e *env, x item, out out) error {
	inner := f.env
	var next func(i int, inner *env) error
	next = func(i int, inner *env) error {
		if i == len(f.params) {
			return in.eval(f.body, inner, x, out)
		}
		name, byValue := strings.CutPrefix(f.params[i], "$")
		inner = &env{up: inner, name: name + "/0", fn: &closure{&function{body: args[i]}, e}}
		if a := args[i]; a.op == opCall && len(a.l) == 0 { // passed on
			if d := e.find(a.s); d != nil && len(d.fn.params) == 0 {
				inner.fn = d.fn
			}
		}
		if !byValue {
			return next(i+1, inner)
		}
		return in.vals(args[i], e, x.v, func(v any) error {
			return in.keep(v, func() error { return next(i+1, &env{up: inner, name: "$" + name, v: v}) })
		})
	}
	return next(0, inner)
}

// paths gives the paths of what n finds in v.
func (in *interp) paths(n *node, e *env, v any, out func(*array) error) error {
	return in.eval(n, e, item{v, start}, func(y item) error {
		if y.p == nowhere {
			return fails("Invalid path expression with result %s", short(y.v))
		}
		return out(y.p.path())
	})
}

func (in *interp) assign(n *node, e *env, x item, out out) error {
	if n.s == "|=" {
		v := x.v
		var gone []any
		err := in.paths(n.a, e, x.v, func(p *array) error {
			old, err := in.getpath(v, p.l)
			if err != nil {
				return err
			}
			var y any
			var some bool
			err = in.keep(v, func() (err error) { y, some, err = in.one(n.b, e, old); return err })
			if some {
				v, err = in.setpath(v, p.l, y)
			} else if err == nil {
				gone = append(gone, p)
			}
			return err
		})
		if err == nil && gone != nil {
			v, err = in.delpaths(v, gone)
		}
		if err != nil {
			return err
		}
		return out(x.made(v))
	}
	return in.vals(n.b, e, x.v, func(b any) error {
		v := x.v
		err := in.paths(n.a, e, x.v, func(p *array) error {
			y := b
			if n.s != "=" {
				old, err := in.getpath(v, p.l)
				if err != nil {
					return err
				}
				if n.s == "//=" {
					if y = old; !truth(old) {
						y = b
					}
				} else if y, err = in.binary(n.s[:1], old, b); err != nil {
					return err
				}
			}
			var err error
			v, err = in.setpath(v, p.l, y)
			return err
		})
		if err != nil {
			return err
		}
		return out(x.made(v))
	})
}

// one is the first value of n.
func (in *interp) one(n *node, e *env, v any) (first any, some bool, err error) {
	enough := &leaving{}
	err = in.vals(n, e, v, func(y any) error { first, some = y, true; return enough })
	if some && err == enough { //nolint:errorlint // never wrapped
		err = nil
	}
	return first, some, err
}

func (in *interp) getpath(v any, p []any) (any, error) {
	for _, k := range p {
		if v == nil {
			return nil, nil
		}
		var err error
		if v, err = in.get(v, k); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func (in *interp) setpath(v any, p []any, to any) (any, error) {
	if len(p) == 0 {
		return to, nil
	}
	if len(p) > 10_000 {
		return nil, tooBig
	}
	old, err := in.get(v, p[0])
	if err != nil {
		return nil, err
	}
	if to, err = in.setpath(old, p[1:], to); err != nil {
		return nil, err
	}
	return in.set(v, p[0], to)
}

// set is v with to at k.
func (in *interp) set(v, k, to any) (any, error) {
	switch k := k.(type) {
	case string:
		o, _ := v.(*object)
		if o == nil {
			if v != nil {
				break
			}
			o = newObject()
		}
		if err := in.step(len(o.keys)); err != nil {
			return nil, err
		}
		if err := in.room(80 * len(o.keys)); err != nil {
			return nil, err
		}
		o = o.clone()
		o.put(k, to)
		return pick[any](o.weight > maxWeight, nil, o), pick[error](o.weight > maxWeight, tooBig, nil)
	case float64, number:
		a, _ := v.(*array)
		if a == nil {
			if v != nil {
				break
			}
			a = list()
		}
		f, _ := toFloat(k)
		if math.IsNaN(f) {
			return nil, fails("Cannot set array element at NaN index")
		}
		if f > 536870911 {
			return nil, fails("Array index too large")
		}
		i := int(math.Floor(max(-1e9, f)))
		if i < 0 {
			if i += len(a.l); i < 0 {
				return nil, fails("Out of bounds negative array index")
			}
		}
		if 16*i > maxWeight {
			return nil, tooBig
		}
		if i == len(a.l) {
			return a.with(to), nil
		}
		if err := in.room(16 * max(len(a.l), i+1)); err != nil {
			return nil, err
		}
		l := make([]any, max(len(a.l), i+1))
		if err := in.step(len(l)); err != nil {
			return nil, err
		}
		copy(l, a.l)
		l[i] = to
		return list(l...), nil
	case *object:
		a, _ := v.(*array)
		if a == nil {
			if v != nil {
				break
			}
			a = list()
		}
		with, ok := to.(*array)
		if !ok {
			return nil, fails("A slice of an array can only be assigned another array")
		}
		from, end, err := slice(k, len(a.l))
		if err != nil {
			return nil, err
		}
		if err := in.room(16 * (len(a.l) + len(with.l))); err != nil {
			return nil, err
		}
		return list(slices.Concat(a.l[:from], with.l, a.l[end:])...), in.step((len(a.l) + len(with.l)) / 16)
	}
	if s, ok := k.(string); ok {
		return nil, fails("Cannot index %s with string \"%s\"", kind(v), s)
	}
	if _, ok := v.(string); ok && kind(k) == "object" {
		return nil, fails("Cannot update string slices")
	}
	return nil, fails("Cannot update field at %s", pick(kind(k) == "object", "object index of "+kind(v), kind(k)+" index of "+kind(v)))
}

func (in *interp) delpaths(v any, paths []any) (any, error) {
	if err := in.step(16 * len(paths)); err != nil {
		return nil, err
	}
	if err := in.room(16 * len(paths)); err != nil {
		return nil, err
	}
	paths = slices.Clone(paths)
	slices.SortFunc(paths, func(a, b any) int { return compare(b, a) })
	for _, p := range paths {
		a, ok := p.(*array)
		if !ok {
			return nil, fails("Path must be specified as array, not %s", kind(p))
		}
		var err error
		if v, err = in.del(v, a.l); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func (in *interp) del(v any, p []any) (any, error) {
	if len(p) == 0 {
		return nil, nil
	}
	if v == nil {
		return nil, nil
	}
	if len(p) > 1 {
		if len(p) > 10_000 {
			return nil, tooBig
		}
		old, err := in.get(v, p[0])
		if err != nil || old == nil {
			return v, err
		}
		if old, err = in.del(old, p[1:]); err != nil {
			return nil, err
		}
		return in.set(v, p[0], old)
	}
	switch x := v.(type) {
	case *object:
		if s, ok := p[0].(string); ok {
			return x.without(s), in.step(len(x.keys))
		}
		return nil, fails("Cannot delete field at object index of %s", kind(p[0]))
	case *array:
		if err := in.step(len(x.l)); err != nil {
			return nil, err
		}
		switch k := p[0].(type) {
		case float64, number:
			f, _ := toFloat(k)
			i := int(math.Floor(max(-1e9, min(f, 1e9))))
			if i < 0 {
				i += len(x.l)
			}
			if i < 0 || i >= len(x.l) {
				return v, nil
			}
			return list(slices.Concat(x.l[:i], x.l[i+1:])...), nil
		case *object:
			from, to, err := slice(k, len(x.l))
			if err != nil {
				return nil, err
			}
			return list(slices.Concat(x.l[:from], x.l[to:])...), nil
		}
		return nil, fails("Cannot delete field at array index of %s", kind(p[0]))
	}
	return nil, fails("Cannot delete field at %s index of %s", kind(p[0]), kind(v))
}

func (in *interp) binary(op string, a, b any) (any, error) {
	if op[0] == '=' || op[0] == '!' || op[0] == '<' || op[0] == '>' {
		if err := in.step(cost(a, b)); err != nil {
			return nil, err
		}
	}
	switch op {
	case "==":
		return compare(a, b) == 0, nil
	case "!=":
		return compare(a, b) != 0, nil
	case "<":
		return compare(a, b) < 0, nil
	case "<=":
		return compare(a, b) <= 0, nil
	case ">":
		return compare(a, b) > 0, nil
	case ">=":
		return compare(a, b) >= 0, nil
	}
	f, isF := toFloat(a)
	g, isG := toFloat(b)
	if isF && isG {
		switch op {
		case "+":
			return f + g, nil
		case "-":
			return f - g, nil
		case "*":
			return f * g, nil
		case "/":
			if g == 0 {
				return nil, fails("%s and %s cannot be divided because the divisor is zero", in.named(a), in.named(b))
			}
			return f / g, nil
		case "%":
			if math.IsNaN(f) || math.IsNaN(g) {
				return nan, nil
			}
			x, y := whole(f), whole(g)
			if y == 0 {
				return nil, fails("%s and %s cannot be divided (remainder) because the divisor is zero", in.named(a), in.named(b))
			}
			if y == math.MinInt64 {
				y = math.MaxInt64
			}
			if y < 0 {
				y = -y
			}
			return float64(x % y), nil
		}
	}
	if err := in.step((weigh(a) + weigh(b)) / 1024); err != nil {
		return nil, err
	}
	if err := in.room(2 * (weigh(a) + weigh(b))); err != nil {
		return nil, err
	}
	switch op {
	case "+":
		if a == nil {
			return b, nil
		}
		if b == nil {
			return a, nil
		}
		switch x := a.(type) {
		case string:
			if y, ok := b.(string); ok {
				if len(x)+len(y) > maxText {
					return nil, tooBig
				}
				return x + y, nil
			}
		case *array:
			if y, ok := b.(*array); ok {
				if r := x.with(y.l...); r.weight <= maxWeight {
					return r, nil
				}
				return nil, tooBig
			}
		case *object:
			if y, ok := b.(*object); ok {
				r := x.clone()
				for _, k := range y.keys {
					r.put(k, y.m[k])
				}
				return r, pick[error](r.weight > maxWeight, tooBig, nil)
			}
		}
		return nil, fails("%s and %s cannot be added", in.named(a), in.named(b))
	case "-":
		x, ok := a.(*array)
		y, too := b.(*array)
		if ok && too {
			var l []any
			for _, v := range x.l {
				if err := in.step(len(y.l)); err != nil {
					return nil, err
				}
				has := false
				for _, w := range y.l {
					if err := in.step(cost(v, w)); err != nil {
						return nil, err
					}
					if has = compare(v, w) == 0; has {
						break
					}
				}
				if !has {
					l = append(l, v)
				}
			}
			return list(l...), nil
		}
		return nil, fails("%s and %s cannot be subtracted", in.named(a), in.named(b))
	case "*":
		s, isS := a.(string)
		n := g
		if !isS {
			if s, isS = b.(string); isS && isF {
				n = f
			}
		}
		if isS && (isF || isG) {
			if n <= 0 || math.IsNaN(n) {
				return pick[any](n == 0, "", nil), nil
			}
			n = max(1, math.Ceil(n))
			if n*float64(len(s)) > maxText || in.room(int(n)*len(s)) != nil {
				return nil, tooBig
			}
			return strings.Repeat(s, int(n)), nil
		}
		x, ok := a.(*object)
		y, too := b.(*object)
		if ok && too {
			return in.merge(x, y)
		}
		return nil, fails("%s and %s cannot be multiplied", in.named(a), in.named(b))
	case "/":
		x, ok := a.(string)
		y, too := b.(string)
		if ok && too {
			return in.split(x, y)
		}
		return nil, fails("%s and %s cannot be divided", in.named(a), in.named(b))
	}
	return nil, fails("%s and %s cannot be divided%s", in.named(a), in.named(b), pick(op == "%", " (remainder)", ""))
}

func whole(f float64) int64 {
	if f >= math.MaxInt64 {
		return math.MaxInt64
	}
	if f <= math.MinInt64 {
		return math.MinInt64
	}
	return int64(f)
}

func (in *interp) merge(a, b *object) (any, error) {
	r := a.clone()
	for _, k := range b.keys {
		v := b.m[k]
		x, ok := r.m[k].(*object)
		y, too := v.(*object)
		if ok && too {
			var err error
			if v, err = in.merge(x, y); err != nil {
				return nil, err
			}
		}
		r.put(k, v)
	}
	if r.weight > maxWeight {
		return nil, tooBig
	}
	return r, in.step(len(r.keys))
}

func (in *interp) split(s, by string) (any, error) {
	if s == "" {
		return list(), nil
	}
	if err := in.step(len(s) / 64); err != nil {
		return nil, err
	}
	n := strings.Count(s, by) + 1
	if 48*n > maxWeight || in.room(48*n+len(s)) != nil {
		return nil, tooBig
	}
	l := make([]any, 0, n)
	for p := range strings.SplitSeq(s, by) {
		if err := in.step(0); err != nil {
			return nil, err
		}
		l = append(l, part(p, len(s)))
	}
	return list(l...), nil
}

func (in *interp) environ() *object {
	o := newObject()
	for _, kv := range in.Get() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			o.put(k, v)
		}
	}
	return o
}

// check finds the names that mean nothing.
func check(n *node, e *env) *badSyntax {
	var bad *badSyntax
	var later []func()
	unused := map[*env]func(){} // functions that are only defined, whose mistakes jq does not see
	end := &bad
	add := func(text string, n *node) {
		*end = &badSyntax{text: text, at: n.at}
		end = &(*end).more
	}
	var walk func(n *node, e *env)
	def := func(f *function, e *env) *env {
		d := &env{up: e, name: f.name}
		in := d
		for _, p := range f.params {
			name, byValue := strings.CutPrefix(p, "$")
			if in = (&env{up: in, name: name + "/0"}); byValue {
				in = &env{up: in, name: "$" + name}
			}
		}
		unused[d] = func() { walk(f.body, in) }
		return d
	}
	patterns := func(l []*node, e *env) *env {
		inner := e
		for _, p := range l {
			inner = names(p, inner)
			for i := 0; p.op == opPatObject && i < len(p.l); i += 2 {
				if p.l[i].op != opPatVar {
					walk(p.l[i], inner)
				}
			}
		}
		return inner
	}
	walk = func(n *node, e *env) {
		if n == nil {
			return
		}
		switch n.op {
		case opVar:
			if e.find("$"+n.s) == nil && n.s != "ENV" {
				add("$"+n.s+" is not defined", n)
			}
		case opCall:
			d := e.find(n.s)
			if f := unused[d]; f != nil {
				later = append(later, f)
				delete(unused, d)
			}
			if d == nil && special[n.s] == nil && natives[n.s] == nil {
				add(n.s+" is not defined", n)
				return
			}
			for _, a := range n.l {
				later = append(later, func() { walk(a, e) })
			}
		case opBreak:
			if e.find("*"+n.s) == nil {
				add("$*label-"+n.s+" is not defined", n)
			}
		case opDef:
			walk(n.a, def(n.f, e))
		case opLabel:
			walk(n.a, &env{up: e, name: "*" + n.s})
		case opBind:
			walk(n.a, e)
			walk(n.b, patterns(n.l, e))
		case opReduce, opForeach:
			walk(n.b, e)
			walk(n.a, e)
			inner := patterns(n.l, e)
			if walk(n.c, inner); n.f != nil {
				walk(n.f.body, inner)
			}
		default:
			for i := 0; n.op == opObject && i < len(n.l); i += 2 {
				if k := n.l[i]; k.op == opLiteral && kind(k.v) != "string" {
					add("Cannot use "+kind(k.v)+" ("+short(k.v)+") as object key", k)
				}
			}
			walk(n.a, e)
			walk(n.b, e)
			walk(n.c, e)
			for _, a := range n.l {
				walk(a, e)
			}
		}
	}
	walk(n, e)
	for bad == nil && len(later) > 0 { // jq looks into functions when what calls them is right
		l := later
		later = nil
		for _, f := range l {
			f()
		}
	}
	return bad
}

func parse(src string) (n *node, bad *badSyntax) {
	defer func() {
		switch r := recover().(type) {
		case nil:
		case *badSyntax:
			bad = r
		case *failure:
			bad = &badSyntax{text: r.fatal, at: -1}
		default:
			panic(r)
		}
	}()
	p := &parser{src: src}
	p.lex()
	n = p.whole()
	if p.missing != "" {
		return nil, &badSyntax{text: "module not found: " + p.missing + "\n", at: -1}
	}
	return n, nil
}

// Program is one that was found to make sense.
type Program struct {
	n    *node
	root *env
}

// Compile reads a program. A bad one is described as jq does.
func Compile(src string, vars map[string]any) (*Program, string) {
	root := prelude()
	for k, v := range vars {
		root = &env{up: root, name: "$" + k, v: v}
	}
	n, bad := parse(src)
	if bad == nil {
		bad = check(n, root)
	}
	if bad != nil {
		return nil, bad.tell(src)
	}
	return &Program{n, root}, ""
}

// End is how a program ended for one input.
type End struct {
	Text  string // of an error
	Fatal bool   // jq itself gave up
	Halt  bool
	Code  int
	Value any // of halt_error
}

// Run gives what the program makes of an input to out, until that fails. It is nil when all went well.
func (p *Program) Run(ctx context.Context, e *Env, input any, out func(v any) error) *End {
	in := &interp{Env: e, ctx: ctx, hold: budget.From(ctx), root: p.root}
	lent := min(e.Paid, weigh(input))
	in.paid = lent
	defer func() { in.hold.Release(int64(in.paid - lent)) }()
	err := in.eval(p.n, p.root, item{v: input}, func(y item) error {
		if weigh(y.v) > maxWeight {
			return tooBig
		}
		return out(y.v)
	})
	switch err := err.(type) { //nolint:errorlint // never wrapped
	case nil:
		return nil
	case *failure:
		if err.halt {
			return &End{Halt: true, Code: err.code, Value: err.v}
		}
		return &End{Text: err.Error(), Fatal: err.fatal != ""}
	case *leaving:
		return &End{Text: "break"}
	}
	return &End{Halt: true}
}
