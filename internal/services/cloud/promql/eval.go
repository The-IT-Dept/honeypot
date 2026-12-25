package promql

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Labels are a series' labels in the order of their names.
type Labels [][2]string

// Get is the value of a label, empty if there is none.
func (l Labels) Get(name string) string {
	for _, x := range l {
		if x[0] == name {
			return x[1]
		}
	}
	return ""
}

// keep returns the labels for which f says so.
func (l Labels) keep(f func(string) bool) Labels {
	out := make(Labels, 0, len(l))
	for _, x := range l {
		if f(x[0]) {
			out = append(out, x)
		}
	}
	return out
}

func (l Labels) unnamed() Labels { return l.keep(func(s string) bool { return s != "__name__" }) }

func (l Labels) set(name, v string) Labels {
	out := l.keep(func(s string) bool { return s != name })
	if v != "" {
		out = append(out, [2]string{name, v})
		slices.SortFunc(out, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	}
	return out
}

func (l Labels) key() string {
	var b strings.Builder
	for _, x := range l {
		b.WriteString(x[0] + "\xff" + x[1] + "\xff")
	}
	return b.String()
}

func (l Labels) String() string {
	var s []string
	for _, x := range l {
		s = append(s, x[0]+"="+strconv.Quote(x[1]))
	}
	return "{" + strings.Join(s, ", ") + "}"
}

// Compare orders series as the database does.
func (l Labels) Compare(m Labels) int {
	return slices.CompareFunc(l, m, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
}

// Point is a sample: seconds since 1970 and a value.
type Point struct{ T, V float64 }

// Series is what was stored of one series in some time. N is how many samples there were, of which a source may give
// fewer: the first, the last and some between.
type Series struct {
	Labels Labels
	Points []Point
	N      int
}

// Source has the samples. Select returns those after from and up to to of every series that all conditions hold for, or
// only the last one of each.
type Source interface {
	Select(match []Matcher, from, to float64, last bool) ([]Series, error)
}

// ErrTooMany is what a source returns when it was asked for more than it wants to work out.
var ErrTooMany = errors.New("query processing would load too many samples into memory in query execution")

// Lookback is how old the last sample of a series may be.
const Lookback = 300

type sample struct {
	l Labels
	v float64
}

type value struct {
	v   float64
	s   string
	vec []sample
	mat []Series
	end float64 // of the range that mat is of
	dur float64
}

// Result is an answer: a vector or a matrix in Series, or a scalar or a string.
type Result struct {
	Type   string // as the API names it
	Scalar float64
	Text   string
	Series []Series
	Infos  []string
}

type evaluation struct {
	ctx        context.Context
	held       int64
	src        Source
	start, end float64
	infos      []string
	work       int
}

// most is how many steps and samples one query may take: subqueries in subqueries multiply.
const most = 1_500_000

// pointCost is what a point of an answer takes in a slice that grows.
const pointCost = 40

// stride is how many of them come between two looks at whether anybody still waits.
const stride = 256

func (ev *evaluation) spend(n int) {
	was := ev.work / stride
	if ev.work += n; ev.work > most {
		panic(failure{ErrTooMany})
	}
	if (ev.work/stride > was || budget.Tight()) && budget.Rest(ev.ctx) != nil {
		panic(failure{ErrTooMany})
	}
}

// hold counts what stays until the query is answered.
func (ev *evaluation) hold(n int64) {
	if budget.From(ev.ctx).Charge(n) != nil {
		panic(failure{ErrTooMany})
	}
	ev.held += n
}

func (ev *evaluation) over() { budget.From(ev.ctx).Release(ev.held) }

// failure is an error of the evaluation, as a panic.
type failure struct{ err error }

func guard(err *error) {
	switch x := recover().(type) {
	case nil:
	case failure:
		*err = x.err
	default:
		panic(x)
	}
}

func fail(format string, args ...any) { panic(failure{fmt.Errorf(format, args...)}) }

// Query is a query that was understood.
type Query struct{ e *expr }

// Parse reads a query. Its error is the text that the API gives.
func Parse(q string) (*Query, error) {
	e, err := parse(q)
	if err != nil {
		return nil, err
	}
	return &Query{e}, nil
}

// Unknown reports whether the query is right, but nothing we can answer.
func Unknown(err error) bool { return errors.Is(err, errUnknown) }

// Matchers are the conditions of a query that only selects series, for the parts of the API that take no other.
func (q *Query) Matchers() ([]Matcher, bool) {
	return q.e.match, q.e.what == selector && q.e.t == vector && !q.e.moved && q.e.at == nil
}

// Type is what the query gives: "range vector" and so on.
func (q *Query) Type() string { return q.e.t.String() }

// Instant answers for one moment.
func (q *Query) Instant(ctx context.Context, src Source, t float64) (r Result, err error) {
	defer guard(&err)
	ev := &evaluation{ctx: ctx, src: src, start: t, end: t}
	defer ev.over()
	v := ev.eval(q.e, t)
	r = Result{Type: map[valueType]string{scalar: "scalar", vector: "vector", matrix: "matrix", str: "string"}[q.e.t], Scalar: v.v, Text: v.s}
	for _, s := range v.vec {
		r.Series = append(r.Series, Series{Labels: s.l, Points: []Point{{t, s.v}}})
	}
	r.Series = append(r.Series, v.mat...)
	r.Infos = ev.infos
	return r, nil
}

// Range answers for every step between two moments.
func (q *Query) Range(ctx context.Context, src Source, start, end, step float64) (r Result, err error) {
	defer guard(&err)
	ev := &evaluation{ctx: ctx, src: src, start: start, end: end}
	defer ev.over()
	r.Type = "matrix"
	r.Series = ev.steps(q.e, start, end, step)
	for i := range r.Series {
		for j := 1; j < i; j++ { // two series that became the same
			if len(r.Series) < 100 && r.Series[i].Labels.Compare(r.Series[j].Labels) == 0 {
				fail("vector cannot contain metrics with the same labelset")
			}
		}
	}
	r.Infos = ev.infos
	return r, nil
}

func (ev *evaluation) steps(e *expr, start, end, step float64) []Series {
	at := map[string]int{}
	var out []Series
	for i := 0; ; i++ {
		t := start + float64(i)*step
		if t > end {
			break
		}
		v := ev.eval(e, t)
		if e.t == scalar {
			v.vec = []sample{{nil, v.v}}
		}
		ev.hold(int64(len(v.vec)) * pointCost)
		for _, s := range v.vec {
			k := s.l.key()
			n, ok := at[k]
			if !ok {
				n = len(out)
				at[k] = n
				out = append(out, Series{Labels: s.l})
			}
			out[n].Points = append(out[n].Points, Point{t, s.v})
			out[n].N++
		}
	}
	slices.SortStableFunc(out, func(a, b Series) int { return a.Labels.Compare(b.Labels) })
	return out
}

func (ev *evaluation) time(e *expr, t float64) float64 {
	switch {
	case e.at != nil:
		t = *e.at
	case e.whole == "start":
		t = ev.start
	case e.whole == "end":
		t = ev.end
	}
	return t - e.offset
}

func (ev *evaluation) eval(e *expr, t float64) value {
	ev.spend(1)
	switch e.what {
	case leaf:
		return value{v: e.v, s: e.s}
	case paren:
		return ev.eval(e.args[0], t)
	case selector:
		at := ev.time(e, t)
		window := cmp.Or(e.window, Lookback)
		l, err := ev.src.Select(e.match, at-window, at, e.window == 0)
		if err != nil {
			panic(failure{err})
		}
		for _, s := range l {
			ev.spend(1 + len(s.Points)/8)
		}
		if e.window > 0 {
			return value{mat: l, end: at, dur: window}
		}
		out := make([]sample, 0, len(l))
		for _, s := range l {
			if len(s.Points) > 0 {
				out = append(out, sample{s.Labels, s.Points[len(s.Points)-1].V})
			}
		}
		return value{vec: out}
	case subquery:
		at := ev.time(e, t)
		step := cmp.Or(e.step, 15)
		if e.window/step > 2000 {
			panic(failure{ErrTooMany})
		}
		first := math.Floor((at-e.window)/step)*step + step
		return value{mat: ev.steps(e.args[0], first, at, step), end: at, dur: e.window}
	case unary:
		v := ev.eval(e.args[0], t)
		if e.op == "-" {
			v.v = -v.v
			v.vec = each(v.vec, func(x float64) float64 { return -x })
		}
		return v
	case aggregate:
		return ev.aggregate(e, t)
	case binary:
		return ev.binary(e, t)
	}
	args := make([]value, len(e.args))
	for i, a := range e.args {
		args[i] = ev.eval(a, t)
	}
	if e.op == "rate" || e.op == "increase" {
		ev.counters(e, args[0].mat)
	}
	if e.op == "label_replace" {
		return ev.replaced(args)
	}
	return functions[e.op].run(e, args, t)
}

// counters notes that a rate is taken of what does not look like a counter.
func (ev *evaluation) counters(e *expr, l []Series) {
	for _, s := range l {
		n := s.Labels.Get("__name__")
		if len(s.Points) < 2 || n == "" || slices.ContainsFunc([]string{"_total", "_sum", "_count", "_bucket"}, func(x string) bool { return strings.HasSuffix(n, x) }) {
			continue
		}
		info := fmt.Sprintf("PromQL info: metric might not be a counter, name does not end in _total/_sum/_count/_bucket: %q (1:%d)", n, e.args[0].start+1)
		if !slices.Contains(ev.infos, info) && len(ev.infos) < 10 {
			ev.infos = append(ev.infos, info)
		}
	}
}

func each(l []sample, f func(float64) float64) []sample {
	out := make([]sample, len(l))
	for i, s := range l {
		out[i] = sample{s.l.unnamed(), f(s.v)}
	}
	return out
}

func (ev *evaluation) aggregate(e *expr, t float64) value {
	in := ev.eval(e.args[len(e.args)-1], t).vec
	ev.spend(len(in))
	var param value
	if len(e.args) > 1 {
		param = ev.eval(e.args[0], t)
	}
	type group struct {
		l  Labels
		in []sample
	}
	var groups []*group
	at := map[string]*group{}
	for _, s := range in {
		l := s.l.keep(func(n string) bool {
			if e.without {
				return n != "__name__" && !slices.Contains(e.by, n)
			}
			return slices.Contains(e.by, n)
		})
		g := at[l.key()]
		if g == nil {
			g = &group{l: l}
			at[l.key()] = g
			groups = append(groups, g)
		}
		g.in = append(g.in, s)
	}
	var out []sample
	for _, g := range groups {
		vs := make([]float64, len(g.in))
		for i, s := range g.in {
			vs[i] = s.v
		}
		switch e.op {
		case "topk", "bottomk":
			slices.SortStableFunc(g.in, func(a, b sample) int {
				c := order(a.v, b.v)
				if e.op == "topk" {
					c = -c
				}
				return c
			})
			out = append(out, g.in[:max(0, min(len(g.in), int(max(0, min(param.v, 1e6)))))]...)
		case "count_values":
			var seen []string
			n := map[string]int{}
			for _, v := range vs {
				k := Number(v)
				if n[k]++; n[k] == 1 {
					seen = append(seen, k)
				}
			}
			for _, k := range seen {
				out = append(out, sample{g.l.set(param.s, k), float64(n[k])})
			}
		case "quantile":
			out = append(out, sample{g.l, quantile(param.v, vs)})
		case "count":
			out = append(out, sample{g.l, float64(len(vs))})
		case "group":
			out = append(out, sample{g.l, 1})
		default:
			out = append(out, sample{g.l, over[e.op](vs)})
		}
	}
	return value{vec: out}
}

// order puts NaN below everything.
func order(a, b float64) int {
	switch {
	case math.IsNaN(a) && math.IsNaN(b):
		return 0
	case math.IsNaN(a):
		return -1
	case math.IsNaN(b):
		return 1
	}
	return cmp.Compare(a, b)
}

func quantile(q float64, vs []float64) float64 {
	switch {
	case len(vs) == 0 || math.IsNaN(q):
		return math.NaN()
	case q < 0:
		return math.Inf(-1)
	case q > 1:
		return math.Inf(1)
	}
	vs = slices.Clone(vs)
	slices.SortFunc(vs, order)
	at := q * float64(len(vs)-1)
	lo := math.Floor(at)
	hi := min(lo+1, float64(len(vs)-1))
	w := at - lo
	return vs[int(lo)]*(1-w) + vs[int(hi)]*w
}

// over are the ways to make one number of many.
var over = map[string]func([]float64) float64{
	"sum": func(l []float64) (s float64) {
		for _, v := range l {
			s += v
		}
		return s
	},
	"avg": func(l []float64) (s float64) {
		for _, v := range l {
			s += v / float64(len(l))
		}
		return s
	},
	"min": func(l []float64) float64 { return extreme(l, -1) },
	"max": func(l []float64) float64 { return extreme(l, 1) },
	"stdvar": func(l []float64) (s float64) {
		return variance(l)
	},
	"stddev": func(l []float64) (s float64) { return math.Sqrt(variance(l)) },
}

func extreme(l []float64, sign int) float64 {
	x := l[0]
	for _, v := range l {
		if cmp.Compare(v, x)*sign > 0 || math.IsNaN(x) {
			x = v
		}
	}
	return x
}

func variance(l []float64) (s float64) {
	mean := 0.0
	for _, v := range l {
		mean += v / float64(len(l))
	}
	for _, v := range l {
		s += (v - mean) * (v - mean) / float64(len(l))
	}
	return s
}

// arithmetic is a binary operator on numbers. keep is what a comparison without bool decides.
func arithmetic(op string, a, b float64) (v float64, keep bool) {
	is := func(x bool) (float64, bool) { return a, x }
	switch op {
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	case "*":
		return a * b, true
	case "/":
		return a / b, true
	case "%":
		return math.Mod(a, b), true
	case "^":
		return math.Pow(a, b), true
	case "atan2":
		return math.Atan2(a, b), true
	case "==":
		return is(a == b)
	case "!=":
		return is(a != b)
	case "<":
		return is(a < b)
	case ">":
		return is(a > b)
	case "<=":
		return is(a <= b)
	}
	return is(a >= b)
}

func truth(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (ev *evaluation) binary(e *expr, t float64) value {
	l, r := ev.eval(e.args[0], t), ev.eval(e.args[1], t)
	lt, rt := e.args[0].t, e.args[1].t
	compares := levels[e.op] == 3
	if lt == scalar && rt == scalar {
		v, keep := arithmetic(e.op, l.v, r.v)
		if compares {
			v = truth(keep)
		}
		return value{v: v}
	}
	one := func(s sample, a, b, was float64) (sample, bool) {
		v, keep := arithmetic(e.op, a, b)
		switch {
		case compares && e.boolean:
			return sample{s.l.unnamed(), truth(keep)}, true
		case compares:
			return sample{s.l, was}, keep
		}
		return sample{s.l.unnamed(), v}, true
	}
	var out []sample
	if lt == scalar || rt == scalar {
		for _, s := range append(l.vec, r.vec...) {
			a, b := s.v, r.v
			if lt == scalar {
				a, b = l.v, s.v
			}
			if x, ok := one(s, a, b, s.v); ok {
				out = append(out, x)
			}
		}
		return value{vec: out}
	}
	common := func(x Labels) Labels {
		return x.keep(func(n string) bool {
			if e.on && !e.without {
				return slices.Contains(e.by, n)
			}
			return n != "__name__" && !slices.Contains(e.by, n)
		})
	}
	if levels[e.op] < 3 {
		left, right := map[string]bool{}, map[string]bool{}
		for _, s := range l.vec {
			left[common(s.l).key()] = true
		}
		for _, s := range r.vec {
			right[common(s.l).key()] = true
		}
		for _, s := range l.vec {
			if e.op == "or" || right[common(s.l).key()] == (e.op == "and") {
				out = append(out, s)
			}
		}
		if e.op == "or" {
			for _, s := range r.vec {
				if !left[common(s.l).key()] {
					out = append(out, s)
				}
			}
		}
		return value{vec: out}
	}
	many, single, side := l.vec, r.vec, "right"
	if e.group == "group_right" {
		many, single, side = r.vec, l.vec, "left"
	}
	ones := map[string]sample{}
	for _, s := range single {
		k := common(s.l)
		if was, ok := ones[k.key()]; ok {
			fail("found duplicate series for the match group %s on the %s hand-side of the operation: [%s, %s];many-to-many matching not allowed: matching labels must be unique on one side", k, side, s.l, was.l)
		}
		ones[k.key()] = s
	}
	seen := map[string]bool{}
	for _, s := range many {
		k := common(s.l)
		o, ok := ones[k.key()]
		if !ok {
			continue
		}
		a, b := s.v, o.v
		if e.group == "group_right" {
			a, b = b, a
		}
		x, keep := one(s, a, b, a)
		if !keep {
			continue
		}
		switch {
		case e.group == "" && seen[k.key()]:
			fail("multiple matches for labels: many-to-one matching must be explicit (group_left/group_right)")
		case e.group != "":
			for _, n := range e.include {
				x.l = x.l.set(n, o.l.Get(n))
			}
		case e.on && !e.without, e.on:
			x.l = k
		}
		seen[k.key()] = true
		out = append(out, x)
	}
	return value{vec: out}
}

// function is one that a query can call.
type function struct {
	args         []valueType
	optional     int
	gives        valueType
	run          func(e *expr, a []value, t float64) value // nil: right, but we have no answer
	experimental bool
}

var functions map[string]function

func init() { // refers to itself through the parser
	v1, m1 := []valueType{vector}, []valueType{matrix}
	number := func(f func(float64) float64) function {
		return function{args: v1, gives: vector, run: func(_ *expr, a []value, _ float64) value { return value{vec: each(a[0].vec, f)} }}
	}
	window := func(least int, f func(s Series, a value) float64) function {
		return function{args: m1, gives: vector, run: func(_ *expr, a []value, _ float64) value {
			var out []sample
			r := a[len(a)-1]
			for _, s := range r.mat {
				if len(s.Points) >= least {
					out = append(out, sample{s.Labels.unnamed(), f(s, r)})
				}
			}
			return value{vec: out}
		}}
	}
	all := func(f func([]float64) float64) function {
		return window(1, func(s Series, _ value) float64 { return f(values(s)) })
	}
	limit := func(n int, f func(x float64, a []value) float64) function {
		args := []valueType{vector, scalar, scalar}[:n]
		return function{args: args, gives: vector, run: func(_ *expr, a []value, _ float64) value {
			return value{vec: each(a[0].vec, func(x float64) float64 { return f(x, a) })}
		}}
	}
	clock := func(f func(time.Time) int) function {
		return function{args: v1, optional: 1, gives: vector, run: func(_ *expr, a []value, t float64) value {
			g := func(x float64) float64 { return float64(f(time.Unix(int64(x), 0).UTC())) }
			if len(a) == 0 {
				return value{vec: []sample{{nil, g(t)}}}
			}
			return value{vec: each(a[0].vec, g)}
		}}
	}
	sorted := func(sign int) function {
		return function{args: v1, gives: vector, run: func(_ *expr, a []value, _ float64) value {
			l := slices.Clone(a[0].vec)
			slices.SortStableFunc(l, func(x, y sample) int { return sign * order(x.v, y.v) })
			return value{vec: l}
		}}
	}
	quantiles := window(1, nil)
	quantiles.args = []valueType{scalar, matrix}
	quantiles.run = func(_ *expr, a []value, _ float64) value {
		var out []sample
		for _, s := range a[1].mat {
			out = append(out, sample{s.Labels.unnamed(), quantile(a[0].v, values(s))})
		}
		return value{vec: out}
	}
	last := window(1, nil)
	last.run = func(_ *expr, a []value, _ float64) value {
		var out []sample
		for _, s := range a[0].mat {
			out = append(out, sample{s.Labels, s.Points[len(s.Points)-1].V})
		}
		return value{vec: out}
	}
	functions = map[string]function{
		"abs": number(math.Abs), "ceil": number(math.Ceil), "floor": number(math.Floor), "exp": number(math.Exp), "sqrt": number(math.Sqrt), "ln": number(math.Log), "log2": number(math.Log2), "log10": number(math.Log10),
		"sin": number(math.Sin), "cos": number(math.Cos), "tan": number(math.Tan), "asin": number(math.Asin), "acos": number(math.Acos), "atan": number(math.Atan), "sinh": number(math.Sinh), "cosh": number(math.Cosh), "tanh": number(math.Tanh),
		"asinh": number(math.Asinh), "acosh": number(math.Acosh), "atanh": number(math.Atanh), "deg": number(func(x float64) float64 { return x * 180 / math.Pi }), "rad": number(func(x float64) float64 { return x * math.Pi / 180 }),
		"sgn":       number(func(x float64) float64 { return truth(x > 0) - truth(x < 0) }),
		"clamp_min": limit(2, func(x float64, a []value) float64 { return max(x, a[1].v) }), "clamp_max": limit(2, func(x float64, a []value) float64 { return min(x, a[1].v) }),
		"clamp": limit(3, func(x float64, a []value) float64 { return max(a[1].v, min(x, a[2].v)) }),
		"round": {args: []valueType{vector, scalar}, optional: 1, gives: vector, run: func(_ *expr, a []value, _ float64) value {
			to := 1.0
			if len(a) > 1 {
				to = a[1].v
			}
			return value{vec: each(a[0].vec, func(x float64) float64 { return math.Floor(x*(1/to)+0.5) / (1 / to) })}
		}},
		"rate": window(2, func(s Series, a value) float64 { return extrapolated(s, a, true) / a.dur }), "increase": window(2, func(s Series, a value) float64 { return extrapolated(s, a, true) }),
		"delta": window(2, func(s Series, a value) float64 { return extrapolated(s, a, false) }),
		"irate": window(2, func(s Series, _ value) float64 {
			x, y := s.Points[len(s.Points)-2], s.Points[len(s.Points)-1]
			if y.V < x.V {
				x.V = 0
			}
			return (y.V - x.V) / (y.T - x.T)
		}),
		"idelta": window(2, func(s Series, _ value) float64 { return s.Points[len(s.Points)-1].V - s.Points[len(s.Points)-2].V }),
		"deriv":  window(2, func(s Series, _ value) float64 { k, _ := line(s, s.Points[0].T); return k }),
		"predict_linear": {args: []valueType{matrix, scalar}, gives: vector, run: func(_ *expr, a []value, t float64) value {
			var out []sample
			for _, s := range a[0].mat {
				if len(s.Points) > 1 {
					k, c := line(s, t)
					out = append(out, sample{s.Labels.unnamed(), k*a[1].v + c})
				}
			}
			return value{vec: out}
		}},
		"changes": window(1, func(s Series, _ value) (n float64) {
			for i := 1; i < len(s.Points); i++ {
				n += truth(s.Points[i].V != s.Points[i-1].V)
			}
			return n
		}),
		"resets": window(1, func(s Series, _ value) (n float64) {
			for i := 1; i < len(s.Points); i++ {
				n += truth(s.Points[i].V < s.Points[i-1].V)
			}
			return n
		}),
		"avg_over_time": all(over["avg"]), "min_over_time": all(over["min"]), "max_over_time": all(over["max"]), "stddev_over_time": all(over["stddev"]), "stdvar_over_time": all(over["stdvar"]),
		"sum_over_time":   window(1, func(s Series, _ value) float64 { return over["avg"](values(s)) * float64(s.N) }),
		"count_over_time": window(1, func(s Series, _ value) float64 { return float64(s.N) }), "present_over_time": window(1, func(Series, value) float64 { return 1 }),
		"last_over_time": last, "quantile_over_time": quantiles,
		"absent": {args: v1, gives: vector, run: func(e *expr, a []value, _ float64) value { return absent(e, len(a[0].vec)) }}, "absent_over_time": {args: m1, gives: vector, run: func(e *expr, a []value, _ float64) value { return absent(e, len(a[0].mat)) }},
		"scalar": {args: v1, gives: scalar, run: func(_ *expr, a []value, _ float64) value {
			if len(a[0].vec) != 1 {
				return value{v: math.NaN()}
			}
			return value{v: a[0].vec[0].v}
		}},
		"vector": {args: []valueType{scalar}, gives: vector, run: func(_ *expr, a []value, _ float64) value { return value{vec: []sample{{nil, a[0].v}}} }},
		"time":   {gives: scalar, run: func(_ *expr, _ []value, t float64) value { return value{v: t} }}, "pi": {gives: scalar, run: func(*expr, []value, float64) value { return value{v: math.Pi} }},
		"timestamp": {args: v1, gives: vector}, "sort": sorted(1), "sort_desc": sorted(-1),
		"label_replace": {args: []valueType{vector, str, str, str, str}, gives: vector, run: func(*expr, []value, float64) value { panic("see eval") }}, "label_join": {args: []valueType{vector, str, str, str}, gives: vector},
		"histogram_quantile": {args: []valueType{scalar, vector}, gives: vector, run: buckets},
		"histogram_avg":      {args: v1, gives: vector}, "histogram_count": {args: v1, gives: vector}, "histogram_sum": {args: v1, gives: vector}, "histogram_fraction": {args: []valueType{scalar, scalar, vector}, gives: vector}, "histogram_stddev": {args: v1, gives: vector}, "histogram_stdvar": {args: v1, gives: vector},
		"minute": clock(time.Time.Minute), "hour": clock(time.Time.Hour), "day_of_month": clock(time.Time.Day), "year": clock(time.Time.Year), "day_of_year": clock(time.Time.YearDay),
		"month": clock(func(t time.Time) int { return int(t.Month()) }), "day_of_week": clock(func(t time.Time) int { return int(t.Weekday()) }), "days_in_month": clock(func(t time.Time) int { return time.Date(t.Year(), t.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day() }),
		"info": {experimental: true}, "sort_by_label": {experimental: true}, "sort_by_label_desc": {experimental: true}, "mad_over_time": {experimental: true}, "double_exponential_smoothing": {experimental: true},
		"ts_of_max_over_time": {experimental: true}, "ts_of_min_over_time": {experimental: true}, "ts_of_last_over_time": {experimental: true},
	}
}

func values(s Series) []float64 {
	l := make([]float64, len(s.Points))
	for i, p := range s.Points {
		l[i] = p.V
	}
	return l
}

// extrapolated is how much a series grew in a window, with what it probably did before its first and after its last
// sample.
func extrapolated(s Series, a value, counter bool) float64 {
	first, last := s.Points[0], s.Points[len(s.Points)-1]
	grew := last.V - first.V
	if counter {
		for i := 1; i < len(s.Points); i++ {
			if s.Points[i].V < s.Points[i-1].V {
				grew += s.Points[i-1].V
			}
		}
	}
	span := last.T - first.T
	between := span / float64(max(s.N, len(s.Points))-1)
	before, after := first.T-(a.end-a.dur), a.end-last.T
	if before >= between*1.1 {
		before = between / 2
	}
	if counter && grew > 0 && first.V >= 0 {
		before = min(before, span*first.V/grew)
	}
	if after >= between*1.1 {
		after = between / 2
	}
	return grew * (span + before + after) / span
}

// line is the slope of a series, and where it is at a moment.
func line(s Series, at float64) (slope, level float64) {
	var n, x, y, xy, xx float64
	flat := true
	for _, p := range s.Points {
		dx := p.T - at
		n, x, y, xy, xx = n+1, x+dx, y+p.V, xy+dx*p.V, xx+dx*dx
		flat = flat && p.V == s.Points[0].V
	}
	if flat {
		return 0, s.Points[0].V
	}
	slope = (xy - x*y/n) / (xx - x*x/n)
	return slope, y/n - slope*x/n
}

func absent(e *expr, n int) value {
	if n > 0 {
		return value{}
	}
	var l Labels
	if x := e.args[0]; x.what == selector {
		for _, m := range x.match {
			if m.Op == "=" && m.Name != "__name__" {
				l = l.set(m.Name, m.Value)
			}
		}
	}
	return value{vec: []sample{{l, 1}}}
}

// maxLabel is how long a label can get.
const maxLabel = 1024

func (ev *evaluation) replaced(a []value) value {
	m := Matcher{Op: "=~"}
	var err error
	if m.re, err = pattern(a[4].s); err != nil {
		fail("invalid regular expression in label_replace(): %s", a[4].s)
	}
	out := slices.Clone(a[0].vec)
	for i, s := range out {
		v := s.l.Get(a[3].s)
		ev.spend(1)
		if budget.Rest(ev.ctx) != nil || strings.Count(a[2].s, "$")*len(v) > 64*maxLabel {
			panic(failure{ErrTooMany})
		}
		if at := m.re.FindStringSubmatchIndex(v); at != nil {
			to := string(m.re.ExpandString(nil, a[2].s, v, at))
			out[i].l = s.l.set(a[1].s, to[:min(len(to), maxLabel)])
		}
	}
	return value{vec: out}
}

// buckets is histogram_quantile over the classic kind of histogram.
func buckets(_ *expr, a []value, _ float64) value {
	type bucket struct{ le, n float64 }
	groups, names := map[string][]bucket{}, map[string]Labels{}
	var keys []string
	for _, s := range a[1].vec {
		le, err := strconv.ParseFloat(s.l.Get("le"), 64)
		if err != nil {
			continue
		}
		l := s.l.keep(func(n string) bool { return n != "le" && n != "__name__" })
		k := l.key()
		if names[k] == nil {
			names[k] = append(Labels{}, l...)
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], bucket{le, s.v})
	}
	q := a[0].v
	var out []sample
	for _, k := range keys {
		b := groups[k]
		slices.SortFunc(b, func(x, y bucket) int { return cmp.Compare(x.le, y.le) })
		v := math.NaN()
		total := b[len(b)-1].n
		switch want := q * total; {
		case math.IsNaN(q), len(b) < 2, !math.IsInf(b[len(b)-1].le, 1), total == 0:
		case q < 0:
			v = math.Inf(-1)
		case q > 1:
			v = math.Inf(1)
		default:
			i := slices.IndexFunc(b, func(x bucket) bool { return x.n >= want })
			switch {
			case i == len(b)-1:
				v = b[len(b)-2].le
			case i == 0 && b[0].le <= 0:
				v = b[0].le
			default:
				lo, n, from := 0.0, b[i].n, want
				if i > 0 {
					lo, n, from = b[i-1].le, n-b[i-1].n, want-b[i-1].n
				}
				v = lo + (b[i].le-lo)*from/n
			}
		}
		out = append(out, sample{names[k], v})
	}
	return value{vec: out}
}

// Number writes a value as the API does.
func Number(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// JSON is the answer's data, and the notes after it, as the API writes them. t is the moment of a scalar.
func (r Result) JSON(t float64) string {
	var b strings.Builder
	quote := func(s string) { x, _ := json.Marshal(s); b.Write(x) }
	point := func(p Point) {
		b.WriteString("[" + moment(p.T) + ",\"" + Number(p.V) + "\"]")
	}
	b.WriteString(`{"resultType":"` + r.Type + `","result":`)
	switch r.Type {
	case "scalar":
		point(Point{t, r.Scalar})
	case "string":
		b.WriteString("[" + moment(t) + ",")
		quote(r.Text)
		b.WriteString("]")
	default:
		b.WriteString("[")
		for i, s := range r.Series {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"metric":{`)
			for j, l := range s.Labels {
				if j > 0 {
					b.WriteString(",")
				}
				quote(l[0])
				b.WriteString(":")
				quote(l[1])
			}
			if r.Type == "vector" {
				b.WriteString(`},"value":`)
				point(s.Points[0])
				b.WriteString("}")
				continue
			}
			b.WriteString(`},"values":[`)
			for j, p := range s.Points {
				if j > 0 {
					b.WriteString(",")
				}
				point(p)
			}
			b.WriteString("]}")
		}
		b.WriteString("]")
	}
	b.WriteString("}")
	if len(r.Infos) > 0 {
		b.WriteString(`,"infos":[`)
		for i, s := range r.Infos {
			if i > 0 {
				b.WriteString(",")
			}
			quote(s)
		}
		b.WriteString("]")
	}
	return b.String()
}

// moment is a time in seconds, with three digits if it is not whole.
func moment(t float64) string {
	ms := int64(math.Round(t * 1000))
	if ms%1000 == 0 {
		return strconv.FormatInt(ms/1000, 10)
	}
	return strconv.FormatFloat(float64(ms)/1000, 'f', 3, 64)
}
