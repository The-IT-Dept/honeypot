package jq

import (
	_ "embed"
	"encoding/base64"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

var nan = math.NaN()

// natives are the functions whose arguments are values.
var natives map[string]func(in *interp, v any, a []any) (any, error)

// special are those whose arguments are programs, or that keep the path.
var special map[string]func(in *interp, a []*node, e *env, x item, out out) error

//go:embed library.jq
var library string

var prelude = sync.OnceValue(func() *env {
	p := &parser{src: library + " ."}
	p.lex()
	e := &env{all: map[string]*env{}}
	for n := p.whole(); n.op == opDef; n = n.a {
		if special[n.f.name] == nil && natives[n.f.name] == nil {
			e.all[n.f.name] = &env{fn: &closure{n.f, e}}
		}
	}
	return e
})

func str(v any, format string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fails("%s", strings.Replace(format, "%s", kind(v)+" ("+short(v)+")", 1))
	}
	return s, nil
}

func maths(f func(float64) float64) func(*interp, any, []any) (any, error) {
	return func(in *interp, v any, _ []any) (any, error) {
		x, ok := toFloat(v)
		if !ok {
			return nil, fails("%s number required", in.named(v))
		}
		return f(x), nil
	}
}

func init() {
	natives = map[string]func(*interp, any, []any) (any, error){
		"not/0":  func(_ *interp, v any, _ []any) (any, error) { return !truth(v), nil },
		"type/0": func(_ *interp, v any, _ []any) (any, error) { return kind(v), nil },
		"length/0": func(in *interp, v any, _ []any) (any, error) {
			switch v := v.(type) {
			case nil:
				return 0.0, nil
			case string:
				return float64(utf8.RuneCountInString(v)), nil
			case *array:
				return float64(len(v.l)), nil
			case *object:
				return float64(len(v.keys)), nil
			case float64, number:
				f, _ := toFloat(v)
				return math.Abs(f), nil
			}
			return nil, fails("%s has no length", in.named(v))
		},
		"utf8bytelength/0": func(in *interp, v any, _ []any) (any, error) {
			s, ok := v.(string)
			if !ok {
				return nil, fails("%s only strings have UTF-8 byte length", in.named(v))
			}
			return float64(len(s)), nil
		},
		"keys/0":          func(in *interp, v any, _ []any) (any, error) { return in.keys(v, true) },
		"keys_unsorted/0": func(in *interp, v any, _ []any) (any, error) { return in.keys(v, false) },
		"has/1": func(_ *interp, v any, a []any) (any, error) {
			switch x := v.(type) {
			case *object:
				if s, ok := a[0].(string); ok {
					_, has := x.m[s]
					return has, nil
				}
			case *array:
				if f, ok := toFloat(a[0]); ok {
					return f >= 0 && f < float64(len(x.l)), nil
				}
			}
			return nil, fails("Cannot check whether %s has a %s key", kind(v), kind(a[0]))
		},
		"contains/1": func(in *interp, v any, a []any) (any, error) {
			if rank(v) != rank(a[0]) && (rank(v) > 2 || rank(a[0]) > 2 || kind(v) != kind(a[0])) {
				return nil, fails("%s and %s cannot have their containment checked", in.named(v), in.named(a[0]))
			}
			return in.contains(v, a[0])
		},
		"add/0": func(in *interp, v any, _ []any) (any, error) {
			var l []any
			switch v := v.(type) {
			case *array:
				l = v.l
			case *object:
				for _, k := range v.keys {
					l = append(l, v.m[k])
				}
			case nil:
				return nil, fails("Cannot iterate over null")
			default:
				return nil, fails("Cannot iterate over %s", in.named(v))
			}
			if s, ok := concat(l); ok {
				return s, nil
			}
			var sum any
			var err error
			for _, x := range l {
				if o, ok := x.(*object); ok && sum != nil {
					if t, ok := sum.(*object); ok && t != l[0] { // made here
						for _, k := range o.keys {
							t.put(k, o.m[k])
						}
						continue
					}
				}
				if sum, err = in.binary("+", sum, x); err != nil {
					return nil, err
				}
			}
			return sum, nil
		},
		"tostring/0": func(in *interp, v any, _ []any) (any, error) {
			if s, ok := v.(string); ok {
				return s, nil
			}
			return some(in.text(v))
		},
		"tojson/0": func(in *interp, v any, _ []any) (any, error) { return some(in.text(v)) },
		"fromjson/0": func(in *interp, v any, _ []any) (any, error) {
			s, ok := v.(string)
			if !ok {
				return nil, fails("%s only strings can be parsed", in.named(v))
			}
			if strings.TrimSpace(s) == "" {
				return nil, nil
			}
			x, bad := fromJSON(s, in.reading)
			if bad == TooBig {
				return nil, tooBig
			}
			if bad != "" {
				return nil, fails("%s (while parsing '%s')", bad, s[:min(len(s), 1<<16)])
			}
			return x, nil
		},
		"tonumber/0": func(in *interp, v any, _ []any) (any, error) {
			switch x := v.(type) {
			case float64, number:
				return x, nil
			case string:
				if y, bad := fromJSON(x, in.reading); bad == "" {
					if _, ok := toFloat(y); ok {
						return y, nil
					}
				} else if len(x) < 1<<16 {
					return nil, fails("%s (while parsing '%s')", bad, x)
				}
			}
			return nil, fails("%s", pick(v == "", "Expected JSON value (while parsing '')", in.named(v)+" cannot be parsed as a number"))
		},
		"startswith/1": func(_ *interp, v any, a []any) (any, error) {
			s, ok := v.(string)
			if t, too := a[0].(string); ok && too {
				return strings.HasPrefix(s, t), nil
			}
			return nil, fails("startswith() requires string inputs")
		},
		"endswith/1": func(_ *interp, v any, a []any) (any, error) {
			s, ok := v.(string)
			if t, too := a[0].(string); ok && too {
				return strings.HasSuffix(s, t), nil
			}
			return nil, fails("endswith() requires string inputs")
		},
		"ltrimstr/1": func(_ *interp, v any, a []any) (any, error) {
			s, ok := v.(string)
			if t, too := a[0].(string); ok && too {
				return part(strings.TrimPrefix(s, t), len(s)), nil
			}
			return v, nil
		},
		"rtrimstr/1": func(_ *interp, v any, a []any) (any, error) {
			s, ok := v.(string)
			if t, too := a[0].(string); ok && too && t != "" {
				return part(strings.TrimSuffix(s, t), len(s)), nil
			}
			return v, nil
		},
		"explode/0": func(in *interp, v any, _ []any) (any, error) {
			s, err := str(v, "explode input must be a string")
			if err != nil {
				return nil, err
			}
			if 32*len(s) > maxWeight || in.room(32*len(s)) != nil {
				return nil, tooBig
			}
			l := make([]any, 0, len(s))
			for _, r := range s {
				if err := in.step(0); err != nil {
					return nil, err
				}
				l = append(l, float64(r))
			}
			return list(l...), nil
		},
		"implode/0": func(in *interp, v any, _ []any) (any, error) {
			a, ok := v.(*array)
			if !ok {
				return nil, fails("implode input must be an array")
			}
			b := make([]byte, 0, len(a.l))
			for _, x := range a.l {
				if err := in.step(0); err != nil {
					return nil, err
				}
				f, ok := toFloat(x)
				if !ok {
					return nil, fails("%s can't be imploded, unicode codepoint needs to be numeric", in.named(x))
				}
				b = utf8.AppendRune(b, rune(whole(f)))
			}
			return string(b), nil
		},
		"split/1": func(in *interp, v any, a []any) (any, error) {
			s, ok := v.(string)
			if t, too := a[0].(string); ok && too {
				return in.split(s, t)
			}
			return nil, fails("split input and separator must be strings")
		},
		"split/2": func(in *interp, v any, a []any) (any, error) {
			flags, _ := a[1].(string)
			m, err := in.match(v, a[0], flags+"g")
			if err != nil {
				return nil, err
			}
			s, at := v.(string), 0
			if err := in.room(64*(len(m)+1) + len(s)); err != nil {
				return nil, err
			}
			var l []any
			for _, x := range m {
				l = append(l, part(s[at:x[0]], len(s)))
				at = x[1]
			}
			return list(append(l, part(s[at:], len(s)))...), nil
		},
		"join/1": func(in *interp, v any, a []any) (any, error) {
			l, ok := v.(*array)
			if !ok {
				return nil, fails("Cannot iterate over %s", pick(v == nil, "null", in.named(v)))
			}
			if len(l.l) == 0 {
				return "", nil
			}
			by, isS := a[0].(string)
			b := in.build()
			for i, x := range l.l {
				if err := in.step(0); err != nil {
					return nil, err
				}
				if i > 0 && !isS && a[0] != nil {
					return nil, fails("%s and %s cannot be added", in.named(b.String()), in.named(a[0]))
				}
				if i > 0 {
					_, _ = b.WriteString(by)
				}
				switch y := x.(type) {
				case nil:
				case string:
					_, _ = b.WriteString(y)
				case *array, *object:
					return nil, fails("%s and %s cannot be added", in.named(b.String()), in.named(x))
				default:
					_, _ = b.WriteString(text(x, 0))
				}
			}
			return some(in.built(b))
		},
		"flatten/0": func(in *interp, v any, _ []any) (any, error) { return in.flatten(v, 1e9) },
		"flatten/1": func(in *interp, v any, a []any) (any, error) {
			f, _ := toFloat(a[0])
			if f < 0 {
				return nil, fails("flatten depth must not be negative")
			}
			return in.flatten(v, f)
		},

		"sort/0": func(in *interp, v any, _ []any) (any, error) {
			a, ok := v.(*array)
			if !ok {
				return nil, fails("%s cannot be sorted, as it is not an array", in.named(v))
			}
			return in.ordered(a.l, a.l)
		},
		"_sort_by_impl/1": func(in *interp, v any, a []any) (any, error) {
			x, ok := v.(*array)
			if !ok {
				return nil, fails("%s cannot be sorted, as it is not an array", in.named(v))
			}
			return in.ordered(x.l, a[0].(*array).l)
		},
		"_group_by_impl/1": func(in *interp, v any, a []any) (any, error) {
			x, ok := v.(*array)
			if !ok {
				return nil, fails("Cannot index %s with number", kind(v))
			}
			return in.groups(x.l, a[0].(*array).l)
		},
		"_min_by_impl/1": func(in *interp, v any, a []any) (any, error) { return in.most(v, a[0], -1) },
		"_max_by_impl/1": func(in *interp, v any, a []any) (any, error) { return in.most(v, a[0], 1) },
		"min/0":          func(in *interp, v any, _ []any) (any, error) { return in.most(v, v, -1) },
		"max/0":          func(in *interp, v any, _ []any) (any, error) { return in.most(v, v, 1) },
		"transpose/0": func(in *interp, v any, _ []any) (any, error) {
			a, ok := v.(*array)
			if !ok {
				return nil, fails("Cannot iterate over %s", pick(v == nil, "null", in.named(v)))
			}
			most := 0
			for _, x := range a.l {
				y, ok := x.(*array)
				if !ok {
					return nil, fails("Cannot index %s with number", kind(x))
				}
				most = max(most, len(y.l))
			}
			if n := most * len(a.l) * 24; n > maxWeight || in.room(n) != nil {
				return nil, tooBig
			}
			l := make([]any, most)
			for i := range l {
				if err := in.step(len(a.l)); err != nil {
					return nil, err
				}
				row := make([]any, len(a.l))
				for j, x := range a.l {
					if y := x.(*array); i < len(y.l) {
						row[j] = y.l[i]
					}
				}
				l[i] = list(row...)
			}
			return list(l...), nil
		},
		"index/1":  func(in *interp, v any, a []any) (any, error) { return in.place(v, a[0], 0) },
		"rindex/1": func(in *interp, v any, a []any) (any, error) { return in.place(v, a[0], -1) },
		"indices/1": func(in *interp, v any, a []any) (any, error) {
			return in.places(v, a[0])
		},
		"setpath/2": func(in *interp, v any, a []any) (any, error) {
			p, ok := a[0].(*array)
			if !ok {
				return nil, fails("Path must be specified as an array")
			}
			return in.setpath(v, p.l, a[1])
		},
		"delpaths/1": func(in *interp, v any, a []any) (any, error) {
			p, ok := a[0].(*array)
			if !ok {
				return nil, fails("Paths must be specified as an array")
			}
			return in.delpaths(v, p.l)
		},
		"error/0": func(_ *interp, v any, _ []any) (any, error) { return nil, &failure{v: v} },
		"error/1": func(_ *interp, _ any, a []any) (any, error) { return nil, &failure{v: a[0]} },
		"halt/0":  func(*interp, any, []any) (any, error) { return nil, &failure{halt: true, v: struct{}{}} },
		"halt_error/1": func(in *interp, v any, a []any) (any, error) {
			f, ok := toFloat(a[0])
			if !ok {
				return nil, fails("%s halt_error/1: number required", in.named(v))
			}
			return nil, &failure{halt: true, code: int(whole(f)) & 255, v: v}
		},
		"env/0":      func(in *interp, _ any, _ []any) (any, error) { return in.environ(), nil },
		"infinite/0": func(*interp, any, []any) (any, error) { return math.Inf(1), nil },
		"nan/0":      func(*interp, any, []any) (any, error) { return nan, nil },
		"isinfinite/0": func(in *interp, v any, _ []any) (any, error) {
			f, ok := toFloat(v)
			return math.IsInf(f, 0), pick[error](ok, nil, fails("%s number required", in.named(v)))
		},
		"isnan/0": func(in *interp, v any, _ []any) (any, error) {
			f, ok := toFloat(v)
			return math.IsNaN(f), pick[error](ok, nil, fails("%s number required", in.named(v)))
		},
		"isnormal/0": func(in *interp, v any, _ []any) (any, error) {
			f, ok := toFloat(v)
			return !math.IsNaN(f) && !math.IsInf(f, 0) && math.Abs(f) >= 0x1p-1022, pick[error](ok, nil, fails("%s number required", in.named(v)))
		},
		"now/0":               func(in *interp, _ any, _ []any) (any, error) { return float64(in.Now().UnixMicro()) / 1e6, nil },
		"mktime/0":            mktime,
		"gmtime/0":            func(in *interp, v any, _ []any) (any, error) { return in.broken(v, "gmtime", false) },
		"localtime/0":         func(in *interp, v any, _ []any) (any, error) { return in.broken(v, "localtime", true) },
		"strftime/1":          func(in *interp, v any, a []any) (any, error) { return in.strftime(v, a[0], "strftime", false) },
		"strflocaltime/1":     func(in *interp, v any, a []any) (any, error) { return in.strftime(v, a[0], "strflocaltime", true) },
		"strptime/1":          strptime,
		"input_filename/0":    func(in *interp, _ any, _ []any) (any, error) { f, _ := in.Place(); return f, nil },
		"input_line_number/0": func(in *interp, _ any, _ []any) (any, error) { _, n := in.Place(); return float64(n), nil },
		"format/1": func(in *interp, v any, a []any) (any, error) {
			name, ok := a[0].(string)
			if !ok {
				return nil, fails("%s is not a valid format", in.named(a[0]))
			}
			return in.format(name, v)
		},
		"input/0": func(in *interp, _ any, _ []any) (any, error) {
			v, ok, bad := in.Input()
			if bad != "" {
				return nil, fails("%s", bad)
			}
			if !ok {
				return nil, fails("break")
			}
			return v, nil
		},
		"debug/0": func(in *interp, v any, _ []any) (any, error) {
			in.Debug(`["DEBUG:",` + text(v, maxWeight/2) + "]\n")
			return v, nil
		},
		"stderr/0": func(in *interp, v any, _ []any) (any, error) {
			s, ok := v.(string)
			in.Debug(pick(ok, s, text(v, maxWeight/2)))
			return v, nil
		},
		"_match_impl/3": func(in *interp, v any, a []any) (any, error) {
			flags, ok := a[1].(string)
			if !ok && a[1] != nil {
				return nil, fails("%s is not a string", in.named(a[1]))
			}
			if a[2] == true {
				flags = strings.ReplaceAll(flags, "g", "")
			}
			m, err := in.match(v, a[0], flags)
			if err != nil || a[2] == true {
				return len(m) > 0, err
			}
			names := groups(a[0].(string))
			l := list()
			s := &ruler{s: v.(string)}
			for _, x := range m {
				if err := in.step(8); err != nil {
					return nil, err
				}
				o := found(s, x, names)
				l.l = append(l.l, o)
				if l.weight, l.deep = heavier(l.weight, l.deep, 16, o); l.weight > maxWeight || in.room(2*l.weight) != nil {
					return nil, tooBig
				}
			}
			return list(l.l...), nil
		},
		"builtins/0": func(*interp, any, []any) (any, error) {
			var l []any
			for k := range prelude().all {
				l = append(l, k)
			}
			for k := range natives {
				l = append(l, k)
			}
			for k := range special {
				l = append(l, k)
			}
			return list(slices.DeleteFunc(l, func(v any) bool { return v.(string)[0] == '_' })...), nil
		},
		"get_prog_origin/0": func(*interp, any, []any) (any, error) { return ".", nil },
		"get_jq_origin/0":   func(*interp, any, []any) (any, error) { return "/usr/bin", nil },
		"modulemeta/0": func(_ *interp, v any, _ []any) (any, error) {
			s, ok := v.(string)
			if !ok {
				return nil, fails("modulemeta input module name must be a string")
			}
			return nil, fails("module not found: %s\n", s)
		},
		"get_search_list/0": func(*interp, any, []any) (any, error) {
			return list("~/.jq", "$ORIGIN/../lib/jq", "$ORIGIN/../lib"), nil
		},
	}
	for name, f := range map[string]func(float64) float64{
		"floor": math.Floor, "ceil": math.Ceil, "sqrt": math.Sqrt, "round": math.Round, "trunc": math.Trunc, "fabs": math.Abs, "exp": libm.Exp, "exp2": libm.Exp2, "exp10": func(x float64) float64 { return libm.Pow(10, x) },
		"expm1": math.Expm1, "erf": math.Erf, "erfc": math.Erfc, "log": libm.Log, "log2": libm.Log2, "log10": libm.Log10, "log1p": math.Log1p, "sin": libm.Sin, "cos": libm.Cos, "tan": libm.Tan, "asin": libm.Asin, "acos": libm.Acos, "atan": libm.Atan,
		"sinh": libm.Sinh, "cosh": libm.Cosh, "tanh": libm.Tanh, "asinh": libm.Asinh, "acosh": libm.Acosh, "atanh": math.Atanh, "cbrt": libm.Cbrt, "rint": math.RoundToEven, "nearbyint": math.RoundToEven,
		"gamma": lgamma, "lgamma": lgamma, "tgamma": math.Gamma, "lgamma_r": lgamma, "logb": math.Logb, "significand": func(x float64) float64 {
			if x == 0 || math.IsInf(x, 0) || math.IsNaN(x) {
				return x
			}
			f, _ := math.Frexp(x)
			return 2 * f
		},
		"j0": math.J0, "j1": math.J1, "y0": math.Y0, "y1": math.Y1,
	} {
		natives[name+"/0"] = maths(f)
	}
	for name, f := range map[string]func(x, y float64) float64{
		"pow": libm.Pow, "atan2": libm.Atan2, "fdim": math.Dim, "remainder": math.Remainder, "nexttoward": math.Nextafter, "fmin": math.Min, "fmax": math.Max, "fmod": math.Mod, "hypot": libm.Hypot, "copysign": math.Copysign, "drem": math.Remainder, "nextafter": math.Nextafter,
		"ldexp": func(x, y float64) float64 { return math.Ldexp(x, int(whole(y))) }, "scalb": func(x, y float64) float64 { return math.Ldexp(x, int(whole(y))) }, "scalbln": func(x, y float64) float64 { return math.Ldexp(x, int(whole(y))) },
	} {
		natives[name+"/2"] = func(in *interp, _ any, a []any) (any, error) {
			x, ok := toFloat(a[0])
			y, too := toFloat(a[1])
			if !ok || !too {
				return nil, fails("%s number required", in.named(pick(ok, a[1], a[0])))
			}
			return f(x, y), nil
		}
	}
	for name, f := range map[string]func(int, float64) float64{"jn": math.Jn, "yn": math.Yn} {
		natives[name+"/2"] = func(in *interp, _ any, a []any) (any, error) {
			n, ok := toFloat(a[0])
			x, too := toFloat(a[1])
			if !ok || !too {
				return nil, fails("%s number required", in.named(pick(ok, a[1], a[0])))
			}
			return f(int(max(-1000, min(n, 1000))), x), nil
		}
	}
	natives["fma/3"] = func(in *interp, _ any, a []any) (any, error) {
		x, _ := toFloat(a[0])
		y, _ := toFloat(a[1])
		z, _ := toFloat(a[2])
		return math.FMA(x, y, z), nil
	}
	natives["frexp/0"] = func(in *interp, v any, _ []any) (any, error) {
		x, ok := toFloat(v)
		f, e := math.Frexp(x)
		return list(f, float64(e)), pick[error](ok, nil, fails("%s number required", in.named(v)))
	}
	natives["modf/0"] = func(in *interp, v any, _ []any) (any, error) {
		x, ok := toFloat(v)
		i, f := math.Modf(x)
		return list(f, i), pick[error](ok, nil, fails("%s number required", in.named(v)))
	}
	special = map[string]func(*interp, []*node, *env, item, out) error{
		"empty/0": func(*interp, []*node, *env, item, out) error { return nil },
		"path/1": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.paths(a[0], e, x.v, func(p *array) error { return out(x.made(p)) })
		},
		"select/1": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(v any) error {
				if truth(v) {
					return out(x)
				}
				return nil
			})
		},
		"recurse/0": func(in *interp, _ []*node, _ *env, x item, out out) error { return in.recurse(x, out) },
		"recurse/1": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.again(x, out, func(y item, next func(item) error) error { return in.eval(a[0], e, y, next) }, nil)
		},
		"repeat/1": func(in *interp, a []*node, e *env, x item, out out) error {
			for {
				if err := in.eval(a[0], e, x, out); err != nil {
					return err
				}
			}
		},
		"while/2": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.again(x, out, func(y item, next func(item) error) error { return in.eval(a[1], e, y, next) }, a[0:1:1], e)
		},
		"until/2": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.again(x, nil, func(y item, next func(item) error) error {
				return in.vals(a[0], e, y.v, func(done any) error {
					if truth(done) {
						return out(y)
					}
					return in.eval(a[1], e, y, next)
				})
			}, nil)
		},
		"first/1": func(in *interp, a []*node, e *env, x item, out out) error { return in.limit(1, 0, a[0], e, x, out) },
		"limit/2": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(n any) error {
				f, ok := toFloat(n)
				if !ok {
					f = math.Inf(rank(n) - 3)
				}
				if f <= 0 {
					if f < 0 {
						return in.eval(a[1], e, x, out)
					}
					return nil
				}
				return in.limit(f, 0, a[1], e, x, out)
			})
		},
		"nth/2": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(n any) error {
				f, _ := toFloat(n)
				if f < 0 {
					return fails("nth doesn't support negative indices")
				}
				return in.limit(math.Floor(f)+1, math.Floor(f), a[1], e, x, out)
			})
		},
		"last/1": func(in *interp, a []*node, e *env, x item, out out) error {
			var last item
			some := false
			if err := in.eval(a[0], e, x, func(y item) error { last, some = y, true; return nil }); err != nil || !some {
				return err
			}
			return out(last)
		},
		"isempty/1": func(in *interp, a []*node, e *env, x item, out out) error {
			_, some, err := in.one(a[0], e, x.v)
			if err != nil {
				return err
			}
			return out(x.made(!some))
		},
		"range/1": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(n any) error { return in.span(0.0, n, 1.0, x, out) })
		},
		"range/2": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(from any) error {
				return in.vals(a[1], e, x.v, func(n any) error { return in.span(from, n, 1.0, x, out) })
			})
		},
		"range/3": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(from any) error {
				return in.vals(a[1], e, x.v, func(n any) error {
					return in.vals(a[2], e, x.v, func(by any) error { return in.span(from, n, by, x, out) })
				})
			})
		},
		"getpath/1": func(in *interp, a []*node, e *env, x item, out out) error {
			return in.vals(a[0], e, x.v, func(p any) error {
				l, ok := p.(*array)
				if !ok {
					return fails("Path must be specified as an array")
				}
				if x.p == nowhere {
					return fails("Invalid path expression with result %s", short(x.v))
				}
				v, err := in.getpath(x.v, l.l)
				if err != nil {
					return err
				}
				y := item{v, x.p}
				for _, k := range l.l {
					y = y.below(k, v)
				}
				return out(y)
			})
		},
		"inputs/0": func(in *interp, _ []*node, _ *env, x item, out out) error {
			for {
				v, ok, bad := in.Input()
				if bad != "" {
					return fails("%s", bad)
				}
				if !ok {
					return nil
				}
				if err := out(x.made(v)); err != nil {
					return err
				}
			}
		},
	}
	for _, n := range []string{"any", "all"} {
		is := n == "any"
		run := func(in *interp, from func(out) error, cond *node, e *env, x item, out out) error {
			enough := &leaving{}
			r := !is
			err := from(func(y item) error {
				return in.vals(cond, e, y.v, func(v any) error {
					if truth(v) == is {
						r = is
						return enough
					}
					return nil
				})
			})
			if err != nil && err != enough { //nolint:errorlint // never wrapped
				return err
			}
			return out(x.made(r))
		}
		special[n+"/0"] = func(in *interp, _ []*node, e *env, x item, out out) error {
			return run(in, func(o func(item) error) error { return in.each(item{v: x.v}, o) }, &node{}, e, x, out)
		}
		special[n+"/1"] = func(in *interp, a []*node, e *env, x item, out out) error {
			return run(in, func(o func(item) error) error { return in.each(item{v: x.v}, o) }, a[0], e, x, out)
		}
		special[n+"/2"] = func(in *interp, a []*node, e *env, x item, out out) error {
			return run(in, func(o func(item) error) error { return in.eval(a[0], e, item{v: x.v}, o) }, a[1], e, x, out)
		}
	}
}

func lgamma(x float64) float64 { f, _ := math.Lgamma(x); return f }

// some is s as a value, or none if there is an error.
func some(s string, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return s, nil
}

// reading is asked while a value is read.
func (in *interp) reading(n int) bool { return in.room(n) == nil && in.step(1000) == nil }

// concat joins strings alone in one go.
func concat(l []any) (string, bool) {
	n := 0
	for _, v := range l {
		s, ok := v.(string)
		if n += len(s); !ok || n > maxText {
			return "", false
		}
	}
	if len(l) == 0 {
		return "", false
	}
	var b strings.Builder
	b.Grow(n)
	for _, v := range l {
		b.WriteString(v.(string))
	}
	return b.String(), true
}

func (in *interp) keys(v any, sort bool) (any, error) {
	switch v := v.(type) {
	case *object:
		keys := v.keys
		if sort {
			keys = v.sorted()
		}
		l := make([]any, len(keys))
		for i, k := range keys {
			l[i] = k
		}
		return list(l...), nil
	case *array:
		l := make([]any, len(v.l))
		for i := range l {
			l[i] = float64(i)
		}
		return list(l...), nil
	}
	return nil, fails("%s has no keys", in.named(v))
}

func (in *interp) contains(a, b any) (bool, error) {
	if err := in.step(1); err != nil {
		return false, err
	}
	switch x := a.(type) {
	case *object:
		y, ok := b.(*object)
		if !ok {
			return false, nil
		}
		for k, w := range y.m {
			v, has := x.m[k]
			if !has {
				return false, nil
			}
			if c, err := in.contains(v, w); !c {
				return false, err
			}
		}
		return true, nil
	case *array:
		y, ok := b.(*array)
		if !ok {
			return false, nil
		}
		for _, w := range y.l {
			some := false
			for _, v := range x.l {
				c, err := in.contains(v, w)
				if err != nil {
					return false, err
				}
				if some = c; c {
					break
				}
			}
			if !some {
				return false, nil
			}
		}
		return true, nil
	case string:
		y, ok := b.(string)
		return ok && strings.Contains(x, y), in.step(len(x) / 64)
	}
	return compare(a, b) == 0, nil
}

func (in *interp) flatten(v any, depth float64) (any, error) {
	var l []any
	switch x := v.(type) {
	case *array:
		l = x.l
	case *object:
		for _, k := range x.keys {
			l = append(l, x.m[k])
		}
	default:
		return nil, fails("Cannot iterate over %s", pick(v == nil, "null", in.named(v)))
	}
	r := list()
	var add func(l []any, depth float64) error
	add = func(l []any, depth float64) error {
		for _, y := range l {
			if err := in.step(0); err != nil {
				return err
			}
			if a, ok := y.(*array); ok && depth > 0 {
				if err := add(a.l, depth-1); err != nil {
					return err
				}
				continue
			}
			if r = r.with(y); r.weight > maxWeight || in.room(40*len(r.l)) != nil {
				return tooBig
			}
		}
		return nil
	}
	err := add(l, depth)
	return r, err
}

// ordered sorts l by the values of by.
func (in *interp) ordered(l, by []any) (any, error) {
	at := make([]int, len(l))
	for i := range at {
		at[i] = i
	}
	var err error
	slices.SortStableFunc(at, func(i, j int) int {
		if err == nil {
			err = in.step(1 + cost(by[i], by[j]))
		}
		if err != nil {
			return 0
		}
		return compare(by[i], by[j])
	})
	r := make([]any, len(l))
	for i, k := range at {
		r[i] = l[k]
	}
	return list(r...), err
}

func (in *interp) groups(l, by []any) (any, error) {
	pairs := make([]any, len(l))
	for i := range l {
		pairs[i] = i
	}
	sorted, err := in.ordered(pairs, by)
	if err != nil {
		return nil, err
	}
	var all []any
	var group []any
	last := -1
	for _, x := range sorted.(*array).l {
		i := x.(int)
		if last >= 0 {
			if err := in.step(cost(by[last], by[i])); err != nil {
				return nil, err
			}
		}
		if last >= 0 && compare(by[last], by[i]) != 0 {
			all, group = append(all, list(group...)), nil
		}
		group, last = append(group, l[i]), i
	}
	if group != nil {
		all = append(all, list(group...))
	}
	return list(all...), nil
}

func (in *interp) most(v, by any, sign int) (any, error) {
	a, ok := v.(*array)
	if !ok {
		return nil, fails("%s and %s cannot be iterated over", in.named(v), in.named(by))
	}
	k := by.(*array).l
	best := -1
	for i := range a.l {
		if best >= 0 {
			if err := in.step(2 * cost(k[i], k[best])); err != nil {
				return nil, err
			}
		}
		if best < 0 || compare(k[i], k[best])*sign > 0 || sign > 0 && compare(k[i], k[best]) == 0 {
			best = i
		}
	}
	if best < 0 {
		return nil, nil
	}
	return a.l[best], nil
}

func (in *interp) indices(a, b *array) (any, error) {
	var l []any
	for i := 0; len(b.l) > 0 && i+len(b.l) <= len(a.l); i++ {
		same := true
		for j := 0; same && j < len(b.l); j++ {
			if err := in.step(cost(a.l[i+j], b.l[j])); err != nil {
				return nil, err
			}
			same = compare(a.l[i+j], b.l[j]) == 0
		}
		if same {
			l = append(l, float64(i))
		}
	}
	return list(l...), nil
}

func (in *interp) places(v, x any) (any, error) {
	switch a := v.(type) {
	case nil:
		return nil, nil
	case string:
		b, ok := x.(string)
		if !ok {
			break
		}
		var l []any
		for i := 0; b != ""; {
			j := strings.Index(a[i:], b)
			if j < 0 {
				break
			}
			l = append(l, float64(i+j)) // in bytes, as 1.7 has it
			i += j + 1
			if err := in.step((j + len(b)) / 64); err != nil {
				return nil, err
			}
			if len(l)&1023 == 0 && (32*len(l) > maxWeight || in.room(64*len(l)) != nil) {
				return nil, tooBig
			}
		}
		return list(l...), nil
	case *array:
		if b, ok := x.(*array); ok {
			return in.indices(a, b)
		}
		return in.indices(a, list(x))
	}
	return in.get(v, x)
}

func (in *interp) place(v, x any, at int) (any, error) {
	l, err := in.places(v, x)
	a, ok := l.(*array)
	if err != nil || !ok || len(a.l) == 0 {
		return nil, err
	}
	if at < 0 {
		at += len(a.l)
	}
	return a.l[at], nil
}

func (in *interp) span(from, to, by any, x item, out out) error {
	f, ok := toFloat(from)
	n, too := toFloat(to)
	d, three := toFloat(by)
	if !ok || !too || !three {
		return fails("Range bounds must be numeric")
	}
	for ; d > 0 && f < n || d < 0 && f > n; f += d {
		if err := in.step(0); err != nil {
			return err
		}
		if err := out(x.made(f)); err != nil {
			return err
		}
	}
	return nil
}

func (in *interp) limit(most, skip float64, n *node, e *env, x item, out out) error {
	enough := &leaving{}
	i := 0.0
	err := in.eval(n, e, x, func(y item) error {
		if i++; i > skip {
			if err := out(y); err != nil {
				return err
			}
		}
		return pick[error](i >= most, enough, nil)
	})
	if err == enough { //nolint:errorlint // never wrapped
		return nil
	}
	return err
}

// again gives x and then what comes of it over and over. The last thing that comes of one is not a call inside another, so
// that a program can go on for long.
func (in *interp) again(x item, out out, f func(item, func(item) error) error, while []*node, env ...*env) error {
	for {
		if while != nil {
			v, some, err := in.one(while[0], env[0], x.v)
			if err != nil || !some || !truth(v) {
				return err
			}
		}
		if out != nil {
			if err := out(x); err != nil {
				return err
			}
		}
		if err := in.step(0); err != nil {
			return err
		}
		var next item
		some := false
		err := f(x, func(y item) error {
			if some {
				if in.depth++; in.depth > 20_000 {
					return tooBig
				}
				err := in.again(next, out, f, while, env...)
				in.depth--
				if err != nil {
					return err
				}
			}
			next, some = y, true
			if weigh(y.v) > maxWeight {
				return tooBig
			}
			return nil
		})
		if err != nil || !some {
			return err
		}
		x = next
	}
}

// groups are the names of the groups of a pattern.
func groups(re string) []any {
	var l []any
	class := false
	for i := 0; i < len(re); i++ {
		switch re[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '(':
			if class {
				continue
			}
			if i+1 < len(re) && re[i+1] == '?' {
				if name, _, ok := strings.Cut(strings.TrimPrefix(re[i+2:], "P"), ">"); ok && len(name) > 1 && name[0] == '<' && name[1] != '=' && name[1] != '!' {
					l = append(l, name[1:])
				}
				continue
			}
			l = append(l, nil)
		}
	}
	return l
}

// match finds a pattern, as pairs of places in bytes.
func (in *interp) match(v, re any, flags string) ([][]int, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fails("%s cannot be matched, as it is not a string", in.named(v))
	}
	p, ok := re.(string)
	if !ok {
		return nil, fails("%s cannot be matched, as it is not a string", in.named(re))
	}
	all := false
	loose, dots, some := false, false, false
	o := rx.Options{Groups: 99}
	for _, c := range flags {
		switch c {
		case 'g':
			all = true
		case 'i':
			o.Fold = true
		case 'x':
			loose = true
		case 'p':
			dots = true
		case 'n':
			some = true
		case 's', 'l':
		default:
			return nil, fails("%s is not a valid modifier string", flags)
		}
	}
	if len(p) > 256<<10 { // more than any engine takes
		return nil, fails("Regex failure: undefined group option")
	}
	p, bad := asPerl(p, loose)
	if dots {
		p = "(?s)" + p
	}
	if bad != "" {
		return nil, fails("Regex failure: %s", bad)
	}
	c, err := rx.Compile(p, rx.Perl, o)
	if err != nil {
		if b, ok := oniguruma[err.Error()]; ok {
			return nil, fails("Regex failure: %s", b)
		}
		in.Unsure("pattern " + p)
		return nil, fails("Regex failure: undefined group option")
	}
	if err := in.step(len(s) / 64); err != nil {
		return nil, err
	}
	if !all {
		if m := c.FindStringSubmatchIndex(s); m != nil {
			return [][]int{m}, nil
		}
		return nil, nil
	}
	m := c.FindAllStringSubmatchIndex(s, 200_001)
	if len(m) > 200_000 {
		return nil, tooBig
	}
	if some {
		m = slices.DeleteFunc(m, func(m []int) bool { return m[0] == m[1] })
	}
	return m, nil
}

// ruler says how many characters are before a place of a text, which is quick for places after one another.
type ruler struct {
	s        string
	i, runes int
}

func (r *ruler) at(i int) float64 {
	if i < r.i {
		r.i, r.runes = 0, 0
	}
	r.runes += utf8.RuneCountInString(r.s[r.i:i])
	r.i = i
	return float64(r.runes)
}

// found is what match gives for one place.
func found(s *ruler, m []int, names []any) *object {
	one := func(i int) *object {
		o := newObject()
		if m[2*i] < 0 {
			o.put("offset", -1.0)
			o.put("string", nil)
			o.put("length", 0.0)
			return o
		}
		x := s.s[m[2*i]:m[2*i+1]]
		o.put("offset", s.at(m[2*i]))
		if i > 0 && x == "" {
			o.put("string", x)
		}
		o.put("length", float64(utf8.RuneCountInString(x)))
		o.put("string", part(x, len(s.s)))
		return o
	}
	o := one(0)
	var l []any
	for i := 1; 2*i < len(m); i++ {
		c := one(i)
		c.put("name", any(nil))
		if i-1 < len(names) {
			c.put("name", names[i-1])
		}
		l = append(l, c)
	}
	o.put("captures", list(l...))
	return o
}

func (in *interp) format(name string, v any) (string, error) {
	plainText := func() (string, error) {
		if s, ok := v.(string); ok {
			return s, nil
		}
		return in.text(v)
	}
	row := func(by string, quote func(*budget.Text, string), what string) (string, error) {
		a, ok := v.(*array)
		if !ok {
			return "", fails("%s cannot be %s-formatted, only array", in.named(v), what)
		}
		b := in.build()
		for i, x := range a.l {
			if i > 0 {
				_, _ = b.WriteString(by)
			}
			switch y := x.(type) {
			case nil:
			case string:
				quote(b, y)
			case *array, *object:
				return "", fails("%s is not valid in a csv row", in.named(x))
			default:
				_, _ = b.WriteString(text(y, 0))
			}
		}
		return in.built(b)
	}
	switch name {
	case "text":
		return plainText()
	case "json":
		return in.text(v)
	case "csv":
		return row(",", func(b *budget.Text, s string) {
			_ = b.WriteByte('"')
			_, _ = strings.NewReplacer(`"`, `""`).WriteString(b, s)
			_ = b.WriteByte('"')
		}, "csv")
	case "tsv":
		return row("\t", func(b *budget.Text, s string) {
			_, _ = strings.NewReplacer("\t", `\t`, "\r", `\r`, "\n", `\n`, `\`, `\\`).WriteString(b, s)
		}, "tsv")
	case "sh":
		l := []any{v}
		if a, ok := v.(*array); ok {
			l = a.l
		}
		b := in.build()
		for i, x := range l {
			if i > 0 {
				_ = b.WriteByte(' ')
			}
			switch y := x.(type) {
			case string:
				_ = b.WriteByte('\'')
				_, _ = strings.NewReplacer("'", `'\''`).WriteString(b, y)
				_ = b.WriteByte('\'')
			case *array, *object:
				return "", fails("%s can not be escaped for shell", in.named(x))
			default:
				_, _ = b.WriteString(text(y, 0))
			}
		}
		return in.built(b)
	}
	s, err := plainText()
	if err != nil {
		return "", err
	}
	switch name {
	case "html":
		b := in.build()
		_, _ = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;").WriteString(b, s)
		return in.built(b)
	case "uri":
		const hex = "0123456789ABCDEF"
		b := in.build()
		for i := range len(s) {
			if c := s[i]; isLetter(c) || isDigit(c) || c == '-' || c == '.' || c == '~' {
				_ = b.WriteByte(c)
			} else {
				_, _ = b.Write([]byte{'%', hex[c>>4], hex[c&15]})
			}
		}
		return in.built(b)
	case "base64":
		if len(s)/3*4 > maxText || in.room(3*len(s)) != nil {
			return "", tooBig
		}
		return base64.StdEncoding.EncodeToString([]byte(s)), nil
	case "base64d":
		s, _, _ = strings.Cut(s, "=")
		b, err := base64.RawStdEncoding.DecodeString(s[:len(s)-pick(len(s)%4 == 1, 1, 0)])
		if err != nil || strings.ContainsAny(s, "\r\n") {
			return "", fails("%s is not valid base64 data", in.named(v))
		}
		if len(s)%4 == 1 {
			return "", fails("%s trailing base64 byte found", in.named(pick[any](kind(v) == "string", v, text(v, 64))))
		}
		if err := in.room(3 * len(b)); err != nil {
			return "", err
		}
		return strings.ToValidUTF8(string(b), "\ufffd"), nil
	}
	return "", fails("%s is not a valid format", name)
}

// oniguruma has the complaints of the library that jq has for patterns, by those of PCRE.
var oniguruma = map[string]string{
	"missing closing parenthesis":                  "end pattern with unmatched parenthesis",
	"unmatched closing parenthesis":                "unmatched close parenthesis",
	"missing terminating ] for character class":    "premature end of char-class",
	"quantifier does not follow a repeatable item": "target of repeat operator is not specified",
	"numbers out of order in {} quantifier":        "upper is smaller than lower in repeat range",
	"\\ at end of pattern":                         "end pattern at escape",
	"range out of order in character class":        "empty range in char class",
	"unknown POSIX class name":                     "invalid POSIX bracket type",
	"reference to non-existent subpattern":         "invalid backref number/name",
	"unknown property name after \\P or \\p":       "invalid character property name",
	"lookbehind assertion is not fixed length":     "invalid pattern in look-behind",
}

var groupName = regexp.MustCompile(`^[\pL_][\pL\pN_]*$`)

// asPerl turns what is particular to patterns of that library into what PCRE has: \h and \u are letters there, a
// repetition can be repeated, and comments go. In a loose pattern so do blanks.
func asPerl(re string, loose bool) (string, string) {
	var b strings.Builder
	class := false
	for i := 0; i < len(re); i++ {
		switch c := re[i]; {
		case c == '\\' && i+1 < len(re):
			i++
			switch d := re[i]; {
			case d == 'h' || d == 'u':
				b.WriteByte(d)
			case (d == 'p' || d == 'P') && i+1 < len(re) && re[i+1] == '{':
				name, _, _ := strings.Cut(re[i+2:], "}")
				switch n := strings.ToLower(name); {
				case slices.Contains([]string{"alnum", "alpha", "digit", "upper", "lower", "space", "punct"}, n):
					b.WriteString(pick(d == 'p', "[[:", "[^[:") + n + ":]]")
					i += len(name) + 2
				case len(name) > 2 && unicode.Scripts[name] == nil:
					return "", "invalid character property name {" + name + "}"
				default:
					b.WriteString(re[i-1 : i+1])
				}
			case d == 'w':
				b.WriteString(pick(class, `\pL\pN_`, `[\pL\pN_]`))
			case d == 'W' && !class:
				b.WriteString(`[^\pL\pN_]`)
			default:
				b.WriteString(re[i-1 : i+1])
			}
		case class:
			if name, _, ok := strings.Cut(re[i:], ":]"); ok && strings.HasPrefix(name, "[:") {
				all := map[string]string{"[:alpha": `\pL`, "[:alnum": `\pL\pN`, "[:upper": `\p{Lu}`, "[:lower": `\p{Ll}`}[name]
				b.WriteString(pick(all == "", name+":]", all))
				i += len(name) + 1
				continue
			}
			class = c != ']'
			b.WriteByte(c)
		case c == '[':
			class = true
			b.WriteByte(c)
			if strings.HasPrefix(re[i+1:], "]") || strings.HasPrefix(re[i+1:], "^]") {
				if !strings.Contains(re[i+3-pick(re[i+1] == ']', 1, 0):], "]") {
					return "", "empty char-class"
				}
			}
		case strings.HasPrefix(re[i:], "(?#"):
			for i < len(re) && re[i] != ')' {
				i++
			}
		case strings.HasPrefix(re[i:], "(?<") && !strings.HasPrefix(re[i:], "(?<=") && !strings.HasPrefix(re[i:], "(?<!"):
			name, _, ok := strings.Cut(re[i+3:], ">")
			if !ok || !groupName.MatchString(name) {
				return "", "invalid group name <" + name + ">"
			}
			b.WriteByte(c)
		case loose && c == '#':
			for i < len(re) && re[i] != '\n' {
				i++
			}
		case loose && strings.IndexByte(" \t\r\n\f\v", c) >= 0:
		case c == '*' && i > 0 && re[i-1] == '*': // one is as good as two
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), ""
}
