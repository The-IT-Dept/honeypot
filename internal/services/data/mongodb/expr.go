package mongodb

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// missing is what a field that is not there is worth. No document has one.
type missing struct{}

// scope is a variable and those around it.
type scope struct {
	up   *scope
	name string
	v    any
}

func (s *scope) find(name string) (any, bool) {
	for ; s != nil; s = s.up {
		if s.name == name {
			return s.v, true
		}
	}
	return nil, false
}

const maxExpr = 20 // levels

// expr works out an expression of an aggregation, where a field that is not there is null.
func (q *search) expr(d doc, x any) any { return some(q.eval(d, x, nil, 0)) }

// give sets a field to the worth of an expression, unless that is missing.
func (q *search) give(out, d doc, k string, x any) doc {
	v := q.eval(d, x, nil, 0)
	if v == (missing{}) {
		if len(q.lookup(out, k)) > 0 {
			out = q.set(out, k, gone{})
		}
		return out
	}
	out, _ = q.lay(out, k, v).(doc)
	return out
}

// lay puts a value at a path as an aggregation does: into each member of a list, and in the place of what has no fields.
func (q *search) lay(in any, path string, v any) any {
	if path == "" {
		return v
	}
	step, rest, _ := strings.Cut(path, ".")
	if l, ok := in.(array); ok {
		if !q.spend(1+len(l)) || !q.take(16*len(l)) {
			return in
		}
		out := make(array, len(l))
		for i, x := range l {
			out[i] = q.lay(x, path, v)
		}
		return out
	}
	d, _ := in.(doc)
	if !q.spend(1+len(d)) || !q.take(48+32*len(d)) {
		return in
	}
	if i := slices.IndexFunc(d, func(f field) bool { return f.k == step }); i >= 0 {
		out := slices.Clone(d)
		out[i].v = q.lay(d[i].v, rest, v)
		return out
	}
	return append(slices.Clip(d), field{step, q.lay(nil, rest, v)})
}

func some(v any) any {
	if v == (missing{}) {
		return nil
	}
	return v
}

func (q *search) eval(d doc, x any, vars *scope, depth int) any {
	if depth > maxExpr || !q.spend(2) {
		return nil
	}
	switch v := x.(type) {
	case string:
		name, isVar := strings.CutPrefix(v, "$$")
		if !isVar {
			if p, ok := strings.CutPrefix(v, "$"); ok {
				return q.walk(d, p)
			}
			return v
		}
		name, path, _ := strings.Cut(name, ".")
		switch at, ok := vars.find(name); {
		case ok:
			return q.walk(at, path)
		case name == "ROOT", name == "CURRENT":
			return q.walk(d, path)
		case name == "NOW":
			return q.walk(time.Now().UTC().Truncate(time.Millisecond), path)
		}
		return missing{}
	case array:
		if !q.take(16 * len(v)) {
			return nil
		}
		out := make(array, len(v))
		for i, x := range v {
			out[i] = some(q.eval(d, x, vars, depth+1))
		}
		return out
	case doc:
		if ops, ok := operators(v); ok {
			return q.function(d, ops[0], vars, depth)
		}
		if !q.take(64 * len(v)) {
			return nil
		}
		out := make(doc, 0, len(v))
		for _, f := range v {
			if r := q.eval(d, f.v, vars, depth+1); r != (missing{}) {
				out = append(out, field{f.k, r})
			}
		}
		return out
	}
	return x
}

// walk follows a path of an expression. A list on the way becomes one of what its members have there.
func (q *search) walk(v any, path string) any {
	if path == "" {
		return v
	}
	step, rest, _ := strings.Cut(path, ".")
	switch v := v.(type) {
	case doc:
		if !q.spend(1 + len(v)/8) {
			return nil
		}
		if i := slices.IndexFunc(v, func(f field) bool { return f.k == step }); i >= 0 {
			return q.walk(v[i].v, rest)
		}
	case array:
		if !q.spend(1+len(v)) || !q.take(16*len(v)) {
			return nil
		}
		out := array{}
		for _, x := range v {
			if _, ok := x.(doc); !ok {
				continue
			}
			if r := q.walk(x, path); r != (missing{}) {
				out = append(out, r)
			}
		}
		return out
	}
	return missing{}
}

// operator is a function of an expression with a list of arguments: how many it takes at least and at most.
type operator struct {
	least, most int
	do          func(q *search, name string, a array) any
}

const many = 1 << 20

var functions map[string]operator

// other are those that take a document of arguments, or that decide what is worked out, and rare are those that a real
// server knows besides. They are null here.
const (
	other = " $literal $const $cond $switch $let $map $filter $reduce $convert $trim $ltrim $rtrim $replaceOne $replaceAll $regexMatch $regexFind $dateToString $getField $sortArray $zip $dateAdd $dateSubtract $dateDiff $dateTrunc $dateFromString $rand "
	rare  = " $acos $acosh $asin $asinh $atan $atan2 $atanh $binarySize $bitAnd $bitNot $bitOr $bitXor $cos $cosh $dateFromParts $dateToParts $degreesToRadians $firstN $function $indexOfBytes $isoDayOfWeek $isoWeekYear $lastN $maxN $median $meta $minN $percentile $radiansToDegrees $regexFindAll $setField $sin $sinh $stdDevPop $stdDevSamp $tan $tanh $toDecimal $tsIncrement $tsSecond $unsetField $toHashedIndexKey "
)

func init() {
	compare := func(ok func(c int) bool) operator {
		return operator{2, 2, func(q *search, _ string, a array) any { return ok(q.sort(a[0], a[1])) }}
	}
	number1 := func(f func(float64) float64) operator {
		return operator{1, 1, func(q *search, name string, a array) any {
			n, ok := q.numeric(name, 28765, a[0])
			if !ok {
				return nil
			}
			return f(n)
		}}
	}
	positive := func(f func(float64) float64) operator {
		return operator{1, 1, func(q *search, name string, a array) any {
			n, ok := q.numeric(name, 28765, a[0])
			if ok && n <= 0 {
				q.stop(28766, "Location28766", name+"'s argument must be a positive number, but is "+doubles(n))
			}
			if !ok || n <= 0 {
				return nil
			}
			return f(n)
		}}
	}
	round := func(f func(float64) float64) operator {
		return operator{1, 2, func(q *search, name string, a array) any {
			code := 28765 // $floor and $ceil
			if name == "$round" || name == "$trunc" {
				code = 51081
			}
			n, ok := q.numeric(name, code, a[0])
			if !ok {
				return nil
			}
			places := 0.0
			if len(a) == 2 {
				places, _ = number(a[1])
			}
			if places = min(max(places, -20), 100); places != 0 {
				by := math.Pow(10, places)
				return like(f(n*by)/by, a[0])
			}
			return like(f(n), a[0])
		}}
	}
	date := func(f func(time.Time) int) operator {
		return operator{1, 1, func(q *search, _ string, a array) any {
			t, ok := q.date(a[0])
			if !ok {
				return nil
			}
			return int32(f(t))
		}}
	}
	list := func(code int, msg string, f func(l array) any) operator {
		return operator{1, 1, func(q *search, _ string, a array) any {
			l, ok := q.list1(code, msg, a[0])
			if !ok {
				return nil
			}
			return f(l)
		}}
	}
	to := func(kind string) operator {
		return operator{1, 1, func(q *search, _ string, a array) any {
			v, e := q.convert(a[0], kind)
			if e != "" {
				q.stop(241, "ConversionFailure", e)
			}
			return v
		}}
	}
	arithmetic := operator{0, many, (*search).arithmetic}
	sums := operator{0, many, func(q *search, name string, a array) any {
		if l, ok := one(a).(array); ok {
			a = l
		}
		return q.gather(a, name)
	}}
	sets := operator{0, many, (*search).sets}
	parts := operator{3, 3, (*search).substring}
	functions = map[string]operator{
		"$eq": compare(func(c int) bool { return c == 0 }), "$ne": compare(func(c int) bool { return c != 0 }), "$gt": compare(func(c int) bool { return c > 0 }),
		"$lt": compare(func(c int) bool { return c < 0 }), "$gte": compare(func(c int) bool { return c >= 0 }), "$lte": compare(func(c int) bool { return c <= 0 }),
		"$cmp": {2, 2, func(q *search, _ string, a array) any { return int32(q.sort(a[0], a[1])) }},
		"$abs": {1, 1, func(q *search, name string, a array) any {
			n, ok := q.numeric(name, 28765, a[0])
			if !ok {
				return nil
			}
			return like(math.Abs(n), a[0])
		}},
		"$ceil": round(math.Ceil), "$floor": round(math.Floor), "$round": round(math.RoundToEven), "$trunc": round(math.Trunc),
		"$exp": number1(math.Exp), "$ln": positive(math.Log), "$log10": positive(math.Log10),
		"$sqrt": {1, 1, func(q *search, name string, a array) any {
			n, ok := q.numeric(name, 28765, a[0])
			if !ok {
				return nil
			}
			if n < 0 {
				q.stop(28714, "Location28714", "$sqrt's argument must be greater than or equal to 0")
			}
			return math.Sqrt(n)
		}},
		"$add": arithmetic, "$multiply": arithmetic, "$subtract": {2, 2, arithmetic.do}, "$divide": {2, 2, arithmetic.do}, "$mod": {2, 2, arithmetic.do}, "$pow": {2, 2, arithmetic.do}, "$log": {2, 2, arithmetic.do},
		"$sum": sums, "$avg": sums, "$max": sums, "$min": sums,
		"$and": {0, many, func(_ *search, _ string, a array) any {
			return !slices.ContainsFunc(a, func(v any) bool { return !truth(v) })
		}},
		"$or":  {0, many, func(_ *search, _ string, a array) any { return slices.ContainsFunc(a, truth) }},
		"$not": {1, 1, func(_ *search, _ string, a array) any { return !truth(a[0]) }},
		"$ifNull": {2, many, func(_ *search, _ string, a array) any {
			for _, v := range a[:len(a)-1] {
				if some(v) != nil {
					return v
				}
			}
			return a[len(a)-1]
		}},
		"$type":     {1, 1, func(_ *search, _ string, a array) any { return typeName(a[0]) }},
		"$isArray":  {1, 1, func(_ *search, _ string, a array) any { return rank(a[0]) == 5 }},
		"$isNumber": {1, 1, func(_ *search, _ string, a array) any { _, ok := number(a[0]); return ok }},
		"$bsonSize": {1, 1, func(q *search, _ string, a array) any {
			d, ok := a[0].(doc)
			if !ok {
				if some(a[0]) != nil {
					q.stop(31393, "Location31393", "$bsonSize requires a document input, found: "+typeName(a[0]))
				}
				return nil
			}
			n, _ := size(d, 2*maxDocument)
			return int32(n)
		}},
		"$toString": to("string"), "$toInt": to("int"), "$toLong": to("long"), "$toDouble": to("double"), "$toBool": to("bool"), "$toDate": to("date"), "$toObjectId": to("objectId"),
		"$concat":  {0, many, (*search).concat},
		"$toUpper": {1, 1, (*search).cased}, "$toLower": {1, 1, (*search).cased},
		"$strLenCP": {1, 1, (*search).length}, "$strLenBytes": {1, 1, (*search).length},
		"$substr": parts, "$substrBytes": parts, "$substrCP": parts,
		"$strcasecmp": {2, 2, func(q *search, name string, a array) any {
			return int32(cmp.Compare(some(q.cased("$toUpper", a[:1])).(string), some(q.cased("$toUpper", a[1:])).(string)))
		}},
		"$split":     {2, 2, (*search).split},
		"$indexOfCP": {2, 4, (*search).index}, "$indexOfArray": {2, 4, (*search).index},
		"$size": {1, 1, func(q *search, _ string, a array) any {
			l, ok := a[0].(array)
			if !ok {
				q.stop(17124, "Location17124", "The argument to $size must be an array, but was of type: "+typeName(a[0]))
			}
			return int32(len(l))
		}},
		"$first": list(28689, "$first's argument must be an array, but is ", func(l array) any { return nth(l, 0) }), "$last": list(28689, "$last's argument must be an array, but is ", func(l array) any { return nth(l, -1) }),
		"$arrayElemAt": {2, 2, func(q *search, _ string, a array) any {
			l, ok := a[0].(array)
			if !ok {
				if some(a[0]) != nil {
					q.stop(28689, "Location28689", "$arrayElemAt's first argument must be an array, but is "+typeName(a[0]))
				}
				return nil
			}
			n, ok := number(a[1])
			if !ok {
				if some(a[1]) != nil {
					q.stop(28690, "Location28690", "$arrayElemAt's second argument must be a numeric value, but is "+typeName(a[1]))
				}
				return nil
			}
			return nth(l, n)
		}},
		"$reverseArray": {1, 1, func(q *search, _ string, a array) any {
			l, ok := q.list1(34435, "The argument to $reverseArray must be an array, but was of type: ", a[0])
			if !ok || !q.take(16*len(l)) {
				return nil
			}
			l = slices.Clone(l)
			slices.Reverse(l)
			return l
		}},
		"$slice": {2, 3, (*search).slice},
		"$range": {2, 3, (*search).numbers},
		"$in": {2, 2, func(q *search, _ string, a array) any {
			l, ok := a[1].(array)
			if !ok {
				q.stop(40081, "Location40081", "$in requires an array as a second argument, found: "+typeName(a[1]))
			}
			return q.has(l, a[0])
		}},
		"$concatArrays": {0, many, func(q *search, _ string, a array) any {
			out := array{}
			for _, v := range a {
				l, ok := v.(array)
				if !ok {
					if some(v) != nil {
						q.stop(28664, "Location28664", "$concatArrays only supports arrays, not "+typeName(v))
					}
					return nil
				}
				if !q.take(16 * len(l)) {
					return nil
				}
				out = append(out, l...)
			}
			return out
		}},
		"$setUnion": sets, "$setIntersection": sets, "$setDifference": {2, 2, sets.do}, "$setEquals": {2, many, sets.do}, "$setIsSubset": {2, 2, sets.do},
		"$anyElementTrue":  list(17041, "$anyElementTrue's argument must be an array, but is ", func(l array) any { return slices.ContainsFunc(l, truth) }),
		"$allElementsTrue": list(17040, "$allElementsTrue's argument must be an array, but is ", func(l array) any { return !slices.ContainsFunc(l, func(v any) bool { return !truth(v) }) }),
		"$objectToArray": {1, 1, func(q *search, _ string, a array) any {
			d, ok := a[0].(doc)
			if !ok || !q.take(160*len(d)) {
				if some(a[0]) != nil {
					q.stop(40390, "Location40390", "$objectToArray requires a document input, found: "+typeName(a[0]))
				}
				return nil
			}
			out := make(array, len(d))
			for i, f := range d {
				out[i] = doc{{"k", f.k}, {"v", f.v}}
			}
			return out
		}},
		"$arrayToObject": list(40386, "$arrayToObject requires an array input, found: ", func(l array) any {
			out := doc{}
			for _, v := range l {
				k, x := "", any(nil)
				switch v := v.(type) {
				case doc:
					k, x = v.str("k"), v.get("v")
				case array:
					if k, _ = nth(v, 0).(string); len(v) > 1 {
						x = v[1]
					}
				}
				out = append(out, field{k, x})
			}
			return out
		}),
		"$mergeObjects": {0, many, func(q *search, _ string, a array) any {
			out := doc{}
			for _, v := range a {
				d, ok := v.(doc)
				if !ok && some(v) != nil {
					q.stop(40400, "Location40400", "$mergeObjects requires object inputs, but input "+shown(v)+" is of type "+typeName(v))
				}
				for _, f := range d {
					if !q.spend(1+len(out)) || !q.take(48) {
						return nil
					}
					if i := slices.IndexFunc(out, func(o field) bool { return o.k == f.k }); i >= 0 {
						out[i].v = f.v
						continue
					}
					out = append(out, f)
				}
			}
			return out
		}},
		"$year": date(time.Time.Year), "$month": date(func(t time.Time) int { return int(t.Month()) }), "$dayOfMonth": date(time.Time.Day), "$hour": date(time.Time.Hour), "$minute": date(time.Time.Minute),
		"$second": date(time.Time.Second), "$millisecond": date(func(t time.Time) int { return t.Nanosecond() / 1e6 }), "$dayOfWeek": date(func(t time.Time) int { return int(t.Weekday()) + 1 }), "$dayOfYear": date(time.Time.YearDay),
		"$week": date(func(t time.Time) int { return (t.YearDay() + 6 - int(t.Weekday())) / 7 }), "$isoWeek": date(func(t time.Time) int { _, w := t.ISOWeek(); return w }),
	}
}

// known finds what is wrong with an expression before there is a document to try it on.
func (q *search) known(x any, vars *scope, depth int) *doc {
	if depth > maxDepth || !q.spend(1) {
		return nil
	}
	switch v := x.(type) {
	case string:
		if name, ok := strings.CutPrefix(v, "$$"); ok {
			name, _, _ = strings.Cut(name, ".")
			if _, ok := vars.find(name); !ok && !strings.Contains(" ROOT CURRENT NOW REMOVE CLUSTER_TIME DESCEND PRUNE KEEP SEARCH_META USER_ROLES ", " "+name+" ") {
				e := failure(17276, "Location17276", "Use of undefined variable: "+name[:min(len(name), 256)])
				return &e
			}
		}
	case array:
		for _, x := range v {
			if e := q.known(x, vars, depth+1); e != nil {
				return e
			}
		}
	case doc:
		ops, ok := operators(v)
		if !ok {
			for _, f := range v {
				if e := q.known(f.v, vars, depth+1); e != nil {
					return e
				}
			}
			return nil
		}
		k, args := ops[0].k, ops[0].v
		if len(ops) > 1 {
			e := failure(16410, "Location16410", "FieldPath field names may not start with '$'. Consider using $getField or $setField.")
			return &e
		}
		if k == "$literal" || k == "$const" {
			return nil
		}
		f, listed := functions[k]
		if !listed && !strings.Contains(other+rare, " "+k+" ") {
			e := failure(168, "InvalidPipelineOperator", "Unrecognized expression '"+k[:min(len(k), 256)]+"'")
			return &e
		}
		l, isList := args.(array)
		n := len(l)
		if !isList {
			n = 1
		}
		if k == "$substr" {
			k = "$substrBytes"
		}
		if k == "$cond" {
			if d, isDoc := args.(doc); isDoc {
				for i, p := range []string{"if", "then", "else"} {
					if _, there := d.find(p); !there {
						e := failure(17080+i, fmt.Sprint("Location", 17080+i), "Missing '"+p+"' parameter to $cond")
						return &e
					}
				}
				n = 3
			}
			f, listed = operator{least: 3, most: 3}, true
		}
		if listed && (n < f.least || n > f.most) {
			code, wants := 16020, fmt.Sprintf("Expression %s takes exactly %d arguments. %d were passed in.", k, f.least, n)
			switch {
			case k == "$ifNull":
				code, wants = 1257300, fmt.Sprintf("$ifNull needs at least two arguments, had: %d", n)
			case k == "$setEquals":
				code, wants = 17045, fmt.Sprintf("$setEquals needs at least two arguments had: %d", n)
			case f.least != f.most:
				code, wants = 28667, fmt.Sprintf("Expression %s takes at least %d arguments, and at most %d, but %d were passed in.", k, f.least, f.most, n)
			}
			e := failure(code, fmt.Sprint("Location", code), wants)
			return &e
		}
		if e := q.arguments(k, args); e != nil {
			return e
		}
		if d, _ := args.(doc); strings.Contains(" $let $map $filter $reduce ", " "+k+" ") {
			in := vars
			l, _ := d.get("vars").(doc)
			for _, v := range l {
				in = &scope{in, v.k, nil}
			}
			for _, f := range d {
				if f.k != "in" && f.k != "cond" {
					if e := q.known(f.v, vars, depth+1); e != nil {
						return e
					}
				}
			}
			if k != "$let" {
				in = &scope{&scope{in, "value", nil}, cmp.Or(d.str("as"), "this"), nil}
			}
			vars, args = in, array{d.get("in"), d.get("cond")}
		}
		if e := q.known(args, vars, depth+1); e != nil || depth > 0 || !fixed(v) {
			return e
		}
		was := q.during
		q.during = "Failed to optimize pipeline"
		q.eval(nil, v, nil, 0)
		q.during = was
		return q.err
	}
	return nil
}

// arguments finds what is wrong with the arguments that have names.
func (q *search) arguments(k string, args any) *doc {
	bad := func(code int, name, msg string) *doc { e := failure(code, name, msg); return &e }
	const early = "Failed to optimize pipeline :: caused by :: "
	d, isDoc := args.(doc)
	switch k {
	case "$trim", "$ltrim", "$rtrim":
		if !isDoc {
			return bad(50696, "Location50696", k+" only supports an object as an argument, found "+typeName(args))
		}
	case "$map":
		for i, p := range []string{"input", "in"} {
			if _, ok := d.find(p); !ok {
				return bad(16880+2*i, fmt.Sprint("Location", 16880+2*i), "Missing '"+p+"' parameter to $map")
			}
		}
	case "$regexMatch", "$regexFind":
		if p, ok := d.get("regex").(string); ok && fixed(p) {
			if _, e := q.compile(p, d.str("options")); e != nil {
				_, why, _ := strings.Cut(e.str("errmsg"), ": ")
				return bad(51111, "Location51111", early+"Invalid Regex in "+k+": "+why)
			}
		}
	case "$dateAdd", "$dateSubtract", "$dateDiff", "$dateTrunc":
		if u, ok := d.get("unit").(string); ok && fixed(u) {
			was := q.during
			q.during = strings.TrimSuffix(early, " :: caused by :: ")
			q.unit(k, d)
			q.during = was
			return q.err
		}
	}
	return nil
}

func (d doc) find(k string) (any, bool) {
	i := slices.IndexFunc(d, func(f field) bool { return f.k == k })
	if i < 0 {
		return nil, false
	}
	return d[i].v, true
}

// stop is what a command ends with that meets a value it cannot do.
func (q *search) stop(code int, name, msg string) {
	if q.during != "" {
		msg = q.during + " :: caused by :: " + msg
	}
	q.fail(code, name, msg)
}

// fixed reports whether an expression is the same for every document, which a real server works out before it looks at any.
func fixed(x any) bool {
	switch v := x.(type) {
	case string:
		return !strings.HasPrefix(v, "$")
	case array:
		return !slices.ContainsFunc(v, func(x any) bool { return !fixed(x) })
	case doc:
		if ops, ok := operators(v); ok && (ops[0].k == "$literal" || ops[0].k == "$const") {
			return true
		}
		return !slices.ContainsFunc(v, func(f field) bool { return f.k == "$rand" || f.k == "$getField" || !fixed(f.v) })
	}
	return true
}

func (q *search) function(d doc, f field, vars *scope, depth int) any {
	at := func(x any, vars *scope) any { return q.eval(d, x, vars, depth+1) }
	o, _ := f.v.(doc)
	switch f.k {
	case "$literal", "$const":
		return f.v
	case "$cond":
		l, _ := f.v.(array)
		if o != nil {
			l = array{o.get("if"), o.get("then"), o.get("else")}
		}
		if len(l) != 3 {
			return nil
		}
		if truth(at(l[0], vars)) {
			return at(l[1], vars)
		}
		return at(l[2], vars)
	case "$switch":
		l, _ := o.get("branches").(array)
		for _, b := range l {
			if b, _ := b.(doc); truth(at(b.get("case"), vars)) {
				return at(b.get("then"), vars)
			}
		}
		if v, ok := o.find("default"); ok {
			return at(v, vars)
		}
		if fixed(f.v) {
			q.stop(40069, "Location40069", "Cannot execute a switch statement where all the cases evaluate to false without a default")
		}
		q.stop(40066, "Location40066", "$switch could not find a matching branch for an input, and no default was specified.")
		return nil
	case "$let":
		in := vars
		l, _ := o.get("vars").(doc)
		for _, v := range l {
			in = &scope{in, v.k, at(v.v, vars)}
		}
		return at(o.get("in"), in)
	case "$map", "$filter", "$reduce":
		v := at(o.get("input"), vars)
		l, ok := v.(array)
		if !ok {
			if some(v) != nil {
				code := map[string]int{"$map": 16883, "$filter": 28651, "$reduce": 40080}[f.k]
				why := "input to " + f.k + " must be an array not " + typeName(v)
				if f.k == "$reduce" {
					why = "$reduce requires that 'input' be an array, found: " + shown(v)
				}
				q.stop(code, fmt.Sprint("Location", code), why)
			}
			return nil
		}
		as := cmp.Or(o.str("as"), "this")
		out, so := array{}, at(o.get("initialValue"), vars)
		for _, x := range l {
			if q.left <= 0 || q.err != nil {
				return nil
			}
			in := &scope{vars, as, x}
			switch f.k {
			case "$reduce":
				so = at(o.get("in"), &scope{in, "value", so})
			case "$map":
				if q.take(16) {
					out = append(out, some(at(o.get("in"), in)))
				}
			default:
				if truth(at(o.get("cond"), in)) && q.take(16) {
					out = append(out, x)
				}
			}
		}
		if f.k == "$reduce" {
			return so
		}
		return out
	case "$convert":
		in := at(o.get("input"), vars)
		kind, _ := at(o.get("to"), vars).(string)
		if x, ok := o.find("onNull"); ok && some(in) == nil {
			return at(x, vars)
		}
		v, e := q.convert(in, kind)
		if e == "" {
			return v
		}
		if x, ok := o.find("onError"); ok {
			return at(x, vars)
		}
		q.stop(241, "ConversionFailure", e)
		return nil
	case "$rand":
		return rand.Float64() //nolint:gosec // $rand
	}
	if strings.Contains(other, " "+f.k+" ") {
		if f.k == "$getField" && o.get("field") == nil {
			o = doc{{"field", f.v}, {"input", "$$CURRENT"}}
		}
		a := make(doc, len(o))
		for i, p := range o {
			a[i] = field{p.k, p.v}
			if f.k != "$sortArray" || p.k != "sortBy" {
				a[i].v = at(p.v, vars)
			}
		}
		return q.withNames(f.k, a)
	}
	fn, ok := functions[f.k]
	if !ok {
		return nil
	}
	l, isList := f.v.(array)
	if !isList {
		l = array{f.v}
	}
	if !q.take(16 * len(l)) {
		return nil
	}
	a := make(array, len(l))
	for i := range l {
		a[i] = at(l[i], vars)
	}
	if len(a) < fn.least || len(a) > fn.most || q.err != nil || q.left <= 0 {
		return nil
	}
	return fn.do(q, f.k, a)
}

// withNames does the functions whose arguments have names.
func (q *search) withNames(name string, a doc) any {
	in := some(a.get("input"))
	text, isText := in.(string)
	switch name {
	case "$trim", "$ltrim", "$rtrim":
		if !isText {
			if in != nil {
				q.stop(50699, "Location50699", name+" requires its input to be a string, got "+shown(in)+" (of type "+typeName(in)+") instead.")
			}
			return nil
		}
		chars, ok := some(a.get("chars")).(string)
		if !ok {
			chars = "\x00 \t\n\v\f\r\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
		}
		if !q.spend(1 + len(text)/64*(1+len(chars)/8)) {
			return nil
		}
		if name != "$rtrim" {
			text = strings.TrimLeft(text, chars)
		}
		if name != "$ltrim" {
			text = strings.TrimRight(text, chars)
		}
		return text
	case "$replaceOne", "$replaceAll":
		from, ok1 := some(a.get("find")).(string)
		to, ok2 := some(a.get("replacement")).(string)
		for i, ok := range []bool{isText, ok1, ok2} {
			if k := []string{"input", "find", "replacement"}[i]; !ok {
				if v := some(a.get(k)); v != nil {
					q.stop(51746-i, fmt.Sprint("Location", 51746-i), name+" requires that '"+k+"' be a string, found: "+shown(v))
				}
				return nil
			}
		}
		n := 1
		if name == "$replaceAll" {
			n = strings.Count(text, from)
		}
		if !q.spend(1+len(text)/64) || !q.take(len(text)+n*len(to)) {
			return nil
		}
		return strings.Replace(text, from, to, n)
	case "$regexMatch", "$regexFind":
		p, _ := a.get("regex").(string)
		o := a.str("options")
		if r, ok := a.get("regex").(raw); ok && r.kind == 0x0b {
			l := strings.Split(string(r.b), "\x00")
			p, o = l[0], l[1]
		}
		re, e := q.compile(p, o)
		if e != nil {
			_, why, _ := strings.Cut(e.str("errmsg"), ": ")
			q.stop(51111, "Location51111", "Invalid Regex in "+name+": "+why)
		}
		if in != nil && !isText {
			q.stop(51104, "Location51104", name+" needs 'input' to be of type string")
		}
		if re == nil || !isText || !q.spend(1+len(text)*(1+len(p)/8)/16) {
			if name == "$regexMatch" {
				return false
			}
			return nil
		}
		text = rxsize.Within(re, text)
		if name == "$regexMatch" {
			return re.MatchString(text)
		}
		m := re.FindStringSubmatchIndex(text)
		if m == nil {
			return nil
		}
		groups := array{}
		for i := 2; i+1 < len(m); i += 2 {
			if m[i] < 0 {
				groups = append(groups, nil)
				continue
			}
			groups = append(groups, text[m[i]:m[i+1]])
		}
		return doc{{"match", text[m[0]:m[1]]}, {"idx", int32(utf8.RuneCountInString(text[:m[0]]))}, {"captures", groups}}
	case "$dateToString":
		if some(a.get("date")) == nil {
			return some(a.get("onNull"))
		}
		t, ok := q.date(a.get("date"))
		if !ok {
			return nil
		}
		f, ok := some(a.get("format")).(string)
		if !ok {
			return t.Format("2006-01-02T15:04:05.000Z")
		}
		return q.dated(t, f)
	case "$getField":
		k, _ := a.get("field").(string)
		if d, ok := in.(doc); ok {
			if v, ok := d.find(k); ok {
				return v
			}
		}
		return missing{}
	case "$sortArray":
		l, ok := q.list1(2942504, "The input argument to $sortArray must be an array, but was of type: ", in)
		if !ok || !q.take(16*len(l)) || !q.spend(len(l)*(4+len(l)/1024)) {
			return nil
		}
		l = slices.Clone(l)
		by, isDoc := a.get("sortBy").(doc)
		if !isDoc {
			n, _ := number(a.get("sortBy"))
			by = doc{{"", n}}
		}
		slices.SortStableFunc(l, func(x, y any) int {
			for _, f := range by {
				n, _ := number(f.v)
				if c := q.order(some(q.walk(x, f.k)), some(q.walk(y, f.k))); c != 0 {
					return c * int(math.Copysign(1, n))
				}
			}
			return 0
		})
		return l
	case "$zip":
		inputs, _ := a.get("inputs").(array)
		n := -1
		for _, v := range inputs {
			l, ok := v.(array)
			if !ok {
				if some(v) != nil {
					q.stop(34468, "Location34468", "$zip found a non-array expression in input: "+shown(v))
				}
				return nil
			}
			if long := a.get("useLongestLength") == true; n < 0 || long && len(l) > n || !long && len(l) < n {
				n = len(l)
			}
		}
		if n < 0 || !q.take(n*(24+16*len(inputs))) {
			return nil
		}
		out := make(array, n)
		for i := range out {
			row := make(array, len(inputs))
			for k, v := range inputs {
				row[k] = some(nth(v.(array), float64(i)))
			}
			out[i] = row
		}
		return out
	case "$dateAdd", "$dateSubtract":
		t, ok := q.date(a.get("startDate"))
		n, _ := number(a.get("amount"))
		if !ok || math.Abs(n) > 1e9 || !q.unit(name, a) {
			return nil
		}
		if name == "$dateSubtract" {
			n = -n
		}
		switch u := a.str("unit"); u {
		case "year":
			return t.AddDate(int(n), 0, 0)
		case "quarter":
			return t.AddDate(0, 3*int(n), 0)
		case "month":
			return t.AddDate(0, int(n), 0)
		default:
			return t.Add(time.Duration(min(max(n*float64(units[u]), -1<<62), 1<<62)))
		}
	case "$dateFromString":
		v, e := q.convert(a.get("dateString"), "date")
		if e != "" {
			q.stop(241, "ConversionFailure", e)
		}
		return v
	case "$dateTrunc":
		t, ok := q.date(a.get("date"))
		if !ok || !q.unit(name, a) {
			return nil
		}
		switch u := a.str("unit"); u {
		case "year":
			return time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
		case "quarter":
			return time.Date(t.Year(), (t.Month()-1)/3*3+1, 1, 0, 0, 0, 0, time.UTC)
		case "month":
			return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
		case "week":
			return t.Truncate(24*time.Hour).AddDate(0, 0, -int(t.Weekday()))
		default:
			return t.Truncate(units[u])
		}
	case "$dateDiff":
		for _, k := range []string{"startDate", "endDate"} {
			if v := a.get(k); some(v) != nil && rank(v) != rank(time.Time{}) && rank(v) != rank(oid{}) {
				q.stop(5166307, "Location5166307", "$dateDiff requires '"+k+"' to be a date, but got "+typeName(v))
				return nil
			}
		}
		from, ok1 := q.date(a.get("startDate"))
		to, ok2 := q.date(a.get("endDate"))
		if !ok1 || !ok2 || !q.unit(name, a) {
			return nil
		}
		months := (to.Year()-from.Year())*12 + int(to.Month()) - int(from.Month())
		switch u := a.str("unit"); u {
		case "year":
			return int64(to.Year() - from.Year())
		case "quarter":
			return int64((to.Year()*12+int(to.Month())-1)/3 - (from.Year()*12+int(from.Month())-1)/3)
		case "month":
			return int64(months)
		default:
			return int64(to.Truncate(units[u]).Sub(from.Truncate(units[u])) / units[u])
		}
	}
	return nil
}

func (q *search) unit(name string, a doc) bool {
	u := a.str("unit")
	if units[u] == 0 && u != "year" && u != "quarter" && u != "month" {
		q.stop(9, "FailedToParse", name+" parameter 'unit' value parsing failed :: caused by :: unknown time unit value: "+u[:min(len(u), 256)])
		return false
	}
	return true
}

var units = map[string]time.Duration{"week": 7 * 24 * time.Hour, "day": 24 * time.Hour, "hour": time.Hour, "minute": time.Minute, "second": time.Second, "millisecond": time.Millisecond}

// dated writes a date in the format of $dateToString.
func (q *search) dated(t time.Time, f string) any {
	if len(f) > 4096 {
		return nil
	}
	year, week := t.ISOWeek()
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			b.WriteByte(f[i])
			continue
		}
		if i++; i == len(f) {
			q.stop(18535, "Location18535", "Unmatched '%' at end of format string")
			return nil
		}
		switch f[i] {
		case 'Y':
			fmt.Fprintf(&b, "%04d", t.Year())
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'H':
			b.WriteString(t.Format("15"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 'L':
			fmt.Fprintf(&b, "%03d", t.Nanosecond()/1e6)
		case 'j':
			b.WriteString(t.Format("002"))
		case 'w':
			fmt.Fprint(&b, int(t.Weekday())+1)
		case 'u':
			fmt.Fprint(&b, (int(t.Weekday())+6)%7+1)
		case 'V':
			fmt.Fprintf(&b, "%02d", week)
		case 'G':
			fmt.Fprintf(&b, "%04d", year)
		case 'U':
			fmt.Fprintf(&b, "%02d", (t.YearDay()+6-int(t.Weekday()))/7)
		case 'z':
			b.WriteString("+0000")
		case 'Z':
			b.WriteString("0")
		case 'b':
			b.WriteString(t.Format("Jan"))
		case 'B':
			b.WriteString(t.Format("January"))
		case '%':
			b.WriteByte('%')
		default:
			q.stop(18536, "Location18536", "Invalid format character '%"+string(rune(f[i]))+"' in format string")
			return nil
		}
	}
	return b.String()
}

// truth is what a value is worth as a condition.
func truth(v any) bool {
	n, isNum := number(v)
	return some(v) != nil && v != false && (!isNum || n != 0)
}

func one(a array) any {
	if len(a) == 1 {
		return a[0]
	}
	return nil
}

// nth is a member of a list, from its end when n is negative.
func nth(l array, n float64) any {
	if n < 0 {
		n += float64(len(l))
	}
	if n < 0 || n >= float64(len(l)) || n != math.Trunc(n) {
		return missing{}
	}
	return l[int(n)]
}

// like gives a number the type of another one.
func like(n float64, as any) any {
	switch as.(type) {
	case int32, int:
		return int32(n)
	case int64:
		return int64(n)
	}
	return n
}

// sort is the order of two values where missing comes before null.
func (q *search) sort(a, b any) int {
	if a == (missing{}) || b == (missing{}) {
		x, y := 1, 1
		if a == (missing{}) {
			x = 0
		}
		if b == (missing{}) {
			y = 0
		}
		return x - y
	}
	return q.order(a, b)
}

func (q *search) has(l array, v any) bool {
	return q.spend(len(l)) && slices.ContainsFunc(l, func(x any) bool { return q.sort(x, v) == 0 })
}

// numeric is a number, or nothing for null.
func (q *search) numeric(name string, code int, v any) (float64, bool) {
	n, ok := number(v)
	if !ok && some(v) != nil {
		q.stop(code, fmt.Sprint("Location", code), name+" only supports numeric types, not "+typeName(v))
	}
	return n, ok
}

// list1 is a list, or nothing for null. msg is what a real server says of anything else.
func (q *search) list1(code int, msg string, v any) (array, bool) {
	l, ok := v.(array)
	if !ok && some(v) != nil {
		q.stop(code, fmt.Sprint("Location", code), msg+typeName(v))
	}
	return l, ok
}

func (q *search) date(v any) (time.Time, bool) {
	switch v := v.(type) {
	case time.Time:
		return v.UTC(), true
	case oid:
		return time.Unix(int64(uint32(v[0])<<24|uint32(v[1])<<16|uint32(v[2])<<8|uint32(v[3])), 0).UTC(), true
	}
	if some(v) != nil {
		q.stop(16006, "Location16006", "can't convert from BSON type "+typeName(v)+" to Date")
	}
	return time.Time{}, false
}

func (q *search) arithmetic(name string, a array) any {
	var sum float64
	var day *time.Time
	for i, v := range a {
		if some(v) == nil {
			return nil
		}
		m, ok := number(v)
		if t, isDate := v.(time.Time); isDate && (name == "$add" || name == "$subtract") {
			switch m, ok = float64(t.UnixMilli()), true; {
			case day != nil && name == "$subtract":
				return int64(sum - m)
			case day != nil:
				q.stop(16612, "Location16612", "only one date allowed in an $add expression")
				return nil
			case i > 0 && name == "$subtract":
				ok = false
			default:
				day = &t
			}
		}
		if !ok {
			switch name {
			case "$add":
				q.stop(14, "TypeMismatch", "$add only supports numeric or date types, not "+typeName(v))
			case "$multiply":
				q.stop(14, "TypeMismatch", "$multiply only supports numeric types, not "+typeName(v))
			case "$mod":
				q.stop(16611, "Location16611", "$mod only supports numeric types, not "+typeName(a[0])+" and "+typeName(a[1]))
			case "$subtract", "$divide":
				kind := "can't $subtract " + typeName(a[1]) + " from " + typeName(a[0])
				if name == "$divide" {
					kind = "$divide only supports numeric types, not " + typeName(a[0]) + " and " + typeName(a[1])
				}
				q.stop(14, "TypeMismatch", kind)
			case "$log":
				q.stop(28756+i, fmt.Sprint("Location", 28756+i), "$log's "+[]string{"argument", "base"}[i]+" must be numeric, not "+typeName(v))
			default:
				q.stop(28762+i, fmt.Sprint("Location", 28762+i), "$pow's "+[]string{"base", "exponent"}[i]+" must be numeric, not "+typeName(v))
			}
			return nil
		}
		switch {
		case i == 0:
			sum = m
		case name == "$add":
			sum += m
		case name == "$multiply":
			sum *= m
		case name == "$subtract":
			sum -= m
		case name == "$pow":
			sum = math.Pow(sum, m)
		case name == "$log":
			return math.Log(sum) / math.Log(m)
		case m == 0:
			q.stop(2, "BadValue", "can't "+name+" by zero")
			return nil
		case name == "$divide":
			return sum / m
		default:
			sum = math.Mod(sum, m)
		}
	}
	if day != nil {
		return time.UnixMilli(int64(sum)).UTC()
	}
	return arith(sum, a...)
}

func (q *search) concat(_ string, a array) any {
	n := 0
	for _, v := range a {
		s, ok := v.(string)
		if !ok {
			if some(v) != nil {
				q.stop(16702, "Location16702", "$concat only supports strings, not "+typeName(v))
			}
			return nil
		}
		n += min(len(s), maxDocument)
	}
	if !q.take(n) {
		return nil
	}
	var b strings.Builder
	for _, v := range a {
		b.WriteString(v.(string))
	}
	return b.String()
}

// cased changes the case of ASCII letters, and of those only.
func (q *search) cased(name string, a array) any {
	s, ok := q.text(a[0])
	if !ok || !q.spend(1+len(s)/64) || !q.take(len(s)) {
		return ""
	}
	b := []byte(s)
	for i, c := range b {
		if name == "$toUpper" && 'a' <= c && c <= 'z' || name == "$toLower" && 'A' <= c && c <= 'Z' {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// text is a value as the functions of strings take it.
func (q *search) text(v any) (string, bool) {
	switch v := some(v).(type) {
	case nil:
		return "", true
	case string:
		return v, true
	case float64, int32, int64, int, time.Time:
		s, _ := q.convert(v, "string")
		t, _ := s.(string)
		return t, true
	}
	q.stop(16007, "Location16007", "can't convert from BSON type "+typeName(v)+" to String")
	return "", false
}

func (q *search) length(name string, a array) any {
	s, ok := a[0].(string)
	if !ok {
		code := 34471
		if name == "$strLenBytes" {
			code = 34473
		}
		q.stop(code, fmt.Sprint("Location", code), name+" requires a string argument, found: "+typeName(a[0]))
		return nil
	}
	if name == "$strLenBytes" {
		return int32(len(s))
	}
	q.spend(1 + len(s)/64)
	return int32(utf8.RuneCountInString(s))
}

func (q *search) substring(name string, a array) any {
	s, ok := q.text(a[0])
	from, _ := number(a[1])
	n, _ := number(a[2])
	if !ok || !q.spend(1+len(s)/64) {
		return nil
	}
	if name == "$substrCP" {
		if n < 0 {
			q.stop(34454, "Location34454", "$substrCP: length must be a nonnegative integer.")
			return nil
		}
		for i := range s {
			if from < 1 {
				s = s[i:]
				break
			}
			from--
		}
		if from >= 1 {
			return ""
		}
		for i := range s {
			if n < 1 {
				return s[:i]
			}
			n--
		}
		return s
	}
	if from = max(from, 0); from >= float64(len(s)) {
		return ""
	}
	if s = s[int(from):]; !utf8.RuneStart(s[0]) {
		q.stop(28656, "Location28656", "$substrBytes:  Invalid range, starting index is a UTF-8 continuation byte.")
		return nil
	}
	if n >= 0 && n < float64(len(s)) {
		if !utf8.RuneStart(s[int(n)]) {
			q.stop(28657, "Location28657", "$substrBytes:  Invalid range, ending index is in the middle of a UTF-8 character.")
			return nil
		}
		s = s[:int(n)]
	}
	return s
}

func (q *search) split(_ string, a array) any {
	if some(a[0]) == nil || some(a[1]) == nil {
		return nil
	}
	s, ok1 := a[0].(string)
	by, ok2 := a[1].(string)
	switch {
	case !ok1:
		q.stop(40085, "Location40085", "$split requires an expression that evaluates to a string as a first argument, found: "+typeName(a[0]))
		return nil
	case !ok2:
		q.stop(40086, "Location40086", "$split requires an expression that evaluates to a string as a second argument, found: "+typeName(a[1]))
		return nil
	case by == "":
		q.stop(40087, "Location40087", "$split requires a non-empty separator")
		return nil
	}
	if !q.spend(1+len(s)/64) || !q.take(32*(1+strings.Count(s, by))) {
		return nil
	}
	out := array{}
	for p := range strings.SplitSeq(s, by) {
		out = append(out, p)
	}
	return out
}

// index is the place of something in a string or a list.
func (q *search) index(name string, a array) any {
	if some(a[0]) == nil {
		return nil
	}
	if name == "$indexOfArray" {
		l, ok := a[0].(array)
		if !ok {
			q.stop(40090, "Location40090", "$indexOfArray requires an array as a first argument, found: "+typeName(a[0]))
		}
		q.spend(len(l))
		return int32(slices.IndexFunc(l, func(v any) bool { return q.sort(v, a[1]) == 0 }))
	}
	s, ok := a[0].(string)
	if !ok {
		q.stop(40093, "Location40093", "$indexOfCP requires a string as the first argument, found: "+typeName(a[0]))
	}
	sub, ok := a[1].(string)
	if !ok {
		q.stop(40094, "Location40094", "$indexOfCP requires a string as the second argument, found: "+typeName(a[1]))
	}
	q.spend(1 + len(s)/64)
	i := strings.Index(s, sub)
	if i < 0 {
		return int32(-1)
	}
	return int32(utf8.RuneCountInString(s[:i]))
}

func (q *search) slice(_ string, a array) any {
	l, ok := q.list1(28724, "First argument to $slice must be an array, but is of type: ", a[0])
	n, _ := number(a[len(a)-1])
	if !ok {
		return nil
	}
	if len(a) == 2 && n < 0 {
		return l[int(max(0, float64(len(l))+n)):]
	}
	if len(a) == 3 {
		at, _ := number(a[1])
		if at < 0 {
			at = max(0, at+float64(len(l)))
		}
		l = l[int(min(at, float64(len(l)))):]
	}
	return l[:int(min(max(n, 0), float64(len(l))))]
}

func (q *search) numbers(_ string, a array) any {
	if _, ok := number(a[0]); !ok {
		q.stop(34443, "Location34443", "$range requires a numeric starting value, found value of type: "+typeName(a[0]))
		return nil
	}
	from, _ := number(a[0])
	to, _ := number(a[1])
	step := 1.0
	if len(a) == 3 {
		step, _ = number(a[2])
	}
	if step = math.Trunc(step); step == 0 {
		q.stop(34449, "Location34449", "$range requires a non-zero step value")
		return nil
	}
	n := math.Ceil((to - from) / step)
	if !(n > 0) {
		return array{}
	}
	if need := 16*n + 40; need > 100<<20 {
		q.stop(146, "ExceededMemoryLimit", fmt.Sprintf("$range would use too much memory (%.0f bytes) and cannot spill to disk. Memory limit: 104857600 bytes", need))
		return nil
	}
	if !q.take(16*int(n)) || !q.spend(int(n)) {
		return nil
	}
	out := make(array, int(n))
	for i := range out {
		out[i] = int32(from + float64(i)*step)
	}
	return out
}

func (q *search) sets(name string, a array) any {
	var l []array
	for _, v := range a {
		s, ok := v.(array)
		if !ok {
			if some(v) != nil {
				q.stop(17043, "Location17043", "All operands of "+name+" must be arrays. One argument is of type: "+typeName(v))
			}
			return nil
		}
		l = append(l, s)
	}
	if len(l) == 0 {
		return array{}
	}
	all := func(from, in array) bool {
		return !slices.ContainsFunc(from, func(v any) bool { return !q.has(in, v) })
	}
	switch name {
	case "$setIsSubset":
		return all(l[0], l[1])
	case "$setEquals":
		return !slices.ContainsFunc(l[1:], func(s array) bool { return !all(l[0], s) || !all(s, l[0]) })
	}
	var from array
	for i, s := range l {
		if (i == 0 || name == "$setUnion") && q.take(16*len(s)) {
			from = append(from, s...)
		}
	}
	out := array{}
	for _, v := range from {
		keep := !q.has(out, v)
		for _, s := range l[1:] {
			keep = keep && (name == "$setUnion" || q.has(s, v) == (name == "$setIntersection"))
		}
		if keep && q.take(16) {
			out = append(out, v)
		}
	}
	if q.spend(len(out)*20) && name != "$setDifference" {
		slices.SortStableFunc(out, q.order)
	}
	return out
}

// convert makes one type of another. The second result is why it cannot.
func (q *search) convert(v any, kind string) (any, string) {
	n, isNum := number(v)
	s, isText := v.(string)
	t, isDate := v.(time.Time)
	no := "Unsupported conversion from " + typeName(v) + " to " + kind + " in $convert with no onError value"
	bad := func(why string) (any, string) {
		what := "number"
		if kind == "objectId" {
			what = kind
		}
		return nil, "Failed to parse " + what + " '" + s[:min(len(s), 256)] + "' in $convert with no onError value: " + why
	}
	if some(v) == nil {
		return nil, ""
	}
	switch kind {
	case "string":
		switch v := v.(type) {
		case string:
			return v, ""
		case float64:
			return doubles(v), ""
		case int32, int64, int, bool:
			return fmt.Sprint(v), ""
		case oid:
			return hex.EncodeToString(v[:]), ""
		case time.Time:
			return v.UTC().Format("2006-01-02T15:04:05.000Z"), ""
		}
	case "int", "long", "double":
		switch {
		case v == true:
			n, isNum = 1, true
		case v == false:
			isNum = true
		case isDate && kind != "int":
			n, isNum = float64(t.UnixMilli()), true
		case isText && kind == "double":
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return bad(whole(s))
			}
			return f, ""
		case isText:
			i, err := strconv.ParseInt(s, 10, bits[kind])
			if errors.Is(err, strconv.ErrRange) {
				return bad("Overflow")
			}
			if err != nil {
				return bad("Did not consume whole string.")
			}
			if kind == "int" {
				return int32(i), ""
			}
			return i, ""
		}
		most := 1 << 31
		if kind == "long" {
			most = 1 << 62
		}
		switch {
		case !isNum:
		case kind == "double":
			return n, ""
		case math.IsNaN(n) || math.Abs(n) >= float64(most):
			return nil, "Conversion would overflow target type in $convert with no onError value: " + strconv.FormatFloat(n, 'g', 6, 64)
		case kind == "int":
			return int32(n), ""
		default:
			return int64(n), ""
		}
	case "bool":
		return truth(v), ""
	case "date":
		switch v := v.(type) {
		case time.Time:
			return v, ""
		case oid:
			t, _ := q.date(v)
			return t, ""
		case int64, float64:
			return time.UnixMilli(int64(n)).UTC(), ""
		case string:
			for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
				if t, err := time.Parse(f, v[:min(len(v), 64)]); err == nil && len(v) <= 64 { // the error has a copy of it
					return t.UTC(), ""
				}
			}
			return nil, "Error parsing date string '" + s[:min(len(s), 256)] + "'; 0: passing a time zone identifier as part of the string is not allowed '" + s[:min(len(s), 1)] + "'" // as it is for letters
		}
	case "objectId":
		switch v := v.(type) {
		case oid:
			return v, ""
		case string:
			if len(v) != 24 {
				return bad(fmt.Sprintf("Invalid string length for parsing to OID, expected 24 but found %d", len(v)))
			}
			var o oid
			if _, err := hex.Decode(o[:], []byte(v)); err != nil {
				at := strings.IndexFunc(v, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) })
				return bad("Invalid character found in hex string: " + v[at:at+1])
			}
			return o, ""
		}
	}
	return nil, no
}

var bits = map[string]int{"int": 32, "long": 64}

// whole is why a text is no number.
func whole(s string) string {
	if s == "" || !strings.ContainsAny(s[:1], "0123456789+-.") {
		return "Did not consume any digits"
	}
	return "Did not consume whole string."
}

// doubles writes a double as $toString does.
func doubles(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 0):
		return strings.TrimPrefix(strconv.FormatFloat(f, 'g', -1, 64)+"inity", "+")
	}
	return strconv.FormatFloat(f, 'g', max(-1, digits(f)), 64)
}

func digits(f float64) int {
	if f == math.Trunc(f) && math.Abs(f) < 1e17 {
		return len(strconv.FormatFloat(math.Abs(f), 'f', 0, 64))
	}
	return -1
}
