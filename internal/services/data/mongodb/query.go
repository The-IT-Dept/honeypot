package mongodb

import (
	"bytes"
	"cmp"
	"errors"
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
)

// lookup finds what a dotted path means in v. A step into a list goes to each of its members, unless it is a number.
func lookup(v any, path string) (out []any) {
	if path == "" {
		return []any{v}
	}
	step, rest, _ := strings.Cut(path, ".")
	switch v := v.(type) {
	case doc:
		if i := slices.IndexFunc(v, func(f field) bool { return f.k == step }); i >= 0 {
			return lookup(v[i].v, rest)
		}
	case array:
		if i, err := strconv.Atoi(step); err == nil && i >= 0 && i < len(v) {
			return lookup(v[i], rest)
		}
		for _, x := range v {
			if _, ok := x.(doc); ok && len(out) < 10_000 {
				out = append(out, lookup(x, path)...)
			}
		}
	}
	return out
}

// value is the first thing at a path, or nil.
func value(v any, path string) any {
	if l := lookup(v, path); len(l) > 0 {
		return l[0]
	}
	return nil
}

// rank is the order of the types.
func rank(v any) int {
	switch v := v.(type) {
	case nil:
		return 1
	case float64, int32, int64, int:
		return 2
	case string:
		return 3
	case doc:
		return 4
	case array:
		return 5
	case []byte:
		return 6
	case oid:
		return 7
	case bool:
		return 8
	case time.Time:
		return 9
	case raw:
		return 10 + int(v.kind)
	}
	return 0
}

func order(a, b any) int {
	if c := cmp.Compare(rank(a), rank(b)); c != 0 {
		return c
	}
	switch a := a.(type) {
	case string:
		return strings.Compare(a, b.(string))
	case bool:
		return cmp.Compare(strconv.FormatBool(a), strconv.FormatBool(b.(bool)))
	case time.Time:
		return a.Compare(b.(time.Time))
	case nil:
		return 0
	}
	if x, ok := number(a); ok {
		y, _ := number(b)
		return cmp.Compare(x, y)
	}
	return bytes.Compare(put(nil, "", a), put(nil, "", b))
}

// budget is how much work one command may do on documents.
const budget = 5_000_000

// search is one command's look through a collection.
type search struct {
	left int
	res  map[string]*regexp.Regexp
	nap  float64 // what $where asked to sleep, in ms
	err  *doc    // why an update cannot be done
}

func newSearch() *search { return &search{left: budget, res: map[string]*regexp.Regexp{}} }

// spend pays for some work, and reports whether there was enough left.
func (q *search) spend(n int) bool { q.left -= n; return q.left > 0 }

// matches tests a document against a filter.
func (q *search) matches(d doc, filter doc, depth int) bool {
	for _, f := range filter {
		if depth > 20 || !q.spend(1+len(d)) {
			return false
		}
		switch f.k {
		case "$and", "$or", "$nor":
			l, _ := f.v.(array)
			n := 0
			for _, x := range l {
				if sub, _ := x.(doc); q.matches(d, sub, depth+1) {
					n++
				}
			}
			if f.k == "$and" && n < len(l) || f.k == "$or" && n == 0 || f.k == "$nor" && n > 0 {
				return false
			}
		case "$where":
			if !q.where(d, f.v) {
				return false
			}
		case "$expr":
			v := q.expr(d, f.v, 0)
			if n, ok := number(v); v == nil || v == false || ok && n == 0 {
				return false
			}
		case "$alwaysFalse":
			return false
		case "$comment", "$text", "$jsonSchema", "$alwaysTrue", "$sampleRate":
		default:
			if !q.field(lookup(d, f.k), f.v, depth) {
				return false
			}
		}
	}
	return true
}

func operators(v any) (doc, bool) {
	o, ok := v.(doc)
	return o, ok && len(o) > 0 && strings.HasPrefix(o[0].k, "$")
}

func bad(msg string) *doc { e := failure(2, "BadValue", msg); return &e }

const comparisons = " $eq $ne $gt $gte $lt $lte $in $nin $exists $not $regex $options $all $size $elemMatch $mod $type $comment $geoWithin $geoIntersects $near $nearSphere $maxDistance $minDistance $bitsAllSet $bitsAnySet $bitsAllClear $bitsAnyClear "

// check finds what the server would refuse in a filter, also when there is nothing to filter.
func (q *search) check(filter doc, depth int) *doc {
	for _, f := range filter {
		if depth > maxDepth {
			return bad("Exceeded depth limit of 200")
		}
		switch f.k {
		case "$and", "$or", "$nor":
			l, _ := f.v.(array)
			if len(l) == 0 {
				return bad("$and/$or/$nor must be a nonempty array")
			}
			for _, x := range l {
				sub, ok := x.(doc)
				if !ok {
					return bad("$or/$and/$nor entries need to be full objects")
				}
				if e := q.check(sub, depth+1); e != nil {
					return e
				}
			}
		case "$where", "$comment", "$expr", "$text", "$jsonSchema", "$alwaysTrue", "$alwaysFalse", "$sampleRate":
		default:
			if strings.HasPrefix(f.k, "$") {
				return bad("unknown top level operator: " + f.k + ". If you have a field name that starts with a '$' symbol, consider using $getField or $setField.")
			}
			if e := q.checkField(f.v, depth); e != nil {
				return e
			}
		}
	}
	return nil
}

func (q *search) checkField(v any, depth int) *doc {
	if r, ok := v.(raw); ok && r.kind == 0x0b {
		p := strings.Split(string(r.b), "\x00")
		_, e := q.compile(p[0], p[1])
		return e
	}
	ops, ok := operators(v)
	if !ok || depth > maxDepth {
		return nil
	}
	for _, o := range ops {
		switch o.k {
		case "$in", "$nin", "$all":
			if rank(o.v) != 5 {
				return bad(o.k + " needs an array")
			}
		case "$regex":
			if p, ok := o.v.(string); ok {
				if _, e := q.compile(p, ops.str("$options")); e != nil {
					return e
				}
			}
		case "$not":
			if e := q.checkField(o.v, depth+1); e != nil {
				return e
			}
		default:
			if !strings.Contains(comparisons, " "+o.k+" ") {
				return bad("unknown operator: " + o.k)
			}
		}
	}
	return nil
}

func (q *search) field(have []any, want any, depth int) bool {
	ops, ok := operators(want)
	if !ok {
		return q.is(have, want)
	}
	for _, o := range ops {
		if !q.operator(have, o, ops, depth) {
			return false
		}
	}
	return true
}

// is reports whether one of the values, or a member of one that is a list, is what is wanted.
func (q *search) is(have []any, want any) bool {
	if r, ok := want.(raw); ok && r.kind == 0x0b {
		p := strings.Split(string(r.b), "\x00")
		return q.regex(have, p[0], p[1])
	}
	if want == nil && len(have) == 0 {
		return true
	}
	return q.any(have, func(v any) bool { return order(v, want) == 0 })
}

func (q *search) any(have []any, ok func(any) bool) bool {
	for _, v := range have {
		if ok(v) {
			return true
		}
		l, _ := v.(array)
		if q.spend(len(l)) && slices.ContainsFunc(l, ok) {
			return true
		}
	}
	return false
}

var perl = map[syntax.ErrorCode]string{syntax.ErrMissingParen: "missing closing parenthesis", syntax.ErrUnexpectedParen: "unmatched closing parenthesis", syntax.ErrMissingBracket: "missing terminating ] for character class",
	syntax.ErrMissingRepeatArgument: "quantifier does not follow a repeatable item", syntax.ErrTrailingBackslash: "\\ at end of pattern", syntax.ErrInvalidCharRange: "range out of order in character class"}

// compile returns nil for a pattern that a real server takes and this one cannot do.
func (q *search) compile(p, options string) (*regexp.Regexp, *doc) {
	k := options + "/" + p
	re, ok := q.res[k]
	if ok || len(p) > 1024 {
		return re, nil
	}
	flags := ""
	for _, c := range options {
		if strings.ContainsRune("ims", c) {
			flags += string(c)
		}
	}
	if flags != "" {
		flags = "(?" + flags + ")"
	}
	re, err := regexp.Compile(flags + p)
	q.res[k] = re
	if e := (*syntax.Error)(nil); errors.As(err, &e) && perl[e.Code] != "" {
		f := failure(51091, "Location51091", "Regular expression is invalid: "+perl[e.Code])
		return nil, &f
	}
	return re, nil
}

func (q *search) regex(have []any, p, options string) bool {
	re, _ := q.compile(p, options)
	return re != nil && q.any(have, func(v any) bool {
		s, ok := v.(string)
		return ok && q.spend(1+len(s)*(1+len(p)/8)/16) && re.MatchString(s)
	})
}

func (q *search) operator(have []any, o field, all doc, depth int) bool {
	list, _ := o.v.(array)
	in := func() bool { return slices.ContainsFunc(list, func(w any) bool { return q.is(have, w) }) }
	than := func(ok func(int) bool) bool {
		return q.any(have, func(v any) bool { return rank(v) == rank(o.v) && ok(order(v, o.v)) })
	}
	switch o.k {
	case "$eq":
		return q.is(have, o.v)
	case "$ne":
		return !q.is(have, o.v)
	case "$gt":
		return than(func(c int) bool { return c > 0 })
	case "$gte":
		return than(func(c int) bool { return c >= 0 })
	case "$lt":
		return than(func(c int) bool { return c < 0 })
	case "$lte":
		return than(func(c int) bool { return c <= 0 })
	case "$in":
		return in()
	case "$nin":
		return !in()
	case "$exists":
		n, num := number(o.v)
		return (len(have) > 0) == (o.v == true || num && n != 0)
	case "$not":
		return !q.field(have, o.v, depth+1)
	case "$regex":
		p, _ := o.v.(string)
		opt := all.str("$options")
		if r, ok := o.v.(raw); ok && r.kind == 0x0b {
			f := strings.Split(string(r.b), "\x00")
			p, opt = f[0], opt+f[1]
		}
		return q.regex(have, p, opt)
	case "$all":
		return !slices.ContainsFunc(list, func(w any) bool { return !q.is(have, w) })
	case "$size":
		n, _ := number(o.v)
		return slices.ContainsFunc(have, func(v any) bool { l, ok := v.(array); return ok && float64(len(l)) == n })
	case "$elemMatch":
		f, _ := o.v.(doc)
		return depth < 20 && slices.ContainsFunc(have, func(v any) bool {
			l, _ := v.(array)
			return slices.ContainsFunc(l, func(x any) bool {
				if d, ok := x.(doc); ok {
					return q.matches(d, f, depth+1)
				}
				return q.field([]any{x}, f, depth+1)
			})
		})
	case "$mod":
		if len(list) == 2 {
			by, _ := number(list[0])
			rest, _ := number(list[1])
			return q.any(have, func(v any) bool { n, ok := number(v); return ok && by != 0 && math.Mod(math.Trunc(n), by) == rest })
		}
		return false
	case "$type":
		return q.any(have, func(v any) bool {
			n, _ := number(o.v)
			return o.v == typeName(v) || o.v == "number" && rank(v) == 2 || n != 0 && len(put(nil, "", v)) > 0 && float64(put(nil, "", v)[0]) == n
		})
	}
	return true
}

func typeName(v any) string {
	switch v.(type) {
	case float64:
		return "double"
	case string:
		return "string"
	case doc:
		return "object"
	case array:
		return "array"
	case []byte:
		return "binData"
	case oid:
		return "objectId"
	case bool:
		return "bool"
	case time.Time:
		return "date"
	case int32:
		return "int"
	case int64:
		return "long"
	}
	return "null"
}

var (
	jsSleep = regexp.MustCompile(`sleep\((\d+)\)`)
	jsField = regexp.MustCompile(`^(?:this|obj)\.([\w.]+)\s*(===?|!==?|>=?|<=?)\s*(?:'([^']*)'|"([^"]*)"|(-?\d+(?:\.\d+)?))$`)
	jsTrue  = regexp.MustCompile(`^(?:true|1|'?(\w+)'?\s*===?\s*'?(\w+)'?)$`)
)

// where answers the JavaScript that those who look for injection send, without running any: something that is always
// true, a wait, and one comparison. Anything else is not true.
func (q *search) where(d doc, v any) bool {
	js, _ := v.(string)
	if r, ok := v.(raw); ok {
		js = string(r.b)
	}
	js = js[:min(len(js), 4096)]
	if m := jsSleep.FindStringSubmatch(js); m != nil {
		ms, _ := strconv.ParseFloat(m[1], 64)
		q.nap += ms
	}
	if _, in, ok := strings.Cut(js, "{"); ok && strings.Contains(js, "function") {
		js = in[:max(0, strings.LastIndexByte(in, '}'))]
	}
	parts := strings.FieldsFunc(js, func(r rune) bool { return r == ';' })
	if len(parts) == 0 {
		return false
	}
	some := false
	for either := range strings.SplitSeq(strings.TrimPrefix(strings.TrimSpace(parts[len(parts)-1]), "return "), "||") {
		e := strings.Trim(strings.TrimSpace(either), "()")
		if m := jsTrue.FindStringSubmatch(e); m != nil {
			some = some || m[1] == m[2]
			continue
		}
		m := jsField.FindStringSubmatch(e)
		if m == nil {
			continue
		}
		var want any = m[3] + m[4]
		if m[5] != "" {
			want, _ = strconv.ParseFloat(m[5], 64)
		}
		have := value(d, m[1])
		c := order(have, want)
		switch m[2][0] {
		case '=':
			some = some || c == 0
		case '!':
			some = some || c != 0
		case '>':
			some = some || rank(have) == rank(want) && (c > 0 || c == 0 && len(m[2]) == 2)
		case '<':
			some = some || rank(have) == rank(want) && (c < 0 || c == 0 && len(m[2]) == 2)
		}
	}
	return some
}

// arrange sorts by the fields of a specification such as {a: 1, b: -1}.
func (q *search) arrange(l []doc, by doc) []doc {
	if len(by) == 0 || !q.spend(len(l)*len(by)*(4+len(l)/1024)) {
		return l
	}
	l = slices.Clone(l)
	slices.SortStableFunc(l, func(a, b doc) int {
		for _, f := range by {
			if n, ok := number(f.v); ok {
				if c := order(value(a, f.k), value(b, f.k)); c != 0 {
					return c * int(math.Copysign(1, n))
				}
			}
		}
		return 0
	})
	return l
}

// plan is a projection in the form that prune takes.
type plan struct {
	tree doc // of the fields named
	only bool
	made doc // fields to be worked out
}

func parsePlan(spec doc) (plan, *doc) {
	var p plan
	kind := 0
	for _, f := range spec {
		n, num := number(f.v)
		ops, isOp := operators(f.v)
		switch {
		case isOp && (ops[0].k == "$slice" || ops[0].k == "$meta"):
			continue
		case isOp && ops[0].k == "$elemMatch", f.v == true, num && n != 0:
			p.tree = set(p.tree, f.k, true)
		case f.v == false, num:
			if p.tree = set(p.tree, f.k, false); f.k == "_id" {
				continue
			}
			if kind == 1 {
				e := failure(31254, "Location31254", "Cannot do exclusion on field "+f.k+" in inclusion projection")
				return p, &e
			}
			kind = 2
			continue
		default:
			p.made = append(p.made, f)
		}
		if kind == 2 && f.k != "_id" {
			e := failure(31253, "Location31253", "Cannot do inclusion on field "+f.k+" in exclusion projection")
			return p, &e
		}
		if f.k != "_id" || len(spec) == 1 {
			kind = 1
		}
	}
	p.only = kind == 1
	if p.only && p.tree.get("_id") == nil {
		p.tree = append(p.tree, field{"_id", true})
	}
	return p, nil
}

func (q *search) project(d doc, p plan) doc {
	if len(p.tree) == 0 && len(p.made) == 0 {
		return d
	}
	out, _ := prune(d, p.tree, p.only).(doc)
	for _, f := range p.made {
		out = set(out, f.k, q.expr(d, f.v, 0))
	}
	return out
}

// prune keeps of v what the tree names, or all but that.
func prune(v any, tree doc, only bool) any {
	switch v := v.(type) {
	case doc:
		out := doc{}
		for _, f := range v {
			switch t := tree.get(f.k).(type) {
			case doc:
				if r := rank(f.v); r == 4 || r == 5 {
					out = append(out, field{f.k, prune(f.v, t, only)})
				} else if !only {
					out = append(out, f)
				}
			case bool:
				if t {
					out = append(out, f)
				}
			default:
				if !only {
					out = append(out, f)
				}
			}
		}
		return out
	case array:
		out := array{}
		for _, x := range v {
			if r := rank(x); r == 4 || r == 5 {
				out = append(out, prune(x, tree, only))
			} else if !only {
				out = append(out, x)
			}
		}
		return out
	}
	return v
}

// expr works out an expression of an aggregation. Of the functions it knows those that tools use.
func (q *search) expr(d doc, x any, depth int) any {
	if depth > 20 || !q.spend(2) {
		return nil
	}
	switch v := x.(type) {
	case string:
		if v == "$$ROOT" || v == "$$CURRENT" {
			return d
		}
		if p, ok := strings.CutPrefix(v, "$"); ok {
			return value(d, p)
		}
		return v
	case doc:
		if ops, ok := operators(v); ok {
			return q.function(d, ops[0], depth)
		}
		out := make(doc, len(v))
		for i, f := range v {
			out[i] = field{f.k, q.expr(d, f.v, depth+1)}
		}
		return out
	}
	return x
}

func (q *search) function(d doc, f field, depth int) any {
	l, ok := f.v.(array)
	if !ok {
		l = array{f.v}
	}
	a := make(array, len(l))
	for i := range l {
		a[i] = q.expr(d, l[i], depth+1)
	}
	first := any(nil)
	if len(a) > 0 {
		first = a[0]
	}
	switch f.k {
	case "$literal":
		return f.v
	case "$size":
		n, _ := first.(array)
		return int32(len(n))
	case "$type":
		return typeName(first)
	case "$ifNull":
		for _, v := range a {
			if v != nil {
				return v
			}
		}
	case "$add", "$multiply", "$subtract", "$divide":
		var n float64
		for i, v := range a {
			switch m, _ := number(v); {
			case i == 0:
				n = m
			case f.k == "$add":
				n += m
			case f.k == "$multiply":
				n *= m
			case f.k == "$subtract":
				n -= m
			case m != 0:
				n /= m
			}
		}
		return arith(n, a...)
	case "$concat":
		var b strings.Builder
		for _, v := range a {
			s, ok := v.(string)
			if !ok || !q.spend(len(s)) || b.Len() > 1<<20 {
				return nil
			}
			b.WriteString(s)
		}
		return b.String()
	case "$toString":
		if s, ok := first.(string); ok {
			return s
		}
		var b strings.Builder
		show(&b, first, 4096)
		return b.String()
	case "$eq", "$ne", "$gt", "$lt", "$gte", "$lte":
		if len(a) == 2 {
			c := order(a[0], a[1])
			return map[string]bool{"$eq": c == 0, "$ne": c != 0, "$gt": c > 0, "$lt": c < 0, "$gte": c >= 0, "$lte": c <= 0}[f.k]
		}
	}
	return nil
}

// group is the stage of that name.
func (q *search) group(l []doc, spec doc) []doc {
	type bucket struct {
		id   any
		docs []doc
	}
	var all []*bucket
	at := map[string]*bucket{}
	for _, d := range l {
		id := q.expr(d, spec.get("_id"), 0)
		k := string(put(nil, "", id))
		if at[k] == nil {
			at[k] = &bucket{id: id}
			all = append(all, at[k])
		}
		at[k].docs = append(at[k].docs, d)
	}
	var out []doc
	for _, b := range all {
		r := doc{{"_id", b.id}}
		for _, f := range spec {
			if ops, ok := operators(f.v); ok && f.k != "_id" {
				r = append(r, field{f.k, q.gather(b.docs, ops[0])})
			}
		}
		out = append(out, r)
	}
	return out
}

func (q *search) gather(l []doc, f field) any {
	var sum float64
	var best any
	n := 0
	list := array{}
	kinds := []any{nil, nil}
	for _, d := range l {
		v := q.expr(d, f.v, 0)
		m, num := number(v)
		if num {
			sum, n = sum+m, n+1
			switch v.(type) { // only whether there is one
			case float64:
				kinds[0] = v
			case int64:
				kinds[1] = v
			}
		}
		switch f.k {
		case "$max", "$min":
			if c := order(v, best); v != nil && (best == nil || c > 0 && f.k == "$max" || c < 0 && f.k == "$min") {
				best = v
			}
		case "$first":
			return v
		case "$last":
			best = v
		case "$push":
			list = append(list, v)
		case "$addToSet":
			if q.spend(len(list)) && !slices.ContainsFunc(list, func(x any) bool { return order(x, v) == 0 }) {
				list = append(list, v)
			}
		}
	}
	switch f.k {
	case "$sum":
		return arith(sum, kinds...)
	case "$count":
		return int32(len(l))
	case "$avg":
		if n == 0 {
			return nil
		}
		return sum / float64(n)
	case "$push", "$addToSet":
		return list
	}
	return best
}
