package mongodb

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// lookup finds what a dotted path means in v. A step into a list goes to each of its members, unless it is a number.
func (q *search) lookup(v any, path string) (out []any) {
	if path == "" {
		return []any{v}
	}
	step, rest, _ := strings.Cut(path, ".")
	switch v := v.(type) {
	case doc:
		if !q.spend(1 + len(v)/8) {
			return nil
		}
		if i := slices.IndexFunc(v, func(f field) bool { return f.k == step }); i >= 0 {
			return q.lookup(v[i].v, rest)
		}
	case array:
		if i, err := strconv.Atoi(step); err == nil && i >= 0 && i < len(v) {
			return q.lookup(v[i], rest)
		}
		if !q.spend(1 + len(v)) {
			return nil
		}
		for _, x := range v {
			if _, ok := x.(doc); ok && len(out) < 10_000 {
				out = append(out, q.lookup(x, path)...)
			}
		}
	}
	return out
}

// value is the first thing at a path, or nil.
func (q *search) value(v any, path string) any {
	if l := q.lookup(v, path); len(l) > 0 {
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

// order compares two values as an index does.
func (q *search) order(a, b any) int {
	if !q.spend(1) {
		return 0
	}
	if c := cmp.Compare(rank(a), rank(b)); c != 0 {
		return c
	}
	switch a := a.(type) {
	case string:
		b := b.(string)
		q.spend(min(len(a), len(b)) / 256)
		return strings.Compare(a, b)
	case doc:
		b := b.(doc)
		for i := range min(len(a), len(b)) {
			if c := cmp.Or(cmp.Compare(rank(a[i].v), rank(b[i].v)), strings.Compare(a[i].k, b[i].k), q.order(a[i].v, b[i].v)); c != 0 || q.left <= 0 {
				return c
			}
		}
		return cmp.Compare(len(a), len(b))
	case array:
		b := b.(array)
		for i := range min(len(a), len(b)) {
			if c := q.order(a[i], b[i]); c != 0 || q.left <= 0 {
				return c
			}
		}
		return cmp.Compare(len(a), len(b))
	case []byte:
		b := b.([]byte)
		q.spend(min(len(a), len(b)) / 256)
		return cmp.Or(cmp.Compare(len(a), len(b)), bytes.Compare(a, b))
	case oid:
		b := b.(oid)
		return bytes.Compare(a[:], b[:])
	case raw:
		return bytes.Compare(a.b, b.(raw).b)
	case bool:
		return cmp.Compare(strconv.FormatBool(a), strconv.FormatBool(b.(bool)))
	case time.Time:
		return a.Compare(b.(time.Time))
	}
	x, _ := number(a)
	y, _ := number(b)
	return cmp.Compare(x, y)
}

const (
	// work is how much one command may do on documents, and maxMade how much it may make of them. The documents of a
	// result share their parts, so that a few stages can say more than all the memory there is: see fits.
	work    = 5_000_000
	maxMade = 32 << 20
)

// search is one command's look through a collection.
type search struct {
	ctx    context.Context
	left   int
	since  int
	made   int // bytes
	res    map[string]*regexp.Regexp
	nap    float64 // what $where asked to sleep, in ms
	err    *doc    // why it cannot be done
	during string  // what the server says it was doing when it met that
	full   bool
	late   bool // its time is over, or its client has gone
}

func newSearch(ctx context.Context) *search {
	return &search{ctx: ctx, left: work, res: map[string]*regexp.Regexp{}}
}

// spend pays for some work, and reports whether there was enough left.
func (q *search) spend(n int) bool {
	q.left -= n
	if q.since += n; q.since > 20_000 || budget.Tight() {
		if q.since = 0; budget.Rest(q.ctx) != nil {
			q.left, q.late = 0, true
		}
	}
	return q.left > 0
}

// take asks for n bytes of memory, which done gives back.
func (q *search) take(n int) bool {
	if n < 0 || n > maxMade-q.made || budget.From(q.ctx).Charge(int64(n)) != nil {
		q.full, q.left = true, 0
		return false
	}
	q.made += n
	return true
}

func (q *search) done() { budget.From(q.ctx).Release(int64(q.made)); q.made = 0 }

// over is what became of a command that asked too much, or nil.
func (q *search) over() doc {
	switch {
	case q.full, q.left <= 0 && !q.late: // a client with a clock would not believe in a time limit that comes at once
		return failure(292, "QueryExceededMemoryLimitNoDiskUseAllowed", "PlanExecutor error during aggregation :: caused by :: Exceeded memory limit, but didn't allow external sort. Pass allowDiskUse:true to opt in.")
	case q.left <= 0:
		return failure(50, "MaxTimeMSExpired", "operation exceeded time limit")
	}
	return nil
}

// fits refuses documents that are too large, which a client could not read either.
func (q *search) fits(l ...doc) *doc {
	for _, d := range l {
		n, seen := size(d, maxDocument)
		if q.spend(1 + seen/8); n > maxDocument {
			e := failure(10334, "BSONObjectTooLarge", fmt.Sprintf("BSONObj size: %d (0x%X) is invalid. Size must be between 0 and %d(16MB)", n, n, maxDocument))
			if len(d) > 0 {
				e[1].v = e.str("errmsg") + " First element: " + d[0].k + ": " + shown(d[0].v)
			}
			return &e
		}
	}
	return nil
}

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
			v := q.expr(d, f.v)
			if n, ok := number(v); v == nil || v == false || ok && n == 0 {
				return false
			}
		case "$alwaysFalse":
			return false
		case "$comment", "$text", "$jsonSchema", "$alwaysTrue", "$sampleRate":
		default:
			if !q.field(q.lookup(d, f.k), f.v, depth) {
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
	return q.any(have, func(v any) bool { return q.order(v, want) == 0 })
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
	re, err := rxsize.Compile(flags + p)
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
		return ok && q.spend(1+len(s)*(1+len(p)/8)/16) && re.MatchString(rxsize.Within(re, s))
	})
}

func (q *search) operator(have []any, o field, all doc, depth int) bool {
	list, _ := o.v.(array)
	in := func() bool { return slices.ContainsFunc(list, func(w any) bool { return q.is(have, w) }) }
	than := func(ok func(int) bool) bool {
		return q.any(have, func(v any) bool { return rank(v) == rank(o.v) && ok(q.order(v, o.v)) })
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
			return o.v == typeName(v) || o.v == "number" && rank(v) == 2 || n != 0 && float64(kindOf(v)) == n
		})
	}
	return true
}

// key is one string for all that $group and distinct take for the same.
func (q *search) key(v any) string {
	n, seen := size(v, maxDocument)
	if n > maxDocument {
		q.full, q.left = true, 0
	}
	if !q.spend(seen + n/64) {
		return ""
	}
	return key(v)
}

// kindOf is the number of a value's type.
func kindOf(v any) byte {
	if l, ok := v.(array); ok {
		v = l[:0]
	} else if d, ok := v.(doc); ok {
		v = d[:0]
	}
	switch v := v.(type) {
	case string:
		return 2
	case []byte:
		return 5
	case raw:
		return v.kind
	}
	return put(nil, "", v)[0]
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
	if v == (missing{}) {
		return "missing"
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
		have := q.value(d, m[1])
		c := q.order(have, want)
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
				if c := q.order(q.value(a, f.k), q.value(b, f.k)); c != 0 {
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

// parsePlan reads a projection. In a stage of an aggregation all operators are those of expressions.
func (q *search) parsePlan(spec doc, stage bool) (plan, *doc) {
	var p plan
	kind := 0
	spec = q.flat(spec, 0)
	for _, f := range spec {
		n, num := number(f.v)
		ops, isOp := operators(f.v)
		switch {
		case !stage && isOp && ops[0].k == "$slice":
			l, isList := ops[0].v.(array)
			if !isList {
				l = array{ops[0].v}
			}
			p.tree = q.set(p.tree, f.k, true)
			p.made = append(p.made, field{f.k, doc{{"$slice", append(array{"$" + f.k}, l...)}}})
			continue
		case isOp && ops[0].k == "$meta":
			continue
		case !stage && isOp && ops[0].k == "$elemMatch", f.v == true, num && n != 0:
			p.tree = q.set(p.tree, f.k, true)
		case f.v == false, num:
			if p.tree = q.set(p.tree, f.k, false); f.k == "_id" {
				continue
			}
			if kind == 1 {
				e := failure(31254, "Location31254", "Cannot do exclusion on field "+f.k+" in inclusion projection")
				return p, &e
			}
			kind = 2
			continue
		default:
			if isOp && !strings.Contains(other+rare, " "+ops[0].k+" ") && functions[ops[0].k].do == nil {
				e := failure(31325, "Location31325", "Unknown expression "+ops[0].k[:min(len(ops[0].k), 256)])
				return p, &e
			}
			if e := q.known(f.v, nil, 0); e != nil {
				return p, e
			}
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

// named reports whether some field within others is asked for as it is.
func named(spec doc, depth int) bool {
	return depth < maxExpr && slices.ContainsFunc(spec, func(f field) bool {
		_, num := number(f.v)
		in, _ := f.v.(doc)
		_, isOp := operators(in)
		return num || rank(f.v) == rank(true) || !isOp && named(in, depth+1)
	})
}

// flat writes the fields within others as paths: {a: {b: 1}} is {"a.b": 1}.
func (q *search) flat(spec doc, depth int) doc {
	out := make(doc, 0, len(spec))
	for _, f := range spec {
		in, ok := f.v.(doc)
		if _, isOp := operators(in); !ok || isOp || !named(in, 0) || depth > maxExpr || !q.take(64*len(in)) {
			out = append(out, f)
			continue
		}
		for _, g := range q.flat(in, depth+1) {
			if !q.take(len(f.k) + len(g.k)) {
				return out
			}
			out = append(out, field{f.k + "." + g.k, g.v})
		}
	}
	return out
}

func (q *search) project(d doc, p plan) doc {
	if len(p.tree) == 0 && len(p.made) == 0 {
		return d
	}
	out, _ := q.prune(d, p.tree, p.only).(doc)
	for _, f := range p.made {
		out = q.give(out, d, f.k, f.v)
	}
	return out
}

// prune keeps of v what the tree names, or all but that.
func (q *search) prune(v any, tree doc, only bool) any {
	switch v := v.(type) {
	case doc:
		out := doc{}
		if !q.spend(1+len(v)*(1+len(tree)/8)) || !q.take(48*len(v)) {
			return out
		}
		for _, f := range v {
			switch t := tree.get(f.k).(type) {
			case doc:
				if r := rank(f.v); r == 4 || r == 5 {
					out = append(out, field{f.k, q.prune(f.v, t, only)})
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
		if !q.spend(1+len(v)) || !q.take(40*len(v)) {
			return out
		}
		for _, x := range v {
			if r := rank(x); r == 4 || r == 5 {
				out = append(out, q.prune(x, tree, only))
			} else if !only {
				out = append(out, x)
			}
		}
		return out
	}
	return v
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
		if q.left <= 0 {
			return nil
		}
		id := q.expr(d, spec.get("_id"))
		k := q.key(id)
		if !q.take(100 + len(k)) {
			return nil
		}
		if at[k] == nil {
			at[k] = &bucket{id: id}
			all = append(all, at[k])
		}
		at[k].docs = append(at[k].docs, d)
	}
	var out []doc
	for _, b := range all {
		if !q.take(64 * len(spec)) {
			return nil
		}
		r := doc{{"_id", b.id}}
		for _, f := range spec {
			ops, ok := operators(f.v)
			if !ok || f.k == "_id" {
				continue
			}
			if ops[0].k == "$count" {
				r = append(r, field{f.k, int32(len(b.docs))})
				continue
			}
			if !q.take(16 * len(b.docs)) {
				return nil
			}
			of := make(array, len(b.docs))
			for i, d := range b.docs {
				of[i] = q.eval(d, ops[0].v, nil, 0)
			}
			r = append(r, field{f.k, q.gather(of, ops[0].k)})
		}
		out = append(out, r)
	}
	return out
}

// checkGroup finds what the server would refuse in the specification of a group.
func (q *search) checkGroup(spec doc) *doc {
	bad := func(code int, msg string) *doc { e := failure(code, fmt.Sprint("Location", code), msg); return &e }
	id, ok := spec.find("_id")
	if e := q.known(id, nil, 0); e != nil {
		return e
	}
	for _, f := range spec {
		ops, isOp := operators(f.v)
		switch {
		case f.k == "_id":
			continue
		case !isOp:
			return bad(40234, "The field '"+f.k+"' must be an accumulator object")
		case len(ops) > 1:
			return bad(40238, "The field '"+f.k+"' must specify one accumulator")
		case !strings.Contains(" $accumulator $addToSet $avg $bottom $bottomN $count $first $firstN $last $lastN $max $maxN $median $mergeObjects $min $minN $percentile $push $stdDevPop $stdDevSamp $sum $topN $top ", " "+ops[0].k+" "):
			return bad(15952, "unknown group operator '"+ops[0].k[:min(len(ops[0].k), 256)]+"'")
		}
		if e := q.known(ops[0].v, nil, 0); e != nil {
			return e
		}
	}
	if !ok {
		return bad(15955, "a group specification must include an _id")
	}
	return nil
}

// gather makes one value of many, as the operator of a group with that name.
func (q *search) gather(l array, name string) any {
	var sum float64
	var best any
	n := 0
	list := array{}
	kinds := []any{nil, nil}
	for _, v := range l {
		if !q.spend(1) {
			return nil
		}
		if m, ok := number(v); ok {
			sum, n = sum+m, n+1
			switch v.(type) { // only whether there is one
			case float64:
				kinds[0] = v
			case int64:
				kinds[1] = v
			}
		}
		switch name {
		case "$max", "$min":
			if c := q.order(some(v), best); some(v) != nil && (best == nil || c > 0 && name == "$max" || c < 0 && name == "$min") {
				best = v
			}
		case "$first":
			return some(v)
		case "$last":
			best = some(v)
		case "$push":
			if v != (missing{}) && q.take(32) {
				list = append(list, v)
			}
		case "$addToSet":
			if v != (missing{}) && q.take(32) && !q.has(list, v) {
				list = append(list, v)
			}
		}
	}
	switch name {
	case "$sum":
		return arith(sum, kinds...)
	case "$avg":
		if n == 0 {
			return nil
		}
		return sum / float64(n)
	case "$push", "$addToSet":
		return list
	case "$mergeObjects":
		return functions[name].do(q, name, l)
	}
	return best
}
