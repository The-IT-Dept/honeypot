package mongodb

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// gone is the value of a field that is not there.
type gone struct{}

// set returns d with the value at a dotted path changed. d itself stays as it is.
func (q *search) set(d doc, path string, v any) doc {
	return q.change(d, path, func(any) any { return v })
}

// change returns d with what f makes of the value at a path. A path that leads through something without fields is an
// error.
func (q *search) change(d doc, path string, f func(old any) any) doc {
	if !q.spend(1 + len(d)) {
		return d
	}
	step, rest, deep := strings.Cut(path, ".")
	i := slices.IndexFunc(d, func(f field) bool { return f.k == step })
	var old any = gone{}
	if i >= 0 {
		old = d[i].v //nolint:gosec // it was found
	}
	v := q.inside(step, old, rest, deep, f)
	switch {
	case v == gone{} && i < 0:
		return d
	case v == gone{}:
		return append(slices.Clone(d[:i]), d[i+1:]...)
	case i < 0:
		return append(slices.Clip(d), field{step, v})
	}
	out := slices.Clone(d)
	out[i].v = v
	return out
}

func (q *search) inside(name string, old any, rest string, deep bool, f func(any) any) any {
	if !deep {
		return f(old)
	}
	if strings.Count(rest, ".") > maxDepth-2 {
		q.fail(17419, "Location17419", "Resulting document after update is larger than 16777216")
		return old
	}
	step, more, deeper := strings.Cut(rest, ".")
	switch v := old.(type) {
	case array:
		i, err := strconv.Atoi(step)
		if err != nil || i < 0 || i > len(v)+1000 {
			q.fail(28, "PathNotViable", "Cannot create field '"+step+"' in element {"+name+": "+shown(old)+"}")
			return old
		}
		if !q.spend(1+len(v)) || !q.take(16*max(0, i+1-len(v))) {
			return old
		}
		v = slices.Clone(v)
		for i >= len(v) {
			v = append(v, nil)
		}
		if v[i] = q.inside(step, v[i], more, deeper, f); v[i] == (gone{}) {
			v[i] = nil
		}
		return v
	case doc:
		return q.change(v, rest, f)
	case gone:
		d := q.change(doc{}, rest, f)
		if len(d) == 0 {
			return old
		}
		return d
	}
	q.fail(28, "PathNotViable", "Cannot create field '"+step+"' in element {"+name+": "+shown(old)+"}")
	return old
}

func (q *search) fail(code int, name, msg string) {
	if e := failure(code, name, msg); q.err == nil {
		q.err = &e
	}
}

// shown is a value in the way that errors have it.
func shown(v any) string {
	var parts []string
	open, end := "{ ", " }"
	switch v := v.(type) {
	case string:
		return `"` + v[:min(len(v), 256)] + `"`
	case doc:
		for _, f := range v[:min(len(v), 16)] {
			parts = append(parts, f.k+": "+shown(f.v))
		}
	case array:
		open, end = "[ ", " ]"
		for _, x := range v[:min(len(v), 16)] {
			parts = append(parts, shown(x))
		}
	default:
		var b strings.Builder
		show(&b, v, 256)
		return b.String()
	}
	if len(parts) == 0 {
		return open[:1] + end[1:]
	}
	return open + strings.Join(parts, ", ") + end
}

const modifiers = " $set $setOnInsert $unset $rename $currentDate $inc $mul $min $max $push $addToSet $pull $pullAll $pop $bit "

// checkUpdate finds what the server would refuse in an update, also when no document matches.
func (q *search) checkUpdate(u any, multi bool) *doc {
	if l, ok := u.(array); ok {
		for _, s := range l {
			st, _ := s.(doc)
			if len(st) == 1 && strings.Contains(" $set $addFields $unset $project $replaceWith $replaceRoot ", " "+st[0].k+" ") {
				if e := q.checkStage(st[0]); e != nil {
					return e
				}
				continue
			}
			k := ""
			if len(st) > 0 {
				k = st[0].k
			}
			e := failure(40324, "Location40324", "Unrecognized pipeline stage name: '"+k+"'")
			return &e
		}
		return nil
	}
	ops, ok := operators(u)
	if !ok {
		if multi {
			e := failure(9, "FailedToParse", "multi update is not supported for replacement-style update")
			return &e
		}
		return nil
	}
	var paths []string
	for _, o := range ops {
		if !strings.Contains(modifiers, " "+o.k+" ") {
			e := failure(9, "FailedToParse", "Unknown modifier: "+o.k+". Expected a valid update modifier or pipeline-style update specified as an array")
			return &e
		}
		args, ok := o.v.(doc)
		if !ok {
			e := failure(9, "FailedToParse", "Modifiers operate on fields but we found type "+typeName(o.v)+" instead. For example: {$mod: {<field>: ...}} not {"+o.k+": "+shown(o.v)+"}")
			return &e
		}
		for _, a := range args {
			paths = append(paths, a.k)
		}
	}
	slices.Sort(paths)
	for i := 1; i < len(paths); i++ {
		if a, b := paths[i-1], paths[i]; a == b || strings.HasPrefix(b, a+".") {
			e := failure(40, "ConflictingUpdateOperators", "Updating the path '"+b+"' would create a conflict at '"+a+"'")
			return &e
		}
	}
	return nil
}

// update is a document after an update that checkUpdate let pass. fresh says that it is a new one, of an upsert.
func (q *search) update(d doc, u any, fresh bool) (doc, *doc) {
	id := d.get("_id")
	q.err = nil
	out := q.apply(d, u, fresh)
	if q.err != nil {
		return nil, q.err
	}
	if e := q.over(); e != nil {
		return nil, &e
	}
	if e := q.fits(out); e != nil {
		return nil, e
	}
	if now := out.get("_id"); id != nil && q.order(id, now) != 0 {
		e := failure(66, "ImmutableField", "Performing an update on the path '_id' would modify the immutable field '_id'")
		return nil, &e
	}
	return out, nil
}

func (q *search) apply(d doc, u any, fresh bool) doc {
	if l, ok := u.(array); ok { // a pipeline
		for _, s := range l {
			for _, d2 := range q.stage([]doc{d}, s.(doc)[0]) {
				if d = d2; q.fits(d) != nil || q.left <= 0 {
					return d
				}
			}
		}
		return d
	}
	spec, _ := u.(doc)
	ops, ok := operators(spec)
	if !ok { // a new document in its place, which keeps the old one's _id
		id := d.get("_id")
		if id == nil || spec.get("_id") != nil {
			return spec
		}
		return append(doc{{"_id", id}}, spec...)
	}
	about := "{_id: " + shown(d.get("_id")) + "}"
	for _, o := range ops {
		args, _ := o.v.(doc)
		for _, a := range args {
			if !q.spend(1 + len(d)) {
				return d
			}
			n, isNum := number(a.v)
			switch o.k {
			case "$setOnInsert":
				if !fresh {
					continue
				}
				fallthrough
			case "$set":
				d = q.change(d, a.k, func(any) any { return a.v })
			case "$unset":
				if len(q.lookup(d, a.k)) > 0 {
					d = q.change(d, a.k, func(any) any { return gone{} })
				}
			case "$rename":
				to, _ := a.v.(string)
				if l := q.lookup(d, a.k); len(l) > 0 && to != "" {
					d = q.change(d, a.k, func(any) any { return gone{} })
					d = q.change(d, to, func(any) any { return l[0] })
				}
			case "$currentDate":
				d = q.change(d, a.k, func(any) any { return time.Now().UTC().Truncate(time.Millisecond) })
			case "$inc", "$mul":
				if !isNum {
					q.fail(14, "TypeMismatch", "Cannot "+map[string]string{"$inc": "increment", "$mul": "multiply"}[o.k]+" with non-numeric argument: {"+a.k+": "+shown(a.v)+"}")
					return d
				}
				d = q.change(d, a.k, func(old any) any {
					if old == (gone{}) {
						old = int32(0)
					}
					m, ok := number(old)
					if !ok {
						q.fail(14, "TypeMismatch", "Cannot apply "+o.k+" to a value of non-numeric type. "+about+" has the field '"+a.k[strings.LastIndexByte(a.k, '.')+1:]+"' of non-numeric type "+typeName(old))
						return old
					}
					if o.k == "$mul" {
						return arith(m*n, old, a.v)
					}
					return arith(m+n, old, a.v)
				})
			case "$min", "$max":
				d = q.change(d, a.k, func(old any) any {
					if c := q.order(a.v, old); old == (gone{}) || c < 0 && o.k == "$min" || c > 0 && o.k == "$max" {
						return a.v
					}
					return old
				})
			case "$push", "$addToSet", "$pull", "$pullAll", "$pop":
				d = q.change(d, a.k, func(old any) any {
					l, ok := old.(array)
					switch {
					case old == gone{} && o.k[:3] == "$pu" && o.k[:4] != "$pul", old == gone{} && o.k == "$addToSet":
					case old == gone{}:
						return old
					case !ok:
						q.fail(2, "BadValue", "The field '"+a.k+"' must be an array but is of type "+typeName(old)+" in document "+about)
						return old
					}
					return q.list(l, o.k, a.v)
				})
			}
		}
	}
	return d
}

// list is a list after one of the operators for lists.
func (q *search) list(l array, op string, v any) array {
	more := array{v}
	if e, ok := v.(doc); ok && len(e) > 0 && e[0].k == "$each" {
		more, _ = e[0].v.(array)
	}
	same := func(x any) func(any) bool { return func(y any) bool { return q.order(x, y) == 0 } }
	switch op {
	case "$push":
		if !q.spend(len(l)+len(more)) || !q.take(16*len(more)) {
			return l
		}
		return append(slices.Clone(l), more...)
	case "$addToSet":
		l = slices.Clone(l)
		for _, x := range more {
			if q.spend(len(l)) && !slices.ContainsFunc(l, same(x)) {
				l = append(l, x)
			}
		}
		return l
	case "$pop":
		if n, _ := number(v); len(l) == 0 {
			return l
		} else if n < 0 {
			return slices.Clone(l[1:])
		}
		return slices.Clone(l[:len(l)-1])
	case "$pullAll":
		w, _ := v.(array)
		return slices.DeleteFunc(slices.Clone(l), func(x any) bool { return q.spend(len(w)) && slices.ContainsFunc(w, same(x)) })
	}
	return slices.DeleteFunc(slices.Clone(l), func(x any) bool {
		if d, ok := x.(doc); ok {
			if f, ok := v.(doc); ok {
				return q.matches(d, f, 1)
			}
		}
		return q.field([]any{x}, v, 1)
	})
}

// seedOf is the document an upsert starts from: what the filter says is equal to something.
func (q *search) seedOf(filter doc) doc {
	d := doc{}
	for _, f := range filter {
		if strings.HasPrefix(f.k, "$") {
			continue
		}
		if ops, ok := operators(f.v); ok {
			if v := ops.get("$eq"); v != nil {
				d = q.set(d, f.k, v)
			}
			continue
		}
		if r, ok := f.v.(raw); !ok || r.kind != 0x0b {
			d = q.set(d, f.k, f.v)
		}
	}
	return d
}
