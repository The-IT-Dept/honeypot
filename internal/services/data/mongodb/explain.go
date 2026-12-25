package mongodb

import (
	"cmp"
	"fmt"
	"hash/crc32"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// commands are those that explain knows and cannot explain.
const commands = onOne + adminOnly + " ping hello ismaster buildinfo serverstatus dbstats listcollections getmore killcursors connectionstatus usersinfo createuser updateuser dropuser dropdatabase rolesinfo profile endsessions startsession logout explain whatsmyuri "

// explain says how a command would be done, in the way of a planner that has only the indexes to choose from.
func (x *conn) explain(q *search, db string, cmd doc) doc {
	c, ok := cmd[0].v.(doc)
	if !ok {
		return failure(14, "TypeMismatch", "BSON field 'explain.explain' is the wrong type '"+typeName(cmd[0].v)+"', expected type 'object'")
	}
	how := cmp.Or(cmd.str("verbosity"), "allPlansExecution")
	if !strings.Contains(" queryPlanner executionStats allPlansExecution ", " "+how+" ") {
		return failure(2, "BadValue", "Enumeration value '"+how[:min(len(how), 256)]+"' for field 'explain.verbosity' is not a valid value.")
	}
	name := ""
	if len(c) > 0 {
		name = c[0].k
	}
	low := strings.ToLower(name)
	coll := c.str(name)
	w := &want{x: x, q: q, db: db, coll: coll, how: how}
	switch {
	case !strings.Contains(commands, " "+low+" "):
		return failure(59, "CommandNotFound", "Explain failed due to unknown command: "+name[:min(len(name), 128)])
	case !strings.Contains(" find count distinct aggregate update delete findandmodify ", " "+low+" "):
		return failure(20, "IllegalOperation", "Cannot explain cmd: "+name)
	case coll == "" && low != "aggregate" || len(coll) > 255:
		return failure(73, "InvalidNamespace", "Invalid namespace specified '"+db+"."+coll[:min(len(coll), 256)]+"'")
	}
	asked := func(k string) { w.filter, _ = c.get(k).(doc); w.asked = c.get(k) != nil || low != "count" }
	first := func(k string) doc {
		l, _ := c.get(k).(array)
		if len(l) == 0 {
			return nil
		}
		d, _ := l[0].(doc)
		return d
	}
	whole := func(d doc, k string) float64 { n, _ := number(d.get(k)); return max(0, math.Abs(n)) }
	var rest array
	switch low {
	case "find":
		asked("filter")
		w.sort, _ = c.get("sort").(doc)
		w.fields, _ = c.get("projection").(doc)
		w.skip, w.limit = whole(c, "skip"), whole(c, "limit")
	case "count":
		asked("query")
		w.top = "COUNT"
		w.skip, w.limit = whole(c, "skip"), whole(c, "limit")
	case "distinct":
		asked("query")
		w.key = c.get("key")
	case "aggregate":
		rest, _ = c.get("pipeline").(array)
		w.asked = true
	case "update":
		u := first("updates")
		w.filter, _ = u.get("q").(doc)
		w.top, w.multi, w.asked = "UPDATE", u.get("multi") == true, true
		w.upsert = u.get("upsert") == true
	case "delete":
		u := first("deletes")
		w.filter, _ = u.get("q").(doc)
		w.top, w.multi, w.asked = "DELETE", whole(u, "limit") == 0, true
	default:
		asked("query")
		if w.top = "UPDATE"; c.get("remove") == true {
			w.top = "DELETE"
		}
	}
	if e := q.check(w.filter, 0); e != nil {
		return *e
	}
	if x.st.view(db, coll) != nil {
		if w.top != "" && w.top != "COUNT" {
			return onView(db + "." + coll)
		}
		rest = append(w.stages(), rest...)
		*w = want{x: x, q: q, db: db, coll: coll, how: how, asked: true}
	}
	for range maxViews + 1 {
		v := x.st.view(db, w.coll)
		if v == nil {
			break
		}
		l, _ := v.get("pipeline").(array)
		w.coll, rest = v.str("viewOn"), append(slices.Clone(l), rest...)
	}
	if e := q.checkStages(rest); e != nil {
		return *e
	}
	through := rest != nil || low == "aggregate"
	rest = w.take(rest[:min(len(rest), 100)])
	r := doc{{"explainVersion", "1"}}
	plan := w.plan(through && len(rest) == 0)
	if len(rest) > 0 {
		l := array{doc{{"$cursor", plan}}}
		for _, s := range rest {
			for _, f := range constants(s.(doc)) {
				l = append(l, doc{f})
			}
		}
		plan = doc{{"stages", l}}
	}
	r = append(r, plan...)
	facts := doc{{"host", x.d.Machine.Hostname}, {"port", 27017}, {"version", version}, {"gitVersion", gitVersion}}
	limits := doc{{"internalQueryFacetBufferSizeBytes", 104857600}, {"internalQueryFacetMaxOutputDocSizeBytes", 104857600}, {"internalLookupStageIntermediateDocumentMaxSizeBytes", 104857600}, {"internalDocumentSourceGroupMaxMemoryBytes", 104857600},
		{"internalQueryMaxBlockingSortMemoryUsageBytes", 104857600}, {"internalQueryProhibitBlockingMergeOnMongoS", 0}, {"internalQueryMaxAddToSetBytes", 104857600}, {"internalDocumentSourceSetWindowFieldsMaxMemoryBytes", 104857600}, {"internalQueryFrameworkControl", "forceClassicEngine"}}
	return append(r, field{"command", append(slices.Clone(c), field{"$db", db})}, field{"serverInfo", facts}, field{"serverParameters", limits}, field{"ok", 1.0})
}

// want is what a command asks of the planner.
type want struct {
	x                    *conn
	q                    *search
	db, coll, how, top   string
	filter, sort, fields doc
	skip, limit          float64
	key                  any  // of distinct
	asked, multi, upsert bool // asked: that it has a query, which count need not
}

// stages are the want as a pipeline.
func (w *want) stages() (l array) {
	for _, s := range []field{{"$match", w.filter}, {"$sort", w.sort}, {"$project", w.fields}} {
		if d := s.v.(doc); len(d) > 0 {
			l = append(l, doc{s})
		}
	}
	if w.skip > 0 {
		l = append(l, doc{{"$skip", w.skip}})
	}
	if w.limit > 0 {
		l = append(l, doc{{"$limit", w.limit}})
	}
	return l
}

// take moves what the planner does itself out of a pipeline, and returns the rest.
func (w *want) take(l array) array {
	for i, s := range l {
		f := s.(doc)[0]
		spec, _ := f.v.(doc)
		n, _ := number(f.v)
		switch {
		case f.k == "$match" && w.sort == nil && w.fields == nil && w.skip+w.limit == 0:
			if w.filter == nil || len(spec) == 0 {
				w.filter = append(w.filter, spec...)
				continue
			}
			w.filter = doc{{"$and", array{w.filter, spec}}}
		case f.k == "$sort" && w.sort == nil && w.fields == nil && w.skip+w.limit == 0:
			w.sort = spec
		case f.k == "$skip" && w.skip+w.limit == 0 && w.fields == nil:
			w.skip = n
		case f.k == "$limit" && w.limit == 0 && w.fields == nil:
			w.limit = n
		case f.k == "$project" && w.fields == nil:
			for _, p := range spec {
				if n, ok := number(p.v); ok {
					p.v = n != 0
				}
				w.fields = append(w.fields, p)
			}
			if w.fields.get("_id") == nil && w.fields[0].v != false {
				w.fields = append(doc{{"_id", true}}, w.fields...)
			}
		case f.k == "$group" && w.fields == nil:
			if w.fields = wanted(f.v, nil); len(w.fields) > 0 && w.fields.get("_id") == nil {
				w.fields = append(w.fields, field{"_id", 0})
			}
			return l[i:]
		default:
			return l[i:]
		}
	}
	return nil
}

// wanted are the fields that an expression names.
func wanted(v any, out doc) doc {
	switch v := v.(type) {
	case string:
		if p, ok := strings.CutPrefix(v, "$"); ok && !strings.HasPrefix(p, "$") && out.get(p) == nil && len(out) < 64 {
			out = append(out, field{p, 1})
		}
	case array:
		for _, x := range v {
			out = wanted(x, out)
		}
	case doc:
		for _, f := range v {
			out = wanted(f.v, out)
		}
	}
	return out
}

// constants shows a stage as the server does that has read it. One of them, $count, is two.
func constants(s doc) doc {
	var in func(v any) any
	in = func(v any) any {
		switch v := v.(type) {
		case string:
			if strings.HasPrefix(v, "$") {
				return v
			}
		case doc:
			out := make(doc, len(v))
			for i, f := range v {
				if out[i] = f; f.k != "$const" && f.k != "$literal" {
					out[i].v = in(f.v)
				}
			}
			return out
		case array:
			out := make(array, len(v))
			for i, x := range v {
				out[i] = in(x)
			}
			return out
		}
		return doc{{"$const", v}}
	}
	switch k := s[0].k; k {
	case "$group", "$addFields", "$set":
		return doc{{k, in(s[0].v)}}
	case "$count":
		name, _ := s[0].v.(string)
		return doc{{"$group", doc{{"_id", doc{{"$const", nil}}}, {name, doc{{"$sum", doc{{"$const", 1}}}}}}}, {"$project", doc{{name, true}, {"_id", false}}}}
	case "$unwind":
		if p, ok := s[0].v.(string); ok {
			return doc{{"$unwind", doc{{"path", p}}}}
		}
	}
	return s
}

// test is one condition of a filter.
type test struct {
	path, op string
	v        any
	shown    doc
	rank     int
	from     doc // the filter that is this condition alone
}

var ranks = strings.Fields("$or $elemMatch $size $eq $lte $lt $gt $gte $regex $mod $exists $in $bitsAllSet $bitsAllClear $bitsAnySet $bitsAnyClear $not $nor $type $where $expr")

// tests are the conditions of a filter, in the order in which the server has them.
func (q *search) tests(filter doc, depth int) (l []test) {
	if depth > maxExpr || !q.take(256*len(filter)) {
		return nil
	}
	add := func(path, op string, v any, shown doc, from doc) {
		l = append(l, test{path, op, v, shown, slices.Index(ranks, op), from})
	}
	plain := func(path, op string, v any, from doc) {
		add(path, op, v, doc{{path, doc{{op, v}}}}, from)
	}
	not := func(path, op string, v any, from doc) {
		add(path, "$not", v, doc{{path, doc{{"$not", doc{{op, v}}}}}}, from)
	}
	for _, f := range filter {
		only := doc{f}
		switch f.k {
		case "$comment":
			continue
		case "$and", "$or", "$nor":
			subs, _ := f.v.(array)
			var each array
			var same array
			path, eq := "", f.k == "$or"
			for _, s := range subs {
				d, _ := s.(doc)
				t := q.tests(d, depth+1)
				if f.k == "$and" {
					l = append(l, t...)
					continue
				}
				if eq = eq && len(t) == 1 && t[0].op == "$eq" && (path == "" || path == t[0].path); eq {
					path = t[0].path
					same = append(same, t[0].v)
				}
				each = append(each, together(t))
				if f.k == "$nor" && len(subs) == 1 && len(t) == 1 {
					if in, ok := t[0].shown[0].v.(doc); ok && t[0].path != "" {
						add(t[0].path, "$not", nil, doc{{t[0].path, doc{{"$not", in}}}}, only)
						each = nil
					}
				}
			}
			switch {
			case eq && len(same) > 0:
				slices.SortStableFunc(same, q.order)
				plain(path, "$in", same, only)
			case len(each) > 0:
				slices.SortStableFunc(each, func(a, b any) int { return strings.Compare(leading(a), leading(b)) })
				add("", f.k, nil, doc{{f.k, each}}, only)
			}
			continue
		case "$where":
			js := f.v
			if r, ok := js.(raw); ok {
				js = string(r.b[min(len(r.b), 4):max(4, len(r.b)-1)])
			}
			add("", f.k, nil, doc{{f.k, doc{{"$code", js}}}}, only)
			continue
		}
		if strings.HasPrefix(f.k, "$") {
			add("", f.k, nil, only, only)
			continue
		}
		if r, ok := f.v.(raw); ok && r.kind == 0x0b {
			p := strings.Split(string(r.b), "\x00")
			in := doc{{"$regex", p[0]}}
			if p[1] != "" {
				in = append(in, field{"$options", p[1]})
			}
			add(f.k, "$regex", p[0], doc{{f.k, in}}, only)
			continue
		}
		ops, ok := operators(f.v)
		if !ok {
			plain(f.k, "$eq", f.v, only)
			continue
		}
		for _, o := range ops {
			only := doc{{f.k, doc{o}}}
			switch list, _ := o.v.(array); o.k {
			case "$ne":
				not(f.k, "$eq", o.v, only)
			case "$nin", "$in":
				var v any
				op := "$in"
				if len(list) == 1 {
					op, v = "$eq", list[0]
				} else {
					list = slices.Clone(list)
					slices.SortStableFunc(list, q.order)
					v = list
				}
				if o.k == "$nin" {
					not(f.k, op, v, only)
					continue
				}
				plain(f.k, op, v, only)
			case "$exists":
				if truth(o.v) {
					plain(f.k, o.k, true, only)
				} else {
					not(f.k, o.k, true, only)
				}
			case "$not":
				add(f.k, o.k, nil, only, only)
			case "$options":
			case "$regex":
				in := doc{o}
				if v := ops.get("$options"); v != nil {
					in = append(in, field{"$options", v})
				}
				add(f.k, o.k, o.v, doc{{f.k, in}}, doc{{f.k, in}})
			case "$type":
				v := o.v
				if s, ok := v.(string); ok {
					for n, name := range map[int]string{1: "double", 2: "string", 3: "object", 4: "array", 5: "binData", 7: "objectId", 8: "bool", 9: "date", 10: "null", 11: "regex", 16: "int", 17: "timestamp", 18: "long", 19: "decimal"} {
						if name == s {
							v = n
						}
					}
				}
				add(f.k, o.k, nil, doc{{f.k, doc{{o.k, array{v}}}}}, only)
			case "$elemMatch":
				d, _ := o.v.(doc)
				if _, isOp := operators(d); !isOp {
					d = together(q.tests(d, depth+1))
				}
				add(f.k, o.k, nil, doc{{f.k, doc{{o.k, d}}}}, only)
			default:
				plain(f.k, o.k, o.v, only)
			}
		}
	}
	under := func(t test) int { // the condition in a $not
		if t.op != "$not" {
			return 0
		}
		in, _ := t.shown[0].v.(doc)
		return slices.Index(ranks, leading(in.get("$not")))
	}
	slices.SortStableFunc(l, func(a, b test) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(under(a), under(b)), strings.Compare(a.path, b.path))
	})
	return l
}

func leading(v any) string {
	if d, ok := v.(doc); ok && len(d) > 0 {
		return d[0].k
	}
	return ""
}

func together(l []test) doc {
	if len(l) == 0 {
		return doc{}
	}
	if len(l) == 1 {
		return l[0].shown
	}
	out := make(array, len(l))
	for i, t := range l {
		out[i] = t.shown
	}
	return doc{{"$and", out}}
}

// step is a stage of a plan, with what running it would come to.
type step struct {
	name          string
	filter, props doc
	counts        doc // of what only that stage counts
	works, given  int
	more          bool // it was not done when the one above had enough
	in            *step
}

func (s *step) show(stats bool) doc {
	d := doc{{"stage", s.name}}
	if s.filter != nil {
		d = append(d, field{"filter", s.filter})
	}
	if stats {
		eof, need := 1, max(0, s.works-s.given-1)
		if s.more {
			eof, need = 0, max(0, s.works-s.given)
		}
		d = append(d, doc{{"nReturned", s.given}, {"executionTimeMillisEstimate", 0}, {"works", s.works}, {"advanced", s.given}, {"needTime", need}, {"needYield", 0}, {"saveState", 0}, {"restoreState", 0}, {"isEOF", eof}}...)
	}
	if d = append(d, s.props...); stats {
		d = append(d, s.counts...)
	}
	if s.in != nil {
		d = append(d, field{"inputStage", s.in.show(stats)})
	}
	return d
}

// over puts a stage on top.
func (s *step) over(name string, props doc, given int) *step {
	return &step{name: name, props: props, works: s.works, given: given, in: s}
}

func (w *want) plan(whole bool) doc {
	c := w.x.st.coll(w.db, w.coll)
	ts := w.q.tests(w.filter, 0)
	parsed := together(ts)
	tops := w.scans(c, ts)
	quick := tops[0].name == "IDHACK" && (w.top == "UPDATE" || w.top == "DELETE")
	var others array
	for i, s := range tops {
		if tops[i] = w.above(s); i > 0 {
			others = append(others, tops[i].show(false))
		}
	}
	p := doc{{"namespace", w.db + "." + w.coll}, {"indexFilterSet", false}}
	if w.asked && !quick {
		p = append(p, field{"parsedQuery", parsed})
		if c != nil {
			var b strings.Builder
			w.q.shape(&b, parsed)
			fmt.Fprint(&b, w.sort, w.fields)
			hash := func(s string) string { return fmt.Sprintf("%08X", crc32.ChecksumIEEE([]byte(s))) }
			shape := hash(b.String())
			for s := tops[0]; s != nil; s = s.in {
				b.WriteString(s.props.str("indexName"))
			}
			p = append(p, field{"queryHash", shape}, field{"planCacheKey", hash(b.String())})
		}
	}
	if p = append(p, field{"optimizationTimeMillis", 0}); whole {
		p = append(p, field{"optimizedPipeline", true})
	}
	p = append(p, field{"maxIndexedOrSolutionsReached", false}, field{"maxIndexedAndSolutionsReached", false}, field{"maxScansToExplodeReached", false}, field{"winningPlan", tops[0].show(false)}, field{"rejectedPlans", append(array{}, others...)})
	r := doc{{"queryPlanner", p}}
	if w.how == "queryPlanner" {
		return r
	}
	keys, docs := 0, 0
	for s := tops[0]; s != nil; s = s.in {
		k, _ := number(s.counts.get("keysExamined"))
		d, _ := number(s.counts.get("docsExamined"))
		keys, docs = keys+int(k), docs+int(d)
	}
	e := doc{{"executionSuccess", true}, {"nReturned", tops[0].given}, {"executionTimeMillis", 0}, {"totalKeysExamined", keys}, {"totalDocsExamined", docs}, {"executionStages", tops[0].show(true)}}
	if w.how == "allPlansExecution" {
		e = append(e, field{"allPlansExecution", array{}})
	}
	return append(r, field{"executionStats", e})
}

// shape is a filter without its values.
func (q *search) shape(b *strings.Builder, v any) {
	switch v := v.(type) {
	case doc:
		b.WriteByte('{')
		for _, f := range v {
			if !q.spend(1 + len(f.k)/64) {
				return
			}
			b.WriteString(f.k)
			q.shape(b, f.v)
		}
		b.WriteByte('}')
	case array:
		for _, x := range v {
			if _, ok := x.(doc); ok {
				q.shape(b, x)
			}
		}
	}
}

// above puts the stages that a command needs besides on top of a scan.
func (w *want) above(s *step) *step {
	n := s.given
	if len(w.sort) > 0 && !s.sorted(w.sort) && s.name != "EOF" {
		props := doc{{"sortPattern", w.sort}, {"memLimit", 104857600}}
		if w.limit > 0 {
			props = append(props, field{"limitAmount", int(min(w.limit+w.skip, 1<<31-1))})
			n = min(n, int(min(w.limit+w.skip, 1<<31-1)))
		}
		s = s.over("SORT", append(props, field{"type", "simple"}), n)
		s.works += n + 1
		s.counts = doc{{"totalDataSizeSorted", 65 * s.in.given}, {"usedDisk", false}, {"spills", 0}, {"spilledDataStorageSize", 0}}
	}
	if w.skip > 0 && s.name != "EOF" {
		n = max(0, n-int(min(w.skip, 1<<31-1)))
		s = s.over("SKIP", doc{{"skipAmount", int(min(w.skip, 1<<31-1))}}, n)
	}
	if len(w.fields) > 0 && s.name != "EOF" {
		s = s.over(w.projection(s), doc{{"transformBy", w.fields}}, n)
		if s.name == "PROJECTION_COVERED" {
			s.in = s.in.in
		}
	}
	if w.limit > 0 && s.name != "EOF" && (len(w.sort) == 0 || s.in == nil || s.sorted(w.sort)) {
		n = min(n, int(min(w.limit, 1<<31-1)))
		if s = s.over("LIMIT", doc{{"limitAmount", int(min(w.limit, 1<<31-1))}}, n); s.in.more {
			s.works++
		}
	}
	switch w.top {
	case "":
		return s
	case "COUNT":
		if !w.asked && s.name != "EOF" {
			return &step{name: "RECORD_STORE_FAST_COUNT", works: 1, counts: doc{{"nCounted", n}, {"nSkipped", 0}}}
		}
		if at := s.in; s.name == "FETCH" && s.filter == nil {
			key, _ := s.key()
			if v := w.filter.get(key[0].k); v != nil && len(key) == 1 && len(w.filter) == 1 && rank(v) != 4 {
				at.name, at.props = "COUNT_SCAN", append(at.props[:len(at.props)-2:len(at.props)-2], field{"indexBounds", doc{{"startKey", doc{{key[0].k, v}}}, {"startKeyInclusive", true}, {"endKey", doc{{key[0].k, v}}}, {"endKeyInclusive", true}}})
				at.counts, s = at.counts[:1], at
			}
		}
		s = s.over(w.top, nil, 0)
		s.counts = doc{{"nCounted", n}, {"nSkipped", 0}}
		return s
	}
	if !w.multi {
		n = min(n, 1)
	}
	name, counts := w.top, doc{{"nWouldDelete", n}}
	if w.top == "UPDATE" {
		upsert := 0
		if w.upsert && n == 0 {
			upsert = 1
		}
		counts = doc{{"nMatched", n}, {"nWouldModify", n}, {"nWouldUpsert", upsert}}
	} else if w.multi {
		name = "BATCHED_DELETE"
	}
	s = s.over(name, nil, 0)
	s.counts = counts
	return s
}

// projection is the kind of stage that makes the fields asked for.
func (w *want) projection(s *step) string {
	kind := "PROJECTION_SIMPLE"
	covered := s.name == "FETCH" && s.filter == nil && w.fields.get("_id") != nil && !truth(w.fields.get("_id"))
	key, _ := s.key()
	for _, f := range w.fields {
		if _, num := number(f.v); !num && f.v != true && f.v != false || strings.Contains(f.k, ".") {
			return "PROJECTION_DEFAULT"
		}
		if truth(f.v) && key.get(f.k) == nil {
			covered = false
		}
	}
	if covered && len(w.fields) > 1 {
		return "PROJECTION_COVERED"
	}
	return kind
}

// key is the pattern of the index that a plan goes along, and its direction.
func (s *step) key() (doc, string) {
	for ; s != nil; s = s.in {
		if s.name == "IXSCAN" {
			k, _ := s.props.get("keyPattern").(doc)
			return k, s.props.str("direction")
		}
	}
	return nil, ""
}

// sorted reports whether what a plan gives comes in that order.
func (s *step) sorted(by doc) bool {
	k, way := s.key()
	if len(by) == 0 || len(k) < len(by) {
		return false
	}
	for i, f := range by {
		a, _ := number(f.v)
		b, _ := number(k[i].v)
		if k[i].k != f.k || (a*b > 0) != (way == "forward") {
			return false
		}
	}
	return true
}

// scans are the ways to find the documents: the best, and those that the planner turned down.
func (w *want) scans(c *collection, ts []test) (l []*step) {
	if c == nil {
		return []*step{{name: "EOF", works: 1}}
	}
	most := math.Inf(1)
	if w.limit > 0 {
		most = w.limit + w.skip
	}
	if !w.multi && (w.top == "UPDATE" || w.top == "DELETE") {
		most = 1
	}
	if len(ts) == 1 && ts[0].path == "_id" && ts[0].op == "$eq" {
		if n := len(w.q.find(c, w.filter)); n > 0 {
			return []*step{{name: "IDHACK", works: 2, given: 1, counts: doc{{"keysExamined", 1}, {"docsExamined", 1}}}}
		}
		return []*step{{name: "IDHACK", works: 1, counts: doc{{"keysExamined", 0}, {"docsExamined", 0}}}}
	}
	for _, ix := range c.allIndexes() {
		if s := w.along(c, ix, ts, false, most); s != nil {
			l = append(l, s)
		}
	}
	if len(l) == 0 && len(w.sort) > 0 {
		for _, ix := range c.allIndexes() {
			if s := w.along(c, ix, ts, true, most); s != nil && s.sorted(w.sort) {
				l = append(l, s)
			}
		}
	}
	if len(l) > 0 {
		most := func(s *step) int { n, _ := number(s.counts.get("used")); return -int(n) }
		slices.SortStableFunc(l, func(a, b *step) int { return cmp.Compare(most(a), most(b)) })
		for _, s := range l {
			s.counts = s.counts[:2]
		}
		if f := l[0]; f.filter != nil && f.in.props.get("isUnique") == true {
			l = l[:1]
		}
		return l
	}
	if key, isText := w.key.(string); isText && len(ts) == 0 { // of distinct
		for _, ix := range c.allIndexes() {
			if k, _ := ix.get("key").(doc); leading(k) == key {
				if s := w.along(c, ix, nil, true, most); s != nil {
					s.in.name = "DISTINCT_SCAN"
					top := s.in.over("PROJECTION_COVERED", doc{{"transformBy", doc{}}}, s.given)
					top.in.counts = doc{{"keysExamined", s.given}}
					return []*step{top}
				}
			}
		}
	}
	if len(w.sort) > 0 {
		most = math.Inf(1)
	}
	s := &step{name: "COLLSCAN", props: doc{{"direction", "forward"}}}
	if len(ts) > 0 {
		s.filter = together(ts)
	}
	seen := 0
	for _, d := range c.docs {
		if float64(s.given) >= most {
			break
		}
		if seen++; w.q.matches(d, w.filter, 0) {
			s.given++
		}
	}
	if s.works, s.more = seen+1, float64(s.given) >= most; s.more {
		s.works = seen
	}
	s.counts = doc{{"docsExamined", seen}}
	if w.filter.get("$or") != nil && len(ts) == 1 && ts[0].op == "$or" {
		return []*step{s.over("SUBPLAN", nil, s.given)}
	}
	return []*step{s}
}

// along is a scan of an index, or nil if the conditions do not say where in it to look. all takes the whole index.
func (w *want) along(c *collection, ix doc, ts []test, all bool, most float64) *step {
	key, _ := ix.get("key").(doc)
	if len(key) == 0 || ix.get("partialFilterExpression") != nil {
		return nil
	}
	lead, _ := number(key[0].v)
	back := false
	if len(w.sort) > 0 && w.sort[0].k == key[0].k {
		n, _ := number(w.sort[0].v)
		back = n*lead < 0
	}
	bounds, paths := doc{}, doc{}
	used, going := map[int]bool{}, !all
	multi := false
	for i, f := range key {
		n, isNum := number(f.v)
		if !isNum {
			return nil // of text or places
		}
		var l array
		if going {
			var on []int
			if l, on = w.q.bounds(ts, f.k, (n < 0) != back); l != nil {
				for _, t := range on {
					used[t] = true
				}
			}
		}
		if l == nil && i == 0 && !all {
			return nil
		}
		if l == nil {
			if l, going = (array{"[MinKey, MaxKey]"}), false; (n < 0) != back {
				l = array{"[MaxKey, MinKey]"}
			}
		}
		bounds = append(bounds, field{f.k, l})
		has := array{}
		for _, d := range c.docs {
			if v, ok := w.q.value(d, f.k).(array); ok && v != nil {
				has, multi = array{f.k}, true
				break
			}
		}
		paths = append(paths, field{f.k, has})
	}
	var left []test
	in := doc{}
	for i, t := range ts {
		if used[i] && (t.op == "$eq" && t.v == nil || t.op == "$exists") {
			left = append(left, t) // a key does not tell null from missing
		}
		if !used[i] {
			left = append(left, t)
			continue
		}
		in = append(in, field{"$and", array{t.from}})
	}
	way := "forward"
	if back {
		way = "backward"
	}
	scan := &step{name: "IXSCAN", props: doc{{"keyPattern", key}, {"indexName", ix.str("name")}, {"isMultiKey", multi}}}
	if key[0].k != "_id" {
		scan.props = append(scan.props, field{"multiKeyPaths", paths})
	}
	scan.props = append(scan.props, doc{{"isUnique", ix.get("unique") == true || key[0].k == "_id"}, {"isSparse", ix.get("sparse") == true}, {"isPartial", false}, {"indexVersion", 2}, {"direction", way}, {"indexBounds", bounds}}...)
	fetch := &step{name: "FETCH", in: scan}
	if len(left) > 0 {
		fetch.filter = together(left)
	}
	if len(w.sort) > 0 && !fetch.sorted(w.sort) {
		most = math.Inf(1)
	}
	for _, d := range c.docs {
		if float64(fetch.given) >= most {
			break
		}
		if w.q.matches(d, in, 0) {
			if scan.given++; w.q.matches(d, w.filter, 0) {
				fetch.given++
			}
		}
	}
	if scan.works, scan.more = scan.given+1, float64(fetch.given) >= most; scan.more {
		scan.works--
	}
	fetch.works, fetch.more = scan.works, scan.more
	scan.counts = doc{{"keysExamined", scan.given}, {"seeks", 1}, {"dupsTested", 0}, {"dupsDropped", 0}}
	fetch.counts = doc{{"docsExamined", scan.given}, {"alreadyHasObj", 0}, {"used", len(used)}} // the last is for scans
	return fetch
}

// bounds is where in an index the values are that the conditions on a field let through, and which of them those are. It
// is nil if they do not say.
func (q *search) bounds(ts []test, path string, down bool) (l array, used []int) {
	var low, high string
	open := [2]byte{'[', ']'}
	n := 0
	for _, t := range ts {
		if t.path == path {
			n++
		}
	}
	if !q.spend(1 + len(ts)/8) {
		return nil, nil
	}
	for i, t := range ts {
		if t.path != path {
			continue
		}
		if t.op == "$eq" || t.op == "$in" {
			vs, _ := t.v.(array)
			if t.op == "$eq" {
				vs = array{t.v}
			}
			for _, v := range vs[:min(len(vs), 100)] {
				if s := edge(v); s != "" {
					l = append(l, "["+s+", "+s+"]")
					continue
				}
				if v != nil {
					return nil, nil
				}
				l = append(l, "[undefined, undefined]", "[null, null]")
			}
			if down {
				slices.Reverse(l)
			}
			return l, []int{i}
		}
		switch s := edge(t.v); {
		case n > 1:
		case t.op == "$exists":
			return array{"[MinKey, MaxKey]"}, []int{i}
		case t.op == "$not" && s != "" && !down && t.shown[0].v.(doc).get("$not").(doc)[0].k == "$eq":
			return array{"[MinKey, " + s + ")", "(" + s + ", MaxKey]"}, []int{i}
		case t.op == "$regex" && !down && strings.HasPrefix(s, `"^`) && len(t.shown[0].v.(doc)) == 1:
			p, _ := t.v.(string)
			if p = p[1:]; p != "" && regexp.QuoteMeta(p) == p {
				return array{"[" + shown(p) + ", " + shown(p[:len(p)-1]+string(p[len(p)-1]+1)) + ")", "[/^" + p + "/, /^" + p + "/]"}, []int{i}
			}
		}
		from, to := edges(t.v)
		s := edge(t.v)
		if from == "" || s == "" || !strings.Contains(" $gt $gte $lt $lte ", " "+t.op+" ") {
			continue
		}
		used = append(used, i)
		if t.op[1] == 'g' {
			if low = s; t.op == "$gt" {
				open[0] = '('
			}
			if high == "" {
				if high = to; to == "{}" {
					open[1] = ')'
				}
			}
			continue
		}
		if high = s; t.op == "$lt" {
			open[1] = ')'
		} else {
			open[1] = ']'
		}
		if low == "" {
			low = from
		}
	}
	if used == nil {
		return nil, nil
	}
	if down {
		turn := map[byte]string{'[': "]", '(': ")", ']': "[", ')': "("}
		return array{turn[open[1]] + high + ", " + low + turn[open[0]]}, used
	}
	return array{string(open[0]) + low + ", " + high + string(open[1])}, used
}

// edge writes a value as the bound of an index, or not at all.
func edge(v any) string {
	switch v := v.(type) {
	case nil, array, raw, []byte:
		return ""
	case time.Time:
		return fmt.Sprintf("new Date(%d)", v.UnixMilli())
	case float64:
		return strings.Replace(doubles(v), "Infinity", "inf.0", 1)
	}
	return shown(v)
}

// edges are the least and the greatest of the values that have the type of v.
func edges(v any) (string, string) {
	switch v.(type) {
	case string:
		return `""`, "{}"
	case time.Time:
		return "new Date(-9223372036854775808)", "new Date(9223372036854775807)"
	case oid:
		return "ObjectId('000000000000000000000000')", "ObjectId('ffffffffffffffffffffffff')"
	}
	if _, ok := number(v); ok {
		return "-inf.0", "inf.0"
	}
	return "", ""
}
