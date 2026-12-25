package mongodb

import (
	"fmt"
	"slices"
	"strings"
)

const (
	views      = "system.views" // where a database keeps the definitions of its views, as documents
	maxViews   = 20             // on top of each other
	maxOptions = 4096
)

// view is the definition of a view, or nil.
func (s *store) view(db, name string) doc {
	if c := s.coll(db, views); c != nil && name != views {
		ns := db + "." + name
		if i := slices.IndexFunc(c.docs, func(d doc) bool { return d.str("_id") == ns }); i >= 0 {
			return c.docs[i]
		}
	}
	return nil
}

func onView(ns string) doc {
	return failure(166, "CommandNotSupportedOnView", "Namespace "+ns+" is a view, not a collection")
}

// asked answers what is asked of a view. For what works on one as on a collection it returns nil.
func (x *conn) asked(q *search, low, db, name string, v, cmd doc) doc {
	ns := db + "." + name
	switch low {
	case "find", "count", "distinct", "aggregate", "create":
		return nil
	case "insert", "update", "delete":
		r := doc{{"n", 0}, {"writeErrors", array{writeError(0, onView(ns))}}}
		if low == "update" {
			r = append(r, field{"nModified", 0})
		}
		return append(r, field{"ok", 1.0})
	case "drop":
		x.st.remove(x.st.coll(db, views), func(d doc) bool { return d.str("_id") == ns })
		return doc{{"ns", ns}, {"ok", 1.0}}
	case "validate":
		return failure(166, "CommandNotSupportedOnView", "Cannot validate a view")
	case "collmod":
		on, l := cmd.str("viewOn"), v.get("pipeline")
		if p, ok := cmd.get("pipeline").(array); ok {
			l = p
		}
		if on == "" {
			on = v.str("viewOn")
		}
		list, _ := l.(array)
		return x.define(q, db, name, on, list)
	}
	return onView(ns)
}

// define makes a view.
func (x *conn) define(q *search, db, name, on string, l array) doc {
	ns := db + "." + name
	for i, s := range l {
		if d, _ := s.(doc); len(d) == 1 && (d[0].k == "$out" || d[0].k == "$merge") {
			return failure(167, "OptionNotSupportedOnView", fmt.Sprintf("Invalid pipeline for view %s :: caused by :: The aggregation stage %s in location %d of the pipeline cannot be used in the view definition of %s because it writes to disk", ns, d[0].k, i, ns))
		}
	}
	if e := q.checkStages(l); e != nil {
		return *e
	}
	way := []string{ns}
	for at := on; ; {
		way = append(way, db+"."+at)
		if at == name {
			return failure(5, "GraphContainsCycle", "View cycle detected: "+ns+" => "+strings.Join(way, " => "))
		}
		v := x.st.view(db, at)
		if v == nil {
			break
		}
		if at = v.str("viewOn"); len(way) > maxViews {
			return failure(165, "ViewDepthLimitExceeded", fmt.Sprintf("View depth limit exceeded; maximum depth is %d", maxViews))
		}
	}
	c := x.st.open(db, views)
	if c == nil {
		return noRoom
	}
	at := slices.IndexFunc(c.docs, func(d doc) bool { return d.str("_id") == ns })
	if e := x.st.put(q, db+"."+views, c, at, doc{{"_id", ns}, {"viewOn", on}, {"pipeline", l}}); e != nil {
		return *e
	}
	return doc{{"ok", 1.0}}
}

// kept are the options of a collection that listCollections shows, and others those that go with them.
const (
	kept   = " capped size max validator validationLevel validationAction collation timeseries expireAfterSeconds clusteredIndex storageEngine changeStreamPreAndPostImages indexOptionDefaults "
	beside = " autoIndexId idIndex viewOn pipeline comment writeConcern lsid $db $readPreference $clusterTime txnNumber autocommit startTransaction encryptedFields apiVersion apiStrict apiDeprecationErrors maxTimeMS "
)

func (x *conn) create(q *search, db, name string, cmd doc) doc {
	ns := db + "." + name
	options := doc{}
	for _, f := range cmd[1:] {
		wrong := func(want string) doc {
			return failure(14, "TypeMismatch", "BSON field 'create."+f.k+"' is the wrong type '"+typeName(f.v)+"', expected type '"+want+"'")
		}
		switch {
		case strings.Contains(kept, " "+f.k+" "):
			if f.v != false {
				options = append(options, f)
			}
		case !strings.Contains(beside, " "+f.k+" "):
			return failure(40415, "IDLUnknownField", "BSON field 'create."+f.k[:min(len(f.k), 256)]+"' is an unknown field.")
		case f.k == "viewOn" && rank(f.v) != 3:
			return wrong("string")
		case f.k == "pipeline" && rank(f.v) != 5:
			return wrong("array")
		case f.k == "pipeline":
			for i, v := range f.v.(array) {
				if rank(v) != 4 {
					return failure(14, "TypeMismatch", fmt.Sprintf("BSON field 'create.pipeline.%d' is the wrong type '%s', expected type 'object'", i, typeName(v)))
				}
			}
		}
	}
	on, isView := cmd.find("viewOn")
	l, _ := cmd.get("pipeline").(array)
	switch {
	case !isView && cmd.get("pipeline") != nil:
		return failure(72, "InvalidOptions", "'pipeline' requires 'viewOn' to also be specified")
	case on == "":
		return failure(2, "BadValue", "'viewOn' cannot be empty")
	case options.get("capped") == true && options.get("size") == nil:
		return failure(72, "InvalidOptions", "the 'size' field is required when 'capped' is true")
	}
	if l == nil {
		l = array{}
	}
	if v := x.st.view(db, name); v != nil {
		was, _ := v.get("pipeline").(array)
		switch {
		case v.get("viewOn") != on:
			return failure(48, "NamespaceExists", "namespace "+ns+" already exists, but is a view on "+db+"."+v.str("viewOn")+" rather than "+db+"."+cmd.str("viewOn"))
		case q.order(was, l) != 0:
			return failure(48, "NamespaceExists", "namespace "+ns+" already exists, but with pipeline "+numbered(was)+" rather than "+numbered(l))
		}
		return doc{{"ok", 1.0}}
	}
	if c := x.st.coll(db, name); c != nil {
		if q.order(options, append(doc{}, c.options...)) != 0 || isView {
			return failure(48, "NamespaceExists", "namespace "+ns+" already exists, but with different options: "+strings.TrimSuffix("{ uuid: UUID(\""+dashes(x.uuid(ns).b[5:])+"\"), "+strings.TrimPrefix(shown(c.options), "{ "), ", {}")+map[bool]string{true: " }"}[len(c.options) == 0])
		}
		return doc{{"ok", 1.0}}
	}
	if isView {
		return x.define(q, db, name, cmd.str("viewOn"), l)
	}
	n := weigh(options)
	if n > maxOptions {
		return noRoom
	}
	c := x.st.open(db, name)
	if c == nil || !x.st.q.Add(n) {
		return noRoom
	}
	c.options, c.size = options, c.size+n
	return doc{{"ok", 1.0}}
}

// numbered shows a list the way a server does that takes it for a document.
func numbered(l array) string {
	d := make(doc, len(l))
	for i, v := range l {
		d[i] = field{fmt.Sprint(i), v}
	}
	return shown(d)
}

// read is what is in a collection or a view.
func (x *conn) read(q *search, db, name string, depth int) []doc {
	v := x.st.view(db, name)
	if v == nil {
		return q.find(x.st.coll(db, name), nil)
	}
	l, _ := v.get("pipeline").(array)
	if q.err = q.checkStages(l); q.err != nil || depth > maxViews {
		return nil
	}
	return x.stages(q, db, v.str("viewOn"), l, doc{}, depth+1)
}

// checkStages finds what the server would refuse in a pipeline before it runs.
func (q *search) checkStages(l array) *doc {
	for _, s := range l {
		d, _ := s.(doc)
		if len(d) != 1 {
			e := failure(40323, "Location40323", "A pipeline stage specification object must contain exactly one field.")
			return &e
		}
		if !strings.Contains(" $match $limit $skip $sample $count $group $project $addFields $set $unset $sort $unwind $replaceRoot $replaceWith $lookup $out $merge $collStats $indexStats $currentOp $listSessions $listLocalSessions $facet $sortByCount $unionWith $bucket $bucketAuto $graphLookup $redact $geoNear $search $documents $setWindowFields $densify $fill ", " "+d[0].k+" ") {
			e := failure(40324, "Location40324", "Unrecognized pipeline stage name: '"+d[0].k[:min(len(d[0].k), 256)]+"'")
			return &e
		}
		if e := q.checkStage(d[0]); e != nil {
			return e
		}
	}
	return nil
}

func (q *search) checkStage(f field) *doc {
	spec, isDoc := f.v.(doc)
	n, isNum := number(f.v)
	text, _ := f.v.(string)
	bad := func(code int, msg string) *doc { e := failure(code, fmt.Sprint("Location", code), msg); return &e }
	// in is an error that says in which stage it is.
	in := func(e *doc) *doc {
		if m := ""; e != nil {
			if m = e.str("errmsg"); !strings.HasPrefix(m, "Failed to optimize") {
				*e = e.with("errmsg", "Invalid "+f.k+" :: caused by :: "+m)
			}
		}
		return e
	}
	switch f.k {
	case "$match":
		if !isDoc {
			return bad(15959, "the match filter must be an expression in an object")
		}
		return q.check(spec, 0)
	case "$project":
		if !isDoc {
			return bad(15969, "$project specification must be an object")
		}
		if len(spec) == 0 {
			return bad(51272, "Invalid $project :: caused by :: projection specification must have at least one field")
		}
		_, e := q.parsePlan(spec, true)
		return in(e)
	case "$set", "$addFields":
		if !isDoc {
			return bad(40272, f.k+" specification stage must be an object, got "+typeName(f.v))
		}
		return in(q.known(spec, nil, 0))
	case "$group":
		if !isDoc {
			return bad(15947, "a group's fields must be specified in an object")
		}
		return q.checkGroup(spec)
	case "$sortByCount":
		return q.known(f.v, nil, 0)
	case "$replaceWith":
		return q.known(f.v, nil, 0)
	case "$replaceRoot":
		return q.known(spec.get("newRoot"), nil, 0)
	case "$sort":
		if !isDoc {
			return bad(15973, "the $sort key specification must be an object")
		}
		if len(spec) == 0 {
			return bad(15976, "$sort stage must have at least one sort key")
		}
	case "$limit":
		if !isNum || n < 0 {
			return bad(5107201, "invalid argument to $limit stage: Expected a "+map[bool]string{true: "non-negative "}[isNum]+"number in: $limit: "+shown(f.v))
		}
		if n == 0 {
			return bad(15958, "the limit must be positive")
		}
	case "$skip":
		if !isNum || n < 0 {
			return bad(5107200, "invalid argument to $skip stage: Expected a "+map[bool]string{true: "non-negative "}[isNum]+"number in: $skip: "+shown(f.v))
		}
	case "$count":
		if text == "" {
			return bad(40157, "the count field must be a non-empty string")
		}
	case "$unwind":
		if isDoc {
			text = spec.str("path")
		}
		if !strings.HasPrefix(text, "$") {
			return bad(28818, "path option to $unwind stage should be prefixed with a '$': "+text[:min(len(text), 256)])
		}
	}
	return nil
}
