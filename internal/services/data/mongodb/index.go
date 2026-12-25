package mongodb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
)

const (
	perKey  = 128    // bytes that a key of a unique index takes in memory
	maxKeys = 10_000 // of one document in one index
)

// unique is an index that takes each key once, and the keys that are in it.
type unique struct {
	spec, paths doc
	keys        map[string]struct{}
}

func newUnique(spec doc) *unique {
	paths, _ := spec.get("key").(doc)
	return &unique{spec, paths, map[string]struct{}{}}
}

var byID = doc{{"v", 2}, {"key", doc{{"_id", 1}}}, {"name", "_id_"}}

// entries are the keys of one document in an index: one, or one for each member of a list.
type entries struct {
	row  array // the values of the fields
	list int   // which of them is a list, or -1
	of   map[string]any
}

// at is the values that make up a key.
func (k entries) at(name string) array {
	r := slices.Clone(k.row)
	if k.list >= 0 {
		r[k.list] = k.of[name]
	}
	return r
}

// of works out the keys of a document, and what that cost. They come from the document alone, whatever is left of a
// command's time, so that what goes in when it is stored comes out when it is removed.
func (u *unique) of(d doc) (k entries, cost int) {
	q := newSearch(context.Background())
	k = entries{make(array, len(u.paths)), -1, map[string]any{}}
	if where, ok := u.spec.get("partialFilterExpression").(doc); ok && !q.matches(d, where, 0) {
		return k, work - q.left
	}
	parts, there := make([]string, len(u.paths)), false
	for i, f := range u.paths {
		l := q.lookup(d, f.k)
		if there = there || len(l) > 0; len(l) > 0 {
			k.row[i] = l[0]
		}
		if len(l) > 1 {
			k.row[i] = array(l)
		}
		if v, ok := k.row[i].(array); ok && len(v) > 0 && k.list < 0 {
			k.list = i
			continue
		}
		n, seen := size(k.row[i], maxDocument)
		cost += seen + n/64
		parts[i] = key(k.row[i])
	}
	if cost += work - q.left; u.spec.get("sparse") == true && !there {
		return k, cost
	}
	name := func() string {
		b := strings.Join(parts, "")
		if cost += 1 + len(b)/64; len(b) > 64 {
			h := sha256.Sum256([]byte(b))
			b = string(h[:])
		}
		return b
	}
	if k.list < 0 {
		k.of[name()] = nil
		return k, cost
	}
	l := k.row[k.list].(array)
	for _, v := range l[:min(len(l), maxKeys)] {
		n, seen := size(v, maxDocument)
		cost += seen + n/64
		parts[k.list] = key(v)
		k.of[name()] = v
	}
	return k, cost
}

// twice is what the server says of a key that is there already.
func (u *unique) twice(ns string, row array) *doc {
	value := make(doc, len(u.paths))
	for i, f := range u.paths {
		value[i] = field{f.k, row[i]}
	}
	return &doc{{"ok", 0.0}, {"errmsg", "E11000 duplicate key error collection: " + ns + " index: " + u.spec.str("name") + " dup key: " + shown(value)}, {"code", 11000}, {"codeName", "DuplicateKey"}, {"keyPattern", u.paths}, {"keyValue", value}}
}

// uniques are the unique indexes, that of _id first.
func (c *collection) uniques() []*unique {
	if c.unique == nil {
		id := newUnique(byID)
		for _, d := range c.docs {
			id.keys[key(d.get("_id"))] = struct{}{}
		}
		c.unique = []*unique{id}
	}
	return c.unique
}

// names are the keys of a document in each unique index, and what it takes in memory with them.
func (c *collection) names(q *search, d doc) (l []entries, takes int) {
	takes = weigh(d)
	for i, u := range c.uniques() {
		k, cost := u.of(d)
		if !q.spend(cost) || !q.take(100*len(k.of)) {
			return nil, 0
		}
		if l = append(l, k); i > 0 {
			takes += perKey * len(k.of)
		}
	}
	return l, takes
}

// put stores a document, in the place of the i-th one or, if that is -1, as a new one.
func (s *store) put(q *search, ns string, c *collection, i int, d doc) *doc {
	names, takes := c.names(q, d)
	was, had := []entries(nil), 0
	if i >= 0 {
		was, had = c.names(q, c.docs[i])
	}
	if e := q.over(); e != nil {
		return &e
	}
	for k, u := range c.unique {
		for name := range names[k].of {
			_, there := u.keys[name]
			if there && was != nil {
				_, mine := was[k].of[name]
				there = !mine
			}
			if there {
				return u.twice(ns, names[k].at(name))
			}
		}
	}
	if !s.own(c) || !s.q.Add(takes-had) {
		return &noRoom
	}
	c.size += takes - had
	for k, u := range c.unique {
		if was != nil {
			for name := range was[k].of {
				delete(u.keys, name)
			}
		}
		for name := range names[k].of {
			u.keys[name] = struct{}{}
		}
	}
	if i < 0 {
		c.docs = append(c.docs, d)
	} else {
		c.docs[i] = d
	}
	return nil
}

// index adds an index. For a unique one it says which key is there twice.
func (s *store) index(q *search, ns string, c *collection, spec doc) *doc {
	full := failure(67, "CannotCreateIndex", "add index fails, too many indexes")
	n := weigh(spec)
	if len(c.indexes) >= maxIndexes || n > 4096 || !s.own(c) {
		return &full
	}
	u := newUnique(spec)
	if spec.get("unique") == true {
		var twice array
		for _, d := range c.docs {
			k, cost := u.of(d)
			if !q.spend(cost + 1) {
				e := q.over()
				return &e
			}
			for name := range k.of {
				if _, there := u.keys[name]; there {
					if r := k.at(name); twice == nil || q.order(r, twice) < 0 {
						twice = r
					}
				}
			}
			for name := range k.of {
				u.keys[name] = struct{}{}
			}
			if n += perKey * len(k.of); n > 2*maxDocument {
				return &noRoom
			}
		}
		if twice != nil {
			return u.twice(ns, twice)
		}
	}
	if !s.q.Add(n) {
		return &full
	}
	if c.size += n; spec.get("unique") == true {
		c.unique = append(c.uniques(), u)
	}
	c.indexes = append(c.indexes, spec)
	return nil
}

// unindex drops the i-th index.
func (s *store) unindex(c *collection, i int) {
	spec := c.indexes[i]
	n := weigh(spec)
	c.indexes = slices.Delete(slices.Clone(c.indexes), i, i+1)
	if k := slices.IndexFunc(c.unique, func(u *unique) bool { return u.spec.str("name") == spec.str("name") }); k > 0 {
		for _, d := range c.docs {
			its, _ := c.unique[k].of(d)
			n += perKey * len(its.of)
		}
		c.unique = slices.Delete(slices.Clone(c.unique), k, k+1)
	}
	c.size -= n
	s.q.Add(-n)
}

// full is a specification of an index in the order that errors have it.
func full(spec doc) doc {
	out := doc{{"v", 2}}
	for _, k := range []string{"unique", "key", "name"} {
		if v, ok := spec.find(k); ok {
			out = append(out, field{k, v})
		}
	}
	for _, f := range spec {
		if !strings.Contains(" v unique key name ns ", " "+f.k+" ") {
			out = append(out, f)
		}
	}
	return out
}

func (x *conn) createIndexes(q *search, ns string, c *collection, cmd doc, made bool) doc {
	l, _ := cmd.get("indexes").(array)
	if len(l) == 0 {
		return failure(2, "BadValue", "Must specify at least one index to create")
	}
	before := len(c.allIndexes())
	for _, v := range l {
		d, _ := v.(doc)
		if d.str("name") == "" || rank(d.get("key")) != 4 {
			return failure(9, "FailedToParse", "Error in specification "+shown(d)+" :: caused by :: The 'name' field is a required property of an index specification")
		}
		spec := append(doc{{"v", 2}}, slices.DeleteFunc(slices.Clone(d), func(f field) bool { return f.k == "v" || f.k == "ns" })...)
		same := false
		for _, old := range c.allIndexes() {
			alike := q.order(full(slices.Clone(spec).with("name", "")), full(slices.Clone(old).with("name", ""))) == 0
			switch {
			case alike && (old.str("name") == d.str("name") || old.str("name") == "_id_"):
				same = true
			case old.str("name") == d.str("name"):
				return failure(86, "IndexKeySpecsConflict", "An existing index has the same name as the requested index. When index names are not specified, they are auto generated and can cause conflicts. Please refer to our documentation. Requested index: "+shown(full(spec))+", existing index: "+shown(full(old)))
			case alike:
				return failure(85, "IndexOptionsConflict", "Index already exists with a different name: "+old.str("name"))
			}
		}
		if same {
			continue
		}
		if e := x.st.index(q, ns, c, spec); e != nil {
			if e.get("code") == 11000 {
				id := make([]byte, 16)
				_, _ = rand.Read(id)
				*e = e.with("errmsg", fmt.Sprintf("Index build failed: %s: Collection %s ( %s ) :: caused by :: %s", hyphens(id), ns, dashes(x.uuid(ns).b[5:]), e.str("errmsg")))
			}
			return *e
		}
	}
	r := doc{{"numIndexesBefore", before}, {"numIndexesAfter", len(c.allIndexes())}}
	if before == len(c.allIndexes()) {
		r = append(r, field{"note", "all indexes already exist"})
	} else {
		r = append(r, field{"createdCollectionAutomatically", made})
	}
	return append(r, field{"ok", 1.0})
}

// hyphens writes 16 bytes as a UUID of the kind that is made by chance, and dashes any 16 bytes.
func hyphens(b []byte) string {
	u := slices.Clone(b[:16])
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	return dashes(u)
}

func dashes(u []byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func (x *conn) dropIndexes(q *search, ns string, c *collection, what any) doc {
	if c == nil {
		return failure(26, "NamespaceNotFound", "ns not found "+ns)
	}
	n := len(c.allIndexes())
	if what == "*" {
		for len(c.indexes) > 0 {
			x.st.unindex(c, len(c.indexes)-1)
		}
		return doc{{"nIndexesWas", n}, {"msg", "non-_id indexes dropped for collection"}, {"ok", 1.0}}
	}
	l, isList := what.(array)
	if !isList {
		l = array{what}
	}
	for _, w := range l {
		s, isName := w.(string)
		if s == "_id_" || !isName && q.order(w, byID.get("key")) == 0 {
			return failure(72, "InvalidOptions", "cannot drop _id index")
		}
		i := slices.IndexFunc(c.indexes, func(d doc) bool { return isName && d.str("name") == s || !isName && q.order(d.get("key"), w) == 0 })
		if i < 0 && isName {
			return failure(27, "IndexNotFound", "index not found with name ["+s+"]")
		}
		if i < 0 {
			return failure(27, "IndexNotFound", "can't find index with key: "+shown(w))
		}
		x.st.unindex(c, i)
	}
	return doc{{"nIndexesWas", n}, {"ok", 1.0}}
}
