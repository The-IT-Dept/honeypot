package mongodb

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

type database struct{ colls map[string][]doc }

// store is what one source sees. Documents are never changed, only replaced.
type store struct {
	mu  sync.Mutex
	q   *wire.Quota
	dbs map[string]*database
}

const (
	maxDBs   = 64
	maxColls = 128
)

// newID makes an ObjectId from the seed.
func newID(m *identity.Machine, label string, at time.Time) oid {
	var o oid
	b, _ := hex.DecodeString(fmt.Sprintf("%08x", uint32(at.Unix())) + m.Seed.Hex("mongo/process", 10) + m.Seed.Hex("mongo/"+label, 6))
	copy(o[:], b)
	return o
}

// demo is the same company as the SQL servers know, as documents.
func demo(m *identity.Machine) map[string]map[string][]doc {
	out := map[string]map[string][]doc{"admin": {"system.version": {{{"_id", "featureCompatibilityVersion"}, {"version", "7.0"}}}}, "config": {"system.sessions": nil}, "local": {"startup_log": nil}}
	for _, d := range sqldb.Demo(m, sqldb.MySQL) {
		name := map[string]string{"inference": "gateway", "billing": "billing"}[d.Name]
		out[name] = map[string][]doc{}
		for _, t := range d.Tables {
			for i, r := range t.Rows {
				x := doc{{"_id", newID(m, fmt.Sprint(t.Name, i), m.Installed.Add(time.Duration(i)*time.Hour))}}
				for j, c := range t.Cols {
					switch v := r[j]; c.Type {
					case sqldb.Int:
						var n int64
						_, _ = fmt.Sscan(v.S, &n)
						x = append(x, field{c.Name, int32(n)})
					case sqldb.Float:
						var f float64
						_, _ = fmt.Sscan(v.S, &f)
						x = append(x, field{c.Name, f})
					case sqldb.Time:
						at, err := time.Parse(time.DateTime, v.S)
						if err != nil {
							at, _ = time.Parse(time.DateOnly, v.S)
						}
						x = append(x, field{c.Name, at})
					default:
						x = append(x, field{c.Name, v.S})
					}
				}
				out[name][t.Name] = append(out[name][t.Name], x)
			}
		}
	}
	return out
}

func newStore(base map[string]map[string][]doc, q *wire.Quota) *store {
	s := &store{q: q, dbs: map[string]*database{}}
	for n, d := range base {
		c := map[string][]doc{}
		for k, v := range d {
			c[k] = slices.Clip(v)
		}
		s.dbs[n] = &database{c}
	}
	return s
}

func (s *store) coll(db, name string) []doc {
	if d := s.dbs[db]; d != nil {
		return d.colls[name]
	}
	return nil
}

// insert adds documents of the given size, making the database and collection if need be.
func (s *store) insert(db, name string, docs []doc, size int) bool {
	if len(db) > 64 || len(name) > 256 || !s.q.Add(size+256) {
		return false
	}
	d := s.dbs[db]
	if d == nil {
		if len(s.dbs) >= maxDBs {
			return false
		}
		d = &database{map[string][]doc{}}
		s.dbs[strings.Clone(db)] = d
	}
	if _, ok := d.colls[name]; !ok && len(d.colls) >= maxColls {
		return false
	}
	d.colls[strings.Clone(name)] = append(slices.Clip(d.colls[name]), docs...)
	return true
}

func names[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// matches tests a document against a filter: equality, and the usual operators. An operator it does not know matches.
func matches(d doc, filter doc, depth int) bool {
	for _, f := range filter {
		if depth > 8 {
			return true
		}
		if f.k == "$or" || f.k == "$and" {
			l, _ := f.v.(array)
			some, all := false, true
			for _, x := range l {
				sub, _ := x.(doc)
				ok := matches(d, sub, depth+1)
				some, all = some || ok, all && ok
			}
			if f.k == "$or" && !some || f.k == "$and" && !all {
				return false
			}
			continue
		}
		if strings.HasPrefix(f.k, "$") {
			continue
		}
		have := d.get(f.k)
		if ops, ok := f.v.(doc); ok && len(ops) > 0 && strings.HasPrefix(ops[0].k, "$") {
			for _, o := range ops {
				if !operator(have, o) {
					return false
				}
			}
			continue
		}
		if !equal(have, f.v) {
			return false
		}
	}
	return true
}

func operator(have any, o field) bool {
	a, x := number(have)
	b, y := number(o.v)
	switch o.k {
	case "$gt":
		return x && y && a > b
	case "$gte":
		return x && y && a >= b
	case "$lt":
		return x && y && a < b
	case "$lte":
		return x && y && a <= b
	case "$ne":
		return !equal(have, o.v)
	case "$exists":
		return o.v == true == (have != nil)
	case "$in":
		l, _ := o.v.(array)
		return slices.ContainsFunc(l, func(v any) bool { return equal(have, v) })
	}
	return true
}

func equal(a, b any) bool {
	if x, ok := number(a); ok {
		y, ok := number(b)
		return ok && x == y
	}
	switch a := a.(type) {
	case string:
		b, ok := b.(string)
		return ok && a == b
	case bool:
		b, ok := b.(bool)
		return ok && a == b
	case oid:
		b, ok := b.(oid)
		return ok && a == b
	case time.Time:
		b, ok := b.(time.Time)
		return ok && a.Equal(b)
	case nil:
		return b == nil
	}
	return false
}
