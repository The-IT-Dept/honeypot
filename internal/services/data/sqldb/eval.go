package sqldb

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Error is an SQL error: MySQL's number, the SQLSTATE, and the message.
type Error struct {
	Code   int
	State  string
	Msg    string
	Detail string
}

func (e *Error) Error() string { return e.Msg }

// Result is what one statement gives back. Cols is nil when it has no result set.
type Result struct {
	Cols     []Column
	Rows     [][]Value
	Tag      string // PostgreSQL's command tag
	Affected int
	Notice   string
	Err      *Error
	Copy     *Copy
}

// Copy asks the server to move rows over the connection (PostgreSQL's COPY … STDIN and STDOUT).
type Copy struct {
	In   bool
	Text string                      // out: what to send
	Take func(lines []string) *Error // in: receives the rows
}

// Session is one connection's view of a store.
type Session struct {
	D       Dialect
	Deps    svc.Deps
	Sess    *svc.Session
	Store   *Store
	DB      string // the current database
	User    string
	Host    string // the client's address
	ID      int    // the connection's number
	Version string
	Args    []Value // for $1 and ?

	ctx   context.Context
	vars  map[string]Value
	steps int
	bytes int
	dry   bool // only describing: nothing may happen
	tx    bool
	nest  int // queries inside queries
}

// InTx reports whether a transaction is open.
func (s *Session) InTx() bool { return s.tx }

const (
	maxSteps = 3_000_000
	maxBytes = 8 << 20 // of results and strings one request may make
)

// scope is a row being looked at, with those of the queries around it.
type scope struct {
	names []string // of each table
	cols  [][]Column
	rows  [][]Value
	loose bool    // a column nobody has is NULL
	group []scope // the rows of a group, for aggregates
	outer *scope
}

// The evaluator panics with *Error; Exec catches it.
func (s *Session) fail(e *Error) { panic(e) }

func (s *Session) step() {
	if s.steps++; s.steps > maxSteps || s.steps%4096 == 0 && s.ctx.Err() != nil {
		s.fail(s.errTimeout())
	}
}

// made charges for a string that was built.
func (s *Session) made(v string) Value {
	if s.bytes += len(v); s.bytes > maxBytes {
		s.fail(s.errTimeout())
	}
	return text(v)
}

func (s *Session) eval(x expr, sc *scope) Value {
	s.step()
	switch x := x.(type) {
	case lit:
		return x.v
	case column:
		return s.lookup(x, sc)
	case vari:
		return s.variable(x.name)
	case arg:
		i := x.n - 1
		if i >= 0 && i < len(s.Args) {
			return s.Args[i]
		}
		return Value{}
	case unary:
		v := s.eval(x.x, sc)
		switch x.op {
		case "true":
			return s.boolean(v.truth())
		case "-":
			if v.T == Null {
				return v
			}
			return float(-v.num())
		case "+":
			return v
		case "~":
			return integer(^int64(v.num()))
		}
		if v.T == Null {
			return v
		}
		return s.boolean(!v.truth())
	case binary:
		return s.binary(x, sc)
	case in:
		return s.in(x, sc)
	case between:
		v, lo, hi := s.eval(x.x, sc), s.eval(x.lo, sc), s.eval(x.hi, sc)
		return s.boolean((compare(v, lo, false) >= 0 && compare(v, hi, false) <= 0) != x.not)
	case cast:
		return s.cast(s.eval(x.x, sc), x.to)
	case when:
		var of Value
		if x.of != nil {
			of = s.eval(x.of, sc)
		}
		for i, c := range x.cond {
			v := s.eval(c, sc)
			if x.of == nil && v.truth() || x.of != nil && v.T != Null && of.T != Null && compare(of, v, s.D == MySQL) == 0 {
				return s.eval(x.then[i], sc)
			}
		}
		if x.other != nil {
			return s.eval(x.other, sc)
		}
		return Value{}
	case sub:
		_, rows := s.run(x.q, sc)
		if x.exists {
			return s.boolean(len(rows) > 0)
		}
		if len(rows) == 0 || len(rows[0]) == 0 {
			return Value{}
		}
		return rows[0][0]
	case call:
		return s.call(x, sc)
	}
	return Value{}
}

func (s *Session) lookup(c column, sc *scope) Value {
	loose := false
	for o := sc; o != nil; o = o.outer {
		loose = loose || o.loose
		for i, n := range o.names {
			if c.table != "" && !strings.EqualFold(c.table, n) {
				continue
			}
			for j, k := range o.cols[i] {
				if strings.EqualFold(k.Name, c.name) {
					if o.rows[i] == nil { // the empty side of a LEFT JOIN
						return Value{}
					}
					return o.rows[i][j]
				}
			}
			if c.table == "" && strings.EqualFold(c.name, n) && len(o.cols[i]) > 0 && o.rows[i] != nil && s.D == Postgres { // the whole row
				return o.rows[i][0]
			}
		}
	}
	if !loose {
		s.fail(s.errNoColumn(c.name))
	}
	return Value{}
}

func (s *Session) binary(x binary, sc *scope) Value {
	if x.op == "and" || x.op == "or" {
		l := s.eval(x.l, sc)
		if (x.op == "or") == l.truth() && l.T != Null {
			return s.boolean(x.op == "or")
		}
		r := s.eval(x.r, sc)
		if (x.op == "or") == r.truth() && r.T != Null {
			return s.boolean(x.op == "or")
		}
		if l.T == Null || r.T == Null {
			return Value{}
		}
		return s.boolean(x.op == "and")
	}
	l, r := s.eval(x.l, sc), s.eval(x.r, sc)
	switch x.op {
	case "is":
		return s.boolean(l.T == r.T)
	case "<=>":
		return s.boolean(l.T == Null && r.T == Null || l.T != Null && r.T != Null && compare(l, r, true) == 0)
	}
	if l.T == Null || r.T == Null {
		return Value{}
	}
	fold := s.D == MySQL
	switch x.op {
	case "=", "==":
		return s.boolean(compare(l, r, fold) == 0)
	case "<>", "!=":
		return s.boolean(compare(l, r, fold) != 0)
	case "<":
		return s.boolean(compare(l, r, fold) < 0)
	case ">":
		return s.boolean(compare(l, r, fold) > 0)
	case "<=":
		return s.boolean(compare(l, r, fold) <= 0)
	case ">=":
		return s.boolean(compare(l, r, fold) >= 0)
	case "xor":
		return s.boolean(l.truth() != r.truth())
	case "any":
		for e := range strings.SplitSeq(strings.Trim(r.S, "{}"), ",") {
			if e == l.S {
				return s.boolean(true)
			}
		}
		return s.boolean(false)
	case "like", "ilike":
		s.steps += (len(l.S) + 1) * (len(r.S) + 1) / 64
		return s.boolean(like(l.S, r.S, fold || x.op == "ilike"))
	case "~", "!~", "~*", "!~*", "regexp", "rlike":
		return s.boolean(s.match(l.S, r.S, fold || strings.HasSuffix(x.op, "*")) != strings.HasPrefix(x.op, "!"))
	case "||":
		if s.D == MySQL {
			return s.boolean(l.truth() || r.truth())
		}
		return s.made(l.S + r.S)
	case "+":
		return float(l.num() + r.num())
	case "-":
		return float(l.num() - r.num())
	case "*":
		return float(l.num() * r.num())
	case "/", "div", "%", "mod":
		a, b := l.num(), r.num()
		if b == 0 {
			if s.D == Postgres {
				s.fail(&Error{1365, "22012", "division by zero", ""})
			}
			return Value{}
		}
		whole := s.D == Postgres && l.T == Int && r.T == Int || x.op == "div"
		switch {
		case x.op == "%" || x.op == "mod":
			if int64(b) == 0 {
				return Value{}
			}
			return integer(int64(a) % int64(b))
		case whole:
			return integer(int64(a / b))
		}
		return float(a / b)
	case "&":
		return integer(int64(l.num()) & int64(r.num()))
	case "|":
		return integer(int64(l.num()) | int64(r.num()))
	case "^":
		return integer(int64(l.num()) ^ int64(r.num()))
	case "[]":
		p := strings.Split(strings.Trim(l.S, "{}"), ",")
		if i := int(r.num()); i >= 1 && i <= len(p) {
			return text(p[i-1])
		}
	}
	return Value{}
}

// match runs a regular expression. Go's take time in proportion to the text, whatever the pattern.
func (s *Session) match(v, pattern string, fold bool) bool {
	if len(pattern) > 1024 {
		return false
	}
	if fold {
		pattern = "(?i)" + pattern
	}
	s.steps += (len(v) + 1000) * (len(pattern) + 1) / 256
	re, err := regexp.Compile(pattern)
	return err == nil && re.MatchString(v)
}

func (s *Session) in(x in, sc *scope) Value {
	v := s.eval(x.x, sc)
	if v.T == Null {
		return v
	}
	if x.sub != nil {
		_, rows := s.run(x.sub, sc)
		for _, r := range rows {
			if s.step(); len(r) > 0 && r[0].T != Null && compare(v, r[0], s.D == MySQL) == 0 {
				return s.boolean(!x.not)
			}
		}
		return s.boolean(x.not)
	}
	for _, e := range x.list {
		if w := s.eval(e, sc); w.T != Null && compare(v, w, s.D == MySQL) == 0 {
			return s.boolean(!x.not)
		}
	}
	return s.boolean(x.not)
}

func (s *Session) cast(v Value, to string) Value {
	if v.T == Null {
		return v
	}
	switch to {
	case "int", "integer", "bigint", "smallint", "int4", "int8", "int2", "signed", "unsigned", "oid", "int32", "int64", "uint64":
		return integer(int64(v.num()))
	case "numeric", "decimal", "float", "float8", "real", "double", "float64":
		return number(v)
	case "bool", "boolean":
		l := strings.ToLower(v.S)
		return s.boolean(v.truth() || l == "t" || l == "true" || l == "yes" || l == "on")
	case "regclass", "regtype", "regproc", "regnamespace":
		return text(v.S)
	}
	if v.T == Bool && s.D == Postgres {
		return text(map[bool]string{true: "true", false: "false"}[v.S == "t"])
	}
	return Value{v.S, Text}
}

var aggregates = map[string]bool{"count": true, "max": true, "min": true, "sum": true, "avg": true, "group_concat": true, "string_agg": true, "array_agg": true}

func aggregate(x expr) bool {
	some := func(l ...expr) bool {
		for _, e := range l {
			if e != nil && aggregate(e) {
				return true
			}
		}
		return false
	}
	switch x := x.(type) {
	case call:
		return aggregates[x.name] || some(x.args...)
	case binary:
		return some(x.l, x.r)
	case unary:
		return some(x.x)
	case cast:
		return some(x.x)
	case when:
		return some(x.of, x.other) || some(x.cond...) || some(x.then...)
	}
	return false
}

// joined is one source's columns and rows.
type joined struct {
	name string
	cols []Column
	rows [][]Value

	loose bool
}

func (s *Session) open(f source, sc *scope) joined {
	switch {
	case f.sub != nil:
		c, r := s.run(f.sub, sc)
		return joined{name: f.alias, cols: c, rows: r}
	case f.fn != nil:
		c, r := s.rowsOf(*f.fn, sc)
		return joined{name: f.name(), cols: c, rows: r}
	case strings.EqualFold(f.table, "dual"):
		return joined{name: "dual", rows: [][]Value{{}}}
	}
	t := s.find(f.schema, f.table)
	return joined{f.name(), t.Cols, t.Rows, t.loose}
}

func (s *Session) run(q *query, outer *scope) ([]Column, [][]Value) {
	cols, rows := s.one(q, outer)
	if q.union != nil {
		_, more := s.run(q.union, outer)
		for _, r := range more {
			if len(r) != len(cols) {
				s.fail(&Error{1222, "21000", s.words("The used SELECT statements have a different number of columns", "each UNION query must have the same number of columns"), ""})
			}
		}
		rows = append(rows[:len(rows):len(rows)], more...)
	}
	return cols, rows
}

func (s *Session) one(q *query, outer *scope) ([]Column, [][]Value) {
	defer func(n int) { s.nest = n }(s.nest)
	if s.nest++; s.nest > 40 {
		s.fail(s.errTimeout())
	}
	if q.values != nil {
		return s.constants(q, outer)
	}
	var tabs []joined
	base := &scope{outer: outer}
	for _, f := range q.from {
		t := s.open(f, outer)
		tabs = append(tabs, t)
		base.names, base.cols = append(base.names, t.name), append(base.cols, t.cols)
		base.loose = base.loose || t.loose
	}
	items := s.expand(q, tabs)
	var hits []scope
	row := make([][]Value, len(tabs))
	var walk func(i int)
	walk = func(i int) {
		if i == len(tabs) {
			sc := *base
			sc.rows = append([][]Value(nil), row...)
			if q.where == nil || s.eval(q.where, &sc).truth() {
				if s.bytes += 64; s.bytes > maxBytes {
					s.fail(s.errTimeout())
				}
				hits = append(hits, sc)
			}
			return
		}
		found := false
		for _, r := range tabs[i].rows {
			s.step()
			row[i] = r
			if on := q.from[i].on; on != nil {
				sc := scope{names: base.names[:i+1], cols: base.cols[:i+1], rows: row[:i+1], loose: base.loose, outer: outer}
				if !s.eval(on, &sc).truth() {
					continue
				}
			}
			found = true
			walk(i + 1)
		}
		if row[i] = nil; !found && q.from[i].left {
			walk(i + 1)
		}
	}
	walk(0)
	hits = s.gather(q, items, base, hits)
	return s.project(q, items, base, hits)
}

func (s *Session) constants(q *query, outer *scope) (cols []Column, rows [][]Value) {
	for _, v := range q.values {
		var r []Value
		for _, x := range v {
			r = append(r, s.eval(x, outer))
		}
		rows = append(rows, r)
	}
	for i := range rows[0] {
		cols = append(cols, Column{"column" + integer(i+1).S, rows[0][i].T})
	}
	return cols, rows
}

// expand replaces * with the columns it stands for.
func (s *Session) expand(q *query, tabs []joined) []item {
	var out []item
	for _, it := range q.items {
		if !it.star {
			out = append(out, it)
			continue
		}
		if len(tabs) == 0 {
			s.fail(&Error{1096, "HY000", s.words("No tables used", "SELECT * with no tables specified is not valid"), ""})
		}
		for _, t := range tabs {
			if it.table != "" && !strings.EqualFold(it.table, t.name) {
				continue
			}
			for _, c := range t.cols {
				out = append(out, item{x: column{t.name, c.Name}, name: c.Name})
			}
		}
	}
	return out
}

// gather turns rows into groups when the query has them.
func (s *Session) gather(q *query, items []item, base *scope, hits []scope) []scope {
	agg := len(q.group) > 0 || q.having != nil
	for _, it := range items {
		agg = agg || aggregate(it.x)
	}
	if !agg {
		return hits
	}
	if len(q.group) == 0 {
		g := *base
		g.rows = make([][]Value, len(base.names))
		if len(hits) > 0 {
			g.rows = hits[0].rows
		}
		g.group = append([]scope{}, hits...)
		return []scope{g}
	}
	var out []scope
	at := map[string]int{}
	for _, h := range hits {
		var k strings.Builder
		for _, x := range q.group {
			if l, ok := x.(lit); ok && l.v.T == Int { // GROUP BY 1
				if i := int(l.v.num()); i >= 1 && i <= len(items) {
					x = items[i-1].x
				}
			}
			k.WriteString(s.eval(s.unalias(x, items), &h).S + "\x00")
		}
		i, ok := at[k.String()]
		if !ok {
			i = len(out)
			at[k.String()] = i
			g := h
			g.group = []scope{}
			out = append(out, g)
		}
		out[i].group = append(out[i].group, h)
	}
	if q.having != nil {
		keep := out[:0]
		for _, g := range out {
			if s.eval(q.having, &g).truth() {
				keep = append(keep, g)
			}
		}
		out = keep
	}
	return out
}

// unalias lets ORDER BY and GROUP BY name a column of the result.
func (s *Session) unalias(x expr, items []item) expr {
	if c, ok := x.(column); ok && c.table == "" {
		for _, it := range items {
			if strings.EqualFold(it.name, c.name) {
				return it.x
			}
		}
	}
	return x
}

func (s *Session) project(q *query, items []item, base *scope, hits []scope) ([]Column, [][]Value) {
	type sorted struct{ row, by []Value }
	var out []sorted
	seen := map[string]bool{}
	for _, h := range hits {
		var o sorted
		for _, it := range items {
			v := s.eval(it.x, &h)
			if s.bytes += len(v.S) + 24; s.bytes > maxBytes {
				s.fail(s.errTimeout())
			}
			o.row = append(o.row, v)
		}
		if q.distinct {
			var k strings.Builder
			for _, v := range o.row {
				k.WriteString(v.S + "\x00")
			}
			if seen[k.String()] {
				continue
			}
			seen[k.String()] = true
		}
		for _, b := range q.order {
			if l, ok := b.x.(lit); ok && l.v.T == Int {
				i := int(l.v.num())
				if i < 1 || i > len(items) {
					s.fail(&Error{1054, "42S22", s.words("Unknown column '"+l.v.S+"' in 'order clause'", "ORDER BY position "+l.v.S+" is not in select list"), ""})
				}
				o.by = append(o.by, o.row[i-1])
				continue
			}
			o.by = append(o.by, s.eval(s.unalias(b.x, items), &h))
		}
		out = append(out, o)
	}
	sort.SliceStable(out, func(i, j int) bool {
		for k, b := range q.order {
			if c := compare(out[i].by[k], out[j].by[k], true); c != 0 {
				return (c < 0) != b.desc
			}
		}
		return false
	})
	from, to := 0, len(out)
	if q.offset != nil {
		from = max(0, min(to, int(min(s.eval(q.offset, base).num(), 1e9))))
	}
	if q.limit != nil {
		if v := s.eval(q.limit, base); v.T != Null {
			to = min(to, from+int(max(0, min(v.num(), 1e9))))
		}
	}
	var rows [][]Value
	for _, o := range out[from:to] {
		rows = append(rows, o.row)
	}
	cols := make([]Column, len(items))
	for i, it := range items {
		cols[i] = Column{it.name, s.typeOf(it.x, base)}
		if cols[i].Type == Null {
			cols[i].Type = Text
			for _, r := range rows {
				if r[i].T != Null {
					cols[i].Type = r[i].T
					break
				}
			}
		}
	}
	return cols, rows
}

// typeOf gives the type of a plain column, and Null for anything that has to be seen first.
func (s *Session) typeOf(x expr, sc *scope) Type {
	c, ok := x.(column)
	if !ok {
		return Null
	}
	for i, n := range sc.names {
		if c.table != "" && !strings.EqualFold(c.table, n) {
			continue
		}
		for _, k := range sc.cols[i] {
			if strings.EqualFold(k.Name, c.name) {
				return k.Type
			}
		}
	}
	return Null
}
