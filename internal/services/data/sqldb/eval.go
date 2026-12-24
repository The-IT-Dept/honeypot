package sqldb

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Error is an SQL error: MySQL's number, the SQLSTATE, and the message. The rest is what PostgreSQL says besides.
type Error struct {
	Code                int
	State               string
	Msg                 string
	Detail, Hint, Where string
	Pos                 int // the character of the request it is about, from 1

	at int // the same as a byte offset, until Exec works out Pos
}

func fault(code int, state, msg, detail string) *Error {
	return &Error{Code: code, State: state, Msg: msg, Detail: detail}
}

func (e *Error) hint(h string) *Error {
	e.Hint = h
	return e
}

// here says where in the request an error is.
func (e *Error) here(at int) *Error {
	e.at = at
	return e
}

// place turns the byte offset into what the client is told. Offset 0 can only be that of a statement's first word.
func (e *Error) place(src string) {
	if e.at > 0 || e.State == "42601" {
		e.Pos = 1 + utf8.RuneCountInString(src[:min(e.at, len(src))])
	}
}

func (e *Error) Error() string { return e.Msg }

// Result is what one statement gives back. Cols is nil when it has no result set.
type Result struct {
	Cols     []Column
	Rows     [][]Value
	Tag      string // PostgreSQL's command tag
	Affected int
	LastID   int64 // MySQL's insert id
	Notices  []string
	Err      *Error
	Copy     *Copy
}

// Copy asks the server to move rows over the connection (PostgreSQL's COPY … STDIN and STDOUT).
type Copy struct {
	In   bool
	Text string                              // out: what to send
	Take func(data string) (n int, e *Error) // in: receives everything that was sent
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
	Args    []Value           // for $1 and ?
	Facts   map[string]string // status variables that only the server around it knows

	ctx     context.Context
	src     string // the request
	vars    map[string]Value
	steps   int
	bytes   int
	dry     bool // only describing: nothing may happen
	tx      *snapshot
	failed  bool // PostgreSQL: nothing more happens until the transaction ends
	nest    int  // queries inside queries
	with    map[string]joined
	slots   []Value // of the functions that return a set
	notices []string
	named   map[string]Value // the arguments of the function being run
	calls   int              // functions inside functions
	last    int64            // MySQL's last_insert_id
	found   int              // rows of the last query
	changed int              // by the last statement, or -1
	open    []descriptor     // of large objects
	stored  map[string]string
	clause  string // the part of the statement being worked out, or "" for the list of columns
}

// Tx is the transaction as PostgreSQL tells its client: none, one open, or one that failed.
func (s *Session) Tx() byte {
	switch {
	case s.failed:
		return 'E'
	case s.tx != nil:
		return 'T'
	}
	return 'I'
}

const (
	maxSteps = 3_000_000
	maxBytes = 16 << 20 // of results and strings one request may make
)

// scope is a row being looked at, with those of the queries around it.
type scope struct {
	names []string // of each table
	real  []string // what each is called without its alias, or nil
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
	case assign:
		v := s.eval(x.x, sc)
		s.setVar(strings.ToLower(x.name), v)
		return v
	case slot:
		if x.n < len(s.slots) {
			return s.slots[x.n]
		}
		return Value{}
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
			if v.T == Int || v.T == Float {
				if m, ok := strings.CutPrefix(v.S, "-"); ok {
					return Value{m, v.T}
				}
				if v.num() != 0 {
					return Value{"-" + v.S, v.T}
				}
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
		return s.convert(s.eval(x.x, sc), x.to)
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
		if x.array {
			var all []expr
			for _, r := range rows {
				all = append(all, lit{r[0]})
			}
			return s.call(call{name: "array", args: all}, sc)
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
			if c.name == "tableoid" && s.D == Postgres && i < len(o.real) && o.real[i] != "" {
				id, _ := s.oid(o.real[i])
				return integer(id)
			}
			if c.table == "" && strings.EqualFold(c.name, n) && len(o.cols[i]) > 0 && o.rows[i] != nil && s.D == Postgres { // the whole row
				return o.rows[i][0]
			}
		}
	}
	if v, ok := s.named[strings.ToLower(c.name)]; ok && c.table == "" {
		return v
	}
	if !loose {
		s.fail(s.errNoColumn(c))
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
	if s.D == Postgres { // text is read as what the other side is
		l, r = s.meet(l, r), s.meet(r, l)
	}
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
		if l.T == Bytes && r.T == Bytes {
			s.made(l.S + r.S)
			return Value{l.S + r.S, Bytes}
		}
		return s.made(l.Text() + r.Text())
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
				s.fail(fault(1365, "22012", "division by zero", ""))
			}
			return Value{}
		}
		places := -1
		switch _, point, _ := strings.Cut(l.S, "."); s.D {
		case MySQL:
			places = min(len(point), 26) + 4
		case Postgres:
			places = 16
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
		return Value{strconv.FormatFloat(a/b, 'f', places, 64), Float}
	case "&":
		return integer(int64(l.num()) & int64(r.num()))
	case "|":
		return integer(int64(l.num()) | int64(r.num()))
	case "^":
		if s.D == Postgres {
			return s.power(l, r)
		}
		return integer(int64(l.num()) ^ int64(r.num()))
	case "->", "->>":
		return s.member(l.S, r, x.op == "->>")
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

// meet reads v as the kind of value that o is, if v is text.
func (s *Session) meet(v, o Value) Value {
	if v.T != Text {
		return v
	}
	switch o.T {
	case Bytes:
		if b, ok := bytea(v); ok {
			return b
		}
	case Int:
		if _, err := strconv.ParseFloat(strings.TrimSpace(v.S), 64); err != nil {
			if n, ok := s.oid(v.S); ok { // 'users'::regclass
				return integer(n)
			}
		}
	case Bool:
		if w := strings.ToLower(v.S); w == "t" || w == "true" || w == "1" || w == "on" || w == "yes" {
			return s.boolean(true)
		}
		return s.boolean(false)
	}
	return v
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
	case in:
		return some(append(x.list[:len(x.list):len(x.list)], x.x)...)
	case between:
		return some(x.x, x.lo, x.hi)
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
	table string // its real name, for a table
}

// from opens one source of a query.
func (s *Session) from(f source, sc *scope) (j joined) {
	defer func() {
		for i, n := range f.cols[:min(len(f.cols), len(j.cols))] {
			if i == 0 {
				j.cols = slices.Clone(j.cols)
			}
			j.cols[i].Name = n
		}
	}()
	if c, ok := s.with[strings.ToLower(f.table)]; ok && f.schema == "" && f.sub == nil && f.fn == nil {
		c.name = f.name()
		return c
	}
	switch {
	case f.sub != nil:
		c, r := s.run(f.sub, sc)
		return joined{name: f.alias, cols: c, rows: r}
	case f.fn != nil:
		c, r := s.rowsOf(*f.fn, sc)
		if len(c) == 1 && f.alias != "" && s.D == Postgres { // the column is called what the table is
			c = []Column{{f.alias, c[0].Type}}
		}
		return joined{name: f.name(), cols: c, rows: r}
	case strings.EqualFold(f.table, "dual"):
		return joined{name: "dual", rows: [][]Value{{}}}
	}
	t := s.findAt(f.schema, f.table, f.at)
	return joined{f.name(), t.Cols, t.Rows, t.loose, t.Name}
}

// key tells rows apart.
func key(row []Value) string {
	var b strings.Builder
	for _, v := range row {
		b.WriteString(v.S)
		b.WriteByte(byte(v.T))
		b.WriteByte(0)
	}
	return b.String()
}

func (s *Session) run(q *query, outer *scope) ([]Column, [][]Value) {
	if len(q.with) > 0 {
		defer func(w map[string]joined) { s.with = w }(s.with)
		if s.with = maps.Clone(s.with); s.with == nil {
			s.with = map[string]joined{}
		}
		for _, c := range q.with {
			s.common(c, q.recursive, outer)
		}
	}
	if len(q.parts) == 0 {
		return s.one(q, outer)
	}
	cols, rows := s.run(q.from[0].sub, outer)
	for _, p := range q.parts {
		_, more := s.run(p.q, outer)
		for _, r := range more {
			if len(r) != len(cols) {
				s.fail(fault(1222, map[bool]string{true: "21000", false: "42601"}[s.D == MySQL], s.words("The used SELECT statements have a different number of columns", "each "+strings.ToUpper(p.op)+" query must have the same number of columns"), ""))
			}
		}
		rows = s.combine(p, rows, more)
	}
	return cols, rows
}

// combine is UNION, EXCEPT and INTERSECT.
func (s *Session) combine(p part, a, b [][]Value) [][]Value {
	if p.op == "union" && p.all {
		return append(a[:len(a):len(a)], b...)
	}
	in, seen := map[string]bool{}, map[string]bool{}
	if p.op == "union" {
		a = append(a[:len(a):len(a)], b...)
	} else {
		for _, r := range b {
			in[key(r)] = true
		}
	}
	var out [][]Value
	for _, r := range a {
		s.step()
		k := key(r)
		if seen[k] && !p.all || p.op == "except" && in[k] || p.op == "intersect" && !in[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

// maxRecursion is how many rows WITH RECURSIVE may make. The real thing makes only those a LIMIT asks for.
const maxRecursion = 20_000

// common works out one query of a WITH.
func (s *Session) common(c cte, recursive bool, outer *scope) {
	name := strings.ToLower(c.name)
	rename := func(cols []Column) []Column {
		cols = slices.Clone(cols)
		for i := range min(len(c.cols), len(cols)) {
			cols[i].Name = c.cols[i]
		}
		return cols
	}
	if u := c.q; recursive && len(u.from) == 1 && u.from[0].sub != nil && len(u.from[0].sub.parts) == 1 {
		u = u.from[0].sub
		cols, all := s.run(u.from[0].sub, outer)
		cols = rename(cols)
		for work := all; len(work) > 0 && len(all) < maxRecursion; {
			s.with[name] = joined{name: name, cols: cols, rows: work}
			_, more := s.run(u.parts[0].q, outer)
			if s.bytes += 64 * len(more); s.bytes > maxBytes {
				s.fail(s.errTimeout())
			}
			if !u.parts[0].all {
				more = s.combine(part{op: "except"}, more, all)
			}
			work, all = more, append(all[:len(all):len(all)], more...)
		}
		s.with[name] = joined{name: name, cols: cols, rows: all}
		return
	}
	cols, rows := s.run(c.q, outer)
	s.with[name] = joined{name: name, cols: rename(cols), rows: rows}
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
	for _, f := range q.from {
		tabs = append(tabs, s.from(f, outer))
	}
	return s.over(q, tabs, outer)
}

// over answers a query about tables that are open.
func (s *Session) over(q *query, tabs []joined, outer *scope) ([]Column, [][]Value) {
	defer func(c string) { s.clause = c }(s.clause)
	s.clause = "where clause"
	base := &scope{outer: outer}
	for _, t := range tabs {
		base.names, base.cols, base.real = append(base.names, t.name), append(base.cols, t.cols), append(base.real, t.table)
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
				s.clause = "on clause"
				ok := s.eval(on, &sc).truth()
				if s.clause = "where clause"; !ok {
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
	s.clause = "group statement"
	hits = s.gather(q, items, base, hits)
	s.clause = ""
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
			s.fail(fault(1096, "HY000", s.words("No tables used", "SELECT * with no tables specified is not valid"), ""))
		}
		for _, t := range tabs {
			if it.table != "" && !strings.EqualFold(it.table, t.name) {
				continue
			}
			for _, c := range t.cols {
				out = append(out, item{x: column{table: t.name, name: c.Name}, name: c.Name})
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
		s.lonely(items, base)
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
			k.WriteString(key([]Value{s.eval(s.unalias(x, items), &h)}))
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

// lonely refuses a column beside an aggregate over everything, which has no one value.
func (s *Session) lonely(items []item, base *scope) {
	for i, it := range items {
		c, ok := it.x.(column)
		if !ok || len(base.names) == 0 || s.D == ClickHouse {
			continue
		}
		t := base.names[0] + "." + c.name
		if s.D == Postgres {
			s.fail(fault(0, "42803", `column "`+t+`" must appear in the GROUP BY clause or be used in an aggregate function`, "").here(c.at))
		}
		s.fail(fault(1140, "42000", "In aggregated query without GROUP BY, expression #"+strconv.Itoa(i+1)+" of SELECT list contains nonaggregated column '"+s.DB+"."+t+"'; this is incompatible with sql_mode=only_full_group_by", ""))
	}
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

// sets are the functions that return any number of rows.
var sets = map[Dialect][]string{
	Postgres:   strings.Fields("generate_series unnest pg_ls_dir regexp_split_to_table string_to_table json_array_elements json_array_elements_text jsonb_array_elements jsonb_array_elements_text json_object_keys jsonb_object_keys generate_subscripts pg_partition_ancestors"),
	ClickHouse: {"arrayjoin"},
}

// lift takes the functions that return a set out of x, and leaves slots for the value each has in a row.
func (s *Session) lift(x expr, out *[]call) expr {
	switch x := x.(type) {
	case call:
		if slices.Contains(sets[s.D], x.name) {
			*out = append(*out, x)
			return slot{len(*out) - 1}
		}
		x.args = slices.Clone(x.args)
		for i := range x.args {
			x.args[i] = s.lift(x.args[i], out)
		}
		return x
	case binary:
		return binary{x.op, s.lift(x.l, out), s.lift(x.r, out)}
	case unary:
		return unary{x.op, s.lift(x.x, out)}
	case cast:
		return cast{s.lift(x.x, out), x.to}
	}
	return x
}

func (s *Session) project(q *query, items []item, base *scope, hits []scope) ([]Column, [][]Value) {
	type sorted struct{ row, by []Value }
	var out []sorted
	seen := map[string]bool{}
	var many []call
	for i := range items {
		items[i].x = s.lift(items[i].x, &many)
	}
	defer func(v []Value) { s.slots = v }(s.slots)
	one := func(h scope) {
		var o sorted
		for _, it := range items {
			v := s.eval(it.x, &h)
			if s.bytes += len(v.S) + 24; s.bytes > maxBytes {
				s.fail(s.errTimeout())
			}
			o.row = append(o.row, v)
		}
		if q.distinct {
			k := key(o.row)
			if seen[k] {
				return
			}
			seen[k] = true
		}
		for _, b := range q.order {
			if l, ok := b.x.(lit); ok && l.v.T == Int {
				i := int(l.v.num())
				if i < 1 || i > len(items) {
					s.fail(fault(1054, "42S22", s.words("Unknown column '"+l.v.S+"' in 'order clause'", "ORDER BY position "+l.v.S+" is not in select list"), ""))
				}
				o.by = append(o.by, o.row[i-1])
				continue
			}
			o.by = append(o.by, s.eval(s.unalias(b.x, items), &h))
		}
		out = append(out, o)
	}
	for _, h := range hits {
		if len(many) == 0 {
			one(h)
			continue
		}
		var lists [][][]Value
		n := 0
		for _, c := range many {
			_, l := s.rowsOf(c, &h)
			lists, n = append(lists, l), max(n, len(l))
		}
		for i := range n {
			slots := make([]Value, len(lists))
			for j, l := range lists {
				if i < len(l) && len(l[i]) > 0 {
					slots[j] = l[i][0]
				}
			}
			s.slots = slots
			one(h)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		for k, b := range q.order {
			x, y := out[i].by[k], out[j].by[k]
			if x.T == Null || y.T == Null {
				if x.T == y.T {
					continue
				}
				first := b.nulls < 0 || b.nulls == 0 && (s.D == MySQL) != b.desc // MySQL thinks NULL is small, the others that it is big
				return (x.T == Null) == (first && s.D != ClickHouse || b.nulls < 0)
			}
			if c := compare(x, y, s.D == MySQL); c != 0 {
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
		up := strings.ToUpper(it.name)
		if c, ok := it.x.(column); ok && s.D == MySQL && c.name == it.name && slices.ContainsFunc(slices.Concat(base.cols...), func(c Column) bool { return c.Name == up }) {
			cols[i].Name = up // the views of information_schema give their own names, however the query writes them
		}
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
	if f, ok := x.(call); ok && f.name == "count" {
		return Big
	}
	if t, ok := x.(cast); ok {
		return t.to.kind
	}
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
