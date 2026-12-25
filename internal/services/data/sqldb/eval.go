package sqldb

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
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
	if e.at > 0 || e.at == 0 && e.State == "42601" {
		e.Pos = 1 + utf8.RuneCountInString(src[:min(e.at, len(src))])
	}
}

func (e *Error) Error() string { return e.Msg }

// Result is what one statement gives back. Cols is nil when it has no result set.
type Result struct {
	Cols     []Column
	Meta     []Meta // as many as Cols, from MySQL
	Rows     [][]Value
	Tag      string // PostgreSQL's command tag
	Affected int
	LastID   int64  // MySQL's insert id
	SQL      string // the statement, for a program that shows it beside this
	Notices  []string
	Warnings int // MySQL's
	Err      *Error
	Copy     *Copy
}

// Copy asks the server to move rows over the connection (PostgreSQL's COPY … STDIN and STDOUT).
type Copy struct {
	In   bool
	Text string                                                   // out: what to send
	Take func(ctx context.Context, data string) (n int, e *Error) // in: receives everything that was sent
}

// Session is one connection's view of a store.
type Session struct {
	D       Dialect
	Deps    svc.Deps
	Sess    *svc.Session
	Store   *Store
	DB      string // the current database
	User    string
	Role    string // PostgreSQL's SET ROLE, or ""
	Host    string // the client's address
	ID      int    // the connection's number
	Version string
	Args    []Value           // for $1 and ?
	Halt    bool              // the client told the server to end
	Again   bool              // with RESTART, so that it is not systemd's idea to have it back
	Facts   map[string]string // status variables that only the server around it knows

	ctx     context.Context
	src     string // the request
	vars    map[string]Value
	steps   int
	bytes   int          // of what this request made
	held    int          // of those charged to the connection
	hold    *budget.Hold // of the connection
	touched int
	dry     bool // only describing: nothing may happen
	tx      *snapshot
	failed  bool // PostgreSQL: nothing more happens until the transaction ends
	nest    int  // queries inside queries
	with    map[string]joined
	once    map[*query]joined // the queries in FROM that need not run again
	slots   []Value           // of the functions that return a set
	notices []string
	named   map[string]Value // the arguments of the function being run
	calls   int              // functions inside functions
	last    int64            // MySQL's last_insert_id
	seqs    map[string]int64 // PostgreSQL's: what nextval last gave here
	lastSeq string
	shown   [][]Value    // of the window functions, for every row
	row     int          // the one being made
	found   int          // rows of the last query
	changed int          // by the last statement, or -1
	open    []descriptor // of large objects
	stored  map[string]string
	meta    []Meta // of the query that was worked out last
	chars   charset
	remarks []remark       // for SHOW WARNINGS
	schema  map[string]any // of the JSON_SCHEMA_VALID being worked out
	clause  string         // the part of the statement being worked out, or "" for the list of columns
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
	maxTime  = 20 * time.Second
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
	mark  *bool // set when a name is looked for beyond here
}

// The evaluator panics with *Error; Exec catches it.
func (s *Session) fail(e *Error) { panic(e) }

func (s *Session) step() {
	if s.steps++; s.steps > maxSteps { // long before the time that a time limit would have to claim
		s.fail(s.errMemory())
	}
	if (s.steps%4096 == 0 || budget.Tight()) && budget.Rest(s.ctx) != nil {
		s.fail(s.errTimeout())
	}
}

// touch is for work on n bytes of values, which one step can have many of.
func (s *Session) touch(n int) {
	if s.touched += n; s.touched >= 128<<10 || budget.Tight() {
		if s.touched = 0; budget.Rest(s.ctx) != nil {
			s.fail(s.errTimeout())
		}
	}
}

// search is for a pattern of that length that is held against a text. It cannot be stopped once it runs.
func (s *Session) search(text, pattern int) {
	n := (text + 1000) * (pattern + 1)
	if s.steps += n / 256; n > maxSearch {
		s.fail(s.errMemory())
	}
	s.step()
}

const maxSearch = 1 << 23

// spend charges for n bytes of what the request makes, and must come before they are made.
func (s *Session) spend(n int) {
	s.room(n)
	if s.bytes += n; s.bytes > s.held {
		more := (s.bytes - s.held + 1<<20 - 1) &^ (1<<20 - 1)
		if s.hold.Charge(int64(more)) != nil {
			s.fail(s.errMemory())
		}
		s.held += more
	}
}

// room fails if there is none for n bytes more.
func (s *Session) room(n int) {
	if n < 0 || s.bytes+n > maxBytes {
		s.fail(s.errMemory())
	}
}

// Done gives back what the results of the last request held. Call it when they are sent.
func (s *Session) Done() {
	s.hold.Release(int64(s.held))
	s.held = 0
}

// made charges for a string that was built. Whatever can be much longer than what it is made from asks for room first.
func (s *Session) made(v string) Value {
	s.spend(len(v))
	return text(v)
}

// replaced is strings.ReplaceAll.
func (s *Session) replaced(v, old, new string) string {
	s.room(budget.Replaced(v, old, new, -1))
	return strings.ReplaceAll(v, old, new)
}

// compared is compare for values that may be long.
func (s *Session) compared(a, b Value, fold bool) int {
	s.touch(min(len(a.S), len(b.S)))
	return compare(a, b, fold)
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
	case pane:
		if x.n < len(s.shown) && s.row < len(s.shown[x.n]) {
			return s.shown[x.n][s.row]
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
		return s.boolean((s.compared(v, lo, false) >= 0 && s.compared(v, hi, false) <= 0) != x.not)
	case cast:
		return s.convert(s.eval(x.x, sc), x.to)
	case when:
		var of Value
		if x.of != nil {
			of = s.eval(x.of, sc)
		}
		for i, c := range x.cond {
			v := s.eval(c, sc)
			if x.of == nil && v.truth() || x.of != nil && v.T != Null && of.T != Null && s.compared(of, v, s.D == MySQL) == 0 {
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
		if o.mark != nil {
			*o.mark = true
		}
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
		return s.boolean(l.T == Null && r.T == Null || l.T != Null && r.T != Null && s.compared(l, r, true) == 0)
	}
	if l.T == Null || r.T == Null {
		return Value{}
	}
	fold := s.D == MySQL
	if v, ok := s.dated(x.op, x, l, r); ok {
		return v
	}
	if s.D == Postgres { // text is read as what the other side is
		l, r = s.meet(l, r), s.meet(r, l)
	}
	switch x.op {
	case "=", "==":
		return s.boolean(s.compared(l, r, fold) == 0)
	case "<>", "!=":
		return s.boolean(s.compared(l, r, fold) != 0)
	case "<":
		return s.boolean(s.compared(l, r, fold) < 0)
	case ">":
		return s.boolean(s.compared(l, r, fold) > 0)
	case "<=":
		return s.boolean(s.compared(l, r, fold) <= 0)
	case ">=":
		return s.boolean(s.compared(l, r, fold) >= 0)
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
		s.search(len(l.S), 4*len(r.S))
		return s.boolean(like(l.S, r.S, fold || x.op == "ilike"))
	case "~", "!~", "~*", "!~*", "regexp", "rlike":
		return s.boolean(s.match(l.S, r.S, fold || strings.HasSuffix(x.op, "*")) != strings.HasPrefix(x.op, "!"))
	case "||":
		if s.D == MySQL {
			return s.boolean(l.truth() || r.truth())
		}
		s.room(2 * (len(l.S) + len(r.S)))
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
			s.remark("Warning", 1365, "Division by 0")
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
	case "<<", ">>":
		n, by := uint64(int64(l.num())), r.num()
		switch {
		case by < 0 || by > 63:
			n = 0
		case x.op == "<<":
			n <<= uint(by)
		default:
			n >>= uint(by)
		}
		return Value{strconv.FormatUint(n, 10), Int}
	case "->", "->>":
		return s.member(l.S, r, x.op == "->>")
	case "[]":
		if v, ok := nth(strings.Trim(l.S, "{}"), ",", int(r.num())); ok {
			return text(v)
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
	s.search(len(v), len(pattern))
	re, err := rxsize.Compile(pattern)
	return err == nil && re.MatchString(rxsize.Within(re, v))
}

func (s *Session) in(x in, sc *scope) Value {
	v := s.eval(x.x, sc)
	if v.T == Null {
		return v
	}
	if x.sub != nil {
		_, rows := s.run(x.sub, sc)
		for _, r := range rows {
			if s.step(); len(r) > 0 && r[0].T != Null && s.compared(v, r[0], s.D == MySQL) == 0 {
				return s.boolean(!x.not)
			}
		}
		return s.boolean(x.not)
	}
	for _, e := range x.list {
		if w := s.eval(e, sc); w.T != Null && s.compared(v, w, s.D == MySQL) == 0 {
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
			if n, ok := s.thing(v.S); ok { // 'users'::regclass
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

var aggregates = map[string]bool{"count": true, "max": true, "min": true, "sum": true, "avg": true, "group_concat": true, "string_agg": true, "array_agg": true, "any_value": true,
	"grouparray": true, "groupuniqarray": true, "uniq": true, "uniqexact": true}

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
		if x.over != nil { // what it is about may be one
			for _, o := range x.over.order {
				if aggregate(o.x) {
					return true
				}
			}
			return some(x.args...) || some(x.over.part...)
		}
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
	meta  []Meta // MySQL's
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
		return s.derived(f, sc)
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
	s.must(t, 'r')
	j = joined{name: f.name(), cols: t.Cols, rows: t.Rows, loose: t.loose, table: t.Name}
	if s.D == MySQL {
		db := f.schema
		if db == "" {
			db = s.DB
		}
		j.meta = s.metas(t, db, f.name())
	}
	return j
}

// derived is a query in FROM. The server makes its rows once, however many rows of the query around it ask for them, unless
// it needs one of those: SELECT 1 FROM (SELECT SLEEP(5)) x is how a blind injection waits five seconds and no longer.
func (s *Session) derived(f source, sc *scope) joined {
	if j, ok := s.once[f.sub]; ok {
		j.name = f.alias
		return j
	}
	needs := false
	if sc != nil {
		sc = &scope{outer: sc, mark: &needs}
	}
	c, r := s.run(f.sub, sc)
	j := joined{name: f.alias, cols: c, rows: r, meta: slices.Clone(s.meta)}
	for i := range j.meta {
		j.meta[i].Alias = f.alias
	}
	if !needs && !s.dry && s.with == nil && s.named == nil {
		if s.once == nil {
			s.once = map[*query]joined{}
		}
		s.once[f.sub] = j
	}
	return j
}

// key tells rows apart.
func (s *Session) key(row []Value) string {
	n := 0
	for _, v := range row {
		n += len(v.S)
	}
	s.step()
	s.touch(n)
	return key(row)
}

// key keeps the sum of what is long, since a query may make rows out of one long value and many short ones.
func key(row []Value) string {
	n := 0
	for _, v := range row {
		n += len(v.S) + 2
	}
	if n > 256 {
		h := sha256.New()
		for _, v := range row {
			_, _ = fmt.Fprintf(h, "%d %d ", v.T, len(v.S))
			_, _ = io.WriteString(h, v.S)
		}
		return string(h.Sum(nil))
	}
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
	s.meta = slices.Clone(s.meta)
	for i, m := range s.meta {
		s.meta[i] = unnamed(m)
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
			in[s.key(r)] = true
		}
	}
	var out [][]Value
	for _, r := range a {
		s.step()
		k := s.key(r)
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
		seen := map[string]bool{}
		fresh := func(rows [][]Value) (out [][]Value) {
			for _, r := range rows {
				if k := s.key(r); !seen[k] {
					seen[k] = true
					out = append(out, r)
				}
			}
			return out
		}
		if !u.parts[0].all {
			all = fresh(all)
		}
		all = slices.Clone(all)
		for work := all; len(work) > 0 && len(all) < maxRecursion; {
			s.with[name] = joined{name: name, cols: cols, rows: work}
			_, more := s.run(u.parts[0].q, outer)
			s.spend(64 * len(more))
			if !u.parts[0].all {
				more = fresh(more)
			}
			work, all = more, append(all, more...)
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
		s.fail(s.errMemory())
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
				s.spend(64 + 24*(len(tabs)-1))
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
	cols, rows := s.project(q, items, base, hits)
	if s.D == MySQL {
		s.meta = s.told(items, tabs, cols, rows)
	}
	return cols, rows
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
	s.meta = nil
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
		if g.group = append([]scope{}, hits...); q.having != nil && !s.eval(s.unaliased(q.having, items), &g).truth() {
			return nil
		}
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
			k.WriteString(s.key([]Value{s.eval(s.unalias(x, items), &h)}))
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
			if s.eval(s.unaliased(q.having, items), &g).truth() {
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

// unaliased is unalias for every name in x, which MySQL and ClickHouse allow in HAVING.
func (s *Session) unaliased(x expr, items []item) expr {
	if s.D == Postgres {
		return x
	}
	switch y := x.(type) {
	case column:
		return s.unalias(x, items)
	case binary:
		return binary{y.op, s.unaliased(y.l, items), s.unaliased(y.r, items)}
	case unary:
		return unary{y.op, s.unaliased(y.x, items)}
	case in:
		y.x = s.unaliased(y.x, items)
		return y
	case between:
		y.x = s.unaliased(y.x, items)
		return y
	}
	return x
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

// lift takes functions out of x, and leaves in their places what take gives for them, if it gives anything.
func lift(x expr, take func(call) expr) expr {
	all := func(l []expr) []expr {
		l = slices.Clone(l)
		for i := range l {
			l[i] = lift(l[i], take)
		}
		return l
	}
	switch x := x.(type) {
	case call:
		if y := take(x); y != nil {
			return y
		}
		x.args = all(x.args)
		return x
	case binary:
		return binary{x.op, lift(x.l, take), lift(x.r, take)}
	case unary:
		return unary{x.op, lift(x.x, take)}
	case cast:
		return cast{lift(x.x, take), x.to}
	case in:
		x.x, x.list = lift(x.x, take), all(x.list)
		return x
	case between:
		x.x, x.lo, x.hi = lift(x.x, take), lift(x.lo, take), lift(x.hi, take)
		return x
	case when:
		x.of, x.other, x.cond, x.then = lift(x.of, take), lift(x.other, take), all(x.cond), all(x.then)
		return x
	}
	return x
}

func (s *Session) project(q *query, items []item, base *scope, hits []scope) ([]Column, [][]Value) {
	type sorted struct{ row, by []Value }
	var out []sorted
	seen := map[string]bool{}
	var many []call
	sets := func(c call) expr {
		if !slices.Contains(sets[s.D], c.name) {
			return nil
		}
		many = append(many, c)
		return slot{len(many) - 1}
	}
	var shown [][]Value
	framed := func(c call) expr {
		if c.over == nil {
			return nil
		}
		shown = append(shown, s.panes(c, q.windows, hits))
		return pane{len(shown) - 1}
	}
	for i := range items {
		items[i].x = lift(lift(items[i].x, framed), sets)
	}
	by := slices.Clone(q.order)
	for i := range by {
		by[i].x = lift(by[i].x, framed)
	}
	defer func(v []Value, w [][]Value, row int) { s.slots, s.shown, s.row = v, w, row }(s.slots, s.shown, s.row)
	s.shown = shown
	one := func(h scope) {
		var o sorted
		for _, it := range items {
			v := s.eval(it.x, &h)
			s.spend(len(v.S) + 24)
			o.row = append(o.row, v)
		}
		if q.distinct {
			k := s.key(o.row)
			if seen[k] {
				return
			}
			seen[k] = true
		}
		for _, b := range by {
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
	for i, h := range hits {
		if s.row = i; len(many) == 0 {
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
	slices.SortStableFunc(out, func(a, b sorted) int { return s.sooner(q.order, a.by, b.by) })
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
