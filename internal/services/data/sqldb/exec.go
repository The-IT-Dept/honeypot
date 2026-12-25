package sqldb

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func homeKey(s *svc.Session) string { return shell.HomeKey(s.Src.Addr()) }

// maxStatements is how many statements of one request are looked at.
const maxStatements = 500

func (s *Session) begin(ctx context.Context, sql string) {
	s.Done()
	s.ctx, s.hold, s.src, s.steps, s.bytes, s.nest, s.calls, s.slots, s.with, s.once, s.named = ctx, budget.From(ctx), sql, 0, 0, 0, 0, nil, nil, nil, nil
}

// Exec runs a request, which may hold several statements. It stops at the first that fails. To PostgreSQL such a request
// is one transaction, so that what came before the failure has not happened either.
func (s *Session) Exec(ctx context.Context, sql string) (out []Result) {
	s.alone(ctx, func(ctx context.Context) { out = s.exec(ctx, sql) })
	return out
}

// alone runs f when it is this session's turn. Those of one source share its tables, so they wait for each other before
// they wait for the processor.
func (s *Session) alone(ctx context.Context, f func(context.Context)) {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	budget.Work(ctx, maxTime, f)
}

func (s *Session) exec(ctx context.Context, sql string) []Result {
	var out []Result
	s.begin(ctx, sql)
	list := split(sql, s.D == MySQL)
	var before *snapshot
	if s.D == Postgres && len(list) > 1 && s.tx == nil {
		before = s.Store.snapshot()
	}
	for i, st := range list {
		if i == maxStatements {
			break
		}
		had := s.tx
		r := s.statement(st)
		r.SQL = st.src
		out = append(out, r)
		if r.Err != nil {
			if before != nil && had == nil {
				s.Store.restore(before)
			}
			break
		}
		if s.tx != had { // BEGIN and COMMIT cut the request in two
			before = nil
		}
	}
	if s.tx == nil {
		s.open = nil
	}
	return out
}

// Query runs a query for a program that sends one at a time: anything else in its place, or after it, is an error.
func (s *Session) Query(ctx context.Context, sql string) (rows [][]Value, ok bool) {
	s.alone(ctx, func(ctx context.Context) {
		if st := split(sql, s.D == MySQL); len(st) != 1 || len(st[0].toks) == 0 || !st[0].toks[0].is("select") {
			return
		}
		if out := s.exec(ctx, sql); len(out) == 1 && out[0].Err == nil {
			rows, ok = out[0].Rows, true
		}
	})
	return rows, ok
}

// Describe returns the columns a statement would give, and nil for one that gives none. Nothing happens.
func (s *Session) Describe(ctx context.Context, sql string) (cols []Column) {
	return s.Preview(ctx, sql).Cols
}

// Preview is Describe with what else is known of the columns.
func (s *Session) Preview(ctx context.Context, sql string) (r Result) {
	s.alone(ctx, func(ctx context.Context) { r = s.describe(ctx, sql) })
	return r
}

func (s *Session) describe(ctx context.Context, sql string) Result {
	st := split(sql, s.D == MySQL)
	if len(st) != 1 || !st[0].toks[0].is("select", "show", "values", "with", "table") && !slices.ContainsFunc(st[0].toks, func(t token) bool { return t.is("returning") }) {
		return Result{}
	}
	s.begin(ctx, sql)
	defer func(f bool) { s.dry, s.failed = false, f }(s.failed)
	s.dry = true
	return s.statement(st[0])
}

// Params counts the parameters of a statement.
func Params(sql string, d Dialect) int {
	n, marks := 0, 0
	toks, _ := lex(sql, d == MySQL)
	for _, t := range toks {
		if t.kind == op && t.s == "?" {
			marks++
		}
		if t.kind == param && len(t.s) < 4 {
			k := 0
			_, _ = fmt.Sscan(t.s, &k)
			n = max(n, k)
		}
	}
	return max(n, marks)
}

// command has the shell run something, which takes a turn of its own.
func (s *Session) command(user, via, cmd, stdin string) (out string, status int) {
	defer budget.Away(s.ctx)()
	out, _, status = wire.Run(budget.Alone(s.ctx), s.Deps, s.Sess, user, via, cmd, stdin)
	return out, status
}

func (s *Session) statement(st statement) (r Result) {
	defer func() {
		if e := caught(recover()); e != nil {
			r = Result{Err: e}
		}
		if r.Err != nil {
			r.Err.place(s.src)
			s.failed = s.failed || s.D == Postgres && s.tx != nil && !s.dry
		}
		if s.D == MySQL {
			describeCols(&r)
			if r.Err != nil && !s.dry {
				s.remark("Error", r.Err.Code, "%s", r.Err.Msg)
			}
			r.Warnings = len(s.remarks)
			if asks(st) {
				r.Warnings = 0
			}
		}
		if r.Notices, s.notices = append(r.Notices, s.notices...), nil; !s.dry {
			s.after(st, r)
		}
	}()
	if s.D == MySQL && !s.dry {
		if !asks(st) {
			s.remarks = nil
		}
		s.joins(st)
	}
	p := &parser{src: st.src, toks: st.toks, d: s.D}
	if s.failed && !p.peek().is("rollback", "abort", "commit", "end") {
		return Result{Err: fault(0, "25P02", "current transaction is aborted, commands ignored until end of transaction block", "")}
	}
	err := catch(func() {
		if !st.ok {
			p.i = len(p.toks) - 1
			p.fail()
		}
		r = s.dispatch(p, st.src)
	})
	if err != nil {
		return Result{Err: s.errSyntax(st, p)}
	}
	return r
}

// after keeps the counters that MySQL's functions tell, and its log of queries.
func (s *Session) after(st statement, r Result) {
	switch {
	case r.Err != nil:
		s.changed = -1
	case r.Cols != nil:
		s.found, s.changed = len(r.Rows), -1
	default:
		s.changed = r.Affected
		if r.LastID != 0 {
			s.last = r.LastID
		}
	}
	if s.D == MySQL {
		s.logged(st.src)
		if r.Err == nil {
			s.wrote(st, r)
		}
	}
}

// Autocommit reports whether every statement is a transaction of its own.
func (s *Session) Autocommit() bool { return s.vars["autocommit"].S != "OFF" }

// joins begins a transaction for a statement about tables, when nothing is committed by itself.
func (s *Session) joins(st statement) {
	if s.tx == nil && !s.Autocommit() && (st.toks[0].is("insert", "replace", "update", "delete", "load") || st.toks[0].is("select") && slices.ContainsFunc(st.toks, func(t token) bool { return t.is("from") })) {
		s.tx = s.Store.snapshot()
	}
}

// Over takes back what the session did and did not commit, unless another has changed something since.
func (s *Session) Over() {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if t := s.tx; t != nil && t.changes > 0 && s.Store.changes == t.before+t.changes {
		s.Store.restore(t)
	}
	s.tx = nil
}

// caught turns the evaluator's panic back into an error, and lets any other go on.
func caught(p any) *Error {
	switch p := p.(type) {
	case nil:
		return nil
	case *Error:
		return p
	}
	panic(p)
}

func (s *Session) dispatch(p *parser, src string) Result {
	if r, ok := s.dialect(p, src); ok {
		return r
	}
	t := p.peek()
	switch {
	case t.is("select", "values", "with") || t.op("("):
		return s.query(p)
	case t.is("table"):
		p.next()
		tab := s.findAt(p.nameAt())
		p.done()
		return Result{Cols: tab.Cols, Meta: s.metas(tab, s.DB, tab.Name), Rows: tab.Rows, Tag: fmt.Sprintf("SELECT %d", len(tab.Rows))}
	case t.is("insert", "replace"):
		return s.insert(p)
	case t.is("update"):
		return s.update(p)
	case t.is("delete"):
		return s.delete(p)
	case t.is("truncate"):
		p.next()
		p.has("table")
		p.has("only")
		for {
			tab := s.find(p.name())
			if s.must(tab, 'D'); !s.dry {
				s.Store.set(tab, nil)
				tab.Next = 0
			}
			if !p.sym(",") {
				s.ends()
				return Result{Tag: "TRUNCATE TABLE"}
			}
		}
	case t.is("create"):
		return s.create(p, src)
	case t.is("drop"):
		return s.drop(p)
	case t.is("alter"):
		return s.alter(p, src)
	case t.is("begin", "start"):
		if s.D != ClickHouse && s.tx == nil {
			s.tx = s.Store.snapshot()
		} else if s.D == Postgres {
			s.warn("there is already a transaction in progress")
		}
		return Result{Tag: strings.ToUpper(map[bool]string{true: "begin", false: "start transaction"}[t.is("begin")])}
	case t.is("commit", "end"):
		failed := s.failed
		if s.tx == nil && s.D == Postgres {
			s.warn("there is no transaction in progress")
		}
		if failed {
			s.Store.restore(s.tx)
		}
		s.tx, s.failed, s.open = nil, false, nil
		return Result{Tag: map[bool]string{true: "ROLLBACK", false: "COMMIT"}[failed]}
	case t.is("rollback", "abort"):
		p.next()
		_ = p.has("work") || p.has("transaction")
		if p.has("to") { // a savepoint: the transaction goes on, and what it did stays
			s.failed = false
			return Result{Tag: "ROLLBACK"}
		}
		if s.tx != nil {
			s.Store.restore(s.tx)
		} else if s.D == Postgres {
			s.warn("there is no transaction in progress")
		}
		s.tx, s.failed, s.open = nil, false, nil
		return Result{Tag: "ROLLBACK"}
	case t.is("set"):
		s.set(p)
		return Result{Tag: "SET"}
	case t.is("prepare"):
		return s.prepare(p, src)
	case t.is("execute"):
		return s.execute(p)
	case t.is("deallocate"):
		p.next()
		p.has("prepare")
		delete(s.stored, strings.ToLower(p.ident()))
		return Result{Tag: "DEALLOCATE"}
	case t.is("grant", "revoke") && s.D != ClickHouse:
		return s.grant(p, src)
	case t.is("explain") && s.D == Postgres:
		return s.explain(p)
	case t.is("reset") && s.D == Postgres:
		return s.reset(p)
	case t.is("discard") && s.D == Postgres:
		p.next()
		s.Role, s.vars, s.seqs, s.lastSeq, s.stored = "", nil, nil, "", nil
		return Result{Tag: "DISCARD " + strings.ToUpper(p.ident())}
	case s.D == MySQL && t.is("shutdown", "restart"):
		return s.shutdown(p)
	case s.D == MySQL && s.binaryLogs(p):
		return Result{}
	case t.is(taken[s.D]...):
		return Result{Tag: strings.ToUpper(t.s)}
	}
	p.fail()
	return Result{}
}

// taken are the statements each server is said to have carried out. Nobody can see that nothing came of it.
var taken = map[Dialect][]string{
	MySQL:      strings.Fields("savepoint release lock flush unlock purge install uninstall stop change handler cache reset clone xa signal resignal binlog import declare close fetch call"),
	Postgres:   strings.Fields("savepoint release lock analyze vacuum checkpoint comment listen unlisten notify security reindex cluster refresh import declare close fetch move reassign load call"),
	ClickHouse: strings.Fields("system attach detach exchange grant revoke optimize kill check"),
}

// warn sends word beside the result.
func (s *Session) warn(msg string) { s.notices = append(s.notices, "WARNING:"+msg) }

func (p *parser) nameAt() (schema, table string, at int) {
	schema, table = p.name()
	return schema, table, p.named
}

func (s *Session) query(p *parser) Result {
	q := p.query()
	if s.D == ClickHouse {
		if p.has("settings") {
			for p.peek().kind != end && !p.peek().is("format") {
				p.next()
			}
		}
		if p.has("format") {
			p.ident()
		}
	}
	p.done()
	cols, rows := s.run(q, nil)
	if q.outfile != nil && !s.dry {
		return s.outfile(q, rows)
	}
	return Result{Cols: cols, Meta: s.meta, Rows: rows, Tag: fmt.Sprintf("SELECT %d", len(rows))}
}

func (s *Session) outfile(q *query, rows [][]Value) Result {
	if s.D != MySQL {
		s.fail(fault(48, "42601", `syntax error at or near "outfile"`, ""))
	}
	name := s.eval(q.outfile, nil).S
	var b strings.Builder
	for i, r := range rows {
		for j, v := range r {
			if j > 0 && !q.dump {
				b.WriteByte('\t')
			}
			if v.T == Null && !q.dump {
				b.WriteString(`\N`)
				continue
			}
			b.WriteString(v.S)
		}
		if !q.dump {
			b.WriteByte('\n')
		} else if i == 0 {
			break
		}
	}
	f := wire.FS(s.Deps, s.Sess)
	if _, err := f.Stat(name); err == nil {
		s.keep(text(b.String()), "INTO OUTFILE")
		s.fail(fault(1086, "HY000", fmt.Sprintf("File '%s' already exists", name), ""))
	}
	if strings.Contains(name, "/plugin") || strings.HasPrefix(name, "/var/lib/mysql-files/") {
		_ = f.MkdirAll(name[:strings.LastIndexByte(name, '/')], 0o755)
	}
	via := "INTO OUTFILE"
	if q.dump {
		via = "INTO DUMPFILE"
	}
	if s.writeFile(name, []byte(b.String()), via) != nil {
		s.fail(fault(1, "HY000", fmt.Sprintf("Can't create/write to file '%s' (OS errno 2 - No such file or directory)", name), ""))
	}
	return Result{Affected: len(rows)}
}

// column finds the columns that an INSERT, an UPDATE or a COPY names.
func (s *Session) column(t *Table, name string, at int) int {
	i := slices.IndexFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, name) })
	if i < 0 {
		if s.D == Postgres {
			s.fail(fault(0, "42703", `column "`+name+`" of relation "`+t.Name+`" does not exist`, "").here(at))
		}
		s.fail(s.errNoColumn(column{name: name, at: at}))
	}
	return i
}

func (s *Session) columnList(p *parser, t *Table) (cols []int) {
	p.want("(")
	for {
		at := p.peek().at
		cols = append(cols, s.column(t, p.ident(), at))
		if !p.sym(",") {
			break
		}
	}
	p.want(")")
	return cols
}

func (s *Session) full(t *Table) {
	s.fail(fault(1114, "53100", s.words("The table '"+t.Name+"' is full", `could not extend file "base/16384/16396": No space left on device`), "").hint("Check free disk space."))
}

// change is one assignment of an UPDATE.
type change struct {
	i int
	x expr
}

func (s *Session) changes(p *parser, t *Table) (out []change) {
	for {
		at := p.peek().at
		_, c := p.name()
		i := s.column(t, c, at)
		p.want("=")
		if out = append(out, change{i, p.expr()}); !p.sym(",") {
			return out
		}
	}
}

func (s *Session) insert(p *parser) Result {
	replace := p.next().is("replace")
	ignore := p.has("ignore") || p.has("delayed") || p.has("low_priority")
	p.has("into")
	p.has("table")
	schema, name, at := p.nameAt()
	t := s.findAt(schema, name, at)
	alias := name
	if p.has("as") {
		alias = p.ident()
	}
	var cols []int
	for i := range t.Cols {
		cols = append(cols, i)
	}
	if p.peek().op("(") && !p.after(1).is("select", "with") {
		cols = s.columnList(p, t)
	}
	if p.has("overriding") {
		p.next()
		p.has("value")
	}
	if p.peek().is("value") {
		p.toks[p.i].s = "values"
	}
	if p.has("format") {
		p.ident()
	}
	var q *query
	switch {
	case p.has("default", "values"):
		q, cols = &query{values: [][]expr{{}}}, nil
	case s.D == MySQL && p.has("set"):
		q, cols = &query{values: [][]expr{nil}}, nil
		for _, c := range s.changes(p, t) {
			cols, q.values[0] = append(cols, c.i), append(q.values[0], c.x)
		}
	case p.peek().is("values", "select", "with") || p.peek().op("("):
		q = p.query()
	default:
		p.fail()
	}
	var twice []change // what to change in a row that is there already
	var only expr      // and when
	fresh := "excluded"
	var about *target
	if at := p.peek().at; p.has("on", "conflict") {
		about = s.onConflict(p, t)
		if ignore = p.has("do", "nothing"); !ignore {
			if !p.has("do", "update", "set") {
				p.fail()
			}
			if about.cols == nil && about.rule == "" {
				s.fail(fault(0, "42601", "ON CONFLICT DO UPDATE requires inference specification or constraint name", "").here(at).hint("For example, ON CONFLICT (column_name)."))
			}
			twice = s.changes(p, t)
			if p.has("where") {
				only = p.expr()
			}
		}
	} else {
		if s.D == MySQL && p.has("as") {
			fresh = p.ident()
		}
		if p.has("on", "duplicate", "key", "update") {
			twice = s.changes(p, t)
		}
	}
	back := s.returning(p)
	if s.dry {
		return s.returned(back, t, alias, nil, Result{})
	}
	s.must(t, 'a')
	_, rows := s.run(q, nil)
	var note strings.Builder
	first := int64(0)
	next, was := t.Next, *t
	keep := s.keeper(t, t.Rows)
	arbiter := -1
	if about != nil && (about.cols != nil || about.rule != "") {
		if arbiter = keep.about(about.rule, about.cols); arbiter < 0 {
			if about.cols == nil {
				s.fail(fault(0, "42704", `constraint "`+about.rule+`" for table "`+t.Name+`" does not exist`, ""))
			}
			s.fail(fault(0, "42P10", "there is no unique or exclusion constraint matching the ON CONFLICT specification", ""))
		}
	}
	all := slices.Clone(t.Rows)
	old, changed := len(all), false
	mine := map[int]bool{} // the rows this statement made or changed
	var given [][]Value    // for RETURNING
	n := 0
next:
	for k, r := range rows {
		if len(r) > len(cols) || s.D == MySQL && len(r) != len(cols) {
			s.fail(fault(1136, map[bool]string{true: "21S01", false: "42601"}[s.D == MySQL], s.words(fmt.Sprintf("Column count doesn't match value count at row %d", k+1), "INSERT has more expressions than target columns"), ""))
		}
		f := make([]Value, len(t.Cols))
		set := make([]bool, len(f))
		for i, v := range r {
			if v.T == Null && v.S == isDefault {
				continue
			}
			s.keep(v, "INSERT INTO "+t.Name)
			v.S = strings.Clone(v.S)
			f[cols[i]], set[cols[i]] = v, true
			if note.Len() < 8192 {
				note.WriteString(v.S[:min(len(v.S), 8192)] + " ")
			}
		}
		for i := range f {
			f[i] = s.settle(t, i, f[i], set[i], k+1, &next, f)
			if d := t.decl(s.D, i); d.Auto && !set[i] && first == 0 {
				first = int64(f[i].num())
			}
		}
		for {
			i, at := keep.clash(f, arbiter)
			if i < 0 {
				break
			}
			switch {
			case replace:
				keep.drop(all[at])
				all[at], changed = nil, true
				n++
				continue
			case twice != nil && (arbiter < 0 || i == arbiter):
				if s.D == Postgres && mine[at] {
					s.fail(fault(0, "21000", "ON CONFLICT DO UPDATE command cannot affect row a second time", "").hint("Ensure that no rows proposed for insertion within the same command have duplicate constrained values."))
				}
				sc := &scope{names: []string{alias, fresh}, cols: [][]Column{t.Cols, t.Cols}, rows: [][]Value{all[at], f}}
				if only != nil && !s.eval(only, sc).truth() {
					continue next
				}
				c := slices.Clone(all[at])
				for _, x := range twice {
					c[x.i] = s.settle(t, x.i, s.eval(x.x, sc), true, 1, nil, c)
				}
				if s.D == MySQL && slices.Equal(c, all[at]) { // nothing changes, and nothing is counted
					continue next
				}
				keep.drop(all[at])
				if changed = true; s.D == MySQL {
					n++
				} else { // PostgreSQL writes a changed row anew, behind the others
					all[at] = nil
					at = len(all)
					all = append(all, nil)
				}
				keep.add(c, at)
				all[at], mine[at] = c, true
				given = append(given, c)
				n++
				continue next
			case ignore && (arbiter < 0 || i == arbiter):
				continue next
			}
			t.Next = next // a number once taken is not given back
			s.fail(s.errDuplicate(t, keep.idx[i], f))
		}
		keep.put(f, len(all))
		mine[len(all)] = true
		all, given = append(all, f), append(given, f)
		n++
	}
	switch {
	case changed:
		changed = s.Store.set(t, slices.DeleteFunc(all, func(r []Value) bool { return r == nil }))
	default:
		changed = s.Store.insert(t, all[old:])
	}
	if !changed {
		s.full(t)
	}
	t.Next = next
	s.changeUsers(&was, t)
	wire.Ransom(s.Sess, t.Name, note.String())
	return s.returned(back, t, alias, given, Result{Tag: fmt.Sprintf("INSERT 0 %d", n), Affected: n, LastID: first})
}

// target is what ON CONFLICT is about: columns, a constraint, or anything.
type target struct {
	cols []int
	rule string
}

func (s *Session) onConflict(p *parser, t *Table) *target {
	o := &target{}
	if p.peek().op("(") {
		cols, _ := p.keyParts()
		for _, c := range cols {
			o.cols = append(o.cols, s.column(t, c, 0))
		}
		if p.has("where") {
			p.expr()
		}
	} else if p.has("on", "constraint") {
		o.rule = p.ident()
	}
	return o
}

// returning reads what a statement that changes rows is to give back.
func (s *Session) returning(p *parser) (out []item) {
	if s.D == Postgres && p.has("returning") {
		out = p.items()
	}
	if s.D == ClickHouse && p.has("settings") {
		return nil
	}
	p.done()
	return out
}

func (s *Session) returned(back []item, t *Table, alias string, rows [][]Value, r Result) Result {
	if back != nil {
		r.Cols, r.Rows = s.over(&query{items: back, from: make([]source, 1)}, []joined{{name: alias, cols: t.Cols, rows: rows}}, nil)
	}
	return r
}

// settle works out what a new or changed row holds in one column: the default if nothing was given, and then what the
// column's type makes of it. next is the next number of a column that counts, or nil if it does not count now.
func (s *Session) settle(t *Table, i int, v Value, given bool, row int, next *int64, all []Value) Value {
	d := t.decl(s.D, i)
	my := s.D == MySQL
	if next != nil && d.Auto && (!given || my && (v.T == Null || v.T != Text && v.num() == 0)) {
		*next = max(*next, 1)
		v = integer(*next)
	} else if !given && d.Default != "" {
		v = s.source(d.Default)
	} else if !given && d.NotNull && my {
		s.fail(fault(1364, "HY000", "Field '"+t.Cols[i].Name+"' doesn't have a default value", ""))
	}
	if v.T == Null {
		if d.NotNull && s.D != ClickHouse {
			var l []string
			for _, c := range all {
				if c.T == Null {
					c.S = "null"
				}
				l = append(l, c.Text())
			}
			s.fail(fault(1048, map[bool]string{true: "23000", false: "23502"}[my], s.words("Column '"+t.Cols[i].Name+"' cannot be null", `null value in column "`+t.Cols[i].Name+`" of relation "`+t.Name+`" violates not-null constraint`), "Failing row contains ("+strings.Join(l, ", ")+")."))
		}
		return v
	}
	ty := s.typeOfDecl(d.Type)
	if n := len([]rune(v.S)); v.T == Text && ty.n >= 0 && n > ty.n && (ty.word == "varchar" || ty.word == "char" || ty.word == "bpchar" || ty.word == "varbinary") {
		s.fail(fault(1406, "22001", s.words(fmt.Sprintf("Data too long for column '%s' at row %d", t.Cols[i].Name, row), "value too long for type "+ty.name), ""))
	}
	if my && (ty.kind == Int || ty.kind == Big || ty.kind == Float) && v.T == Text {
		if _, err := strconv.ParseFloat(strings.TrimSpace(v.S), 64); err != nil {
			s.fail(fault(1366, "HY000", fmt.Sprintf("Incorrect %s value: '%s' for column '%s' at row %d", map[bool]string{true: "decimal", false: "integer"}[ty.kind == Float], v.S[:min(len(v.S), 64)], t.Cols[i].Name, row), ""))
		}
	}
	v = s.convert(v, ty)
	if d.Auto && next != nil && (my || !given) { // PostgreSQL's sequence knows nothing of a number somebody gave
		*next = max(*next, int64(v.num())+1)
	}
	return v
}

// source evaluates an expression kept as text, such as a default.
func (s *Session) source(x string) (v Value) {
	toks, ok := lex(x, s.D == MySQL)
	if !ok {
		return Value{}
	}
	p := &parser{src: x, toks: toks, d: s.D}
	if catch(func() { v = s.eval(p.expr(), nil) }) != nil {
		return Value{}
	}
	return v
}

func (s *Session) typeOfDecl(name string) typ {
	toks, _ := lex(name, s.D == MySQL)
	p := &parser{src: name, toks: toks, d: s.D}
	t := typ{name: name, n: -1, dec: -1, kind: Text}
	_ = catch(func() { t = p.typ() })
	return t
}

func (s *Session) update(p *parser) Result {
	p.next()
	p.has("low_priority")
	ignore := p.has("ignore")
	p.has("only")
	schema, name, at := p.nameAt()
	t := s.findAt(schema, name, at)
	alias := p.alias()
	if alias == "" {
		alias = name
	}
	if !p.has("set") {
		p.fail()
	}
	set := s.changes(p, t)
	where, limit := s.where(p)
	back := s.returning(p)
	if s.dry {
		return s.returned(back, t, alias, nil, Result{})
	}
	s.must(t, 'w')
	var done [][]Value
	rows := slices.Clone(t.Rows)
	var keep *keeper // only if something unique changes
	if slices.ContainsFunc(t.indexes(s.D), func(x Index) bool {
		return x.Unique && slices.ContainsFunc(set, func(c change) bool { return slices.Contains(x.Cols, c.i) })
	}) {
		keep = s.keeper(t, t.Rows)
	}
	for i, r := range rows {
		sc := &scope{names: []string{alias}, cols: [][]Column{t.Cols}, rows: [][]Value{r}, loose: t.loose}
		if len(done) >= limit || where != nil && !s.eval(where, sc).truth() {
			continue
		}
		c := slices.Clone(r)
		for _, x := range set {
			v := s.eval(x.x, sc)
			s.keep(v, "UPDATE "+t.Name)
			c[x.i] = s.settle(t, x.i, v, v.S != isDefault, i+1, nil, c)
			c[x.i].S = strings.Clone(c[x.i].S)
		}
		if keep != nil {
			if keep.drop(r); ignore {
				if at, _ := keep.clash(c, -1); at >= 0 {
					keep.put(r, i)
					continue
				}
			}
			keep.add(c, i)
		}
		if rows[i] = c; s.D == Postgres { // which writes a changed row anew, behind the others
			rows[i] = nil
		}
		done = append(done, c)
	}
	if s.D == Postgres {
		rows = append(slices.DeleteFunc(rows, func(r []Value) bool { return r == nil }), done...)
	}
	was := *t
	if len(done) > 0 && !s.Store.set(t, rows) {
		s.full(t)
	}
	s.changeUsers(&was, t)
	if len(done) > 0 {
		var note strings.Builder
		for _, v := range done[0] {
			note.WriteString(v.S[:min(len(v.S), 4096)] + " ")
		}
		wire.Ransom(s.Sess, t.Name, note.String())
	}
	return s.returned(back, t, alias, done, Result{Tag: fmt.Sprintf("UPDATE %d", len(done)), Affected: len(done)})
}

// where reads what an UPDATE or a DELETE is about, and how many rows at most.
func (s *Session) where(p *parser) (where expr, limit int) {
	limit = 1 << 30
	if p.has("where") {
		where = p.expr()
	}
	if s.D == MySQL {
		if p.has("order", "by") {
			p.orders()
		}
		if p.has("limit") {
			limit = int(max(0, min(s.eval(p.expr(), nil).num(), 1<<30)))
		}
	}
	return where, limit
}

func (s *Session) delete(p *parser) Result {
	p.next()
	_ = p.has("quick") || p.has("ignore") || p.has("low_priority")
	if !p.has("from") {
		p.fail()
	}
	p.has("only")
	schema, name, at := p.nameAt()
	t := s.findAt(schema, name, at)
	alias := p.alias()
	if alias == "" {
		alias = name
	}
	where, limit := s.where(p)
	back := s.returning(p)
	if s.dry {
		return s.returned(back, t, alias, nil, Result{})
	}
	s.must(t, 'd')
	keep := make([][]Value, 0, len(t.Rows))
	var gone [][]Value
	for _, r := range t.Rows {
		if len(gone) >= limit || where != nil && !s.eval(where, &scope{names: []string{alias}, cols: [][]Column{t.Cols}, rows: [][]Value{r}, loose: t.loose}).truth() {
			keep = append(keep, r)
			continue
		}
		gone = append(gone, r)
	}
	was := *t
	if len(gone) > 0 {
		s.Store.set(t, keep)
	}
	s.changeUsers(&was, t)
	return s.returned(back, t, alias, gone, Result{Tag: fmt.Sprintf("DELETE %d", len(gone)), Affected: len(gone)})
}

// target finds the database a new or dropped table belongs to.
func (s *Session) target(schema string, at int) *DB {
	name := schema
	if s.D == Postgres {
		if schema != "" && schema != "public" && !slices.Contains(s.Store.schemas, schema) {
			s.fail(fault(0, "3F000", `schema "`+schema+`" does not exist`, "").here(at))
		}
		name = s.DB
	}
	if name == "" {
		name = s.DB
	}
	if name == "" {
		s.fail(fault(1046, "3D000", "No database selected", ""))
	}
	d := s.Store.db(name)
	if d == nil {
		s.fail(s.errNoDB(name))
	}
	return d
}

// set keeps variables: SET a = 1, @b := 'x', NAMES utf8.
func (s *Session) set(p *parser) {
	p.next()
	if s.D == Postgres && s.setRole(p) {
		return
	}
	if s.D == MySQL && p.has("password") {
		s.password(p)
		return
	}
	for p.peek().kind != end {
		if s.D == MySQL && s.names(p) {
			if !p.sym(",") {
				p.done()
				return
			}
			continue
		}
		global := p.has("global") || p.has("persist")
		_ = p.has("session") || p.has("local")
		t := p.next()
		if (t.kind == word || t.kind == variable || t.kind == quoted) && (p.sym("=") || p.sym(":=") || p.has("to")) {
			name := strings.ToLower(strings.TrimPrefix(t.s, "@@"))
			for _, w := range []string{"global.", "persist.", "session.", "local."} {
				if rest, ok := strings.CutPrefix(name, w); ok {
					name, global = rest, global || w == "global." || w == "persist."
				}
			}
			var v Value
			if k := p.peek(); k.kind == word && !p.after(1).op("(", ".") { // on, utf8mb4
				if v = text(p.next().s); k.is("default") {
					v = Value{}
				}
			} else {
				v = s.eval(p.expr(), nil)
			}
			if s.D == MySQL && t.kind != variable || strings.HasPrefix(t.s, "@@") {
				s.setSystem(name, v, global)
				if !p.sym(",") {
					return
				}
				continue
			}
			s.setVar(name, v)
		}
		for p.peek().kind != end && !p.sym(",") {
			p.next()
		}
	}
}

func (s *Session) setVar(name string, v Value) {
	if s.vars == nil {
		s.vars = map[string]Value{}
	}
	if s.keep(v, "SET "+name); len(name) > 64 || len(v.S) > 64<<10 && !s.Store.q.Add(len(v.S)) {
		return
	}
	if _, had := s.vars[name]; had || len(s.vars) < 128 {
		v.S = strings.Clone(v.S)
		s.vars[name] = v
	}
}

// prepare is SQL's own way to prepare a statement: PREPARE x FROM '…' or PREPARE x (int) AS ….
func (s *Session) prepare(p *parser, src string) Result {
	p.next()
	name := strings.ToLower(p.ident())
	body := ""
	if s.D == MySQL {
		if !p.has("from") {
			p.fail()
		}
		body = s.eval(p.primary(), nil).S
	} else {
		p.brackets()
		if !p.has("as") {
			p.fail()
		}
		body = src[p.peek().at-p.toks[0].at:]
	}
	if s.stored == nil {
		s.stored = map[string]string{}
	}
	if len(s.stored) < 64 && len(body) < 256<<10 {
		s.stored[name] = strings.Clone(body)
	}
	wire.Note(s.Sess, "db.prepare", "name", name, "sql", body)
	return Result{Tag: "PREPARE"}
}

func (s *Session) execute(p *parser) Result {
	p.next()
	name := strings.ToLower(p.ident())
	body, ok := s.stored[name]
	if !ok {
		s.fail(fault(1243, map[bool]string{true: "HY000", false: "26000"}[s.D == MySQL], s.words("Unknown prepared statement handler ("+name+") given to EXECUTE", `prepared statement "`+name+`" does not exist`), ""))
	}
	var args []Value
	if p.has("using") || p.sym("(") {
		for _, x := range p.exprs() {
			args = append(args, s.eval(x, nil))
		}
	}
	return s.inner(body, args)
}

// maxCalls is how deep functions may call each other.
const maxCalls = 16

// inner runs a statement inside another one, and gives what it gave.
func (s *Session) inner(sql string, args []Value) Result {
	if s.calls++; s.calls > maxCalls {
		s.fail(fault(1456, "54001", s.words("Recursive limit 0 (as set by the max_sp_recursion_depth variable) was exceeded", "stack depth limit exceeded"), ""))
	}
	defer func(a []Value) { s.Args = a; s.calls-- }(s.Args)
	s.Args = args
	var r Result
	for _, st := range split(sql, s.D == MySQL) {
		p := &parser{src: st.src, toks: st.toks, d: s.D}
		if err := catch(func() {
			if !st.ok {
				p.fail()
			}
			r = s.dispatch(p, st.src)
		}); err != nil {
			e := s.errSyntax(st, p)
			e.at = 0
			s.fail(e)
		}
	}
	return r
}

// find returns a table, or fails as the server would.
func (s *Session) find(schema, name string) *Table { return s.findAt(schema, name, 0) }

func (s *Session) findAt(schema, name string, at int) *Table {
	if t := s.virtual(schema, name); t != nil {
		return t
	}
	if s.D == ClickHouse && slices.Contains(systemDBs[s.D], schema) {
		s.fail(s.errNoTable("", schema+"."+name).here(at))
	}
	d := s.target(schema, at)
	t := d.table(name)
	if t == nil && s.D == Postgres {
		t = s.sequenceTable(name)
	}
	if t != nil && t.View != "" {
		return s.look(t, d)
	}
	if t == nil {
		if s.D == ClickHouse && schema != "" {
			name = schema + "." + name
		}
		s.fail(s.errNoTable(d.Name, name).here(at))
	}
	return t
}
