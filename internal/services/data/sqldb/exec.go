package sqldb

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func homeKey(s *svc.Session) string { return shell.HomeKey(s.Src.Addr()) }

// maxStatements is how many statements of one request are looked at.
const maxStatements = 500

// Exec runs a request, which may hold several statements. It stops at the first that fails.
func (s *Session) Exec(ctx context.Context, sql string) []Result {
	var out []Result
	s.ctx, s.steps, s.bytes, s.nest = ctx, 0, 0, 0
	for i, st := range split(sql, s.D == MySQL) {
		if i == maxStatements {
			break
		}
		r := s.statement(st)
		out = append(out, r)
		if r.Err != nil {
			break
		}
	}
	return out
}

// Describe returns the columns a statement would give, and nil for one that gives none. Nothing happens.
func (s *Session) Describe(ctx context.Context, sql string) []Column {
	st := split(sql, s.D == MySQL)
	if len(st) != 1 || !st[0].toks[0].is("select", "show", "values", "with", "table") {
		return nil
	}
	s.ctx, s.steps, s.bytes, s.nest, s.dry = ctx, 0, 0, 0, true
	defer func() { s.dry = false }()
	return s.statement(st[0]).Cols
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

func (s *Session) statement(st statement) (r Result) {
	defer func() {
		if e := caught(recover()); e != nil {
			r = Result{Err: e}
		}
	}()
	s.Store.mu.Lock() // statements of one source take turns, as they share its tables
	defer s.Store.mu.Unlock()
	p := &parser{src: st.src, toks: st.toks, pg: s.D == Postgres}
	err := catch(func() {
		if !st.ok {
			p.i = len(p.toks) - 1
			p.fail()
		}
		r = s.dispatch(p, st.src)
	})
	if err != nil {
		return Result{Err: s.errSyntax(st.src, p)}
	}
	return r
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
	case t.is("select", "values") || t.op("("):
		return s.query(p)
	case t.is("table"):
		p.next()
		tab := s.find(p.name())
		p.done()
		return Result{Cols: tab.Cols, Rows: tab.Rows, Tag: fmt.Sprintf("SELECT %d", len(tab.Rows))}
	case t.is("insert", "replace"):
		return s.insert(p)
	case t.is("update"):
		return s.update(p)
	case t.is("delete"):
		return s.delete(p)
	case t.is("truncate"):
		p.next()
		p.has("table")
		for {
			tab := s.find(p.name())
			tab.Rows = nil
			if !p.sym(",") {
				return Result{Tag: "TRUNCATE TABLE"}
			}
		}
	case t.is("create"):
		return s.create(p, src)
	case t.is("drop"):
		return s.drop(p)
	case t.is("alter"):
		return s.alter(p)
	case t.is("begin", "start"):
		s.tx = true
		return Result{Tag: strings.ToUpper(map[bool]string{true: "begin", false: "start transaction"}[t.is("begin")])}
	case t.is("commit", "end"):
		s.tx = false
		return Result{Tag: "COMMIT"}
	case t.is("rollback", "abort"):
		s.tx = false
		return Result{Tag: "ROLLBACK"}
	case t.is("set"):
		s.set(p)
		return Result{Tag: "SET"}
	case t.is("grant", "revoke", "savepoint", "release", "lock", "analyze", "vacuum", "checkpoint", "discard", "reset", "comment", "listen", "notify", "deallocate",
		"security", "reindex", "cluster", "refresh", "import", "flush", "unlock", "kill", "optimize", "purge", "install", "uninstall", "shutdown", "repair", "stop", "change", "handler",
		"prepare", "execute", "system", "attach", "detach", "exchange", "call", "declare", "close", "fetch", "move", "explain", "with", "reassign", "load"):
		return Result{Tag: strings.ToUpper(t.s)}
	}
	p.fail()
	return Result{}
}

func (s *Session) query(p *parser) Result {
	q := p.query()
	if s.D == ClickHouse && p.has("format") {
		p.ident()
	}
	p.done()
	cols, rows := s.run(q, nil)
	if q.outfile != nil && !s.dry {
		return s.outfile(q, rows)
	}
	return Result{Cols: cols, Rows: rows, Tag: fmt.Sprintf("SELECT %d", len(rows))}
}

func (s *Session) outfile(q *query, rows [][]Value) Result {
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
		s.fail(&Error{1086, "HY000", fmt.Sprintf("File '%s' already exists", name), ""})
	}
	if strings.Contains(name, "/plugin") {
		_ = f.MkdirAll(name[:strings.LastIndexByte(name, '/')], 0o755)
	}
	via := "INTO OUTFILE"
	if q.dump {
		via = "INTO DUMPFILE"
	}
	if s.writeFile(name, []byte(b.String()), via) != nil {
		s.fail(&Error{1, "HY000", fmt.Sprintf("Can't create/write to file '%s' (OS errno 2 - No such file or directory)", name), ""})
	}
	return Result{Affected: len(rows)}
}

func (s *Session) insert(p *parser) Result {
	p.next()
	_ = p.has("ignore") || p.has("delayed") || p.has("low_priority")
	p.has("into")
	p.has("table")
	t := s.find(p.name())
	var cols []int
	if p.peek().op("(") && !p.after(1).is("select") {
		p.next()
		for {
			c := p.ident()
			i := slices.IndexFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, c) })
			if i < 0 {
				s.fail(s.errNoColumn(c))
			}
			cols = append(cols, i)
			if !p.sym(",") {
				break
			}
		}
		p.want(")")
	} else {
		for i := range t.Cols {
			cols = append(cols, i)
		}
	}
	if p.peek().is("value") {
		p.toks[p.i].s = "values"
	}
	p.has("format")
	var rows [][]Value
	if p.peek().op("(") && !p.after(1).is("select") || p.peek().is("values", "select") || p.peek().op("(") {
		_, rows = s.run(p.query(), nil)
	} else {
		p.fail()
	}
	var full [][]Value
	var note strings.Builder
	for n, r := range rows {
		if len(r) > len(cols) || s.D == MySQL && len(r) != len(cols) {
			s.fail(&Error{1136, "21S01", s.words(fmt.Sprintf("Column count doesn't match value count at row %d", n+1), "INSERT has more expressions than target columns"), ""})
		}
		f := make([]Value, len(t.Cols))
		for i, v := range r {
			v.S = strings.Clone(v.S)
			f[cols[i]] = v
			if note.Len() < 8192 {
				note.WriteString(v.S + " ")
			}
		}
		if len(f) > 0 && f[0].T == Null && strings.HasSuffix(strings.ToLower(t.Cols[0].Name), "id") {
			f[0] = integer(len(t.Rows) + n + 1)
		}
		full = append(full, f)
	}
	if !s.Store.insert(t, full) {
		s.fail(&Error{1114, "53100", s.words("The table '"+t.Name+"' is full", "could not extend file: No space left on device"), ""})
	}
	wire.Ransom(s.Sess, t.Name, note.String())
	return Result{Tag: fmt.Sprintf("INSERT 0 %d", len(full)), Affected: len(full)}
}

func (s *Session) update(p *parser) Result {
	p.next()
	schema, name := p.name()
	t := s.find(schema, name)
	alias := p.alias()
	if alias == "" {
		alias = name
	}
	if !p.has("set") {
		p.fail()
	}
	type change struct {
		i int
		x expr
	}
	var set []change
	for {
		_, c := p.name()
		i := slices.IndexFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, c) })
		if i < 0 {
			s.fail(s.errNoColumn(c))
		}
		p.want("=")
		set = append(set, change{i, p.expr()})
		if !p.sym(",") {
			break
		}
	}
	var where expr
	if p.has("where") {
		where = p.expr()
	}
	n, grow := 0, 0
	rows := slices.Clone(t.Rows)
	for i, r := range rows {
		sc := &scope{names: []string{alias}, cols: [][]Column{t.Cols}, rows: [][]Value{r}}
		if where != nil && !s.eval(where, sc).truth() {
			continue
		}
		c := slices.Clone(r)
		for _, x := range set {
			c[x.i] = s.eval(x.x, sc)
			c[x.i].S = strings.Clone(c[x.i].S)
		}
		grow += weight(c)
		rows[i] = c
		n++
	}
	if !s.Store.q.Add(grow) {
		s.fail(&Error{1114, "53100", s.words("The table '"+t.Name+"' is full", "could not extend file: No space left on device"), ""})
	}
	t.Rows = rows
	return Result{Tag: fmt.Sprintf("UPDATE %d", n), Affected: n}
}

func (s *Session) delete(p *parser) Result {
	p.next()
	if !p.has("from") {
		p.fail()
	}
	schema, name := p.name()
	t := s.find(schema, name)
	alias := p.alias()
	if alias == "" {
		alias = name
	}
	var where expr
	if p.has("where") {
		where = p.expr()
	}
	keep := make([][]Value, 0, len(t.Rows))
	for _, r := range t.Rows {
		if where != nil && !s.eval(where, &scope{names: []string{alias}, cols: [][]Column{t.Cols}, rows: [][]Value{r}}).truth() {
			keep = append(keep, r)
		}
	}
	n := len(t.Rows) - len(keep)
	t.Rows = keep
	return Result{Tag: fmt.Sprintf("DELETE %d", n), Affected: n}
}

// target finds the database a new or dropped table belongs to.
func (s *Session) target(schema string) *DB {
	name := schema
	if s.D == Postgres || name == "" {
		name = s.DB
	}
	if name == "" {
		s.fail(&Error{1046, "3D000", "No database selected", ""})
	}
	d := s.Store.db(name)
	if d == nil {
		s.fail(s.errNoDB(name))
	}
	return d
}

func (s *Session) create(p *parser, src string) Result {
	p.next()
	p.has("or", "replace")
	_ = p.has("temporary") || p.has("temp") || p.has("unlogged")
	what := strings.ToLower(p.ident())
	exists := func() bool { return p.has("if", "not", "exists") }
	switch what {
	case "database", "schema":
		quiet := exists()
		name := p.ident()
		if what == "schema" && s.D == Postgres {
			return Result{Tag: "CREATE SCHEMA"}
		}
		if s.Store.db(name) != nil {
			if quiet {
				return Result{Affected: 1}
			}
			s.fail(s.errDBExists(name))
		}
		if !s.Store.createDB(name) {
			s.fail(&Error{1006, "53100", s.words("Can't create database '"+name+"' (errno: 28 - No space left on device)", "could not create directory: No space left on device"), ""})
		}
		wire.Ransom(s.Sess, name, src)
		return Result{Tag: "CREATE DATABASE", Affected: 1}
	case "table":
		quiet := exists()
		schema, name := p.name()
		d := s.target(schema)
		if d.table(name) != nil {
			if quiet {
				return Result{Tag: "CREATE TABLE", Notice: "relation \"" + name + "\" already exists, skipping"}
			}
			s.fail(s.errTableExists(name))
		}
		t := &Table{Name: strings.Clone(name)}
		if p.peek().op("(") && !p.after(1).is("select") {
			t.Cols = p.columns()
		}
		for p.peek().kind != end && !p.peek().is("select", "as") {
			p.next()
		}
		p.has("as")
		if p.peek().kind != end {
			t.Cols, t.Rows = s.run(p.query(), nil)
		}
		if !s.Store.createTable(d, t) {
			s.fail(&Error{1114, "53100", s.words("The table '"+name+"' is full", "could not create file: No space left on device"), ""})
		}
		wire.Ransom(s.Sess, name, src)
		return Result{Tag: "CREATE TABLE"}
	case "role", "user":
		return Result{Tag: "CREATE ROLE"}
	}
	return Result{Tag: "CREATE " + strings.ToUpper(what)}
}

// columns reads a table's definition.
func (p *parser) columns() []Column {
	p.want("(")
	var out []Column
	for {
		if p.peek().is("primary", "key", "unique", "constraint", "index", "foreign", "fulltext", "check") && p.after(1).kind != end {
			p.skip()
		} else {
			c := Column{Name: strings.Clone(p.ident()), Type: Text}
			switch t := p.peek(); {
			case t.is("int", "integer", "bigint", "smallint", "tinyint", "serial", "bigserial", "int4", "int8", "uint32", "uint64", "int32", "int64", "mediumint"):
				c.Type = Int
			case t.is("float", "double", "real", "numeric", "decimal", "float8", "float64"):
				c.Type = Float
			case t.is("timestamp", "datetime", "timestamptz", "date"):
				c.Type = Time
			}
			p.skip()
			out = append(out, c)
		}
		if p.sym(")") {
			return out
		}
		p.want(",")
	}
}

// skip passes over the rest of a column's definition.
func (p *parser) skip() {
	for depth := 0; ; p.next() {
		switch t := p.peek(); {
		case t.kind == end:
			p.fail()
		case t.op("("):
			depth++
		case t.op(")") && depth > 0:
			depth--
		case depth == 0 && t.op(",", ")"):
			return
		}
	}
}

func (s *Session) drop(p *parser) Result {
	p.next()
	p.has("temporary")
	what := strings.ToLower(p.ident())
	quiet := p.has("if", "exists")
	r := Result{Tag: "DROP " + strings.ToUpper(what)}
	switch what {
	case "database", "schema":
		name := p.ident()
		if what == "schema" && s.D == Postgres {
			return r
		}
		d := s.Store.db(name)
		if d == nil {
			if quiet {
				r.Notice = "database \"" + name + "\" does not exist, skipping"
				return r
			}
			s.fail(s.errDropDB(name))
		}
		if s.D == Postgres && strings.EqualFold(name, s.DB) {
			s.fail(&Error{0, "55006", "cannot drop the currently open database", ""})
		}
		s.Store.dbs = slices.DeleteFunc(s.Store.dbs, func(x *DB) bool { return x == d })
		if strings.EqualFold(s.DB, name) {
			s.DB = ""
		}
		s.Sess.Tag("destroyer")
		r.Affected = len(d.Tables)
	case "table", "view":
		for {
			schema, name := p.name()
			d := s.target(schema)
			t := d.table(name)
			switch {
			case t == nil && quiet:
				r.Notice = "table \"" + name + "\" does not exist, skipping"
			case t == nil:
				s.fail(s.errDropTable(d.Name, name))
			default:
				d.Tables = slices.DeleteFunc(d.Tables, func(x *Table) bool { return x == t })
			}
			if !p.sym(",") {
				break
			}
		}
	case "function":
		delete(s.Store.funcs, strings.ToLower(p.ident()))
	case "role", "user":
		r.Tag = "DROP ROLE"
	}
	return r
}

func (s *Session) alter(p *parser) Result {
	p.next()
	what := strings.ToUpper(p.ident())
	if what == "USER" {
		what = "ROLE"
	}
	r := Result{Tag: "ALTER " + what}
	if what != "TABLE" {
		return r
	}
	p.has("if", "exists")
	p.has("only")
	t := s.find(p.name())
	if p.has("rename") && !p.peek().is("column", "index", "key") {
		_ = p.has("to") || p.has("as")
		if _, n := p.name(); len(n) <= 128 {
			t.Name = strings.Clone(n)
		}
	}
	return r
}

// set keeps variables: SET a = 1, @b := 'x', NAMES utf8.
func (s *Session) set(p *parser) {
	p.next()
	for p.peek().kind != end {
		_ = p.has("global") || p.has("session") || p.has("local") || p.has("persist")
		t := p.next()
		if (t.kind == word || t.kind == variable || t.kind == quoted) && (p.sym("=") || p.sym(":=") || p.has("to")) {
			name := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(t.s, "@@"), "global."), "session."))
			var v Value
			if k := p.peek(); k.kind == word && !p.after(1).op("(", ".") { // on, utf8mb4
				v = text(p.next().s)
			} else {
				v = s.eval(p.expr(), nil)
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
	if len(name) > 64 || len(v.S) > 64<<10 && !s.Store.q.Add(len(v.S)) {
		return
	}
	if _, had := s.vars[name]; had || len(s.vars) < 128 {
		v.S = strings.Clone(v.S)
		s.vars[name] = v
	}
}

// find returns a table, or fails as the server would.
func (s *Session) find(schema, name string) *Table {
	if t := s.virtual(strings.ToLower(schema), strings.ToLower(name)); t != nil {
		return t
	}
	d := s.target(schema)
	t := d.table(name)
	if t == nil {
		s.fail(s.errNoTable(d.Name, name))
	}
	return t
}

// rows builds a table from strings, for the ones made on demand.
func rows(name string, cols string, data ...[]string) *Table {
	t := &Table{Name: name}
	for c := range strings.FieldsSeq(cols) {
		n, k, _ := strings.Cut(c, ":")
		t.Cols = append(t.Cols, Column{n, map[string]Type{"": Text, "i": Int, "b": Bool, "f": Float, "t": Time}[k]})
	}
	for _, r := range data {
		row := make([]Value, len(t.Cols))
		for i := range row {
			if i < len(r) && r[i] != "\x00" {
				row[i] = Value{r[i], t.Cols[i].Type}
			}
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}
