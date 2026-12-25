package sqldb

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// ends commits an open transaction, as MySQL does before it changes a definition.
func (s *Session) ends() {
	if s.D == MySQL {
		s.tx = nil
	}
}

func (s *Session) create(p *parser, src string) Result {
	p.next()
	p.has("or", "replace")
	temp := p.has("temporary") || p.has("temp")
	_ = p.has("unlogged")
	what := strings.ToLower(p.ident())
	quiet := p.has("if", "not", "exists")
	s.ends()
	switch what {
	case "database", "schema":
		if what == "schema" && s.D == Postgres {
			return s.createSchema(p, quiet)
		}
		name := p.ident()
		if s.Store.db(name) != nil || slices.Contains(systemDBs[s.D], strings.ToLower(name)) {
			if quiet {
				s.remark("Note", 1007, "Can't create database '%s'; database exists", name)
				return Result{Affected: 1}
			}
			s.fail(s.errDBExists(name))
		}
		if s.D == Postgres && s.tx != nil {
			s.fail(fault(0, "25001", "CREATE DATABASE cannot run inside a transaction block", ""))
		}
		if !s.has("createdb") {
			s.fail(fault(0, "42501", "permission denied to create database", ""))
		}
		owner := ""
		if s.D == Postgres {
			if owner = s.who(); p.has("with", "owner") || p.has("owner") {
				p.sym("=")
				owner = strings.Clone(s.role(p))
			}
			if owner == "postgres" {
				owner = ""
			}
		}
		if !s.Store.createDB(name, owner) {
			s.fail(fault(1006, "53100", s.words("Can't create database '"+name+"' (errno: 28 - No space left on device)", "could not create directory: No space left on device"), ""))
		}
		wire.Ransom(s.Sess, name, src)
		return Result{Tag: "CREATE DATABASE", Affected: 1}
	case "table":
		return s.createTable(p, src, quiet, temp)
	case "role", "user", "group":
		return s.createUser(p, src, quiet)
	case "function", "procedure", "extension", "language", "trigger", "event", "server", "view", "index", "unique", "sequence", "type", "aggregate", "operator", "rule", "policy", "materialized", "publication", "subscription", "cast", "tablespace", "dictionary", "quota", "row", "settings", "undo", "resource", "spatial", "fulltext", "foreign", "domain", "statistics", "event_trigger":
		switch what {
		case "view", "materialized":
			return s.createView(p, what)
		case "sequence":
			return s.createSequence(p, quiet)
		case "unique":
			p.has("index")
			return s.createIndex(p, true, quiet)
		case "index":
			return s.createIndex(p, false, quiet)
		}
		tag := strings.ToUpper(what)
		if what == "fulltext" || what == "spatial" {
			tag = "INDEX"
		}
		if what == "server" || what == "foreign" || what == "subscription" {
			wire.Forward(s.Sess, wire.OneLine(src, 400), "SQL CREATE "+tag)
		}
		return Result{Tag: "CREATE " + tag}
	}
	p.refuse()
	return Result{}
}

// dropTemps forgets the temporary tables of a session that is over.
func (s *Session) dropTemps() {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	for _, d := range s.Store.dbs {
		for _, t := range slices.Clone(d.Tables) {
			if t.temp == s {
				s.Store.dropTable(d, t)
			}
		}
	}
}

func (s *Session) createSchema(p *parser, quiet bool) Result {
	r := Result{Tag: "CREATE SCHEMA"}
	name := ""
	if !p.has("authorization") {
		name = p.ident()
	}
	switch {
	case name == "":
	case name == "public" || slices.Contains(s.Store.schemas, name):
		if !quiet {
			s.fail(fault(0, "42P06", `schema "`+name+`" already exists`, ""))
		}
		s.notices = append(s.notices, `schema "`+name+`" already exists, skipping`)
	case len(s.Store.schemas) >= maxDBs || !s.Store.q.Add(128):
		s.fail(fault(0, "53100", "could not create schema: No space left on device", ""))
	default:
		s.Store.schemas = append(s.Store.schemas, strings.Clone(name))
	}
	return r
}

func (s *Session) createView(p *parser, what string) Result {
	if what == "materialized" {
		p.has("view")
		p.has("if", "not", "exists")
	}
	schema, name := p.name()
	d := s.target(schema, p.named)
	s.mayCreate(schema, 0)
	var names []string
	for p.peek().kind != end && !p.has("as") {
		if p.peek().op("(") && names == nil {
			names = p.names()
			continue
		}
		p.next()
	}
	from := p.i
	t := &Table{Name: strings.Clone(name)}
	t.Cols, t.Rows = s.run(p.query(), nil)
	for i := range min(len(names), len(t.Cols)) {
		t.Cols[i].Name = names[i]
	}
	for i := range t.Cols {
		t.Cols[i].Name = strings.Clone(t.Cols[i].Name[:min(len(t.Cols[i].Name), 64)])
	}
	src := p.text(from, p.i)
	if len(src) > 64<<10 {
		s.full(t)
	}
	if what == "view" {
		t.View, t.Rows = wire.Raw(strings.Clone(src)), nil
	}
	if old := d.table(name); old != nil {
		if old.View == "" {
			s.fail(s.errTableExists(name))
		}
		s.owned(old)
		s.Store.dropTable(d, old)
	}
	if s.newTable(d, t); what == "materialized" {
		return Result{Tag: "CREATE MATERIALIZED VIEW"}
	}
	return Result{Tag: "CREATE VIEW"}
}

// look is a view as it is now: its query, with the rights of its owner.
func (s *Session) look(t *Table, d *DB) *Table {
	defer func(db, role string, with map[string]joined, named map[string]Value) {
		s.DB, s.Role, s.with, s.named = db, role, with, named
	}(s.DB, s.Role, s.with, s.named)
	s.must(t, 'r')
	s.with, s.named = nil, nil
	if s.DB = d.Name; s.D == Postgres {
		s.Role = t.owner()
	}
	r := s.inner(string(t.View), nil)
	v := &Table{Name: t.Name, Cols: slices.Clone(r.Cols), Rows: r.Rows, Made: t.Made, brief: true, more: t.more}
	for i := range min(len(v.Cols), len(t.Cols)) {
		v.Cols[i].Name = t.Cols[i].Name
	}
	return v
}

func (s *Session) createTable(p *parser, src string, quiet, temp bool) Result {
	schema, name, at := p.nameAt()
	d := s.target(schema, at)
	if d.table(name) != nil {
		if quiet {
			if s.D == Postgres {
				s.notices = append(s.notices, `relation "`+name+`" already exists, skipping`)
			}
			s.remark("Note", 1050, "Table '%s' already exists", name)
			return Result{Tag: "CREATE TABLE"}
		}
		s.fail(s.errTableExists(name))
	}
	if !temp {
		s.mayCreate(schema, at)
	}
	t := &Table{Name: strings.Clone(name)}
	var keys []keyDef
	if temp {
		t.temp = s
		s.Sess.AtEnd(s, s.dropTemps)
	}
	var copied *Table
	switch {
	case p.has("like"):
		copied = s.find(p.name())
	case p.peek().op("(") && p.after(1).is("like"):
		p.next()
		p.next()
		copied = s.find(p.name())
		for !p.sym(")") {
			if p.next().kind == end {
				p.refuse()
			}
		}
	case p.peek().op("(") && !p.after(1).is("select", "with"):
		keys = p.columns(t)
	case !p.peek().is("as", "select") && s.D != ClickHouse:
		p.fail()
	}
	if copied != nil {
		if t.Cols, t.Decl = slices.Clone(copied.Cols), slices.Clone(copied.Decl); s.D == MySQL {
			t.Indexes = copied.Indexes
		} else { // PostgreSQL copies what is not NULL, and no more unless asked
			for i := range t.Decl {
				t.Decl[i].Key, t.Decl[i].Auto = false, false
			}
		}
	}
	if len(t.Cols) > maxCols {
		s.fail(fault(1117, "54011", s.words("Too many columns", "tables can have at most 1600 columns"), ""))
	}
	for p.peek().kind != end && !p.peek().is("select", "as", "with") {
		if s.D == ClickHouse && p.has("order", "by") {
			p.sym("(")
			by := p.peek().s
			for i, c := range t.Cols {
				t.Decl[i].Key = c.Name == by
			}
		}
		p.next()
	}
	p.has("as")
	r := Result{Tag: "CREATE TABLE"}
	if p.peek().is("select", "with", "values", "table") || p.peek().op("(") {
		cols, rows := s.run(p.query(), nil)
		if len(t.Cols) == 0 {
			t.Cols = cols
			for _, c := range cols {
				if c.Type == Text {
					t.Decl = append(t.Decl, Decl{Type: plainTypes[s.D][Null]})
				} else {
					t.Decl = append(t.Decl, Decl{Type: plainTypes[s.D][c.Type]})
				}
			}
		}
		if len(t.Cols) == len(cols) {
			t.Rows = rows
		}
		r = Result{Tag: fmt.Sprintf("SELECT %d", len(rows)), Affected: len(rows)}
	}
	s.setKeys(t, keys)
	s.newTable(d, t)
	s.oldWords(p)
	wire.Ransom(s.Sess, name, src)
	return r
}

// columns reads the columns of a table, and gives back the keys that are written among them.
func (p *parser) columns(t *Table) (keys []keyDef) {
	p.want("(")
	for {
		if p.sym(")") && p.d == Postgres { // PostgreSQL allows a table with none
			return keys
		}
		name := ""
		if p.has("constraint") && !p.peek().is("primary", "unique", "foreign", "check") {
			name = p.ident()
		}
		switch k := p.peek(); {
		case k.is("primary", "unique", "key", "index", "fulltext", "spatial", "foreign", "check") && (p.after(1).op("(") || p.after(1).kind == word || p.after(1).kind == quoted) && p.d != ClickHouse:
			if d, ok := p.key(name); ok {
				keys = append(keys, d)
			}
			p.skip()
		default:
			c, d, k := p.definition(t.Name)
			t.Cols, t.Decl, keys = append(t.Cols, c), append(t.Decl, d), append(keys, k...)
		}
		if p.sym(")") {
			return keys
		}
		p.want(",")
	}
}

// key reads a key or an index of a table's definition. ok is false for what nobody can see a trace of: foreign keys and
// checks, which are not kept.
func (p *parser) key(name string) (d keyDef, ok bool) {
	k := p.next()
	_ = p.has("key") || p.has("index")
	d = keyDef{name: strings.Clone(name), primary: k.is("primary"), unique: k.is("primary", "unique"), rule: k.is("primary", "unique")}
	for p.peek().kind == word || p.peek().kind == quoted {
		switch t := p.next(); {
		case t.is("using"):
			p.ident()
		case !t.is("nulls", "not", "distinct"):
			d.name = strings.Clone(p.fold(t))
		}
	}
	if k.is("foreign", "check", "fulltext", "spatial") {
		return d, false
	}
	d.cols, d.text = p.keyParts()
	return d, true
}

// definition reads one column, and the keys it says it is.
func (p *parser) definition(table string) (Column, Decl, []keyDef) {
	var keys []keyDef
	name := ""
	c := Column{Name: strings.Clone(p.ident())}
	key := func(primary bool) {
		keys = append(keys, keyDef{name: name, cols: []string{c.Name}, primary: primary, unique: true, rule: true})
	}
	ty := typ{name: "String", kind: Text}
	if !p.peek().op(",", ")") {
		ty = p.typ()
	} else if p.d != ClickHouse {
		p.fail()
	}
	d := Decl{Type: strings.Clone(ty.name)}
	c.Type = ty.kind
	if ty.auto {
		d.Auto, d.NotNull = true, true
		if p.d == Postgres {
			d.Default = "nextval('" + table + "_" + c.Name + "_seq'::regclass)"
		}
	}
	for !p.peek().op(",", ")") {
		switch {
		case p.has("not", "null"):
			d.NotNull = true
		case p.has("null"):
		case p.has("default"):
			from := p.i
			x := p.postfix()
			d.Default = p.printed(x, p.text(from, p.i), ty)
		case p.has("constraint"):
			if name = ""; !p.peek().is("primary", "unique", "not", "null", "default", "check", "references") {
				name = strings.Clone(p.ident())
			}
		case p.has("primary", "key"), p.has("key"):
			d.NotNull = true
			key(true)
		case p.has("unique"):
			p.has("key")
			key(false)
		case p.has("auto_increment"):
			d.Auto, d.NotNull = true, true
		case p.has("generated"):
			d.Auto, d.NotNull = p.toksHave("identity"), true
			for p.peek().kind == word {
				p.next()
			}
			p.brackets()
		case p.has("comment"):
			d.Comment = strings.Clone(p.next().s)
		case p.has("on", "update"):
			p.postfix()
		case p.peek().op("("):
			p.brackets()
		case p.peek().kind == end:
			p.fail()
		default:
			p.next()
		}
	}
	return c, d, keys
}

// toksHave looks ahead in the column being read.
func (p *parser) toksHave(w string) bool {
	for i := p.i; i < len(p.toks) && !p.toks[i].op(","); i++ {
		if p.toks[i].is(w) {
			return true
		}
	}
	return false
}

// printed is a default as the server shows it.
func (p *parser) printed(x expr, src string, ty typ) string {
	l, plain := x.(lit)
	switch {
	case p.d == Postgres && plain && l.v.T == Text:
		return "'" + strings.ReplaceAll(l.v.S, "'", "''") + "'::" + strings.SplitN(ty.name, "(", 2)[0]
	case plain && l.v.T == Null:
		return ""
	case p.d == MySQL && plain:
		v := (&Session{D: MySQL}).convert(l.v, ty)
		return "'" + strings.ReplaceAll(v.S, "'", "''") + "'"
	}
	if c, ok := x.(call); ok && len(c.args) == 0 && c.name != "now" || p.d == MySQL {
		return strings.ToUpper(strings.TrimSuffix(src, "()"))
	}
	return strings.ToLower(src)
}

// skip passes over the rest of a column's definition.
func (p *parser) skip() {
	for {
		switch t := p.peek(); {
		case t.kind == end:
			p.fail()
		case t.op("("):
			p.brackets()
		case t.op(",", ")"):
			return
		default:
			p.next()
		}
	}
}

func (s *Session) drop(p *parser) Result {
	p.next()
	p.has("temporary")
	what := strings.ToLower(p.ident())
	if what == "materialized" {
		p.has("view")
		what = "view"
	}
	quiet := p.has("if", "exists")
	r := Result{Tag: "DROP " + strings.ToUpper(what)}
	missing := func(kind, name string) {
		if s.D == Postgres {
			s.notices = append(s.notices, kind+` "`+name+`" does not exist, skipping`)
		} else if kind == "database" {
			s.remark("Note", 1008, "Can't drop database '%s'; database doesn't exist", name)
		} else {
			s.remark("Note", 1051, "Unknown table '%s'", name)
		}
	}
	s.ends()
	switch what {
	case "database", "schema":
		name := p.ident()
		if what == "schema" && s.D == Postgres {
			i := slices.Index(s.Store.schemas, name)
			switch {
			case name == "public" && s.Store.db(s.DB) != nil: // DROP SCHEMA public CASCADE empties the database
				if d := s.Store.db(s.DB); len(d.Tables) > 0 && !p.has("cascade") {
					s.fail(fault(0, "2BP01", "cannot drop schema public because other objects depend on it", "").hint("Use DROP ... CASCADE to drop the dependent objects too."))
				}
				s.empty(s.Store.db(s.DB))
			case i >= 0:
				s.Store.schemas = slices.Delete(slices.Clone(s.Store.schemas), i, i+1)
			case quiet:
				missing("schema", name)
			default:
				s.fail(fault(0, "3F000", `schema "`+name+`" does not exist`, ""))
			}
			return r
		}
		d := s.Store.db(name)
		if d == nil {
			if quiet {
				missing("database", name)
				return r
			}
			s.fail(s.errDropDB(name))
		}
		if s.D == Postgres && name == s.DB {
			s.fail(fault(0, "55006", "cannot drop the currently open database", ""))
		}
		if s.D == Postgres && !s.super() && !slices.Contains(s.roles(s.who()), d.owner()) {
			s.fail(fault(0, "42501", "must be owner of database "+name, ""))
		}
		r.Affected = len(d.Tables)
		s.empty(d)
		s.Store.dropDB(d)
		if strings.EqualFold(s.DB, name) {
			s.DB = ""
		}
	case "index":
		return s.dropIndex(p, quiet)
	case "sequence":
		var names []string
		var d *DB
		for {
			schema, name := p.name()
			d = s.target(schema, 0)
			if names = append(names, name); !p.sym(",") {
				break
			}
		}
		for _, n := range names {
			s.dropSequence(d, n, quiet, p.peek().is("cascade"))
		}
		s.Store.q.Add(0)
	case "table", "view":
		for {
			schema, name := p.name()
			d := s.target(schema, 0)
			t := d.table(name)
			switch {
			case t == nil && quiet:
				if s.D == MySQL && schema != "" {
					name = schema + "." + name
				} else if s.D == MySQL {
					name = d.Name + "." + name
				}
				missing(what, name)
			case t == nil && s.D == Postgres && what == "view":
				s.fail(fault(0, "42P01", `view "`+name+`" does not exist`, ""))
			case t == nil:
				s.fail(s.errDropTable(d.Name, name))
			case s.D != Postgres && what == "view" && t.View == "":
				s.fail(fault(1347, "HY000", "'"+d.Name+"."+name+"' is not VIEW", ""))
			case s.D != Postgres && what == "table" && t.View != "":
				s.fail(s.errDropTable(d.Name, name))
			case kindOf(t) != what:
				is := kindOf(t)
				s.fail(fault(0, "42809", `"`+name+`" is not a `+what, "").hint("Use DROP " + strings.ToUpper(is) + " to remove a " + is + "."))
			default:
				if !slices.Contains(s.roles(s.who()), d.owner()) { // whose is the schema, may drop what is in it
					s.owned(t)
				}
				s.Store.dropTable(d, t)
			}
			if !p.sym(",") {
				break
			}
		}
	case "function", "procedure":
		_, name := p.name()
		name = strings.ToLower(name)
		if _, ok := s.functions()[name]; !ok && !quiet {
			s.fail(fault(1305, map[bool]string{true: "42000", false: "42883"}[s.D == MySQL], s.words("FUNCTION "+s.DB+"."+name+" does not exist", `could not find a function named "`+name+`"`), ""))
		}
		delete(s.functions(), name)
		s.Store.q.Add(0)
	case "role", "user", "group":
		return s.dropUser(p, quiet)
	}
	return r
}

// empty drops every table of a database.
func (s *Session) empty(d *DB) {
	for _, t := range slices.Clone(d.Tables) {
		s.Store.dropTable(d, t)
	}
	s.Store.q.Add(0)
	s.Sess.Tag("destroyer")
}

func (s *Session) alter(p *parser, src string) Result {
	p.next()
	what := strings.ToUpper(p.ident())
	switch what {
	case "USER", "ROLE", "GROUP":
		return s.alterUser(p, src)
	case "SEQUENCE":
		return s.alterSequence(p)
	case "DATABASE":
		name := p.ident()
		if d := s.Store.db(name); d != nil && s.D == Postgres && p.has("owner", "to") {
			d.Owner = strings.Clone(s.role(p))
			s.Store.q.Add(0)
		}
		return Result{Tag: "ALTER " + what}
	case "SYSTEM":
		return s.alterSystem(p, src)
	case "TABLE", "VIEW":
	default:
		return Result{Tag: "ALTER " + what}
	}
	r := Result{Tag: "ALTER " + what}
	quiet := p.has("if", "exists")
	p.has("only")
	schema, name := p.name()
	d := s.target(schema, 0)
	t := d.table(name)
	if t == nil {
		if quiet {
			s.notices = append(s.notices, `relation "`+name+`" does not exist, skipping`)
			return r
		}
		s.fail(s.errNoTable(d.Name, name))
	}
	s.owned(t)
	s.ends()
	for p.peek().kind != end {
		s.alterTable(p, t)
		for p.peek().kind != end && !p.sym(",") {
			if p.brackets() == "" {
				p.next()
			}
		}
	}
	s.Store.q.Add(0)
	return r
}

// own makes t no longer the made-up company's, so that a change to it is saved.
func (s *Session) own(t *Table) {
	if t.was != "" && !s.Store.set(t, t.Rows) {
		s.full(t)
	}
	if t.was = ""; t.Decl == nil {
		for i := range t.Cols {
			t.Decl = append(t.Decl, t.decl(s.D, i))
		}
	}
	t.Cols, t.Decl = slices.Clone(t.Cols), slices.Clone(t.Decl)
}

func (s *Session) alterTable(p *parser, t *Table) {
	switch {
	case p.has("rename"):
		col := p.has("column")
		if !col {
			_ = p.has("to") || p.has("as")
			if p.after(1).kind == end || p.after(1).op(".") {
				_, n := p.name()
				s.own(t)
				t.Name = strings.Clone(n[:min(len(n), 128)])
				return
			}
		}
		i := s.column(t, p.ident(), 0)
		if !p.has("to") {
			p.fail()
		}
		n := p.ident()
		s.own(t)
		t.Cols[i].Name = strings.Clone(n[:min(len(n), 128)])
	case p.has("owner"):
		s.newOwner(p, t)
	case p.has("add"):
		if p.peek().is("constraint", "primary", "unique", "index", "key", "foreign", "check", "fulltext") {
			name := ""
			if p.has("constraint") && !p.peek().is("primary", "unique", "foreign", "check") {
				name = p.ident()
			}
			if p.peek().is("unique", "primary") && p.after(1).is("using") || p.after(2).is("using") && p.after(3).is("index") {
				return // an index that is there already
			}
			if d, ok := p.key(name); ok {
				s.setKey(t, d)
			}
			return
		}
		p.has("column")
		p.has("if", "not", "exists")
		list := p.sym("(")
		for {
			from := p.i
			c, d, keys := p.columnUntil(t.Name, list, from)
			if slices.ContainsFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, c.Name) }) {
				s.fail(fault(1060, map[bool]string{true: "42S21", false: "42701"}[s.D == MySQL], s.words("Duplicate column name '"+c.Name+"'", `column "`+c.Name+`" of relation "`+t.Name+`" already exists`), ""))
			}
			if len(t.Cols) >= maxCols {
				s.fail(fault(1117, "54011", s.words("Too many columns", "tables can have at most 1600 columns"), ""))
			}
			s.own(t)
			v := Value{}
			if d.Default != "" && !d.Auto {
				v = s.convert(s.source(d.Default), s.typeOfDecl(d.Type))
			}
			rows := make([][]Value, len(t.Rows))
			for i, r := range t.Rows {
				rows[i] = append(slices.Clip(r), v)
			}
			t.Cols, t.Decl = append(t.Cols, c), append(t.Decl, d)
			if !s.Store.set(t, rows) {
				s.full(t)
			}
			s.setKeys(t, keys)
			if !list || !p.sym(",") {
				return
			}
		}
	case p.has("drop"):
		switch {
		case p.has("primary", "key"):
			s.dropKey(t, "PRIMARY", false)
			return
		case p.peek().is("constraint", "index", "key"):
			p.next()
			quiet := p.has("if", "exists")
			s.dropKey(t, p.ident(), quiet)
			return
		case p.has("foreign"):
			return
		}
		p.has("column")
		quiet := p.has("if", "exists")
		n := p.ident()
		if quiet && !slices.ContainsFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, n) }) {
			return
		}
		i := slices.IndexFunc(t.Cols, func(k Column) bool { return strings.EqualFold(k.Name, n) })
		if i < 0 {
			s.fail(fault(1091, map[bool]string{true: "42000", false: "42703"}[s.D == MySQL], s.words("Can't DROP '"+n+"'; check that column/key exists", `column "`+n+`" of relation "`+t.Name+`" does not exist`), ""))
		}
		s.own(t)
		rows := make([][]Value, len(t.Rows))
		for k, r := range t.Rows {
			rows[k] = slices.Delete(slices.Clone(r), i, i+1)
		}
		t.Indexes = t.without(i, s.D)
		t.Cols, t.Decl = slices.Delete(t.Cols, i, i+1), slices.Delete(t.Decl, i, i+1)
		s.Store.set(t, rows)
	case p.has("modify"), p.has("change"), p.has("alter"):
		change := p.toks[p.last].is("change")
		p.has("column")
		i := s.column(t, p.ident(), 0)
		if s.D == Postgres {
			_ = p.has("set", "data")
			switch {
			case p.has("type"):
				ty := p.typ()
				s.own(t)
				t.Decl[i].Type, t.Cols[i].Type = strings.Clone(ty.name), ty.kind
			case p.has("set", "default"):
				from := p.i
				x := p.postfix()
				s.own(t)
				t.Decl[i].Default = strings.Clone(p.printed(x, p.text(from, p.i), s.typeOfDecl(t.Decl[i].Type)))
				if q := s.sequence(t.Name + "_" + t.Cols[i].Name + "_seq"); q != nil && q.of.Step != 0 && strings.HasPrefix(t.Decl[i].Default, "nextval('"+q.name+"'") {
					// pg_dump writes a serial column in these parts: put it together again.
					t.Decl[i].Auto, t.Next = true, q.of.Next
					s.Store.dropTable(s.Store.db(s.DB), q.of)
				}
			case p.has("drop", "default"):
				s.own(t)
				t.Decl[i].Default = ""
			case p.has("set", "not", "null"), p.has("drop", "not", "null"):
				not := !p.toks[p.last-2].is("drop")
				s.own(t)
				t.Decl[i].NotNull = not
			}
			return
		}
		if !change {
			p.i--
		}
		if s.D == MySQL {
			c, d, keys := p.columnUntil(t.Name, false, p.i)
			s.own(t)
			d.Key = t.Decl[i].Key
			t.Cols[i], t.Decl[i] = c, d
			s.setKeys(t, keys)
		}
	}
}

// columnUntil reads a column that ends at a comma or with the statement, or in a list at its bracket.
func (p *parser) columnUntil(table string, list bool, _ int) (Column, Decl, []keyDef) {
	if list {
		return p.definition(table)
	}
	last := &p.toks[len(p.toks)-1]
	was := *last
	last.kind, last.s = op, "," // the end reads like a comma here
	defer func() { *last = was }()
	return p.definition(table)
}

// showCreate is SHOW CREATE TABLE.
func (s *Session) showCreate(t *Table) string {
	var l []string
	name := func(n string) string { return "`" + strings.ReplaceAll(n, "`", "``") + "`" }
	auto := false
	for i, c := range t.Cols {
		d := t.decl(s.D, i)
		b := "  " + name(c.Name) + " " + d.Type
		word, _, _ := strings.Cut(d.Type, " ")
		big := strings.HasSuffix(word, "text") || strings.HasSuffix(word, "blob")
		if d.NotNull {
			b += " NOT NULL"
		} else if word == "timestamp" {
			b += " NULL"
		}
		switch {
		case d.Auto:
			b += " AUTO_INCREMENT"
			auto = true
		case d.Default != "":
			b += " DEFAULT " + d.Default
		case !d.NotNull && !big:
			b += " DEFAULT NULL"
		}
		if d.Comment != "" {
			b += " COMMENT '" + strings.ReplaceAll(d.Comment, "'", "''") + "'"
		}
		l = append(l, b)
	}
	l = append(l, t.showKeys()...)
	next := ""
	if auto && t.Next > 1 {
		next = fmt.Sprintf(" AUTO_INCREMENT=%d", t.Next)
	}
	return "CREATE TABLE " + name(t.Name) + " (\n" + strings.Join(l, ",\n") + "\n) ENGINE=InnoDB" + next + " DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci"
}

// born is when a table was created.
func (s *Session) born(t *Table) time.Time {
	if t.Made.IsZero() {
		return s.Deps.Machine.Installed
	}
	return t.Made.UTC()
}
