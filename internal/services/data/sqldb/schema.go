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
				return Result{Affected: 1}
			}
			s.fail(s.errDBExists(name))
		}
		if s.D == Postgres && s.tx != nil {
			s.fail(fault(0, "25001", "CREATE DATABASE cannot run inside a transaction block", ""))
		}
		if !s.Store.createDB(name) {
			s.fail(fault(1006, "53100", s.words("Can't create database '"+name+"' (errno: 28 - No space left on device)", "could not create directory: No space left on device"), ""))
		}
		wire.Ransom(s.Sess, name, src)
		return Result{Tag: "CREATE DATABASE", Affected: 1}
	case "table":
		return s.createTable(p, src, quiet, temp)
	case "role", "user", "group":
		return s.createUser(p, src, quiet)
	case "function", "procedure", "extension", "language", "trigger", "event", "server", "view", "index", "unique", "sequence", "type", "aggregate", "operator", "rule", "policy", "materialized", "publication", "subscription", "cast", "tablespace", "dictionary", "quota", "row", "settings", "undo", "resource", "spatial", "fulltext", "foreign", "domain", "statistics", "event_trigger":
		if what == "view" || what == "materialized" {
			return s.createView(p, what)
		}
		tag := strings.ToUpper(what)
		if what == "unique" || what == "fulltext" || what == "spatial" {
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
	for p.peek().kind != end && !p.has("as") {
		p.next()
	}
	t := &Table{Name: strings.Clone(name)}
	t.Cols, t.Rows = s.run(p.query(), nil)
	if old := d.table(name); old != nil {
		s.Store.dropTable(d, old)
	}
	if !s.Store.createTable(d, t) {
		s.full(t)
	}
	return Result{Tag: "CREATE VIEW"}
}

func (s *Session) createTable(p *parser, src string, quiet, temp bool) Result {
	schema, name, at := p.nameAt()
	d := s.target(schema, at)
	if d.table(name) != nil {
		if quiet {
			if s.D == Postgres {
				s.notices = append(s.notices, `relation "`+name+`" already exists, skipping`)
			}
			return Result{Tag: "CREATE TABLE"}
		}
		s.fail(s.errTableExists(name))
	}
	t := &Table{Name: strings.Clone(name)}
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
		p.columns(t)
	case !p.peek().is("as", "select") && s.D != ClickHouse:
		p.fail()
	}
	if copied != nil {
		t.Cols, t.Decl = slices.Clone(copied.Cols), slices.Clone(copied.Decl)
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
	if !s.Store.createTable(d, t) {
		s.full(t)
	}
	wire.Ransom(s.Sess, name, src)
	return r
}

// columns reads the columns and keys of a table.
func (p *parser) columns(t *Table) {
	p.want("(")
	for {
		if p.sym(")") && p.d == Postgres { // PostgreSQL allows a table with none
			return
		}
		if p.has("constraint") && !p.peek().is("primary", "unique", "foreign", "check") {
			p.ident()
		}
		switch k := p.peek(); {
		case k.is("primary", "unique", "key", "index", "fulltext", "spatial", "foreign", "check") && (p.after(1).op("(") || p.after(1).kind == word || p.after(1).kind == quoted) && p.d != ClickHouse:
			p.next()
			_ = p.has("key") || p.has("index")
			for p.peek().kind == word || p.peek().kind == quoted {
				p.next()
			}
			if k.is("primary", "unique") {
				for _, n := range p.keyParts() {
					for i, c := range t.Cols {
						if strings.EqualFold(c.Name, n) {
							t.Decl[i].Key = t.Decl[i].Key || k.is("primary")
							t.Decl[i].Unique = t.Decl[i].Unique || k.is("unique")
							t.Decl[i].NotNull = t.Decl[i].NotNull || k.is("primary")
						}
					}
				}
			}
			p.skip()
		default:
			c, d := p.definition(t.Name)
			t.Cols, t.Decl = append(t.Cols, c), append(t.Decl, d)
		}
		if p.sym(")") {
			return
		}
		p.want(",")
	}
}

// keyParts reads the names in a key: (a, b(10) DESC).
func (p *parser) keyParts() (out []string) {
	p.want("(")
	for {
		out = append(out, p.ident())
		p.brackets()
		_ = p.has("asc") || p.has("desc")
		if !p.sym(",") {
			break
		}
	}
	p.want(")")
	return out
}

// definition reads one column.
func (p *parser) definition(table string) (Column, Decl) {
	c := Column{Name: strings.Clone(p.ident())}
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
		case p.has("primary", "key"), p.has("key"):
			d.Key, d.NotNull = true, true
		case p.has("unique"):
			p.has("key")
			d.Unique = true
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
	return c, d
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
		}
	}
	if what != "user" && what != "role" {
		s.ends()
	}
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
		r.Affected = len(d.Tables)
		s.empty(d)
		s.Store.dbs = slices.DeleteFunc(slices.Clone(s.Store.dbs), func(x *DB) bool { return x == d })
		if strings.EqualFold(s.DB, name) {
			s.DB = ""
		}
	case "table", "view":
		for {
			schema, name := p.name()
			d := s.target(schema, 0)
			t := d.table(name)
			switch {
			case t == nil && quiet:
				missing("table", name)
			case t == nil:
				s.fail(s.errDropTable(d.Name, name))
			default:
				s.Store.dropTable(d, t)
			}
			if !p.sym(",") {
				break
			}
		}
	case "function", "procedure":
		_, name := p.name()
		name = strings.ToLower(name)
		if _, ok := s.Store.funcs[name]; !ok && !quiet {
			s.fail(fault(1305, map[bool]string{true: "42000", false: "42883"}[s.D == MySQL], s.words("FUNCTION "+s.DB+"."+name+" does not exist", `could not find a function named "`+name+`"`), ""))
		}
		delete(s.Store.funcs, name)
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
	case "USER", "ROLE":
		return s.alterUser(p, src)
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
	case p.has("add"):
		if p.peek().is("constraint", "primary", "unique", "index", "key", "foreign", "check", "fulltext") {
			return
		}
		p.has("column")
		p.has("if", "not", "exists")
		list := p.sym("(")
		for {
			from := p.i
			c, d := p.columnUntil(t.Name, list, from)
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
			if !list || !p.sym(",") {
				return
			}
		}
	case p.has("drop"):
		if p.peek().is("constraint", "primary", "index", "key", "foreign") {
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
		t.Cols, t.Decl = slices.Delete(t.Cols, i, i+1), slices.Delete(t.Decl, i, i+1)
		s.Store.set(t, rows)
	case p.has("modify"), p.has("change"), p.has("alter"):
		change := p.toks[p.last].is("change")
		p.has("column")
		i := s.column(t, p.ident(), 0)
		if s.D == Postgres {
			_ = p.has("set", "data")
			if p.has("type") {
				ty := p.typ()
				s.own(t)
				t.Decl[i].Type, t.Cols[i].Type = strings.Clone(ty.name), ty.kind
			}
			return
		}
		if !change {
			p.i--
		}
		if s.D == MySQL {
			c, d := p.columnUntil(t.Name, false, p.i)
			s.own(t)
			t.Cols[i], t.Decl[i] = c, d
		}
	}
}

// columnUntil reads a column that ends at a comma or with the statement, or in a list at its bracket.
func (p *parser) columnUntil(table string, list bool, _ int) (Column, Decl) {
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
	var keys []string
	name := func(n string) string { return "`" + strings.ReplaceAll(n, "`", "``") + "`" }
	auto := false
	for i, c := range t.Cols {
		d := t.decl(s.D, i)
		b := "  " + name(c.Name) + " " + d.Type
		word, _, _ := strings.Cut(d.Type, " ")
		big := strings.HasSuffix(word, "text") || strings.HasSuffix(word, "blob") || word == "json"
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
		if l = append(l, b); d.Key {
			keys = append(keys, name(c.Name))
		}
	}
	if len(keys) > 0 {
		l = append(l, "  PRIMARY KEY ("+strings.Join(keys, ",")+")")
	}
	for i, c := range t.Cols {
		if t.decl(s.D, i).Unique {
			l = append(l, "  UNIQUE KEY "+name(c.Name)+" ("+name(c.Name)+")")
		}
	}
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
