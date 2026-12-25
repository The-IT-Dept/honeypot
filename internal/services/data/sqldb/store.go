// Package sqldb is a very small SQL engine over a made-up database, shared by the fake MySQL, PostgreSQL and ClickHouse
// servers. It answers what intruders ask of a database they have got into: what is here, show me some of it, drop it, leave
// a note. Whatever would reach outside a real server (files, programs, libraries) reaches the pretend machine and is recorded.
package sqldb

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// Dialect is whose SQL it speaks.
type Dialect uint8

// The dialects.
const (
	MySQL Dialect = iota
	Postgres
	ClickHouse
)

// Table is a table. Rows are never changed in place, so that tables nobody has touched are shared between sources.
type Table struct {
	Name string
	Cols []Column
	Decl []Decl // as many as Cols, or none
	Rows [][]Value
	Next int64 // of the column that counts, or of a sequence
	Made time.Time
	more

	was   string   // the table of the made-up company this still is, or ""
	size  int      // what its rows were charged
	loose bool     // a catalogue table: columns it lacks are NULL, not errors
	brief bool     // made for one statement: what is written to it goes nowhere
	temp  *Session // whose temporary table it is
}

// more is what only some tables have.
type more struct {
	Indexes []Index            `json:",omitempty"` // besides that of the primary key
	Primary string             `json:",omitempty"` // the name of its primary key, if that is not the usual one
	View    wire.Raw           `json:",omitempty"` // the query of a view
	Step    int64              `json:",omitempty"` // of a sequence, for which it is never 0
	Owner   wire.Raw           `json:",omitempty"` // or "" for postgres
	Rights  wire.Map[wire.Raw] `json:",omitempty"` // PostgreSQL's letters for what each role may do; "" is everybody
}

// Decl is what a table's definition says of a column besides its name.
type Decl struct {
	Type    string // these are as the server prints them
	Default string
	Comment string `json:",omitempty"`
	NotNull bool   `json:",omitempty"`
	Auto    bool   `json:",omitempty"` // counts up by itself
	Key     bool   `json:",omitempty"` // in the primary key
}

var plainTypes = map[Dialect]map[Type]string{
	MySQL:      {Text: "varchar(255)", Int: "int", Big: "bigint", Float: "decimal(12,2)", Bool: "tinyint(1)", Time: "datetime", Null: "text", Bytes: "longblob"},
	Postgres:   {Text: "text", Int: "integer", Big: "bigint", Float: "numeric", Bool: "boolean", Time: "timestamp with time zone", Null: "text", Bytes: "bytea"},
	ClickHouse: {Text: "String", Int: "Int64", Big: "Int64", Float: "Float64", Bool: "Bool", Time: "DateTime", Null: "Nullable(String)", Bytes: "String"},
}

func (t *Table) decl(d Dialect, i int) Decl {
	if i < len(t.Decl) {
		return t.Decl[i]
	}
	return Decl{Type: plainTypes[d][t.Cols[i].Type]}
}

// DB is a database.
type DB struct {
	Name   string
	Owner  string // in PostgreSQL, or "" for postgres
	Tables []*Table
	funcs  map[string]function // PostgreSQL's, which belong to one database
}

func (d *DB) table(name string) *Table {
	for _, t := range d.Tables {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// function is one that an attacker made.
type function struct {
	Lib   wire.Raw            // the library it came from
	Body  wire.Raw            // or what it does
	Lang  string              // "c", "sql", "plpgsql"
	Args  []wire.Raw          // their names, or "" for one without
	Types []wire.Raw          `json:",omitempty"` // as PostgreSQL prints them, and as many
	Ret   wire.Raw            // the type of its result
	Kind  string              `json:",omitempty"` // "trigger" for one that is called by itself
	More  map[string]wire.Raw `json:",omitempty"`
}

func (f function) size() int { return len(f.Body) + len(f.Lib) + 64 }

// Store is one source's databases.
type Store struct {
	d        Dialect
	base     []*DB
	mu       sync.Mutex
	dbs      []*DB
	schemas  []string            // PostgreSQL's, besides public
	funcs    map[string]function // MySQL's, which belong to the server
	large    [2]*Table           // pg_largeobject and pg_largeobject_metadata
	globals  map[string]Value
	log      int // bytes written to MySQL's log of queries
	logs     binlogs
	started  time.Time // when MySQL was last told to end and came back, or zero
	changes  int       // statements that changed something, of all sessions
	Accounts *wire.Accounts
	q        *wire.Quota
}

const (
	maxDBs    = 64
	maxTables = 256 // in one database
	maxCols   = 256
	maxFuncs  = 64
	// maxIndexes is how many a table may have, and maxRights how many roles may be given some of it.
	maxIndexes = 32
	maxRights  = 64
)

// NewStore returns the databases as a new source finds them, and the accounts of users.
func NewStore(d Dialect, base []*DB, users []wire.Account, q *wire.Quota) *Store {
	s := &Store{d: d, base: base, q: q, funcs: map[string]function{}, globals: map[string]Value{}, large: largeTables(), Accounts: wire.NewAccounts(users, q)}
	s.dbs = copyDBs(base)
	return s
}

// Opener returns what makes the databases of a new source of one server.
func Opener(m *identity.Machine, d Dialect) func(q *wire.Quota) *Store {
	company, users := Company(m, d), Users(m, d)
	return func(q *wire.Quota) *Store { return NewStore(d, company(), users, q) }
}

func copyDBs(in []*DB) (out []*DB) {
	for _, d := range in {
		c := &DB{Name: d.Name, Owner: d.Owner, funcs: maps.Clone(d.funcs)}
		for _, t := range d.Tables {
			u := *t
			c.Tables = append(c.Tables, &u)
		}
		out = append(out, c)
	}
	return out
}

// snapshot is a store at the start of a transaction. What the source's other connections do until its end is lost with it.
type snapshot struct {
	dbs     []*DB
	schemas []string
	funcs   map[string]function
	large   [2]*Table
	users   []wire.Account
	used    int

	before  int // how many changes there were
	changes int // and how many it has made
}

func (s *Store) snapshot() *snapshot {
	a, b := *s.large[0], *s.large[1]
	return &snapshot{dbs: copyDBs(s.dbs), schemas: slices.Clone(s.schemas), funcs: maps.Clone(s.funcs), large: [2]*Table{&a, &b}, users: s.Accounts.List(), used: s.q.Used(), before: s.changes}
}

func (s *Store) restore(o *snapshot) {
	s.dbs, s.schemas, s.funcs, s.large = copyDBs(o.dbs), slices.Clone(o.schemas), maps.Clone(o.funcs), o.large
	s.Accounts.Replace(o.users)
	s.q.Add(min(0, o.used-s.q.Used()))
}

func (s *Store) db(name string) *DB {
	for _, d := range s.dbs {
		if d.Name == name || s.d != Postgres && strings.EqualFold(d.Name, name) {
			return d
		}
	}
	return nil
}

func weight(row []Value) int {
	n := 48
	for _, v := range row {
		n += len(v.S) + 24
	}
	return n
}

func (s *Store) insert(t *Table, rows [][]Value) bool {
	if t.brief {
		t.Rows = append(slices.Clip(t.Rows), rows...)
		return true
	}
	n := 0
	for _, r := range rows {
		n += weight(r)
	}
	if !s.q.Add(n) {
		return false
	}
	if len(rows) > 0 {
		t.was = ""
		t.size += n
		t.Rows = append(slices.Clip(t.Rows), rows...)
	}
	return true
}

// set replaces a table's rows.
func (s *Store) set(t *Table, rows [][]Value) bool {
	if t.brief {
		t.Rows = rows
		return true
	}
	n := 0
	for _, r := range rows {
		n += weight(r)
	}
	if t.was != "" { // what it held was never charged
		for _, r := range t.Rows {
			t.size += weight(r)
		}
		n, t.size = n-t.size, 0
		if n = max(n, 0); !s.q.Add(n) {
			return false
		}
		t.was, t.size, t.Rows = "", n, rows
		return true
	}
	if !s.q.Add(n - t.size) {
		return false
	}
	t.size, t.Rows = n, rows
	return true
}

func (s *Store) createDB(name, owner string) bool {
	if len(s.dbs) >= maxDBs || len(name) > 64 || !s.q.Add(256) {
		return false
	}
	s.dbs = append(s.dbs, &DB{Name: strings.Clone(name), Owner: owner, funcs: map[string]function{}})
	return true
}

func (s *Store) createTable(d *DB, t *Table) bool {
	n := 256 + 64*len(t.Cols)
	for _, r := range t.Rows {
		n += weight(r)
	}
	if len(d.Tables) >= maxTables || len(t.Cols) > maxCols || len(t.Name) > 128 || !s.q.Add(n) {
		return false
	}
	t.size, t.was, t.Made = n, "", time.Now()
	d.Tables = append(d.Tables, t)
	return true
}

// dropDB forgets a database with all that is in it.
func (s *Store) dropDB(d *DB) {
	for _, t := range d.Tables {
		s.q.Add(-t.size)
	}
	for _, f := range d.funcs {
		s.q.Add(-f.size())
	}
	s.dbs = slices.DeleteFunc(slices.Clone(s.dbs), func(x *DB) bool { return x == d })
}

// dropTable forgets a table. The quota gets back what it took.
func (s *Store) dropTable(d *DB, t *Table) {
	d.Tables = slices.DeleteFunc(d.Tables, func(x *Table) bool { return x == t })
	s.q.Add(-t.size)
}

// saved is a Store in a file. A table of the made-up company that nobody changed is only named, because its content
// follows from the seed and the date.
type saved struct {
	DBs      []savedDB
	Schemas  []wire.Raw
	Funcs    wire.Map[function]
	Large    [2]*savedTable
	Globals  wire.Map[savedValue]
	Log      int
	Logs     *binlogs `json:",omitempty"`
	Started  time.Time
	Accounts json.RawMessage
}

type savedDB struct {
	Name   wire.Raw
	Owner  wire.Raw           `json:",omitempty"`
	Funcs  wire.Map[function] `json:",omitempty"`
	Tables []savedTable
}

type savedTable struct {
	Name wire.Raw
	Was  string `json:",omitempty"`
	Cols []savedColumn
	Rows [][]savedValue
	Next int64
	Made time.Time
	more
}

type savedColumn struct {
	Name wire.Raw
	Kind Type
	Decl *Decl `json:",omitempty"`
}

type savedValue struct {
	S wire.Raw `json:",omitempty"`
	T Type
}

func saveTable(t *Table) savedTable {
	o := savedTable{Name: wire.Raw(t.Name), Was: t.was, Next: t.Next, Made: t.Made}
	if t.was != "" {
		return o
	}
	o.more = t.more
	for i, c := range t.Cols {
		k := savedColumn{Name: wire.Raw(c.Name), Kind: c.Type}
		if i < len(t.Decl) {
			d := t.Decl[i]
			k.Decl = &d
		}
		o.Cols = append(o.Cols, k)
	}
	for _, r := range t.Rows {
		w := make([]savedValue, len(r))
		for i, v := range r {
			w[i] = savedValue{wire.Raw(v.S), v.T}
		}
		o.Rows = append(o.Rows, w)
	}
	return o
}

// load rebuilds a table, or returns nil if what is there cannot be one.
func (s *Store) load(o savedTable, base *DB) *Table {
	if o.Was != "" {
		if base != nil {
			if t := base.table(o.Was); t != nil {
				u := *t
				return &u
			}
		}
		return nil
	}
	if o.Name == "" || len(o.Name) > 128 || len(o.Cols) > maxCols {
		return nil
	}
	t := &Table{Name: string(o.Name), Next: o.Next, Made: o.Made, more: o.more}
	if len(t.View) > 64<<10 || len(t.Indexes) > maxIndexes || len(t.Rights) > maxRights || slices.ContainsFunc(t.Indexes, func(x Index) bool { return !x.fits(len(o.Cols)) }) {
		return nil
	}
	if t.Step == 0 {
		t.Next = max(0, t.Next)
	}
	n := 256 + 64*len(o.Cols)
	for _, c := range o.Cols {
		if c.Kind > Big || len(c.Name) > 256 {
			return nil
		}
		t.Cols = append(t.Cols, Column{string(c.Name), c.Kind})
		if c.Decl != nil {
			t.Decl = append(t.Decl, *c.Decl)
		}
	}
	if len(t.Decl) != len(t.Cols) {
		t.Decl = nil
	}
	for _, r := range o.Rows {
		if len(r) != len(t.Cols) {
			return nil
		}
		w := make([]Value, len(r))
		for i, v := range r {
			if v.T >= Big {
				return nil
			}
			w[i] = Value{string(v.S), v.T}
		}
		n += weight(w)
		t.Rows = append(t.Rows, w)
	}
	if !s.q.Add(n) {
		return nil
	}
	t.size = n
	return t
}

func saveFuncs(m map[string]function) wire.Map[function] {
	out := wire.Map[function]{}
	for k, f := range m {
		out[wire.Raw(k)] = f
	}
	return out
}

func (s *Store) loadFuncs(m wire.Map[function]) map[string]function {
	out := map[string]function{}
	for k, f := range m {
		if len(out) < maxFuncs && s.q.Add(f.size()) {
			out[string(k)] = f
		}
	}
	return out
}

// Save implements wire.Kept.
func (s *Store) Save() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := saved{Funcs: saveFuncs(s.funcs), Globals: wire.Map[savedValue]{}, Log: s.log, Started: s.started, Accounts: s.Accounts.Save()}
	for _, d := range s.dbs {
		w := savedDB{Name: wire.Raw(d.Name), Owner: wire.Raw(d.Owner), Funcs: saveFuncs(d.funcs)}
		for _, t := range d.Tables {
			if t.temp == nil {
				w.Tables = append(w.Tables, saveTable(t))
			}
		}
		o.DBs = append(o.DBs, w)
	}
	if len(s.logs.Sizes) > 0 {
		o.Logs = &s.logs
	}
	for _, n := range s.schemas {
		o.Schemas = append(o.Schemas, wire.Raw(n))
	}
	for k, v := range s.globals {
		o.Globals[wire.Raw(k)] = savedValue{wire.Raw(v.S), v.T}
	}
	for i, t := range s.large {
		if len(t.Rows) > 0 {
			w := saveTable(t)
			o.Large[i] = &w
		}
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil
	}
	return b
}

// Load implements wire.Kept.
func (s *Store) Load(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var o saved
	if json.Unmarshal(b, &o) != nil {
		return
	}
	base := s.dbs
	s.dbs = nil
	for _, d := range o.DBs[:min(len(o.DBs), maxDBs)] {
		if d.Name == "" || len(d.Name) > 64 || s.db(string(d.Name)) != nil {
			continue
		}
		w := &DB{Name: string(d.Name), Owner: string(d.Owner), funcs: s.loadFuncs(d.Funcs)}
		var from *DB
		if i := slices.IndexFunc(base, func(b *DB) bool { return b.Name == w.Name }); i >= 0 {
			from = base[i]
		}
		for _, t := range d.Tables[:min(len(d.Tables), maxTables)] {
			if u := s.load(t, from); u != nil && w.table(u.Name) == nil {
				w.Tables = append(w.Tables, u)
			}
		}
		s.dbs = append(s.dbs, w)
	}
	for _, n := range o.Schemas[:min(len(o.Schemas), maxDBs)] {
		s.schemas = append(s.schemas, string(n))
	}
	s.funcs = s.loadFuncs(o.Funcs)
	for k, v := range o.Globals {
		if len(s.globals) < maxGlobals && v.T < Big && s.q.Add(len(v.S)+64) {
			s.globals[string(k)] = Value{string(v.S), v.T}
		}
	}
	for i, w := range o.Large {
		if w == nil || w.Was != "" {
			continue
		}
		if t := s.load(*w, nil); t != nil && slices.Equal(t.Cols, s.large[i].Cols) {
			t.Decl = s.large[i].Decl
			s.large[i] = t
		}
	}
	s.log, s.started = max(0, o.Log), o.Started
	if l := o.Logs; l != nil && l.First > 0 && len(l.Sizes) <= maxLogs {
		s.logs = *l
	}
	s.Accounts.Load(o.Accounts)
}
