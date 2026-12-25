package sqldb

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Index is an index of a table.
type Index struct {
	Name   string
	Cols   []int  // the numbers of its columns
	Unique bool   `json:",omitempty"`
	Rule   bool   `json:",omitempty"` // it belongs to a constraint
	Text   string `json:",omitempty"` // what it is about, if that is more than columns: then it is only shown, and holds nobody back
}

// fits reports whether an index read from a file can be one of a table with n columns.
func (x Index) fits(n int) bool {
	return len(x.Name) <= 128 && len(x.Text) <= 4096 && len(x.Cols) <= maxCols && !slices.ContainsFunc(x.Cols, func(c int) bool { return c < 0 || c >= n })
}

// indexes are all of a table's, that of the primary key first.
func (t *Table) indexes(d Dialect) (out []Index) {
	var key []int
	for i, c := range t.Decl {
		if c.Key {
			key = append(key, i)
		}
	}
	if len(key) > 0 {
		name := t.Primary
		switch {
		case d == MySQL:
			name = "PRIMARY"
		case name == "":
			name = t.Name + "_pkey"
		}
		out = append(out, Index{Name: name, Cols: key, Unique: true, Rule: true})
	}
	return append(out, t.Indexes...)
}

// names are the columns of an index.
func (t *Table) names(x Index) (out []string) {
	for _, i := range x.Cols {
		out = append(out, t.Cols[i].Name)
	}
	return out
}

// keyNames are the columns of a table's primary key.
func (t *Table) keyNames() []string {
	if l := t.indexes(MySQL); len(l) > 0 && l[0].Name == "PRIMARY" {
		return t.names(l[0])
	}
	return nil
}

// keeper knows which rows have what in the unique indexes of a table, so that no two get the same.
type keeper struct {
	s   *Session
	t   *Table
	idx []Index
	at  []map[string]int
}

// keeper starts with rows that are there already.
func (s *Session) keeper(t *Table, rows [][]Value) *keeper {
	k := &keeper{s: s, t: t}
	if s.D == ClickHouse { // its keys only say how rows are sorted
		return k
	}
	for _, x := range t.indexes(s.D) {
		if x.Unique && x.Text == "" {
			k.idx, k.at = append(k.idx, x), append(k.at, map[string]int{})
		}
	}
	if len(k.idx) > 0 {
		for i, r := range rows {
			k.put(r, i)
		}
	}
	return k
}

// hash is what a row has in an index. A row with a NULL there is like no other.
func (k *keeper) hash(x Index, row []Value) (string, bool) {
	part := make([]Value, len(x.Cols))
	for i, c := range x.Cols {
		v := row[c]
		if v.T == Null {
			return "", false
		}
		if k.s.D == MySQL && v.T == Text && !strings.Contains(k.t.decl(MySQL, c).Type, "b") { // varchar and text fold case; binary and blob do not
			v.S = strings.ToLower(v.S)
		}
		part[i] = Value{v.S, Text}
	}
	return k.s.key(part), true
}

func (k *keeper) put(row []Value, at int) {
	for i, x := range k.idx {
		if h, ok := k.hash(x, row); ok {
			k.at[i][h] = at
		}
	}
}

func (k *keeper) drop(row []Value) {
	for i, x := range k.idx {
		if h, ok := k.hash(x, row); ok {
			delete(k.at[i], h)
		}
	}
}

// clash finds an index in which another row has what this one wants, and that row. It looks at one of them first, or at
// none if that is -1.
func (k *keeper) clash(row []Value, first int) (index, at int) {
	look := func(i int) bool {
		h, ok := k.hash(k.idx[i], row)
		if ok {
			at, ok = k.at[i][h]
		}
		return ok
	}
	if first >= 0 && look(first) {
		return first, at
	}
	for i := range k.idx {
		if look(i) {
			return i, at
		}
	}
	return -1, 0
}

// add takes a new row, or fails as the server does if another is in its way.
func (k *keeper) add(row []Value, at int) {
	if i, _ := k.clash(row, -1); i >= 0 {
		k.s.fail(k.s.errDuplicate(k.t, k.idx[i], row))
	}
	k.put(row, at)
}

// about finds the unique index that ON CONFLICT names by its columns or its constraint, or -1.
func (k *keeper) about(name string, cols []int) int {
	return slices.IndexFunc(k.idx, func(x Index) bool {
		if cols == nil {
			return x.Name == name && x.Rule
		}
		return len(cols) == len(x.Cols) && !slices.ContainsFunc(cols, func(c int) bool { return !slices.Contains(x.Cols, c) })
	})
}

// keyDef is a key or an index as somebody wrote it.
type keyDef struct {
	name            string
	cols            []string
	text            string // instead of cols, when it is about more
	primary, unique bool
	rule            bool
	quiet           bool // IF NOT EXISTS
}

// keyParts reads what an index is about: (a, b(10) DESC, lower(c)).
func (p *parser) keyParts() (cols []string, src string) {
	p.want("(")
	from := p.i
	plain := true
	for {
		if t := p.peek(); (t.kind == word || t.kind == quoted) && (p.d != Postgres || !p.after(1).op("(")) {
			cols = append(cols, strings.Clone(p.ident()))
			p.brackets()
		} else {
			p.expr()
			plain = false
		}
		for !p.peek().op(",", ")") { // ASC, NULLS FIRST, COLLATE x, text_pattern_ops
			if p.next().kind != word {
				p.refuse()
			}
		}
		if !p.sym(",") {
			break
		}
	}
	src = p.text(from, p.i)
	p.want(")")
	if plain {
		src = ""
	}
	return cols, strings.Clone(src[:min(len(src), 4096)])
}

// setKeys gives a table the keys and indexes that somebody wrote.
func (s *Session) setKeys(t *Table, defs []keyDef) {
	for _, d := range defs {
		s.setKey(t, d)
	}
}

func (s *Session) setKey(t *Table, d keyDef) {
	x := Index{Name: d.name, Unique: d.unique, Rule: d.rule, Text: d.text}
	for _, n := range d.cols {
		i := slices.IndexFunc(t.Cols, func(c Column) bool { return strings.EqualFold(c.Name, n) })
		if i < 0 {
			missing := `column "` + n + `" does not exist`
			if d.rule {
				missing = `column "` + n + `" named in key does not exist`
			}
			s.fail(fault(1072, map[bool]string{true: "42000", false: "42703"}[s.D == MySQL], s.words("Key column '"+n+"' doesn't exist in table", missing), ""))
		}
		x.Cols = append(x.Cols, i)
	}
	have := t.indexes(s.D)
	if d.primary {
		if len(t.keyNames()) > 0 {
			s.fail(fault(1068, map[bool]string{true: "42000", false: "42P16"}[s.D == MySQL], s.words("Multiple primary key defined", `multiple primary keys for table "`+t.Name+`" are not allowed`), ""))
		}
		x.Unique = true
		if x.Name == "" {
			x.Name = t.Name + "_pkey"
		}
	}
	if x.Name = x.Name[:min(len(x.Name), 63)]; x.Name == "" {
		x.Name = s.indexName(t, d, have)
	} else if slices.ContainsFunc(have, func(o Index) bool { return strings.EqualFold(o.Name, x.Name) }) || s.D == Postgres && s.taken(x.Name) {
		if d.quiet {
			s.notices = append(s.notices, `relation "`+x.Name+`" already exists, skipping`)
			return
		}
		s.fail(fault(1061, map[bool]string{true: "42000", false: "42P07"}[s.D == MySQL], s.words("Duplicate key name '"+x.Name+"'", `relation "`+x.Name+`" already exists`), ""))
	}
	if len(t.Indexes) >= maxIndexes {
		s.fail(fault(1069, "54011", s.words("Too many keys specified; max 64 keys allowed", "could not extend file: No space left on device"), ""))
	}
	if x.Unique && x.Text == "" && len(t.Rows) > 0 {
		k := &keeper{s: s, t: t, idx: []Index{x}, at: []map[string]int{{}}}
		for i, r := range t.Rows {
			if j, _ := k.clash(r, -1); j >= 0 {
				e := s.errDuplicate(t, x, r)
				if s.D == Postgres {
					e.Msg, e.Detail = `could not create unique index "`+x.Name+`"`, strings.Replace(e.Detail, " already exists.", " is duplicated.", 1)
				}
				s.fail(e)
			}
			k.put(r, i)
		}
	}
	if s.own(t); !d.primary {
		t.Indexes = append(slices.Clip(t.Indexes), x)
		return
	}
	for _, i := range x.Cols {
		t.Decl[i].Key, t.Decl[i].NotNull = true, true
	}
	if t.Primary = ""; x.Name != t.Name+"_pkey" {
		t.Primary = x.Name
	}
}

// taken reports whether a relation of the current database has that name.
func (s *Session) taken(name string) bool {
	if name == "" || digit(name[0]) {
		return false
	}
	_, ok := s.oid(name)
	return ok
}

// indexName is what each server calls an index that got no name.
func (s *Session) indexName(t *Table, d keyDef, have []Index) string {
	base, first := "", 1
	if s.D == MySQL {
		if base, first = "functional_index", 2; len(d.cols) > 0 {
			base = d.cols[0]
		}
	} else {
		cols := d.cols
		if d.text != "" {
			cols = append(slices.Clip(cols), "expr")
		}
		base = t.Name + "_" + strings.Join(cols, "_")
		base = base[:min(len(base), 58)] + map[bool]string{true: "_key", false: "_idx"}[d.rule]
	}
	name := base
	for n := first; slices.ContainsFunc(have, func(x Index) bool { return strings.EqualFold(x.Name, name) }) || s.D == Postgres && s.taken(name); n++ {
		if name = base + strconv.Itoa(n); s.D == MySQL {
			name = base + "_" + strconv.Itoa(n)
		}
	}
	return name
}

// createIndex is CREATE INDEX, from after the word.
func (s *Session) createIndex(p *parser, unique, quiet bool) Result {
	r := Result{Tag: "CREATE INDEX"}
	d := keyDef{unique: unique}
	p.has("concurrently")
	d.quiet = p.has("if", "not", "exists") || quiet
	if !p.peek().is("on") {
		d.name = strings.Clone(p.ident())
	}
	if p.has("using") {
		p.ident()
	}
	if !p.has("on") {
		p.fail()
	}
	p.has("only")
	schema, name, at := p.nameAt()
	t := s.findAt(schema, name, at)
	if p.has("using") {
		p.ident()
	}
	d.cols, d.text = p.keyParts()
	from := p.i
	for p.peek().kind != end {
		if p.has("where") { // over some rows only
			p.expr()
			if d.text == "" {
				d.text = strings.Join(d.cols, ", ")
			}
			d.text += ") WHERE (" + p.text(from+1, p.i)
			d.text = strings.Clone(d.text[:min(len(d.text), 4096)])
			break
		}
		p.next()
	}
	s.owned(t)
	if !t.brief {
		s.setKey(t, d)
		s.Store.q.Add(0)
	}
	return r
}

// dropIndex is PostgreSQL's DROP INDEX a, b and MySQL's DROP INDEX a ON t.
func (s *Session) dropIndex(p *parser, quiet bool) Result {
	r := Result{Tag: "DROP INDEX"}
	p.has("concurrently")
	quiet = p.has("if", "exists") || quiet
	for {
		_, name := p.name()
		if s.D == MySQL {
			if !p.has("on") {
				p.fail()
			}
			s.dropKey(s.find(p.name()), name, false)
			return r
		}
		var in *Table
		var x Index
		for _, t := range s.tables(s.DB) {
			for _, i := range t.indexes(s.D) {
				if i.Name == name {
					in, x = t, i
				}
			}
		}
		switch {
		case in == nil && quiet:
			s.notices = append(s.notices, `index "`+name+`" does not exist, skipping`)
		case in == nil:
			s.fail(fault(0, "42704", `index "`+name+`" does not exist`, ""))
		case x.Rule:
			s.fail(fault(0, "2BP01", "cannot drop index "+name+" because constraint "+name+" on table "+in.Name+" requires it", "").hint("You can drop constraint " + name + " on table " + in.Name + " instead."))
		default:
			s.owned(in)
			s.dropKey(in, name, false)
		}
		if !p.sym(",") {
			return r
		}
	}
}

// dropKey takes an index or a constraint from a table, or the primary key if name is "PRIMARY".
func (s *Session) dropKey(t *Table, name string, quiet bool) {
	for _, x := range t.indexes(s.D) {
		if !strings.EqualFold(x.Name, name) {
			continue
		}
		s.own(t)
		if i := slices.IndexFunc(t.Indexes, func(o Index) bool { return o.Name == x.Name }); i >= 0 {
			t.Indexes = slices.Delete(slices.Clone(t.Indexes), i, i+1)
			return
		}
		for i := range t.Decl { // the columns stay NOT NULL
			t.Decl[i].Key = false
		}
		t.Primary = ""
		return
	}
	switch {
	case s.D == MySQL:
		s.fail(fault(1091, "42000", "Can't DROP '"+name+"'; check that column/key exists", ""))
	case quiet:
		s.notices = append(s.notices, `constraint "`+name+`" of relation "`+t.Name+`" does not exist, skipping`)
	default:
		s.fail(fault(0, "42704", `constraint "`+name+`" of relation "`+t.Name+`" does not exist`, ""))
	}
}

// without is the indexes of a table that loses a column. Those about it go too; MySQL only takes it out of them.
func (t *Table) without(col int, d Dialect) (out []Index) {
	for _, x := range t.Indexes {
		had := slices.Contains(x.Cols, col)
		var cols []int
		for _, c := range x.Cols {
			if c != col {
				cols = append(cols, c-map[bool]int{true: 1}[c > col])
			}
		}
		if x.Cols = cols; !had || d == MySQL && len(cols) > 0 {
			out = append(out, x)
		}
	}
	return out
}

// inBrackets is what the definition of an index says in them.
func (t *Table) inBrackets(x Index) string {
	if x.Text != "" {
		return x.Text
	}
	return strings.Join(t.names(x), ", ")
}

// pgIndex is an index with the numbers PostgreSQL's catalogue has for it.
type pgIndex struct {
	Index
	t         *Table
	oid, rel  int
	secondary bool
}

func (s *Session) pgIndexes(tabs []*Table) (out []pgIndex) {
	for i, t := range tabs {
		for j, x := range t.indexes(s.D) {
			k := pgIndex{Index: x, t: t, rel: firstTable + i, oid: firstIndex + i}
			if k.secondary = len(t.keyNames()) == 0 || j > 0; k.secondary {
				k.oid = firstOther + i*(maxIndexes+1) + j
			}
			out = append(out, k)
		}
	}
	return out
}

// def is what pg_get_indexdef says.
func (x pgIndex) def() string {
	u := ""
	if x.Unique {
		u = "UNIQUE "
	}
	return "CREATE " + u + "INDEX " + x.Name + " ON public." + x.t.Name + " USING btree (" + x.t.inBrackets(x.Index) + ")"
}

// rule is what pg_get_constraintdef says.
func (x pgIndex) rule() string {
	if x.secondary {
		return "UNIQUE (" + x.t.inBrackets(x.Index) + ")"
	}
	return "PRIMARY KEY (" + x.t.inBrackets(x.Index) + ")"
}

// showKeys are the lines SHOW CREATE TABLE has for a table's keys.
func (t *Table) showKeys() (out []string) {
	quote := func(n string) string { return "`" + strings.ReplaceAll(n, "`", "``") + "`" }
	for _, x := range t.indexes(MySQL) {
		cols := x.Text
		if cols == "" {
			var l []string
			for _, n := range t.names(x) {
				l = append(l, quote(n))
			}
			cols = strings.Join(l, ",")
		}
		kind := "KEY " + quote(x.Name)
		switch {
		case x.Name == "PRIMARY":
			kind = "PRIMARY KEY"
		case x.Unique:
			kind = "UNIQUE " + kind
		}
		out = append(out, "  "+kind+" ("+cols+")")
	}
	return out
}

// keyWord is what DESCRIBE says of a column: PRI, UNI for one that is unique by itself, MUL for the first of another key.
func (t *Table) keyWord(col int) string {
	best := ""
	for _, x := range t.indexes(MySQL) {
		switch {
		case x.Name == "PRIMARY" && slices.Contains(x.Cols, col):
			return "PRI"
		case len(x.Cols) == 0 || x.Cols[0] != col:
		case x.Unique && len(x.Cols) == 1:
			if t.Decl[col].NotNull && len(t.keyNames()) == 0 { // the server takes the first such as the primary one
				return "PRI"
			}
			best = "UNI"
		case best == "":
			best = "MUL"
		}
	}
	return best
}

// indexRows are what SHOW INDEX prints.
func (s *Session) indexRows(t *Table) (out [][]string) {
	for _, x := range t.indexes(MySQL) {
		for i, c := range x.Cols {
			null := ""
			if !t.decl(MySQL, c).NotNull {
				null = "YES"
			}
			out = append(out, []string{t.Name, map[bool]string{true: "0", false: "1"}[x.Unique], x.Name, strconv.Itoa(i + 1), t.Cols[c].Name, "A", fmt.Sprint(s.distinct(t, x.Cols[:i+1])), "NULL", "NULL", null, "BTREE", "", "", "YES", "NULL"})
		}
	}
	return out
}

// distinct counts the values some columns have together, as the server's statistics do.
func (s *Session) distinct(t *Table, cols []int) int {
	seen := map[string]bool{}
	for _, r := range t.Rows {
		var k []Value
		for _, c := range cols {
			k = append(k, r[c])
		}
		seen[s.key(k)] = true
	}
	return len(seen)
}
