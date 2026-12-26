package sqlitefile

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// DB is a database that begins as a schema, in the words in which SQLite gives it, and gets rows by the names of columns.
type DB struct {
	User   uint32 // its user_version
	Pages  int    // how many pages the file has at least: a program that has deleted something leaves free ones
	tables []*sheet
	more   [][4]string
	err    error
}

// sheet is a table with what its columns ask for.
type sheet struct {
	Table
	cols    []column
	counted bool // AUTOINCREMENT
	keys    int  // how many indexes SQLite made of itself
}

type column struct {
	name     string
	or       any  // what is in it if nothing is said
	computed bool // or is something that has to be worked out
	needed   bool // NOT NULL
}

const counts = "sqlite_sequence"

var (
	errSchema = errors.New("sqlitefile: not understood")
	errRow    = errors.New("sqlitefile: a row that does not fit its table")
)

// Read makes a database of the statements that .schema gives, and says with File what it did not understand. Lines that
// begin with "--" are passed over between them.
func Read(schema string) *DB {
	d := &DB{}
	for _, s := range statements(schema) {
		if err := d.add(s); err != nil && d.err == nil {
			d.err = fmt.Errorf("%w: %.80s", err, s)
		}
	}
	return d
}

// File is the database as a file.
func (d *DB) File() ([]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	d.count()
	l := make([]Table, 0, len(d.tables))
	for _, t := range d.tables {
		l = append(l, t.Table)
	}
	return write(d.User, d.Pages, l, d.more)
}

// count fills in the last number of each table that counts, unless somebody has.
func (d *DB) count() {
	seq := d.table(counts)
	if seq == nil {
		return
	}
	for _, t := range d.tables {
		if !t.counted || len(t.Rows) == 0 || slices.ContainsFunc(seq.Rows, func(r []any) bool { return r[0] == t.Name }) {
			continue
		}
		last := 0
		for _, r := range t.Rows {
			n, _ := r[t.Key-1].(int)
			last = max(last, n)
		}
		seq.Rows = append(seq.Rows, []any{t.Name, last})
	}
}

// Tables adds some that are there already, with what is in them.
func (d *DB) Tables(l ...Table) {
	for _, t := range l {
		d.tables = append(d.tables, &sheet{Table: t})
	}
}

func (d *DB) table(name string) *sheet {
	for _, t := range d.tables {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// Add puts rows into a table. cols names the columns that they give, with spaces between them. The others get what the
// schema says, and a key that counts gets the next number.
func (d *DB) Add(table, cols string, rows ...[]any) {
	fail := func(why string) {
		if d.err == nil {
			d.err = fmt.Errorf("%w: %s: %s", errRow, table, why)
		}
	}
	t, names := d.table(table), strings.Fields(cols)
	if t == nil {
		fail("no such table")
		return
	}
	for _, r := range rows {
		if len(r) != len(names) {
			fail(fmt.Sprintf("%d values for %d columns", len(r), len(names)))
			return
		}
		row := make([]any, len(t.cols))
		given := make([]bool, len(t.cols))
		for i, n := range names {
			c := t.at(n)
			if c < 0 {
				fail("no column " + n)
				return
			}
			switch v := r[i].(type) {
			case bool:
				row[c] = 0
				if v {
					row[c] = 1
				}
			case nil, int, float64, string, []byte:
				row[c] = v
			default:
				fail(fmt.Sprintf("%s is a %T", n, v))
				return
			}
			given[c] = true
		}
		for c, x := range t.cols {
			if !given[c] {
				row[c] = x.or
			}
			switch {
			case c == t.Key-1 && row[c] == nil:
				row[c] = len(t.Rows) + 1
			case !given[c] && x.computed, x.needed && row[c] == nil:
				fail("nothing for " + x.name)
				return
			}
		}
		t.Rows = append(t.Rows, row)
	}
}

func (t *sheet) at(name string) int {
	return slices.IndexFunc(t.cols, func(c column) bool { return strings.EqualFold(c.name, name) })
}

// statements cuts a schema at its semicolons. Those of a trigger do not count: it goes on until END.
func statements(schema string) []string {
	var l []string
	words := scan(schema)
	begin, trigger := 0, false
	for i, w := range words {
		trigger = trigger || i-begin < 3 && w.is("TRIGGER")
		if w.is(";") && (!trigger || i > begin && words[i-1].is("END")) {
			l = append(l, strings.TrimRight(schema[words[begin].at:w.at], " \n"))
			begin, trigger = i+1, false
		}
	}
	if begin < len(words) {
		l = append(l, strings.TrimRight(schema[words[begin].at:], " \n"))
	}
	return l
}

// word is a word of SQL and where it is. One that was in quotes is a name or a string, and is without them.
type word struct {
	text   string
	at     int
	quoted byte
}

func (w word) is(s string) bool { return w.quoted == 0 && strings.EqualFold(w.text, s) }

func scan(s string) []word {
	var l []word
	for i := 0; i < len(s); {
		c, from := s[i], i
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(s[i:], "--"):
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return l
			}
			i += n
		case c == '"' || c == '\'' || c == '`':
			var b strings.Builder
			for i++; i < len(s); i++ {
				if s[i] == c {
					if i+1 == len(s) || s[i+1] != c {
						break
					}
					i++
				}
				b.WriteByte(s[i])
			}
			i++
			l = append(l, word{b.String(), from, c})
		case strings.IndexByte("(),;=", c) >= 0:
			i++
			l = append(l, word{text: string(c), at: from})
		default:
			for i++; i < len(s) && strings.IndexByte(" \t\n\r(),;=\"'`", s[i]) < 0; i++ {
			}
			l = append(l, word{text: s[from:i], at: from})
		}
	}
	return l
}

// parts are the words between a parenthesis at i and its end, cut at the commas, and where it ends.
func parts(l []word, i int) ([][]word, int) {
	var out [][]word
	depth, from := 0, i+1
	for ; i < len(l); i++ {
		switch w := l[i]; {
		case w.quoted != 0:
		case w.text == "(":
			depth++
		case w.text == ")":
			if depth--; depth == 0 {
				return append(out, l[from:i]), i
			}
		case w.text == "," && depth == 1:
			out, from = append(out, l[from:i]), i+1
		}
	}
	return out, i
}

// after is where words come one after the other, or -1.
func after(l []word, words ...string) int {
	for i := range max(len(l)-len(words)+1, 0) {
		n := 0
		for n < len(words) && l[i+n].is(words[n]) {
			n++
		}
		if n == len(words) {
			return i + n
		}
	}
	return -1
}

func (d *DB) add(sql string) error {
	w := scan(sql)
	switch {
	case len(w) < 4 || !w[0].is("CREATE"):
		return errSchema
	case w[1].is("TABLE"):
		return d.create(sql, w)
	case w[1].is("VIRTUAL"):
		d.more = append(d.more, [4]string{"table", w[3].text, w[3].text, sql})
	case w[1].is("VIEW"):
		d.more = append(d.more, [4]string{"view", w[2].text, w[2].text, sql})
	case w[1].is("TRIGGER"):
		if i := after(w, "ON"); i > 0 && i < len(w) {
			d.more = append(d.more, [4]string{"trigger", w[2].text, w[i].text, sql})
			return nil
		}
		return errSchema
	case after(w[:3], "INDEX") > 0:
		return d.index(sql, w[after(w[:3], "INDEX"):])
	default:
		return errSchema
	}
	return nil
}

func (d *DB) create(sql string, w []word) error {
	t := &sheet{Table: Table{Name: w[2].text, SQL: sql}}
	l, end := parts(w, 3)
	bare := after(w[min(end, len(w)):], "WITHOUT", "ROWID") > 0
	var primary []int
	key := func(cols []int, first bool) {
		if first {
			primary = cols
		}
		if first && bare {
			t.keys++
			return
		}
		if bare && slices.Equal(cols, primary) {
			return
		}
		if !slices.ContainsFunc(t.Indexes, func(x Index) bool { return slices.Equal(x.Cols, cols) }) {
			t.keys++
			t.Indexes = append(t.Indexes, Index{Name: "sqlite_autoindex_" + t.Name + "_" + strconv.Itoa(t.keys), Cols: cols})
		}
	}
	whole := func(c int, def []word) bool {
		return !bare && len(def) > 1 && def[1].is("INTEGER") && t.Key == 0 && c >= 0
	}
	defs := map[int][]word{}
	for _, p := range l {
		if len(p) == 0 {
			return errSchema
		}
		t.counted = t.counted || after(p, "AUTOINCREMENT") > 0
		if p[0].quoted == 0 && slices.ContainsFunc([]string{"CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"}, p[0].is) {
			first := after(p, "PRIMARY", "KEY") > 0
			if !first && after(p, "UNIQUE") < 0 {
				continue
			}
			cols, err := t.columns(p, slices.IndexFunc(p, func(x word) bool { return x.is("(") }))
			switch {
			case err != nil:
				return err
			case first && len(cols) == 1 && whole(cols[0], defs[cols[0]]):
				t.Key = cols[0] + 1
			default:
				key(cols, first)
			}
			continue
		}
		c := column{name: p[0].text, needed: after(p, "NOT", "NULL") > 0}
		if i := after(p, "DEFAULT"); i > 0 && i < len(p) {
			c.or, c.computed = value(p[i:])
		}
		n := len(t.cols)
		t.cols, defs[n] = append(t.cols, c), p
		switch first := after(p, "PRIMARY", "KEY") > 0; {
		case first && whole(n, p):
			t.Key = n + 1
		case first || after(p, "UNIQUE") > 0:
			key([]int{n}, first)
		}
	}
	if bare {
		t.Order, t.First = slices.Clone(primary), len(primary)
		for i := range t.cols {
			if !slices.Contains(primary, i) {
				t.Order = append(t.Order, i)
			}
		}
	}
	d.tables = append(d.tables, t)
	return nil
}

// columns are the numbers of those that are named in the parenthesis at i.
func (t *sheet) columns(w []word, i int) ([]int, error) {
	if i < 0 {
		return nil, errSchema
	}
	l, _ := parts(w, i)
	var out []int
	for _, p := range l {
		// A direction or a collation would put them in another order than the one that we write.
		if len(p) == 0 || t.at(p[0].text) < 0 || after(p, "DESC") > 0 || after(p, "COLLATE") > 0 {
			return nil, errSchema
		}
		out = append(out, t.at(p[0].text))
	}
	return out, nil
}

// value is what stands after DEFAULT. computed says that it is no plain value.
func value(w []word) (v any, computed bool) {
	if w[0].is("(") {
		l, _ := parts(w, 0)
		if len(l) != 1 || len(l[0]) != 1 {
			return nil, true
		}
		w = l[0]
	}
	switch s := w[0]; {
	case s.quoted != 0:
		return s.text, false
	case s.is("NULL"):
		return nil, false
	case s.is("FALSE"):
		return 0, false
	case s.is("TRUE"):
		return 1, false
	default:
		n, err := strconv.Atoi(s.text)
		return n, err != nil
	}
}

func (d *DB) index(sql string, w []word) error {
	if len(w) < 4 || !w[1].is("ON") {
		return errSchema
	}
	t := d.table(w[2].text)
	if t == nil {
		return errSchema
	}
	cols, err := t.columns(w, 3)
	if err != nil {
		return err
	}
	x := Index{Name: w[0].text, SQL: sql, Cols: cols}
	if i := after(w, "WHERE"); i > 0 { // which is about whether there is something in a column, in all that we have
		p := w[i:]
		if len(p) < 3 || !p[1].is("IS") || t.at(p[0].text) < 0 || len(p) != 3 && len(p) != 4 {
			return errSchema
		}
		c, none := t.at(p[0].text), len(p) == 3
		x.Only = func(row []any) bool { return (row[c] == nil) == none }
	}
	t.Indexes = append(t.Indexes, x)
	return nil
}
