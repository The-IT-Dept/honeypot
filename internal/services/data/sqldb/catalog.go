package sqldb

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// These files hold what real servers say about themselves: the columns of every catalogue table, the settings with
// their defaults, and a few fixed lists. They are the output of queries to MySQL 8.0, PostgreSQL 16 and ClickHouse 24.8, with the paths
// that Ubuntu's packages use, and have no code or prose of theirs but the one-line descriptions PostgreSQL (under its
// own licence, which allows it) gives its settings and extensions.
var (
	//go:embed mysql.txt
	mysqlText string
	//go:embed postgres.txt
	postgresText string
	//go:embed clickhouse.txt
	clickhouseText string
)

var texts = [...]func() map[string][]string{MySQL: sync.OnceValue(func() map[string][]string { return sections(mysqlText) }), Postgres: sync.OnceValue(func() map[string][]string { return sections(postgresText) }),
	ClickHouse: sync.OnceValue(func() map[string][]string { return sections(clickhouseText) })}

func sections(v string) map[string][]string {
	m := map[string][]string{}
	name := ""
	for l := range strings.SplitSeq(strings.TrimSuffix(v, "\n"), "\n") {
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			name = l[1 : len(l)-1]
			continue
		}
		m[name] = append(m[name], l)
	}
	return m
}

// section is the lines of one part of a dialect's file.
func section(d Dialect, name string) []string {
	return texts[d]()[name]
}

var sheets = [...]func() map[string][]Column{MySQL: sync.OnceValue(func() map[string][]Column { return columnsOf(MySQL) }), Postgres: sync.OnceValue(func() map[string][]Column { return columnsOf(Postgres) }),
	ClickHouse: sync.OnceValue(func() map[string][]Column { return columnsOf(ClickHouse) })}

var kinds = map[string]Type{"": Text, "i": Int, "I": Big, "b": Bool, "f": Float, "t": Time, "x": Bytes}

func columnsOf(d Dialect) map[string][]Column {
	m := map[string][]Column{}
	for _, l := range section(d, "tables") {
		f := strings.Fields(l)
		var c []Column
		for _, w := range f[1:] {
			n, k, _ := strings.Cut(w, ":")
			k, _, _ = strings.Cut(k, ":") // and what metas reads
			c = append(c, Column{n, kinds[k]})
		}
		m[strings.ToLower(f[0])] = c
	}
	return m
}

// sheet is a catalogue table with the columns the real one has and no rows, or nil if there is none of that name.
func sheet(d Dialect, schema, name string) *Table {
	c, ok := sheets[d]()[strings.ToLower(schema+"."+name)]
	if !ok {
		return nil
	}
	return &Table{Name: name, Cols: c}
}

// add adds a row from names and values. What is not named is NULL.
func (t *Table) add(kv ...any) {
	row := make([]Value, len(t.Cols))
	t.put(row, kv...)
	t.Rows = append(t.Rows, row)
}

func (t *Table) put(row []Value, kv ...any) {
	for i := 0; i+1 < len(kv); i += 2 {
		if at := slices.IndexFunc(t.Cols, func(c Column) bool { return strings.EqualFold(c.Name, kv[i].(string)) }); at >= 0 {
			row[at] = kv[i+1].(Value)
		}
	}
}

// at is a row's value in the column of that name.
func (t *Table) at(row []Value, name string) Value {
	if i := slices.IndexFunc(t.Cols, func(c Column) bool { return strings.EqualFold(c.Name, name) }); i >= 0 {
		return row[i]
	}
	return Value{}
}

// listing is a result with fixed columns, for what SHOW prints. A column's name ends at its colon.
func listing(cols string, lines ...[]string) *Table {
	t := &Table{}
	for c := range strings.SplitSeq(cols, "|") {
		n, k, _ := strings.Cut(c, ":")
		t.Cols = append(t.Cols, Column{n, kinds[k]})
	}
	for _, l := range lines {
		row := make([]Value, len(t.Cols))
		for i := range min(len(l), len(row)) {
			if l[i] != "NULL" {
				row[i] = Value{l[i], t.Cols[i].Type}
			}
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}

func tabbed(l []string) (out [][]string) {
	for _, x := range l {
		out = append(out, strings.Split(x, "\t"))
	}
	return out
}
