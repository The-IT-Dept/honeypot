package sqldb

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// errSyntax is about the token that the parser could not go on with.
func (s *Session) errSyntax(st statement, p *parser) *Error {
	bad := p.toks[min(p.wrong, len(p.toks)-1)]
	off := max(0, min(bad.at-p.toks[0].at, len(st.src)))
	rest := st.src[off:]
	switch s.D {
	case Postgres:
		if !st.ok {
			return s.unfinished(st)
		}
		if bad.kind == end && bad.s != ";" {
			return fault(0, "42601", "syntax error at end of input", "").here(bad.at)
		}
		w := rest[:max(0, min(len(rest), bad.stop-bad.at))]
		if bad.kind == end {
			w = ";"
		}
		return fault(0, "42601", `syntax error at or near "`+w+`"`, "").here(bad.at)
	case ClickHouse:
		at := fmt.Sprintf("failed at position %d ('%s'): %s", off+1, wire.OneLine(rest[:max(0, min(len(rest), bad.stop-bad.at))], 64), wire.OneLine(rest, 100))
		if bad.kind == end {
			at = fmt.Sprintf("failed at position %d (end of query): ", off+1)
		}
		want := "one of: token, Comma, FROM, PREWHERE, WHERE, GROUP BY, WITH, HAVING, WINDOW, QUALIFY, ORDER BY, LIMIT, OFFSET, FETCH, SETTINGS, UNION, EXCEPT, INTERSECT, INTO OUTFILE, FORMAT, end of query"
		if off == 0 {
			want = section(ClickHouse, "expected")[0]
		} else if strings.EqualFold(p.toks[0].s, "show") && p.wrong == 1 {
			want = section(ClickHouse, "expected show")[0]
		} else if p.toks[0].is("begin", "start", "commit", "rollback") {
			want = "TRANSACTION"
		}
		return fault(62, "", "Syntax error: "+at+". Expected "+want, "").here(bad.at)
	}
	if bad.kind == end && st.ok {
		rest = ""
	}
	return s.errNear(rest, 1+strings.Count(st.src[:off], "\n"))
}

func (s *Session) errNear(rest string, line int) *Error {
	return fault(1064, "42000", fmt.Sprintf("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line %d", rest[:min(len(rest), 80)], line), "")
}

// unfinished is about a quote or a comment that does not end.
func (s *Session) unfinished(st statement) *Error {
	last := st.toks[len(st.toks)-1]
	from := st.src[max(0, min(last.at-st.toks[0].at, len(st.src))):]
	what := "unterminated quoted string"
	switch {
	case strings.HasPrefix(from, "/*"):
		what = "unterminated /* comment"
	case strings.HasPrefix(from, `"`):
		what = "unterminated quoted identifier"
	case strings.HasPrefix(from, "$"):
		what = "unterminated dollar-quoted string"
	}
	return fault(0, "42601", what+` at or near "`+from+`"`, "").here(last.at)
}

// pick3 chooses the dialect's words.
func (s *Session) pick3(my, pg, ch string) string { return [3]string{my, pg, ch}[s.D] }

func (s *Session) errTimeout() *Error {
	return fault([3]int{3024, 0, 159}[s.D], [3]string{"HY000", "57014", ""}[s.D], s.pick3("Query execution was interrupted, maximum statement execution time exceeded", "canceling statement due to statement timeout", "Timeout exceeded: elapsed 30.0 seconds, maximum: 30"), "")
}

func (s *Session) errMemory() *Error {
	return fault([3]int{1038, 0, 241}[s.D], [3]string{"HY001", "53200", ""}[s.D], s.pick3("Out of sort memory, consider increasing server sort buffer size", "out of memory", "Memory limit (total) exceeded"), "")
}

func (s *Session) errNoColumn(c column) *Error {
	name := c.name
	if c.table != "" {
		name = c.table + "." + name
	}
	pg := `column "` + name + `" does not exist`
	if c.table != "" {
		pg = "column " + name + " does not exist"
	}
	return fault([3]int{1054, 0, 47}[s.D], [3]string{"42S22", "42703", ""}[s.D], s.pick3("Unknown column '"+name+"' in '"+cmp.Or(s.clause, "field list")+"'", pg, "Unknown expression identifier '"+name+"' in scope "+wire.OneLine(s.src, 300)), "").here(c.at)
}

func (s *Session) errNoFunction(c call, args []Value) *Error {
	switch s.D {
	case MySQL:
		if s.DB == "" {
			return fault(1046, "3D000", "No database selected", "")
		}
		return fault(1305, "42000", "FUNCTION "+s.DB+"."+c.name+" does not exist", "")
	case ClickHouse:
		return fault(46, "", "Function with name '"+c.as+"' does not exist. In scope "+wire.OneLine(s.src, 300), "")
	}
	var l []string
	for i, v := range args {
		t := pgNames[v.T]
		if _, plain := c.args[min(i, len(c.args)-1)].(lit); plain && v.T == Text {
			t = "unknown"
		}
		l = append(l, t)
	}
	return fault(0, "42883", "function "+c.name+"("+strings.Join(l, ", ")+") does not exist", "").here(c.at).hint("No function matches the given name and argument types. You might need to add explicit type casts.")
}

func (s *Session) errNoDB(name string) *Error {
	return fault([3]int{1049, 0, 81}[s.D], [3]string{"42000", "3D000", ""}[s.D], s.pick3("Unknown database '"+name+"'", `database "`+name+`" does not exist`, "Database "+name+" does not exist"), "")
}

func (s *Session) errDropDB(name string) *Error {
	if s.D == MySQL {
		return fault(1008, "HY000", "Can't drop database '"+name+"'; database doesn't exist", "")
	}
	return s.errNoDB(name)
}

func (s *Session) errDBExists(name string) *Error {
	return fault([3]int{1007, 0, 82}[s.D], [3]string{"HY000", "42P04", ""}[s.D], s.pick3("Can't create database '"+name+"'; database exists", `database "`+name+`" already exists`, "Database "+name+" already exists"), "")
}

func (s *Session) errNoTable(db, name string) *Error {
	return fault([3]int{1146, 0, 60}[s.D], [3]string{"42S02", "42P01", ""}[s.D], s.pick3("Table '"+db+"."+name+"' doesn't exist", `relation "`+name+`" does not exist`, "Unknown table expression identifier '"+name+"' in scope "+wire.OneLine(s.src, 300)), "")
}

func (s *Session) errDropTable(db, name string) *Error {
	return fault([3]int{1051, 0, 60}[s.D], [3]string{"42S02", "42P01", ""}[s.D], s.pick3("Unknown table '"+db+"."+name+"'", `table "`+name+`" does not exist`, "Table "+db+"."+name+" does not exist"), "")
}

func (s *Session) errTableExists(name string) *Error {
	return fault([3]int{1050, 0, 57}[s.D], [3]string{"42S01", "42P07", ""}[s.D], s.pick3("Table '"+name+"' already exists", `relation "`+name+`" already exists`, "Table "+s.DB+"."+name+" already exists"), "")
}

// errDuplicate is about a row that has what another has in a unique index.
func (s *Session) errDuplicate(t *Table, x Index, row []Value) *Error {
	var vals []string
	for _, i := range x.Cols {
		vals = append(vals, row[i].Text())
	}
	e := fault(1062, "23505", `duplicate key value violates unique constraint "`+x.Name+`"`, "Key ("+strings.Join(t.names(x), ", ")+")=("+strings.Join(vals, ", ")+") already exists.")
	if s.D == MySQL {
		v := strings.Join(vals, "-")
		e.State, e.Msg = "23000", "Duplicate entry '"+v[:min(len(v), 64)]+"' for key '"+t.Name+"."+x.Name+"'"
	}
	return e
}
