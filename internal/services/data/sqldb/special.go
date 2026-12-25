package sqldb

import (
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// special are the functions that know the session or reach the machine.
func (s *Session) special(c call, a []Value) (Value, bool) {
	switch c.name {
	case "database", "schema", "current_database", "currentdatabase":
		if s.DB == "" {
			return Value{}, true
		}
		return text(s.DB), true
	case "user", "session_user", "system_user", "current_user", "currentuser", "current_role":
		if s.D != MySQL {
			if c.name == "current_user" || c.name == "user" || c.name == "current_role" {
				return text(s.who()), true
			}
			return text(s.User), true
		}
		if c.name == "current_user" {
			return text(s.User + "@" + s.hostOf(s.User)), true
		}
		return text(s.User + "@" + s.Host), true
	case "connection_id", "pg_backend_pid":
		return integer(s.ID), true
	case "sleep", "pg_sleep":
		if len(a) > 0 {
			s.sleep(a[0].num())
		}
		if s.D == MySQL {
			return integer(0), true
		}
		return text(""), true
	case "benchmark":
		s.sleep(1)
		return integer(0), true
	}
	if s.D == Postgres {
		if slices.Contains([]string{"nextval", "currval", "setval", "lastval"}, c.name) {
			return s.count(c.name, a, c.at+len(c.name)+1), true
		}
		return s.pgFunc(c.name, a)
	}
	switch c.name {
	case "load_file":
		if a0(a).T == Null {
			return Value{}, true
		}
		b, ok := s.readFile(a[0].S)
		if !ok {
			return Value{}, true
		}
		return s.made(b), true
	case "last_insert_id":
		if len(a) > 0 && !s.dry {
			s.last = int64(a[0].num())
		}
		return integer(s.last), true
	case "row_count":
		return integer(s.changed), true
	case "found_rows":
		return integer(s.found), true
	case "uuid", "generateuuidv4":
		return text(s.Deps.Machine.Seed.UUID(fmt.Sprint("sql/uuid", time.Now().UnixNano()))), true
	case "hostname":
		if s.D == ClickHouse {
			return text(s.Deps.Machine.Hostname), true
		}
	case "uptime":
		if s.D == ClickHouse {
			return integer(int(time.Since(s.Deps.Machine.Boot).Seconds()) - 66), true
		}
	}
	r, ok := s.function(c.name, a)
	if !ok || len(r.Rows) == 0 {
		return Value{}, ok
	}
	return r.Rows[0][0], true
}

// hostOf is the host part of the account a user got in with.
func (s *Session) hostOf(user string) string {
	a, _ := s.Store.Accounts.Get(user)
	hosts := strings.Split(string(a.Attr["host"]), ",")
	if h := hosts[len(hosts)-1]; h != "" && (!slices.Contains(hosts, "%") || s.Host == "localhost" || s.Host == "127.0.0.1") {
		return h
	}
	return "%"
}

// rowsOf is a function used as a table, or one whose value is a set.
func (s *Session) rowsOf(c call, sc *scope) ([]Column, [][]Value) {
	var a []Value
	for _, x := range c.args {
		if n, ok := x.(column); ok && s.D == ClickHouse && sc == nil { // url('…', CSV): a bare word is a format or a table
			a = append(a, text(n.name))
			continue
		}
		a = append(a, s.eval(x, sc))
	}
	list := func(l iter.Seq[string]) ([]Column, [][]Value) {
		var out [][]Value
		for v := range l {
			s.step()
			s.spend(56)
			out = append(out, []Value{text(v)})
		}
		return []Column{{c.name, Text}}, out
	}
	first := a0(a)
	switch c.name {
	case "generate_series", "numbers", "generate_subscripts":
		if len(a) == 0 {
			break
		}
		lo, hi, by := 0.0, first.num()-1, 1.0
		switch {
		case c.name == "generate_subscripts":
			lo, hi = 1, 0
			for range elements(first.S) {
				hi++
			}
		case c.name == "numbers" && len(a) > 1:
			lo, hi = first.num(), first.num()+a[1].num()-1
		case len(a) > 1:
			lo, hi = first.num(), a[1].num()
		}
		if len(a) > 2 {
			if by = a[2].num(); by == 0 {
				s.fail(fault(0, "22023", "step size cannot equal zero", ""))
			}
		}
		var out [][]Value
		for i := lo; by > 0 && i <= hi || by < 0 && i >= hi; i += by {
			s.step()
			s.spend(64)
			out = append(out, []Value{float(i)})
		}
		return []Column{{map[string]string{"numbers": "number"}[c.name] + map[bool]string{true: c.name}[c.name != "numbers"], Int}}, out
	case "unnest", "arrayjoin":
		return list(elements(first.S))
	case "json_array_elements", "jsonb_array_elements", "json_array_elements_text", "jsonb_array_elements_text":
		return list(func(yield func(string) bool) {
			for _, v := range s.list(first.S) {
				if x := s.part(v, strings.HasSuffix(c.name, "_text")); x.T == Null || !yield(x.S) {
					return
				}
			}
		})
	case "string_to_table":
		return list(strings.SplitSeq(first.S, append(a, Value{}, Value{})[1].S))
	case "regexp_split_to_table":
		return list(strings.SplitSeq(strings.NewReplacer(`\n`, "\n", `\t`, "\t").Replace(first.S), strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\s+`, " ", `\s`, " ").Replace(append(a, Value{}, Value{})[1].S)))
	case "dblink":
		if !s.dry {
			wire.Forward(s.Sess, first.S, "SQL dblink")
		}
		s.fail(fault(0, "08001", "could not establish connection", "connection to server failed: Connection timed out"))
	}
	if s.D == ClickHouse {
		if cols, rows, ok := s.tableFunction(c.name, a); ok {
			return cols, rows
		}
		s.fail(s.errNoFunction(c, a))
	}
	if s.D == Postgres {
		switch c.name {
		case "pg_available_extensions":
			t := &Table{Cols: []Column{{"name", Text}, {"default_version", Text}, {"comment", Text}}}
			for _, f := range tabbed(section(Postgres, "extensions")) {
				t.Rows = append(t.Rows, []Value{text(f[0]), text(f[1]), text(f[2])})
			}
			return t.Cols, t.Rows
		case "pg_options_to_table": // of foreign tables, and there are none
			return []Column{{"option_name", Text}, {"option_value", Text}}, nil
		case "pg_partition_ancestors", "pg_partition_tree": // no table here has partitions
			return []Column{{"relid", Text}, {"parentrelid", Text}, {"isleaf", Bool}, {"level", Int}}[:map[bool]int{true: 4, false: 1}[c.name == "pg_partition_tree"]], nil
		}
		if r, ok := s.function(c.name, a); ok {
			return r.Cols, r.Rows
		}
	}
	v := s.call(c, sc)
	if c.name == "pg_ls_dir" {
		return list(strings.SplitSeq(strings.TrimSuffix(v.S, "\n"), "\n"))
	}
	return []Column{{c.name, v.T}}, [][]Value{{v}}
}

// elements are those of an array, written as PostgreSQL or as ClickHouse does.
func elements(v string) iter.Seq[string] {
	v = strings.Trim(v, "{}[]")
	if v == "" {
		return func(func(string) bool) {}
	}
	return strings.SplitSeq(v, ",")
}
