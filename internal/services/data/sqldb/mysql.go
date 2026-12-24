package sqldb

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// near is the text MySQL quotes in a syntax error.
func near(src string, p *parser) (string, int) {
	at := p.toks[max(0, min(p.i-1, len(p.toks)-1))]
	if p.i <= 1 {
		at = p.toks[0]
	}
	if p.peek().kind == end && p.i > 0 {
		at = p.peek()
	}
	off := max(0, min(at.at-p.toks[0].at, len(src)))
	n := src[off:]
	return n[:min(len(n), 80)], 1 + strings.Count(src[:off], "\n")
}

func (s *Session) errSyntax(src string, p *parser) *Error {
	n, line := near(src, p)
	switch s.D {
	case Postgres:
		if n == "" {
			return &Error{0, "42601", "syntax error at end of input", ""}
		}
		w, _, _ := strings.Cut(strings.TrimSpace(n), " ")
		return &Error{0, "42601", `syntax error at or near "` + w + `"`, ""}
	case ClickHouse:
		return &Error{62, "", fmt.Sprintf("Syntax error: failed at position %d ('%s'): %s. Expected one of: SELECT query, possibly with UNION, list of union elements, SHOW query, EXPLAIN query, INSERT query, USE query, SET query, CREATE query, DROP query.", len(src)-len(n)+1, wire.OneLine(n, 20), wire.OneLine(n, 60)), ""}
	}
	return &Error{1064, "42000", fmt.Sprintf("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line %d", n, line), ""}
}

// pick3 chooses the dialect's words.
func (s *Session) pick3(my, pg, ch string) string { return [3]string{my, pg, ch}[s.D] }

func (s *Session) errTimeout() *Error {
	return &Error{[3]int{3024, 0, 159}[s.D], [3]string{"HY000", "57014", ""}[s.D], s.pick3("Query execution was interrupted, maximum statement execution time exceeded", "canceling statement due to statement timeout", "Timeout exceeded: elapsed 30.0 seconds, maximum: 30"), ""}
}

func (s *Session) errNoColumn(name string) *Error {
	return &Error{[3]int{1054, 0, 47}[s.D], [3]string{"42S22", "42703", ""}[s.D], s.pick3("Unknown column '"+name+"' in 'field list'", `column "`+name+`" does not exist`, "Unknown expression identifier '"+name+"' in scope SELECT"), ""}
}

func (s *Session) errNoFunction(name string, args int) *Error {
	db := s.DB
	if db == "" && s.D == MySQL {
		return &Error{1046, "3D000", "No database selected", ""}
	}
	return &Error{[3]int{1305, 0, 46}[s.D], [3]string{"42000", "42883", ""}[s.D], s.pick3("FUNCTION "+db+"."+name+" does not exist",
		"function "+name+"("+strings.TrimSuffix(strings.Repeat("unknown, ", min(args, 20)), ", ")+") does not exist", "Function with name '"+name+"' does not exist"), ""}
}

func (s *Session) errNoDB(name string) *Error {
	return &Error{[3]int{1049, 0, 81}[s.D], [3]string{"42000", "3D000", ""}[s.D], s.pick3("Unknown database '"+name+"'", `database "`+name+`" does not exist`, "Database "+name+" does not exist"), ""}
}

func (s *Session) errDropDB(name string) *Error {
	if s.D == MySQL {
		return &Error{1008, "HY000", "Can't drop database '" + name + "'; database doesn't exist", ""}
	}
	return s.errNoDB(name)
}

func (s *Session) errDBExists(name string) *Error {
	return &Error{[3]int{1007, 0, 82}[s.D], [3]string{"HY000", "42P04", ""}[s.D], s.pick3("Can't create database '"+name+"'; database exists", `database "`+name+`" already exists`, "Database "+name+" already exists"), ""}
}

func (s *Session) errNoTable(db, name string) *Error {
	return &Error{[3]int{1146, 0, 60}[s.D], [3]string{"42S02", "42P01", ""}[s.D], s.pick3("Table '"+db+"."+name+"' doesn't exist", `relation "`+name+`" does not exist`, "Unknown table expression identifier '"+name+"' in scope SELECT"), ""}
}

func (s *Session) errDropTable(db, name string) *Error {
	switch s.D {
	case MySQL:
		return &Error{1051, "42S02", "Unknown table '" + db + "." + name + "'", ""}
	case Postgres:
		return &Error{0, "42P01", `table "` + name + `" does not exist`, ""}
	}
	return s.errNoTable(db, name)
}

func (s *Session) errTableExists(name string) *Error {
	return &Error{[3]int{1050, 0, 57}[s.D], [3]string{"42S01", "42P07", ""}[s.D], s.pick3("Table '"+name+"' already exists", `relation "`+name+`" already exists`, "Table "+s.DB+"."+name+" already exists"), ""}
}

// systemDBs are listed with the others but hold only what virtual makes.
var systemDBs = map[Dialect][]string{MySQL: {"information_schema", "mysql", "performance_schema", "sys"}, ClickHouse: {"INFORMATION_SCHEMA", "information_schema", "system"}}

// Databases lists every database, in order.
func (s *Session) Databases() []string {
	out := slices.Clone(systemDBs[s.D])
	for _, d := range s.Store.dbs {
		out = append(out, d.Name)
	}
	slices.Sort(out)
	return out
}

// UseDB changes the current database.
func (s *Session) UseDB(name string) *Error {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	return s.use(name)
}

func (s *Session) use(name string) *Error {
	if s.Store.db(name) == nil && !slices.ContainsFunc(systemDBs[s.D], func(d string) bool { return strings.EqualFold(d, name) }) {
		return s.errNoDB(name)
	}
	s.DB = name
	return nil
}

// myVars are the server variables that get asked for.
func (s *Session) myVars() map[string]string {
	v := map[string]string{"version": s.Version, "version_comment": "(Ubuntu)", "version_compile_os": "Linux", "version_compile_machine": "x86_64", "hostname": s.Deps.Machine.Hostname, "datadir": "/var/lib/mysql/",
		"basedir": "/usr/", "tmpdir": "/tmp", "port": "3306", "socket": "/var/run/mysqld/mysqld.sock", "plugin_dir": "/usr/lib/mysql/plugin/", "secure_file_priv": "", "local_infile": "OFF",
		"max_allowed_packet": "67108864", "character_set_client": "utf8mb4", "character_set_connection": "utf8mb4", "character_set_results": "utf8mb4", "character_set_server": "utf8mb4",
		"character_set_database": "utf8mb4", "character_set_system": "utf8mb3", "collation_connection": "utf8mb4_0900_ai_ci", "collation_server": "utf8mb4_0900_ai_ci", "collation_database": "utf8mb4_0900_ai_ci",
		"init_connect": "", "interactive_timeout": "28800", "wait_timeout": "28800", "net_write_timeout": "60", "net_read_timeout": "30", "license": "GPL", "lower_case_table_names": "0", "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION",
		"system_time_zone": "UTC", "time_zone": "SYSTEM", "transaction_isolation": "REPEATABLE-READ", "tx_isolation": "REPEATABLE-READ", "autocommit": "1", "auto_increment_increment": "1", "performance_schema": "1", "query_cache_size": "0", "query_cache_type": "OFF",
		"have_ssl": "YES", "general_log": "OFF", "general_log_file": "/var/lib/mysql/" + s.Deps.Machine.Hostname + ".log", "log_error": "/var/log/mysql/error.log", "slow_query_log": "OFF", "server_id": "1", "server_uuid": s.Deps.Machine.Seed.UUID("mysql/uuid"),
		"read_only": "0", "super_read_only": "0", "log_bin": "1", "innodb_version": strings.SplitN(s.Version, "-", 2)[0], "protocol_version": "10", "default_authentication_plugin": "caching_sha2_password", "max_connections": "151"}
	for k, x := range s.vars {
		if _, ok := v[k]; ok {
			v[k] = x.S
		}
	}
	return v
}

func (s *Session) variable(name string) Value {
	n := strings.ToLower(name)
	if !strings.HasPrefix(n, "@@") {
		return s.vars[n]
	}
	n = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(n, "@@"), "global."), "session.")
	v, ok := s.myVars()[n]
	if !ok {
		s.fail(&Error{1193, "HY000", "Unknown system variable '" + n + "'", ""})
	}
	if _, err := strconv.Atoi(v); err == nil {
		return Value{v, Int}
	}
	return text(v)
}

// dialect handles the statements only one server has.
func (s *Session) dialect(p *parser, src string) (Result, bool) {
	switch s.D {
	case Postgres:
		return s.postgres(p, src)
	case ClickHouse:
		if p.peek().is("show", "use", "describe", "desc") {
			return s.mysql(p, src)
		}
		return Result{}, false
	}
	return s.mysql(p, src)
}

func (s *Session) mysql(p *parser, src string) (Result, bool) {
	t := p.peek()
	switch {
	case t.is("use"):
		p.next()
		if e := s.use(p.ident()); e != nil {
			s.fail(e)
		}
		return Result{}, true
	case t.is("show"):
		p.next()
		return s.show(p, src), true
	case t.is("describe", "desc", "explain") && (p.after(1).kind == word || p.after(1).kind == quoted) && !p.after(1).is("select"):
		p.next()
		p.has("table")
		return s.fields(p.name()), true
	case t.is("rename"):
		p.next()
		if p.has("table") {
			t := s.find(p.name())
			if p.has("to") {
				if _, n := p.name(); len(n) <= 128 {
					t.Name = strings.Clone(n)
				}
			}
		}
		return Result{}, true
	case t.is("load"):
		return s.loadData(p), true
	case t.is("do"):
		p.next()
		p.exprs()
		p.i = 0
		p.next()
		for _, x := range p.exprs() {
			s.eval(x, nil)
		}
		return Result{}, true
	case t.is("create") && (p.after(1).is("function") || p.after(1).is("aggregate")):
		p.next()
		p.has("aggregate")
		p.next()
		p.has("if", "not", "exists")
		name := strings.ToLower(p.ident())
		lib := ""
		for p.peek().kind != end {
			if p.has("soname") {
				lib = p.next().s
				continue
			}
			p.next()
		}
		if len(s.Store.funcs) < 64 && len(name) <= 64 && len(lib) <= 256 {
			s.Store.funcs[strings.Clone(name)] = strings.Clone(lib)
		}
		wire.Note(s.Sess, "db.function", "name", name, "library", lib, "sql", src)
		return Result{}, true
	}
	return Result{}, false
}

func (s *Session) loadData(p *parser) Result {
	p.next()
	_ = p.has("data") || p.has("xml")
	_ = p.has("low_priority") || p.has("concurrent")
	if p.has("local") {
		s.fail(&Error{3948, "42000", "Loading local data is disabled; this must be enabled on both the client and server sides", ""})
	}
	if !p.has("infile") {
		p.fail()
	}
	name := p.next().s
	_ = p.has("ignore") || p.has("replace")
	if !p.has("into", "table") {
		p.fail()
	}
	t := s.find(p.name())
	b, ok := s.readFile(name)
	if !ok {
		s.fail(&Error{13, "HY000", "File '" + name + "' not found (OS errno 2 - No such file or directory)", ""})
	}
	var out [][]Value
	for l := range strings.Lines(b) {
		r := make([]Value, len(t.Cols))
		if len(r) > 0 {
			r[0] = text(strings.TrimSuffix(l, "\n"))
		}
		out = append(out, r)
	}
	if !s.Store.insert(t, out) {
		s.fail(&Error{1114, "HY000", "The table '" + t.Name + "' is full", ""})
	}
	return Result{Affected: len(out)}
}

// special answers the functions that look outside the engine.
func (s *Session) special(name string, a []Value) (Value, bool) {
	switch name {
	case "database", "schema", "current_database", "currentdatabase":
		if s.DB == "" {
			return Value{}, true
		}
		return text(s.DB), true
	case "user", "session_user", "system_user", "current_user", "currentuser", "current_role":
		if s.D != MySQL {
			return text(s.User), true
		}
		if name == "current_user" {
			return text(s.User + "@%"), true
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
		return s.pgFunc(name, a)
	}
	switch name {
	case "load_file":
		if len(a) == 0 || a[0].T == Null {
			return Value{}, true
		}
		b, ok := s.readFile(a[0].S)
		if !ok {
			return Value{}, true
		}
		return s.made(b), true
	case "last_insert_id", "row_count", "found_rows":
		return integer(0), true
	case "uuid", "generateuuidv4":
		return text(s.Deps.Machine.Seed.UUID(fmt.Sprint("sql/uuid", time.Now().UnixNano()))), true
	case "hostname":
		if s.D == ClickHouse {
			return text(s.Deps.Machine.Hostname), true
		}
	case "uptime":
		if s.D == ClickHouse {
			return integer(int(time.Since(s.Deps.Machine.Boot).Seconds()) - 90), true
		}
	}
	lib, ok := s.Store.funcs[name]
	if !ok {
		return Value{}, false
	}
	if s.dry || len(a) == 0 || a[0].T == Null {
		return Value{}, true
	}
	out, _, st := wire.Run(s.ctx, s.Deps, s.Sess, "mysql", "udf "+name+" "+lib, a[0].S, "")
	if strings.Contains(name, "eval") || strings.Contains(name, "shell") {
		return s.made(out), true
	}
	return integer(st << 8), true
}

// rowsOf is a function used as a table.
func (s *Session) rowsOf(c call, sc *scope) ([]Column, [][]Value) {
	var a []Value
	for _, x := range c.args {
		if n, ok := x.(column); ok && s.D == ClickHouse { // url('…', CSV): a bare word is a format or a table
			a = append(a, text(n.name))
			continue
		}
		a = append(a, s.eval(x, sc))
	}
	first := Value{}
	if len(a) > 0 {
		first = a[0]
	}
	lines := func(col, v string) ([]Column, [][]Value) {
		var out [][]Value
		for l := range strings.Lines(v) {
			out = append(out, []Value{text(strings.TrimSuffix(l, "\n"))})
		}
		return []Column{{col, Text}}, out
	}
	switch c.name {
	case "generate_series", "numbers":
		if len(a) == 0 {
			break
		}
		lo, hi := 0.0, first.num()-1
		if len(a) > 1 {
			lo, hi = first.num(), a[1].num()
		}
		var out [][]Value
		for i := lo; i <= hi; i++ {
			s.step()
			if s.bytes += 64; s.bytes > maxBytes {
				s.fail(s.errTimeout())
			}
			out = append(out, []Value{integer(int64(i))})
		}
		return []Column{{s.words("number", "generate_series"), Int}}, out
	case "file":
		if s.D == ClickHouse {
			b, ok := s.readFile(first.S)
			if !ok {
				s.fail(&Error{291, "", "File `" + first.S + "` is not inside `/var/lib/clickhouse/user_files/`", ""})
			}
			return lines("line", b)
		}
	case "url", "s3", "remote", "mysql", "postgresql", "mongodb", "hdfs", "dblink":
		if !s.dry {
			wire.Forward(s.Sess, first.S, "SQL "+c.name)
		}
		s.fail(&Error{210, "08001", s.words("", "could not connect to server: Connection timed out"), ""})
	case "unnest", "json_array_elements", "regexp_split_to_table":
		return lines(c.name, strings.ReplaceAll(strings.Trim(first.S, "{}"), ",", "\n"))
	}
	v := s.call(c, sc)
	if s.D == Postgres && c.name == "pg_ls_dir" {
		return lines("pg_ls_dir", v.S)
	}
	return []Column{{c.name, Text}}, [][]Value{{v}}
}

// tables lists the tables of a database, by name.
func (s *Session) tables(db string) []*Table {
	d := s.Store.db(db)
	if d == nil {
		return nil
	}
	l := slices.Clone(d.Tables)
	slices.SortFunc(l, func(a, b *Table) int { return strings.Compare(a.Name, b.Name) })
	return l
}

var myTypes = map[Type]string{Text: "varchar(255)", Int: "bigint", Float: "decimal(12,2)", Bool: "tinyint(1)", Time: "datetime", Null: "text"}

func (s *Session) fields(schema, name string) Result {
	t := s.find(schema, name)
	r := rows("", "Field Type Null Key Default Extra")
	for i, c := range t.Cols {
		key, null, extra := "", "YES", ""
		if i == 0 && c.Type == Int {
			key, null, extra = "PRI", "NO", "auto_increment"
		}
		r.Rows = append(r.Rows, []Value{text(c.Name), text(myTypes[c.Type]), text(null), text(key), {}, text(extra)})
	}
	return Result{Cols: r.Cols, Rows: r.Rows}
}

// filter applies SHOW's LIKE or WHERE to the first column.
func (s *Session) filter(p *parser, t *Table) Result {
	r := Result{Cols: t.Cols, Rows: t.Rows}
	switch {
	case p.has("like"):
		pat := p.next().s
		r.Rows = slices.DeleteFunc(slices.Clone(r.Rows), func(v []Value) bool { return !like(v[0].S, pat, true) })
	case p.has("where"):
		x := p.expr()
		r.Rows = slices.DeleteFunc(slices.Clone(r.Rows), func(v []Value) bool {
			return !s.eval(x, &scope{names: []string{""}, cols: [][]Column{t.Cols}, rows: [][]Value{v}}).truth()
		})
	}
	return r
}

func (s *Session) show(p *parser, src string) Result {
	full := p.has("full") || p.has("extended")
	_ = p.has("global") || p.has("session")
	what := strings.ToLower(p.ident())
	from := func() string {
		if p.has("from") || p.has("in") {
			return p.ident()
		}
		return s.DB
	}
	switch what {
	case "databases", "schemas":
		t := rows("", "Database")
		if s.D == ClickHouse {
			t = rows("", "name")
		}
		for _, d := range s.Databases() {
			t.Rows = append(t.Rows, []Value{text(d)})
		}
		return s.filter(p, t)
	case "tables", "table":
		db := ""
		if p.has("status") {
			db = from()
			t := rows("", "Name Engine Version:i Row_format Rows:i Avg_row_length:i Data_length:i Max_data_length:i Index_length:i Data_free:i Auto_increment:i Create_time:t Update_time:t Check_time:t Collation Checksum Create_options Comment")
			for _, x := range s.tables(db) {
				n := len(x.Rows)
				t.Rows = append(t.Rows, rows("", "a b c:i d e:i f:i g:i h:i i:i j:i k:i l:t m:t n:t o p q r", []string{x.Name, "InnoDB", "10", "Dynamic", fmt.Sprint(n), "163", fmt.Sprint(max(16384, n*163/16384*16384)), "0", "16384", "0", fmt.Sprint(n + 1),
					s.Deps.Machine.Installed.Format("2006-01-02 15:04:05"), "\x00", "\x00", "utf8mb4_0900_ai_ci", "\x00", "", ""}).Rows...)
			}
			return s.filter(p, t)
		}
		if db = from(); db == "" {
			s.fail(&Error{1046, "3D000", "No database selected", ""})
		}
		if s.Store.db(db) == nil && s.use(db) != nil {
			s.fail(s.errNoDB(db))
		}
		t := &Table{Cols: []Column{{"Tables_in_" + db, Text}}}
		if full {
			t.Cols = append(t.Cols, Column{"Table_type", Text})
		}
		for _, x := range s.tables(db) {
			r := []Value{text(x.Name)}
			if full {
				r = append(r, text("BASE TABLE"))
			}
			t.Rows = append(t.Rows, r)
		}
		return s.filter(p, t)
	case "columns", "fields":
		if !p.has("from") && !p.has("in") {
			p.fail()
		}
		schema, name := p.name()
		if p.has("from") || p.has("in") {
			schema = p.ident()
		}
		r := s.fields(schema, name)
		return s.filter(p, &Table{Cols: r.Cols, Rows: r.Rows})
	case "create":
		if p.has("database") || p.has("schema") {
			n := p.ident()
			t := rows("", "Database Create_Database", []string{n, "CREATE DATABASE `" + n + "` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */"})
			t.Cols[1].Name = "Create Database"
			return Result{Cols: t.Cols, Rows: t.Rows}
		}
		p.next()
		t := s.find(p.name())
		var b strings.Builder
		b.WriteString("CREATE TABLE `" + t.Name + "` (\n")
		for i, c := range t.Cols {
			if b.WriteString("  `" + c.Name + "` " + myTypes[c.Type]); i == 0 && c.Type == Int {
				b.WriteString(" NOT NULL AUTO_INCREMENT")
			} else {
				b.WriteString(" DEFAULT NULL")
			}
			if i < len(t.Cols)-1 {
				b.WriteString(",\n")
			}
		}
		if len(t.Cols) > 0 && t.Cols[0].Type == Int {
			b.WriteString(",\n  PRIMARY KEY (`" + t.Cols[0].Name + "`)")
		}
		b.WriteString("\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci")
		return Result{Cols: []Column{{"Table", Text}, {"Create Table", Text}}, Rows: [][]Value{{text(t.Name), text(b.String())}}}
	case "variables", "status":
		t := rows("", "Variable_name Value")
		v := s.myVars()
		if what == "status" {
			up := fmt.Sprint(int(time.Since(s.Deps.Machine.Boot).Seconds()) - 41)
			v = map[string]string{"Uptime": up, "Threads_connected": "3", "Threads_running": "2", "Questions": fmt.Sprint(s.ID * 7), "Slow_queries": "0", "Opens": "219", "Ssl_cipher": "", "Connections": fmt.Sprint(s.ID)}
		}
		for k, x := range v {
			t.Rows = append(t.Rows, []Value{text(k), text(map[bool]string{true: map[string]string{"0": "OFF", "1": "ON"}[x], false: x}[k == "autocommit" || k == "log_bin" || k == "performance_schema" || strings.HasSuffix(k, "read_only")])})
		}
		slices.SortFunc(t.Rows, func(a, b []Value) int { return strings.Compare(a[0].S, b[0].S) })
		return s.filter(p, t)
	case "processlist":
		t := rows("", "Id:i User Host db Command Time:i State Info", []string{"5", "event_scheduler", "localhost", "\x00", "Daemon", fmt.Sprint(int(time.Since(s.Deps.Machine.Boot).Seconds()) - 41), "Waiting on empty queue", "\x00"},
			[]string{fmt.Sprint(s.ID), s.User, s.Host, s.DB, "Query", "0", "init", src})
		return Result{Cols: t.Cols, Rows: t.Rows}
	case "grants":
		return Result{Cols: []Column{{"Grants for " + s.User + "@%", Text}}, Rows: [][]Value{{text("GRANT ALL PRIVILEGES ON *.* TO `" + s.User + "`@`%` WITH GRANT OPTION")}}}
	case "engines":
		t := rows("", "Engine Support Comment", []string{"InnoDB", "DEFAULT", "Supports transactions, row-level locking, and foreign keys"}, []string{"MyISAM", "YES", "MyISAM storage engine"}, []string{"MEMORY", "YES", "Hash based, stored in memory, useful for temporary tables"})
		return Result{Cols: t.Cols, Rows: t.Rows}
	case "plugins":
		t := rows("", "Name Status Type Library License", []string{"caching_sha2_password", "ACTIVE", "AUTHENTICATION", "\x00", "GPL"}, []string{"InnoDB", "ACTIVE", "STORAGE ENGINE", "\x00", "GPL"})
		return Result{Cols: t.Cols, Rows: t.Rows}
	case "warnings", "errors":
		return Result{Cols: rows("", "Level Code:i Message").Cols}
	case "master", "slave", "replica", "binary", "index", "indexes", "keys", "triggers", "events", "procedure", "function", "open", "collation", "character", "privileges", "profiles", "users", "count":
		return Result{Cols: rows("", "Name").Cols}
	}
	p.fail()
	return Result{}
}

// virtual makes the catalogue's tables when they are asked for, and returns nil for any other.
func (s *Session) virtual(schema, name string) *Table {
	if s.D == Postgres {
		return s.pgCatalog(schema, name)
	}
	if schema == "" {
		schema = strings.ToLower(s.DB)
	}
	switch {
	case schema == "information_schema":
		return s.information(name)
	case schema == "mysql" && s.D == MySQL:
		return s.mysqlDB(name)
	case schema == "system" && s.D == ClickHouse:
		return s.system(name)
	case schema == "performance_schema" || schema == "sys":
		return rows(name, "name value")
	}
	return nil
}

func (s *Session) information(name string) *Table {
	switch name {
	case "schemata":
		t := rows(name, "CATALOG_NAME SCHEMA_NAME DEFAULT_CHARACTER_SET_NAME DEFAULT_COLLATION_NAME")
		for _, d := range s.Databases() {
			t.Rows = append(t.Rows, []Value{text("def"), text(d), text("utf8mb4"), text("utf8mb4_0900_ai_ci")})
		}
		return t
	case "tables", "columns":
		t := rows(name, "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME TABLE_TYPE ENGINE TABLE_ROWS:i DATA_LENGTH:i INDEX_LENGTH:i CREATE_TIME:t TABLE_COMMENT")
		c := rows(name, "TABLE_CATALOG TABLE_SCHEMA TABLE_NAME COLUMN_NAME ORDINAL_POSITION:i IS_NULLABLE DATA_TYPE COLUMN_TYPE COLUMN_KEY")
		for _, d := range s.Databases() {
			db := text(d)
			if s.D == Postgres {
				if d != s.DB {
					continue
				}
				db = text("public")
			}
			for _, x := range s.tables(d) {
				t.Rows = append(t.Rows, []Value{text("def"), db, text(x.Name), text("BASE TABLE"), text("InnoDB"), integer(len(x.Rows)), integer(16384 * (1 + len(x.Rows)/100)), integer(16384), {s.Deps.Machine.Installed.Format("2006-01-02 15:04:05"), Time}, text("")})
				for i, k := range x.Cols {
					y := myTypes[k.Type]
					base, _, _ := strings.Cut(y, "(")
					c.Rows = append(c.Rows, []Value{text("def"), db, text(x.Name), text(k.Name), integer(i + 1), text("YES"), text(base), text(y), text("")})
				}
			}
		}
		if name == "columns" {
			return c
		}
		return t
	case "processlist":
		return rows(name, "ID:i USER HOST DB COMMAND TIME:i STATE INFO", []string{fmt.Sprint(s.ID), s.User, s.Host, s.DB, "Query", "0", "executing", ""})
	case "user_privileges":
		return rows(name, "GRANTEE TABLE_CATALOG PRIVILEGE_TYPE IS_GRANTABLE", []string{"'" + s.User + "'@'%'", "def", "SUPER", "YES"}, []string{"'" + s.User + "'@'%'", "def", "FILE", "YES"})
	}
	return rows(name, "name")
}

func (s *Session) mysqlDB(name string) *Table {
	switch name {
	case "user":
		t := rows(name, "Host User Select_priv Insert_priv Super_priv File_priv plugin authentication_string")
		add := func(host, user, hash string) {
			t.Rows = append(t.Rows, []Value{text(host), text(user), text("Y"), text("Y"), text("Y"), text("Y"), text("caching_sha2_password"), text(hash)})
		}
		seed := s.Deps.Machine.Seed
		for _, u := range []string{"root", "inference", "debian-sys-maint", s.User} {
			if u == s.User && len(t.Rows) == 3 && slices.Contains([]string{"root", "inference"}, u) {
				continue
			}
			add(map[bool]string{true: "localhost", false: "%"}[u == "debian-sys-maint"], u, "$A$005$"+strings.ToUpper(seed.Hex("mysql/hash/"+u, 60)))
		}
		return t
	case "func":
		t := rows(name, "name ret:i dl type")
		for f, l := range s.Store.funcs {
			t.Rows = append(t.Rows, []Value{text(f), integer(0), text(l), text("function")})
		}
		return t
	case "db", "tables_priv", "plugin", "servers", "proc", "slow_log", "general_log":
		return rows(name, "name")
	}
	return nil
}

func (s *Session) system(name string) *Table {
	switch name {
	case "databases":
		t := rows(name, "name engine data_path uuid")
		for _, d := range s.Databases() {
			t.Rows = append(t.Rows, []Value{text(d), text("Atomic"), text("/var/lib/clickhouse/store/"), text(s.Deps.Machine.Seed.UUID("clickhouse/" + d))})
		}
		return t
	case "tables":
		t := rows(name, "database name engine total_rows:i total_bytes:i")
		for _, d := range s.Databases() {
			for _, x := range s.tables(d) {
				t.Rows = append(t.Rows, []Value{text(d), text(x.Name), text("MergeTree"), integer(len(x.Rows)), integer(len(x.Rows) * 163)})
			}
		}
		return t
	case "users":
		return rows(name, "name storage auth_type", []string{"default", "users_xml", "no_password"})
	case "one":
		return rows(name, "dummy:i", []string{"0"})
	case "settings", "functions", "processes", "query_log", "clusters", "parts", "columns", "macros", "disks":
		return rows(name, "name value")
	}
	return nil
}
