package sqldb

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/world"
)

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

// maxGlobals is how many settings one source may change.
const maxGlobals = 256

// global keeps a setting that everybody who connects to the server would see.
func (s *Store) global(name string, v Value) {
	if _, had := s.globals[name]; (had || len(s.globals) < maxGlobals) && len(v.S) <= 64<<10 && s.q.Add(len(name)+len(v.S)+64) {
		s.globals[strings.Clone(name)] = Value{strings.Clone(v.S), v.T}
	}
}

// myVars are MySQL's server variables: its defaults, then what depends on the machine, and what was SET.
func (s *Session) myVars(global bool) map[string]string {
	m := s.Deps.Machine
	v := map[string]string{}
	for _, l := range section(MySQL, "variables") {
		n, x, _ := strings.Cut(l, "\t")
		n, only := strings.CutPrefix(n, "~") // of a session, not of the server
		if !global || !only {
			v[n] = x
		}
	}
	host := m.Hostname
	maps.Copy(v, map[string]string{"hostname": host, "version": s.Version, "innodb_version": strings.SplitN(s.Version, "-", 2)[0], "general_log_file": "/var/lib/mysql/" + host + ".log", "slow_query_log_file": "/var/lib/mysql/" + host + "-slow.log",
		"relay_log": host + "-relay-bin", "relay_log_basename": "/var/lib/mysql/" + host + "-relay-bin", "relay_log_index": "/var/lib/mysql/" + host + "-relay-bin.index", "server_uuid": m.Seed.UUID("mysql/uuid")})
	delete(v, "build_id") // Ubuntu's build has none
	if !global {
		maps.Copy(v, map[string]string{"timestamp": strconv.FormatFloat(float64(time.Now().UnixMicro())/1e6, 'f', 6, 64), "pseudo_thread_id": fmt.Sprint(s.ID), "statement_id": fmt.Sprint(s.ID*3 + 11), "last_insert_id": fmt.Sprint(s.last), "identity": fmt.Sprint(s.last), "warning_count": fmt.Sprint(len(s.remarks))})
	}
	for k, x := range s.Store.globals {
		if _, ok := v[k]; ok {
			v[k] = x.S
		}
	}
	if !global {
		for k, x := range s.vars {
			if _, ok := v[k]; ok {
				v[k] = x.S
			}
		}
	}
	return v
}

// setSystem is SET of a server variable.
func (s *Session) setSystem(name string, v Value, global bool) {
	switch name {
	case "names", "character", "charset", "transaction":
		return
	}
	old, ok := s.myVars(global)[name]
	if s.D != MySQL {
		s.setVar(name, v)
		return
	}
	if !ok {
		if global && slices.ContainsFunc(section(MySQL, "variables"), func(l string) bool { return strings.HasPrefix(l, "~"+name+"\t") }) {
			s.fail(fault(1228, "HY000", "Variable '"+name+"' is a SESSION variable and can't be used with SET GLOBAL", ""))
		}
		s.fail(fault(1193, "HY000", "Unknown system variable '"+name+"'", ""))
	}
	if slices.Contains(readOnly, name) {
		s.fail(fault(1238, "HY000", "Variable '"+name+"' is a read only variable", ""))
	}
	if !global && slices.Contains(onlyGlobal, name) {
		s.fail(fault(1229, "HY000", "Variable '"+name+"' is a GLOBAL variable and should be set with SET GLOBAL", ""))
	}
	if old == "ON" || old == "OFF" { // on and off are written one way
		on := v.truth() || strings.EqualFold(v.S, "on") || strings.EqualFold(v.S, "true")
		v = text(map[bool]string{true: "ON", false: "OFF"}[on])
	}
	if !global {
		if name == "autocommit" {
			s.tx = nil // what was open is committed; the next one begins with the next statement about a table
		}
		s.setVar(name, v)
		return
	}
	s.Store.global(name, v)
	wire.Note(s.Sess, "db.config_set", "name", name, "value", v.S)
}

var (
	readOnly = strings.Fields("version version_comment version_compile_os version_compile_machine datadir basedir hostname port socket plugin_dir secure_file_priv innodb_version license pid_file tmpdir server_uuid log_bin log_error lower_case_table_names bind_address have_ssl skip_networking performance_schema")
	// onlyGlobal are those an intruder may think to set for a session.
	onlyGlobal = strings.Fields("general_log general_log_file slow_query_log slow_query_log_file local_infile log_output max_connections read_only super_read_only event_scheduler log_bin_trust_function_creators")
)

// logged writes a query to the general log if somebody turned it on: with the log's name set to a page of a web server,
// that leaves a program there.
func (s *Session) logged(q string) {
	const most = 256 << 10
	on, set := s.Store.globals["general_log"]
	if !set || on.S != "ON" || s.Store.log > most {
		return
	}
	vars := s.myVars(true)
	name := vars["general_log_file"]
	if !strings.HasPrefix(name, "/") {
		name = "/var/lib/mysql/" + name
	}
	line := fmt.Sprintf("%s\t%5d Query\t%s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), s.ID, q[:min(len(q), 64<<10)])
	f := wire.FS(s.Deps, s.Sess)
	if _, err := f.Stat(name); err != nil {
		line = "/usr/sbin/mysqld, Version: " + s.Version + " (" + vars["version_comment"] + "). started with:\nTcp port: 3306  Unix socket: /var/run/mysqld/mysqld.sock\nTime                 Id Command    Argument\n" + line
	}
	s.Store.log += len(line)
	if strings.Contains(q, "<?") || strings.Contains(q, "<%") || strings.HasPrefix(line, "/usr") {
		old, _ := f.ReadFile(name)
		if len(old) < most {
			_ = s.writeFile(name, append(old, line...), "general_log_file")
			return
		}
	}
	_ = f.AppendFile(name, []byte(line), 0o640)
}

func (s *Session) variable(name string) Value {
	n := strings.ToLower(name)
	if !strings.HasPrefix(n, "@@") {
		return s.vars[n]
	}
	n, global := strings.CutPrefix(strings.TrimPrefix(n, "@@"), "global.")
	n = strings.TrimPrefix(strings.TrimPrefix(n, "session."), "local.")
	if s.D == ClickHouse { // it answers these two for MySQL's clients
		return text(map[string]string{"version": "5.7.30", "version_comment": "ClickHouse"}[n])
	}
	v, ok := s.myVars(global)[n]
	if !ok {
		s.fail(fault(1193, "HY000", "Unknown system variable '"+n+"'", ""))
	}
	switch v { // a switch reads as a number
	case "ON":
		return integer(1)
	case "OFF":
		return integer(0)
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
		return s.clickhouse(p)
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
	case t.is("describe", "desc", "explain") && (p.after(1).kind == word || p.after(1).kind == quoted) && !p.after(1).is("select", "insert", "update", "delete", "analyze", "format", "extended"):
		p.next()
		p.has("table")
		return s.fields(p.name()), true
	case t.is("explain", "describe", "desc"):
		return s.explained(p), true
	case t.is("analyze", "check", "optimize", "repair", "checksum"):
		return s.upkeep(p), true
	case t.is("rename"):
		p.next()
		if p.has("user") {
			s.renameUser(p)
			return Result{}, true
		}
		p.has("table")
		s.renameTable(p)
		return Result{}, true
	case t.is("load"):
		return s.loadData(p), true
	case t.is("do"):
		p.next()
		for _, x := range p.exprs() {
			s.eval(x, nil)
		}
		return Result{}, true
	case t.is("kill"):
		p.next()
		_ = p.has("query") || p.has("connection")
		if id := p.next().s; id != fmt.Sprint(s.ID) && id != "5" {
			s.fail(fault(1094, "HY000", "Unknown thread id: "+id, ""))
		}
		return Result{}, true
	case t.is("create") && (p.after(1).is("function") || p.after(1).is("aggregate")):
		return s.createLibraryFunction(p, src), true
	}
	return Result{}, false
}

func (s *Session) renameTable(p *parser) {
	for {
		schema, name := p.name()
		d := s.target(schema, 0)
		t := d.table(name)
		if t == nil {
			s.fail(s.errNoTable(d.Name, name))
		}
		if !p.has("to") {
			p.fail()
		}
		schema, n := p.name()
		to := s.target(schema, 0)
		if to.table(n) != nil {
			s.fail(s.errTableExists(n))
		}
		s.own(t)
		t.Name = strings.Clone(n[:min(len(n), 128)])
		if to != d && len(to.Tables) < maxTables {
			d.Tables = slices.DeleteFunc(d.Tables, func(x *Table) bool { return x == t })
			to.Tables = append(to.Tables, t)
		}
		s.Store.q.Add(0)
		if !p.sym(",") {
			return
		}
	}
}

// createLibraryFunction is CREATE FUNCTION … SONAME, which loads an uploaded library.
func (s *Session) createLibraryFunction(p *parser, src string) Result {
	p.next()
	p.has("aggregate")
	p.next()
	p.has("if", "not", "exists")
	_, name := p.name()
	name = strings.ToLower(name)
	lib, ret := "", ""
	for p.peek().kind != end {
		switch {
		case p.has("soname"):
			lib = p.next().s
		case p.has("returns"):
			ret = strings.ToLower(p.next().s)
		default:
			p.next()
		}
	}
	wire.Note(s.Sess, "db.function", "name", name, "library", lib, "sql", src)
	if lib != "" {
		if strings.Contains(lib, "/") {
			s.fail(fault(1124, "HY000", "No paths allowed for shared library", ""))
		}
		file := "/usr/lib/mysql/plugin/" + lib
		if _, err := wire.FS(s.Deps, s.Sess).Stat(file); err != nil {
			s.fail(fault(1126, "HY000", "Can't open shared library '"+lib+"' (errno: 0 "+file+": cannot open shared object file: No such file or directory)", ""))
		}
	}
	if _, had := s.Store.funcs[name]; had {
		s.fail(fault(1125, "HY000", "Function '"+name+"' already exists", ""))
	}
	if len(s.Store.funcs) < maxFuncs && len(name) <= 64 && len(lib) <= 256 && s.Store.q.Add(len(name)+len(lib)+64) {
		s.Store.funcs[strings.Clone(name)] = function{Lang: "c", Lib: wire.Raw(strings.Clone(lib)), Ret: wire.Raw(ret)}
	}
	return Result{}
}

// loadData is LOAD DATA INFILE, which reads a file of the server's machine.
func (s *Session) loadData(p *parser) Result {
	p.next()
	_ = p.has("data") || p.has("xml")
	_ = p.has("low_priority") || p.has("concurrent")
	if p.has("local") {
		s.fail(fault(3948, "42000", "Loading local data is disabled; this must be enabled on both the client and server sides", ""))
	}
	if !p.has("infile") {
		p.fail()
	}
	name := p.next().s
	ignore := p.has("ignore") || p.has("replace")
	if !p.has("into", "table") {
		p.fail()
	}
	t := s.find(p.name())
	fields, lines, quote, skip := "\t", "\n", "", 0
	for p.peek().kind != end && !p.peek().op("(") && !p.peek().is("set") {
		switch {
		case p.has("fields", "terminated", "by"), p.has("columns", "terminated", "by"):
			fields = p.next().s
		case p.has("lines", "terminated", "by"):
			lines = p.next().s
		case p.has("enclosed", "by"):
			quote = p.next().s
		case p.has("terminated", "by"):
			if fields = p.next().s; p.has("lines") {
				p.i--
			}
		case p.has("ignore"):
			skip = int(max(0, min(s.eval(p.primary(), nil).num(), 1e6)))
		default:
			p.next()
		}
	}
	var at []int
	if p.peek().op("(") {
		at = s.columnList(p, t)
	} else {
		for i := range t.Cols {
			at = append(at, i)
		}
	}
	b, ok := s.readFile(name)
	if !ok {
		s.fail(fault(13, "HY000", "Can't get stat of '"+name+"' (OS errno 2 - No such file or directory)", ""))
	}
	if lines == "" {
		lines = "\n"
	}
	var out [][]Value
	next := t.Next
	keep := s.keeper(t, t.Rows)
	for l := range strings.SplitSeq(strings.TrimSuffix(b, lines), lines) {
		if s.step(); skip > 0 {
			skip--
			continue
		}
		r, given := make([]Value, len(t.Cols)), make([]bool, len(t.Cols))
		f := []string{l}
		if fields != "" {
			f = strings.SplitN(l, fields, len(at)+2)
		}
		if len(f) > len(at) {
			s.fail(fault(1262, "01000", fmt.Sprintf("Row %d was truncated; it contained more data than there were input columns", len(out)+1), ""))
		}
		for k, i := range at {
			if k >= len(f) {
				s.fail(fault(1261, "01000", fmt.Sprintf("Row %d doesn't contain data for all columns", len(out)+1), ""))
			}
			if given[i] = true; f[k] != `\N` {
				r[i] = text(strings.Clone(strings.Trim(f[k], quote)))
			}
		}
		for i := range r {
			ty := t.Cols[i].Type
			if r[i].T == Text && (ty == Int || ty == Big || ty == Float) && ignore { // what is no number becomes 0
				r[i] = number(r[i])
			}
			r[i] = s.settle(t, i, r[i], given[i], len(out)+1, &next, r)
		}
		if i, _ := keep.clash(r, -1); i >= 0 {
			if ignore {
				continue
			}
			s.fail(s.errDuplicate(t, keep.idx[i], r))
		}
		keep.put(r, 0)
		out = append(out, r)
	}
	if !s.Store.insert(t, out) {
		s.full(t)
	}
	t.Next = next
	return Result{Affected: len(out)}
}

// tables lists the tables and views of a database, by name.
func (s *Session) tables(db string) []*Table {
	d := s.Store.db(db)
	if d == nil {
		return nil
	}
	l := slices.DeleteFunc(slices.Clone(d.Tables), func(t *Table) bool { return t.Step != 0 })
	slices.SortFunc(l, func(a, b *Table) int { return strings.Compare(a.Name, b.Name) })
	return l
}

// systemTables lists the tables of a database that belongs to the server, and which of them are views.
func (s *Session) systemTables(db string) (names []string, views map[string]bool) {
	db = strings.ToLower(db)
	views = map[string]bool{}
	for k := range sheets[s.D]() {
		if schema, n, _ := strings.Cut(k, "."); schema == db {
			if db == "information_schema" && s.D == MySQL {
				n = strings.ToUpper(n)
				views[n] = true
			}
			names = append(names, n)
		}
	}
	for _, l := range section(s.D, "names") {
		if f := strings.Fields(l); f[0] == db {
			for _, n := range f[2:] {
				names = append(names, n)
				views[n] = f[1] == "v"
			}
		}
	}
	slices.Sort(names)
	return names, views
}

func (s *Session) fields(schema, name string) Result {
	t := s.find(schema, name)
	r := listing("Field|Type|Null|Key|Default|Extra")
	for i, c := range t.Cols {
		d := t.decl(s.D, i)
		key, def, extra := t.keyWord(i), Value{}, ""
		if d.Default != "" {
			def = text(strings.ReplaceAll(strings.Trim(d.Default, "'"), "''", "'"))
			if strings.HasPrefix(d.Default, "CURRENT_TIMESTAMP") {
				extra = "DEFAULT_GENERATED"
			}
		}
		if d.Auto {
			extra = "auto_increment"
		}
		r.Rows = append(r.Rows, []Value{text(c.Name), text(d.Type), text(map[bool]string{true: "NO", false: "YES"}[d.NotNull]), text(key), def, text(extra)})
	}
	return Result{Cols: r.Cols, Rows: r.Rows}
}

// filter applies SHOW's LIKE or WHERE to the first column.
func (s *Session) filter(p *parser, t *Table) Result {
	r := Result{Cols: t.Cols, Rows: t.Rows}
	not := p.has("not")
	switch {
	case p.has("like"), p.has("ilike"):
		pat := p.next().s
		r.Rows = slices.DeleteFunc(slices.Clone(r.Rows), func(v []Value) bool { return like(v[0].S, pat, true) == not })
	case p.has("where"):
		x := p.expr()
		r.Rows = slices.DeleteFunc(slices.Clone(r.Rows), func(v []Value) bool {
			return !s.eval(x, &scope{names: []string{""}, cols: [][]Column{t.Cols}, rows: [][]Value{v}}).truth()
		})
	}
	if p.has("limit") {
		n := int(max(0, min(s.eval(p.primary(), nil).num(), 1e6)))
		r.Rows = r.Rows[:min(n, len(r.Rows))]
	}
	return r
}

// liked is filter for the lists whose first column is called after the pattern as well.
func (s *Session) liked(p *parser, t *Table) Result {
	if p.peek().is("like") {
		t.Cols[0].Name += " (" + p.after(1).s + ")"
	}
	return s.filter(p, t)
}

// showColumns are what the kinds of SHOW print that seldom have anything to say.
var showColumns = map[string]string{
	"warnings":     "Level|Code:i|Message",
	"errors":       "Level|Code:i|Message",
	"relaylog":     "Log_name|Pos:i|Event_type|Server_id:i|End_log_pos:i|Info",
	"character":    "Charset|Description|Default collation|Maxlen:i",
	"collation":    "Collation|Charset|Id:i|Default|Compiled|Sortlen:i|Pad_attribute",
	"privileges":   "Privilege|Context|Comment",
	"engines":      "Engine|Support|Comment|Transactions|XA|Savepoints",
	"plugins":      "Name|Status|Type|Library|License",
	"master":       "File|Position:i|Binlog_Do_DB|Binlog_Ignore_DB|Executed_Gtid_Set",
	"binary":       "Log_name|File_size:i|Encrypted",
	"index":        "Table|Non_unique:i|Key_name|Seq_in_index:i|Column_name|Collation|Cardinality:i|Sub_part|Packed|Null|Index_type|Comment|Index_comment|Visible|Expression",
	"table status": "Name|Engine|Version:i|Row_format|Rows:i|Avg_row_length:i|Data_length:i|Max_data_length:i|Index_length:i|Data_free:i|Auto_increment:i|Create_time:t|Update_time:t|Check_time:t|Collation|Checksum|Create_options|Comment",
	"processlist":  "Id:i|User|Host|db|Command|Time:i|State|Info",
}

func (s *Session) show(p *parser, src string) Result {
	full := p.has("full") || p.has("extended") || p.has("extended", "full")
	global := p.has("global")
	_ = p.has("session") || p.has("local") || p.has("storage")
	what := strings.ToLower(p.ident())
	from := func() string {
		if p.has("from") || p.has("in") {
			return p.ident()
		}
		return s.DB
	}
	whole := func(t *Table) Result { return Result{Cols: t.Cols, Rows: t.Rows} }
	switch what {
	case "databases", "schemas":
		t := listing("Database")
		for _, d := range s.Databases() {
			t.Rows = append(t.Rows, []Value{text(d)})
		}
		return s.liked(p, t)
	case "tables", "table":
		if p.has("status") {
			return s.filter(p, s.tableStatus(from()))
		}
		db := from()
		if db == "" {
			s.fail(fault(1046, "3D000", "No database selected", ""))
		}
		if s.Store.db(db) == nil && !slices.ContainsFunc(systemDBs[s.D], func(d string) bool { return strings.EqualFold(d, db) }) {
			s.fail(s.errNoDB(db))
		}
		t := &Table{Cols: []Column{{"Tables_in_" + db, Text}}}
		if full {
			t.Cols = append(t.Cols, Column{"Table_type", Text})
		}
		add := func(n, kind string) { t.Rows = append(t.Rows, []Value{text(n), text(kind)}[:len(t.Cols)]) }
		for _, x := range s.tables(db) {
			add(x.Name, map[bool]string{true: "VIEW", false: "BASE TABLE"}[x.View != ""])
		}
		if s.Store.db(db) == nil {
			names, views := s.systemTables(db)
			for _, n := range names {
				add(n, map[bool]string{true: map[bool]string{true: "SYSTEM VIEW", false: "VIEW"}[strings.EqualFold(db, "information_schema")], false: "BASE TABLE"}[views[n]])
			}
		}
		return s.liked(p, t)
	case "columns", "fields":
		if !p.has("from") && !p.has("in") {
			p.fail()
		}
		schema, name := p.name()
		if p.has("from") || p.has("in") {
			schema = p.ident()
		}
		r := s.fields(schema, name)
		if full {
			for i := range r.Rows {
				v := r.Rows[i]
				coll := Value{}
				if strings.Contains(v[1].S, "char") || strings.Contains(v[1].S, "text") {
					coll = text("utf8mb4_0900_ai_ci")
				}
				r.Rows[i] = []Value{v[0], v[1], coll, v[2], v[3], v[4], v[5], text("select,insert,update,references"), text("")}
			}
			r.Cols = listing("Field|Type|Collation|Null|Key|Default|Extra|Privileges|Comment").Cols
		}
		return s.filter(p, &Table{Cols: r.Cols, Rows: r.Rows})
	case "create":
		return s.showCreateAny(p)
	case "variables", "status":
		t := listing("Variable_name|Value")
		v := s.myVars(global)
		if what == "status" {
			v = s.status()
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			t.Rows = append(t.Rows, []Value{text(k), text(v[k])})
		}
		return s.filter(p, t)
	case "processlist":
		return whole(listing(showColumns[what], s.processes(src)...))
	case "grants":
		user, host := s.User, ""
		if p.has("for") {
			if p.has("current_user") {
				p.brackets()
			} else {
				user, host = p.account()
			}
		}
		return s.grants(user, host)
	case "engines", "plugins", "privileges", "collation", "character":
		p.has("set")
		return s.filter(p, listing(showColumns[what], tabbed(section(MySQL, what))...))
	case "engine":
		p.next()
		return whole(listing("Type|Name|Status", []string{"InnoDB", "", ""}))
	case "master", "binary":
		if p.has("logs") {
			return whole(listing(showColumns["binary"], s.showLogs()...))
		}
		return whole(listing(showColumns["master"], s.showLog()))
	case "binlog":
		if !p.has("events") {
			p.fail()
		}
		r := blank(what)
		for _, l := range s.showEvents(p) {
			row := listing("a|b:i|c|d:i|e:i|f", l).Rows[0]
			r.Rows = append(r.Rows, row)
		}
		return r
	case "index", "indexes", "keys":
		if !p.has("from") && !p.has("in") {
			p.fail()
		}
		schema, name := p.name()
		if p.has("from") || p.has("in") {
			schema = p.ident()
		}
		t := s.find(schema, name)
		return whole(listing(showColumns["index"], s.indexRows(t)...))
	case "count":
		p.brackets()
		return Result{Cols: []Column{{"@@session.warning_count", Int}}, Rows: [][]Value{{integer(len(s.remarks))}}}
	case "warnings":
		return s.filter(p, listing(showColumns[what], s.showRemarks("")...))
	case "errors":
		return s.filter(p, listing(showColumns[what], s.showRemarks("Error")...))
	}
	switch what {
	case "slave", "replica", "replicas", "triggers", "events", "procedure", "function", "open", "profiles":
		switch what {
		case "slave":
			old, now := "SHOW SLAVE STATUS", "SHOW REPLICA STATUS"
			if p.has("hosts") {
				what, old, now = "slaves", "SHOW SLAVE HOSTS", "SHOW REPLICAS"
			}
			s.remark("Warning", 1287, "'%s' is deprecated and will be removed in a future release. Please use %s instead", old, now)
		case "function":
			what = "procedure"
		}
		for _, w := range []string{"status", "tables"} {
			p.has(w)
		}
		return blank(what)
	}
	if c, ok := showColumns[what]; ok {
		for _, w := range []string{"status", "tables", "events"} {
			p.has(w)
		}
		return whole(listing(c))
	}
	p.refuse()
	return Result{}
}

func (s *Session) showCreateAny(p *parser) Result {
	switch {
	case p.has("database"), p.has("schema"):
		note := ""
		if p.has("if", "not", "exists") {
			note = "/*!32312 IF NOT EXISTS*/ "
		}
		n := p.ident()
		if s.Store.db(n) == nil && !slices.Contains(systemDBs[MySQL], n) {
			s.fail(s.errNoDB(n))
		}
		return Result{Cols: []Column{{"Database", Text}, {"Create Database", Text}}, Rows: [][]Value{{text(n), text("CREATE DATABASE " + note + "`" + n + "` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */")}}}
	case p.has("user"):
		if p.has("current_user") {
			p.brackets()
			return s.showUser(s.User, "%")
		}
		return s.showUser(p.account())
	case p.has("table"), p.has("view"):
		t := s.find(p.name())
		if d := s.Store.db(s.DB); t.View != "" && d != nil {
			at := "`" + s.User + "`@`" + s.hostOf(s.User) + "`"
			return Result{Cols: listing("View|Create View|character_set_client|collation_connection").Cols, Rows: [][]Value{{text(t.Name), text("CREATE ALGORITHM=UNDEFINED DEFINER=" + at + " SQL SECURITY DEFINER VIEW `" + t.Name + "` AS " + string(t.View)), text("utf8mb4"), text("utf8mb4_0900_ai_ci")}}}
		}
		return Result{Cols: []Column{{"Table", Text}, {"Create Table", Text}}, Rows: [][]Value{{text(t.Name), text(s.showCreate(t))}}}
	}
	what := strings.ToUpper(p.ident())
	_, name := p.name()
	s.fail(fault(1305, "42000", what+" "+name+" does not exist", ""))
	return Result{}
}

func (s *Session) tableStatus(db string) *Table {
	t := listing(showColumns["table status"])
	for _, x := range s.tables(db) {
		if x.View != "" {
			t.Rows = append(t.Rows, listing(showColumns["table status"], append(append([]string{x.Name}, strings.Fields(strings.Repeat("NULL ", 10))...), s.born(x).Format("2006-01-02 15:04:05"), "NULL", "NULL", "NULL", "NULL", "NULL", "VIEW")).Rows...)
			continue
		}
		n := len(x.Rows)
		size, avg := 0, 0
		for _, r := range x.Rows {
			size += weight(r)
		}
		if n > 0 {
			avg = max(size, 16384) / n
		}
		next := "NULL"
		if slices.ContainsFunc(x.Decl, func(d Decl) bool { return d.Auto }) {
			next = fmt.Sprint(max(1, x.Next))
		}
		t.Rows = append(t.Rows, listing(showColumns["table status"], []string{x.Name, "InnoDB", "10", "Dynamic", fmt.Sprint(n), fmt.Sprint(avg), fmt.Sprint((1 + size/16384) * 16384), "0", "0", "0", next,
			s.born(x).Format("2006-01-02 15:04:05"), "NULL", "NULL", "utf8mb4_0900_ai_ci", "NULL", "", ""}).Rows...)
	}
	return t
}

func (s *Session) processes(query string) [][]string {
	m := s.Deps.Machine
	db := s.DB
	if db == "" {
		db = "NULL"
	}
	up := s.up()
	idle := int(m.Story.Ago("mysql/pool", 25*time.Second, time.Now()).Seconds())
	return [][]string{{"5", "event_scheduler", "localhost", "NULL", "Daemon", fmt.Sprint(up), "Waiting on empty queue", "NULL"},
		{fmt.Sprint(11 + m.Seed.Int("mysql/pool", 9)), world.AppDB(m), fmt.Sprintf("127.0.0.1:%d", 33000+m.Seed.Int("mysql/port", 20000)), world.AppDB(m), "Sleep", fmt.Sprint(idle), "", "NULL"},
		{fmt.Sprint(s.ID), s.User, fmt.Sprintf("%s:%d", s.Host, s.Sess.Src.Port()), db, "Query", "0", "init", query}}
}

// Statistics is what mysqladmin status prints.
func (s *Session) Statistics() string {
	v := s.status()
	var up, asked float64
	_, _ = fmt.Sscan(v["Uptime"], &up)
	_, _ = fmt.Sscan(v["Questions"], &asked)
	return fmt.Sprintf("Uptime: %.0f  Threads: 2  Questions: %.0f  Slow queries: 0  Opens: %s  Flush tables: 3  Open tables: 138  Queries per second avg: %.3f", up, asked, v["Opened_tables"], asked/max(up, 1))
}

func (s *Session) status() map[string]string {
	m := s.Deps.Machine
	v := map[string]string{}
	for _, l := range section(MySQL, "status") {
		n, x, _ := strings.Cut(l, "\t")
		v[n] = x
	}
	up := fmt.Sprint(s.up())
	count := func(name string, rate float64) {
		n := m.Story.Counter("mysql/"+name, rate, time.Now())
		if at := s.Store.started; at.After(m.Boot) {
			n -= m.Story.Counter("mysql/"+name, rate, at)
		}
		v[name] = fmt.Sprint(max(0, n) + 9)
	}
	count("Questions", 0.4)
	count("Queries", 0.41)
	count("Bytes_received", 40)
	count("Bytes_sent", 900)
	count("Com_select", 0.3)
	count("Com_insert", 0.05)
	count("Innodb_buffer_pool_read_requests", 30)
	count("Innodb_rows_read", 25)
	count("Handler_read_rnd_next", 21)
	maps.Copy(v, map[string]string{"Uptime": up, "Uptime_since_flush_status": up, "Threads_connected": "2", "Threads_running": "2", "Connections": fmt.Sprint(s.ID + 1), "Opened_tables": "219",
		"Ssl_server_not_before": m.Installed.UTC().Format("Jan _2 15:04:05 2006") + " GMT", "Ssl_server_not_after": m.Installed.UTC().AddDate(0, 0, 3650).Format("Jan _2 15:04:05 2006") + " GMT"})
	maps.Copy(v, s.Facts)
	return v
}

// virtual makes the catalogue's tables when they are asked for, and returns nil for any other.
func (s *Session) virtual(schema, name string) *Table {
	t := s.catalogue(strings.ToLower(schema), strings.ToLower(name))
	if t != nil && !slices.Contains(s.Store.large[:], t) {
		t.brief = true
	}
	return t
}

func (s *Session) catalogue(schema, name string) *Table {
	if s.D == Postgres {
		return s.pgCatalog(schema, name)
	}
	if schema == "" {
		schema = strings.ToLower(s.DB)
	}
	if s.D == ClickHouse {
		return s.system(schema, name)
	}
	switch schema {
	case "information_schema":
		t := s.information(name)
		if t == nil {
			s.fail(fault(1109, "42S02", "Unknown table '"+strings.ToUpper(name)+"' in information_schema", ""))
		}
		return t
	case "mysql":
		return s.mysqlDB(name)
	case "performance_schema", "sys":
		if n, _ := s.systemTables(schema); slices.Contains(n, name) {
			t := &Table{Name: name, Cols: listing("name|value").Cols, loose: true}
			if name == "global_variables" || name == "session_variables" || name == "global_status" || name == "session_status" {
				v := s.myVars(strings.HasPrefix(name, "global"))
				if strings.HasSuffix(name, "status") {
					v = s.status()
				}
				t.Cols, t.loose = listing("VARIABLE_NAME|VARIABLE_VALUE").Cols, false
				for _, k := range slices.Sorted(maps.Keys(v)) {
					t.Rows = append(t.Rows, []Value{text(k), text(v[k])})
				}
			}
			return t
		}
	}
	return nil
}

func (s *Session) information(name string) *Table {
	t := sheet(MySQL, "information_schema", name)
	if t == nil {
		return nil
	}
	def := text("def")
	stamp := func(at time.Time) Value { return Value{at.UTC().Format("2006-01-02 15:04:05"), Time} }
	switch name {
	case "schemata":
		for _, d := range s.Databases() {
			cs, co := "utf8mb4", "utf8mb4_0900_ai_ci"
			if d == "information_schema" {
				cs, co = "utf8mb3", "utf8mb3_general_ci"
			}
			t.add("CATALOG_NAME", def, "SCHEMA_NAME", text(d), "DEFAULT_CHARACTER_SET_NAME", text(cs), "DEFAULT_COLLATION_NAME", text(co), "DEFAULT_ENCRYPTION", text("NO"))
		}
	case "tables":
		for _, d := range s.Databases() {
			status := s.tableStatus(d)
			for _, r := range status.Rows {
				t.add("TABLE_CATALOG", def, "TABLE_SCHEMA", text(d), "TABLE_NAME", r[0], "TABLE_TYPE", text(map[bool]string{true: "VIEW", false: "BASE TABLE"}[r[17].S == "VIEW"]), "ENGINE", r[1], "VERSION", r[2], "ROW_FORMAT", r[3], "TABLE_ROWS", r[4], "AVG_ROW_LENGTH", r[5], "DATA_LENGTH", r[6], "MAX_DATA_LENGTH", r[7], "INDEX_LENGTH", r[8], "DATA_FREE", r[9],
					"AUTO_INCREMENT", r[10], "CREATE_TIME", r[11], "TABLE_COLLATION", r[14], "CREATE_OPTIONS", text(""), "TABLE_COMMENT", text(""))
			}
			if s.Store.db(d) != nil {
				continue
			}
			names, views := s.systemTables(d)
			for _, n := range names {
				kind, engine := "BASE TABLE", text("InnoDB")
				if d == "performance_schema" {
					engine = text("PERFORMANCE_SCHEMA")
				}
				if views[n] {
					kind, engine = "VIEW", Value{}
					if d == "information_schema" {
						kind = "SYSTEM VIEW"
					}
				}
				t.add("TABLE_CATALOG", def, "TABLE_SCHEMA", text(d), "TABLE_NAME", text(n), "TABLE_TYPE", text(kind), "ENGINE", engine, "VERSION", integer(10), "TABLE_ROWS", integer(0), "CREATE_TIME", stamp(s.Deps.Machine.Installed), "TABLE_COMMENT", text(""))
			}
		}
	case "columns":
		for _, d := range s.Databases() {
			for _, x := range s.tables(d) {
				for i, r := range s.fields(d, x.Name).Rows {
					s.step()
					ty := s.typeOfDecl(r[1].S)
					long, digits, scale, cs, co := Value{}, Value{}, Value{}, Value{}, Value{}
					switch ty.kind {
					case Text:
						if long = integer(65535); ty.n >= 0 {
							long = integer(ty.n)
						}
						cs, co = text("utf8mb4"), text("utf8mb4_0900_ai_ci")
					case Int, Big:
						digits, scale = integer(map[string]int{"int": 10, "bigint": 19, "tinyint": 3, "smallint": 5, "mediumint": 7}[ty.word]), integer(0)
					case Float:
						if ty.n >= 0 {
							digits, scale = integer(ty.n), integer(max(0, ty.dec))
						}
					}
					t.add("TABLE_CATALOG", def, "TABLE_SCHEMA", text(d), "TABLE_NAME", text(x.Name), "COLUMN_NAME", r[0], "ORDINAL_POSITION", integer(i+1), "COLUMN_DEFAULT", r[4], "IS_NULLABLE", r[2], "DATA_TYPE", text(ty.word), "CHARACTER_MAXIMUM_LENGTH", long, "NUMERIC_PRECISION", digits, "NUMERIC_SCALE", scale,
						"CHARACTER_SET_NAME", cs, "COLLATION_NAME", co, "COLUMN_TYPE", r[1], "COLUMN_KEY", r[3], "EXTRA", r[5], "PRIVILEGES", text("select,insert,update,references"), "COLUMN_COMMENT", text(x.decl(s.D, i).Comment), "GENERATION_EXPRESSION", text(""))
				}
			}
		}
	case "statistics", "key_column_usage", "table_constraints":
		for _, d := range s.Databases() {
			for _, x := range s.tables(d) {
				for _, k := range s.indexRows(x) {
					if name == "table_constraints" && k[3] != "1" || name != "statistics" && k[1] == "1" {
						continue
					}
					v := listing(showColumns["index"], k).Rows[0]
					t.add("TABLE_CATALOG", def, "CONSTRAINT_CATALOG", def, "TABLE_SCHEMA", text(d), "CONSTRAINT_SCHEMA", text(d), "INDEX_SCHEMA", text(d), "TABLE_NAME", text(x.Name), "NON_UNIQUE", v[1], "INDEX_NAME", v[2], "CONSTRAINT_NAME", v[2], "CONSTRAINT_TYPE", text(map[bool]string{true: "PRIMARY KEY", false: "UNIQUE"}[k[2] == "PRIMARY"]), "ENFORCED", text("YES"),
						"SEQ_IN_INDEX", v[3], "ORDINAL_POSITION", v[3], "COLUMN_NAME", v[4], "COLLATION", v[5], "CARDINALITY", v[6], "NULLABLE", v[9], "INDEX_TYPE", text("BTREE"), "IS_VISIBLE", text("YES"))
				}
			}
		}
	case "processlist":
		for _, r := range listing(showColumns["processlist"], s.processes(s.src)...).Rows {
			t.add("ID", r[0], "USER", r[1], "HOST", r[2], "DB", r[3], "COMMAND", r[4], "TIME", r[5], "STATE", r[6], "INFO", r[7])
		}
	case "user_privileges":
		for _, a := range s.users() {
			for h := range strings.SplitSeq(string(a.Attr["host"]), ",") {
				list := strings.Split(string(a.Attr["g:*.*"]), ", ")
				if a.Is("all") {
					all := section(MySQL, "grants")
					list = nil
					for _, l := range all[:2] {
						list = append(list, strings.Split(strings.TrimPrefix(l[:strings.Index(l, " ON *.*")], "GRANT "), ",")...)
					}
				} else if list[0] == "" {
					list = []string{"USAGE"}
				}
				for _, w := range list {
					t.add("GRANTEE", text("'"+string(a.Name)+"'@'"+h+"'"), "TABLE_CATALOG", def, "PRIVILEGE_TYPE", text(strings.TrimSpace(w)), "IS_GRANTABLE", text(map[bool]string{true: "YES", false: "NO"}[a.Is("all")]))
				}
			}
		}
	case "engines", "plugins", "character_sets", "collations":
		src := map[string]string{"character_sets": "character", "collations": "collation"}[name]
		if src == "" {
			src = name
		}
		for _, r := range listing(showColumns[src], tabbed(section(MySQL, src))...).Rows {
			t.Rows = append(t.Rows, append(slices.Clone(r), make([]Value, len(t.Cols))...)[:len(t.Cols)])
		}
	}
	return t
}

func (s *Session) mysqlDB(name string) *Table {
	switch name {
	case "user":
		return s.userTable()
	case "func":
		t := sheet(MySQL, "mysql", name)
		for _, f := range slices.Sorted(maps.Keys(s.Store.funcs)) {
			t.add("name", text(f), "ret", integer(map[string]int{"integer": 2, "int": 2, "real": 1}[string(s.Store.funcs[f].Ret)]), "dl", text(string(s.Store.funcs[f].Lib)), "type", text("function"))
		}
		return t
	}
	return sheet(MySQL, "mysql", name)
}
