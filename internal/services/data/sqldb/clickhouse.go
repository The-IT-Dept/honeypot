package sqldb

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// clickhouse handles the statements that only ClickHouse has, and those it words differently.
func (s *Session) clickhouse(p *parser) (Result, bool) {
	whole := func(t *Table) Result { return Result{Cols: t.Cols, Rows: t.Rows} }
	switch t := p.peek(); {
	case t.is("use"):
		p.next()
		if e := s.use(p.ident()); e != nil {
			s.fail(e)
		}
		return Result{}, true
	case t.is("describe", "desc"):
		p.next()
		p.has("table")
		x := s.find(p.name())
		r := listing("name|type|default_type|default_expression|comment|codec_expression|ttl_expression")
		for i, c := range x.Cols {
			r.add("name", text(c.Name), "type", text(x.decl(s.D, i).Type), "default_type", text(""), "default_expression", text(""), "comment", text(""), "codec_expression", text(""), "ttl_expression", text(""))
		}
		return s.formatted(p, whole(r)), true
	case t.is("exists"):
		p.next()
		_ = p.has("temporary") || p.has("table") || p.has("view") || p.has("database") || p.has("dictionary")
		schema, name := p.name()
		if schema == "" {
			schema = s.DB
		}
		d := s.Store.db(schema)
		ok := d != nil && d.table(name) != nil || p.toks[1].is("database") && slices.Contains(s.Databases(), name)
		return s.formatted(p, Result{Cols: []Column{{"result", Int}}, Rows: [][]Value{{s.boolean(ok)}}}), true
	case t.is("explain"):
		return Result{Cols: []Column{{"explain", Text}}, Rows: [][]Value{{text("Expression ((Project names + (Projection + Change column names to column identifiers)))")}, {text("  ReadFromStorage (SystemOne)")}}}, true
	case t.is("rename"):
		p.next()
		if !p.has("table") {
			p.fail()
		}
		s.renameTable(p)
		return Result{}, true
	case t.is("begin", "start", "commit", "rollback"):
		if p.next(); !p.peek().is("transaction") {
			p.fail()
		}
		s.fail(fault(48, "", "Transactions are not supported", ""))
	case t.is("replace", "update", "load", "call", "lock", "unlock", "flush", "analyze", "handler", "do", "prepare", "execute", "deallocate", "table"):
		p.fail()
	case t.is("show"):
		p.next()
		return s.formatted(p, s.showClickHouse(p)), true
	}
	return Result{}, false
}

// formatted passes over the format, which the server around this has read already.
func (s *Session) formatted(p *parser, r Result) Result {
	for p.has("settings") {
		for p.peek().kind != end && !p.peek().is("format") {
			p.next()
		}
	}
	if p.has("format") {
		p.ident()
	}
	p.done()
	return r
}

func (s *Session) showClickHouse(p *parser) Result {
	_ = p.has("full") || p.has("temporary") || p.has("extended") || p.has("changed")
	what := strings.ToLower(p.next().s)
	names := func(col string, l []string) Result {
		t := listing(col)
		for _, n := range l {
			t.Rows = append(t.Rows, []Value{text(n)})
		}
		return s.filter(p, t)
	}
	of := func(t *Table) Result { return s.filter(p, t) }
	switch what {
	case "databases":
		return names("name", s.Databases())
	case "tables":
		db := s.DB
		if p.has("from") || p.has("in") {
			db = p.ident()
		}
		if !slices.Contains(s.Databases(), db) {
			s.fail(s.errNoDB(db))
		}
		l, _ := s.systemTables(db)
		for _, t := range s.tables(db) {
			l = append(l, t.Name)
		}
		return names("name", l)
	case "create":
		_ = p.has("table") || p.has("temporary", "table") || p.has("view")
		if p.has("database") {
			n := p.ident()
			return Result{Cols: []Column{{"statement", Text}}, Rows: [][]Value{{text("CREATE DATABASE " + n + "\nENGINE = Atomic")}}}
		}
		schema, name := p.name()
		t := s.find(schema, name)
		if schema == "" {
			schema = s.DB
		}
		var l []string
		order := "tuple()"
		for i, c := range t.Cols {
			d := t.decl(s.D, i)
			if l = append(l, "    `"+c.Name+"` "+d.Type); d.Key {
				order = c.Name
			}
		}
		return Result{Cols: []Column{{"statement", Text}}, Rows: [][]Value{{text("CREATE TABLE " + schema + "." + t.Name + "\n(\n" + strings.Join(l, ",\n") + "\n)\nENGINE = MergeTree\nORDER BY " + order + "\nSETTINGS index_granularity = 8192")}}}
	case "columns", "fields":
		if !p.has("from") && !p.has("in") {
			p.fail()
		}
		t := s.find(p.name())
		r := listing("field|type|null|key|default|extra")
		for i, c := range t.Cols {
			d := t.decl(s.D, i)
			key := ""
			if d.Key {
				key = "PRI SOR"
			}
			r.Rows = append(r.Rows, []Value{text(c.Name), text(d.Type), text(map[bool]string{true: "YES", false: "NO"}[strings.HasPrefix(d.Type, "Nullable")]), text(key), {}, text("")})
		}
		return of(r)
	case "processlist":
		t := s.system("system", "processes") // which leaves the one that asks out
		t.Rows = nil
		return of(t)
	case "users":
		var l []string
		for _, a := range s.users() {
			l = append(l, string(a.Name))
		}
		return names("name", l)
	case "grants":
		t := listing("GRANTS")
		for _, l := range []string{"GRANT SHOW, SELECT, INSERT, ALTER, CREATE, DROP, UNDROP TABLE, TRUNCATE, OPTIMIZE, BACKUP, KILL QUERY, KILL TRANSACTION, MOVE PARTITION BETWEEN SHARDS, ACCESS MANAGEMENT, SYSTEM, dictGet, displaySecretsInShowAndSelect, INTROSPECTION, SOURCES, CLUSTER ON *.* TO default WITH GRANT OPTION",
			"GRANT TABLE ENGINE ON * TO default WITH GRANT OPTION", "GRANT SET DEFINER ON * TO default WITH GRANT OPTION", "GRANT ALTER NAMED COLLECTION, CREATE NAMED COLLECTION, DROP NAMED COLLECTION, SHOW NAMED COLLECTIONS, NAMED COLLECTION ON * TO default WITH GRANT OPTION"} {
			t.Rows = append(t.Rows, []Value{text(l)})
		}
		return of(t)
	case "settings":
		t := listing("name|type|value")
		for _, r := range s.system("system", "settings").Rows {
			t.Rows = append(t.Rows, []Value{r[0], text("String"), r[1]})
		}
		return of(t)
	case "engines":
		return names("name", strings.Fields("MergeTree ReplacingMergeTree SummingMergeTree AggregatingMergeTree Log TinyLog Memory Null Distributed Buffer File URL S3 MySQL PostgreSQL MongoDB Kafka Executable ExecutablePool"))
	case "functions":
		return of(s.system("system", "functions"))
	case "clusters", "dictionaries", "roles", "policies", "quotas", "profiles", "merges", "access", "quota":
		return names("name", nil)
	}
	p.refuse()
	return Result{}
}

// system makes ClickHouse's own tables.
func (s *Session) system(schema, name string) *Table {
	m := s.Deps.Machine
	if schema != "system" && schema != "information_schema" {
		return nil
	}
	t := sheet(ClickHouse, schema, name)
	if t == nil {
		return nil
	}
	// A column that is not filled in holds its type's zero, not NULL: hardly any here can be NULL.
	defer func() {
		for _, r := range t.Rows {
			for i := range r {
				if r[i].T == Null && t.Cols[i].Type == Text {
					r[i] = text("")
				} else if r[i].T == Null {
					r[i] = Value{"0", t.Cols[i].Type}
				}
			}
		}
	}()
	boot := m.Boot.Add(66 * time.Second)
	switch name {
	case "databases", "schemata":
		for _, d := range s.Databases() {
			id, engine, meta := m.Seed.UUID("clickhouse/"+d), "Atomic", ""
			if strings.EqualFold(d, "information_schema") {
				id, engine = "00000000-0000-0000-0000-000000000000", "Memory"
			} else {
				meta = "/var/lib/clickhouse/store/" + id[:3] + "/" + id + "/"
			}
			t.add("name", text(d), "schema_name", text(d), "catalog_name", text(d), "schema_owner", text("default"), "engine", text(engine), "data_path", text(map[bool]string{true: "/var/lib/clickhouse/store/", false: "/var/lib/clickhouse/"}[meta != ""]), "metadata_path", text(meta), "uuid", text(id), "engine_full", text(engine))
		}
	case "tables", "parts":
		for _, d := range s.Databases() {
			if name == "tables" && s.Store.db(d) == nil {
				l, _ := s.systemTables(d)
				for _, n := range l {
					t.add("database", text(d), "table_schema", text(d), "table_catalog", text(d), "name", text(n), "table_name", text(n), "uuid", text(m.Seed.UUID("clickhouse/table/"+d+n)), "engine", text(map[bool]string{true: "View", false: "SystemTable"}[d != "system"]), "table_type", text("VIEW"))
				}
			}
			for _, x := range s.tables(d) {
				size := 0
				for _, r := range x.Rows {
					size += weight(r) / 3
				}
				id := m.Seed.UUID("clickhouse/table/" + d + "/" + x.Name)
				t.add("database", text(d), "table_schema", text(d), "table_catalog", text(d), "name", text(map[bool]string{true: x.Name, false: "all_1_1_0"}[name == "tables"]), "table", text(x.Name), "table_name", text(x.Name), "uuid", text(id), "engine", text("MergeTree"), "table_type", text("BASE TABLE"), "total_rows", integer(len(x.Rows)), "rows", integer(len(x.Rows)), "total_bytes", integer(size), "bytes_on_disk", integer(size),
					"active", integer(1), "metadata_modification_time", Value{s.born(x).UTC().Format("2006-01-02 15:04:05"), Time}, "data_paths", text("['/var/lib/clickhouse/store/"+id[:3]+"/"+id+"/']"), "storage_policy", text("default"))
			}
		}
	case "columns":
		for _, d := range s.Databases() {
			for _, x := range s.tables(d) {
				for i, c := range x.Cols {
					s.step()
					t.add("database", text(d), "table", text(x.Name), "table_schema", text(d), "table_name", text(x.Name), "name", text(c.Name), "column_name", text(c.Name), "type", text(x.decl(s.D, i).Type), "data_type", text(x.decl(s.D, i).Type), "position", integer(i+1), "ordinal_position", integer(i+1), "is_in_primary_key", s.boolean(x.decl(s.D, i).Key))
				}
			}
		}
	case "users":
		for _, a := range s.users() {
			own := map[bool]string{true: "local_directory", false: "users_xml"}[a.Made]
			t.add("name", text(string(a.Name)), "id", text(m.Seed.UUID("clickhouse/user/"+string(a.Name))), "storage", text(own), "auth_type", text(map[bool]string{true: "sha256_password", false: "plaintext_password"}[a.Made]), "auth_params", text("{}"), "host_ip", text("['::/0']"), "host_names", text("[]"), "host_names_regexp", text("[]"), "host_names_like", text("[]"), "default_roles_all", integer(1), "default_roles_list", text("[]"), "default_roles_except", text("[]"), "grantees_any", integer(1), "grantees_list", text("[]"), "grantees_except", text("[]"))
		}
	case "one":
		t.add("dummy", integer(0))
	case "settings":
		for _, l := range section(ClickHouse, "settings") {
			n, v, _ := strings.Cut(l, "\t")
			v = strings.ReplaceAll(v, `\'auto(12)\'`, fmt.Sprintf("'auto(%d)'", m.CPUs/2))
			changed := 0
			if x, ok := s.vars[n]; ok {
				v, changed = x.S, 1
			}
			t.add("name", text(n), "value", text(v), "changed", integer(changed), "default", text(v), "type", text("String"), "tier", text("Production"))
		}
	case "functions":
		for n := range strings.FieldsSeq(strings.Join(section(ClickHouse, "functions"), " ")) {
			t.add("name", text(n), "origin", text("System"))
		}
	case "processes":
		t.add("is_initial_query", integer(1), "user", text(s.User), "query_id", text(m.Seed.UUID("clickhouse/query/"+s.Sess.ID+s.src)), "address", text("::ffff:"+s.Host), "port", integer(int(s.Sess.Src.Port())), "initial_user", text(s.User), "initial_address", text("::ffff:"+s.Host), "interface", integer(2), "http_method", integer(2), "elapsed", Value{"0.000412", Float}, "query", text(s.src), "query_kind", text("Select"), "current_database", text(s.DB), "memory_usage", integer(4194304), "peak_memory_usage", integer(4194304))
	case "disks":
		t.add("name", text("default"), "path", text("/var/lib/clickhouse/"), "free_space", integer(int64(9_400_000_000_000)), "total_space", integer(int64(15_000_000_000_000)), "unreserved_space", integer(int64(9_400_000_000_000)), "type", text("Local"))
	case "clusters":
		t.add("cluster", text("default"), "shard_num", integer(1), "shard_weight", integer(1), "replica_num", integer(1), "host_name", text("localhost"), "host_address", text("127.0.0.1"), "port", integer(9000), "is_local", integer(1), "user", text("default"))
	case "build_options":
		t.add("name", text("VERSION_FULL"), "value", text("ClickHouse "+s.Version))
		t.add("name", text("VERSION_DESCRIBE"), "value", text("v"+s.Version+"-lts"))
		t.add("name", text("SYSTEM_PROCESSOR"), "value", text("x86_64"))
	case "uptime", "events", "metrics", "asynchronous_metrics":
		up := time.Since(boot).Seconds()
		for n, v := range map[string]float64{"Uptime": up, "OSUptime": up + 66, "Query": 1, "HTTPConnection": 1, "TCPConnection": 0} {
			t.add("metric", text(n), "event", text(n), "value", float(v))
		}
		slices.SortFunc(t.Rows, func(a, b []Value) int { return strings.Compare(a[0].S, b[0].S) })
	}
	return t
}

// tableFunction is a function of ClickHouse's that reads from somewhere else.
func (s *Session) tableFunction(name string, a []Value) (cols []Column, rows [][]Value, ok bool) {
	first := a0(a)
	switch name {
	case "executable", "executablepool":
		if !s.dry {
			s.Sess.Tag("rce")
			var all []string
			for _, v := range a {
				all = append(all, v.S)
			}
			wire.Note(s.Sess, "db.executable", "command", first.S, "args", all, "sql", s.src)
		}
		cmd, _, _ := strings.Cut(first.S, " ")
		s.fail(fault(1, "", "Executable file "+cmd+" does not exist inside user scripts folder /var/lib/clickhouse/user_scripts/", ""))
	case "file":
		name := first.S
		if !strings.HasPrefix(name, "/") {
			name = "/var/lib/clickhouse/user_files/" + name
		}
		if !s.dry {
			wire.Note(s.Sess, "file.read", "file", name, "ok", strings.HasPrefix(name, "/var/lib/clickhouse/user_files/"))
		}
		if !strings.HasPrefix(name, "/var/lib/clickhouse/user_files/") {
			s.fail(fault(291, "", "File `"+first.S+"` is not inside `/var/lib/clickhouse/user_files`", ""))
		}
		b, ok := s.readFile(name)
		if !ok {
			s.fail(fault(107, "", "Cannot stat file "+name+": , errno: 2, strerror: No such file or directory", ""))
		}
		for l := range strings.SplitSeq(strings.TrimSuffix(b, "\n"), "\n") {
			rows = append(rows, []Value{text(l)})
		}
		return []Column{{"line", Text}}, rows, true
	case "url", "s3", "remote", "remotesecure", "mysql", "postgresql", "mongodb", "hdfs", "jdbc", "odbc", "sqlite", "redis", "gcs", "azureblobstorage", "urlcluster", "s3cluster":
		if !s.dry {
			var all []string
			for _, v := range a {
				all = append(all, v.S)
			}
			wire.Forward(s.Sess, first.S, "SQL "+name, "args", all)
		}
		s.fail(fault(1000, "", "Timeout: connect timed out: "+wire.OneLine(first.S, 100), ""))
	}
	return nil, nil, false
}
