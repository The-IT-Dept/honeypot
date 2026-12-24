package sqldb

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// pgSettings are what SHOW and pg_settings know.
func (s *Session) pgSettings() map[string]string {
	//nolint:gosec // settings, not secrets
	return map[string]string{"server_version": strings.Fields(strings.TrimPrefix(s.Version, "PostgreSQL "))[0], "server_version_num": "1600" + strings.TrimPrefix(strings.Fields(strings.TrimPrefix(s.Version, "PostgreSQL "))[0], "16."),
		"hba_file": "/etc/postgresql/16/main/pg_hba.conf", "config_file": "/etc/postgresql/16/main/postgresql.conf", "data_directory": "/var/lib/postgresql/16/main", "listen_addresses": "*", "port": "5432", "max_connections": "100", "is_superuser": "on",
		"server_encoding": "UTF8", "client_encoding": "UTF8", "ssl": "on", "shared_buffers": "128MB", "log_directory": "log", "search_path": `"$user", public`, "transaction_isolation": "read committed", "timezone": "Etc/UTC", "standard_conforming_strings": "on",
		"password_encryption": "scram-sha-256", "shared_preload_libraries": "", "log_statement": "none", "archive_mode": "off", "archive_command": "(disabled)", "wal_level": "replica", "default_transaction_read_only": "off", "session_authorization": s.User, "datestyle": "ISO, MDY"}
}

func (s *Session) postgres(p *parser, src string) (Result, bool) {
	t := p.peek()
	switch {
	case t.is("show"):
		p.next()
		var w []string
		for p.peek().kind != end {
			w = append(w, p.next().s)
		}
		name := strings.ToLower(strings.Join(w, "_"))
		if name == "all" {
			t := s.pgCatalog("", "pg_settings")
			return Result{Cols: t.Cols[:2], Rows: t.Rows, Tag: "SHOW"}, true
		}
		v, ok := s.pgSettings()[strings.Replace(name, "transaction_isolation_level", "transaction_isolation", 1)]
		if x, set := s.vars[name]; set {
			v, ok = x.S, true
		}
		if !ok {
			s.fail(&Error{0, "42704", `unrecognized configuration parameter "` + name + `"`, ""})
		}
		return Result{Cols: []Column{{name, Text}}, Rows: [][]Value{{text(v)}}, Tag: "SHOW"}, true
	case t.is("copy"):
		return s.copy(p), true
	case t.is("do"):
		p.next()
		p.has("language")
		for p.peek().kind != str && p.peek().kind != end {
			p.next()
		}
		s.code("DO", p.peek().s, src)
		return Result{Tag: "DO"}, true
	case t.is("create") && (p.after(1).is("function", "procedure", "extension", "language") || p.after(1).is("or") && p.after(3).is("function", "procedure", "language")):
		p.next()
		p.has("or", "replace")
		what := strings.ToLower(p.next().s)
		p.has("if", "not", "exists")
		_, name := p.name()
		s.code(what+" "+name, src, src)
		if what == "function" && len(s.Store.funcs) < 64 && len(name) <= 64 {
			var body []string
			for ; p.peek().kind != end; p.next() {
				if p.peek().kind == str {
					body = append(body, p.peek().s)
				}
			}
			if b := strings.Join(body, "\n"); s.Store.q.Add(len(b)) {
				s.Store.funcs[strings.Clone(strings.ToLower(name))] = strings.Clone(b)
			}
		}
		return Result{Tag: "CREATE " + strings.ToUpper(what)}, true
	}
	return Result{}, false
}

// code records a program sent to be stored or run inside the server.
func (s *Session) code(name, body, src string) {
	wire.Note(s.Sess, "db.function", "name", name, "body", body, "sql", src)
}

func (s *Session) copy(p *parser) Result {
	p.next()
	var t *Table
	var cols []Column
	var data [][]Value
	if p.peek().op("(") {
		p.next()
		cols, data = s.run(p.query(), nil)
		p.want(")")
	} else {
		t = s.find(p.name())
		if p.peek().op("(") {
			p.next()
			for !p.sym(")") {
				if p.next().kind == end {
					p.fail()
				}
			}
		}
		cols, data = t.Cols, t.Rows
	}
	from := p.has("from")
	if !from && !p.has("to") || from && t == nil {
		p.fail()
	}
	lines := func() string {
		var b strings.Builder
		for _, r := range data {
			for i, v := range r {
				if i > 0 {
					b.WriteByte('\t')
				}
				if v.T == Null {
					b.WriteString(`\N`)
				} else {
					b.WriteString(v.S)
				}
			}
			b.WriteByte('\n')
		}
		return b.String()
	}
	take := func(l []string) int {
		var out [][]Value
		for _, x := range l {
			r := make([]Value, len(t.Cols))
			f := []string{x}
			if len(r) > 1 {
				f = strings.SplitN(x, "\t", len(r))
			}
			for i := range f {
				if i < len(r) && f[i] != `\N` {
					r[i] = text(strings.Clone(f[i]))
				}
			}
			out = append(out, r)
		}
		if !s.Store.insert(t, out) {
			s.fail(&Error{0, "53100", "could not extend file: No space left on device", ""})
		}
		wire.Ransom(s.Sess, t.Name, strings.Join(l[:min(len(l), 50)], "\n"))
		return len(out)
	}
	split := func(v string) []string {
		if v = strings.TrimSuffix(v, "\n"); v == "" {
			return nil
		}
		return strings.Split(v, "\n")
	}
	switch {
	case p.has("program"):
		cmd := p.next()
		if cmd.kind != str {
			p.fail()
		}
		in := ""
		if !from {
			in = lines()
		}
		s.Sess.Tag("rce")
		out, _, st := wire.Run(s.ctx, s.Deps, s.Sess, "postgres", "COPY PROGRAM", cmd.s, in)
		if st != 0 {
			detail := fmt.Sprintf("child process exited with exit code %d", st)
			if st == 127 {
				detail = "command not found"
			}
			s.fail(&Error{0, "38000", `program "` + cmd.s + `" failed`, detail})
		}
		if from {
			return Result{Tag: fmt.Sprintf("COPY %d", take(split(out)))}
		}
		return Result{Tag: fmt.Sprintf("COPY %d", len(data))}
	case p.has("stdin"):
		return Result{Copy: &Copy{In: true, Take: func(l []string) (e *Error) {
			defer func() { e = caught(recover()) }()
			s.Store.mu.Lock()
			defer s.Store.mu.Unlock()
			take(l)
			return nil
		}}, Cols: cols}
	case p.has("stdout"):
		return Result{Copy: &Copy{Text: lines()}, Cols: cols, Tag: fmt.Sprintf("COPY %d", len(data))}
	}
	name := p.next()
	if name.kind != str {
		p.fail()
	}
	if from {
		b, ok := s.readFile(name.s)
		if !ok {
			s.fail(&Error{0, "58P01", `could not open file "` + name.s + `" for reading: No such file or directory`, ""})
		}
		return Result{Tag: fmt.Sprintf("COPY %d", take(split(b)))}
	}
	if s.writeFile(name.s, []byte(lines()), "COPY TO") != nil {
		s.fail(&Error{0, "58P01", `could not open file "` + name.s + `" for writing: No such file or directory`, ""})
	}
	return Result{Tag: fmt.Sprintf("COPY %d", len(data))}
}

// maxLarge is the biggest large object kept.
const maxLarge = 1 << 20

func (s *Session) pgFunc(name string, a []Value) (Value, bool) {
	at := func(i int) string {
		if i < len(a) {
			return a[i].S
		}
		return ""
	}
	switch name {
	case "current_schema":
		return text("public"), true
	case "inet_server_addr":
		return text(s.Deps.Machine.PrivateIP.String()), true
	case "inet_server_port":
		return integer(5432), true
	case "inet_client_addr":
		return text(s.Host), true
	case "current_setting":
		return text(s.pgSettings()[strings.ToLower(at(0))]), true
	case "set_config":
		return text(at(1)), true
	case "pg_get_userbyid":
		return text("postgres"), true
	case "pg_encoding_to_char":
		return text("UTF8"), true
	case "has_table_privilege", "has_database_privilege", "pg_table_is_visible", "pg_has_role", "has_schema_privilege", "pg_is_in_recovery":
		return s.boolean(name != "pg_is_in_recovery"), true
	case "pg_database_size":
		return integer(7_602_703 + 8192*len(at(0))), true
	case "pg_total_relation_size", "pg_relation_size", "pg_table_size":
		return integer(8192 * (2 + int64(a0(a).num())%11)), true
	case "pg_size_pretty":
		return text(fmt.Sprint(int64(a0(a).num())/1024) + " kB"), true
	case "format_type":
		return text(map[string]string{"16": "boolean", "20": "bigint", "25": "text", "1114": "timestamp without time zone", "1700": "numeric(12,2)"}[at(0)]), true
	case "obj_description", "shobj_description", "col_description", "pg_get_expr", "pg_get_constraintdef", "pg_get_indexdef", "pg_get_viewdef", "pg_get_functiondef", "to_regclass", "pg_get_function_result", "pg_get_function_arguments":
		return Value{}, true
	case "pg_postmaster_start_time":
		return Value{s.Deps.Machine.Boot.Add(47 * time.Second).Format("2006-01-02 15:04:05.000000+00"), Time}, true
	case "pg_terminate_backend", "pg_reload_conf", "pg_cancel_backend", "lo_unlink":
		return s.boolean(true), true
	case "pg_read_file", "pg_read_binary_file":
		b, ok := s.readFile(at(0))
		if !ok && !s.dry {
			s.fail(&Error{0, "58P01", `could not open file "` + at(0) + `" for reading: No such file or directory`, ""})
		}
		return s.made(b), true
	case "pg_ls_dir":
		l, err := wire.FS(s.Deps, s.Sess).ReadDir(at(0))
		if err != nil {
			s.fail(&Error{0, "58P01", `could not open directory "` + at(0) + `": No such file or directory`, ""})
		}
		var b strings.Builder
		for _, f := range l {
			b.WriteString(f.Name + "\n")
		}
		return s.made(b.String()), true
	case "lo_creat", "lo_create", "lo_from_bytea", "lo_import", "lo_put", "lowrite", "lo_open", "lo_close", "loread", "lo_get", "lo_export":
		if s.dry {
			return integer(0), true
		}
		return s.large(name, a), true
	}
	body, ok := s.Store.funcs[name]
	if !ok {
		return Value{}, false
	}
	if s.dry || len(a) == 0 {
		return Value{}, true
	}
	// A function made from a C library or an untrusted language is nearly always a way to run its argument.
	if l := strings.ToLower(body); strings.Contains(l, "system") || strings.Contains(l, "exec") || strings.Contains(l, "popen") || strings.Contains(l, ".so") || strings.Contains(l, "/lib") {
		out, _, st := wire.Run(s.ctx, s.Deps, s.Sess, "postgres", "function "+name, at(0), "")
		if strings.Contains(l, "\nsystem") || strings.HasSuffix(l, "system") {
			return integer(st << 8), true
		}
		return s.made(out), true
	}
	return Value{}, true
}

func a0(a []Value) Value {
	if len(a) > 0 {
		return a[0]
	}
	return Value{}
}

// large keeps what is written to large objects, which are a way to bring a library to the server's disk.
func (s *Session) large(name string, a []Value) Value {
	id := a0(a).S
	if id == "" || id == "0" || id == "-1" || name == "lo_import" {
		id = fmt.Sprint(16400 + len(s.Store.large))
		if name == "lo_import" && len(a) > 1 {
			id = a[1].S
		}
	}
	bytea := func(v string) []byte {
		if h, ok := strings.CutPrefix(v, `\x`); ok {
			v = s.encoding("decode", h, "hex").S
		}
		return []byte(v)
	}
	put := func(at int, b []byte) {
		old, had := s.Store.large[id]
		if at < 0 || at+len(b) > maxLarge || at > len(old) || !had && len(s.Store.large) >= 64 || len(id) > 20 || !s.Store.q.Add(at+len(b)-len(old)) {
			s.fail(&Error{0, "53100", "could not extend file: No space left on device", ""})
		}
		n := make([]byte, max(len(old), at+len(b)))
		copy(n, old)
		copy(n[at:], b)
		s.Store.large[strings.Clone(id)] = n
	}
	num := func(i int) int {
		if i < len(a) {
			return int(max(-1, min(a[i].num(), maxLarge+1)))
		}
		return 0
	}
	switch name {
	case "lo_creat", "lo_create":
		put(0, nil)
	case "lo_from_bytea":
		if len(a) > 1 {
			delete(s.Store.large, id)
			put(0, bytea(a[1].S))
		}
	case "lo_import":
		b, ok := s.readFile(a0(a).S)
		if !ok {
			s.fail(&Error{0, "58P01", `could not open server file "` + a0(a).S + `": No such file or directory`, ""})
		}
		put(0, []byte(b))
	case "lo_put":
		if len(a) > 2 {
			put(num(1), bytea(a[2].S))
		}
		return text("")
	case "lowrite":
		if len(a) > 1 {
			put(len(s.Store.large[id]), bytea(a[1].S))
			return integer(len(a[1].S))
		}
	case "lo_open":
		return a0(a)
	case "lo_get", "loread":
		return s.made(`\x` + s.encoding("encode", string(s.Store.large[id]), "hex").S)
	case "lo_export":
		if len(a) > 1 {
			b, ok := s.Store.large[id]
			if !ok {
				s.fail(&Error{0, "42704", "large object " + id + " does not exist", ""})
			}
			s.Sess.Tag("rce")
			if s.writeFile(a[1].S, b, "lo_export") != nil {
				s.fail(&Error{0, "58P01", `could not create server file "` + a[1].S + `": No such file or directory`, ""})
			}
		}
		return integer(1)
	case "lo_close":
		return integer(0)
	}
	wire.Note(s.Sess, "db.large_object", "function", name, "oid", id, "size", len(s.Store.large[id]))
	return Value{id, Int}
}

func (s *Session) pgCatalog(schema, name string) *Table {
	t := s.pgTable(schema, name)
	if t == nil && strings.HasPrefix(name, "pg_") && (schema == "" || schema == "pg_catalog") && s.Store.db(s.DB) != nil && s.Store.db(s.DB).table(name) == nil {
		t = rows(name, "oid:i") // one of the many this does not have
	}
	if t != nil {
		t.loose = true
	}
	return t
}

func (s *Session) pgTable(schema, name string) *Table {
	if schema == "information_schema" {
		t := s.information(name)
		for i, c := range t.Cols {
			t.Cols[i].Name = strings.ToLower(c.Name)
		}
		return t
	}
	if schema != "" && schema != "pg_catalog" || !strings.HasPrefix(name, "pg_") {
		return nil
	}
	tabs := s.tables(s.DB)
	switch name {
	case "pg_database":
		t := rows(name, "oid:i datname datdba:i encoding:i datistemplate:b datallowconn:b datconnlimit:i datcollate datctype dattablespace:i datacl datlocprovider daticulocale daticurules")
		add := func(oid int, n string, template bool) {
			t.Rows = append(t.Rows, []Value{integer(oid), text(n), integer(10), integer(6), s.boolean(template), s.boolean(n != "template0"), integer(-1), text("C.UTF-8"), text("C.UTF-8"), integer(1663), {}, text("c"), {}, {}})
		}
		for i, d := range s.Store.dbs {
			if d.Name == "postgres" {
				add(5, d.Name, false)
			} else {
				add(16385+i*1000, d.Name, false)
			}
		}
		add(1, "template1", true)
		add(4, "template0", true)
		return t
	case "pg_tables", "pg_stat_user_tables":
		t := rows(name, "schemaname tablename tableowner tablespace hasindexes:b relname n_live_tup:i")
		for _, x := range tabs {
			t.Rows = append(t.Rows, []Value{text("public"), text(x.Name), text("postgres"), {}, s.boolean(true), text(x.Name), integer(len(x.Rows))})
		}
		return t
	case "pg_class":
		t := rows(name, "oid:i relname relnamespace:i reltype:i relowner:i relam:i reltablespace:i relpages:i reltuples:i reltoastrelid:i relhasindex:b relpersistence relkind relispartition:b relchecks:i relhasrules:b relhastriggers:b relrowsecurity:b relforcerowsecurity:b relreplident reloptions reloftype:i")
		for i, x := range tabs {
			t.Rows = append(t.Rows, []Value{integer(16500 + i), text(x.Name), integer(2200), integer(0), integer(10), integer(2), integer(0), integer(1 + len(x.Rows)/40), integer(len(x.Rows)), integer(0), s.boolean(true), text("p"), text("r"), s.boolean(false), integer(0), s.boolean(false), s.boolean(false), s.boolean(false), s.boolean(false), text("d"), {}, integer(0)})
		}
		return t
	case "pg_attribute":
		t := rows(name, "attrelid:i attname atttypid:i attnum:i attnotnull:b attisdropped:b atthasdef:b attidentity attgenerated atttypmod:i attcollation:i")
		for i, x := range tabs {
			for j, c := range x.Cols {
				t.Rows = append(t.Rows, []Value{integer(16500 + i), text(c.Name), integer(map[Type]int{Int: 20, Float: 1700, Time: 1114, Bool: 16, Text: 25, Null: 25}[c.Type]), integer(j + 1), s.boolean(j == 0), s.boolean(false), s.boolean(false), text(""), text(""), integer(-1), integer(0)})
			}
		}
		return t
	case "pg_namespace":
		return rows(name, "oid:i nspname nspowner:i nspacl", []string{"99", "pg_toast", "10"}, []string{"11", "pg_catalog", "10"}, []string{"2200", "public", "6171"}, []string{"13211", "information_schema", "10"})
	case "pg_am":
		return rows(name, "oid:i amname amhandler amtype", []string{"2", "heap", "heap_tableam_handler", "t"}, []string{"403", "btree", "bthandler", "i"})
	case "pg_user", "pg_roles", "pg_shadow", "pg_authid":
		t := rows(name, "oid:i usesysid:i usename usecreatedb:b usesuper:b passwd rolname rolsuper:b rolcreaterole:b rolcreatedb:b rolcanlogin:b rolpassword rolinherit:b rolreplication:b rolbypassrls:b rolconnlimit:i rolvaliduntil")
		users := []string{"postgres", "inference", "mlflow"}
		if !slices.Contains(users, s.User) {
			users = append(users, s.User)
		}
		for i, u := range users {
			super := s.boolean(u == "postgres" || u == s.User)
			id := integer(map[bool]int{true: 10, false: 16380 + i}[i == 0])
			hash := text("********")
			if name == "pg_shadow" || name == "pg_authid" {
				hash = text("SCRAM-SHA-256$4096:" + s.encoding("encode", s.Deps.Machine.Seed.Hex("pg/salt/"+u, 16), "base64").S + "$" + s.encoding("encode", s.Deps.Machine.Seed.Hex("pg/stored/"+u, 32), "base64").S + ":" + s.encoding("encode", s.Deps.Machine.Seed.Hex("pg/server/"+u, 32), "base64").S)
			}
			yes := s.boolean(true)
			t.Rows = append(t.Rows, []Value{id, id, text(u), super, super, hash, text(u), super, super, super, yes, hash, yes, super, super, integer(-1), {}})
		}
		return t
	case "pg_settings":
		t := rows(name, "name setting unit category short_desc context")
		for k, v := range s.pgSettings() {
			t.Rows = append(t.Rows, []Value{text(k), text(v), {}, text(""), text(""), text("user")})
		}
		slices.SortFunc(t.Rows, func(a, b []Value) int { return strings.Compare(a[0].S, b[0].S) })
		return t
	case "pg_stat_activity":
		return rows(name, "datid:i datname pid:i usename application_name client_addr state query", []string{"16386", "inference", fmt.Sprint(s.ID - 211), "inference", "gateway", "127.0.0.1", "idle", "COMMIT"}, []string{"5", s.DB, fmt.Sprint(s.ID), s.User, "", s.Host, "active", ""})
	case "pg_extension", "pg_available_extensions":
		return rows(name, "oid:i extname extversion name default_version", []string{"13561", "plpgsql", "1.0", "plpgsql", "1.0"})
	case "pg_language":
		return rows(name, "lanname lanpltrusted:b", []string{"internal", "f"}, []string{"c", "f"}, []string{"sql", "t"}, []string{"plpgsql", "t"})
	case "pg_type":
		return rows(name, "oid:i typname typnamespace:i typtype typlen:i", []string{"16", "bool", "11", "b", "1"}, []string{"20", "int8", "11", "b", "8"}, []string{"25", "text", "11", "b", "-1"}, []string{"1700", "numeric", "11", "b", "-1"})
	case "pg_largeobject", "pg_largeobject_metadata":
		t := rows(name, "loid:i oid:i pageno:i data")
		for k, v := range s.Store.large {
			t.Rows = append(t.Rows, []Value{{k, Int}, {k, Int}, integer(0), text(`\x` + s.encoding("encode", string(v), "hex").S)})
		}
		return t
	}
	return nil
}
