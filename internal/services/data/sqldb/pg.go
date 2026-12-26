package sqldb

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/world"
)

// pgSettings are what SHOW and pg_settings know: name, value, unit, category, description, who may change it, and type.
func (s *Session) pgSettings() [][]string {
	out := tabbed(section(Postgres, "settings"))
	for i, f := range out {
		if g, ok := s.Store.globals["system "+f[0]]; ok {
			f[1] = g.S
		}
		if v, ok := s.vars[strings.ToLower(f[0])]; ok {
			f[1] = v.S
		}
		out[i] = f
	}
	return out
}

func (s *Session) setting(name string) (string, bool) {
	name = strings.ToLower(name)
	switch name {
	case "is_superuser":
		return map[bool]string{true: "on", false: "off"}[s.super()], true
	case "session_authorization":
		return s.User, true
	case "role":
		if s.Role == "" {
			return "none", true
		}
		return s.Role, true
	}
	if v, ok := s.vars[name]; ok {
		return v.S, true
	}
	for _, f := range s.pgSettings() {
		if strings.EqualFold(f[0], name) {
			return unit(f[1], f[2]), true
		}
	}
	return "", false
}

// unit writes a setting as SHOW does: 16384 blocks of 8kB are 128MB.
func unit(v, u string) string {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || u == "" || n <= 0 {
		return v
	}
	size := map[string]int64{"8kB": 8, "kB": 1, "MB": 1024}
	if k := size[u]; k > 0 {
		n *= k
		for _, w := range []struct {
			n int64
			s string
		}{{1 << 30, "TB"}, {1 << 20, "GB"}, {1 << 10, "MB"}, {1, "kB"}} {
			if n%w.n == 0 {
				return fmt.Sprint(n/w.n) + w.s
			}
		}
	}
	if k := map[string]int64{"ms": 1, "s": 1000, "min": 60_000}[u]; k > 0 {
		n *= k
		for _, w := range []struct {
			n int64
			s string
		}{{86_400_000, "d"}, {3_600_000, "h"}, {60_000, "min"}, {1000, "s"}} {
			if n%w.n == 0 {
				return fmt.Sprint(n/w.n) + w.s
			}
		}
		return fmt.Sprint(n) + "ms"
	}
	return v + u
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
			r := listing("name|setting|description")
			for _, f := range s.pgSettings() {
				r.Rows = append(r.Rows, []Value{text(f[0]), text(unit(f[1], f[2])), text(f[4])})
			}
			return Result{Cols: r.Cols, Rows: r.Rows, Tag: "SHOW"}, true
		}
		name = strings.Replace(strings.Replace(name, "transaction_isolation_level", "transaction_isolation", 1), "time_zone", "TimeZone", 1)
		v, ok := s.setting(name)
		if !ok {
			s.fail(fault(0, "42704", `unrecognized configuration parameter "`+name+`"`, ""))
		}
		return Result{Cols: []Column{{name, Text}}, Rows: [][]Value{{text(v)}}, Tag: "SHOW"}, true
	case t.is("copy"):
		return s.copy(p), true
	case t.is("do"):
		p.next()
		lang := ""
		body := token{}
		for p.peek().kind != end {
			if p.has("language") {
				lang = strings.ToLower(p.next().s)
			} else if body = p.next(); body.kind != str {
				p.refuse()
			}
		}
		s.code("DO", body.s, src)
		if lang == "" || lang == "plpgsql" {
			s.block(body.s)
		} else if s.Store.globals["extension "+lang].S == "" {
			s.fail(fault(0, "42704", `language "`+lang+`" does not exist`, "").hint("Use CREATE EXTENSION to load the language into the database."))
		}
		return Result{Tag: "DO"}, true
	case t.is("create") && (p.after(1).is("function", "procedure", "extension", "language") || p.after(1).is("or") && p.after(3).is("function", "procedure", "language")):
		p.next()
		p.has("or", "replace")
		_ = p.has("trusted") || p.has("procedural")
		what := strings.ToLower(p.next().s)
		quiet := p.has("if", "not", "exists")
		if what == "function" || what == "procedure" {
			return s.createFunction(p, what, src), true
		}
		_, name := p.name()
		s.code(what+" "+name, src, src)
		return s.createExtension(what, name, quiet), true
	case t.is("drop") && p.after(1).is("extension"):
		p.next()
		p.next()
		quiet := p.has("if", "exists")
		name := p.ident()
		if _, ok := s.Store.globals["extension "+name]; ok {
			delete(s.Store.globals, "extension "+name)
			s.Store.q.Add(0)
		} else if quiet {
			s.notices = append(s.notices, `extension "`+name+`" does not exist, skipping`)
		} else {
			s.fail(fault(0, "42704", `extension "`+name+`" does not exist`, ""))
		}
		return Result{Tag: "DROP EXTENSION"}, true
	}
	return Result{}, false
}

// trusted are the extensions that the owner of a database may make.
var trusted = strings.Fields("btree_gin btree_gist citext cube dict_int fuzzystrmatch hstore intarray isn lo ltree pg_trgm pgcrypto plperl plpgsql pltcl seg tablefunc tcn tsm_system_rows tsm_system_time unaccent uuid-ossp")

// createExtension makes one that Ubuntu's packages have. The untrusted languages count as installed: a function in one
// is a program worth reading.
func (s *Session) createExtension(what, name string, quiet bool) Result {
	r := Result{Tag: "CREATE " + strings.ToUpper(what)}
	if !s.super() && !slices.Contains(trusted, name) {
		s.fail(fault(0, "42501", `permission denied to create extension "`+name+`"`, "").hint("Must be superuser to create this extension."))
	}
	version := "1.0"
	i := slices.IndexFunc(section(Postgres, "extensions"), func(l string) bool { return strings.HasPrefix(l, name+"\t") })
	switch {
	case i >= 0:
		version = strings.Split(section(Postgres, "extensions")[i], "\t")[1]
	case !slices.Contains(untrusted, name):
		s.fail(fault(0, "0A000", `extension "`+name+`" is not available`, `Could not open extension control file "/usr/share/postgresql/16/extension/`+name+`.control": No such file or directory.`).hint("The extension must first be installed on the system where PostgreSQL is running."))
	}
	if _, had := s.Store.globals["extension "+name]; had || name == "plpgsql" {
		if !quiet {
			s.fail(fault(0, "42710", `extension "`+name+`" already exists`, ""))
		}
		s.notices = append(s.notices, `extension "`+name+`" already exists, skipping`)
		return r
	}
	s.Store.global("extension "+name, text(version))
	return r
}

// alterSystem is ALTER SYSTEM SET, by which an intruder may have the server run a program of theirs.
func (s *Session) alterSystem(p *parser, src string) Result {
	r := Result{Tag: "ALTER SYSTEM"}
	if s.tx != nil {
		s.fail(fault(0, "25001", "ALTER SYSTEM cannot run inside a transaction block", ""))
	}
	if p.has("reset") {
		return r
	}
	if !p.has("set") {
		p.fail()
	}
	_, name := p.name()
	if !p.sym("=") && !p.has("to") {
		p.fail()
	}
	v := p.next().s
	if _, ok := s.setting(name); !ok {
		s.fail(fault(0, "42704", `unrecognized configuration parameter "`+name+`"`, ""))
	}
	wire.Note(s.Sess, "db.config_set", "name", name, "value", v, "sql", src)
	if !s.super() {
		s.fail(fault(0, "42501", `permission denied to set parameter "`+name+`"`, ""))
	}
	s.Store.global("system "+strings.ToLower(name), text(v))
	return r
}

func (s *Session) pgFunc(name string, a []Value) (Value, bool) {
	at := func(i int) string {
		if i < len(a) {
			return a[i].S
		}
		return ""
	}
	if !s.dry && !s.super() && slices.Contains([]string{"lo_import", "lo_export", "pg_reload_conf", "pg_switch_wal", "pg_rotate_logfile"}, name) {
		s.fail(fault(0, "42501", "permission denied for function "+name, ""))
	}
	if v, ok := s.largeFunc(name, a); ok {
		return v, true
	}
	if v, ok := s.xmlFunc(name, a); ok {
		return v, true
	}
	switch name {
	case "current_schema":
		if l := s.path(); len(l) > 0 {
			return text(l[0]), true
		}
		return Value{}, true
	case "current_schemas":
		l := s.path()
		if len(a) > 0 && a[0].S == "t" && !slices.Contains(l, "pg_catalog") {
			l = append([]string{"pg_catalog"}, l...)
		}
		return text("{" + strings.Join(l, ",") + "}"), true
	case "current_catalog":
		return text(s.DB), true
	case "inet_server_addr":
		return text(s.Deps.Machine.PrivateIP.String()), true
	case "inet_server_port":
		return integer(5432), true
	case "inet_client_addr":
		return text(s.Host), true
	case "current_setting":
		v, ok := s.setting(at(0))
		if !ok && len(a) < 2 {
			s.fail(fault(0, "42704", `unrecognized configuration parameter "`+at(0)+`"`, ""))
		}
		return text(v), true
	case "set_config":
		if !s.dry {
			s.setVar(strings.ToLower(at(0)), text(at(1)))
		}
		return text(at(1)), true
	case "pg_get_userbyid":
		for _, u := range s.users() {
			if string(u.Attr["id"]) == at(0) {
				return text(string(u.Name)), true
			}
		}
		for _, r := range builtInRoles {
			if r.id == at(0) {
				return text(r.name), true
			}
		}
		return text("unknown (OID=" + at(0) + ")"), true
	case "acldefault":
		who, _ := s.pgFunc("pg_get_userbyid", a[min(1, len(a)):])
		p := strings.ReplaceAll(map[string]string{"r": "$=arwdDxt/$", "c": "", "s": "$=rwU/$", "n": "$=UC/$", "d": "=Tc/$,$=CTc/$", "f": "=X/$,$=X/$", "l": "=U/$,$=U/$", "T": "=U/$,$=U/$", "t": "$=C/$"}[at(0)], "$", who.S)
		return text("{" + p + "}"), true
	case "pg_encoding_to_char":
		return text("UTF8"), true
	case "has_table_privilege", "has_database_privilege", "pg_table_is_visible", "pg_function_is_visible", "pg_type_is_visible", "pg_has_role", "has_schema_privilege", "has_column_privilege", "has_function_privilege", "pg_is_in_recovery", "pg_relation_is_publishable":
		return s.boolean(name != "pg_is_in_recovery"), true
	case "pg_database_size":
		return integer(7_602_703 + 8192*len(at(0))), true
	case "pg_total_relation_size", "pg_relation_size", "pg_table_size", "pg_indexes_size":
		return integer(s.disk(name, a0(a))), true
	case "pg_size_pretty":
		return text(pretty(int64(a0(a).num()))), true
	case "format_type":
		return s.formatType(at(0), a), true
	case "pg_get_expr":
		v := a0(a)
		if !slices.Contains(s.path(), "public") {
			v.S = strings.Replace(v.S, "nextval('", "nextval('public.", 1)
		}
		return v, true
	case "pg_get_indexdef", "pg_get_constraintdef":
		for _, x := range s.pgIndexes(s.tables(s.DB)) {
			if x.oid == int(a0(a).num()) {
				if name == "pg_get_constraintdef" {
					return text(x.rule()), true
				}
				return text(x.def()), true
			}
		}
		return Value{}, true
	case "pg_get_viewdef":
		if n, ok := s.relation(int(a0(a).num())); ok {
			if t := s.Store.db(s.DB).table(n); t != nil && t.View != "" {
				return text(" " + string(t.View) + ";"), true
			}
		}
		return Value{}, true
	case "pg_get_serial_sequence":
		if q := s.sequence(at(0) + "_" + at(1) + "_seq"); q != nil {
			return text("public." + q.name), true
		}
		return Value{}, true
	case "pg_get_function_result", "pg_get_function_arguments", "pg_get_function_identity_arguments", "pg_get_functiondef":
		return s.functionDef(name, a0(a)), true
	case "to_regclass":
		if _, ok := s.oid(at(0)); ok {
			return text(at(0)), true
		}
		return Value{}, true
	case "obj_description":
		if at(0) == "2200" {
			return text("standard public schema"), true
		}
		return Value{}, true
	case "shobj_description", "col_description", "pg_get_statisticsobjdef_columns", "pg_get_function_sqlbody", "pg_tablespace_location", "txid_current_if_assigned":
		return Value{}, true
	case "txid_current", "pg_current_xact_id":
		return integer(s.Deps.Machine.Story.Counter("pg/xid", 0.4, time.Now()) + 748), true
	case "pg_current_wal_lsn":
		return text(fmt.Sprintf("0/%X", s.Deps.Machine.Story.Counter("pg/wal", 900, time.Now())+0x1500000)), true
	case "pg_postmaster_start_time", "pg_conf_load_time":
		return Value{s.Deps.Machine.Boot.Add(47 * time.Second).UTC().Format("2006-01-02 15:04:05.000000+00"), Time}, true
	case "pg_terminate_backend", "pg_cancel_backend", "pg_rotate_logfile":
		return s.boolean(true), true
	case "pg_reload_conf":
		s.triggered("ssl_passphrase_command", "%p", "")
		return s.boolean(true), true
	case "pg_switch_wal":
		s.triggered("archive_command", "%p", "pg_wal/000000010000000000000001")
		return text("0/15A2C58"), true
	case "pg_advisory_lock", "pg_advisory_unlock", "pg_advisory_xact_lock", "pg_stat_reset", "pg_notify":
		return Value{"", Text}, true
	case "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file":
		if s.dry {
			return Value{}, true
		}
		if !s.super() {
			s.fail(fault(0, "42501", "permission denied for function "+name, ""))
		}
		return s.serverFile(name, a), true
	}
	if r, ok := s.function(name, a); ok {
		if len(r.Rows) == 0 || len(r.Rows[0]) == 0 {
			return Value{}, true
		}
		return r.Rows[0][0], true
	}
	return Value{}, false
}

func a0(a []Value) Value {
	if len(a) > 0 {
		return a[0]
	}
	return Value{}
}

// triggered runs the program in a setting that an intruder changed, when they do what makes the server run it.
func (s *Session) triggered(setting, mark, with string) {
	if v, ok := s.Store.globals["system "+setting]; ok && v.S != "" && !s.dry {
		s.Sess.Tag("rce")
		s.command("postgres", setting, s.replaced(v.S, mark, with), "")
	}
}

// data is where relative paths start.
const dataDir = "/var/lib/postgresql/16/main/"

func (s *Session) serverFile(name string, a []Value) Value {
	file := a0(a).S
	full := file
	if !strings.HasPrefix(file, "/") {
		full = dataDir + file
	}
	switch name {
	case "pg_ls_dir":
		l, err := wire.FS(s.Deps, s.Sess).ReadDir(full)
		if err != nil {
			s.fail(fault(0, "58P01", `could not open directory "`+file+`": No such file or directory`, ""))
		}
		var b strings.Builder
		for _, f := range l {
			b.WriteString(f.Name + "\n")
		}
		return s.made(strings.TrimSuffix(b.String(), "\n"))
	case "pg_stat_file":
		i, err := wire.FS(s.Deps, s.Sess).Stat(full)
		if err != nil {
			s.fail(fault(0, "58P01", `could not stat file "`+file+`": No such file or directory`, ""))
		}
		at := i.MTime.UTC().Format("2006-01-02 15:04:05+00")
		return text(fmt.Sprintf(`(%d,"%s","%s","%s",,%s)`, i.Len(), at, at, at, s.boolean(i.Mode.IsDir()).S))
	}
	b, ok := s.readFile(full)
	if !ok {
		s.fail(fault(0, "58P01", `could not open file "`+file+`" for reading: No such file or directory`, ""))
	}
	if len(a) > 2 {
		from := int(max(0, min(a[1].num(), float64(len(b)))))
		b = b[from:min(len(b), from+int(max(0, min(a[2].num(), maxBytes))))]
	}
	if s.made(b); name == "pg_read_binary_file" {
		return Value{b, Bytes}
	}
	if i := strings.IndexByte(b, 0); i >= 0 {
		s.fail(fault(0, "22021", `invalid byte sequence for encoding "UTF8": 0x00`, ""))
	}
	return text(b)
}

// Relations of the current database have these numbers, in the order of their names: the table, its primary key, the
// sequences of its columns, those that are no column's, and its other indexes.
const (
	firstTable = 16500
	firstIndex = 26500
	firstSeq   = 36500
	firstOwn   = 40000
	firstFunc  = 46500
	firstOther = 56500
)

// oid finds a relation by its name.
func (s *Session) oid(name string) (int, bool) {
	name = strings.ReplaceAll(strings.TrimPrefix(name, "public."), `"`, "")
	if n, err := strconv.Atoi(name); err == nil {
		return n, true
	}
	if s.D != Postgres {
		return 0, false
	}
	tabs := s.tables(s.DB)
	for i, t := range tabs {
		if t.Name == name {
			return firstTable + i, true
		}
	}
	for _, x := range s.pgIndexes(tabs) {
		if x.Name == name {
			return x.oid, true
		}
	}
	for _, q := range s.sequences(tabs) {
		if q.name == name {
			return q.oid, true
		}
	}
	name = strings.TrimPrefix(name, "pg_catalog.")
	for _, r := range systemRelations() {
		if r.name == name {
			return r.oid, true
		}
	}
	return 0, false
}

func (s *Session) relation(oid int) (string, bool) {
	tabs := s.tables(s.DB)
	if i := oid - firstTable; i >= 0 && i < len(tabs) {
		return tabs[i].Name, true
	}
	for _, x := range s.pgIndexes(tabs) {
		if x.oid == oid {
			return x.Name, true
		}
	}
	for _, q := range s.sequences(tabs) {
		if q.oid == oid {
			return q.name, true
		}
	}
	for _, r := range systemRelations() {
		if r.oid == oid {
			return r.name, true
		}
	}
	return "", false
}

type relation struct {
	schema, kind, name string
	oid                int
}

// systemRelations are the relations every database has.
var systemRelations = sync.OnceValue(func() (out []relation) {
	for _, l := range section(Postgres, "relations") {
		f := strings.Fields(l)
		for _, w := range f[2:] {
			n, o, _ := strings.Cut(w, ":")
			id, _ := strconv.Atoi(o)
			out = append(out, relation{f[0], f[1], n, id})
		}
	}
	return out
})

// pgType is a line of pg_type.
type pgType struct {
	oid            int
	name           string
	length         int
	kind, category string
	array, elem    int
}

func pgTypeList() (out []pgType) {
	for _, l := range section(Postgres, "types") {
		f := strings.Fields(l)
		n := func(i int) int { v, _ := strconv.Atoi(f[i]); return v }
		out = append(out, pgType{n(0), f[1], n(2), f[3], f[4], n(5), n(6)})
	}
	return out
}

// storage says how a type of this length is kept: plain, main (numeric, inet and cidr) or extended.
func storage(length, oid int) Value {
	switch {
	case length >= 0:
		return text("p")
	case oid == 1700 || oid == 869 || oid == 650:
		return text("m")
	}
	return text("x")
}

// attribute is a column's type as pg_attribute has it: the number, the length, and the modifier.
func (s *Session) attribute(name string) (oid, length, mod int) {
	t := s.typeOfDecl(name)
	word, array := strings.CutPrefix(t.word, "_")
	mod = -1
	switch {
	case word == "varchar" || word == "bpchar":
		if t.n >= 0 {
			mod = t.n + 4
		}
	case word == "numeric" && t.n >= 0:
		mod = t.n<<16 | max(t.dec, 0) + 4
	}
	for _, k := range pgTypeList() {
		if k.name == word && array {
			return k.array, -1, mod
		} else if k.name == word {
			return k.oid, k.length, mod
		}
	}
	return 25, -1, -1
}

func (s *Session) formatType(id string, a []Value) Value {
	n, _ := strconv.Atoi(id)
	mod := -1
	if len(a) > 1 && a[1].T != Null {
		mod = int(a[1].num())
	}
	for _, k := range pgTypeList() {
		if k.oid != n && (k.array != n || n == 0) {
			continue
		}
		name := k.name
		if t, ok := pgTypes[k.name]; ok {
			name = t.name
		}
		size := ""
		switch {
		case mod < 4:
		case k.name == "varchar" || k.name == "bpchar":
			size = fmt.Sprintf("(%d)", mod-4)
		case k.name == "numeric":
			size = fmt.Sprintf("(%d,%d)", (mod-4)>>16, (mod-4)&0xffff)
		}
		if k.array == n {
			size += "[]"
		}
		return text(name + size)
	}
	return text("???")
}

func (s *Session) functionNames() []string {
	var l []string
	for k := range s.functions() {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// kind is the type of an argument.
func (f function) kind(i int) string {
	if i < len(f.Types) {
		return string(f.Types[i])
	}
	return "text"
}

func (s *Session) functionDef(name string, id Value) Value {
	l := s.functionNames()
	i := int(id.num()) - firstFunc
	if i < 0 || i >= len(l) {
		return Value{}
	}
	f := s.functions()[l[i]]
	switch name {
	case "pg_get_function_result":
		oid, _, mod := s.attribute(string(f.Ret))
		if oid == 0 || strings.Contains(string(f.Ret), " ") { // SETOF text
			return text(string(f.Ret))
		}
		return s.formatType(fmt.Sprint(oid), []Value{integer(oid), integer(mod)})
	case "pg_get_function_arguments", "pg_get_function_identity_arguments":
		var a []string
		for k, n := range f.Args {
			a = append(a, strings.TrimSpace(string(n)+" "+f.kind(k)))
		}
		return text(strings.Join(a, ", "))
	}
	args := s.functionDef("pg_get_function_arguments", id).S
	return text("CREATE OR REPLACE FUNCTION public." + l[i] + "(" + args + ")\n RETURNS " + s.functionDef("pg_get_function_result", id).S + "\n LANGUAGE " + f.Lang + "\nAS $function$" + string(f.Body) + "$function$\n")
}

// nspACL are who may use the schemas of a new database.
var nspACL = map[string]Value{
	"public":             text("{pg_database_owner=UC/pg_database_owner,=U/pg_database_owner}"),
	"pg_catalog":         text("{postgres=UC/postgres,=U/postgres}"),
	"information_schema": text("{postgres=UC/postgres,=U/postgres}"),
}

// pgCatalog makes a table of pg_catalog or information_schema, or returns nil for a name that is in neither.
func (s *Session) pgCatalog(schema, name string) *Table {
	switch {
	case schema == "information_schema":
		return s.pgInformation(name)
	case schema != "" && schema != "pg_catalog" || !strings.HasPrefix(name, "pg_"):
		return nil
	case name == "pg_largeobject":
		return s.Store.large[0]
	case name == "pg_largeobject_metadata":
		return s.Store.large[1]
	case name == "pg_user" || name == "pg_roles" || name == "pg_shadow" || name == "pg_authid":
		return s.roleTable(name)
	}
	t := sheet(Postgres, "pg_catalog", name)
	if t == nil {
		return nil
	}
	no, yes := s.boolean(false), s.boolean(true)
	zero := integer(0)
	tabs := s.tables(s.DB)
	switch name {
	case "pg_database":
		acl := text("{=c/postgres,postgres=CTc/postgres}")
		add := func(oid int, n string, template bool, acl Value, owner string) {
			t.add("oid", integer(oid), "datname", text(n), "datdba", integer(s.roleOID(owner)), "encoding", integer(6), "datlocprovider", text("c"), "datistemplate", s.boolean(template), "datallowconn", s.boolean(n != "template0"), "datconnlimit", integer(-1),
				"datfrozenxid", integer(723), "datminmxid", integer(1), "dattablespace", integer(1663), "datcollate", text("C.UTF-8"), "datctype", text("C.UTF-8"), "datacl", acl)
		}
		for i, d := range s.Store.dbs {
			if d.Name == "postgres" {
				add(5, d.Name, false, Value{}, d.owner())
			} else {
				add(16385+i*1000, d.Name, false, Value{}, d.owner())
			}
		}
		add(1, "template1", true, acl, "postgres")
		add(4, "template0", true, acl, "postgres")
	case "pg_tables":
		for _, x := range tabs {
			if x.View != "" {
				continue
			}
			t.add("schemaname", text("public"), "tablename", text(x.Name), "tableowner", text(x.owner()), "hasindexes", s.boolean(len(x.indexes(s.D)) > 0), "hasrules", no, "hastriggers", no, "rowsecurity", no)
		}
		for _, r := range systemRelations() {
			if r.kind == "r" {
				t.add("schemaname", text(r.schema), "tablename", text(r.name), "tableowner", text("postgres"), "hasindexes", s.boolean(r.schema == "pg_catalog"), "hasrules", no, "hastriggers", no, "rowsecurity", no)
			}
		}
	case "pg_stat_user_tables", "pg_stat_all_tables", "pg_statio_user_tables":
		for i, x := range tabs {
			t.add("relid", integer(firstTable+i), "schemaname", text("public"), "relname", text(x.Name), "seq_scan", integer(1+len(x.Name)), "seq_tup_read", integer(len(x.Rows)), "n_tup_ins", integer(len(x.Rows)), "n_tup_upd", zero, "n_tup_del", zero, "n_live_tup", integer(len(x.Rows)), "n_dead_tup", zero,
				"vacuum_count", zero, "autovacuum_count", zero, "analyze_count", zero, "autoanalyze_count", zero)
		}
	case "pg_class":
		s.classes(t, tabs)
	case "pg_index":
		for _, x := range s.pgIndexes(tabs) {
			{
				var at []string
				for _, c := range x.Cols {
					at = append(at, fmt.Sprint(c+1))
				}
				n := integer(len(x.Cols))
				t.add("indexrelid", integer(x.oid), "indrelid", integer(x.rel), "indnatts", n, "indnkeyatts", n, "indisunique", s.boolean(x.Unique), "indnullsnotdistinct", no, "indisprimary", s.boolean(!x.secondary), "indisexclusion", no, "indimmediate", yes, "indisclustered", no, "indisvalid", yes, "indcheckxmin", no,
					"indisready", yes, "indislive", yes, "indisreplident", no, "indkey", text(strings.Join(at, " ")))
			}
		}
	case "pg_indexes":
		for _, x := range s.pgIndexes(tabs) {
			t.add("schemaname", text("public"), "tablename", text(x.t.Name), "indexname", text(x.Name), "indexdef", text(x.def()))
		}
	case "pg_views":
		for _, x := range tabs {
			if x.View != "" {
				t.add("schemaname", text("public"), "viewname", text(x.Name), "viewowner", text(x.owner()), "definition", text(" "+string(x.View)+";"))
			}
		}
	case "pg_auth_members":
		for _, a := range s.users() {
			for i, r := range memberOf(a) {
				t.add("oid", integer(16440+i), "roleid", integer(s.roleOID(r)), "member", Value{string(a.Attr["id"]), Int}, "grantor", integer(10), "admin_option", no, "inherit_option", yes, "set_option", yes)
			}
		}
	case "pg_constraint":
		for _, x := range s.pgIndexes(tabs) {
			if x.Rule {
				t.add("oid", integer(x.oid), "conname", text(x.Name), "connamespace", integer(2200), "contype", text(map[bool]string{true: "u", false: "p"}[x.secondary]), "condeferrable", no, "condeferred", no, "convalidated", yes, "conrelid", integer(x.rel), "contypid", zero, "conindid", integer(x.oid), "conparentid", zero, "confrelid", zero, "conislocal", yes, "coninhcount", zero, "connoinherit", yes)
			}
		}
	case "pg_attrdef":
		for i, x := range tabs {
			for j, d := range x.Decl {
				if d.Default != "" {
					t.add("oid", integer(firstTable+i*100+j), "adrelid", integer(firstTable+i), "adnum", integer(j+1), "adbin", text(d.Default))
				}
			}
		}
	case "pg_attribute":
		for i, x := range tabs {
			for j, c := range x.Cols {
				d := x.decl(s.D, j)
				oid, length, mod := s.attribute(d.Type)
				s.step()
				t.add("attrelid", integer(firstTable+i), "attname", text(c.Name), "atttypid", integer(oid), "attlen", integer(length), "attnum", integer(j+1), "attcacheoff", integer(-1), "atttypmod", integer(mod), "attndims", zero, "attnotnull", s.boolean(d.NotNull), "atthasdef", s.boolean(d.Default != ""), "atthasmissing", no,
					"attcompression", text(""), "attstattarget", integer(-1), "attstorage", storage(length, oid), "attidentity", text(""), "attgenerated", text(""), "attisdropped", no, "attislocal", yes, "attinhcount", zero, "attcollation", zero)
			}
		}
	case "pg_namespace":
		for _, n := range [][2]string{{"99", "pg_toast"}, {"11", "pg_catalog"}, {"2200", "public"}, {"13211", "information_schema"}} {
			t.add("oid", Value{n[0], Int}, "nspname", text(n[1]), "nspowner", integer(map[bool]int{true: 6171, false: 10}[n[1] == "public"]), "nspacl", nspACL[n[1]])
		}
		for i, n := range s.Store.schemas {
			t.add("oid", integer(15900+i), "nspname", text(n), "nspowner", integer(10))
		}
	case "pg_am":
		for _, f := range [][]string{{"2", "heap", "heap_tableam_handler", "t"}, {"403", "btree", "bthandler", "i"}, {"405", "hash", "hashhandler", "i"}, {"783", "gist", "gisthandler", "i"}, {"2742", "gin", "ginhandler", "i"}, {"4000", "spgist", "spghandler", "i"}, {"3580", "brin", "brinhandler", "i"}} {
			t.add("oid", Value{f[0], Int}, "amname", text(f[1]), "amhandler", text(f[2]), "amtype", text(f[3]))
		}
	case "pg_settings":
		for _, f := range s.pgSettings() {
			u := Value{}
			if f[2] != "" {
				u = text(f[2])
			}
			t.add("name", text(f[0]), "setting", text(f[1]), "unit", u, "category", text(f[3]), "short_desc", text(f[4]), "context", text(f[5]), "vartype", text(f[6]), "source", text("default"), "boot_val", text(f[1]), "reset_val", text(f[1]), "pending_restart", no)
		}
	case "pg_stat_activity":
		s.activity(t)
	case "pg_extension":
		t.add("oid", integer(13561), "extname", text("plpgsql"), "extowner", integer(10), "extnamespace", integer(11), "extrelocatable", no, "extversion", text("1.0"))
		for i, k := range s.extensions() {
			t.add("oid", integer(16460+i), "extname", text(k), "extowner", integer(10), "extnamespace", integer(2200), "extrelocatable", yes, "extversion", s.Store.globals["extension "+k])
		}
	case "pg_available_extensions":
		for _, f := range tabbed(section(Postgres, "extensions")) {
			v := Value{}
			if _, ok := s.Store.globals["extension "+f[0]]; ok || f[0] == "plpgsql" {
				v = text(f[1])
			}
			t.add("name", text(f[0]), "default_version", text(f[1]), "installed_version", v, "comment", text(f[2]))
		}
	case "pg_sequence":
		for _, q := range s.sequences(tabs) {
			oid, length, _ := s.attribute(q.typ)
			t.add("seqrelid", integer(q.oid), "seqtypid", integer(oid), "seqstart", integer(1), "seqincrement", integer(q.step), "seqmax", integer(1<<(8*length-1)-1), "seqmin", integer(1), "seqcache", integer(1), "seqcycle", no)
		}
	case "pg_init_privs":
		t.add("objoid", integer(2200), "classoid", integer(2615), "objsubid", zero, "privtype", text("i"), "initprivs", nspACL["public"])
	case "pg_depend":
		for _, q := range s.sequences(tabs) {
			if q.table == 0 {
				continue
			}
			t.add("classid", integer(1259), "objid", integer(q.oid), "objsubid", zero, "refclassid", integer(1259), "refobjid", integer(q.table), "refobjsubid", integer(q.column), "deptype", text("a"))
			t.add("classid", integer(2604), "objid", integer(firstTable+(q.table-firstTable)*100+q.column-1), "objsubid", zero, "refclassid", integer(1259), "refobjid", integer(q.oid), "refobjsubid", zero, "deptype", text("n"))
		}
	case "pg_description":
		t.add("objoid", integer(13561), "classoid", integer(3079), "objsubid", zero, "description", text("PL/pgSQL procedural language"))
		t.add("objoid", integer(2200), "classoid", integer(2615), "objsubid", zero, "description", text("standard public schema"))
	case "pg_language":
		for i, n := range []string{"internal", "c", "sql", "plpgsql"} {
			t.add("oid", integer([]int{12, 13, 14, 13564}[i]), "lanname", text(n), "lanowner", integer(10), "lanispl", s.boolean(i == 3), "lanpltrusted", s.boolean(i > 1))
		}
		for i, k := range s.extensions() {
			if slices.Contains(untrusted, k) {
				t.add("oid", integer(16480+i), "lanname", text(k), "lanowner", integer(10), "lanispl", yes, "lanpltrusted", no)
			}
		}
	case "pg_type":
		for _, k := range pgTypeList() {
			t.add("oid", integer(k.oid), "typname", text(k.name), "typnamespace", integer(11), "typowner", integer(10), "typlen", integer(k.length), "typtype", text(k.kind), "typcategory", text(k.category), "typstorage", storage(k.length, k.oid), "typispreferred", no, "typisdefined", yes, "typdelim", text(","), "typrelid", zero, "typelem", integer(k.elem), "typarray", integer(k.array),
				"typnotnull", no, "typbasetype", zero, "typtypmod", integer(-1), "typndims", zero, "typcollation", zero)
		}
	case "pg_proc":
		for id, n := range largeIDs {
			t.add("oid", integer(int(id)), "proname", text(n), "pronamespace", integer(11), "proowner", integer(10), "prolang", integer(12), "prokind", text("f"), "provolatile", text("v"), "proparallel", text("u"), "pronargs", integer(len(largeArgs[n])))
		}
		slices.SortFunc(t.Rows, func(a, b []Value) int { return compare(a[0], b[0], false) })
		for i, n := range s.functionNames() {
			f := s.functions()[n]
			ret, _, _ := s.attribute(string(f.Ret))
			var types []string
			for k := range f.Args {
				id, _, _ := s.attribute(f.kind(k))
				types = append(types, fmt.Sprint(id))
			}
			t.add("oid", integer(firstFunc+i), "proname", text(n), "pronamespace", integer(2200), "proowner", integer(10), "prolang", integer(s.language(f.Lang)), "prokind", text("f"), "provolatile", text("v"), "proparallel", text("u"), "pronargs", integer(len(f.Args)), "procost", integer(map[bool]int{true: 1, false: 100}[f.Lang == "c"]), "prorows", zero, "provariadic", zero, "prosupport", text("-"), "prosecdef", no, "proleakproof", no, "proisstrict", no, "proretset", no, "pronargdefaults", zero,
				"prorettype", integer(ret), "proargtypes", text(strings.Join(types, " ")), "prosrc", text(string(f.Body)), "probin", text(string(f.Lib)))
		}
	case "pg_tablespace":
		t.add("oid", integer(1663), "spcname", text("pg_default"), "spcowner", integer(10))
		t.add("oid", integer(1664), "spcname", text("pg_global"), "spcowner", integer(10))
	case "pg_hba_file_rules":
		for i, f := range [][]string{{"local", "{all}", "{postgres}", "", "peer"}, {"local", "{all}", "{all}", "", "peer"}, {"host", "{all}", "{all}", "127.0.0.1", "scram-sha-256"}, {"host", "{all}", "{all}", "0.0.0.0", "password"}} {
			t.add("rule_number", integer(i+1), "file_name", text("/etc/postgresql/16/main/pg_hba.conf"), "line_number", integer(118+i*2), "type", text(f[0]), "database", text(f[1]), "user_name", text(f[2]), "address", text(f[3]), "auth_method", text(f[4]))
		}
	}
	return t
}

func (s *Session) extensions() (out []string) {
	for k := range s.Store.globals {
		if n, ok := strings.CutPrefix(k, "extension "); ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// language is the number of one in pg_language.
func (s *Session) language(name string) int {
	if id := map[string]int{"internal": 12, "c": 13, "sql": 14, "plpgsql": 13564}[name]; id != 0 {
		return id
	}
	return 16480 + max(0, slices.Index(s.extensions(), name))
}

// roleOID is the number of a role.
func (s *Session) roleOID(name string) int {
	if a, ok := s.Store.Accounts.Get(name); ok {
		if id, err := strconv.Atoi(string(a.Attr["id"])); err == nil {
			return id
		}
	}
	for _, r := range builtInRoles {
		if r.name == name {
			id, _ := strconv.Atoi(r.id)
			return id
		}
	}
	return 10
}

// thing finds the number of what a name may mean where a number is asked for: a relation, a schema, a role or a type.
func (s *Session) thing(name string) (int, bool) {
	if id, ok := s.oid(name); ok || s.D != Postgres {
		return id, ok
	}
	if id := map[string]int{"pg_toast": 99, "pg_catalog": 11, "public": 2200, "information_schema": 13211}[name]; id != 0 {
		return id, true
	}
	if i := slices.Index(s.Store.schemas, name); i >= 0 {
		return 15900 + i, true
	}
	if _, ok := s.Store.Accounts.Get(name); ok {
		return s.roleOID(name), true
	}
	if t, ok := pgTypes[name]; ok {
		for _, k := range pgTypeList() {
			if k.name == t.word {
				return k.oid, true
			}
		}
	}
	return 0, false
}

// path is the schemas that names are looked for in, of those there are.
func (s *Session) path() (l []string) {
	v, _ := s.setting("search_path")
	for n := range strings.SplitSeq(v, ",") {
		if n = strings.Trim(strings.TrimSpace(n), `"`); n == "public" || n == "pg_catalog" || n == "information_schema" || slices.Contains(s.Store.schemas, n) {
			l = append(l, n)
		}
	}
	return l
}

// disk is what a relation takes there, by its number or its name.
func (s *Session) disk(name string, of Value) int {
	const page = 8192
	n := strings.TrimPrefix(of.S, "public.")
	if oid, err := strconv.Atoi(n); err == nil {
		var ok bool
		if n, ok = s.relation(oid); !ok {
			return 2 * page // of the catalogue
		}
	}
	t := s.Store.db(s.DB).table(n)
	if t == nil { // an index or a sequence
		for _, x := range s.pgIndexes(s.tables(s.DB)) {
			if x.Name == n {
				return page * (2 + len(x.t.Rows)/300)
			}
		}
		return page
	}
	if t.View != "" {
		return 0
	}
	bytes, long := 0, 0
	for _, r := range t.Rows {
		bytes += 28
		for _, v := range r {
			bytes += 1 + len(v.S)
		}
	}
	for i := range t.Cols {
		if ty := t.decl(s.D, i).Type; ty == "text" || strings.HasPrefix(ty, "json") || ty == "bytea" || strings.HasSuffix(ty, "[]") {
			long = page // the index of what does not fit in a row
		}
	}
	table, indexes := (bytes+page-1)/page*page, 0
	for range t.indexes(s.D) {
		indexes += page * (2 + len(t.Rows)/300)
	}
	switch {
	case name == "pg_relation_size":
		return table
	case name == "pg_indexes_size":
		return indexes
	case len(t.Rows) > 50: // and the maps of free space and of what is visible, which come with the first vacuum
		table += 24<<10 + 8<<10
	}
	table += long
	if name == "pg_table_size" {
		return table
	}
	return table + indexes
}

// pretty is a number of bytes as pg_size_pretty has it.
func pretty(n int64) string {
	units := []string{"bytes", "kB", "MB", "GB", "TB", "PB"}
	for i, u := range units {
		if n < 10240 || i == len(units)-1 {
			return fmt.Sprint(n, " ", u)
		}
		if i == 0 {
			n /= 512 // with one more bit, to round by
		} else {
			n /= 1024
		}
		if n < 2*10240 {
			return fmt.Sprint((n+1)/2, " ", units[min(i+1, len(units)-1)])
		}
	}
	return ""
}

func (s *Session) classes(t *Table, tabs []*Table) {
	no := s.boolean(false)
	add := func(oid int, name, kind string, space, am, pages, rows, cols int, index bool, ident string, of *Table) {
		owner, acl := 10, Value{}
		if of != nil {
			owner = s.roleOID(of.owner())
			if acl = of.acl(); kind == "S" { // of which there are three rights and not seven
				acl.S = strings.ReplaceAll(acl.S, rights, "rwU")
			} else if kind == "i" {
				acl = Value{}
			}
		}
		t.add("oid", integer(oid), "relname", text(name), "relnamespace", integer(space), "reltype", integer(0), "reloftype", integer(0), "relowner", integer(owner), "relacl", acl, "relam", integer(am), "relfilenode", integer(oid), "reltablespace", integer(0), "relpages", integer(pages), "reltuples", integer(rows), "relallvisible", integer(0), "reltoastrelid", integer(0),
			"relhasindex", s.boolean(index), "relisshared", no, "relpersistence", text("p"), "relkind", text(kind), "relnatts", integer(cols), "relchecks", integer(0), "relhasrules", no, "relhastriggers", no, "relhassubclass", no, "relrowsecurity", no, "relforcerowsecurity", no, "relispopulated", s.boolean(true), "relreplident", text(ident), "relispartition", no)
	}
	for _, r := range systemRelations() {
		space := 11
		if r.schema == "information_schema" {
			space = 13211
		}
		add(r.oid, r.name, r.kind, space, map[string]int{"r": 2}[r.kind], 1, 0, len(sheets[Postgres]()[r.schema+"."+r.name]), r.kind == "r", "n", nil)
	}
	for i, x := range tabs {
		if x.View != "" {
			add(firstTable+i, x.Name, "v", 2200, 0, 0, 0, len(x.Cols), false, "n", x)
			continue
		}
		add(firstTable+i, x.Name, "r", 2200, 2, 1+len(x.Rows)/40, len(x.Rows), len(x.Cols), len(x.indexes(s.D)) > 0, "d", x)
	}
	for _, x := range s.pgIndexes(tabs) {
		add(x.oid, x.Name, "i", 2200, 403, 1+len(x.t.Rows)/300, len(x.t.Rows), len(x.Cols), false, "n", x.t)
	}
	for _, q := range s.sequences(tabs) {
		add(q.oid, q.name, "S", 2200, 0, 1, 1, 3, false, "n", q.of)
	}
}

func (s *Session) activity(t *Table) {
	m := s.Deps.Machine
	stamp := func(at time.Time) Value { return Value{at.UTC().Format("2006-01-02 15:04:05.000000+00"), Time} }
	boot := m.Boot.Add(47 * time.Second)
	pid := world.PIDOf(m, "postgres") + 1
	for i, f := range [][3]string{{"checkpointer", "Activity", "CheckpointerMain"}, {"background writer", "Activity", "BgWriterHibernate"}, {"walwriter", "Activity", "WalWriterMain"}, {"autovacuum launcher", "Activity", "AutoVacuumMain"}, {"logical replication launcher", "Activity", "LogicalLauncherMain"}} {
		t.add("pid", integer(pid+i), "backend_start", stamp(boot), "wait_event_type", text(f[1]), "wait_event", text(f[2]), "backend_type", text(f[0]))
	}
	now := time.Now()
	idle := func(app, user, db, query string, pid int, ago time.Duration) {
		t.add("datid", integer(16386), "datname", text(db), "pid", integer(pid), "usesysid", integer(16384), "usename", text(user), "application_name", text(app), "client_addr", text("127.0.0.1"), "client_port", integer(40000+pid%20000), "backend_start", stamp(boot.Add(9*time.Second)), "query_start", stamp(now.Add(-ago)), "state_change", stamp(now.Add(-ago)),
			"wait_event_type", text("Client"), "wait_event", text("ClientRead"), "state", text("idle"), "query", text(query), "backend_type", text("client backend"))
	}
	idle("gateway", world.AppDB(m), world.AppDB(m), "COMMIT", pid+61, m.Story.Ago("pg/gateway", 3*time.Second, now))
	idle("", "mlflow", "mlflow", "ROLLBACK", pid+74, m.Story.Ago("pg/mlflow", 40*time.Second, now))
	id := Value{}
	if a, ok := s.Store.Accounts.Get(s.User); ok {
		id = Value{string(a.Attr["id"]), Int}
	}
	app, _ := s.setting("application_name")
	t.add("datid", integer(5), "datname", text(s.DB), "pid", integer(s.ID), "usesysid", id, "usename", text(s.User), "application_name", text(app), "client_addr", text(s.Host), "client_port", integer(int(s.Sess.Src.Port())), "backend_start", stamp(now.Add(-time.Second)), "xact_start", stamp(now), "query_start", stamp(now), "state_change", stamp(now), "state", text("active"), "query", text(s.src[:min(len(s.src), 1023)]), "backend_type", text("client backend"))
}

func (s *Session) pgInformation(name string) *Table {
	t := sheet(Postgres, "information_schema", name)
	if t == nil {
		s.fail(s.errNoTable(s.DB, "information_schema."+name))
	}
	db := text(s.DB)
	switch name {
	case "schemata":
		for _, n := range append([]string{"public", "information_schema", "pg_catalog", "pg_toast"}, s.Store.schemas...) {
			t.add("catalog_name", db, "schema_name", text(n), "schema_owner", text(map[bool]string{true: "pg_database_owner", false: "postgres"}[n == "public"]))
		}
	case "tables":
		for _, x := range s.tables(s.DB) {
			t.add("table_catalog", db, "table_schema", text("public"), "table_name", text(x.Name), "table_type", text(map[bool]string{true: "VIEW", false: "BASE TABLE"}[x.View != ""]), "is_insertable_into", text("YES"), "is_typed", text("NO"))
		}
		for _, r := range systemRelations() {
			t.add("table_catalog", db, "table_schema", text(r.schema), "table_name", text(r.name), "table_type", text(map[string]string{"r": "BASE TABLE", "v": "VIEW"}[r.kind]), "is_insertable_into", text(map[string]string{"r": "YES", "v": "NO"}[r.kind]), "is_typed", text("NO"))
		}
	case "columns":
		for _, x := range s.tables(s.DB) {
			for i, c := range x.Cols {
				s.step()
				d := x.decl(s.D, i)
				ty := s.typeOfDecl(d.Type)
				plain, _, _ := strings.Cut(ty.name, "(")
				if _, zone, ok := strings.Cut(ty.name, ") with"); ok {
					plain += " with" + zone
				}
				def, long, n, scale, radix := Value{}, Value{}, Value{}, Value{}, Value{}
				if d.Default != "" {
					def = text(d.Default)
				}
				switch {
				case ty.word == "varchar" || ty.word == "bpchar":
					if ty.n >= 0 {
						long = integer(ty.n)
					}
				case ty.word == "numeric":
					if radix = integer(10); ty.n >= 0 {
						n, scale = integer(ty.n), integer(max(ty.dec, 0))
					}
				case ty.kind == Int || ty.kind == Big:
					n, scale, radix = integer(map[string]int{"int2": 16, "int8": 64}[ty.word]), integer(0), integer(2)
					if ty.word == "int4" {
						n = integer(32)
					}
				}
				t.add("table_catalog", db, "table_schema", text("public"), "table_name", text(x.Name), "column_name", text(c.Name), "ordinal_position", integer(i+1), "column_default", def, "is_nullable", text(map[bool]string{true: "NO", false: "YES"}[d.NotNull]), "data_type", text(plain), "character_maximum_length", long,
					"numeric_precision", n, "numeric_precision_radix", radix, "numeric_scale", scale, "udt_catalog", db, "udt_schema", text("pg_catalog"), "udt_name", text(ty.word), "dtd_identifier", text(fmt.Sprint(i+1)), "is_self_referencing", text("NO"), "is_identity", text("NO"), "identity_cycle", text("NO"), "is_generated", text("NEVER"), "is_updatable", text("YES"))
			}
		}
	}
	return t
}
