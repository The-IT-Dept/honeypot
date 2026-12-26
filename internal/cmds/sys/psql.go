package sys

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/pgdump"
	"github.com/the-it-dept/honeypot/internal/shell"
)

type psqlClient struct {
	p     *shell.Proc
	s     *pgServer
	dial  func(db string) (*pgServer, answer)
	db    string
	user  string
	where string
	bare  bool // rows only
	plain bool // no lining up
	wide  bool // one column a line
	sep   string
	talk  bool
}

func psqlCmd(ctx context.Context, p *shell.Proc, n string) int {
	if n == "pg_restore" {
		return pgRestore(ctx, p)
	}
	o, bad := getopt("h:,host p:,port U:,username d:,dbname W,password w,no-password c:,command f:,file l,list t,tuples-only A,no-align x,expanded F:,field-separator q,quiet X,no-psqlrc v:,set P:,pset 1,single-transaction a,echo-all e,echo-queries o:,output s,schema-only data-only O,no-owner clean C,create F:,format T: n: inserts table: if-exists", p.Args)
	if bad != "" {
		warn(p, "%s: unrecognized option '%s'\n%s: hint: Try \"%[1]s --help\" for more information.", n, bad, n)
		return 1
	}
	host, port := o.get("h", p.Getenv("PGHOST")), o.num("p", atoiOr(p.Getenv("PGPORT"), 5432), 1, 65535)
	user := o.get("U", cmpOr(p.Getenv("PGUSER"), p.User.Name))
	db := o.get("d", "")
	if db == "" && len(o.args) > 0 {
		db = o.args[0]
	}
	if len(o.args) > 1 && n == "psql" {
		user = o.args[1]
	}
	password := p.Getenv("PGPASSWORD")
	if u, rest, ok := strings.Cut(db, "://"); ok && strings.HasPrefix(u, "postgres") {
		at := strings.LastIndexByte(rest, '@')
		if at >= 0 {
			user, password, _ = strings.Cut(rest[:at], ":")
		}
		host, db, _ = strings.Cut(rest[at+1:], "/")
		if h, v, ok := strings.Cut(host, ":"); ok {
			host, port = h, atoiOr(v, port)
		}
		db, _, _ = strings.Cut(db, "?")
	}
	if strings.HasPrefix(host, "/") {
		host = ""
	}
	db = cmpOr(db, cmpOr(p.Getenv("PGDATABASE"), user))
	connectEvent(p, n, cmpOr(host, "localhost"), port)
	where := fmt.Sprintf("server on socket \"/var/run/postgresql/.s.PGSQL.%d\"", port)
	m := &psqlClient{p: p, db: db, user: user, where: fmt.Sprintf("via socket in \"/var/run/postgresql\" at port \"%d\"", port), bare: o.has("t"), plain: o.has("A"), wide: o.has("x"), sep: o.get("F", "|")}
	if host != "" {
		a, ok := lookup(p, host)
		if !ok {
			warn(p, "%s: error: could not translate host name \"%s\" to address: %s", n, clip(host, 200), unresolved(p, host))
			return 2
		}
		where = fmt.Sprintf("server at \"%s\"", clip(host, 200))
		if a.String() != host {
			where += " (" + a.String() + ")"
		}
		where += fmt.Sprintf(", port %d", port)
		m.where = fmt.Sprintf("on host \"%s\" at port \"%d\"", clip(host, 200), port)
	}
	fail := func(why string) int {
		warn(p, "%s: error: connection to %s failed: %s", n, where, why)
		return pick(n == "psql", 2, 1)
	}
	m.dial = func(db string) (*pgServer, answer) {
		c, e := opened(ctx, p, host, port)
		if e != fine {
			why := e.String() + "\n\tIs the server running on that host and accepting TCP/IP connections?"
			if host == "" {
				why = "No such file or directory\n\tIs the server running locally and accepting connections on that socket?"
			}
			return nil, answer{err: why}
		}
		s, a := newPostgres(p, c, user, db, n, func() (string, bool) {
			if password == "" && !o.has("w") && p.IsTTY(0) {
				password = askPassword(p, "Password for user "+user+": ")
			}
			return password, password != ""
		})
		if s == nil {
			_ = c.Close()
			return nil, a
		}
		return s, a
	}
	s, a := m.dial(pick(o.has("l"), "postgres", db))
	if s == nil {
		return fail(a.err)
	}
	m.s = s
	stop := context.AfterFunc(ctx, func() { _ = m.s.c.Close() })
	defer func() { stop(); _ = m.s.c.Close() }()
	switch {
	case n == "pg_dump":
		return m.dump(o)
	case o.has("l"):
		return m.meta(ctx, `\l`)
	case o.has("c"):
		return m.each(ctx, o.all("c"))
	case o.has("f"):
		b, err := p.FS.ReadFile(p.Path(o.get("f", "")))
		if err != nil {
			warn(p, "psql: error: %s: No such file or directory", o.get("f", ""))
			return 1
		}
		m.script(ctx, string(b))
		return 0
	case !p.IsTTY(0):
		b, _ := io.ReadAll(io.LimitReader(p.Stdin, 16<<20))
		m.script(ctx, string(b))
		return 0
	}
	m.talk = true
	put(p, fmt.Sprintf("psql (%s)\nType \"help\" for help.\n\n", s.ver))
	src := ""
	for ctx.Err() == nil {
		put(p, m.db+pick(src == "", "=", "-")+pick(user == "postgres", "# ", "> "))
		l, err := p.ReadLine()
		if err != nil {
			put(p, `\q`+"\n")
			return 0
		}
		l = strings.TrimSpace(l)
		if src == "" && (l == "quit" || l == "exit") || strings.HasPrefix(l, `\q`) {
			return 0
		}
		if strings.HasPrefix(l, `\`) {
			m.meta(ctx, l)
			continue
		}
		done, rest := statements(clip(src+l+"\n", 1<<20))
		if src = rest; strings.TrimSpace(src) == "" {
			src = ""
		}
		for _, q := range done {
			m.one(q+";", q)
		}
	}
	return 130
}

func atoiOr(s string, or int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return or
}

func (m *psqlClient) each(ctx context.Context, l []string) (status int) {
	for _, q := range l {
		if strings.HasPrefix(q, `\`) {
			status = m.meta(ctx, q)
		} else if status = 0; !m.one(q, q) {
			status = 1
		}
	}
	return status
}

func (m *psqlClient) script(ctx context.Context, src string) {
	var x splitter
	for l := range strings.Lines(src) {
		if ctx.Err() != nil {
			return
		}
		if !x.some {
			x.sql.Reset()
			if t := strings.TrimSpace(l); strings.HasPrefix(t, `\`) {
				if t == `\q` {
					return
				}
				m.meta(ctx, t)
				continue
			}
		}
		for _, q := range x.add(l) {
			m.one(strings.TrimLeft(q, " \n\t")+";", q)
		}
	}
	if rest := x.sql.String(); x.some {
		m.one(strings.TrimSpace(rest), rest)
	}
}

// one runs a statement and shows what it gives. It reports whether all went well.
func (m *psqlClient) one(q, plain string) bool {
	if strings.TrimSpace(plain) == "" {
		return true
	}
	l, err := m.s.ask(q)
	good := err == nil
	for _, a := range l {
		for _, n := range a.notices {
			warn(m.p, "%s", n)
		}
		switch {
		case a.err != "":
			good = false
			warn(m.p, "%s%s%s", a.err, pointAt(q, a.pos), strings.Join(append([]string{""}, a.hint...), "\n"))
		case a.cols != nil:
			m.lined(a, "", true)
		default:
			put(m.p, a.tag)
		}
	}
	if err != nil {
		warn(m.p, "server closed the connection unexpectedly\n\tThis probably means the server terminated abnormally\n\tbefore or while processing the request.")
	}
	return good
}

// pointAt shows where in the statement an error is.
func pointAt(q string, pos int) string {
	if pos < 1 || pos > len(q)+1 {
		return ""
	}
	before := q[:pos-1]
	line := strings.Count(before, "\n") + 1
	start := strings.LastIndexByte(before, '\n') + 1
	text, _, _ := strings.Cut(q[start:], "\n")
	head := fmt.Sprintf("LINE %d: ", line)
	return "\n" + head + text + "\n" + strings.Repeat(" ", len(head)+pos-1-start) + "^"
}

// lined draws a result as psql does.
func (m *psqlClient) lined(a answer, title string, count bool) {
	w := newSheet(m.p)
	defer func() { _ = w.Flush() }()
	cell := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	foot := pick(count && !m.bare, fmt.Sprintf("(%d %s)\n", len(a.rows), pick(len(a.rows) == 1, "row", "rows")), "")
	switch {
	case m.plain:
		if !m.bare {
			for i, c := range a.cols {
				w.put(pick(i > 0, m.sep, ""), c.name)
			}
			w.put("\n")
		}
		for _, r := range a.rows {
			for i, s := range r {
				w.put(pick(i > 0, m.sep, ""), cell(s))
			}
			w.put("\n")
		}
		w.put(foot)
		return
	case m.wide && len(a.rows) > 0:
		wide := 0
		for _, c := range a.cols {
			wide = max(wide, utf8.RuneCountInString(c.name))
		}
		for n, r := range a.rows {
			if !w.on() {
				return
			}
			w.put(fmt.Sprintf("-[ RECORD %d ]\n", n+1))
			for i, s := range r {
				w.cell(a.cols[i].name, wide, false)
				w.put(" | ", cell(s), "\n")
			}
		}
		w.put("\n")
		return
	}
	wide := widths(a, !m.bare, "")
	total := -1
	for _, n := range wide {
		total += n + 3
	}
	if title != "" {
		w.many(" ", (total-len(title))/2)
		w.put(title, "\n")
	}
	if !m.bare {
		for i, c := range a.cols {
			left := (wide[i] - utf8.RuneCountInString(c.name)) / 2
			w.put(pick(i > 0, "|", ""))
			w.many(" ", left+1)
			w.cell(c.name, wide[i]-left+1, false)
		}
		w.put("\n")
		for i, n := range wide {
			w.put(pick(i > 0, "+", ""))
			w.many("-", n+2)
		}
		w.put("\n")
	}
	for _, r := range a.rows {
		rest, more := make([]string, len(r)), make([]bool, len(r)) // what is left of each cell, line by line
		for i, s := range r {
			rest[i], more[i] = cell(s), true
		}
		for first := true; first || slices.Contains(more, true); first = false {
			if !w.on() {
				return
			}
			for i := range rest {
				var s string
				s, rest[i], more[i] = strings.Cut(rest[i], "\n")
				w.put(pick(i > 0, "|", ""), " ")
				switch last := i == len(rest)-1; {
				case last && !more[i] && !a.cols[i].num:
					w.put(s)
				default:
					w.cell(s, wide[i], a.cols[i].num)
					w.put(pick(more[i], "+", pick(last, "", " ")))
				}
			}
			w.put("\n")
		}
	}
	w.put(foot, "\n")
}

// lists are the commands that ask the catalogues: a title and a query. The order of the columns is psql's.
var lists = map[string][2]string{
	`\l`:  {"List of databases", `SELECT datname AS "Name", 'postgres' AS "Owner", 'UTF8' AS "Encoding", 'libc' AS "Locale Provider", datcollate AS "Collate", datctype AS "Ctype", NULL AS "ICU Locale", NULL AS "ICU Rules", CASE WHEN datname LIKE 'template%' THEN E'=c/postgres\npostgres=CTc/postgres' END AS "Access privileges" FROM pg_database ORDER BY 1`},
	`\dt`: {"List of relations", `SELECT schemaname AS "Schema", tablename AS "Name", 'table' AS "Type", tableowner AS "Owner" FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2`},
	`\d`:  {"List of relations", `SELECT schemaname AS "Schema", tablename AS "Name", 'table' AS "Type", tableowner AS "Owner" FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2`},
	`\du`: {"List of roles", `SELECT rolname AS "Role name", CASE WHEN rolname = 'postgres' THEN 'Superuser, Create role, Create DB, Replication, Bypass RLS' WHEN rolsuper AND rolcreatedb THEN 'Superuser, Create DB' WHEN rolsuper THEN 'Superuser' ELSE '' END AS "Attributes" FROM pg_roles WHERE rolname NOT LIKE 'pg\_%' ORDER BY 1`},
	`\dn`: {"List of schemas", `SELECT nspname AS "Name", CASE WHEN nspname = 'public' THEN 'pg_database_owner' ELSE 'postgres' END AS "Owner" FROM pg_namespace WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema' ORDER BY 1`},
}

// meta runs one of the client's own commands.
func (m *psqlClient) meta(ctx context.Context, l string) int {
	cmd, arg, _ := strings.Cut(strings.TrimSpace(l), " ")
	arg = strings.TrimSpace(arg)
	cmd = strings.TrimSuffix(cmd, "+")
	switch cmd {
	case `\list`:
		cmd = `\l`
	case `\dg`:
		cmd = `\du`
	case `\!`:
		return m.p.Script(ctx, arg)
	case `\x`:
		m.wide = !m.wide
		put(m.p, "Expanded display is "+pick(m.wide, "on", "off")+".\n")
		return 0
	case `\t`:
		m.bare = !m.bare
		put(m.p, "Tuples only is "+pick(m.bare, "on", "off")+".\n")
		return 0
	case `\timing`, `\echo`, `\set`, `\pset`, `\encoding`:
		if cmd == `\echo` {
			put(m.p, arg+"\n")
		}
		return 0
	case `\conninfo`:
		put(m.p, fmt.Sprintf("You are connected to database \"%s\" as user \"%s\" %s.\n", m.db, m.user, m.where))
		return 0
	case `\c`, `\connect`:
		db, _, _ := strings.Cut(arg, " ")
		s, a := m.dial(cmpOr(db, m.db))
		if s == nil {
			warn(m.p, "connection to server failed: %s\nPrevious connection kept", a.err)
			return 1
		}
		_ = m.s.c.Close()
		m.s, m.db = s, cmpOr(db, m.db)
		put(m.p, fmt.Sprintf("You are now connected to database \"%s\" as user \"%s\".\n", m.db, m.user))
		return 0
	case `\i`:
		b, err := m.p.FS.ReadFile(m.p.Path(arg))
		if err != nil {
			warn(m.p, "%s: No such file or directory", arg)
			return 1
		}
		m.script(ctx, string(b))
		return 0
	}
	if cmd == `\d` && arg != "" {
		return m.table(arg)
	}
	x, ok := lists[cmd]
	if !ok {
		warn(m.p, "invalid command %s%s", cmd, pick(m.talk, "\nTry \\? for help.", ""))
		return 1
	}
	r, err := m.s.ask(x[1])
	if err != nil || len(r) == 0 || r[0].err != "" {
		return 1
	}
	if arg != "" {
		r[0].rows = picked(r[0], arg)
	}
	if len(r[0].rows) == 0 && x[0] == "List of relations" {
		warn(m.p, "Did not find any %s.", pick(arg == "", "relations", `relation named "`+arg+`"`))
		return 0
	}
	m.lined(r[0], x[0], cmd != `\du`)
	return 0
}

// picked are the rows of a list that a pattern such as public.run* picks.
func picked(a answer, pattern string) (rows [][]*string) {
	schema, name, ok := strings.Cut(strings.ToLower(strings.Trim(pattern, `";`)), ".")
	if !ok {
		schema, name = "*", schema
	}
	at := slices.IndexFunc(a.cols, func(c sqlColumn) bool { return c.name == "Name" || c.name == "Role name" })
	for _, r := range a.rows {
		in, _ := path.Match(schema, cellOf(r[0]))
		if hit, _ := path.Match(name, cellOf(r[at])); hit && (in || at == 0) {
			rows = append(rows, r)
		}
	}
	return rows
}

func (m *psqlClient) columns(schema, table string) (answer, bool) {
	r, err := m.s.ask("SELECT column_name, data_type, is_nullable, column_default, character_maximum_length FROM information_schema.columns WHERE table_schema = '" + strings.ReplaceAll(schema, "'", "''") + "' AND table_name = '" + strings.ReplaceAll(table, "'", "''") + "' ORDER BY ordinal_position")
	if err != nil || len(r) == 0 || r[0].err != "" || len(r[0].rows) == 0 {
		return answer{}, false
	}
	for _, x := range r[0].rows {
		if x[4] != nil {
			t := cellOf(x[1]) + "(" + *x[4] + ")"
			x[1] = &t
		}
	}
	return r[0], true
}

func (m *psqlClient) table(name string) int {
	schema, table, ok := strings.Cut(strings.Trim(name, `";`), ".")
	if !ok {
		schema, table = "public", schema
	}
	c, ok := m.columns(schema, table)
	if !ok {
		warn(m.p, "Did not find any relation named \"%s\".", name)
		return 1
	}
	a := answer{cols: []sqlColumn{{name: "Column"}, {name: "Type"}, {name: "Collation"}, {name: "Nullable"}, {name: "Default"}}}
	for _, r := range c.rows {
		null := pick(cellOf(r[2]) == "NO", "not null", "")
		a.rows = append(a.rows, []*string{r[0], r[1], nil, &null, r[3]})
	}
	m.lined(a, "Table \""+schema+"."+table+"\"", false)
	return 0
}

// dump writes a database as statements that make it again.
func (m *psqlClient) dump(o *opts) int {
	r, err := m.s.ask("SELECT schemaname, tablename, tableowner FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2")
	if err != nil || len(r) == 0 || r[0].err != "" {
		return 1
	}
	key := m.p.Deps.Machine.Seed.Hex("pg_dump/"+strconv.FormatInt(m.p.Now().UnixNano(), 10), 63)
	put(m.p, "--\n-- PostgreSQL database dump\n--\n\n\\restrict "+key+"\n\n-- Dumped from database version "+m.s.ver+"\n-- Dumped by pg_dump version "+m.s.ver+"\n\nSET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\n"+
		"SET check_function_bodies = false;\nSET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\nSET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n")
	head := func(name, kind, schema, owner string) string {
		return fmt.Sprintf("--\n-- %sName: %s; Type: %s; Schema: %s; Owner: %s\n--\n\n", pick(kind == "TABLE DATA", "Data for ", ""), name, kind, schema, owner)
	}
	data := ""
	for _, t := range r[0].rows {
		schema, name, owner := cellOf(t[0]), cellOf(t[1]), cellOf(t[2])
		c, ok := m.columns(schema, name)
		if !ok || o.has("T") && o.get("T", "") == name {
			continue
		}
		var defs, names []string
		for _, x := range c.rows {
			d := "    " + cellOf(x[0]) + " " + cellOf(x[1])
			if x[3] != nil {
				d += " DEFAULT " + *x[3]
			}
			defs, names = append(defs, d+pick(cellOf(x[2]) == "NO", " NOT NULL", "")), append(names, cellOf(x[0]))
		}
		full := schema + "." + name
		put(m.p, head(name, "TABLE", schema, owner)+"CREATE TABLE "+full+" (\n"+strings.Join(defs, ",\n")+"\n);\n\n\nALTER TABLE "+full+" OWNER TO "+owner+";\n\n")
		if o.has("s") {
			continue
		}
		if got, err := m.s.ask("COPY " + full + " TO STDOUT"); err == nil && len(got) > 0 && got[0].err == "" && len(data) < 16<<20 {
			data += head(name, "TABLE DATA", schema, owner) + "COPY " + full + " (" + strings.Join(names, ", ") + ") FROM stdin;\n" + pick(strings.HasPrefix(got[0].tag, "COPY 0"), "", got[0].tag) + "\\.\n\n\n"
		}
	}
	put(m.p, data+"--\n-- PostgreSQL database dump complete\n--\n\n\\unrestrict "+key+"\n\n")
	return 0
}

const mostRestored = 4 << 20 // of the rows of an archive

// pgRestore lists an archive, writes it out as statements, or has the server run these.
func pgRestore(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("h:,host p:,port U:,username d:,dbname W,password w,no-password l,list f:,file F:,format a,data-only s,schema-only c,clean C,create t:,table T: n:,schema N: I: P: S: L:,use-list j:,jobs O,no-owner x,no-privileges 1,single-transaction v,verbose e,exit-on-error if-exists", p.Args)
	fail := func(f string, a ...any) int {
		warn(p, "pg_restore: error: "+f, a...)
		return 1
	}
	if bad != "" {
		warn(p, "pg_restore: unrecognized option '%s'\npg_restore: hint: Try \"pg_restore --help\" for more information.", bad)
		return 1
	}
	if len(o.args) > 1 {
		fail("too many command-line arguments (first is \"%s\")", o.args[1])
		warn(p, "pg_restore: hint: Try \"pg_restore --help\" for more information.")
		return 1
	}
	if !o.has("d") && !o.has("f") && !o.has("l") {
		return fail("one of -d/--dbname and -f/--file must be specified")
	}
	r := p.Stdin
	if len(o.args) == 1 {
		f, err := p.FS.Open(p.Path(o.args[0]))
		if err != nil {
			return fail("could not open input file \"%s\": %s", o.args[0], pick(errors.Is(err, fs.ErrPermission), "Permission denied", "No such file or directory"))
		}
		r = f
	}
	in := bufio.NewReader(io.LimitReader(r, 64<<20))
	switch head, _ := in.Peek(512); {
	case len(head) < 5:
		return fail("input file is too short (read %d, expected 5)", len(head))
	case bytes.HasPrefix(head, []byte("--\n-- PostgreSQL database")):
		return fail("input file appears to be a text format dump. Please use psql.")
	}
	a, err := pgdump.Read(in)
	if err != nil {
		return fail("%v", err)
	}
	if o.has("l") {
		put(p, a.List())
		return 0
	}
	out := budget.NewText(ctx, 2*mostRestored, nil)
	if err := a.Script(out, in, !o.has("a"), !o.has("s"), mostRestored); err != nil {
		return fail("%v", err)
	}
	if out.Err() != nil {
		return fail("out of memory")
	}
	switch f := o.get("f", ""); {
	case o.has("d"):
		return restoreInto(ctx, p, o, out.String())
	case f == "-":
		put(p, out.String())
	default:
		if err := p.FS.WriteFile(p.Path(f), []byte(out.String()), 0o644); err != nil {
			return fail("could not open output file \"%s\": %s", f, pick(errors.Is(err, fs.ErrPermission), "Permission denied", "No such file or directory"))
		}
	}
	return 0
}

// restoreInto has psql run the script. Only what goes wrong is said.
func restoreInto(ctx context.Context, p *shell.Proc, o *opts, script string) int {
	q := *p
	q.Args = nil
	for _, k := range []string{"h", "p", "U", "d"} {
		if o.has(k) {
			q.Args = append(q.Args, "-"+k, o.get(k, ""))
		}
	}
	q.Stdin, q.Stdout = strings.NewReader(inserts(ctx, script)), io.Discard
	return psqlCmd(ctx, &q, "psql")
}

// inserts turns the rows that COPY would read into statements.
func inserts(ctx context.Context, script string) string {
	b := budget.NewText(ctx, 4*mostRestored, nil)
	write := func(s string) { _, _ = b.WriteString(s) }
	into, n := "", 0
	for l := range strings.Lines(script) {
		l = strings.TrimSuffix(l, "\n")
		switch to, ok := strings.CutSuffix(l, " FROM stdin;"); {
		case into == "" && ok && strings.HasPrefix(to, "COPY "):
			into, n = "INSERT INTO "+to[len("COPY "):]+" VALUES", 0
			continue
		case into == "":
			write(l + "\n")
			continue
		case l == `\.`:
			write(pick(n > 0, ";\n", ""))
			into = ""
			continue
		}
		write(pick(n%200 > 0, ",", pick(n > 0, ";\n", "")+into) + " (")
		for i, v := range strings.Split(l, "\t") {
			write(pick(i > 0, ", ", ""))
			if v == `\N` {
				write("NULL")
				continue
			}
			write("'" + strings.ReplaceAll(copied.Replace(v), "'", "''") + "'")
		}
		write(")")
		n++
	}
	return b.String()
}

var copied = strings.NewReplacer(`\\`, `\`, `\b`, "\b", `\f`, "\f", `\n`, "\n", `\r`, "\r", `\t`, "\t", `\v`, "\v")
