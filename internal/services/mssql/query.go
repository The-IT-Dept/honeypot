package mssql

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	maxCols = 64
	build   = "16.0.1000.6"
)

// global is a value that is asked for without brackets.
func (x *conn) global(name string) (value, bool) {
	m := x.d.Machine
	switch name {
	case "@@version":
		return "Microsoft SQL Server 2022 (RTM) - " + build + " (X64) \n\tOct  8 2022 05:58:25 \n\tCopyright (C) 2022 Microsoft Corporation\n\tStandard Edition (64-bit) on Windows Server 2025 Datacenter 10.0 <X64> (Build " + fmt.Sprint(winshell.BuildNum) + ": )\n", true
	case "@@servername":
		return m.WinHostname, true
	case "@@servicename":
		return "MSSQLSERVER", true
	case "@@spid":
		return int64(x.spid()), true
	case "@@rowcount":
		return x.rowcount, true
	case "@@error":
		return x.err, true
	case "@@language":
		return "us_english", true
	case "@@trancount", "@@options", "@@fetch_status", "@@identity", "@@procid", "@@nestlevel":
		return int64(0), true
	case "@@max_connections":
		return int64(32767), true
	case "@@microsoftversion":
		return int64(0x100003e8), true
	case "system_user", "suser_sname", "suser_name", "original_login":
		return x.user, true
	case "current_user", "user", "session_user", "user_name":
		return "dbo", true
	case "current_timestamp", "getdate", "sysdatetime":
		return time.Now().UTC(), true
	case "getutcdate", "sysutcdatetime":
		return time.Now().UTC(), true
	case "db_name":
		return x.db, true
	case "host_name":
		return m.WinHostname, true
	case "app_name":
		return "Core Microsoft SqlClient Data Provider", true
	case "sysdatetimeoffset":
		return time.Now().UTC().Format("2006-01-02 15:04:05.0000000 +00:00"), true
	case "default_domain":
		return m.WinDomain, true
	case "null":
		return nil, true
	}
	return x.about(name)
}

// function is a value asked for with brackets, the first of which has been read.
func (p *parser) function(name string) value {
	if name == "count" {
		p.close()
		return int64(1)
	}
	if strings.HasPrefix(name, "date") && slices.Contains([]string{"datepart", "datename", "dateadd", "datediff", "datediff_big"}, name) {
		return p.ofDate(name)
	}
	var args []value
	if name == "convert" || name == "try_convert" { // the type comes first
		p.kind()
		p.take(",")
	}
	for !p.peek().is(")") && p.i < len(p.t) && len(args) < 32 {
		args = append(args, p.expr())
		if p.take("as") { // CAST(x AS type)
			p.kind()
		}
		if !p.take(",") {
			break
		}
	}
	p.close()
	arg := func(i int) value {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	switch name {
	case "db_name":
		if n, ok := number(arg(0)); ok {
			p.in.mu.Lock()
			defer p.in.mu.Unlock()
			if n < 1 || int(n) > len(p.in.dbs) {
				return nil
			}
			return p.in.dbs[n-1]
		}
	case "db_id":
		p.in.mu.Lock()
		defer p.in.mu.Unlock()
		return int64(1 + max(0, slices.Index(p.in.dbs, p.db)))
	case "serverproperty":
		return p.property(strings.ToLower(text(arg(0))))
	case "connectionproperty":
		return map[string]value{"net_transport": "TCP", "auth_scheme": "SQL", "local_net_address": p.d.Machine.WinIP.String(), "local_tcp_port": int64(1433), "client_net_address": p.c.Sess.Src.Addr().String()}[strings.ToLower(text(arg(0)))]
	case "is_srvrolemember", "is_member", "is_rolemember", "has_dbaccess", "has_perms_by_name":
		return int64(1)
	case "cast", "convert", "try_cast", "try_convert", "ltrim", "rtrim", "trim":
		return arg(0)
	case "isnull", "coalesce":
		for _, a := range args {
			if a != nil {
				return a
			}
		}
		return nil
	case "space", "replicate":
		s, n := " ", arg(0)
		if name == "replicate" {
			s, n = text(arg(0)), arg(1)
		}
		c, ok := number(n)
		if !ok || c < 0 {
			return nil
		}
		return strings.Repeat(s, int(min(c, int64(8000/max(1, len(s))))))
	case "loginproperty":
		if !p.in.has(text(arg(0))) {
			return nil
		}
		return map[string]value{"badpasswordcount": int64(0), "isexpired": int64(0), "islocked": int64(0), "ismustchange": int64(0), "defaultdatabase": "master", "defaultlanguage": "us_english", "passwordhashalgorithm": int64(2),
			"passwordlastsettime": installedSQL(p.d.Machine), "lockouttime": epoch, "badpasswordtime": epoch, "historylength": int64(0)}[strings.ToLower(text(arg(1)))]
	case "suser_sname", "suser_name":
		if b, ok := arg(0).([]byte); ok {
			if len(b) == 1 && b[0] == 1 {
				return "sa"
			}
			return nil
		}
	case "char", "nchar":
		if n, ok := number(arg(0)); ok && n >= 0 && n < 0x10000 {
			return string(rune(n))
		}
		return nil
	case "upper":
		return strings.ToUpper(text(arg(0)))
	case "lower":
		return strings.ToLower(text(arg(0)))
	case "len", "datalength":
		return int64(len([]rune(text(arg(0)))))
	case "ascii", "unicode":
		for _, r := range text(arg(0)) {
			return int64(r)
		}
		return nil
	case "concat":
		var v value = ""
		for _, a := range args {
			v = p.add(v, text(a))
		}
		return v
	case "replace":
		s, old, now := text(arg(0)), text(arg(1)), text(arg(2))
		if old == "" || len(s)+strings.Count(s, old)*len(now) > maxString {
			return s
		}
		return strings.ReplaceAll(s, old, now)
	case "substring", "left":
		r := []rune(text(arg(0)))
		from, _ := number(arg(1))
		n, _ := number(arg(2))
		if name == "left" {
			from, n = 1, from
		}
		from = max(0, min(from-1, int64(len(r))))
		return string(r[from:][:max(0, min(n, int64(len(r))-from))])
	case "object_id":
		parts := strings.Split(strings.NewReplacer("[", "", "]", "").Replace(text(arg(0))), ".")
		n := last(parts)
		if p.own(parts) == nil && !slices.ContainsFunc([]string{"xp_cmdshell", "xp_dirtree", "sp_OACreate"}, func(s string) bool { return strings.EqualFold(s, n) }) {
			return nil
		}
		return p.objectID(n)
	case "year", "month", "day":
		if t, ok := date(arg(0)); ok {
			return map[string]int64{"year": int64(t.Year()), "month": int64(t.Month()), "day": int64(t.Day())}[name]
		}
		return nil
	case "newid":
		return strings.ToUpper(p.d.Machine.Seed.UUID("mssql/newid/" + p.c.Sess.ID + fmt.Sprint(p.steps)))
	}
	if v, ok := p.global(name); ok {
		return v
	}
	p.bad(195, "'"+clip(name, 128)+"' is not a recognized built-in function name.")
	return nil
}

// close passes everything to the bracket that ends the arguments.
func (p *parser) close() {
	for deep := 0; p.i < len(p.t); {
		switch t := p.next(); {
		case t.is("("):
			deep++
		case t.is(")"):
			if deep--; deep < 0 {
				return
			}
		}
	}
}

// kind passes the name of a type.
func (p *parser) kind() {
	p.name()
	if p.take("(") {
		p.close()
	}
}

func (p *parser) property(name string) value {
	m := p.d.Machine
	switch name {
	case "productversion":
		return build
	case "productlevel":
		return "RTM"
	case "productmajorversion":
		return "16"
	case "edition":
		return "Standard Edition (64-bit)"
	case "engineedition":
		return int64(2)
	case "machinename", "servername", "computernamephysicalnetbios":
		return m.WinHostname
	case "collation":
		return "SQL_Latin1_General_CP1_CI_AS"
	case "isclustered", "isintegratedsecurityonly", "ishadrenabled", "issingleuser":
		return int64(0)
	case "processid":
		return int64(p.d.Machine.Seed.Int("mssql/pid", 3000)*4 + 2000)
	case "instancedefaultdatapath", "instancedefaultlogpath":
		return dataPath
	}
	return nil
}

const dataPath = `C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\DATA\`

// query reads a SELECT after its first word and works it out. The result is nil when it only sets variables; ok is
// false when it failed, which the client has been told.
func (p *parser) query() (r *table, ok bool) {
	limit := int64(1000)
	for {
		if p.take("distinct") || p.take("all") {
			continue
		}
		if p.take("top") {
			open := p.take("(")
			if n, ok := number(p.term()); ok {
				limit = max(0, min(n, limit))
			}
			if open {
				p.take(")")
			}
			continue
		}
		break
	}
	// The table has to be known before the list can be worked out, so find it first.
	start := p.i
	from := p.find("from")
	var into []string
	if n := p.find("into"); n >= 0 {
		p.i = n + 1
		into, p.i = p.name(), start
	}
	var t *table
	if from >= 0 {
		p.i = from + 1
		if t = p.table(); t == nil {
			return nil, false
		}
		limit = min(limit, int64(len(t.rows)))
	} else {
		t = &table{rows: [][]value{nil}}
	}
	after := p.i
	p.i = start
	out := table{}
	assigns, counted := false, false
	outer, at := p.from, p.row
	defer func() { p.from, p.row = outer, at }()
	p.from = t
	for rows := 0; ; rows++ {
		p.i, p.row = start, rows
		var row []value
		have := rows < len(t.rows) && int64(rows) < limit
		if !have && rows > 0 {
			break
		}
		for len(row) < maxCols {
			if p.i >= len(p.t) || from >= 0 && p.i >= from || p.peek().is(";") || p.peek().is(")") || p.atStart() && !p.peek().is("left") {
				break
			}
			var vals []value
			var names []string
			switch a, b := p.at(0), p.at(1); {
			case a.is("*") || b.is(".") && p.at(2).is("*"):
				if p.i++; !a.is("*") {
					p.i += 2
				}
				names = t.cols
				if have {
					vals = t.rows[rows]
				}
			case a.kind == word && strings.HasPrefix(a.text, "@") && b.is("="):
				p.i += 2
				v := p.expr()
				if have {
					p.assign(a.text, v)
				}
				assigns = true
			case (a.kind == word || a.kind == quoted) && b.is("="): // name = value
				p.i += 2
				names, vals = []string{a.text}, []value{p.expr()}
			default:
				name, began := "", p.i
				if a.is("count") && b.is("(") {
					p.i += 2
					p.close()
					counted, vals = true, []value{int64(len(t.rows))}
				} else {
					vals = []value{p.expr()}
				}
				if c := t.index(p, began); c >= 0 && p.nameEnds(began) == p.i {
					name = t.cols[c] // a column alone keeps its name
				}
				p.take("as")
				if n := p.peek(); n.kind == quoted || n.kind == str || n.kind == word && !p.atStart() && p.i != from && !n.is("union") && !n.is("order") && !n.is("where") && !n.is("into") && !n.is("for") {
					name = n.text
					p.i++
				}
				names = []string{name}
			}
			if rows == 0 {
				out.cols = append(out.cols, names...)
			}
			if vals == nil {
				vals = make([]value, len(names))
			}
			row = append(row, vals...)
			if !p.take(",") {
				break
			}
		}
		if have && len(row) > 0 && len(row) == len(out.cols) {
			out.rows = append(out.rows, row)
		}
		if counted || from < 0 {
			if counted && len(out.rows) == 0 && len(row) == len(out.cols) {
				out.rows = [][]value{row}
			}
			break
		}
	}
	if from >= 0 {
		p.i = after
	}
	// ORDER BY, FOR XML and the like change nothing here. A bracket belongs to whoever opened it.
	p.rest()
	if len(out.cols) == 0 {
		if !assigns {
			p.syntax(p.peek())
			return nil, false
		}
		return nil, true
	}
	if p.take("union") {
		p.take("all")
		if p.take("select") {
			more, ok := p.query()
			if !ok || more == nil {
				return nil, false
			}
			for _, r := range more.rows {
				if len(r) == len(out.cols) {
					out.rows = append(out.rows, r)
				}
			}
		}
	}
	p.step(len(out.rows))
	if len(into) == 0 {
		return &out, true
	}
	mine := &made{table: table{cols: out.cols}, count: -1}
	mark, was := len(p.out), p.last
	p.keepTable(into, mine)
	if p.own(into) != mine {
		return nil, false // the client was told
	}
	p.out, p.last = p.out[:mark], was
	if !p.put(into, mine, nil, out.rows) {
		return nil, false
	}
	p.done(doneCount, 0xc1, len(out.rows))
	return nil, true
}

// rest passes what is left of a SELECT.
func (p *parser) rest() {
	for deep := 0; p.i < len(p.t); p.i++ {
		t := p.peek()
		switch {
		case t.is("("):
			deep++
		case t.is(")"):
			if deep--; deep < 0 {
				return
			}
		case deep == 0 && (t.is(";") || t.is("union") || p.atStart() && !t.is("with")):
			return
		}
	}
}

// find looks for a word of this SELECT, outside brackets, and returns where it is or -1.
func (p *parser) find(w string) int {
	deep := 0
	for i := p.i; i < len(p.t); i++ {
		t := p.t[i]
		switch {
		case t.is("("):
			deep++
		case t.is(")"):
			if deep--; deep < 0 {
				return -1
			}
		case deep == 0 && t.is(w):
			return i
		case deep == 0 && (t.is(";") || t.is("union") || t.kind == word && starts[strings.ToLower(t.text)]):
			return -1
		}
	}
	return -1
}

// nameEnds is where the name that starts at a token is over.
func (p *parser) nameEnds(i int) int {
	at := p.i
	p.i = i
	p.name()
	i, p.i = p.i, at
	return i
}

// index is the column that the name at a token means, or -1.
func (t *table) index(p *parser, i int) int {
	n := token{}
	for i < len(p.t) && (p.t[i].kind == word || p.t[i].kind == quoted) {
		n = p.t[i]
		if i+1 >= len(p.t) || !p.t[i+1].is(".") {
			break
		}
		i += 2
	}
	if n.text == "" || i+1 < len(p.t) && p.t[i+1].is("(") {
		return -1
	}
	return slices.IndexFunc(t.cols, func(c string) bool { return strings.EqualFold(c, n.text) })
}

// table reads a FROM and its WHERE.
func (p *parser) table() *table {
	if p.take("(") { // a derived table
		if !p.take("select") {
			p.syntax(p.peek())
			return nil
		}
		r, ok := p.query()
		p.take(")")
		if !ok || r == nil {
			return nil
		}
		p.alias()
		return p.where(r)
	}
	name := p.name()
	if fn := strings.ToLower(last(name)); (fn == "openrowset" || fn == "openquery" || fn == "opendatasource") && p.take("(") {
		t := p.remote(fn)
		if t == nil {
			p.skip()
			return nil
		}
		p.alias()
		return p.where(t)
	}
	var t *table
	if m := p.own(name); m != nil {
		t = p.rowsOf(m)
	} else {
		t = p.tableNamed(name)
	}
	if t == nil {
		p.fail(208, 1, 16, "Invalid object name '"+clip(strings.Join(name, "."), 256)+"'.")
		p.skip()
		return nil
	}
	if p.take("(") {
		p.close()
	}
	p.alias()
	return p.where(t)
}

func (p *parser) alias() {
	p.take("as")
	if t := p.peek(); t.kind == quoted || t.kind == word && !p.atStart() && !t.is("where") && !t.is("order") && !t.is("inner") && !t.is("left") && !t.is("join") && !t.is("for") && !t.is("union") && !t.is("group") {
		p.i++
	}
	if p.peek().is("with") && p.at(1).is("(") { // WITH (NOLOCK)
		p.i += 2
		p.close()
	}
	// What is joined adds nothing: the tables here have the columns of those they are joined with.
	if isOne(p.peek(), "join", "inner", "left", "right", "full", "cross", "outer", ",") {
		for deep := 0; p.i < len(p.t); p.i++ {
			t := p.peek()
			if t.is("(") {
				deep++
			} else if t.is(")") {
				if deep--; deep < 0 {
					return
				}
			} else if deep == 0 && (isOne(t, ";", "where", "order", "group", "union", "for") || p.atStart()) {
				return
			}
		}
	}
}

// where keeps the rows that match conditions joined by AND, as far as they are understood.
func (p *parser) where(t *table) *table {
	if !p.take("where") {
		return t
	}
	for {
		c := t.index(p, p.i)
		if c < 0 {
			return t
		}
		p.name()
		not := p.take("not")
		var want []value
		op := p.next()
		switch {
		case op.is("in") && p.take("("):
			for !p.peek().is(")") && p.i < len(p.t) && len(want) < 1000 {
				if p.take("select") {
					p.close()
					return t
				}
				want = append(want, p.expr())
				if !p.take(",") {
					break
				}
			}
			p.take(")")
			op.text = "="
		case op.is("like"):
			want = []value{strings.NewReplacer("%", "*", "_", "?").Replace(text(p.expr()))}
		case op.kind == punct && strings.Contains("= <> != < > <= >=", op.text):
			want = []value{p.expr()}
		default:
			return t
		}
		p.step(1 + len(t.rows)*len(want)/16)
		kept := &table{cols: t.cols, wide: t.wide}
		for _, r := range t.rows {
			yes := slices.ContainsFunc(want, func(w value) bool {
				if op.is("like") {
					return winshell.Match(text(w), text(r[c]))
				}
				return compare(r[c], op.text, w)
			})
			if yes != not {
				kept.rows = append(kept.rows, r)
			}
		}
		if t = kept; !p.take("and") {
			return t
		}
	}
}

// tableNamed is one of the server's own, or of the database it serves.
func (p *parser) tableNamed(name []string) *table {
	x := p.conn
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	made := installedSQL(x.d.Machine)
	switch n := strings.ToLower(last(name)); n {
	case "databases", "sysdatabases":
		id := "database_id"
		if n == "sysdatabases" {
			id = "dbid"
		}
		t := &table{cols: []string{"name", id, "create_date", "state_desc", "recovery_model_desc", "is_trustworthy_on", "filename", "owner_sid"}}
		for i, d := range x.in.dbs {
			at := made
			if i < 4 && i != 1 {
				at = epoch
			}
			t.rows = append(t.rows, []value{d, int64(i + 1), at, "ONLINE", "FULL", int64(0), dataPath + d + ".mdf", []byte{1}})
		}
		return t
	case "configurations":
		t := &table{cols: []string{"configuration_id", "name", "value", "minimum", "maximum", "value_in_use", "description", "is_dynamic", "is_advanced"}}
		for i, s := range settings {
			v := x.in.setting(s)
			t.rows = append(t.rows, []value{int64(16384 + i), s.name, v, s.low, s.high, v, s.name, int64(1), int64(1)})
		}
		return t
	case "sql_logins", "syslogins", "server_principals", "sysxlogins":
		return x.logins(n)
	case "database_principals", "sysusers":
		t := &table{cols: []string{"name", "principal_id", "type", "type_desc", "default_schema_name", "create_date", "authentication_type_desc", "uid"}}
		for i, u := range []string{"public", "dbo", "guest", "INFORMATION_SCHEMA", "sys"} {
			t.rows = append(t.rows, []value{u, int64(i), "S", "SQL_USER", "dbo", epoch, "INSTANCE", int64(i)})
		}
		t.rows[0][2], t.rows[0][3] = "R", "DATABASE_ROLE"
		return t
	case "server_permissions", "database_permissions":
		return x.permissions(n == "database_permissions")
	case "server_role_members":
		t := &table{cols: []string{"role_principal_id", "member_principal_id"}}
		for i, l := range x.in.logins {
			if _, ok := x.in.since[strings.ToLower(l)]; ok || l == "sa" {
				t.rows = append(t.rows, []value{int64(3), int64(1 + i + min(i, 1)*256)})
			}
		}
		return t
	case "dm_exec_sessions", "sysprocesses", "dm_exec_connections":
		return &table{cols: []string{"session_id", "spid", "login_name", "loginame", "host_name", "hostname", "program_name", "status", "client_net_address"}, rows: [][]value{
			{int64(x.spid()), int64(x.spid()), x.user, x.user, "", "", "", "running", x.c.Sess.Src.Addr().String()},
			{int64(91), int64(91), "render_app", "render_app", x.d.Machine.WinHostname, x.d.Machine.WinHostname, "render-worker", "sleeping", "127.0.0.1"}}}
	case "dm_os_host_info":
		return &table{cols: []string{"host_platform", "host_distribution", "host_release", "host_service_pack_level", "host_sku"}, rows: [][]value{{"Windows", "Windows Server 2025 Datacenter", "10.0", "", int64(8)}}}
	case "servers", "sysservers":
		t := &table{cols: []string{"server_id", "name", "product", "provider", "data_source", "is_linked", "is_rpc_out_enabled", "is_data_access_enabled", "srvid", "srvname", "srvproduct", "providername", "datasource", "isremote", "rpcout", "dataaccess", "srvnetname"}}
		for i, l := range append([]string{x.d.Machine.WinHostname}, x.in.links...) {
			linked := int64(min(i, 1))
			t.rows = append(t.rows, []value{int64(i), l, "SQL Server", "SQLNCLI", l, linked, int64(1), linked, int64(i), l, "SQL Server", "SQLOLEDB", l, 1 - linked, int64(1), linked, l})
		}
		return t
	case "assemblies", "linked_logins", "sysjobs", "sysjobsteps", "procedures", "triggers", "credentials", "backupset":
		t := &table{cols: []string{"name", "assembly_id", "server_id", "srvname", "job_id", "is_linked"}}
		return t
	case "tables", "sysobjects", "objects", "all_objects", "columns", "syscolumns":
		return x.listed(n, len(name) > 2 && strings.EqualFold(name[0], "RenderQueue") || x.db == "RenderQueue")
	case "jobs", "users", "workers":
		if x.db == "RenderQueue" || len(name) > 1 && strings.EqualFold(name[0], "RenderQueue") {
			return x.rows(n, made)
		}
	}
	return nil
}

func (x *conn) objectID(name string) int64 {
	return int64(100_000_000 + x.d.Machine.Seed.Int("mssql/object/"+strings.ToLower(name), 1_900_000_000))
}

// listed are the lists of the tables and procedures of a database, or of the columns, under all the names there are
// for them. in.mu is held.
func (x *conn) listed(n string, app bool) *table {
	columns := strings.HasSuffix(n, "columns")
	t := &table{cols: []string{"TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "name", "xtype", "type", "type_desc", "object_id", "id", "schema_id", "create_date", "crdate", "modify_date", "is_ms_shipped"}}
	if columns {
		t.cols = []string{"TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "ORDINAL_POSITION", "DATA_TYPE", "name", "object_id", "id", "column_id", "colid"}
	}
	add := func(db, name string, since time.Time, of *table, types []string) {
		id := x.objectID(name)
		if !columns {
			t.rows = append(t.rows, []value{db, "dbo", name, "BASE TABLE", name, "U ", "U ", "USER_TABLE", id, id, int64(1), since, since, since, int64(0)})
			return
		}
		for i, c := range of.cols {
			kind := ""
			if i < len(types) {
				kind = types[i]
			} else if len(of.rows) > 0 {
				switch of.rows[0][i].(type) {
				case int64:
					kind = "int"
				case time.Time:
					kind = "datetime"
				default:
					kind = "nvarchar"
				}
			}
			t.rows = append(t.rows, []value{db, "dbo", name, c, int64(i + 1), kind, c, id, id, int64(i + 1), int64(i + 1)})
		}
	}
	since := installedSQL(x.d.Machine)
	if app {
		for _, n := range []string{"jobs", "users", "workers"} {
			add("RenderQueue", n, since, x.rows(n, since), nil)
		}
	}
	db := strings.ToLower(x.db)
	if app {
		db = "renderqueue"
	}
	for _, k := range slices.Sorted(maps.Keys(x.in.tables)) {
		if m := x.in.tables[k]; strings.HasPrefix(k, db+".") {
			add(x.db, m.name, m.since, &m.table, m.types)
		}
	}
	if strings.HasSuffix(n, "objects") {
		for _, n := range []string{"xp_cmdshell", "xp_dirtree", "sp_OACreate"} {
			id := x.objectID(n)
			t.rows = append(t.rows, []value{"master", "sys", n, "", n, "X ", "X ", "EXTENDED_STORED_PROCEDURE", id, id, int64(4), epoch, epoch, epoch, int64(1)})
		}
	}
	return t
}

// epoch is the day of all that came with the server, in every copy of it.
var epoch = time.Date(2003, 4, 8, 9, 10, 35, 0, time.UTC)

// installedSQL is when somebody put SQL Server on the machine, a day or two after Windows.
func installedSQL(m *identity.Machine) time.Time {
	return winshell.Installed(m).Add(time.Duration(20+m.Seed.Int("mssql/installed", 30)) * time.Hour).Truncate(time.Second)
}

// rows are what the application on this machine keeps.
func (x *conn) rows(name string, made time.Time) *table {
	s := x.d.Machine.Seed
	people := []string{"alex", "jordan", "maria", "sam", "wei"}
	switch name {
	case "users":
		t := &table{cols: []string{"id", "name", "email", "role", "password_hash", "created_at"}}
		for i, p := range people {
			role := "artist"
			if i == 0 {
				role = "admin"
			}
			t.rows = append(t.rows, []value{int64(i + 1), p, p + "@" + winshell.Domain(x.d.Machine), role, "pbkdf2_sha256$600000$" + s.Hex("mssql/us/"+p, 16) + "$" + s.Hex("mssql/uh/"+p, 64), made.Add(time.Duration(i*31) * time.Hour)})
		}
		return t
	case "workers":
		t := &table{cols: []string{"id", "host", "gpu", "status", "last_seen"}}
		for i := range winshell.GPUs(x.d.Machine) {
			t.rows = append(t.rows, []value{int64(i + 1), x.d.Machine.WinHostname, winshell.GPUName, "idle", time.Now().UTC().Add(-time.Duration(i+3) * time.Second)})
		}
		return t
	}
	t := &table{cols: []string{"id", "project", "submitted_by", "frames", "status", "submitted_at"}}
	for i := range 40 {
		k := fmt.Sprint("mssql/job/", i)
		t.rows = append(t.rows, []value{int64(1200 + i), s.Pick(k+"p", "atrium_flythrough", "harbour_v3", "product_turntable", "stadium_night"), s.Pick(k+"u", people...), int64(24 * (2 + s.Int(k+"f", 50))),
			s.Pick(k+"s", "done", "done", "done", "failed"), made.Add(time.Duration(i*41) * time.Hour)})
	}
	return t
}
