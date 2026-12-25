package mssql

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	maxRows  = 10_000   // of one source's table
	maxHeld  = 1 << 20  // bytes in all of a source's tables
	maxInput = 64 << 10 // of a file that is read as rows
)

// made is a table that a client created.
type made struct {
	table
	count int   // the column that counts by itself, or -1
	next  int64 // its next number
	name  string
	since time.Time
	types []string // of its columns
	keys  []key
}

// charge takes n bytes for a source's tables. When the memory is wanted elsewhere, they are gone.
func (i *instance) charge(d svc.Deps, src netip.Addr, n int) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.held+n > maxHeld {
		return budget.ErrSpent
	}
	if i.hold == nil {
		ctx, h := d.Budget.Open(context.Background(), src)
		i.hold = h
		context.AfterFunc(ctx, func() {
			i.mu.Lock()
			defer i.mu.Unlock()
			if i.hold == h {
				i.tables, i.held, i.hold = map[string]*made{}, 0, nil
			}
			h.Close()
		})
	}
	if err := i.hold.Charge(int64(n)); err != nil {
		return err //nolint:wrapcheck // it is only looked at for being there
	}
	i.held += n
	return nil
}

// drop forgets a table, or all but the shape of it.
func (i *instance) drop(key string, shape bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	t := i.tables[key]
	if t == nil {
		return
	}
	n := 0
	for _, r := range t.rows {
		n += sizeOf(r)
	}
	i.held -= n
	i.hold.Release(int64(n))
	if !shape {
		delete(i.tables, key)
		return
	}
	t.rows, t.next = nil, 1
}

func sizeOf(row []value) int {
	n := 64
	for _, v := range row {
		n += 16
		switch v := v.(type) {
		case string:
			n += len(v)
		case []byte:
			n += len(v)
		}
	}
	return n
}

// key is the name under which a table is kept: temporary ones belong to no database.
func (x *conn) key(name []string) string {
	n := strings.ToLower(last(name))
	db := strings.ToLower(x.db)
	if len(name) > 2 {
		db = strings.ToLower(name[len(name)-3])
	}
	if strings.HasPrefix(n, "#") {
		db = "tempdb"
	}
	return db + "." + n
}

// rowsOf is a table as it is now, which nothing done to it later changes.
func (x *conn) rowsOf(m *made) *table {
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	t := m.table
	return &t
}

// own is a client's table, or nil.
func (x *conn) own(name []string) *made {
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	return x.in.tables[x.key(name)]
}

// createTable reads the columns after CREATE TABLE name.
func (p *parser) createTable(name []string) {
	t := &made{count: -1, next: 1}
	if !p.take("(") {
		p.syntax(p.peek())
		return
	}
	for p.i < len(p.t) && !p.take(")") {
		p.step(1)
		if isOne(p.peek(), "constraint", "primary", "unique", "foreign", "check", "index") {
			p.definition(t, -1)
			continue
		}
		at := len(t.cols)
		col, kind := p.next(), p.peek()
		if at < maxCols {
			t.cols, t.types = append(t.cols, clip(col.text, 128)), append(t.types, strings.ToLower(clip(kind.text, 128)))
		}
		p.definition(t, min(at, maxCols-1))
	}
	p.skip()
	for i, k := range t.keys {
		t.keys[i] = p.named(k, last(name))
	}
	p.keepTable(name, t)
}

func isOne(t token, words ...string) bool { return slices.ContainsFunc(words, t.is) }

// definition reads the rest of a column, or of a rule for the table if col is -1, with its comma.
func (p *parser) definition(t *made, col int) {
	name := ""
	for p.i < len(p.t) && !p.peek().is(")") && !p.take(",") {
		switch w := p.next(); {
		case w.is("constraint"):
			name = clip(p.next().text, 128)
		case w.is("identity") && col >= 0:
			t.count = col
		case w.is("primary"), w.is("unique"):
			k := key{name: name, primary: w.is("primary")}
			p.take("key")
			if !p.take("clustered") {
				p.take("nonclustered")
			}
			if k.columns = p.columnList(); k.columns == nil && col >= 0 {
				k.columns = []string{t.cols[col]}
			}
			if len(k.columns) > 0 && len(t.keys) < maxCols {
				t.keys = append(t.keys, k)
			}
		case w.is("("):
			p.close()
		}
	}
}

func (p *parser) keepTable(name []string, t *made) {
	key := p.key(name)
	t.name, t.since = clip(last(name), 128), time.Now().UTC().Truncate(time.Millisecond)
	p.in.mu.Lock()
	_, had := p.in.tables[key]
	full := len(p.in.tables) >= maxKept
	if !had && !full {
		p.in.tables[key] = t
	}
	p.in.mu.Unlock()
	if had {
		p.fail(2714, 6, 16, "There is already an object named '"+clip(last(name), 128)+"' in the database.")
		return
	}
	p.done(0, 0, 0)
}

// put adds rows to a table, whose values belong to the columns cols, or to all but the counting one if there are none.
func (p *parser) put(name []string, t *made, cols []string, rows [][]value) bool {
	var at []int
	for i, c := range t.cols {
		if len(cols) == 0 && i != t.count {
			at = append(at, i)
		} else if slices.ContainsFunc(cols, func(n string) bool { return strings.EqualFold(n, c) }) {
			at = append(at, i)
		}
	}
	if len(cols) > 0 { // in the order they were given
		at = at[:0]
		for _, n := range cols {
			i := slices.IndexFunc(t.cols, func(c string) bool { return strings.EqualFold(c, n) })
			if i < 0 {
				p.fail(207, 1, 16, "Invalid column name '"+clip(n, 128)+"'.")
				return false
			}
			at = append(at, i)
		}
	}
	more := make([][]value, 0, len(rows))
	for _, r := range rows {
		p.step(1)
		if len(r) != len(at) {
			p.fail(213, 1, 16, "Column name or number of supplied values does not match table definition.")
			return false
		}
		row := make([]value, len(t.cols))
		for i, v := range r {
			row[at[i]] = v
		}
		p.in.mu.Lock()
		if t.count >= 0 && row[t.count] == nil {
			row[t.count] = t.next
			t.next++
		}
		p.in.mu.Unlock()
		more = append(more, row)
	}
	if p.twice(name, t, p.rowsOf(t).rows, more) {
		return false
	}
	for _, row := range more {
		p.in.mu.Lock()
		n := len(t.rows)
		p.in.mu.Unlock()
		if n >= maxRows || p.in.charge(p.d, p.c.Sess.Src.Addr(), sizeOf(row)) != nil {
			p.fail(1105, 2, 17, "Could not allocate space for object 'dbo."+clip(last(name), 128)+"' in database '"+p.db+"' because the 'PRIMARY' filegroup is full. Create disk space by deleting unneeded files, dropping objects in the filegroup, adding additional files to the filegroup, or setting autogrowth on for existing files in the filegroup.")
			return false
		}
		p.in.mu.Lock()
		t.rows = append(t.rows, row)
		p.in.mu.Unlock()
	}
	return true
}

// insert is INSERT, after its first word.
func (p *parser) insert() {
	p.take("into")
	name := p.name()
	t := p.own(name)
	if t == nil && p.tableNamed(name) == nil {
		at := p.i
		p.skip("with")
		p.keepNumbers(last(name), at)
		p.fail(208, 1, 16, "Invalid object name '"+clip(strings.Join(name, "."), 256)+"'.")
		return
	}
	var cols []string
	if p.peek().is("(") && !p.at(1).is("select") {
		for p.i++; p.i < len(p.t) && !p.take(")"); p.take(",") {
			cols = append(cols, p.next().text)
		}
	}
	if p.peek().is("with") && p.at(1).is("(") {
		p.i += 2
		p.close()
	}
	var rows [][]value
	switch {
	case p.take("default"):
		p.take("values")
		cols, rows = nil, [][]value{nil}
		if t != nil {
			rows[0] = make([]value, len(t.cols)-min(1, t.count+1))
		}
	case p.take("values"):
		for p.take("(") {
			var row []value
			for p.i < len(p.t) && !p.take(")") && len(row) < maxCols {
				at := p.i
				if row = append(row, p.expr()); !p.take(",") && !p.peek().is(")") || p.i == at {
					p.syntax(p.peek())
					return
				}
			}
			if rows = append(rows, row); !p.take(",") {
				break
			}
		}
	case p.peek().is("exec"), p.peek().is("execute"):
		p.i++
		was := p.caught
		got := &table{}
		p.caught = got
		func() {
			defer func() { p.caught = was }()
			p.exec()
		}()
		rows = got.rows
	default:
		open := p.take("(")
		if !p.take("select") {
			p.syntax(p.peek())
			return
		}
		r, ok := p.query()
		if !ok || r == nil {
			return
		}
		if rows = r.rows; open {
			p.take(")")
		}
	}
	for _, r := range rows { // a program put in a table is on its way to a file
		for _, v := range r {
			if b, ok := v.([]byte); ok && len(b) > 512 {
				p.keep(last(name), "table", b)
			}
		}
	}
	if t == nil || p.put(name, t, cols, rows) {
		p.done(doneCount, 0xc3, len(rows))
	}
}

// keepNumbers keeps the programs in a statement that was passed without running it, from the token at from on.
func (p *parser) keepNumbers(name string, from int) {
	for _, t := range p.t[from:min(p.i, len(p.t))] {
		if t.kind == hexa && len(t.text) > 1024 {
			if b, err := hex.DecodeString(t.text); err == nil {
				p.keep(name, "table", b)
			}
		}
	}
}

// update is UPDATE and DELETE on a client's own table. It reports whether it was one.
func (p *parser) update(verb string) bool {
	at := p.i
	p.take("from")
	name := p.name()
	t := p.own(name)
	if t == nil {
		p.i = at
		return false
	}
	now := p.rowsOf(t)
	type change struct{ col, at int }
	var set []change
	if verb == "update" && p.take("set") {
		for p.i < len(p.t) {
			c := now.index(p, p.i)
			if p.name(); c < 0 || !p.take("=") {
				p.syntax(p.peek())
				return true
			}
			set = append(set, change{c, p.i})
			p.from, p.row = now, 0
			p.expr()
			p.from = nil
			if !p.take(",") {
				break
			}
		}
	}
	hit := p.where(now).rows
	p.skip()
	after := p.i
	mine := map[*value]bool{}
	for _, r := range hit {
		if len(r) > 0 {
			mine[&r[0]] = true
		}
	}
	if verb == "delete" {
		p.in.mu.Lock()
		freed := 0
		t.rows = slices.DeleteFunc(slices.Clone(t.rows), func(r []value) bool {
			if len(r) == 0 || !mine[&r[0]] {
				return false
			}
			freed += sizeOf(r)
			return true
		})
		p.in.held -= freed
		p.in.hold.Release(int64(freed))
		p.in.mu.Unlock()
		p.done(doneCount, 0xc4, len(hit))
		return true
	}
	changed := slices.Clone(now.rows)
	for i, r := range now.rows {
		if len(r) == 0 || !mine[&r[0]] {
			continue
		}
		p.step(1)
		row := slices.Clone(r)
		for _, c := range set {
			p.i, p.from, p.row = c.at, now, i
			row[c.col] = p.expr()
		}
		p.from = nil
		if more := sizeOf(row) - sizeOf(r); more > 0 && p.in.charge(p.d, p.c.Sess.Src.Addr(), more) != nil {
			break
		}
		changed[i] = row
	}
	p.i = after
	if p.twice(name, t, nil, changed) {
		return true
	}
	p.in.mu.Lock()
	t.rows = changed
	p.in.mu.Unlock()
	p.done(doneCount, 0xc5, len(hit))
	return true
}

// bulk is BULK INSERT t FROM 'file': attackers read files with it.
func (p *parser) bulk() {
	p.take("insert")
	name := p.name()
	p.take("from")
	file := text(p.term())
	p.skip("with", "set")
	b, ok := p.readFile(file)
	if !ok {
		return
	}
	t := p.own(name)
	if t == nil {
		p.fail(208, 1, 16, "Invalid object name '"+clip(strings.Join(name, "."), 256)+"'.")
		return
	}
	var rows [][]value
	for _, l := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(b, "\r\n", "\n"), "\n"), "\n") {
		row := make([]value, len(t.cols))
		if len(row) > 0 {
			row[0] = l
		}
		rows = append(rows, row)
	}
	if p.put(name, t, t.cols, rows) {
		p.done(doneCount, 0xf0, len(rows))
	}
}

// readFile gives the text of a file for BULK, and says so when there is none. A share of another machine is only
// recorded.
func (p *parser) readFile(file string) (string, bool) {
	p.note("mssql.files", "bulk", args{{v: file}})
	if strings.HasPrefix(file, `\\`) || strings.HasPrefix(file, "//") {
		p.c.Sess.Tag("ntlm-coercion")
		p.fail(4861, 1, 16, "Cannot bulk load because the file \""+clip(file, 256)+"\" could not be opened. Operating system error code 53(The network path was not found.).")
		return "", false
	}
	b, err := winshell.NewView(p.d, p.c.Sess.Src.Addr()).Read(file)
	if err != nil {
		p.fail(4860, 1, 16, "Cannot bulk load. The file \""+clip(file, 256)+"\" does not exist or you don't have file access rights.")
		return "", false
	}
	return string(b[:min(len(b), maxInput)]), true
}

// remote is a table on another server, or in a file: OPENROWSET, OPENQUERY and OPENDATASOURCE. What it is asked holds
// addresses and passwords, so all of it is recorded. nil means that there is none, which the client has been told.
func (p *parser) remote(fn string) *table {
	if p.take("bulk") {
		file := text(p.term())
		p.close()
		b, ok := p.readFile(file)
		if !ok {
			return nil
		}
		return &table{cols: []string{"BulkColumn"}, rows: [][]value{{b}}}
	}
	var a args
	for p.i < len(p.t) && !p.take(")") && len(a) < 16 {
		if t := p.peek(); t.kind == word || t.kind == quoted {
			a = append(a, arg{v: strings.Join(p.name(), ".")})
		} else if t.is(",") || t.is(";") {
			p.i++
		} else {
			a = append(a, arg{v: p.expr()})
		}
	}
	p.note("mssql."+event.Kind(fn), fn, a)
	server := text(a.get(0, ""))
	if fn != "openquery" {
		server = "(null)"
	}
	p.away(server)
	return nil
}

// away is what comes of asking another server.
func (p *parser) away(server string) {
	p.in.mu.Lock()
	known := server == "(null)" || slices.ContainsFunc(p.in.links, func(l string) bool { return strings.EqualFold(l, server) })
	mapped := server == "(null)" || p.in.mapped[strings.ToLower(server)]
	p.in.mu.Unlock()
	switch {
	case !known:
		p.fail(7202, 2, 11, "Could not find server '"+clip(server, 128)+"' in sys.servers. Verify that the correct server name was specified. If necessary, execute the stored procedure sp_addlinkedserver to add the server to sys.servers.")
	case !mapped:
		p.fail(7416, 2, 16, "Access to the remote server is denied because no login-mapping exists.")
	default:
		p.say(7412, `OLE DB provider "MSOLEDBSQL" for linked server "`+clip(server, 128)+`" returned message "Login timeout expired".`)
		p.fail(53, 1, 16, "Named Pipes Provider: Could not open a connection to SQL Server [53]. ")
	}
}

// linked are the procedures about other servers. It reports whether name is one.
func (x *conn) linked(name string, a args) bool {
	server := clip(text(a.get(0, "@server")), 128)
	if name == "sp_addlinkedsrvlogin" || name == "sp_droplinkedsrvlogin" || name == "sp_helplinkedsrvlogin" {
		server = clip(text(a.get(0, "@rmtsrvname")), 128)
	}
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	is := func(l string) bool { return strings.EqualFold(l, server) }
	switch name {
	case "sp_addlinkedserver", "sp_addserver":
		if server != "" && len(x.in.links) < maxKept && !slices.ContainsFunc(x.in.links, is) {
			x.in.links = append(x.in.links, server)
		}
	case "sp_dropserver":
		x.in.links = slices.DeleteFunc(slices.Clone(x.in.links), is)
	case "sp_addlinkedsrvlogin":
		if slices.ContainsFunc(x.in.links, is) {
			x.in.mapped[strings.ToLower(server)] = true
		}
	case "sp_linkedservers":
		t := table{cols: []string{"SRV_NAME", "SRV_PROVIDERNAME", "SRV_PRODUCT", "SRV_DATASOURCE", "SRV_PROVIDERSTRING", "SRV_LOCATION", "SRV_CAT"}}
		for _, l := range append([]string{x.d.Machine.WinHostname}, x.in.links...) {
			t.rows = append(t.rows, []value{l, "SQLNCLI", "SQL Server", l, nil, nil, nil})
		}
		x.result(t)
		return true
	case "sp_helplinkedsrvlogin":
		t := table{cols: []string{"Linked Server", "Local Login", "Is Self Mapping", "Remote Login"}}
		for _, l := range x.in.links {
			if server == "" || is(l) {
				t.rows = append(t.rows, []value{l, nil, int64(0), nil})
			}
		}
		x.result(t)
		return true
	default:
		return false
	}
	return false
}

// as is EXECUTE AS LOGIN = 'sa', after AS. Everybody here is an administrator, so it always works.
func (p *parser) as() {
	what := strings.ToLower(p.next().text)
	who := p.user
	if p.take("=") {
		who = text(p.expr())
	}
	p.skip("with", "revert")
	if what == "login" && !strings.EqualFold(who, "sa") && !p.in.has(who) {
		p.fail(15406, 1, 16, "Cannot execute as the server principal because the principal \""+clip(who, 128)+"\" does not exist, this type of principal cannot be impersonated, or you do not have permission.")
		return
	}
	p.c.Sess.Log(event.Event{Kind: "mssql.impersonate", User: p.user, Data: map[string]any{"as": who, "type": what}})
	if len(p.before) < maxKept {
		p.before = append(p.before, p.user)
		if what == "login" {
			p.user = who
		}
	}
	p.done(0, 0, 0)
}

// revert goes back to who it was before EXECUTE AS.
func (p *parser) revert() {
	if n := len(p.before); n > 0 {
		p.user, p.before = p.before[n-1], p.before[:n-1]
	}
	p.skip("with")
	p.done(0, 0, 0)
}

// thrown is panicked by an error inside BEGIN TRY.
type thrown struct{}

// try runs BEGIN TRY … END TRY BEGIN CATCH … END CATCH, from after its second word.
func (p *parser) try() {
	stop := p.block("try")
	x := p.conn
	depth, inside, vars, from, row, deep, into := x.depth, x.inside, maps.Clone(x.vars), p.from, p.row, p.deep, x.caught
	x.trying++
	failed := func() (failed bool) {
		defer func() {
			x.trying--
			if e := recover(); e != nil {
				if _, ok := e.(thrown); !ok {
					panic(e)
				}
				failed = true
			}
		}()
		p.until(stop)
		return false
	}()
	if failed {
		if x.depth != depth { // it was in other text, whose variables are not ours
			x.vars = vars
		}
		x.depth, x.inside, p.from, p.row, p.deep, x.caught = depth, inside, from, row, deep, into
	}
	p.i = stop + 2
	p.take(";")
	if !p.peek().is("begin") || !p.at(1).is("catch") {
		return
	}
	p.i += 2
	stop = p.block("catch")
	if failed {
		p.until(stop)
	}
	p.i = stop + 2
}

// until runs the statements before a token.
func (p *parser) until(stop int) {
	for p.i < min(stop, len(p.t)) {
		p.statement(false)
	}
}

// block finds the END that belongs to BEGIN TRY or BEGIN CATCH.
func (p *parser) block(kind string) int {
	deep := 1
	for i := p.i; i+1 < len(p.t); i++ {
		if !p.t[i+1].is(kind) {
			continue
		}
		if p.t[i].is("begin") {
			deep++
		} else if p.t[i].is("end") {
			if deep--; deep == 0 {
				return i
			}
		}
	}
	return len(p.t)
}

// raise is THROW and RAISERROR.
func (p *parser) raise(how string) {
	if how == "throw" {
		if p.i >= len(p.t) || p.peek().is(";") || p.peek().is("end") {
			if e := p.problem; e.number != 0 {
				p.fail(e.number, e.state, e.class, e.text)
			}
			return
		}
		n, _ := number(p.expr())
		p.take(",")
		s := text(p.expr())
		p.skip()
		p.fail(int(max(50000, min(n, 1<<31-1))), 1, 16, clip(s, 2048))
		return
	}
	p.take("(")
	s := text(p.expr())
	p.take(",")
	class, _ := number(p.expr())
	p.take(",")
	state, _ := number(p.expr())
	p.close()
	p.skip("with")
	if class = max(0, min(class, 25)); class > 10 {
		p.fail(50000, byte(state&0x7f), byte(class), clip(s, 2048))
		return
	}
	p.say(50000, clip(s, 2048))
	p.done(0, 0, 0)
}

// about are the functions that say what went wrong, in a CATCH.
func (x *conn) about(name string) (value, bool) {
	e := x.problem
	v := map[string]value{"error_number": int64(e.number), "error_message": e.text, "error_severity": int64(e.class), "error_state": int64(e.state), "error_line": int64(1), "error_procedure": nil}
	r, ok := v[name]
	if ok && e.number == 0 {
		r = nil
	}
	return r, ok
}

// logins are the tables of who may enter the server, and what each may do. in.mu is held.
func (x *conn) logins(n string) *table {
	t := &table{cols: []string{"name", "principal_id", "type", "type_desc", "is_disabled", "create_date", "default_database_name", "password_hash", "loginname", "is_srvrolemember", "sid", "isntname",
		"sysadmin", "securityadmin", "serveradmin", "setupadmin", "processadmin", "diskadmin", "dbcreator", "bulkadmin", "owning_principal_id"}}
	since := installedSQL(x.d.Machine)
	roles := func(admin int64) []value {
		return []value{admin, int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), int64(0), nil}
	}
	seed := x.d.Machine.Seed
	for i, l := range x.in.logins {
		h := append([]byte{2, 0}, []byte(seed.Hex("mssql/salt/"+l, 4))...)
		for k := range 64 {
			h = append(h, byte(seed.Int(fmt.Sprint("mssql/hash/", l, k), 256)))
		}
		admin, at, sid := int64(0), since.Add(3e12), []byte{1}
		if l == "sa" {
			admin, at = 1, epoch
		} else {
			sid, _ = hex.DecodeString(strings.ReplaceAll(seed.UUID("mssql/sid/"+l), "-", ""))
		}
		if m, ok := x.in.since[strings.ToLower(l)]; ok {
			admin, at = 1, m
		}
		t.rows = append(t.rows, append([]value{l, int64(1 + i + min(i, 1)*256), "S", "SQL_LOGIN", int64(0), at, "master", h, l, admin, sid, int64(0)}, roles(admin)...))
	}
	if n == "sql_logins" || n == "sysxlogins" {
		return t
	}
	if n == "server_principals" {
		for i, r := range []string{"public", "sysadmin", "securityadmin", "serveradmin", "setupadmin", "processadmin", "diskadmin", "dbcreator", "bulkadmin"} {
			t.rows = append(t.rows, append([]value{r, int64(2 + i), "R", "SERVER_ROLE", int64(0), epoch, nil, nil, r, int64(0), []byte{byte(2 + i)}, int64(0)}, roles(0)...))
		}
	}
	for i, l := range []string{`NT SERVICE\SQLWriter`, `NT SERVICE\Winmgmt`, `NT SERVICE\MSSQLSERVER`, `NT AUTHORITY\SYSTEM`, `NT SERVICE\SQLSERVERAGENT`, x.d.Machine.WinHostname + `\Administrator`} {
		admin := int64(1)
		if strings.HasPrefix(l, "NT AUTHORITY") {
			admin = 0
		}
		t.rows = append(t.rows, append([]value{l, int64(259 + len(x.in.logins) + i), "U", "WINDOWS_LOGIN", int64(0), since, "master", nil, l, admin, []byte(l), int64(1)}, roles(admin)...))
	}
	return t
}

// permissions are what the logins were granted: to connect, and nothing to impersonate.
func (x *conn) permissions(database bool) *table {
	t := &table{cols: []string{"class", "class_desc", "major_id", "minor_id", "grantee_principal_id", "grantor_principal_id", "type", "permission_name", "state", "state_desc", "name", "principal_id"}}
	for i, l := range x.in.logins {
		row := []value{int64(100), "SERVER", int64(0), int64(0), int64(1 + i + min(i, 1)*256), int64(1), "COSQ", "CONNECT SQL", "G", "GRANT", l, int64(1 + i + min(i, 1)*256)}
		if database {
			row = []value{int64(0), "DATABASE", int64(0), int64(0), int64(1 + 4*i), int64(1), "CO", "CONNECT", "G", "GRANT", l, int64(1 + 4*i)}
		}
		t.rows = append(t.rows, row)
	}
	return t
}
