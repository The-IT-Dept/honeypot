package mssql

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const (
	maxOutput = 1 << 20 // of one command
	maxKept   = 64      // of anything one source makes
)

// setting is one of sp_configure's.
type setting struct {
	name             string
	low, high, value int64
}

// The two that attackers turn on are on: somebody was here before, or never cared.
var settings = []setting{
	{"allow updates", 0, 1, 0}, {"backup compression default", 0, 1, 0}, {"clr enabled", 0, 1, 0}, {"clr strict security", 0, 1, 1}, {"contained database authentication", 0, 1, 0},
	{"cost threshold for parallelism", 0, 32767, 5}, {"cross db ownership chaining", 0, 1, 0}, {"Database Mail XPs", 0, 1, 0}, {"max degree of parallelism", 0, 32767, 8},
	{"max server memory (MB)", 128, 2147483647, 65536}, {"max text repl size (B)", -1, 2147483647, 65536}, {"nested triggers", 0, 1, 1}, {"Ole Automation Procedures", 0, 1, 1},
	{"remote access", 0, 1, 1}, {"remote admin connections", 0, 1, 0}, {"remote login timeout (s)", 0, 2147483647, 10}, {"show advanced options", 0, 1, 1}, {"user options", 0, 32767, 0}, {"xp_cmdshell", 0, 1, 1},
}

// setting is a setting's value; i.mu is held.
func (i *instance) setting(s setting) int64 {
	if v, ok := i.settings[s.name]; ok {
		return v
	}
	return s.value
}

func (x *conn) isOn(name string) bool {
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	for _, s := range settings {
		if s.name == name {
			return x.in.setting(s) != 0
		}
	}
	return false
}

// arg is a procedure's: `@name = value`, or a value in its place.
type arg struct {
	name string
	v    value
	out  string // the variable it is to be put in
}

type args []arg

// get finds an argument by name, or by place when no names are used.
func (a args) get(i int, name string) value {
	for _, x := range a {
		if x.name == name {
			return x.v
		}
	}
	if i < len(a) && a[i].name == "" {
		return a[i].v
	}
	return nil
}

// exec reads EXEC's operand and runs it: a procedure, or text in brackets.
func (p *parser) exec() {
	if p.take("(") {
		s := text(p.expr())
		for !p.take(")") && p.i < len(p.t) { // values for it
			p.i++
		}
		if p.take("at") {
			server := last(p.name())
			p.skip()
			p.note("mssql.linked", "exec at "+clip(server, 128), args{{v: s}})
			p.away(server)
			return
		}
		p.skip()
		p.run(s)
		return
	}
	if p.peek().is("as") {
		p.i++
		p.as()
		return
	}
	into := ""
	if strings.HasPrefix(p.peek().text, "@") && p.at(1).is("=") { // EXEC @rc = name
		into = p.peek().text
		p.i += 2
	}
	var name string
	defer func() {
		if into != "" {
			p.assign(into, int64(p.returned))
		}
	}()
	if t := p.peek(); t.kind == word && strings.HasPrefix(t.text, "@") {
		p.i++
		name = text(p.vars[strings.ToLower(t.text)])
	} else {
		parts := p.name()
		if name = last(parts); name == "" {
			p.syntax(t)
			return
		}
	}
	var a args
	for p.i < len(p.t) && !p.peek().is(";") && !p.atStart() && len(a) < 256 {
		p.step(1)
		var x arg
		if t := p.peek(); t.kind == word && strings.HasPrefix(t.text, "@") {
			if p.at(1).is("=") {
				x.name = strings.ToLower(t.text)
				p.i += 2
			}
		}
		switch t := p.peek(); {
		case t.kind == word && strings.HasPrefix(t.text, "@"):
			x.v, x.out = p.expr(), strings.ToLower(t.text)
		case t.kind == word: // an unquoted word is a string here
			p.i++
			if x.v = t.text; t.is("null") || t.is("default") {
				x.v = nil
			}
		case t.kind == punct && !t.is("-"):
			p.syntax(t)
			return
		default:
			x.v = p.expr()
		}
		if !p.take("out") && !p.take("output") {
			x.out = ""
		}
		a = append(a, x)
		if !p.take(",") {
			break
		}
	}
	p.skip()
	p.call(name, a)
}

// call runs a procedure.
func (x *conn) call(name string, a args) {
	x.inside++
	code := x.procedure(strings.ToLower(name), name, a)
	x.inside--
	x.returned = code
	x.out = le.AppendUint32(append(x.out, 0x79), uint32(code)) //nolint:gosec // the bits are what is sent
	kind := byte(0xfe)
	if x.inside > 0 {
		kind = 0xff
	}
	x.ended(kind, 0, 0xe0, 0)
}

func (x *conn) procedure(low, name string, a args) (code int32) {
	if x.linked(low, a) {
		return 0
	}
	switch low {
	case "xp_cmdshell":
		return x.cmdshell(text(a.get(0, "@command_string")), strings.EqualFold(text(a.get(1, "@no_output")), "no_output"))
	case "sp_configure":
		return x.configure(a)
	case "sp_executesql":
		x.executeSQL(a)
		return 0
	case "sp_oacreate", "sp_oamethod", "sp_oasetproperty", "sp_oagetproperty", "sp_oadestroy", "sp_oageterrorinfo", "sp_oastop":
		return x.ole(low, a)
	case "xp_dirtree", "xp_subdirs", "xp_fileexist", "xp_getfiledetails":
		x.files(low, text(a.get(0, "@path")), a)
		return 0
	case "xp_regread", "xp_instance_regread", "xp_regwrite", "xp_instance_regwrite", "xp_regdeletevalue", "xp_regdeletekey", "xp_instance_regdeletevalue", "xp_instance_regenumvalues", "xp_regenumvalues":
		x.note("mssql.registry", low, a)
		if strings.HasSuffix(low, "regread") {
			x.say(22001, "RegOpenKeyEx() returned error 2, 'The system cannot find the file specified.'")
		}
		return 0
	case "sp_addlogin", "sp_grantlogin":
		x.addLogin(text(a.get(0, "@loginame")), a)
		return 0
	case "sp_addsrvrolemember", "sp_password", "sp_adduser", "sp_addrolemember", "sp_defaultdb", "sp_droplogin":
		x.note("mssql.account", low, a)
		return 0
	case "sp_add_jobstep":
		x.note("mssql.job", low, a)
		if s := strings.ToLower(text(a.get(-1, "@subsystem"))); s == "cmdexec" || s == "powershell" {
			line := text(a.get(-1, "@command"))
			if s == "powershell" {
				line = "powershell -Command " + line
			}
			x.in.mu.Lock()
			if len(x.in.steps) < maxKept {
				x.in.steps = append(x.in.steps, line)
			}
			x.in.mu.Unlock()
		}
		return 0
	case "sp_start_job":
		x.note("mssql.job", low, a)
		x.in.mu.Lock()
		steps := x.in.steps
		x.in.steps = nil
		x.in.mu.Unlock()
		for _, l := range steps {
			x.shell(l)
		}
		x.say(22022, "Job '"+clip(text(a.get(0, "@job_name")), 128)+"' started successfully.")
		return 0
	case "sp_add_job", "sp_add_jobserver", "sp_add_jobschedule", "sp_delete_job", "sp_addlinkedserver", "sp_addserver", "sp_dropserver", "sp_addlinkedsrvlogin", "sp_droplinkedsrvlogin", "sp_serveroption", "sp_addextendedproc", "sp_dropextendedproc",
		"sp_procoption", "sp_add_trusted_assembly", "sp_dbcmptlevel", "sp_send_dbmail", "sp_reset_connection", "sp_unprepare", "sp_set_session_context", "sp_changedbowner":
		if low != "sp_reset_connection" && low != "sp_unprepare" {
			x.note("mssql.procedure", low, a)
		}
		return 0
	case "sp_helpuser":
		x.run("SELECT name AS UserName, 'db_owner' AS RoleName, 'sa' AS LoginName, 'master' AS DefDBName, default_schema_name AS DefSchemaName, principal_id AS UserID, principal_id AS SID FROM sys.database_principals WHERE type = 'S'")
		return 0
	case "sp_databases":
		t := (&parser{conn: x}).tableNamed([]string{"databases"})
		out := table{cols: []string{"DATABASE_NAME", "DATABASE_SIZE", "REMARKS"}}
		for i, r := range t.rows {
			out.rows = append(out.rows, []value{r[0], int64(16384 + i*8192), nil})
		}
		x.result(out)
		return 0
	case "sp_who", "sp_who2":
		x.run("SELECT spid, status, loginame, hostname, 0 AS blk, program_name FROM sysprocesses")
		return 0
	case "sp_helpdb":
		x.run("SELECT name, database_id AS dbid, create_date AS created, state_desc AS status FROM sys.databases")
		return 0
	case "sp_helplogins", "sp_helpsrvrolemember":
		x.run("SELECT name AS MemberName, 'sysadmin' AS ServerRole FROM sys.sql_logins WHERE sysadmin = 1")
		return 0
	case "xp_msver":
		x.result(table{cols: []string{"Index", "Name", "Internal_Value", "Character_Value"}, rows: [][]value{{int64(1), "ProductName", nil, "Microsoft SQL Server"}, {int64(2), "ProductVersion", int64(1048576), build},
			{int64(3), "Language", int64(1033), "English (United States)"}, {int64(4), "Platform", nil, "NT x64"}, {int64(15), "WindowsVersion", nil, "10.0 (" + fmt.Sprint(winshell.BuildNum) + ")"}}})
		return 0
	case "xp_fixeddrives", "xp_availablemedia":
		t := table{cols: []string{"drive", "MB free"}}
		for _, d := range "CD" {
			_, free, _, _ := winshell.Volume(x.d.Machine, byte(d), now())
			t.rows = append(t.rows, []value{string(d), free >> 20})
		}
		x.result(t)
		return 0
	case "xp_loginconfig":
		x.result(table{cols: []string{"name", "config_value"}, rows: [][]value{{"login mode", "Mixed"}, {"default login", "guest"}, {"default domain", x.d.Machine.WinDomain}, {"audit level", "failure"}, {"set hostname", "false"}}})
		return 0
	}
	x.in.mu.Lock()
	clr := x.in.clr[low]
	x.in.mu.Unlock()
	if clr { // a procedure from an assembly: nearly all of them run a command, and give what it says
		x.note("mssql.clr", name, a)
		if line := text(a.get(0, "")); line != "" {
			t := table{cols: []string{"output"}}
			for _, l := range x.shell(line) {
				t.rows = append(t.rows, []value{l})
			}
			x.result(t)
		}
		return 0
	}
	x.fail(2812, 62, 16, "Could not find stored procedure '"+clip(name, 128)+"'.")
	return 0
}

// note records a procedure that did something other than run a command.
func (x *conn) note(kind event.Kind, name string, a args) {
	list := make([]string, 0, len(a))
	for _, v := range a[:min(len(a), 16)] {
		s := clip(text(v.v), 2048)
		if v.name != "" {
			s = v.name + "=" + s
		}
		list = append(list, s)
	}
	x.c.Sess.Log(event.Event{Kind: kind, User: x.user, Command: name, Data: map[string]any{"arguments": list}})
}

func (x *conn) blocked(proc, setting string) int32 {
	x.fail(15281, 1, 16, "SQL Server blocked access to procedure 'sys."+proc+"' of component '"+setting+"' because this component is turned off as part of the security configuration for this server. A system administrator can enable the use of '"+
		setting+"' by using sp_configure. For more information about enabling '"+setting+"', search for '"+setting+"' in SQL Server Books Online.")
	return 1
}

func (x *conn) cmdshell(line string, silent bool) int32 {
	if !x.isOn("xp_cmdshell") {
		return x.blocked("xp_cmdshell", "xp_cmdshell")
	}
	x.c.Sess.Tag("xp-cmdshell")
	lines := x.shell(line)
	if silent {
		return 0
	}
	t := table{cols: []string{"output"}, wide: 255}
	for _, l := range lines {
		var v value
		if l != "" {
			v = l
		}
		t.rows = append(t.rows, []value{v})
	}
	t.rows = append(t.rows, []value{nil})
	x.result(t)
	return 0
}

// shell runs a command line as the service's own account and returns the lines it printed.
func (x *conn) shell(line string) []string {
	x.step(100)
	out := &capped{}
	winshell.New(shell.Options{Deps: x.d, Sess: x.c.Sess, User: `NT SERVICE\MSSQLSERVER`, Stdin: strings.NewReader(""), Stdout: out, Stderr: out}, false).Run(x.ctx, clip(line, 8000))
	s := strings.TrimSuffix(strings.ReplaceAll(strings.ToValidUTF8(out.String(), "?"), "\r\n", "\n"), "\n")
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	return lines[:min(len(lines), 10_000)]
}

// capped keeps the start of a command's output and then fails, which ends the command.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxOutput {
		return 0, io.ErrShortWrite
	}
	return c.Buffer.Write(p)
}

func (x *conn) configure(a args) int32 {
	name := strings.ToLower(strings.TrimSpace(text(a.get(0, "@configname"))))
	v := a.get(1, "@configvalue")
	t := table{cols: []string{"name", "minimum", "maximum", "config_value", "run_value"}, wide: 35}
	x.in.mu.Lock()
	var found []setting
	for _, s := range settings {
		// An exact name, or enough of one to tell it from the rest.
		if s.name == name || strings.ToLower(s.name) == name {
			found = []setting{s}
			break
		}
		if name == "" || strings.HasPrefix(strings.ToLower(s.name), name) {
			found = append(found, s)
		}
	}
	for _, s := range found {
		now := x.in.setting(s)
		t.rows = append(t.rows, []value{s.name, s.low, s.high, now, now})
	}
	x.in.mu.Unlock()
	switch {
	case len(found) == 0 || name != "" && len(found) > 1:
		x.fail(15123, 1, 16, "The configuration option '"+clip(name, 128)+"' does not exist, or it may be an advanced option.")
		return 1
	case v == nil:
		x.result(t)
		return 0
	}
	n, ok := number(v)
	s := found[0]
	if !ok || n < s.low || n > s.high {
		x.fail(15129, 1, 16, "'"+clip(text(v), 64)+"' is not a valid value for configuration option '"+s.name+"'.")
		return 1
	}
	x.in.mu.Lock()
	old := x.in.setting(s)
	x.in.settings[s.name] = n
	x.in.mu.Unlock()
	x.say(15457, fmt.Sprintf("Configuration option '%s' changed from %d to %d. Run the RECONFIGURE statement to install.", s.name, old, n))
	return 0
}

// executeSQL runs text with its own variables.
func (x *conn) executeSQL(a args) {
	outer := x.vars
	x.vars = map[string]value{}
	var names []string
	for _, t := range lex(text(a.get(1, "@params"))).tokens {
		if t.kind == word && strings.HasPrefix(t.text, "@") {
			names = append(names, strings.ToLower(t.text))
		}
	}
	for i, v := range a[min(2, len(a)):] {
		n := v.name
		if n == "" && i < len(names) {
			n = names[i]
		}
		if n != "" {
			x.assign(n, v.v)
		}
	}
	x.run(text(a.get(0, "@stmt")))
	inner := x.vars
	x.vars = outer
	for i, v := range a[min(2, len(a)):] {
		n := v.name
		if n == "" && i < len(names) {
			n = names[i]
		}
		if v.out != "" {
			x.assign(v.out, inner[n])
		}
	}
}

// ole is the automation procedures, over the objects that the machine's PowerShell has too.
func (x *conn) ole(name string, a args) int32 {
	if !x.isOn("Ole Automation Procedures") {
		return x.blocked(name, "Ole Automation Procedures")
	}
	x.c.Sess.Tag("ole-automation")
	x.note("mssql.ole", name, a)
	x.step(20)
	const base = 16711422 // the first token a server gives
	put := func(i int, v any) {
		if c, ok := v.(*winshell.COM); ok {
			if v = nil; len(x.objects) < maxKept {
				x.objects = append(x.objects, c)
				v = int64(base + 65536*(len(x.objects)-1))
			}
		}
		if t, ok := v.(bool); ok {
			v = map[bool]int64{true: 1}[t]
		}
		switch {
		case i < len(a) && a[i].out != "":
			x.assign(a[i].out, v)
		case v != nil && i >= len(a): // nobody takes it, so it is a result
			x.result(table{cols: []string{""}, rows: [][]value{{v}}})
		}
	}
	object := func(v value) *winshell.COM {
		n, _ := number(v)
		if i := (n - base) / 65536; n >= base && i < int64(len(x.objects)) {
			return x.objects[i]
		}
		return nil
	}
	hr := func(err error) int32 {
		x.oleErr = err
		var e *winshell.COMError
		if errors.As(err, &e) {
			return int32(e.Code) //nolint:gosec // an HRESULT is one
		}
		return 0
	}
	if name == "sp_oacreate" {
		if x.com == nil {
			x.com = winshell.New(shell.Options{Deps: x.d, Sess: x.c.Sess, User: `NT SERVICE\MSSQLSERVER`, Stdin: strings.NewReader("")}, false)
		}
		c, ok := x.com.COM(text(a.get(0, "@progid")))
		if !ok {
			return hr(&winshell.COMError{Code: 0x800401f3, Text: "Invalid class string"})
		}
		put(1, c)
		return hr(nil)
	}
	c, what := object(a.get(0, "@objecttoken")), text(a.get(1, "@methodname"))
	if name == "sp_oageterrorinfo" {
		if x.oleErr != nil {
			put(1, "ODSOLE Extended Procedure")
			put(2, x.oleErr.Error())
		}
		return 0
	}
	if name == "sp_oastop" || name == "sp_oadestroy" {
		return 0
	}
	if c == nil {
		return hr(&winshell.COMError{Code: 0x80020003, Text: "Member not found."})
	}
	if name == "sp_oasetproperty" {
		v := a.get(2, "@newvalue")
		if o := object(v); o != nil {
			return hr(c.Set(x.ctx, what, o))
		}
		return hr(c.Set(x.ctx, what, v))
	}
	var in []any
	if i := strings.IndexByte(what, '('); i > 0 { // Run("cmd")
		for _, s := range strings.Split(strings.TrimSuffix(strings.TrimSpace(what[i+1:]), ")"), ",") {
			in = append(in, strings.Trim(s, `"' `))
		}
		what = strings.TrimSpace(what[:i])
	}
	for _, v := range a[min(3, len(a)):] {
		if o := object(v.v); o != nil {
			in = append(in, o)
		} else {
			in = append(in, v.v)
		}
	}
	var v any
	var err error
	if name == "sp_oagetproperty" {
		v, err = c.Get(x.ctx, what)
	} else {
		v, err = c.Call(x.ctx, what, in...)
	}
	if err == nil {
		put(2, v)
	}
	return hr(err)
}

// files answers the procedures that look at the disk. A path to another machine is only recorded: asking for it is how
// a server's own login is stolen.
func (x *conn) files(name, path string, a args) {
	x.note("mssql.files", name, a)
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		x.c.Sess.Tag("ntlm-coercion")
		x.result(table{cols: []string{"subdirectory", "depth"}})
		return
	}
	v := winshell.NewView(x.d, x.c.Sess.Src.Addr())
	p, i, err := v.Find(path)
	if name == "xp_fileexist" {
		is := func(b bool) value {
			if b {
				return int64(1)
			}
			return int64(0)
		}
		x.result(table{cols: []string{"File Exists", "File is a Directory", "Parent Directory Exists"}, rows: [][]value{{is(err == nil && !i.Mode.IsDir()), is(err == nil && i.Mode.IsDir()), is(err == nil)}}})
		return
	}
	n, _ := number(a.get(2, "@file"))
	t := table{cols: []string{"subdirectory", "depth"}}
	if name == "xp_dirtree" && n != 0 {
		t.cols = append(t.cols, "file")
	}
	if err == nil && i.Mode.IsDir() {
		for _, e := range v.List(p) {
			if e.Mode.IsDir() {
				t.rows = append(t.rows, []value{e.Name, int64(1), int64(0)}[:len(t.cols)])
			} else if n != 0 {
				t.rows = append(t.rows, []value{e.Name, int64(1), int64(1)}[:len(t.cols)])
			}
		}
	}
	x.step(len(t.rows))
	x.result(t)
}

func (x *conn) addLogin(name string, a args) {
	x.note("mssql.account", "create login "+clip(name, 128), a)
	x.in.mu.Lock()
	defer x.in.mu.Unlock()
	if name != "" && len(x.in.logins) < maxKept && !slices.Contains(x.in.logins, name) {
		x.in.logins = append(x.in.logins, clip(name, 128))
		x.in.since[strings.ToLower(clip(name, 128))] = time.Now().UTC().Truncate(time.Millisecond)
	}
}

// change is a statement that alters something. It is believed, recorded, and mostly not done.
func (p *parser) change(verb string) {
	at := p.i
	what := strings.ToLower(p.next().text)
	if what == "or" { // CREATE OR ALTER
		p.i++
		what = strings.ToLower(p.next().text)
	}
	names := p.name()
	name := last(names)
	if verb == "create" && what == "unique" { // CREATE UNIQUE [CLUSTERED] INDEX name
		if !strings.EqualFold(name, "index") {
			p.take("index")
		}
		p.uniqueIndex(last(p.name()))
		return
	}
	switch {
	case verb == "create" && what == "table":
		p.createTable(names)
		return
	case (verb == "drop" || verb == "truncate") && what == "table":
		if strings.EqualFold(name, "if") {
			p.take("exists")
			names = p.name()
		} else if p.own(names) == nil && verb == "drop" && p.tableNamed(names) == nil {
			p.fail(3701, 5, 11, "Cannot drop the table '"+clip(name, 128)+"', because it does not exist or you do not have permission.")
			return
		}
		p.in.drop(p.key(names), verb == "truncate")
		p.i = at
		p.changed(verb)
		p.done(0, 0, 0)
		return
	case verb == "create" && what == "assembly":
		p.assembly(name)
		p.done(0, 0, 0)
		return
	case (verb == "create" || verb == "alter") && slices.Contains([]string{"procedure", "proc", "function", "trigger", "view"}, what):
		// It is all of the batch. One from an assembly can be called later.
		for i := p.i; i+1 < len(p.t); i++ {
			if p.t[i].is("external") && p.t[i+1].is("name") {
				p.in.mu.Lock()
				if len(p.in.clr) < maxKept {
					p.in.clr[strings.ToLower(name)] = true
				}
				p.in.mu.Unlock()
			}
		}
		p.i = len(p.t)
		p.done(0, 0, 0)
		return
	case what == "database" && (verb == "create" || verb == "drop"):
		if p.take("if") {
			p.take("exists")
			name = last(p.name())
		}
		if strings.EqualFold(name, "if") && p.take("exists") {
			name = last(p.name())
		}
		p.database(verb, name)
		p.skip()
		return
	case verb == "create" && what == "login":
		p.i = at
		p.addLogin(name, args{{v: p.skip("with")}})
		p.done(0, 0, 0)
		return
	case verb == "with": // what it takes its rows from is the next statement
		p.skip("with")
	case verb == "drop" || verb == "truncate" || verb == "delete" || verb == "backup" || verb == "alter":
		p.i = at
		p.changed(verb)
	case verb == "update":
		p.skip("set", "with")
	default:
		p.i = at
		p.skip("set", "with", "exec", "execute", "select", "insert", "update", "delete", "alter", "create", "from")
	}
	p.keepNumbers(name, at)
	p.done(0, 0, 0)
}

// changed records a statement and passes the rest of it.
func (p *parser) changed(verb string) {
	p.c.Sess.Log(event.Event{Kind: "mssql.change", User: p.user, Command: verb + " " + strings.TrimSpace(p.skip("set", "with", "drop", "alter", "delete", "if"))})
}

func (x *conn) keep(name, via string, b []byte) {
	sum, saved := x.d.Quarantine.Put(b)
	x.c.Sess.Log(event.Event{Kind: event.FileUpload, User: x.user, File: clip(name, 128), SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": via, "saved": saved}})
}

func (p *parser) database(verb, name string) {
	p.note("mssql.change", verb+" database", args{{v: name}})
	p.in.mu.Lock()
	i := slices.IndexFunc(p.in.dbs, func(d string) bool { return strings.EqualFold(d, name) })
	switch {
	case verb == "create" && i < 0 && len(p.in.dbs) < maxKept && name != "":
		p.in.dbs = append(p.in.dbs, clip(name, 128))
	case verb == "drop" && i > 3:
		p.in.dbs = slices.Delete(slices.Clone(p.in.dbs), i, i+1)
	}
	p.in.mu.Unlock()
	switch {
	case verb == "create" && i >= 0:
		p.fail(1801, 3, 16, "Database '"+clip(name, 128)+"' already exists. Choose a different database name.")
	case verb == "drop" && i < 0:
		p.fail(3701, 1, 11, "Cannot drop the database '"+clip(name, 128)+"', because it does not exist or you do not have permission.")
	case verb == "drop" && i < 4:
		p.fail(3708, 1, 16, "Cannot drop the database '"+clip(name, 128)+"' because it is a system database.")
	default:
		p.done(0, 0, 0)
	}
}

// assembly keeps the .NET code a client brings: it comes as one long number, or names a file.
func (p *parser) assembly(name string) {
	p.c.Sess.Tag("clr-assembly")
	for p.i < len(p.t) && !p.take("from") {
		p.i++
	}
	v := p.expr()
	p.skip("with")
	b, ok := v.([]byte)
	if !ok {
		p.note("mssql.assembly", "create assembly "+clip(name, 128), args{{v: v}})
		return
	}
	p.keep(clip(name, 128)+".dll", "create assembly", b)
}
