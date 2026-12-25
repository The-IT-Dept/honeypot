package sys

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// The clients of the two databases. They speak to the pretend servers over their own protocols, so that whoever finds a
// password in a file, or becomes root, sees the same tables as from outside.

// askPassword reads one without showing it.
func askPassword(p *shell.Proc, prompt string) string {
	if p.IsTTY(0) {
		_, _ = io.WriteString(p.Stderr, prompt)
		defer func() { _, _ = io.WriteString(p.Stderr, "\n") }()
	}
	defer p.Terminal(false, false)()
	s, _ := p.ReadLine()
	return clip(strings.TrimRight(s, "\r\n"), 512)
}

// opened is the connection to a database here: through the socket for a client that names no host, or else to the port.
func opened(ctx context.Context, p *shell.Proc, host string, port int) (net.Conn, netErr) {
	a, e := reach(ctx, p, cmpOr(host, "127.0.0.1"), port, 0)
	if e != fine {
		return nil, e
	}
	if host == "" {
		ctx = svc.As(ctx, p.User.Name)
	}
	return join(ctx, p, a, port)
}

func cmpOr(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// clientOptions reads what an option file has for a client.
func clientOptions(text, client string) map[string]string {
	l, mine := map[string]string{}, false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			mine = line == "[client]" || line == "["+client+"]"
		} else if k, v, _ := strings.Cut(line, "="); mine && len(l) < 100 && !strings.HasPrefix(line, "#") {
			l[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return l
}

type mysqlClient struct {
	p     *shell.Proc
	s     *mysqlServer
	db    string
	table bool   // draw boxes
	names bool   // and the names of the columns
	down  bool   // one column a line
	talk  bool   // somebody types
	via   string // how it is connected
}

func mysqlCmd(ctx context.Context, p *shell.Proc, n string) int {
	var args []string
	given, password := false, ""
	for i, a := range p.Args { // -p takes its value only when it is stuck to it
		switch v, long := strings.CutPrefix(a, "--password="); {
		case long:
			given, password = true, v
		case a == "--password" || a == "-p":
			given, password = true, "\x00"
		case strings.HasPrefix(a, "-p") && (i == 0 || !strings.Contains(" -u -h -P -D -e -S ", " "+p.Args[i-1]+" ")):
			given, password = true, a[2:]
		default:
			args = append(args, a)
		}
	}
	o, bad := getopt("h:,host P:,port u:,user e:,execute D:,database S:,socket B,batch N,skip-column-names s,silent t,table E,vertical r,raw f,force v,verbose A,no-auto-rehash A,all-databases databases no-data d,no-data single-transaction routines triggers events quick skip-lock-tables lock-tables opt compact add-drop-table skip-extended-insert complete-insert where: result-file: default-character-set: protocol: ssl-mode: connect-timeout: column-statistics: skip-ssl set-gtid-purged: no-tablespaces hex-blob ignore-table: C,compress defaults-file: defaults-extra-file:", args)
	if bad != "" {
		warn(p, "%s: [ERROR] unknown option '%s'.", n, bad)
		return 2
	}
	file := map[string]string{}
	if o.has("defaults-file") || o.has("defaults-extra-file") {
		name := o.get("defaults-file", o.get("defaults-extra-file", ""))
		b, err := p.FS.ReadFile(p.Path(name))
		if err != nil {
			warn(p, "%s: [ERROR] Failed to open required defaults file: %s\n%[1]s: [ERROR] Fatal error in defaults handling. Program aborted!", n, p.Path(name))
			return 1
		}
		file = clientOptions(string(b), n)
	} else if b, err := p.FS.ReadFile(p.User.Home + "/.my.cnf"); err == nil {
		file = clientOptions(string(b), n)
	}
	port := o.num("P", atoiOr(file["port"], 3306), 0, 65535)
	host := o.get("h", file["host"])
	if host == "localhost" && !strings.EqualFold(o.get("protocol", ""), "tcp") {
		host = ""
	}
	user := o.get("u", cmpOr(file["user"], p.User.Name))
	db := o.get("D", "")
	if len(o.args) > 0 && n == "mysql" {
		db = o.args[0]
	}
	if given && password == "\x00" {
		password = askPassword(p, "Enter password: ")
	} else if given {
		warn(p, "%s: [Warning] Using a password on the command line interface can be insecure.", n)
	}
	if v, ok := file["password"]; ok && !given {
		given, password = true, v
	}
	connectEvent(p, n, cmpOr(host, "localhost"), port)
	c, e := opened(ctx, p, host, port)
	fail := func(a answer) int {
		if n == "mysqldump" {
			warn(p, "mysqldump: Got error: %d: %s when trying to connect", a.code, a.err)
			return 2
		}
		warn(p, "ERROR %d (%s): %s", a.code, a.state, a.err)
		return 1
	}
	switch {
	case e == noName:
		return fail(answer{code: 2005, state: "HY000", err: fmt.Sprintf("Unknown MySQL server host '%s' (%d)", clip(host, 200), pick(unresolved(p, host)[0] == 'N', -2, -3))})
	case e != fine && host == "":
		return fail(answer{code: 2002, state: "HY000", err: "Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' (2)"})
	case e != fine:
		return fail(answer{code: 2003, state: "HY000", err: fmt.Sprintf("Can't connect to MySQL server on '%s:%d' (%d)", clip(host, 200), port, pick(e == refused, 111, 110))})
	}
	defer closes(ctx, c)()
	method := "mysql_clear_password"
	if host == "" && !given && user == p.User.Name && user == "root" {
		method = "auth_socket"
	}
	s, a := newMySQL(p, c, user, password, method, pick(n == "mysql", db, ""))
	if s == nil {
		return fail(a)
	}
	if n == "mysqldump" {
		return mysqlDump(p, s, o, cmpOr(host, "localhost"))
	}
	tty := p.IsTTY(1)
	m := &mysqlClient{via: pick(host == "" || host == "localhost", "Localhost via UNIX socket", host+" via TCP/IP"), p: p, s: s, db: db, table: (tty || o.has("t")) && !o.has("B") && !o.has("s"), names: !o.has("N"), down: o.has("E")}
	if o.has("e") {
		return m.script(ctx, o.get("e", ""), o.has("f"))
	}
	if p.IsTTY(0) {
		m.talk = true
		m.prompt(ctx)
		return 0
	}
	b, _ := io.ReadAll(io.LimitReader(p.Stdin, 16<<20))
	m.table = o.has("t")
	return m.script(ctx, string(b), o.has("f"))
}

func (m *mysqlClient) script(ctx context.Context, src string, force bool) int {
	l, rest := statements(src)
	if strings.TrimSpace(rest) != "" {
		l = append(l, rest)
	}
	line := 1
	for _, q := range l {
		at := line + strings.Count(q[:len(q)-len(strings.TrimLeft(q, " \t\r\n"))], "\n")
		line += strings.Count(q, "\n")
		if ctx.Err() != nil {
			return 130
		}
		if e := m.one(ctx, q); e.err != "" {
			warn(m.p, "ERROR %d (%s) at line %d: %s", e.code, e.state, at, e.err)
			if !force {
				return 1
			}
		}
	}
	return 0
}

// status is what the client says of the server and itself.
func (m *mysqlClient) status() {
	v := map[string]string{}
	for _, q := range []string{"select connection_id() as id, database() as db, user() as user, version() as version", "show global status"} {
		l, err := m.s.ask(q)
		if err != nil || len(l) == 0 {
			return
		}
		for _, r := range l[0].rows {
			for i, c := range l[0].cols {
				if r[i] != nil && c.name == "Value" && r[0] != nil {
					v[*r[0]] = *r[i]
				} else if r[i] != nil {
					v[c.name] = *r[i]
				}
			}
		}
	}
	up, _ := strconv.Atoi(v["Uptime"])
	asked, _ := strconv.Atoi(v["Questions"])
	ago := ""
	for _, k := range []struct {
		n    int
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "min"}, {1, "sec"}} {
		if n := up / k.n; n > 0 || ago != "" || k.n == 1 {
			ago += fmt.Sprintf("%d %s ", n, k.name+pick(n != 1 && k.n >= 3600, "s", ""))
			up -= n * k.n
		}
	}
	up, _ = strconv.Atoi(v["Uptime"])
	put(m.p, fmt.Sprintf("--------------\nmysql  Ver %[1]s for Linux on x86_64 ((Ubuntu))\n\nConnection id:\t\t%s\nCurrent database:\t%s\nCurrent user:\t\t%s\nSSL:\t\t\tNot in use\nCurrent pager:\t\tstdout\nUsing outfile:\t\t''\nUsing delimiter:\t;\nServer version:\t\t%[1]s (Ubuntu)\nProtocol version:\t10\n", v["version"], v["id"], v["db"], v["user"]))
	put(m.p, fmt.Sprintf("Connection:\t\t%s\nServer characterset:\tutf8mb4\nDb     characterset:\tutf8mb4\nClient characterset:\tutf8mb4\nConn.  characterset:\tutf8mb4\nUptime:\t\t\t%s\n\nThreads: %s  Questions: %s  Slow queries: 0  Opens: %s  Flush tables: 3  Open tables: 138  Queries per second avg: %.3f\n--------------\n\n",
		m.via, strings.TrimSpace(ago), v["Threads_connected"], v["Questions"], v["Opened_tables"], float64(asked)/float64(max(up, 1))))
}

// one runs a statement, or one of the client's own commands, and shows what it gives.
func (m *mysqlClient) one(ctx context.Context, q string) (failed answer) {
	q = strings.TrimSpace(q)
	down := m.down
	if s, ok := strings.CutSuffix(q, `\G`); ok {
		q, down = strings.TrimSpace(s), true
	}
	q = strings.TrimSuffix(q, `\g`)
	word, arg, _ := strings.Cut(q, " ")
	switch strings.ToLower(word) {
	case "":
		return answer{}
	case "use", `\u`:
		db := strings.Trim(strings.TrimSpace(arg), "`;")
		if l, err := m.s.ask("USE `" + db + "`"); err != nil || len(l) == 0 {
			return mysqlError(nil)
		} else if l[0].err != "" {
			return l[0]
		}
		if m.db = db; m.talk {
			put(m.p, "Database changed\n")
		}
		return answer{}
	case "status", `\s`, "status;":
		m.status()
		return answer{}
	case "system", `\!`:
		m.p.Script(ctx, arg)
		return answer{}
	case "source", `\.`:
		b, err := m.p.FS.ReadFile(m.p.Path(strings.TrimSpace(arg)))
		if err != nil {
			return answer{code: 0, state: "HY000", err: "Failed to open file '" + clip(arg, 200) + "', error: 2"}
		}
		m.script(ctx, string(b), true)
		return answer{}
	}
	start := m.p.Now()
	l, err := m.s.ask(q)
	took := fmt.Sprintf("(%.2f sec)", m.p.Now().Sub(start).Seconds())
	for _, a := range l {
		switch {
		case a.err != "":
			return a
		case a.cols == nil:
			if m.talk {
				put(m.p, fmt.Sprintf("Query OK, %d %s affected %s\n\n", a.affected, pick(a.affected == 1, "row", "rows"), took))
			}
		case len(a.rows) == 0:
			if m.talk {
				put(m.p, "Empty set "+took+"\n\n")
			}
		default:
			switch {
			case down:
				vertical(newSheet(m.p), a)
			case m.table:
				boxed(newSheet(m.p), a, m.names)
			default:
				tabbed(newSheet(m.p), a, m.names)
			}
			if m.talk {
				put(m.p, fmt.Sprintf("%d %s in set %s\n\n", len(a.rows), pick(len(a.rows) == 1, "row", "rows"), took))
			}
		}
	}
	if err != nil {
		return mysqlError(nil)
	}
	return answer{}
}

func (m *mysqlClient) prompt(ctx context.Context) {
	id, version := m.s.banner()
	put(m.p, fmt.Sprintf("Welcome to the MySQL monitor.  Commands end with ; or \\g.\nYour MySQL connection id is %d\nServer version: %s (Ubuntu)\n\nCopyright (c) 2000, 2026, Oracle and/or its affiliates.\n\n"+
		"Oracle is a registered trademark of Oracle Corporation and/or its\naffiliates. Other names may be trademarks of their respective\nowners.\n\nType 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\n\n", id, version))
	src := ""
	for ctx.Err() == nil {
		put(m.p, pick(src == "", "mysql> ", "    -> "))
		l, err := m.p.ReadLine()
		if err != nil {
			put(m.p, "Bye\n")
			return
		}
		l = strings.TrimRight(l, "\r\n")
		first := strings.ToLower(strings.TrimRight(strings.TrimSpace(l), "; "))
		switch {
		case first == "exit" || first == "quit" || first == `\q`:
			put(m.p, "Bye\n")
			return
		case strings.HasSuffix(first, `\c`):
			src = ""
			continue
		case src == "" && first == "":
			continue
		}
		src = clip(src+l+"\n", 1<<20)
		if w, _, _ := strings.Cut(first, " "); w == "use" || w == "system" || w == `\!` || w == "source" || w == `\.` || strings.HasSuffix(first, `\g`) {
			src = strings.TrimRight(strings.TrimSpace(src), ";") + ";"
		}
		done, rest := statements(src)
		if src = rest; strings.TrimSpace(src) == "" {
			src = ""
		}
		for _, q := range done {
			if e := m.one(ctx, q); e.err != "" {
				put(m.p, fmt.Sprintf("ERROR %d (%s): %s\n", e.code, e.state, e.err))
			}
		}
	}
}

func cellOf(s *string) string {
	if s == nil {
		return "NULL"
	}
	return *s
}

// sheet is what a table is written to. One wide cell makes every row as wide, so that a table can be thousands of times
// as long as what is in it: it goes out as it is made, and stops when nobody reads it any more.
type sheet struct{ *bufio.Writer }

func newSheet(p *shell.Proc) sheet { return sheet{bufio.NewWriter(p.Stdout)} }

func (w sheet) put(l ...string) {
	for _, s := range l {
		_, _ = w.WriteString(s)
	}
}

func (w sheet) many(s string, n int) {
	for ; n > 0 && w.on(); n -= 64 {
		w.put(strings.Repeat(s, min(n, 64)))
	}
}

// cell writes s, n wide.
func (w sheet) cell(s string, n int, right bool) {
	n -= utf8.RuneCountInString(s)
	if right {
		w.many(" ", n)
		n = 0
	}
	w.put(s)
	w.many(" ", n)
}

func (w sheet) on() bool { _, err := w.Write(nil); return err == nil }

func tabbed(w sheet, a answer, names bool) {
	if names {
		for i, c := range a.cols {
			w.put(pick(i > 0, "\t", ""), c.name)
		}
		w.put("\n")
	}
	safe := strings.NewReplacer("\\", `\\`, "\t", `\t`, "\n", `\n`, "\x00", `\0`)
	for _, r := range a.rows {
		for i, s := range r {
			w.put(pick(i > 0, "\t", ""))
			if s == nil {
				w.put("NULL")
			} else {
				_, _ = safe.WriteString(w, *s)
			}
		}
		w.put("\n")
	}
	_ = w.Flush()
}

// widths are those of the columns, over every line of every cell.
func widths(a answer, names bool, null string) []int {
	w := make([]int, len(a.cols))
	for i, c := range a.cols {
		if names {
			w[i] = utf8.RuneCountInString(c.name)
		}
		for _, r := range a.rows {
			s := null
			if r[i] != nil {
				s = *r[i]
			}
			for l := range strings.SplitSeq(s, "\n") {
				w[i] = max(w[i], utf8.RuneCountInString(l))
			}
		}
	}
	return w
}

func boxed(w sheet, a answer, names bool) {
	wide := widths(a, names, "NULL")
	rule := func() {
		w.put("+")
		for _, n := range wide {
			w.many("-", n+2)
			w.put("+")
		}
		w.put("\n")
	}
	rule()
	if names {
		for i, c := range a.cols {
			w.put("| ")
			w.cell(c.name, wide[i], false)
			w.put(" ")
		}
		w.put("|\n")
		rule()
	}
	for _, r := range a.rows {
		if !w.on() {
			break
		}
		for i, s := range r {
			w.put("| ")
			w.cell(cellOf(s), wide[i], a.cols[i].num)
			w.put(" ")
		}
		w.put("|\n")
	}
	rule()
	_ = w.Flush()
}

func vertical(w sheet, a answer) {
	wide := 0
	for _, c := range a.cols {
		wide = max(wide, utf8.RuneCountInString(c.name))
	}
	for n, r := range a.rows {
		if !w.on() {
			break
		}
		_, _ = fmt.Fprintf(w, "%s %d. row %[1]s\n", strings.Repeat("*", 27), n+1)
		for i, s := range r {
			w.cell(a.cols[i].name, wide, true)
			w.put(": ", cellOf(s), "\n")
		}
	}
	_ = w.Flush()
}

// mysqlDump writes the tables as statements that make them again.
func mysqlDump(p *shell.Proc, s *mysqlServer, o *opts, host string) int {
	ask := func(q string) answer {
		if l, err := s.ask(q); err == nil && len(l) > 0 {
			return l[0]
		}
		return mysqlError(nil)
	}
	dbs, only := o.args, []string(nil)
	many := o.has("databases") || o.has("A")
	if o.has("A") {
		dbs = nil
		for _, r := range ask("SHOW DATABASES").rows {
			if d := cellOf(r[0]); d != "information_schema" && d != "performance_schema" && d != "sys" {
				dbs = append(dbs, d)
			}
		}
	} else if len(dbs) > 0 && !many {
		dbs, only = dbs[:1], dbs[1:]
	}
	if len(dbs) == 0 {
		warn(p, "Usage: mysqldump [OPTIONS] database [tables]\nOR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\nOR     mysqldump [OPTIONS] --all-databases [OPTIONS]\nFor more options, use mysqldump --help")
		return 1
	}
	_, version := s.banner()
	plain, _, _ := strings.Cut(version, "-")
	put(p, fmt.Sprintf("-- MySQL dump 10.13  Distrib %s, for Linux (x86_64)\n--\n-- Host: %s    Database: %s\n-- ------------------------------------------------------\n-- Server version\t%s\n\n", plain, host, pick(many, "", dbs[0]), version)+
		"/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;\n/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;\n/*!50503 SET NAMES utf8mb4 */;\n/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;\n/*!40103 SET TIME_ZONE='+00:00' */;\n"+
		"/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;\n/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;\n/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;\n")
	safe := strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\r", `\r`, "\x00", `\0`, `"`, `\"`)
	for _, db := range dbs {
		if e := ask("USE `" + db + "`"); e.err != "" {
			warn(p, "mysqldump: Got error: %d: %s when selecting the database", e.code, e.err)
			return 2
		}
		if many {
			put(p, "\n--\n-- Current Database: `"+db+"`\n--\n\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `"+db+"` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */;\n\nUSE `"+db+"`;\n")
		}
		tables := only
		if len(tables) == 0 {
			for _, r := range ask("SHOW TABLES").rows {
				tables = append(tables, cellOf(r[0]))
			}
		}
		for _, t := range tables {
			made := ask("SHOW CREATE TABLE `" + t + "`")
			if made.err != "" || len(made.rows) == 0 || len(made.rows[0]) < 2 {
				warn(p, "mysqldump: Couldn't find table: \"%s\"", t)
				return 6
			}
			put(p, "\n--\n-- Table structure for table `"+t+"`\n--\n\nDROP TABLE IF EXISTS `"+t+"`;\n/*!40101 SET @saved_cs_client     = @@character_set_client */;\n/*!50503 SET character_set_client = utf8mb4 */;\n"+cellOf(made.rows[0][1])+";\n/*!40101 SET character_set_client = @saved_cs_client */;\n")
			if o.has("no-data") || o.has("d") {
				continue
			}
			all := ask("SELECT * FROM `" + t + "`")
			put(p, "\n--\n-- Dumping data for table `"+t+"`\n--\n\nLOCK TABLES `"+t+"` WRITE;\n/*!40000 ALTER TABLE `"+t+"` DISABLE KEYS */;\n")
			var b strings.Builder
			for i, r := range all.rows {
				b.WriteString(pick(i == 0, "INSERT INTO `"+t+"` VALUES (", ",("))
				for k, v := range r {
					switch b.WriteString(pick(k > 0, ",", "")); {
					case v == nil:
						b.WriteString("NULL")
					case all.cols[k].num:
						b.WriteString(*v)
					default:
						b.WriteString("'" + safe.Replace(*v) + "'")
					}
				}
				b.WriteByte(')')
			}
			if b.Len() > 0 {
				b.WriteString(";\n")
			}
			put(p, b.String()+"/*!40000 ALTER TABLE `"+t+"` ENABLE KEYS */;\nUNLOCK TABLES;\n")
		}
	}
	put(p, "/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;\n\n/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;\n/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;\n/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;\n/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;\n/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;\n/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;\n\n-- Dump completed on "+
		p.Now().UTC().Format("2006-01-02")+fmt.Sprintf(" %2d", p.Now().UTC().Hour())+p.Now().UTC().Format(":04:05")+"\n")
	return 0
}
