package sys

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Whoever has a shell sees the databases that were attacked from outside, and what one changes the other has.
func TestDatabasesFromTheShell(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{3306: "mysql", 5432: "postgres", 6379: "redis"}})()
	b := newSeat(t)
	b.serve(map[int]string{3306: "mysql", 5432: "postgres", 6379: "redis"})
	app := world.AppDB(b.d.Machine)
	b.has("mysql -e 'show databases'", "Database\n", app+"\n", "information_schema\n")
	b.has("mysql -t -e 'select 7 as n, \"ab\" as s'", "+---+----+\n| n | s  |\n+---+----+\n| 7 | ab |\n+---+----+\n")
	b.has("mysql "+app+" -e 'create table x1 (id int, note text); insert into x1 values (1, \"q\\\"s\"), (2, null)'; mysql -N -e 'select * from "+app+".x1'", "1\tq\"s\n2\tNULL\n")
	b.has("mysqldump "+app+" x1", "-- MySQL dump 10.13  Distrib 8.0.46, for Linux (x86_64)\n", "DROP TABLE IF EXISTS `x1`;\n", "INSERT INTO `x1` VALUES (1,'q\\\"s'),(2,NULL);\n", "\n-- Dump completed on 20")
	b.has("mysql -e 'selec 1' 2>&1; echo $?", "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax", "\n1\n")
	b.has("mysql --defaults-file=/etc/mysql/debian.cnf -N -e 'select user()'; ls -l /etc/mysql/debian.cnf", "debian-sys-maint@localhost\n", "-rw------- 1 root root")
	b.has("mysql -udebian-sys-maint -pguess -e 'select 1' 2>&1", "ERROR 1045 (28000): Access denied for user 'debian-sys-maint'@'localhost' (using password: YES)")
	b.has("mysql -E -e 'select 1 as one, 22 as b'", "*************************** 1. row ***************************\none: 1\n  b: 22\n")
	b.has("mysql -h 127.0.0.1 -P 3999 2>&1", "ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3999' (111)")
	b.has("echo 'select user()' | mysql", "root@localhost")
	b.has("sudo -u nobody mysql -u root 2>&1", "ERROR 1698 (28000): Access denied for user 'root'@'localhost'\n")

	b.has("sudo -u postgres psql -c 'select 1 as a, $$x$$ as name'", " a | name \n---+------\n 1 | x\n(1 row)\n\n")
	b.has("sudo -u postgres psql -l", "List of databases\n", " "+app+" ")
	b.has("sudo -u postgres psql -tAc 'select current_user'", "postgres\n")
	b.has("sudo -u postgres psql -c 'selec 1' 2>&1; echo $?", "ERROR:  syntax error at or near \"selec\"\nLINE 1: selec 1\n        ^\n1\n")
	b.has("printf 'create table t2(id int, name text);\\ninsert into t2 values (1, $$a;b$$);\\n\\\\dt\\nselect * from t2;' | sudo -u postgres psql", "CREATE TABLE\nINSERT 0 1\n", " public | t2 ", " 1 | a;b\n(1 row)\n")
	b.has("sudo -u postgres pg_dump", "CREATE TABLE public.t2 (\n    id integer,\n    name text\n);\n", "COPY public.t2 (id, name) FROM stdin;\n1\ta;b\n\\.\n")
	b.has(`sudo -u postgres psql -c '\dt t2'`, " public | t2 ", "\n(1 row)\n")
	b.has(`sudo -u postgres psql -c '\dt public.t*'`, " public | t2 ")
	b.has(`sudo -u postgres psql -c '\dt nosuch' 2>&1`, `Did not find any relation named "nosuch".`)
	b.has(`sudo -u postgres psql -c '\du postgres'`, " postgres ")
	b.has("psql 2>&1; echo $?", `psql: error: connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL:  role "root" does not exist`, "\n2\n")
	b.has("PGPASSWORD=guess-7 psql -h 127.0.0.1 -U postgres -tAc 'select 5'", "5\n")
	b.has("psql -h 127.0.0.1 -U postgres -w -c 'select 5' 2>&1", "fe_sendauth: no password supplied")

	b.has("printf payload | redis-cli -x set k1; redis-cli get k1; redis-cli --version", "OK\n", "payload\n", "redis-cli 7.0.15\n")
	if !slices.ContainsFunc(b.events(event.Login), func(e event.Event) bool { return e.Password == "guess-7" }) {
		t.Error("the password for psql was not recorded")
	}
}

func TestStatements(t *testing.T) {
	for in, want := range map[string]string{
		"a; b":                          "a| b",
		"select ';'; x":                 "select ';'| x",
		"select $$a;b$$; $t$ ; $$ $t$;": "select $$a;b$$| $t$ ; $$ $t$|",
		"a -- b; c\n; d":                "a -- b; c\n| d",
		"/* ; */ a;b;":                  "/* ; */ a|b|",
		"insert 'it\\'s;' ; z":          "insert 'it\\'s;' | z",
		"open 'x;":                      "open 'x;",
	} {
		l, rest := statements(in)
		if got := strings.Join(append(l, rest), "|"); got != want {
			t.Errorf("%q gives %q", in, got)
		}
	}
}

// A string that goes on over many lines is read once, and not again from its beginning with every line of it.
func TestLongStatements(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{5432: "postgres"}})()
	b := newSeat(t)
	b.serve(map[int]string{5432: "postgres"})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b.has("(echo \"select 1; select length('\"; yes ';' | head -n 60000; echo \"');\"; echo '\\echo and on') | sudo -u postgres psql -At", "1\n120001\nand on\n")
	runtime.ReadMemStats(&after)
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 200 {
		t.Errorf("it took %d MB", mb)
	}
}

func FuzzStatements(f *testing.F) {
	for _, s := range []string{"a;b", "$a$;$a$;", "/*", "--", "'\\", "$1;$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, rest := statements(s)
		if got := strings.Join(append(l, rest), ";"); got != s {
			t.Errorf("%q came back as %q", s, got)
		}
		var x splitter // line by line it is the same
		var by []string
		for line := range strings.Lines(s) {
			by = append(by, x.add(line)...)
		}
		if !slices.Equal(l, by) || x.sql.String() != rest {
			t.Errorf("%q is %q and %q line by line, not %q and %q", s, by, x.sql.String(), l, rest)
		}
	})
}

func TestPythonReachesTheServicesHere(t *testing.T) {
	b := newSeat(t)
	b.serve(map[int]string{6379: "redis"})
	b.has(`python3 -c 'import socket; s = socket.socket(); s.connect(("127.0.0.1", 6379)); s.sendall(b"PING\r\n"); print(s.recv(100)); print(socket.socket().connect_ex(("localhost", 9)))'`, "b'+PONG\\r\\n'\n111\n")
}

// Whoever has found a backup looks into it, and says what is wrong with what is none.
func TestPgRestore(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{5432: "postgres"}})()
	b := newSeat(t)
	b.serve(map[int]string{5432: "postgres"})
	b.has("pg_restore --version; pg_dump --version", "pg_restore (PostgreSQL) 16", "\npg_dump (PostgreSQL) 16")
	b.has("cd /tmp; printf 'PGDMP\\1\\20\\0' > a.dump; printf -- '--\\n-- PostgreSQL database dump\\n--\\n' > b.dump; printf 'something else' > c.dump; : > d.dump; for f in a b c d e; do pg_restore -l $f.dump 2>&1; done; pg_restore a.dump 2>&1; echo $?",
		"pg_restore: error: could not read from input file: end of file\npg_restore: error: input file appears to be a text format dump. Please use psql.\npg_restore: error: input file does not appear to be a valid archive\n"+
			"pg_restore: error: input file is too short (read 0, expected 5)\npg_restore: error: could not open input file \"e.dump\": No such file or directory\npg_restore: error: one of -d/--dbname and -f/--file must be specified\n1\n")

	// The backup that lies in the bucket of the account.
	at := testkit.Now.Add(-9 * time.Hour)
	if err := b.d.Homes.For(shell.HomeKey(b.src())).As(0, 0).WriteFile("/tmp/app.dump", world.AppDump(b.d.Machine, at), 0o644); err != nil {
		t.Fatal(err)
	}
	db := world.AppDB(b.d.Machine)
	b.has("pg_restore -l /tmp/app.dump", "; Archive created at "+at.UTC().Format(time.DateTime)+" UTC\n;     dbname: "+db+"\n", "\n;     Dump Version: 1.15-0\n;     Format: CUSTOM\n", " 1259 ", " TABLE public jobs "+db+"\n", " TABLE DATA public jobs "+db+"\n")
	b.has("pg_restore -a -f - /tmp/app.dump | grep -A1 '^COPY public.jobs'", "FROM stdin;\n")
	b.has("cat /tmp/app.dump | pg_restore -s -f /tmp/app.sql; grep -c 'CREATE TABLE' /tmp/app.sql; grep -c '^COPY' /tmp/app.sql", "3\n0\n")
	b.has("sudo -u postgres psql -c 'CREATE DATABASE old' && sudo -u postgres pg_restore -d old /tmp/app.dump; sudo -u postgres psql -At -d old -c 'SELECT count(*) > 100, min(id) > 0 FROM jobs'", "CREATE DATABASE\nt|t\n")
}
