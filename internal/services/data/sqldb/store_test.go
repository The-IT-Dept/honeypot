package sqldb

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// again is the store after a restart.
func again(t *testing.T, s *Session) {
	t.Helper()
	b := s.Store.Save()
	if b == nil {
		t.Fatal("nothing was saved")
	}
	s.Store = NewStore(s.D, Company(s.Deps.Machine, s.D)(), Users(s.Deps.Machine, s.D), &wire.Quota{})
	s.Store.Load(b)
}

func wants(t *testing.T, s *Session, list ...string) {
	t.Helper()
	for i := 0; i+1 < len(list); i += 2 {
		if got := flat(s, list[i]); got != list[i+1] {
			t.Errorf("%s\n got %q\nwant %q", list[i], got, list[i+1])
		}
	}
}

// The way a library gets on a PostgreSQL server and is run: as rows of pg_largeobject, or with the functions.
func TestLargeObjectChain(t *testing.T) {
	s, events := open(t, Postgres)
	s.DB = "postgres"
	lib := "\x7fELF" + strings.Repeat("\x00\x01\xfe\xff", 1500)
	part := func(i int) string { return hex.EncodeToString([]byte(lib[i*2048 : min(len(lib), (i+1)*2048)])) }
	wants(t, s, "select lo_create(43210)", "43210",
		"insert into pg_largeobject(loid, pageno, data) values (43210, 0, decode('"+part(0)+"', 'hex'))", "",
		"insert into pg_largeobject values (43210, 1, decode('"+part(1)+"', 'hex')), (43210, 2, '\\x"+part(2)+"')", "",
		"select lo_export(43210, '/tmp/pg.so')", "1",
		"select md5(pg_read_binary_file('/tmp/pg.so')) = md5(lo_get(43210)), length(lo_get(43210))", "t|"+integer(len(lib)).S,
		"create or replace function sys_exec(text) returns int4 as '/tmp/pg.so', 'sys_exec' language c strict immutable", "",
		"select sys_exec('id > /tmp/out')", "0")
	again(t, s)
	wants(t, s, "select length(lo_get(43210))", integer(len(lib)).S, "select sys_exec('true')", "0", "select lo_unlink(43210)", "1", "select count(*) from pg_largeobject", "0")
	saved := false
	for _, e := range events() {
		saved = saved || e.Kind == "persistence.file" && e.File == "/tmp/pg.so" && e.Size == int64(len(lib)) && e.SHA256 != ""
	}
	if !saved {
		t.Error("the library was not kept")
	}
}

// What is too big for a source's share is still kept as evidence.
func TestBigValues(t *testing.T) {
	for _, d := range []Dialect{MySQL, Postgres} {
		s, events := open(t, d)
		flat(s, "create table p (d text)")
		if d == MySQL {
			flat(s, "drop table p; create table p (d longblob)")
		}
		for range 3 {
			flat(s, "insert into p values ('"+strings.Repeat("A", 7<<20)+"')")
		}
		kept := 0
		for _, e := range events() {
			if e.SHA256 != "" && e.Size == 7<<20 {
				kept++
			}
		}
		if kept != 3 {
			t.Errorf("dialect %d: %d of 3 uploads kept", d, kept)
		}
		if got := flat(s, "select count(*) from p"); got != "2" {
			t.Errorf("dialect %d: %s rows are left of 3 of 7 MB", d, got)
		}
	}
}

func TestAccounts(t *testing.T) {
	s, _ := open(t, MySQL)
	wants(t, s, "create user 'back'@'%' identified by 'door'", "", "grant all privileges on *.* to 'back'@'%' with grant option", "",
		"select user, host, Super_priv from mysql.user where user='back'", "back|%|Y")
	again(t, s)
	wants(t, s, "select count(*) from mysql.user where user='back'", "1", "delete from mysql.user where user='back'", "", "select count(*) from mysql.user where user='back'", "0")
	if !s.Store.Accounts.Password(s.Deps, s.Sess, "root", "x", false) {
		t.Error("nobody gets in")
	}

	p, _ := open(t, Postgres)
	wants(t, p, "create role svc with superuser login password 'x1'", "", "select usesuper from pg_shadow where usename='svc'", "t", "alter user postgres with password 'mine'", "")
	again(t, p)
	wants(t, p, "select count(*) from pg_roles where rolname='svc'", "1")
	if p.Store.Accounts.Password(p.Deps, p.Sess, "postgres", "postgres", false) {
		t.Error("the old password still works")
	}
	if !p.Store.Accounts.Password(p.Deps, p.Sess, "postgres", "mine", false) || !p.Store.Accounts.Password(p.Deps, p.Sess, "svc", "x1", false) {
		t.Error("the new password does not work")
	}
}

// The general log is how a program gets into a web server's directory when INTO OUTFILE may not write there.
func TestGeneralLog(t *testing.T) {
	s, events := open(t, MySQL)
	wants(t, s, "set global general_log_file='/var/www/html/x.php'", "", "set global general_log=on", "", "select '<?php system($_GET[1]);?>'", "<?php system($_GET[1]);?>",
		"select @@general_log, @@global.general_log_file", "1|/var/www/html/x.php")
	again(t, s)
	wants(t, s, "select @@general_log", "1", "set global general_log=off", "")
	wrote := false
	for _, e := range events() {
		wrote = wrote || e.Kind == "persistence.file" && e.File == "/var/www/html/x.php"
	}
	if !wrote {
		t.Error("the page was not recorded")
	}
	b, err := wire.FS(s.Deps, s.Sess).ReadFile("/var/www/html/x.php")
	if err != nil || !strings.HasPrefix(string(b), "/usr/sbin/mysqld, Version: ") || !strings.Contains(string(b), "Query\tselect '<?php") {
		t.Errorf("the log holds %q, %v", b, err)
	}
}

func TestMySQLServer(t *testing.T) {
	s, _ := open(t, MySQL)
	r := s.Exec(context.Background(), "show variables")
	if n := len(r[0].Rows); n < 600 {
		t.Errorf("%d variables", n)
	}
	wants(t, s, "select count(*) > 60 from information_schema.tables where table_schema='information_schema'", "1", "select count(*) > 100 from information_schema.tables where table_schema='performance_schema'", "1",
		"load data infile '/etc/passwd' into table "+app+".api_keys fields terminated by '\\0' (key_prefix)", "ERR Field 'user_id' doesn't have a default value",
		"create table f (l text)", "", "load data infile '/etc/passwd' into table f fields terminated by '\\0'", "", "select l like 'root:%' from f limit 1", "1",
		"select create_time is not null from information_schema.tables where table_name='f'", "1")
}

func TestClickHouse(t *testing.T) {
	s, events := open(t, ClickHouse)
	s.DB, s.User, s.Version = "default", "default", "24.8.14.39"
	wants(t, s, "SELECT query, interface FROM system.processes", "SELECT query, interface FROM system.processes|2",
		"SELECT * FROM executable('id', TSV, 'a String')", "ERR Executable file id does not exist inside user scripts folder /var/lib/clickhouse/user_scripts/",
		"SELECT value FROM system.settings WHERE name = 'max_memory_usage'", "0", "SELECT @@version", "5.7.30",
		"CREATE TABLE t (a Int32, b String) ENGINE=MergeTree ORDER BY a", "", "INSERT INTO t VALUES (1,'x')", "", "SELECT * FROM t", "1|x",
		"SHOW CREATE TABLE t", "CREATE TABLE default.t\n(\n    `a` Int32,\n    `b` String\n)\nENGINE = MergeTree\nORDER BY a\nSETTINGS index_granularity = 8192")
	for _, q := range []string{"SHOW VARIABLES", "LOAD DATA INFILE '/etc/passwd' INTO TABLE x", "UPDATE t SET a=1", "BEGIN"} {
		if r := s.Exec(context.Background(), q); r[0].Err == nil || r[0].Err.Code != 62 {
			t.Errorf("%s: %+v", q, r[0])
		}
	}
	ran := false
	for _, e := range events() {
		ran = ran || e.Kind == "db.executable" && e.Data["command"] == "id"
	}
	if !ran {
		t.Error("executable() was not recorded")
	}
}

// Two installs do not hold the same company, and one does not change overnight.
func TestCompany(t *testing.T) {
	s, _ := open(t, Postgres)
	wants(t, s, "select count(*) from users u where false", flat(s, "select count(*) from users u where false"))
	s.DB = "mlflow"
	wants(t, s, "select version_num from alembic_version", "97727af70f4d", "select count(*) > 20 from runs", "t", "select count(*) from metrics m left join runs r on r.run_uuid = m.run_uuid where r.run_uuid is null", "0")
	all := ""
	for _, d := range []Dialect{MySQL, Postgres, ClickHouse} {
		for _, db := range Company(s.Deps.Machine, d)() {
			for _, x := range db.Tables {
				for _, r := range x.Rows {
					all += key(r)
				}
			}
		}
	}
	for _, bad := range []string{"example.com", "tok_demo", "demo"} {
		if strings.Contains(all, bad) {
			t.Errorf("the data says %q", bad)
		}
	}
}

func FuzzLoad(f *testing.F) {
	s, _ := open(f, MySQL)
	s.Exec(context.Background(), "create table t(a int primary key, b text); insert into t values (1, 'x'); create user a identified by 'b'; set global general_log=on; drop table api_keys")
	f.Add(s.Store.Save(), uint8(0))
	s, _ = open(f, Postgres)
	s.Exec(context.Background(), "create table t(a int primary key, b text); insert into t values (1, 'x'); select lo_from_bytea(5, 'x'); create function g() returns int as 'select 1' language sql")
	f.Add(s.Store.Save(), uint8(1))
	var base [3][]*DB
	var users [3][]wire.Account
	for k := range Dialect(3) {
		base[k], users[k] = Company(s.Deps.Machine, k)(), Users(s.Deps.Machine, k)
	}
	f.Fuzz(func(t *testing.T, b []byte, d uint8) {
		k := Dialect(d % 3)
		q := &wire.Quota{}
		st := NewStore(k, base[k], users[k], q)
		st.Load(b)
		x := *s
		x.D, x.Store, x.vars = k, st, nil
		for _, q := range []string{"select * from t", "insert into t values (2, 'y')", "show tables", "select g()", "select * from mysql.user", "\\d"} {
			x.Exec(context.Background(), q)
		}
		st.Load(st.Save())
	})
}

// What psql asks for \d, \dx, \dn and \df+, and what a database forgets by itself.
func TestClientQueries(t *testing.T) {
	s, _ := open(t, Postgres)
	for _, c := range []struct{ sql, want string }{
		{"select pg_catalog.pg_get_userbyid(n.nspowner) from pg_catalog.pg_namespace n where nspname = 'public'", "pg_database_owner"},
		{"select count(*) from pg_catalog.pg_available_extensions() e where e.name = 'plpgsql'", "1"},
		{"select count(*) from pg_catalog.pg_partition_ancestors('16385') where relid <> '16385'", "0"},
		{"create function sys(int) returns int as 'select 1' language sql", ""},
		{"select provolatile, proparallel from pg_proc where proname = 'sys'", "v|u"},
		{"select c.relname from pg_class c left join pg_am a on (a.oid = c.relam) where c.relname in ('pg_class', 'pg_am') order by c.oid", "pg_class\npg_am"},
		{"select pg_partition_ancestors('16385') union all values ('16385')", "16385"},
		{"select acldefault('d', 10)", "{=Tc/postgres,postgres=CTc/postgres}"},
		{"select tableoid, d.tableoid::regclass from pg_namespace n, pg_depend d limit 1", "2615|pg_depend"},
		{"select n.tableoid, c.tableoid from pg_namespace n join pg_class c on (c.relnamespace = n.oid) limit 1", "2615|1259"},
		{"select t.typstorage, array(select option_name from pg_options_to_table(null)) from pg_type t where typname = 'numeric'", "m|{}"},
		{"select pg_get_function_result(oid), pg_get_function_identity_arguments(oid), prorettype from pg_proc where proname = 'sys'", "integer|integer|23"},
		{"select array_to_string(array(select datname from pg_database where oid < 10 order by 1), '/')", "postgres/template0/template1"},
		{"create table counted (id serial primary key, b int); insert into counted (b) values (4), (5); select last_value, is_called from counted_id_seq", "2|t"},
		{"select seqtypid, seqmax, refobjid::regclass, refobjsubid from pg_sequence join pg_depend on (objid = seqrelid) where seqrelid = 'counted_id_seq'::regclass", "23|2147483647|counted|1"},
		{"create temp table shown (a int); insert into shown values (7); select a from shown", "7"},
		{"select lo_from_bytea(4711, 'x'); select lo_export(4711, '/tmp/owned')", "1"},
	} {
		if got := flat(s, c.sql); got != c.want {
			t.Errorf("%s\n got %q\nwant %q", c.sql, got, c.want)
		}
	}
	if fi, err := s.Deps.Homes.For(homeKey(s.Sess)).As(0, 0).Stat("/tmp/owned"); err != nil || fi.UID == 0 {
		t.Errorf("the server's file belongs to root: %+v, %v", fi, err)
	}
	s.Sess.End()
	if got := flat(s, "select a from shown"); got != `ERR relation "shown" does not exist` {
		t.Errorf("a temporary table outlived its session: %q", got)
	}
}
