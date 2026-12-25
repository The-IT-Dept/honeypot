package sqldb

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

// app is the database of the machine that the tests have.
var app = func() string {
	d, _, stop := testkit.Deps()
	defer stop()
	return world.AppDB(d.Machine)
}()

func open(t testing.TB, d Dialect) (*Session, func() []event.Event) {
	t.Helper()
	deps, mem, stop := testkit.Deps()
	src := netip.MustParseAddrPort("198.51.100.7:4000")
	s := &Session{D: d, Deps: deps, Sess: svc.NewSession(deps.Bus, "test", src, 1), Store: NewStore(d, Company(deps.Machine, d)(), Users(deps.Machine, d), &wire.Quota{}),
		DB: app, User: "root", Host: "198.51.100.7", ID: 812, Version: "8.0.46-0ubuntu0.24.04.6"}
	if d == Postgres {
		s.Version = "PostgreSQL 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1) on x86_64-pc-linux-gnu"
	}
	return s, func() []event.Event { stop(); return mem.Events() }
}

// flat runs sql and joins the last result's rows, or gives its error.
func flat(s *Session, sql string) string {
	r := s.Exec(context.Background(), sql)
	if len(r) == 0 {
		return "(nothing)"
	}
	l := r[len(r)-1]
	if l.Err != nil {
		return "ERR " + l.Err.Msg
	}
	var out []string
	for _, r := range l.Rows {
		var c []string
		for _, v := range r {
			if v.T == Null {
				c = append(c, "NULL")
				continue
			}
			c = append(c, v.Text())
		}
		out = append(out, strings.Join(c, "|"))
	}
	return strings.Join(out, "\n")
}

func TestExpressions(t *testing.T) {
	for _, c := range []struct {
		d         Dialect
		sql, want string
	}{
		{MySQL, "select 1", "1"},
		{MySQL, "SELECT 1+2*3, 7 DIV 2, 7/2, 'a' 'b', NULL, 0x41, -3", "7|3|3.5000|ab|NULL|A|-3"},
		{MySQL, "select concat('~', md5(1), '~')", "~c4ca4238a0b923820dcc509a6f75849b~"},
		{MySQL, "select @@version_comment limit 1", "(Ubuntu)"},
		{MySQL, "select if(1=1,'yes','no'), substring('abcdef',2,3), hex('MIR'), char(77,73)", "yes|bcd|4D4952|MI"},
		{MySQL, "select 'it''s' like 'it%', 'x' in ('y','x'), 5 between 1 and 3, not 0", "1|1|0|1"},
		{MySQL, "/*!40101 SET NAMES utf8 */", ""},
		{MySQL, "select /*!40001 SQL_NO_CACHE */ count(*) from " + app + ".api_keys where 1=0", "0"},
		{MySQL, "select user(), database()", "root@198.51.100.7|" + app},
		{MySQL, "set @a := 'q'; select @a", "q"},
		{MySQL, "select case when 1=2 then 'a' else 'b' end", "b"},
		{Postgres, "select 'a'||'b', 1::text, '5'::int + 1, true, $$x'y$$", "ab|1|6|t|x'y"},
		{Postgres, "select current_database(), current_user", app + "|root"},
		{Postgres, "select count(*) from pg_database where datname='mlflow'", "1"},
		{Postgres, "select string_agg(datname, ',') from (select datname from pg_database order by 1) x", app + ",mlflow,postgres,template0,template1"},
		{Postgres, "SELECT n.nspname, c.relname FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p') AND n.nspname <> 'information_schema' AND c.relname = 'jobs' AND n.nspname !~ '^pg_toast' AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 1,2 LIMIT 1", "public|jobs"},
		{Postgres, "select bogus", `ERR column "bogus" does not exist`},
		{Postgres, "select 1/0", "ERR division by zero"},
		{MySQL, "bogus thing", "ERR You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'bogus thing' at line 1"},
		{MySQL, "select * from nope", "ERR Table '" + app + ".nope' doesn't exist"},
		{ClickHouse, "SELECT count() FROM system.databases WHERE name = 'default' FORMAT TSV", "1"},
	} {
		s, _ := open(t, c.d)
		if got := flat(s, c.sql); got != c.want {
			t.Errorf("%s\n got %q\nwant %q", c.sql, got, c.want)
		}
	}
}

// What a database ransom does, from looking round to the note, and a second visit that finds it.
func TestRansom(t *testing.T) {
	s, events := open(t, MySQL)
	st := s.Deps.Machine.Story
	billing := st.Name(story.Database, "billing")
	want := []string{billing, app, "information_schema", "mysql", "performance_schema", "sys"}
	slices.Sort(want)
	if got := flat(s, "SHOW DATABASES"); got != strings.Join(want, "\n") {
		t.Fatalf("databases: %q", got)
	}
	if got := flat(s, "SHOW TABLES FROM `"+billing+"`"); !strings.Contains(got, "invoices") || !strings.Contains(got, "payments") {
		t.Fatalf("tables: %q", got)
	}
	if got := flat(s, "SELECT /*!40001 SQL_NO_CACHE */ `id`,`email` FROM `"+app+"`.`"+st.Name(story.Table, "users")+"` WHERE 1 LIMIT 10"); strings.Count(got, "\n") != 9 || strings.Count(got, "@"+st.Domain) != 10 {
		t.Fatalf("a sample: %q", got)
	}
	for _, q := range []string{"DROP DATABASE `" + billing + "`", "CREATE DATABASE IF NOT EXISTS RECOVER_YOUR_DATA_info; USE RECOVER_YOUR_DATA_info; CREATE TABLE RECOVER_YOUR_DATA (id INT NOT NULL AUTO_INCREMENT, text VARCHAR(255), PRIMARY KEY (id)) ENGINE=InnoDB",
		"INSERT INTO RECOVER_YOUR_DATA (text) VALUES ('All your data is backed up. You must pay 0.0058 BTC to bc1qexampleexampleexampleexample')"} {
		if got := flat(s, q); got != "" {
			t.Fatalf("%s: %q", q, got)
		}
	}
	// It is there for the next connection, and after a restart.
	saved := s.Store.Save()
	s.Store = NewStore(MySQL, Company(s.Deps.Machine, MySQL)(), Users(s.Deps.Machine, MySQL), &wire.Quota{})
	s.Store.Load(saved)
	if got := flat(s, "select * from RECOVER_YOUR_DATA_info.RECOVER_YOUR_DATA"); !strings.HasPrefix(got, "1|All your data") {
		t.Errorf("the note is gone: %q", got)
	}
	if got := flat(s, "show databases like '"+billing+"'"); got != "" {
		t.Errorf("the dropped database is still there: %q", got)
	}
	if got := flat(s, "select count(*) > 0 from "+app+".api_keys"); got != "1" {
		t.Errorf("what nobody touched is gone: %q", got)
	}
	notes := 0
	for _, e := range events() {
		if e.Kind == "ransom.note" && strings.Contains(e.Data["text"].(string), "0.0058 BTC") {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("%d notes recorded", notes)
	}
}

func TestCopyFromProgram(t *testing.T) {
	s, events := open(t, Postgres)
	r := s.Exec(context.Background(), "DROP TABLE IF EXISTS x1; CREATE TABLE x1(cmd_output text); COPY x1 FROM PROGRAM 'whoami; echo Zm9v | base64 -d'; SELECT * FROM x1; DROP TABLE IF EXISTS x1;")
	var tags []string
	for _, x := range r {
		if x.Err != nil {
			t.Fatal(x.Err)
		}
		tags = append(tags, x.Tag)
	}
	if got := strings.Join(tags, ","); got != "DROP TABLE,CREATE TABLE,COPY 2,SELECT 2,DROP TABLE" {
		t.Errorf("tags %s", got)
	}
	if v := r[3].Rows; len(v) != 2 || v[0][0].S != "postgres" || v[1][0].S != "foo" {
		t.Errorf("rows %v", v)
	}
	if len(r[0].Notices) == 0 {
		t.Error("no notice for the missing table")
	}
	e := s.Exec(context.Background(), "create table y(a text); copy y from program 'nosuchprogram'")[1].Err
	if e == nil || e.Detail != "command not found" || e.State != "38000" {
		t.Errorf("failure %+v", e)
	}
	ran := false
	for _, e := range events() {
		ran = ran || e.Kind == event.Command && e.Data["via"] == "COPY PROGRAM" && strings.HasPrefix(e.Command, "whoami")
	}
	if !ran {
		t.Error("the program was not recorded")
	}
}

func TestLibraryUploads(t *testing.T) {
	s, events := open(t, MySQL)
	for _, q := range []string{"select unhex('7f454c46') into dumpfile '/usr/lib/mysql/plugin/udf.so'", "create function sys_eval returns string soname 'udf.so'"} {
		if got := flat(s, q); got != "" {
			t.Fatal(got)
		}
	}
	if got := flat(s, "select sys_eval('id -un')"); got != "mysql\n" {
		t.Errorf("sys_eval said %q", got)
	}
	if got := flat(s, "select hex(load_file('/usr/lib/mysql/plugin/udf.so'))"); got != "7F454C46" {
		t.Errorf("the library holds %q", got)
	}
	if got := flat(s, "select load_file('/etc/shadow')"); got != "NULL" {
		t.Error("the mysql account can read /etc/shadow")
	}
	if got := flat(s, "load data local infile '/etc/passwd' into table users"); !strings.Contains(got, "Loading local data is disabled") {
		t.Errorf("LOCAL INFILE: %q", got)
	}
	wrote := false
	for _, e := range events() {
		wrote = wrote || e.Kind == "persistence.file" && e.File == "/usr/lib/mysql/plugin/udf.so" && e.Size == 4
	}
	if !wrote {
		t.Error("the library was not recorded")
	}

	p, _ := open(t, Postgres)
	if got := flat(p, "select lo_from_bytea(43210, decode('f0VMRg==','base64')); select lo_export(43210,'/tmp/pg.so'); select encode(pg_read_binary_file('/tmp/pg.so'),'hex')"); got != "7f454c46" {
		t.Errorf("large object: %q", got)
	}
}

// Nothing may grow without limit or run for long, whatever the query.
func TestLimits(t *testing.T) {
	start := time.Now()
	for _, d := range []Dialect{MySQL, Postgres, ClickHouse} {
		s, stop := open(t, d)
		for _, q := range []string{
			"select repeat('a', 1e18)", "select repeat(repeat('a', 100000), 100000)", "select repeat('a',1000000) from api_keys",
			"select count(*) from api_keys a, api_keys b, api_keys c, api_keys d", "select * from generate_series(1, 1e15) x",
			"select replace(repeat('a',1000000),'a',repeat('b',1000000))",
			"select " + strings.Repeat("(", 5000) + "1" + strings.Repeat(")", 5000), "select " + strings.Repeat("not ", 9000) + "1", "select " + strings.Repeat("- ", 9000) + "1",
			"select " + strings.Repeat("1+", 15000) + "1", strings.Repeat("select 1 union ", 5000) + "select 1", strings.Repeat("select 1;", 20000),
			"select 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' like '" + strings.Repeat("%a", 5000) + "b'",
			"select 'unfinished", "/* unfinished", "$x$", "select \xff\xfe'\xff'", "", ";;;", "select", "insert into", "create table t(", "select 1 from", "copy", "show",
		} {
			s.Exec(context.Background(), q)
			s.Describe(context.Background(), q)
		}
		stop()
	}
	if took := time.Since(start); took > raced.Limit(20*time.Second) {
		t.Errorf("took %v", took)
	}
	s, _ := open(t, MySQL)
	s.Exec(context.Background(), "create table fill (a text)")
	full := false
	for range 200 {
		r := s.Exec(context.Background(), "insert into fill values ('"+strings.Repeat("x", 100_000)+"')")
		full = full || r[0].Err != nil && r[0].Err.Code == 1114
	}
	if !full {
		t.Error("a source can store without limit")
	}
}

func FuzzExec(f *testing.F) {
	for _, q := range []string{"select a.id, count(*) from users a left join api_keys b on a.id=b.user_id group by 1 having count(*)>0 order by 2 desc limit 3,4",
		"insert into users(id) values (1),(2)", "update users set name='x' where id in (select 1)", "/*!50000 select*/ 1", "create table t(a int, primary key(a)); drop table t",
		"select cast(1 as char(3)), x'41', @@version, case 1 when 1 then 2 end", "select 'a' into outfile '/tmp/x'", "select $1::text[1], array[1,2], E'\\n'", "show full tables from billing where 1", "copy users to stdout",
		"set @a=1,@@global.b='x'; do sleep(0)", "do $$ begin end $$", "do $$ declare n int := 0; begin for i in 1..3 loop n := n + i; end loop; if n > 2 then raise notice 'n %', n; end if; end $$",
		"create function g(a int) returns int as $$ begin return a + 1; end $$ language plpgsql; select g(1)", "select lo_from_bytea(7, '\\x41'), lowrite(lo_open(7, 131072), 'b'), loread(0, 9)", "copy x from stdin with (format csv, header, delimiter ';')",
		"with recursive r(n) as (select 1 union all select n+1 from r where n < 9) select * from r", "insert into keys values (1) on conflict do nothing returning *", "load data infile '/etc/passwd' into table t fields terminated by ':'",
		"grant select on *.* to 'x'@'%'; show grants for x", "alter user postgres with password 'x' superuser; select * from pg_shadow", "create table t(a decimal(5,2) not null default 1.5, b enum('a'), unique key k (a)) engine=x; show create table t",
		"prepare s from 'select ?'; execute s using @a", "select * from executable('id', TSV, 'a String')", "SHOW CREATE TABLE t FORMAT Vertical",
		"select a, row_number() over (partition by b order by a rows between 1 preceding and 2 following), sum(a) filter (where a > 1) over w from (values (1, 2), (3, 2)) t(a, b) window w as (order by a)",
		"create table t(a int unique, b text, unique (a, b)); create unique index i on t (b); insert into t values (1, 'x'), (1, 'y') on conflict (a) do update set b = excluded.b where t.b <> 'z'; update t set a = a + 1; explain select * from t where a = 1",
		"create sequence s increment 3; select nextval('s'), setval('s', 9, false), age(timestamp '2024-01-01', now()::timestamp), now() - interval '1 year 2 mons -3 days 04:05:06.7' * 2", "create role r; grant select on users to r; set role r; select * from users; reset role",
		"insert into t values (1, 'x') as n on duplicate key update b = values(b); replace into t values (1, 'y'); select date_add('2024-01-31', interval 1 month), datediff(now(), '2020-01-01'); analyze table t; create view v as select * from t; show full tables; show index from t"} {
		f.Add(q, uint8(0))
		f.Add(q, uint8(1))
	}
	deps, _, stop := testkit.Deps()
	f.Cleanup(stop)
	base := [3][]*DB{Company(deps.Machine, MySQL)(), Company(deps.Machine, Postgres)(), Company(deps.Machine, ClickHouse)()}
	users := [3][]wire.Account{Users(deps.Machine, MySQL), Users(deps.Machine, Postgres), Users(deps.Machine, ClickHouse)}
	f.Fuzz(func(t *testing.T, q string, d uint8) {
		if l := strings.ToLower(q); strings.Contains(l, "sleep") || strings.Contains(l, "benchmark") {
			return
		}
		k := Dialect(d % 3)
		s := &Session{D: k, Deps: deps, Sess: svc.NewSession(deps.Bus, "test", netip.MustParseAddrPort("198.51.100.9:1"), 1), Store: NewStore(k, base[k], users[k], &wire.Quota{}), DB: app, User: "u", Host: "h", ID: 9,
			Version: [3]string{"8.0.46", "PostgreSQL 16.16 (Ubuntu)", "24.8.14.39"}[k]}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		Params(q, k)
		s.Describe(ctx, q)
		s.Exec(ctx, q)
	})
}

// A query in FROM runs once, not for every row round it: a scanner that asks for a second and waits for three knows more
// than it should. One that needs the row runs for each.
func TestDerivedOnce(t *testing.T) {
	for d, sleep := range map[Dialect]string{MySQL: "SLEEP(0.3)", Postgres: "pg_sleep(0.3)"} {
		s, _ := open(t, d)
		from := "FROM (SELECT 1 AS n UNION ALL SELECT 2 UNION ALL SELECT 3) t"
		at := time.Now()
		if got := flat(s, "SELECT n "+from+" WHERE (SELECT 5 FROM (SELECT "+sleep+" AS z) a)=5"); got != "1\n2\n3" {
			t.Error(d, got)
		}
		if took := time.Since(at); took < 300*time.Millisecond || took > 800*time.Millisecond {
			t.Errorf("%v: one sleep took %s", d, took)
		}
	}
	s, _ := open(t, MySQL)
	if got := flat(s, "SELECT n, (SELECT m FROM (SELECT t.n*10 AS m) x) FROM (SELECT 1 AS n UNION ALL SELECT 2) t"); got != "1|10\n2|20" {
		t.Error(got)
	}
}
