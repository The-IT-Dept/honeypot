package sqldb

import (
	"strings"
	"testing"
)

// A role of an application reads and changes what is in its database, and no more. The first superuser stays one.
func TestApplicationRoles(t *testing.T) {
	s, _ := open(t, Postgres)
	s.User = "postgres"
	wants(t, s, "select string_agg(rolname, ' ' order by oid) from pg_roles where rolsuper", "postgres",
		`alter user "postgres" with nosuperuser nocreaterole`, "ERR permission denied to alter role",
		"copy (select 1) to program 'true'", "", // which it may still do
		"select datname from pg_database where pg_get_userbyid(datdba) = datname order by 1", strings.Join(sorted(app, "mlflow", "postgres"), "\n"))
	s.User = "gateway"
	wants(t, s, "select count(*) > 0 from jobs", "t", "select current_setting('is_superuser')", "off", "update jobs set kind = 'x' where id = 1", "",
		"copy (select 1) to program 'id'", "ERR permission denied to COPY to or from an external program",
		"create table note (t text)", "ERR permission denied for schema public", "drop table jobs", "ERR must be owner of table jobs",
		"select rolpassword from pg_authid", "ERR permission denied for table pg_authid", "set role postgres", `ERR permission denied to set role "postgres"`)
	s.User = app
	wants(t, s, "create table note (t text)", "", "select tableowner from pg_tables where tablename = 'note'", app, "drop table note", "", "alter table jobs drop column kind", "")
	s.DB = "mlflow"
	wants(t, s, "select * from runs", "ERR permission denied for table runs")
}

func sorted(l ...string) []string {
	for i := range l {
		for j := i; j > 0 && l[j] < l[j-1]; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
	return l
}

// Functions belong to one database, go with it, and pg_dump finds the language of each.
func TestFunctionsOfADatabase(t *testing.T) {
	s, _ := open(t, Postgres)
	s.User = "postgres"
	const list = "select p.proname, l.lanname, pg_get_functiondef(p.oid) <> '' from pg_catalog.pg_proc p, pg_catalog.pg_language l where l.oid = p.prolang and p.pronamespace = 2200 order by 1"
	wants(t, s, "create database zz", "")
	s.DB = "zz"
	wants(t, s, "create function g(i int) returns text language plpgsql as $$ begin return 1; end $$", "", "create extension plpython3u; create function h(c text) returns text as 'x' language plpython3u", "",
		list, "g|plpgsql|t\nh|plpython3u|t")
	again(t, s)
	wants(t, s, "select g(2)", "1", list, "g|plpgsql|t\nh|plpython3u|t")
	s.DB = "postgres"
	wants(t, s, list, "", "select g(2)", "ERR function g(integer) does not exist", "drop database zz", "", "create database zz", "")
	s.DB = "zz"
	wants(t, s, list, "")
}

// What a table is besides its rows is there after a restart.
func TestDefinitionsAreKept(t *testing.T) {
	s, _ := open(t, Postgres)
	s.DB, s.User = "postgres", "postgres"
	wants(t, s, "create table k (a int, b text, constraint odd primary key (a), unique (b)); create index on k (b, a); create sequence sq increment 5; create view v as select a from k; create role r; grant select on k to r; insert into k values (1, 'x')", "",
		"select nextval('sq')", "1")
	again(t, s)
	wants(t, s, "insert into k values (1, 'y')", `ERR duplicate key value violates unique constraint "odd"`, "insert into k values (2, 'x')", `ERR duplicate key value violates unique constraint "k_b_key"`,
		"insert into k values (2, null), (3, null)", "", "select count(*) from v", "3", "select nextval('sq')", "6", "select relacl from pg_class where relname = 'k'", "{postgres=arwdDxt/postgres,r=r/postgres}",
		"alter table k drop column b", "", "select indexname from pg_indexes where tablename = 'k'", "odd",
		"create table l (like k); insert into l values (1), (1)", "")
	r := s.Exec(t.Context(), "copy k from stdin")
	if _, e := r[0].Copy.Take(t.Context(), "8\n1\n"); e == nil || e.State != "23505" || e.Where != "COPY k, line 2" {
		t.Errorf("a COPY with a key twice: %+v", e)
	}
	wants(t, s, "select count(*) from k", "3")
}

func TestClickHouseGroups(t *testing.T) {
	s, _ := open(t, ClickHouse)
	s.DB = "default"
	wants(t, s, "create table g (a Int32, b String) engine = MergeTree order by a", "", "insert into g values (1, 'x'), (1, 'y'), (2, 'y')", "", // a sorting key may repeat
		"select a, groupArray(b), uniq(b) from g group by a order by a", "1|['x','y']|2\n2|['y']|1", "select groupUniqArray(b) from g", "['x','y']",
		"select a, row_number() over (order by b desc) from g order by 2 limit 1", "1|1")
	if got := flat(s, "select noSuchThing(1)"); !strings.Contains(got, "Function with name 'noSuchThing' does not exist") {
		t.Errorf("%q", got)
	}
}

// What the catalogue says of sizes, and of names once pg_dump has emptied the search path.
func TestSizesAndPaths(t *testing.T) {
	s, _ := open(t, Postgres)
	wants(t, s, "select pg_size_pretty(10239::bigint), pg_size_pretty(10240::bigint), pg_size_pretty(15000::bigint), pg_size_pretty(20480::bigint), pg_size_pretty(1048576::bigint), pg_size_pretty(10485760::bigint), pg_size_pretty(16106127360::bigint)", "10239 bytes|10 kB|15 kB|20 kB|1024 kB|10 MB|15 GB",
		"create table sz (a int)", "", "select pg_table_size('sz'::regclass), pg_relation_size('sz'::regclass)", "0|0", "insert into sz values (1)", "", "select pg_table_size('sz'::regclass), pg_relation_size('sz'::regclass)", "8192|8192",
		"create table se (id serial, b text)", "", "grant all on se to gateway", "", "select relacl from pg_class where relname = 'se_id_seq'", "{root=rwU/root,gateway=rwU/root}",
		"select current_schemas(true), current_schemas(false), current_schema()", "{pg_catalog,public}|{public}|public",
		"select pg_get_expr(adbin, adrelid) from pg_attrdef where adrelid = 'se'::regclass", "nextval('se_id_seq'::regclass)",
		"select set_config('search_path', '', false)", "", "select current_schemas(false), current_schema()", "{}|NULL",
		"select pg_get_expr(adbin, adrelid) from pg_attrdef where adrelid = 'se'::regclass", "nextval('public.se_id_seq'::regclass)")
}

// TestSequencesOfADump: pg_dump writes out every option of a sequence, and what it wrote is read in again.
func TestSequencesOfADump(t *testing.T) {
	s, _ := open(t, Postgres)
	wants(t, s, "CREATE SEQUENCE public.d_seq\n    AS integer\n    START WITH 1\n    INCREMENT BY 1\n    NO MINVALUE\n    NO MAXVALUE\n    CACHE 1", "",
		"select setval('public.d_seq', 7, true)", "7", "select nextval('d_seq')", "8",
		"create sequence e_seq increment 5 no cycle start 10", "", "select nextval('e_seq')", "10", "select nextval('e_seq')", "15")
	m, _ := open(t, MySQL)
	wants(t, m, "create table n (id int auto_increment primary key, k int unique)", "", "insert into n (k) values (1)", "")
	m.Exec(t.Context(), "insert into n (k) values (1)") // fails, and its number is gone all the same
	wants(t, m, "insert into n (k) values (2)", "", "select max(id) from n", "3")
}
