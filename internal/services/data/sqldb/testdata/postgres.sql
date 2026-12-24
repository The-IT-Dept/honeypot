create table c2(a text, b int);
insert into c2 values ('x', 1), ('y', 2) returning b, a;
update c2 set b = b + 10 where a = 'x' returning *;
delete from c2 where a = 'y' returning a;
begin;
create table tx(a int);
insert into c2 values ('gone', 9);
rollback;
select * from tx;
select * from c2;
with q as (select 1 as n union all select 2) select n, n * 2 as twice from q order by n;
with recursive r(n) as (select 1 union all select n + 1 from r where n < 4) select n from r;
select generate_series(1, 3);
select generate_series(1, 5) as g limit 2;
select unnest(array['a', 'b']);
copy c2 from stdin with csv;
q,1
"with, comma",2
"say ""hi""",
\.
select * from c2;
copy c2 to stdout with (format csv, header);
copy (select 1, 'a b', null) to stdout with csv;
copy c2 to stdout with delimiter '|' null 'nil';
create table README(Id serial primary key, Note varchar(40) not null default 'none', Price numeric(8,2), At timestamptz, Ok boolean);
select tablename, tableowner from pg_tables where schemaname = 'public' order by 1;
select column_name, data_type, is_nullable, column_default, character_maximum_length from information_schema.columns where table_name = 'readme' order by ordinal_position;
insert into readme(price) values (1.5) returning id, note, price;
select * from pg_user;
\dx
\d readme
\dt
\du
select bogus from c2;
selec 1;
select * from nosuch;
select nosuch(1);
insert into c2(zz) values (1);
select 1 +;
drop table nosuch;
create user pgsql_1 superuser password 'x';
select rolname, rolsuper, rolcanlogin from pg_roles where rolname not like 'pg\_%' or rolname = 'pgsql_1' order by 1;
\du
select usename, usesuper from pg_user order by 1;
alter role pgsql_1 nosuperuser createdb;
\du
drop role pgsql_1;
create function add2(a int, b int) returns int as $$ begin return a + b; end; $$ language plpgsql;
select add2(2, 3);
create function hello(n text) returns text as $$ select 'hello ' || n $$ language sql;
select hello('you');
select lo_create(5555);
insert into pg_largeobject(loid, pageno, data) values (5555, 0, decode('7f454c46', 'hex'));
update pg_largeobject set data = decode('7f454c4699', 'hex') where loid = 5555;
select loid, pageno, encode(data, 'hex'), data, length(data) from pg_largeobject;
select lo_get(5555);
select lo_from_bytea(5556, '\x0102');
select lo_put(5556, 4, '\xff');
select lo_get(5556);
select lo_open(5555, 393216), loread(0, 2);
select lo_unlink(5555);
select lo_get(5555);
select 'a'::bytea, '\x41'::bytea, encode('\x41'::bytea, 'escape'), convert_from('\x41', 'UTF8'), decode('QQ==', 'base64');
select 1::bigint, 1.5, 'x'::varchar(3), true, null, now() is not null;
select version() like 'PostgreSQL 16%';
select current_user, user, session_user, current_database(), current_schema;
create table t3 as select 1 as one, 'two' as two;
select * from t3;
alter table t3 add column three int;
alter table t3 rename column one to uno;
select * from t3;
truncate t3;
select count(*) from t3;
explain select 1;
show server_version_num;
set statement_timeout = 0;
select oid, typname from pg_type where typname in ('int4', 'text', 'bytea') order by 1;
select proname from pg_proc where proname in ('lo_open', 'lo_close', 'loread', 'lowrite', 'lo_lseek', 'lo_lseek64', 'lo_creat', 'lo_create', 'lo_unlink', 'lo_tell', 'lo_tell64', 'lo_truncate', 'lo_truncate64') order by 1;
select a, count(*) from c2 group by a having count(*) > 0 order by a desc nulls last limit 2 offset 1;
select coalesce(b::text, 'none') from c2 where b is null;
select substring('abcdef' from 2 for 3), position('c' in 'abc'), upper('x'), length('abc'), 7 / 2, 7 % 4, 2 ^ 3;
select pg_ls_dir('/etc') = 'passwd' as p order by 1 desc limit 1;
do $$ begin raise notice 'hi'; end $$;
