package sqldb

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// functions are the names that the source of the evaluator has a case for.
func functions(t *testing.T) (l []string) {
	t.Helper()
	for _, f := range []string{"funcs.go", "special.go", "pg.go", "mysql.go", "clickhouse.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range regexp.MustCompile(`(?m)^\tcase (".*"):`).FindAllStringSubmatch(string(b), -1) {
			for _, n := range regexp.MustCompile(`"([a-z_0-9]+)"`).FindAllStringSubmatch(c[1], -1) {
				l = append(l, n[1])
			}
		}
	}
	slices.Sort(l)
	return slices.DeleteFunc(slices.Compact(l), func(s string) bool { return strings.Contains(s, "sleep") })
}

func TestBombs(t *testing.T) {
	big := []string{"repeat('a',16000000)", "repeat(',',16000000)", "repeat('ab,',5000000)", "repeat('%',1000000)", "repeat(char(1),4000000)", "repeat('é',7000000)", "concat('[',repeat('0,',7000000),'0]')", "concat(repeat('[',4000000),repeat(']',4000000))",
		"concat('{',repeat(',',15000000),'}')", "repeat(chr(92),16000000)", "2000000000", "-1", "0", "''", "','", "'a'", "'(a|b)*a(a|b){20}'", "'%a%a%a%a%a%a%b'", "'escape'", "'hex'", "'base64'", "'g'", "repeat('x',1000000)", "null"}
	for d, name := range map[Dialect]string{MySQL: "mysql", Postgres: "postgres", ClickHouse: "clickhouse"} {
		t.Run(name, func(t *testing.T) {
			s, stop := open(t, d)
			defer stop()
			run := func(ctx context.Context, sql string) { s.Exec(ctx, sql); s.Done() }
			bomb.Lang{Values: big, Funcs: functions(t), Call: func(n string, a []string) string { return n + "(" + strings.Join(a, ",") + ")" },
				Whole: func(x string) string { return "select " + x }, Run: run}.Sweep(t, 2)
			rows := "(with recursive r(i) as (select 1 union all select i+1 from r where i<1500) select i from r)"
			if d == ClickHouse {
				rows = "(select number i from numbers(1500))"
			}
			// What one request may make is so little that rows cannot have long texts: x and y are short here, and in the
			// second round there is one row, and the request comes twenty times.
			whole := func(x string) string {
				return "select " + x + " from (select repeat('a',5000) x) a, (select repeat('a,b',1000) y) b, " + rows + " c"
			}
			again := func(x string) string {
				return "select " + x + " from (select repeat('a',4000000) x) a, (select repeat('a,b',300000) y) b, (select 1 i) c"
			}
			l := bomb.Lang{Funcs: functions(t), Call: func(n string, a []string) string { return n + "(" + strings.Join(a, ",") + ")" }, Run: run}
			args := [][]string{{"x"}, {"x", "x"}, {"x", "i"}, {"x", "2", "3999990"}, {"i", "x"}, {"y", "','", "'bbb'"}, {"y", "','", "2"}, {"x", "'a'", "'\\\\0'"}, {"','", "x", "y"}, {"i"}, {"i", "i"}, {"x", "'hex'"}, {"x", "8000000", "y"}}
			l.Keep(t, whole, args...)
			l.Call = func(f string, _ []string) string { return f }
			l.Funcs = []string{"concat(x,i)", "x like '%a%b'", "x like y", "x = concat(x,'')", "x < y", "i+i", "case when i>1 then x else y end", "(select x)", "cast(x as char)", "cast(i as char)", "x in (y,x)", "coalesce(null,x)", "count(*)", "max(x)", "min(concat(x,i))", "count(distinct x)", "x, y, i", "*"}
			l.Keep(t, whole, nil)
			l.Run = func(ctx context.Context, sql string) {
				for i := 0; i < 20 && ctx.Err() == nil; i++ {
					run(ctx, sql)
				}
			}
			l.Keep(t, again, nil)
			l.Funcs, l.Call = functions(t), func(n string, a []string) string { return n + "(" + strings.Join(a, ",") + ")" }
			l.Keep(t, again, args...)
		})
	}
}

func TestQueriesThatMultiply(t *testing.T) {
	if raced.On || testing.Short() {
		t.Skip("it measures memory and time")
	}
	long := "(select repeat('a',16000000) x) a"
	for d, name := range map[Dialect]string{MySQL: "mysql", Postgres: "postgres"} {
		s, stop := open(t, d)
		n := "(with recursive r(i) as (select 1 union all select i+1 from r where i<20000) select i from r) b"
		for _, sql := range []string{
			"select regexp_replace(repeat('a',1000000),'^.*$',repeat('\\&',20000))",
			"select count(*) from " + long + "," + n + " group by x,i",
			"select x,i from " + long + "," + n,
			"select distinct x,i from " + long + "," + n,
			"select i from " + long + "," + n + " union select x from " + long,
			"select i from " + long + "," + n + " order by x, i",
			"select md5(x) from " + long + "," + n,
			"select count(*) from " + long + "," + n + " where x like '%a%a%a%a%a%a%a%b'",
			"select count(*) from " + long + "," + n + " where char_length(x)=i or upper(x)=lower(x)",
			"select count(*) from " + n + "," + strings.ReplaceAll(n, " b", " c") + "," + strings.ReplaceAll(n, " b", " d"),
			"with recursive r(x) as (select 'a' union all select concat(x,x) from r) select * from r",
			"with recursive r(x,y) as (select 1,1 union select x+1,y from r) select count(*) from r",
			"select group_concat(x) from " + long + "," + n,
			"select string_agg(x, repeat('b',100000)) from " + long + "," + n,
			"select max(x), min(x), count(distinct x) from " + long + "," + n,
			"select " + strings.Repeat("(", 10_000) + "1" + strings.Repeat(")", 10_000),
			"select " + strings.Repeat("(select ", 5_000) + "1" + strings.Repeat(")", 5_000),
			"select 1" + strings.Repeat("+1", 2_000_000),
			"select '" + strings.Repeat("a", 15<<20) + "'",
			strings.Repeat("select repeat('a',10000000);", 400),
			"select " + strings.Repeat("repeat('a',1000000)||", 5000) + "''",
			"insert into t select x from " + long + "," + n,
			"create table zz as select x,i from " + long + "," + n,
			"copy (select x from " + long + ") to stdout with (format csv, quote 'a')",
			"values " + strings.Repeat("(1),", 1_000_000) + "(1)",
			"select regexp_replace(x,'a',repeat('b',1000),'g') from " + long,
			"select x from " + long + " where x ~ '(a|aa)*b{1000}(a?){500}'",
			"do $$ begin loop perform repeat('a',10000000); end loop; end $$",
		} {
			bomb.Run(t, name+": "+sql, func(ctx context.Context) {
				r := s.Exec(ctx, sql)
				if s.Done(); len(r) > 0 && r[len(r)-1].Err != nil {
					t.Logf("%.90s: %.90s", sql, r[len(r)-1].Err.Msg)
				}
			})
		}
		stop()
	}
}

// A client has a clock: a limit of steps or memory that is reached at once is not told as one of time.
func TestALimitIsNotToldAsTime(t *testing.T) {
	for d, want := range map[Dialect]string{MySQL: "Out of sort memory", Postgres: "out of memory", ClickHouse: "Memory limit (total) exceeded"} {
		s, stop := open(t, d)
		r := s.Exec(t.Context(), "select length(repeat('a',10000000000))")
		if s.Done(); len(r) != 1 || r[0].Err == nil || !strings.HasPrefix(r[0].Err.Msg, want) {
			t.Errorf("%+v", r)
		}
		stop()
	}
}
