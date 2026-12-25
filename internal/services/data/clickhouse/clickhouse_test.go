package clickhouse

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func ask(t *testing.T, s any, method, sql, more string) (string, []event.Event) {
	t.Helper()
	c := wiretest.Dial(t, s, "clickhouse")
	body := ""
	if method == "POST" {
		body, sql = sql, ""
	}
	c.Send(method + " /?query=" + url.QueryEscape(sql) + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + more + "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
	return c.All(), c.End()
}

func TestQueries(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "clickhouse")
	c.Send("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if got := c.Until("Ok.\n"); !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\nDate: ") {
		t.Errorf("%q", got)
	}
	c.End()
	for _, q := range []struct{ method, sql, want string }{
		{"GET", "SELECT version()", "\r\n" + version + "\n"},
		{"GET", "SELECT 1 AS a, 'x/y' AS b FORMAT JSONEachRow", `{"a":1,"b":"x\/y"}` + "\n"},
		{"GET", "SELECT name FROM system.databases ORDER BY name FORMAT CSV", "\"default\"\n\"information_schema\"\n"},
		{"GET", "DROP TABLE default.customers", "Code: 164. DB::Exception: Cannot execute query in readonly mode."},
		{"GET", "SELECT * FROM nope", "HTTP/1.1 404 Not Found"},
		{"GET", "SELECT 1 FORMAT Nonsense", "(UNKNOWN_FORMAT)"},
		{"POST", "CREATE TABLE t (a Int32, b String) ENGINE=MergeTree ORDER BY a", "X-ClickHouse-Summary"},
		{"GET", "SHOW TABLES", "\r\nt\n"},
		{"GET", "SELECT 1 AS a, 'b' c FORMAT PrettyCompact", "   ┌─a─┬─c─┐\n1. │ 1 │ b │\n   └───┴───┘\n"},
		{"GET", "SELECT 1 AS a, 'b' c FORMAT Pretty", "   ┏━━━┳━━━┓\n   ┃ a ┃ c ┃\n   ┡━━━╇━━━┩\n1. │ 1 │ b │\n   └───┴───┘\n"},
		{"GET", "SELECT 1,300,70000,-1,-200,1.5,NULL FORMAT TSVWithNamesAndTypes", "\nUInt8\tUInt16\tUInt32\tInt8\tInt16\tFloat64\tNullable(Nothing)\n"},
		{"GET", "SELECT count() FROM system.databases FORMAT JSONEachRow", "{\"count()\":\"5\"}\n"}, // this version quotes numbers of 64 bits
		{"GET", "SELECT query,interface FROM system.processes FORMAT JSONEachRow", `"interface":2`},
		{"POST", "SELECT * FROM executable('id', TSV, 'a String')", "Code: 1. DB::Exception: Executable file id does not exist inside user scripts folder /var/lib/clickhouse/user_scripts/. (UNSUPPORTED_METHOD) (version 24.8.14.39 (official build))\n"},
		{"GET", "SELECT * FROM system.nope", "Code: 60. DB::Exception: Unknown table expression identifier 'system.nope' in scope SELECT * FROM system.nope. (UNKNOWN_TABLE)"},
		{"GET", "SELECT * FROM nodb.t", "Code: 81. DB::Exception: Database nodb does not exist. (UNKNOWN_DATABASE)"},
		{"GET", "SELECT 1+1, 2*(3-1) FORMAT TSVWithNames", "\nplus(1, 1)\tmultiply(2, minus(3, 1))\n2\t4\n"},
		{"GET", "SHOW VARIABLES", "HTTP/1.1 400 Bad Request"},
	} {
		if got, _ := ask(t, s, q.method, q.sql, ""); !strings.Contains(got, q.want) {
			t.Errorf("%s: %q", q.sql, got)
		}
	}
}

func TestLogin(t *testing.T) {
	got, ev := ask(t, wiretest.Make(t, New), "POST", "SELECT currentUser()", "X-ClickHouse-User: admin\r\nX-ClickHouse-Key: letmein\r\n")
	if !strings.Contains(got, "\r\nadmin\n") {
		t.Errorf("%q", got)
	}
	wiretest.Login(t, ev, "admin", "letmein")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "SELECT currentUser()" })
	// The user has one password from then on.
	s := wiretest.Make(t, New)
	ask(t, s, "POST", "SELECT 1", "X-ClickHouse-User: admin\r\nX-ClickHouse-Key: letmein\r\n")
	if got, _ := ask(t, s, "POST", "SELECT 1", "X-ClickHouse-User: admin\r\nX-ClickHouse-Key: other\r\n"); !strings.HasPrefix(got, "HTTP/1.1 403 ") || !strings.Contains(got, "Code: 516. DB::Exception: admin: Authentication failed: password is incorrect, or there is no user with such name. (AUTHENTICATION_FAILED)") {
		t.Errorf("a wrong password: %q", got)
	}
	// A query that would have the server fetch something is recorded and goes nowhere.
	got, ev = ask(t, wiretest.Make(t, New), "GET", "SELECT * FROM url('http://192.0.2.1/x', CSV, 'a String')", "")
	if !strings.Contains(got, "Code: 1000") {
		t.Errorf("%q", got)
	}
	wiretest.Find(t, ev, event.Forward, nil)
}

// One wide value makes every row as wide, and a long name is in every row.
func TestAnswersThatMultiply(t *testing.T) {
	s := wiretest.Make(t, New)
	rows := "WITH RECURSIVE r AS (SELECT 1 AS i UNION ALL SELECT i+1 FROM r WHERE i<15000) SELECT "
	for _, sql := range []string{
		rows + "CASE WHEN i=1 THEN repeat('a',900000) ELSE 'b' END AS a, i FROM r FORMAT Pretty",
		rows + "i AS `" + strings.Repeat("n", 60_000) + "` FROM r FORMAT JSON",
	} {
		if got, _ := ask(t, s, "POST", sql, ""); !strings.Contains(got, "(MEMORY_LIMIT_EXCEEDED)") {
			t.Errorf("%d bytes: %.300q", len(got), got)
		}
	}
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\nx", "GET /?query=%ff%fe HTTP/1.1\r\n\r\n", "POST /?database=x HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
}

func FuzzServe(f *testing.F) {
	for _, k := range []string{"TSVWithNamesAndTypes", "CSVWithNames", "JSON", "JSONCompact", "JSONEachRow", "Vertical", "Null", "TSVRaw"} {
		f.Add(k, "SELECT 1 AS a, 'b' AS c, NULL AS d, 1.5 AS e UNION ALL SELECT 300, '\t\"', NULL, 2")
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, format, sql string) {
		if l := strings.ToLower(sql); strings.Contains(l, "sleep") || strings.Contains(l, "benchmark") {
			return
		}
		wiretest.Script(t, s, []byte("POST /?default_format="+url.QueryEscape(format)+" HTTP/1.1\r\nContent-Length: "+strconv.Itoa(len(sql))+"\r\n\r\n"+sql))
	})
}
