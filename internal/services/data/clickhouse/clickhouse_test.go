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
		{"GET", "SELECT version()", "\r\n\r\n" + version + "\n"},
		{"GET", "SELECT 1 AS a, 'x/y' AS b FORMAT JSONEachRow", `{"a":1,"b":"x\/y"}` + "\n"},
		{"GET", "SELECT name FROM system.databases ORDER BY name FORMAT CSV", "\"billing\"\n\"default\"\n"},
		{"GET", "DROP TABLE billing.customers", "Code: 164. DB::Exception: Cannot execute query in readonly mode."},
		{"GET", "SELECT * FROM nope", "HTTP/1.1 404 Not Found"},
		{"GET", "SELECT 1 FORMAT Nonsense", "(UNKNOWN_FORMAT)"},
		{"POST", "DROP TABLE billing.customers", "X-ClickHouse-Summary"},
		{"GET", "SHOW TABLES FROM billing", "\r\n\r\npayments\n"},
	} {
		if got, _ := ask(t, s, q.method, q.sql, ""); !strings.Contains(got, q.want) {
			t.Errorf("%s: %q", q.sql, got)
		}
	}
}

func TestLogin(t *testing.T) {
	got, ev := ask(t, wiretest.Make(t, New), "POST", "SELECT currentUser()", "X-ClickHouse-User: admin\r\nX-ClickHouse-Key: letmein\r\n")
	if !strings.HasSuffix(got, "\r\n\r\nadmin\n") {
		t.Errorf("%q", got)
	}
	wiretest.Login(t, ev, "admin", "letmein")
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "SELECT currentUser()" })
	// A query that would have the server fetch something is recorded and goes nowhere.
	got, ev = ask(t, wiretest.Make(t, New), "GET", "SELECT * FROM url('http://192.0.2.1/x', CSV, 'a String')", "")
	if !strings.Contains(got, "Code: 210") {
		t.Errorf("%q", got)
	}
	wiretest.Find(t, ev, event.Forward, nil)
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
