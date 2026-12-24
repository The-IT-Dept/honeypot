// Package clickhouse is a pretend ClickHouse server, by its HTTP interface.
package clickhouse

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("clickhouse", New) }

const version = "24.8.14.39"

type service struct {
	d       svc.Deps
	sources wire.Sources[*sqldb.Store]
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	base := append(sqldb.Demo(d.Machine, sqldb.ClickHouse), &sqldb.DB{Name: "default"})
	s := &service{d: d}
	s.sources.New = func(q *wire.Quota) *sqldb.Store { return sqldb.NewStore(base, q) }
	return &httpx.Server{Handler: s.serve, Quarantine: d.Quarantine, Header: [][2]string{{"Date", ""}, {"Connection", "Keep-Alive"}},
		BadRequest: []byte("HTTP/1.1 400 Bad Request\r\nConnection: Close\r\n\r\n")}, wire.Options(d, "clickhouse")
}

const home = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ClickHouse Query</title></head><body><div id="inputs"><input id="url" type="text" value="http://localhost:8123/"><input id="user" type="text" value="default"><input id="password" type="password"></div><textarea autofocus id="query"></textarea><button id="run">Run</button></body></html>
`

func (s *service) serve(w *httpx.Response, r *http.Request) {
	text := func(code int, body string) {
		w.Set("Keep-Alive", "timeout=10")
		w.Send(code, "text/html; charset=UTF-8", body)
	}
	switch r.URL.Path {
	case "/":
	case "/ping", "/replicas_status":
		text(200, "Ok.\n")
		return
	case "/play", "/dashboard":
		text(200, home)
		return
	default:
		w.Set("Keep-Alive", "timeout=10")
		w.Send(404, "text/plain; charset=UTF-8", "There is no handle "+r.URL.Path+"\n\nUse / or /ping for health checks.\nOr /replicas_status for more sophisticated health checks.\n\nSend queries from your program with POST method or GET /?query=...\n\nUse clickhouse-client:\n\nFor interactive data analysis:\n    clickhouse-client\n\nFor batch query processing:\n    clickhouse-client --query='SELECT 1' > result\n    clickhouse-client < query > result\n")
		return
	}
	q := r.URL.Query()
	sql := strings.TrimSpace(q.Get("query"))
	if b := strings.TrimSpace(string(httpx.Body(r))); b != "" {
		sql = strings.TrimSpace(sql + "\n" + b)
	}
	if sql == "" && r.Method != http.MethodPost {
		text(200, "Ok.\n")
		return
	}
	s.query(w, r, sql)
}

// credentials finds the user in any of the three places a client may put one.
func credentials(r *http.Request) string {
	q := r.URL.Query()
	user, password := "default", ""
	if u, p, ok := r.BasicAuth(); ok {
		user, password = u, p
	} else if r.Header.Get("X-ClickHouse-User") != "" || r.Header.Get("X-ClickHouse-Key") != "" {
		user, password = r.Header.Get("X-ClickHouse-User"), r.Header.Get("X-ClickHouse-Key")
	} else if q.Has("user") || q.Has("password") {
		user, password = q.Get("user"), q.Get("password")
	} else {
		return user
	}
	if c := httpx.Conn(r); c != nil {
		wire.Login(c.Sess, user, password, true)
	}
	return user
}

var (
	asked   = regexp.MustCompile(`(?i)\bformat\s+(\w+)\s*;?\s*$`)
	insert  = regexp.MustCompile(`(?is)^insert\s[^']*?\bformat\s+(\w+)\s`)
	reading = regexp.MustCompile(`(?i)^(\s|/\*.*?\*/|\()*(select|show|describe|desc|exists|with|explain|use)\b`)
	names   = map[int]string{36: "BAD_ARGUMENTS", 46: "UNKNOWN_FUNCTION", 47: "UNKNOWN_IDENTIFIER", 57: "TABLE_ALREADY_EXISTS", 60: "UNKNOWN_TABLE", 62: "SYNTAX_ERROR", 73: "UNKNOWN_FORMAT",
		81: "UNKNOWN_DATABASE", 82: "DATABASE_ALREADY_EXISTS", 159: "TIMEOUT_EXCEEDED", 164: "READONLY", 210: "NETWORK_ERROR", 291: "DATABASE_ACCESS_DENIED"}
	status = map[int]int{46: 404, 47: 404, 60: 404, 62: 400, 73: 404, 81: 404}
)

func (s *service) query(w *httpx.Response, r *http.Request, sql string) {
	began, c, user := time.Now(), httpx.Conn(r), credentials(r)
	wire.Command(c.Sess, sql, "user", user)
	format := r.URL.Query().Get("default_format")
	if format == "" {
		format = r.Header.Get("X-ClickHouse-Format")
	}
	if m := asked.FindStringSubmatch(sql); m != nil {
		format = m[1]
	}
	if format == "" {
		format = "TabSeparated"
	}
	w.Set("Content-Type", "text/plain; charset=UTF-8")
	w.Set("X-ClickHouse-Server-Display-Name", s.d.Machine.Hostname)
	id := r.URL.Query().Get("query_id")
	if id == "" {
		h := []byte(wire.MD5(c.Sess.ID + sql))
		id = fmt.Sprintf("%s-%s-4%s-a%s-%s", h[:8], h[8:12], h[13:16], h[17:20], h[20:])
	}
	w.Set("X-ClickHouse-Query-Id", wire.OneLine(id, 200))
	fail := func(code int, msg string) {
		name := names[code]
		if name == "" {
			code, name = 36, names[36]
		}
		http := status[code]
		if http == 0 {
			http = 500
		}
		w.Set("X-ClickHouse-Exception-Code", strconv.Itoa(code))
		w.Set("Keep-Alive", "timeout=10")
		w.Send(http, "", fmt.Sprintf("Code: %d. DB::Exception: %s. (%s) (version %s (official build))\n", code, strings.TrimSuffix(msg, "."), name, version))
	}
	if sql == "" {
		fail(62, "Syntax error: failed at position 1 (end of query): . Expected one of: Query, Query with output, EXPLAIN, SELECT query")
		return
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !reading.MatchString(sql) {
		fail(164, "Cannot execute query in readonly mode. For queries over HTTP, method GET implies readonly. You should use method POST for modifying queries")
		return
	}
	db := r.URL.Query().Get("database")
	if db == "" {
		db = r.Header.Get("X-ClickHouse-Database")
	}
	x := &sqldb.Session{D: sqldb.ClickHouse, Deps: s.d, Sess: c.Sess, Store: s.sources.For(c.Sess.Src.Addr()), DB: "default", User: user, Host: c.Sess.Src.Addr().String(), Version: version}
	if db != "" {
		if e := x.UseDB(db); e != nil {
			fail(e.Code, e.Msg)
			return
		}
	}
	var last sqldb.Result
	if m := insert.FindStringSubmatch(sql); m == nil || strings.EqualFold(m[1], "values") {
		for _, last = range x.Exec(r.Context(), sql) {
			if last.Err != nil {
				fail(last.Err.Code, last.Err.Msg)
				return
			}
		}
	}
	w.Set("X-ClickHouse-Timezone", "Etc/UTC")
	w.Set("Keep-Alive", "timeout=10")
	w.Set("X-ClickHouse-Summary", fmt.Sprintf(`{"read_rows":"%d","read_bytes":"%d","written_rows":"%d","written_bytes":"0","total_rows_to_read":"0","result_rows":"0","result_bytes":"0","elapsed_ns":"%d"}`, max(1, len(last.Rows)), max(1, len(last.Rows)*64), last.Affected, time.Since(began).Nanoseconds()+600_000))
	if last.Cols == nil {
		return
	}
	body, kind, ok := render(format, last)
	if !ok {
		fail(73, "Unknown format "+wire.OneLine(format, 64))
		return
	}
	w.Set("X-ClickHouse-Format", format)
	w.Send(200, kind, body)
}

var kinds = [...]string{sqldb.Null: "Nullable(Nothing)", sqldb.Text: "String", sqldb.Int: "UInt64", sqldb.Float: "Float64", sqldb.Bool: "UInt8", sqldb.Time: "DateTime"}

// typed is a column's ClickHouse type, and whether JSON quotes its values.
func typed(r sqldb.Result, col int) (string, bool) {
	t := r.Cols[col].Type
	if t == sqldb.Int { // a small constant is the smallest type that holds it
		tiny := true
		for _, row := range r.Rows {
			n, err := strconv.Atoi(row[col].S)
			tiny = tiny && err == nil && n >= 0 && n < 256
		}
		if tiny && len(r.Rows) == 1 {
			return "UInt8", false
		}
		return "UInt64", true
	}
	return kinds[t], t == sqldb.Text || t == sqldb.Time
}

var (
	tsv = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r", "\x00", "\\0", "'", "\\'")
	csv = strings.NewReplacer(`"`, `""`)
)

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return strings.ReplaceAll(string(b), "/", `\/`)
}

// render writes a result in one of ClickHouse's formats.
func render(format string, r sqldb.Result) (body, contentType string, ok bool) {
	var b strings.Builder
	line := func(sep string, n int, cell func(i int) string) {
		for i := range n {
			if i > 0 {
				b.WriteString(sep)
			}
			b.WriteString(cell(i))
		}
		b.WriteByte('\n')
	}
	n := len(r.Cols)
	name := func(i int) string { return r.Cols[i].Name }
	kind := func(i int) string { t, _ := typed(r, i); return t }
	quoted := make([]bool, n)
	for i := range quoted {
		_, quoted[i] = typed(r, i)
	}
	value := func(row []sqldb.Value, i int) string { // for JSON
		switch {
		case row[i].T == sqldb.Null:
			return "null"
		case quoted[i] || row[i].T == sqldb.Text:
			return quoteJSON(row[i].S)
		}
		return row[i].S
	}
	low := strings.ToLower(strings.Replace(format, "TabSeparated", "TSV", 1))
	switch {
	case low == "null":
		return "", "text/plain; charset=UTF-8", true
	case strings.HasPrefix(low, "tsv"):
		if strings.Contains(low, "withnames") {
			line("\t", n, func(i int) string { return tsv.Replace(name(i)) })
		}
		if strings.HasSuffix(low, "andtypes") {
			line("\t", n, kind)
		}
		for _, row := range r.Rows {
			line("\t", n, func(i int) string {
				if row[i].T == sqldb.Null {
					return `\N`
				}
				if strings.HasPrefix(low, "tsvraw") {
					return row[i].S
				}
				return tsv.Replace(row[i].S)
			})
		}
		return b.String(), "text/tab-separated-values; charset=UTF-8", true
	case strings.HasPrefix(low, "csv"):
		if strings.Contains(low, "withnames") {
			line(",", n, func(i int) string { return `"` + csv.Replace(name(i)) + `"` })
		}
		for _, row := range r.Rows {
			line(",", n, func(i int) string {
				switch row[i].T {
				case sqldb.Null:
					return `\N`
				case sqldb.Text, sqldb.Time:
					return `"` + csv.Replace(row[i].S) + `"`
				}
				return row[i].S
			})
		}
		return b.String(), "text/csv; charset=UTF-8; header=" + map[bool]string{true: "present", false: "absent"}[strings.Contains(low, "withnames")], true
	case low == "jsoneachrow", low == "jsoncompacteachrow":
		for _, row := range r.Rows {
			if low == "jsoneachrow" {
				b.WriteByte('{')
			} else {
				b.WriteByte('[')
			}
			for i := range n {
				if i > 0 {
					b.WriteByte(',')
				}
				if low == "jsoneachrow" {
					b.WriteString(quoteJSON(name(i)) + ":")
				}
				b.WriteString(value(row, i))
			}
			if low == "jsoneachrow" {
				b.WriteString("}\n")
			} else {
				b.WriteString("]\n")
			}
		}
		return b.String(), "application/x-ndjson; charset=UTF-8", true
	case low == "json", low == "jsoncompact":
		b.WriteString("{\n\t\"meta\":\n\t[\n")
		for i := range n {
			fmt.Fprintf(&b, "\t\t{\n\t\t\t\"name\": %s,\n\t\t\t\"type\": %q\n\t\t}%s\n", quoteJSON(name(i)), kind(i), comma(i, n))
		}
		b.WriteString("\t],\n\n\t\"data\":\n\t[\n")
		for k, row := range r.Rows {
			if low == "jsoncompact" {
				b.WriteString("\t\t[")
				for i := range n {
					b.WriteString(value(row, i) + strings.Replace(comma(i, n), ",", ", ", 1))
				}
				b.WriteString("]" + comma(k, len(r.Rows)) + "\n")
				continue
			}
			b.WriteString("\t\t{\n")
			for i := range n {
				b.WriteString("\t\t\t" + quoteJSON(name(i)) + ": " + value(row, i) + comma(i, n) + "\n")
			}
			b.WriteString("\t\t}" + comma(k, len(r.Rows)) + "\n")
		}
		fmt.Fprintf(&b, "\t],\n\n\t\"rows\": %d,\n\n\t\"statistics\":\n\t{\n\t\t\"elapsed\": 0.00110423,\n\t\t\"rows_read\": %d,\n\t\t\"bytes_read\": %d\n\t}\n}\n", len(r.Rows), max(1, len(r.Rows)), max(1, len(r.Rows)*64))
		return b.String(), "application/json; charset=UTF-8", true
	case low == "vertical", strings.HasPrefix(low, "pretty"):
		for k, row := range r.Rows {
			head := fmt.Sprintf("Row %d:", k+1)
			b.WriteString(head + "\n" + strings.Repeat("─", len(head)) + "\n")
			for i := range n {
				b.WriteString(name(i) + ": " + row[i].S + "\n")
			}
			if k < len(r.Rows)-1 {
				b.WriteByte('\n')
			}
		}
		return b.String(), "text/plain; charset=UTF-8", true
	}
	return "", "", false
}

func comma(i, n int) string {
	if i < n-1 {
		return ","
	}
	return ""
}
