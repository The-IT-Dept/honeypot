// Package clickhouse is a pretend ClickHouse server, by its HTTP interface.
package clickhouse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("clickhouse", New) }

const version = "24.8.14.39"

// maxAnswer is how long the text of a result may be.
const maxAnswer = 16 << 20

var errAnswer = errors.New("the answer is too long")

type service struct {
	d       svc.Deps
	sources *wire.Sources[*sqldb.Store]
}

// New makes the service. It has no options.
func New(d svc.Deps) (any, error) {
	s := &service{d: d}
	s.sources = wire.SourcesOf(d, "clickhouse", sqldb.Opener(d.Machine, sqldb.ClickHouse))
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
	q := httpx.Query(r)
	sql := strings.TrimSpace(q.Get("query"))
	if b := httpx.Body(r); len(b) > 0 {
		if sql = strings.TrimSpace(sql + "\n" + string(b)); len(b) > 64<<10 {
			wire.Keep(s.d, httpx.Conn(r).Sess, string(b), "query")
		}
	}
	if sql == "" && r.Method != http.MethodPost {
		text(200, "Ok.\n")
		return
	}
	s.query(w, r, sql)
}

// credentials finds the user in any of the three places a client may put one, and reports whether the password is right.
func (s *service) credentials(r *http.Request, users *wire.Accounts) (string, bool) {
	q := httpx.Query(r)
	user, password := "default", ""
	if u, p, ok := r.BasicAuth(); ok {
		user, password = u, p
	} else if r.Header.Get("X-ClickHouse-User") != "" || r.Header.Get("X-ClickHouse-Key") != "" {
		user, password = r.Header.Get("X-ClickHouse-User"), r.Header.Get("X-ClickHouse-Key")
	} else if q.Has("user") || q.Has("password") {
		user, password = q.Get("user"), q.Get("password")
	} else {
		return user, true // nobody has set one for default, as after a plain installation
	}
	return user, users.Password(s.d, httpx.Conn(r).Sess, user, password, user == "default")
}

var (
	asked   = regexp.MustCompile(`(?i)\bformat\s+(\w+)\s*;?\s*$`)
	insert  = regexp.MustCompile(`(?is)^insert\s[^']*?\bformat\s+(\w+)\s`)
	reading = regexp.MustCompile(`(?i)^(\s|/\*.*?\*/|\()*(select|show|describe|desc|exists|with|explain|use)\b`)
	names   = map[int]string{1: "UNSUPPORTED_METHOD", 13: "BAD_TYPE_OF_FIELD", 48: "NOT_IMPLEMENTED", 107: "FILE_DOESNT_EXIST", 516: "AUTHENTICATION_FAILED", 1000: "POCO_EXCEPTION", 36: "BAD_ARGUMENTS", 46: "UNKNOWN_FUNCTION", 47: "UNKNOWN_IDENTIFIER", 57: "TABLE_ALREADY_EXISTS", 60: "UNKNOWN_TABLE", 62: "SYNTAX_ERROR", 73: "UNKNOWN_FORMAT",
		81: "UNKNOWN_DATABASE", 82: "DATABASE_ALREADY_EXISTS", 159: "TIMEOUT_EXCEEDED", 164: "READONLY", 210: "NETWORK_ERROR", 241: "MEMORY_LIMIT_EXCEEDED", 291: "DATABASE_ACCESS_DENIED"}
	status = map[int]int{516: 403, 48: 501, 159: 408, 46: 404, 47: 404, 60: 404, 62: 400, 73: 404, 81: 404}
)

func (s *service) query(w *httpx.Response, r *http.Request, sql string) {
	began, c, store := time.Now(), httpx.Conn(r), s.sources.For(httpx.Conn(r).Sess.Src.Addr())
	user, in := s.credentials(r, store.Accounts)
	wire.Command(c.Sess, sql, "user", user)
	format := httpx.Query(r).Get("default_format")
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
	if r.ProtoAtLeast(1, 1) {
		w.Set("Transfer-Encoding", "chunked")
	}
	defer w.Flush()
	summary := func(rows, written int) {
		w.Set("X-ClickHouse-Summary", fmt.Sprintf(`{"read_rows":"%d","read_bytes":"%d","written_rows":"%d","written_bytes":"%d","total_rows_to_read":"0","result_rows":"0","result_bytes":"0","elapsed_ns":"%d"}`, rows, rows*64, written, written*64, time.Since(began).Nanoseconds()+200_000))
	}
	if !in {
		msg := "Code: 516. DB::Exception: " + wire.OneLine(user, 200) + ": Authentication failed: password is incorrect, or there is no user with such name"
		if user == "default" {
			msg += ".\n\nIf you have installed ClickHouse and forgot password you can reset it in the configuration file.\nThe password for default user is typically located at /etc/clickhouse-server/users.d/default-password.xml\nand deleting this file will reset the password.\nSee also /etc/clickhouse-server/users.xml on the server where ClickHouse is installed.\n\n"
		}
		w.Set("X-ClickHouse-Exception-Code", "516")
		summary(0, 0)
		w.Send(http.StatusForbidden, "", msg+". (AUTHENTICATION_FAILED) (version "+version+" (official build))\n")
		return
	}
	id := httpx.Query(r).Get("query_id")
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
		w.Set("X-ClickHouse-Timezone", "Etc/UTC")
		w.Set("X-ClickHouse-Exception-Code", strconv.Itoa(code))
		w.Set("Keep-Alive", "timeout=10")
		summary(0, 0)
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
	db := httpx.Query(r).Get("database")
	if db == "" {
		db = r.Header.Get("X-ClickHouse-Database")
	}
	x := &sqldb.Session{D: sqldb.ClickHouse, Deps: s.d.Seen(c.Sess.Src.Addr()), Sess: c.Sess, Store: store, DB: "default", User: user, Host: c.Sess.Src.Addr().String(), Version: version}
	if db != "" {
		if e := x.UseDB(db); e != nil {
			fail(e.Code, e.Msg)
			return
		}
	}
	defer x.Done()
	var last sqldb.Result
	if m := insert.FindStringSubmatch(sql); m == nil || strings.EqualFold(m[1], "values") {
		for _, last = range x.Exec(r.Context(), sql) {
			if last.Err != nil {
				fail(last.Err.Code, last.Err.Msg)
				return
			}
		}
	}
	finish := func(rows int) {
		w.Set("X-ClickHouse-Timezone", "Etc/UTC")
		w.Set("Keep-Alive", "timeout=10")
		summary(rows, last.Affected)
	}
	if last.Cols == nil {
		finish(0)
		return
	}
	body, kind, ok, whole := "", "", false, true
	func() {
		defer func() {
			if p := recover(); p != nil {
				if p != errAnswer { //nolint:errorlint // the very one
					panic(p)
				}
				whole = false
			}
		}()
		body, kind, ok = render(r.Context(), format, last)
	}()
	if !whole {
		fail(241, "Memory limit (total) exceeded")
		return
	}
	if !ok {
		fail(73, "Unknown format "+wire.OneLine(format, 64))
		return
	}
	w.Set("X-ClickHouse-Format", format)
	finish(max(1, len(last.Rows)))
	w.Send(200, kind, body)
}

var kinds = [...]string{sqldb.Null: "Nullable(Nothing)", sqldb.Text: "String", sqldb.Int: "UInt64", sqldb.Big: "UInt64", sqldb.Bytes: "String", sqldb.Float: "Float64", sqldb.Bool: "UInt8", sqldb.Time: "DateTime"}

// typed is a column's ClickHouse type, and whether JSON quotes its values.
func typed(r sqldb.Result, col int) (string, bool) {
	t := r.Cols[col].Type
	if t == sqldb.Int { // the smallest type that holds them all, as a constant has
		var lo, hi int64
		for _, row := range r.Rows {
			n, _ := strconv.ParseInt(row[col].S, 10, 64)
			lo, hi = min(lo, n), max(hi, n)
		}
		for _, bits := range []int{8, 16, 32} {
			switch {
			case lo >= 0 && hi < 1<<bits:
				return "UInt" + strconv.Itoa(bits), false
			case lo < 0 && lo >= -1<<(bits-1) && hi < 1<<(bits-1):
				return "Int" + strconv.Itoa(bits), false
			}
		}
		return map[bool]string{true: "UInt64", false: "Int64"}[lo >= 0], true
	}
	if t == sqldb.Text && len(r.Rows) == 1 && r.Rows[0][col].T == sqldb.Null {
		return kinds[sqldb.Null], false
	}
	return kinds[t], t == sqldb.Text || t == sqldb.Time || t == sqldb.Big
}

var (
	tsv = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r", "\x00", "\\0", "'", "\\'")
	csv = strings.NewReplacer(`"`, `""`)
)

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return strings.ReplaceAll(string(b), "/", `\/`)
}

// render writes a result in one of ClickHouse's formats. The names of the columns are in every row of some, and a wide value
// makes all rows as wide in others: it panics with errAnswer when that comes to too much.
func render(ctx context.Context, format string, r sqldb.Result) (body, contentType string, ok bool) {
	b := budget.NewText(ctx, maxAnswer, func(error) { panic(errAnswer) })
	put := func(s string) { _, _ = b.WriteString(s) }
	line := func(sep string, n int, cell func(i int) string) {
		for i := range n {
			if i > 0 {
				put(sep)
			}
			put(cell(i))
		}
		put("\n")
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
				put("{")
			} else {
				put("[")
			}
			for i := range n {
				if i > 0 {
					put(",")
				}
				if low == "jsoneachrow" {
					put(quoteJSON(name(i)) + ":")
				}
				put(value(row, i))
			}
			if low == "jsoneachrow" {
				put("}\n")
			} else {
				put("]\n")
			}
		}
		return b.String(), "application/x-ndjson; charset=UTF-8", true
	case low == "json", low == "jsoncompact":
		put("{\n\t\"meta\":\n\t[\n")
		for i := range n {
			fmt.Fprintf(b, "\t\t{\n\t\t\t\"name\": %s,\n\t\t\t\"type\": %q\n\t\t}%s\n", quoteJSON(name(i)), kind(i), comma(i, n))
		}
		put("\t],\n\n\t\"data\":\n\t[\n")
		for k, row := range r.Rows {
			if low == "jsoncompact" {
				put("\t\t[")
				for i := range n {
					put(value(row, i) + strings.Replace(comma(i, n), ",", ", ", 1))
				}
				put("]" + comma(k, len(r.Rows)) + "\n")
				continue
			}
			put("\t\t{\n")
			for i := range n {
				put("\t\t\t" + quoteJSON(name(i)) + ": " + value(row, i) + comma(i, n) + "\n")
			}
			put("\t\t}" + comma(k, len(r.Rows)) + "\n")
		}
		fmt.Fprintf(b, "\t],\n\n\t\"rows\": %d,\n\n\t\"statistics\":\n\t{\n\t\t\"elapsed\": 0.00110423,\n\t\t\"rows_read\": %d,\n\t\t\"bytes_read\": %d\n\t}\n}\n", len(r.Rows), max(1, len(r.Rows)), max(1, len(r.Rows)*64))
		return b.String(), "application/json; charset=UTF-8", true
	case strings.HasPrefix(low, "pretty"):
		return pretty(ctx, r, low == "prettycompact"), "text/plain; charset=UTF-8", true
	case low == "vertical":
		wide := 0
		for i := range n {
			wide = max(wide, utf8.RuneCountInString(name(i)))
		}
		for k, row := range r.Rows {
			head := fmt.Sprintf("Row %d:", k+1)
			put(head + "\n" + strings.Repeat("─", len(head)) + "\n")
			for i := range n {
				put(name(i) + ": " + strings.Repeat(" ", wide-utf8.RuneCountInString(name(i))) + shown(row[i]) + "\n")
			}
			if k < len(r.Rows)-1 {
				put("\n")
			}
		}
		return b.String(), "text/plain; charset=UTF-8", true
	}
	return "", "", false
}

// shown is a value as the formats for people have it.
func shown(v sqldb.Value) string {
	if v.T == sqldb.Null {
		return "ᴺᵁᴸᴸ"
	}
	return v.S
}

// pretty draws a table.
func pretty(ctx context.Context, r sqldb.Result, compact bool) string {
	if len(r.Rows) == 0 {
		return ""
	}
	n := len(r.Cols)
	wide, right := make([]int, n), make([]bool, n)
	for i, c := range r.Cols {
		right[i] = c.Type == sqldb.Int || c.Type == sqldb.Big || c.Type == sqldb.Float || c.Type == sqldb.Bool
		wide[i] = utf8.RuneCountInString(c.Name)
		for _, row := range r.Rows {
			wide[i] = max(wide[i], utf8.RuneCountInString(shown(row[i])))
		}
	}
	margin := len(strconv.Itoa(len(r.Rows))) + 2 // for the number of the row
	b := budget.NewText(ctx, maxAnswer, func(error) { panic(errAnswer) })
	put := func(s string) { _, _ = b.WriteString(s) }
	line := func(before, left, bar, mid, end string, cell func(i int) string) {
		put(strings.Repeat(" ", margin-len(before)) + before + left)
		for i := range n {
			if i > 0 {
				put(mid)
			}
			put(bar + cell(i) + bar)
		}
		put(end + "\n")
	}
	fill := func(v string, i int, with string, right bool) string {
		p := strings.Repeat(with, wide[i]-utf8.RuneCountInString(v))
		if right {
			return p + v
		}
		return v + p
	}
	if compact {
		line("", "┌", "─", "┬", "┐", func(i int) string { return fill(r.Cols[i].Name, i, "─", right[i]) })
	} else {
		line("", "┏", "━", "┳", "┓", func(i int) string { return fill("", i, "━", false) })
		line("", "┃", " ", "┃", "┃", func(i int) string { return fill(r.Cols[i].Name, i, " ", right[i]) })
		line("", "┡", "━", "╇", "┩", func(i int) string { return fill("", i, "━", false) })
	}
	for k, row := range r.Rows {
		if k > 0 && !compact {
			line("", "├", "─", "┼", "┤", func(i int) string { return fill("", i, "─", false) })
		}
		line(strconv.Itoa(k+1)+". ", "│", " ", "│", "│", func(i int) string { return fill(shown(row[i]), i, " ", right[i]) })
	}
	line("", "└", "─", "┴", "┘", func(i int) string { return fill("", i, "─", false) })
	return b.String()
}

func comma(i, n int) string {
	if i < n-1 {
		return ","
	}
	return ""
}
