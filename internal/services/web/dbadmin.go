package web

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/data/mysql"
	"github.com/the-it-dept/honeypot/internal/world"
)

// table is what a query gave, for a page.
type table struct {
	SQL      string
	Cols     []string
	Rows     [][]string
	Total    int // of them, with those that are not shown
	Affected int
	Took     string // in seconds
	Err      string
	Code     int
}

// Last is the number of the last row that is shown, from 0.
func (t table) Last() int { return len(t.Rows) - 1 }

// What a page has of the results: rows of each, bytes of a value, and bytes of all.
const (
	shownRows  = 200
	shownValue = 4 << 10
	shownAll   = 1 << 20
)

// query puts SQL to the pretend MySQL, the one that listens on its own port too, as the user that this source is in as.
// quiet is for the program's own questions, which nobody typed.
func (q *req) query(db, text string, quiet bool) []table {
	if !quiet {
		if q.sql(text); outfile.MatchString(text) {
			return []table{{SQL: text, Affected: 1, Took: "0.0004"}}
		}
	}
	x := mysql.Client(q.s.d, httpx.Conn(q.r).Sess, cmp.Or(q.noted("mysql user"), "root"))
	defer x.Done()
	if db != "" {
		if e := x.UseDB(db); e != nil {
			return []table{{SQL: text, Err: e.Msg, Code: e.Code}}
		}
	}
	var out []table
	left, start := shownAll, time.Now()
	l := x.Exec(q.r.Context(), text)
	took := time.Since(start).Seconds() / float64(max(len(l), 1))
	for _, r := range l {
		t := table{SQL: r.SQL, Affected: r.Affected, Total: len(r.Rows), Took: fmt.Sprintf("%.4f", took)}
		if r.Err != nil {
			t.Err, t.Code = r.Err.Msg, r.Err.Code
		}
		for _, c := range r.Cols {
			t.Cols = append(t.Cols, c.Name)
		}
		for _, row := range r.Rows[:min(len(r.Rows), shownRows)] {
			if left < 0 {
				break
			}
			l := make([]string, len(row))
			for i, v := range row {
				l[i] = v.Text()
				l[i] = l[i][:min(len(l[i]), shownValue)]
				left -= len(l[i]) + 32 // and what stands round it
			}
			t.Rows = append(t.Rows, l)
		}
		out = append(out, t)
	}
	return out
}

// column is the first one of what a query gives.
func (q *req) column(db, text string) (out []string) {
	for _, t := range q.query(db, text, true) {
		for _, r := range t.Rows {
			if len(r) > 0 {
				out = append(out, r[0])
			}
		}
	}
	return out
}

func quoted(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }

// pmaOwn is phpMyAdmin with a name for itself.
func (s *site) pmaOwn() *program {
	in := func(q *req) { q.path = "/"; q.pma("/") }
	return &program{ctype: "text/html; charset=utf-8", head: append(s.apache("phpmyadmin", "8.2"), "X-Frame-Options", "DENY", "X-Robots-Tag", "noindex, nofollow"), php: true, icon: s.drawn(0x6c78af, 0x00_7e_42_5a_5a_42_7e_00), none: apacheNone,
		exact: map[string]func(*req){"/": in, "/index.php": in, "/sql.php": in, "/import.php": in, "/tbl_sql.php": in, "/server_sql.php": in, "/db_sql.php": in,
			"/robots.txt": func(q *req) { q.send(http.StatusOK, "text/plain", []byte("User-agent: *\nDisallow: /\n")) },
			"/README": func(q *req) {
				q.send(http.StatusOK, "", []byte("phpMyAdmin - Readme\n===================\n\nVersion 5.2.1\n\nA web interface for MySQL and MariaDB.\n\nhttps://www.phpmyadmin.net/\n"))
			}}}
}

// adminer is the other one, in a single file, of a release that connects to whatever server it is told (CVE-2021-43008's
// kin, CVE-2021-21311): it is told that nobody answers there.
func (s *site) adminer() *program {
	adminerServer, _, _ := strings.Cut(world.MySQL.Version, "-")
	version := s.m.Pick("web/adminer", "4.7.7", "4.7.8", "4.7.6", "4.7.5", "4.7.3")
	page := func(q *req) {
		v := httpx.Query(q.r)
		if f := v.Get("file"); f != "" { // it is all in the one
			if q.path = "/" + f; f == "default.css" {
				s.program("adminer").dressed(q)
			} else {
				q.send(http.StatusOK, "text/javascript; charset=utf-8", nil)
			}
			return
		}
		data := map[string]any{"Version": version, "User": v.Get("username"), "DB": v.Get("db"), "Self": q.path, "Server": adminerServer}
		if q.r.Method == http.MethodPost && q.get("auth[username]") != "" {
			user, server := q.get("auth[username]"), q.get("auth[server]")
			to := q.path + "?"
			if server != "" {
				to += "server=" + url.QueryEscape(server) + "&"
			}
			to += "username=" + url.QueryEscape(user)
			if db := q.get("auth[db]"); db != "" {
				to += "&db=" + url.QueryEscape(db)
			}
			if h, _, _ := strings.Cut(server, ":"); !slices.Contains([]string{"", "localhost", "127.0.0.1", "mysql", "db", "mariadb"}, h) {
				q.offered(user, q.get("auth[password]"), false)
				httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": server, "via": "adminer"}})
				data["Error"] = "Connection refused"
				q.pageAs(http.StatusForbidden, "adminer.html", data)
				return
			}
			if !q.enter(user, q.get("auth[password]"), "root") {
				data["Error"] = "Access denied for user '" + user + "'@'localhost' (using password: " + map[bool]string{true: "NO", false: "YES"}[q.get("auth[password]") == ""] + ")"
				q.pageAs(http.StatusForbidden, "adminer.html", data)
				return
			}
			q.note("mysql user", user)
			q.redirect(to, "Set-Cookie", q.session("adminer_sid", 26), "Set-Cookie", "adminer_permanent=; path=/; HttpOnly; SameSite=lax")
			return
		}
		if !q.signedIn("adminer_sid") || v.Get("username") == "" {
			if v.Get("username") != "" {
				data["Error"] = "Session expired, please login again."
			}
			q.pageAs(map[bool]int{true: http.StatusForbidden, false: http.StatusOK}[data["Error"] != nil], "adminer.html", data, "Set-Cookie", "adminer_sid="+event.NewID()+event.NewID()[:10]+"; path=/; HttpOnly", "Set-Cookie", "adminer_key="+event.NewID()+event.NewID()[:16]+"; path=/; HttpOnly; SameSite=lax")
			return
		}
		data["In"], data["User"] = true, cmp.Or(q.noted("mysql user"), "root")
		db := v.Get("db")
		data["DBs"] = q.column("", "show databases")
		if db != "" {
			data["Tables"] = q.column(db, "show tables")
		}
		switch _, asks := v["sql"]; {
		case asks:
			data["Asks"] = true
			if sql := q.get("query"); sql != "" && q.r.Method == http.MethodPost {
				data["SQL"], data["Results"] = sql, q.query(db, sql, false)
			}
		case v.Get("select") != "":
			data["Results"] = q.query(db, "SELECT * FROM "+quoted(v.Get("select"))+" LIMIT 50", true)
		case v.Get("table") != "":
			data["Results"] = q.query(db, "DESCRIBE "+quoted(v.Get("table")), true)
		}
		q.page("adminer.html", data)
	}
	return &program{ctype: "text/html; charset=utf-8", head: append(s.apache("adminer", "7.4"), "Cache-Control", "no-store, no-cache, must-revalidate", "X-Frame-Options", "deny", "X-Content-Type-Options", "nosniff", "X-XSS-Protection", "0"), php: true, css: [2]string{"/default.css", "adminer"}, icon: s.drawn(0x34567c, 0x00_3c_42_42_7e_42_42_00), none: apacheNone,
		exact: map[string]func(*req){"/": page, "/index.php": page, "/adminer.php": page, "/adminer-" + version + ".php": page}}
}
