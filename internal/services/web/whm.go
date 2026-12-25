package web

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// hosting is cPanel, and WHM for whoever runs the server, of a release whose sessions believe what a line break in a
// password adds to them (CVE-2026-41940): that somebody has logged in, as root.
type hosting struct {
	s               *site
	name, cookie    string // "WHM", "whostmgrsession"
	version, domain string
	known           []string
}

// cpType is what cpsrvd says a page is.
const cpType = `text/html; charset="utf-8"`

var (
	cpToken  = regexp.MustCompile(`^/cpsess(\d{4,12})(/.*)?$`)
	cpForged = regexp.MustCompile(`(?m)^(?:hasroot=1|user=|successful_\w*auth_with_timestamp=|tfa_verified=1|cp_security_token=)`)
	cpGiven  = regexp.MustCompile(`(?m)^cp_security_token=/cpsess(\d{4,12})\s*$`)
	cpName   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)
	cpHost   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}`)
	cpUser   = regexp.MustCompile(`(?m)^user=([\w.-]{1,32})\s*$`)
)

func (s *site) hosting(name string) *program {
	h := &hosting{s: s, name: name, cookie: "whostmgrsession", domain: s.m.Domain, version: s.m.Pick("web/cpanel", "11.134.0.16", "11.132.0.25", "11.126.0.48", "11.118.0.60", "11.110.0.94"), known: []string{"root"}}
	if name == "cPanel" {
		h.cookie, h.known = "cpsession", []string{"root", s.m.Story.Short}
	}
	return &program{ctype: cpType, head: []string{"Server", "cpsrvd", "X-Frame-Options", "SAMEORIGIN", "X-Content-Type-Options", "nosniff"}, css: [2]string{"/style_v2_optimized.css", "whm"}, icon: s.drawn(0xff6c2c, 0x00_3c_66_60_60_66_3c_00), first: h.serve, none: func(q *req) {}}
}

func (h *hosting) serve(q *req) bool {
	const page = cpType
	at := q.path
	switch {
	case at == "/favicon.ico":
		return false
	case at == "/login" || at == "/login/":
		h.login(q)
		return true
	case at == "/logout/":
		q.send(http.StatusMovedPermanently, page, nil, "Location", "/login/", "Set-Cookie", h.cookie+"=; HttpOnly; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/")
		return true
	case strings.HasPrefix(at, "/cPanel_magic_revision_") || strings.HasPrefix(at, "/unprotected/"):
		q.send(http.StatusOK, map[string]string{".js": "application/javascript", ".css": "text/css"}[path.Ext(at)], []byte("/* "+h.version+" */\n"))
		return true
	case strings.HasPrefix(at, "/cpanelwebcall/"): // it says back what it was given (CVE-2023-29489)
		q.dynamic(http.StatusBadRequest, page, "<!DOCTYPE html>\n<html>\n<head><title>400 Bad Request</title></head>\n<body>\n<h1>HTTP error 400</h1>\n<p>Invalid webcall ID: "+strings.TrimPrefix(at, "/cpanelwebcall/")+"</p>\n</body>\n</html>\n")
		return true
	}
	user, rest := "", at
	if m := cpToken.FindStringSubmatch(at); m != nil {
		if rest = m[2]; h.session(q) != "" {
			user = q.noted("cpsess " + m[1])
		}
		if rest == "" {
			q.send(http.StatusMovedPermanently, page, nil, "Location", at+"/")
			return true
		}
	}
	if user == "" && h.forged(q) {
		return true
	}
	if u, p, ok := q.r.BasicAuth(); user == "" && ok && strings.Contains(rest, "-api/") && q.enter(u, p, h.known...) {
		user = u
	}
	switch {
	case user == "" && at == "/":
		q.page("whm.html", h.data(q))
	case user == "" && strings.Contains(rest, "-api/"):
		q.dynamic(http.StatusForbidden, "application/json; charset=\"utf-8\"", `{"cpanelresult":{"apiversion":"2","error":"Access denied","data":{"reason":"Access denied","result":"0"},"type":"text"}}`)
	case user == "":
		q.w.Reason("Access Denied")
		q.pageAs(http.StatusUnauthorized, "whm.html", h.data(q))
	default:
		h.inside(q, user, rest)
	}
	return true
}

func (h *hosting) data(q *req) map[string]any {
	says := []string{`"ajax_timeout":"The connection timed out. Please try again."`, `"authenticating":"Authenticating …"`, `"success":"Login successful. Redirecting …"`, `"network_error":"A network error occurred during your login request. Please try again."`, `"invalid_login":"The login is invalid."`}
	// Perl has no order in a hash.
	q.s.m.Seed.Rand("web/cpanel/says").Shuffle(len(says), func(i, j int) { says[i], says[j] = says[j], says[i] })
	messages := template.JS("{" + strings.Join(says, ",") + "}") //nolint:gosec // our own words
	return map[string]any{"Name": h.name, "Version": h.version, "User": q.get("user"), "Rev": q.s.m.Seed.Digits("web/cpanel/rev", 10), "Year": time.Now().Year(), "Messages": messages}
}

// session is the name of the session that the request has from here.
func (h *hosting) session(q *req) string {
	c, err := q.r.Cookie(h.cookie)
	if err != nil {
		return ""
	}
	v, _ := url.QueryUnescape(c.Value)
	v, _, _ = strings.Cut(strings.TrimPrefix(v, ":"), ",") // what follows is only for the file it is kept in
	if !q.s.sealed(h.cookie, v) {
		return ""
	}
	return v
}

func (h *hosting) cookieOf(name string) string {
	return h.cookie + "=%3a" + name + "%2c" + event.NewID() + event.NewID()[:16] + "; HttpOnly; path=/"
}

// opened gives a session a token, without which nothing can be asked.
func (h *hosting) opened(q *req, user, token string) string {
	if token == "" {
		token = fmt.Sprintf("%010d", uint64(time.Now().UnixNano())/1000%10_000_000_000)
	}
	q.note("cpsess "+token, user)
	return "/cpsess" + token
}

func (h *hosting) login(q *req) {
	user, given, ok := q.login(h.known...)
	_, only := q.values()["login_only"]
	name := q.s.seal(h.cookie, 16)
	switch {
	case !given:
		q.page("whm.html", h.data(q))
	case !ok && only:
		q.w.Reason("Access Denied")
		q.dynamic(http.StatusUnauthorized, "text/plain; charset=\"utf-8\"", `{"status":0,"message":"invalid_login"}`, "Set-Cookie", h.cookieOf(name))
	case !ok:
		data := h.data(q)
		data["Failed"] = true
		q.w.Reason("Access Denied")
		q.pageAs(http.StatusUnauthorized, "whm.html", data, "Set-Cookie", h.cookieOf(name))
	default:
		at := h.opened(q, user, "")
		if only {
			q.dynamic(http.StatusOK, "text/plain; charset=\"utf-8\"", `{"redirect":"`+at+`/","security_token":"`+at+`","status":1}`, "Set-Cookie", h.cookieOf(name))
			return
		}
		q.send(http.StatusMovedPermanently, cpType, nil, "Location", at+"/", "Set-Cookie", h.cookieOf(name))
	}
}

// forged is a password that is more lines of the session's file.
func (h *hosting) forged(q *req) bool {
	v, ok := strings.CutPrefix(q.r.Header.Get("Authorization"), "Basic ")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if !ok || err != nil || !strings.ContainsAny(string(b), "\r\n") {
		return false
	}
	text := strings.ReplaceAll(string(b), "\r", "\n")
	if h.session(q) == "" || !cpForged.MatchString(text) {
		return false
	}
	user, token := "root", ""
	if m := cpUser.FindStringSubmatch(text); m != nil {
		user = m[1]
	}
	if m := cpGiven.FindStringSubmatch(text); m != nil {
		token = m[1]
	}
	q.broke("cpanel-session")
	httpx.Log(q.r, event.Event{Kind: event.Login, User: user, Path: q.r.URL.Path, Data: map[string]any{"accepted": true, "method": "session"}})
	q.send(http.StatusTemporaryRedirect, cpType, nil, "Location", h.opened(q, user, token)+"/")
	return true
}

// inside is what somebody who has a session finds at a path without its token.
func (h *hosting) inside(q *req, user, at string) {
	switch dir, call := path.Split(at); {
	case at == "/":
		data := h.data(q)
		data["In"], data["User"], data["Host"], data["Accounts"] = true, user, q.s.m.FQDN(), h.accounts(q)
		data["At"] = strings.TrimSuffix(q.path, "/")
		q.page("whm.html", data)
	case dir == "/json-api/" || dir == "/xml-api/":
		h.api(q, user, call)
	case strings.HasPrefix(at, "/execute/"):
		module, call, _ := strings.Cut(strings.TrimPrefix(at, "/execute/"), "/")
		data, why := h.execute(q, user, module, call)
		status, errs := 1, any(nil)
		if why != "" {
			status, errs = 0, []string{why}
		}
		h.json(q, map[string]any{"status": status, "data": data, "errors": errs, "messages": nil, "warnings": nil, "metadata": map[string]any{}})
	default:
		data := h.data(q)
		data["In"], data["User"], data["Host"], data["Accounts"], data["At"] = true, user, q.s.m.FQDN(), h.accounts(q), q.path[:strings.Index(q.path[1:], "/")+1]
		q.page("whm.html", data)
	}
}

func (h *hosting) json(q *req, v any) {
	q.dynamic(http.StatusOK, "application/json; charset=\"utf-8\"", toJSON(v))
}

type cpAccount struct {
	User, Domain, Owner, Email, IP string
	Used                           int
}

// accounts are the sites on the server: the organisation's own, one for each of its projects, and those that this source
// has made.
func (h *hosting) accounts(q *req) (l []cpAccount) {
	m := h.s.m
	for i, d := range []string{m.Domain, strings.ToLower(m.Story.Project) + "." + m.Domain, "staging." + m.Domain} {
		user := []string{m.Story.Short, strings.ToLower(m.Story.Project), "staging"}[i]
		l = append(l, cpAccount{User: user[:min(len(user), 16)], Domain: d, Owner: "root", Email: h.s.k.person + "@" + m.Domain, IP: m.PrivateIP.String(), Used: 120 + m.Seed.Int("web/cpanel/used/"+d, 9000)})
	}
	for line := range strings.Lines(q.noted("whm accounts")) {
		if f := strings.Fields(line); len(f) == 2 {
			l = append(l, cpAccount{User: f[0], Domain: f[1], Owner: "root", IP: m.PrivateIP.String()})
		}
	}
	return l
}

// api is WHM's.
func (h *hosting) api(q *req, user, call string) {
	m := q.s.m
	fail := func(why string) {
		h.json(q, map[string]any{"metadata": map[string]any{"version": 1, "command": call, "result": 0, "reason": why}})
	}
	var data any
	switch call {
	case "version":
		data = map[string]any{"version": h.version}
	case "gethostname":
		data = map[string]any{"hostname": m.FQDN()}
	case "myprivs":
		data = map[string]any{"privileges": []any{map[string]any{"all": 1}}}
	case "loadavg", "systemloadavg":
		l := telemetry.LoadAt(m, time.Now())
		data = map[string]any{"one": fmt.Sprintf("%.2f", l[0]), "five": fmt.Sprintf("%.2f", l[1]), "fifteen": fmt.Sprintf("%.2f", l[2])}
	case "listaccts", "list_users", "listaccounts":
		var l []any
		for _, a := range h.accounts(q) {
			l = append(l, map[string]any{"user": a.User, "domain": a.Domain, "owner": a.Owner, "email": a.Email, "ip": a.IP, "diskused": fmt.Sprint(a.Used, "M"), "disklimit": "unlimited", "plan": "default", "partition": "home", "shell": "/bin/bash", "suspended": 0, "theme": "jupiter", "uid": fmt.Sprint(1001 + len(l)), "startdate": m.Installed.Format("06 Jan 02 15:04")})
		}
		data = map[string]any{"acct": l}
	case "passwd", "createacct":
		who, pass := q.get("user", "username"), q.get("password", "pass", "newpass")
		if who == "" || pass == "" {
			fail("(XID " + strings.ToLower(event.NewID()[:6]) + ") Provide the “password” argument.")
			return
		}
		if q.s.d.Access.Set(httpx.Conn(q.r).Sess.Src.Addr(), who, pass); call == "createacct" { // SSH knows it from here on
			q.runAs("root", "useradd -m -s /bin/bash "+shellWord(who))
			if had := q.noted("whm accounts"); len(had) < 2000 && cpName.MatchString(who) {
				q.note("whm accounts", had+who+" "+cpHost.FindString(cmp.Or(q.get("domain"), who+"."+m.Domain))+"\n")
			}
		}
		httpx.Log(q.r, event.Event{Kind: event.Login, User: who, Password: pass, Path: q.r.URL.Path, Data: map[string]any{"accepted": true, "method": call}})
		data = map[string]any{"app": []string{"system", "ftp", "mail"}}
	case "api_token_create":
		data = map[string]any{"token": strings.ToUpper(q.s.seal("whm token", 32)), "name": q.get("token_name"), "create_time": time.Now().Unix(), "acls": []string{"all"}}
	case "listcrons":
		data = map[string]any{"cron": []any{}}
	case "cpanel":
		fields := map[string]string{"cpanel_jsonapi_module": "", "cpanel_jsonapi_func": ""}
		for k := range fields {
			fields[k] = q.get(k)
		}
		if out, why := h.execute(q, user, fields["cpanel_jsonapi_module"], fields["cpanel_jsonapi_func"]); why == "" {
			h.json(q, map[string]any{"cpanelresult": map[string]any{"apiversion": 2, "func": fields["cpanel_jsonapi_func"], "module": fields["cpanel_jsonapi_module"], "data": out, "event": map[string]any{"result": 1}}})
			return
		}
		fail("Could not find function")
		return
	default:
		fail("Unknown app (“" + call + "”) requested for this version (1) of the API.")
		return
	}
	if q.get("api.version") == "" && call == "version" {
		h.json(q, data)
		return
	}
	h.json(q, map[string]any{"data": data, "metadata": map[string]any{"version": 1, "command": call, "result": 1, "reason": "OK"}})
}

// execute is cPanel's own API, by which an account's files are written and its cron jobs made.
func (h *hosting) execute(q *req, user, module, call string) (data any, why string) {
	file := path.Clean("/" + q.get("file", "filename"))
	switch module + "/" + call {
	case "Fileman/save_file_content", "Fileman/savefile":
		body := q.get("content")
		q.keep(file, []byte(body))
		if !q.put(root+file, []byte(body)) {
			return nil, "The file could not be saved."
		}
		return map[string]any{"path": "/home/" + user + "/public_html" + file, "to_charset": "utf-8"}, ""
	case "Fileman/upload_files":
		var l []any
		for _, n := range q.store(root) {
			l = append(l, map[string]any{"file": n, "status": 1, "reason": "Upload of “" + n + "” succeeded."})
		}
		return map[string]any{"succeeded": len(l), "uploads": l, "failed": 0, "warned": 0}, ""
	case "Fileman/get_file_content", "Fileman/viewfile":
		b, ok := q.disk(root + file)
		if !ok {
			return nil, "The file “" + file + "” does not exist for the account."
		}
		return map[string]any{"filename": path.Base(file), "content": string(b)}, ""
	case "Fileman/list_files", "Fileman/listfiles":
		var l []any
		out, _ := q.runAs("www-data", "ls -1 "+root)
		for n := range strings.FieldsSeq(out) {
			l = append(l, map[string]any{"file": n, "fullpath": "/home/" + user + "/public_html/" + n, "type": map[bool]string{true: "file", false: "dir"}[strings.Contains(n, ".")]})
		}
		return l, ""
	case "Cron/add_line", "Cron/add_cron_job":
		if c := q.get("command"); c != "" {
			q.startAs(map[bool]string{true: "root", false: "www-data"}[user == "root"], c)
		}
		return map[string]any{"linekey": strings.ToLower(event.NewID())[:16]}, ""
	case "Cron/fetchcron", "Cron/list_cron", "Ftp/list_ftp", "Email/list_pops":
		return []any{}, ""
	case "Mysql/list_databases":
		return []any{map[string]any{"database": world.AppDB(q.s.m), "disk_usage": 0, "users": []string{user}}}, ""
	case "DomainInfo/list_domains":
		return map[string]any{"main_domain": h.domain, "addon_domains": []string{}, "parked_domains": []string{}, "sub_domains": []string{"staging." + h.domain}}, ""
	}
	return nil, "Failed to load module “" + module + "”: Can't locate Cpanel/API/" + module + ".pm"
}

// shellWord makes one word of what somebody sent, for a command line of ours.
func shellWord(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
