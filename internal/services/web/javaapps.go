package web

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	aiweb "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/web/java"
)

// Programs in Java that are companies' own affair and yet stand open to all, with the holes that have been tried in bulk
// ever since they were published.

// ---- Apache OFBiz

var unicoded = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// unescaped is text with Java's \u0041 read, behind which a filter of words was passed.
func unescaped(s string) string {
	return unicoded.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 16)
		if err != nil || utf16.IsSurrogate(rune(n)) {
			return m
		}
		return string(rune(n))
	})
}

// ofbiz checks who may see one page and shows another: the name of the second stands behind that of the first
// (CVE-2024-32113, CVE-2024-38856), or the user is told to change a password that he never gave (CVE-2023-51467). The
// page behind it runs Groovy.
func (s *site) ofbiz() product {
	version := s.m.Pick("ofbiz/version", "18.12.05", "18.12.06", "18.12.08", "18.12.09", "18.12.10")
	page := func(q *req, title, body string) {
		q.html("<!DOCTYPE html>\n<html lang=\"en\" dir=\"ltr\" xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\"/>\n<title>OFBiz: Web Tools: "+title+"</title>\n<link rel=\"shortcut icon\" href=\"/images/ofbiz.ico\" type=\"image/x-icon\" />\n<link rel=\"stylesheet\" href=\"/rainbowstone/rainbowstone-saphir.less\" type=\"text/less\"/>\n</head>\n<body>\n<div class=\"page-container\">\n"+body+
			"\n<div id=\"footer\"><span>Copyright (c) 2001-"+strconv.Itoa(time.Now().Year())+" <a href=\"http://www.apache.org\" target=\"_blank\">The Apache Software Foundation</a>. Powered by <a href=\"http://ofbiz.apache.org\" target=\"_blank\">Apache OFBiz.</a> Release "+version+"</span></div>\n</div>\n</body>\n</html>\n",
			"Set-Cookie", "JSESSIONID="+strings.ToUpper(s.seal("JSESSIONID", 32))+".jvm1; Path=/webtools; Secure; HttpOnly", "Set-Cookie", "OFBiz.Visitor="+fmt.Sprint(10100+s.m.Story.Counter("web/ofbiz", 0.0002, time.Now()))+"; Max-Age=31536000; Path=/")
	}
	fault := func(q *req, title, text string) {
		page(q, title, "<div class=\"content-messages errorMessage\"><div class=\"content-messages-title\">The Following Errors Occurred:</div>\n<p>"+text+"</p></div>")
	}
	login := func(q *req) {
		if user, pass := q.get("USERNAME"), q.get("PASSWORD"); user != "" && !strings.EqualFold(q.get("requirePasswordChange"), "Y") {
			if q.enter(user, pass, "admin", "system") {
				page(q, "Framework Web Tools", "<h1>Framework Web Tools</h1>\n<ul><li><a href=\"/webtools/control/ProgramExport\">Programmable Export</a></li><li><a href=\"/webtools/control/entitymaint\">Entity Data Maintenance</a></li></ul>")
				return
			}
			fault(q, "Login", "The following error occurred during login: password incorrect.")
			return
		}
		page(q, "Login", "<div id=\"loginform\"><h3>Registered User Login</h3>\n<form method=\"post\" action=\"/webtools/control/login\" name=\"loginform\"><label>User Name</label><input type=\"text\" name=\"USERNAME\" value=\"\" size=\"20\"/><label>Password</label><input type=\"password\" name=\"PASSWORD\" autocomplete=\"off\" value=\"\" size=\"20\"/><input type=\"hidden\" name=\"JavaScriptEnabled\" value=\"N\"/><input type=\"submit\" value=\"Login\"/></form></div>")
	}
	return product{name: "ofbiz", exact: map[string]func(*req){"/webtools/": func(q *req) { q.redirect("/webtools/control/main") }, "/webtools/control/": func(q *req) { q.redirect("/webtools/control/main") }}, under: map[string]func(*req){"/webtools/control/": func(q *req) {
		first, view, _ := strings.Cut(strings.TrimPrefix(strings.ReplaceAll(q.path, ";", ""), "/webtools/control/"), "/")
		if first == "xmlrpc" || first == "ping" || first == "SOAPService" {
			view = ""
		}
		if view == "" && strings.EqualFold(q.get("requirePasswordChange"), "Y") {
			view = first
		}
		switch path.Base("/" + view) {
		case "ping":
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "PONG")
		case "ProgramExport":
			src := unescaped(q.get("groovyProgram"))
			if strings.Contains(src, "GroovyShell") { // a program in a string
				src += "\n" + strings.ReplaceAll(src, `"`, "\n")
			}
			out := q.evaluate(src)
			if q.r.Method == http.MethodPost && strings.Contains(src, "throw ") && out != "" {
				fault(q, "Programmable Export", "java.lang.Exception: "+escape(out))
				return
			}
			// What it prints goes to the log of the server.
			page(q, "Programmable Export", "<div class=\"screenlet\"><h3>Programmable Export</h3>\n<form method=\"post\" action=\"/webtools/control/ProgramExport\"><textarea name=\"groovyProgram\" cols=\"100\" rows=\"20\">"+escape(q.get("groovyProgram"))+"</textarea><input type=\"submit\" value=\"Run\"/></form></div>")
		case "xmldsdump":
			q.entityDump()
			page(q, "XML Data Export", "<h1>XML Export from DataSource(s)</h1>\n<div>Results:</div>\n<div>Wrote records to files.</div>")
		case "viewdatafile":
			q.dataFile()
			page(q, "View Data File", "<h1>Work With Data Files</h1>")
		default:
			login(q)
		}
	}}}
}

// entityDump writes tables of OFBiz's into a file of the visitor's choice, below what is served as /common/ too. There
// is one with hashes in it, to which nobody has the passwords.
func (q *req) entityDump() {
	name := q.get("filename", "fileName")
	if !plainName.MatchString(name) || strings.Contains(strings.ToLower(name), ".jsp") {
		return
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<entity-engine-xml>\n")
	for _, u := range []string{"admin", q.s.k.person} {
		b.WriteString("    <UserLogin userLoginId=\"" + u + "\" currentPassword=\"$SHA$" + q.token("ofbiz/salt/"+u, 6) + "$" + q.token("ofbiz/hash/"+u, 27) + "\" enabled=\"Y\" requirePasswordChange=\"N\"/>\n")
	}
	b.WriteString("</entity-engine-xml>\n")
	q.put(root+"/common/"+name, []byte(b.String()))
}

// dataFile saves a file that lies elsewhere where it is told to, which is how a page of the visitor's gets in
// (CVE-2024-45195). The fetching is the pretend machine's.
func (q *req) dataFile() {
	from, to := q.get("DATAFILE_LOCATION"), path.Clean("/"+q.get("DATAFILE_SAVE"))
	i := strings.LastIndex(to, "/webapp/")
	if i < 0 || !callback.MatchString(from) || len(from) > 1000 {
		return
	}
	if body := q.serve("curl -fsSL -m 10 " + java.Quote(from)); body != "" {
		q.keep(path.Base(to), []byte(body))
		q.put(root+to[i+len("/webapp"):], []byte(body))
	}
}

// ---- TeamCity

// teamCity takes a page that is not there for the one named in a parameter, and has not asked who wants that one
// (CVE-2024-27198); an earlier release gives a token of the administrator's for the asking (CVE-2023-42793).
func (s *site) teamCity() product {
	release := strings.Fields(s.m.Pick("teamcity/version", "2023.05.3 129390 20230824T000000+0000", "2023.11.2 147486 20240118T000000+0000", "2023.11.3 147512 20240130T000000+0000"))
	version, major := release[0]+" (build "+release[1]+")", strings.Split(release[0], ".")
	more := []string{"TeamCity-Node-Id", "MAIN_SERVER", "Cache-Control", "no-store"}
	open := func(q *req) bool { // is it somebody who may
		if t, ok := strings.CutPrefix(q.r.Header.Get("Authorization"), "Bearer "); ok {
			_, t, _ = strings.Cut(t, ".")
			t, _, _ = strings.Cut(t, ".")
			b, _ := base64.RawURLEncoding.DecodeString(t)
			return s.sealed("teamcity", string(b))
		}
		if u, p, ok := q.r.BasicAuth(); ok {
			return q.enter(u, p, "admin")
		}
		return q.signedIn("TCSESSIONID")
	}
	deny := func(q *req) {
		q.dynamic(http.StatusUnauthorized, "text/plain;charset=UTF-8", "Authentication required\nTo login manually go to \"/login.html\" page", append(more, "WWW-Authenticate", `Basic realm="TeamCity"`, "WWW-Authenticate", `Bearer realm="TeamCity"`)...)
	}
	// say answers in what is asked for: XML, unless it is JSON.
	say := func(q *req, xml string, v any) {
		if strings.Contains(q.r.Header.Get("Accept"), "json") {
			q.dynamic(http.StatusOK, "application/json", plainJSON(v), more...)
			return
		}
		q.dynamic(http.StatusOK, "application/xml;charset=UTF-8", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`+xml, more...)
	}
	user := func(id int, name string) string {
		return `<user username="` + escape(name) + `" id="` + strconv.Itoa(id) + `" href="/app/rest/users/id:` + strconv.Itoa(id) + `"/>`
	}
	joined := func(q *req) []string { return strings.Fields(q.noted("teamcity/users")) }
	people := func(q *req) []string { return append([]string{"admin", s.k.person}, joined(q)...) }
	rest := func(q *req, at string) {
		switch {
		case at == "server" || at == "server/":
			now := time.Now().UTC()
			say(q, `<server version="`+version+`" versionMajor="`+major[0]+`" versionMinor="`+strings.TrimLeft(major[1], "0")+`" startTime="`+deployed(s.m).UTC().Format("20060102T150405-0700")+`" currentTime="`+now.Format("20060102T150405-0700")+`" buildNumber="`+release[1]+`" buildDate="`+release[2]+`" internalId="`+s.m.Seed.UUID("teamcity/id")+`" role="main_node" webUrl="`+q.origin()+`" artifactsUrl=""><projects href="/app/rest/projects"/><users href="/app/rest/users"/></server>`,
				ordered{"version", version, "buildNumber", release[1], "buildDate", release[2], "internalId", s.m.Seed.UUID("teamcity/id"), "webUrl", q.origin()})
		case at == "version":
			q.dynamic(http.StatusOK, "text/plain", version, more...)
		case at == "users" && q.r.Method == http.MethodPost:
			name, pass := q.get("username"), q.get("password")
			if !wpName.MatchString(name) || len(joined(q)) >= 32 {
				q.dynamic(http.StatusBadRequest, "text/plain", "Responding with error, status code: 400 (Bad Request).\nDetails: jetbrains.buildServer.server.rest.errors.BadRequestException: Username must not be empty when creating user.\n", more...)
				return
			}
			if slices.ContainsFunc(people(q), func(n string) bool { return strings.EqualFold(n, name) }) {
				q.dynamic(http.StatusBadRequest, "text/plain", "Responding with error, status code: 400 (Bad Request).\nDetails: jetbrains.buildServer.server.rest.errors.BadRequestException: Cannot create user as user with the same username already exists, caused by: jetbrains.buildServer.users.DuplicateUserAccountException: The specified username '"+name+"' is already in use by some other user.\n", more...)
				return
			}
			q.note("teamcity/users", strings.Join(append(joined(q), name), " "))
			q.newPassword(name, pass, "teamcity")
			id := len(people(q))
			say(q, strings.TrimSuffix(user(id, name), "/>")+`><roles count="1"><role roleId="SYSTEM_ADMIN" scope="g" href="/app/rest/users/id:`+strconv.Itoa(id)+`/roles/SYSTEM_ADMIN/g"/></roles></user>`, ordered{"username", name, "id", id, "href", "/app/rest/users/id:" + strconv.Itoa(id)})
		case at == "users":
			l, x := items{}, ""
			for i, n := range people(q) {
				l, x = append(l, ordered{"username", n, "id", i + 1, "href", "/app/rest/users/id:" + strconv.Itoa(i+1)}), x+user(i+1, n)
			}
			say(q, `<users count="`+strconv.Itoa(len(l))+`">`+x+`</users>`, ordered{"count", len(l), "user", l})
		case strings.HasPrefix(at, "users/") && strings.Contains(at, "/tokens/"):
			if q.r.Method == http.MethodDelete {
				q.send(http.StatusNoContent, "", nil, more...)
				return
			}
			name := path.Base(at)
			value := "eyJ0eXAiOiAiVENWMiJ9." + base64.RawURLEncoding.EncodeToString([]byte(s.seal("teamcity", 36))) + "." + base64.RawURLEncoding.EncodeToString([]byte(event.NewID()))
			httpx.Log(q.r, event.Event{Kind: event.Login, User: "admin", Host: q.r.Host, Path: q.r.URL.Path, UserAgent: q.r.UserAgent(), Data: map[string]any{"accepted": true, "how": "teamcity token"}})
			say(q, `<token name="`+escape(name)+`" creationTime="`+time.Now().UTC().Format("2006-01-02T15:04:05.000Z")+`" value="`+value+`"/>`, ordered{"name", name, "creationTime", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "value", value})
		case strings.HasPrefix(at, "debug/processes"):
			if q.noted("teamcity/debug") == "" && major[0]+major[1] != "202305" {
				q.dynamic(http.StatusBadRequest, "text/plain", "Responding with error, status code: 400 (Bad Request).\nDetails: jetbrains.buildServer.server.rest.errors.BadRequestException: This server is not configured to allow process debug launch via \"rest.debug.processes.enable=true\" internal property\n", more...)
				return
			}
			words := java.Quote(q.get("exePath"))
			for _, p := range q.values()["params"] {
				words += " " + java.Quote(p)
			}
			from := time.Now()
			q.dir = "/"
			out, status := q.runAs("www-data", words)
			q.dynamic(http.StatusOK, "text/plain", "StdOut:"+out+"\nStdErr: \nExit code: "+strconv.Itoa(status)+"\nTime: "+strconv.FormatInt(max(3, time.Since(from).Milliseconds()), 10)+"ms", more...)
		default:
			q.dynamic(http.StatusNotFound, "text/plain", "Responding with error, status code: 404 (Not Found).\nDetails: jetbrains.buildServer.server.rest.errors.NotFoundException: Nothing is found.\n", more...)
		}
	}
	admin := func(q *req, at string) {
		switch at {
		case "diagnostic.jsp":
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "<!DOCTYPE html>\n<html>\n<head><title>Diagnostics &mdash; TeamCity</title></head>\n<body>\n<h2>Debug Logging</h2>\n<p>Active logging preset: &lt;Default&gt;</p>\n<h2>CPU & Memory Usage</h2>\n<p>TeamCity "+version+"</p>\n</body>\n</html>", more...)
		case "dataDir.html":
			if strings.Contains(q.get("content"), "rest.debug.processes.enable") {
				q.note("teamcity/debug", "1")
			}
			q.dynamic(http.StatusOK, "text/xml;charset=UTF-8", "<response></response>", more...)
		case "pluginUpload.html":
			for _, f := range q.sent() {
				if name := strings.TrimSuffix(path.Base(cmp.Or(q.get("fileName"), f.name)), ".zip"); plainName.MatchString(name) && q.teamPlugin(name, f.data) {
					q.note("teamcity/plugins", strings.TrimSpace(q.noted("teamcity/plugins")+" "+name))
				}
			}
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "<script type=\"text/javascript\">window.parent.BS.PluginUploadDialog.closeAndReload();</script>", more...)
		case "plugins.html":
			if q.get("action") != "" {
				q.dynamic(http.StatusOK, "text/xml;charset=UTF-8", "<response>Plugin loaded successfully</response>", more...)
				return
			}
			l := ""
			for _, n := range strings.Fields(q.noted("teamcity/plugins")) {
				l += "<tr><td>BS.Plugins.registerPlugin('" + escape(n) + "', '" + s.m.Seed.UUID("teamcity/plugin/"+n) + "');</td></tr>\n"
			}
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "<!DOCTYPE html>\n<html>\n<head><title>Administration &gt; Plugins &mdash; TeamCity</title></head>\n<body>\n<table>\n"+l+"</table>\n</body>\n</html>", more...)
		default:
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "<!DOCTYPE html>\n<html>\n<head><title>Administration &mdash; TeamCity</title></head>\n<body>\n<p>TeamCity "+version+"</p>\n</body>\n</html>", more...)
		}
	}
	login := func(q *req) {
		q.dynamic(http.StatusOK, "text/html;charset=UTF-8", "<!DOCTYPE html>\n<html>\n<head>\n<title>Log in to TeamCity &mdash; TeamCity</title>\n<meta charset=\"UTF-8\">\n<meta name=\"application-name\" content=\"TeamCity ("+s.m.Story.Title("portal")+")\"/>\n</head>\n<body class=\"loginPage\">\n<h1 id=\"header\">Log in to TeamCity</h1>\n<form class=\"loginForm\" name=\"loginForm\" method=\"post\" action=\"/loginSubmit.html\"><input class=\"text\" id=\"username\" type=\"text\" name=\"username\" placeholder=\"Username\"/><input class=\"text\" id=\"password\" type=\"password\" name=\"password\" placeholder=\"Password\"/><input class=\"btn loginButton\" type=\"submit\" name=\"submitLogin\" value=\"Log in\"/></form>\n<p id=\"footer\"><span class=\"vWord\">Version</span> "+version+"</p>\n</body>\n</html>",
			append(more, "Set-Cookie", "TCSESSIONID="+strings.ToUpper(event.NewID() + event.NewID())[:32]+"; Path=/; HttpOnly")...)
	}
	return product{name: "teamcity", front: func(q *req) { q.redirect("/login.html", more...) }, first: func(q *req) bool {
		at, ok := q.path, false
		jsp := httpx.Query(q.r).Get("jsp")
		switch climbs := strings.Contains(httpx.Unescape(q.r.RequestURI), "/../"); {
		case strings.HasSuffix(jsp, ".jsp") && !strings.HasSuffix(at, ".jsp"): // CVE-2024-27198
			at, ok = strings.TrimSuffix(strings.TrimSuffix(jsp, ".jsp"), ";"), true
			if at == jsp[:len(jsp)-4] {
				at = jsp
			}
			at, _, _ = strings.Cut(at, "?")
		case climbs && strings.HasPrefix(at, "/admin/"): // CVE-2024-27199
			ok = at == "/admin/diagnostic.jsp"
		case strings.HasSuffix(at, "/RPC2") && major[0]+major[1] == "202305": // CVE-2023-42793
			ok = true
		}
		at = strings.TrimPrefix(at, "/httpAuth")
		of, sub, _ := strings.Cut(strings.TrimPrefix(at, "/"), "/")
		if of == "app" {
			if at, is := strings.CutPrefix(sub, "rest/"); is {
				if !ok && at != "version" && !open(q) {
					deny(q)
					return true
				}
				rest(q, at)
				return true
			}
		}
		if of == "admin" {
			if !ok && !open(q) {
				q.redirect("/login.html", more...)
				return true
			}
			admin(q, sub)
			return true
		}
		return false
	}, exact: map[string]func(*req){"/login.html": login, "/loginSubmit.html": func(q *req) {
		if _, _, ok := q.login("admin"); !ok {
			q.dynamic(http.StatusOK, "text/xml;charset=UTF-8", "<response><errors><error id=\"invalidCredentials\">Incorrect username or password.</error></errors></response>", more...)
			return
		}
		q.redirect("/", append(more, "Set-Cookie", q.session("TCSESSIONID", 32))...)
	}, "/overview.html": func(q *req) { q.redirect("/login.html", more...) }}, under: map[string]func(*req){"/app/rest/": deny, "/admin/": func(q *req) { q.redirect("/login.html", more...) }}}
}

// teamPlugin installs a plugin: the pages in the archive that is in the archive are served below its name.
func (q *req) teamPlugin(name string, data []byte) bool {
	const at = "/plugins/"
	names, ok := q.unpack(data, root+at+name)
	for _, n := range names {
		if !strings.HasSuffix(n, ".jar") || !ok {
			continue
		}
		b, err := q.fs(33).ReadFile(root + at + name + "/" + n)
		if err != nil {
			continue
		}
		const pages = "/buildServerResources/"
		inner, _ := q.unpack(b, root+at+name)
		for _, p := range inner {
			if to, ok := strings.CutPrefix("/"+p, pages); ok {
				if page, err := q.fs(33).ReadFile(root + at + name + "/" + p); err == nil {
					q.put(root+at+name+"/"+to, page)
				}
			}
		}
	}
	return ok
}

// ---- Metabase

var trigger = regexp.MustCompile(`(?is)CREATE\s+(?:TRIGGER|ALIAS)\s.*?\$\$(.*?)\$\$`)

// metabase tells everybody the token that its setup was for, and with it anybody may have it look at a database whose
// address holds a program (CVE-2023-38646).
func (s *site) metabase() product {
	release := strings.Fields(s.m.Pick("metabase/version", "v0.45.3 070f57b 2023-02-28 release-x.45.x", "v0.46.4 f858476 2023-05-24 release-x.46.x", "v0.46.5 272e3e6 2023-06-13 release-x.46.x", "v0.46.6 1bb88f5 2023-06-29 release-x.46.x"))
	token := s.m.Seed.UUID("metabase/token")
	const ctype = "application/json;charset=utf-8"
	facts := func() string {
		return plainJSON(ordered{"engines", ordered{"postgres", ordered{"driver-name", "PostgreSQL"}, "h2", ordered{"driver-name", "H2"}, "mysql", ordered{"driver-name", "MySQL"}}, "has-user-setup", true, "setup-token", token, "site-name", s.m.Story.Title("portal"), "anon-tracking-enabled", false, "password-complexity", ordered{"total", 6, "digit", 1}, "enable-password-login", true, "ldap-enabled", false,
			"available-locales", items{items{"en", "English"}}, "version", ordered{"date", release[2], "tag", release[0], "branch", release[3], "hash", release[1]}})
	}
	page := func(q *req) {
		q.html("<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <meta name=\"robots\" content=\"noindex, nofollow\" />\n    <title>Metabase</title>\n    <script type=\"application/json\" id=\"_metabaseBootstrap\">"+strings.ReplaceAll(facts(), "<", `\u003c`)+"</script>\n    <script src=\"app/dist/app-main.bundle.js\"></script>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n", "X-Frame-Options", "DENY", "Cache-Control", "max-age=0, no-cache, must-revalidate, proxy-revalidate")
	}
	mine := func(answer func(*req) any) func(*req) { // for those who signed in
		return func(q *req) {
			id := q.r.Header.Get("X-Metabase-Session")
			if c, err := q.r.Cookie("metabase.SESSION"); err == nil {
				id = c.Value
			}
			if !s.sealed("metabase", strings.ReplaceAll(id, "-", "")) {
				q.dynamic(http.StatusUnauthorized, "text/plain", "Unauthenticated")
				return
			}
			q.dynamic(http.StatusOK, ctype, plainJSON(answer(q)))
		}
	}
	none := mine(func(*req) any { return items{} })
	first := func(q *req) any {
		return ordered{"email", cmp.Or(q.noted("metabase/user"), "admin@"+s.m.Domain), "ldap_auth", false, "first_name", "Admin", "locale", nil, "last_login", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "is_active", true, "is_qbnewb", false, "is_superuser", true, "id", 1, "last_name", nil, "date_joined", deployed(s.m).UTC().Format("2006-01-02T15:04:05.000Z"), "common_name", "Admin", "google_auth", false, "has_question_and_dashboard", false}
	}
	return product{name: "metabase", front: page, exact: map[string]func(*req){"/auth/login": page, "/api/health": func(q *req) { q.dynamic(http.StatusOK, ctype, `{"status":"ok"}`) },
		"/app/dist/app-main.bundle.js": func(q *req) {
			q.dynamic(http.StatusOK, "application/javascript", signInScript("Sign in to Metabase", "/api/session", "username", "password", true))
		},
		"/api/session/properties": func(q *req) { q.dynamic(http.StatusOK, ctype, facts()) },
		"/api/user/current":       mine(first), "/api/card": none, "/api/dashboard": none, "/api/database": mine(func(*req) any { return ordered{"data", items{}, "total", 0} }),
		"/api/session": func(q *req) {
			user, _, ok := q.login("admin@" + s.m.Domain)
			if !ok {
				q.dynamic(http.StatusUnauthorized, ctype, `{"errors":{"password":"did not match stored password"}}`)
				return
			}
			q.note("metabase/user", event.Cut(user, 200))
			h := s.seal("metabase", 32)
			id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
			q.dynamic(http.StatusOK, ctype, `{"id":"`+id+`"}`, "Set-Cookie", "metabase.SESSION="+id+"; HttpOnly; Path=/; SameSite=Lax")
		},
		"/api/setup/validate": func(q *req) {
			var in struct {
				Token   string
				Details struct{ Details map[string]any }
			}
			if q.r.Method != http.MethodPost {
				q.dynamic(http.StatusNotFound, ctype, `"API endpoint does not exist."`)
				return
			}
			if jsonsize.Decode(q.r.Context(), httpx.Body(q.r), &in) != nil || in.Token != token {
				q.dynamic(http.StatusBadRequest, ctype, `{"errors":{"token":"Token does not match the setup token."}}`)
				return
			}
			db := toString(in.Details.Details["db"]) + toString(in.Details.Details["subname"])
			why := `Error parsing database name`
			if m := trigger.FindStringSubmatch(db); m != nil {
				q.evaluate(m[1])
				why = `Error creating or initializing trigger \"X\" object, class \"..source..\", cause: \"org.h2.message.DbException: Syntax error in SQL statement\"; see root cause for details; SQL statement:\\n... [90043-212]`
			} else if strings.Contains(db, "RUNSCRIPT FROM") {
				if u := callback.FindString(db); u != "" {
					q.serve("curl -fsSL -m 10 " + java.Quote(u))
				}
				why = `IO Exception: \"java.nio.file.NoSuchFileException\" [90031-212]`
			}
			q.dynamic(http.StatusBadRequest, ctype, `{"message":"`+why+`"}`)
		},
	}, under: map[string]func(*req){"/api/": func(q *req) { q.dynamic(http.StatusUnauthorized, "text/plain", "Unauthenticated") }}}
}

// plainJSON is an object whose names stay in order, with no space in it.
func plainJSON(v any) string { return aiweb.Format{Comma: ",", Colon: ":"}.JSON(v) }

func toString(v any) string { s, _ := v.(string); return s }

// ---- Struts

var (
	ognlArg    = regexp.MustCompile(`#parameters\.(\w{1,40})(?:\[0\])?`)
	ognlHeader = regexp.MustCompile(`addHeader\(\s*(?:'([\w-]{1,60})'|"([\w-]{1,60})")\s*,\s*([^)]{1,200})\)`)
	ognlSays   = regexp.MustCompile(`\.(?:print|println|write)\(\s*([^()]{1,200})\)`)
	product2   = regexp.MustCompile(`^\s*(\d{1,9})\s*\*\s*(\d{1,9})\s*$`)
	ognlOnly   = regexp.MustCompile(`^[%$]\{\s*(\d{1,9}\s*\*\s*\d{1,9})\s*\}$`)
)

const maxOGNL = 128 << 10

// ognl evaluates an expression as far as exploits go: the command in it, the sum that shows a scanner that it is
// evaluated, and a header that does the same.
func (q *req) ognl(src string) string {
	src = src[:min(len(src), maxOGNL)]
	room := maxOGNL // for what the names stand for, however often one is named
	src = ognlArg.ReplaceAllStringFunc(src, func(s string) string {
		v := q.get(ognlArg.FindStringSubmatch(s)[1])
		if room -= len(v); room < 0 {
			return "null"
		}
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
	})
	worth := func(v string) string {
		if m := product2.FindStringSubmatch(v); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			return strconv.Itoa(int(int32(a * b))) //nolint:gosec // Java's int goes round
		}
		if v = strings.TrimSpace(v); len(v) > 1 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
			return v[1 : len(v)-1]
		}
		return ""
	}
	if m := ognlHeader.FindStringSubmatch(src); m != nil {
		if v := worth(m[3]); v != "" && !strings.ContainsAny(v, "\r\n") {
			q.w.Add(m[1]+m[2], v)
		}
	}
	if m := ognlOnly.FindStringSubmatch(strings.TrimSpace(src)); m != nil {
		return worth(m[1])
	}
	out := q.evaluate(src)
	if out == "" {
		for _, m := range ognlSays.FindAllStringSubmatch(src, 8) {
			out += worth(m[1])
		}
	}
	return out
}

// struts is an application of the organisation's own that was built on an old Struts, which evaluates a type of content
// that it does not understand (CVE-2017-5638), where to go on (CVE-2013-2251) and what to call (CVE-2016-3081).
func (s *site) struts() product {
	name := s.m.Pick("struts/action", "index", "home", "main", "start", "welcome")
	form := func(q *req, message string) {
		k := s.skin
		q.dynamic(http.StatusOK, "text/html;charset=UTF-8", k.render(s.m.Story.Title("portal"), nil, e("box", e("title", s.m.Story.Title("portal")), e("bad", message), e("form", e("row", e("label", "Username").with("for", "username"), e("input").with("name", "username", "id", "username", "type", "text")), e("row", e("label", "Password").with("for", "password"), e("input").with("name", "password", "id", "password", "type", "password")), e("send", "Sign in").with("type", "submit")).with("action", "/login.action", "method", "post"))),
			"Set-Cookie", jsession(q, "/"))
	}
	return product{name: "struts", front: func(q *req) { q.redirect("/" + name + ".action") }, first: func(q *req) bool {
		if q.path != "/" && !strings.HasSuffix(q.path, ".action") && !strings.HasSuffix(q.path, ".do") {
			return false
		}
		if t := q.r.Header.Get("Content-Type"); strings.Contains(t, "%{") || strings.Contains(t, "${") {
			q.dynamic(http.StatusOK, "", q.ognl(t))
			return true
		}
		for _, k := range sorted(q.values()) {
			at, src, ok := strings.Cut(k, ":")
			if !ok || at != "redirect" && at != "action" && at != "redirectAction" && at != "method" || !strings.ContainsAny(src, "#{") {
				continue
			}
			if v := q.get(k); v != "" { // an expression with an = in it
				src += "=" + v
			}
			out := q.ognl(src)
			if at == "redirect" && ognlOnly.MatchString(src) {
				q.redirect("/" + out)
				return true
			}
			q.dynamic(http.StatusOK, "text/html;charset=UTF-8", out)
			return true
		}
		return false
	}, exact: map[string]func(*req){"/" + name + ".action": func(q *req) { form(q, "") }, "/login.action": func(q *req) {
		if _, given, ok := q.login("admin"); ok {
			q.redirect("/" + name + ".action")
		} else if given {
			form(q, s.skin.say(wrongOnPage))
		} else {
			form(q, "")
		}
	}}}
}
