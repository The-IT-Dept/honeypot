package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

//go:embed pages
var pages embed.FS

var tmpl = template.Must(template.New("").ParseFS(pages, "pages/*.html"))

// page renders one of the embedded pages.
func (q *req) page(name string, data map[string]any, more ...string) {
	q.pageAs(http.StatusOK, name, data, more...)
}

func (q *req) pageAs(code int, name string, data map[string]any, more ...string) {
	if data == nil {
		data = map[string]any{}
	}
	data["M"], data["Name"] = q.s.m, hostOf(q.r)
	var b strings.Builder
	if err := tmpl.ExecuteTemplate(&b, name, data); err != nil {
		q.s.d.Log.Error("web page", "page", name, "error", err)
		q.fail(http.StatusBadGateway)
		return
	}
	q.dynamic(code, "text/html; charset=UTF-8", b.String(), more...)
}

// origin is the site's own address as this client knows it.
func (q *req) origin() string {
	scheme := "http"
	if q.r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + q.r.Host
}

func (q *req) token(label string, n int) string {
	return world.Token(q.s.m.Seed, "web/"+label, letters, n)
}

// toJSON is for replies whose values may hold what the client sent.
func toJSON(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// routes ties paths to pages.
func (s *site) routes() {
	forbidden := func(q *req) { q.fail(http.StatusForbidden) }
	redirect := func(to string) func(*req) { return func(q *req) { q.redirect(to) } }
	info := func(q *req) { q.html(phpinfo(s.m, q.r)) }
	s.exact = map[string]func(*req){
		"/": (*req).portal, "/index.html": (*req).portal, "/index.php": (*req).portal,
		"/dashboard": (*req).dashboard, "/diagnostics": (*req).diagnostics, "/upload": (*req).upload, "/upload.php": (*req).upload, "/uploads/": forbidden,
		"/logout": func(q *req) {
			q.redirect("/login", "Set-Cookie", "session=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly")
		},

		"/fetch": (*req).ssrf, "/proxy": (*req).ssrf, "/api/fetch": (*req).ssrf, "/api/proxy": (*req).ssrf,
		"/graphql": (*req).graphql, "/api/graphql": (*req).graphql, "/swagger.json": (*req).swagger, "/api/swagger.json": (*req).swagger, "/openapi.json": (*req).swagger, "/v2/api-docs": (*req).swagger, "/v3/api-docs": (*req).swagger,
		"/api/auth/session": func(q *req) { q.json("{}") },
		"/sitemap.xml":      (*req).sitemap,

		"/phpinfo.php": info, "/info.php": info, "/phpinfo": info, "/_profiler/phpinfo": info, "/php_info.php": info, "/test.php": info,
		"/server-status": (*req).serverStatus,

		"/wp-login.php": (*req).wpLogin, "/xmlrpc.php": (*req).xmlrpc, "/wp-json/": (*req).wpJSON, "/wp-json/wp/v2/users": (*req).wpUsers, "/wp-json/wp/v2/users/": (*req).wpUsers,

		"/actuator": (*req).actuator, "/actuator/health": func(q *req) { q.spring(`{"status":"UP","groups":["liveness","readiness"]}`) },
		"/actuator/info": func(q *req) { q.spring("{}") }, "/actuator/env": (*req).actuatorEnv, "/actuator/heapdump": (*req).heapdump, "/heapdump": (*req).heapdump,
		"/actuator/mappings": func(q *req) {
			q.spring(`{"contexts":{"application":{"mappings":{"dispatcherServlets":{"dispatcherServlet":[]},"servletFilters":[],"servlets":[]}}}}`)
		},
		"/actuator/gateway/routes": func(q *req) {
			q.spring(`[{"predicate":"Paths: [/v1/**], match trailing slash: true","route_id":"vllm","filters":["[[StripPrefix parts = 0], order = 1]"],"uri":"http://127.0.0.1:8000","order":0}]`)
		},

		"/admin/login.asp": (*req).router, "/login.asp": (*req).router, "/boaform/admin/formLogin": (*req).routerLogin, "/boaform/formLogin": (*req).routerLogin,
		"/HNAP1/": (*req).hnap, "/cgi-bin/luci": (*req).luci, "/cgi-bin/luci/": (*req).luci, "/cgi-bin/": forbidden,

		"/remote/login": func(q *req) { q.page("fortinet.html", nil) }, "/remote/logincheck": (*req).fortiCheck, "/remote/fgt_lang": func(q *req) { q.fail(http.StatusForbidden) },
		"/sslvpn/portal.html": func(q *req) {
			q.pageAs(http.StatusOK, "done.html", map[string]any{"Title": "SSL-VPN Portal", "Text": "FortiClient is required to start the tunnel."})
		},

		"/_ignition/health-check": func(q *req) { q.json(`{"can_execute_commands":true}`) }, "/_ignition/execute-solution": (*req).ignition,
		"/telescope": redirect("/telescope/requests"), "/telescope/requests": (*req).telescope, "/telescope/telescope-api/requests": (*req).telescope,
		"/console": redirect("/console/login/LoginForm.jsp"), "/swagger-ui.html": redirect("/swagger.json"),
	}
	for _, p := range []string{"/login", "/login.php", "/login.html", "/signin", "/sign-in", "/user/login", "/users/sign_in", "/auth/login", "/account/login", "/admin/login", "/admin/login.php", "/admin/", "/administrator/", "/api/login", "/api/auth/login", "/api/v1/login", "/api/v1/auth/login"} {
		s.exact[p] = (*req).signIn
	}
	s.under = map[string]func(*req){
		"/.git/": func(q *req) { // what is not a file of the repository
			if q.path == "/.git/" {
				q.fail(http.StatusForbidden)
				return
			}
			q.fail(http.StatusNotFound)
		},
		"/backup/": (*req).backups, "/api/": (*req).api, "/uploads/": func(q *req) {
			if !q.uploaded() {
				q.fail(http.StatusNotFound)
			}
		},
		"/wp-admin/": (*req).wpAdmin, "/phpmyadmin/": (*req).pma, "/pma/": (*req).pma, "/phpMyAdmin/": (*req).pma, "/manager/": (*req).tomcat, "/owa/": (*req).owa, "/autodiscover/": (*req).autodiscover, "/Autodiscover/": (*req).autodiscover, "/ews/": (*req).autodiscover, "/EWS/": (*req).autodiscover,
		"/geoserver/": (*req).geoserver, "/solr/": (*req).solr, "/console/": (*req).weblogic, "/druid/": (*req).druid, "/nacos/": (*req).nacos, "/jenkins/": (*req).jenkins, "/grafana/": (*req).grafana,
	}
}

// ---- The site itself

func (q *req) signedIn() bool { c, err := q.r.Cookie("session"); return err == nil && c.Value != "" }

func (q *req) cookie(n string) string {
	return n + "=" + event.NewID() + event.NewID() + "; path=/; HttpOnly"
}

func (q *req) portal() {
	switch {
	case q.r.Method == http.MethodPost:
		if _, ok := q.r.Header["Content-Type"]; !ok || q.get("username", "user", "email", "login") == "" {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
		q.signIn()
	case q.signedIn():
		q.redirect("/dashboard")
	default:
		q.page("login.html", nil)
	}
}

// signIn takes any credentials, from a form or from JSON.
func (q *req) signIn() {
	api := strings.HasPrefix(q.path, "/api/") || strings.Contains(q.r.Header.Get("Content-Type"), "json")
	if q.r.Method != http.MethodPost {
		if api {
			q.dynamic(http.StatusMethodNotAllowed, "application/json", `{"error":"method not allowed"}`, "Allow", "POST")
			return
		}
		q.page("login.html", nil)
		return
	}
	user, ok := q.login()
	switch {
	case api && !ok:
		q.dynamic(http.StatusBadRequest, "application/json", `{"error":"username and password are required"}`)
	case api:
		q.json(toJSON(map[string]any{"token": event.NewID() + event.NewID(), "expires_in": 86400, "user": map[string]any{"id": 1, "username": user, "role": "admin"}}), "Set-Cookie", q.cookie("session"))
	case !ok:
		q.page("login.html", map[string]any{"Error": "Enter your user name and password."})
	default:
		q.redirect("/dashboard", "Set-Cookie", q.cookie("session"))
	}
}

func (q *req) dashboard() {
	if !q.signedIn() {
		q.redirect("/login")
		return
	}
	q.page("dashboard.html", dashboard(q.s.m, time.Now()))
}

// diagnostics is open to all, as such pages are: inject runs what is typed into it.
func (q *req) diagnostics() {
	q.page("diagnostics.html", nil)
}

func (q *req) upload() {
	if q.r.Method != http.MethodPost {
		q.page("upload.html", nil)
		return
	}
	names := q.store()
	if len(names) == 0 {
		q.pageAs(http.StatusBadRequest, "upload.html", map[string]any{"Error": "Choose a file to upload."})
		return
	}
	q.page("upload.html", map[string]any{"Files": names})
}

func (q *req) backups() {
	if q.path != "/backup/" {
		q.fail(http.StatusNotFound)
		return
	}
	var l []entry
	for _, p := range sorted(q.s.files) {
		if n, ok := strings.CutPrefix(p, "/backup/"); ok {
			l = append(l, entry{n, q.s.files[p].mtime, len(q.s.files[p].body)})
		}
	}
	q.dynamic(http.StatusOK, "text/html", listing("/backup/", l))
}

func (q *req) sitemap() {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range []string{"/", "/login", "/swagger.json"} {
		b.WriteString("  <url><loc>" + template.HTMLEscapeString(q.origin()+p) + "</loc><lastmod>" + deployed(q.s.m).Format("2006-01-02") + "</lastmod></url>\n")
	}
	q.dynamic(http.StatusOK, "text/xml", b.String()+"</urlset>\n")
}

// ---- WordPress

func (q *req) wpLogin() {
	if q.r.Method == http.MethodPost {
		if _, ok := q.login(); ok {
			to := q.get("redirect_to")
			if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
				to = "/wp-admin/"
			}
			h := q.s.m.Seed.Hex("wp/cookie", 32)
			q.redirect(to, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", "no-cache, must-revalidate, max-age=0, no-store, private", "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/", "Set-Cookie", q.cookie("wordpress_logged_in_"+h))
			return
		}
	}
	q.page("wp-login.html", nil, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", "no-cache, must-revalidate, max-age=0, no-store, private", "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/")
}

func (q *req) wpAdmin() {
	in := false
	for _, c := range q.r.Cookies() {
		in = in || strings.HasPrefix(c.Name, "wordpress_logged_in_")
	}
	switch {
	case q.path == "/wp-admin/admin-ajax.php" || q.path == "/wp-admin/admin-post.php":
		q.store() // the holes of many plugins are here
		q.dynamic(http.StatusBadRequest, "text/html; charset=UTF-8", "0")
	case !in:
		q.redirect("/wp-login.php?redirect_to=" + url.QueryEscape(q.path) + "&reauth=1")
	case q.path == "/wp-admin/update.php" && q.r.Method == http.MethodPost:
		q.page("wp-admin.html", map[string]any{"Files": q.store()})
	default:
		q.page("wp-admin.html", nil)
	}
}

var xmlValue = regexp.MustCompile(`<(?:string|name)>([^<]{0,256})</(?:string|name)>`)

// xmlrpc takes the guesses of WordPress's password sprayers, up to hundreds of them in one request.
func (q *req) xmlrpc() {
	const head = `<?xml version="1.0" encoding="UTF-8"?>` + "\n<methodResponse>\n"
	if q.r.Method != http.MethodPost {
		q.dynamic(http.StatusMethodNotAllowed, "text/plain;charset=UTF-8", "XML-RPC server accepts POST requests only.", "Allow", "POST")
		return
	}
	body := string(httpx.Body(q.r))
	ok := fmt.Sprintf(`<array><data><value><struct><member><name>isAdmin</name><value><boolean>1</boolean></value></member><member><name>url</name><value><string>%s/</string></value></member><member><name>blogid</name><value><string>1</string></value></member><member><name>blogName</name><value><string>GPU cluster notes</string></value></member></struct></value></data></array>`, template.HTMLEscapeString(q.origin()))
	guess := func(call string) {
		if m := xmlValue.FindAllStringSubmatch(call, -1); len(m) >= 2 {
			q.credential(unquoteXML(m[len(m)-2][1]), unquoteXML(m[len(m)-1][1]))
		}
	}
	switch {
	case strings.Contains(body, "system.multicall"):
		var b strings.Builder
		for i, c := range strings.SplitN(body, "wp.getUsersBlogs", 501) {
			if i > 0 {
				guess(c)
				b.WriteString("<value><array><data><value>" + ok + "</value></data></array></value>\n")
			}
		}
		q.dynamic(http.StatusOK, "text/xml; charset=UTF-8", head+"  <params><param><value><array><data>\n"+b.String()+"</data></array></value></param></params>\n</methodResponse>\n")
	case strings.Contains(body, "system.listMethods"):
		q.dynamic(http.StatusOK, "text/xml; charset=UTF-8", head+"  <params><param><value><array><data>\n<value><string>system.multicall</string></value>\n<value><string>system.listMethods</string></value>\n<value><string>system.getCapabilities</string></value>\n<value><string>pingback.ping</string></value>\n<value><string>wp.getUsersBlogs</string></value>\n<value><string>wp.getUsers</string></value>\n<value><string>wp.uploadFile</string></value>\n</data></array></value></param></params>\n</methodResponse>\n")
	case strings.Contains(body, "wp.getUsersBlogs") || strings.Contains(body, "blogger.getUsersBlogs"):
		guess(body)
		q.dynamic(http.StatusOK, "text/xml; charset=UTF-8", head+"  <params><param><value>\n"+ok+"\n</value></param></params>\n</methodResponse>\n")
	case strings.Contains(body, "pingback.ping"):
		if m := xmlValue.FindStringSubmatch(body); m != nil { // it would make the server visit somebody else
			httpx.Log(q.r, event.Event{Kind: event.Forward, Data: map[string]any{"target": m[1], "via": "pingback"}})
		}
		q.xmlFault(head, 16, "The source URL does not exist.")
	default:
		q.xmlFault(head, -32601, "server error. requested method not found.")
	}
}

func (q *req) xmlFault(head string, code int, text string) {
	q.dynamic(http.StatusOK, "text/xml; charset=UTF-8", fmt.Sprintf("%s  <fault><value><struct><member><name>faultCode</name><value><int>%d</int></value></member><member><name>faultString</name><value><string>%s</string></value></member></struct></value></fault>\n</methodResponse>\n", head, code, text))
}

func (q *req) wpJSON() {
	q.json(toJSON(map[string]any{"name": "GPU cluster notes", "description": "", "url": q.origin(), "home": q.origin(), "gmt_offset": "0", "timezone_string": "", "namespaces": []string{"oembed/1.0", "wp/v2", "wp-site-health/v1"}, "authentication": map[string]any{}, "routes": map[string]any{}}))
}

func (q *req) wpUsers() {
	k := secretsOf(q.s.m)
	var l []any
	for i, u := range []string{k.admin, k.person} {
		l = append(l, map[string]any{"id": i + 1, "name": u, "url": "", "description": "", "link": q.origin() + "/author/" + u + "/", "slug": u})
	}
	q.json(toJSON(l))
}

// ---- Spring

func (q *req) spring(body string, more ...string) {
	q.dynamic(http.StatusOK, "application/vnd.spring-boot.actuator.v3+json", body, more...)
}

func (q *req) actuator() {
	links := map[string]any{}
	for _, n := range []string{"self", "health", "info", "env", "heapdump", "mappings"} {
		href := q.origin() + "/actuator"
		if n != "self" {
			href += "/" + n
		}
		links[n] = map[string]any{"href": href, "templated": false}
	}
	q.spring(toJSON(map[string]any{"_links": links}))
}

// actuatorEnv hides the values, as Spring Boot 3 does: they are in the heap dump.
func (q *req) actuatorEnv() {
	prop := func(v string) map[string]any { return map[string]any{"value": v} }
	env := map[string]any{}
	for _, l := range strings.Split(q.env(), "\n") {
		if n, _, ok := strings.Cut(l, "="); ok {
			env[n] = map[string]any{"value": "******", "origin": `System Environment Property "` + n + `"`}
		}
	}
	m := q.s.m
	q.spring(toJSON(map[string]any{"activeProfiles": []string{"production"}, "defaultProfiles": []string{"default"}, "propertySources": []any{
		map[string]any{"name": "server.ports", "properties": map[string]any{"local.server.port": prop("******")}},
		map[string]any{"name": "systemProperties", "properties": map[string]any{"java.version": prop("******"), "os.version": prop("******"), "user.dir": prop("******")}},
		map[string]any{"name": "systemEnvironment", "properties": env},
		map[string]any{"name": "Config resource 'class path resource [application.yml]' via location 'optional:classpath:/'", "properties": map[string]any{"spring.datasource.url": prop("******"), "spring.application.name": prop("******"), "management.endpoints.web.exposure.include": prop("******")}},
		map[string]any{"name": "applicationInfo", "properties": map[string]any{"spring.application.pid": prop("******")}}}}), "X-Application-Context", "inference-gateway:"+m.Hostname)
}

func (q *req) env() string { return env(q.s.m, secretsOf(q.s.m), "production") }

// ---- PHP tools and frameworks

func (q *req) pma() {
	rest := q.path[strings.IndexByte(q.path[1:], '/')+2:]
	if rest != "" && rest != "index.php" {
		q.fail(http.StatusNotFound)
		return
	}
	if q.r.Method == http.MethodPost {
		if user, ok := q.login(); ok {
			q.page("phpmyadmin.html", map[string]any{"User": user}, "Set-Cookie", q.cookie("phpMyAdmin"))
			return
		}
	}
	q.page("phpmyadmin.html", nil, "Set-Cookie", q.cookie("phpMyAdmin"))
}

func (q *req) ignition() {
	q.dynamic(http.StatusInternalServerError, "application/json", `{"message":"Server Error"}`) // Laravel in production says no more
}

func (q *req) telescope() {
	if q.r.Method == http.MethodPost {
		at := time.Now().UTC().Add(-90 * time.Second)
		q.json(toJSON(map[string]any{"entries": []any{map[string]any{"id": q.s.m.Seed.UUID("telescope/1"), "sequence": 4000 + q.s.m.Seed.Int("telescope/seq", 90000), "type": "request", "content": map[string]any{"ip_address": q.s.m.PrivateIP.String(), "uri": "/v1/chat/completions", "method": "POST", "headers": map[string]string{"authorization": "Bearer " + secretsOf(q.s.m).gateway, "host": q.s.m.FQDN()}, "response_status": 200, "duration": 812}, "created_at": at.Format("2006-01-02 15:04:05")}}, "status": "enabled"}))
		return
	}
	q.pageAs(http.StatusOK, "done.html", map[string]any{"Title": "Telescope - Inference Gateway", "Text": "You need to enable JavaScript to run this app."})
}

// ---- Java and the rest

func (q *req) tomcat() {
	const denied = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/strict.dtd">` + "\n<html>\n <head>\n  <title>401 Unauthorized</title>\n </head>\n <body>\n   <h1>401 Unauthorized</h1>\n   <p>\n    You are not authorized to view this page. If you have not changed\n    any configuration files, please examine the file\n    <tt>conf/tomcat-users.xml</tt> in your installation. That\n    file must contain the credentials to let you use this webapp.\n   </p>\n </body>\n</html>\n"
	if q.path == "/manager/" {
		q.redirect("/manager/html")
		return
	}
	if _, ok := q.basic("Tomcat Manager Application", denied); !ok {
		return
	}
	switch {
	case strings.HasPrefix(q.path, "/manager/text/deploy"):
		q.dynamic(http.StatusOK, "text/plain;charset=utf-8", "OK - Deployed application at context path ["+q.r.URL.Query().Get("path")+"]\n")
	case strings.HasPrefix(q.path, "/manager/text/list"):
		q.dynamic(http.StatusOK, "text/plain;charset=utf-8", "OK - Listed applications for virtual host [localhost]\n/:running:0:ROOT\n/manager:running:1:manager\n")
	case strings.HasPrefix(q.path, "/manager/text/serverinfo"):
		m := q.s.m
		q.dynamic(http.StatusOK, "text/plain;charset=utf-8", "OK - Server info\nTomcat Version: [Apache Tomcat/10.1.16 (Ubuntu)]\nOS Name: [Linux]\nOS Version: ["+m.Versions.Kernel+"]\nOS Architecture: [amd64]\nJVM Version: [21.0.8+9-Ubuntu-0ubuntu124.04.1]\nJVM Vendor: [Ubuntu]\n")
	case strings.HasPrefix(q.path, "/manager/html"), strings.HasPrefix(q.path, "/manager/status"):
		var war string
		if q.r.Method == http.MethodPost {
			for _, n := range q.store() {
				war = "/" + strings.TrimSuffix(n, ".war")
			}
		}
		q.page("tomcat.html", map[string]any{"War": war}, "Set-Cookie", "JSESSIONID="+strings.ToUpper(event.NewID()+event.NewID())+"; Path=/manager; HttpOnly")
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) weblogic() {
	switch q.path {
	case "/console/", "/console/login/LoginForm.jsp":
		q.page("weblogic.html", nil)
	case "/console/j_security_check":
		q.login()
		q.redirect("/console/console.portal?_nfpb=true&_pageLabel=HomePage1", "Set-Cookie", q.cookie("ADMINCONSOLESESSION"))
	case "/console/console.portal":
		q.page("done.html", map[string]any{"Title": "Home Page - gpudomain - WLS Console", "Text": "Domain gpudomain: AdminServer (admin), state RUNNING, health OK."})
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) geoserver() {
	switch q.path {
	case "/geoserver/":
		q.redirect("/geoserver/web/")
	case "/geoserver/web/":
		q.page("geoserver.html", nil)
	case "/geoserver/j_spring_security_check", "/geoserver/login":
		q.login()
		q.redirect("/geoserver/web/", "Set-Cookie", q.cookie("JSESSIONID"))
	case "/geoserver/rest/about/version.json", "/geoserver/rest/about/version":
		if _, ok := q.basic("GeoServer Realm", ""); ok {
			q.json(`{"about":{"resource":[{"@name":"GeoServer","Build-Timestamp":"18-Apr-2024 09:11","Version":"2.25.0","Git-Revision":"7ef2ab1f"}]}}`)
		}
	case "/geoserver/wfs", "/geoserver/ows", "/geoserver/wms":
		q.dynamic(http.StatusOK, "application/xml", `<?xml version="1.0" encoding="UTF-8"?><ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows" version="1.0.0"><ows:Exception exceptionCode="MissingParameterValue" locator="request"><ows:ExceptionText>Could not determine geoserver request from http request</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`)
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) solr() {
	m := q.s.m
	switch q.path {
	case "/solr/":
		q.page("solr.html", nil)
	case "/solr/admin/info/system":
		q.json(toJSON(map[string]any{"responseHeader": map[string]int{"status": 0, "QTime": 7}, "mode": "std", "solr_home": "/var/solr/data", "core_root": "/var/solr/data",
			"lucene": map[string]string{"solr-spec-version": "8.11.0", "lucene-spec-version": "8.11.0"}, "jvm": map[string]any{"version": "11.0.27 11.0.27+6-post-Ubuntu", "name": "Ubuntu OpenJDK 64-Bit Server VM", "processors": m.CPUs},
			"system": map[string]any{"name": "Linux", "arch": "amd64", "availableProcessors": m.CPUs, "version": m.Versions.Kernel}, "security": map[string]any{}}))
	case "/solr/admin/cores":
		n := fmt.Sprint(900 + m.Seed.Int("solr/docs", 60000))
		q.json(`{"responseHeader":{"status":0,"QTime":1},"initFailures":{},"status":{"docs":{"name":"docs","instanceDir":"/var/solr/data/docs","dataDir":"/var/solr/data/docs/data/","config":"solrconfig.xml","schema":"managed-schema","index":{"numDocs":` + n + `,"maxDoc":` + n + `,"deletedDocs":0}}}}`)
	case "/solr/docs/config", "/solr/docs/select", "/solr/docs/update":
		q.json(`{"responseHeader":{"status":0,"QTime":3}}`)
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) druid() {
	switch q.path {
	case "/druid/":
		q.redirect("/druid/index.html")
	case "/druid/index.html", "/druid/login.html":
		q.page("druid.html", nil)
	case "/druid/submitLogin":
		q.login()
		q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", "success", "Set-Cookie", q.cookie("JSESSIONID"))
	case "/druid/basic.json":
		q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", `{"ResultCode":1,"Content":{"Version":"1.2.8","Drivers":["org.postgresql.Driver"],"ResetEnable":true,"ResetCount":0,"JavaVersion":"17.0.16","JavaVMName":"OpenJDK 64-Bit Server VM","StartTime":"`+deployed(q.s.m).Format("2006-01-02 15:04:05")+`"}}`)
	case "/druid/datasource.json":
		id := fmt.Sprint(1000000 + q.s.m.Seed.Int("druid/id", 900000))
		q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", `{"ResultCode":1,"Content":[{"Identity":`+id+`,"Name":"DataSource-`+id+`","DbType":"postgresql","DriverClassName":"org.postgresql.Driver","URL":"jdbc:postgresql://127.0.0.1:5432/inference","UserName":"inference","PoolingCount":10,"ActiveCount":0}]}`)
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) nacos() {
	k := secretsOf(q.s.m)
	switch q.path {
	case "/nacos/":
		q.page("nacos.html", nil)
	case "/nacos/v1/auth/login", "/nacos/v1/auth/users/login":
		user, ok := q.login()
		if !ok {
			q.dynamic(http.StatusForbidden, "application/json", `{"timestamp":"`+time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")+`","status":403,"error":"Forbidden","message":"unknown user!","path":"`+q.path+`"}`)
			return
		}
		q.json(toJSON(map[string]any{"accessToken": "eyJhbGciOiJIUzI1NiJ9." + q.token("nacos/"+user, 60) + "." + q.token("nacos/sig", 43), "tokenTtl": 18000, "globalAdmin": true, "username": user}))
	case "/nacos/v1/auth/users", "/nacos/v1/auth/users/":
		if q.r.Method == http.MethodPost {
			q.login() // CVE-2021-29441: an account of the attacker's own
			q.json(`{"code":200,"message":null,"data":"create user ok!"}`)
			return
		}
		q.json(`{"totalCount":2,"pageNumber":1,"pagesAvailable":1,"pageItems":[{"username":"nacos","password":"$2a$10$` + world.Token(q.s.m.Seed, "nacos/1", letters+"./", 53) + `"},{"username":"` + k.admin + `","password":"$2a$10$` + world.Token(q.s.m.Seed, "nacos/2", letters+"./", 53) + `"}]}`)
	case "/nacos/v1/cs/configs":
		q.json(toJSON(map[string]any{"totalCount": 1, "pageNumber": 1, "pagesAvailable": 1, "pageItems": []any{map[string]any{"id": "118", "dataId": "inference-gateway.properties", "group": "DEFAULT_GROUP", "content": q.env(), "type": "properties", "tenant": ""}}}))
	case "/nacos/v1/console/server/state":
		q.json(`{"version":"2.0.3","standalone_mode":"standalone","function_mode":null}`)
	default:
		q.fail(http.StatusNotFound)
	}
}

var groovy = regexp.MustCompile(`(?s)(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|\[\s*(?:"[^"]*"|'[^']*')\s*,\s*(?:"-c"|'-c')\s*,\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')\s*\])\s*\.execute\(`)

func (q *req) jenkins() {
	more := []string{"X-Content-Type-Options", "nosniff", "X-Hudson", "1.395", "X-Jenkins", "2.426.2", "X-Jenkins-Session", q.s.m.Seed.Hex("jenkins/session", 8)}
	_, err := q.r.Cookie("JSESSIONID." + q.s.m.Seed.Hex("jenkins/cookie", 8))
	switch {
	case q.path == "/jenkins/j_spring_security_check" || q.path == "/jenkins/j_acegi_security_check":
		q.login()
		q.redirect("/jenkins/", append(more, "Set-Cookie", q.cookie("JSESSIONID."+q.s.m.Seed.Hex("jenkins/cookie", 8)))...)
	case q.path == "/jenkins/login":
		q.page("jenkins.html", nil, more...)
	case q.path == "/jenkins/script" || q.path == "/jenkins/scriptText":
		if user, pass, ok := q.r.BasicAuth(); ok {
			q.credential(user, pass)
		} else if err != nil && q.r.Method != http.MethodPost {
			q.fail(http.StatusForbidden)
			return
		}
		out := ""
		if m := groovy.FindStringSubmatch(q.get("script")); m != nil {
			out = q.run(strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(m[1] + m[2] + m[3] + m[4]))
		}
		if q.path == "/jenkins/scriptText" {
			q.dynamic(http.StatusOK, "text/plain;charset=utf-8", out+"\n", more...)
			return
		}
		q.page("jenkins-script.html", map[string]any{"Script": q.get("script"), "Output": out, "Ran": q.r.Method == http.MethodPost}, more...)
	case q.path != "/jenkins/":
		q.fail(http.StatusNotFound)
	case err == nil:
		q.page("jenkins-script.html", nil, more...)
	default:
		to := "/jenkins/login?from=" + url.QueryEscape(q.path)
		q.dynamic(http.StatusForbidden, "text/html;charset=utf-8", "<html><head><meta http-equiv='refresh' content='1;url="+to+"'/><script id='redirect' data-redirect-url='"+to+"' src='/jenkins/static/"+q.s.m.Seed.Hex("jenkins/static", 8)+"/scripts/redirect.js'></script></head><body style='background-color:white; color:white;'>\nAuthentication required\n<!--\n-->\n\n</body></html>", more...)
	}
}

func (q *req) grafana() {
	more := []string{"Cache-Control", "no-store", "X-Content-Type-Options", "nosniff", "X-Frame-Options", "deny", "X-Xss-Protection", "1; mode=block"}
	switch q.path {
	case "/grafana/", "/grafana/login":
		if q.r.Method == http.MethodPost {
			if _, ok := q.login(); !ok {
				q.dynamic(http.StatusBadRequest, "application/json; charset=UTF-8", `{"message":"bad login data"}`, more...)
				return
			}
			q.dynamic(http.StatusOK, "application/json; charset=UTF-8", `{"message":"Logged in","redirectUrl":"/grafana/"}`, append(more, "Set-Cookie", q.cookie("grafana_session"))...)
			return
		}
		q.page("grafana.html", nil, more...)
	case "/grafana/api/health":
		q.dynamic(http.StatusOK, "application/json; charset=UTF-8", "{\n  \"commit\": \"914fcedb72\",\n  \"database\": \"ok\",\n  \"version\": \"8.2.6\"\n}", more...)
	case "/grafana/api/datasources", "/grafana/api/org", "/grafana/api/users":
		if _, _, ok := q.r.BasicAuth(); !ok && !strings.Contains(q.r.Header.Get("Cookie"), "grafana_session") {
			q.dynamic(http.StatusUnauthorized, "application/json; charset=UTF-8", `{"message":"Unauthorized"}`, more...)
			return
		}
		if u, p, ok := q.r.BasicAuth(); ok {
			q.credential(u, p)
		}
		q.dynamic(http.StatusOK, "application/json; charset=UTF-8", `[{"id":1,"uid":"`+q.token("grafana/uid", 9)+`","orgId":1,"name":"Prometheus","type":"prometheus","access":"proxy","url":"http://127.0.0.1:9090","user":"","database":"","basicAuth":false,"isDefault":true}]`, more...)
	default:
		q.fail(http.StatusNotFound)
	}
}

// ---- Mail and VPN

func (q *req) owa() {
	switch q.path {
	case "/owa/":
		q.redirect(q.origin() + "/owa/auth/logon.aspx?url=" + url.QueryEscape(q.origin()+"/owa/") + "&reason=0")
	case "/owa/auth/logon.aspx":
		q.page("owa.html", map[string]any{"Again": q.get("reason") == "2"}, "X-OWA-Version", "15.2.1748.24", "X-Frame-Options", "SAMEORIGIN")
	case "/owa/auth.owa":
		q.login()
		q.page("done.html", map[string]any{"Title": "Outlook", "Text": "Your mailbox is being moved. Try again in a few minutes."}, "Set-Cookie", q.cookie("cadata"), "X-OWA-Version", "15.2.1748.24")
	default:
		q.fail(http.StatusNotFound)
	}
}

func (q *req) autodiscover() {
	user, pass, ok := q.r.BasicAuth()
	if !ok {
		q.dynamic(http.StatusUnauthorized, "text/plain", "", "WWW-Authenticate", "Negotiate", "WWW-Authenticate", "NTLM", "WWW-Authenticate", `Basic realm="`+hostOf(q.r)+`"`, "X-FEServer", q.s.m.WinHostname)
		return
	}
	q.credential(user, pass)
	q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response><Error Time="`+time.Now().UTC().Format("15:04:05.0000000")+`" Id="`+q.s.m.Seed.Digits("owa/id", 10)+`"><ErrorCode>600</ErrorCode><Message>Invalid Request</Message><DebugData /></Error></Response></Autodiscover>`)
}

func (q *req) fortiCheck() {
	if _, ok := q.login(); !ok {
		q.dynamic(http.StatusOK, "text/plain", "ret=0,redir=/remote/login?&err=sslvpn_login_permission_denied&lang=en")
		return
	}
	q.dynamic(http.StatusOK, "text/plain", "ret=1,redir=/sslvpn/portal.html", "Set-Cookie", "SVPNCOOKIE="+event.NewID()+event.NewID()+"; path=/; secure; httponly;")
}

// ---- Routers

func (q *req) router() { q.page("router.html", nil) }

func (q *req) routerLogin() {
	if _, ok := q.login(); !ok {
		q.redirect("/admin/login.asp")
		return
	}
	q.page("done.html", map[string]any{"Title": "GPON Home Gateway", "Text": "Device status: online. Uptime " + fmt.Sprint(int(q.s.m.Uptime(time.Now()).Hours()/24)) + " days."})
}

func (q *req) luci() {
	if q.r.Method == http.MethodPost {
		if user := q.get("luci_username", "username"); user != "" {
			q.credential(user, q.get("luci_password", "password"))
			q.redirect("/cgi-bin/luci/", "Set-Cookie", "sysauth_http="+event.NewID()+event.NewID()+"; path=/cgi-bin/luci/; HttpOnly")
			return
		}
	}
	q.pageAs(http.StatusForbidden, "luci.html", nil)
}

func (q *req) hnap() {
	q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/"><GetDeviceSettingsResult>OK</GetDeviceSettingsResult><Type>GatewayWithWiFi</Type><DeviceName>D-Link</DeviceName><VendorName>D-Link</VendorName><ModelDescription>Wireless Router</ModelDescription><ModelName>DIR-645</ModelName><FirmwareVersion>1.03</FirmwareVersion></GetDeviceSettingsResponse></soap:Body></soap:Envelope>`)
}
