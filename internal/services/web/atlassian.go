package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

var (
	ognlPath   = regexp.MustCompile(`[$%]\{.+\}`)
	ognlHeader = regexp.MustCompile(`(?:set|add)Header\(\s*["'\x60]([\w-]{1,64})["'\x60]`)
)

// confluence is the wiki, of one of two releases that evaluate what is in a request: the older in any path
// (CVE-2022-26134), the newer in the form of a template that nobody should reach (CVE-2023-22527). The newer lets
// anybody set it up again too (CVE-2023-22515).
func (s *site) confluence() *program {
	older := s.m.Seed.Int("web/confluence/age", 2) == 0
	version, build := "8.5.1", "9012"
	if older {
		version, build = "7.13.6", "8703"
	}
	const cookie = "JSESSIONID"
	data := func(q *req) map[string]any {
		return map[string]any{"Version": version, "Build": build, "Title": s.m.Story.Title("wiki"), "Base": q.origin(), "Token": s.m.Seed.Hex("web/confluence/atl/"+q.source(), 40), "User": q.get("os_username")}
	}
	show := func(q *req, code int, d map[string]any, more ...string) {
		q.pageAs(code, "confluence.html", d, append([]string{"X-Confluence-Request-Time", fmt.Sprint(time.Now().UnixMilli())}, more...)...)
	}
	inside := func(q *req) {
		if !q.signedIn(cookie) {
			q.redirect("/login.action?os_destination="+url.QueryEscape(q.r.URL.RequestURI())+"&permissionViolation=true", "X-Confluence-Request-Time", fmt.Sprint(time.Now().UnixMilli()), "Set-Cookie", cookie+"="+strings.ToUpper(s.seal("none", 32))+"; Path=/; HttpOnly")
			return
		}
		d := data(q)
		d["In"], d["User"], d["Hosts"], d["M"], d["Registry"], d["Domain"] = true, q.noted("confluence user"), world.Peers(s.m), s.m, s.k.Registry, s.m.Domain
		d["Page"], d["Intro"] = say(s.m, "Machines|Hosts|Inventory|Where things run|Servers|Cluster overview"), say(s.m, "All of them take SSH from the bastion.|Ask in the channel before a reboot.|Kept by hand, so it may be out of date.|Addresses are static.|Update this when you move something.")
		show(q, http.StatusOK, d)
	}
	login := func(q *req) {
		user, given := q.get("os_username"), q.get("os_password") != ""
		d := data(q)
		switch {
		case !given:
			show(q, http.StatusOK, d)
		case q.enter(user, q.get("os_password"), "admin"):
			q.note("confluence user", user)
			q.redirect("/index.action", "Set-Cookie", jsession(q, "/"), "X-Seraph-LoginReason", "OK")
		default:
			d["Failed"] = true
			show(q, http.StatusOK, d, "X-Seraph-LoginReason", "AUTHENTICATED_FAILED")
		}
	}
	// evaluated answers with what the expression printed, in the header that it names or else in the page.
	evaluated := func(q *req, src string, code int) {
		out := q.evaluate(src)
		if m := ognlHeader.FindStringSubmatch(src); m != nil {
			line := strings.Join(strings.Fields(strings.ReplaceAll(out, "\n", " ")), " ")
			q.send(http.StatusFound, "text/html; charset=UTF-8", nil, m[1], line[:min(len(line), 6000)], "Location", "/login.action")
			return
		}
		q.dynamic(code, "text/html; charset=UTF-8", out)
	}
	p := &program{ctype: "text/html;charset=UTF-8", head: []string{"X-ASEN", "SEN-" + s.m.Seed.Digits("web/confluence/sen", 7), "X-XSS-Protection", "1; mode=block", "X-Content-Type-Options", "nosniff", "X-Frame-Options", "SAMEORIGIN", "Content-Security-Policy", "frame-ancestors 'self'"},
		css: [2]string{"/_super/batch.css", "confluence"}, icon: s.drawn(0x0052cc, 0x00_60_7c_1e_78_3e_06_00), exact: map[string]func(*req){"/": inside, "/index.action": inside, "/dashboard.action": inside, "/login.action": login, "/dologin.action": login, "/pages/viewpage.action": inside,
			"/logout.action": func(q *req) {
				q.redirect("/login.action?logout=true", "Set-Cookie", cookie+"=; Path=/; Max-Age=0")
			},
			"/rest/api/space": func(q *req) {
				q.json(`{"results":[],"start":0,"limit":25,"size":0,"_links":{"base":"` + q.origin() + `","context":""}}`)
			},
			"/status": func(q *req) { q.json(`{"state":"RUNNING"}`) },
		}}
	p.none = func(q *req) {
		d := data(q)
		d["Missing"] = true
		show(q, http.StatusNotFound, d)
	}
	p.first = func(q *req) bool {
		at := httpx.Unescape(q.r.RequestURI)
		if older && ognlPath.MatchString(at) {
			evaluated(q, at, http.StatusOK)
			return true
		}
		if older {
			return false
		}
		switch q.path {
		case "/template/aui/text-inline.vm":
			if v := q.get("label"); strings.Contains(v, "getRuntime") || strings.Contains(v, "findValue") || strings.Contains(v, "\\u0027") || strings.Contains(v, "'+") {
				all := httpx.Unescape(string(httpx.Body(q.r)))
				evaluated(q, strings.NewReplacer(`\u0027`, "'", `\u0022`, `"`).Replace(all+"\n"+at), http.StatusOK)
				return true
			}
			q.html("Empty{name='" + htmlText.Replace(q.get("name")) + "'}")
			return true
		case "/server-info.action":
			if strings.Contains(at, "setupComplete=0") || strings.Contains(at, "setupComplete=false") {
				q.note("confluence setup", "open")
			}
			q.html("success\n")
			return true
		case "/setup/setupadministrator-start.action", "/setup/setupadministrator.action", "/setup/finishsetup.action":
			d := data(q)
			d["Setup"], d["Open"] = true, q.noted("confluence setup") != ""
			if user, pass := q.get("username"), q.get("password"); q.r.Method == http.MethodPost && user != "" && pass != "" && d["Open"] == true {
				q.s.d.Access.Set(httpx.Conn(q.r).Sess.Src.Addr(), user, pass)
				q.offered(user, pass, true)
				d["Made"] = true
			}
			show(q, http.StatusOK, d)
			return true
		}
		return false
	}
	return p
}

// jira has the work that there is to do. Of its holes there are the two that people ask for: files of the application
// itself (CVE-2021-26086), and a letter to its administrators that is a template (CVE-2019-11581).
func (s *site) jira() *program {
	version, build := "8.1.0", "801000"
	if s.m.Seed.Int("web/jira/release", 2) == 0 {
		version, build = "8.0.2", "800010"
	}
	key := strings.ToUpper(s.m.Story.Project[:min(len(s.m.Story.Project), 4)])
	data := func(q *req) map[string]any {
		return map[string]any{"Version": version, "Build": build, "Title": s.m.Story.Called("Jira"), "Base": q.origin(), "Token": strings.ToUpper(s.m.Seed.Hex("web/jira/atl/"+q.source(), 16)), "User": q.get("os_username"), "Key": key}
	}
	show := func(q *req, code int, d map[string]any, more ...string) {
		q.pageAs(code, "jira.html", d, append([]string{"X-AREQUESTID", fmt.Sprintf("%dx%dx1", time.Now().Hour()*60+time.Now().Minute(), 1000+s.m.Seed.Int("web/jira/req", 90000)), "X-ANODEID", "node1", "Cache-Control", "no-cache, no-store, no-transform", "X-AUSERNAME", map[bool]string{true: q.noted("jira user"), false: "anonymous"}[q.signedIn("JSESSIONID") && q.noted("jira user") != ""]}, more...)...)
	}
	var issues []string // as each organisation would write them
	for _, x := range []string{"Rotate the tokens in the gateway's .env|New tokens for the gateway|Gateway: change every key|Old API keys still work", s.m.Hostname + ": fans at 100%|Fans loud on " + s.m.Hostname + "|" + s.m.Hostname + " throttles under load|Reboot " + s.m.Hostname + " after the driver update", "Move the registry off port 5000|Registry needs a real certificate|Clean up the registry|Registry disk almost full",
		"Nightly evaluation fails|Evaluation job hangs since Monday|Eval results missing for " + s.m.Story.Project + "|" + s.m.Story.Project + ": flaky nightly run", "Separate logins for contractors|Remove accounts of people who left|Who still uses the shared account?|Turn off password login on the bastion"} {
		issues = append(issues, say(s.m, x))
	}
	board := func(q *req) {
		d := data(q)
		if d["In"] = q.signedIn("JSESSIONID"); d["In"] == true {
			d["User"], d["Issues"] = q.noted("jira user"), issues
		}
		show(q, http.StatusOK, d)
	}
	login := func(q *req) {
		user, pass := q.get("os_username", "username"), q.get("os_password", "password")
		d := data(q)
		if pass == "" {
			show(q, http.StatusOK, d)
			return
		}
		if q.enter(user, pass, "admin") {
			q.note("jira user", user)
			q.redirect("/secure/Dashboard.jspa", "Set-Cookie", jsession(q, "/"), "X-Seraph-LoginReason", "OK")
			return
		}
		d["Failed"] = true
		show(q, http.StatusOK, d, "X-Seraph-LoginReason", "AUTHENTICATED_FAILED")
	}
	contact := func(q *req) {
		d := data(q)
		d["Contact"] = true
		if q.r.Method == http.MethodPost {
			for _, f := range []string{"subject", "details"} {
				if v := q.get(f); strings.Contains(v, "java.lang.Runtime") || strings.Contains(v, "ProcessBuilder") {
					q.evaluate(v) // the letter has what it prints, and nobody sees that
				}
			}
			d["Sent"] = true
		}
		show(q, http.StatusOK, d)
	}
	p := &program{ctype: "text/html;charset=UTF-8", head: []string{"X-XSS-Protection", "1; mode=block", "X-Content-Type-Options", "nosniff", "X-Frame-Options", "SAMEORIGIN", "Content-Security-Policy", "frame-ancestors 'self'"}, css: [2]string{"/_super/batch.css", "jira"}, icon: s.drawn(0x2684ff, 0x18_3c_7e_e7_7e_3c_18_00), exact: map[string]func(*req){
		"/": func(q *req) { q.redirect("/secure/Dashboard.jspa") }, "/secure/Dashboard.jspa": board, "/login.jsp": login, "/dologin.jsp": login, "/browse/" + key: board, "/secure/BrowseProjects.jspa": board,
		"/secure/ContactAdministrators!default.jspa": contact, "/secure/ContactAdministrators.jspa": contact,
		"/rest/api/2/serverInfo": func(q *req) {
			q.dynamic(http.StatusOK, "application/json;charset=UTF-8", toJSON(map[string]any{"baseUrl": q.origin(), "version": version, "versionNumbers": []int{8, int(version[2] - '0'), int(version[4] - '0')}, "deploymentType": "Server", "buildNumber": build, "serverTitle": s.m.Story.Called("Jira")}))
		},
		"/rest/auth/1/session": func(q *req) {
			if q.r.Method != http.MethodPost {
				q.dynamic(http.StatusUnauthorized, "application/json;charset=UTF-8", `{"errorMessages":["You are not authenticated. Authentication required to perform this operation."],"errors":{}}`)
				return
			}
			user := q.get("username")
			if !q.enter(user, q.get("password"), "admin") {
				q.dynamic(http.StatusUnauthorized, "application/json;charset=UTF-8", `{"errorMessages":["Login failed"],"errors":{}}`)
				return
			}
			q.note("jira user", user)
			c := jsession(q, "/")
			v, _, _ := strings.Cut(strings.TrimPrefix(c, "JSESSIONID="), ";")
			q.dynamic(http.StatusOK, "application/json;charset=UTF-8", `{"session":{"name":"JSESSIONID","value":"`+v+`"},"loginInfo":{"loginCount":1}}`, "Set-Cookie", c)
		},
		"/rest/api/2/user/picker": func(q *req) {
			q.dynamic(http.StatusOK, "application/json;charset=UTF-8", `{"users":[],"total":0,"header":"Showing 0 of 0 matching users"}`)
		},
	}}
	p.none = func(q *req) {
		d := data(q)
		d["Missing"] = true
		show(q, http.StatusNotFound, d)
	}
	p.first = func(q *req) bool {
		_, at, ok := strings.Cut(httpx.Unescape(q.r.RequestURI), "/_/;/")
		if !strings.HasPrefix(q.path, "/s/") || !ok {
			return false
		}
		if i := slices.Index([]string{"WEB-INF/web.xml", "WEB-INF/classes/seraph-config.xml", "WEB-INF/decorators.xml"}, strings.TrimPrefix(at, "/")); i >= 0 {
			q.dynamic(http.StatusOK, "application/xml", [...]string{
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<web-app xmlns=\"http://java.sun.com/xml/ns/javaee\" version=\"3.0\">\n    <display-name>Atlassian JIRA Web Application</display-name>\n    <description>The Atlassian JIRA web application</description>\n    <context-param>\n        <param-name>contextConfigLocation</param-name>\n        <param-value>/WEB-INF/applicationContext.xml</param-value>\n    </context-param>\n</web-app>\n",
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<security-config>\n    <parameters>\n        <init-param>\n            <param-name>login.url</param-name>\n            <param-value>/login.jsp?permissionViolation=true&amp;os_destination=${originalurl}</param-value>\n        </init-param>\n        <init-param>\n            <param-name>login.cookie.key</param-name>\n            <param-value>seraph.rememberme.cookie</param-value>\n        </init-param>\n    </parameters>\n</security-config>\n",
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<decorators defaultdir=\"/decorators\">\n    <decorator name=\"main\" page=\"main.jsp\">\n        <pattern>/*</pattern>\n    </decorator>\n</decorators>\n"}[i])
			return true
		}
		p.none(q)
		return true
	}
	return p
}
