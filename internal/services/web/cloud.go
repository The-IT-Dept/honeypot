package web

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// cloudAdmin is the administrator that the container of ownCloud was given, which its page of PHP's settings shows.
func (secrets) cloudAdmin(m *identity.Machine) string {
	return world.Token(m.Seed, "web/cloud/admin", letters, 18)
}

func (s *site) token(label string, n int) string {
	return world.Token(s.m.Seed, "web/"+label, letters, n)
}

// cloud is Nextcloud or ownCloud, with the files of the people here over WebDAV too. The app with which ownCloud asks
// Microsoft for its files brings a page that shows the settings of the container (CVE-2023-49103).
func (s *site) cloud(own bool) *program {
	name, version, build, instance := "Nextcloud", s.m.Pick("web/nextcloud", "28.0.4", "27.1.7", "29.0.2", "26.0.12"), ".1", "oc"+s.m.Seed.Hex("web/cloud/instance", 10)
	if own {
		name, version, build = "ownCloud", s.m.Pick("web/owncloud", "10.12.1", "10.13.0", "10.12.0", "10.11.0"), ".3"
		s.d.Access.Own("admin", s.k.cloudAdmin(s.m))
	}
	who := func(q *req) (string, bool) {
		if u, p, ok := q.r.BasicAuth(); ok {
			return u, q.enter(u, p, "admin")
		}
		return q.noted("cloud user"), q.signedIn(instance)
	}
	data := func(q *req) map[string]any {
		return map[string]any{"Name": name, "Version": version, "Token": s.m.Seed.Hex("web/cloud/token/"+q.source(), 64), "User": q.get("user"), "Own": own}
	}
	login := func(q *req) {
		user, given, ok := q.login("admin")
		d := data(q)
		switch {
		case !given:
			q.page("cloud.html", d, "Set-Cookie", q.session("oc_sessionPassphrase", 32))
		case !ok:
			d["Failed"] = true
			q.page("cloud.html", d)
		default:
			q.note("cloud user", user)
			q.send(http.StatusSeeOther, "", nil, "Location", q.origin()+"/index.php/apps/files/", "Set-Cookie", q.session(instance, 26), "Set-Cookie", "nc_username="+url.QueryEscape(user)+"; path=/"+q.secure()+"; HttpOnly")
		}
	}
	files := func(q *req) {
		user, ok := who(q)
		if !ok {
			q.redirect(q.origin() + "/index.php/login")
			return
		}
		d := data(q)
		d["In"], d["User"], d["Files"] = true, user, q.cloudFiles(user)
		q.page("cloud.html", d)
	}
	dav := func(q *req) { q.webdav(name, who) }
	p := &program{head: append(s.apache("cloud", "8.2"), "X-Content-Type-Options", "nosniff", "X-Frame-Options", "SAMEORIGIN", "X-Robots-Tag", "noindex, nofollow", "Referrer-Policy", "no-referrer"), php: true, css: [2]string{map[bool]string{true: "/core/css/styles.css", false: "/core/css/guest.css"}[own], map[bool]string{true: "owncloud", false: "nextcloud"}[own]}, icon: s.drawn(map[bool]uint32{true: 0x041e42, false: 0x0082c9}[own], 0x00_18_3c_7e_ff_ff_00_00),
		exact: map[string]func(*req){
			"/": func(q *req) { q.redirect(q.origin() + "/index.php/login") }, "/index.php": files, "/login": login, "/index.php/login": login, "/index.php/apps/files/": files, "/apps/files/": files, "/apps/dashboard/": files, "/index.php/apps/dashboard/": files,
			"/index.php/logout": func(q *req) {
				q.redirect(q.origin()+"/index.php/login", "Set-Cookie", instance+"=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/")
			},
			"/status.php": func(q *req) {
				q.json(fmt.Sprintf(`{"installed":true,"maintenance":false,"needsDbUpgrade":false,"version":"%s%s","versionstring":"%s","edition":"%s","productname":"%s"}`, version, build, version, map[bool]string{true: "Community", false: ""}[own], name))
			},
			"/robots.txt": func(q *req) {
				q.send(http.StatusOK, "text/plain", []byte("User-agent: *\nDisallow: /\n"))
			},
		},
		under: map[string]func(*req){"/remote.php/": dav, "/public.php/": dav, "/ocs/": func(q *req) { q.ocs(name, version, who) }}}
	p.none = func(q *req) {
		d := data(q)
		d["Missing"] = true
		q.pageAs(http.StatusNotFound, "cloud.html", d)
	}
	if own {
		for _, x := range []string{"microsoft/microsoft-graph/tests", "microsoft/microsoft-graph"} {
			at := "/apps/graphapi/vendor/" + x + "/GetPhpInfo.php"
			info := func(q *req) {
				page := phpInfo(s.m, s.k, "Apache", q.r)
				var b strings.Builder
				for _, e := range [][2]string{{"OWNCLOUD_ADMIN_USERNAME", "admin"}, {"OWNCLOUD_ADMIN_PASSWORD", s.k.cloudAdmin(s.m)}, {"OWNCLOUD_DB_TYPE", "mysql"}, {"OWNCLOUD_DB_HOST", s.m.FQDN()}, {"OWNCLOUD_DB_NAME", world.AppDB(s.m)}, {"OWNCLOUD_DB_USERNAME", world.AppDB(s.m)}, {"OWNCLOUD_DB_PASSWORD", s.k.DBPassword},
					{"OWNCLOUD_DOMAIN", hostOf(q.r)}, {"OWNCLOUD_MAIL_SMTP_PASSWORD", s.k.mail}, {"OWNCLOUD_OBJECTSTORE_KEY", s.k.S3ID}, {"OWNCLOUD_OBJECTSTORE_SECRET", s.k.S3Secret}, {"OWNCLOUD_VERSION", version}} {
					b.WriteString("<tr><td class=\"e\">" + e[0] + " </td><td class=\"v\">" + htmlText.Replace(e[1]) + " </td></tr>\n")
				}
				q.html(strings.Replace(page, "<h1>PHP Variables</h1>\n", "<h2>Environment</h2>\n<table>\n"+b.String()+"</table>\n<h1>PHP Variables</h1>\n", 1))
			}
			p.exact[at], p.under[at+"/"] = info, info
		}
	}
	return p
}

type cloudFile struct {
	Name string
	Size int64
	At   time.Time
	body []byte // of those that are always there; the others are read when somebody fetches them
}

// cloudFiles are what somebody here keeps, and what this source has put beside it.
func (q *req) cloudFiles(user string) (l []cloudFile) {
	m := q.s.m
	at := deployed(m).UTC()
	var hosts strings.Builder
	hosts.WriteString("host,address,user\n" + m.Hostname + "," + m.PrivateIP.String() + "," + q.s.k.admin + "\n")
	for _, p := range world.Peers(m) {
		hosts.WriteString(p.Name + "," + p.IP.String() + "," + q.s.k.admin + "\n")
	}
	add := func(name, body string, days int) {
		l = append(l, cloudFile{Name: name, body: []byte(body), Size: int64(len(body)), At: at.AddDate(0, 0, -days).Add(-time.Duration(m.Seed.Int("web/cloud/at/"+name, 40000)) * time.Second)})
	}
	add(m.Pick("web/cloud/hosts", "servers.csv", "hosts.csv", "inventory.csv", "machines.csv"), hosts.String(), 12)
	add(m.Pick("web/cloud/env", "gateway.env", "prod.env", "portal.env.txt", "env-backup.txt"), env(m, q.s.k, "production"), 3)
	if x := world.Letters(m, q.s.k.person); len(x) > 1 {
		add(m.Pick("web/cloud/note", "access.txt", "notes.txt", "handover.txt", "logins.txt"), strings.ReplaceAll(x[1].Body, "\r\n", "\n"), 30)
	}
	fs, dir := q.fs(33), q.cloudDir()
	more, _ := fs.ReadDir(dir)
	for _, i := range more[:min(len(more), 200)] {
		if x, err := fs.Stat(dir + "/" + i.Name); err == nil && x.Mode.IsRegular() {
			l = append(slices.DeleteFunc(l, func(f cloudFile) bool { return f.Name == i.Name }), cloudFile{Name: i.Name, Size: x.Len(), At: x.MTime.UTC()})
		}
	}
	return l
}

// cloudDir is where they lie, for this source alone.
func (q *req) cloudDir() string { return root + "/data/files" }

// webdav answers those who mount the files, or fetch them with a script.
func (q *req) webdav(name string, who func(*req) (string, bool)) {
	fail := func(code int, class, why string, more ...string) {
		q.dynamic(code, "application/xml; charset=utf-8", "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:error xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\">\n  <s:exception>Sabre\\DAV\\Exception\\"+class+"</s:exception>\n  <s:message>"+htmlText.Replace(why)+"</s:message>\n</d:error>\n", more...)
	}
	user, ok := who(q)
	if !ok {
		fail(http.StatusUnauthorized, "NotAuthenticated", "Cannot authenticate over ajax calls", "WWW-Authenticate", `Basic realm="`+name+`", charset="UTF-8"`)
		return
	}
	base := strings.TrimPrefix(q.path, "/remote.php")
	for _, p := range []string{"/dav/files/" + user, "/webdav", "/dav/files", "/dav", "/webdav/"} {
		if rest, found := strings.CutPrefix(base, p); found {
			base = rest
			break
		}
	}
	file := strings.Trim(base, "/")
	files := q.cloudFiles(user)
	i := slices.IndexFunc(files, func(f cloudFile) bool { return f.Name == file })
	switch q.r.Method {
	case http.MethodOptions:
		q.send(http.StatusOK, "", nil, "Dav", "1, 3, extended-mkcol, access-control, calendarserver-principal-property-search, oc-resource-sharing", "Allow", "OPTIONS, GET, HEAD, DELETE, PROPFIND, PUT, PROPPATCH, COPY, MOVE, REPORT")
	case http.MethodGet, http.MethodHead:
		if i < 0 {
			fail(http.StatusNotFound, "NotFound", "File with name "+path.Base(file)+" could not be located")
			return
		}
		body := files[i].body
		if body == nil {
			defer q.holding(int(min(files[i].Size, 8<<20)))()
			body, _ = q.fs(33).ReadFile(q.cloudDir() + "/" + file)
		}
		q.send(http.StatusOK, "application/octet-stream", body, "Content-Disposition", `attachment; filename="`+files[i].Name+`"`, "Last-Modified", files[i].At.Format(http.TimeFormat))
	case http.MethodPut:
		if !plainName.MatchString(path.Base(file)) || !q.put(q.cloudDir()+"/"+path.Base(file), httpx.Body(q.r)) {
			fail(http.StatusForbidden, "Forbidden", "Could not write file")
			return
		}
		q.send(http.StatusCreated, "", nil, "OC-FileId", q.s.m.Seed.Digits("web/cloud/id/"+file, 8))
	case http.MethodDelete:
		_ = q.fs(33).Remove(q.cloudDir() + "/" + path.Base(file))
		q.send(http.StatusNoContent, "", nil)
	case "MKCOL":
		q.send(http.StatusCreated, "", nil)
	case "PROPFIND":
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?>` + "\n" + `<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns">`)
		at := strings.TrimSuffix(q.path, "/") + "/"
		if i < 0 {
			fmt.Fprintf(&b, `<d:response><d:href>%s</d:href><d:propstat><d:prop><d:getlastmodified>%s</d:getlastmodified><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, xmlText(at), deployed(q.s.m).UTC().Format(http.TimeFormat))
		} else {
			files, at = files[i:i+1], strings.TrimSuffix(at, files[i].Name+"/")
		}
		if q.r.Header.Get("Depth") == "0" && i < 0 {
			files = nil
		}
		for _, f := range files {
			fmt.Fprintf(&b, `<d:response><d:href>%s</d:href><d:propstat><d:prop><d:getlastmodified>%s</d:getlastmodified><d:getcontentlength>%d</d:getcontentlength><d:resourcetype/><d:getetag>&quot;%s&quot;</d:getetag><d:getcontenttype>text/plain</d:getcontenttype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`, xmlText(at+url.PathEscape(f.Name)), f.At.Format(http.TimeFormat), f.Size, q.s.m.Seed.Hex("web/cloud/etag/"+f.Name, 32))
		}
		q.dynamic(http.StatusMultiStatus, "application/xml; charset=utf-8", b.String()+"</d:multistatus>")
	default:
		fail(http.StatusNotImplemented, "NotImplemented", "There was no plugin in the system that was willing to handle this "+q.r.Method+" method.")
	}
}

// ocs is the API that the programs on a desk or a phone talk to.
func (q *req) ocs(name, version string, who func(*req) (string, bool)) {
	user, ok := who(q)
	var data any = []any{}
	code, status, why := http.StatusOK, 200, "OK"
	switch {
	case strings.HasSuffix(q.path, "/cloud/capabilities"):
		var v [3]int
		_, _ = fmt.Sscanf(version, "%d.%d.%d", &v[0], &v[1], &v[2])
		data = map[string]any{"version": map[string]any{"major": v[0], "minor": v[1], "micro": v[2], "string": version, "edition": ""}, "capabilities": map[string]any{"core": map[string]any{"pollinterval": 60, "webdav-root": "remote.php/webdav"}, "theming": map[string]any{"name": name, "url": q.origin()}}}
	case !ok:
		code, status, why = http.StatusUnauthorized, 997, "Current user is not logged in"
	case strings.HasSuffix(q.path, "/cloud/users"):
		data = map[string]any{"users": append([]string{"admin"}, q.s.staff...)}
	case strings.HasSuffix(q.path, "/cloud/user"):
		data = map[string]any{"id": user, "email": user + "@" + q.s.m.Domain, "enabled": true}
	default:
		code, status, why = http.StatusNotFound, 998, "Invalid query, please check the syntax. API specifications are here: http://www.freedesktop.org/wiki/Specifications/open-collaboration-services."
	}
	word := "ok"
	if status != 200 {
		word = "failure"
	}
	if q.get("format") == "json" || strings.Contains(q.r.Header.Get("Accept"), "json") {
		q.dynamic(code, "application/json; charset=utf-8", toJSON(map[string]any{"ocs": map[string]any{"meta": map[string]any{"status": word, "statuscode": status, "message": why}, "data": data}}))
		return
	}
	q.dynamic(code, "application/xml; charset=utf-8", fmt.Sprintf("<?xml version=\"1.0\"?>\n<ocs>\n <meta>\n  <status>%s</status>\n  <statuscode>%d</statuscode>\n  <message>%s</message>\n </meta>\n <data/>\n</ocs>\n", word, status, why))
}
