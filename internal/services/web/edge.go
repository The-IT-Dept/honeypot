package web

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// fortiGate is a firewall's VPN, of a release that hands out the file with its sessions (CVE-2018-13379) and lets the
// settings be changed by whoever says to be the firewall itself (CVE-2022-40684).
func (s *site) fortiGate() product {
	user, pass := s.k.person, s.m.Pick("fortigate/word", "Winter", "Summer", "Autumn", "Spring")+s.m.Seed.Digits("fortigate/pass", 4)+"!"
	s.d.Access.Own(user, pass)
	return product{name: "fortigate", front: func(q *req) {
		q.dynamic(http.StatusOK, "text/html", "<html><script type=\"text/javascript\">\nif (window!=top) top.location=window.location;top.location=\"/remote/login\";\n</script></html>\n")
	}, exact: map[string]func(*req){
		"/remote/login": func(q *req) { q.page("fortinet.html", nil) },
		"/remote/logincheck": func(q *req) {
			if _, _, ok := q.login(); !ok {
				q.dynamic(http.StatusOK, "text/plain", "ret=0,redir=/remote/login?&err=sslvpn_login_permission_denied&lang=en")
				return
			}
			q.dynamic(http.StatusOK, "text/plain", "ret=1,redir=/sslvpn/portal.html", "Set-Cookie", "SVPNCOOKIE="+s.seal("SVPNCOOKIE", 64)+"; path=/; secure; httponly;")
		},
		"/sslvpn/portal.html": func(q *req) {
			if !q.signedIn("SVPNCOOKIE") {
				q.redirect("/remote/login")
				return
			}
			q.html("<!DOCTYPE html>\n<html>\n<head><title>SSL-VPN Portal</title></head>\n<body>\n<p>FortiClient is required to start the tunnel.</p>\n</body>\n</html>")
		},
		"/remote/fgt_lang": func(q *req) {
			if !strings.Contains(httpx.Query(q.r).Get("lang"), "/dev/cmdb/sslvpn_websession") {
				q.fail(http.StatusForbidden)
				return
			}
			field := func(v string, n int) string { return v + strings.Repeat("\x00", max(1, n-len(v))) }
			at := s.m.Story.Ago("fortigate/session", 5*time.Hour, time.Now())
			q.dynamic(http.StatusOK, "application/javascript", "var fgt_lang =\n"+field("\x01\x00\x00\x00\x00\x00\x00\x00", 36)+field(world.Peers(s.m)[5].IP.String(), 300)+field(user, 130)+field(pass, 130)+field("", 60)+field("full-access", 80)+field("root", 40)+field(fmt.Sprint(time.Now().Add(-at).Unix()), 40))
		},
	}, first: func(q *req) bool {
		const at = "/api/v2/cmdb/system/admin"
		who := strings.ToLower(q.r.UserAgent() + q.r.Header.Get("Forwarded"))
		if !strings.HasPrefix(q.path, at) || !strings.Contains(who, "127.0.0.1") && !strings.Contains(who, "localhost") {
			return false
		}
		if q.r.Method == http.MethodPut || q.r.Method == http.MethodPost {
			var in map[string]any
			_ = jsonsize.Unmarshal(httpx.Body(q.r), &in)
			name := strings.TrimPrefix(strings.TrimPrefix(q.path, at), "/")
			for _, k := range sorted(in) {
				if v, ok := in[k].(string); ok && strings.HasPrefix(k, "ssh-public-key") {
					httpx.Log(q.r, event.Event{Kind: event.Login, User: name, Path: q.r.URL.Path, Data: map[string]any{"accepted": true, "public_key": v, "method": "added key"}})
				}
			}
			q.dynamic(http.StatusInternalServerError, "application/json", `{"http_method":"`+q.r.Method+`","error":-3,"status":"error","cli_error":"SSH key is good."}`)
			return true
		}
		q.json(toJSON(map[string]any{"http_method": "GET", "results": []any{map[string]any{"name": "admin", "accprofile": "super_admin", "vdom": []any{map[string]string{"name": "root"}}, "ssh-public-key1": `""`, "password": "ENC XXXX"}}, "vdom": "root", "path": "system", "name": "admin", "status": "success", "http_status": 200, "serial": "FGT60F" + s.m.Seed.Digits("fortigate/serial", 10), "version": "v7.0.6", "build": 366}))
		return true
	}}
}

const owaVersion = "15.2.858.5"

// owa is an Exchange server as its users see it, with ProxyShell up to its last step.
func (s *site) owa() product {
	discover := func(q *req) {
		if q.backend() {
			return
		}
		if strings.HasSuffix(strings.ToLower(q.path), "autodiscover.json") && strings.Contains(strings.ToLower(httpx.Unescape(q.r.URL.RawQuery)), "/mapi/nspi") {
			q.html("<html>\r\n<head>\r\n<title>Exchange MAPI/HTTP Connectivity Endpoint</title>\r\n</head>\r\n<body>\r\n<p>Exchange MAPI/HTTP Connectivity Endpoint<br><br>Version: "+owaVersion+"<br>Vdir Path: /mapi/nspi/<br><br></p><p><b>User:</b> NT AUTHORITY\\SYSTEM<br><b>UPN:</b> <br><b>SID:</b> S-1-5-18<br><b>Organization:</b> <br><b>Authentication:</b> Negotiate<br></p></body>\r\n</html>", "X-FEServer", s.m.WinHostname)
			return
		}
		user, pass, ok := q.r.BasicAuth()
		if ok = ok && q.enter(user, pass, "administrator"); !ok {
			q.dynamic(http.StatusUnauthorized, "text/plain", "", "WWW-Authenticate", "Negotiate", "WWW-Authenticate", "NTLM", "WWW-Authenticate", `Basic realm="`+hostOf(q.r)+`"`, "X-FEServer", s.m.WinHostname)
			return
		}
		q.dynamic(http.StatusOK, "text/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response><Error Time="`+time.Now().UTC().Format("15:04:05.0000000")+`" Id="`+s.m.Seed.Digits("owa/id", 10)+`"><ErrorCode>600</ErrorCode><Message>Invalid Request</Message><DebugData /></Error></Response></Autodiscover>`)
	}
	home := func(q *req) {
		if q.signedIn("cadata") {
			q.html("<!DOCTYPE html>\r\n<html>\r\n<head><title>Mail</title></head>\r\n<body><p>Your mailbox is being moved. Try again in a few minutes.</p></body>\r\n</html>", "X-OWA-Version", owaVersion)
			return
		}
		q.redirect(q.origin()+"/owa/auth/logon.aspx?url="+url.QueryEscape(q.origin()+"/owa/")+"&reason=0", "X-OWA-Version", owaVersion, "X-FEServer", s.m.WinHostname)
	}
	p := product{name: "owa", front: func(q *req) { q.redirect(q.origin()+"/owa/", "X-FEServer", s.m.WinHostname) }, exact: map[string]func(*req){"/owa/": home, "/owa/auth/logon.aspx": func(q *req) {
		q.page("owa.html", map[string]any{"Again": q.get("reason") == "2"}, "X-OWA-Version", owaVersion, "X-Frame-Options", "SAMEORIGIN")
	}, "/owa/auth.owa": func(q *req) {
		if _, _, ok := q.login("administrator"); !ok {
			q.redirect(q.origin() + "/owa/auth/logon.aspx?url=" + url.QueryEscape(q.origin()+"/owa/") + "&reason=2")
			return
		}
		q.redirect(q.origin()+"/owa/", "Set-Cookie", q.session("cadata", 64))
	}, "/ecp/": func(q *req) {
		q.redirect(q.origin()+"/owa/auth/logon.aspx?url="+url.QueryEscape(q.origin()+"/ecp/")+"&reason=0", "X-FEServer", s.m.WinHostname)
	}, "/owa/healthcheck.htm": func(q *req) { q.html("200 OK\r\n<br/>" + s.m.WinHostname) }}, under: map[string]func(*req){}}
	for _, at := range []string{"/autodiscover/", "/Autodiscover/", "/ews/", "/EWS/", "/mapi/", "/rpc/", "/oab/", "/powershell/", "/Microsoft-Server-ActiveSync/"} {
		p.under[at] = discover
	}
	return p
}

// iisMissing is what IIS says to those who are not at the server itself.
const iisMissing = "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n<head>\r\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"/>\r\n<title>404 - File or directory not found.</title>\r\n</head>\r\n<body>\r\n<div id=\"header\"><h1>Server Error</h1></div>\r\n<div id=\"content\">\r\n <div class=\"content-container\"><fieldset>\r\n  <h2>404 - File or directory not found.</h2>\r\n  <h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3>\r\n </fieldset></div>\r\n</div>\r\n</body>\r\n</html>\r\n"

func (s *site) grafana() product {
	r := s.m.Story.Release("grafana")
	commit := r.Commit[:min(10, len(r.Commit))]
	const ctype = "application/json; charset=UTF-8"
	more := []string{"Cache-Control", "no-store", "X-Content-Type-Options", "nosniff", "X-Frame-Options", "deny", "X-Xss-Protection", "1; mode=block"}
	in := func(q *req) bool {
		if u, p, ok := q.r.BasicAuth(); ok {
			return q.enter(u, p, "admin")
		}
		return q.signedIn("grafana_session")
	}
	login := func(q *req) {
		if q.r.Method != http.MethodPost {
			q.page("grafana.html", map[string]any{"Version": r.Version, "Commit": commit, "In": in(q)}, more...)
			return
		}
		_, given, ok := q.login("admin")
		switch {
		case !given:
			q.dynamic(http.StatusBadRequest, ctype, `{"message":"bad login data"}`, more...)
		case !ok:
			q.dynamic(http.StatusUnauthorized, ctype, `{"message":"invalid username or password"}`, more...)
		default:
			q.dynamic(http.StatusOK, ctype, `{"message":"Logged in","redirectUrl":"/grafana/"}`, append(slices.Clone(more), "Set-Cookie", "grafana_session="+s.seal("grafana_session", 32)+"; Path=/grafana; Max-Age=2592000; HttpOnly; SameSite=Lax")...)
		}
	}
	list := func(q *req) {
		if !in(q) {
			q.dynamic(http.StatusUnauthorized, ctype, `{"message":"Unauthorized"}`, more...)
			return
		}
		q.dynamic(http.StatusOK, ctype, `[{"id":1,"uid":"`+q.token("grafana/uid", 9)+`","orgId":1,"name":"Prometheus","type":"prometheus","typeName":"Prometheus","access":"proxy","url":"http://127.0.0.1:9090","password":"","user":"","database":"","basicAuth":false,"isDefault":true,"jsonData":{},"readOnly":false}]`, more...)
	}
	return product{name: "grafana", exact: map[string]func(*req){"/grafana/": func(q *req) {
		if !in(q) {
			q.send(http.StatusFound, "text/html; charset=utf-8", []byte("<a href=\"/grafana/login\">Found</a>.\n\n"), append(slices.Clone(more), "Location", "/grafana/login")...)
			return
		}
		login(q)
	}, "/grafana/login": login, "/grafana/public/build/app.js": func(q *req) {
		q.dynamic(http.StatusOK, "application/javascript", signInScript("Welcome to Grafana", "/grafana/login", "user", "password", true))
	}, "/grafana/api/health": func(q *req) {
		q.dynamic(http.StatusOK, ctype, "{\n  \"commit\": \""+commit+"\",\n  \"database\": \"ok\",\n  \"version\": \""+r.Version+"\"\n}", more...)
	}, "/grafana/api/datasources": list}}
}

// apacheStatus is the status page of an Apache behind this server.
func (s *site) apacheStatus() product {
	return product{name: "apache-status", exact: map[string]func(*req){"/server-status": (*req).serverStatus}}
}

// serverStatus is Apache's status page, whose list of requests gives away addresses and tokens.
func (q *req) serverStatus() {
	m, now := q.s.m, time.Now().UTC()
	up := now.Sub(deployed(m)).Truncate(time.Second)
	hits := telemetry.Counter(m, "web/hits", m.Story.Rate("web/hits", 0.2), now)
	if strings.HasPrefix(q.r.URL.RawQuery, "auto") {
		q.dynamic(http.StatusOK, "text/plain; charset=ISO-8859-1", fmt.Sprintf("%s\nServerVersion: Apache/2.4.58 (Ubuntu)\nServerMPM: event\nServerUptimeSeconds: %d\nTotal Accesses: %d\nTotal kBytes: %d\nBusyWorkers: 1\nIdleWorkers: 49\nScoreboard: %s\n", m.Hostname, int(up.Seconds()), hits, hits*7, "W"+strings.Repeat("_", 49)))
		return
	}
	k, p, pid := q.s.k, world.Peers(m), telemetry.PIDAt(m, deployed(m))
	var rows strings.Builder
	for i, l := range [][3]string{{p[7].IP.String(), "GET " + q.s.own.API + q.s.own.Jobs + "?token=" + k.gateway + " HTTP/1.1", "4"}, {p[6].IP.String(), "GET " + q.s.own.API + "version HTTP/1.1", "2"}, {p[5].IP.String(), "GET " + q.s.own.Dash[0] + " HTTP/1.1", "31"}, {httpx.Conn(q.r).Sess.Src.Addr().String(), "GET /server-status HTTP/1.1", "0"}} {
		fmt.Fprintf(&rows, "<tr><td><b>%d-0</b></td><td>%d</td><td>0/%d/%d</td><td>_\n</td><td>0.%02d</td><td>%s</td><td>0</td><td>0.0</td><td>0.01</td><td>0.01\n</td><td>%s</td><td>http/1.1</td><td nowrap>%s:80</td><td nowrap>%s</td></tr>\n\n", i, pid+i*2, 1+m.Seed.Int(fmt.Sprint("web/acc/", i), 60), 60+m.Seed.Int(fmt.Sprint("web/all/", i), 900), m.Seed.Int(fmt.Sprint("web/cpu/", i), 90), l[2], l[0], m.Hostname, l[1])
	}
	q.dynamic(http.StatusOK, "text/html; charset=ISO-8859-1", fmt.Sprintf("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html><head>\n<title>Apache Status</title>\n</head><body>\n<h1>Apache Server Status for %s (via %s)</h1>\n\n<dl><dt>Server Version: Apache/2.4.58 (Ubuntu)</dt>\n<dt>Server MPM: event</dt>\n<dt>Server Built: 2026-08-11T11:10:09\n</dt></dl><hr /><dl>\n<dt>Current Time: %s</dt>\n<dt>Restart Time: %s</dt>\n<dt>Server uptime:  %d days %d hours %d minutes %d seconds</dt>\n<dt>Total accesses: %d - Total Traffic: %.1f MB</dt>\n<dt>1 requests currently being processed, 0 workers gracefully restarting, 49 idle workers</dt>\n</dl><pre>W%s</pre>\n\n<table border=\"0\"><tr><th>Srv</th><th>PID</th><th>Acc</th><th>M</th><th>CPU\n</th><th>SS</th><th>Req</th><th>Dur</th><th>Conn</th><th>Child</th><th>Slot</th><th>Client</th><th>Protocol</th><th>VHost</th><th>Request</th></tr>\n\n%s</table>\n <hr />\n<address>Apache/2.4.58 (Ubuntu) Server at %[1]s Port 80</address>\n</body></html>\n",
		m.Hostname, m.PrivateIP, now.Format("Monday, 02-Jan-2006 15:04:05 UTC"), deployed(m).UTC().Format("Monday, 02-Jan-2006 15:04:05 UTC"), int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60, int(up.Seconds())%60, hits, float64(hits)*7/1024, strings.Repeat("_", 49), rows.String()))
}
