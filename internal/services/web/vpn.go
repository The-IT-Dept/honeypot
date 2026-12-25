package web

import (
	"cmp"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The ways into a company's network from outside that are not Fortinet's, which edge.go has. An install has one.

// ivanti is a Connect Secure whose API asks who somebody is only by the start of the path (CVE-2023-46805), and puts what
// is behind it into a command (CVE-2024-21887).
func (s *site) ivanti() *program {
	version, build := "22.3R1", "1647"
	if s.m.Seed.Int("web/ivanti", 2) == 0 {
		version, build = "9.1R18", "24995"
	}
	const at = "/dana-na/auth/url_default/"
	data := func(q *req) map[string]any {
		return map[string]any{"Kind": "ivanti", "Failed": q.get("p") == "failed", "Org": s.m.Story.Organisation, "Version": version}
	}
	p := &program{ctype: "text/html; charset=utf-8", head: []string{"X-Frame-Options", "SAMEORIGIN", "Strict-Transport-Security", "max-age=31536000", "Cache-Control", "no-store"}, css: [2]string{".css", "ivanti"}, icon: s.drawn(0xc8102e, 0x00_18_18_18_18_18_18_00), exact: map[string]func(*req){
		"/": func(q *req) { q.redirect(at + "welcome.cgi") }, "/dana-na/": func(q *req) { q.redirect(at + "welcome.cgi") },
		at + "welcome.cgi": func(q *req) {
			q.page("vpn.html", data(q), "Set-Cookie", "DSSIGNIN=url_default; path=/dana-na/; expires=Thu, 31-Dec-2037 00:00:00 GMT; secure", "Set-Cookie", "DSID=; path=/; expires=Thu, 01-Jan-1970 00:00:01 GMT; secure")
		},
		at + "login.cgi": func(q *req) {
			if _, _, ok := q.login("admin"); !ok {
				q.redirect(at + "welcome.cgi?p=failed")
				return
			}
			q.redirect("/dana/home/index.cgi", "Set-Cookie", "DSID="+s.seal("DSID", 32)+"; path=/; secure; HttpOnly", "Set-Cookie", "DSFirstAccess=1; path=/; secure")
		},
		"/dana/home/index.cgi": func(q *req) {
			if !q.signedIn("DSID") {
				q.redirect(at + "welcome.cgi?p=forced-off")
				return
			}
			d := data(q)
			d["In"], d["Hosts"], d["Domain"] = true, world.Peers(s.m), s.m.Domain
			q.page("vpn.html", d)
		},
		"/dana-na/nc/nc_gina_ver.txt": func(q *req) {
			q.send(http.StatusOK, "text/plain", []byte("<PARAM NAME=\"ProductVersion\" VALUE=\""+version+"."+build+"\">\n"))
		},
	}, none: func(q *req) {
		q.dynamic(http.StatusNotFound, "text/html; charset=utf-8", "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<HTML><HEAD>\n<TITLE>404 Not Found</TITLE>\n</HEAD><BODY>\n<H1>Not Found</H1>\nThe requested URL was not found on this server.<P>\n</BODY></HTML>\n")
	}}
	p.first = func(q *req) bool {
		raw := httpx.Unescape(q.r.RequestURI)
		if !strings.HasPrefix(raw, "/api/v1/") && !strings.HasPrefix(raw, "/api/private/") {
			return false
		}
		if !strings.Contains(raw, "/../") {
			q.dynamic(http.StatusForbidden, "text/html; charset=utf-8", "")
			return true
		}
		rest := raw[strings.LastIndex(raw, "/../")+4:]
		cmd := ""
		switch {
		case strings.HasPrefix(rest, "system/system-information"):
			q.json(toJSON(map[string]any{"hardware-model": map[string]any{"model": "PSA5000-V"}, "software-inventory": map[string]any{"software": map[string]any{"build": build, "version": version}}, "system-information": map[string]any{"os-name": "ive-sa", "host-name": s.m.Hostname, "os-version": version, "serial-number": "VASPH" + s.m.Seed.Digits("web/ivanti/serial", 12)}}))
			return true
		case strings.HasPrefix(rest, "admin/options"):
			q.json(`{"poll_interval": 300, "block_message": ""}`)
			return true
		case strings.HasPrefix(rest, "license/keys-status/"):
			cmd = strings.TrimPrefix(rest, "license/keys-status/")
		case strings.HasPrefix(rest, "system/maintenance/archiving/cloud-server-test-connection"):
			var in map[string]any
			_ = jsonsize.Unmarshal(httpx.Body(q.r), &in)
			cmd, _ = in["type"].(string)
		default:
			q.dynamic(http.StatusNotFound, "application/json", `{"error": {"errors": [{"message": "Not Found"}]}}`)
			return true
		}
		out := ""
		if i := strings.IndexAny(cmd, ";|&`$"); i >= 0 {
			out, _ = q.runAs("root", strings.Trim(cmd[i:], ";|& "))
		}
		q.json(toJSON(map[string]string{"result": out, "message": ""}))
		return true
	}
	return p
}

// citrix is a NetScaler Gateway that answers a login without a password with what was in its memory before
// (CVE-2025-5777): there may be the session of somebody who works here.
func (s *site) citrix() *program {
	version := s.m.Pick("web/citrix", "13.1-58.21", "14.1-43.50", "13.1-55.34", "14.1-38.53")
	const tail = "45525d5f4f58455e445a4a42"
	mark := func() string { return s.seal("NSC_AAAC", 64) + tail }
	in := func(q *req) bool {
		c, err := q.r.Cookie("NSC_AAAC")
		return err == nil && s.sealed("NSC_AAAC", strings.TrimSuffix(c.Value, tail))
	}
	page := func(q *req) {
		d := map[string]any{"Kind": "citrix", "Version": strings.SplitN(version, "-", 2)[1], "Release": version}
		if c, err := q.r.Cookie("NSC_VPNERR"); err == nil && c.Value == "4001" {
			d["Failed"] = true
		}
		q.page("vpn.html", d, "Set-Cookie", "NSC_VPNERR=; Path=/; expires=Wednesday, 09-Nov-1999 23:12:40 GMT; Secure")
	}
	xmlType := "application/vnd.citrix.authenticateresponse-1+xml; charset=utf-8"
	return &program{ctype: "text/html; charset=utf-8", head: []string{"X-Frame-Options", "SAMEORIGIN", "X-Content-Type-Options", "nosniff", "X-XSS-Protection", "1; mode=block", "Cache-Control", "no-cache, no-store, must-revalidate", "Pragma", "no-cache"}, css: [2]string{"/css/base.css", "citrix"}, icon: s.drawn(0x000000, 0x00_66_66_3c_3c_66_66_00), exact: map[string]func(*req){
		"/": func(q *req) {
			q.dynamic(http.StatusOK, "text/html", `<html><head><script type="text/javascript" src="/vpn/resources.js"></script><script>window.location="/logon/LogonPoint/index.html";</script></head><body></body></html>`)
		}, "/vpn/index.html": page, "/logon/LogonPoint/index.html": page, "/logon/LogonPoint/tmindex.html": page, "/logon/LogonPoint/": page,
		"/cgi/login": func(q *req) {
			user, pass := q.get("login"), q.get("passwd")
			if user == "" || !q.enter(user, pass, "nsroot") {
				q.redirect("/vpn/index.html", "Set-Cookie", "NSC_VPNERR=4001; Path=/; Secure")
				return
			}
			q.note("citrix user", user)
			q.redirect("/cgi/setclient?wica", "Set-Cookie", "NSC_AAAC="+mark()+"; Path=/; Secure; HttpOnly")
		},
		"/p/u/doAuthentication.do": func(q *req) {
			user, pass := q.get("login"), q.get("passwd")
			xml := func(result, value string) {
				q.dynamic(http.StatusOK, xmlType, `<?xml version="1.0" encoding="UTF-8"?><AuthenticateResponse xmlns="http://citrix.com/authentication/response/1"><Status>success</Status><Result>`+result+`</Result><StateContext></StateContext><AuthenticationRequirements><PostBack>/p/u/doAuthentication.do</PostBack><CancelPostBack>/p/u/cancelAuthentication.do</CancelPostBack><CancelButtonText>Cancel</CancelButtonText><Requirements><Requirement><Credential><ID>login</ID><SaveID>ExplicitForms-Username</SaveID><Type>username</Type></Credential><Label><Text>User name</Text><Type>plain</Type></Label><Input><AssistiveText>Please supply either domain\username or user@fully.qualified.domain</AssistiveText><Text><Secret>false</Secret><ReadOnly>false</ReadOnly><InitialValue>`+value+`</InitialValue><Constraint>.+</Constraint></Text></Input></Requirement><Requirement><Credential><ID>passwd</ID><Type>password</Type></Credential><Label><Text>Password:</Text><Type>plain</Type></Label><Input><Text><Secret>true</Secret><ReadOnly>false</ReadOnly><InitialValue></InitialValue><Constraint>.+</Constraint></Text></Input></Requirement></Requirements></AuthenticationRequirements></AuthenticateResponse>`)
			}
			body := string(httpx.Body(q.r))
			switch {
			case q.r.Method != http.MethodPost:
				q.redirect("/vpn/index.html")
			case strings.HasPrefix(body, "login") && !strings.Contains(body, "="):
				q.broke("citrix-bleed")
				near := []string{"Cookie: NSC_AAAC=" + mark() + "; NSC_TASS=" + s.seal("none", 24), "GET /vpn/pluginlist.xml HTTP/1.1\r\nHost: " + hostOf(q.r), s.k.person + "@" + s.m.Domain, "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) CitrixReceiver", "nsroot\x01\x02\x7f"}
				i := int(s.seal("none", 16)[0]) % len(near) // what lay there is chance
				xml("more-info", xmlText(near[i][:min(len(near[i]), 127)]))
			case user != "" && pass != "" && q.enter(user, pass, "nsroot"):
				q.note("citrix user", user)
				q.dynamic(http.StatusOK, xmlType, `<?xml version="1.0" encoding="UTF-8"?><AuthenticateResponse xmlns="http://citrix.com/authentication/response/1"><Status>success</Status><Result>success</Result><RedirectURL>/cgi/setclient?wica</RedirectURL></AuthenticateResponse>`, "Set-Cookie", "NSC_AAAC="+mark()+"; Path=/; Secure; HttpOnly")
			default:
				xml("more-info", "")
			}
		},
		"/logon/LogonPoint/Authentication/GetUserName": func(q *req) {
			if !in(q) {
				q.dynamic(http.StatusForbidden, "text/html", "")
				return
			}
			q.dynamic(http.StatusOK, "text/plain; charset=utf-8", cmp.Or(q.noted("citrix user"), s.k.person))
		},
		"/cgi/setclient": func(q *req) {
			if !in(q) {
				q.redirect("/vpn/index.html")
				return
			}
			q.page("vpn.html", map[string]any{"Kind": "citrix", "In": true, "Hosts": world.Peers(s.m), "Domain": s.m.Domain, "User": cmp.Or(q.noted("citrix user"), s.k.person)})
		},
		"/vpn/pluginlist.xml": func(q *req) {
			q.send(http.StatusOK, "text/xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><repository><plugin name="Citrix Endpoint Analysis" version="23.8.1.5"/><plugin name="Netscaler Gateway EPA plug-in for Win64" version="23.8.1.5"/></repository>`))
		},
	}, under: map[string]func(*req){"/vpn/js/": func(q *req) {
		q.send(http.StatusOK, map[bool]string{true: "text/css", false: "application/x-javascript"}[path.Ext(q.path) == ".css"], []byte("/* "+version+" */\n"))
	}}, none: func(q *req) {
		q.dynamic(http.StatusNotFound, "text/html; charset=iso-8859-1", "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body></html>\n")
	}}
}

var (
	panSession = regexp.MustCompile(`(?:^|;\s*)SESSID=([^;]*)`)
	panRuns    = regexp.MustCompile("`([^`]+)`|\\$\\((.+)\\)")
)

// globalProtect is Palo Alto's: it makes a file of what a session is called, wherever that says, and a job that sends
// the files home runs what is in their names (CVE-2024-3400).
func (s *site) globalProtect() *program {
	page := func(q *req) {
		d := map[string]any{"Kind": "globalprotect", "User": q.get("user")}
		if q.r.Method == http.MethodPost {
			user := q.get("user")
			if q.enter(user, q.get("passwd"), "admin") {
				q.note("pan user", user)
				q.redirect("/global-protect/portal/portal.esp", "Set-Cookie", "SESSID="+s.seal("SESSID", 32)+"; Path=/; HttpOnly; Secure")
				return
			}
			d["Failed"] = true
			q.page("vpn.html", d, "X-Private-Pan-Globalprotect", "auth-failed-invalid-user-input")
			return
		}
		q.page("vpn.html", d)
	}
	pre := func(q *req) {
		q.dynamic(http.StatusOK, "application/xml; charset=UTF-8", `<?xml version="1.0" encoding="UTF-8" ?>
<prelogin-response>
<status>Success</status>
<ccusername></ccusername>
<autosubmit>false</autosubmit>
<msg></msg>
<newmsg></newmsg>
<authentication-message>Enter login credentials</authentication-message>
<username-label>Username</username-label>
<password-label>Password</password-label>
<panos-version>1</panos-version>
<saml-default-browser>yes</saml-default-browser><region>10.0.0.0-10.255.255.255</region>
</prelogin-response>`)
	}
	missing := func(q *req) {
		q.dynamic(http.StatusNotFound, "text/html", "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
	}
	const docs = "/var/appweb/sslvpndocs"
	p := &program{head: []string{"Cache-Control", "no-store, no-cache, must-revalidate, post-check=0, pre-check=0", "Pragma", "no-cache", "X-Frame-Options", "DENY", "Strict-Transport-Security", "max-age=31536000;", "X-XSS-Protection", "1; mode=block", "X-Content-Type-Options", "nosniff", "Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src * data:; style-src 'self' 'unsafe-inline';"}, css: [2]string{"/portal/css/login.css", "globalprotect"}, icon: s.drawn(0xfa582d, 0x00_3c_42_5a_5a_42_3c_00), exact: map[string]func(*req){
		"/": func(q *req) { q.redirect("/global-protect/login.esp") }, "/global-protect/login.esp": page, "/global-protect/prelogin.esp": pre, "/ssl-vpn/prelogin.esp": pre,
		"/global-protect/portal/portal.esp": func(q *req) {
			if !q.signedIn("SESSID") {
				q.redirect("/global-protect/login.esp")
				return
			}
			q.page("vpn.html", map[string]any{"Kind": "globalprotect", "In": true, "User": q.noted("pan user"), "Hosts": world.Peers(s.m), "Domain": s.m.Domain})
		},
		"/sslmgr": func(q *req) {
			q.dynamic(http.StatusOK, "application/xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<clientcert-response>\n<status>error</status>\n<msg>Invalid parameters</msg>\n</clientcert-response>\n")
		},
		"/ssl-vpn/hipreport.esp": func(q *req) {
			m := panSession.FindStringSubmatch(q.r.Header.Get("Cookie"))
			if m != nil && strings.Contains(m[1], "../") {
				name := httpx.Unescape(m[1])
				if at := path.Clean("/" + name); strings.HasPrefix(at, docs+"/") {
					q.note("pan file", at[len(docs):])
				}
				if c := panRuns.FindStringSubmatch(name); c != nil {
					_, _ = q.startAs("root", cmp.Or(c[1], c[2])) // when the job comes round
				}
			}
			q.dynamic(http.StatusOK, "application/xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response status=\"error\">\n<error>invalid required input parameters</error>\n</response>\n")
		},
	}, none: func(q *req) {
		if at := q.noted("pan file"); at != "" && at == q.path { // it is root's
			q.dynamic(http.StatusForbidden, "text/html", "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
			return
		}
		missing(q)
	}}
	return p
}
