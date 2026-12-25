package web

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// f5 is the management page of a load balancer. Its API takes whoever says that he is admin for one that was asked
// before, if the header with the token gets lost on the way (CVE-2022-1388; before it CVE-2021-22986), and pages that
// only the balancer itself should ask for are had by a path with "..;" in it (CVE-2020-5902).
func (s *site) f5() product {
	version := s.m.Pick("f5/version", "13.1.1.4", "14.1.2.3", "15.0.1.1", "15.1.0.1")
	login := func(q *req) {
		if user, given, ok := q.login("admin", "root"); ok {
			q.redirect("/tmui/tmui/login/welcome.jsp?msgcode=1", "Set-Cookie", "BIGIPAuthCookie="+strings.ToUpper(s.seal("f5", 40))+"; path=/; Secure; HttpOnly", "Set-Cookie", "BIGIPAuthUsernameCookie="+escape(user)+"; path=/; Secure; HttpOnly")
			return
		} else if given {
			q.redirect("/tmui/login.jsp?msgcode=1&")
			return
		}
		q.dynamic(http.StatusOK, "text/html;charset=utf-8", "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n<html>\n<head>\n<title>BIG-IP&reg;- "+escape(world.Peers(s.m)[1].Name)+"</title>\n</head>\n<body>\n<h1>BIG-IP</h1>\n<form id=\"loginform\" name=\"loginform\" action=\"/tmui/logmein.html?\" method=\"post\">\n<label for=\"username\">Username</label> <input type=\"text\" name=\"username\" id=\"username\" />\n<label for=\"passwd\">Password</label> <input type=\"password\" name=\"passwd\" id=\"passwd\" autocomplete=\"off\" />\n<button type=\"submit\">Log in</button>\n</form>\n</body>\n</html>\n", "Pragma", "no-cache", "Cache-Control", "no-store", "F5-Login-Page", "true")
	}
	return product{name: "f5", front: func(q *req) { q.redirect("/tmui/login.jsp") }, exact: map[string]func(*req){"/tmui/login.jsp": login, "/tmui/logmein.html": login},
		under: map[string]func(*req){"/mgmt/": func(q *req) { q.control(version) }}, first: func(q *req) bool {
			_, page, ok := strings.Cut(q.path, "/..;/")
			if !ok || !strings.HasPrefix(q.path, "/tmui/") || !strings.HasPrefix(page, "tmui/locallb/workspace/") {
				return false
			}
			q.workspace(path.Base(page), version)
			return true
		}}
}

// workspace are pages of the balancer's own for reading and writing files and for its command line.
func (q *req) workspace(page, version string) {
	answer := func(o web.O) { q.dynamic(http.StatusOK, "application/json;charset=ISO-8859-1", plainJSON(o)+"\n") }
	const alias = "f5/alias"
	switch page {
	case "fileRead.jsp":
		name := path.Clean("/" + q.get("fileName"))
		b, _ := q.fs(0).ReadFile(name)
		if name == "/etc/f5-release" {
			b = []byte("BIG-IP release " + version + " (Final)\n")
		}
		answer(web.O{"output", string(b[:min(len(b), 1<<20)])})
	case "directoryList.jsp":
		dir := path.Clean("/" + q.get("directoryPath"))
		l, _ := q.fs(0).ReadDir(dir)
		out := []any{}
		for _, i := range l[:min(len(l), 500)] {
			o := web.O{"name", path.Base(i.Path)}
			if i.Mode.IsDir() {
				o = o.With("children", []any{})
			}
			out = append(out, o)
		}
		answer(web.O{"output", web.O{"name", dir, "children", out}})
	case "fileSave.jsp":
		name, b := path.Clean("/"+q.get("fileName")), []byte(q.get("content"))
		q.keep(name, b)
		_ = q.fs(0).WriteFile(name, b, 0o644)
		answer(web.O{"output", ""})
	case "tmshCmd.jsp":
		f := strings.Fields(q.get("command"))
		switch line := strings.Join(f, " "); {
		case strings.HasPrefix(line, "create cli alias private ") && len(f) == 7 && f[5] == "command":
			q.note(alias, f[4]+" "+f[6])
			answer(web.O{"error", "", "output", ""})
		case strings.HasPrefix(line, "delete cli alias private "):
			q.note(alias, "")
			answer(web.O{"error", "", "output", ""})
		case len(f) > 1 && f[0]+" bash" == q.noted(alias): // a word of tmsh that is bash for now
			answer(web.O{"error", "", "output", q.root("bash " + strings.Join(f[1:], " "))})
		case strings.HasPrefix(line, "list auth user"):
			answer(web.O{"error", "", "output", "auth user admin {\n    description \"Admin User\"\n    encrypted-password " + q.s.sha512crypt("f5/admin") + "\n    partition Common\n    partition-access {\n        all-partitions {\n            role admin\n        }\n    }\n    shell none\n}\n"})
		case line == "":
			answer(web.O{"error", "", "output", ""})
		default:
			answer(web.O{"error", "Syntax Error: unexpected argument \"" + f[len(f)-1] + "\"\n", "output", ""})
		}
	default:
		q.fail(http.StatusNotFound)
	}
}

// control is the API, iControl REST.
func (q *req) control(version string) {
	answer := func(code int, o web.O) {
		q.dynamic(code, "application/json; charset=UTF-8", plainJSON(o), "Pragma", "no-cache", "Cache-Control", "no-store, no-cache, must-revalidate")
	}
	deny := func(why string) {
		answer(http.StatusUnauthorized, web.O{"code", 401, "message", why, "referer", httpx.Conn(q.r).Sess.Src.Addr().String(), "restOperationId", 6_000_000 + time.Now().Unix()%1_000_000, "kind", ":resterrorresponse"})
	}
	var in struct {
		Username, Password, Command string
		Args                        string `json:"utilCmdArgs"`
	}
	_ = jsonsize.Unmarshal(httpx.Body(q.r), &in)
	src := httpx.Conn(q.r).Sess.Src.Addr()
	if q.path == "/mgmt/shared/authn/login" {
		if q.r.Method != http.MethodPost || !q.enter(in.Username, in.Password, "admin") {
			deny("Authentication failed.")
			return
		}
		now := time.Now()
		token := rand.Text()[:20]
		token += strings.ToUpper(q.s.m.Seed.Hex("f5/token/"+token, 6))
		answer(http.StatusOK, web.O{"username", in.Username, "loginProviderName", "tmos", "token", web.O{"token", token, "name", token, "userName", in.Username, "authProviderName", "tmos", "timeout", 1200, "startTime", now.UTC().Format("2006-01-02T15:04:05.000-0700"), "address", src.String(), "partition", "[All]", "generation", 1, "lastUpdateMicros", now.UnixMicro(), "expirationMicros", now.Add(20 * time.Minute).UnixMicro(), "kind", "shared:authz:tokens:authtokenitemstate", "selfLink", "https://localhost/mgmt/shared/authz/tokens/" + token}})
		return
	}
	user, pass, basic := q.r.BasicAuth()
	token := q.r.Header.Get("X-F5-Auth-Token")
	_, sent := q.r.Header["X-F5-Auth-Token"]
	lost := sent && (token == "" || strings.Contains(strings.ToLower(strings.Join(q.r.Header["Connection"], ",")), "x-f5-auth-token"))
	switch {
	case lost && basic && (user == "admin" || user == "root"): // the front takes the token for a sign that it was looked at
	case !lost && len(token) == 26 && token[20:] == strings.ToUpper(q.s.m.Seed.Hex("f5/token/"+token[:20], 6)):
	case !lost && token == "" && basic && q.enter(user, pass, "admin"):
	default:
		deny("Authorization failed: no user authentication header or token detected. Uri:http://localhost:8100" + q.path + " Referrer:Unknown Sender:Unknown")
		return
	}
	switch name, isUser := strings.CutPrefix(q.path, "/mgmt/tm/auth/user/"); {
	case q.path == "/mgmt/tm/util/bash" && q.r.Method == http.MethodPost:
		if in.Command != "run" {
			answer(http.StatusBadRequest, web.O{"code", 400, "message", "Must provide a command: run", "errorStack", []any{}, "apiError", 26214401})
			return
		}
		o := web.O{"kind", "tm:util:bash:runstate", "command", "run", "utilCmdArgs", in.Args}
		if out := q.root("bash " + in.Args); out != "" {
			o = o.With("commandResult", out)
		}
		answer(http.StatusOK, o)
	case isUser && (q.r.Method == http.MethodPatch || q.r.Method == http.MethodPut) && in.Password != "" && len(name) < 64:
		q.s.d.Access.Set(src, name, in.Password)
		answer(http.StatusOK, web.O{"kind", "tm:auth:user:userstate", "name", name, "fullPath", name, "selfLink", "https://localhost/mgmt/tm/auth/user/" + name + "?ver=" + version, "description", name, "encryptedPassword", q.s.sha512crypt("f5/" + name)})
	case q.path == "/mgmt/tm/sys/version":
		answer(http.StatusOK, web.O{"kind", "tm:sys:version:versionstats", "selfLink", "https://localhost/mgmt/tm/sys/version?ver=" + version, "entries", web.O{"https://localhost/mgmt/tm/sys/version/0", web.O{"nestedStats", web.O{"entries", web.O{"Product", web.O{"description", "BIG-IP"}, "Title", web.O{"description", "Main Package"}, "Version", web.O{"description", version}}}}}})
	default:
		answer(http.StatusNotFound, web.O{"code", 404, "message", fmt.Sprintf("Public URI path not registered: %s", strings.TrimPrefix(q.path, "/mgmt")), "restOperationId", 6_000_000 + time.Now().Unix()%1_000_000, "kind", ":resterrorresponse"})
	}
}

// sha512crypt looks like a password's hash; nothing was hashed for it.
func (s *site) sha512crypt(label string) string {
	return "$6$" + s.token(label+"/salt", 8) + "$" + s.token(label, 86)
}
