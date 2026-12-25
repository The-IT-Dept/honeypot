package web

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/world"
)

// zabbix watches the machines, and may run scripts on them. Its session is a cookie that the client can write as he
// likes, where people come in by SAML (CVE-2022-23131).
func (s *site) zabbix() *program {
	version := s.m.Pick("web/zabbix", "5.4.8", "5.4.7", "5.4.3", "5.4.5")
	const cookie = "zbx_session"
	sealed := func(q *req) bool {
		c, err := q.r.Cookie(cookie)
		if err != nil {
			return false
		}
		return s.sealed(cookie, zabbixSession(c.Value).ID)
	}
	session := func() string {
		id := s.seal(cookie, 32)
		return cookie + "=" + base64.StdEncoding.EncodeToString([]byte(`{"sessionid":"`+id+`","sign":"`+s.m.Seed.Hex("web/zabbix/sign/"+id, 64)+`"}`)) + "; secure; HttpOnly"
	}
	data := func(q *req) map[string]any {
		return map[string]any{"Version": version, "Year": 2021, "User": q.get("name"), "Server": s.m.Story.Host("monitor")}
	}
	index := func(q *req) {
		if q.get("reconnect") != "" {
			q.page("zabbix.html", data(q), "Set-Cookie", cookie+"=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0")
			return
		}
		if user := q.get("name"); user != "" {
			if q.enter(user, q.get("password"), "Admin", "guest") {
				q.note("zabbix user", user)
				q.redirect("zabbix.php?action=dashboard.view", "Set-Cookie", session())
				return
			}
			d := data(q)
			d["Failed"] = true
			q.page("zabbix.html", d)
			return
		}
		if sealed(q) {
			q.redirect("zabbix.php?action=dashboard.view")
			return
		}
		q.page("zabbix.html", data(q), "Set-Cookie", cookie+"="+base64.StdEncoding.EncodeToString([]byte(`{"sessionid":"`+strings.ToLower(event.NewID() + event.NewID())[:32]+`"}`))+"; secure; HttpOnly")
	}
	inside := func(q *req) {
		d := data(q)
		if !sealed(q) {
			d["Denied"] = true
			q.page("zabbix.html", d)
			return
		}
		d["In"], d["User"], d["Peers"], d["M"] = true, cmp.Or(q.noted("zabbix user"), "Admin"), world.Peers(s.m), s.m
		switch q.get("action") {
		case "script.create", "script.update":
			q.note("zabbix script", q.get("command"))
			q.redirect("zabbix.php?action=script.list")
			return
		case "popup.scriptexec", "script.execute":
			if cmd := q.noted("zabbix script"); cmd != "" && q.get("scriptid") == zabbixScript {
				out, _ := q.runAs("zabbix", cmd)
				d["Output"] = out
			} else {
				d["Output"] = "PING " + s.m.PrivateIP.String() + " 56(84) bytes of data.\n3 packets transmitted, 3 received, 0% packet loss\n"
			}
		}
		q.page("zabbix.html", d)
	}
	return &program{head: append(s.apache("zabbix", "7.4"), "X-Content-Type-Options", "nosniff", "X-XSS-Protection", "1; mode=block", "X-Frame-Options", "SAMEORIGIN"), php: true, css: [2]string{"/assets/styles/blue-theme.css", "zabbix"}, icon: s.drawn(0xd40000, 0x00_7e_0c_18_30_7e_00_00), none: apacheNone, exact: map[string]func(*req){
		"/": index, "/index.php": index, "/zabbix.php": inside, "/hosts.php": inside, "/overview.php": inside, "/zabbix/": index, "/zabbix/index.php": index,
		"/index_sso.php": func(q *req) {
			c, err := q.r.Cookie(cookie)
			if err == nil {
				if v := zabbixSession(c.Value); v.Saml.Name != "" {
					q.broke("zabbix-saml")
					httpx.Log(q.r, event.Event{Kind: event.Login, User: v.Saml.Name, Path: q.r.URL.Path, Data: map[string]any{"accepted": true, "method": "saml"}})
					q.note("zabbix user", v.Saml.Name)
					q.redirect("zabbix.php?action=dashboard.view", "Set-Cookie", session())
					return
				}
			}
			q.redirect("index.php")
		},
		"/setup.php": func(q *req) {
			d := data(q)
			d["Denied"] = true
			q.page("zabbix.html", d)
		},
		"/api_jsonrpc.php": func(q *req) { q.zabbixAPI(version) },
	}}
}

// zabbixScript is the number that the one script gets that somebody makes, after those that are there.
const zabbixScript = "4"

type zabbixCookie struct {
	ID   string `json:"sessionid"`
	Saml struct {
		Name string `json:"username_attribute"`
	} `json:"saml_data"`
}

func zabbixSession(v string) (c zabbixCookie) {
	v = strings.NewReplacer("%3D", "=", "%3d", "=", "%2B", "+", "%2b", "+", "%2F", "/", "%2f", "/").Replace(v)
	if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) < 8<<10 {
		_ = json.Unmarshal(b, &c)
	}
	return c
}

// zabbixAPI answers the calls that a script makes: who is there, what is watched, and a script to be run on it.
func (q *req) zabbixAPI(version string) {
	s := q.s
	var in struct {
		Method string          `json:"method"`
		Auth   string          `json:"auth"`
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	answer := func(k string, v any) {
		id := in.ID
		if len(id) == 0 || len(id) > 100 {
			id = json.RawMessage("null")
		}
		q.json(toJSON(map[string]any{"jsonrpc": "2.0", k: v, "id": id}), "Access-Control-Allow-Origin", "*", "Access-Control-Allow-Headers", "Content-Type", "Access-Control-Allow-Methods", "POST", "Access-Control-Max-Age", "1000")
	}
	fault := func(code int, message, data string) {
		answer("error", map[string]any{"code": code, "message": message, "data": data})
	}
	if q.r.Method != http.MethodPost || !strings.Contains(q.r.Header.Get("Content-Type"), "json") {
		q.send(http.StatusPreconditionFailed, "text/html; charset=UTF-8", nil)
		return
	}
	if jsonsize.Decode(q.r.Context(), httpx.Body(q.r), &in) != nil || in.Method == "" {
		fault(-32700, "Parse error", "Invalid JSON. An error occurred on the server while parsing the JSON text.")
		return
	}
	var p map[string]any
	_ = json.Unmarshal(in.Params, &p)
	str := func(k string) string {
		if v := p[k]; v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	switch in.Method {
	case "apiinfo.version":
		answer("result", version)
		return
	case "user.login":
		user := cmp.Or(str("user"), str("username"))
		if !q.enter(user, str("password"), "Admin", "guest") {
			fault(-32500, "Application error.", "Login name or password is incorrect.")
			return
		}
		q.note("zabbix user", user)
		answer("result", s.seal("zbx_session", 32))
		return
	}
	if !s.sealed("zbx_session", in.Auth) {
		fault(-32602, "Invalid params.", map[bool]string{true: "Not authorised.", false: "Session terminated, re-login, please."}[in.Auth == ""])
		return
	}
	switch in.Method {
	case "user.get":
		var l []any
		for i, u := range append([]string{"Admin", "guest"}, s.staff[:min(len(s.staff), 3)]...) {
			l = append(l, map[string]string{"userid": strconv.Itoa(i + 1), "username": u, "alias": u, "name": "", "surname": "", "roleid": map[bool]string{true: "3", false: "1"}[i == 0]})
		}
		answer("result", l)
	case "host.get":
		l := []any{map[string]any{"hostid": "10084", "host": "Zabbix server", "name": "Zabbix server", "status": "0", "interfaces": []any{map[string]string{"interfaceid": "1", "ip": "127.0.0.1", "port": "10050"}}}}
		for i, h := range world.Peers(s.m) {
			l = append(l, map[string]any{"hostid": strconv.Itoa(10560 + i), "host": h.Name, "name": h.Name, "status": "0", "interfaces": []any{map[string]string{"interfaceid": strconv.Itoa(i + 2), "ip": h.IP.String(), "port": "10050"}}})
		}
		answer("result", l)
	case "hostgroup.get":
		answer("result", []any{map[string]string{"groupid": "2", "name": "Linux servers"}, map[string]string{"groupid": "4", "name": "Zabbix servers"}})
	case "script.get":
		answer("result", []any{map[string]string{"scriptid": "1", "name": "Ping", "command": "ping -c 3 {HOST.CONN}; case $? in [01]) true;; *) false;; esac"}, map[string]string{"scriptid": "2", "name": "Traceroute", "command": "/usr/bin/traceroute {HOST.CONN}"}, map[string]string{"scriptid": "3", "name": "Detect operating system", "command": "sudo /usr/bin/nmap -O {HOST.CONN}"}})
	case "script.create", "script.update":
		if str("command") == "" {
			fault(-32602, "Invalid params.", `Invalid parameter "/1": the parameter "command" is missing.`)
			return
		}
		q.note("zabbix script", str("command"))
		answer("result", map[string]any{"scriptids": []string{zabbixScript}})
	case "script.execute":
		cmd := q.noted("zabbix script")
		if str("scriptid") != zabbixScript || cmd == "" {
			fault(-32500, "Application error.", "No permissions to referred object or it does not exist!")
			return
		}
		out, _ := q.runAs("zabbix", cmd)
		answer("result", map[string]string{"response": "success", "value": strings.TrimRight(out, "\n")})
	case "script.delete":
		q.note("zabbix script", "")
		answer("result", map[string]any{"scriptids": []string{zabbixScript}})
	case "user.logout":
		answer("result", true)
	case "problem.get", "trigger.get", "item.get", "event.get", "history.get", "action.get":
		answer("result", []any{})
	default:
		m, call, _ := strings.Cut(in.Method, ".")
		fault(-32602, "Invalid params.", fmt.Sprintf("Incorrect method \"%s.%s\".", m, call))
	}
}
