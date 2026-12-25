package bmc

import (
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

var dialects = map[string]func(*identity.Machine, bmc.Unit) dialect{bmc.NVIDIA: nvidia, bmc.Dell: dell, bmc.HPE: hpe, bmc.Supermicro: supermicro, bmc.Lenovo: lenovo}

// inner is the address of an AMI controller on the network between it and the server it sits in. Who comes from there
// needs no password.
const inner = "169.254.0.17"

// tidy is a small server that puts its own name first and the date last.
func tidy(server string) web.Style {
	s := web.Style{Order: []string{"*", "Content-Type", "Content-Length", "Connection", "Transfer-Encoding", "Date"}, JSON: web.Compact, Plain: []byte{}, Wait: httpx.Wait{First: 60 * time.Second, Next: 15 * time.Second}}
	if server != "" {
		s.Order, s.Fixed = append(s.Order, "Server"), map[string]string{"Server": server}
	}
	return s
}

// nvidia is AMI's MegaRAC SP-X in the clothes of a DGX.
func nvidia(m *identity.Machine, u bmc.Unit) dialect {
	return dialect{style: tidy("lighttpd"), heads: [][2]string{{"X-Frame-Options", "SAMEORIGIN"}, {"X-Content-Type-Options", "nosniff"}, {"X-XSS-Protection", "1; mode=block"}, {"Strict-Transport-Security", "max-age=2592000; includeSubdomains"}, {"Cache-Control", "no-store, no-cache, must-revalidate, private"}},
		system: "DGX", chassis: "DGX", manager: "BMC", messages: "Base.1.8", version: "1.7.0", service: "RedfishService", cookies: []string{"QSESSIONID", "SessionCookie"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"California"}, Locality: []string{"Santa Clara"}, Organization: []string{"NVIDIA"}, OrganizationalUnit: []string{"DGX"}}, common: "AMI",
		passes: func(r *request) string {
			at, _, more := strings.Cut(r.Header.Get("X-Server-Addr"), ":")
			name := ""
			switch {
			case more && at == inner:
				name = "cve-2024-54085"
			case strings.HasPrefix(r.Host, inner):
				name = "cve-2023-34329"
			}
			if name != "" && !u.Holes(m) {
				r.hole(name + "-tried")
				return ""
			}
			return name
		},
		routes: func(h *host) []web.Route {
			return []web.Route{web.On("GET", "/", h.on((*request).front)), web.On("GET", "/index.html", h.on((*request).front)),
				web.On("", "/api/session", h.on((*request).amiSession)), web.On("POST", "/rpc/WEBSES/create.asp", h.on((*request).amiOld)),
				web.On("", "/api/{rest...}", h.on((*request).amiAPI))}
		}}
}

func (r *request) credentials(user, pass string) (string, string) {
	f := r.Form()
	return or(f.Get(user), web.Str(r.In(), user)), or(f.Get(pass), web.Str(r.In(), pass))
}

func (r *request) cookie(name, v string) {
	r.W.Add("Set-Cookie", name+"="+v+"; path=/; secure; HttpOnly")
}

func (r *request) amiSession() {
	switch r.Method {
	case http.MethodPost:
		user, pass := r.credentials("username", "password")
		if !r.login(user, pass, "web") {
			r.Raw(401, `{ "cc": 7, "error": "Invalid Username or Password" }`)
			return
		}
		token := web.RandomToken(32)
		r.enter(web.RandomToken(8), token)
		r.cookie("QSESSIONID", token)
		r.JSON(200, object{"ok", 0, "privilege", 4, "user_id", r.number(), "extendedpriv", 259, "racsession_id", 2 + len(r.c.State().Sessions), "remote_addr", r.Sess.Src.Addr().String(), "server_name", r.h.u.Addr.String(), "server_addr", r.h.u.Addr.String(), "HTTPSEnabled", 1, "CSRFToken", web.RandomToken(8), "channel", 1, "passwordStatus", 0})
	case http.MethodDelete:
		if c, err := r.Cookie("QSESSIONID"); err == nil {
			r.c.Leave(c.Value)
		}
		r.JSON(200, object{"ok", 0})
	default:
		r.Raw(405, `{ "error": "Method Not Allowed" }`)
	}
}

func (r *request) number() int { u, _ := r.c.State().Find(r.user); return u.ID }

// amiOld is the login of the interface before this one, which tools still try.
func (r *request) amiOld() {
	user, pass := r.credentials("WEBVAR_USERNAME", "WEBVAR_PASSWORD")
	token, code := "Failed_Login", 65535
	if r.login(user, pass, "web") {
		token, code = web.RandomToken(32), 0
		r.enter(web.RandomToken(8), token)
	}
	r.W.Send(200, "application/x-javascript", fmt.Sprintf("//Dynamic Data Begin\n WEBVAR_JSONVAR_WEB_SESSION = \n { \n WEBVAR_STRUCTNAME_WEB_SESSION : \n [ \n { 'SESSION_COOKIE' : '%s','BMC_IP_ADDR' : '%s','CSRFTOKEN' : '%s' },  {} ],  \n HAPI_STATUS:%d }; \n//Dynamic data end\n\n", token, r.h.u.Addr, web.RandomToken(8), code))
}

func (r *request) amiAPI() {
	if !r.knows() {
		r.Raw(401, `{ "cc": 7, "error": "Invalid Authentication" }`)
		return
	}
	in, p := r.In(), r.Arg("rest")
	switch {
	case p == "chassis-status" || p == "status":
		r.JSON(200, object{"power_status", bit(r.c.Powered()), "led_status", 0})
	case p == "actions/power" && r.Method == http.MethodPost:
		n := web.Int(in, -1, 0, 5, "power_command")
		order := map[int]string{0: bmc.Off, 1: bmc.On, 2: bmc.Cycle, 3: bmc.Reset, 5: bmc.Soft}[n]
		r.JSON(200, object{"power_command", n})
		if order != "" {
			r.power(order)
		}
	case p == "sensors":
		l := list{}
		for i, s := range r.c.Sensors(r.Now) {
			l = append(l, object{"id", i + 1, "sensor_number", i + 1, "name", s.Name, "type", strings.ToLower(s.Kind), "reading", s.Value, "unit", s.Unit(), "sensor_state", 1, "higher_non_critical_threshold", s.High, "higher_critical_threshold", s.Critical, "accessible", bit(s.Dead) * 213})
		}
		r.JSON(200, l)
	case p == "settings/users" && r.Method == http.MethodGet:
		l := list{}
		for _, u := range r.c.State().Users {
			l = append(l, object{"id", u.ID, "userid", u.ID, "channel_type", 4, "access", bit(!u.Off), "kvm", 1, "vmedia", 1, "name", u.Name, "network_privilege", privilege(u.Role), "password_size", "bytes_16", "email_id", "", "ssh_key", "Not Available", "creation_time", r.h.u.Booted(r.M).Unix()})
		}
		r.JSON(200, l)
	case strings.HasPrefix(p, "settings/users") && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		id, _ := strconv.Atoi(strings.TrimPrefix(p, "settings/users/"))
		if id == 0 {
			id = web.Int(in, 0, 1, 16, "id")
		}
		if id < 1 || id > 16 {
			r.Raw(400, `{ "cc": 204, "error": "Invalid data field in request" }`)
			return
		}
		name, pass, role := web.Str(in, "name"), web.Str(in, "password"), bmc.Role(web.Int(in, 4, 1, 5, "network_privilege"))
		r.c.ChangeUser(id, func(u *bmc.User) {
			u.Name, u.Role, u.Off = or(name, u.Name), role, web.Int(in, 1, 0, 1, "access") == 0
			if pass != "" {
				u.Pass, u.Set = pass, true
			}
		})
		r.changed("change", name, pass, role)
		r.Raw(200, web.Compact.JSON(in))
	case strings.HasPrefix(p, "settings/users/") && r.Method == http.MethodDelete:
		id, _ := strconv.Atoi(strings.TrimPrefix(p, "settings/users/"))
		r.changed("remove", strconv.Itoa(id), "", "")
		r.c.DropUser(id)
		r.JSON(200, object{"cc", 0})
	case p == "logs/event" || p == "logs/ipmi" || p == "logs/sel":
		l := list{}
		for _, e := range r.c.Log() {
			l = append(l, object{"id", e.ID, "record_type", "system_event_record", "timestamp", e.At, "sensor_name", e.Sensor, "event_description", e.Text, "event_direction", "asserted"})
		}
		r.JSON(200, l)
	case p == "fru":
		r.JSON(200, list{object{"device", object{"id", 0, "name", "Builtin FRU Device"}, "chassis", object{"type", "Rack Mount Chassis", "serial_number", r.h.u.Serial}, "product", object{"manufacturer", "NVIDIA", "product_name", r.h.u.Model, "serial_number", r.h.u.Serial}}})
	case strings.HasPrefix(p, "maintenance/"):
		if len(r.Body) > 0 {
			name, b := "firmware.ima", r.Body
			if _, f := web.Multipart(r.Req); len(f) > 0 {
				name, b = f[0].Name, f[0].Data
			}
			if len(b) > 1024 {
				r.flash(name, b)
			}
		}
		r.took(r.Method+" "+event.Cut(p, 200), "body", in)
		r.JSON(200, object{"cc", 0})
	case strings.HasPrefix(p, "settings/") && r.Method != http.MethodGet:
		r.took(r.Method+" "+event.Cut(p, 200), "body", in)
		if u := or(web.Str(in, "image_url"), web.Str(in, "cd_remote_source_path")); u != "" {
			r.inserts("CD1", bmc.Media{Image: or(web.Str(in, "cd_remote_server_address"), "") + u, User: web.Str(in, "cd_remote_username"), Protocol: strings.ToUpper(web.Str(in, "cd_remote_share_type"))})
		}
		r.JSON(200, object{"cc", 0})
	default:
		r.Raw(404, `{ "error": "Not Found" }`)
	}
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func privilege(role string) string {
	return map[string]string{"Administrator": "administrator", "Operator": "operator"}[role] + map[bool]string{true: "user"}[role == "ReadOnly"]
}

// dell is an iDRAC 8, or the 9 of a server that is newer.
func dell(_ *identity.Machine, u bmc.Unit) dialect {
	if u.Late() {
		return lateDell(u)
	}
	return dialect{style: tidy("Appweb/4.5.4"), heads: [][2]string{{"X-Frame-Options", "SAMEORIGIN"}, {"Cache-Control", "no-cache"}, {"Strict-Transport-Security", "max-age=63072000"}},
		system: "System.Embedded.1", chassis: "System.Embedded.1", manager: "iDRAC.Embedded.1", messages: "Base.1.0", version: "1.0.2", service: "RedfishService", cookies: []string{"_appwebSessionId_", "-http-session-"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"Texas"}, Locality: []string{"Round Rock"}, Organization: []string{"Dell Inc."}, OrganizationalUnit: []string{"Remote Access Group"}}, common: "idrac-" + u.Serial,
		routes: func(h *host) []web.Route {
			front := h.on(func(r *request) {
				if r.URL.Path == "/" {
					r.W.Set("Location", "/start.html")
					r.W.WriteHeader(302)
					return
				}
				r.front()
			})
			return []web.Route{web.On("GET", "/", front), web.On("GET", "/start.html", front), web.On("GET", "/login.html", front), web.On("GET", "/index.html", front),
				web.On("GET", "/session", h.on((*request).aim)), web.On("POST", "/data/login", h.on((*request).dellLogin)), web.On("", "/data/logout", h.on((*request).leaves)), web.On("GET,POST", "/data", h.on((*request).dellData)),
				web.On("", "/cgi-bin/{rest...}", h.on((*request).dellCGI))}
		}}
}

// lateDell is an iDRAC 9. It has none of the programs in /cgi-bin.
func lateDell(u bmc.Unit) dialect {
	x := dialect{style: tidy("Apache"), heads: [][2]string{{"X-Frame-Options", "DENY"}, {"X-Content-Type-Options", "nosniff"}, {"Cache-Control", "no-cache"}, {"Strict-Transport-Security", "max-age=63072000; includeSubDomains"}},
		system: "System.Embedded.1", chassis: "System.Embedded.1", manager: "iDRAC.Embedded.1", messages: "Base.1.12", version: "1.20.1", service: "RedfishService", cookies: []string{"-http-session-"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"Texas"}, Locality: []string{"Round Rock"}, Organization: []string{"Dell Inc."}, OrganizationalUnit: []string{"Remote Access Group"}}, common: "idrac-" + u.Serial}
	x.routes = func(h *host) []web.Route {
		return []web.Route{web.On("GET", "/", h.on(func(r *request) {
			r.W.Set("Location", "/restgui/start.html")
			r.W.WriteHeader(302)
		})), web.On("GET", "/restgui/start.html", h.on((*request).front)), web.On("GET", "/restgui/launch", h.on((*request).front)), web.On("GET", "/restgui/index.html", h.on((*request).front)),
			web.On("", "/sysmgmt/2015/bmc/session", h.on((*request).lateSession))}
	}
	return x
}

// lateSession is where the page of an iDRAC 9 logs in and out. Name and password come in the head, in quotes.
func (r *request) lateSession() {
	switch r.Method {
	case http.MethodPost:
		user, pass := strings.Trim(r.Header.Get("user"), `"`), strings.Trim(r.Header.Get("password"), `"`)
		if !r.login(user, pass, "web") {
			r.JSON(401, object{"authResult", 1})
			return
		}
		token := web.RandomHex(16)
		r.enter(web.RandomToken(8), token)
		r.cookie("-http-session-", token)
		r.W.Set("XSRF-TOKEN", web.RandomHex(16))
		r.JSON(201, object{"authResult", 0})
	case http.MethodDelete:
		for _, n := range r.h.dia.cookies {
			if c, err := r.Cookie(n); err == nil {
				r.c.Leave(c.Value)
			}
		}
		r.W.WriteHeader(204)
	default:
		r.h.missing(r.Req)
	}
}

// aim are the few facts that the login page shows.
func (r *request) aim() {
	u := r.h.u
	facts := map[string]string{"hostname": u.Hostname(), "gui_str_title_bar": "", "OEMHostName": u.Host, "fwVersion": u.Firmware, "sysDesc": u.Model, "defaultCred_inplace": strconv.FormatBool(u.Default), "ActiveDirectoryEnabled": "0"}
	o := object{}
	for _, k := range strings.Split(event.Cut(r.Q("aimGetProp"), 500), ",") {
		if v, ok := facts[k]; ok {
			o = append(o, k, v)
		}
	}
	r.W.Send(200, "text/html", web.Compact.JSON(object{"aimGetProp", append(o, "status", "OK")}))
}

func (r *request) leaves() {
	for _, n := range r.h.dia.cookies {
		if c, err := r.Cookie(n); err == nil {
			r.c.Leave(c.Value)
		}
	}
	r.W.Set("Location", "/")
	r.W.WriteHeader(302)
}

func (r *request) xml(code int, s string) {
	r.W.Send(code, "text/xml", `<?xml version="1.0" encoding="UTF-8"?>`+s)
}

func (r *request) dellLogin() {
	user, pass := r.credentials("user", "password")
	if !r.login(user, pass, "web") {
		r.xml(200, ` <root> <status>ok</status> <authResult>1</authResult> <blockingTime>0</blockingTime> <forwardUrl>index.html</forwardUrl> <errorMsg></errorMsg></root>`)
		return
	}
	token := web.RandomHex(16)
	r.enter(web.RandomToken(8), token)
	r.cookie("_appwebSessionId_", token)
	result := 0
	if r.h.u.Default && user == r.h.u.Name {
		result = 7 // in, but with the password that every one of them has
	}
	r.xml(200, fmt.Sprintf(` <root> <status>ok</status> <authResult>%d</authResult> <forwardUrl>index.html?ST1=%s,ST2=%s</forwardUrl> </root>`, result, web.RandomHex(16), web.RandomHex(16)))
}

func (r *request) dellData() {
	u := r.h.u
	in := r.knows()
	if s := r.Q("set"); s != "" && in {
		r.took("set " + event.Cut(s, 1000))
		if v, ok := strings.CutPrefix(s, "pwState:"); ok {
			r.xml(200, "<root><status>ok</status></root>")
			if o := map[string]string{"0": bmc.Off, "1": bmc.On, "2": bmc.Cycle, "3": bmc.Reset, "5": bmc.Soft}[v]; o != "" {
				r.power(o)
			}
			return
		}
		r.xml(200, "<root><status>ok</status></root>")
		return
	}
	var b strings.Builder
	b.WriteString("<root>")
	for _, k := range strings.Split(event.Cut(r.Q("get"), 500), ",") {
		v := map[string]string{"fwVersion": u.Firmware, "sysDesc": u.Model, "hostName": u.Host, "svcTag": u.Serial, "biosVer": u.BIOS, "pwState": strconv.Itoa(bit(r.c.Powered())), "macAddr": u.MAC, "v4IPAddr": u.Addr.String()}[k]
		if v != "" && (in || k == "fwVersion" || k == "sysDesc" || k == "hostName") {
			fmt.Fprintf(&b, "<%s>%s</%s>", k, html.EscapeString(v), k)
		}
	}
	r.xml(200, b.String()+"<status>ok</status></root>")
}

// dellCGI is CVE-2018-1207: the variables of a request become those of the program behind it, which so loads a library
// that somebody has sent before. The library is kept, and is for a processor that nothing here has.
func (r *request) dellCGI() {
	switch p, q := r.Arg("rest"), r.URL.RawQuery; {
	case p == "putfile" && r.Method == http.MethodPost:
		r.hole("cve-2018-1207")
		b := r.Body
		if i := strings.Index(string(b), "\x7fELF"); i > 0 {
			b = b[i:]
		}
		r.flash("sshpkauthupload.tmp", b)
		r.W.Send(200, "text/html", "")
	case p == "login" && strings.Contains(q, "LD_DEBUG="):
		r.hole("cve-2018-1207")
		s := ""
		for _, l := range []string{"libpthread.so.0", "libc.so.6", "libfcgi.so.0", "libm.so.6"} {
			pid := 1200 + r.M.Seed.Int(r.h.u.Site("cgi"), 9000)
			s += fmt.Sprintf("%10d:\t\n%10d:\tcalling init: /lib/%s\n%10d:\t\n", pid, pid, l, pid)
		}
		r.W.Send(200, "text/plain", s)
	case p == "login" && strings.Contains(q, "LD_"):
		r.hole("cve-2018-1207")
		r.took("load a library", "query", event.Cut(q, 1000))
		r.W.Send(503, "text/html", "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\r\n<html><head><title>Document Error: Service Unavailable</title></head>\r\n<body><h2>Access Error: 503 -- Service Unavailable</h2>\r\n<p>CGI process failed to respond</p></body></html>\r\n")
	case p == "login" || p == "logout" || p == "discover":
		r.W.Send(200, "text/plain", "Content-type: text/plain\r\n\r\n<?xml version='1.0'?><LOGIN><REQ><USERNAME></USERNAME><PASSWORD></PASSWORD></REQ><RESP><RC>0x140004</RC><SID>0</SID><STATENAME></STATENAME><STATE>0</STATE></RESP></LOGIN>")
	default:
		r.h.missing(r.Req)
	}
}

// hpe is an iLO 4 from before the hole that everybody knows was closed.
func hpe(m *identity.Machine, u bmc.Unit) dialect {
	return dialect{style: tidy("HP-iLO-Server/1.30"), heads: [][2]string{{"X-Frame-Options", "sameorigin"}, {"X_HP-CHRP-Service-Version", "1.0.3"}, {"Cache-Control", "no-cache"}},
		system: "1", chassis: "1", manager: "1", messages: "Base.0.10", version: "1.0.0", service: "iLO", cookies: []string{"sessionKey"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"Texas"}, Locality: []string{"Houston"}, Organization: []string{"Hewlett Packard Enterprise"}, OrganizationalUnit: []string{"ISS"}}, common: u.Hostname() + "." + m.Domain,
		passes: func(r *request) string { // CVE-2017-12542: the word runs over into the pointer behind it
			if v := r.Header.Get("Connection"); len(v) >= 29 && strings.Trim(v, "Aa") == "" {
				return "cve-2017-12542"
			}
			return ""
		},
		routes: func(h *host) []web.Route {
			return []web.Route{web.On("GET", "/", h.on((*request).front)), web.On("GET", "/index.html", h.on((*request).front)), web.On("GET", "/html/login.html", h.on((*request).front)),
				web.On("GET", "/xmldata", h.on((*request).xmldata)), web.On("GET", "/upnp/BasicDevice.xml", h.on((*request).upnp)), web.On("", "/json/{rest...}", h.on((*request).iloJSON)), web.On("POST", "/ribcl", h.on((*request).ribcl)),
				web.On("", "/rest/v1", h.on((*request).rest)), web.On("", "/rest/v1/{rest...}", h.on((*request).rest))}
		}}
}

// xmldata says what it is to anybody, unless somebody turned that off.
func (r *request) xmldata() {
	u := r.h.u
	switch strings.ToLower(r.Q("item")) {
	case "all":
		uuid := strings.ReplaceAll(u.UUID, "-", "")
		nics := ""
		for i := range 4 {
			nics += fmt.Sprintf("<NIC><PORT>%d</PORT><DESCRIPTION>N/A</DESCRIPTION><LOCATION>Embedded</LOCATION><MACADDR>%s</MACADDR><IPADDR>%s</IPADDR><STATUS>%s</STATUS></NIC>", i+1, r.M.Seed.MAC(u.Site(fmt.Sprint("nic", i)), "94:18:82"), map[bool]string{true: u.Server.String(), false: "N/A"}[i == 0], map[bool]string{true: "OK", false: "Unknown"}[i == 0])
		}
		r.xml(200, "\r\n<RIMP><HSI><SBSN>"+u.Serial+"</SBSN><SPN>"+u.Model+"</SPN><UUID>"+strings.ToUpper(uuid[:min(16, len(uuid))])+"</UUID><SP>1</SP><cUUID>"+u.UUID+"</cUUID><VIRTUAL><STATE>Inactive</STATE><VID><BSN></BSN><cUUID></cUUID></VID></VIRTUAL><PRODUCTID>"+u.SKU+"</PRODUCTID><NICS>"+nics+"</NICS></HSI><MP><ST>1</ST><PN>Integrated Lights-Out 4 (iLO 4)</PN><FWRI>"+u.Firmware+"</FWRI><BBLK></BBLK><HWRI>ASIC: 16</HWRI><SN>ILO"+u.Serial+"</SN><UUID>ILO"+u.UUID+"</UUID><IPM>1</IPM><SSO>0</SSO><PWRM>1.0.9</PWRM><ERS>0</ERS><EALERT>1</EALERT></MP><SPATIAL><DISCOVERY_RACK>Not Supported</DISCOVERY_RACK></SPATIAL><HEALTH><STATUS>2</STATUS></HEALTH></RIMP>")
	case "cpqkey":
		r.xml(200, "\r\n<PROLIANTKEY><LNAME>iLO Advanced</LNAME><KEY>"+strings.ToUpper(r.M.Seed.Hex(u.Site("licence"), 25))+"</KEY></PROLIANTKEY>")
	default:
		r.h.missing(r.Req)
	}
}

func (r *request) upnp() {
	u := r.h.u
	r.xml(200, "\r\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType><friendlyName>"+u.Hostname()+"</friendlyName><manufacturer>HP</manufacturer><modelDescription>Hewlett-Packard Integrated Lights-Out</modelDescription><modelName>iLO 4</modelName><serialNumber>"+u.Serial+"</serialNumber></device></root>")
}

func (r *request) iloJSON() {
	in, p := r.In(), r.Arg("rest")
	u := r.h.u
	if p == "login_session" {
		if r.Method == http.MethodGet {
			r.JSON(200, object{"secjmp", 0, "enforce_ilo3", 0, "alt_auth", 0, "ilo_name", u.Hostname(), "server_name", u.Host, "version", u.Firmware, "moniker", object{"PRODTAG", "HPE", "PRODGEN", "iLO 4", "VENDABR", "HPE"}})
			return
		}
		if web.Str(in, "method") == "logout" {
			r.c.Leave(web.Str(in, "session_key"))
			r.JSON(200, object{})
			return
		}
		user := web.Str(in, "user_login")
		if !r.login(user, web.Str(in, "password"), "web") {
			r.JSON(403, object{"message", "JS_ERR_NO_PRIV", "details", "Invalid login attempt."})
			return
		}
		token := web.RandomHex(16)
		r.enter(web.RandomToken(8), token)
		r.cookie("sessionKey", token)
		r.JSON(200, object{"session_key", token, "user_name", user, "user_account", user, "user_dn", "", "user_ip", r.Sess.Src.Addr().String(), "user_expires", r.Now.Add(30 * time.Minute).Format(time.ANSIC), "login_priv", 1, "remote_cons_priv", 1, "virtual_media_priv", 1, "reset_priv", 1, "config_priv", 1, "user_priv", 1})
		return
	}
	if !r.knows() {
		r.JSON(403, object{"message", "JS_ERR_LOST_SESSION", "details", ""})
		return
	}
	switch p {
	case "overview":
		r.JSON(200, object{"server_name", u.Host, "product_name", u.Model, "serial_num", u.Serial, "virtual_serial_num", "", "product_id", u.SKU, "uuid", u.UUID, "system_rom", u.BIOS, "ip_address", u.Addr.String(), "ilo_name", u.Hostname(), "ilo_fw_version", u.Firmware, "license", "iLO Advanced", "power", strings.ToUpper(map[bool]string{true: "on", false: "off"}[r.c.Powered()]), "self_test", "OP_STATUS_OK", "system_health", "OP_STATUS_OK"})
	case "user_info":
		if r.Method == http.MethodPost {
			name, pass := web.Str(in, "login_name"), web.Str(in, "password")
			id := r.c.AddUser(name, pass, "Administrator")
			r.changed("add", name, pass, "Administrator")
			r.JSON(200, object{"id", id})
			return
		}
		l := list{}
		for _, x := range r.c.State().Users {
			l = append(l, object{"id", x.ID, "login_name", x.Name, "user_name", x.Name, "user_priv", bit(x.Role == "Administrator"), "login_priv", 1})
		}
		r.JSON(200, object{"users", l})
	case "host_power":
		if r.Method == http.MethodPost {
			r.JSON(200, object{})
			if o := map[string]string{"press_power_button": bmc.Soft, "hold_power_button": bmc.Off, "system_reset": bmc.Reset, "power_cycle": bmc.Cycle}[web.Str(in, "method")]; o != "" {
				if !r.c.Powered() {
					o = bmc.On
				}
				r.power(o)
			}
			return
		}
		r.JSON(200, object{"hostpwr_state", strings.ToUpper(map[bool]string{true: "on", false: "off"}[r.c.Powered()]), "timeInDays", int(max(0, time.Since(r.c.Started())).Hours() / 24)})
	default:
		r.h.missing(r.Req)
	}
}

// ribcl are orders in XML, which scripts from Hewlett-Packard send.
func (r *request) ribcl() {
	s := event.Cut(string(r.Body), 8000)
	val := func(k string) string {
		_, v, ok := strings.Cut(s, k+`="`)
		if !ok {
			_, v, ok = strings.Cut(s, k+` = "`)
		}
		if v, _, _ = strings.Cut(v, `"`); !ok {
			return ""
		}
		return v
	}
	head, status := "<?xml version=\"1.0\"?>\r\n<RIBCL VERSION=\"2.23\">\r\n<RESPONSE\r\n    STATUS=\"%s\"\r\n    MESSAGE='%s'\r\n     />\r\n%s</RIBCL>\r\n", ""
	if !r.login(val("USER_LOGIN"), val("PASSWORD"), "ribcl") && r.dia().passes(r) == "" {
		r.W.Send(200, "text/xml", fmt.Sprintf(head, "0x005F", "Login credentials rejected.", ""))
		return
	}
	r.took("ribcl", "body", s)
	switch {
	case strings.Contains(s, "<ADD_USER"):
		_, rest, _ := strings.Cut(s, "<ADD_USER")
		s = rest
		r.c.AddUser(val("USER_LOGIN"), val("PASSWORD"), "Administrator")
		r.changed("add", val("USER_LOGIN"), val("PASSWORD"), "Administrator")
	case strings.Contains(s, "<GET_FW_VERSION"):
		status = "<GET_FW_VERSION\r\n    FIRMWARE_VERSION = \"" + r.h.u.Firmware + "\"\r\n    MANAGEMENT_PROCESSOR = \"iLO4\"\r\n    LICENSE_TYPE = \"iLO Advanced\"\r\n     />\r\n"
	case strings.Contains(s, "<RESET_SERVER"), strings.Contains(s, "<COLD_BOOT_SERVER"):
		defer r.power(bmc.Reset)
	case strings.Contains(s, "<SET_HOST_POWER") && strings.EqualFold(val("HOST_POWER"), "no"):
		defer r.power(bmc.Off)
	}
	r.W.Send(200, "text/xml", fmt.Sprintf(head, "0x0000", "No error", status))
}

func (r *request) dia() dialect { return r.h.dia }

// rest is what was there before Redfish, and is asked for more often: the same with other links, and with the members of
// a collection in full.
func (r *request) rest() {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/rest/v1"), "/")
	if path == "" {
		r.JSON(200, r.service().With("Type", "ServiceRoot.1.0.0", "links", object{"AccountService", href("/AccountService"), "Chassis", href("/Chassis"), "Managers", href("/Managers"), "Sessions", href("/SessionService/Sessions"), "Systems", href("/Systems"), "self", href("")}))
		return
	}
	p := strings.Split(path, "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead || !r.knows() {
		u := *r.URL
		u.Path = root + "/" + path
		r.URL = &u
		r.redfish()
		return
	}
	o := r.resource(p)
	if o == nil {
		r.absent()
		return
	}
	if l, ok := o.Get("Members").(list); ok {
		items, members := list{}, list{}
		for _, x := range l {
			m, _ := x.(object)
			at, _ := m.Get("@odata.id").(string)
			at = strings.TrimPrefix(at, root)
			if one := r.resource(strings.Split(strings.Trim(at, "/"), "/")); one != nil {
				items = append(items, one)
			}
			members = append(members, href(at))
		}
		o = o.With("Type", "Collection.1.0.0", "Total", len(l), "Items", items, "links", object{"Member", members, "self", href("/" + path)})
	} else {
		o = o.With("links", object{"self", href("/" + path)})
	}
	r.JSON(200, o)
}

func href(p string) object { return object{"href", "/rest/v1" + p} }

// supermicro is the interface that ATEN wrote for the X11 boards.
func supermicro(_ *identity.Machine, _ bmc.Unit) dialect {
	return dialect{style: tidy(""), heads: [][2]string{{"X-Frame-Options", "SAMEORIGIN"}, {"X-XSS-Protection", "1; mode=block"}, {"X-Content-Type-Options", "nosniff"}, {"Cache-Control", "no-store, must-revalidate, no-cache, max-age=0"}},
		system: "1", chassis: "1", manager: "1", messages: "Base.v1_4_0", version: "1.8.0", service: "Authorization Required", cookies: []string{"SID"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"California"}, Locality: []string{"San Jose"}, Organization: []string{"Super Micro Computer Inc."}, OrganizationalUnit: []string{"Software"}}, common: "IPMI",
		routes: func(h *host) []web.Route {
			return []web.Route{web.On("GET", "/", h.on((*request).front)), web.On("GET", "/index.html", h.on((*request).front)), web.On("POST", "/cgi/login.cgi", h.on((*request).atenLogin)), web.On("GET", "/cgi/url_redirect.cgi", h.on((*request).front)), web.On("", "/cgi/logout.cgi", h.on((*request).leaves)),
				web.On("", "/cgi/{rest...}", h.on((*request).aten))}
		}}
}

func (r *request) atenLogin() {
	user, pass := r.credentials("name", "pwd")
	if r.Form().Get("check") == "00" {
		if b, err := base64.StdEncoding.DecodeString(user); err == nil {
			user = string(b)
		}
		if b, err := base64.StdEncoding.DecodeString(pass); err == nil {
			pass = string(b)
		}
	}
	if !r.login(user, pass, "web") {
		r.HTML(200, "<html><head><META http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\"><script language=\"JavaScript\">\nsessionStorage.setItem(\"login_fail\", 1);\ntop.location = \"/\";\n</script></head><body></body></html>\n")
		return
	}
	token := web.RandomToken(15)
	r.enter(web.RandomToken(8), token)
	r.cookie("SID", token)
	r.HTML(200, "<html><head><META http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\"></head><body><script language=\"JavaScript\">\nself.location='../cgi/url_redirect.cgi?url_name=mainmenu';\n</script></body></html>\n")
}

func (r *request) aten() {
	p, f := r.Arg("rest"), r.Form()
	if !r.knows() {
		r.HTML(200, "<html><head><script language=\"JavaScript\">\nalert(\"Your session has timed out. You will need to open a new session\");\ntop.location='/';\n</script></head></html>\n")
		return
	}
	u := r.h.u
	switch p {
	case "ipmi.cgi", "op.cgi", "xml_dispatcher.cgi":
		op, arg := f.Get("op"), f.Get("r")
		if op == "" {
			for k, v := range f {
				if strings.HasSuffix(k, ".XML") {
					op, arg = k, v[0]
				}
			}
		}
		answer := func(s string) { r.xml(200, "<IPMI>"+s+"</IPMI>") }
		switch strings.ToUpper(op) {
		case "GENERIC_INFO.XML":
			answer(fmt.Sprintf(`<GENERIC_INFO><GENERIC IPMIFW_VERSION="%s" IPMIFW_BLDTIME="09/30/2021" WEB_VERSION="1.0" IPMIFW_TAG="BL_SUPERMICRO_X7SB3_2017-05-23_B" BMC_MAC="%s"/><KERNAL VERSION="2.6.28.9"/></GENERIC_INFO>`, u.Firmware, u.MAC))
		case "GET_PLATFORMINFO.XML":
			answer(fmt.Sprintf(`<PLATFORM_INFO MB_MAC_NUM="2" SESS_USER_NAME="%s" USER_ACCESS="04" HOSTNAME="%s" BIOS_VERSION="%s" BIOS_BUILD_DATE="02/20/2020"/>`, html.EscapeString(r.user), u.Hostname(), u.BIOS))
		case "POWER_INFO.XML":
			_, v, _ := strings.Cut(strings.Trim(arg, "()"), ",")
			set := strings.HasPrefix(arg, "(1,")
			answer(fmt.Sprintf(`<POWER_INFO><POWER STATUS="%s"/></POWER_INFO>`, map[bool]string{true: "ON", false: "OFF"}[r.c.Powered()]))
			if o := map[string]string{"0": bmc.Off, "1": bmc.On, "2": bmc.Cycle, "3": bmc.Reset, "5": bmc.Soft}[strings.TrimSpace(v)]; set && o != "" {
				r.power(o)
			}
		case "CONFIG_INFO.XML":
			s := ""
			for i := range 10 {
				name, access := "", "00"
				for _, x := range r.c.State().Users {
					if x.ID == i+1 {
						name, access = x.Name, "04"
					}
				}
				s += fmt.Sprintf(`<USER NAME="%s" USER_ACCESS="%s" IKVM_VIDEO="0"/>`, html.EscapeString(name), access)
			}
			answer(`<CONFIG_INFO TOTAL_NUMBER="10"><LAN HOST_NAME="` + u.Hostname() + `" IP="` + u.Addr.String() + `" MAC="` + u.MAC + `"/>` + s + `</CONFIG_INFO>`)
		case "SENSOR_INFO.XML":
			s := ""
			for i, x := range r.c.Sensors(r.Now) {
				s += fmt.Sprintf(`<SENSOR ID="%03x" NUMBER="%02x" NAME="%s" READING="%02xc000" OPTION="c0" UNR="ff" UC="%02x" UNC="%02x" LNC="00" LC="00" LNR="00" STYPE="%02x" RTYPE="1" ERTYPE="1" UNIT1="80" UNIT="%02x" L="00" M="0100" B="0000" RB="00"/>`, i+4, i+1, x.Name, int(x.Value)&0xff, int(x.Critical)&0xff, int(x.High)&0xff, map[string]int{bmc.Temperature: 1, bmc.Fan: 4, bmc.Voltage: 2, bmc.Power: 8}[x.Kind], map[string]int{bmc.Temperature: 1, bmc.Fan: 0x12, bmc.Voltage: 4, bmc.Power: 6}[x.Kind])
			}
			answer("<SENSOR_INFO>" + s + "</SENSOR_INFO>")
		case "VIRTUAL_MEDIA_SHARE_IMG.XML", "VM_STATUS.XML":
			answer(`<VM STATUS="0"/>`)
		default:
			r.took(event.Cut(op+"="+arg, 500))
			answer("")
		}
	case "config_user.cgi":
		name, pass, role := f.Get("username"), f.Get("password"), bmc.Role(web.Int(map[string]any{"p": f.Get("new_privilege")}, 4, 1, 5, "p"))
		id, _ := strconv.Atoi(f.Get("original_username"))
		switch {
		case name == "" && id > 0:
			r.changed("remove", strconv.Itoa(id), "", "")
			r.c.DropUser(id + 1)
		case id > 0:
			r.c.ChangeUser(id+1, func(u *bmc.User) { u.Name, u.Role, u.Off, u.Pass, u.Set = name, role, false, pass, pass != "" || u.Set })
			r.changed("change", name, pass, role)
		default:
			r.c.AddUser(name, pass, role)
			r.changed("add", name, pass, role)
		}
		r.HTML(200, "ok")
	case "virtual_media_share_img.cgi", "vmstatus.cgi", "uisopin.cgi":
		if path := or(f.Get("path"), f.Get("isopath")); path != "" {
			r.inserts("CD1", bmc.Media{Image: "//" + f.Get("host") + "/" + strings.TrimLeft(strings.ReplaceAll(path, `\`, "/"), "/"), User: f.Get("user"), Protocol: "CIFS"})
		}
		r.xml(200, `<IPMI><VM STATUS="1"/></IPMI>`)
	case "firmware_upload.cgi", "oem_firmware_upload.cgi", "upload_bios.cgi":
		if _, files := web.Multipart(r.Req); len(files) > 0 {
			r.flash(files[0].Name, files[0].Data)
		} else {
			r.flash("firmware.bin", r.Body)
		}
		r.HTML(200, "<html><body>upload ok</body></html>")
	default:
		if slices.Contains([]string{"CapturePreview.cgi", "timestamp.cgi", "check_upload_status.cgi"}, p) || r.Method == http.MethodPost {
			r.took(event.Cut(p, 100), "form", event.Cut(string(r.Body), 2000))
			r.xml(200, "<IPMI></IPMI>")
			return
		}
		r.h.missing(r.Req)
	}
}

// lenovo is an XClarity Controller.
func lenovo(_ *identity.Machine, u bmc.Unit) dialect {
	return dialect{style: tidy("XCC Web Server"), heads: [][2]string{{"X-Frame-Options", "SAMEORIGIN"}, {"X-XSS-Protection", "1; mode=block"}, {"X-Content-Type-Options", "nosniff"}, {"Strict-Transport-Security", "max-age=31536000; includeSubDomains"}, {"Cache-Control", "no-store"}},
		system: "1", chassis: "1", manager: "1", messages: "Base.1.6", version: "1.7.0", service: "XCC", cookies: []string{"session"},
		cert: pkix.Name{Country: []string{"US"}, Province: []string{"NC"}, Locality: []string{"RTP"}, Organization: []string{"Lenovo"}, OrganizationalUnit: []string{"ISG"}}, common: u.Hostname(),
		routes: func(h *host) []web.Route {
			return []web.Route{web.On("GET", "/", h.on((*request).front)), web.On("GET", "/index.html", h.on((*request).front)), web.On("", "/api/{rest...}", h.on((*request).xcc))}
		}}
}

func (r *request) xcc() {
	u, in, p := r.h.u, r.In(), r.Arg("rest")
	switch p {
	case "providers/get_nonce":
		r.JSON(200, object{"nonce", web.RandomHex(16)})
		return
	case "providers/logoninfo":
		r.JSON(200, object{"items", list{object{"machine_name", u.Model, "machine_typemodel", u.SKU, "serial_number", u.Serial, "bmc_name", u.Hostname(), "security_message", ""}}, "return", 0})
		return
	case "login":
		user, pass := r.credentials("username", "password")
		if !r.login(user, pass, "web") {
			r.JSON(401, object{"return", 5, "description", "Invalid credentials"})
			return
		}
		token := web.RandomToken(40)
		r.enter(web.RandomToken(8), token)
		r.cookie("session", token)
		r.JSON(200, object{"access_token", token, "expires_in", 1800, "return", 0, "pwchg_required", u.Default && user == u.Name})
		return
	}
	if t := r.Key(); t != "" {
		if s, ok := r.c.Who(t); ok {
			r.user, r.role = s.User, "Administrator"
		}
	}
	if r.user == "" && !r.knows() {
		r.JSON(401, object{"return", 1, "description", "Unauthorized"})
		return
	}
	switch p {
	case "providers/system_info", "dataset/sys_info":
		r.JSON(200, object{"items", list{object{"machine_name", u.Model, "machine_typemodel", u.SKU, "serial_number", u.Serial, "uuid", u.UUID, "server_power_state", bit(r.c.Powered()), "location", ""}}, "return", 0})
	case "providers/poweraction":
		if o := orders[web.Str(in, "action")]; o != "" {
			defer r.power(o)
		}
		r.JSON(200, object{"return", 0})
	default:
		r.took(r.Method+" "+event.Cut(p, 200), "body", in)
		r.JSON(200, object{"items", list{}, "return", 0})
	}
}
