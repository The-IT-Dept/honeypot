package web

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
)

// The small devices that worms look for. Whoever has a command for one is root on it.

func (q *req) root(cmd string) string {
	q.dir = "/"
	out, _ := q.runAs("root", cmd)
	return out
}

// tricky reports whether a value holds more than the address a page asks for.
func tricky(v string) bool { return strings.ContainsAny(v, "`;|&$\n") }

func (s *site) hnap() product {
	const settings = `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/"><GetDeviceSettingsResult>OK</GetDeviceSettingsResult><Type>GatewayWithWiFi</Type><DeviceName>D-Link Systems DIR-645</DeviceName><VendorName>D-Link Systems</VendorName><ModelDescription>D-Link SmartBeam Wireless-N Home Router</ModelDescription><ModelName>DIR-645</ModelName><FirmwareVersion>1.03</FirmwareVersion><PresentationURL></PresentationURL></GetDeviceSettingsResponse></soap:Body></soap:Envelope>`
	return product{name: "hnap", front: func(q *req) { q.page("router.html", map[string]any{"Title": "D-LINK", "At": "/HNAP1/"}) }, exact: map[string]func(*req){"/HNAP1/": func(q *req) {
		// CVE-2015-2051: the name of the action goes to a shell.
		if _, c, ok := strings.Cut(q.r.Header.Get("Soapaction"), "/HNAP1/"); ok && tricky(c) {
			q.root("echo " + strings.Trim(c, `"`))
		}
		q.dynamic(http.StatusOK, "text/xml; charset=utf-8", settings)
	}}}
}

func (s *site) netgear() product {
	return product{name: "netgear", front: func(q *req) {
		if _, ok := q.basic("NETGEAR DGN1000 ", "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1><p>Access to this resource is denied, your client has not supplied the correct authentication.</p></body></html>", "admin"); ok {
			q.html("<html><head><title>NETGEAR Router DGN1000</title></head><body><h1>NETGEAR Router DGN1000</h1></body></html>")
		}
	}, exact: map[string]func(*req){"/currentsetting.htm": func(q *req) {
		q.dynamic(http.StatusOK, "text/html", "Firmware=V1.1.00.46\r\nRegionTag=DGN1000_WW\r\nRegion=ww\r\nModel=DGN1000\r\nInternetConnectionStatus=Up\r\n")
	}, "/setup.cgi": func(q *req) {
		if q.get("todo") != "syscmd" || !strings.Contains(q.r.URL.RawQuery, "currentsetting.htm") { // which is what lets it past the password
			q.fail(http.StatusUnauthorized)
			return
		}
		q.dynamic(http.StatusOK, "text/html", q.root(q.get("cmd")))
	}}}
}

// tbk is a recorder for cameras sold under many names (CVE-2018-9995, CVE-2024-3721).
func (s *site) tbk() product {
	return product{name: "tbk", front: func(q *req) { q.redirect("/login.rsp") }, exact: map[string]func(*req){"/login.rsp": func(q *req) { q.page("router.html", map[string]any{"Title": "DVR Login", "At": "/login.rsp"}) }, "/device.rsp": func(q *req) {
		switch {
		case q.get("opt") == "user" && q.get("cmd") == "list":
			q.dynamic(http.StatusOK, "text/plain", toJSON(map[string]any{"result": 0, "list": []any{map[string]any{"uid": "admin", "pwd": s.m.Seed.Digits("tbk/pwd", 6), "role": 2, "enmac": 0, "mac": "00:00:00:00:00:00", "playback": 4294967295, "view": 4294967295, "rview": 4294967295, "ptz": 4294967295, "backup": 4294967295, "opt": 4294967295}}}))
		case q.get("opt") == "sys" && q.get("mdc") != "":
			q.dynamic(http.StatusOK, "text/plain", q.root(q.get("mdc")))
		default:
			q.dynamic(http.StatusOK, "text/plain", `{"result":-1}`)
		}
	}}}
}

func (s *site) vacron() product {
	return product{name: "vacron", front: func(q *req) { q.page("router.html", map[string]any{"Title": "NVR", "At": "/login.cgi"}) }, exact: map[string]func(*req){"/board.cgi": func(q *req) {
		q.dynamic(http.StatusOK, "text/html", q.root(q.get("cmd")))
	}}}
}

func (s *site) jaws() product {
	return product{name: "jaws", front: func(q *req) { q.page("router.html", map[string]any{"Title": "DVR", "At": "/login"}) }, exact: map[string]func(*req){"/shell": func(q *req) {
		q.dynamic(http.StatusOK, "text/plain", q.root(httpx.Unescape(q.r.URL.RawQuery)))
	}}}
}

// dlinkNAS has an account with no password and a command in base64 (CVE-2024-3273), and a name that goes to a shell
// (CVE-2024-10914).
func (s *site) dlinkNAS() product {
	return product{name: "dlink-nas", front: func(q *req) {
		q.page("router.html", map[string]any{"Title": "ShareCenter", "At": "/cgi-bin/login_mgr.cgi"})
	}, exact: map[string]func(*req){"/cgi-bin/nas_sharing.cgi": func(q *req) {
		c, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(q.get("system"), " ", "+"))
		out := ""
		if u := q.get("user"); (u == "messagebus" || u == "mydlinkBRionyg") && len(c) > 0 { // both are left open by the maker
			out = q.root(strings.ReplaceAll(string(c), "\t", " "))
		}
		q.dynamic(http.StatusOK, "text/xml", out+`<?xml version="1.0" encoding="UTF-8"?><config><nas_sharing><auth_state>1</auth_state></nas_sharing></config>`)
	}, "/cgi-bin/account_mgr.cgi": func(q *req) {
		if v := q.get("name"); q.get("cmd") == "cgi_user_add" && tricky(v) {
			q.root("echo '" + v + "'")
		}
		q.dynamic(http.StatusOK, "text/xml", "")
	}}}
}

func (s *site) luci() product {
	page := func(q *req) {
		if q.r.Method == http.MethodPost && q.get("luci_username", "username") != "" {
			if _, _, ok := q.login("root", "admin"); ok {
				q.redirect("/cgi-bin/luci/", "Set-Cookie", "sysauth_http="+s.seal("sysauth_http", 32)+"; path=/cgi-bin/luci/; SameSite=strict; HttpOnly")
				return
			}
			q.pageAs(http.StatusForbidden, "luci.html", map[string]any{"Failed": true}, "X-LuCI-Login-Required", "yes")
			return
		}
		if q.signedIn("sysauth_http") {
			q.html("<!DOCTYPE html>\n<html lang=\"en\">\n<head><title>" + s.m.Hostname + " - Overview - LuCI</title></head>\n<body class=\"lang_en Overview\" data-page=\"admin-status-overview\"><div id=\"maincontent\" class=\"container\"><h2 name=\"content\">Status</h2></div></body>\n</html>")
			return
		}
		q.pageAs(http.StatusForbidden, "luci.html", nil, "X-LuCI-Login-Required", "yes")
	}
	return product{name: "luci", front: func(q *req) {
		q.dynamic(http.StatusOK, "text/html", "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.1//EN\" \"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n<meta http-equiv=\"Cache-Control\" content=\"no-cache, no-store, must-revalidate\" />\n<meta http-equiv=\"refresh\" content=\"0; URL=cgi-bin/luci/\" />\n</head>\n<body style=\"background-color: white\">\n<a style=\"color: black; font-family: arial, helvetica, sans-serif;\" href=\"cgi-bin/luci/\">LuCI - Lua Configuration Interface</a>\n</body>\n</html>\n")
	}, exact: map[string]func(*req){"/cgi-bin/luci/": page, "/cgi-bin/luci": page, "/cgi-bin/": func(q *req) { q.fail(http.StatusForbidden) }}, under: map[string]func(*req){"/cgi-bin/luci/": func(q *req) {
		// CVE-2023-1389, of the TP-Link routers that this was made into
		if !strings.HasSuffix(q.path, "/locale") || q.get("form") != "country" {
			q.fail(http.StatusNotFound)
			return
		}
		if c := q.get("country"); tricky(c) {
			out := q.root("echo " + c)
			// The first request stores the country, the second one is what the shell sees, and it answers with that.
			if q.noted("country") == c {
				q.json(out)
				return
			}
			q.note("country", c)
		}
		q.json(`{"success":true,"data":{}}`)
	}}}
}

// boa is the server of many cheap fibre modems.
func (s *site) boa() product {
	const page = "/admin/login.asp"
	form := func(q *req) {
		q.page("router.html", map[string]any{"Title": "Home Gateway", "At": "/boaform/admin/formLogin"})
	}
	login := func(q *req) {
		_, _, ok := q.login("admin", "user", "adminisp", "e8c")
		if !ok {
			q.html(`<html><head><meta http-equiv="Content-Type" content="text/html"></head><body><blockquote><h4>ERROR: bad password!</h4><form><input type="button" onclick="history.go (-1)" value="&nbsp;&nbsp;OK&nbsp;&nbsp" name="OK"></form></blockquote></body></html>`)
			return
		}
		q.redirect("/")
	}
	ping := func(q *req) {
		v := q.get("target_addr", "targetAddr", "traceAddr", "host")
		if v == "" {
			q.fail(http.StatusBadRequest)
			return
		}
		q.html("<html><body><pre>" + escape(q.root("ping -c 1 "+v)) + "</pre></body></html>")
	}
	p := product{name: "boa", front: func(q *req) { q.redirect(page) }, exact: map[string]func(*req){page: form, "/login.asp": form, "/boaform/admin/formLogin": login, "/boaform/formLogin": login}}
	for _, n := range []string{"formPing", "formPing6", "formTracert", "formTracert6"} {
		p.exact["/boaform/admin/"+n], p.exact["/boaform/"+n] = ping, ping
	}
	return p
}

// gpon is Dasan's modem: a query about pictures gets past its password, and the page for a ping runs more than that
// (CVE-2018-10561, CVE-2018-10562).
func (s *site) gpon() product {
	return product{name: "gpon", front: func(q *req) {
		q.page("router.html", map[string]any{"Title": "GPON Home Gateway", "At": "/GponForm/LoginForm"})
	}, exact: map[string]func(*req){
		"/GponForm/LoginForm": func(q *req) { _, _, _ = q.login("admin", "user"); q.redirect("/") },
		"/GponForm/diag_Form": func(q *req) {
			if v := q.get("dest_host"); v != "" {
				q.note("gpon", q.root("ping -c 1 "+v))
			}
			q.redirect("/diag.html")
		},
		"/diag.html": func(q *req) {
			q.html("<html>\n<head><title>GPON Home Gateway</title></head>\n<body>\n<script language=\"javascript\">\nvar diag_result = " + toJSON(q.noted("gpon")) + ";\nvar serial = \"" + s.m.Seed.Hex("gpon/serial", 12) + "\";\n</script>\n</body>\n</html>\n")
		},
	}}
}
