package web

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/web/java"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// evaluate runs the commands in a piece of Java, SpEL, OGNL, Velocity or Groovy, as the server that would evaluate it,
// and returns what they print.
func (q *req) evaluate(src string) string {
	var b strings.Builder
	for _, l := range java.Commands(src) {
		out, _ := q.runAs("root", l)
		b.WriteString(out)
	}
	return b.String()
}

// jsp answers with a page of Java that somebody left.
func (q *req) jsp(src string) {
	q.html(java.Page(src, func(kind, name string) (string, bool) {
		if kind == "getHeader" {
			return q.r.Header.Get(name), q.r.Header.Get(name) != ""
		}
		v, ok := q.values()[name]
		return strings.Join(v, ""), ok
	}, func(l string) string { out, _ := q.runAs("root", l); return out }))
}

func jsession(q *req, at string) string {
	return "JSESSIONID=" + strings.ToUpper(q.s.seal("JSESSIONID", 32)) + "; Path=" + at + "; HttpOnly"
}

// ---- Spring

const actuator = "application/vnd.spring-boot.actuator.v3+json"

// spring is an application with its actuator open, behind a gateway that evaluates what is in a route
// (CVE-2022-22947), and with the hole that turned a log into a page (CVE-2022-22965). CVE-2022-22963 cannot be had behind
// nginx, which drops a header with a dot in its name; what was in it is in the request's record.
func (s *site) spring() product {
	say := func(body string) func(*req) {
		return func(q *req) { q.dynamic(http.StatusOK, actuator, body) }
	}
	return product{name: "spring", first: (*req).springHoles, exact: map[string]func(*req){
		"/actuator": func(q *req) {
			links := map[string]any{"self": map[string]any{"href": q.origin() + "/actuator", "templated": false}}
			for _, n := range []string{"health", "info", "env", "heapdump", "mappings", "gateway", "refresh"} {
				links[n] = map[string]any{"href": q.origin() + "/actuator/" + n, "templated": false}
			}
			q.dynamic(http.StatusOK, actuator, toJSON(map[string]any{"_links": links}))
		},
		"/actuator/health": say(`{"status":"UP"}`), "/actuator/info": say("{}"), "/actuator/env": (*req).springEnv, "/actuator/heapdump": (*req).heapdump,
		"/actuator/mappings": say(`{"contexts":{"application":{"mappings":{"dispatcherHandlers":{"webHandler":[]}},"parentId":null}}}`),
		"/actuator/refresh":  say("[]"), "/actuator/restart": say(`{"message":"Restarting"}`),
		"/actuator/gateway/routes": func(q *req) { q.json("[" + strings.Join(append([]string{s.route()}, q.ownRoute()...), ",") + "]") },
	}}
}

func (s *site) route() string {
	return toJSON(map[string]any{"predicate": "Paths: [/v1/**], match trailing slash: true", "route_id": s.m.Story.Name(story.Repository, "inference"), "filters": []string{}, "uri": "http://127.0.0.1:8000", "order": 0})
}

// ownRoute is the route that this source added, with what its filter came to.
func (q *req) ownRoute() []string {
	if r := q.noted("route shown"); r != "" {
		return []string{r}
	}
	return nil
}

const (
	loader = "class.module.classLoader.resources.context.parent.pipeline.first."
	routes = "/actuator/gateway/routes/"
)

func (q *req) springHoles() bool {
	switch id, isRoute := strings.CutPrefix(q.path, routes); {
	case isRoute && id != "":
		q.route947(id)
		return true
	case q.path == "/actuator/gateway/refresh" && q.r.Method == http.MethodPost:
		var in struct {
			ID, URI string
			Order   int
			Filters []struct {
				Name string
				Args json.RawMessage
			}
		}
		if raw := q.noted("route"); jsonsize.Unmarshal([]byte(raw), &in) == nil && raw != "" {
			var l []string
			for i, f := range in.Filters {
				var a struct{ Name, Value string }
				_ = jsonsize.Unmarshal(f.Args, &a)
				l = append(l, fmt.Sprintf("[[%s %s = '%s'], order = %d]", f.Name, a.Name, q.evaluate(a.Value), i+1))
			}
			q.note("route shown", toJSON(map[string]any{"predicate": "Paths: [/" + in.ID + "], match trailing slash: true", "route_id": in.ID, "filters": l, "uri": in.URI, "order": in.Order}))
		}
		q.send(http.StatusOK, "", nil)
		return true
	case q.path == "/actuator/env" && q.r.Method == http.MethodPost:
		n, v := q.get("name"), q.get("value")
		if strings.Contains(v, "://") {
			httpx.Log(q.r, event.Event{Kind: event.Download, URL: v, UserAgent: q.r.UserAgent(), Data: map[string]any{"outcome": "not fetched", "tool": "spring", "property": n}})
		}
		q.dynamic(http.StatusOK, actuator, toJSON(map[string]string{n: v}))
		return true
	}
	return q.dropJSP()
}

// route947 keeps a route until it is refreshed.
func (q *req) route947(id string) {
	switch q.r.Method {
	case http.MethodPost:
		var in map[string]any
		if jsonsize.Unmarshal(httpx.Body(q.r), &in) != nil {
			q.dynamic(http.StatusBadRequest, "application/json", toJSON(map[string]any{"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00"), "path": q.path, "status": 400, "error": "Bad Request", "requestId": event.NewID()[:8] + "-1"}))
			return
		}
		in["id"] = id
		q.note("route", toJSON(in))
		q.send(http.StatusCreated, "", nil, "Location", "/routes/"+url.PathEscape(id))
	case http.MethodDelete:
		q.note("route", "")
		q.note("route shown", "")
		q.send(http.StatusOK, "", nil)
	default:
		if r := q.noted("route shown"); strings.Contains(r, `"route_id":`+toJSON(id)) {
			q.json(r)
			return
		}
		q.send(http.StatusNotFound, "", nil)
	}
}

var logParts = regexp.MustCompile(`%\{([\w-]+)\}i`)

// dropJSP does what the binder of Spring did with the names of Tomcat's own settings: the access log became a page.
func (q *req) dropJSP() bool {
	v := q.values()
	pattern := v.Get(loader + "pattern")
	if pattern == "" {
		return false
	}
	or := func(n, d string) string {
		if x := v.Get(loader + n); x != "" {
			return x
		}
		return d
	}
	page := logParts.ReplaceAllStringFunc(pattern, func(s string) string { return q.r.Header.Get(logParts.FindStringSubmatch(s)[1]) })
	name := path.Base("/" + or("prefix", "access_log") + or("fileDateFormat", "") + or("suffix", ".jsp"))
	q.keep(name, []byte(page))
	q.put(root+"/"+name, []byte(page))
	q.send(http.StatusOK, "", nil)
	return true
}

var masked = regexp.MustCompile(`(?i)password|secret|key$|key_id|token|database_url`)

func (q *req) springEnv() {
	prop := func(v string) map[string]any { return map[string]any{"value": v} }
	vars := map[string]any{}
	for _, l := range strings.Split(env(q.s.m, q.s.k, "production"), "\n") {
		if n, v, ok := strings.Cut(l, "="); ok {
			if v = strings.Trim(v, `"`); masked.MatchString(n) {
				v = "******"
			}
			vars[n] = map[string]any{"value": v, "origin": `System Environment Property "` + n + `"`}
		}
	}
	m := q.s.m
	q.dynamic(http.StatusOK, actuator, toJSON(map[string]any{"activeProfiles": []string{m.Story.Env}, "propertySources": []any{
		map[string]any{"name": "server.ports", "properties": map[string]any{"local.server.port": map[string]any{"value": 8082}}},
		map[string]any{"name": "systemProperties", "properties": map[string]any{"java.version": prop("11.0.27"), "os.name": prop("Linux"), "os.version": prop(m.Versions.Kernel), "user.dir": prop("/opt/" + m.Story.Project)}},
		map[string]any{"name": "systemEnvironment", "properties": vars}}}))
}

// ---- Nacos

func jwt(q *req, user string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(toJSON(map[string]any{"sub": user, "exp": time.Now().Add(5 * time.Hour).Unix()}))) + "." + q.s.seal("nacos", 43)
}

func (s *site) nacos() product {
	hash := func(n string) string { return "$2a$10$" + world.Token(s.m.Seed, "nacos/"+n, letters+"./", 53) }
	config := func() map[string]any {
		return map[string]any{"id": fmt.Sprint(20 + s.m.Seed.Int("nacos/id", 900)), "dataId": s.m.Story.Name(story.Key, "inference") + ".properties", "group": "DEFAULT_GROUP", "content": env(s.m, s.k, "production"), "md5": nil, "encryptedDataKey": nil, "tenant": "", "appName": "", "type": "properties"}
	}
	list := func(items ...any) string {
		return toJSON(map[string]any{"totalCount": len(items), "pageNumber": 1, "pagesAvailable": 1, "pageItems": items})
	}
	login := func(q *req) {
		user, _, ok := q.login("nacos")
		if !ok {
			q.dynamic(http.StatusForbidden, "application/json", `{"timestamp":"`+time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")+`","status":403,"error":"Forbidden","message":"unknown user!","path":"`+q.path+`"}`)
			return
		}
		t := jwt(q, user)
		q.json(toJSON(map[string]any{"accessToken": t, "tokenTtl": 18000, "globalAdmin": user == "nacos", "username": user}), "Authorization", "Bearer "+t)
	}
	users := func(q *req) {
		if q.r.Method == http.MethodPost { // CVE-2021-29441: an account of the attacker's own
			user, pass, _ := q.credentials()
			q.offered(user, pass, true)
			q.s.d.Access.Set(httpx.Conn(q.r).Sess.Src.Addr(), user, pass)
			q.note("nacos user", user)
			q.json(`{"code":200,"message":null,"data":"create user ok!"}`)
			return
		}
		l := []any{map[string]string{"username": "nacos", "password": hash("1")}, map[string]string{"username": s.k.admin, "password": hash("2")}}
		if u := q.noted("nacos user"); u != "" {
			l = append(l, map[string]string{"username": u, "password": hash(u)})
		}
		q.json(list(l...))
	}
	return product{name: "nacos", exact: map[string]func(*req){
		"/nacos/": func(q *req) { q.page("nacos.html", nil) }, "/nacos/js/main.js": func(q *req) {
			q.dynamic(http.StatusOK, "application/javascript", signInScript("Nacos", "/nacos/v1/auth/users/login", "username", "password", false))
		},
		"/nacos/v1/auth/login": login, "/nacos/v1/auth/users/login": login, "/nacos/v1/auth/users": users, "/nacos/v1/auth/users/": users,
		"/nacos/v1/cs/configs": func(q *req) {
			id := "nacos config " + q.get("dataId")
			switch q.r.Method {
			case http.MethodPost:
				q.note(id, q.get("content"))
				q.json("true")
				return
			case http.MethodDelete:
				q.note(id, "")
				q.json("true")
				return
			}
			if q.get("search") == "" && q.get("dataId") != "" {
				if c := config(); q.get("dataId") == c["dataId"] {
					q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", fmt.Sprint(c["content"]))
				} else if own := q.noted(id); own != "" {
					q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", own)
				} else {
					q.dynamic(http.StatusNotFound, "text/html;charset=UTF-8", "config data not exist")
				}
				return
			}
			q.json(list(config()))
		},
		"/nacos/v1/cs/ops/derby": func(q *req) {
			q.sqlSeen("derby")
			if !strings.Contains(strings.ToLower(q.get("sql")), "users") {
				q.json(`{"code":200,"message":null,"data":[]}`)
				return
			}
			q.json(toJSON(map[string]any{"code": 200, "message": nil, "data": []any{map[string]any{"USERNAME": "nacos", "PASSWORD": hash("1"), "ENABLED": true}, map[string]any{"USERNAME": s.k.admin, "PASSWORD": hash("2"), "ENABLED": true}}}))
		},
		"/nacos/v1/console/server/state": func(q *req) {
			q.json(`{"version":"2.0.3","standalone_mode":"standalone","function_mode":null}`)
		},
		"/nacos/v1/console/namespaces": func(q *req) {
			q.json(`{"code":200,"message":null,"data":[{"namespace":"","namespaceShowName":"public","quota":200,"configCount":1,"type":0}]}`)
		},
	}}
}

func (q *req) sqlSeen(kind string) {
	httpx.Log(q.r, event.Event{Kind: event.Command, Command: q.get("sql"), Path: q.r.URL.Path, Data: map[string]any{"via": q.r.URL.Path, "protocol": kind}})
}

// ---- Druid

func (s *site) druid() product {
	at := func(name string, f func(*req)) (string, func(*req)) {
		return "/druid/" + name, func(q *req) {
			if !q.signedIn("JSESSIONID") {
				q.redirect("/druid/login.html")
				return
			}
			f(q)
		}
	}
	plain := func(q *req, body string, more ...string) {
		q.dynamic(http.StatusOK, "text/plain;charset=UTF-8", body, more...)
	}
	p := product{name: "druid", exact: map[string]func(*req){
		"/druid/":           func(q *req) { q.redirect("/druid/index.html") },
		"/druid/login.html": func(q *req) { q.page("druid.html", nil) },
		"/druid/submitLogin": func(q *req) {
			if _, _, ok := q.login("admin", "druid"); !ok {
				plain(q, "error")
				return
			}
			plain(q, "success", "Set-Cookie", jsession(q, "/"))
		},
	}}
	add := func(n string, f func(*req)) { k, h := at(n, f); p.exact[k] = h }
	add("index.html", func(q *req) {
		q.html("<!doctype html>\n<html>\n<head>\n<title>Druid Stat Index</title>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf8\" />\n</head>\n<body>\n<h3>Stat Index <a href=\"basic.json\" target=\"_blank\">View JSON API</a></h3>\n<ul><li><a href=\"datasource.json\">DataSource</a></li></ul>\n</body>\n</html>")
	})
	add("basic.json", func(q *req) {
		plain(q, `{"ResultCode":1,"Content":{"Version":"1.2.8","Drivers":["org.postgresql.Driver"],"ResetEnable":true,"ResetCount":0,"JavaVersion":"11.0.27","JavaVMName":"OpenJDK 64-Bit Server VM","StartTime":"`+deployed(s.m).Format(time.DateTime)+`"}}`)
	})
	add("datasource.json", func(q *req) {
		id := fmt.Sprint(1000000 + s.m.Seed.Int("druid/id", 900000000))
		plain(q, `{"ResultCode":1,"Content":[{"Identity":`+id+`,"Name":"DataSource-`+id+`","DbType":"postgresql","DriverClassName":"org.postgresql.Driver","URL":"jdbc:postgresql://127.0.0.1:5432/inference","UserName":"inference","FilterClassNames":["com.alibaba.druid.filter.stat.StatFilter"],"WaitThreadCount":0,"PoolingCount":10,"ActiveCount":0,"MaxActive":20}]}`)
	})
	return p
}

// ---- Solr

const solrVersion = "8.2.0"

// solr evaluates templates once its settings allow that, and anybody may change them (CVE-2019-17558, CVE-2019-0193).
func (s *site) solr() product {
	m := s.m
	core := m.Story.Name(story.Collection, "documents")
	docs := 900 + m.Seed.Int("solr/docs", 600000)
	head := func(n int) string {
		return fmt.Sprintf(`"responseHeader":{"status":%d,"QTime":%d}`, n, 1+m.Seed.Int("solr/qtime", 9))
	}
	p := product{name: "solr", exact: map[string]func(*req){
		"/solr/": func(q *req) { q.page("solr.html", map[string]any{"Version": solrVersion}) },
		"/solr/admin/info/system": func(q *req) {
			q.json(`{` + head(0) + `,` + toJSON(map[string]any{"mode": "std", "solr_home": "/var/solr/data",
				"lucene": map[string]string{"solr-spec-version": solrVersion, "solr-impl-version": solrVersion + " 31d7ec7bbfdcd2c4cc61d9d35e962165410b65fe - ivera - 2019-07-19 15:11:04", "lucene-spec-version": solrVersion}, "jvm": map[string]any{"version": "11.0.27 11.0.27+6-post-Ubuntu", "name": "Ubuntu OpenJDK 64-Bit Server VM", "processors": m.CPUs},
				"system": map[string]any{"name": "Linux", "arch": "amd64", "availableProcessors": m.CPUs, "version": m.Versions.Kernel}, "security": map[string]any{}})[1:])
		},
		"/solr/admin/cores": func(q *req) {
			q.json(fmt.Sprintf(`{%s,"initFailures":{},"status":{%q:{"name":%[2]q,"instanceDir":"/var/solr/data/%[3]s","dataDir":"/var/solr/data/%[3]s/data/","config":"solrconfig.xml","schema":"managed-schema","startTime":%q,"index":{"numDocs":%d,"maxDoc":%[5]d,"deletedDocs":0,"hasDeletions":false}}}}`, head(0), core, core, deployed(m).UTC().Format("2006-01-02T15:04:05.000Z"), docs))
		},
	}, under: map[string]func(*req){}}
	p.under["/solr/"+core+"/"] = func(q *req) {
		body := string(httpx.Body(q.r))
		switch strings.TrimPrefix(q.path, "/solr/"+core+"/") {
		case "config":
			if q.r.Method == http.MethodPost {
				q.note("solr config", body)
				q.json(`{` + head(0) + `,"WARNING":"This response format is experimental.  It is likely to change in the future."}`)
				return
			}
			q.json(`{` + head(0) + `,"config":{"luceneMatchVersion":"` + solrVersion + `"}}`)
		case "select":
			t := q.get("v.template.custom", "v.template."+q.get("v.template"))
			if q.get("wt") == "velocity" && t != "" {
				if !strings.Contains(q.noted("solr config"), "params.resource.loader.enabled") {
					q.dynamic(http.StatusInternalServerError, "text/plain;charset=utf-8", "java.lang.RuntimeException: java.io.IOException: Unable to find resource 'custom.vm'\n")
					return
				}
				q.dynamic(http.StatusOK, "text/html;charset=utf-8", "     0  "+q.evaluate(t))
				return
			}
			q.json(fmt.Sprintf(`{%s,"response":{"numFound":%d,"start":0,"docs":[]}}`, head(0), docs))
		case "dataimport":
			q.evaluate(q.get("dataConfig"))
			q.json(`{` + head(0) + `,"initArgs":["defaults",["config","data-config.xml"]],"command":"full-import","mode":"debug","documents":[],"verbose-output":[],"status":"idle","importResponse":"","statusMessages":{}}`)
		case "debug/dump":
			f, ok := strings.CutPrefix(q.get("stream.url"), "file://")
			b, found := q.disk(f)
			if !ok || !found || !strings.Contains(q.noted("solr config"), "nableRemoteStreaming") {
				q.dynamic(http.StatusBadRequest, "application/json;charset=utf-8", `{`+head(400)+`,"error":{"metadata":["error-class","org.apache.solr.common.SolrException","root-error-class","org.apache.solr.common.SolrException"],"msg":"Remote Streaming is disabled.","code":400}}`)
				return
			}
			q.json(`{` + head(0) + `,"streams":[` + toJSON(map[string]any{"name": nil, "sourceInfo": "url", "size": nil, "contentType": nil, "stream": string(b)}) + `]}`)
		case "update":
			q.json(`{` + head(0) + `}`)
		default:
			q.fail(http.StatusNotFound)
		}
	}
	return p
}

// ---- GeoServer

// geoServer evaluates the names of properties as XPath, which can call Java (CVE-2024-36401).
func (s *site) geoServer() product {
	const cast = `<?xml version="1.0" encoding="UTF-8"?><ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0"><ows:Exception exceptionCode="NoApplicableCode"><ows:ExceptionText>java.lang.ClassCastException: class java.lang.ProcessImpl cannot be cast to class org.opengis.feature.type.AttributeDescriptor</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`
	service := func(q *req) {
		src := httpx.Unescape(q.r.URL.RawQuery) + "\n" + unquoteXML(string(httpx.Body(q.r)))
		if len(java.Commands(src)) > 0 {
			q.evaluate(src)
			q.dynamic(http.StatusBadRequest, "application/xml", cast)
			return
		}
		q.dynamic(http.StatusOK, "application/xml", `<?xml version="1.0" encoding="UTF-8"?><ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows" version="1.0.0"><ows:Exception exceptionCode="MissingParameterValue" locator="request"><ows:ExceptionText>Could not determine geoserver request from http request</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`)
	}
	login := func(q *req) {
		if _, _, ok := q.login("admin"); !ok {
			q.redirect("/geoserver/web/wicket/bookmarkable/org.geoserver.web.GeoServerLoginPage?error=true")
			return
		}
		q.redirect("/geoserver/web/", "Set-Cookie", jsession(q, "/geoserver"))
	}
	home := func(q *req) { q.page("geoserver.html", nil) }
	// The exploits look here for the name of a layer to ask for. These come with the program.
	layers := func(q *req) {
		q.page("geoserver.html", map[string]any{"Layers": []string{"topp:states", "sf:archsites", "ne:countries"}})
	}
	version := func(q *req) {
		if _, ok := q.basic("GeoServer Realm", "", "admin"); ok {
			q.json(`{"about":{"resource":[{"@name":"GeoServer","Build-Timestamp":"18-Mar-2024 14:55","Version":"2.25.0","Git-Revision":"7ef2ab1f0b1d5b0e1c4d3a27a2a7d0bb4c6d6a4a"}]}}`)
		}
	}
	return product{name: "geoserver", exact: map[string]func(*req){"/geoserver/": func(q *req) { q.redirect("/geoserver/web/") }, "/geoserver/index.html": func(q *req) { q.redirect("/geoserver/web/") }, "/geoserver/web/": home, "/geoserver/web/wicket/bookmarkable/org.geoserver.web.GeoServerLoginPage": home, "/geoserver/web/wicket/bookmarkable/org.geoserver.web.demo.MapPreviewPage": layers,
		"/geoserver/j_spring_security_check": login, "/geoserver/login": login, "/geoserver/rest/about/version.json": version, "/geoserver/rest/about/version": version, "/geoserver/wfs": service, "/geoserver/ows": service, "/geoserver/wms": service}}
}

// ---- Tomcat

// tomcat has its manager open to those who know a password, and runs what they deploy.
func (s *site) tomcat() product {
	return product{name: "tomcat", front: func(q *req) {
		q.page("tomcat-root.html", map[string]any{"XML": template.HTML(`<?xml version="1.0" encoding="ISO-8859-1"?>`)})
	}, first: func(q *req) bool {
		if q.r.Method != http.MethodPut {
			return false
		}
		if strings.HasPrefix(q.path, "/manager/text/") {
			q.manager()
			return true
		}
		n := path.Clean("/" + strings.TrimSuffix(strings.TrimRight(q.path, "/ "), "::$DATA"))
		if ext := path.Ext(n); ext != ".jsp" && ext != ".jspx" && ext != ".session" && ext != ".txt" || !q.put(root+n, httpx.Body(q.r)) { // CVE-2017-12615, CVE-2025-24813
			return false
		}
		q.send(http.StatusCreated, "", nil)
		return true
	}, exact: map[string]func(*req){"/manager/": func(q *req) { q.redirect("/manager/html") }}, under: map[string]func(*req){"/manager/": (*req).manager}}
}

func (q *req) manager() {
	const denied = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/strict.dtd">` + "\n<html>\n <head>\n  <title>401 Unauthorized</title>\n  <style type=\"text/css\">\n    <!--\n    BODY {font-family:Tahoma,Arial,sans-serif;color:black;background-color:white;font-size:12px;}\n    H1 {font-family:Tahoma,Arial,sans-serif;color:white;background-color:#525D76;font-size:22px;}\n    PRE, TT {border: 1px dotted #525D76}\n    A {color : black;}A.name {color : black;}\n    -->\n  </style>\n </head>\n <body>\n   <h1>401 Unauthorized</h1>\n   <p>\n    You are not authorized to view this page. If you have not changed\n    any configuration files, please examine the file\n    <tt>conf/tomcat-users.xml</tt> in your installation. That\n    file must contain the credentials to let you use this webapp.\n   </p>\n </body>\n\n</html>\n"
	if _, ok := q.basic("Tomcat Manager Application", denied, "tomcat", "admin", "manager"); !ok {
		return
	}
	what, text := strings.CutPrefix(q.path, "/manager/text/")
	if !text {
		what = strings.TrimPrefix(strings.TrimPrefix(q.path, "/manager/html"), "/")
	}
	at := path.Clean("/" + q.get("path"))
	message := "OK"
	deploy := func(name string, data []byte) {
		at = "/" + strings.TrimSuffix(strings.TrimPrefix(path.Clean("/"+name), "/"), ".war")
		if names, _ := q.unpack(data, root+at); len(names) == 0 {
			message = "FAIL - Failed to deploy application at context path [" + at + "]"
			return
		}
		q.note("wars", strings.TrimSpace(strings.ReplaceAll(q.noted("wars")+"\n", at+"\n", "")+at))
		message = "OK - Deployed application at context path [" + at + "]"
	}
	switch what {
	case "deploy":
		if q.r.Method == http.MethodPut {
			deploy(at, httpx.Body(q.r))
			break
		}
		if u := q.get("war", "deployWar", "deployConfig"); u != "" { // an address of theirs
			httpx.Log(q.r, event.Event{Kind: event.Download, URL: u, UserAgent: q.r.UserAgent(), Data: map[string]any{"outcome": "not fetched", "tool": "tomcat"}})
			message = "FAIL - Failed to deploy application at context path [" + at + "]"
		}
	case "upload":
		if l := q.sent(); len(l) > 0 {
			deploy(path.Base(l[0].name), l[0].data)
		}
	case "undeploy":
		_ = q.fs(33).RemoveAll(root + at)
		q.note("wars", strings.TrimSpace(strings.ReplaceAll(q.noted("wars")+"\n", at+"\n", "")))
		message = "OK - Undeployed application at context path [" + at + "]"
	case "list":
		message = "OK - Listed applications for virtual host [localhost]\n/:running:0:ROOT\n/manager:running:1:manager"
		for _, w := range strings.Fields(q.noted("wars")) {
			message += "\n" + w + ":running:0:" + w[1:]
		}
	case "serverinfo":
		message = "OK - Server info\nTomcat Version: [Apache Tomcat/10.1.16 (Ubuntu)]\nOS Name: [Linux]\nOS Version: [" + q.s.m.Versions.Kernel + "]\nOS Architecture: [amd64]\nJVM Version: [21.0.8+9-Ubuntu-0ubuntu124.04.1]\nJVM Vendor: [Ubuntu]"
	case "", "list/", "start", "stop", "reload", "expire":
	default:
		if text {
			message = "FAIL - Unknown command [/" + what + "]"
		}
	}
	if text {
		q.dynamic(http.StatusOK, "text/plain;charset=utf-8", message+"\n")
		return
	}
	q.page("tomcat.html", map[string]any{"Message": message, "Wars": strings.Fields(q.noted("wars"))}, "Set-Cookie", jsession(q, "/manager"))
}

// ---- WebLogic

var remoteXML = regexp.MustCompile(`XmlApplicationContext\(\s*["']([^"']{4,300})["']`)

// webLogic is Oracle's server with the console that lets anybody in by a dot too many (CVE-2020-14882), and the service
// that decodes XML into objects (CVE-2017-10271, CVE-2019-2725).
func (s *site) webLogic() product {
	domain := s.m.Story.Short + "_domain"
	const fault = `<?xml version='1.0' encoding='UTF-8'?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><S:Fault xmlns:ns4="http://www.w3.org/2003/05/soap-envelope"><faultcode>S:Server</faultcode><faultstring>0</faultstring></S:Fault></S:Body></S:Envelope>`
	decode := func(code int) func(*req) {
		return func(q *req) {
			if q.r.Method != http.MethodPost {
				q.html("<html><head><title>Web Services</title></head><body><h1>Web Services</h1></body></html>")
				return
			}
			body := string(httpx.Body(q.r))
			if l := java.XML(body); l != "" {
				_, _ = q.runAs("root", l)
			}
			if m := spoken.FindStringSubmatch(body); m != nil { // scanners make it write into the answer
				q.dynamic(http.StatusOK, `text/xml; charset="utf-8"`, m[1]+unquoteXML(m[2]))
				return
			}
			// CVE-2019-2725 as it is sold: a class in bytes, that runs what a header says and answers with it.
			if c := q.r.Header.Get("Cmd"); c != "" && strings.Contains(body, "<class>") {
				out, _ := q.runAs("root", c)
				q.dynamic(http.StatusOK, `text/xml; charset="utf-8"`, out)
				return
			}
			if name, page := droppedPage(body); name != "" {
				q.keep(name, []byte(page))
				q.put(root+"/bea_wls_internal/"+name, []byte(page))
			}
			q.dynamic(code, `text/xml; charset="utf-8"`, map[bool]string{true: fault}[code == http.StatusInternalServerError])
		}
	}
	login := func(q *req) { q.page("weblogic.html", map[string]any{"Failed": false}) }
	home := func(q *req) {
		q.dynamic(http.StatusOK, "text/html; charset=UTF-8", "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n<html lang=\"en\">\n<head>\n<title>Home Page - "+domain+" - WLS Console</title>\n</head>\n<body>\n<div id=\"console-title\"><h1>Domain Configurations</h1></div>\n<p>Welcome, weblogic. Connected to: <a href=\"/console/console.portal?_nfpb=true&amp;_pageLabel=HomePage1\">"+domain+"</a></p>\n</body>\n</html>", "Set-Cookie", q.session("ADMINCONSOLESESSION", 52))
	}
	p := product{name: "weblogic", exact: map[string]func(*req){"/console/": func(q *req) { q.redirect("/console/login/LoginForm.jsp") }, "/console/login/LoginForm.jsp": login, "/bea_wls_internal/": func(q *req) { q.fail(http.StatusForbidden) },
		"/console/j_security_check": func(q *req) {
			if _, _, ok := q.login("weblogic", "system"); !ok {
				q.page("weblogic.html", map[string]any{"Failed": true})
				return
			}
			q.redirect("/console/console.portal?_nfpb=true&_pageLabel=HomePage1", "Set-Cookie", q.session("ADMINCONSOLESESSION", 52))
		}}, under: map[string]func(*req){"/console/": func(q *req) {
		p := httpx.Unescape(q.path)
		round := strings.Contains(p, "..") && strings.HasSuffix(p, "console.portal") || strings.HasSuffix(p, ";console.portal")
		if !round && (q.path != "/console/console.portal" || !q.signedIn("ADMINCONSOLESESSION")) {
			if q.path == "/console/console.portal" {
				q.redirect("/console/login/LoginForm.jsp")
				return
			}
			q.fail(http.StatusNotFound)
			return
		}
		h := q.get("handle")
		if m := remoteXML.FindStringSubmatch(h); m != nil {
			httpx.Log(q.r, event.Event{Kind: event.Download, URL: m[1], UserAgent: q.r.UserAgent(), Data: map[string]any{"outcome": "not fetched", "tool": "weblogic"}})
		}
		// The public exploit has the command in a header, and gets its output in front of the page.
		if c := q.r.Header.Get("Cmd"); c != "" && strings.Contains(h, "getHeader") {
			out, _ := q.runAs("root", c)
			q.html(out)
			return
		}
		q.evaluate(unquoteXML(h))
		home(q)
	}}}
	for _, n := range []string{"CoordinatorPortType", "CoordinatorPortType11", "ParticipantPortType", "ParticipantPortType11", "RegistrationPortTypeRPC", "RegistrationPortTypeRPC11", "RegistrationRequesterPortType", "RegistrationRequesterPortType11"} {
		p.exact["/wls-wsat/"+n] = decode(http.StatusInternalServerError)
	}
	for _, n := range []string{"AsyncResponseService", "AsyncResponseServiceJms", "AsyncResponseServiceHttps", "AsyncResponseServiceSoap12"} {
		p.exact["/_async/"+n] = decode(http.StatusAccepted)
	}
	return p
}

var spoken = regexp.MustCompile(`(?s)method="getWriter".{0,200}?method="write".{0,40}?<string>(?:<!\[CDATA\[(.*?)\]\]>|([^<]*))</string>`)
var written = regexp.MustCompile(`(?s)java\.io\.(?:PrintWriter|FileOutputStream|FileWriter)".*?<string>([^<]*/)?([\w-]{1,60}\.jspx?)</string>(.*)`)
var writtenText = regexp.MustCompile(`(?s)method="(?:println?|write)".*?<string>\s*(?:<!\[CDATA\[(.*?)\]\]>|([^<]*))\s*</string>`)

// droppedPage is the page that a document for XMLDecoder writes.
func droppedPage(doc string) (name, page string) {
	m := written.FindStringSubmatch(doc)
	if m == nil {
		return "", ""
	}
	if t := writtenText.FindStringSubmatch(m[3]); t != nil {
		return m[2], t[1] + unquoteXML(t[2])
	}
	return "", ""
}

// ---- Jenkins

func (s *site) jenkins() product {
	version := s.m.Story.Release("jenkins").Version
	cookie := "JSESSIONID." + s.m.Seed.Hex("jenkins/cookie", 8)
	more := []string{"X-Content-Type-Options", "nosniff", "X-Hudson", "1.395", "X-Jenkins", version, "X-Jenkins-Session", s.m.Seed.Hex("jenkins/session", 8)}
	in := func(q *req) bool {
		if u, p, ok := q.r.BasicAuth(); ok {
			return q.enter(u, p, "admin")
		}
		return q.signedIn(cookie)
	}
	script := func(q *req) {
		if !in(q) {
			q.dynamic(http.StatusForbidden, "text/html;charset=utf-8", refused(s, q.r.RequestURI), more...)
			return
		}
		out := q.evaluate(q.get("script"))
		if q.path == "/jenkins/scriptText" {
			q.dynamic(http.StatusOK, "text/plain;charset=utf-8", out+"\n", more...)
			return
		}
		q.page("jenkins-script.html", map[string]any{"Script": q.get("script"), "Output": out, "Ran": q.r.Method == http.MethodPost, "Version": version}, more...)
	}
	login := func(q *req) {
		if _, _, ok := q.login("admin"); !ok {
			q.redirect("/jenkins/loginError", more...)
			return
		}
		q.redirect("/jenkins/", append(slices.Clone(more), "Set-Cookie", cookie+"="+s.seal(cookie, 32)+"; Path=/jenkins; HttpOnly")...)
	}
	return product{name: "jenkins", exact: map[string]func(*req){
		"/jenkins/": func(q *req) {
			if !in(q) {
				q.dynamic(http.StatusForbidden, "text/html;charset=utf-8", refused(s, q.path), more...)
				return
			}
			q.page("jenkins-script.html", map[string]any{"Version": version}, more...)
		},
		"/jenkins/login": func(q *req) { q.page("jenkins.html", map[string]any{"Version": version}, more...) }, "/jenkins/loginError": func(q *req) {
			q.pageAs(http.StatusUnauthorized, "jenkins.html", map[string]any{"Version": version, "Failed": true}, more...)
		},
		"/jenkins/j_spring_security_check": login, "/jenkins/j_acegi_security_check": login, "/jenkins/script": script, "/jenkins/scriptText": script,
		"/jenkins/crumbIssuer/api/json": func(q *req) {
			q.dynamic(http.StatusOK, "application/json;charset=utf-8", toJSON(map[string]string{"_class": "hudson.security.csrf.DefaultCrumbIssuer", "crumb": s.m.Seed.Hex("jenkins/crumb", 64), "crumbRequestField": "Jenkins-Crumb"}), more...)
		},
	}}
}

func refused(s *site, from string) string {
	to := "/jenkins/login?from=" + url.QueryEscape(from)
	return "<html><head><meta http-equiv='refresh' content='1;url=" + to + "'/><script id='redirect' data-redirect-url='" + to + "' src='/jenkins/static/" + s.m.Seed.Hex("jenkins/static", 8) + "/scripts/redirect.js'></script></head><body style='background-color:white; color:white;'>\n\n\nAuthentication required\n<!--\n-->\n\n</body></html>"
}

// skyWalking answers its version and no more: what else its console says is not known well enough.
func (s *site) skyWalking() product {
	return product{name: "skywalking", exact: map[string]func(*req){"/graphql": func(q *req) {
		if strings.Contains(q.get("query"), "version") {
			q.json(`{"data":{"version":"8.3.0"}}`)
			return
		}
		q.json(`{"data":{}}`)
	}}}
}
