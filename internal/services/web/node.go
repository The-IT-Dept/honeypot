package web

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/web/js"
)

const flightVary = "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Next-Router-Segment-Prefetch"

// nextJS is what the site is made with, in a release whose server functions run what they are sent (CVE-2025-55182).
func (s *site) nextJS() product {
	p := product{name: "nextjs", exact: map[string]func(*req){}, first: func(q *req) bool {
		if q.r.Method != http.MethodPost || q.r.Header.Get("Next-Action") == "" {
			return false
		}
		q.action()
		return true
	}}
	for i, at := range s.chunks() {
		body := s.chunk(i)
		p.exact[at] = func(q *req) {
			const ctype = "application/javascript; charset=UTF-8"
			at := deployed(s.m)
			if !s.caddy {
				q.static(&file{body: body, mtime: at, ctype: ctype})
				return
			}
			q.proxied(http.StatusOK, ctype, body, "Cache-Control", "public, max-age=31536000, immutable", "Accept-Ranges", "bytes", "Last-Modified", at.UTC().Format(http.TimeFormat), "Etag", fmt.Sprintf(`W/"%x-%x"`, len(body), at.UnixMilli()))
		}
	}
	return p
}

func (s *site) chunk(i int) []byte {
	id := 100 + s.m.Seed.Int(fmt.Sprint("next/chunk/", i), 9000)
	return []byte(fmt.Sprintf(`"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[%d],{},function(e){e.O(0,[%d],function(){return e(e.s=%d)}),_N_E=e.O()}]);`, id, id+31, id+77))
}

func (s *site) chunks() []string {
	return []string{"/_next/static/chunks/webpack-" + s.m.Seed.Hex("next/webpack", 16) + ".js", "/_next/static/chunks/main-app-" + s.m.Seed.Hex("next/main", 16) + ".js"}
}

// action answers a call of a server function. The public exploit has its script in the field from which React makes a
// function, and reads what it prints from the digest of the error that it throws.
func (q *req) action() {
	src, broken := q.flight().script()
	if src == "" && !broken {
		q.dynamic(http.StatusNotFound, "text/plain", "Server action not found.", "X-Nextjs-Action-Not-Found", "1")
		return
	}
	q.known("react2shell")
	if src == "" {
		q.actionFailed("Cannot read properties of undefined")
		return
	}
	vars := map[string]string{"NODE_ENV": "production", "PWD": root, "PORT": appPort(q.s.m), "HOSTNAME": q.s.m.Hostname, "HOME": "/var/www", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	for _, l := range strings.Split(env(q.s.m, q.s.k, "production"), "\n") {
		if n, v, ok := strings.Cut(l, "="); ok {
			vars[n] = strings.Trim(v, `"`)
		}
	}
	before := q.runs
	_, thrown, why := js.Run(q.r.Context(), js.Env{Run: func(l string) (string, int) { return q.runAs("www-data", l) }, Start: q.start, Read: q.disk, Write: func(p string, b []byte) bool {
		q.keep(p, b)
		return q.put(path.Clean("/"+p), b)
	}, Disk: jsDisk{q}, Dir: root, Addr: q.s.m.PrivateIP.String(), MAC: q.s.m.MAC, Vars: vars, Host: q.s.m.Hostname, PID: 7}, src)
	if q.runs == before { // what it did without a command, or was not understood to do, is not lost
		e := event.Event{Kind: event.Command, Command: src, Path: q.r.URL.Path, Tags: tagged("react2shell"), Data: map[string]any{"via": q.r.URL.Path, "language": "javascript"}}
		if why != "" {
			e.Data["unread"] = why
		}
		httpx.Log(q.r, e)
	}
	if thrown != nil && thrown.Digested {
		q.actionThrew(thrown.Digest)
		return
	}
	q.actionFailed(src)
}

// actionFailed is for an error of the program's own, of which a visitor is told a number.
func (q *req) actionFailed(what string) {
	q.actionThrew(fmt.Sprint(crc32.ChecksumIEEE([]byte(what))))
}

func (q *req) actionThrew(digest string) {
	if to := strings.Split(digest, ";"); to[0] == "NEXT_REDIRECT" && len(to) >= 5 {
		q.send(http.StatusSeeOther, "text/x-component", nil, "Vary", flightVary, "x-action-redirect", header(strings.Join(to[2:len(to)-2], ";"))+";"+header(to[1]), "Cache-Control", "no-store, must-revalidate", "X-Powered-By", "Next.js")
		return
	}
	q.dynamic(http.StatusInternalServerError, "text/x-component", `0:{"a":"$@1","f":"","b":"`+q.token("next/build", 21)+"\"}\n1:E"+toJSON(map[string]string{"digest": digest})+"\n", "Vary", flightVary, "Cache-Control", "no-store, must-revalidate", "X-Powered-By", "Next.js")
}

// header makes s fit in a header: node refuses the rest, so that exploits encode it.
func header(s string) string {
	return strings.Map(func(c rune) rune {
		if c < ' ' || c > '~' {
			return -1
		}
		return c
	}, s[:min(len(s), 12000)])
}

// vite is a development server left running, of a release that hands out any file when the query is odd enough
// (CVE-2025-30208, CVE-2025-31125).
func (s *site) vite() product {
	return product{name: "vite", exact: map[string]func(*req){"/@vite/client": func(q *req) {
		q.dynamic(http.StatusOK, "text/javascript", "import \"/node_modules/vite/dist/client/env.mjs\";\n\nconsole.debug(\"[vite] connecting...\");\n", "Vary", "Origin", "Cache-Control", "no-cache")
	}}, first: func(q *req) bool {
		name, ok := strings.CutPrefix(q.path, "/@fs")
		query := q.r.URL.RawQuery
		if !ok && !viteAsk.MatchString(query) || !strings.HasPrefix(name, "/") {
			return false
		}
		fs := ok
		b, ok := q.disk(name)
		if !fs && !ok { // a path that is no file of the disk is one of the site
			return false
		}
		var body string
		switch {
		case !ok:
			q.send(http.StatusNotFound, "", nil, "Vary", "Origin")
			return true
		case strings.Contains(query, "raw??"):
			body = "export default " + toJSON(string(b))
		case strings.Contains(query, "inline") && strings.Contains(query, "init"), strings.Contains(query, ".wasm?init"):
			body = "import initWasm from \"/@id/__x00__vite/wasm-helper.js\"\nexport default opts => initWasm(opts, \"data:application/octet-stream;base64," + base64.StdEncoding.EncodeToString(b) + "\")"
		case strings.HasPrefix(name, root+"/") && !strings.HasPrefix(path.Base(name), ".env"):
			q.dynamic(http.StatusOK, typeOf(name), string(b), "Vary", "Origin", "Cache-Control", "no-cache")
			return true
		default:
			q.dynamic(http.StatusForbidden, "text/html", "\n    <body>\n      <h1>403 Restricted</h1>\n      <p>The request url &quot;"+escape(name)+"&quot; is outside of Vite serving allow list.<br/><br/>- "+root+"<br/><br/>Refer to docs https://vite.dev/config/server-options.html#server-fs-allow for configurations and more details.</p>\n      <style>\n        body {\n          padding: 1em 2em;\n        }\n      </style>\n    </body>\n  ", "Vary", "Origin")
			return true
		}
		q.dynamic(http.StatusOK, "text/javascript", body+"\n//# sourceMappingURL=data:application/json;base64,"+base64.StdEncoding.EncodeToString([]byte(`{"version":3,"names":[],"sources":["`+path.Base(name)+`"],"mappings":"AAAA"}`)), "Vary", "Origin", "Cache-Control", "no-cache")
		return true
	}}
}

// viteAsk is a query that makes a module of a file, for which Vite takes any path of the disk.
var viteAsk = regexp.MustCompile(`(?:^|[?&])(?:raw|url|inline|init)\b`)

func (s *site) graphQL() product {
	answer := func(q *req) {
		query := q.get("query")
		field := func(n, of string) map[string]any {
			return map[string]any{"name": n, "args": []any{}, "type": map[string]any{"kind": "LIST", "name": nil, "ofType": map[string]any{"kind": "OBJECT", "name": of}}}
		}
		switch {
		case query == "":
			q.dynamic(http.StatusBadRequest, "application/json", `{"errors":[{"message":"Must provide query string."}]}`)
		case strings.Contains(query, "__schema"):
			q.json(toJSON(map[string]any{"data": map[string]any{"__schema": map[string]any{"queryType": map[string]string{"name": "Query"}, "mutationType": map[string]string{"name": "Mutation"}, "types": []any{
				map[string]any{"kind": "OBJECT", "name": "Query", "fields": []any{field("nodes", "Node"), field("jobs", "Job"), field("users", "User"), field("apiKeys", "ApiKey")}},
				map[string]any{"kind": "OBJECT", "name": "User", "fields": []any{map[string]any{"name": "username"}, map[string]any{"name": "role"}, map[string]any{"name": "passwordHash"}}}}}}}))
		case strings.Contains(query, "__typename") && len(query) < 40:
			q.json(`{"data":{"__typename":"Query"}}`)
		default:
			q.json(`{"errors":[{"message":"Not authenticated","extensions":{"code":"UNAUTHENTICATED"}}],"data":null}`)
		}
	}
	p := product{name: "graphql", exact: map[string]func(*req){}}
	for _, at := range s.choose("graphql", 1, "/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql") {
		p.exact[at] = answer
	}
	return p
}
