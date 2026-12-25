package web

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/web/js"
	"github.com/the-it-dept/honeypot/internal/world"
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
	thrown := q.javascript(src, "production", "react2shell")
	if thrown != nil && thrown.Digested {
		q.actionThrew(thrown.Digest)
		return
	}
	q.actionFailed(src)
}

// javascript runs a script in the site's own program, of which it is told what the program would throw.
func (q *req) javascript(src, mode, hole string) *js.Thrown {
	vars := map[string]string{"NODE_ENV": mode, "PWD": root, "PORT": appPort(q.s.m), "HOSTNAME": q.s.m.Hostname, "HOME": "/var/www", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	for _, l := range strings.Split(env(q.s.m, q.s.k, "production"), "\n") {
		if n, v, ok := strings.Cut(l, "="); ok {
			vars[n] = strings.Trim(v, `"`)
		}
	}
	q.vars = vars // which the commands that it starts have from it
	before := q.runs
	_, thrown, why := js.Run(q.r.Context(), js.Env{Run: func(l string) (string, int) { return q.runAs("www-data", l) }, Within: func(l string, wait time.Duration, most int) (string, int, string) {
		const longest = 20 * time.Second
		out, status, why := q.shell("www-data", l, min(wait, longest), most, false)
		if why == "ETIMEDOUT" && wait > longest { // it was not the script that had enough
			why = ""
		}
		return out, status, why
	}, Start: q.start, Read: q.disk, Write: func(p string, b []byte) bool {
		q.keep(p, b)
		return q.put(path.Clean("/"+p), b)
	}, Disk: jsDisk{q}, Dir: root, Addr: q.s.m.PrivateIP.String(), MAC: q.s.m.MAC, Vars: vars, Host: q.s.m.Hostname, PID: q.s.nodePID(), Node: js.Ubuntu}, src)
	if q.runs == before { // what it did without a command, or was not understood to do, is not lost
		e := event.Event{Kind: event.Command, Command: src, Path: q.r.URL.Path, Tags: tagged(hole), Data: map[string]any{"via": q.r.URL.Path, "language": "javascript"}}
		if why != "" {
			e.Data["unread"] = why
		}
		httpx.Log(q.r, e)
	}
	return thrown
}

// nodePID is the number that the site's program has among those that run on the machine.
func (s *site) nodePID() int {
	for _, p := range world.Processes(s.m, time.Now()) {
		if strings.HasPrefix(p.Args, "next-server") || strings.HasPrefix(p.Args, "/usr/bin/node "+root+"/") {
			return p.PID
		}
	}
	return 1000 + s.m.Seed.Int("web/node/pid", 30000) // where nobody has said what listens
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
	}, s[:min(len(s), 1<<20)])
}

// vite is a development server left running, of a release that hands out any file when the query is odd enough
// (CVE-2025-30208, CVE-2025-31125), and puts a module's name into a script as it came (CVE-2026-140097).
func (s *site) vite() product {
	return product{name: "vite", exact: map[string]func(*req){"/@vite/client": func(q *req) {
		q.dynamic(http.StatusOK, "text/javascript", "import \"/node_modules/vite/dist/client/env.mjs\";\n\nconsole.debug(\"[vite] connecting...\");\nconst listeners = {};\nfunction notifyListeners(event, data) {\n  (listeners[event] || []).forEach((cb) => cb(data));\n}\nconst socketHost = `${location.hostname}:${location.port}/`;\nconst socket = new WebSocket(`${location.protocol === \"https:\" ? \"wss\" : \"ws\"}://${socketHost}`, \"vite-hmr\");\nsocket.addEventListener(\"open\", () => notifyListeners(\"vite:ws:connect\", { webSocket: socket }), { once: true });\n", "Vary", "Origin", "Cache-Control", "no-cache")
	}}, first: func(q *req) bool {
		if q.external() {
			return true
		}
		name, ok := strings.CutPrefix(q.path, "/@fs")
		query := q.r.URL.RawQuery
		if !ok && !viteAsk.MatchString(query) || !strings.HasPrefix(name, "/") {
			return false
		}
		fs := ok
		b, ok := q.disk(name)
		if fs && ok && query == "" && slices.Contains(strings.Split(q.noted(viteKnows), "\n"), path.Clean(name)) {
			q.dynamic(http.StatusOK, typeOf(name), string(b), "Vary", "Origin", "Cache-Control", "no-cache")
			return true
		}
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

// viteKnows are the files that a module spoke of, which Vite hands out from then on.
const viteKnows = "vite/graph"

var (
	viteImport = regexp.MustCompile("(?:\\bimport|\\bfrom)\\s*\\(?\\s*(?:\"(/[^\"\\n]+)\"|'(/[^'\\n]+)'|`(/[^`\\n]+)`)")
	viteEval   = regexp.MustCompile(`\bnew\s+(?:Shared)?Worker\s*\(|\bimport\.meta\.glob\s*\(`)
)

// external is a module that stands for one of node's own, with its name in it as it was asked for. What is written behind
// a quote in that name becomes part of the program: files that it imports are known from then on, and the options of a
// worker are worked out on the server.
func (q *req) external() bool {
	name, ok := strings.CutPrefix(q.r.URL.Path, "/@id/__vite-browser-external:")
	if !ok {
		return false
	}
	if _, more, broken := strings.Cut(name, "`"); broken {
		q.known("vite-external")
		known := strings.Fields(q.noted(viteKnows))
		for _, m := range viteImport.FindAllStringSubmatch(more, 20) {
			if at := path.Clean(m[1] + m[2] + m[3]); !slices.Contains(known, strings.TrimPrefix(at, "/@fs")) && len(known) < 50 {
				known = append(known, strings.TrimPrefix(at, "/@fs"))
			}
		}
		q.note(viteKnows, strings.Join(known, "\n"))
		for _, m := range viteEval.FindAllStringIndex(more, 4) {
			if src := options(more[m[1]:]); src != "" {
				q.javascript("return ("+src+")", "development", "vite-external")
			}
		}
	}
	q.dynamic(http.StatusOK, "text/javascript", "throw new Error(`Module \""+name+"\" has been externalized for browser compatibility. Cannot access it in client code. See https://vite.dev/guide/troubleshooting.html#module-externalized-for-browser-compatibility for more details.`)", "Vary", "Origin", "Cache-Control", "no-cache")
	return true
}

// options is the second argument of a call whose first begins s.
func options(s string) string {
	depth, from, quote := 0, 0, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case strings.IndexByte("([{", c) >= 0:
			depth++
		case strings.IndexByte(")]}", c) >= 0:
			if depth--; depth < 0 {
				if from == 0 {
					return ""
				}
				return strings.TrimSpace(s[from:i])
			}
		case c == ',' && depth == 0 && from == 0:
			from = i + 1
		}
	}
	return ""
}

// viteAsk is a query that makes a module of a file, for which Vite takes any path of the disk.
var viteAsk = regexp.MustCompile(`(?:^|[?&])(?:raw|url|inline|init)\b`)
