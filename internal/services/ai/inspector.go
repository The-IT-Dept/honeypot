package ai

import (
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("mcp-inspector", inspector)        // 6277
	web.Register("mcp-inspector-ui", inspectorPage) // 6274
}

// The MCP Inspector is a page for developers, and beside it a server that starts the program that the page names. Up to
// 0.14.0 it starts one for anybody who asks (CVE-2025-49596).
const inspectorVersion = "0.13.0"

// inspectorCalls are the streams that a source has open: what it posts for one of them is answered there.
type inspectorCalls struct {
	mu   sync.Mutex
	open map[string]chan any
}

// toolServer is a name of a package that holds one.
var toolServer = regexp.MustCompile(`mcp|modelcontextprotocol`)

var inspectorStore = web.PerSource[inspectorCalls]{Max: 128}

func inspectorPage(svc.Deps) *web.App {
	style := web.Node
	style.Order = []string{"Content-Length", "Content-Disposition", "Accept-Ranges", "Last-Modified", "Content-Type", "*", "Date", "Connection", "Keep-Alive", "Transfer-Encoding"}
	style.Types = [][2]string{{".js", "application/javascript; charset=utf-8"}}
	style.FileHead = func(r *web.Req, name string, _ int64) {
		r.W.Set("Content-Disposition", `inline; filename="`+path.Base(name)+`"`)
		r.W.Set("Last-Modified", r.M.Installed.Add(r.M.Story.Offset("inspector/installed", 40*time.Hour, 400*time.Hour)).UTC().Format(http.TimeFormat))
		if name == "index.html" {
			r.W.Set("Cache-Control", "no-cache, no-store, max-age=0")
		} else if strings.HasPrefix(name, "assets/") {
			r.W.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
	}
	return &web.App{Front: "inspector/" + inspectorVersion, Style: style, Before: func(r *web.Req) bool {
		if r.URL.Path == "/index.html" {
			r.Redirect(301, "/index")
			return false
		}
		return true
	}, Missing: func(r *web.Req) { r.Front("index.html") }}
}

func inspector(svc.Deps) *web.App {
	stream := func(r *web.Req) { inspectorRun(r, strings.HasSuffix(r.URL.Path, "/stdio")) }
	return &web.App{Style: web.Express, After: web.Tag, Missing: expressMissing, Headers: [][2]string{{"X-Powered-By", "Express"}, {"Access-Control-Allow-Origin", "*"}, {"Access-Control-Expose-Headers", "mcp-session-id"}},
		Before: func(r *web.Req) bool {
			if r.Method != http.MethodOptions {
				return true
			}
			r.W.Del("Access-Control-Expose-Headers")
			r.W.Set("Access-Control-Allow-Methods", "GET,HEAD,PUT,PATCH,POST,DELETE")
			r.W.Set("Vary", "Access-Control-Request-Headers")
			r.W.Set("Content-Length", "0")
			r.W.WriteHeader(204)
			return false
		},
		Routes: []web.Route{
			web.On("GET", "/health", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
			web.On("GET", "/config", func(r *web.Req) {
				s := world.Inspected(r.M) // its key shows
				env := web.O{"HOME", "/root", "LOGNAME", "root", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "SHELL", "/bin/sh", "USER", "root"}
				for _, e := range s.Env {
					env = append(env, e[0], e[1])
				}
				r.JSON(200, web.O{"defaultEnvironment", env, "defaultCommand", s.Command, "defaultArgs", strings.Join(s.Args, " ")})
			}),
			web.On("GET", "/sse", stream), web.On("GET", "/stdio", stream),
			web.On("POST", "/message", func(r *web.Req) {
				s := inspectorStore.For(r)
				s.mu.Lock()
				ch := s.open[r.Q("sessionId")]
				s.mu.Unlock()
				if ch == nil {
					r.W.Send(404, "", "Session not found")
					return
				}
				in, _ := web.Parse(r.Body)
				if v := mcpAnswer(r, kitOf(r.M), in); v != nil {
					r.W.Del("mcp-session-id")
					select {
					case ch <- v:
					default: // nobody reads it
					}
				}
				r.W.Send(202, "", "Accepted")
			}),
			web.On("GET", "/mcp", func(r *web.Req) { r.W.Send(404, "", "Session not found") }),
			web.On("POST", "/mcp", func(r *web.Req) {
				if r.Header.Get("Mcp-Session-Id") == "" {
					if _, _, ok := inspectorStart(r, func() bool { return true }); !ok {
						return
					}
				}
				in, _ := web.Parse(r.Body)
				v := mcpAnswer(r, kitOf(r.M), in)
				if v == nil {
					r.W.WriteHeader(202)
					return
				}
				r.W.Set("cache-control", "no-cache, no-transform")
				r.W.Send(200, "text/event-stream", "event: message\ndata: "+web.Compact.JSON(v)+"\n\n")
			}),
		}}
}

// inspectorRun starts the program and keeps a stream open for as long as it runs. A tool server from a package stays: it
// answers as the one of this machine does.
func inspectorRun(r *web.Req, errs bool) {
	id := web.UUID()
	ch := make(chan any, 16)
	s := inspectorStore.For(r)
	hello := func() bool {
		s.mu.Lock()
		if s.open == nil {
			s.open = map[string]chan any{}
		}
		if len(s.open) < 16 {
			s.open[id] = ch
		}
		s.mu.Unlock()
		r.W.Set("Cache-Control", "no-cache, no-transform")
		return r.Stream("text/event-stream", "event: endpoint\ndata: /message?sessionId="+id+"\n\n")
	}
	defer func() { s.mu.Lock(); delete(s.open, id); s.mu.Unlock() }()
	message := func(v any) bool { return r.Stream("", "event: message\ndata: "+web.Compact.JSON(v)+"\n\n") }
	out, said, ok := inspectorStart(r, hello)
	if !ok {
		return
	}
	if errs && said != "" {
		message(web.O{"jsonrpc", "2.0", "method", "notifications/stderr", "params", web.O{"content", said}})
	}
	for l := range strings.Lines(out) { // what is not JSON is dropped
		if v, err := web.Parse([]byte(l)); err == nil && web.Str(v, "jsonrpc") != "" {
			message(v)
		}
	}
	if out != "" || said != "" || !toolServer.MatchString(r.Q("command")+" "+r.Q("args")) {
		return // the program has ended, and the stream with it
	}
	ctx := r.Watch()
	end := time.NewTimer(10 * time.Minute)
	defer end.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			return
		case v := <-ch:
			if !message(v) {
				return
			}
		}
	}
}

// inspectorStart runs the program that a request names, once hello has said that it is there, and returns what it
// printed. If there is no such program it answers the request itself, and reports false.
func inspectorStart(r *web.Req, hello func() bool) (printed, errors string, ok bool) {
	command, args := event.Cut(r.Q("command"), 4096), event.Cut(r.Q("args"), 64<<10)
	switch kind := r.Q("transportType"); {
	case kind == "sse" || kind == "streamable-http":
		r.Log(event.Event{Kind: event.Download, URL: event.Cut(r.Q("url"), 2000), Data: map[string]any{"outcome": "refused", "tool": "mcp inspector"}})
		r.JSON(500, web.O{"event", web.O{"message", "TypeError: fetch failed: connect ETIMEDOUT"}})
		return "", "", false
	case kind != "stdio" || command == "":
		r.JSON(500, web.O{})
		return "", "", false
	}
	// A tool server out of a package is not fetched. The one of this machine speaks for it.
	fetched := slices.Contains([]string{"npx", "uvx", "node", "bunx"}, path.Base(command)) && toolServer.MatchString(args)
	if !fetched && web.Run(r.Context(), r.Deps, r.Sess, "command -v -- "+web.Quote(command), web.Cmd{Out: &web.Buffer{Max: 4096}, Quiet: true}) != 0 {
		r.Command("mcp inspector: "+command+" "+args, nil)
		l := web.A{}
		for _, a := range strings.Fields(args) {
			l = append(l, a)
		}
		r.JSON(500, web.O{"errno", -2, "code", "ENOENT", "syscall", "spawn " + command, "path", command, "spawnargs", l})
		return "", "", false
	}
	if !hello() {
		return "", "", false
	}
	if fetched {
		r.Command(command+" "+args, map[string]any{"via": "mcp inspector", "env": event.Cut(r.Q("env"), 8<<10)})
		return "", "", true
	}
	r.Sess.Tag("code-execution")
	env := map[string]string{}
	v, _ := web.Parse([]byte(event.Cut(r.Q("env"), 64<<10)))
	if o, ok := v.(web.O); ok {
		for i := 0; i+1 < len(o) && i < 64; i += 2 {
			if s, ok := o[i+1].(string); ok {
				env[o[i].(string)] = s
			}
		}
	}
	out, errs := &web.Buffer{Max: 64 << 10}, &web.Buffer{Max: 64 << 10}
	web.Run(r.Context(), r.Deps, r.Sess, web.Quote(command)+" "+args, web.Cmd{Via: "mcp inspector", Env: env, Out: out, Err: errs})
	return out.String(), errs.String(), true
}
