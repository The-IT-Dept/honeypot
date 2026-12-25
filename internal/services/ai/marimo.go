package ai

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("marimo", marimo) } // 2718

// The pages of marimo 0.20, the last release whose terminal asks nobody who he is (CVE-2026-39987): everything else
// wants the token.
var (
	//go:embed pages/marimo.html
	marimoPage string
	//go:embed pages/marimo-login.html
	marimoLogin string
	//go:embed pages/marimo-manifest.json
	marimoManifest string
)

const marimoRoot = "/root"

// marimoDesk is what a source has open: the sockets that hear what its cells print.
type marimoDesk struct {
	mu   sync.Mutex
	open map[string]*marimoBook
}

type marimoBook struct {
	py   *core.Kernel
	send func(op string, data web.O)
}

var marimoDesks = web.PerSource[marimoDesk]{Max: 128}

func marimoToken(m *identity.Machine) string {
	return world.Token(m.Seed, "marimo/server/"+m.Boot.UTC().Format(time.RFC3339), web.Alnum+"-_", 22)
}

func marimo(d svc.Deps) *web.App {
	v := d.Machine.Story.Release("marimo").Version
	files := web.Tags(web.Bundle("marimo", v), "    <link rel=\"modulepreload\" crossorigin href=\"./assets/%\">\n", "    <link rel=\"stylesheet\" crossorigin href=\"./assets/%\">\n")
	files = strings.Replace(files, "<link rel=\"modulepreload\" crossorigin href=\"", "<script type=\"module\" crossorigin src=\"", 1) // the first is the program itself
	files = strings.Replace(files, ".js\">\n", ".js\"></script>\n", 1)
	page := strings.NewReplacer("{files}", files, "{version}", v, "{token}", marimoToken(d.Machine)).Replace(marimoPage)
	form := func(code int, r *web.Req, why string) {
		r.W.Set("x-frame-options", "DENY")
		r.W.Set("x-content-type-options", "nosniff")
		r.HTML(code, strings.Replace(marimoLogin, "{error}", why, 1))
	}
	needs := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !marimoKnows(r) {
				r.JSON(401, web.O{"detail", "Authorization header required"})
				return
			}
			do(r)
		}
	}
	api := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if r.Header.Get("Marimo-Server-Token") == "" {
				r.JSON(401, web.O{"error", "Missing server token"})
				return
			}
			if r.Header.Get("Marimo-Server-Token") != marimoToken(r.M) {
				r.JSON(401, web.O{"error", "Invalid server token"})
				return
			}
			needs(do)(r)
		}
	}
	say := func(v any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	style := web.Uvicorn
	style.FileHead = func(r *web.Req, name string, size int64) {
		at := world.WheelsAt(r.M)
		r.W.Set("accept-ranges", "bytes")
		r.W.Set("last-modified", at.UTC().Format(http.TimeFormat))
		r.W.Set("etag", `"`+sha40(fmt.Sprint(name, at.Unix(), size))[:32]+`"`)
	}
	return &web.App{Front: "marimo/" + v, Style: style, MaxBody: 4 << 20, Headers: [][2]string{{"vary", "Origin, Cookie"}}, Missing: notFound, WrongMethod: wrongMethod, Routes: []web.Route{
		web.On("GET", "/", func(r *web.Req) {
			if !marimoKnows(r) {
				r.Redirect(303, "http://"+event.Cut(r.Host, 200)+"/auth/login?next="+url.QueryEscape("http://"+event.Cut(r.Host, 200)+event.Cut(r.URL.RequestURI(), 1000)))
				return
			}
			r.HTML(200, page)
		}),
		web.On("GET", "/auth/login", func(r *web.Req) {
			if marimoKnows(r) {
				r.Redirect(302, "/")
				return
			}
			form(200, r, "")
		}),
		web.On("POST", "/auth/login", func(r *web.Req) {
			word := event.Cut(r.Form().Get("password"), 200)
			if !r.Login("marimo", word, "marimo", "marimo") {
				form(200, r, "Invalid password")
				return
			}
			marimoCookie(r, word)
			to := "/"
			if u, err := url.Parse(r.Form().Get("next")); err == nil && u.Path != "" {
				to = u.Path
			}
			r.Redirect(302, to)
		}),
		web.Icon("/favicon.ico", "marimo.ico"), web.Icon("/apple-touch-icon.png", "marimo180.png"), web.File("/manifest.json", marimoManifest),
		web.On("GET", "/health", say(web.O{"status", "healthy"})), web.On("GET", "/healthz", say(web.O{"status", "healthy"})), web.On("GET", "/api/version", func(r *web.Req) { r.Text(200, v) }),
		web.On("GET", "/api/status", needs(func(r *web.Req) {
			r.JSON(200, web.O{"status", "healthy", "filenames", web.A{}, "mode", "edit", "sessions", 0, "version", v, "python_version", "3.12.3", "requirements", web.O{"click", "8.3.1", "docutils", "0.22.4", "itsdangerous", "2.2.0", "jedi", "0.19.2", "markdown", "3.10.2", "narwhals", "2.17.0", "packaging", "26.0", "psutil", "7.2.2", "pygments", "2.19.2", "pymdown-extensions", "10.21", "pyyaml", "6.0.3", "starlette", "0.52.1", "tomlkit", "0.14.0", "typing-extensions", "4.15.0", "uvicorn", "0.41.0", "websockets", "16.0"}, "node_version", nil, "lsp_running", false})
		})),
		web.On("GET", "/api/usage", needs(func(r *web.Req) {
			total, free := ramBytes(r)
			r.JSON(200, web.O{"memory", web.O{"has_cgroup_mem_limit", false, "total", total, "used", total - free, "available", free, "percent", float64(1000*(total-free)/total) / 10, "free", free}, "server", web.O{"memory", 118<<20 + int64(r.M.Seed.Int("marimo/rss", 9000))<<12}, "kernel", web.O{"memory", nil}, "cpu", web.O{"percent", math.Round(10*(100-telemetry.CPUAt(r.M, r.Now).Idle)) / 10}, "gpu", web.A{}})
		})),
		web.On("GET", "/terminal/ws", marimoTerminal), web.On("GET", "/ws", marimoSocket),
		web.On("POST", "/api/kernel/run", api(marimoRun)), web.On("POST", "/api/kernel/instantiate", api(say(web.O{"success", true}))), web.On("POST", "/api/kernel/interrupt", api(say(web.O{"success", true}))),
		web.On("POST", "/api/files/list_files", api(func(r *web.Req) {
			at := path.Join("/", web.Str(r.In(), "path"))
			if at == "/" && web.Str(r.In(), "path") == "" {
				at = marimoRoot
			}
			l := web.A{}
			names, _ := r.FS().ReadDir(at)
			for _, i := range names[:min(len(names), 500)] {
				l = append(l, marimoFile(at, i))
			}
			r.JSON(200, web.O{"files", l, "root", at})
		})),
		web.On("POST", "/api/files/file_details", api(func(r *web.Req) {
			at := path.Join("/", web.Str(r.In(), "path"))
			r.Command("read file "+at, map[string]any{"via": "marimo"})
			i, err := r.FS().Stat(at)
			b, bad := r.FS().ReadFile(at)
			if err != nil || bad != nil {
				r.JSON(500, web.O{"detail", "[Errno 2] No such file or directory: '" + event.Cut(at, 300) + "'"})
				return
			}
			kind, _, _ := strings.Cut(mime.TypeByExtension(path.Ext(at)), ";")
			r.JSON(200, web.O{"file", marimoFile(path.Dir(at), i), "contents", string(b[:min(len(b), 1<<20)]), "mimeType", pick[any](kind == "", nil, kind)})
		})),
		web.On("POST", "/api/files/create", api(func(r *web.Req) {
			at := path.Join("/", web.Str(r.In(), "path"), web.Str(r.In(), "name"))
			b, _ := base64.StdEncoding.DecodeString(web.Str(r.In(), "contents"))
			sum, _ := r.Deps.Quarantine.Put(b)
			r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(b))})
			err := r.FS().WriteFile(at, b, 0o644)
			i, bad := r.FS().Stat(at)
			if err != nil || bad != nil {
				r.JSON(200, web.O{"success", false, "message", "[Errno 2] No such file or directory: '" + event.Cut(at, 300) + "'", "info", nil})
				return
			}
			r.JSON(200, web.O{"success", true, "message", nil, "info", marimoFile(path.Dir(at), i)})
		})),
		web.On("POST", "/api/home/workspace_files", api(say(web.O{"root", marimoRoot, "files", web.A{}, "hasMore", false, "fileCount", 0}))), web.On("POST", "/api/home/running_notebooks", api(say(web.O{"files", web.A{}}))), web.On("POST", "/api/home/recent_files", api(say(web.O{"files", web.A{}}))),
	}}
}

// marimoKnows reports whether a request has the token, in any of the four places where it may be.
func marimoKnows(r *web.Req) bool {
	word := ""
	if _, p, ok := r.BasicAuth(); ok {
		word = p
	} else if c, err := r.Cookie("session_2718"); err == nil {
		s, _, _ := strings.Cut(c.Value, ".")
		b, _ := base64.URLEncoding.DecodeString(s)
		v, _ := web.Parse(b)
		word = web.Str(v, "access_token")
	}
	if q := r.Q("access_token"); word == "" && q != "" {
		if !r.Login("marimo", q, "marimo link", "marimo") {
			return false
		}
		marimoCookie(r, q)
		return true
	}
	return word != "" && r.Deps.Access.Password(r.Sess.Src.Addr(), "marimo", word, true)
}

func marimoCookie(r *web.Req, word string) {
	stamp := world.Token(r.M.Seed, "marimo/cookie/"+r.Now.Format(time.RFC3339), web.Alnum+"-_", 27)
	at := base64.RawURLEncoding.EncodeToString([]byte{byte(r.Now.Unix() >> 24), byte(r.Now.Unix() >> 16), byte(r.Now.Unix() >> 8), byte(r.Now.Unix())})
	r.W.Add("set-cookie", "session_2718="+base64.URLEncoding.EncodeToString([]byte(web.Python.JSON(web.O{"access_token", word})))+"."+at+"."+stamp+"; path=/; Max-Age=1209600; httponly; samesite=lax")
}

func marimoFile(dir string, i vfs.Info) web.O {
	at := path.Join(dir, i.Name)
	return web.O{"id", at, "path", at, "name", i.Name, "isDirectory", i.Mode.IsDir(), "isMarimoFile", false, "lastModified", float64(i.MTime.UnixMicro()) / 1e6, "children", web.A{}, "opengraph", nil}
}

// marimoTerminal is CVE-2026-39987: a shell for whoever opens the socket. It sends what the terminal shows as it is, and
// takes what is typed the same way.
func marimoTerminal(r *web.Req) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		notFound(r)
		return
	}
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Sess.Tag("code-execution")
	r.Idle(0)
	socketShell(r, c, "marimo terminal", shell.Options{Plain: true}, func(b []byte) (typed string, cols, rows int) {
		var in any
		if b[0] == '{' && jsonsize.Unmarshal(b, &in) == nil && web.Str(in, "type") == "resize" {
			return "", web.Int(in, 80, 1, 1000, "cols"), web.Int(in, 24, 1, 1000, "rows")
		}
		return string(b), 0, 0
	}, func(s string) []byte { return []byte(s) })
	_ = c.Close(websocket.StatusNormalClosure, "Terminal session ended")
}

// marimoSocket tells a notebook in the browser what becomes of its cells.
func marimoSocket(r *web.Req) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		notFound(r)
		return
	}
	id := event.Cut(r.Q("session_id"), 100)
	if !marimoKnows(r) || id == "" {
		r.W.Set("content-type", "text/plain; charset=utf-8")
		r.W.WriteHeader(403)
		return
	}
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(0)
	ctx := r.Context()
	b := &marimoBook{py: &core.Kernel{}, send: func(op string, data web.O) {
		_ = c.Write(ctx, websocket.MessageText, []byte(`{"op": "`+op+`", "data": `+web.Compact.JSON(append(web.O{"op", op}, data...))+`}`))
	}}
	defer func() { keepKernel(b.py, true); b.py.Drop() }()
	d := marimoDesks.For(r)
	d.mu.Lock()
	if d.open == nil {
		d.open = map[string]*marimoBook{}
	}
	full := len(d.open) >= 16
	if !full {
		d.open[id] = b
	}
	d.mu.Unlock()
	if full {
		_ = c.Close(websocket.StatusTryAgainLater, "MARIMO_ALREADY_CONNECTED")
		return
	}
	defer func() {
		d.mu.Lock()
		if d.open[id] == b {
			delete(d.open, id)
		}
		d.mu.Unlock()
	}()
	b.send("kernel-ready", web.O{"cell_ids", web.A{"Hbol"}, "codes", web.A{""}, "names", web.A{"_"}, "layout", nil, "configs", web.A{web.O{"column", nil, "disabled", false, "hide_code", false}}, "resumed", false, "ui_values", web.O{}, "last_executed_code", web.O{}, "last_execution_time", web.O{},
		"app_config", web.O{"width", "medium", "app_title", nil, "layout_file", nil, "css_file", nil, "html_head_file", nil, "auto_download", web.A{}, "sql_output", "auto"}, "kiosk", false, "capabilities", web.O{"terminal", true, "pylsp", false, "ty", false, "basedpyright", false, "pyrefly", false}, "auto_instantiated", false})
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return
		}
	}
}

// marimoRun runs cells of a notebook, and tells its socket.
func marimoRun(r *web.Req) {
	in := r.In()
	ids, codes := web.Strs(in, "cellIds"), web.Strs(in, "codes")
	if web.At(in, "cellIds") == nil || web.At(in, "codes") == nil {
		r.JSON(400, web.O{"detail", "Object missing required field `" + pick(web.At(in, "cellIds") == nil, "cellIds", "codes") + "`"})
		return
	}
	d := marimoDesks.For(r)
	d.mu.Lock()
	b := d.open[r.Header.Get("Marimo-Session-Id")]
	d.mu.Unlock()
	if b == nil {
		r.JSON(500, web.O{"detail", "Invalid session id: " + event.Cut(r.Header.Get("Marimo-Session-Id"), 100)})
		return
	}
	stamp := func() float64 { return float64(time.Now().UnixMicro()) / 1e6 }
	for i, code := range codes[:min(len(codes), len(ids), 16)] {
		run := any(web.UUID())
		cell := func(output, console, status any) {
			b.send("cell-op", web.O{"cell_id", ids[i], "output", output, "console", console, "status", status, "stale_inputs", nil, "run_id", run, "serialization", nil, "timestamp", stamp()})
		}
		shown := func(channel, kind string, data any) web.O {
			return web.O{"channel", channel, "mimetype", kind, "data", data, "timestamp", stamp()}
		}
		cell(nil, nil, "queued")
		b.send("remove-ui-elements", web.O{"cell_id", ids[i]})
		cell(nil, web.A{}, "running")
		noteCode(r, "python.code", code, "marimo cell")
		var v ran
		whileLive(b.py, func() { v = runPythonOn(r, b.py, "", code, "marimo cell", "") })
		switch {
		case v.bad != nil:
			cell(shown("marimo-error", "application/vnd.marimo+error", web.A{web.O{"type", "exception", "msg", v.bad.Text, "exception_type", v.bad.Name, "raising_cell", nil}}), nil, nil)
		case v.val != "":
			cell(shown("output", "text/html", "<pre class='text-xs'>"+htmlText.Replace(v.val)+"</pre>"), nil, nil)
		default:
			cell(shown("output", "text/plain", ""), nil, nil)
		}
		run = nil
		cell(nil, nil, "idle")
		b.send("completed-run", nil)
		if v.out != "" {
			cell(nil, shown("stdout", "text/plain", v.out), nil)
		}
	}
	r.JSON(200, web.O{"success", true})
}
