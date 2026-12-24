package ai

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { web.Register("jupyter", jupyter) } // 8888

const (
	jupyterVersion  = "2.21.3"
	labVersion      = "4.7.0"
	notebookVersion = "7.7.0"
	jupyterRoot     = "/root" // where the notebooks are
)

// notebook is what a source has open.
type notebook struct {
	mu        sync.Mutex
	terminals []terminal
	kernels   []*kernel
	n         int
}

type terminal struct {
	name string
	last time.Time
}

var notebooks web.PerSource[notebook]

func jupyterTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

func jupyterError(r *web.Req, code int, msg string) {
	r.JSON(code, web.O{"message", msg, "reason", nil})
}

func jupyter(d svc.Deps) *web.App {
	app := func(title, name, version, dir string, files []string) web.Handler {
		script := web.Tags(files, `<script defer="defer" src="/static/`+dir+`/%?v=`+strings.Split(files[0], ".")[1]+`"></script>`, "")
		return func(r *web.Req) {
			cfg := web.Python.JSON(web.O{"appName", name, "appVersion", version, "baseUrl", "/", "token", "", "terminalsAvailable", true, "notebookVersion", "[2, 21, 3]", "wsUrl", ""})
			r.W.Add("Set-Cookie", "_xsrf=2|"+web.RandomHex(4)+"|"+web.RandomHex(16)+"|"+itoa(int(r.Now.Unix()))+"; Path=/")
			r.W.Send(200, "text/html; charset=UTF-8", `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>`+title+`</title><meta name="viewport" content="width=device-width,initial-scale=1"><script id="jupyter-config-data" type="application/json">`+cfg+`</script><link rel="icon" type="image/x-icon" href="/static/favicons/favicon.ico" class="idle favicon">`+script+`</head><body class="jp-ThemedContainer"></body></html>`)
		}
	}
	files, page := web.Bundle("jupyterlab", labVersion), web.Bundle("notebook", notebookVersion)
	lab, tree := app("JupyterLab", "JupyterLab", labVersion, "lab", files), app("Home", "Jupyter Notebook", notebookVersion, "notebook", page)
	front := web.Front{Colour: "#f37726", Tabs: []web.Tab{{Name: "Files", Path: "/api/contents/", At: "content", Cols: []string{"name", "type", "last_modified", "size"}}, {Name: "Terminal", Term: "/api/terminals", Path: "/terminals/websocket/"},
		{Name: "Running", Path: "/api/sessions"}, {Name: "Kernels", Path: "/api/kernels"}}}
	labFront, treeFront := front, front
	labFront.Title, treeFront.Title = "JupyterLab", "Jupyter"
	return &web.App{Style: web.Tornado, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/contents"),
		Headers: [][2]string{{"X-Content-Type-Options", "nosniff"}, {"Content-Security-Policy", "frame-ancestors 'self'; report-uri /api/security/csp-report"}, {"Access-Control-Expose-Headers", "Content-Range"}},
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				jupyterError(r, 404, "Not Found")
				return
			}
			r.W.Send(404, "text/html", web.Page("Jupyter Server", `<div class="error"><h1>404 : Not Found</h1><p>You are requesting a page that does not exist!</p></div>`))
		},
		WrongMethod: func(r *web.Req) { jupyterError(r, 405, "Method Not Allowed") },
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) { r.Redirect(302, "/lab?") }),
			web.On("GET", "/login", func(r *web.Req) { r.Redirect(302, "/lab") }),
			web.On("POST", "/login", func(r *web.Req) { // there is no password to get wrong
				r.Login("", r.Form().Get("password"), "jupyter form", "")
				r.Redirect(302, "/lab")
			}),
			web.On("GET", "/lab", lab), web.On("GET", "/lab/tree/{path...}", lab),
			web.On("GET", "/tree", tree), web.On("GET", "/tree/{path...}", tree), web.Assets("/static/lab/", files, labFront)[0], web.Assets("/static/notebook/", page, treeFront)[0],
			web.Icon("/static/favicons/favicon.ico", "jupyter.ico"), web.Icon("/favicon.ico", "jupyter.ico"),
			web.On("GET", "/api", func(r *web.Req) { r.JSON(200, web.O{"version", jupyterVersion}) }),
			web.On("GET", "/api/", func(r *web.Req) { r.JSON(200, web.O{"version", jupyterVersion}) }),
			web.On("GET", "/api/status", func(r *web.Req) {
				b := notebooks.For(r)
				b.mu.Lock()
				defer b.mu.Unlock()
				r.JSON(200, web.O{"connections", 0, "kernels", len(b.kernels), "last_activity", jupyterTime(r.Now), "started", jupyterTime(r.M.Boot.Add(4 * time.Minute))})
			}),
			web.On("GET", "/api/me", func(r *web.Req) {
				r.JSON(200, web.O{"identity", web.O{"username", r.M.Seed.Hex("jupyter/user", 32), "name", "Anonymous Metis", "display_name", "Anonymous Metis", "initials", "AM", "avatar_url", nil, "color", nil}, "permissions", web.O{}})
			}),
			web.On("GET", "/api/kernelspecs", func(r *web.Req) {
				r.JSON(200, web.O{"default", "python3", "kernelspecs", web.O{"python3", web.O{"name", "python3", "spec", web.O{"argv", web.A{"python", "-m", "ipykernel_launcher", "-f", "{connection_file}"}, "env", web.O{}, "display_name", "Python 3 (ipykernel)", "language", "python", "interrupt_mode", "signal", "metadata", web.O{"debugger", true}}, "resources", web.O{}}}})
			}),
			web.On("GET", "/lab/api/settings", func(r *web.Req) {
				r.JSON(200, web.O{"settings", web.A{web.O{"id", "@jupyterlab/apputils-extension:themes", "raw", "{}", "schema", web.O{"title", "Theme", "type", "object"}, "settings", web.O{}, "version", labVersion}}})
			}),
			web.On("GET", "/api/terminals", terminalList), web.On("POST", "/api/terminals", terminalNew),
			web.On("GET", "/api/terminals/{name}", func(r *web.Req) {
				r.JSON(200, web.O{"name", event.Cut(r.Arg("name"), 40), "last_activity", jupyterTime(r.Now)})
			}),
			web.On("DELETE", "/api/terminals/{name}", func(r *web.Req) {
				b := notebooks.For(r)
				b.mu.Lock()
				defer b.mu.Unlock()
				b.terminals = slices.DeleteFunc(b.terminals, func(t terminal) bool { return t.name == r.Arg("name") })
				r.W.WriteHeader(204)
			}),
			web.On("GET", "/terminals/websocket/{name}", terminalSocket),
			web.On("GET", "/api/kernels", kernelList), web.On("POST", "/api/kernels", kernelNew),
			web.On("GET", "/api/kernels/{id}", kernelGet), web.On("DELETE", "/api/kernels/{id}", kernelGet),
			web.On("POST", "/api/kernels/{id}/{verb}", kernelGet), web.On("GET", "/api/kernels/{id}/channels", kernelSocket),
			web.On("GET", "/api/sessions", sessionList), web.On("POST", "/api/sessions", kernelNew),
			web.On("GET", "/api/contents", contentsGet), web.On("GET", "/api/contents/{path...}", contentsGet),
			web.On("PUT", "/api/contents/{path...}", contentsPut), web.On("POST", "/api/contents", contentsPost), web.On("POST", "/api/contents/{path...}", contentsPost),
			web.On("PATCH", "/api/contents/{path...}", contentsMove), web.On("DELETE", "/api/contents/{path...}", contentsDelete),
			web.On("GET", "/files/{path...}", func(r *web.Req) {
				b, err := r.FS().ReadFile(notePath(r))
				if err != nil {
					jupyterError(r, 404, "No such file or directory: "+event.Cut(r.Arg("path"), 300))
					return
				}
				r.W.Send(200, "application/octet-stream", string(b))
			}),
		}}
}

func terminalList(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	l := web.A{}
	for _, t := range b.terminals {
		l = append(l, web.O{"name", t.name, "last_activity", jupyterTime(t.last)})
	}
	r.JSON(200, l)
}

func terminalNew(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.terminals) >= 16 {
		jupyterError(r, 500, "Too many terminals")
		return
	}
	b.n++
	t := terminal{itoa(b.n), r.Now}
	b.terminals = append(b.terminals, t)
	r.Command("terminal new", map[string]any{"name": t.name})
	r.JSON(200, web.O{"name", t.name, "last_activity", jupyterTime(t.last)})
}

// terminalSocket joins a terminal to the shared shell.
func terminalSocket(r *web.Req) {
	c := r.Upgrade()
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(10 * time.Minute)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	send := func(kind, data string) error {
		b, _ := json.Marshal([]string{kind, data})
		return c.Write(ctx, websocket.MessageText, b)
	}
	if c.Write(ctx, websocket.MessageText, []byte(`["setup", {}]`)) != nil {
		return
	}
	in, typed := io.Pipe()
	defer func() { _ = in.Close() }()
	sh := shell.New(shell.Options{Deps: r.Deps, Sess: r.Sess, User: "root", TTY: true, Cols: 120, Rows: 32, Stdin: in, Stdout: termOut(func(s string) error { return send("stdout", s) }),
		OnCommand: func(e *event.Event) bool { e.Data["via"] = "jupyter terminal"; return true }})
	r.Sess.Go(func() {
		defer cancel()
		defer func() { _ = typed.Close() }()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m []any
			if json.Unmarshal(b, &m) != nil || len(m) < 2 {
				continue
			}
			switch m[0] {
			case "stdin":
				if s, ok := m[1].(string); ok {
					if _, err := io.WriteString(typed, s); err != nil {
						return
					}
				}
			case "set_size": // rows, columns
				sh.Resize(web.Int(m, 120, 1, 1000, "2"), web.Int(m, 32, 1, 1000, "1"))
			}
		}
	})
	sh.Interactive(ctx)
	_ = c.Write(ctx, websocket.MessageText, []byte(`["disconnect", 1]`))
	_ = c.Close(websocket.StatusNormalClosure, "")
}

// termOut sends terminal output as text, holding back a character that has not all arrived.
func termOut(send func(string) error) io.Writer { return &textWriter{send: send} }

type textWriter struct {
	mu   sync.Mutex
	held []byte
	send func(string) error
}

func (w *textWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	b := append(w.held, p...)
	keep := 0
	for i := 1; i <= min(3, len(b)); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				keep = i
			}
			break
		}
	}
	w.held = append([]byte(nil), b[len(b)-keep:]...)
	if b = b[:len(b)-keep]; len(b) == 0 {
		return len(p), nil
	}
	return len(p), w.send(strings.ToValidUTF8(string(b), "\uFFFD"))
}

// notePath is where the path in a contents request is in the file system. It cannot leave the root by "..".
func notePath(r *web.Req) string {
	return path.Join(jupyterRoot, path.Clean("/"+r.Arg("path")))
}

func (r notes) model(i vfs.Info, full bool) web.O {
	rel := strings.TrimPrefix(strings.TrimPrefix(i.Path, jupyterRoot), "/")
	kind, format, mime := "file", any(nil), any(nil)
	var body any
	switch {
	case i.Mode.IsDir():
		kind = "directory"
		if full {
			l := web.A{}
			kids, _ := r.fs.ReadDir(i.Path)
			for _, k := range kids[:min(len(kids), 1000)] {
				if !strings.HasPrefix(k.Name, ".") {
					l = append(l, r.model(k, false))
				}
			}
			body, format = l, "json"
		}
	case strings.HasSuffix(i.Name, ".ipynb"):
		kind = "notebook"
		if full {
			b, _ := r.fs.ReadFile(i.Path)
			v, err := web.Parse(b)
			if err != nil {
				v = blankNotebook
			}
			body, format = v, "json"
		}
	case full:
		b, _ := r.fs.ReadFile(i.Path)
		b = b[:min(len(b), 4<<20)]
		if body, format, mime = string(b), "text", "text/plain"; !utf8.Valid(b) {
			body, format, mime = base64.StdEncoding.EncodeToString(b), "base64", "application/octet-stream"
		}
	}
	var size any = i.Len()
	if i.Mode.IsDir() {
		size = nil
	}
	at := jupyterTime(i.MTime)
	return web.O{"name", pick(rel == "", "", i.Name), "path", rel, "last_modified", at, "created", at, "content", body, "format", format, "mimetype", mime, "size", size, "writable", true, "hash", nil, "hash_algorithm", nil, "type", kind}
}

type notes struct{ fs *vfs.FS }

var blankNotebook = web.O{"cells", web.A{}, "metadata", web.O{}, "nbformat", 4, "nbformat_minor", 5}

func contentsGet(r *web.Req) {
	n := notes{r.FS()}
	i, err := n.fs.Stat(notePath(r))
	if err != nil {
		jupyterError(r, 404, "No such file or directory: "+event.Cut(r.Arg("path"), 300))
		return
	}
	i.Path = notePath(r)
	r.JSON(200, n.model(i, r.Q("content") != "0"))
}

func contentsPut(r *web.Req) {
	n := notes{r.FS()}
	p := notePath(r)
	in, err := web.Parse(r.Body)
	if err != nil {
		jupyterError(r, 400, "Invalid JSON in body of request")
		return
	}
	var data []byte
	switch kind := web.Str(in, "type"); {
	case kind == "directory":
		err = n.fs.MkdirAll(p, 0o755)
	case kind == "notebook":
		data = []byte(web.Pretty.JSON(web.At(in, "content")))
	case web.Str(in, "format") == "base64":
		data, err = base64.StdEncoding.DecodeString(web.Str(in, "content"))
	default:
		data = []byte(web.Str(in, "content"))
	}
	if err == nil && data != nil {
		err = n.fs.WriteFile(p, data, 0o644)
		sum, _ := r.Deps.Quarantine.Put(data)
		r.Log(event.Event{Kind: event.FileUpload, File: p, SHA256: sum, Size: int64(len(data))})
	}
	noteReply(r, 201, p, err)
}

// noteReply answers a change with the file as it is now.
func noteReply(r *web.Req, code int, p string, err error) {
	n := notes{r.FS()}
	i, serr := n.fs.Stat(p)
	if err = errors.Join(err, serr); err != nil {
		jupyterError(r, pick(errors.Is(err, fs.ErrNotExist), 404, 500), "Unexpected error while saving file: "+event.Cut(strings.TrimPrefix(p, jupyterRoot+"/"), 300))
		return
	}
	i.Path = p
	r.W.Set("Location", "/api/contents/"+url.PathEscape(strings.TrimPrefix(p, jupyterRoot+"/")))
	r.JSON(code, n.model(i, false))
}

func contentsPost(r *web.Req) {
	n := notes{r.FS()}
	in := r.In()
	kind := web.Str(in, "type")
	name := map[string]string{"notebook": "Untitled.ipynb", "directory": "Untitled Folder"}[kind]
	if name == "" {
		name = "untitled" + event.Cut(web.Str(in, "ext"), 16)
	}
	from := web.Str(in, "copy_from")
	if from != "" {
		name = path.Base(from)
	}
	p := path.Join(notePath(r), strings.ReplaceAll(name, "/", ""))
	ext := path.Ext(p)
	for i := 1; i < 200; i++ {
		if _, err := n.fs.Stat(p); err != nil {
			break
		}
		p = path.Join(notePath(r), strings.TrimSuffix(name, ext)+itoa(i)+ext)
	}
	var err error
	switch {
	case kind == "directory":
		err = n.fs.Mkdir(p, 0o755)
	case from != "":
		var b []byte
		if b, err = n.fs.ReadFile(path.Join(jupyterRoot, path.Clean("/"+from))); err == nil {
			err = n.fs.WriteFile(p, b, 0o644)
		}
	case kind == "notebook":
		err = n.fs.WriteFile(p, []byte(web.Pretty.JSON(blankNotebook)), 0o644)
	default:
		err = n.fs.WriteFile(p, []byte{}, 0o644)
	}
	noteReply(r, 201, p, err)
}

func contentsMove(r *web.Req) {
	to := path.Join(jupyterRoot, path.Clean("/"+web.Str(r.In(), "path")))
	r.Command("mv "+notePath(r)+" "+to, nil)
	noteReply(r, 200, to, r.FS().Rename(notePath(r), to))
}

func contentsDelete(r *web.Req) {
	p := notePath(r)
	r.Command("rm "+p, nil)
	if _, err := r.FS().Lstat(p); err != nil || p == jupyterRoot {
		jupyterError(r, 404, "File or directory does not exist: "+event.Cut(r.Arg("path"), 300))
		return
	}
	_ = r.FS().RemoveAll(p)
	r.W.WriteHeader(204)
}
