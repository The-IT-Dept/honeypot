package ai

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // what Tornado takes for an Etag
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { web.Register("jupyter", jupyter) } // 8888

const (
	jupyterVersion = "2.21.3"
	labVersion     = "4.7.0"
	jupyterRoot    = "/root" // where the notebooks are
)

// notebook is what a source has open.
type notebook struct {
	mu        sync.Mutex
	terminals []terminal
	kernels   []*kernel
	n         int
	pages     int // of JupyterLab that it opened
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

// jupyterFail is an answer of the server's own error page.
func jupyterFail(r *web.Req, code int, why string) {
	xsrf(r)
	r.W.Send(code, "text/html", strings.NewReplacer("{ERROR}", itoa(code)+" : "+http.StatusText(code), "{WHY}", why).Replace(jupyterErrorPage))
}

func jupyterMissing(r *web.Req) {
	jupyterFail(r, 404, "<p>You are requesting a page that does not exist!</p>\n\n")
}

// The pages are those of the releases above, with what differs between two servers in capitals.
var (
	//go:embed pages/jupyter-lab.html
	jupyterLabPage string
	//go:embed pages/jupyter-error.html
	jupyterErrorPage string
	//go:embed pages/jupyter-logout.html
	jupyterLogoutPage string
	//go:embed pages/jupyter-metrics.txt
	jupyterMetricsPage string
)

// jupyterStart is when the server started, soon after the machine.
func jupyterStart(m *identity.Machine) time.Time {
	return m.Boot.Add(m.Story.Offset("jupyter/started", 9*time.Second, 95*time.Second)).Truncate(time.Microsecond)
}

// moons are the names that the server gives to people who did not say theirs.
var moons = strings.Fields(`Metis Adrastea Amalthea Thebe Io Europa Ganymede Callisto Themisto Leda Ersa Pandia Himalia Lysithea Elara Dia Carpo
Valetudo Euporie Eupheme Helike Euanthe Hermippe Praxidike Thyone Thelxinoe Ananke Mneme Orthosie Harpalyke Iocaste Erinome Aitne Herse Taygete
Eukelade Carme Isonoe Autonoe Philophrosyne Cyllene Pasithee Pasiphae Sponde Eurydome Kalyke Hegemone Kale Kallichore Chaldene Arche Eirene Kore
Megaclite Aoede Callirrhoe Sinope`)

// jupyterUser is who the server takes a client for: the name in the cookie that it signed, or a new one, which it puts
// into such a cookie.
func jupyterUser(r *web.Req) web.O {
	name := "username-" + strings.Map(func(c rune) rune {
		if c < 0x80 && (unicode.IsLetter(c) || unicode.IsDigit(c)) {
			return c
		}
		return '-'
	}, event.Cut(r.Host, 200))
	sign := func(s string) string {
		h := hmac.New(sha256.New, []byte(r.M.Seed.Hex("jupyter/cookie", 64)))
		_, _ = h.Write([]byte(s))
		return hex.EncodeToString(h.Sum(nil))
	}
	if c, err := r.Cookie(name); err == nil {
		if i := strings.LastIndexByte(c.Value, '|'); i > 0 && hmac.Equal([]byte(c.Value[i+1:]), []byte(sign(c.Value[:i+1]))) {
			f := strings.Split(c.Value[:i], ":")
			b, _ := base64.StdEncoding.DecodeString(f[len(f)-1])
			if v, err := web.Parse(b); err == nil {
				o, _ := v.(web.O)
				return o
			}
		}
	}
	moon := moons[rand.IntN(len(moons))] //nolint:gosec // not a secret
	who := web.O{"username", web.RandomHex(16), "name", "Anonymous " + moon, "display_name", "Anonymous " + moon, "initials", "A" + moon[:1], "color", nil, "avatar_url", nil}
	v := base64.StdEncoding.EncodeToString([]byte(web.Python.JSON(who)))
	v = fmt.Sprintf("2|1:0|10:%d|%d:%s|%d:%s|", r.Now.Unix(), len(name), name, len(v), v)
	v += sign(v)
	if strings.Contains(v, "=") {
		v = `"` + v + `"`
	}
	r.W.Add("Set-Cookie", name+"="+v+"; expires="+r.Now.AddDate(0, 0, 30).Format(http.TimeFormat)+"; HttpOnly; Path=/")
	return who
}

// xsrf gives a page's form its token, unless the client has one.
func xsrf(r *web.Req) {
	if _, err := r.Cookie("_xsrf"); err != nil {
		r.W.Add("Set-Cookie", "_xsrf=2|"+web.RandomHex(4)+"|"+web.RandomHex(16)+"|"+itoa(int(r.Now.Unix()))+"; expires="+r.Now.AddDate(0, 0, 30).Format(http.TimeFormat)+"; Path=/")
	}
}

type jupyterWho struct{}

// jupyterFront is the page of JupyterLab.
func jupyterFront(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	b.pages++
	n := b.pages + r.M.Seed.Int("jupyter/pages", 60) // those that others have opened since it started
	b.mu.Unlock()
	xsrf(r)
	text := func(s string) string { return web.Python.JSON(event.Cut(s, 300)) }
	r.W.Send(200, "text/html; charset=UTF-8", strings.NewReplacer("{STORE}", itoa(n), "{PATH}", text(r.Arg("path")),
		"{WORKSPACE}", text(pick(r.Arg("workspace") == "", "default", r.Arg("workspace")))).Replace(jupyterLabPage))
}

func jupyter(d svc.Deps) *web.App {
	lab := jupyterFront
	style := web.Tornado
	style.FileHead = func(r *web.Req, _ string, _ int64) {
		at := r.M.Installed.Add(r.M.Story.Offset("jupyter/installed", 3*time.Hour, 80*time.Hour))
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Set("Last-Modified", at.UTC().Format(http.TimeFormat))
		if strings.HasPrefix(r.URL.Path, "/static/lab/") || strings.HasPrefix(r.URL.Path, "/lab/extensions/") {
			r.W.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			r.W.Set("Cache-Control", "no-cache")
		}
	}
	recorded := func(at, kind, name string) web.Route {
		return web.On("GET", at, func(r *web.Req) {
			s := web.Recorded(name)
			r.W.Set("Etag", etag(s))
			r.W.Send(200, kind, s)
		})
	}
	return &web.App{Front: "jupyter/" + labVersion, Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/contents"),
		Before: func(r *web.Req) bool {
			if p := r.URL.Path; p == "/" || p == "/api/" {
				return true // redirects that are not Jupyter's but Tornado's
			}
			policy := "frame-ancestors 'self'; report-uri /api/security/csp-report"
			switch {
			case strings.HasPrefix(r.URL.Path, "/api") && r.Allowed() != "" && r.URL.Path != "/api/spec.yaml", strings.HasPrefix(r.URL.Path, "/lab/api/") && r.Allowed() != "", r.URL.Path == "/lsp/status":
				policy += "; default-src 'none'"
			case strings.HasPrefix(r.URL.Path, "/files/"):
				policy += "; sandbox allow-scripts"
			}
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.W.Set("Content-Security-Policy", policy)
			if r.URL.Path != "/logout" {
				r.Request = r.WithContext(context.WithValue(r.Context(), jupyterWho{}, jupyterUser(r)))
			}
			return true
		},
		After: func(r *web.Req) {
			code, body, ok := r.W.Whole()
			if ok && code == 200 && r.Method == http.MethodGet && len(body) > 0 && !r.W.Has("Accept-Ranges") {
				tag := etag(string(body))
				if r.W.Set("Etag", tag); r.Header.Get("If-None-Match") == tag {
					r.W.Unchanged()
				}
			}
		},
		Missing: jupyterMissing,
		WrongMethod: func(r *web.Req) {
			if r.Method == http.MethodOptions {
				r.W.Set("Access-Control-Allow-Headers", "accept, content-type, authorization, x-xsrftoken")
				r.W.Set("Access-Control-Allow-Methods", "GET, PUT, POST, PATCH, DELETE, OPTIONS")
				r.W.Send(200, "application/json", "")
				return
			}
			jupyterError(r, 405, "Method Not Allowed")
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) { r.W.Send(302, "text/html; charset=UTF-8", ""); r.Redirect(302, "/lab?") }),
			web.On("GET", "/api/", func(r *web.Req) { r.W.Send(302, "text/html; charset=UTF-8", ""); r.Redirect(302, "/api") }),
			web.On("", "/login", func(r *web.Req) { // there is no password, and so no such page
				if p := r.Form().Get("password"); p != "" {
					r.Login("", p, "jupyter form", "")
				}
				jupyterMissing(r)
			}),
			web.On("GET", "/logout", func(r *web.Req) {
				xsrf(r)
				r.W.Send(200, "text/html; charset=UTF-8", jupyterLogoutPage)
			}),
			web.On("GET", "/lab", lab), web.On("GET", "/lab/tree/{path...}", lab), web.On("GET", "/lab/workspaces/{workspace}", lab), web.On("GET", "/lab/workspaces/{workspace}/tree/{path...}", lab),
			web.On("GET", "/lab/extensions", lab),
			web.Icon("/static/favicons/favicon.ico", "jupyter.ico"), web.Icon("/static/favicon.ico", "jupyter.ico"), web.Icon("/favicon.ico", "jupyter.ico"),
			web.On("GET", "/api", func(r *web.Req) { r.JSON(200, web.O{"version", jupyterVersion}) }),
			web.On("GET", "/api/status", func(r *web.Req) {
				b := notebooks.For(r)
				b.mu.Lock()
				defer b.mu.Unlock()
				r.JSON(200, web.O{"connections", 0, "kernels", len(b.kernels), "last_activity", jupyterTime(b.active(r)), "started", jupyterTime(jupyterStart(r.M))})
			}),
			web.On("GET", "/api/me", func(r *web.Req) {
				who, _ := r.Context().Value(jupyterWho{}).(web.O)
				r.JSON(200, web.O{"identity", web.O{"username", who.Get("username"), "name", who.Get("name"), "display_name", who.Get("display_name"), "initials", who.Get("initials"), "avatar_url", nil, "color", nil},
					"permissions", web.O{"updatable_fields", web.A{"name", "display_name", "initials", "avatar_url", "color"}}})
			}),
			web.On("GET", "/api/kernelspecs", func(r *web.Req) {
				r.JSON(200, web.O{"default", "python3", "kernelspecs", web.O{"python3", web.O{"name", "python3", "spec", web.O{"argv", web.A{"python", "-m", "ipykernel_launcher", "-f", "{connection_file}"}, "env", web.O{}, "display_name", "Python 3 (ipykernel)", "language", "python", "interrupt_mode", "signal",
					"metadata", web.O{"debugger", true, "supported_encryption", web.A{"curve"}}, "kernel_protocol_version", "5.5"}, "resources", web.O{"logo-32x32", "/kernelspecs/python3/logo-32x32.png", "logo-64x64", "/kernelspecs/python3/logo-64x64.png", "logo-svg", "/kernelspecs/python3/logo-svg.svg"}}}})
			}),
			web.On("GET", "/metrics", jupyterMetrics),
			recorded("/lab/api/settings", "application/json", "jupyter-settings.json"), recorded("/lsp/status", "application/json; charset=UTF-8", "jupyter-lsp.json"),
			web.On("GET", "/api/spec.yaml", func(r *web.Req) {
				style.FileHead(r, "", 0)
				r.W.Del("Cache-Control")
				s := web.Recorded("jupyter-spec.yaml")
				sum := sha512.Sum512([]byte(s))
				r.W.Set("Etag", `"`+hex.EncodeToString(sum[:])+`"`)
				r.W.Send(200, "text/x-yaml", s)
			}),
			web.On("GET", "/lab/api/workspaces", func(r *web.Req) { r.JSON(200, web.O{"workspaces", web.O{"ids", web.A{}, "values", web.A{}}}) }),
			web.On("GET", "/lab/api/translations", func(r *web.Req) {
				r.JSON(200, web.O{"data", web.O{"en", web.O{"displayName", "English", "nativeName", "English"}}, "message", ""})
			}),
			web.On("POST", "/api/security/csp-report", func(r *web.Req) { r.W.WriteHeader(204) }),
			web.On("GET,PUT,PATCH", "/api/config/{name}", func(r *web.Req) { r.JSON(200, web.O{}) }),
			web.On("GET", "/api/terminals", terminalList), web.On("POST", "/api/terminals", terminalNew),
			web.On("GET,DELETE", "/api/terminals/{name}", terminalOne),
			web.On("GET", "/terminals/websocket/{name}", terminalSocket),
			web.On("GET", "/api/kernels", kernelList), web.On("POST", "/api/kernels", kernelNew),
			web.On("GET", "/api/kernels/{id}", kernelGet), web.On("DELETE", "/api/kernels/{id}", kernelGet),
			web.On("POST", "/api/kernels/{id}/{verb}", kernelGet), web.On("GET", "/api/kernels/{id}/channels", kernelSocket),
			web.On("GET", "/api/sessions", sessionList), web.On("POST", "/api/sessions", kernelNew),
			web.On("GET", "/api/contents", contentsGet), web.On("GET", "/api/contents/{path...}", contentsGet),
			web.On("PUT", "/api/contents/{path...}", contentsPut), web.On("POST", "/api/contents", contentsPost), web.On("POST", "/api/contents/{path...}", contentsPost),
			web.On("PATCH", "/api/contents/{path...}", contentsMove), web.On("DELETE", "/api/contents/{path...}", contentsDelete),
			web.On("GET", "/files/{path...}", func(r *web.Req) {
				i, err := r.FS().Open(notePath(r))
				if err != nil || !i.Mode.IsRegular() {
					jupyterMissing(r)
					return
				}
				r.W.Set("Accept-Ranges", "bytes")
				r.W.Set("Last-Modified", i.MTime.UTC().Format(http.TimeFormat))
				r.W.Set("Cache-Control", "no-cache")
				kind := "application/octet-stream"
				if m, ok := noteType(i.Name).(string); ok {
					kind = pick(strings.HasPrefix(m, "text/"), m+"; charset=UTF-8", m)
				} else if i.Size() < 1<<20 {
					b := make([]byte, i.Size())
					if _, _ = i.ReadAt(b, 0); utf8.Valid(b) {
						kind = "text/plain; charset=UTF-8"
					}
				}
				r.W.File(r.Request, i, kind, "jupyter")
			}),
		}}
}

// pyString is how Python shows a string.
func pyString(s string) string {
	q := pick(strings.Contains(s, "'") && !strings.Contains(s, `"`), `"`, "'")
	return q + strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`, q, `\`+q).Replace(s) + q
}

func etag(s string) string {
	h := sha1.Sum([]byte(s)) //nolint:gosec // what Tornado takes
	return `"` + hex.EncodeToString(h[:]) + `"`
}

// active is when something last happened, as far as this source can know.
func (b *notebook) active(r *web.Req) time.Time {
	at := jupyterStart(r.M)
	if t := r.Now.Add(-r.M.Story.Offset("jupyter/idle", time.Hour, 40*time.Hour)); t.After(at) { // whoever uses it is not at it now
		at = t.Truncate(24 * time.Hour).Add(r.M.Story.Offset("jupyter/left", 7*time.Hour, 23*time.Hour))
		if at.After(t) {
			at = at.Add(-24 * time.Hour)
		}
	}
	for _, k := range b.kernels {
		if k.last.After(at) {
			at = k.last
		}
	}
	for _, t := range b.terminals {
		if t.last.After(at) {
			at = t.last
		}
	}
	return at
}

// jupyterMetrics is the page that Prometheus' client writes, with a histogram for each kind of answer the server gave.
func jupyterMetrics(r *web.Req) {
	m, start, l := r.M, jupyterStart(r.M), notebooks.For(r)
	l.mu.Lock()
	kernels, terminals, active := len(l.kernels), len(l.terminals), l.active(r)
	l.mu.Unlock()
	unix := func(t time.Time) float64 { return float64(t.UnixMicro()) / 1e6 }
	py := process{name: "jupyter", virtual: 640 << 10, resident: 150 << 10, busy: 0.004, files: 40, alive: 30}
	parts := strings.Split(jupyterMetricsPage, "\n=\n")
	rnd := m.Seed.Rand("jupyter/metrics")
	order := rnd.Perm(len(jupyterHandlers))
	var times, created strings.Builder
	head := func(b *strings.Builder, part string) (rest string) {
		f := strings.SplitN(part, "\n", 3)
		b.WriteString(f[0] + "\n" + f[1] + "\n")
		return f[2]
	}
	one, stamp := head(&times, parts[1]), head(&created, parts[2])
	at := unix(start) + 40 + 3000*rnd.Float64()
	const kind = "# TYPE http_request_duration_seconds histogram\n" // what the parser goes by
	for _, i := range order {
		h := jupyterHandlers[i]
		at += 3 + 40000*rnd.Float64()*rnd.Float64()
		n := m.Story.Counter("jupyter/"+h.name, h.often, r.Now) - m.Story.Counter("jupyter/"+h.name, h.often, start)
		if at > unix(r.Now) || n <= 0 {
			continue
		}
		name := strings.NewReplacer("HANDLER", h.name, "STATUS", h.status)
		times.WriteString(strings.TrimPrefix(web.ParseScrape(kind+name.Replace(one)+"\n").Page(m.Story, web.Reading{Number: web.PyNumber, Histogram: func(string, string) web.Shape {
			return web.Shape{N: n, Mean: h.mean * (0.6 + 0.8*m.Seed.Rand("jupyter/mean/"+h.name).Float64()), Spread: 0.7}
		}}), kind))
		created.WriteString(name.Replace(stamp[:strings.LastIndexByte(stamp, ' ')]) + " " + web.PyNumber(at) + "\n")
	}
	value := func(name, labels string, was float64) float64 {
		switch name {
		case "terminal_currently_running_total":
			return float64(terminals)
		case "jupyter_server_last_activity_timestamp_seconds":
			return unix(active)
		case "jupyter_server_started_timestamp_seconds":
			return unix(start)
		case "jupyter_server_active_duration_seconds":
			return unix(active) - unix(start)
		}
		return py.value(m, name, labels, was, start.Add(-time.Duration(rnd.IntN(900)+700)*time.Millisecond), r.Now)
	}
	text := web.ParseScrape(parts[0]+"\n").Page(m.Story, web.Reading{Number: web.PyNumber, Value: value})
	tail := web.ParseScrape(parts[3]).Page(m.Story, web.Reading{Number: web.PyNumber, Value: value})
	if kernels > 0 {
		k := "# TYPE kernel_currently_running_total gauge\n"
		tail = strings.Replace(tail, k, k+`kernel_currently_running_total{type="python3"} `+web.PyNumber(float64(kernels))+"\n", 1)
	}
	text += times.String() + created.String() + tail
	r.W.Set("Etag", etag(text))
	r.W.Send(200, "text/plain; version=1.0.0; charset=utf-8", text)
}

// jupyterHandlers are the answers that every server has given some of, how many of them in a second and in what time.
var jupyterHandlers = []struct {
	name, status string
	often, mean  float64
}{
	{"jupyter_server.base.handlers.RedirectWithParams", "302", 1.0 / 5000, 0.0005}, {"jupyterlab_server.handlers.LabHandler", "200", 1.0 / 9000, 0.004}, {"jupyter_server.base.handlers.Template404", "404", 1.0 / 1500, 0.0022},
	{"jupyter_server.base.handlers.APIVersionHandler", "200", 1.0 / 20000, 0.0004}, {"jupyter_server.services.api.handlers.APIStatusHandler", "200", 1.0 / 16000, 0.0005},
	{"jupyter_server.services.kernelspecs.handlers.MainKernelSpecHandler", "200", 1.0 / 14000, 0.006}, {"jupyter_server.services.contents.handlers.ContentsHandler", "200", 1.0 / 700, 0.009},
	{"jupyter_server.services.sessions.handlers.SessionRootHandler", "200", 1.0 / 420, 0.0009}, {"jupyter_server.services.kernels.handlers.MainKernelHandler", "200", 1.0 / 430, 0.0006},
	{"jupyter_server_terminals.api_handlers.TerminalRootHandler", "200", 1.0 / 440, 0.0004}, {"jupyter_server.services.api.handlers.IdentityHandler", "200", 1.0 / 11000, 0.0004},
	{"jupyter_server.base.handlers.FileFindHandler", "200", 1.0 / 900, 0.0021}, {"jupyter_server.base.handlers.PrometheusMetricsHandler", "200", 1.0 / 30000, 0.012},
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

func terminalOne(r *web.Req) {
	b := notebooks.For(r)
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.IndexFunc(b.terminals, func(t terminal) bool { return t.name == r.Arg("name") })
	switch {
	case i < 0:
		jupyterError(r, 404, "Terminal not found: "+event.Cut(r.Arg("name"), 100))
	case r.Method == http.MethodDelete:
		b.terminals = slices.Delete(b.terminals, i, i+1)
		r.W.WriteHeader(204)
	default:
		r.JSON(200, web.O{"name", b.terminals[i].name, "last_activity", jupyterTime(b.terminals[i].last)})
	}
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

// jupyterUpgrade makes a WebSocket of the request if it asks for one.
func jupyterUpgrade(r *web.Req) *websocket.Conn {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		r.W.Send(400, "text/html; charset=UTF-8", `Can "Upgrade" only to "WebSocket".`)
		return nil
	}
	for _, h := range []string{"X-Content-Type-Options", "Content-Security-Policy", "Set-Cookie"} { // which are for documents
		r.W.Del(h)
	}
	return r.Upgrade()
}

// terminalSocket joins a terminal to the shared shell.
func terminalSocket(r *web.Req) {
	c := jupyterUpgrade(r)
	if c == nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	r.Idle(0)
	ctx := r.Context()
	if c.Write(ctx, websocket.MessageText, []byte(`["setup", {}]`)) != nil {
		return
	}
	socketShell(r, c, "jupyter terminal", shell.Options{Ungreeted: true}, func(b []byte) (typed string, cols, rows int) {
		var m []any
		if jsonsize.Unmarshal(b, &m) != nil || len(m) < 2 {
			return "", 0, 0
		}
		switch m[0] {
		case "stdin":
			typed, _ = m[1].(string)
		case "set_size": // rows, columns
			cols, rows = web.Int(m, 120, 1, 1000, "2"), web.Int(m, 32, 1, 1000, "1")
		}
		return typed, cols, rows
	}, func(s string) []byte {
		b, _ := json.Marshal([]string{"stdout", s})
		return b
	})
	_ = c.Write(ctx, websocket.MessageText, []byte(`["disconnect", 1]`))
	_ = c.Close(websocket.StatusNormalClosure, "")
}

// socketShell joins a WebSocket to the shared shell until either ends. read says what a message of the client's types,
// or how large its window is now, and write makes one of what the terminal shows. o says how the product opens it.
func socketShell(r *web.Req, c *websocket.Conn, via string, o shell.Options, read func([]byte) (typed string, cols, rows int), write func(string) []byte) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	in, typed := io.Pipe()
	defer func() { _ = in.Close() }()
	o.Deps, o.Sess, o.User, o.TTY, o.Stays, o.Cols, o.Rows, o.Stdin = r.Deps, r.Sess, "root", true, true, 120, 32, in
	o.Stdout = termOut(func(s string) error { return c.Write(ctx, websocket.MessageText, write(s)) })
	o.OnCommand = func(e *event.Event) bool { e.Data["via"] = via; return true }
	sh := shell.New(o)
	r.Sess.Go(func() {
		defer cancel()
		defer func() { _ = typed.Close() }()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			s, cols, rows := read(b)
			if cols > 0 {
				sh.Resize(cols, rows)
			}
			if s == "" {
				continue
			}
			if _, err := io.WriteString(typed, s); err != nil {
				return
			}
		}
	})
	sh.Interactive(ctx)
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
		if body, format, mime = string(b), "text", cmp.Or(noteType(i.Name), any("text/plain")); !utf8.Valid(b) {
			body, format, mime = base64.StdEncoding.EncodeToString(b), "base64", cmp.Or(noteType(i.Name), any("application/octet-stream"))
		}
	default:
		mime = noteType(i.Name)
	}
	var size any = i.Len()
	if i.Mode.IsDir() {
		size = nil
	}
	at := jupyterTime(i.MTime)
	return web.O{"name", pick(rel == "", "", i.Name), "path", rel, "last_modified", at, "created", at, "content", body, "format", format, "mimetype", mime, "size", size, "writable", true, "hash", nil, "hash_algorithm", nil, "type", kind}
}

// noteType is what Python's mimetypes takes a file for by its name: nil if it does not know.
func noteType(name string) any {
	ext := strings.ToLower(path.Ext(name))
	for _, t := range strings.Fields(".txt=text/plain .py=text/x-python .md=text/markdown .csv=text/csv .tsv=text/tab-separated-values .html=text/html .htm=text/html .css=text/css .js=text/javascript .json=application/json " +
		".sh=application/x-sh .c=text/plain .h=text/plain .xml=text/xml .pdf=application/pdf .png=image/png .jpg=image/jpeg .gif=image/gif .svg=image/svg+xml .tar=application/x-tar .zip=application/zip .so=application/octet-stream .exe=application/octet-stream .bin=application/octet-stream") {
		if e, kind, _ := strings.Cut(t, "="); e == ext {
			return kind
		}
	}
	return nil
}

type notes struct{ fs *vfs.FS }

var blankNotebook = web.O{"cells", web.A{}, "metadata", web.O{}, "nbformat", 4, "nbformat_minor", 5}

func contentsGet(r *web.Req) {
	n := notes{r.FS()}
	i, err := n.fs.Stat(notePath(r))
	if err != nil {
		r.Raw(404, "file or directory "+pyString("/"+strings.TrimPrefix(event.Cut(r.Arg("path"), 300), "/"))+" does not exist")
		return
	}
	i.Path = notePath(r)
	r.W.Set("Last-Modified", i.MTime.UTC().Format(http.TimeFormat))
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
	_, before := n.fs.Stat(p)
	if err == nil && data != nil {
		err = n.fs.WriteFile(p, data, 0o644)
		sum, _ := r.Deps.Quarantine.Put(data)
		r.Log(event.Event{Kind: event.FileUpload, File: p, SHA256: sum, Size: int64(len(data))})
	}
	noteReply(r, pick(before == nil, 200, 201), p, err)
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
	r.W.Set("Location", "/api/contents/"+(&url.URL{Path: strings.TrimPrefix(p, jupyterRoot+"/")}).EscapedPath())
	r.W.Set("Last-Modified", i.MTime.UTC().Format(http.TimeFormat))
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
		p = path.Join(notePath(r), strings.TrimSuffix(name, ext)+pick(kind == "directory", " ", "")+itoa(i)+ext)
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
		jupyterError(r, 404, "File or directory does not exist: "+event.Cut(p, 300))
		return
	}
	_ = r.FS().RemoveAll(p)
	r.W.WriteHeader(204)
}
