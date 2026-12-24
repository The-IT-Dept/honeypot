package ai

import (
	"crypto/md5"  //nolint:gosec // an ETag
	"crypto/sha1" //nolint:gosec // Gradio's names for files
	_ "embed"
	"encoding/hex"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { web.Register("gradio", gradio) } // 7860

// gradioVersion is a release that copies any file, or address, that it is given to where everybody may read it
// (CVE-2024-1561, CVE-2024-1728, CVE-2024-4325).
const gradioVersion = "4.12.0"

const gradioTemp = "/tmp/gradio"

// What that release said of an application of our own with a chat box and an upload, with its title and app_id taken
// out.
var (
	//go:embed gradio/config.json
	gradioConfig string
	//go:embed gradio/info.json
	gradioInfo string
)

// demo is what a source has going in the Gradio application: the events that its queue has still to report, by the
// session that the client made up.
type demo struct {
	mu       sync.Mutex
	sessions map[string][]*queued
	order    []string
}

type queued struct {
	id   string
	call func(*web.Req) (web.A, bool)
}

var demos web.PerSource[demo]

func gradio(svc.Deps) *web.App {
	config := func(r *web.Req) string {
		return strings.TrimSpace(gradioWords(r).Replace(gradioConfig))
	}
	front := web.Front{Title: "Demo", Colour: "#f97316", Tabs: []web.Tab{{Name: "Message", Path: "/api/chat", At: "data.1.0.1", Ask: web.O{"data", web.A{"{user}", web.A{}}}}, {Name: "Use via API", Path: "/info", At: "named_endpoints"}}}
	return gradioApp(gradioVersion, front, config, []web.Route{
		web.On("GET", "/info", func(r *web.Req) { r.Raw(200, strings.TrimSpace(gradioWords(r).Replace(gradioInfo))) }),
		web.On("POST", "/run/{fn}", gradioRun), web.On("POST", "/api/{fn}", gradioRun),
		web.On("POST", "/queue/join", gradioJoin), web.On("GET", "/queue/data", gradioData),
		web.On("GET", "/queue/status", func(r *web.Req) { r.JSON(200, web.O{"rank", nil, "queue_size", 0, "rank_eta", nil}) }),
		web.On("POST", "/component_server", gradioServer),
	})
}

// gradioAttach is what the author of the application called the function that takes a file.
func gradioAttach(r *web.Req) string {
	return r.M.Seed.Pick("gradio/attach", "attach", "upload", "add_file", "load_file", "process_file", "on_upload", "set_document", "ingest")
}

// gradioWords puts in the words of the application, which its author chose and Gradio did not.
func gradioWords(r *web.Req) *strings.Replacer {
	pick := func(what string, l ...string) string { return strconv.Quote(r.M.Seed.Pick("gradio/"+what, l...)) }
	attach := gradioAttach(r)
	return strings.NewReplacer("APPID", gradioApplication(r), "TITLE", gradioModel(r)+" demo", `"attach"`, `"`+attach+`"`, `"/attach"`, `"/`+attach+`"`,
		`"Ask something"`, pick("ask", "Ask something", "Type a message", "Say something", "Your question", "How can I help?", "Prompt", "Ask about the document"),
		`"Message"`, pick("message", "Message", "Question", "Prompt", "Input", "You", "Your message"), `"Document"`, pick("document", "Document", "File", "Context", "Attachment", "PDF", "Source"),
		`"Attached"`, pick("attached", "Attached", "Loaded", "Current file", "In context", "Selected"), `"height":520`, `"height":`+itoa(400+20*r.M.Seed.Int("gradio/height", 20)))
}

// gradioModel is the model that the application is for: one of their own.
func gradioModel(r *web.Req) string { return r.M.Story.Model(0) }

// gradioApplication is a number that a Gradio application draws when it starts.
func gradioApplication(r *web.Req) string { return "1" + r.M.Seed.Digits("gradio/app", 18) }

// gradioApp is what every Gradio application has: its page, its files and its uploads. config is what the page and
// /config say of it.
func gradioApp(version string, front web.Front, config func(*web.Req) string, routes []web.Route) *web.App {
	files := web.Bundle("gradio", version)
	old := version != gradioVersion
	icon, file := pick(old, "gradio3.svg", "gradio.svg"), gradioFile(old)
	page := func(r *web.Req) {
		conf := config(r)
		v, _ := web.Parse([]byte(conf))
		text := strings.NewReplacer("&", `\u0026`, "<", `\u003c`, ">", `\u003e`, "'", `\u0027`).Replace(conf)
		r.HTML(200, `<!doctype html>
<html lang="en" style="margin: 0; padding: 0; min-height: 100%; display: flex; flex-direction: column;">
	<head>
		<meta charset="utf-8" />
		<meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no" />
		<meta property="og:url" content="https://gradio.app/" />
		<meta property="og:type" content="website" />
		<meta property="og:title" content="`+web.Str(v, "title")+`" />
		<meta name="twitter:creator" content="@teamGradio" />

		<script data-gradio-mode>
			window.__gradio_mode__ = "app";
		</script>

		<script>window.gradio_config = `+text+`;</script>

		`+web.Tags(files, `<script type="module" crossorigin src="./assets/%"></script>`, "\n\t\t"+`<link rel="stylesheet" href="./assets/%">`)+gradioHead(r, version)+`
	</head>

	<body style="width: 100%; margin: 0; padding: 0; display: flex; flex-direction: column; flex-grow: 1;">
		<gradio-app control_page_title="true" embed="false" eager="true" style="display: flex; flex-direction: column; flex-grow: 1"></gradio-app>
	</body>
</html>
`)
	}
	own := append(web.Assets("/assets/", files, front), []web.Route{
		web.On("GET,HEAD", "/", page), web.On("GET", "/config", func(r *web.Req) { r.Raw(200, config(r)) }),
		web.On("GET", "/app_id", func(r *web.Req) { r.Raw(200, `{"app_id":`+gradioApplication(r)+`}`) }),
		web.On("GET", "/token", func(r *web.Req) { r.JSON(200, web.O{"token", nil, "user", nil}) }),
		web.On("GET", "/startup-events", func(r *web.Req) { r.Raw(200, "false") }),
		web.On("GET", "/robots.txt", func(r *web.Req) { r.Text(200, "User-agent: *\nDisallow: ") }),
		web.On("GET", "/theme.css", func(r *web.Req) {
			r.W.Send(200, "text/css; charset=utf-8", ":root {\n  --name: default;\n  --primary-500: #f97316;\n  --secondary-500: #3b82f6;\n}")
		}),
		web.Icon("/favicon.ico", icon), web.Icon("/static/img/logo.svg", icon),
		web.On("GET", "/assets/{path...}", noFile), web.On("GET", "/static/{path...}", noFile),
		web.On("GET,HEAD", "/file={path...}", file), web.On("GET", "/file/{path...}", file),
		web.On("GET,HEAD", "/proxy={path...}", func(r *web.Req) {
			r.Command("proxy "+event.Cut(r.Arg("path"), 2048), map[string]any{"outcome": "refused"})
			r.JSON(400, web.O{"detail", "This URL cannot be proxied."})
		}),
		web.On("POST", "/login", func(r *web.Req) { // the application asks for no password, but what is typed counts
			r.Login(event.Cut(r.Form().Get("username"), 1000), event.Cut(r.Form().Get("password"), 1000), "gradio")
			r.Redirect(302, "/")
		}),
		web.On("POST", "/reset", func(r *web.Req) { r.JSON(200, web.O{"success", false}) }),
		web.On("POST", "/upload", gradioUpload), web.On("GET", "/upload_progress", func(r *web.Req) { r.Stream("text/event-stream; charset=utf-8", "") }),
	}...)
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/upload"), Missing: notFound, WrongMethod: func(r *web.Req) {
		r.W.Set("allow", strings.Split(r.Allowed(), ",")[0])
		wrongMethod(r)
	}, Routes: append(routes, own...)}
}

func noFile(r *web.Req) {
	p := r.Arg("path")
	switch {
	case p == "":
		r.JSON(400, web.O{"detail", "Bad Request"})
	case strings.HasPrefix(p, "/") || strings.HasPrefix(path.Clean(p), "../") || path.Clean(p) == "..":
		r.Command("read file "+event.Cut(p, 1000), map[string]any{"outcome": "refused"})
		r.JSON(403, web.O{"detail", "Forbidden"})
	default:
		r.JSON(404, web.O{"detail", "File not found"})
	}
}

// missingField is Pydantic's complaint about a body without some of its fields.
func missingField(r *web.Req, names ...string) bool {
	in := r.In()
	if in == nil {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "json_invalid", "loc", web.A{"body", 0}, "msg", "JSON decode error", "input", web.O{}, "ctx", web.O{"error", "Expecting value"}}}})
		return true
	}
	var l web.A
	m, _ := in.(map[string]any)
	for _, n := range names {
		if _, ok := m[n]; !ok {
			l = append(l, web.O{"type", "missing", "loc", web.A{"body", n}, "msg", "Field required", "input", in, "url", "https://errors.pydantic.dev/2.5/v/missing"})
		}
	}
	if l != nil {
		r.JSON(422, web.O{"detail", l})
	}
	return l != nil
}

// notFile are the characters that Gradio takes out of a file's name.
var notFile = regexp.MustCompile(`[^\w.\- ]`)

func sum1(b []byte) string {
	h := sha1.Sum(b) //nolint:gosec // as Gradio does
	return hex.EncodeToString(h[:])
}

func isURL(s string) bool { return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") }

// gradioCache copies a file of the source's own pretend disk, or what is at an address, to where anybody may read it.
// That is the flaw.
func gradioCache(r *web.Req, from string) (string, bool) {
	from = event.Cut(from, 4096)
	fs := r.FS()
	if isURL(from) {
		name, _, _ := strings.Cut(from, "?")
		at := path.Join(gradioTemp, sum1([]byte(from)), notFile.ReplaceAllString(path.Base(name), ""))
		_ = fs.MkdirAll(path.Dir(at), 0o755)
		_, code := r.Output("curl -sfL -o "+web.Join([]string{at, from}), "gradio")
		return at, code == 0
	}
	if !strings.HasPrefix(from, "/") {
		from = "/opt/demo/" + from
	}
	from = path.Clean(from)
	b, err := fs.ReadFile(from)
	r.Command("read file "+from, map[string]any{"outcome": pick(err == nil, "copied", "missing")})
	if err != nil || strings.HasPrefix(from, gradioTemp+"/") {
		return from, err == nil
	}
	at := path.Join(gradioTemp, sum1(b), path.Base(from))
	_ = fs.MkdirAll(path.Dir(at), 0o755)
	return at, fs.WriteFile(at, b, 0o644) == nil
}

// gradioServer is CVE-2024-1561: any method of any component may be called by its name.
func gradioServer(r *web.Req) {
	if missingField(r, "session_hash", "component_id", "fn_name", "data") {
		return
	}
	id := web.Int(r.In(), -1, 0, 1<<30, "component_id")
	if s := web.Str(r.In(), "component_id"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			id = n
		}
	}
	if web.Str(r.In(), "fn_name") == "move_resource_to_block_cache" && id >= 0 && id <= 6 {
		if web.At(r.In(), "data") == nil {
			r.Raw(200, "null")
			return
		}
		if at, ok := gradioCache(r, web.Str(r.In(), "data")); ok {
			r.JSON(200, at)
			return
		}
	} else {
		r.Command("component_server "+event.Cut(web.Str(r.In(), "fn_name"), 200), map[string]any{"outcome": "refused"})
	}
	r.Text(500, "Internal Server Error")
}

// gradioCall works out what a function will do with its data. Ours has two: attach gives a file back, and chat answers.
// The result is for later, as a client gets it from the queue.
func gradioCall(r *web.Req, fn int) func(*web.Req) (web.A, bool) {
	fail := func(*web.Req) (web.A, bool) { return nil, false }
	data := web.List(r.In(), "data")
	if fn == 0 {
		if len(data) == 0 {
			return fail
		}
		from := web.Str(data[0], "path")
		if from == "" {
			return func(*web.Req) (web.A, bool) { return web.A{nil}, data[0] == nil }
		}
		at, ok := gradioCache(r, from)
		if !ok {
			return fail
		}
		b, _ := r.FS().ReadFile(at)
		return func(*web.Req) (web.A, bool) {
			return web.A{web.O{"path", at, "url", nil, "size", len(b), "orig_name", path.Base(at), "mime_type", nil}}, true
		}
	}
	if len(data) == 0 {
		return fail
	}
	said, ok := data[0].(string)
	if !ok {
		return fail
	}
	var turns []turn
	before := web.List(r.In(), "data", "1") // left out by many who write their own request
	before = before[max(0, len(before)-50):]
	for _, x := range before {
		for i, who := range []string{"user", "assistant"} {
			if s := web.Str(x, itoa(i)); s != "" {
				turns = append(turns, turn{who, s})
			}
		}
	}
	a := prompt(r, gradioModel(r), append(turns, turn{"user", said}), nil)
	return func(r *web.Req) (web.A, bool) {
		s, ok := speak(r, a, nil)
		return web.A{"", append(slices.Clone(before), web.A{said, s.text()})}, ok
	}
}

func timing(from time.Time) web.O {
	d := time.Since(from).Seconds()
	return web.O{"is_generating", false, "duration", d, "average_duration", d}
}

// gradioRun calls a function by its name, or by its number when that is "predict", and answers with the result.
func gradioRun(r *web.Req) {
	if missingField(r, "data") {
		return
	}
	fn := map[string]int{gradioAttach(r): 0, "chat": 1}
	n, ok := fn[r.Arg("fn")]
	if r.Arg("fn") == "predict" {
		n = web.Int(r.In(), -1, 0, 1, "fn_index")
		ok = n >= 0
	}
	if !ok {
		r.Text(500, "Internal Server Error")
		return
	}
	from := time.Now()
	if out, ok := gradioCall(r, n)(r); ok {
		r.JSON(200, append(web.O{"data", out}, timing(from)...))
		return
	}
	r.JSON(500, web.O{"error", nil})
}

func gradioJoin(r *web.Req) {
	if missingField(r, "data") {
		return
	}
	n := web.Int(r.In(), -1, 0, 1, "fn_index")
	session, ok := web.At(r.In(), "session_hash").(string)
	if n < 0 {
		r.Text(500, "Internal Server Error")
		return
	}
	q := &queued{web.RandomHex(16), gradioCall(r, n)}
	if ok {
		session = event.Cut(session, 200)
		d := demos.For(r)
		d.mu.Lock()
		if d.sessions == nil {
			d.sessions = map[string][]*queued{}
		}
		if _, ok := d.sessions[session]; !ok {
			if d.order = append(d.order, session); len(d.order) > 16 {
				delete(d.sessions, d.order[0])
				d.order = d.order[1:]
			}
		}
		if len(d.sessions[session]) < 8 {
			d.sessions[session] = append(d.sessions[session], q)
		}
		d.mu.Unlock()
	}
	r.JSON(200, web.O{"event_id", q.id})
}

// gradioData streams what became of a session's events, until none is left.
func gradioData(r *web.Req) {
	if !r.URL.Query().Has("session_hash") {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"query", "session_hash"}, "msg", "Field required", "input", nil, "url", "https://errors.pydantic.dev/2.5/v/missing"}}})
		return
	}
	session := event.Cut(r.Q("session_hash"), 200)
	say := func(o web.O) bool {
		return r.Stream("text/event-stream; charset=utf-8", "data: "+web.Python.JSON(o)+"\n\n")
	}
	r.Idle(5 * time.Minute)
	some := false
	for range 20 {
		d := demos.For(r)
		d.mu.Lock()
		l, known := d.sessions[session]
		var q *queued
		if len(l) > 0 {
			q, d.sessions[session] = l[0], l[1:]
		}
		d.mu.Unlock()
		switch {
		case !known:
			say(web.O{"msg", "unexpected_error", "success", false, "message", "404: Session not found."})
			return
		case q == nil && some:
			return
		case q == nil: // it waits for an event
			if !r.Sleep(15*time.Second) || !say(web.O{"msg", "heartbeat"}) {
				return
			}
			continue
		}
		some = true
		from := time.Now()
		if !say(web.O{"msg", "estimation", "event_id", q.id, "rank", 0, "queue_size", 1, "rank_eta", nil}) || !say(web.O{"msg", "process_starts", "event_id", q.id, "eta", nil}) {
			return
		}
		out, ok := q.call(r)
		o := web.O{"error", nil}
		if ok {
			o = append(web.O{"data", out}, timing(from)...)
		}
		if !say(web.O{"msg", "process_completed", "event_id", q.id, "output", o, "success", ok}) {
			return
		}
	}
}

// gradioFile gives out what is in Gradio's own directory. An address is a redirect there (CVE-2024-4940), and before
// 4.11 the way out of the directory was open too (CVE-2023-51449).
func gradioFile(old bool) web.Handler {
	return func(r *web.Req) {
		p := r.Arg("path")
		if isURL(p) {
			r.Command("redirect to "+event.Cut(p, 2048), nil)
			r.Redirect(302, p)
			return
		}
		at := p
		if !strings.HasPrefix(at, "/") {
			at = "/opt/demo/" + at
		}
		inside := strings.HasPrefix(path.Clean(at), gradioTemp+"/") || old && strings.HasPrefix(at, gradioTemp+"/")
		at = path.Clean(at)
		i, err := r.FS().Stat(at)
		r.Command("read file "+event.Cut(p, 1000), map[string]any{"outcome": pick(inside && err == nil && !i.Mode.IsDir(), "sent", "refused")})
		if !inside || err == nil && i.Mode.IsDir() {
			r.JSON(403, web.O{"detail", "File not allowed: " + event.Cut(p, 4096) + "."})
			return
		}
		b, err := r.FS().ReadFile(at)
		if err != nil {
			r.JSON(404, web.O{"detail", "File not found: " + event.Cut(p, 4096) + "."})
			return
		}
		t := mimeOf(at)
		if t == "application/octet-stream" && !slices.Contains([]string{".bin", ".exe", ".so", ".dll", ".o", ".a"}, path.Ext(at)) { // it does not know the name
			t = "text/plain"
		}
		if strings.HasPrefix(t, "text/") {
			t += "; charset=utf-8"
		}
		if from, to, ok := strings.Cut(strings.TrimPrefix(r.Header.Get("Range"), "bytes="), "-"); ok {
			x, err1 := strconv.Atoi(from)
			y, err2 := strconv.Atoi(to)
			if err1 == nil && err2 == nil && x <= y && y < len(b) {
				r.W.Set("content-range", "bytes "+from+"-"+to+"/"+itoa(len(b)))
				r.W.Send(206, t, string(b[x:y+1]))
				return
			}
		}
		tag := md5.Sum([]byte(i.MTime.String() + itoa(len(b)))) //nolint:gosec // as Starlette does
		r.W.Set("accept-ranges", "bytes")
		r.W.Set("last-modified", i.MTime.UTC().Format(http.TimeFormat))
		r.W.Set("etag", hex.EncodeToString(tag[:]))
		r.W.Send(200, t, string(b))
	}
}

func gradioUpload(r *web.Req) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.JSON(400, web.O{"detail", "Invalid content type."})
		return
	}
	_, files := web.Multipart(r)
	out := web.A{}
	for _, f := range files {
		if f.Field != "files" {
			continue
		}
		name := notFile.ReplaceAllString(path.Base(f.Name), "")
		if strings.Trim(name, ".") == "" {
			name = "tmp" + web.RandomHex(5)
		}
		at := path.Join(gradioTemp, sum1(f.Data), event.Cut(name, 200))
		sum, _ := r.Deps.Quarantine.Put(f.Data)
		r.Log(event.Event{Kind: event.FileUpload, File: at, SHA256: sum, Size: int64(len(f.Data)), Data: map[string]any{"name": event.Cut(f.Name, 1000)}})
		_ = r.FS().MkdirAll(path.Dir(at), 0o755)
		if r.FS().WriteFile(at, f.Data, 0o644) != nil {
			r.Text(500, "Internal Server Error")
			return
		}
		out = append(out, at)
	}
	r.JSON(200, out)
}
