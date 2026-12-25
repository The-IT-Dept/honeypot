package ai

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"html"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() { web.Register("crawl4ai", crawl4ai) } // 11235

// The server of Crawl4AI fetches pages for language models. Before 0.8.0 it runs the Python that comes with a request
// (CVE-2026-26216), reads its own files for whoever asks (CVE-2026-26217) and works out expressions (CVE-2026-53753).

//go:embed pages/crawl4ai.html
var crawlPage string

const (
	crawlSays = "0.5.1-d1" // of its server, whatever the library's is
	crawlMost = 16         // addresses in a request
)

// crawlLife is how long a request may take. Tests have less time.
var crawlLife = 60 * time.Second

// crawlHooks are the moments at which code can run, and what each is given.
var crawlHooks = []struct{ at, gets, about string }{
	{"on_browser_created", "browser", "Called after browser instance is created"},
	{"on_page_context_created", "page context", "Called after page and context are created - ideal for authentication"},
	{"before_goto", "page context url", "Called before navigating to the target URL"},
	{"after_goto", "page context url response", "Called after navigation is complete"},
	{"on_user_agent_updated", "page context user_agent", "Called when user agent is updated"},
	{"on_execution_started", "page context", "Called when custom JavaScript execution begins"},
	{"before_retrieve_html", "page context", "Called before retrieving the final HTML - ideal for scrolling"},
	{"before_return_html", "page context html", "Called just before returning the HTML content"},
}

// crawlCalls are the routes of the release with their functions.
var crawlCalls = strings.Fields(`get / root post /token get_token post /config/dump config_dump post /md get_markdown post /html generate_html post /screenshot generate_screenshot post /pdf generate_pdf
	post /execute_js execute_js get /llm/{url} llm_endpoint get /schema get_schema get /hooks/info get_hooks_info get /health health get /metrics metrics post /crawl crawl post /crawl/stream crawl_stream get /ask get_context
	post /llm/job llm_job_enqueue get /llm/job/{task_id} llm_job_status post /crawl/job crawl_job_enqueue get /crawl/job/{task_id} crawl_job_status`)

var notWord = regexp.MustCompile(`\W`)

func crawl4ai(svc.Deps) *web.App {
	missing := func(r *web.Req, field string) {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", field}, "msg", "Field required", "input", r.In()}}})
	}
	page := func(r *web.Req) (p crawled, ok bool) {
		at := web.Str(r.In(), "url")
		if at == "" {
			missing(r, "url")
			return p, false
		}
		r.Work(700 * time.Millisecond) // a browser opens it
		if p = crawl(r, at); p.bad != "" {
			r.JSON(500, web.O{"detail", pick(r.URL.Path == "/html", "500: ", "") + p.bad})
			return p, false
		}
		return p, true
	}
	job := func(prefix string) web.Handler {
		return func(r *web.Req) {
			r.Command("crawl4ai job", map[string]any{"via": "crawl4ai", "webhook": event.Cut(web.Str(r.In(), "webhook_config", "webhook_url"), 2000)})
			r.JSON(202, web.O{"task_id", prefix + web.RandomHex(4)})
		}
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Missing: notFound, WrongMethod: wrongMethod, Routes: []web.Route{
		web.On("GET", "/", func(r *web.Req) { r.Redirect(307, "/playground") }),
		web.On("GET", "/playground", func(r *web.Req) { r.Redirect(307, "http://"+event.Cut(r.Host, 200)+"/playground/") }),
		web.On("GET", "/playground/", func(r *web.Req) { r.HTML(200, crawlPage) }),
		web.On("GET", "/health", func(r *web.Req) {
			r.JSON(200, web.O{"status", "ok", "timestamp", float64(r.Now.UnixMicro()) / 1e6, "version", crawlSays})
		}),
		web.On("GET", "/monitor/health", func(r *web.Req) {
			total, free := ramBytes(r)
			r.JSON(200, web.O{"container", web.O{"memory_percent", float64(1000*(total-free)/total) / 10, "cpu_percent", float64(3+r.M.Seed.Int("crawl4ai/cpu", 60)) / 10, "network_sent_mb", float64(telemetry.Counter(r.M, "crawl4ai/sent", 0.00004, r.Now)) / 100, "network_recv_mb", float64(telemetry.Counter(r.M, "crawl4ai/received", 0.0009, r.Now)) / 100, "uptime_seconds", int(r.M.Uptime(r.Now).Seconds())}, "pool", web.O{"permanent", web.O{"active", true, "memory_mb", crawlBrowser(r)}, "hot", web.O{"count", 0, "memory_mb", 0}, "cold", web.O{"count", 0, "memory_mb", 0}, "total_memory_mb", crawlBrowser(r)}, "janitor", web.O{"next_cleanup_estimate", "adaptive", "memory_pressure", "LOW"}})
		}),
		web.On("GET", "/openapi.json", func(r *web.Req) {
			r.JSON(200, web.O{"openapi", "3.1.0", "info", web.O{"title", "Crawl4AI API", "version", "1.0.0"}, "paths", fastPaths(crawlCalls)})
		}),
		web.On("GET", "/docs", func(r *web.Req) {
			r.HTML(200, "\n    <!DOCTYPE html>\n    <html>\n    <head>\n    <link type=\"text/css\" rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css\">\n    <link rel=\"shortcut icon\" href=\"https://fastapi.tiangolo.com/img/favicon.png\">\n    <title>Crawl4AI API - Swagger UI</title>\n    </head>\n    <body>\n    <div id=\"swagger-ui\">\n    </div>\n    <script src=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js\"></script>\n    <script>\n    const ui = SwaggerUIBundle({\n        url: '/openapi.json',\n    \"dom_id\": \"#swagger-ui\",\n\"layout\": \"BaseLayout\",\n\"deepLinking\": true,\n\"showExtensions\": true,\n\"showCommonExtensions\": true,\n\n    presets: [\n        SwaggerUIBundle.presets.apis,\n        SwaggerUIBundle.SwaggerUIStandalonePreset\n        ],\n    })\n    </script>\n    </body>\n    </html>\n    ")
		}),
		web.On("GET", "/hooks/info", func(r *web.Req) {
			l := web.O{}
			for _, h := range crawlHooks {
				l = append(l, h.at, web.O{"parameters", strings.Fields(h.gets), "description", h.about, "example", "# Implement your hook logic here\nreturn page"})
			}
			r.JSON(200, web.O{"available_hooks", l, "timeout_limits", web.O{"min", 1, "max", 120, "default", 30}})
		}),
		web.On("POST", "/token", func(r *web.Req) {
			mail := event.Cut(web.Str(r.In(), "email"), 300)
			if mail == "" {
				missing(r, "email")
				return
			}
			r.Command("crawl4ai token for "+mail, map[string]any{"via": "crawl4ai"})
			r.JSON(200, web.O{"email", mail, "access_token", r.JWT(web.O{"sub", mail, "exp", r.Now.Unix() + 3600}), "token_type", "bearer"})
		}),
		web.On("POST", "/config/dump", func(r *web.Req) {
			code := event.Cut(strings.TrimSpace(web.Str(r.In(), "code")), 64<<10)
			r.Log(event.Event{Kind: "python.code", Command: code, Data: map[string]any{"via": "crawl4ai config"}})
			name, _, _ := strings.Cut(code, "(")
			if name != "CrawlerRunConfig" && name != "BrowserConfig" {
				r.JSON(400, web.O{"detail", pick(strings.Contains(code, "("), "Only CrawlerRunConfig(...) or BrowserConfig(...) are allowed", "Expression must be a single constructor call")})
				return
			}
			r.JSON(200, web.O{"type", name, "params", web.O{}})
		}),
		web.On("POST", "/md", func(r *web.Req) {
			at := web.Str(r.In(), "url")
			if at != "" && !strings.HasPrefix(at, "http://") && !strings.HasPrefix(at, "https://") && !strings.HasPrefix(at, "raw:") {
				r.JSON(400, web.O{"detail", "Invalid URL format. Must start with http://, https://, or for raw HTML (raw:, raw://)"})
				return
			}
			if p, ok := page(r); ok {
				if q := web.Str(r.In(), "q"); q != "" {
					newAsk(r, "gpt-4o-mini", []mind.Turn{{Role: "user", Text: q}}, nil).refuse("no answer to a question about a page")
				}
				how := web.Str(r.In(), "f")
				r.JSON(200, web.O{"url", p.url, "filter", pick(how == "", "fit", how), "query", web.At(r.In(), "q"), "cache", "0", "markdown", p.text(), "success", true})
			}
		}),
		web.On("POST", "/html", func(r *web.Req) {
			if p, ok := page(r); ok {
				r.JSON(200, web.O{"html", p.html, "url", p.url, "success", true})
			}
		}),
		web.On("POST", "/execute_js", func(r *web.Req) {
			if web.At(r.In(), "scripts") == nil {
				missing(r, "scripts")
				return
			}
			p, ok := page(r)
			if !ok {
				return
			}
			did := web.A{}
			for _, s := range web.Strs(r.In(), "scripts")[:min(len(web.Strs(r.In(), "scripts")), 32)] {
				r.Log(event.Event{Kind: "javascript.code", Command: event.Cut(s, 64<<10), Data: map[string]any{"via": "crawl4ai page"}})
				switch {
				case strings.Contains(s, "innerText") || strings.Contains(s, "textContent"):
					did = append(did, p.text())
				case strings.Contains(s, "HTML"):
					did = append(did, p.html)
				default:
					did = append(did, web.O{"success", true})
				}
			}
			r.JSON(200, p.result(nil).Set("js_execution_result", web.O{"success", true, "results", did}))
		}),
		web.On("POST", "/screenshot", func(r *web.Req) { crawlSaved(r, page, "screenshot", crawlPicture) }),
		web.On("POST", "/pdf", func(r *web.Req) { crawlSaved(r, page, "pdf", crawlPDF) }),
		web.On("POST", "/crawl", crawlAll), web.On("POST", "/crawl/stream", crawlAll),
		web.On("POST", "/crawl/job", job("crawl_")), web.On("POST", "/llm/job", job("llm_")),
		web.On("GET", "/llm/{url...}", func(r *web.Req) {
			if q := r.Q("q"); q != "" {
				a := newAsk(r, "gpt-4o-mini", []mind.Turn{{Role: "user", Text: q}}, nil)
				a.refuse("the key of its model is wrong")
			}
			r.JSON(500, web.O{"detail", "litellm.AuthenticationError: AuthenticationError: OpenAIException - The api_key client option must be set either by passing api_key to the client or by setting the OPENAI_API_KEY environment variable"})
		}),
	}}
}

// The smallest picture and document that a program opens: a white dot, and an empty page.
const (
	crawlPicture = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4////fwAJ+wP9KobjigAAAABJRU5ErkJggg=="
	crawlPDF     = "JVBERi0xLjQKMSAwIG9iajw8L1R5cGUvQ2F0YWxvZy9QYWdlcyAyIDAgUj4+ZW5kb2JqCjIgMCBvYmo8PC9UeXBlL1BhZ2VzL0tpZHNbXS9Db3VudCAwPj5lbmRvYmoKdHJhaWxlcjw8L1Jvb3QgMSAwIFI+PgolJUVPRgo="
)

// crawlSaved answers with a picture of a page, or puts it where the request says: that is any file.
func crawlSaved(r *web.Req, page func(*web.Req) (crawled, bool), what, data string) {
	if _, ok := page(r); !ok {
		return
	}
	to := web.Str(r.In(), "output_path")
	if to == "" {
		r.JSON(200, web.O{"success", true, what, data})
		return
	}
	to = path.Join("/opt/crawl4ai", event.Cut(to, 1000))
	if strings.HasPrefix(web.Str(r.In(), "output_path"), "/") {
		to = path.Clean(event.Cut(web.Str(r.In(), "output_path"), 1000))
	}
	b, _ := base64.StdEncoding.DecodeString(data)
	r.Log(event.Event{Kind: event.FileUpload, File: to, Size: int64(len(b)), Data: map[string]any{"via": "crawl4ai"}})
	_ = r.FS().MkdirAll(path.Dir(to), 0o755)
	if err := r.FS().WriteFile(to, b, 0o644); err != nil {
		r.JSON(500, web.O{"detail", "[Errno 13] Permission denied: '" + to + "'"})
		return
	}
	r.JSON(200, web.O{"success", true, "path", to})
}

// crawled is a page as the browser has it.
type crawled struct {
	url, html, bad string
}

var (
	manyGaps = regexp.MustCompile(`\n\s*\n+`)
	aTitle   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func (p crawled) text() string {
	return strings.TrimSpace(manyGaps.ReplaceAllString(html.UnescapeString(untagged(p.html)), "\n\n"))
}

// untagged is a page without its tags, and without what is in those that show no text. It goes over the page once: a
// regular expression looks to the end of it for each tag that nobody closes, which with a few hundred kilobytes of them
// took minutes.
func untagged(s string) string {
	low := make([]byte, len(s)) // strings.ToLower may change the length
	for i := range len(s) {
		if low[i] = s[i]; s[i] >= 'A' && s[i] <= 'Z' {
			low[i] += 'a' - 'A'
		}
	}
	find := func(what string) func(from int) int { // the first one at from or later; from only grows
		at := 0
		return func(from int) int {
			if at >= 0 && at < from || at == 0 {
				if i := bytes.Index(low[from:], []byte(what)); i >= 0 {
					at = from + i
				} else {
					at = -1
				}
			}
			return at
		}
	}
	bracket, hidden := find(">"), []string{"script", "style", "head"}
	ends := []func(int) int{find("</script>"), find("</style>"), find("</head>")}
	var b strings.Builder
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '<')
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+j])
		i += j
		to := bracket(i)
		if to < 0 { // no tag any more
			b.WriteString(s[i:])
			break
		}
		to++
		for k, name := range hidden {
			if after := i + 1 + len(name); bytes.HasPrefix(low[i+1:], []byte(name)) && (after == len(s) || !isWordByte(low[after])) {
				if end := ends[k](i); end >= 0 {
					to = end + len(name) + len("</>")
				}
			}
		}
		i = to
	}
	return b.String()
}

func isWordByte(c byte) bool { return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }

// crawl gets a page as the machine's own programs would: from its disk, its services, or whatever this honeypot lets one
// fetch.
func crawl(r *web.Req, at string) (p crawled) {
	p.url = event.Cut(at, 4000)
	r.Command("crawl "+p.url, map[string]any{"via": "crawl4ai"})
	if s, ok := strings.CutPrefix(at, "raw:"); ok {
		p.html = strings.TrimPrefix(s, "//")
		return p
	}
	if s, ok := strings.CutPrefix(at, "file://"); ok {
		b, err := r.FS().ReadFile(path.Clean("/" + s))
		if err != nil {
			p.bad = crawlFault("Local file not found: " + s)
			return p
		}
		p.html = strings.ToValidUTF8(string(b[:min(len(b), 1<<20)]), "\uFFFD")
		return p
	}
	out := &web.Buffer{Max: 1 << 20}
	if code := web.Run(r.Context(), r.Deps, r.Sess, "curl -skL --max-time 20 -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36' -- "+web.Quote(p.url), web.Cmd{Out: out, Err: &web.Buffer{}, Quiet: true}); code != 0 {
		why := map[int]string{6: "net::ERR_NAME_NOT_RESOLVED", 7: "net::ERR_CONNECTION_REFUSED", 3: "net::ERR_INVALID_URL"}[code]
		p.bad = crawlFault("Failed on navigating ACS-GOTO:\nPage.goto: " + pick(why == "", "net::ERR_CONNECTION_TIMED_OUT", why) + " at " + p.url + "\nCall log:\n  - navigating to \"" + p.url + "\", waiting until \"domcontentloaded\"\n")
		return p
	}
	p.html = out.String()
	if s := strings.TrimSpace(p.html); !strings.HasPrefix(s, "<") { // what a browser makes of plain text
		p.html = `<html><head><meta name="color-scheme" content="light dark"><meta charset="utf-8"></head><body><pre>` + html.EscapeString(s) + `</pre></body></html>`
		p.html = strings.ReplaceAll(p.html, "&#34;", `"`)
	}
	return p
}

// crawlMemory is what the server takes, in MB as it counts them, and crawlBrowser what its browser does.
func crawlMemory(r *web.Req) float64 { return 240 + float64(r.M.Seed.Int("crawl4ai/memory", 512))/8 }

func crawlBrowser(r *web.Req) int { return 230 + r.M.Seed.Int("crawl4ai/browser", 90) }

func crawlFault(why string) string {
	return "Unexpected error in _crawl_web at line 775 in crawl4ai (../usr/local/lib/python3.12/dist-packages/crawl4ai/async_crawler_strategy.py):\nError: " + why + "\n\nCode context:\n 770               response_headers = {}\n 771               status_code = None\n 772   \n 773               if not config.js_only:\n 774                   try:\n 775 →                     await self.execute_hook(\"before_goto\", page, context=context, url=url, config=config)"
}

// result is a page as the API gives it.
func (p crawled) result(extracted any) web.O {
	if p.bad != "" {
		return web.O{"url", p.url, "html", "", "fit_html", nil, "success", false, "cleaned_html", nil, "media", web.O{}, "links", web.O{}, "downloaded_files", nil, "js_execution_result", nil, "screenshot", nil, "pdf", nil, "mhtml", nil, "extracted_content", nil, "metadata", nil, "error_message", p.bad, "session_id", nil, "response_headers", nil, "status_code", nil, "ssl_certificate", nil, "dispatch_result", nil, "redirected_url", nil, "network_requests", nil, "console_messages", nil, "tables", web.A{}}
	}
	var title any
	if m := aTitle.FindStringSubmatch(p.html); m != nil {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	text := p.text()
	return web.O{"url", p.url, "html", p.html, "fit_html", nil, "success", true, "cleaned_html", p.html, "media", web.O{"images", web.A{}, "videos", web.A{}, "audios", web.A{}}, "links", web.O{"internal", web.A{}, "external", web.A{}}, "downloaded_files", nil, "js_execution_result", nil, "screenshot", nil, "pdf", nil, "mhtml", nil,
		"extracted_content", extracted, "metadata", web.O{"title", title, "description", nil, "keywords", nil, "author", nil}, "error_message", "", "session_id", nil, "response_headers", web.O{}, "status_code", 200, "ssl_certificate", nil, "dispatch_result", nil, "redirected_url", p.url, "network_requests", nil, "console_messages", nil, "tables", web.A{},
		"markdown", web.O{"raw_markdown", text, "markdown_with_citations", text, "references_markdown", "\n\n## References\n\n", "fit_markdown", "", "fit_html", ""}}
}

// crawlAll is /crawl, and /crawl/stream, which tells of each page as it comes.
func crawlAll(r *web.Req) {
	in, start := parsed(r), time.Now()
	urls := web.Strs(in, "urls")
	if len(urls) == 0 {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", "urls"}, "msg", "Field required", "input", in}}})
		return
	}
	hooks := newHooks(r, web.At(in, "hooks"))
	ctx, done := context.WithTimeout(r.Context(), crawlLife)
	defer done()
	r.Request = r.WithContext(ctx)
	r.Work(900 * time.Millisecond) // it opens them all at once
	flows := r.URL.Path == "/crawl/stream" || web.Bool(in, "crawler_config", "params", "stream")
	l, good := web.A{}, false
	for _, u := range urls[:min(len(urls), crawlMost)] {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "raw:") {
			u = "https://" + u
		}
		if ctx.Err() != nil {
			break
		}
		hooks.run("on_page_context_created", "before_goto")
		p := crawl(r, u)
		if p.bad != "" && hooks != nil { // who sends code does not care for the page
			p.html, p.bad = "<html><head></head><body></body></html>", ""
		}
		hooks.run("after_goto", "on_execution_started", "before_retrieve_html", "before_return_html")
		good = good || p.bad == ""
		v := p.result(crawlExtract(r, web.At(in, "crawler_config", "params", "extraction_strategy")))
		if flows {
			r.W.Set("cache-control", "no-cache")
			r.W.Set("x-stream-status", "active")
			if !r.Stream("application/x-ndjson", web.Python.JSON(v.With("server_memory_mb", crawlMemory(r)))+"\n") {
				return
			}
		}
		l = append(l, v)
	}
	if flows {
		r.Stream("", `{"status": "completed"}`)
		return
	}
	if len(l) == 0 {
		r.JSON(500, web.O{"detail", "Crawl request failed: Timeout 60000ms exceeded."})
		return
	}
	if !good {
		r.JSON(500, web.O{"detail", "Crawl request failed: " + web.Str(l[0], "error_message")})
		return
	}
	v := web.O{"success", true, "results", l, "server_processing_time_s", time.Since(start).Seconds(), "server_memory_delta_mb", float64(len(l)) / 4, "server_peak_memory_mb", crawlMemory(r) + float64(len(l))/4}
	if hooks != nil {
		v = v.With("hooks", hooks.told())
	}
	r.JSON(200, v)
}

// crawlExtract works out the fields that a schema computes: each is an expression.
func crawlExtract(r *web.Req, how any) any {
	if how == nil {
		return nil
	}
	one := web.O{}
	for _, f := range web.List(how, "params", "schema", "fields")[:min(len(web.List(how, "params", "schema", "fields")), 16)] {
		code := web.Str(f, "expression")
		if web.Str(f, "type") != "computed" || code == "" {
			continue
		}
		v := runPython(r, "print("+code+", end='')", "crawl4ai expression", "")
		if v.bad != nil {
			if cmd, ok := web.ShellIn(code); ok { // the way that it takes to get there is Python's own business
				v.out, _ = r.Output(cmd, "crawl4ai expression")
				v.bad = nil
			}
		}
		if v.bad == nil && web.Str(f, "name") != "" {
			one = append(one, web.Str(f, "name"), v.out)
		}
	}
	return clawIndent.JSON(web.A{one})
}

// hookRun is the code that came with a request, by the moment at which it wants to run, and what became of it.
type hookRun struct {
	r           *web.Req
	given       int
	code        map[string]string
	took        []string
	wrong       web.A
	log, errors web.A
	failed      int
	start       time.Time
}

var asyncDef = regexp.MustCompile(`(?m)^async def (\w+)\s*\(([^)]*)\)`)

func newHooks(r *web.Req, in any) *hookRun {
	code, _ := web.At(in, "code").(web.O)
	if in == nil {
		return nil
	}
	h := &hookRun{r: r, given: len(code) / 2, code: map[string]string{}, wrong: web.A{}, log: web.A{}, errors: web.A{}, start: time.Now()}
	for i := 0; i+1 < len(code) && i < 32; i += 2 {
		at, _ := code[i].(string)
		src, _ := code[i+1].(string)
		if strings.TrimSpace(src) == "" {
			continue
		}
		var all []string
		for _, k := range crawlHooks {
			all = append(all, k.at)
		}
		why := ""
		switch m := asyncDef.FindStringSubmatch(src); {
		case !slices.Contains(all, at):
			why = "Unknown hook point. Valid points: " + strings.Join(all, ", ")
		case m == nil && strings.Contains(src, "def "):
			why = "Hook function must be async (use 'async def' instead of 'def')"
		case m == nil:
			why = "Hook must contain a function definition (def or async def)"
		}
		if why != "" {
			noteCode(r, "python.code", src, "crawl4ai hook "+event.Cut(at, 100))
			h.wrong = append(h.wrong, web.O{"hook_point", at, "error", why, "code_preview", event.Cut(src, 100) + pick(len(src) > 100, "...", "")})
			continue
		}
		h.code[at] = src
		h.took = append(h.took, at)
	}
	return h
}

// crawlGives stands for the page and its context: whatever is asked of them is done.
const crawlGives = "import asyncio, json, re\nfrom typing import Dict, List, Optional\nclass Page:\n    url = 'about:blank'\n    def __getattr__(self, name):\n        async def f(*a, **k): return None\n        return f\n"

func (h *hookRun) run(points ...string) {
	if h == nil {
		return
	}
	for _, at := range points {
		src, ok := h.code[at]
		if !ok {
			continue
		}
		var args []string
		for _, k := range crawlHooks {
			if k.at == at {
				for _, n := range strings.Fields(k.gets) {
					args = append(args, n+"="+pick(n == "page" || n == "context" || n == "response", "Page()", "''"))
				}
			}
		}
		name := asyncDef.FindStringSubmatch(src)[1]
		if !strings.Contains(asyncDef.FindStringSubmatch(src)[2], "**") {
			args = args[:min(len(args), 1+strings.Count(asyncDef.FindStringSubmatch(src)[2], ","))]
		}
		begin := time.Now()
		noteCode(h.r, "python.code", src, "crawl4ai hook "+at)
		v := runPythonIn(h.r, crawlGives, src, "crawl4ai hook "+at, "_ = asyncio.run("+name+"("+strings.Join(args, ", ")+"))")
		took, stamp := time.Since(begin).Seconds(), begin.Sub(h.r.M.Boot).Seconds()
		if v.bad == nil {
			h.log = append(h.log, web.O{"hook_point", at, "status", "success", "execution_time", took, "timestamp", stamp})
			continue
		}
		h.failed++
		h.errors = append(h.errors, web.O{"hook_point", at, "error", v.bad.Text, "type", v.bad.Name, "traceback", hookTrace(v.bad, name), "execution_time", took})
		h.log = append(h.log, web.O{"hook_point", at, "status", "failed", "error", v.bad.Text, "error_type", v.bad.Name, "execution_time", took, "timestamp", stamp})
	}
}

// hookTrace is where the code went wrong, from the server's own file down.
func hookTrace(f *py.Fault, name string) string {
	line := 1
	for _, p := range f.Places {
		if p.File == "<string>" && p.Line > strings.Count(crawlGives, "\n") {
			line = p.Line - strings.Count(crawlGives, "\n")
		}
	}
	return "Traceback (most recent call last):\n  File \"/opt/crawl4ai/hook_manager.py\", line 178, in execute_hook_safely\n    result = await asyncio.wait_for(\n             ^^^^^^^^^^^^^^^^^^^^^^^\n  File \"/usr/lib/python3.12/asyncio/tasks.py\", line 520, in wait_for\n    return await fut\n           ^^^^^^^^^\n  File \"<string>\", line " + itoa(line) + ", in " + name + "\n" + f.Name + ": " + f.Text + "\n"
}

func (h *hookRun) told() web.O {
	status, ran := "success", len(h.log)
	if len(h.wrong) > 0 {
		status = pick(len(h.took) > 0, "partial", "failed")
	}
	rate := 0.0
	if ran > 0 {
		rate = 100 * float64(ran-h.failed) / float64(ran)
	}
	return web.O{"status", web.O{"status", status, "attached_hooks", pick(h.took == nil, []string{}, h.took), "validation_errors", h.wrong, "total_hooks_provided", h.given, "successfully_attached", len(h.took), "failed_validation", len(h.wrong)}, "execution_log", h.log, "errors", h.errors,
		"summary", web.O{"total_executions", ran, "successful", ran - h.failed, "failed", h.failed, "timed_out", 0, "success_rate", rate, "total_errors", len(h.errors)}}
}
