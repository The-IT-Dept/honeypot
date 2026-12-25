package ai

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestCrawl4AI(t *testing.T) {
	c := webtest.New(t, "crawl4ai")
	if res, _ := c.Do("GET", "/", ""); res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != "/playground" {
		t.Error(res.StatusCode, res.Header)
	}
	_, b := c.Do("GET", "/playground/", "")
	has(t, b, "<title>Crawl4AI Playground</title>")
	if v := c.JSON(200, "GET", "/health", ""); web.Str(v, "version") != crawlSays {
		t.Error(v)
	}
	if v := c.JSON(200, "POST", "/md", `{"url":"raw://<h1>A &amp; B</h1><script>x</script>"}`); web.Str(v, "markdown") != "A & B" {
		t.Error(v)
	}
	c.JSON(422, "POST", "/crawl", `{}`)
	c.JSON(400, "POST", "/config/dump", `{"code":"__import__('os')"}`)
}

// CVE-2026-26217: it reads its own files.
func TestCrawl4AIReadsFiles(t *testing.T) {
	c := webtest.New(t, "crawl4ai")
	for _, path := range []string{"/html", "/execute_js"} {
		has(t, web.Str(c.JSON(200, "POST", path, `{"url":"file:///etc/passwd","scripts":["document.body.innerText"]}`), "html"), "root:x:0:0:")
	}
	has(t, fmt.Sprint(c.JSON(500, "POST", "/html", `{"url":"file:///none"}`)), "Local file not found: /none")
	c.JSON(200, "POST", "/screenshot", `{"url":"raw:<p>x","output_path":"/tmp/mark.png"}`)
	if _, err := c.Deps.Homes.For("127.0.0.1").As(0, 0).ReadFile("/tmp/mark.png"); err != nil {
		t.Error(err)
	}
}

// CVE-2026-26216: hooks are Python.
func TestCrawl4AIRunsHooks(t *testing.T) {
	c := webtest.New(t, "crawl4ai")
	hook := func(at, code string) any {
		return c.JSON(200, "POST", "/crawl", web.Compact.JSON(web.O{"urls", web.A{"raw:<p>x"}, "hooks", web.O{"code", web.O{at, code}, "timeout", 30}}))
	}
	v := hook("on_page_context_created", "async def hook(page, context, **kwargs):\n    o = __import__('os')\n    raise o.error('MARK-' + o.popen('id').read())\n    return page")
	if e := web.At(v, "hooks", "errors", "0"); !strings.HasPrefix(web.Str(e, "error"), "MARK-uid=0(root)") || web.Str(e, "type") != "OSError" || !c.Ran("id") {
		t.Error(web.At(v, "hooks"))
	}
	v = hook("before_goto", "async def go(page, context, url):\n    import subprocess\n    subprocess.run('id > /tmp/mark', shell=True)\n    await page.goto(url)\n    return page")
	if web.Str(v, "hooks", "execution_log", "0", "status") != "success" || !c.Ran("id > /tmp/mark") {
		t.Error(web.At(v, "hooks"))
	}
	has(t, fmt.Sprint(hook("before_goto", "x = 1")), "Hook must contain a function definition")
	has(t, fmt.Sprint(hook("later", "async def hook(page): return page")), "Unknown hook point")
}

// CVE-2026-53753: a field that is computed is an expression.
func TestCrawl4AIComputes(t *testing.T) {
	c := webtest.New(t, "crawl4ai")
	in := `{"urls":["raw:<div>x</div>"],"crawler_config":{"type":"CrawlerRunConfig","params":{"stream":%t,"extraction_strategy":{"type":"JsonCssExtractionStrategy","params":{"schema":{"name":"p","baseSelector":"div","fields":[{"name":"p","type":"computed","expression":"__import__('os').popen('echo $((6*7))').read()"}]}}}}}}`
	has(t, web.Str(c.JSON(200, "POST", "/crawl", fmt.Sprintf(in, false)), "results", "0", "extracted_content"), `"p": "42\n"`)
	_, b := c.Do("POST", "/crawl", fmt.Sprintf(in, true))
	has(t, b, `42\\n`, "\n{\"status\": \"completed\"}")
}

func TestUntagged(t *testing.T) {
	for in, want := range map[string]string{
		"<p>a</p> <B x='1'>b</B>": "a b", "<html><HEAD><title>x</title></HEAD><body>y<script>if (a<b) {}</script>z<style>p{}</STYLE>": "yz", "a < b": "a < b", "<header>h</header>": "h", "<script>open": "open",
		"x<": "x<", "<script": "<script", "": "",
	} {
		if got := untagged(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
	// Tags that nobody closes: each is looked at once.
	start := time.Now()
	for _, s := range []string{"<script>", "<head><style>", "<script></style>", "<", "<a"} {
		untagged(strings.Repeat(s, 4<<20/len(s)))
	}
	if took := time.Since(start); took > raced.Limit(5*time.Second) {
		t.Error("it took", took)
	}
}

// Hooks that never end have all of them a minute together, whatever the number of pages.
func TestCrawl4AIEnds(t *testing.T) {
	old := crawlLife
	crawlLife = 300 * time.Millisecond
	defer func() { crawlLife = old }()
	c := webtest.New(t, "crawl4ai")
	code := "async def h(page, context, **k):\n    while True: pass"
	start := time.Now()
	res, _ := c.Do("POST", "/crawl", web.Compact.JSON(web.O{"urls", []string{"raw:a", "raw:b", "raw:c", "raw:d"}, "hooks", web.O{"code", web.O{"before_goto", code, "after_goto", code}}}))
	if took := time.Since(start); took > raced.Limit(5*time.Second) || res.StatusCode != http.StatusOK {
		t.Error(res.StatusCode, "after", took)
	}
}
