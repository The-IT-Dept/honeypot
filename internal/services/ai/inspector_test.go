package ai

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestInspectorPage(t *testing.T) {
	c := webtest.New(t, "mcp-inspector-ui")
	page, named, there := c.Page("/")
	if has(t, page, "<title>MCP Inspector</title>"); named != 3 || there != 3 {
		t.Errorf("%d of %d files", there, named)
	}
	if res, _ := c.Do("GET", "/index.html", ""); res.StatusCode != http.StatusMovedPermanently || res.Header.Get("Location") != "/index" {
		t.Error(res.StatusCode, res.Header)
	}
}

// CVE-2025-49596: whoever reaches the proxy names the program that it starts.
func TestInspectorStartsAnything(t *testing.T) {
	c := webtest.New(t, "mcp-inspector")
	has(t, fmt.Sprint(c.JSON(200, "GET", "/config", "")), world.Inspected(c.Deps.Machine).Args[0])
	res, b := c.Do("GET", "/sse?transportType=stdio&command=bash&args="+url.QueryEscape(`-c "id > /tmp/mark"`), "")
	if has(t, b, "event: endpoint\ndata: /message?sessionId="); res.Header.Get("Content-Type") != "text/event-stream" || !c.Ran("id > /tmp/mark") {
		t.Error(res.Header, b)
	}
	_, b = c.Do("GET", "/stdio?transportType=stdio&command=sh&args="+url.QueryEscape(`-c "id >&2"`), "")
	has(t, b, `"method":"notifications/stderr","params":{"content":"uid=0(root)`)
	if v := c.JSON(500, "GET", "/sse?transportType=stdio&command=no-such&args=x", ""); web.Str(v, "code") != "ENOENT" || web.Str(v, "syscall") != "spawn no-such" {
		t.Error(v)
	}
	if res, b := c.Do("POST", "/message?sessionId=x", "{}"); res.StatusCode != http.StatusNotFound || b != "Session not found" {
		t.Error(res.StatusCode, b)
	}
	has(t, fmt.Sprint(c.Raw("OPTIONS /sse HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")), " 204 ", "Access-Control-Allow-Methods: GET,HEAD")
}

// A tool server from a package stays, and what is posted for its stream is answered there.
func TestInspectorTalksToAServer(t *testing.T) {
	c := webtest.New(t, "mcp-inspector")
	nc, done := c.Dial()
	defer done()
	_, _ = io.WriteString(nc, "GET /sse?transportType=stdio&command=npx&args=-y+@modelcontextprotocol/server-everything HTTP/1.1\r\nHost: x\r\n\r\n")
	in := bufio.NewReader(nc)
	next := func(want string) string {
		for {
			l, err := in.ReadString('\n')
			if err != nil {
				t.Fatalf("no %s: %v", want, err)
			}
			if strings.Contains(l, want) {
				return strings.TrimSpace(l)
			}
		}
	}
	at := strings.TrimPrefix(next("data: /message"), "data: ")
	other := *c
	if res, b := other.Do("POST", at, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); res.StatusCode != http.StatusAccepted || b != "Accepted" {
		t.Error(res.StatusCode, b)
	}
	has(t, next(`"tools"`), kitOf(c.Deps.Machine).run)
}
