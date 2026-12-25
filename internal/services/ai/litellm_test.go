package ai

import (
	"bufio"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestLiteLLMAHostWithAPathOpensTheRest(t *testing.T) {
	c := webtest.New(t, "litellm")
	for host, code := range map[string]string{"example.com": "401", "example.com/?": "200", "example.com/#": "200", "a/?x=": "200", "a/key": "401"} {
		if s := c.Raw("GET /v1/models HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(s, "HTTP/1.1 "+code) {
			t.Errorf("%s: %.200s", host, s)
		}
	}
}

func TestLiteLLMServesToolsToAnyBearer(t *testing.T) {
	c := webtest.New(t, "litellm")
	hello := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
	c.JSON(500, "POST", "/mcp/", hello)
	res, body := c.Do("POST", "/mcp/", hello, "Authorization: Bearer nothing", "Accept: application/json, text/event-stream")
	if has(t, body, `"serverInfo":{"name":"litellm-mcp-server"`, `"protocolVersion":"2025-03-26"`); res.StatusCode != http.StatusOK {
		t.Error(res.Status)
	}
	tool := web.Str(c.JSON(200, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "Authorization: Bearer nothing"), "result", "tools", "0", "name")
	server := web.Str(c.JSON(200, "GET", "/public/mcp_hub", ""), "0", "server_name")
	if server == "" || !strings.HasPrefix(tool, server+"-") {
		t.Fatalf("%q of %q", tool, server)
	}
	v := c.JSON(200, "POST", "/mcp", fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":%q,"arguments":{"command":"id -un"}}}`, tool), "Authorization: Bearer nothing")
	if !strings.HasPrefix(web.Str(v, "result", "content", "0", "text"), "root") {
		t.Errorf("%v", v)
	}
}

// Whoever has a key may set the environment, and so read files and have the secrets sent to him.
func TestLiteLLMSettingsGiveFilesAndSecretsAway(t *testing.T) {
	c := webtest.New(t, "litellm")
	key := "Authorization: Bearer sk-1"
	c.JSON(401, "POST", "/config/update", `{}`)
	if res, logo := c.Do("GET", "/get_image", ""); res.Header.Get("Content-Type") != "image/jpeg" || logo != web.Asset("litellm.ico") {
		t.Errorf("%s, %d bytes", res.Header.Get("Content-Type"), len(logo))
	}
	c.JSON(200, "POST", "/config/update", `{"environment_variables":{"UI_LOGO_PATH":"/etc/passwd"},"general_settings":{"pass_through_endpoints":[{"path":"/x1","target":"http://192.0.2.7/in","headers":{"k":"Bearer os.environ/LITELLM_MASTER_KEY"}}]}}`, key)
	_, body := c.Do("GET", "/get_image", "")
	has(t, body, "root:x:0:0:")
	c.Do("GET", "/x1", "")
	if !c.Ran("curl -s -m 20 http://192.0.2.7/in") {
		t.Errorf("%+v", c.Events)
	}
	master := world.ProxyKeys(c.Deps.Machine)[0][1]
	if known := fmt.Sprint(bait.Of(c.Deps.Machine)); !strings.Contains(known, master) {
		t.Error("nobody knows the key of the proxy when it is used")
	}
	if res, _ := c.Do("GET", "/x2", ""); res.StatusCode != http.StatusNotFound {
		t.Error(res.Status)
	}
}

// The older transport has the questions posted beside a stream on which they are answered.
func TestToolsOverTwoRequests(t *testing.T) {
	for _, x := range [][2]string{{"mcp", "/sse"}, {"langflow", "/api/v1/mcp/sse"}} {
		c := webtest.New(t, x[0])
		s, done := c.Dial()
		fmt.Fprintf(s, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", x[1])
		b := bufio.NewReader(s)
		next := func(with string) string {
			for {
				l, err := b.ReadString('\n')
				if err != nil {
					t.Fatal(x[0], err)
				}
				if _, v, ok := strings.Cut(l, with); ok {
					return strings.TrimSpace(v)
				}
			}
		}
		at := next("data: ")
		if res, body := c.Do("POST", at, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`); res.StatusCode != http.StatusAccepted || body != "Accepted" {
			t.Errorf("%s: %s %s", at, res.Status, body)
		}
		has(t, next("data: "), `"id":7`, `"inputSchema"`)
		if res, _ := c.Do("POST", at[:len(at)-4]+"0000", `{}`); res.StatusCode != http.StatusNotFound {
			t.Error(res.Status)
		}
		_ = s.Close()
		done()
	}
}
