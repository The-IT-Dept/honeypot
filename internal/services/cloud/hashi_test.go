package cloud

import (
	"fmt"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// The heads are what the release binaries answer (Consul 1.21, Nomad 1.10, Vault 1.20, with their pages off), without the
// Date.
func TestHashiCorpHeads(t *testing.T) {
	const (
		vault  = "Cache-Control: no-store\r\nContent-Type: application/json\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
		consul = "Vary: Accept-Encoding\r\nX-Consul-Default-Acl-Policy: allow\r\n"
	)
	for _, x := range []struct{ service, request, head, body string }{
		{"consul", "GET / HTTP/1.1", "HTTP/1.1 200 OK\r\nContent-Length: 104\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close", "Consul Agent: UI disabled. To enable, set ui_config.enabled=true in the agent configuration and restart."},
		{"consul", "GET /ui/assets/favicon.ico HTTP/1.1", "HTTP/1.1 404 Not Found\r\nContent-Length: 88\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close", "Invalid URL path: if attempting to use the HTTP API, ensure the path starts with '/v1/'\n"},
		{"consul", "GET /zz HTTP/1.1", "HTTP/1.1 404 Not Found\r\nContent-Length: 88\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close", "Invalid URL path: if attempting to use the HTTP API, ensure the path starts with '/v1/'\n"},
		{"consul", "GET /v1/zz HTTP/1.1", "HTTP/1.1 404 Not Found\r\nContent-Length: 53\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close", "Invalid URL path: not a recognized HTTP API endpoint\n"},
		{"consul", "DELETE /v1/agent/self HTTP/1.1", "HTTP/1.1 405 Method Not Allowed\r\nAllow: OPTIONS,GET\r\nContent-Type: text/plain; charset=utf-8\r\n" + consul + "Content-Length: 25\r\nConnection: close", "method DELETE not allowed"},
		{"nomad", "GET / HTTP/1.1", "HTTP/1.1 307 Temporary Redirect\r\nContent-Type: text/html; charset=utf-8\r\nLocation: /ui/\r\nVary: Accept-Encoding\r\nContent-Length: 40\r\nConnection: close", "<a href=\"/ui/\">Temporary Redirect</a>.\n\n"},
		{"nomad", "GET /ui/assets/x.js HTTP/1.1", "HTTP/1.1 200 OK\r\nVary: Accept-Encoding\r\nContent-Length: 40\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close", "<html><p>Nomad UI is disabled</p></html>"},
		{"nomad", "GET /zz HTTP/1.1", "HTTP/1.1 404 Not Found\r\nVary: Accept-Encoding\r\nContent-Length: 0\r\nConnection: close", ""},
		{"nomad", "GET /v1/zz HTTP/1.1", "HTTP/1.1 404 Not Found\r\nVary: Accept-Encoding\r\nContent-Length: 0\r\nConnection: close", ""},
		{"nomad", "GET /v1/allocation/x HTTP/1.1", "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nVary: Accept-Encoding\r\nContent-Length: 60\r\nConnection: close", "alloc lookup failed: index error: UUID must be 36 characters"},
		{"nomad", "GET /v1/acl/tokens HTTP/1.1", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nVary: Accept-Encoding\r\nContent-Length: 20\r\nConnection: close", "ACL support disabled"},
		{"vault", "GET /ui/ HTTP/1.1", "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 19\r\nConnection: close", "404 page not found\n"},
		{"vault", "GET /v1/sys/unseal HTTP/1.1", "HTTP/1.1 405 Method Not Allowed\r\n" + vault + "Content-Length: 14\r\nConnection: close", "{\"errors\":[]}\n"},
		{"vault", "GET /v1/zz HTTP/1.1", "HTTP/1.1 403 Forbidden\r\n" + vault + "Content-Length: 33\r\nConnection: close", "{\"errors\":[\"permission denied\"]}\n"},
		{"vault", "GET /v1/sys/zz HTTP/1.1\r\nX-Vault-Token: a", "HTTP/1.1 404 Not Found\r\n" + vault + "Content-Length: 59\r\nConnection: close", "{\"errors\":[\"1 error occurred:\\n\\t* unsupported path\\n\\n\"]}\n"},
	} {
		got := webtest.New(t, x.service).Raw(x.request + "\r\nHost: a\r\nConnection: close\r\n\r\n")
		head, body, _ := strings.Cut(got, "\r\n\r\n")
		var l []string
		for h := range strings.SplitSeq(head, "\r\n") {
			if !strings.HasPrefix(h, "Date: ") {
				l = append(l, h)
			}
		}
		if h := strings.Join(l, "\r\n"); h != x.head || body != x.body {
			t.Errorf("%s: %s\n got %q %q\nwant %q %q", x.service, x.request, h, body, x.head, x.body)
		}
	}
}

// One token opens Vault, and so does what a login gives. Any other is refused, as is a second one that was made up.
func TestVaultTokens(t *testing.T) {
	c := webtest.New(t, "vault")
	auth := c.JSON(200, "PUT", "/v1/auth/userpass/login/admin", `{"password":"a"}`).(map[string]any)["auth"].(map[string]any)
	has(t, "a wrong password", fmt.Sprint(c.JSON(400, "PUT", "/v1/auth/userpass/login/admin", `{"password":"b"}`)), "invalid username or password")
	c.JSON(200, "GET", "/v1/secret/data/cloud/aws", "", "X-Vault-Token: root")
	has(t, "a second token", fmt.Sprint(c.JSON(403, "GET", "/v1/secret/data/cloud/aws", "", "X-Vault-Token: toor")), "invalid token")
	c.JSON(200, "GET", "/v1/secret/data/cloud/aws", "", "X-Vault-Token: "+auth["client_token"].(string))
}
