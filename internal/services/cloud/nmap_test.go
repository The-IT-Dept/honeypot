package cloud

import (
	"regexp"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// What nmap asks first is "GET / HTTP/1.0", and it knows a product by the whole head of the answer: each line, in its
// order, with nothing between them. These are the shapes that it looks for, in our own words.
func TestNmapKnowsThem(t *testing.T) {
	for name, want := range map[string]string{
		"grafana": `HTTP/1\.0 302 Found\r\nCache-Control: no-cache\r\nContent-Type: text/html; charset=utf-8\r\nExpires: -1\r\nLocation: /login\r\nPragma: no-cache\r\nSet-Cookie: redirect_to=[^;]*; Path=/; HttpOnly; SameSite=Lax\r\n` +
			`X-Content-Type-Options: nosniff\r\nX-Frame-Options: deny\r\nX-Xss-Protection: 1; mode=block\r\nDate: [^\r]* GMT\r\nContent-Length: 29\r\n\r\n<a href="/login">Found</a>\.\n\n$`,
		"elasticsearch": `HTTP/1\.0 200 OK\r\nX-elastic-product: Elasticsearch\r\ncontent-type: application/json\r\ncontent-length: \d+\r\n\r\n\{\s*"name" : "[^"]+",\n  "cluster_name" : "[^"]+",\n  "cluster_uuid" : "[^"]*",\n  "version" : \{\n    "number" : "[\d.]+",(?s:.*)"lucene_version" : "[\d.]+"`,
		"consul":        `HTTP/1\.0 301 Moved Permanently\r\nContent-Type: text/html; charset=utf-8\r\nLocation: /ui/\r\nDate: [^\r]* GMT\r\nContent-Length: 39\r\n\r\n<a href="/ui/">Moved Permanently</a>\.\n\n$`,
		"docker":        `HTTP/1\.0 404 Not Found\r\nApi-Version: [\d.]+\r\nContent-Type: application/json\r\nDocker-Experimental: false\r\nOstype: linux\r\nServer: Docker/[\d.]+ \(linux\)\r\nDate: [^\r]* GMT\r\nContent-Length: \d+\r\n\r\n\{"message":"page not found"\}`,
		"minio":         `HTTP/1\.0 (?:403 Forbidden|400 Bad Request)\r\nAccept-Ranges: bytes\r\nContent-Length: \d+\r\n`,
	} {
		if got := webtest.New(t, name).Raw("GET / HTTP/1.0\r\n\r\n"); !regexp.MustCompile("^" + want).MatchString(got) {
			t.Errorf("%s: %.700q", name, got)
		}
	}
	if got := webtest.New(t, "consul").Raw("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET / HTTP/1.0\r\n\r\n"); !regexp.MustCompile(`\r\nConnection: keep-alive\r\n`).MatchString(got) {
		t.Errorf("a client that asks to stay is not told: %q", got)
	}
}
