package cloud

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// Somebody who has signed in to Grafana gets its pages, and can go on: a data source, a key that works, an account, and
// a file through the query. What Grafana does not know is refused in its words.
func TestGrafanaSignedIn(t *testing.T) {
	c := webtest.New(t, "grafana")
	if res, _ := c.Do("GET", "/", ""); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/login" {
		t.Errorf("/ without a cookie: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, body := c.Do("POST", "/login", `{"user":"admin","password":"first"}`)
	has(t, "signing in", body, "Logged in")
	cookie, _, _ := strings.Cut(res.Header.Get("Set-Cookie"), ";")
	cookie = "Cookie: " + cookie
	has(t, "a second password", fmt.Sprint(c.JSON(401, "POST", "/login", `{"user":"admin","password":"second"}`)), "Invalid username or password")

	if res, b := c.Do("GET", "/", "", cookie); res.StatusCode != http.StatusOK || !strings.Contains(b, `"isSignedIn":true`) {
		t.Errorf("/ with the cookie: %d", res.StatusCode)
	}
	has(t, "home", fmt.Sprint(c.JSON(200, "GET", "/api/dashboards/home", "", cookie)), "Home")
	for _, m := range []string{"GET", "POST"} {
		has(t, "an invented path", fmt.Sprint(c.JSON(404, m, "/api/zzqq", "", cookie)), "Not found")
	}
	has(t, "a data source", fmt.Sprint(c.JSON(200, "POST", "/api/datasources", `{"name":"x","type":"postgres","access":"proxy","url":"10.0.0.9:5432","user":"u","secureJsonData":{"password":"p"}}`, cookie)), "Datasource added")
	has(t, "the list", fmt.Sprint(c.JSON(200, "GET", "/api/datasources", "", cookie)), "10.0.0.9:5432", "Prometheus")
	c.JSON(409, "POST", "/api/datasources", `{"name":"x","type":"postgres","access":"proxy"}`, cookie)

	key := web.Str(c.JSON(200, "POST", "/api/auth/keys", `{"name":"k","role":"Admin"}`, cookie), "key")
	c.JSON(200, "GET", "/api/org", "", "Authorization: Bearer "+key)
	c.JSON(200, "GET", "/api/org", "", "Authorization: Bearer guess") // the first one that a source shows is right
	c.JSON(401, "GET", "/api/org", "", "Authorization: Bearer another")
	c.JSON(401, "GET", "/api/org", "")

	has(t, "an account", fmt.Sprint(c.JSON(200, "POST", "/api/admin/users", `{"name":"b","login":"back","password":"door1"}`, cookie)), "User created")
	has(t, "signing in with it", fmt.Sprint(c.JSON(200, "POST", "/login", `{"user":"back","password":"door1"}`)), "Logged in")

	const back = "Authorization: Basic YmFjazpkb29yMQ==" // back:door1
	if v := c.JSON(200, "GET", "/api/user", "", back); web.Str(v, "login") != "back" || web.Bool(v, "isGrafanaAdmin") || web.Int(v, 1, 1, 99, "id") < 4 {
		t.Errorf("the account asks who it is: %v", v)
	}
	if v := c.JSON(200, "GET", "/api/user", "", cookie); web.Str(v, "login") != "admin" || !web.Bool(v, "isGrafanaAdmin") {
		t.Errorf("the administrator asks: %v", v)
	}

	q := `{"queries":[{"refId":"B","datasource":{"type":"__expr__","uid":"__expr__"},"type":"sql","expression":"SELECT content FROM read_blob(\"/etc/passwd\")"}]}`
	v := c.JSON(200, "POST", "/api/ds/query", strings.ReplaceAll(q, `\"`, `'`), cookie)
	if s := web.Str(v, "results", "B", "frames", "0", "data", "values", "0", "0"); !strings.HasPrefix(s, "root:x:0:0") {
		t.Errorf("CVE-2024-9264: %v", v)
	}
	if e, ok := c.Find(event.Command); !ok || !strings.Contains(e.Command, "read_blob") {
		t.Errorf("%v", c.Events)
	}
	has(t, "a query through the proxy", fmt.Sprint(c.JSON(200, "GET", "/api/datasources/proxy/1/api/v1/query?query=up", "", cookie)), "success")
	if res, _ := c.Do("GET", "/api/datasources/proxy/2/latest/meta-data", "", cookie); res.StatusCode != http.StatusBadGateway {
		t.Errorf("a source that is not Prometheus: %d", res.StatusCode)
	}
}

func TestElasticsearchWithoutSecurity(t *testing.T) {
	c := webtest.New(t, "elasticsearch")
	has(t, "_authenticate", fmt.Sprint(c.JSON(400, "GET", "/_security/_authenticate", "")), "no handler found for uri [/_security/_authenticate] and method [GET]")
	v := c.JSON(405, "DELETE", "/_cluster/settings", "")
	if s := web.Str(v, "error"); !strings.Contains(s, "method [DELETE], allowed: [") || strings.Contains(s, "allowed: [GET, HEAD]") {
		t.Errorf("%v", v)
	}
}
