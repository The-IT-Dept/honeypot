package cloud

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func installed(t *testing.T, name string, i int) *webtest.Client {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Machine = identity.New(identity.Seed(fmt.Sprint("install ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
	return webtest.With(t, name, d)
}

// What we made up for a service must not be the same on the next install.
func TestInstallsDiffer(t *testing.T) {
	for name, of := range map[string]func(c *webtest.Client) string{
		"consul": func(c *webtest.Client) string { _, b := c.Do("GET", "/v1/catalog/services", ""); return b },
		"elasticsearch": func(c *webtest.Client) string {
			return fmt.Sprint(web.At(c.JSON(200, "GET", "/_cluster/state", ""), "version"))
		},
		"etcd": func(c *webtest.Client) string {
			_, b := c.Do("GET", "/metrics", "")
			return regexp.MustCompile(`(?m)^etcd_debugging_mvcc_keys_total .*`).FindString(b)
		},
		"grafana": func(c *webtest.Client) string {
			_, b := c.Do("GET", "/login", "")
			return regexp.MustCompile(`http://[^/]*/grafana-oss/`).FindString(b)
		},
	} {
		seen := map[string]int{}
		for i := range 6 {
			seen[of(installed(t, name, i))]++
		}
		if len(seen) < 4 {
			t.Errorf("%s: %d of 6 installs differ: %v", name, len(seen), seen)
		}
	}
}

// Whatever the catalogue names is found under that name, and the agent's own service can be taken out of it as before.
func TestConsulCatalogue(t *testing.T) {
	for i := range 6 {
		c := installed(t, "consul", i)
		names := c.JSON(200, "GET", "/v1/catalog/services", "").(map[string]any)
		if len(names) < 4 {
			t.Errorf("only %v", names)
		}
		for n := range names {
			if n == "consul" {
				continue
			}
			for _, at := range []string{"/v1/catalog/service/", "/v1/health/service/"} {
				if l := c.JSON(200, "GET", at+n, "").([]any); len(l) != 1 {
					t.Errorf("%s%s: %v", at, n, l)
				}
			}
		}
		for id := range c.JSON(200, "GET", "/v1/agent/services", "").(map[string]any) {
			c.Do("GET", "/v1/agent/service/"+id, "")
			if res, b := c.Do("PUT", "/v1/agent/service/deregister/"+id, ""); res.StatusCode != http.StatusOK {
				t.Errorf("%s: %d %s", id, res.StatusCode, b)
			}
		}
	}
}

// etcd's own metrics are all there, and say what the rest of it says.
func TestEtcdMetrics(t *testing.T) {
	c := webtest.New(t, "etcd")
	_, page := c.Do("GET", "/metrics", "")
	if n := strings.Count(page, "\n# TYPE ") + 1; n < 120 {
		t.Errorf("%d families", n)
	}
	number := func(name string) string {
		return strings.TrimPrefix(regexp.MustCompile(`(?m)^`+name+` .*`).FindString(page), name+" ")
	}
	for _, x := range []string{"etcd_server_has_leader", "etcd_server_is_leader"} {
		if number(x) != "1" {
			t.Errorf("%s is %q", x, number(x))
		}
	}
	all := c.JSON(200, "POST", "/v3/kv/range", `{"key":"AA==","range_end":"AA==","count_only":true}`)
	var keys float64
	if _, err := fmt.Sscan(number("etcd_debugging_mvcc_keys_total"), &keys); err != nil || fmt.Sprint(int(keys)) != web.Str(all, "count") {
		t.Errorf("%v keys, and %v", keys, all)
	}
	if started, handled := number(`grpc_server_started_total{grpc_method="Range",grpc_service="etcdserverpb.KV",grpc_type="unary"}`), number(`grpc_server_handled_total{grpc_code="OK",grpc_method="Range",grpc_service="etcdserverpb.KV",grpc_type="unary"}`); started != handled || started == "0" || started == "" {
		t.Errorf("%q calls started, and %q done", started, handled)
	}
}

// A page names no script that we have not: these three have their pages off, and Grafana's are on another host.
func TestNoScriptIsMissing(t *testing.T) {
	for name, at := range map[string]string{"consul": "/", "nomad": "/ui/", "vault": "/ui/", "grafana": "/login"} {
		c := webtest.New(t, name)
		if _, b := c.Do("GET", at, ""); regexp.MustCompile(`(src|rel="stylesheet" href)="[^h]`).MatchString(b) {
			t.Errorf("%s names a file of its own: %s", name, b)
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		if res, _ := webtest.New(t, "grafana").Do(method, "/public/build/runtime.766de06cfa1d0a077de4.js", ""); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/login" {
			t.Errorf("%s of a script that Grafana has not: %d %v", method, res.StatusCode, res.Header)
		}
	}
}
