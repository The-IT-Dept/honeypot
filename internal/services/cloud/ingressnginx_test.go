package cloud

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

func ask(kind, object string) string {
	return `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u-1","kind":{"group":"networking.k8s.io","version":"v1","kind":"` + kind + `"},"name":"x","namespace":"default","operation":"CREATE","object":` + object + `}}`
}

// The webhook tells what is no review from one, and answers what nginx says of a directive that somebody brings.
func TestIngressNginx(t *testing.T) {
	note := func(k, v string) string {
		return `{"kind":"Ingress","apiVersion":"networking.k8s.io/v1","metadata":{"name":"x","annotations":{"nginx.ingress.kubernetes.io/` + k + `":"` + v + `"}},"spec":{"ingressClassName":"nginx"}}`
	}
	for _, c := range []struct {
		name, body string
		code       int
		says, tag  string
	}{
		{"nothing", "", 400, "", ""},
		{"no JSON", "hello", 400, "", ""},
		{"no kind", `{"a":1}`, 400, "", ""},
		{"a pod", `{"kind":"Pod","apiVersion":"v1"}`, 500, "", ""},
		{"a review of a pod", ask("Pod", `{}`), 500, "", ""},
		{"plain", ask("Ingress", note("auth-url", "http://example.com/auth")), 200, "", ""},
		{"a snippet", ask("Ingress", note("server-snippet", "add_header a b;")), 200, "nginx.ingress.kubernetes.io/server-snippet annotation cannot be used. Snippet directives are disabled by the Ingress administrator", ""},
		{"with braces", ask("Ingress", note("rewrite-target", "/a{b}")), 200, "", ""},
		{"inside", ask("Ingress", note("auth-url", `http://example.com/#;\nload_module test;\n`)), 200, `"load_module" directive is not allowed here in /tmp/nginx/nginx-cfg`, "cve-2025-24514"},
		{"on top", ask("Ingress", note("mirror-target", `a;}}}\nload_module test;\n`)), 200, `"load_module" directive is specified too late in`, "cve-2025-1098"},
		{"a library", ask("Ingress", note("auth-tls-match-cn", `CN=a)(\n){}}}\nssl_engine /proc/40/fd/9;\n`)), 200, `ENGINE_by_id("/proc/40/fd/9") failed (SSL: error:12800067`, "cve-2025-1097"},
	} {
		w := webtest.New(t, "ingress-nginx")
		res, b := w.Do("POST", "/anything", c.body)
		if res.StatusCode != c.code {
			t.Errorf("%s: %d, want %d", c.name, res.StatusCode, c.code)
		}
		if c.code != 200 {
			if len(b) != 0 {
				t.Errorf("%s: %q", c.name, b)
			}
			continue
		}
		v, _ := web.Parse([]byte(b))
		if web.Str(v, "response", "uid") != "u-1" || web.Bool(v, "response", "allowed") != (c.says == "") || !strings.Contains(web.Str(v, "response", "status", "message"), c.says) || web.Str(v, "request", "object", "metadata", "name") != "x" {
			t.Errorf("%s: %s", c.name, b)
		}
		var e event.Event
		for _, x := range w.Events {
			if tagged(x, "exploit") {
				e = x
			}
		}
		if c.tag != "" != tagged(e, "exploit") || !tagged(e, c.tag) {
			t.Errorf("%s: recorded as %v", c.name, e.Tags)
		}
	}
}

// A text of nothing but spaces is read once, not once for each way to share them out.
func TestIngressFaultIsQuick(t *testing.T) {
	w := webtest.New(t, "ingress-nginx")
	rule := `{"host":";aaa` + strings.Repeat(" ", 60<<10) + `"},`
	from := time.Now()
	w.Do("POST", "/", ask("Ingress", `{"spec":{"rules":[`+strings.TrimSuffix(strings.Repeat(rule, 40), ",")+`]}}`))
	if d := time.Since(from); d > 12*time.Second {
		t.Errorf("it took %v", d)
	}
}
