package cloud

import (
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// A person with a browser gets a page that works, and where the product wants a password, a form that takes one. The
// icons are those that search engines know the products by.
func TestPagesInABrowser(t *testing.T) {
	for _, x := range []struct {
		name, login string
		icon        string
		size        int
	}{
		{"grafana", "/login", "/public/img/fav32.png", 1118}, {"kibana", "/internal/security/login", "", 0}, {"prometheus", "", "/favicon.svg", 2777},
		{"consul", "", "/ui/assets/favicon.ico", 6518}, {"vault", "/v1/auth/token/lookup-self", "/ui/favicon.png", 7321}, {"nomad", "", "/ui/favicon.ico", 15086},
		{"argocd", "/api/v1/session", "/assets/favicon/favicon-32x32.png", 2167}, {"portainer", "/api/auth", "", 0}, {"minio", "/api/v1/login", "", 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			d, _, stop := testkit.Deps()
			defer stop()
			if x.name == "minio" {
				d.Options = map[string]string{"console": "true"}
			}
			c := webtest.With(t, x.name, d)
			_, script := c.Page("/")
			if !strings.Contains(script, `"login":"`+x.login+`"`) {
				t.Errorf("no form for %s in %.400s", x.login, script)
			}
			if x.icon == "" {
				return
			}
			if res, b := c.Do("GET", x.icon, ""); res.StatusCode != http.StatusOK || len(b) != x.size || !strings.HasPrefix(res.Header.Get("Content-Type"), "image/") {
				t.Errorf("%s: %d, %d bytes of %s", x.icon, res.StatusCode, len(b), res.Header.Get("Content-Type"))
			}
		})
	}
	c := webtest.New(t, "jenkins")
	if res, b := c.Do("GET", "/favicon.ico", ""); res.StatusCode != http.StatusOK || len(b) != 17542 {
		t.Errorf("Jenkins's icon: %d, %d bytes", res.StatusCode, len(b))
	}
}
