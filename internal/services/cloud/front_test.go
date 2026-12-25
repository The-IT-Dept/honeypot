package cloud

import (
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// The files that a page names are the real ones, which we have of Prometheus, or missing. The icons are those that search
// engines know the products by.
func TestPagesInABrowser(t *testing.T) {
	for _, x := range []struct {
		name string
		icon string
		size int
	}{
		{"kibana", "", 0}, {"prometheus", "/favicon.svg", 2777},
		{"argocd", "/assets/favicon/favicon-32x32.png", 2167}, {"portainer", "", 0}, {"minio", "", 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			d, _, stop := testkit.Deps()
			defer stop()
			if x.name == "minio" {
				d.Options = map[string]string{"console": "true"}
			}
			c := webtest.With(t, x.name, d)
			if _, named, there := c.Page("/"); named == 0 || x.name == "prometheus" && there != named {
				t.Errorf("%d of %d files are there", there, named)
			}
			if x.icon == "" {
				return
			}
			if res, b := c.Do("GET", x.icon, ""); res.StatusCode != http.StatusOK || len(b) != x.size || !strings.HasPrefix(res.Header.Get("Content-Type"), "image/") {
				t.Errorf("%s: %d, %d bytes of %s", x.icon, res.StatusCode, len(b), res.Header.Get("Content-Type"))
			}
		})
	}
	if res, b := webtest.New(t, "grafana").Do("GET", "/public/img/fav32.png", ""); res.StatusCode != http.StatusOK || len(b) != 1118 {
		t.Errorf("Grafana's icon: %d, %d bytes", res.StatusCode, len(b))
	}
	c := webtest.New(t, "jenkins")
	if res, b := c.Do("GET", "/favicon.ico", ""); res.StatusCode != http.StatusOK || len(b) != 17542 {
		t.Errorf("Jenkins's icon: %d, %d bytes", res.StatusCode, len(b))
	}
}
