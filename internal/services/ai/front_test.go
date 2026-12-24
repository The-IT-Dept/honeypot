package ai

import (
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// A person with a browser gets a page that works: every file it names is there.
func TestPagesInABrowser(t *testing.T) {
	for name, icon := range map[string]string{"comfyui": "", "ray": "/favicon.ico", "mlflow": "/static-files/favicon.ico", "langflow": "/favicon.ico", "n8n": "", "jupyter": "/favicon.ico", "openwebui": "", "litellm": "/ui/favicon.ico", "qdrant": "/dashboard/favicon.ico", "gradio": "/favicon.ico", "sdwebui": "/favicon.ico"} {
		t.Run(name, func(t *testing.T) {
			c := webtest.New(t, name)
			path := "/"
			switch name {
			case "qdrant":
				path = "/dashboard"
			case "litellm":
				path = "/ui/login/"
			}
			_, script := c.Page(path)
			if (name == "openwebui" || name == "n8n" || name == "litellm") != strings.Contains(script, `"login":"/`) {
				t.Errorf("sign-in form in %.300s", script)
			}
			if icon != "" {
				if res, _ := c.Do("GET", icon, ""); res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "image/") {
					t.Errorf("%s: %d %s", icon, res.StatusCode, res.Header.Get("Content-Type"))
				}
			}
		})
	}
}
