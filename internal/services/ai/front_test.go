package ai

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// The files that a page names are the real ones or missing: all there of the products that run by default. A few bytes under the name of a file
// whose hash everybody knows are worse than nothing.
func TestPagesInABrowser(t *testing.T) {
	for name, icon := range map[string]string{"comfyui": "", "ray": "/favicon.ico", "mlflow": "/static-files/favicon.ico", "n8n": "", "jupyter": "/favicon.ico", "litellm": "/ui/favicon.ico", "qdrant": "/dashboard/favicon.ico", "gradio": "/favicon.ico", "sdwebui": "/favicon.ico"} {
		t.Run(name, func(t *testing.T) {
			c := webtest.New(t, name)
			path := "/"
			switch name {
			case "qdrant":
				path = "/dashboard"
			case "litellm":
				path = "/ui/login/"
			}
			_, named, there := c.Page(path)
			if named == 0 || (name == "ray" || name == "jupyter") && there != named || name == "litellm" && there < 21 {
				t.Errorf("%d of %d files are there", there, named)
			}
			if icon != "" {
				if res, _ := c.Do("GET", icon, ""); res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "image/") {
					t.Errorf("%s: %d %s", icon, res.StatusCode, res.Header.Get("Content-Type"))
				}
			}
		})
	}
}

// A front page is all that a scan needs to see to ask for the scripts in it, so each of LiteLLM's pages has its own.
// What it calls ./favicon.ico is missing in the real one too.
func TestWholeFronts(t *testing.T) {
	c := webtest.New(t, "litellm")
	for path, n := range map[string]int{"/ui/": 65, "/ui/login/": 21, "/ui/chat/": 26, "/ui/onboarding/": 20, "/ui/model_hub/": 28, "/ui/model_hub_table/": 33} {
		if _, named, there := c.Page(path); there < n || named-there > 2 {
			t.Errorf("%s: %d of %d files", path, there, named)
		}
	}
	c.JSON(404, "GET", "/ui/nope/", "")
	c = webtest.New(t, "jupyter")
	for _, p := range []string{"/lab/extensions/jupyterlab_pygments/static/remoteEntry.5cbb9d2323598fbda535.js", "/static/lab/jlab_core.8e509f35b5fcaea4.js"} {
		if res, body := c.Do("GET", p, ""); res.StatusCode != http.StatusOK || len(body) < 3000 || res.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Error(p, res.StatusCode, res.Header)
		}
	}
	// Jupyter Notebook is another package with as much script again, which we do not have, so it is not installed.
	if res, _ := c.Do("GET", "/tree", ""); res.StatusCode != http.StatusNotFound {
		t.Error("/tree", res.StatusCode)
	}
}

// Open WebUI's licence keeps its front end out of here: without the operator's files it serves its API only, as the
// product does when none was built. Langflow's is too large, and it is the same there.
func TestWithoutItsFront(t *testing.T) {
	c := webtest.New(t, "openwebui")
	for _, p := range []string{"/", "/auth", "/_app/immutable/entry/start.cAQA2IqP.js"} {
		if v := c.JSON(404, "GET", p, ""); web.Str(v, "detail") != "Not Found" {
			t.Error(p, v)
		}
	}
	flow := webtest.New(t, "langflow")
	for p, want := range map[string]string{"/": "Not Found", "/flows": "Not Found", "/assets/index-Cx1.js": "Not Found", "/api/v1/flows/ab4e8a40-0000-4000-8000-000000000000": "Flow not found"} {
		if v := flow.JSON(404, "GET", p, ""); web.Str(v, "detail") != want {
			t.Error(p, v)
		}
	}
	d := c.Deps
	d.Fronts = fstest.MapFS{"openwebui/" + owuiVersion + "/_app/version.json": {Data: []byte("{}")}}
	if res, body := webtest.With(t, "openwebui", d).Do("GET", "/", ""); res.StatusCode != http.StatusOK || !strings.Contains(body, "_app/immutable") {
		t.Error(res.StatusCode, body)
	}
}

// What a server says of its API is the real release's own words or not there: names that we make up for the operations
// would be the same on every install.
func TestDescriptionOfTheAPI(t *testing.T) {
	seen := map[string]bool{}
	for i := range 4 {
		d, _, stop := testkit.Deps()
		t.Cleanup(stop)
		d.Machine = identity.New(identity.Seed(fmt.Sprint("install ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
		c := webtest.With(t, "litellm", d)
		res, body := c.Do("GET", "/openapi.json", "")
		var spec struct {
			Info  struct{ Title, Version string }
			Paths map[string]map[string]struct{ OperationID string }
		}
		if err := json.Unmarshal([]byte(body), &spec); err != nil || len(body) < 1_000_000 || res.Header.Get("Vary") != "Origin" {
			t.Fatal(err, len(body), res.Header)
		}
		if spec.Info.Version != liteVersion || len(spec.Paths) != 509 || len(spec.Paths["/gemini/{endpoint}"]) != 5 || len(spec.Paths["/{mcp_server_name}/mcp"]) != 7 {
			t.Error(spec.Info, len(spec.Paths))
		}
		one := spec.Paths["/gemini/{endpoint}"]["get"].OperationID
		if !strings.HasPrefix(one, "gemini_proxy_route_gemini__endpoint__") || strings.Contains(body, `"*end"`) || strings.Contains(body, `_*"`) {
			t.Error(one)
		}
		seen[one+body[strings.Index(body, `"/gemini/{endpoint}"`):][:40]] = true
	}
	if len(seen) == 1 {
		t.Error("the order of a set is the same everywhere")
	}
	c := webtest.New(t, "litellm")
	if _, named, there := c.Page("/"); named != 3 || there != 3 {
		t.Errorf("%d of %d files of the documentation", there, named)
	}
	if res, _ := c.Do("GET", "/key/generate", ""); res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "POST" {
		t.Error(res.StatusCode, res.Header)
	}
	if v := c.JSON(401, "GET", "/team/list", ""); web.Str(v, "error", "type") != "auth_error" {
		t.Error(v) // a route that we do not answer is there all the same
	}
	for _, name := range []string{"vllm", "langflow"} {
		if _, body := webtest.New(t, name).Do("GET", "/openapi.json", ""); strings.Contains(body, `"openapi"`) {
			t.Errorf("%s describes an API that nobody wrote", name)
		}
	}
}

// What the operator has recorded is served, and a file of a real name that nobody has is missing, never made up.
func TestRecordedFronts(t *testing.T) {
	const name = "/static/n8n-1234abcd.js"
	c := webtest.New(t, "n8n")
	if r, b := c.Do("GET", name, ""); r.StatusCode == http.StatusOK && !strings.Contains(b, "<html") {
		t.Errorf("a file that is not there: %.200q", b)
	}
	d := c.Deps
	d.Fronts = fstest.MapFS{"n8n/" + n8nVersion + name: {Data: []byte("real();")}}
	if r, b := webtest.With(t, "n8n", d).Do("GET", name, ""); r.StatusCode != http.StatusOK || b != "real();" || !strings.Contains(r.Header.Get("Content-Type"), "javascript") {
		t.Errorf("%d %v %q", r.StatusCode, r.Header, b)
	}
}
