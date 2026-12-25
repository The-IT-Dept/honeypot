package ai

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func installed(t *testing.T, name string, i int) *webtest.Client {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Machine = identity.New(identity.Seed(fmt.Sprint("install ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
	return webtest.With(t, name, d)
}

// What we made up for a service must not be the same on the next install.
func TestInstallsDiffer(t *testing.T) {
	const paint, list = `{"prompt":"a cat","seed":7,"steps":1,"width":64,"height":64}`, `{"id":1,"jsonrpc":"2.0","method":"tools/list"}`
	for _, x := range []struct {
		service, method, path, body string
		at                          []string
	}{
		{"mcp", "POST", "/mcp", `{"id":1,"jsonrpc":"2.0","method":"initialize","params":{}}`, []string{"result", "serverInfo", "name"}},
		{"mcp", "POST", "/mcp", list, []string{"result", "tools", "0", "description"}},
		{"mcp", "POST", "/mcp", list, []string{"result", "tools", "1", "description"}},
		{"mcp", "POST", "/mcp", list, []string{"result", "tools", "2", "description"}},
		{"sdwebui", "POST", "/sdapi/v1/txt2img", paint, []string{"images", "0"}},
		{"mlflow", "GET", "/api/2.0/mlflow/experiments/search?max_results=5", "", []string{"experiments", "0", "artifact_location"}},
		{"vllm", "GET", "/v1/models", "", []string{"data", "0", "root"}},
	} {
		seen := map[string]bool{}
		for i := range 5 {
			c := installed(t, x.service, i)
			v := web.Str(c.JSON(200, x.method, x.path, x.body), x.at...)
			if again := web.Str(c.JSON(200, x.method, x.path, x.body), x.at...); v == "" || v != again {
				t.Errorf("%s: %.80q, then %.80q", x.service, v, again)
			}
			seen[v] = true
		}
		if len(seen) < 4 {
			t.Errorf("%s: %d of 5 installs differ in %v: %.200v", x.service, len(seen), x.at, seen)
		}
	}
	// Without a seed of its own, no two pictures are the same.
	c := installed(t, "sdwebui", 0)
	if a, b := web.Str(c.JSON(200, "POST", "/sdapi/v1/txt2img", `{"steps":1}`), "images", "0"), web.Str(c.JSON(200, "POST", "/sdapi/v1/txt2img", `{"steps":1}`), "images", "0"); a == b || len(a) < 200_000 {
		t.Errorf("%d and %d bytes of the same", len(a), len(b))
	}
}

// Ray looks for two servers on the machine that it runs on, and must find those that are there.
func TestRayFindsItsNeighbours(t *testing.T) {
	c := installed(t, "ray", 1)
	defer world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray"}})()
	has(t, web.Compact.JSON(c.JSON(500, "GET", "/api/prometheus_health", "")), "Connect call failed ('127.0.0.1', 9090)")
	world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray", 9090: "prometheus", 3000: "openwebui"}})
	has(t, web.Compact.JSON(c.JSON(200, "GET", "/api/prometheus_health", "")), "prometheus running")
	if s := web.Compact.JSON(c.JSON(500, "GET", "/api/grafana_health", "")); !strings.Contains(s, `"status":404`) || strings.Contains(s, "Connect call") {
		t.Error(s)
	}
	world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray", 3000: "grafana"}})
	has(t, web.Compact.JSON(c.JSON(200, "GET", "/api/grafana_health", "")), "Grafana running", "rayDefaultDashboard")
}
