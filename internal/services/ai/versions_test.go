package ai

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What a program on the machine says of itself, and what pip says of it, is what its service says.
func TestVersionsOnTheMachine(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{4000: "litellm", 5000: "mlflow", 7860: "gradio", 7861: "langflow", 8080: "openwebui", 8888: "jupyter", 8265: "ray", 5678: "n8n", 8001: "chroma", 3001: "flowise", 2718: "marimo", 11235: "crawl4ai", 30000: "sglang", 23333: "lmdeploy"}}))
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	ray := d.Machine.Story.Release("ray").Version
	for prog, v := range map[string]string{"litellm": liteVersion, "mlflow": mlflowVersion, "langflow": langflowVersion, "open-webui": owuiVersion, "jupyter-lab": labVersion, "ray": ray, "n8n": n8nVersion, "flowise": d.Machine.Story.Release("flowise").Version, "marimo": d.Machine.Story.Release("marimo").Version, "lmdeploy": "0.12.2"} {
		var out bytes.Buffer
		sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
		shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}).Run(t.Context(), prog+" --version")
		if !strings.Contains(out.String(), v) {
			t.Errorf("%s --version says %q, and the service %s", prog, &out, v)
		}
	}
	list, _, _ := testkit.RunWith(d, "root", "pip", "", "freeze")
	for name, v := range map[string]string{"litellm": liteVersion, "mlflow": mlflowVersion, "langflow": langflowVersion, "open_webui": owuiVersion, "jupyterlab": labVersion, "jupyter_server": jupyterVersion, "gradio": gradioVersion, "ray": ray, "marimo": d.Machine.Story.Release("marimo").Version, "crawl4ai": "0.7.8", "sglang": sglangVersion, "lmdeploy": "0.12.2"} {
		if !strings.Contains(list, name+"=="+v+"\n") {
			t.Errorf("pip has no %s %s: %s", name, v, list)
		}
		if out, errs, _ := testkit.RunWith(d, "root", "python3", "", "-c", "import "+name+"; print("+name+".__version__)"); out != v+"\n" {
			t.Errorf("import %s: %q %q", name, out, errs)
		}
	}
}

func TestNoPackagesOfOtherServices(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	if list, _, _ := testkit.RunWith(d, "root", "pip", "", "freeze"); strings.Contains(list, "litellm") {
		t.Error("litellm is installed, and nothing serves it")
	}
}
