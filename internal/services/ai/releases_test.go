package ai

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The hash of a model or a build is public: installs that have the same one must tell the same hash.
func TestOneHashForAModel(t *testing.T) {
	seen := map[string]string{}
	same := func(what, hash string) {
		if was, ok := seen[what]; ok && was != hash || hash == "" {
			t.Errorf("%s is %q here and %q there", what, hash, was)
		}
		seen[what] = hash
	}
	for i := range 6 {
		d, _, stop := testkit.Deps()
		t.Cleanup(stop)
		d.Machine = identity.New(identity.Seed(fmt.Sprint("install ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
		d.Homes = vfs.NewHomes(world.Build(d.Machine, testkit.Now), 16)
		for _, m := range web.List(webtest.With(t, "ollama", d).JSON(200, "GET", "/api/tags", ""), "models") {
			same("ollama "+web.Str(m, "name"), web.Str(m, "digest"))
		}
		for _, m := range web.List(webtest.With(t, "sdwebui", d).JSON(200, "GET", "/sdapi/v1/sd-models", "")) {
			same("checkpoint "+web.Str(m, "model_name"), web.Str(m, "sha256"))
		}
		same("qdrant", web.Str(webtest.With(t, "qdrant", d).JSON(200, "GET", "/", ""), "commit"))
		ray := webtest.With(t, "ray", d).JSON(200, "GET", "/api/version", "")
		same("ray "+web.Str(ray, "ray_version"), web.Str(ray, "ray_commit"))
	}
	if len(seen) < 6 {
		t.Errorf("only %v", seen)
	}
}
