package cloud

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// A build has one commit, whoever runs it: installs that tell the same version must tell the same hash.
func TestOneCommitForAVersion(t *testing.T) {
	seen := map[string]map[string]string{}
	for i := range 6 {
		d, _, stop := testkit.Deps()
		t.Cleanup(stop)
		d.Machine = identity.New(identity.Seed(fmt.Sprint("install ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
		d.Homes = vfs.NewHomes(world.Build(d.Machine, testkit.Now), 16)
		for _, c := range []struct{ service, path, version, commit string }{
			{"kube-apiserver", "/version", `"gitVersion": ?"([^"]+)`, `"gitCommit": ?"([^"]+)`},
			{"docker", "/version", `"Version":"([^"]+)`, `"GitCommit":"([^"]+)`},
			{"consul", "/v1/agent/self", `"Version":"([^"]+)`, `"Revision":"([^"]+)`},
			{"nomad", "/v1/agent/self", `"Version":"(\d[^"]+)`, `"Revision":"([^"]+)`},
			{"grafana", "/api/health", `"version": ?"([^"]+)`, `"commit": ?"([^"]+)`},
			{"elasticsearch", "/", `"number" ?: ?"([^"]+)`, `"build_hash" ?: ?"([^"]+)`},
			{"kibana", "/api/status", `"number":"([^"]+)`, `"build_hash":"([^"]+)`},
			{"prometheus", "/api/v1/status/buildinfo", `"version":"([^"]+)`, `"revision":"([^"]+)`},
		} {
			_, body := webtest.With(t, c.service, d).Do("GET", c.path, "")
			v, h := regexp.MustCompile(c.version).FindStringSubmatch(body), regexp.MustCompile(c.commit).FindStringSubmatch(body)
			if v == nil || h == nil {
				t.Errorf("%s tells no version or no commit: %.300s", c.service, body)
				continue
			}
			if seen[c.service] == nil {
				seen[c.service] = map[string]string{}
			}
			if was, ok := seen[c.service][v[1]]; ok && was != h[1] {
				t.Errorf("%s %s is %s here and %s there", c.service, v[1], was, h[1])
			}
			seen[c.service][v[1]] = h[1]
		}
	}
}

func FuzzArgv(f *testing.F) {
	f.Add(`sh -c "echo $$HOME 'a b'" \x`)
	f.Fuzz(func(t *testing.T, s string) {
		n := 0
		for _, w := range argv(s) {
			n += len(w)
		}
		if n > 3*len(s) { // a bad byte becomes three
			t.Errorf("%d bytes became %d", len(s), n)
		}
	})
}

func FuzzCLIFrame(f *testing.F) {
	f.Add([]byte("\x00\x00\x00\x02\x00ab\x00\x00\x00\x00\x03"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got, err := cliFrame(bytes.NewReader(b)); err == nil && len(got)+4 > len(b) {
			t.Errorf("%d bytes from %d", len(got), len(b))
		}
	})
}

// How long a server waits for a client that says nothing is in its source, and each has its own idea of it.
func TestPatienceIsTheProducts(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	for _, c := range []struct {
		name        string
		app         *web.App
		first, next time.Duration
	}{
		{"kube-apiserver", kubeAPI(d), 32 * time.Second, 90 * time.Second},
		{"kubelet", kubelet(d), 0, 90 * time.Second},
		{"vault", vault(d), 10 * time.Second, 5 * time.Minute},
		{"minio", minio(d), 30 * time.Second, 30 * time.Second},
		{"prometheus", prometheus(d), 5 * time.Minute, 5 * time.Minute},
		{"docker", docker(d), 0, 0},
	} {
		if w := c.app.Style.Wait; w.First != c.first || w.Next != c.next {
			t.Errorf("%s waits %s, then %s: not %s and %s", c.name, w.First, w.Next, c.first, c.next)
		}
	}
}
