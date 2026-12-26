package gitlab_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	_ "github.com/the-it-dept/honeypot/internal/services/gitlab"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func client(t *testing.T) (*webtest.Client, string) {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	at := box.Peer(d, world.Peers(d.Machine)[world.Git].IP)
	return webtest.With(t, "gitlab", *at).OverTLS(), "Private-Token: " + world.Bait(d.Machine).GitLab
}

// What one source adds is kept for it, but not without end.
func TestWhatASourceAddsIsBounded(t *testing.T) {
	c, token := client(t)
	project := strings.ReplaceAll(world.Projects(c.Deps.Machine, nil)[1].Path, "/", "%2F")
	var before, after runtime.MemStats
	fields := map[string]string{}
	for i := range 40 {
		fields[fmt.Sprint("f", i)] = strings.Repeat("x", 8<<10)
	}
	b, _ := json.Marshal(fields)
	runtime.GC()
	runtime.ReadMemStats(&before)
	for _, kind := range []string{"hooks", "issues", "snippets", "releases", "triggers", "events"} {
		for range 12 {
			if r, _ := c.Do("POST", "/api/v4/projects/"+project+"/"+kind, string(b), token, "Content-Type: application/json"); r.StatusCode != http.StatusCreated {
				t.Fatal(r.Status)
			}
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 12<<20 {
		t.Errorf("it holds %d MB more", grew>>20)
	}
}

// The number of a request is the same wherever it is given, and begins with the time as GitLab's do.
func TestRequestsHaveOneNumber(t *testing.T) {
	c, token := client(t)
	r, _ := c.Do("GET", "/api/v4/version", "", token)
	id := r.Header.Get("X-Request-Id")
	if len(id) != 26 || !strings.HasPrefix(id, "01") || !strings.Contains(r.Header.Get("X-Gitlab-Meta"), `"`+id+`"`) {
		t.Errorf("%q is not in %q", id, r.Header.Get("X-Gitlab-Meta"))
	}
}

// A client that wants no progress gets none, and the pack is whole.
func TestFetch(t *testing.T) {
	c, token := client(t)
	at := "/" + world.Projects(c.Deps.Machine, nil)[1].Path + ".git/"
	_, refs := c.Do("GET", at+"info/refs?service=git-upload-pack", "", token)
	_, l, _ := git.Packets([]byte(refs))
	names, _, _ := git.Packets(l)
	if len(names) == 0 {
		t.Fatalf("no refs in %q", refs)
	}
	want := func(more string) string {
		return git.Line("want "+names[0][:40]+" side-band-64k"+more+"\n") + git.Flush + git.Line("done\n")
	}
	_, loud := c.Do("POST", at+"git-upload-pack", want(""), token)
	_, quiet := c.Do("POST", at+"git-upload-pack", want(" no-progress"), token)
	if !strings.Contains(loud, "\x02Enumerating objects") || strings.Contains(quiet, "Enumerating") {
		t.Error("progress is told to the wrong one")
	}
	var pack []byte
	for x := range strings.SplitSeq(quiet, "NAK\n") {
		for len(x) > 4 {
			n, err := strconv.ParseUint(x[:4], 16, 16)
			if err != nil || n < 5 || int(n) > len(x) {
				break
			}
			pack, x = append(pack, x[5:n]...), x[n:]
		}
	}
	into := git.Repo{Disk: files{}}
	if n, err := into.Unbundle(pack, 1<<20); err != nil || n < 3 {
		t.Errorf("%d objects of %d bytes: %v", n, len(pack), err)
	}
}

type files map[string][]byte

func (f files) Read(n string) ([]byte, error) {
	if b, ok := f[n]; ok {
		return b, nil
	}
	return nil, git.ErrNotFound
}
func (f files) Write(n string, b []byte) error { f[n] = b; return nil }
func (f files) Remove(n string) error          { delete(f, n); return nil }
func (f files) List(string) []string           { return nil }

// A wrong token gets nothing, not even what is shown to those without one.
func TestAWrongTokenIsWorseThanNone(t *testing.T) {
	c, _ := client(t)
	if r, b := c.Do("GET", "/api/v4/projects", ""); r.StatusCode != http.StatusOK || strings.TrimSpace(b) != "[]" {
		t.Errorf("without one: %s %s", r.Status, b)
	}
	if r, b := c.Do("GET", "/api/v4/projects", "", "Authorization: Basic Zm9vOmJhcg=="); r.StatusCode != http.StatusOK { // which the API does not look at
		t.Errorf("a password: %s %s", r.Status, b)
	}
	for _, h := range []string{"Private-Token: glpat-wrong", "Authorization: Bearer glpat-wrong"} {
		if r, b := c.Do("GET", "/api/v4/projects", "", h); r.StatusCode != http.StatusUnauthorized || !strings.Contains(b, "401 Unauthorized") {
			t.Errorf("%s: %s %s", h, r.Status, b)
		}
	}
}

// GitLab is one, on whichever listener it is reached.
func TestTheSiteHasOneGitLab(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	token := "Private-Token: " + world.Bait(d.Machine).GitLab
	outside := webtest.With(t, "gitlab", d).OverTLS()
	issues := "/api/v4/projects/" + strings.ReplaceAll(world.Projects(d.Machine, nil)[1].Path, "/", "%2F") + "/issues"
	if r, b := outside.Do("POST", issues, `{"title":"left by a visitor"}`, token, "Content-Type: application/json"); r.StatusCode != http.StatusCreated {
		t.Fatal(r.Status, b)
	}
	if _, b := webtest.With(t, "gitlab", d).OverTLS().Do("GET", issues, "", token); !strings.Contains(b, "left by a visitor") {
		t.Errorf("another listener has %s", b)
	}
	if r, _ := outside.Do("GET", "/api/v4/version", "", token); r.TLS != nil && !strings.HasPrefix(r.TLS.PeerCertificates[0].Subject.CommonName, "git.") {
		t.Errorf("the certificate is that of %s", r.TLS.PeerCertificates[0].Subject.CommonName)
	}
}
