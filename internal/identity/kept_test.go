package identity_test

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

var freeze = flag.Bool("freeze", false, "write testdata/install-*.json anew: only before a release has written such files")

// What an install of the first release saved must always give the machine it gave then: a list may grow, lose words or be
// sorted anew, but a formula may not change, nor may the shapes that a saved number stands for. The choices saved here
// are those of another seed, so what the seed would choose today cannot pass for them.
func TestAnInstallStaysTheMachineItWas(t *testing.T) {
	for i := range 3 {
		path := fmt.Sprintf("testdata/install-%d.json", i)
		var f struct {
			Chosen  map[string]string
			Machine json.RawMessage
		}
		if !*freeze {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &f); err != nil {
				t.Fatal(err)
			}
		} else {
			k := story.Keep(nil)
			describe(t, fmt.Sprint("another ", i), k)
			f.Chosen = k.Grown()
		}
		k := story.Keep(f.Chosen)
		got := describe(t, fmt.Sprint("install ", i), k)
		if w := k.Grown(); w != nil && !*freeze {
			t.Errorf("%s: %d choices are not among the saved ones", path, len(w)-len(f.Chosen))
		}
		if *freeze {
			f.Machine = got
			b, _ := json.MarshalIndent(f, "", " ")
			if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var is, was any
		if err := errors.Join(json.Unmarshal(got, &is), json.Unmarshal(f.Machine, &was)); err != nil {
			t.Fatal(err)
		}
		same(t, path, was, is)
	}
}

// same compares what was saved. A field that is new since then has nothing to be compared with.
func same(t *testing.T, at string, was, is any) {
	t.Helper()
	if w, ok := was.(map[string]any); ok {
		i, _ := is.(map[string]any)
		for k, v := range w {
			same(t, at+" "+k, v, i[k])
		}
	} else if !reflect.DeepEqual(was, is) {
		t.Errorf("%s was %v and is now %v", at, was, is)
	}
}

// describe is everything about a machine that a visitor may remember.
func describe(t *testing.T, seed string, k *story.Kept) []byte {
	t.Helper()
	m := identity.Named(identity.Seed(seed), "", netip.MustParseAddr("203.0.113.9"), time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), story.Options{Kept: k})
	s, c := m.Story, *m
	c.Seed, c.Story = nil, nil
	c.Versions = identity.Versions{Kernel: c.Versions.Kernel, Driver: c.Versions.Driver, CUDA: c.Versions.CUDA, VLLM: c.Versions.VLLM} // the rest is brought up to date without a restart
	more := []string{m.Neighbour(3).String(), m.Server(1).String(), s.Hall(), s.Nodes(4), s.Host("node"), s.Title("portal"), s.Title("blog")}
	for i := range 4 {
		more = append(more, s.Node(i+1), s.Codename(i), s.Model(i), s.Dataset(i))
	}
	for _, port := range []uint16{80, 8080, 8443} {
		more = append(more, s.Products(port)...)
	}
	for _, p := range []string{"grafana", "ray", "prometheus", "vault", "ollama"} {
		more = append(more, p+" "+s.Release(p).Version)
	}
	for _, kind := range []story.Kind{story.Index, story.Bucket, story.Database} {
		more = append(more, s.Names(kind, 5)...)
	}
	b, err := json.MarshalIndent(map[string]any{"machine": c, "story": s, "more": more}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
