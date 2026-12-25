package story_test

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

func of(i int) *story.Story { return story.New(identity.Seed(fmt.Sprint("seed", i)), story.Options{}) }

var kinds = []story.Kind{story.Index, story.Collection, story.Bucket, story.Topic, story.Repository, story.Module, story.Database, story.Table, story.Namespace, story.Key, story.Queue, story.Experiment, story.Job}

// Whatever the seed, a name must be one that the thing it names could have.
func TestNamesAreValid(t *testing.T) {
	host := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	domain := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	netbios := regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{0,14}$`)
	login := regexp.MustCompile(`^[a-z][a-z0-9.]{1,30}$`)
	name := regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{1,60}$`)
	for i := range 400 {
		s := of(i)
		if !host.MatchString(s.Hostname) || !domain.MatchString(s.Domain) || !netbios.MatchString(s.WinHostname) || !netbios.MatchString(s.WinDomain) || !domain.MatchString(s.WinDNSDomain) || !host.MatchString(s.Short) || s.Slug == "" {
			t.Fatalf("seed %d: %s, short %q, %s in %s", i, s, s.Short, s.WinDomain, s.WinDNSDomain)
		}
		hosts := map[string]bool{s.Hostname: true}
		for j := range 8 {
			hosts[s.Node(j+1)] = true
		}
		for _, j := range []string{"bastion", "monitor", "head", "storage", "registry", "git", "mail", "database", "backup", "dns", "build", "directory", "proxy", "files"} {
			hosts[s.Host(j)] = true
		}
		if len(hosts) != 1+8+14 {
			t.Fatalf("seed %d: two machines have one name: %v", i, hosts)
		}
		for h := range hosts {
			if !host.MatchString(h) {
				t.Fatalf("seed %d: host %q", i, h)
			}
		}
		if len(s.People) < 20 {
			t.Fatalf("seed %d: %d people", i, len(s.People))
		}
		for _, p := range s.People {
			if !login.MatchString(p.Login) {
				t.Fatalf("seed %d: %+v", i, p)
			}
		}
		for _, k := range kinds {
			seen := map[string]bool{}
			for _, m := range story.Meanings() {
				n := s.Name(k, m)
				if seen[n] || !name.MatchString(n) {
					t.Fatalf("seed %d: %s %s: %q", i, k, m, n)
				}
				seen[n] = true
			}
		}
		for j := range 40 {
			if !name.MatchString(s.Model(j)) || !name.MatchString(strings.ToLower(s.Dataset(j))) {
				t.Fatalf("seed %d: %q %q", i, s.Model(j), s.Dataset(j))
			}
		}
		for _, p := range []string{"portal", "chat", "blog", "wiki", "api", "status"} {
			if x := s.Title(p); x == "" || strings.Contains(x, "%") {
				t.Fatalf("seed %d: %s title %q", i, p, x)
			}
		}
	}
}

// Two installs must have next to nothing in common, and no short pattern may cover many of them.
func TestInstallsDiffer(t *testing.T) {
	const n = 1000
	count := map[string]map[string]int{}
	add := func(what, v string) {
		if count[what] == nil {
			count[what] = map[string]int{}
		}
		count[what][v]++
	}
	digits := regexp.MustCompile(`[0-9]+`)
	for i := range n {
		s := of(i)
		add("host", s.Hostname)
		add("host without its numbers", digits.ReplaceAllString(s.Hostname, "#"))
		add("domain", s.Domain)
		add("Windows host", s.WinHostname)
		add("organisation", s.Organisation)
		add("person", s.People[0].Name())
		add("model", s.Model(0))
		for _, p := range []string{"portal", "chat", "blog", "wiki", "api"} {
			add(p+" title", s.Title(p))
		}
		for _, k := range kinds {
			for _, m := range []string{"customers", "documents", "backups"} {
				add(string(k)+" of "+m, s.Name(k, m))
			}
		}
	}
	most := map[string]int{"host": 6, "host without its numbers": 40, "domain": 15, "Windows host": 5, "organisation": 3, "person": 3, "model": 3}
	for what, m := range count {
		limit := most[what]
		if limit == 0 {
			if limit = 130; strings.HasSuffix(what, " title") {
				limit = 40
			}
		}
		for v, c := range m {
			if c > limit {
				t.Errorf("%s: %q in %d of %d", what, v, c, n)
			}
		}
	}
	old := regexp.MustCompile(`^(train|gpu|ml|infer|research|llm|dgx)-[a-z]{3}[0-9]-[0-9]{2}\.`)
	hits := 0
	for i := range n {
		if s := of(i); old.MatchString(s.FQDN(s.Hostname)) {
			hits++
		}
	}
	if hits > n/50 {
		t.Errorf("the old pattern still finds %d of %d", hits, n)
	}
}

func TestSynonymsAreDisjoint(t *testing.T) {
	// Two meanings with one word would give two entries one name; TestNamesAreValid finds that only by luck.
	at := map[string]string{}
	for _, m := range story.Meanings() {
		for i := range 300 {
			w := of(i).Word(m)
			if o, ok := at[w]; ok && o != m {
				t.Fatalf("%q means %s and %s", w, o, m)
			}
			at[w] = m
		}
	}
}

func TestCountersRiseUnevenly(t *testing.T) {
	start := time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC)
	rates := map[int]bool{}
	for i := range 20 {
		s := of(i)
		s.Since = start
		last, gaps := int64(-1), map[int64]bool{}
		for j := range 2000 {
			v := s.Counter("requests", 50, start.Add(time.Hour+time.Duration(j)*time.Second))
			if v <= last && j > 0 {
				t.Fatalf("seed %d: from %d to %d after a second", i, last, v)
			}
			gaps[v-last] = true
			last = v
		}
		if len(gaps) < 10 {
			t.Errorf("seed %d: only %d paces", i, len(gaps))
		}
		if r := s.Rate("requests", 50); r < 16 || r > 151 {
			t.Errorf("rate %f", r)
		}
		rates[int(s.Rate("requests", 50))] = true
		if s.Counter("requests", 50, start) != 0 {
			t.Error("a count before the start")
		}
		lo, hi := math.Inf(1), math.Inf(-1)
		for j := range 500 {
			g := s.Gauge("level", 10, 20, start.Add(time.Duration(j)*7*time.Minute))
			lo, hi = min(lo, g), max(hi, g)
			if a := s.Ago("save", time.Minute, start.Add(time.Duration(j)*13*time.Second)); a < 0 || a > 2*time.Minute {
				t.Fatalf("%s ago", a)
			}
		}
		if lo < 10 || hi > 20 || hi-lo < 4 {
			t.Errorf("between %f and %f", lo, hi)
		}
		if a, b := s.Ago("save", time.Hour, start.Add(90*time.Hour)), s.Ago("save", time.Hour, start.Add(90*time.Hour+4*time.Second)); a == b {
			t.Error("the age stands still")
		}
	}
	if len(rates) < 15 {
		t.Errorf("only %d rates", len(rates))
	}
}

func TestProducts(t *testing.T) {
	sets, seen := map[string]bool{}, map[string]int{}
	for i := range 400 {
		s, n := of(i), 0
		for _, p := range story.WebProducts() {
			if s.Has(p) {
				n++
				seen[p]++
			}
		}
		if n < 2 || n > 5 || len(s.Products(80)) == 0 || slices.Equal(s.Products(80), s.Products(8443)) {
			t.Fatalf("seed %d has %d: %v %v %v", i, n, s.Products(80), s.Products(8080), s.Products(8443))
		}
		if s.Has("fortigate") && s.Has("owa") {
			t.Errorf("seed %d is a FortiGate and an Exchange", i)
		}
		sets[fmt.Sprint(s.Products(80), s.Products(8080), s.Products(8443))] = true
	}
	if len(sets) < 200 || len(seen) != len(story.WebProducts()) {
		t.Errorf("%d sets of %d products", len(sets), len(seen))
	}
	if s := story.New(identity.Seed("x"), story.Options{AllBait: true}); !s.Has("fortigate") || !s.HasOn("owa", 80) || len(s.Products(80)) != len(story.WebProducts()) {
		t.Error("not everything with all the bait")
	}
}

func TestReleases(t *testing.T) {
	seen := map[string]bool{}
	for i := range 200 {
		r := of(i).Release("grafana")
		if len(r.Commit) != 40 {
			t.Errorf("%+v", r)
		}
		seen[r.Version] = true
	}
	if len(seen) != 9 {
		t.Errorf("%v", seen)
	}
	defer func() {
		if recover() == nil {
			t.Error("a product without releases has one")
		}
	}()
	of(0).Release("nothing")
}

// An operator who says where the address is gets a machine that is there.
func TestGivenSite(t *testing.T) {
	for i := range 20 {
		if x := story.New(identity.Seed(fmt.Sprint(i)), story.Options{Site: "de"}).Site; x.CC != "DE" {
			t.Errorf("%+v", x)
		}
	}
	if x := story.New(identity.Seed("a"), story.Options{Site: "SIN"}).Site; x.City != "Singapore" {
		t.Errorf("%+v", x)
	}
}

func TestGivenNames(t *testing.T) {
	for in, want := range map[string]string{"gpu-7": "gpu-", "kestrel": "", "a99999999999999999999": "", "007": "0"} {
		s := story.New(identity.Seed("x"), story.Options{Hostname: in, Organisation: "株式会社"})
		seen := map[string]bool{in: true}
		for i := range 8 {
			n := s.Node(i + 1)
			if seen[n] || !strings.HasPrefix(n, want) {
				t.Errorf("%s: neighbour %q", in, n)
			}
			seen[n] = true
		}
		if s.Short == "" || s.Slug == "" || s.Hostname != in {
			t.Errorf("%q %q %q", s.Short, s.Slug, s.Hostname)
		}
	}
}
