package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What HTML, CSS and forms make everybody write; two strangers' pages have it as well.
var everybodys = regexp.MustCompile(`(?i)<!doctype html>|<html( lang="en(-us)?")?( dir="ltr")?>|</?(html|head|body|table|thead|tbody|form|tr|td|th|p|div|ul|li|span|main|section|style|title|dl|dt|dd)>|charset="utf-8"|<meta |name="viewport"|content="width=device-width(, ?initial-scale=1(\.0)?)?"|<link |rel="(shortcut )?icon"|href="/favicon.ico"|` +
	`type="(text|password|submit|file)"|name="(username|password|file|host)"|autocomplete="(username|current-password)"|method="(post|get)"|action="/login"|enctype="multipart/form-data"|href="[^"]*"|[a-z-]+: ?[a-z-]+[;}]|(border|margin|padding|background|color|font)[a-z-]*: ?|box-sizing|aria-label=|placeholder=|font-family|sans-serif|"?(openapi|info|title|version|servers|url|components|securitySchemes|type|scheme|bearer|http|paths|get|post|summary|responses|200|description|security)": ?|Successful Response|[{}\[\],:" ]{3,}`)

// Whoever has read this source looks for text that every install has. Of forty installs no page may have a run of twenty
// bytes in common with a third of the others, apart from what every page on earth has.
func TestInstallsWriteTheirOwnPages(t *testing.T) {
	const installs, run = 40, 20
	in := map[string]map[string]int{}
	d, _, stop := testkit.Deps()
	defer stop()
	for i := range installs {
		m := machine(fmt.Sprint("skin ", i), false)
		if m.Story.HasOn("wordpress", 80) {
			continue
		}
		d.Machine = m
		b, s := &browser{t, d, New(d, false), 80, "gpu.example.test", ""}, newSite(d, false)
		cookie := []string{"Cookie", s.own.Cookie + "=" + s.seal(s.own.Cookie, 48)}
		for page, body := range map[string]string{"login": b.get("/login").body, "dash": b.get(s.own.Dash[0], cookie...).body, "ping": b.get(s.own.Ping[0], cookie...).body, "upload": b.get(s.own.Upload[0], cookie...).body, "docs": b.get(s.own.Docs).body,
			"none": b.get(s.own.API + "nope").body, "refused": b.get(s.own.API + s.own.Keys).body, "sheet": s.skin.rules(map[string]bool{"body": true, "bar": true, "brand": true, "page": true, "post": true})} {
			if in[page] == nil {
				in[page] = map[string]int{}
			}
			for _, w := range []string{m.GPUName, m.Model, world.Served(m), m.Hostname, "gpu.example.test"} { // the hardware is what it is
				body = strings.ReplaceAll(body, w, "\x00")
			}
			seen := map[string]bool{}
			for _, part := range strings.Split(everybodys.ReplaceAllString(body, "\x00"), "\x00") {
				for j := 0; j+run <= len(part); j++ {
					if x := part[j : j+run]; !seen[x] {
						seen[x] = true
						in[page][x]++
					}
				}
			}
		}
	}
	for page, in := range in {
		n := 0
		for x, c := range in {
			if c > installs/3 {
				if n++; n < 12 {
					t.Errorf("%s: %d of %d installs have %q", page, c, installs, x)
				}
			}
		}
	}
}

// The bare address says what millions of servers say, or belongs to a real product.
func TestFrontPage(t *testing.T) {
	seen := map[int]int{}
	for i := range 40 {
		m := machine(fmt.Sprint("front ", i), false)
		if slices.ContainsFunc(m.Story.Products(80), story.OwnsSite) || m.Story.HasOn("nextjs", 80) || m.Story.HasOn("vite", 80) {
			continue
		}
		b := openAs(t, m, 80)
		r := b.get("/")
		seen[r.StatusCode]++
		if r.StatusCode == http.StatusOK && r.body != world.NginxWelcome {
			t.Errorf("install %d: %.200s", i, r.body)
		}
		if strings.Contains(r.body, m.Story.Title("portal")) {
			t.Errorf("install %d shows its portal", i)
		}
	}
	if len(seen) != 4 {
		t.Errorf("answers %v", seen)
	}
}

// A leaked file that is the same everywhere is a hash to search for, and so is one whose times follow a rule. Nor does
// one port leak everything there is.
func TestInstallsLeakTheirOwnFiles(t *testing.T) {
	was, gaps := map[string]string{}, map[string]bool{}
	d, _, stop := testkit.Deps()
	defer stop()
	for i := range 30 {
		name := fmt.Sprint("leak ", i)
		d.Machine = machine(name, false)
		s := newSite(d, false)
		kinds := map[place]map[string]bool{main: {}, other: {}}
		for p, f := range s.files {
			dir, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
			if dir != "favicon.ico" && dir != "robots.txt" && f.product == "" {
				for w := range kinds {
					if f.place&w != 0 {
						kinds[w][dir] = true
					}
				}
			}
			switch p {
			case "/.git/HEAD", "/.git/description", "/.git/info/exclude", "/.git/COMMIT_EDITMSG", // git's own, and a few words
				"/.git/hooks/post-update", "/.git/objects/info/packs", "/.svn/entries", "/.svn/format", "/misc/drupal.js", "/core/misc/drupal.js":
				continue
			}
			if strings.HasSuffix(p, "/.aws/config") {
				continue
			}
			if x := string(f.body); was[x] != "" && !strings.HasSuffix(was[x], " of "+name) && p != "/robots.txt" {
				t.Errorf("%s of %s is also %s", p, name, was[x])
			} else {
				was[x] = p + " of " + name
			}
		}
		if n, m := len(kinds[main]), len(kinds[other]); n > 13 || m > 13 { // a repository has six files in the root, and may have the fourth name
			t.Errorf("%s leaks %v", name, kinds)
		}
		r := repository(d.Machine, s.k, s.own.Files)
		at := regexp.MustCompile(`> (\d+) \+0000`).FindAllStringSubmatch(string(r.dotGit["logs/HEAD"]), -1)
		a, _ := strconv.Atoi(at[0][1])
		b, _ := strconv.Atoi(at[1][1])
		gaps[fmt.Sprint(b-a)], gaps[fmt.Sprint("began ", int64(a)-d.Machine.Installed.Unix())] = true, true
		vars := map[string]string{}
		for _, l := range strings.Split(env(d.Machine, s.k, "production"), "\n") {
			if n, v, ok := strings.Cut(l, "="); ok && len(v) > 7 {
				if vars[v] != "" && regexp.MustCompile("PASSWORD|KEY|SECRET|TOKEN").MatchString(n) {
					t.Errorf("%s: %s is %s", name, n, vars[v])
				}
				vars[v] = n
			}
		}
		if key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s.k.appKey, "base64:")); err != nil || len(key) != 32 || regexp.MustCompile(`^[0-9a-f]+$`).Match(key) {
			t.Errorf("%s: a key of %d bytes, %q", name, len(key), key)
		}
	}
	if len(gaps) < 58 {
		t.Errorf("only %d different gaps between commits", len(gaps))
	}
}
