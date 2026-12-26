package sys

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

//go:embed alpine.txt
var alpineText string

// alpinePkg is a package of Alpine's. A virtual one, which apk add -t makes, has no size and no programs.
type alpinePkg struct {
	Name, Version string
	Size          int64    `json:",omitempty"`
	Programs      []string `json:",omitempty"` // with their paths
	Scripts       string   `json:",omitempty"`
	Needs         []string `json:",omitempty"`
}

var alpineArchive = sync.OnceValue(func() map[string]alpinePkg {
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '-' && len(s) == 1 })
	}
	_, text, _ := strings.Cut(alpineText, "\n\n")
	all := map[string]alpinePkg{}
	for l := range strings.Lines(text) {
		f := strings.Fields(l)
		if len(f) == 2 { // the names stand after all packages
			all[f[0]] = all[f[1]]
			continue
		}
		x := alpinePkg{Name: f[0], Version: f[1], Programs: list(f[3]), Scripts: f[4], Needs: list(f[5])}
		x.Size, _ = strconv.ParseInt(f[2], 10, 64)
		for i, c := range x.Programs {
			x.Programs[i] = pick(strings.Contains(c, "/"), "/"+c, "/usr/bin/"+c)
		}
		all[x.Name] = x
	}
	return all
})

// alpineBase is what the image has, and alpineBytes its size.
var alpineBase = strings.Fields("alpine-baselayout 3.8.0-r0 alpine-baselayout-data 3.8.0-r0 alpine-keys 2.6-r0 alpine-release 3.25.1-r0 apk-tools 3.0.12-r0 busybox 1.38.0-r9 busybox-binsh 1.38.0-r9 ca-certificates-bundle 20261020-r0 libapk 3.0.12-r0 libcrypto3 3.5.10-r0 libssl3 3.5.10-r0 musl 1.2.6-r7 musl-utils 1.2.6-r7 scanelf 1.3.11-r0 ssl_client 1.38.0-r9 zlib 1.4-r0")

const alpineBytes = 8442142

// apkState is what an Alpine has installed: the names that were asked for, and the virtual packages.
type apkState struct {
	world   []string
	virtual map[string]alpinePkg
	old     bool // a release before apk 3, which says some things otherwise
}

func (s *apkState) find(name string) (alpinePkg, bool) {
	if x, ok := s.virtual[name]; ok {
		return x, true
	}
	x, ok := alpineArchive()[name]
	return x, ok
}

// added lists the packages that the image does not come with, each after what it needs.
func (s *apkState) added() (out []alpinePkg) {
	seen := map[string]bool{}
	var visit func(string)
	visit = func(n string) {
		x, ok := s.find(n)
		if !ok || seen[x.Name] || slices.Contains(alpineBase, x.Name) {
			return
		}
		seen[x.Name] = true
		for _, d := range x.Needs {
			visit(d)
		}
		out = append(out, x)
	}
	for _, n := range s.world {
		visit(wanted(n))
	}
	return out
}

// wanted is the name in a line of /etc/apk/world or an argument, as in "curl", "curl=8.24.0-r0", "curl~8" or "curl@edge".
func wanted(s string) string {
	if i := strings.IndexAny(s, "=<>~@!"); i >= 0 {
		return s[:i]
	}
	return s
}

func readApk(p *shell.Proc) *apkState {
	s := &apkState{virtual: map[string]alpinePkg{}}
	load(p, "apk", &s.virtual)
	b, _ := rootFS(p).ReadFile("/etc/apk/world")
	s.world = strings.Fields(string(b[:min(len(b), 64<<10)]))
	b, _ = rootFS(p).ReadFile("/etc/alpine-release")
	s.old = len(b) > 0 && !strings.HasPrefix(string(b), "3.25") && !strings.HasPrefix(string(b), "3.23") && !strings.HasPrefix(string(b), "3.24")
	return s
}

func (s *apkState) write(p *shell.Proc) {
	slices.Sort(s.world)
	s.world = slices.Compact(s.world)
	_ = rootFS(p).WriteFile("/etc/apk/world", []byte(strings.Join(s.world, "\n")+"\n"), 0o644)
	store(p, "apk", s.virtual)
}

// size writes bytes as apk does.
func (s *apkState) size(n int64) string {
	if s.old {
		return fmt.Sprintf("%d MiB", (n+1<<20-1)>>20)
	}
	if n < 10000 {
		return fmt.Sprintf("%d B", n)
	}
	f, u := float64(n)/1024, 0
	for ; f >= 10000 && u < 3; u++ {
		f /= 1024
	}
	return fmt.Sprintf(pick(u == 0, "%.0f %s", "%.1f %s"), f, []string{"KiB", "MiB", "GiB", "TiB"}[u])
}

func (s *apkState) total() string {
	l, n := s.added(), int64(alpineBytes)
	for _, x := range l {
		n += x.Size
	}
	return fmt.Sprintf("OK: %s in %d packages\n", s.size(n), len(alpineBase)/2+len(l))
}

// apk is Alpine's apt. What it says is that of apk-tools 3, or 2 in an older image.
func apk(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("q,quiet U,update-cache u,upgrade no-cache t:,virtual X:,repository allow-untrusted V,version h,help f,force force-overwrite force-broken-world force-refresh force-missing-repositories force-old-apk no-progress progress no-interactive interactive i,interactive-old no-network no-check-certificate no-scripts root: arch: cache-dir: cache-max-age: keys-dir: repositories-file: wait: timeout: p:,root-old a,all v,verbose l,latest r,rdepends-or-reinstall rdepends I,installed O,orphaned L,contents d,description e,exists,installed-old w,webpage s,size,simulate initdb purge available ignore preserve-env clean-protected overlay-from-stdin", p.Args)
	if bad != "" {
		warn(p, "ERROR: command line: unrecognized option '%s'", strings.TrimLeft(bad, "-"))
		return 1
	}
	s := readApk(p)
	about := pick(s.old, "apk-tools 2.14.9, compiled for x86_64.\n", "apk-tools 3.0.12-r0, compiled for x86_64.\n")
	if o.has("V") {
		put(p, about)
		return 0
	}
	if len(o.args) == 0 {
		put(p, about+pick(s.old, "\nusage", "\nUsage")+": apk [<OPTIONS>...] COMMAND [<ARGUMENTS>...]\n")
		return pick(o.has("h"), 0, 1)
	}
	b, _ := rootFS(p).ReadFile("/etc/apk/repositories")
	var repos []string
	for l := range strings.Lines(clip(string(b), 2048)) {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			repos = append(repos, strings.TrimPrefix(l[strings.LastIndexByte(l, ' ')+1:], "@"))
		}
	}
	fetch := func() bool {
		if !s.old { // apk 3 fetches them in silence
			return pause(ctx, p, 700*time.Millisecond)
		}
		for _, r := range repos {
			if !o.has("q") && !put(p, "fetch "+r+"/x86_64/APKINDEX.tar.gz\n") || !pause(ctx, p, 350*time.Millisecond) {
				return false
			}
		}
		return true
	}
	tell := func(f string, a ...any) {
		if !o.has("q") {
			say(p, f, a...)
		}
	}
	verb, names := o.args[0], o.args[1:]
	names = names[:min(len(names), 64)]
	switch verb {
	case "add", "del", "update", "upgrade", "fix":
		if verb == "add" || verb == "del" {
			record(p, event.Event{Kind: Install, Command: clip(typed(p), 4096), Data: map[string]any{"tool": "apk", "action": verb, "packages": clip(strings.Join(names, " "), 2000)}})
		}
		if !root(p) {
			warn(p, "%s", pick(s.old, "ERROR: Unable to lock database: Permission denied\nERROR: Failed to open apk database: Permission denied", "ERROR: Unable to open log: Permission denied"))
			return 99
		}
	}
	switch verb {
	case "update":
		if !fetch() {
			return 130
		}
		for i, r := range repos {
			tell("%s [%s]\n", pick(i%2 == 0, "v3.25.1-124-gbda7dadb872", "v3.25.1-128-gc279bda24d8"), r)
		}
		tell("OK: %d distinct packages available\n", 28640)
	case "add":
		if !fetch() {
			return 130
		}
		return s.add(ctx, p, o, names, tell)
	case "del":
		return s.del(ctx, p, names, tell)
	case "info", "list", "search", "policy":
		return s.query(p, verb, o, names, repos)
	case "version":
		if len(names) == 0 {
			put(p, "Installed:                                Available:\n")
		}
	case "upgrade", "fix":
		if !fetch() {
			return 130
		}
		tell("%s", s.total())
	case "cache", "fetch", "audit", "verify", "stats", "dot", "index", "manifest", "adbdump", "adbgen", "convert", "extract", "mkndx", "mkpkg", "adbsign":
	default:
		warn(p, "ERROR: '%s' is not an apk command. See 'apk --help'.", clip(verb, 100))
		return 1
	}
	return 0
}

func (s *apkState) add(ctx context.Context, p *shell.Proc, o *opts, names []string, tell func(string, ...any)) int {
	before := map[string]bool{}
	for _, x := range s.added() {
		before[x.Name] = true
	}
	var wrong strings.Builder
	var local []alpinePkg
	for _, n := range names {
		if strings.HasSuffix(n, ".apk") { // a file of theirs, which was recorded when it came
			b, err := p.FS.ReadFile(p.Path(n))
			if err != nil {
				fmt.Fprintf(&wrong, "  %s (no such package):\n    required by: world[%[1]s]\n", clip(n, 200))
				continue
			}
			if !bytes.HasPrefix(b, []byte("\x1f\x8b")) && !bytes.HasPrefix(b, []byte("ADB")) {
				warn(p, "ERROR: %s: file format is invalid or inconsistent", clip(n, 200))
				return 99
			}
			if !o.has("allow-untrusted") {
				warn(p, "ERROR: %s: UNTRUSTED signature", clip(n, 200))
				return 1
			}
			name, version := fileApk(path.Base(n))
			local = append(local, alpinePkg{Name: name, Version: version})
			continue
		}
		x, ok := s.find(wanted(n))
		_, v, exact := strings.Cut(n, "=")
		switch {
		case slices.Contains(alpineBase, wanted(n)):
		case !ok:
			fmt.Fprintf(&wrong, "  %s (no such package):\n    required by: world[%s]\n", clip(wanted(n), 200), clip(n, 200))
		case exact && !strings.ContainsAny(n, "<>~") && v != x.Version:
			fmt.Fprintf(&wrong, "  %s-%s:\n    breaks: world[%s]\n", x.Name, x.Version, clip(n, 200))
		}
	}
	if wrong.Len() > 0 {
		warn(p, "ERROR: unable to select packages:\n%s", strings.TrimSuffix(wrong.String(), "\n"))
		return 1
	}
	for _, x := range local {
		s.virtual[x.Name] = x
		names = append(names, x.Name)
	}
	names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return strings.HasSuffix(n, ".apk") })
	if v := o.get("t", ""); v != "" && len(s.virtual) < 32 {
		v = strings.TrimPrefix(clip(v, 100), "=")
		s.virtual[v] = alpinePkg{Name: v, Version: p.Now().UTC().Format("20060102.150405"), Needs: names}
		names = []string{v}
		s.world = append(s.world, v+"="+s.virtual[v].Version)
	}
	for _, n := range names {
		if _, virtual := s.virtual[n]; !virtual || len(local) > 0 {
			s.world = slices.DeleteFunc(s.world, func(w string) bool { return wanted(w) == wanted(n) })
			s.world = append(s.world, n)
		}
	}
	fresh := slices.DeleteFunc(s.added(), func(x alpinePkg) bool { return before[x.Name] })
	if o.has("s") {
		for i, x := range fresh {
			tell("(%d/%d) Installing %s (%s)\n", i+1, len(fresh), x.Name, x.Version)
		}
		tell("%s", s.total())
		return 0
	}
	files := rootFS(p)
	for i, x := range fresh {
		tell("(%d/%d) Installing %s (%s)\n", i+1, len(fresh), x.Name, x.Version)
		if !pause(ctx, p, time.Duration(40+min(x.Size>>16, 400))*time.Millisecond) {
			return 130
		}
		for _, c := range x.Programs {
			_ = files.MkdirAll(path.Dir(c), 0o755)
			_ = files.Remove(c) // a link to busybox gives way to the program, and must not be written through
			world.InstallAt(p.Deps.Machine, files, c, path.Base(c))
		}
		for _, w := range []struct{ code, name string }{{"i", "pre-install"}, {"p", "post-install"}} {
			if strings.Contains(x.Scripts, w.code) {
				tell("  Executing %s-%s.%s\n", x.Name, x.Version, w.name)
			}
		}
	}
	s.write(p)
	s.triggers(tell, fresh)
	tell("%s", s.total())
	return 0
}

// triggers says what runs after a change.
func (s *apkState) triggers(tell func(string, ...any), changed []alpinePkg) {
	if !slices.ContainsFunc(changed, func(x alpinePkg) bool { return len(x.Programs) > 0 }) {
		return
	}
	tell("Executing busybox-1.38.0-r9.trigger\n")
	for _, x := range changed {
		if strings.Contains(x.Scripts, "t") {
			tell("Executing %s-%s.trigger\n", x.Name, x.Version)
		}
	}
}

func (s *apkState) del(ctx context.Context, p *shell.Proc, names []string, tell func(string, ...any)) int {
	before := s.added()
	for _, n := range names {
		if !slices.ContainsFunc(before, func(x alpinePkg) bool { return x.Name == n }) && !slices.Contains(alpineBase, n) {
			warn(p, "ERROR: No such package: %s", clip(n, 200))
			return 1
		}
	}
	s.world = slices.DeleteFunc(s.world, func(w string) bool { return slices.Contains(names, wanted(w)) })
	after := s.added()
	left := func(x alpinePkg) bool {
		return slices.ContainsFunc(after, func(y alpinePkg) bool { return x.Name == y.Name })
	}
	if kept := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !left(alpinePkg{Name: n}) && !slices.Contains(alpineBase, n) }); len(kept) > 0 {
		var why strings.Builder
		for _, n := range kept {
			by := ""
			for _, y := range after {
				if slices.Contains(y.Needs, n) {
					by += " " + y.Name
				}
			}
			why.WriteString("  " + n + ":" + cmp.Or(by, " alpine-baselayout") + "\n")
		}
		tell("World updated, but the following packages are not removed due to:\n%s\n", why.String())
	}
	gone := slices.DeleteFunc(before, left)
	slices.Reverse(gone)
	files := rootFS(p)
	for i, x := range gone {
		tell("(%d/%d) Purging %s (%s)\n", i+1, len(gone), x.Name, x.Version)
		if x.Name == "bash" {
			tell("  Executing %s-%s.pre-deinstall\n", x.Name, x.Version)
		}
		if !pause(ctx, p, 40*time.Millisecond) {
			return 130
		}
		for _, c := range x.Programs {
			_ = files.Remove(c)
			if n := files.Overlay().Original(c); n != nil && n.Target != "" { // busybox links what it has again
				_ = files.Symlink(n.Target, c)
			}
		}
		delete(s.virtual, x.Name)
	}
	s.write(p)
	s.triggers(tell, gone)
	tell("%s", s.total())
	return 0
}

// query answers info, list, search and policy.
func (s *apkState) query(p *shell.Proc, verb string, o *opts, names, repos []string) int {
	have := map[string]alpinePkg{}
	for i := 0; i < len(alpineBase); i += 2 {
		have[alpineBase[i]] = alpinePkg{Name: alpineBase[i], Version: alpineBase[i+1]}
	}
	for _, x := range s.added() {
		have[x.Name] = x
	}
	matches := func(n string) bool {
		return len(names) == 0 || slices.ContainsFunc(names, func(q string) bool {
			ok, _ := path.Match(q, n)
			return ok || verb == "search" && strings.Contains(n, q)
		})
	}
	switch verb {
	case "info":
		status := 0
		if len(names) == 0 {
			for _, n := range slices.Sorted(maps.Keys(have)) {
				put(p, n+pick(o.has("v"), "-"+have[n].Version, "")+"\n")
			}
		}
		for _, n := range names {
			x, ok := have[n]
			if !ok && !o.has("e") {
				x, ok = s.find(n)
			}
			switch {
			case !ok:
				status = 1
			case o.has("e"):
				put(p, n+"\n")
			case o.has("L"):
				say(p, "%s-%s contains:\n", x.Name, x.Version)
				for _, c := range x.Programs {
					put(p, c[1:]+"\n")
				}
				put(p, "\n")
			default:
				say(p, "%s-%s installed size:\n%s\n\n", x.Name, x.Version, s.size(x.Size))
			}
		}
		return status
	case "policy":
		for _, n := range names {
			if x, ok := s.find(n); ok {
				say(p, "%s policy:\n  %s:\n", x.Name, x.Version)
				if _, ok := have[x.Name]; ok {
					put(p, "    lib/apk/db/installed\n")
				}
				put(p, "    "+append(repos, "")[0]+"\n")
			}
		}
		return 0
	}
	all := maps.Clone(have)
	if !o.has("I") {
		for _, x := range alpineArchive() {
			all[x.Name] = x
		}
	}
	for _, n := range slices.Sorted(maps.Keys(all)) {
		x := all[n]
		if !matches(n) {
			continue
		}
		if verb == "search" {
			put(p, x.Name+"-"+x.Version+"\n")
			continue
		}
		_, in := have[n]
		if !say(p, "%s-%s x86_64 {%[1]s} (MIT)%[3]s\n", x.Name, x.Version, pick(in, " [installed]", "")) {
			break
		}
	}
	return 0
}

// fileApk splits the name of a package file into name and version.
func fileApk(f string) (name, version string) {
	f = clip(strings.TrimSuffix(f, ".apk"), 100)
	for i := 1; i < len(f)-1; i++ {
		if f[i] == '-' && f[i+1] >= '0' && f[i+1] <= '9' {
			return f[:i], f[i+1:]
		}
	}
	return f, "0"
}
