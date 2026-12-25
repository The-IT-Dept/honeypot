package web

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

var webPorts = world.Ports{TCP: map[uint16]string{80: "http", 443: "https", 8080: "http", 8443: "https"}}

// install is the first of some with the product on a port, where Caddy has the site.
func install(t *testing.T, product string, port uint16) *browser {
	t.Helper()
	t.Cleanup(world.Expose(webPorts))
	for i := range 400 {
		if m := machine(fmt.Sprint("story ", i), false); m.Story.HasOn(product, port) {
			return openAs(t, m, port)
		}
	}
	t.Fatalf("no install has %s on %d", product, port)
	return nil
}

func (b *browser) disk(p string) string {
	b.t.Helper()
	s, err := b.d.Homes.For("somebody").As(0, 0).ReadFile(p)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(s)
}

// caddyfile is as much of Caddy as it takes to say who answers on a port. The site was compared with caddy 2.11.9 itself,
// given the Caddyfile and the roots of some 25 seeds, once; this needs no Docker.
type caddyfile struct {
	paths map[string][]string // by matcher
	lines []string
	root  string // of the port's own files
}

func parse(t *testing.T, text string, port uint16) (c caddyfile) {
	t.Helper()
	_, block, _ := strings.Cut(text, fmt.Sprintf("\n:%d {\n", port))
	block, _, _ = strings.Cut(block, "\n}\n")
	_, name, _ := strings.Cut(block, "\t\timport site")
	name, _, _ = strings.Cut(name, "\n")
	_, body, ok := strings.Cut(text, "\n(site"+strings.TrimSpace(name)+") {\n")
	if body, _, _ = strings.Cut(body, "\n}\n"); !ok {
		t.Fatalf("no block for %d:\n%s", port, text)
	}
	c.paths = map[string][]string{}
	in := ""
	for l := range strings.Lines(body) {
		f := strings.Fields(l)
		switch {
		case strings.HasPrefix(f[0], "@") && f[1] == "path":
			c.paths[f[0]] = f[2:]
		case strings.HasPrefix(f[0], "@"):
			in = f[0]
		case in != "" && f[0] == "path":
			c.paths[in] = f[1:]
		case in != "" && f[0] == "root":
			c.root = f[1]
		case f[0] == "}":
			in = ""
		case strings.HasPrefix(l, "\t\t"):
		default:
			c.lines = append(c.lines, strings.TrimSpace(l))
		}
	}
	return c
}

func (c caddyfile) match(name, p string) bool {
	return slices.ContainsFunc(c.paths[name], func(x string) bool {
		dir, more := strings.CutSuffix(x, "*")
		return p == x || more && strings.HasPrefix(p, dir)
	})
}

// who answers at p: "php", "app" for any other program, "file" or "404".
func (c caddyfile) who(f *vfs.FS, p string) string {
	isFile := func(p string) bool { i, err := f.Stat(path.Clean(p)); return err == nil && i.Mode.IsRegular() }
	for _, l := range c.lines { // in the order that Caddy gives them, which is not that of the file
		if x := strings.Fields(l); x[0] == "error" && c.match(x[1], p) {
			return "404"
		}
	}
	for _, l := range c.lines {
		if x := strings.Fields(l); x[0] == "rewrite" && c.match(x[1], p) && (c.root != "" || !isFile(world.Root+p)) {
			p = x[2]
		}
	}
	if c.match("@files", p) && !strings.HasSuffix(p, ".php") && isFile(world.Root+p) || c.root != "" && (isFile(c.root+p) || isFile(c.root+p+"/index.html")) {
		return "file"
	}
	for _, l := range c.lines {
		if x := strings.Fields(l); x[0] == "reverse_proxy" && c.match(x[1], p) {
			return "app"
		}
	}
	switch {
	case isFile(world.Root + p):
	case isFile(world.Root + p + "/index.html"):
		p += "/index.html"
	case isFile(world.Root + p + "/index.php"):
		return "php"
	default:
		return "404"
	}
	if strings.HasSuffix(p, ".php") {
		return "php"
	}
	if c.root != "" {
		return "404"
	}
	return "file"
}

// What the Caddyfile and the root say of a path is what comes over the network.
func TestCaddyfileIsTheSite(t *testing.T) {
	for _, x := range []struct {
		product string
		port    uint16
	}{{"nextjs", 80}, {"wordpress", 80}, {"wordpress", 8080}, {"solr", 80}} {
		b := install(t, x.product, x.port)
		f := b.d.Homes.For("somebody").As(0, 0)
		s := newSite(b.d, true)
		for _, port := range []uint16{80, 8080} {
			b.port = port
			c := parse(t, b.disk("/etc/caddy/Caddyfile"), port)
			paths := []string{"/", "/none", "/none.php", "/index.html", "/index.php", "/wp-json", "/server.js", "/phpmyadmin/index.php"}
			for i := range s.products {
				p := &s.products[i]
				paths = append(paths, sorted(p.exact)...)
				for u := range p.under {
					paths = append(paths, u)
				}
			}
			for _, root := range []string{world.Root, world.SecondRoot(b.d.Machine)} {
				for d := []string{root}; len(d) > 0; d = d[1:] {
					l, _ := f.ReadDir(d[0])
					for _, i := range l {
						if i.Mode.IsDir() {
							d = append(d, i.Path)
						} else if !strings.Contains(i.Path, "/.git/objects/") {
							paths = append(paths, strings.TrimPrefix(i.Path, root))
						}
					}
				}
			}
			slices.Sort(paths)
			for _, p := range slices.Compact(paths) {
				r := b.get(p)
				is := "404"
				switch via := r.Header.Get("Via"); {
				case via == "0.0 Caddy":
					is = "php"
				case via != "":
					is = "app"
				case r.StatusCode == http.StatusOK:
					is = "file"
				case r.StatusCode != http.StatusNotFound:
					is = r.Status
				}
				if says := c.who(f, p); is != says {
					t.Errorf("%s on %d: %d%s is answered by %s, and the Caddyfile says %s", x.product, x.port, port, p, is, says)
				}
			}
		}
	}
}

// What Caddy hands things to is there: a process, its port or its socket, a unit file, and what it runs.
func TestSiteHasItsPrograms(t *testing.T) {
	for _, product := range []string{"nextjs", "wordpress"} {
		b := install(t, product, 80)
		m, conf := b.d.Machine, b.disk("/etc/caddy/Caddyfile")
		if !strings.Contains(conf, "protocols h1 h2\n") || strings.Contains(b.get("/").raw, "Alt-Svc") {
			t.Errorf("%s: HTTP/3 is on offer", product)
		}
		ports := regexp.MustCompile(`127\.0\.0\.1:(\d+)`).FindAllStringSubmatch(conf, -1)
		if product == "nextjs" && len(ports) == 0 {
			t.Error("nothing runs the site")
		}
		sockets, procs := world.Sockets(m, nil), world.Processes(m, testkit.Now)
		for _, p := range ports {
			i := slices.IndexFunc(sockets, func(s world.Socket) bool { return s.Local.String() == p[0] })
			if i < 0 || !slices.ContainsFunc(procs, func(q shell.Process) bool { return q.PID == sockets[i].PID }) {
				t.Errorf("%s: nobody listens on %s", product, p[0])
			}
		}
		if slices.ContainsFunc(sockets, func(s world.Socket) bool { return s.UDP && s.Local.Port() == 443 }) {
			t.Errorf("%s: a socket for HTTP/3", product)
		}
		i, err := b.d.Homes.For("somebody").As(0, 0).Stat("/run/php/php8.3-fpm.sock")
		if err != nil || i.Mode.Type() != fs.ModeSocket || !slices.ContainsFunc(procs, func(q shell.Process) bool { return strings.HasPrefix(q.Args, "php-fpm: master") }) {
			t.Errorf("%s: PHP is not there: %v", product, err)
		}
		file, has := "/server.js", "startServer("
		if product == "wordpress" {
			file, has = "/wp-config.php", "DB_NAME"
		}
		if s := b.disk(world.Root + file); !strings.Contains(s, has) {
			t.Errorf("%s: %s has %q", product, file, s)
		}
	}
}

// FastCGI has no version for Caddy to name, whatever the page.
func TestViaIsPHPs(t *testing.T) {
	b := install(t, "wordpress", 80)
	for _, p := range []string{"/", "/wp-login.php", "/wp-admin/", "/wp-json/", "/xmlrpc.php", "/wp-content/plugins/"} {
		if r := b.get(p); r.Header.Get("Via") != "0.0 Caddy" || r.Header.Get("Server") != "" {
			t.Errorf("%s: %v", p, r.Header)
		}
	}
	b = install(t, "nextjs", 80)
	if r := b.get("/"); r.Header.Get("Via") != "1.1 Caddy" {
		t.Errorf("Next.js: %v", r.Header)
	}
}

// shape is the names in a line of the log, in order, without those of headers.
func shape(line string) string {
	line = regexp.MustCompile(`headers":\{.*?\]\}|headers":\{\}`).ReplaceAllString(line, `headers":0`)
	return strings.Join(regexp.MustCompile(`"\w+":`).FindAllString(line, -1), "")
}

// The log is Caddy's, and has what the visitor asked for among the visits of strangers.
func TestAccessLog(t *testing.T) {
	real, err := os.ReadFile("testdata/caddy/access.log")
	if err != nil {
		t.Fatal(err)
	}
	shapes := map[string]bool{}
	for l := range strings.Lines(string(real)) {
		shapes[shape(l)] = true
	}
	from := netip.MustParseAddr("198.51.100.7")
	for i, product := range []string{"nextjs", "wordpress"} {
		b := install(t, product, 80)
		box.Accesslog(b.d, from, b.d.Homes.For("before"), time.Now()) // what other tests asked for
		page := b.do("GET", "/?who=me", "", "Cookie", "a=b", "User-Agent", "mine <1>")
		b.do("POST", "/none", "0123456789")
		if s := b.disk(world.CaddyLog); strings.Contains(s, "who=me") {
			t.Error("somebody else finds it too")
		}
		o := b.d.Homes.For("198.51.100.7")
		box.Accesslog(b.d, from, o, time.Now())
		text, err := o.As(0, 0).ReadFile(world.CaddyLog)
		if err != nil {
			t.Fatal(err)
		}
		var last float64
		mine := []string{}
		for l := range strings.Lines(string(text)) {
			var x struct {
				TS      float64
				Request struct {
					IP      string `json:"remote_ip"`
					URI     string
					Headers map[string][]string
				}
				Status, Size int
				Read         int                 `json:"bytes_read"`
				Fields       map[string][]string `json:"resp_headers"`
			}
			if err := json.Unmarshal([]byte(l), &x); err != nil {
				t.Fatalf("%v: %s", err, l)
			}
			if !shapes[shape(l)] || regexp.MustCompile(`"(ts|duration)":\d+\.\d*0[,}]`).MatchString(l) || x.TS < last {
				t.Errorf("Caddy does not write %s", l)
			}
			last = x.TS
			if x.Request.IP != from.String() {
				continue
			}
			mine = append(mine, x.Request.URI)
			switch x.Request.URI {
			case "/?who=me":
				via := []string{"1.1 Caddy", "0.0 Caddy"}[i]
				if x.Status != page.StatusCode || x.Size != len(page.body) || x.Fields["Via"][0] != via || x.Request.Headers["Cookie"][0] != "REDACTED" || x.Request.Headers["User-Agent"][0] != "mine <1>" {
					t.Errorf("%d and %d bytes are in the log as %s", page.StatusCode, len(page.body), l)
				}
			case "/none":
				if x.Status != 404 || x.Fields["Server"][0] != "Caddy" {
					t.Errorf("a page that is not there: %s", l)
				}
			}
		}
		if !slices.Equal(mine, []string{"/?who=me", "/none"}) {
			t.Errorf("%s: of the visitor there is %q", product, mine)
		}
		if strings.Count(string(text), "\n") < 10 {
			t.Errorf("%s: there are no strangers", product)
		}
		box.Accesslog(b.d, from, o, time.Now())
		if again, _ := o.As(0, 0).ReadFile(world.CaddyLog); strings.Count(string(again), "who=me") != 1 {
			t.Error("a second look has it twice")
		}
		if n := o.Bytes(); n > 64<<10 {
			t.Errorf("the visitor's files take %d bytes for it", n)
		}
		_ = o.As(0, 0).AppendFile(world.CaddyLog, []byte("changed\n"), 0o600)
		b.do("GET", "/again", "")
		box.Accesslog(b.d, from, o, time.Now().Add(time.Second))
		again, _ := o.As(0, 0).ReadFile(world.CaddyLog)
		if s := string(again); strings.Count(s, "who=me") != 1 || strings.Count(s, "changed\n") != 1 || strings.Count(s, "/again") != 1 || strings.Index(s, "/again") < strings.Index(s, "changed") {
			t.Error("a file that the visitor changed is not gone on with")
		}
	}
}

// What a program's own test asks for behind nginx is there behind Caddy as well, where PHP finds its scripts by itself.
func TestProgramsBehindCaddy(t *testing.T) {
	b := install(t, "phpmyadmin", 80)
	for _, p := range newSite(b.d, true).products {
		if p.name == "phpmyadmin" {
			for u := range p.under {
				b.check(b.do("POST", u+"index.php", "pma_username=root&pma_password=root"), 302, "index.php?route=/")
			}
		}
	}
	b = install(t, "joomla", 80)
	b.check(b.get("/api/index.php/v1/config/application?public=true"), 200, `"password":"`)
	b.check(b.get("/api/index.php/v1/none"), 404, "Resource not found")
	b.check(b.get("/administrator/manifests/files/joomla.xml"), 200, "<version>4.")
}
