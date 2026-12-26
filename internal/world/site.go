package world

import (
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Behind Caddy there are other programs, and the site is what they and the files in its root make together. Which they
// are follows from the products that the install's story has on each port, so that the Caddyfile, ps, ss, the unit files
// and the answers on the network are one account of the same machine.

// Root is what the site on 80 and 443 has for a root, and SecondRoot what lies on the other ports of the web server.
const Root = "/var/www/html"

func SecondRoot(m *identity.Machine) string {
	return "/var/www/" + m.Pick("web/second", "staging", "dev", "next", "old", "preview", "beta", "test", "v2")
}

// The programs that answer for a web product: one of these, or the product itself if it runs on Java.
const (
	PHP  = "php"
	Node = "node"
	Away = "away" // another machine of the network
	Geth = "geth" // the node on this one

	Files     = "files"     // Caddy itself, from Root, on a port that has another
	Elsewhere = "elsewhere" // nobody here: what lies in Root for the site of another port
)

const fpmSocket = "/run/php/php8.3-fpm.sock"

// javaPorts are where the programs in Java listen, behind the web server. No service here answers on any of them.
var javaPorts = map[string]uint16{"spring": 8084, "nacos": 8848, "druid": 8089, "solr": 8983, "geoserver": 8085, "tomcat": 8086, "weblogic": 7001, "jenkins": 8087, "skywalking": 12800, "ofbiz": 8091, "teamcity": 8111, "metabase": 8092, "struts": 8093}

// fronted are the products that have the front page of a port to themselves; elsewhere there is the site's own.
var fronted = strings.Fields("wordpress drupal joomla craft thinkphp fortigate f5 owa tomcat teamcity metabase struts hnap netgear tbk vacron jaws dlink-nas luci boa gpon")

// HasPortal reports whether the web server on port has the site's own pages.
func HasPortal(m *identity.Machine, port uint16) bool {
	st := m.Story
	switch {
	case st.AllBait():
		return true
	case port == 80 || port == 443:
		return !slices.ContainsFunc(st.Products(port), story.OwnsSite)
	}
	return !slices.ContainsFunc(fronted, func(p string) bool { return st.HasOn(p, port) })
}

// RunsOn is the program that answers for a product on a port. The site's own pages are written in what else is there.
func RunsOn(m *identity.Machine, product string, port uint16) string {
	switch product {
	case "wordpress", "phpmyadmin", "laravel", "thinkphp", "phpunit", "phpcgi", "php", "drupal", "joomla", "craft":
		return PHP
	case "nextjs", "vite", "graphql":
		return Node
	case "portal":
		if st := m.Story; !st.HasOn("nextjs", port) && !st.HasOn("vite", port) && slices.ContainsFunc(st.Products(port), func(p string) bool { return RunsOn(m, p, port) == PHP }) {
			return PHP
		}
		return Node
	}
	if javaPorts[product] != 0 {
		return product
	}
	if product == Geth && serving(m, nil).has(Geth) {
		return Geth
	}
	return Away
}

// Upstream is where Caddy finds a program of RunsOn's, except for PHP.
func Upstream(m *identity.Machine, program string) string {
	switch program {
	case Node:
		return "127.0.0.1:" + strconv.Itoa(int(AppPort(m)))
	case Geth:
		return "127.0.0.1:8545"
	case Away:
		return "http://" + Peers(m)[1+m.Seed.Int("web/away", 4)].IP.String()
	}
	return "127.0.0.1:" + strconv.Itoa(int(javaPorts[program]))
}

// AppPort is where the site's program listens. No service here answers on any of these.
func AppPort(m *identity.Machine) uint16 {
	l := []uint16{3002, 3010, 3100, 3200, 3333, 4010, 4100, 4200, 5050, 5100, 7070, 8010, 8090, 9010, 9080}
	return l[m.Seed.Int("web/app/port", len(l))]
}

// webPorts are those that the web server has, in order.
func (p Ports) webPorts() (l []uint16) {
	for x, name := range p.TCP { // a few of many, and each line of the log asks
		if name == "http" || name == "https" {
			l = append(l, x)
		}
	}
	slices.Sort(l)
	return l
}

// backends are the programs behind Caddy, which listen only on the machine itself, and the port of each. PHP has a
// socket in place of one.
func backends(m *identity.Machine, ports Ports) (l []daemon, local []uint16) {
	runs := []string{PHP} // what is dropped into the root runs on any port
	next, vite := false, false
	for _, p := range ports.webPorts() {
		of := m.Story.Products(p)
		if HasPortal(m, p) {
			of = append(of, "portal")
		}
		next, vite = next || slices.Contains(of, "nextjs"), vite || slices.Contains(of, "vite")
		for _, x := range of {
			if r := RunsOn(m, x, p); r != Away && !slices.Contains(runs, r) {
				runs = append(runs, r)
			}
		}
	}
	slices.Sort(runs)
	for _, r := range runs {
		switch r {
		case PHP:
			l, local = append(l, phpFPM), append(local, 0)
		case Node:
			port := AppPort(m)
			d := daemon{user: "www-data", unit: m.Pick("web/app/unit", "portal", "web", "site", "frontend", m.Story.Slug, m.Story.Slug+"-web"), desc: m.Story.Title("portal"),
				pkgs: []Package{nodeJS()}, args: "/usr/bin/node " + Root + "/server.js", own: true}
			switch {
			case next: // which gives itself another name
				d.exec, d.args = d.args, "next-server (v"+NextVersion(m)+")"
			case vite:
				d.args = "/usr/bin/node " + Root + "/node_modules/.bin/vite --host 127.0.0.1 --port " + strconv.Itoa(int(port))
			}
			l, local = append(l, d), append(local, port)
		default:
			jar := "/opt/" + r + "/" + r + ".jar"
			l = append(l, daemon{user: "www-data", unit: r, desc: strings.ToUpper(r[:1]) + r[1:], pkgs: []Package{java}, own: true,
				args:  "/usr/bin/java -Xmx" + strconv.Itoa(1+m.Seed.Int("web/heap/"+r, 4)) + "g -jar " + jar + " --server.address=127.0.0.1 --server.port=" + strconv.Itoa(int(javaPorts[r])),
				files: "-- " + jar + " " + strconv.Itoa(38_000_000+m.Seed.Int("web/jar/"+r, 90_000_000)) + " --\n"})
			local = append(local, javaPorts[r])
		}
	}
	return l, local
}

// NextVersion is a release of Next.js whose server functions run what they are sent.
func NextVersion(m *identity.Machine) string {
	return m.Pick("web/next", "15.0.4", "15.1.6", "15.1.8", "15.2.4", "15.3.2", "15.3.5", "15.4.4", "15.4.7", "15.5.3", "15.5.6")
}

var phpFPM = daemon{user: "root", args: "php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)", unit: "php8.3-fpm", desc: "The PHP 8.3 FastCGI Process Manager",
	exec: "/usr/sbin/php-fpm8.3 --nodaemonize --fpm-config /etc/php/8.3/fpm/php-fpm.conf",
	pkgs: []Package{{"php8.3-fpm", phpPackage, "amd64", "server-side, HTML-embedded scripting language (FPM-CGI binary)"}, {"php8.3-common", phpPackage, "amd64", "documentation, examples and common module for PHP"}, {"php8.3-mysql", phpPackage, "amd64", "MySQL module for PHP"}, {"php8.3-opcache", phpPackage, "amd64", "Zend OpCache module for PHP"}},
	files: `-- /etc/php/8.3/fpm/php-fpm.conf --
[global]
pid = /run/php/php8.3-fpm.pid
error_log = /var/log/php8.3-fpm.log
include=/etc/php/8.3/fpm/pool.d/*.conf
-- /etc/php/8.3/fpm/pool.d/www.conf --
[www]
user = www-data
group = www-data
listen = ` + fpmSocket + `
listen.owner = www-data
listen.group = caddy
pm = dynamic
pm.max_children = 5
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 3
`}

const phpPackage = "8.3.6-0ubuntu0.24.04.5"

// Site is what the package that answers for the site tells of it, since nobody else knows its paths and its files.
type Site struct {
	// Routes are the paths that Caddy hands on, for a port.
	Routes func(port uint16) []Route
	// Files are what lies in Root, or with second in SecondRoot, by path. One that ends in a slash is a directory.
	Files func(second bool) map[string]SiteFile
	// Front is how the bare address of a port answers.
	Front func(port uint16) Answer
}

// Route is some paths, as a matcher of Caddy's has them, and who answers there. For PHP it is the script that does; those
// with a script of their own need none.
type Route struct {
	Program, Script string
	Paths           []string
}

// SiteFile is a file of the site's.
type SiteFile struct {
	Body []byte
	At   time.Time
}

// Answer is what Caddy's log tells of an answer.
type Answer struct {
	Status, Size int
	Fields       [][2]string
}

// SiteOf is set by the package that answers for the site.
var SiteOf func(m *identity.Machine) *Site

type sited struct {
	m *identity.Machine
	s *Site
}

var lastSite atomic.Pointer[sited] // it takes a while to make, and a process has one machine

func siteOf(m *identity.Machine) *Site {
	if x := lastSite.Load(); x != nil && x.m == m {
		return x.s
	}
	s := &Site{Routes: func(uint16) []Route { return nil }, Files: func(bool) map[string]SiteFile { return nil }, Front: func(uint16) Answer {
		return Answer{Status: http.StatusNotFound, Fields: [][2]string{{"Server", "Caddy"}}}
	}}
	if SiteOf != nil {
		s = SiteOf(m)
	}
	lastSite.Store(&sited{m, s})
	return s
}

// caddyfile is the configuration of a Caddy that answers as the one on the network does.
func caddyfile(m *identity.Machine) string {
	ports, s := serving(m, nil), siteOf(m)
	var b strings.Builder
	b.WriteString("{\n\tadmin off\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\n(common) {\n\troot * " + Root + "\n\tlog {\n\t\toutput file " + CaddyLog + "\n\t}\n}\n")
	// A name that is not this machine's is for the proxy that knows all of them. What that has nothing for is the site.
	b.WriteString("\n(names) {\n\t@named {\n\t\theader_regexp Host \\.[A-Za-z-]+(:\\d+)?$\n\t\tnot host " + m.FQDN() + " " + m.Domain + "\n\t}\n\thandle @named {\n\t\treverse_proxy " + Upstream(m, Away) + " {\n\t\t\t@unknown status 421\n\t\t\thandle_response @unknown {\n\t\t\t\timport {args[0]}\n\t\t\t}\n\t\t}\n\t}\n}\n")
	bodies := map[string]string{} // the first port with it, for those that are the same
	for _, p := range ports.webPorts() {
		body := siteBlock(m, s.Routes(p), p == 80 || p == 443)
		name, ok := bodies[body]
		if !ok {
			name = pick(p == 80 || p == 443, "site", "site-"+strconv.Itoa(int(p)))
			bodies[body] = name
			b.WriteString("\n(" + name + ") {\n" + body + "}\n")
		}
		fmt.Fprintf(&b, "\n:%d {\n%s\timport common\n\timport names %s\n\thandle {\n\t\timport %[3]s\n\t}\n}\n", p, pick(ports.TCP[p] == "https", "\ttls "+siteCert(m)+" "+siteKey(m)+"\n", ""), name)
	}
	return b.String()
}

func siteBlock(m *identity.Machine, routes []Route, first bool) string {
	var match, do strings.Builder
	pretty := 0
	for _, r := range routes {
		if len(r.Paths) == 0 {
			continue
		}
		name := "@" + pick(r.Program == Node, "app", r.Program)
		if r.Program == PHP {
			pretty++
			name = pick(pretty == 1, "@pretty", "@pretty"+strconv.Itoa(pretty))
		}
		switch paths := strings.Join(r.Paths, " "); {
		case r.Program == Files: // for a script or a directory it goes on to PHP
			match.WriteString("\t" + name + " {\n\t\tpath " + paths + "\n\t\tnot path *.php\n\t\tfile\n\t}\n")
		case r.Program == PHP && first:
			match.WriteString("\t" + name + " {\n\t\tpath " + paths + "\n\t\tnot file\n\t}\n")
		default:
			match.WriteString("\t" + name + " path " + paths + "\n")
		}
		switch r.Program {
		case PHP:
			do.WriteString("\trewrite " + name + " " + r.Script + "\n")
		case Files:
			do.WriteString("\thandle " + name + " {\n\t\tfile_server\n\t}\n")
		case Elsewhere:
			do.WriteString("\terror " + name + " 404\n")
		default:
			do.WriteString("\treverse_proxy " + name + " " + Upstream(m, r.Program) + "\n")
		}
	}
	const php = "\tphp_fastcgi unix/" + fpmSocket + " {\n\t\ttry_files {path} {path}/index.html {path}/index.php =404\n\t}\n"
	if first {
		return match.String() + do.String() + php + "\tfile_server\n"
	}
	// The scripts are the same on every port and the files are not, and php_fastcgi would look for both in the one root.
	at := SecondRoot(m)
	return match.String() + "\t@here file {\n\t\troot " + at + "\n\t\ttry_files {path} {path}/index.html\n\t}\n" + do.String() +
		"\thandle @here {\n\t\troot * " + at + "\n\t\tfile_server\n\t}\n" + php + "\tfile_server {\n\t\troot " + at + "\n\t}\n"
}

// siteFiles puts the site's files on the disk, and the socket of its PHP.
func (b *builder) siteFiles(caddyGID int) {
	t, m, s := b.t, b.m, siteOf(b.m)
	roots := map[string]bool{Root: false}
	if slices.ContainsFunc(serving(m, nil).webPorts(), func(p uint16) bool { return p != 80 && p != 443 }) {
		roots[SecondRoot(m)] = true
	}
	for root, second := range roots {
		files := s.Files(second)
		last := m.Installed
		for _, p := range slices.Sorted(maps.Keys(files)) {
			f := files[p]
			if f.At.After(last) {
				last = f.At
			}
			for i, c := range p[1:] { // from the top, or the tree makes them root's
				if d := root + p[:i+1]; c == '/' && !t.Has(d) {
					t.Add(d, &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 33, GID: 33, MTime: f.At})
				}
			}
			n := &vfs.Node{Mode: 0o644, UID: 33, GID: 33, MTime: f.At, Data: f.Body}
			if strings.HasSuffix(p, "/") {
				n.Mode, n.Data = fs.ModeDir|0o755, nil
			}
			if !t.Has(root+p) || n.Mode.IsRegular() {
				t.Add(path.Clean(root+p), n)
			}
		}
		t.Add(root, &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 33, GID: 33, MTime: last})
	}
	if pid := b.pidOf(phpFPM.unit); pid != 0 {
		t.Add("/run/php", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 33, GID: 33, MTime: m.Boot})
		t.Add(fpmSocket, &vfs.Node{Mode: fs.ModeSocket | 0o660, UID: 33, GID: caddyGID, MTime: m.Boot})
		t.File("/run/php/php8.3-fpm.pid", 0o644, m.Boot, strconv.Itoa(pid))
	}
}
