package web

import (
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// What this package answers and what somebody finds on the machine have to agree, so the machine is told from here: which
// paths go to which program, what lies in the root, and what the front page is.

func init() {
	world.SiteOf = func(m *identity.Machine) *world.Site {
		s := newSite(svc.Deps{Machine: m}, true)
		return &world.Site{Routes: s.routes, Files: s.inRoot, Front: s.frontAs}
	}
}

func appPort(m *identity.Machine) string { return strconv.Itoa(int(world.AppPort(m))) }

// on are the products on a port.
func (s *site) on(port uint16) []*product {
	l := make([]*product, 0, 8)
	for i := range s.products {
		if p := &s.products[i]; s.has(p, port) {
			l = append(l, p)
		}
	}
	return l
}

// seen are the paths that a product answers before they are looked up.
func (p *product) seen() []string {
	switch p.name {
	case "phpunit":
		return []string{unitPath}
	case "phpcgi":
		return cgiPaths
	case "thinkphp":
		return []string{"/", "/index.php", "/public/index.php"}
	case "fortigate":
		return []string{"/api/v2/cmdb/system/admin*"}
	case "vite":
		return []string{"/@fs/*"}
	case "spring":
		return []string{"/actuator/*", "/functionRouter"}
	}
	return nil
}

// ofRoot reports whether a path is that of files, which Caddy serves by itself.
func (s *site) ofRoot(p string) bool {
	return strings.HasPrefix(p, s.own.Files+"/") || strings.HasPrefix(p, "/wp-content/")
}

// anywhere reports whether a product is on some port of the web server's.
func (s *site) anywhere(p *product) bool {
	return slices.ContainsFunc([]uint16{80, 443, 8080, 8443, 8081}, func(port uint16) bool { return s.has(p, port) && world.RunsOn(s.m, p.name, port) == world.PHP })
}

// frontOf is the product that has the front page of a port, if any has.
func frontOf(l []*product) *product {
	for _, p := range l {
		if p.front != nil {
			return p
		}
	}
	return nil
}

// welcomes reports whether the front page of a port is no program's but the page that came with Caddy.
func (s *site) welcomes(port uint16) bool {
	p := frontOf(s.on(port))
	return p != nil && p.name == "portal" && !s.appFront(port) && world.WebFront(s.m) == http.StatusOK
}

// appFront reports whether the site's own program has a page at the bare address.
func (s *site) appFront(port uint16) bool {
	st := s.m.Story
	return st.AllBait() || s.only != "" || st.HasOn("nextjs", port) || st.HasOn("vite", port)
}

// routes are what Caddy hands on, in the order of the programs.
func (s *site) routes(port uint16) []world.Route {
	type key struct{ program, script string }
	paths, order := map[key][]string{}, []key{}
	for _, p := range s.on(port) {
		program := world.RunsOn(s.m, p.name, port)
		k := key{program, ""}
		if program == world.PHP {
			k.script = "/public/index.php"
			if s.m.Story.HasOn("thinkphp", port) || slices.ContainsFunc(s.m.Story.Products(port), story.OwnsSite) {
				k.script = "/index.php"
			}
		}
		if _, ok := paths[k]; !ok {
			paths[k], order = nil, append(order, k)
		}
		l := append(sorted(p.exact), p.seen()...)
		for u := range p.under {
			l = append(l, u+"*")
		}
		if p == frontOf(s.on(port)) && (p.name != "portal" || s.appFront(port) || world.WebFront(s.m) == http.StatusFound) {
			l = append(l, "/")
		}
		if p.name == "nextjs" {
			l = append(l, "/_next/*")
		}
		slices.Sort(l)
		for _, x := range slices.Compact(l) {
			dir := strings.TrimSuffix(x, "*")
			switch {
			case program == world.PHP && (strings.HasSuffix(x, ".php") || s.script(p, dir+"index.php")): // PHP finds those by itself
			case s.ofRoot(x), slices.Contains(paths[k], x), slices.ContainsFunc(paths[k], func(o string) bool { return strings.HasSuffix(o, "/*") && strings.HasPrefix(x, o[:len(o)-1]) }):
			default:
				if bare := strings.TrimSuffix(dir, "/"); bare != "" && bare != dir && !slices.Contains(paths[k], bare) {
					paths[k] = append(paths[k], bare) // which the program sends on
				}
				paths[k] = append(paths[k], x)
			}
		}
	}
	var not []string
	for i := range s.products {
		if p := &s.products[i]; s.anywhere(p) && (!s.has(p, port) || world.RunsOn(s.m, p.name, port) != world.PHP) {
			if p.name == "wordpress" {
				not = append(not, "/wp-*")
			}
			for f := range s.scripts(p) {
				if strings.HasPrefix(f, "/wp-") || slices.ContainsFunc(s.on(port), func(x *product) bool {
					return x.exact[f] != nil || x.under[path.Dir(f)+"/"] != nil || slices.Contains(x.seen(), f) || world.RunsOn(s.m, x.name, port) == world.PHP && s.script(x, f)
				}) {
					continue
				}
				switch dir, ok := strings.CutSuffix(f, "/index.php"); {
				case !ok, dir == "" && s.welcomes(port), dir == "" && frontOf(s.on(port)) != nil && slices.ContainsFunc(order, func(k key) bool { return slices.Contains(paths[k], "/") }):
					not = append(not, f+"*")
				case dir == "":
					not = append(not, "/", f+"*")
				default:
					not = append(not, dir, dir+"/", f+"*")
				}
			}
		}
	}
	out := make([]world.Route, 0, len(order)+2)
	if len(not) > 0 {
		slices.Sort(not)
		out = append(out, world.Route{Program: world.Elsewhere, Paths: slices.Compact(not)})
	}
	if placeOf(port) == main { // where a program has the directory of one, the file is there all the same
		var l []string
		for f, x := range s.files {
			if x.place&main != 0 && x.product == "" && slices.ContainsFunc(order, func(k key) bool {
				return slices.ContainsFunc(paths[k], func(o string) bool { return strings.HasSuffix(o, "/*") && strings.HasPrefix(f, o[:len(o)-1]) })
			}) {
				l = append(l, f)
			}
		}
		slices.Sort(l)
		out = append(out, world.Route{Program: world.Files, Paths: l})
	} else {
		r := world.Route{Program: world.Files, Paths: []string{s.own.Files + "/*"}}
		if s.m.Story.HasOn("wordpress", port) {
			r.Paths = append(r.Paths, "/wp-content/*")
		}
		out = append(out, r)
	}
	for _, k := range order {
		out = append(out, world.Route{Program: k.program, Script: k.script, Paths: paths[k]})
	}
	return out
}

// script reports whether a product of PHP's has a script at p.
func (s *site) script(x *product, p string) bool { _, ok := s.scripts(x)[p]; return ok }

// scripts are the files of a product that is written in PHP. Those of the real ones that are short are as they are; of
// the others there is as much as says what they are.
func (s *site) scripts(p *product) map[string]string {
	if l, ok := s.known.Load(p.name); ok {
		return l.(map[string]string)
	}
	l := s.write(p)
	if s.products != nil { // the site is complete
		s.known.Store(p.name, l)
	}
	return l
}

func (s *site) write(p *product) map[string]string {
	l := map[string]string{}
	const load = "<?php\nrequire_once __DIR__ . '/"
	for _, x := range append(sorted(p.exact), p.seen()...) {
		if strings.HasSuffix(x, ".php") {
			l[x] = load + strings.Repeat("../", strings.Count(x, "/")-1) + "vendor/autoload.php';\n"
		}
	}
	switch p.name {
	case "wordpress":
		for x := range l {
			l[x] = "<?php\n/** Loads the WordPress environment. */\nrequire_once __DIR__ . '/" + strings.Repeat("../", strings.Count(x, "/")-1) + "wp-load.php';\n"
		}
		l["/index.php"] = "<?php\n/**\n * Front to the WordPress application. This file doesn't do anything, but loads\n * wp-blog-header.php which does and tells WordPress to load the theme.\n *\n * @package WordPress\n */\n\n/**\n * Tells WordPress to load the WordPress theme and output it.\n *\n * @var bool\n */\ndefine( 'WP_USE_THEMES', true );\n\n/** Loads the WordPress Environment and Template */\nrequire __DIR__ . '/wp-blog-header.php';\n"
		l["/wp-admin/index.php"] = "<?php\n/** Load WordPress Bootstrap */\nrequire_once __DIR__ . '/admin.php';\n"
		l["/wp-content/themes/"+s.theme()+"/index.php"] = "<?php get_header(); ?>\n<?php while ( have_posts() ) : the_post(); the_content(); endwhile; ?>\n<?php get_footer(); ?>\n"
		l["/wp-includes/version.php"] = "<?php\n/**\n * WordPress Version\n *\n * @package WordPress\n */\n$wp_version = '" + wpVersion(s.m) + "';\n"
		l["/wp-config.php"] = s.k.wpConfig(s.m)
		if v := s.addons(); v != "" {
			l[wpAddons+"essential_adons_elementor.php"] = "<?php\n/**\n * Plugin Name: Essential Addons for Elementor\n * Plugin URI: https://essential-addons.com/\n * Author: WPDeveloper\n * Version: " + v + "\n * Text Domain: essential-addons-for-elementor-lite\n */\n\nif (!defined('ABSPATH')) {\n    exit;\n}\n"
			l[wpElementor+"elementor.php"] = "<?php\n/**\n * Plugin Name: Elementor\n * Plugin URI: https://elementor.com/\n * Version: " + elementorVer + "\n * Text Domain: elementor\n */\n\nif ( ! defined( 'ABSPATH' ) ) {\n\texit;\n}\n"
		}
		for _, p := range s.plugins() {
			l["/wp-content/"+p.main] = p.header()
		}
		for _, d := range []string{"/wp-content/index.php", "/wp-content/plugins/index.php", "/wp-content/themes/index.php"} {
			l[d] = "<?php\n// Silence is golden.\n"
		}
	case "portal", "laravel":
		l["/public/index.php"] = s.repo().work["public/index.php"]
	case "php":
		for x := range l {
			l[x] = "<?php phpinfo();\n"
		}
		for x := range p.exact { // one without a file of its own is a route of the site's
			if !strings.HasSuffix(x, ".php") {
				l["/public/index.php"] = s.repo().work["public/index.php"]
			}
		}
	case "drupal":
		l["/index.php"] = "<?php\n\n/**\n * @file\n * The PHP page that serves all page requests on a Drupal installation.\n */\n\ndefine('DRUPAL_ROOT', getcwd());\n\nrequire_once DRUPAL_ROOT . '/includes/bootstrap.inc';\ndrupal_bootstrap(DRUPAL_BOOTSTRAP_FULL);\nmenu_execute_active_handler();\n"
		l["/sites/default/settings.php"] = s.k.settings()
	case "joomla":
		l["/index.php"] = "<?php\n/**\n * @package    Joomla.Site\n */\n\ndefine('_JEXEC', 1);\n\nrequire_once __DIR__ . '/includes/app.php';\n"
		l["/administrator/index.php"] = "<?php\n/**\n * @package    Joomla.Administrator\n */\n\ndefine('_JEXEC', 1);\n\nrequire_once __DIR__ . '/includes/app.php';\n"
		l["/configuration.php"] = s.configuration()
	case "craft":
		l["/index.php"] = "<?php\n/**\n * Craft web bootstrap file\n */\n\nrequire dirname(__DIR__) . '/bootstrap.php';\n\n/** @var craft\\web\\Application $app */\n$app = require CRAFT_VENDOR_PATH . '/craftcms/cms/bootstrap/web.php';\n$app->run();\n"
	case "phpunit":
		l[unitPath] = "<?php\n/*\n * This file is part of PHPUnit.\n *\n * (c) Sebastian Bergmann <sebastian@phpunit.de>\n *\n * For the full copyright and license information, please view the LICENSE\n * file that was distributed with this source code.\n */\n\neval('?>' . \\file_get_contents('php://input'));\n"
	case "thinkphp":
		l["/index.php"] = "<?php\n// [ 应用入口文件 ]\n\n// 定义应用目录\ndefine('APP_PATH', __DIR__ . '/application/');\n// 加载框架引导文件\nrequire __DIR__ . '/thinkphp/start.php';\n"
		l["/public/index.php"] = strings.ReplaceAll(l["/index.php"], "'/", "'/../")
	case "phpmyadmin":
		for d := range p.under {
			l[d+"index.php"] = "<?php\n\ndeclare(strict_types=1);\n\nuse PhpMyAdmin\\Common;\n\nif (! defined('ROOT_PATH')) {\n    define('ROOT_PATH', __DIR__ . DIRECTORY_SEPARATOR);\n}\n\nrequire_once ROOT_PATH . 'libraries/constants.php';\nrequire_once AUTOLOAD_FILE;\n\nCommon::run();\n"
		}
	}
	return l
}

// inRoot is what lies in the site's root, or in that of the other ports.
func (s *site) inRoot(second bool) map[string]world.SiteFile {
	at, out, port, where, ports := deployed(s.m), map[string]world.SiteFile{}, uint16(80), main, []uint16{80}
	if second {
		where, ports = other, []uint16{8080, 8443, 8081}
		for p := range uint16(3) { // whichever of the places it has: only its files differ
			if s.welcomes(8080 + p) {
				out["/index.html"] = world.SiteFile{Body: []byte(world.CaddyWelcome), At: s.m.Installed}
			}
		}
	}
	for p, f := range s.files {
		if f.place&where != 0 && (f.product == "" || slices.ContainsFunc(ports, func(p uint16) bool { return s.m.Story.HasOn(f.product, p) })) {
			out[p] = world.SiteFile{Body: f.body, At: f.mtime}
		}
	}
	if second {
		return out
	}
	for _, d := range append([]string{s.uploads()}, s.k.dirs...) {
		out[strings.TrimPrefix(d, root)+"/"] = world.SiteFile{At: at}
	}
	if s.welcomes(port) {
		out["/index.html"] = world.SiteFile{Body: []byte(world.CaddyWelcome), At: s.m.Installed}
	}
	node := false
	for i := range s.products { // the programs of all ports are here
		p := &s.products[i]
		for _, port := range []uint16{port, 8080, 8443, 8081} {
			if !s.has(p, port) {
				continue
			}
			r := world.RunsOn(s.m, p.name, port)
			node = node || r == world.Node
			if r != world.PHP {
				continue
			}
			for f, b := range s.scripts(p) {
				if _, ok := out[f]; !ok {
					out[f] = world.SiteFile{Body: []byte(b), At: at}
				}
			}
		}
		if p.name == "wordpress" && s.k.wordpress {
			dir := "/wp-content/themes/" + s.theme()
			out[dir+"/style.css"] = world.SiteFile{Body: []byte(s.sheet()), At: at}
			for f, text := range s.addonFiles() {
				out[f] = world.SiteFile{Body: []byte(text), At: at}
			}
		}
	}
	if node {
		name := path.Base(s.m.Story.Slug)
		out["/server.js"] = world.SiteFile{Body: []byte("const path = require('path')\n\nprocess.env.NODE_ENV = 'production'\nprocess.chdir(__dirname)\n\nconst port = parseInt(process.env.PORT, 10) || " + appPort(s.m) + "\nconst host = process.env.HOSTNAME || '127.0.0.1'\n\nrequire('./.output')({ dir: path.join(__dirname), host, port })\n"), At: at}
		if s.m.Story.Has("nextjs") {
			for i, p := range s.chunks() {
				out[strings.Replace(p, "/_next/", "/.next/", 1)] = world.SiteFile{Body: s.chunk(i), At: at}
			}
			out["/server.js"] = world.SiteFile{Body: []byte("const path = require('path')\n\nconst dir = path.join(__dirname)\n\nprocess.env.NODE_ENV = 'production'\nprocess.chdir(__dirname)\n\nconst currentPort = parseInt(process.env.PORT, 10) || " + appPort(s.m) + "\nconst hostname = process.env.HOSTNAME || '127.0.0.1'\n\nrequire('next')\nconst { startServer } = require('next/dist/server/lib/start-server')\n\nstartServer({ dir, isDev: false, hostname, port: currentPort, allowRetry: false }).catch((err) => {\n  console.error(err);\n  process.exit(1);\n});\n"), At: at}
			out["/package.json"] = world.SiteFile{Body: []byte("{\n  \"name\": \"" + name + "\",\n  \"private\": true,\n  \"scripts\": {\n    \"build\": \"next build\",\n    \"start\": \"node server.js\"\n  },\n  \"dependencies\": {\n    \"next\": \"" + world.NextVersion(s.m) + "\"\n  }\n}\n"), At: at}
		} else if s.m.Story.Has("vite") {
			out["/node_modules/.bin/vite"] = world.SiteFile{Body: []byte("#!/usr/bin/env node\nimport('../vite/dist/node/cli.js')\n"), At: at}
			delete(out, "/server.js")
		}
	}
	return out
}

// frontAs is the answer of the bare address on a port, to somebody who has not signed in.
func (s *site) frontAs(port uint16) world.Answer {
	r, err := http.NewRequest(http.MethodGet, "/", nil) //nolint:noctx // it goes nowhere
	if err != nil {
		return world.Answer{Status: http.StatusNotFound}
	}
	if r.Host = s.m.FQDN(); s.m.PublicIP.IsValid() {
		r.Host = s.m.PublicIP.String()
	}
	q := &req{s: s, w: httpx.Dry([][2]string{{"Server", "Caddy"}, {"Date", ""}}, r), r: r, port: port, path: "/"}
	if p := frontOf(s.on(port)); p != nil {
		q.by = world.RunsOn(s.m, p.name, port)
		p.front(q)
	} else {
		q.fail(http.StatusNotFound)
	}
	return answered(q.w)
}

func answered(w *httpx.Response) world.Answer {
	code, size, fields := w.Told()
	a := world.Answer{Status: code, Size: size}
	own := slices.ContainsFunc(fields, func(f [2]string) bool { return f[0] == "Server" })
	for _, f := range fields {
		if f[0] != "Connection" && f[0] != "Transfer-Encoding" && (f[0] != "Date" || !own) { // Caddy's own date comes after its log
			a.Fields = append(a.Fields, f)
		}
	}
	return a
}

// unread reports whether Caddy answers a request without a look at its body: it does where no program is asked.
func (s *site) unread(r *http.Request) bool {
	p, ok := httpx.CleanPath(r.URL.Path)
	if !ok {
		return true
	}
	if strings.HasSuffix(p, ".php") || r.Header.Get("Next-Action") != "" {
		return false
	}
	port := httpx.Conn(r).Sess.DstPort
	for _, x := range s.on(port) {
		if x.exact[p] != nil || slices.ContainsFunc(x.seen(), func(o string) bool {
			dir, more := strings.CutSuffix(o, "*")
			return p == o || more && strings.HasPrefix(p, dir)
		}) || p == "/" && x.front != nil {
			return false
		}
		for u := range x.under {
			if strings.HasPrefix(p, u) {
				return false
			}
		}
	}
	return true
}

// logged puts what Caddy answered in the log that this source finds on the machine.
func (s *site) logged(w *httpx.Response, r *http.Request, took time.Duration) {
	c := httpx.Conn(r)
	if c == nil || s.d.Homes == nil {
		return
	}
	q := world.Request{At: time.Now(), From: c.Sess.Src, Port: c.Sess.DstPort, Proto: httpx.Proto(r), Method: r.Method, Host: r.Host, URI: r.RequestURI, Took: took, Answer: answered(w)}
	if t := r.TLS; t != nil {
		q.TLS = &world.Handshake{Resumed: t.DidResume, Version: t.Version, Cipher: t.CipherSuite, Proto: t.NegotiatedProtocol, Name: t.ServerName}
	}
	for _, k := range sorted(r.Header) {
		for _, v := range r.Header[k] {
			q.Header = append(q.Header, [2]string{k, v})
		}
	}
	if !s.unread(r) {
		q.Read, _ = httpx.Sample(r)
	}
	box.Asked(q.From.Addr(), q.Line())
}
