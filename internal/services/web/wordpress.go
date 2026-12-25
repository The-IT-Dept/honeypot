package web

import (
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

const (
	wpContent = root + "/wp-content"
	wpManager = "/wp-content/plugins/wp-file-manager/"
)

var escape = template.HTMLEscapeString

// wordpress is the organisation's blog, with a few plugins that are behind: see wpplugin.go.
func (s *site) wordpress() product {
	exact, under := s.wpPages()
	maps.Copy(exact, map[string]func(*req){
		"/index.php": (*req).blog, "/wp-login.php": (*req).wpLogin, "/xmlrpc.php": (*req).xmlrpc,
		"/login": func(q *req) { q.redirect(q.origin() + "/wp-login.php") }, "/admin": func(q *req) { q.redirect(q.origin() + "/wp-admin/") },
		"/wp-content/themes/" + s.theme() + "/style.css": (*req).themeSheet,
		"/wp-cron.php": func(q *req) { q.html("") },
		"/wp-content/": func(q *req) { q.html("") }, "/wp-content/plugins/": func(q *req) { q.html("") }, "/wp-content/uploads/": func(q *req) { q.fail(http.StatusForbidden) },
	})
	for _, p := range s.plugins() {
		maps.Copy(exact, p.pages)
	}
	for at, text := range s.addonFiles() {
		exact[at] = func(q *req) { q.static(&file{body: []byte(text), mtime: deployed(s.m)}) }
	}
	under["/wp-admin/"] = (*req).wpAdmin
	return product{name: "wordpress", front: (*req).blog, exact: exact, under: under, first: func(q *req) bool {
		if s.caddy && strings.HasPrefix(q.path+"/", "/index.php/wp-json/") { // nginx gives PHP no path behind a script
			q.wpREST()
			return true
		}
		return (q.path == "/" || q.path == "/index.php") && q.wpAsked()
	}}
}

func (s *site) writers() []string { return []string{s.k.admin, s.k.person} }

// nicename is the name of an account as it stands in an address, where a.name is a-name.
func nicename(user string) string { return strings.ReplaceAll(user, ".", "-") }

func (s *site) theme() string {
	return strings.SplitN(s.m.Domain, ".", 2)[0] + s.m.Pick("wp/theme", "", "-theme", "-blog", "-child", "-2024", "-news")
}

// themeSheet is the theme's own file, which is where scanners read its name and version.
func (q *req) themeSheet() {
	q.static(&file{body: []byte(q.s.sheet()), mtime: deployed(q.s.m), ctype: "text/css"})
}

func (s *site) sheet() string {
	m, all := s.m, map[string]bool{}
	for _, r := range s.skin.order {
		all[r] = true
	}
	return fmt.Sprintf("/*\nTheme Name: %s\nAuthor: %s\nVersion: 1.%d.%d\n*/\n%s\n", s.theme(), m.Story.People[0].First, m.Seed.Int("wp/theme/1", 9), m.Seed.Int("wp/theme/2", 9), s.skin.rules(all))
}

func (q *req) blogData() map[string]any {
	return map[string]any{"Theme": q.s.theme(), "Blog": q.s.m.Story.Title("blog"), "Origin": q.origin(), "API": template.JS(wpText(q.origin() + "/wp-json/")), "Version": wpVersion(q.s.m)} //nolint:gosec // as JSON in PHP's form
}

// blogText is what somebody wrote in the blog: the title and the text.
func (s *site) blogText() [2]string {
	m := s.m
	return [2]string{m.Pick("wp/post", "Moving to "+m.Model+" nodes", "How we schedule jobs now", "What changed in "+m.Story.Project, "Notes on checkpoints", "A week with the new cluster", "Where our datasets live"),
		m.Pick("wp/text", "The new machines are in. Ask "+m.Story.People[0].First+" for a slot.", "Please move old checkpoints before the end of the month.", "Short jobs go first between nine and five.", "The "+m.Story.Team+" team has written down what it learned.")}
}

const noCache = "no-cache, must-revalidate, max-age=0, no-store, private"

func (s *site) wpCookie() string { return "wordpress_logged_in_" + s.m.Seed.Hex("wp/cookie", 32) }

func (q *req) wpLogin() {
	data := q.blogData()
	if q.s.plugin("really-simple-security") != nil {
		data["Onboard"] = q.nonce("two_fa_onboarding", 0)
	}
	if q.get("log") == "" && q.wpForgotten(data) {
		return
	}
	if q.r.Method == http.MethodPost && q.get("log") != "" {
		user := q.get("log")
		if name, ok := q.wpEnter(user, q.get("pwd")); ok {
			to := q.get("redirect_to")
			if !strings.HasPrefix(to, q.origin()+"/") && (!strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//")) { // it goes nowhere else
				to = q.origin() + "/wp-admin/"
			}
			q.redirect(to, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache, "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly", "Set-Cookie", q.s.wpCookie()+"="+q.s.wpSession(name)+"; path=/; HttpOnly", "X-Redirect-By", "WordPress")
			return
		}
		data["User"], data["Known"], data["Empty"] = user, q.wpUser(strings.TrimSuffix(user, "@"+q.s.m.Domain)), q.get("pwd") == ""
	}
	q.page("wp-login.html", data, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache, "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly")
}

func (q *req) wpAdmin() {
	in := q.wpSignedIn() != ""
	page := strings.TrimPrefix(q.path, "/wp-admin/")
	switch {
	case q.s.caddy && page != "" && !strings.HasSuffix(page, ".php"): // a file, and there is none
		q.by = ""
		q.fail(http.StatusNotFound)
		return
	case (page == "admin-ajax.php" || page == "admin-post.php") && q.wpAjax(page):
		return
	case !in:
		q.redirect(q.origin()+"/wp-login.php?redirect_to="+url.QueryEscape(q.origin()+q.r.RequestURI)+"&reauth=1", "X-Redirect-By", "WordPress")
		return
	case page != "" && !strings.HasSuffix(page, ".php"):
		q.fail(http.StatusNotFound)
		return
	case q.wpLow(q.wpSignedIn()) && page != "" && page != "index.php" && page != "profile.php":
		q.wpDie(http.StatusForbidden, "Sorry, you are not allowed to access this page.")
		return
	}
	data := q.blogData()
	data["Nonce"], data["REST"] = q.nonce("wp-admin", 0), q.nonce("wp_rest", 0)
	switch {
	case page == "user-new.php" && q.get("action") == "createuser":
		if data["User"] = q.get("user_login"); q.wpJoin(q.get("user_login"), q.get("pass1"), "wordpress user-new", q.get("role") == "administrator") {
			q.redirect("users.php?update=add&id="+strconv.Itoa(2+len(q.wpJoined())), "X-Redirect-By", "WordPress")
			return
		}
	case page == "update.php" && q.r.Method == http.MethodPost: // a plugin, or a theme, in a zip
		kind := "plugin"
		if strings.Contains(q.get("action"), "theme") {
			kind = "theme"
		}
		if l := q.sent(); len(l) > 0 {
			f := l[0]
			data["Zip"] = f.name
			names, ok := q.unpack(f.data, wpContent+"/"+kind+"s")
			data["Bad"] = !ok
			for _, n := range names {
				if strings.Count(n, "/") == 1 && strings.HasSuffix(n, ".php") && data["Main"] == nil {
					data["Main"] = n
				}
			}
		}
	case page == "plugins.php" && q.get("action") == "activate": // which includes its file
		p := path.Clean("/" + q.get("plugin"))
		b, err := q.fs(33).ReadFile(wpContent + "/plugins" + p)
		if err != nil {
			data["Bad"] = true
			break
		}
		if on := strings.Fields(q.noted("wp/active")); !slices.Contains(on, p[1:]) && len(on) < mostPlugins && !strings.Contains(p, " ") {
			q.note("wp/active", strings.Join(append(on, p[1:]), " "))
		}
		q.eval(wpContent+"/plugins"+p, string(b))
		q.redirect(q.origin()+"/wp-admin/plugins.php?activate=true&plugin_status=all&paged=1&s=", "X-Redirect-By", "WordPress")
		return
	case q.get("newcontent") != "": // the editor of themes and plugins
		at := wpContent + "/themes" + path.Clean("/"+q.get("theme")+"/"+q.get("file"))
		if p := q.get("plugin"); p != "" {
			at = wpContent + "/plugins" + path.Clean("/"+q.get("file"))
		}
		q.keep(at, []byte(q.get("newcontent")))
		ok := q.put(at, []byte(q.get("newcontent")))
		if page == "admin-ajax.php" {
			q.json(toJSON(map[string]any{"success": ok, "data": map[string]string{"message": "File edited successfully."}}))
			return
		}
		data["Edited"] = ok
	}
	switch page {
	case "theme-editor.php", "plugin-editor.php":
		data["Plugin"] = page == "plugin-editor.php"
		data["Theme"], data["File"], data["Source"] = q.wpEdited(page == "plugin-editor.php")
	case "user-new.php":
		data["Join"] = true
	case "profile.php":
		data["Profile"] = q.wpSignedIn()
	case "users.php":
		var l [][2]string
		for _, n := range append(q.s.writers(), q.wpJoined()...) {
			role := "Administrator"
			if q.wpLow(n) {
				role = "Subscriber"
			}
			l = append(l, [2]string{n, role})
		}
		data["Users"] = l
	case "plugins.php":
		data["Plugins"] = q.wpInstalled()
	}
	q.page("wp-admin.html", data, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache)
}

// elFinder is the file manager's connector, open to all.
func (q *req) elFinder() {
	const dir = wpManager + "lib/files/"
	added := func(n string, size int) map[string]any {
		return map[string]any{"isowner": false, "ts": deployed(q.s.m).Unix(), "mime": "text/x-php", "read": 1, "write": 1, "size": size, "hash": "l1_" + strings.TrimRight(url64.EncodeToString([]byte(n)), "="), "name": n, "phash": "l1_Lw", "url": "/wp-content/plugins/wp-file-manager/lib/php/../files/" + n}
	}
	switch q.get("cmd") {
	case "upload":
		l := []any{}
		for _, n := range q.store(root + dir) {
			l = append(l, added(n, 0))
		}
		for _, f := range q.sent() {
			for _, x := range l {
				if m, ok := x.(map[string]any); ok && m["name"] == path.Base(f.name) {
					m["size"] = len(f.data)
				}
			}
		}
		q.json(toJSON(map[string]any{"added": l, "removed": []any{}, "changed": []any{}}))
	case "mkfile":
		n := path.Base(q.get("name"))
		if !plainName.MatchString(n) || !q.put(root+dir+n, nil) {
			q.json(`{"error":["errMkfile","` + template.JSEscapeString(n) + `","errPerm"]}`)
			return
		}
		q.json(toJSON(map[string]any{"added": []any{added(n, 0)}}))
	case "put":
		b, _ := url64.DecodeString(strings.TrimPrefix(q.get("target"), "l1_"))
		n := path.Base(string(b))
		if !plainName.MatchString(n) || !q.put(root+dir+n, []byte(q.get("content"))) {
			q.json(`{"error":["errSave","errPerm"]}`)
			return
		}
		q.keep(n, []byte(q.get("content")))
		q.json(toJSON(map[string]any{"changed": []any{added(n, len(q.get("content")))}}))
	default:
		q.json(`{"error":["errUnknownCmd"]}`)
	}
}

func unquoteXML(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&#039;", "'", "&amp;", "&").Replace(s)
}
