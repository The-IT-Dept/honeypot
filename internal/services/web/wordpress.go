package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
)

const (
	wpContent = root + "/wp-content"
	wpManager = "/wp-content/plugins/wp-file-manager/"
	wpVersion = "6.8.3" // as its pages have it

	managerReadme = "=== File Manager ===\nContributors: mndpsingh287\nTags: wp-file-manager, elfinder, file manager, ftp\nRequires at least: 4.0\nTested up to: 5.5\nStable tag: 6.0\n"
)

var escape = template.HTMLEscapeString

// wordpress is the organisation's blog, with a plugin that lets anybody upload (CVE-2020-25213).
func (s *site) wordpress() product {
	return product{name: "wordpress", front: (*req).blog, exact: map[string]func(*req){
		"/index.php": (*req).blog, "/wp-login.php": (*req).wpLogin, "/xmlrpc.php": (*req).xmlrpc, "/wp-json/": (*req).wpJSON, "/wp-json/wp/v2/users": (*req).wpUsers, "/wp-json/wp/v2/users/": (*req).wpUsers,
		"/login": func(q *req) { q.redirect(q.origin() + "/wp-login.php") }, "/admin": func(q *req) { q.redirect(q.origin() + "/wp-admin/") },
		"/wp-content/themes/" + s.theme() + "/style.css": (*req).themeSheet,
		"/wp-cron.php": func(q *req) { q.html("") },
		"/wp-content/": func(q *req) { q.html("") }, "/wp-content/plugins/": func(q *req) { q.html("") }, "/wp-content/uploads/": func(q *req) { q.fail(http.StatusForbidden) },
		wpManager + "readme.txt": func(q *req) {
			q.static(&file{body: []byte(managerReadme), mtime: deployed(s.m)})
		},
		wpManager + "lib/php/connector.minimal.php": (*req).elFinder,
	}, under: map[string]func(*req){"/wp-admin/": (*req).wpAdmin}, first: func(q *req) bool {
		if q.path != "/" || httpx.Query(q.r).Get("author") == "" {
			return false
		}
		if i := strings.Index("123", httpx.Query(q.r).Get("author")); i >= 0 && i < 2 {
			q.send(http.StatusMovedPermanently, "text/html; charset=UTF-8", nil, "Location", q.origin()+"/author/"+q.s.writers()[i]+"/", "X-Redirect-By", "WordPress")
			return true
		}
		return false
	}}
}

func (s *site) writers() []string { return []string{s.k.admin, s.k.person} }

// blog is the front page, in a theme that the organisation had made: the tags are WordPress's, the rest is not.
func (q *req) blog() {
	m, k, d := q.s.m, q.s.skin, q.blogData()
	blog, origin := m.Story.Title("blog"), q.origin()
	link := func(at ...string) el { return e("link").with(at...) }
	head := []el{e("meta").with("name", "robots", "content", "max-image-preview:large"), link("rel", "alternate", "type", "application/rss+xml", "title", blog+" » Feed", "href", origin+"/feed/"),
		link("rel", "stylesheet", "id", q.s.theme()+"-style-css", "href", origin+"/wp-content/themes/"+q.s.theme()+"/style.css?ver=6.8.3", "media", "all"),
		link("rel", "https://api.w.org/", "href", origin+"/wp-json/"), link("rel", "EditURI", "type", "application/rsd+xml", "title", "RSD", "href", origin+"/xmlrpc.php?rsd"), e("meta").with("name", "generator", "content", "WordPress 6.8.3")}
	post := e("post", e("sub", e("a", d["Post"]).with("href", origin+"/?p="+strconv.Itoa(5+m.Seed.Int("wp/id", 300)))), e("p", d["Text"]), e("by", e("a", q.s.k.person).with("href", origin+"/author/"+q.s.k.person+"/"), " "+k.say("on|-|/|,")+" "+d["Date"].(string))) //nolint:forcetypeassert // made below
	q.dynamic(http.StatusOK, "text/html; charset=UTF-8", k.render(blog, head, e("bar", e("brand", blog), e("entry", k.say("Log in|Login|Sign in")).with("href", origin+"/wp-login.php")), e("page", post)), "Link", "<"+origin+`/wp-json/>; rel="https://api.w.org/"`)
}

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
	m := q.s.m
	return map[string]any{"Theme": q.s.theme(), "Blog": m.Story.Title("blog"), "Origin": q.origin(), "Writer": q.s.k.person, "Date": deployed(m).Format("January 2, 2006"),
		"Post": m.Pick("wp/post", "Moving to "+m.Model+" nodes", "How we schedule jobs now", "What changed in "+m.Story.Project, "Notes on checkpoints", "A week with the new cluster", "Where our datasets live"),
		"Text": m.Pick("wp/text", "The new machines are in. Ask "+m.Story.People[0].First+" for a slot.", "Please move old checkpoints before the end of the month.", "Short jobs go first between nine and five.", "The "+m.Story.Team+" team has written down what it learned.")}
}

const noCache = "no-cache, must-revalidate, max-age=0, no-store, private"

func (s *site) wpCookie() string { return "wordpress_logged_in_" + s.m.Seed.Hex("wp/cookie", 32) }

func (q *req) wpLogin() {
	data := q.blogData()
	if q.r.Method == http.MethodPost && q.get("log") != "" {
		user := q.get("log")
		if q.enter(user, q.get("pwd"), "admin") {
			to := q.get("redirect_to")
			if !strings.HasPrefix(to, q.origin()+"/") && (!strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//")) { // it goes nowhere else
				to = q.origin() + "/wp-admin/"
			}
			q.redirect(to, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache, "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly", "Set-Cookie", q.session(q.s.wpCookie(), 64))
			return
		}
		data["User"], data["Known"] = user, user == "admin" || slices.Contains(q.s.staff, user)
	}
	q.page("wp-login.html", data, "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache, "Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly")
}

func (q *req) wpAdmin() {
	in := q.signedIn(q.s.wpCookie())
	page := strings.TrimPrefix(q.path, "/wp-admin/")
	switch {
	case q.s.caddy && page != "" && !strings.HasSuffix(page, ".php"): // a file, and there is none
		q.by = ""
		q.fail(http.StatusNotFound)
		return
	case (page == "admin-ajax.php" || page == "admin-post.php") && (!in || q.get("action") != "edit-theme-plugin-file"):
		q.dynamic(http.StatusBadRequest, "text/html; charset=UTF-8", "0", "X-Robots-Tag", "noindex")
		return
	case !in:
		q.redirect(q.origin()+"/wp-login.php?redirect_to="+url.QueryEscape(q.origin()+q.r.RequestURI)+"&reauth=1", "X-Redirect-By", "WordPress")
		return
	case page != "" && !strings.HasSuffix(page, ".php"):
		q.fail(http.StatusNotFound)
		return
	}
	data := q.blogData()
	switch {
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

func (q *req) wpJSON() {
	q.json(toJSON(map[string]any{"name": q.s.m.Story.Title("blog"), "description": "", "url": q.origin(), "home": q.origin(), "gmt_offset": "0", "timezone_string": "", "page_for_posts": 0, "page_on_front": 0, "show_on_front": "posts", "namespaces": []string{"oembed/1.0", "wp/v2", "wp-site-health/v1", "wp-block-editor/v1"}, "authentication": map[string]any{}, "routes": map[string]any{}}), "X-Robots-Tag", "noindex", "X-Content-Type-Options", "nosniff")
}

func (q *req) wpUsers() {
	type user struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		URL         string `json:"url"`
		Description string `json:"description"`
		Link        string `json:"link"`
		Slug        string `json:"slug"`
	}
	var l []user
	for i, u := range q.s.writers() {
		l = append(l, user{i + 1, u, "", "", q.origin() + "/author/" + u + "/", u})
	}
	b, _ := json.Marshal(l)
	q.json(string(b), "X-Robots-Tag", "noindex", "X-Wp-Total", fmt.Sprint(len(l)), "X-Wp-Totalpages", "1")
}
