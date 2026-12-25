package web

import (
	"crypto/md5" //nolint:gosec // what WordPress makes its ETag of
	"encoding/hex"
	"encoding/xml"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// What the blog holds, and the pages that it makes of that. Every address follows from one setting of the permalinks,
// /%postname%/, as in the real one: what a page, the feed or the REST API names is there.

// wpVersion is the release that the blog is at. These are the ones in which a batch of REST requests can be put out of
// step (CVE-2026-63030), which makes the injection in author_exclude (CVE-2026-60137) one for everybody.
func wpVersion(m *identity.Machine) string { return m.Pick("wp/version", "6.9", "6.9.1", "6.9.4") }

// wpPost is a row of wp_posts.
type wpPost struct {
	id, author                                     int // of an author, his place among the writers
	kind, status, slug, title, text, password, was string
	at                                             time.Time
	comments                                       bool
}

const (
	wpDate    = "2006-01-02T15:04:05"
	wpMissing = "Page not found"
)

func slugOf(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }), "-")
}

// posts are what is in the blog, the newest first.
func (s *site) posts() []wpPost {
	m, at := s.m, deployed(s.m)
	d := s.blogText()
	return []wpPost{
		{id: 5 + m.Seed.Int("wp/id", 300), author: 2, kind: "post", status: "publish", slug: slugOf(d[0]), title: d[0], text: d[1], at: at, comments: true},
		{id: 3, author: 1, kind: "page", status: "draft", slug: "privacy-policy", title: "Privacy Policy", at: m.Installed},
		{id: 2, author: 1, kind: "page", status: "publish", slug: slugOf(s.about()), title: s.about(), text: "Written by " + m.Story.Team + " at " + m.Story.Organisation + ".", at: m.Installed},
	}
}

// about is what the page about the blog is called.
func (s *site) about() string {
	return s.m.Pick("wp/about", "About", "About us", "Who we are", "Contact", "The team")
}

func (p *wpPost) path() string { return "/" + p.slug + "/" }

func (p *wpPost) guid(origin string) string {
	if p.was != "" {
		return p.was
	}
	q := "/?p="
	if p.kind == "page" {
		q = "/?page_id="
	}
	return origin + q + strconv.Itoa(p.id)
}

// published finds a post that anybody may read.
func (s *site) published(is func(*wpPost) bool) *wpPost {
	for _, p := range s.posts() {
		if p.status == "publish" && is(&p) {
			return &p
		}
	}
	return nil
}

// wpPages are the addresses that the permalinks make.
func (s *site) wpPages() (exact, under map[string]func(*req)) {
	exact = map[string]func(*req){
		"/feed/": (*req).wpFeed, "/comments/feed/": (*req).wpFeed, "/comments/": (*req).wpNone, "/wp-json": (*req).wpREST, "/wp-json/": (*req).wpREST,
		"/category/uncategorized/": func(q *req) { q.wpList("Uncategorized", 0) }, "/category/uncategorized/feed/": (*req).wpFeed, "/wp-sitemap.xml": (*req).wpSitemap,
		"/wp-links-opml.php": (*req).wpNone,
	}
	for _, n := range wpSitemaps {
		exact["/wp-sitemap-"+n+"-1.xml"] = (*req).wpSitemap
	}
	for _, p := range s.posts() {
		if p.status == "publish" {
			exact[p.path()] = func(q *req) { q.wpSingle(&p) }
		}
	}
	for i, w := range s.writers() {
		exact["/author/"+nicename(w)+"/"] = func(q *req) { q.wpList(w, i+1) }
	}
	return exact, map[string]func(*req){"/author/": (*req).wpNone, "/category/": (*req).wpNone, "/wp-json/": (*req).wpREST}
}

// wpAsked answers what the front page is asked for in its query, as the links do that are older than the permalinks.
func (q *req) wpAsked() bool {
	v := httpx.Query(q.r)
	if len(v) == 0 {
		return false
	}
	number := func(k string) int { n, _ := strconv.Atoi(v.Get(k)); return n }
	switch {
	case q.wpInclude(v):
	case v.Get("rest_route") != "":
		q.wpREST()
	case v.Get("author") != "":
		if n := number("author"); n > 0 && n <= len(q.s.writers()) {
			q.wpTo("/author/" + nicename(q.s.writers()[n-1]) + "/")
		} else {
			q.wpNone()
		}
	case v.Get("p") != "" || v.Get("page_id") != "":
		if p := q.s.published(func(p *wpPost) bool { return p.id == number("p") || p.id == number("page_id") }); p != nil {
			q.wpTo(p.path())
		} else {
			q.wpNone()
		}
	case v.Get("feed") != "":
		q.wpTo("/feed/")
	default:
		return false
	}
	return true
}

// wpTo sends a visitor to where a page of the blog is.
func (q *req) wpTo(at string) {
	q.send(http.StatusMovedPermanently, "text/html; charset=UTF-8", nil, "Location", q.origin()+at, "X-Redirect-By", "WordPress")
}

func (q *req) apiLink() string { return "<" + q.origin() + `/wp-json/>; rel="https://api.w.org/"` }

// wpPage writes a page in the theme that the organisation had made: the tags are WordPress's, the rest is not.
func (q *req) wpPage(code int, title string, body []any, more ...string) {
	m, k := q.s.m, q.s.skin
	blog, origin := m.Story.Title("blog"), q.origin()
	link := func(at ...string) el { return e("link").with(at...) }
	head := []el{e("meta").with("name", "robots", "content", "max-image-preview:large"),
		link("rel", "alternate", "type", "application/rss+xml", "title", blog+" » Feed", "href", origin+"/feed/"), link("rel", "alternate", "type", "application/rss+xml", "title", blog+" » Comments Feed", "href", origin+"/comments/feed/"),
		link("rel", "stylesheet", "id", q.s.theme()+"-style-css", "href", origin+"/wp-content/themes/"+q.s.theme()+"/style.css?ver="+wpVersion(m), "media", "all")}
	head = append(head, q.elementorHead()...)
	head = append(head, link("rel", "https://api.w.org/", "href", origin+"/wp-json/"), link("rel", "EditURI", "type", "application/rsd+xml", "title", "RSD", "href", origin+"/xmlrpc.php?rsd"), e("meta").with("name", "generator", "content", "WordPress "+wpVersion(m)))
	head = append(head, q.elementorMeta()...)
	for _, p := range q.s.plugins() {
		if p.head != nil {
			head = append(head, p.head(q)...)
		}
	}
	if title = strings.TrimSpace(title); title != "" {
		title += " – " + blog
	} else {
		title = blog
	}
	q.dynamic(code, "text/html; charset=UTF-8", k.render(title, head, e("bar", e("brand", blog), e("entry", k.say("Log in|Login|Sign in")).with("href", origin+"/wp-login.php")), e("page", body...)), append(more, "Link", q.apiLink())...)
}

// excerpt is a post as a list has it.
func (q *req) excerpt(p *wpPost) el {
	w := q.s.writers()[p.author-1]
	return e("post", e("sub", e("a", p.title).with("href", q.origin()+p.path())), e("p", p.text), e("by", e("a", w).with("href", q.origin()+"/author/"+nicename(w)+"/"), " "+q.s.skin.say("on|-|/|,")+" "+p.at.Format("January 2, 2006")))
}

// blog is the front page.
func (q *req) blog() {
	if (q.path == "/" || q.path == "/index.php") && q.wpAsked() {
		return
	}
	q.wpList("", 0)
}

// wpList is a list of posts, all or those of one writer.
func (q *req) wpList(title string, author int) {
	var l []any
	if title != "" {
		l = append(l, e("title", title))
	}
	for _, p := range q.s.posts() {
		if p.kind == "post" && (author == 0 || p.author == author) {
			l = append(l, q.excerpt(&p))
		}
	}
	q.wpPage(http.StatusOK, title, l)
}

func (q *req) wpSingle(p *wpPost) {
	q.wpPage(http.StatusOK, p.title, []any{e("title", p.title), q.excerpt(p)}, "X-Pingback", q.origin()+"/xmlrpc.php")
}

// wpNone is the theme's page for an address that the blog does not have.
func (q *req) wpNone() {
	for _, p := range q.s.products {
		if p.name == "wordpress" && !strings.HasSuffix(q.path, "/") && p.exact[q.path+"/"] != nil {
			q.wpTo(q.path + "/")
			return
		}
	}
	k := q.s.skin
	q.wpPage(http.StatusNotFound, wpMissing, []any{e("title", wpMissing), e("p", k.say("There is nothing at this address.|This page is gone, or it never was.|Nothing was found here. Try the front page.|The page you asked for does not exist."))},
		"Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache)
}

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// wpFeed is the feed of the posts, or that of the comments, which nobody has left.
func (q *req) wpFeed() {
	m, origin := q.s.m, q.origin()
	blog, self, posts := m.Story.Title("blog"), "", q.s.posts()[:1]
	at := posts[0].at.UTC()
	if strings.HasPrefix(q.path, "/comments/") {
		blog, self, posts = "Comments for "+blog, "comments/", nil
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?><rss version=\"2.0\"\n\txmlns:content=\"http://purl.org/rss/1.0/modules/content/\"\n")
	if posts != nil {
		b.WriteString("\txmlns:wfw=\"http://wellformedweb.org/CommentAPI/\"\n")
	}
	b.WriteString("\txmlns:dc=\"http://purl.org/dc/elements/1.1/\"\n\txmlns:atom=\"http://www.w3.org/2005/Atom\"\n\txmlns:sy=\"http://purl.org/rss/1.0/modules/syndication/\"\n")
	if posts != nil {
		b.WriteString("\txmlns:slash=\"http://purl.org/rss/1.0/modules/slash/\"\n")
	}
	b.WriteString("\t>\n\n<channel>\n\t<title>" + xmlText(blog) + "</title>\n\t<atom:link href=\"" + xmlText(origin) + "/" + self + "feed/\" rel=\"self\" type=\"application/rss+xml\" />\n\t<link>" + xmlText(origin) + "</link>\n\t<description></description>\n\t<lastBuildDate>" + at.Format("Mon, 02 Jan 2006 15:04:05 +0000") + "</lastBuildDate>\n")
	if posts != nil {
		b.WriteString("\t<language>en-US</language>\n")
	}
	b.WriteString("\t<sy:updatePeriod>\n\thourly\t</sy:updatePeriod>\n\t<sy:updateFrequency>\n\t1\t</sy:updateFrequency>\n\t<generator>https://wordpress.org/?v=" + wpVersion(m) + "</generator>\n")
	for _, p := range posts {
		link := xmlText(origin + p.path())
		b.WriteString("\t<item>\n\t\t<title>" + xmlText(p.title) + "</title>\n\t\t<link>" + link + "</link>\n\t\t\n\t\t<dc:creator><![CDATA[" + q.s.writers()[p.author-1] + "]]></dc:creator>\n\t\t<pubDate>" + at.Format("Mon, 02 Jan 2006 15:04:05 +0000") + "</pubDate>\n\t\t\t\t<category><![CDATA[Uncategorized]]></category>\n\t\t<guid isPermaLink=\"false\">" + xmlText(p.guid(origin)) + "</guid>\n\n\t\t\t\t\t<description><![CDATA[" + p.text + "]]></description>\n\t\t\t\t\t\t\t\t\t\t<content:encoded><![CDATA[\n<p>" + html.EscapeString(p.text) + "</p>\n]]></content:encoded>\n\t\t\t\t\t\n\t\t\n\t\t\n\t\t\n\t\t\t</item>\n")
	}
	b.WriteString("\t</channel>\n</rss>\n")
	sum := md5.Sum([]byte(at.String())) //nolint:gosec // as above
	q.dynamic(http.StatusOK, "application/rss+xml; charset=UTF-8", b.String(), "Last-Modified", at.Format(http.TimeFormat), "ETag", `"`+hex.EncodeToString(sum[:])+`"`, "Link", q.apiLink())
}

var wpSitemaps = []string{"posts-post", "posts-page", "taxonomies-category", "users"}

func (q *req) wpSitemap() {
	origin := xmlText(q.origin())
	const ns = ` xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`
	b := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"" + origin + "/wp-sitemap"
	if q.path == "/wp-sitemap.xml" {
		b += "-index.xsl\" ?>\n<sitemapindex" + ns
		for _, n := range wpSitemaps {
			b += "<sitemap><loc>" + origin + "/wp-sitemap-" + n + "-1.xml</loc></sitemap>"
		}
		b += "</sitemapindex>\n"
	} else {
		b += ".xsl\" ?>\n<urlset" + ns
		switch n := strings.TrimSuffix(strings.TrimPrefix(q.path, "/wp-sitemap-"), "-1.xml"); n {
		case "users":
			b += "<url><loc>" + origin + "/author/" + url.PathEscape(nicename(q.s.writers()[1])) + "/</loc></url>" // of those who wrote something
		case "taxonomies-category":
			b += "<url><loc>" + origin + "/category/uncategorized/</loc></url>"
		default:
			for _, p := range q.s.posts() {
				if p.status == "publish" && n == "posts-"+p.kind {
					b += "<url><loc>" + origin + p.path() + "</loc><lastmod>" + p.at.UTC().Format("2006-01-02T15:04:05+00:00") + "</lastmod></url>"
				}
			}
		}
		b += "</urlset>\n"
	}
	q.dynamic(http.StatusOK, "application/xml; charset=UTF-8", b)
}
