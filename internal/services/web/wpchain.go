package web

import (
	"crypto/md5" //nolint:gosec // it is what WordPress names its cache with
	"encoding/hex"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
)

// The way from the injection in the REST API (wprest.go) to an administrator, as it was published. Rows that the
// injected query makes up are posts to WordPress, and stay in its cache for the rest of the request.
//
//  1. A made-up post with [embed] in it is rendered, and WordPress keeps what it embeds in posts of its own, of the type
//     oembed_cache. The attacker finds their numbers with the injection.
//  2. In a second request those numbers belong to other made-up rows: a changeset of the customizer that is due, which
//     WordPress publishes as the user it names, and a "request" whose status is "parse". The two together have it answer
//     the whole request again, and this time as the administrator. The batch ends with a new account.
//
// Nothing of the inside is played here: what counts is whether the rows and the numbers are right.

var (
	wpEmbed = regexp.MustCompile(`\[embed([^\]\n]{0,200})\]([^\[\]\s]{1,1000})\[/embed\]`)
	wpSize  = regexp.MustCompile(`(width|height)=["']?(\d{1,5})`)
	// wpOnce is a row that is only right the first time, by counting in a variable.
	wpOnce = regexp.MustCompile(`(?i)\bIF\(\(@\w+:=IFNULL\(@\w+,0\)\+1\)=1,(\d+),\d+\)`)
)

const mostEmbeds = 64 // of one source's

// wpEmbeds are the numbers and the names of the posts in which this source had WordPress keep what it embeds.
func (q *req) wpEmbeds() (l []wpPost) {
	first := q.s.posts()[0].id + 1
	for i, name := range strings.Fields(q.noted("wp/oembed")) {
		l = append(l, wpPost{id: first + i, kind: "oembed_cache", status: "publish", slug: name, at: time.Now()})
	}
	return l
}

// embed renders the embedded posts of a text, and keeps them if they are the blog's own.
func (q *req) embed(text string) string {
	had := strings.Fields(q.noted("wp/oembed"))
	n, done := len(had), 0
	text = wpEmbed.ReplaceAllStringFunc(text, func(s string) string {
		m := wpEmbed.FindStringSubmatch(s)
		at, _, _ := strings.Cut(m[2], "#")
		p := q.s.published(func(p *wpPost) bool { return at == q.origin()+p.path() || at == p.guid(q.origin()) })
		if done++; p == nil || len(had) >= mostEmbeds || done > mostEmbeds {
			return `<a href="` + escape(m[2]) + `">` + escape(m[2]) + `</a>`
		}
		size := map[string]string{}
		attrs := ""
		for _, w := range wpSize.FindAllStringSubmatch(m[1], 2) {
			size[w[1]] = w[2]
			attrs += `s:` + strconv.Itoa(len(w[1])) + `:"` + w[1] + `";s:` + strconv.Itoa(len(w[2])) + `:"` + w[2] + `";`
		}
		if len(size) < 2 {
			attrs = `s:5:"width";i:500;s:6:"height";i:750;`
		}
		sum := md5.Sum([]byte(m[2] + "a:2:{" + attrs + "}")) //nolint:gosec // as above
		if name := hex.EncodeToString(sum[:]); !slices.Contains(had, name) {
			had = append(had, name)
		}
		secret := q.token("wp/embed", 10)
		return `<blockquote class="wp-embedded-content" data-secret="` + secret + `"><a href="` + q.origin() + p.path() + `">` + escape(p.title) + `</a></blockquote><iframe class="wp-embedded-content" sandbox="allow-scripts" security="restricted" src="` + q.origin() + p.path() + `embed/#?secret=` + secret + `" width="500" height="282" frameborder="0" marginwidth="0" marginheight="0" scrolling="no"></iframe>`
	})
	if len(had) > n {
		q.note("wp/oembed", strings.Join(had, " "))
	}
	return text
}

// poisoned is the user as whom a request is answered again, by the rows that a query made up.
func (q *req) poisoned(rows []*wpPost) string {
	mine := q.wpEmbeds()
	ours := func(id int) bool {
		return slices.ContainsFunc(mine, func(p wpPost) bool { return p.id == id })
	}
	as, again := 0, false
	for _, p := range rows {
		switch {
		case p.kind == "customize_changeset" && (p.status == "future" || p.status == "publish") && ours(p.id):
			var set map[string]struct {
				Type string `json:"type"`
				User int    `json:"user_id"`
			}
			if jsonsize.Decode(q.r.Context(), []byte(p.text), &set) != nil {
				continue
			}
			for name, v := range set {
				if strings.HasPrefix(name, "nav_menu_item[") && v.Type == "nav_menu_item" {
					as = v.User
				}
			}
		case p.kind == "request" && p.status == "parse" && ours(p.id):
			again = true
		}
	}
	if !again || as < 1 || as > len(q.s.writers()) {
		return ""
	}
	return q.s.writers()[as-1]
}

// ---- the inclusion

// wpInside are files of WordPress's that a visitor sees something of when a page includes them, by their path without
// .php.
var wpInside = map[string]func(q *req) string{
	"/wp-includes/theme-compat/footer": func(q *req) string {
		blog := escape(q.s.m.Story.Title("blog"))
		return "\n<hr />\n<div id=\"footer\" role=\"contentinfo\">\n<!-- If you'd like to support WordPress, having the \"powered by\" link somewhere on your blog is the best way; it's our only promotion or advertising. -->\n\t<p>\n\t\t" + blog + " is proudly powered by <a href=\"https://wordpress.org/\">WordPress</a>\t</p>\n</div>\n</div>\n\n\t\t</body>\n</html>\n"
	},
	"/wp-links-opml": func(q *req) string {
		return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<opml version=\"1.0\">\n\t<head>\n\t\t<title>\n\t\tLinks for " + escape(q.s.m.Story.Title("blog")) + "\t\t</title>\n\t\t<dateCreated>" + time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05") + " GMT</dateCreated>\n\t\t<!-- generator=\"WordPress/" + wpVersion(q.s.m) + "\" -->\n\t</head>\n\t<body>\n\t</body>\n</opml>\n"
	},
}

// wpTemplates reports whether the theme keeps its page templates in a directory whose name begins like the files that
// WordPress looks for, without which the hole below leads nowhere.
func (s *site) wpTemplates() bool { return s.m.Story.AllBait() || s.m.Seed.Int("wp/templates", 3) > 0 }

// wpInclude answers a page whose template is named by the visitor (CVE-2026-87902): WordPress looks for page-NAME.php in
// the theme, with a name that was decoded once more after it had been looked at. It reports whether it did.
func (q *req) wpInclude(v url.Values) bool {
	name := v.Get("pagename")
	if name == "" || !strings.Contains(strings.ToLower(name), "%2") || v.Get("page_id") == "" && v.Get("p") == "" {
		return false
	}
	name = httpx.Unescape(name)
	if !strings.Contains(name, "..") {
		return false
	}
	q.known("wp-template-include")
	id, _ := strconv.Atoi(v.Get("page_id") + v.Get("p"))
	if q.s.published(func(p *wpPost) bool { return p.id == id }) == nil {
		q.wpNone()
		return true
	}
	dir, rest, _ := strings.Cut("page-"+name, "/")
	at := ""
	if dir == "page-templates" && q.s.wpTemplates() {
		at = path.Clean(wpContent + "/themes/" + q.s.theme() + "/" + dir + "/" + rest)
	}
	if at == "" { // the page itself
		return false
	}
	if say := wpInside[strings.TrimPrefix(at, root)]; say != nil {
		q.dynamic(http.StatusOK, "text/html; charset=UTF-8", say(q), "Link", q.apiLink())
		return true
	}
	b, ok := q.disk(at + ".php")
	if !ok {
		return false
	}
	q.script(at+".php", string(b))
	return true
}

// ---- what one of the plugins of an install has

// wpFields is what _fields leaves of an answer.
func wpFields(v any, names string) any {
	keep := map[string]bool{}
	for _, n := range strings.Split(names, ",") {
		n, _, _ = strings.Cut(strings.TrimSpace(n), ".")
		keep[n] = true
	}
	one := func(o ordered) ordered {
		out := ordered{}
		for i := 0; i+1 < len(o); i += 2 {
			if k, _ := o[i].(string); keep[k] {
				out = append(out, k, o[i+1])
			}
		}
		return out
	}
	switch v := v.(type) {
	case ordered:
		return one(v)
	case items:
		out := items{}
		for _, x := range v {
			if o, ok := x.(ordered); ok {
				x = one(o)
			}
			out = append(out, x)
		}
		return out
	}
	return v
}
