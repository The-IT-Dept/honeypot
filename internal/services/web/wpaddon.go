package web

import (
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
)

// Essential Addons for Elementor sets the password of any user for anybody who knows his name, from 5.4.0 until 5.7.2
// (CVE-2023-32243). A part of the installs has it. The way in is followed to its end: the password is then right for
// whoever set it, on the machine too, and the administration has an editor and an upload to go on with.

const (
	wpAddons     = "/wp-content/plugins/essential-addons-for-elementor-lite/"
	wpElementor  = "/wp-content/plugins/elementor/"
	elementorVer = "3.30.4" // the last to go with both
)

// addons is the version of the plugin, or "" where it is not installed.
func (s *site) addons() string {
	if !s.m.Story.AllBait() && (s.m.Seed.Int("wp/addons", 2) == 0 || s.plugin("bricks") != nil) { // who has that builder has no use for another
		return ""
	}
	return s.m.Pick("wp/addons/version", "5.4.6", "5.5.4", "5.6.0", "5.6.3", "5.7.0", "5.7.1")
}

// addonFiles are those of the plugins' files that say what they are.
func (s *site) addonFiles() map[string]string {
	l := map[string]string{}
	if v := s.addons(); v != "" {
		l[wpAddons+"readme.txt"] = "=== Essential Addons for Elementor ===\nContributors: wpdevteam, re_enter_rupok, Asif2BD, priyomukul\nRequires at least: 5.0\nTested up to: 6.2\nRequires PHP: 7.0\nStable tag: " + v + "\nLicense: GPLv3\nLicense URI: https://opensource.org/licenses/GPL-3.0\n"
		l[wpElementor+"readme.txt"] = "=== Elementor Website Builder ===\nContributors: elemntor\nRequires at least: 6.6\nTested up to: 6.8\nRequires PHP: 7.4\nStable tag: " + elementorVer + "\nLicense: GPLv3\nLicense URI: https://www.gnu.org/licenses/gpl-3.0.html\n"
	}
	for _, p := range s.plugins() {
		maps.Copy(l, p.files)
	}
	return l
}

// elementorHead and elementorMeta are what the two plugins add to each page.
func (q *req) elementorHead() []el {
	v := q.s.addons()
	if v == "" {
		return nil
	}
	sheet := func(id, at, ver string) el {
		return e("link").with("rel", "stylesheet", "id", id, "href", q.origin()+at+"?ver="+ver, "media", "all")
	}
	return []el{sheet("elementor-frontend-css", wpElementor+"assets/css/frontend.min.css", elementorVer), sheet("eael-general-css", wpAddons+"assets/front-end/css/view/general.min.css", v)}
}

func (q *req) elementorMeta() []el {
	v := q.s.addons()
	if v == "" {
		return nil
	}
	js := func(s string) string { return strings.ReplaceAll(toJSON(s), "/", `\/`) }
	return []el{e("meta").with("name", "generator", "content", "Elementor "+elementorVer+"; features: additional_custom_breakpoints; settings: css_print_method-external, google_font-enabled, font_display-auto"),
		e("script", script("\nvar localize = {\"ajaxurl\":"+js(q.origin()+"/wp-admin/admin-ajax.php")+`,"nonce":"`+q.nonce("essential-addons-elementor", 0)+`","i18n":{"added":"Added ","compare":"Compare","loading":"Loading..."},"eael_translate_text":{"required_text":"is a required field","invalid_text":"Invalid","billing_text":"Billing","shipping_text":"Shipping","fg_mfp_counter_text":"of"},"page_permalink":`+js(q.origin()+q.path)+`,"cart_redirectition":"","cart_page_url":""};`+"\n")).with("id", "eael-general-js-extra"),
		e("script").with("src", q.origin()+wpAddons+"assets/front-end/js/view/general.min.js?ver="+v, "id", "eael-general-js")}
}

// nonce is the number that WordPress puts in a form for an action: a new one every twelve hours, of which the last is
// good as well.
func (q *req) nonce(action string, ago int64) string {
	return q.s.m.Seed.Hex("wp/nonce/"+action+"/"+strconv.FormatInt(time.Now().Unix()/43200-ago, 10), 10)
}

func (q *req) nonceOK(action, v string) bool {
	return v == q.nonce(action, 0) || v == q.nonce(action, 1)
}

// wpUser reports whether the blog has an account of that name.
func (q *req) wpUser(name string) bool {
	return name == "admin" || slices.Contains(q.s.writers(), name) || slices.Contains(q.s.staff, name) || slices.Contains(q.wpJoined(), name)
}

// wpEnter says whether a password is right for one of the blog's accounts. Those who guess in bulk would think little of
// a site where the first one is, so that a visitor gets in with one of his first dozens, sooner with one name than with
// another; how many it takes hangs on who he is. A password that was set or that lies about as bait is right at once.
func (q *req) wpEnter(user, pass string) (name string, ok bool) {
	name = strings.TrimSuffix(user, "@"+q.s.m.Domain) // it takes the address as well
	src := httpx.Conn(q.r).Sess.Src.Addr()
	if pass == "" || !q.wpUser(name) {
		q.offered(user, pass, false)
		return name, false
	}
	_, sure, open := q.s.d.Access.Guess(src, name, true, 0, func(p string) bool { return p != "" && p == pass })
	if !sure && open && q.wpTry(name) {
		return name, q.enter(name, pass, name)
	}
	q.offered(user, pass, sure && open)
	return name, sure && open
}

// wpTry counts a guess, and says whether it may be the one.
func (q *req) wpTry(name string) bool {
	need := 1
	if !q.s.m.Story.AllBait() {
		need = []int{1, 3, 5, 9, 14, 22, 35, 60}[q.s.m.Seed.Int("wp/tries/"+name+"/"+q.source(), 8)]
	}
	l, n := strings.Fields(q.noted("wp/tries")), 1
	if i := slices.Index(l, name); i >= 0 && i+1 < len(l) {
		n, _ = strconv.Atoi(l[i+1])
		n++
		l[i+1] = strconv.Itoa(n)
	} else if len(l) < 2*maxTried {
		l = append(l, name, "1")
	}
	q.note("wp/tries", strings.Join(l, " "))
	return n >= need
}

const maxTried = 64 // names, for one source

// wpJoined are the accounts that this source made in the administration.
func (q *req) wpJoined() []string { return strings.Fields(q.noted("wp/users")) }

var wpName = regexp.MustCompile(`^[\w.@-]{1,60}$`)

// wpJoin makes an account with the password that somebody gives it, for an administrator or for a mere reader.
func (q *req) wpJoin(name, pass, how string, admin bool) bool {
	l := q.wpJoined()
	if !wpName.MatchString(name) || q.wpUser(name) || len(l) >= 32 {
		return false
	}
	q.note("wp/users", strings.Join(append(l, name), " "))
	q.wpRank(name, admin)
	q.wpNewPassword(name, pass, how)
	return true
}

// wpLow reports whether an account that this source made may do no more than read.
func (q *req) wpLow(name string) bool {
	return name != "" && slices.Contains(strings.Fields(q.noted("wp/low")), name)
}

// wpRank makes an account an administrator, or a reader.
func (q *req) wpRank(name string, admin bool) {
	l := slices.DeleteFunc(strings.Fields(q.noted("wp/low")), func(n string) bool { return n == name })
	if !admin {
		l = append(l, name)
	}
	q.note("wp/low", strings.Join(l, " "))
}

// wpNewPassword makes a password the right one for whoever chose it.
func (q *req) wpNewPassword(name, pass, how string) {
	httpx.Conn(q.r).Sess.Tag("wordpress-takeover")
	q.newPassword(name, pass, how)
}

// newPassword is the same for any program: what somebody made his password is right from now on, for him.
func (q *req) newPassword(name, pass, how string) {
	q.s.d.Access.Set(httpx.Conn(q.r).Sess.Src.Addr(), name, pass)
	httpx.Log(q.r, event.Event{Kind: event.Login, User: name, Password: pass, Host: q.r.Host, Path: q.r.URL.Path, UserAgent: q.r.UserAgent(), Data: map[string]any{"accepted": true, "how": how}})
}

// wpAjax answers admin-ajax.php and admin-post.php for those who have not signed in, and reports whether it did.
func (q *req) wpAjax(page string) bool {
	more := []string{"X-Robots-Tag", "noindex", "X-Content-Type-Options", "nosniff", "Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache, "Referrer-Policy", "strict-origin-when-cross-origin", "X-Frame-Options", "SAMEORIGIN", "Content-Security-Policy", "frame-ancestors 'self';"}
	say := func(ok bool, data any) {
		q.dynamic(http.StatusOK, "application/json; charset=UTF-8", wpText(ordered{"success", ok, "data", data}), more...)
	}
	action := q.get("action")
	addons := q.s.addons() != "" && page == "admin-ajax.php"
	switch {
	case page == "admin-ajax.php" && action == "heartbeat":
		q.dynamic(http.StatusOK, "application/json; charset=UTF-8", wpText(ordered{"wp-auth-check", q.wpSignedIn() != "", "server_time", time.Now().Unix()}), more...)
	case page == "admin-ajax.php" && action == "rest-nonce" && q.wpSignedIn() != "":
		q.dynamic(http.StatusOK, "text/html; charset=UTF-8", q.nonce("wp_rest", 0), more...)
	case addons && action == "eael_get_token":
		say(true, ordered{"nonce", q.nonce("essential-addons-elementor", 0)})
	case addons && action == "login_or_register_user" && q.get("eael-resetpassword-submit") != "":
		bad := func(msg string) { say(false, msg) }
		one, two, name := q.get("eael-pass1"), q.get("eael-pass2"), q.get("rp_login")
		switch {
		case q.get("widget_id") == "":
			bad("Widget ID is missing")
		case q.get("page_id") == "":
			bad("Page ID is missing")
		case q.get("eael-resetpassword-nonce") == "":
			bad("Insecure form submitted without security token")
		case !q.nonceOK("essential-addons-elementor", q.get("eael-resetpassword-nonce")):
			bad("Security token did not match")
		case strings.TrimSpace(one) == "":
			bad("<ol><li>The password cannot be a space or all spaces.</li></ol>")
		case one != two:
			bad("<ol><li>The passwords do not match.</li></ol>")
		case !q.wpUser(name): // it goes on without one, and falls over
			q.dynamic(http.StatusInternalServerError, "text/html; charset=UTF-8", "<p>There has been a critical error on this website.</p><p><a href=\"https://wordpress.org/documentation/article/faq-troubleshooting/\">Learn more about troubleshooting WordPress.</a></p>", more...)
		default:
			q.wpNewPassword(name, one, "essential addons")
			say(true, ordered{"message", "Your password has been reset."})
		}
	case q.wpPluginAjax(page, action, say):
	case q.wpSignedIn() != "" && !q.wpLow(q.wpSignedIn()) && action == "edit-theme-plugin-file":
		return false
	default:
		q.dynamic(http.StatusBadRequest, "text/html; charset=UTF-8", "0", more...)
	}
	return true
}

// wpSession is the cookie of somebody who has signed in: his name, until when, a token, and a sum of the three.
func (s *site) wpSession(name string) string {
	v := name + "|" + strconv.FormatInt(time.Now().Add(48*time.Hour).Unix(), 10) + "|" + s.m.Seed.Hex("wp/token/"+event.NewID(), 43)
	return url.QueryEscape(v + "|" + s.wpSum(v))
}

func (s *site) wpSum(v string) string { return s.m.Seed.Hex("wp/auth/"+v, 64) }

// wpSignedIn is the name in that cookie, or "" for somebody who has none of ours.
func (q *req) wpSignedIn() string {
	c, err := q.r.Cookie(q.s.wpCookie())
	if err != nil || len(c.Value) > 1024 {
		return ""
	}
	v := httpx.Unescape(c.Value)
	i := strings.LastIndexByte(v, '|')
	f := strings.Split(v, "|")
	if i < 0 || len(f) != 4 || v[i+1:] != q.s.wpSum(v[:i]) {
		return ""
	}
	return f[0]
}

// wpEdited is the file that the editor of themes or of plugins shows, and where it lies.
func (q *req) wpEdited(plugin bool) (theme, file, text string) {
	file = path.Clean("/" + q.get("file"))
	if plugin {
		if file == "/" {
			file = "/" + q.s.activePlugins()[0]
		}
	} else {
		if theme = path.Base("/" + q.get("theme")); theme == "/" {
			theme = q.s.theme()
		}
		if file == "/" {
			file = "/style.css"
		}
	}
	at := wpContent + "/plugins" + file
	if !plugin {
		at = wpContent + "/themes/" + theme + file
	}
	q.webroot()
	b, err := q.fs(33).ReadFile(at)
	if text = string(b[:min(len(b), 64<<10)]); err != nil {
		text = q.s.wpSource(strings.TrimPrefix(at, root))
	}
	return theme, file[1:], text
}

const mostPlugins = 100 // that are listed

type wpListed struct {
	File, Name, Version string
	On                  bool
}

var wpHeader = regexp.MustCompile(`(?im)^[ \t/*#@]*(Plugin Name|Version):[ \t]*([^\r\n]{1,100})`)

// wpActive are the plugins that WordPress loads, with those that this source has switched on.
func (q *req) wpActive() []string {
	l := append(q.s.activePlugins(), strings.Fields(q.noted("wp/active"))...)
	slices.Sort(l)
	return slices.Compact(l)
}

// wpInstalled are the plugins that the administration lists: those of the install, and what this source put next to
// them, which counts as one if its file says so.
func (q *req) wpInstalled() (l []wpListed) {
	on := q.wpActive()
	q.webroot()
	fs, dir := q.fs(33), wpContent+"/plugins"
	add := func(at string) {
		if len(l) >= mostPlugins || slices.ContainsFunc(l, func(x wpListed) bool { return x.File == at }) {
			return
		}
		b, err := fs.ReadFile(dir + "/" + at)
		if err != nil {
			b = []byte(q.s.wpSource("/wp-content/plugins/" + at))
		}
		x := wpListed{File: at, On: slices.Contains(on, at)}
		for _, m := range wpHeader.FindAllStringSubmatch(string(b[:min(len(b), 8<<10)]), 4) { // WordPress reads no further
			if strings.EqualFold(m[1], "Version") {
				x.Version = m[2]
			} else {
				x.Name = m[2]
			}
		}
		if x.Name != "" {
			l = append(l, x)
		}
	}
	for _, at := range on {
		add(at)
	}
	php := func(p string) bool { return strings.HasSuffix(p, ".php") }
	top, _ := fs.ReadDir(dir)
	for _, i := range top[:min(len(top), mostPlugins)] {
		name := path.Base(i.Path)
		if !i.Mode.IsDir() {
			if php(name) {
				add(name)
			}
			continue
		}
		in, _ := fs.ReadDir(dir + "/" + name)
		for _, f := range in[:min(len(in), mostPlugins)] {
			if n := path.Base(f.Path); php(n) && !f.Mode.IsDir() {
				add(name + "/" + n)
			}
		}
	}
	slices.SortFunc(l, func(a, b wpListed) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return l
}

// wpSource is what the machine has in one of the blog's files that no source has changed.
func (s *site) wpSource(at string) string {
	for i := range s.products {
		if p := &s.products[i]; p.name == "wordpress" {
			if t, ok := s.scripts(p)[at]; ok {
				return t
			}
		}
	}
	if strings.HasSuffix(at, "/"+s.theme()+"/style.css") {
		return s.sheet()
	}
	return ""
}
