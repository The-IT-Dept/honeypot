package web

import (
	"cmp"
	"encoding/base64"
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
	"github.com/the-it-dept/honeypot/internal/jsonsize"
)

// The plugins of the blog that are behind with their updates. Those that are tried in bulk each have one published hole;
// an install has two of them, and says so where scanners look: in readme.txt, in the pages and in the API. Each hole is
// followed to where it leads, which is an account of the visitor's own or a file in the place that he chose, and from
// there the administration or that file goes on. What is asked of a plugin that is not here gets what WordPress says to
// something that it does not know.

// wpPlugin is a plugin, or a theme, at a release with the hole.
type wpPlugin struct {
	hole          string // its name among the exploits
	main          string // its file, in wp-content
	title, author string
	versions      []string // the last that have the hole

	version string
	pages   map[string]func(*req) // of its own
	files   map[string]string     // what anybody may read
	head    func(q *req) []el     // what it adds to each page of the blog
	ajax    map[string]func(q *req, say func(ok bool, data any))
	space   string // of its routes in the REST API, which all take POST
	rest    map[string]func(q *req, c *wpCall) *wpAnswer
}

func (p *wpPlugin) dir() string { return "/wp-content/" + path.Dir(p.main) + "/" }

// header is how a plugin tells WordPress what it is.
func (p *wpPlugin) header() string {
	return "<?php\n/**\n * Plugin Name: " + p.title + "\n * Author: " + p.author + "\n * Version: " + p.version + "\n */\n\nif ( ! defined( 'ABSPATH' ) ) {\n\texit;\n}\n"
}

// plugins are those that this install has.
func (s *site) plugins() []*wpPlugin {
	s.wpOnce.Do(func() {
		all := []*wpPlugin{
			{hole: "wp-file-manager", main: "plugins/wp-file-manager/file_folder_manager.php", title: "WP File Manager", author: "mndpsingh287", versions: []string{"6.0", "6.4", "6.6", "6.7", "6.8"},
				pages: map[string]func(*req){wpManager + "lib/php/connector.minimal.php": (*req).elFinder}},
			{hole: "ninja-forms-uploads", main: "plugins/ninja-forms-uploads/file-uploads.php", title: "Ninja Forms - File Uploads", author: "The WP Ninjas", versions: []string{"3.3.16", "3.3.22", "3.3.24", "3.3.26"}, head: ninjaHead,
				ajax: map[string]func(*req, func(bool, any)){"nf_fu_get_new_nonce": ninjaNonce, "nf_fu_upload": ninjaUpload}},
			{hole: "suretriggers", main: "plugins/suretriggers/suretriggers.php", title: "OttoKit (Formerly SureTriggers)", author: "OttoKit", versions: []string{"1.0.68", "1.0.74", "1.0.77", "1.0.78"},
				space: "sure-triggers/v1", rest: map[string]func(*req, *wpCall) *wpAnswer{"/automation/action": sureTriggers}},
			{hole: "user-registration", main: "plugins/user-registration/user-registration.php", title: "User Registration & Membership", author: "WPEverest", versions: []string{"5.0.4", "5.1.0", "5.1.1", "5.1.2"},
				pages: map[string]func(*req){"/registration/": registration}, ajax: map[string]func(*req, func(bool, any)){"user_registration_user_form_submit": registered, "user_registration_membership_register_member": member}},
			{hole: "sneeit", main: "plugins/sneeit-framework/sneeit-framework.php", title: "Sneeit Framework", author: "Tien Nguyen", versions: []string{"7.8", "8.0", "8.2", "8.3"},
				ajax: map[string]func(*req, func(bool, any)){"sneeit_articles_pagination": sneeit}},
			{hole: "post-smtp", main: "plugins/post-smtp/postman-smtp.php", title: "Post SMTP", author: "Post SMTP", versions: []string{"3.2.0", "3.4.2", "3.5.0", "3.6.0"}},
			{hole: "rank-math", main: "plugins/seo-by-rank-math/rank-math.php", title: "Rank Math SEO", author: "Rank Math", versions: []string{"1.0.36.1", "1.0.38", "1.0.40", "1.0.40.2"},
				space: "rankmath/v1", rest: map[string]func(*req, *wpCall) *wpAnswer{"/updateMeta": rankMath}},
			{hole: "bricks", main: "themes/bricks/functions.php", title: "Bricks", author: "Bricks", versions: []string{"1.8.5", "1.9.2", "1.9.5", "1.9.6"}, head: bricksHead,
				space: "bricks/v1", rest: map[string]func(*req, *wpCall) *wpAnswer{"/render_element": bricks}},
			{hole: "really-simple-security", main: "plugins/really-simple-ssl/rlrsssl-really-simple-ssl.php", title: "Really Simple Security", author: "Really Simple Security", versions: []string{"9.0.0", "9.0.2", "9.1.0", "9.1.1.1"},
				space: "reallysimplessl/v1", rest: map[string]func(*req, *wpCall) *wpAnswer{"/two_fa/skip_onboarding": skipOnboarding}},
			{hole: "king-addons", main: "plugins/king-addons/king-addons.php", title: "King Addons for Elementor", author: "KingAddons.com", versions: []string{"51.1.6", "51.1.9", "51.1.12", "51.1.14"},
				ajax: map[string]func(*req, func(bool, any)){"king_addons_user_register": kingAddons}},
		}
		for _, name := range s.choose("wp/plugins", 2, "wp-file-manager", "ninja-forms-uploads", "suretriggers", "user-registration", "sneeit", "post-smtp", "rank-math", "bricks", "really-simple-security", "king-addons") {
			p := all[slices.IndexFunc(all, func(p *wpPlugin) bool { return p.hole == name })]
			p.version = s.m.Pick("wp/plugin/"+name, p.versions...)
			if strings.HasPrefix(p.main, "themes/") {
				p.files = map[string]string{p.dir() + "style.css": "/*\nTheme Name: " + p.title + "\nAuthor: " + p.author + "\nVersion: " + p.version + "\nText Domain: " + path.Base(p.dir()) + "\n*/\n"}
			} else {
				p.files = map[string]string{p.dir() + "readme.txt": "=== " + p.title + " ===\nContributors: " + strings.ReplaceAll(strings.ToLower(p.author), " ", "") + "\nRequires at least: 5.6\nTested up to: 6.8\nStable tag: " + p.version + "\nLicense: GPLv2 or later\n"}
			}
			s.old = append(s.old, p)
		}
	})
	return s.old
}

// plugin is the one of that name, or nil where the install does not have it.
func (s *site) plugin(hole string) *wpPlugin {
	if i := slices.IndexFunc(s.plugins(), func(p *wpPlugin) bool { return p.hole == hole }); i >= 0 {
		return s.plugins()[i]
	}
	return nil
}

// activePlugins are the files that WordPress loads, in the order it keeps them in.
func (s *site) activePlugins() []string {
	var l []string
	if s.addons() != "" {
		l = append(l, "elementor/elementor.php", "essential-addons-for-elementor-lite/essential_adons_elementor.php")
	}
	for _, p := range s.plugins() {
		if at, ok := strings.CutPrefix(p.main, "plugins/"); ok {
			l = append(l, at)
		}
	}
	slices.Sort(l)
	return l
}

func (q *req) wpPluginAjax(page, action string, say func(ok bool, data any)) bool {
	for _, p := range q.s.plugins() {
		if p.hole == "post-smtp" && q.get("page") == "postman_email_log" && q.get("view") == "log" {
			q.mailLog()
			return true
		}
		if f := p.ajax[action]; f != nil && page == "admin-ajax.php" {
			f(q, say)
			return true
		}
	}
	return false
}

// wpPluginREST answers for a route that WordPress itself does not have, or gives nil.
func (q *req) wpPluginREST(c *wpCall) *wpAnswer {
	for _, p := range q.s.plugins() {
		at, ok := strings.CutPrefix(strings.ToLower(c.path), "/"+strings.ToLower(p.space))
		if p.space == "" || !ok || c.method != http.MethodPost && at != "" {
			continue
		}
		if at == "" && c.method == http.MethodGet {
			routes := ordered{"/" + p.space, ordered{"namespace", p.space, "methods", items{"GET"}}}
			for _, r := range sorted(p.rest) {
				routes = append(routes, "/"+p.space+r, ordered{"namespace", p.space, "methods", items{"POST"}})
			}
			return &wpAnswer{200, ordered{"namespace", p.space, "routes", routes}, nil}
		}
		for _, r := range sorted(p.rest) {
			if strings.EqualFold(at, r) {
				return p.rest[r](q, c)
			}
		}
	}
	return nil
}

// wpDie is WordPress's page for what it will not do.
func (q *req) wpDie(code int, why string) {
	q.dynamic(code, "text/html; charset=UTF-8", "<!DOCTYPE html>\n<html lang=\"en-US\">\n<head>\n\t<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\" />\n\t<meta name=\"viewport\" content=\"width=device-width\">\n\t<title>WordPress &rsaquo; Error</title>\n</head>\n<body id=\"error-page\">\n\t<div class=\"wp-die-message\">"+escape(why)+"</div></body>\n</html>\n",
		"Expires", "Wed, 11 Jan 1984 05:00:00 GMT", "Cache-Control", noCache)
}

// wpGave gives a visitor the session of an account whose password he does not know.
func (q *req) wpGave(name, how string) {
	httpx.Conn(q.r).Sess.Tag("wordpress-takeover")
	httpx.Log(q.r, event.Event{Kind: event.Login, User: name, Host: q.r.Host, Path: q.r.URL.Path, UserAgent: q.r.UserAgent(), Data: map[string]any{"accepted": true, "how": how}})
	q.w.Add("Set-Cookie", q.s.wpCookie()+"="+q.s.wpSession(name)+"; path=/; HttpOnly")
}

// Ninja Forms' uploads (CVE-2026-0740): the name that a file is moved to comes in a field of its own, and nobody looks at
// it.

const (
	ninjaTemp = wpContent + "/uploads/ninja-forms/tmp/"
	ninjaForm = "3"
)

func ninjaHead(q *req) []el {
	p := q.s.plugin("ninja-forms-uploads")
	return []el{e("script").with("src", q.origin()+p.dir()+"assets/js/nfpluginsettings.js?ver="+p.version, "id", "file_uploads_nfpluginsettings-js")}
}

func ninjaNonce(q *req, say func(bool, any)) {
	say(true, ordered{"nonce", q.nonce("nf-file-upload-"+q.get("field_id"), 0), "nonce_expiry", time.Now().Add(24 * time.Hour).Unix()})
}

var notField = regexp.MustCompile(`[^A-Za-z0-9_\-]`)

func ninjaUpload(q *req, say func(bool, any)) {
	fail := func(why string) {
		q.json(wpText(ordered{"data", ordered{"files", items{}}, "errors", items{why}, "debug", items{}}))
	}
	if !q.nonceOK("nf-file-upload-"+q.get("field_id"), q.get("nonce")) {
		fail("Nonce error")
		return
	}
	files := items{}
	for _, f := range q.sent() {
		name := f.name
		if to := q.get(notField.ReplaceAllString(f.name, "_")); to != "" {
			name = to
		}
		at := path.Clean(ninjaTemp + name)
		if !strings.HasPrefix(at, root+"/") || !q.put(at, f.data) {
			fail("File Upload Error")
			return
		}
		files = append(files, ordered{"name", f.name, "type", "image/jpeg", "tmp_name", name, "error", 0, "size", len(f.data), "new_tmp_key", q.s.m.Seed.Hex("wp/ninja/"+name, 32)})
	}
	q.json(wpText(ordered{"data", ordered{"files", files}, "errors", items{}, "debug", items{}}))
}

// SureTriggers (CVE-2025-3102): where it was never set up, the key that a caller must know is empty, as is the header
// that is not sent.
func sureTriggers(q *req, c *wpCall) *wpAnswer {
	if q.r.Header.Get("St_authorization") != "" || q.r.Header.Get("St-Authorization") != "" {
		return wpFault(401, "rest_forbidden", "Sorry, you are not allowed to do that.")
	}
	o, _ := c.param("selected_options").(map[string]any)
	at := func(k string) string { v, _ := o[k].(string); return v }
	if c.text("integration") != "WordPress" || !strings.HasPrefix(c.text("type_event"), "create_user") {
		return &wpAnswer{400, ordered{"success", false, "data", ordered{"errors", "Integration not found."}}, nil}
	}
	name, role := cmp.Or(at("user_name"), at("username")), cmp.Or(at("role"), "administrator")
	if !q.wpJoin(name, at("password"), "suretriggers", role == "administrator") {
		return &wpAnswer{200, ordered{"success", false, "data", ordered{"status", "error", "response", "User already exists."}}, nil}
	}
	return &wpAnswer{200, ordered{"success", true, "data", ordered{"ID", len(q.s.writers()) + len(q.wpJoined()), "user_login", name, "user_nicename", nicename(name), "user_email", at("user_email"), "user_registered", time.Now().UTC().Format(time.DateTime), "display_name", name, "roles", items{role}}}, nil}
}

// User Registration (CVE-2026-1492): the last step of joining says what one joins as.

func registration(q *req) {
	form := strconv.Itoa(20 + q.s.m.Seed.Int("wp/ur/form", 400))
	js := `var user_registration_params = {"ajax_url":` + wpText(q.origin()+"/wp-admin/admin-ajax.php") + `,"user_registration_form_data_save":"` + q.nonce("user_registration_form_data_save_nonce", 0) + `","form_required_fields":["user_login","user_email","user_pass"]};`
	field := func(name, label, kind string) string {
		return `<div class="ur-form-row"><label for="` + name + `">` + label + ` <abbr class="required" title="required">*</abbr></label><input type="` + kind + `" name="` + name + `" id="` + name + `" class="input-text ur-frontend-field" required="required" /></div>`
	}
	q.wpPage(http.StatusOK, "Registration", []any{e("title", "Registration"), e("form", script(field("user_login", "Username", "text")+field("user_email", "User Email", "email")+field("user_pass", "User Password", "password")+
		`<input type="hidden" name="ur-user-form-id" value="`+form+`"/><input type="hidden" name="ur-redirect-url" value=""/><input type="hidden" id="ur_frontend_form_nonce" name="ur_frontend_form_nonce" value="`+q.nonce("ur_frontend_form_id-"+form, 0)+`" /><button type="submit" class="btn button ur-submit-button">Submit</button><script>`+js+`</script>`)).with("method", "post", "class", "register")})
}

func registered(q *req, say func(bool, any)) {
	if !q.nonceOK("user_registration_form_data_save_nonce", q.get("security")) {
		q.dynamic(http.StatusForbidden, "text/html; charset=UTF-8", "-1")
		return
	}
	var l []struct {
		Name  string `json:"field_name"`
		Value any    `json:"value"`
	}
	_ = jsonsize.Decode(q.r.Context(), []byte(q.get("form_data")), &l)
	v := map[string]string{}
	for _, f := range l {
		v[f.Name], _ = f.Value.(string)
	}
	switch {
	case v["user_login"] == "" || v["user_email"] == "" || v["user_pass"] == "":
		say(false, ordered{"message", items{"Sorry, required fields are missing."}})
	case !q.wpJoin(v["user_login"], v["user_pass"], "user registration", false):
		say(false, ordered{"message", items{ordered{"user_login", "Username already exists.", "individual", true}}})
	default:
		say(true, ordered{"username", v["user_login"], "form_login_option", "default", "user_id", len(q.s.writers()) + len(q.wpJoined())})
	}
}

func member(q *req, say func(bool, any)) {
	var v struct{ Username, Role, Membership string }
	_ = jsonsize.Decode(q.r.Context(), []byte(q.get("members_data")), &v)
	if !slices.Contains(q.wpJoined(), v.Username) {
		say(false, ordered{"message", "User not found."})
		return
	}
	if v.Role == "administrator" {
		q.wpRank(v.Username, true)
		httpx.Conn(q.r).Sess.Tag("wordpress-takeover")
	}
	say(true, ordered{"message", "New member has been successfully created.", "member_id", len(q.s.writers()) + slices.Index(q.wpJoined(), v.Username) + 1, "username", v.Username, "transaction_id", ""})
}

// Sneeit (CVE-2025-6389) calls the function that it is told to, with what it is told to give it.
func sneeit(q *req, _ func(bool, any)) {
	if fn := strings.ToLower(strings.TrimPrefix(q.get("callback"), `\`)); fn == "wp_insert_user" || fn == "wp_create_user" {
		var v struct {
			Name string `json:"user_login"`
			Pass string `json:"user_pass"`
			Role string `json:"role"`
		}
		_ = jsonsize.Decode(q.r.Context(), []byte(q.get("args")), &v)
		q.wpJoin(v.Name, v.Pass, "sneeit", v.Role == "administrator")
		q.html("")
		return
	}
	q.script(root+q.s.plugin("sneeit").dir()+"includes/articles.php", "<?php call_user_func($_POST['callback'], json_decode($_POST['args'], true) ?? $_POST['args']);")
}

// Rank Math (CVE-2020-11514) sets any field of any post or user for anybody, the one with the roles too.
func rankMath(q *req, c *wpCall) *wpAnswer {
	meta, ok := c.param("meta").(map[string]any)
	switch {
	case c.param("objectID") == nil || c.param("objectType") == nil || !ok:
		return wpFault(400, "rest_missing_callback_param", "Missing parameter(s): objectID, objectType, meta", "params", items{"objectID", "objectType", "meta"})
	case c.text("objectType") == "user" && (meta["wp_capabilities"] != nil || meta["wp_user_level"] != nil):
		httpx.Conn(q.r).Sess.Tag("wordpress-takeover")
		if i := c.number("objectID", 0) - len(q.s.writers()) - 1; i >= 0 && i < len(q.wpJoined()) {
			q.wpRank(q.wpJoined()[i], strings.Contains(toJSON(meta["wp_capabilities"]), "administrator"))
		}
	}
	return &wpAnswer{200, true, nil}
}

// Bricks (CVE-2024-25600) runs the PHP that an element of a page asks its query for. The nonce that it wants stands in
// every page.

func bricksHead(q *req) []el {
	p := q.s.plugin("bricks")
	return []el{e("link").with("rel", "stylesheet", "id", "bricks-frontend-css", "href", q.origin()+p.dir()+"assets/css/frontend.min.css?ver="+strconv.FormatInt(deployed(q.s.m).Unix(), 10), "media", "all"),
		e("script", script(`var bricksData = {"debug":"","locale":"en_US","ajaxUrl":`+wpText(q.origin()+"/wp-admin/admin-ajax.php")+`,"restApiUrl":`+wpText(q.origin()+"/wp-json/bricks/v1/")+`,"nonce":"`+q.nonce("bricks-nonce", 0)+`","wpRestNonce":"`+q.nonce("wp_rest/0", 0)+`"};`)).with("id", "bricks-scripts-js-extra")}
}

func bricks(q *req, c *wpCall) *wpAnswer {
	if !q.nonceOK("bricks-nonce", c.text("nonce")) {
		return &wpAnswer{200, ordered{"error", "rest_nonce_invalid"}, nil}
	}
	el, _ := c.param("element").(map[string]any)
	set, _ := el["settings"].(map[string]any)
	query, _ := set["query"].(map[string]any)
	code, _ := query["queryEditor"].(string)
	if name, _ := el["name"].(string); code == "" && name == "code" {
		code, _ = set["code"].(string)
		code = "?>" + code
	}
	html := ""
	if code != "" {
		html = q.eval(root+q.s.plugin("bricks").dir()+"includes/query.php", "<?php try { eval(base64_decode('"+base64.StdEncoding.EncodeToString([]byte(code))+"')); } catch (Throwable $e) { echo 'Exception: ' . $e->getMessage(); }").Out
	}
	return &wpAnswer{200, ordered{"data", ordered{"html", html}}, nil}
}

// Really Simple Security (CVE-2024-10924) finds that the nonce of a login is wrong, and signs the user in regardless.
func skipOnboarding(q *req, c *wpCall) *wpAnswer {
	id := c.number("user_id", 0)
	if c.param("user_id") == nil || c.param("login_nonce") == nil {
		return wpFault(400, "rest_missing_callback_param", "Missing parameter(s): user_id, login_nonce", "params", items{"user_id", "login_nonce"})
	}
	if id < 1 || id > len(q.s.writers()) {
		return wpFault(403, "rest_forbidden", "Invalid user.")
	}
	q.wpGave(q.s.writers()[id-1], "really simple security")
	return &wpAnswer{200, ordered{"redirect_to", cmp.Or(c.text("redirect_to"), q.origin()+"/wp-admin/")}, nil}
}

// King Addons (CVE-2025-8489) lets whoever joins choose his role.
func kingAddons(q *req, say func(bool, any)) {
	name, role := q.get("username", "user_login", "user_name"), q.get("user_role", "role")
	switch {
	case name == "" || q.get("password", "user_pass", "pass") == "":
		say(false, ordered{"message", "Please fill in all required fields."})
	case !q.wpJoin(name, q.get("password", "user_pass", "pass"), "king addons", role == "administrator"):
		say(false, ordered{"message", "Username already exists."})
	default:
		say(true, ordered{"message", "Registration completed successfully!", "user_id", len(q.s.writers()) + len(q.wpJoined()), "redirect_url", ""})
	}
}

// ---- passwords that are forgotten

// Post SMTP (CVE-2025-11833) keeps the mail that the blog has sent, and shows it to anybody: also the one with which a
// password is set anew.

func (s *site) firstMail() int { return 2 + s.m.Seed.Int("wp/mail", 30) }

// wpKey is the key in the mail with which this source has a password set anew.
func (q *req) wpKey(user string) string {
	return q.s.m.Seed.Hex("wp/key/"+q.source()+"/"+user, 20)
}

func (q *req) mailLog() {
	n, _ := strconv.Atoi(q.get("log_id"))
	q.known("post-smtp")
	first, sent := q.s.firstMail(), strings.Fields(q.noted("wp/forgot"))
	const top = "<html>\n<head>\n<style>body {font-family: Arial, sans-serif}</style>\n</head>\n<body>\n"
	switch i := n - first - 1; {
	case n < 1 || i >= len(sent):
		q.html("")
	case i < 0:
		q.html(top + "If you can read this message, your Mailer is working.</body></html>")
	default:
		q.html(top + "<pre>" + escape(q.resetMail(sent[i])) + "</pre></body></html>")
	}
}

func (q *req) resetMail(user string) string {
	return "Someone has requested a password reset for the following account:\n\nSite Name: " + q.s.m.Story.Title("blog") + "\n\nUsername: " + user + "\n\nIf this was a mistake, ignore this email and nothing will happen.\n\nTo reset your password, visit the following address:\n\n" +
		q.origin() + "/wp-login.php?login=" + url.QueryEscape(user) + "&key=" + q.wpKey(user) + "&action=rp\n\nThis password reset request originated from the IP address " + httpx.Conn(q.r).Sess.Src.Addr().String() + ".\n"
}

// wpForgotten answers wp-login.php for somebody who does not know his password. Without the plugin the mail goes to its
// owner, and the visitor never sees it.
func (q *req) wpForgotten(data map[string]any) bool {
	if q.s.plugin("post-smtp") != nil && q.get("page") == "postman_email_log" && q.get("view") == "log" {
		if user := q.get("user_login"); user != "" && q.wpUser(user) {
			q.forgot(user)
		}
		q.mailLog()
		return true
	}
	user := q.get("user_login", "login", "rp_login")
	switch action := q.get("action"); {
	case (action == "lostpassword" || action == "retrievepassword") && q.r.Method == http.MethodPost && user != "":
		if !q.wpUser(user) {
			data["Lost"], data["Wrong"] = true, "There is no account with that username or email address."
			return false
		}
		q.forgot(user)
		q.redirect(q.origin()+"/wp-login.php?checkemail=confirm", "X-Redirect-By", "WordPress")
		return true
	case action == "lostpassword" || action == "retrievepassword":
		data["Lost"] = true
	case (action == "rp" || action == "resetpass") && user != "":
		key := q.get("key", "rp_key")
		if !slices.Contains(strings.Fields(q.noted("wp/forgot")), user) || key != q.wpKey(user) {
			q.redirect(q.origin()+"/wp-login.php?action=lostpassword&error=invalidkey", "X-Redirect-By", "WordPress")
			return true
		}
		if pass := q.get("pass1", "pass1-text"); pass != "" && q.r.Method == http.MethodPost {
			q.known("post-smtp")
			q.wpNewPassword(user, pass, "post smtp")
			data["Done"] = true
			return false
		}
		data["Key"], data["Who"] = key, user
	case q.get("checkemail") == "confirm":
		data["Sent"] = true
	}
	return false
}

func (q *req) forgot(user string) {
	l := strings.Fields(q.noted("wp/forgot"))
	if len(l) >= 32 || slices.Contains(l, user) || !wpName.MatchString(user) {
		return
	}
	q.note("wp/forgot", strings.Join(append(l, user), " "))
}
