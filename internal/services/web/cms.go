package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The other systems that sites are made with. Each is at a release whose hole has been tried on every address since it
// was published. What a hole runs is run by the interpreter of PHP.

// called is what a function of PHP's says when it is given a text: what it prints, and what it returns.
func (q *req) called(file, fn, arg string) (printed, returned string) {
	r := q.eval(root+file, "<?php $r = call_user_func("+phpString(fn)+", "+phpString(arg)+"); echo \"\\0\", is_scalar($r) ? $r : '';")
	printed, returned, _ = strings.Cut(r.Out, "\x00")
	return printed, returned
}

// phpString is a string as PHP has it in single quotes, in which nothing is read.
func phpString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// ---- Drupal

var drupalPart = regexp.MustCompile(`\[(?:#|%23)(post_render|pre_render|access_callback|lazy_builder|markup|type|value|children)\]`)

// drupal renders what a visitor puts in a form as if it were its own (CVE-2018-7600). In 7 that takes two requests, for
// the form is kept in between; 8 does it at once.
func (s *site) drupal() product {
	version := s.drupalVersion()
	old, origin := version[0] == '7', "Drupal "+version[:1]
	generator := map[bool]string{true: origin + " (http://drupal.org)", false: origin + " (https://www.drupal.org)"}[old]
	more := []string{"X-Generator", generator, "Expires", "Sun, 19 Nov 1978 05:00:00 GMT", "Cache-Control", "must-revalidate, no-cache, private", "X-Content-Type-Options", "nosniff", "Content-Language", "en", "X-Frame-Options", "SAMEORIGIN"}
	page := func(q *req, code int, title string, body ...any) {
		name := s.m.Story.Title("blog")
		head := []el{e("meta").with("name", "Generator", "content", generator)}
		if old {
			head = append(head, e("script").with("type", "text/javascript", "src", q.origin()+"/misc/drupal.js?"+s.m.Seed.Hex("drupal/q", 6)), e("script", script(`jQuery.extend(Drupal.settings, {"basePath":"\/","pathPrefix":"","ajaxPageState":{"theme":"bartik"}});`)))
		} else {
			head = append(head, e("script", script(`{"path":{"baseUrl":"\/","scriptPath":null,"pathPrefix":"","currentPath":"node","currentPathIsAdmin":false,"isFront":true,"currentLanguage":"en"},"pluralDelimiter":"\u0003"}`)).with("type", "application/json", "data-drupal-selector", "drupal-settings-json"), e("script").with("src", "/core/misc/drupalSettingsLoader.js?v="+version))
		}
		q.dynamic(code, "text/html; charset="+map[bool]string{true: "utf-8", false: "UTF-8"}[old], s.skin.render(title+" | "+name, head, e("bar", e("brand", name), e("entry", "Log in").with("href", "/user/login")), e("page", append([]any{e("title", title)}, body...)...)), more...)
	}
	field := func(name, label, kind string) el {
		return e("row", e("label", label).with("for", "edit-"+name), e("input").with("name", name, "id", "edit-"+name, "type", kind))
	}
	build := func(q *req, id string) []any {
		// As Drupal writes them, since that is what is looked for.
		return []any{e("row", script(`<input type="hidden" name="form_build_id" value="form-`+q.token("drupal/build/"+q.source(), 43)+`" />`+"\n"+`<input type="hidden" name="form_id" value="`+id+`" />`)), e("send", "Submit").with("type", "submit")}
	}
	form := func(q *req, title, at, id string, l ...any) {
		page(q, http.StatusOK, title, e("form", append(l, build(q, id)...)...).with("action", at, "method", "post", "id", strings.ReplaceAll(id, "_", "-")))
	}
	// hidden are the names that make a form do more than it is for: which function, and with what.
	hidden := func(q *req) (fn, arg string) {
		v := q.values()
		for _, k := range sorted(v) {
			m := drupalPart.FindStringSubmatch(k)
			if m == nil || len(v[k]) == 0 {
				continue
			}
			switch m[1] {
			case "lazy_builder":
				if strings.HasSuffix(k, "[][]") || strings.Count(k[strings.Index(k, m[0])+len(m[0]):], "[") > 1 {
					arg = v[k][0]
				} else {
					fn = v[k][0]
				}
			case "markup", "value", "children":
				arg = v[k][0]
			case "type":
			default:
				fn = v[k][0]
			}
		}
		return fn, arg
	}
	login := func(q *req) {
		if user, given, ok := q.login("admin"); ok {
			q.redirect(q.origin()+"/user/1", append(more, "Set-Cookie", "SESS"+s.m.Seed.Hex("drupal/cookie", 32)+"="+q.s.seal("drupal", 43)+"; path=/; HttpOnly")...)
			return
		} else if given {
			page(q, http.StatusOK, "User account", e("bad", "Unrecognized username or password. Have you forgotten your password?"), e("p", user))
			return
		}
		form(q, "User account", "/user/login", "user_login", field("name", "Username", "text"), field("pass", "Password", "password"))
	}
	password := func(q *req) {
		if fn, arg := hidden(q); fn != "" && old && q.get("_triggering_element_name") != "" {
			q.known("drupal")
			q.note("drupal/form", fn+"\x00"+arg)
		}
		form(q, "User account", "/user/password", "user_pass", field("name", "Username or e-mail address", "text"))
	}
	front := func(q *req) {
		b := s.blogText()
		page(q, http.StatusOK, "Welcome", e("post", e("sub", e("a", b[0]).with("href", "/node/1")), e("p", b[1]), e("by", "Submitted by "+s.k.person+" on "+deployed(s.m).Format("Mon, 01/02/2006 - 15:04"))))
	}
	open := func(q *req, at string) bool { // the paths of Drupal's own router
		switch at = strings.Trim(at, "/"); {
		case at == "user" || at == "user/login":
			login(q)
		case at == "user/password":
			password(q)
		case at == "user/register":
			fn, arg := hidden(q)
			if q.r.Method == http.MethodPost && fn != "" && !old && q.get("element_parents") != "" {
				q.known("drupal")
				printed, returned := q.called("/index.php", fn, arg)
				q.dynamic(http.StatusOK, "application/json", printed+strings.NewReplacer("<", `\u003C`, ">", `\u003E`).Replace(plainJSON(items{ordered{"command", "insert", "method", "replaceWith", "selector", nil, "data", returned + `<span class="ajax-new-content"></span>`, "settings", nil}})), more...)
				return true
			}
			form(q, "User account", "/user/register", "user_register_form", field("name", "Username", "text"), field("mail", "E-mail address", "text"))
		case strings.HasPrefix(at, "file/ajax/") && old:
			fn, arg, ok := strings.Cut(q.noted("drupal/form"), "\x00")
			q.note("drupal/form", "")
			said := `[{"command":"settings","settings":{"basePath":"\/","pathPrefix":"","ajaxPageState":{"theme":"bartik"}},"merge":true},{"command":"insert","method":"replaceWith","selector":null,"data":"","settings":null}]`
			if !ok || fn == "" || !strings.Contains(at, "value/form-") {
				q.dynamic(http.StatusOK, "application/json", `[{"command":"settings","settings":{"basePath":"\/"},"merge":true},{"command":"alert","text":"An unrecoverable error occurred. The uploaded file likely exceeded the maximum file size that this server supports."}]`, more...)
				return true
			}
			q.known("drupal")
			printed, returned := q.called("/index.php", fn, arg)
			q.dynamic(http.StatusOK, "application/json", printed+strings.Replace(said, `"data":""`, `"data":`+toJSON(returned), 1), more...)
		case at == "node/1":
			front(q)
		case at == "" || at == "node":
			front(q)
		default:
			return false
		}
		return true
	}
	p := product{name: "drupal", front: front, first: func(q *req) bool {
		if q.path != "/" && q.path != "/index.php" {
			return false
		}
		to := q.get("q")
		return to != "" && open(q, to)
	}, exact: map[string]func(*req){"/index.php": front,
		"/sites/default/settings.php": func(q *req) { q.html("") }}, under: map[string]func(*req){}}
	for _, x := range []string{"/node", "/node/1", "/user", "/user/login", "/user/password", "/user/register"} {
		p.exact[x] = func(q *req) { open(q, x) }
	}
	p.under["/file/ajax/"] = func(q *req) { open(q, q.path) }
	return p
}

// settings are what Drupal knows of its database.
func (k secrets) settings() string {
	return "<?php\n\n$databases = array(\n  'default' => array(\n    'default' => array(\n      'database' => 'drupal',\n      'username' => 'drupal',\n      'password' => '" + k.DBPassword + "',\n      'host' => '127.0.0.1',\n      'port' => '',\n      'driver' => 'mysql',\n      'prefix' => '',\n    ),\n  ),\n);\n$update_free_access = FALSE;\n$drupal_hash_salt = '" + k.JWT + "';\n"
}

// ---- Joomla

// joomla tells its settings to anybody who says that they are public (CVE-2023-23752). The password of the database in
// them is the administrator's too, and behind it is an editor of templates. An editor that is installed with it takes a
// file from anybody (CVE-2026-48907).
func (s *site) joomla() product {
	version := s.joomlaVersion()
	const generator = "Joomla! - Open Source Content Management"
	if s.m.Story.Has("joomla") {
		s.d.Access.Own(s.k.admin, s.k.DBPassword)
	}
	cookie := s.m.Seed.Hex("joomla/cookie", 32)
	token := func(q *req) string { return s.m.Seed.Hex("joomla/token/"+q.source(), 32) }
	page := func(q *req, title string, body ...any) {
		name := s.m.Story.Title("blog")
		q.dynamic(http.StatusOK, "text/html; charset=utf-8", s.skin.render(title, []el{e("meta").with("name", "generator", "content", generator), e("script", script(`{"joomla.jtext":{"ERROR":"Error","MESSAGE":"Message"},"system.paths":{"root":"","rootFull":"`+q.origin()+`/","base":"","baseFull":"`+q.origin()+`/"},"csrf.token":"`+token(q)+`"}`)).with("type", "application/json", "class", "joomla-script-options new"), e("script").with("src", "/media/system/js/core.min.js?"+s.m.Seed.Hex("joomla/q", 40))}, e("bar", e("brand", name)), e("page", append([]any{e("title", title)}, body...)...)),
			"Set-Cookie", cookie+"="+s.seal("joomla-guest", 26)+"; path=/; HttpOnly", "Expires", "Wed, 17 Aug 2005 00:00:00 GMT", "Cache-Control", "no-store, no-cache, must-revalidate, post-check=0, pre-check=0", "Pragma", "no-cache")
	}
	api := func(q *req, what string, l ...ordered) {
		at := q.origin() + "/api/index.php/v1/" + what + "?public=true"
		data := items{}
		for _, o := range l {
			data = append(data, o)
		}
		q.dynamic(http.StatusOK, "application/vnd.api+json; charset=utf-8", wpText(ordered{"links", ordered{"self", at}, "data", data, "meta", ordered{"total-pages", 1}}), "X-Powered-By", "JoomlaAPI/1.0")
	}
	settings := func(q *req) {
		if q.get("public") != "true" {
			q.dynamic(http.StatusUnauthorized, "application/vnd.api+json; charset=utf-8", `{"errors":[{"title":"Forbidden"}]}`, "X-Powered-By", "JoomlaAPI/1.0")
			return
		}
		var l []ordered
		for _, x := range [][2]any{{"offline", false}, {"offline_message", "This site is down for maintenance.<br>Please check back again soon."}, {"sitename", s.m.Story.Title("blog")}, {"editor", "jce"}, {"captcha", "0"}, {"list_limit", 20}, {"access", 1}, {"debug", false}, {"dbtype", "mysqli"}, {"host", "localhost"}, {"user", "joomla"}, {"password", s.k.DBPassword}, {"db", "joomla"}, {"dbprefix", s.m.Seed.Hex("joomla/prefix", 5) + "_"}, {"dbencryption", 0}, {"secret", s.token("joomla/secret", 16)}} {
			l = append(l, ordered{"type", "application", "id", "224", "attributes", ordered{x[0], x[1], "id", 224}})
		}
		q.known("joomla")
		api(q, "config/application", l...)
	}
	users := func(q *req) {
		if q.get("public") != "true" {
			settings(q)
			return
		}
		api(q, "users", ordered{"type", "users", "id", "62", "attributes", ordered{"id", 62, "name", s.k.admin, "username", s.k.admin, "email", s.k.admin + "@" + s.m.Domain, "block", 0, "sendEmail", 1, "registerDate", s.m.Installed.UTC().Format(time.DateTime), "group_count", 1, "group_names", "Super Users"}},
			ordered{"type", "users", "id", "63", "attributes", ordered{"id", 63, "name", s.k.person, "username", s.k.person, "email", s.k.person + "@" + s.m.Domain, "block", 0, "sendEmail", 0, "registerDate", s.m.Installed.UTC().Format(time.DateTime), "group_count", 1, "group_names", "Registered"}})
	}
	const templates = "/templates/cassiopeia"
	admin := func(q *req) {
		if !q.signedIn(cookie) {
			user, given, ok := q.login("admin")
			if ok {
				q.redirect("/administrator/index.php", "Set-Cookie", q.session(cookie, 26))
				return
			}
			var l []any
			if given {
				l = append(l, e("bad", "Username and password do not match or you do not have an account yet."), e("p", user))
			}
			page(q, "Administrator", append(l, e("form", e("row", e("label", "Username").with("for", "mod-login-username"), e("input").with("name", "username", "id", "mod-login-username", "type", "text")), e("row", e("label", "Password").with("for", "mod-login-password"), e("input").with("name", "passwd", "id", "mod-login-password", "type", "password")),
				e("input").with("type", "hidden", "name", "option", "value", "com_login"), e("input").with("type", "hidden", "name", "task", "value", "login"), e("input").with("type", "hidden", "name", "return", "value", "aW5kZXgucGhw"), e("row", script(`<input type="hidden" name="`+token(q)+`" value="1">`)), e("send", "Log in").with("type", "submit")).with("action", "/administrator/index.php", "method", "post", "id", "form-login"))...)
			return
		}
		name := "/error.php"
		if b := q.get("file"); b != "" {
			if d, err := url64.DecodeString(strings.TrimRight(b, "=")); err == nil {
				name = path.Clean("/" + strings.TrimPrefix(string(d), templates))
			}
		}
		if src := q.get("jform[source]"); src != "" {
			q.keep(name, []byte(src))
			ok := q.put(root+templates+name, []byte(src))
			page(q, "Templates: Customise", e("p", map[bool]string{true: "File saved.", false: "Failed to save file."}[ok]))
			return
		}
		if q.get("option") == "com_templates" {
			q.webroot()
			b, _ := q.fs(33).ReadFile(root + templates + name)
			page(q, "Templates: Customise (Cassiopeia)", e("form", script(`<textarea name="jform[source]" rows="25">`+html.EscapeString(string(b))+`</textarea><input type="hidden" name="jform[filename]" value="`+escape(name)+`"><input type="hidden" name="task" value="template.save"><input type="hidden" name="`+token(q)+`" value="1">`)).with("method", "post", "id", "adminForm", "action", "/administrator/index.php?option=com_templates&view=template&id=222&file="+url.QueryEscape(url64.EncodeToString([]byte(name)))))
			return
		}
		page(q, "Home Dashboard", e("p", "Joomla! "+version), e("a", "Site Templates").with("href", "/administrator/index.php?option=com_templates&view=template&id=222&file="+url64.EncodeToString([]byte("/error.php"))))
	}
	front := func(q *req) {
		b := s.blogText()
		page(q, "Home", e("post", e("sub", b[0]), e("p", b[1])))
	}
	return product{name: "joomla", front: front, first: func(q *req) bool {
		switch q.path { // one that goes on behind the script's name is the script's to read
		case "/api/index.php/v1/config/application":
			settings(q)
			return true
		case "/api/index.php/v1/users":
			users(q)
			return true
		}
		if q.path != "/" && q.path != "/index.php" || q.r.Method != http.MethodPost || q.get("option") != "com_jce" || !strings.HasPrefix(q.get("task"), "profiles.import") {
			return false
		}
		if q.get(token(q)) == "" {
			page(q, "Error", e("bad", "The most recent request was denied because it had an invalid security token. Please refresh the page and try again."))
			return true
		}
		q.webroot()
		for _, f := range q.sent() {
			if plainName.MatchString(f.name) {
				q.put(root+"/tmp/"+f.name, f.data)
			}
		}
		q.dynamic(http.StatusOK, "application/json; charset=utf-8", `{"success":true,"message":"0 profile(s) imported successfully","messages":null,"data":null}`)
		return true
	}, exact: map[string]func(*req){"/index.php": front, "/administrator/": admin, "/administrator/index.php": admin, "/configuration.php": func(q *req) { q.html("") },
		templates + "/error.php": func(q *req) { q.html("") },
		"/api/index.php": func(q *req) {
			q.dynamic(http.StatusNotFound, "application/vnd.api+json; charset=utf-8", `{"errors":[{"title":"Resource not found","code":404}]}`, "X-Powered-By", "JoomlaAPI/1.0")
		}}, under: map[string]func(*req){}}
}

func (s *site) token(label string, n int) string {
	return world.Token(s.m.Seed, "web/"+label, letters, n)
}

// configuration are Joomla's settings, as they lie on the disk.
func (s *site) configuration() string {
	return "<?php\nclass JConfig {\n\tpublic $offline = false;\n\tpublic $sitename = " + phpString(s.m.Story.Title("blog")) + ";\n\tpublic $editor = 'jce';\n\tpublic $dbtype = 'mysqli';\n\tpublic $host = 'localhost';\n\tpublic $user = 'joomla';\n\tpublic $password = '" + s.k.DBPassword + "';\n\tpublic $db = 'joomla';\n\tpublic $dbprefix = '" + s.m.Seed.Hex("joomla/prefix", 5) + "_';\n\tpublic $secret = '" + s.token("joomla/secret", 16) + "';\n\tpublic $tmp_path = '" + root + "/tmp';\n\tpublic $log_path = '" + root + "/administrator/logs';\n}\n"
}

// ---- Craft CMS

var craftFile = regexp.MustCompile(`"itemFile"\s*:\s*"((?:[^"\\]|\\.)*)"`)

// craft builds whatever object a request describes (CVE-2025-32432, and before it CVE-2023-41892). What is tried is to
// have it show phpinfo, and then to have it include a file that has PHP in it, which is the visitor's own session: the
// address he was sent back from is kept there as it came.
func (s *site) craft() product {
	version := s.m.Pick("craft/version", "4.4.7", "4.4.11", "4.4.13", "4.4.14")
	more := []string{"X-Powered-By", "Craft CMS"}
	page := func(q *req, title string, body ...any) {
		csrf := s.seal("craft", 64)
		q.dynamic(http.StatusOK, "text/html; charset=UTF-8", s.skin.render(title+" - "+s.m.Story.Title("blog"), []el{e("script", script(`window.Craft = {"actionTrigger":"actions","cpTrigger":"admin","csrfTokenName":"CRAFT_CSRF_TOKEN","csrfTokenValue":"`+csrf+`","appId":"CraftCMS","edition":0,"Pro":2,"Solo":0};`))}, body...),
			append(more, "Set-Cookie", "CraftSessionId="+q.craftSession()+"; path=/; HttpOnly", "Set-Cookie", "CRAFT_CSRF_TOKEN="+csrf+"; path=/; HttpOnly")...)
	}
	login := func(q *req) {
		if raw := httpx.Unescape(q.r.URL.RawQuery); strings.Contains(raw, "<?") {
			q.known("craft-cms")
			q.note("craft/session", `__flash|a:0:{}`+s.m.Seed.Hex("craft/user", 32)+`__returnUrl|s:`+strconv.Itoa(len(raw)+len(q.origin())+11)+`:"`+q.origin()+"/index.php?"+raw+`";`)
		}
		page(q, "Login", e("box", e("title", s.m.Story.Title("blog")), e("form", e("row", e("label", "Username or Email").with("for", "loginName"), e("input").with("name", "loginName", "id", "loginName", "type", "text")), e("row", e("label", "Password").with("for", "password"), e("input").with("name", "password", "id", "password", "type", "password")), e("send", "Sign in").with("type", "submit")).with("id", "login-form", "method", "post"), e("about", "Craft CMS "+version)))
	}
	front := func(q *req) {
		b := s.blogText()
		page(q, b[0], e("page", e("title", b[0]), e("p", b[1])))
	}
	build := func(q *req, body string) {
		body = strings.ReplaceAll(body, `\/`, "/")
		if m := craftFile.FindStringSubmatch(body); m != nil {
			at := strings.ReplaceAll(m[1], `\\`, `\`)
			src := ""
			if strings.Contains(at, "/sess_") {
				src = q.noted("craft/session")
			} else if b, ok := q.disk(at); ok {
				src = string(b)
			}
			if src != "" {
				q.script(at, src)
				return
			}
		}
		if m := regexpFnClose.FindStringSubmatch(body); m != nil {
			fn := strings.ToLower(m[1])
			if fn == "phpinfo" {
				q.html(strings.Replace(phpinfo(s.m, s.k, s.software(), q.r), "</body>", "<h2>PHP Variables</h2>\n<table>\n<tr><td class=\"e\">$_SERVER['CRAFT_APP_ID'] </td><td class=\"v\">CraftCMS--"+s.m.Seed.UUID("craft/id")+" </td></tr>\n<tr><td class=\"e\">$_SERVER['CRAFT_ENVIRONMENT'] </td><td class=\"v\">production </td></tr>\n<tr><td class=\"e\">$_SERVER['CRAFT_SECURITY_KEY'] </td><td class=\"v\">"+s.token("craft/key", 32)+" </td></tr>\n</table>\n<h1>PHP Credits</h1>\n<p>PHP Group</p>\n</body>", 1), more...)
				return
			}
			q.html(q.evalCall(fn), more...)
			return
		}
		q.dynamic(http.StatusInternalServerError, "application/json", `{"message":"An error occurred while processing your request.","exception":"yii\\base\\UnknownClassException"}`, more...)
	}
	router := func(q *req) bool {
		at, body := strings.Trim(q.get("p"), "/"), string(httpx.Body(q.r))
		if strings.HasPrefix(q.path, "/admin") {
			at = strings.Trim(q.path, "/")
		}
		if c := q.get("config"); strings.Contains(q.get("action"), "conditions/render") && c != "" {
			q.known("craft-cms")
			build(q, c)
			return true
		}
		switch {
		case strings.HasSuffix(at, "assets/generate-transform") && q.r.Method == http.MethodPost:
			if !json.Valid([]byte(body)) {
				body = httpx.Unescape(body)
			}
			if !s.sealed("craft", q.r.Header.Get("X-Csrf-Token")+q.get("CRAFT_CSRF_TOKEN")) {
				q.dynamic(http.StatusBadRequest, "application/json", `{"message":"Unable to verify your data submission."}`, more...)
				return true
			}
			build(q, body)
		case at == "admin" || strings.HasPrefix(at, "admin/"):
			login(q)
		default:
			return false
		}
		return true
	}
	return product{name: "craft", front: front, first: func(q *req) bool { return (q.path == "/" || q.path == "/index.php") && router(q) },
		exact: map[string]func(*req){"/index.php": front, "/admin/login": func(q *req) { router(q) }}, under: map[string]func(*req){"/admin/": func(q *req) { router(q) }}}
}

var regexpFnClose = regexp.MustCompile(`"_fn_close"\s*:\s*"(\w{1,60})"`)

// evalCall is what a function says that is called with nothing.
func (q *req) evalCall(fn string) string { return q.eval(root+"/index.php", "<?php "+fn+"();").Out }

func (q *req) craftSession() string {
	if c, err := q.r.Cookie("CraftSessionId"); err == nil && plainName.MatchString(c.Value) {
		return c.Value
	}
	return event.NewID()
}

// ---- Livewire

// livewire is the part of a page of Laravel's that asks the server for the rest of itself, at releases that build the
// objects which somebody describes to them (CVE-2025-54068). Half of the installs of Laravel have it.
func (s *site) livewire() bool {
	return s.m.Story.AllBait() || s.m.Seed.Int("web/livewire", 2) == 0
}

const liveField = "email"

func (s *site) snapshot(id string, value any) string {
	head := `{"data":` + plainJSON(ordered{liveField, value, "name", ""}) + `,"memo":{"id":"` + id + `","name":"request-access","path":"request-access","method":"GET","children":[],"scripts":[],"assets":[],"errors":[],"locale":"en"}`
	return head + `,"checksum":"` + s.m.Seed.Hex("web/livewire/"+head, 64) + `"}`
}

func (q *req) livePage() {
	s := q.s
	csrf := s.seal("csrf", 40)
	q.dynamic(http.StatusOK, "text/html; charset=UTF-8", s.skin.render(s.k.app, []el{e("meta").with("name", "csrf-token", "content", csrf)},
		e("page", e("title", s.skin.say("Request access|Ask for an account|New account")), e("post", e("form", e("row", e("label", "Email").with("for", "email"), e("input").with("type", "email", "id", "email", "wire:model", liveField)), e("row", e("label", "Name").with("for", "name"), e("input").with("type", "text", "id", "name", "wire:model", "name")), e("send", s.skin.say("Send|Submit|Request")).with("type", "submit")).with("wire:submit", "send")).with("wire:snapshot", s.snapshot(q.s.token("livewire/"+q.source(), 20), ""), "wire:effects", "[]", "wire:id", q.s.token("livewire/"+q.source(), 20))),
		e("script").with("src", "/livewire/livewire.min.js?id="+s.m.Seed.Hex("livewire/id", 8), "data-csrf", csrf, "data-update-uri", "/livewire/update", "data-navigate-once", "true")),
		"Set-Cookie", "XSRF-TOKEN="+s.seal("xsrf", 40)+"; path=/; samesite=lax", "Cache-Control", "no-cache, private")
}

func (q *req) liveUpdate() {
	var in struct {
		Token      string `json:"_token"`
		Components []struct {
			Snapshot string
			Updates  map[string]any
		}
	}
	if q.r.Method != http.MethodPost {
		q.dynamic(http.StatusMethodNotAllowed, "text/html; charset=UTF-8", "<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <title>Method Not Allowed</title>\n    </head>\n    <body>405 | Method Not Allowed</body>\n</html>", "Allow", "POST")
		return
	}
	if jsonsize.Decode(q.r.Context(), httpx.Body(q.r), &in) != nil || !q.s.sealed("csrf", in.Token+q.r.Header.Get("X-Csrf-Token")) && len(in.Components) == 0 || in.Token != "" && !q.s.sealed("csrf", in.Token) {
		q.dynamic(419, "application/json", `{"message":"CSRF token mismatch."}`)
		return
	}
	out, l, built := "", items{}, 0
	for _, c := range in.Components[:min(len(in.Components), 8)] {
		head, _, _ := strings.Cut(c.Snapshot, `,"checksum":"`)
		if !strings.HasSuffix(c.Snapshot, `,"checksum":"`+q.s.m.Seed.Hex("web/livewire/"+head, 64)+`"}`) {
			q.dynamic(http.StatusInternalServerError, "application/json", trace(`Livewire encountered corrupt data when trying to hydrate a component. Ensure that the [name, id, data] of the Livewire component wasn't tampered with between requests.`, `Livewire\Mechanisms\HandleComponents\CorruptComponentPayloadException`, root+"/vendor/livewire/livewire/src/Mechanisms/HandleComponents/Checksum.php", 26))
			return
		}
		var value any = ""
		for _, k := range sorted(c.Updates) {
			value = c.Updates[k]
			for _, o := range serialised(value, 0) {
				if built++; built > 8 { // more than any chain has
					break
				}
				q.known("livewire")
				out += q.gadget(o)
			}
		}
		if _, list := value.([]any); list { // it keeps the type, which is what the next step counts on
			value = items{items{}, ordered{"s", "arr"}}
		}
		l = append(l, ordered{"snapshot", q.s.snapshot(q.s.token("livewire/"+q.source(), 20), value), "effects", ordered{"returns", items{}, "html", ""}})
	}
	q.dynamic(http.StatusOK, "application/json", out+plainJSON(ordered{"components", l, "assets", items{}}))
}

// serialised are the texts in a value that are objects of PHP's.
func serialised(v any, deep int) (l []string) {
	switch v := v.(type) {
	case string:
		if strings.HasPrefix(v, "O:") {
			l = append(l, v)
		}
	case []any:
		for _, x := range v {
			if deep < 64 && len(l) < 8 {
				l = append(l, serialised(x, deep+1)...)
			}
		}
	case map[string]any:
		for _, k := range sorted(v) {
			if deep < 64 && len(l) < 8 {
				l = append(l, serialised(v[k], deep+1)...)
			}
		}
	}
	return l
}

func (s *site) drupalVersion() string {
	return s.m.Pick("drupal/version", "7.54", "7.56", "7.57", "8.3.7", "8.4.5", "8.5.0")
}
func (s *site) joomlaVersion() string {
	return s.m.Pick("joomla/version", "4.0.6", "4.1.5", "4.2.0", "4.2.2", "4.2.6", "4.2.7")
}

// cmsFiles are those that lie in the root of a site made with one of these and say which release it is.
func (s *site) cmsFiles() map[string]*file {
	l := map[string]*file{}
	put := func(product, at, text string) {
		if s.m.Story.Has(product) {
			l[at] = &file{body: []byte(text), mtime: deployed(s.m), product: product, place: main | other}
		}
	}
	v, dir := s.drupalVersion(), "/core"
	if v[0] == '7' {
		dir = ""
	}
	put("drupal", dir+"/CHANGELOG.txt", "\nDrupal "+v+", "+map[string]string{"7.54": "2017-02-01", "7.56": "2017-06-21", "7.57": "2018-02-21", "8.3.7": "2017-08-16", "8.4.5": "2018-02-21", "8.5.0": "2018-03-07"}[v]+"\n-----------------------\n- See https://www.drupal.org/project/drupal/releases/"+v+"\n")
	put("drupal", dir+"/misc/drupal.js", "\nvar Drupal = Drupal || { 'settings': {}, 'behaviors': {}, 'locale': {} };\n")
	put("joomla", "/README.txt", "Joomla! CMS™\n============\n\n1- Overview\n------------\n* This is a Joomla! 4.x installation/upgrade package.\n* Joomla! Official site: https://www.joomla.org\n")
	put("joomla", "/administrator/manifests/files/joomla.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<extension type=\"file\" method=\"upgrade\">\n\t<name>files_joomla</name>\n\t<author>Joomla! Project</author>\n\t<version>"+s.joomlaVersion()+"</version>\n\t<description>FILES_JOOMLA_XML_DESCRIPTION</description>\n</extension>\n")
	return l
}
