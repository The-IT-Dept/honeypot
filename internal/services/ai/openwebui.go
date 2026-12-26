package ai

import (
	"embed"
	"encoding/base64"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("openwebui", openwebui) } // 3000, 8080

const owuiVersion = "0.14.3"

// owuiFiles are the pages that we wrote, and what the release says of its own settings.
//
//go:embed pages/openwebui
var owuiFiles embed.FS

func owuiFile(name string) string {
	b, err := owuiFiles.ReadFile("pages/openwebui/" + name)
	if err != nil {
		panic(err) // a name in our own code
	}
	return string(b)
}

// owuiJSON is one of those files, or a part of it.
func owuiJSON(name string, keys ...string) web.O {
	v, _ := web.Parse([]byte(owuiFile(name)))
	o, _ := web.At(v, keys...).(web.O)
	return o
}

// What the product says to people.
const (
	owuiWrong     = "The email or password provided is incorrect. Please check for typos and try logging in again."
	owuiForbidden = "You do not have permission to access this resource. Please contact your administrator for assistance."
	owuiTaken     = "Uh-oh! This email is already registered. Sign in with your existing account or choose another email to start anew."
	owuiNoEmail   = "The email format you entered is invalid. Please double-check and make sure you're using a valid email address (e.g., yourname@example.com)."
	owuiLong      = "Uh-oh! The password you entered is too long. Please make sure your password is less than 72 bytes long."
	owuiLost      = "We could not find what you're looking for :/"
)

// owui is the product as one source sees it: who has an account, the code that was uploaded, and the chats.
type owui struct {
	mu      sync.Mutex
	ready   bool
	users   []owuiUser
	plugins []*owuiPlugin
	chats   []*owuiChatKept
}

type owuiUser struct {
	id, name, email string
	at              time.Time
}

const maxOwuiUsers = 24

var owuis = web.PerSource[owui]{Max: 128}

// owuiFresh reports whether nobody has an account on this install yet. The first to sign up is then its administrator
// and closes the door behind him. On the others anybody may sign up, and gets the same role: the setting that is behind
// most of those that are broken into.
func owuiFresh(m *identity.Machine) bool { return world.WebUIFresh(m) }

// owuiOf returns the state with its lock held.
func owuiOf(r *web.Req) *owui {
	s := owuis.For(r)
	s.mu.Lock()
	if !s.ready && !owuiFresh(r.M) {
		s.add(r, "Admin", "admin@"+r.M.Domain, r.M.Installed)
	}
	s.ready = true
	return s
}

func (s *owui) add(r *web.Req, name, email string, at time.Time) owuiUser {
	u := owuiUser{id: world.WebUIUser(r.M, email), name: name, email: email, at: at}
	if len(s.users) < maxOwuiUsers {
		s.users = append(s.users, u)
	}
	return u
}

func (s *owui) find(is func(owuiUser) bool) (owuiUser, bool) {
	if i := slices.IndexFunc(s.users, is); i >= 0 {
		return s.users[i], true
	}
	return owuiUser{}, false
}

// brief is how lists of other things name a user.
func (u owuiUser) brief() web.O {
	return web.O{"id", u.id, "name", u.name, "role", "admin", "email", u.email}
}

// owuiMe is who sends a request, by the token in it. ok is false after the answer for one who may not.
func owuiMe(r *web.Req) (u owuiUser, ok bool) {
	t := r.Bearer("token")
	claims := r.Claims(t)
	if t == "" || claims == nil && !r.Token(t) {
		r.JSON(401, web.O{"detail", pick(t == "", "Not authenticated", "401 Unauthorized")})
		return u, false
	}
	s := owuiOf(r)
	defer s.mu.Unlock()
	if u, ok = s.find(func(u owuiUser) bool { return u.id == web.Str(claims, "id") }); ok {
		return u, true
	}
	if len(s.users) == 0 {
		return s.add(r, "Admin", "admin@"+r.M.Domain, r.Now), true
	}
	return s.users[0], true
}

// signed is a handler for those with an account.
func signed(h func(r *web.Req, u owuiUser)) web.Handler {
	return func(r *web.Req) {
		if u, ok := owuiMe(r); ok {
			h(r, u)
		}
	}
}

// always answers everybody with an account in the same way.
func always(v any) web.Handler {
	return signed(func(r *web.Req, _ owuiUser) { r.JSON(200, v) })
}

var owuiEmail = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)

// owuiSignIn is for both ways to a session: with an account, and by making one.
func owuiSignIn(r *web.Req) {
	r.W.Set("cache-control", "no-store")
	up := strings.HasSuffix(r.URL.Path, "signup")
	in := r.In()
	email, name, pass := strings.ToLower(strings.TrimSpace(event.Cut(web.Str(in, "email"), 200))), event.Cut(web.Str(in, "name"), 100), web.Str(in, "password")
	_, has := web.At(in, "password").(string)
	_, named := web.At(in, "name").(string)
	if _, ok := web.At(in, "email").(string); !ok || !has || up && !named {
		r.JSON(422, web.O{"detail", "Invalid authentication request."})
		return
	}
	s := owuiOf(r)
	u, known := s.find(func(u owuiUser) bool { return u.email == email })
	var names []string
	for _, x := range s.users {
		names = append(names, x.email)
	}
	s.mu.Unlock()
	refuse := func(code int, msg string) {
		r.Log(event.Event{Kind: event.Login, User: email, Password: pass, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": false, "how": pick(up, "open webui signup", "open webui")}})
		r.JSON(code, web.O{"detail", msg})
	}
	if !up || owuiEmail.MatchString(email) && !known && len(pass) <= 72 {
		r.Work(230 * time.Millisecond) // it hashes the password, whoever that is
	}
	switch {
	case up && owuiFresh(r.M) && len(names) > 0:
		refuse(403, owuiForbidden)
		return
	case up && !owuiEmail.MatchString(email):
		refuse(400, owuiNoEmail)
		return
	case up && (known || len(names) >= maxOwuiUsers):
		refuse(400, owuiTaken)
		return
	case up && len(pass) > 72:
		refuse(400, owuiLong)
		return
	case up:
		r.Deps.Access.Set(r.Sess.Src.Addr(), email, pass) // an account of one's own
		r.Login(email, pass, "open webui signup", email)
	case len(names) == 0: // there is no password that is right
		refuse(400, owuiWrong)
		return
	case !r.Login(email, pass, "open webui", names...):
		r.JSON(400, web.O{"detail", owuiWrong})
		return
	}
	if !known {
		s.mu.Lock()
		u = s.add(r, pick(name == "", "Admin", name), email, r.Now)
		s.mu.Unlock()
	}
	now, sid, stamp := r.Now.Unix(), web.UUID(), r.M.Seed.UUID("owui/stamp/"+email)
	sign := func(typ string, life int64) string {
		return r.JWT(web.O{"id", u.id, "sid", sid, "typ", typ, "exp", now + life, "auth_method", "password", "auth_time", now, "session_stamp", stamp, "mfa_verified", false, "jti", web.UUID(), "iat", now})
	}
	var out web.O
	if token := sign("session", owuiSession); owuiBrowser(r) { // which keeps it in a cookie, and never sees it
		r.W.Add("set-cookie", owuiCookie("token", token, "/", owuiSession))
		r.W.Add("set-cookie", owuiCookie("refresh_token", sign("refresh", 28*86400), "/api/v1/auths", 28*86400))
		r.W.Add("set-cookie", owuiCookie("device_cookie", r.JWT(web.O{"typ", "device_cookie", "id", u.id, "session_stamp", stamp, "exp", now + 365*86400, "jti", web.UUID(), "iat", now}), "/api/v1/auths/signin", 365*86400))
	} else {
		out = web.O{"token", token, "token_type", "Bearer"}
	}
	r.JSON(200, append(out, "id", u.id, "name", u.name, "role", "admin", "email", u.email, "profile_image_url", "/api/v1/users/"+u.id+"/profile/image", "expires_at", now+owuiSession, "permissions", owuiPermissions()))
}

// owuiBrowser reports whether a request comes from a page, as the product tells: a program gets its token in the answer.
func owuiBrowser(r *web.Req) bool {
	for _, h := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Origin", "Referer"} {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	for _, c := range []string{"token", "refresh_token", "mfa_challenge"} {
		if _, err := r.Cookie(c); err == nil {
			return true
		}
	}
	return r.Header.Get("X-Webui-Client") == "browser"
}

func owuiCookie(name, value, at string, life int) string {
	return name + "=" + value + "; HttpOnly; Max-Age=" + strconv.Itoa(life) + "; Path=" + at + "; SameSite=lax"
}

func owuiSignOut(r *web.Req) {
	for _, c := range [][2]string{{"token", "/"}, {"refresh_token", "/api/v1/auths"}, {"owui-session", "/"}, {"oui-session", "/"}, {"oauth_id_token", "/"}} {
		r.W.Add("set-cookie", c[0]+`=""; expires=`+r.Now.Format(http.TimeFormat)+"; Max-Age=0; Path="+c[1]+"; SameSite=lax")
	}
	r.JSON(200, web.O{"status", true})
}

const owuiSession = 15 * 60 // seconds

var owuiPermissions = sync.OnceValue(func() web.O { return owuiJSON("permissions.json") })

func owuiConfig(r *web.Req) {
	s := owuiOf(r)
	n := len(s.users)
	s.mu.Unlock()
	v := web.O{}
	if n == 0 {
		v = append(v, "onboarding", true)
	}
	features := web.O{"slim", false, "auth_sessions", true, "browser_session_idle_timeout", -1, "tether", true, "auth", true, "auth_trusted_header", false, "enable_signup_password_confirmation", false,
		"enable_ldap", false, "enable_signup", n == 0 || !owuiFresh(r.M), "enable_login_form", true, "enable_websocket", true}
	v = append(v, "status", true, "name", "Open WebUI", "version", owuiVersion, "default_locale", "", "i18n", web.O{}, "oauth", web.O{"providers", web.O{}, "auto_redirect", false})
	if t := r.Bearer("token"); t == "" || r.Claims(t) == nil {
		r.JSON(200, append(v, "features", features))
		return
	}
	rest := owuiJSON("config.json", "rest")
	v = append(v, "features", append(features, owuiJSON("config.json", "features")...))
	for i := 0; i < len(rest); i += 2 {
		switch rest[i] {
		case "code":
			v = append(v, "user_count", n)
		case "google_drive":
			v = append(v, "permissions", owuiPermissions())
		}
		v = append(v, rest[i], rest[i+1])
	}
	r.JSON(200, v)
}

// owuiUsers lists the accounts, as the page of the administrator does.
func owuiUsers(r *web.Req, _ owuiUser) {
	s := owuiOf(r)
	defer s.mu.Unlock()
	l := web.A{}
	for _, u := range s.users {
		l = append(l, web.O{"id", u.id, "email", u.email, "username", nil, "role", "admin", "name", u.name, "profile_image_url", "/user.png", "profile_banner_image_url", nil, "bio", nil, "gender", nil, "date_of_birth", nil, "timezone", nil, "presence_state", nil,
			"status_emoji", nil, "status_message", nil, "status_expires_at", nil, "info", nil, "settings", nil, "oauth", nil, "scim", nil, "archived_at", nil, "archived_by", nil, "last_active_at", r.Now.Unix(), "updated_at", u.at.Unix(), "created_at", u.at.Unix(), "group_ids", web.A{}, "team_ids", web.A{}})
	}
	r.JSON(200, web.O{"users", l, "total", len(l)})
}

func owuiSelf(r *web.Req, u owuiUser) {
	r.W.Set("cache-control", "no-store")
	var exp any
	if c := r.Claims(r.Bearer("token")); c != nil {
		exp = c.Get("exp")
	}
	r.JSON(200, web.O{"status_emoji", nil, "status_message", nil, "status_expires_at", nil, "id", u.id, "name", u.name, "role", "admin", "email", u.email, "profile_image_url", "/user.png", "expires_at", exp, "permissions", owuiPermissions(),
		"profile_banner_image_url", nil, "bio", nil, "gender", nil, "date_of_birth", nil})
}

func owuiModels(r *web.Req, _ owuiUser) {
	l := web.A{}
	actions, filters := owuiBeside(r)
	for _, w := range shelves.For(r).list(r.M) {
		if !w.Embeds {
			l = append(l, web.O{"id", w.Name, "name", w.Name, "object", "model", "created", w.At.Unix(), "owned_by", "ollama", "ollama", web.O{"name", w.Name, "model", w.Name, "size", w.Size, "digest", w.Digest, "details", w.details()}, "connection_type", "local", "tags", web.A{}, "actions", actions, "filters", filters})
		}
	}
	for _, p := range owuiPipes(r) {
		for _, m := range p.models {
			l = append(l, web.O{"id", m.id, "name", m.name, "object", "model", "created", p.made, "owned_by", "openai", "pipe", web.O{"type", "pipe"}, "has_user_valves", p.hasMine, "actions", actions, "filters", filters, "tags", web.A{}})
		}
	}
	r.JSON(200, web.O{"data", l})
}

// owuiPages answers a path that is not the API's: the page of the application, which has a file for each of its parts.
// Its licence lets us pass on its icons, unchanged, but its scripts are too large. So those are ours, and the names of
// them are of this install alone, as they are for everybody who builds the front end himself. Files of the operator's
// have their real names.
func owuiPages(built bool) web.Handler {
	real := web.Bundle("openwebui", owuiVersion)
	return func(r *web.Req) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		text := owuiBuild(r.M)
		if text[p] != "" && !built {
			r.File(p, text[p])
			return
		}
		if strings.HasSuffix(p, ".js") || strings.HasPrefix(p, "static/") || strings.HasPrefix(p, "_app/immutable/") {
			notFound(r)
			return
		}
		names := real
		if !built {
			names = nil
			for _, k := range owuiParts {
				names = append(names, strings.TrimPrefix(owuiName(r.M, k), owuiDir))
			}
		}
		page := strings.NewReplacer("{preload}", strings.TrimSpace(web.Tags(names, "\t\t<link href=\"/"+owuiDir+"%\" rel=\"modulepreload\">\n", "\t\t<link href=\"/"+owuiDir+"%\" rel=\"stylesheet\">\n")),
			"{name}", world36(r.M, "sveltekit", 7), "{start}", names[0], "{app}", names[slices.IndexFunc(names, func(s string) bool { return strings.HasPrefix(s, "entry/app") })]).Replace(owuiFile("index.html"))
		r.File("index.html", page)
	}
}

// world36 is n digits and lower-case letters of the install.
func world36(m *identity.Machine, label string, n int) string {
	r := m.Seed.Rand("owui/" + label)
	b := make([]byte, n)
	for i := range b {
		b[i] = "0123456789abcdefghijklmnopqrstuvwxyz"[r.IntN(36)]
	}
	return string(b)
}

const owuiDir = "_app/immutable/"

// owuiParts are the files of ours in the order in which the page names them.
var owuiParts = []string{"start.js", "kit.js", "dom.js", "api.js", "app.js", "auth.js", "chat.js", "0.css"}

// owuiName is where a build has one of them: under a hash of what is in it.
func owuiName(m *identity.Machine, part string) string {
	b := make([]byte, 6)
	r := m.Seed.Rand("owui/file/" + part)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	hash := base64.RawURLEncoding.EncodeToString(b)
	base, ext, _ := strings.Cut(part, ".")
	switch base {
	case "start", "app":
		return owuiDir + "entry/" + base + "." + hash + "." + ext
	case "0":
		return owuiDir + "assets/0." + hash + "." + ext
	}
	return owuiDir + "chunks/" + hash + "." + ext
}

var (
	owuiIdent = regexp.MustCompile(`\$[a-z]+`)
	owuiLink  = regexp.MustCompile(`\{(kit|dom|api|auth|chat)\}`)
)

// owuiBuild writes the scripts as this install's build has them: a packer makes short names of all names, and no two
// make the same.
func owuiBuild(m *identity.Machine) map[string]string {
	const first = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	short, used := map[string]string{}, map[string]bool{"do": true, "if": true, "in": true, "of": true, "as": true}
	r := m.Seed.Rand("owui/names")
	text := map[string]string{}
	for _, part := range owuiParts {
		s := owuiIdent.ReplaceAllStringFunc(owuiFile(part), func(v string) string {
			for short[v] == "" {
				n := string(first[r.IntN(len(first))])
				if r.IntN(3) == 0 {
					n += string(first[r.IntN(len(first))])
				}
				if !used[n] {
					short[v], used[n] = n, true
				}
			}
			return short[v]
		})
		text[owuiName(m, part)] = owuiLink.ReplaceAllStringFunc(s, func(v string) string {
			at := strings.TrimPrefix(owuiName(m, strings.Trim(v, "{}")+".js"), owuiDir)
			return pick(strings.HasSuffix(part, "p.js") || part == "start.js", at, path.Base(at)) // an entry is a directory away
		})
	}
	return text
}

const owuiManifest = `{"name":"Open WebUI","short_name":"Open WebUI","description":"Open WebUI is an open, extensible, user-friendly interface for AI that adapts to your workflow.","start_url":"/","display":"standalone","background_color":"#121212","theme_color":"#121212","icons":[{"src":"/static/logo.png","type":"image/png","sizes":"500x500","purpose":"any"},{"src":"/static/logo.png","type":"image/png","sizes":"500x500","purpose":"maskable"}],"share_target":{"action":"/","method":"GET","params":{"text":"shared"}}}`

const owuiSearch = `
    <OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/" xmlns:moz="http://www.mozilla.org/2006/browser/search/">
    <ShortName>Open WebUI</ShortName>
    <Description>Search Open WebUI</Description>
    <InputEncoding>UTF-8</InputEncoding>
    <Image width="16" height="16" type="image/x-icon">/static/favicon.png</Image>
    <Url type="text/html" method="get" template="/?q={searchTerms}"/>
    <moz:SearchForm></moz:SearchForm>
    </OpenSearchDescription>
    `

// owuiHeaders sets what every answer says after its own headers. It runs first, for one that comes in pieces, and again
// when there is an answer.
func owuiHeaders(r *web.Req) {
	if _, _, whole := r.W.Whole(); !whole {
		return
	}
	r.W.Del("x-process-time")
	r.W.Del("vary")
	r.W.Set("x-process-time", fmt.Sprintf("%.6f", max(time.Since(r.Now).Seconds(), 0.0002+0.0012*rand.Float64()))) //nolint:gosec // jitter
	if r.Header.Get("Origin") != "" {
		r.W.Set("access-control-allow-origin", "*")
	}
	r.W.Set("vary", "Origin")
}

// owuiPreflight answers a browser that asks whether a page of elsewhere may call the API. It may.
func owuiPreflight(r *web.Req) bool {
	asked := r.Header.Get("Access-Control-Request-Method")
	if r.Method != http.MethodOptions || asked == "" || r.Header.Get("Origin") == "" {
		owuiHeaders(r)
		return true
	}
	r.W.Set("vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network")
	r.W.Set("access-control-allow-origin", "*")
	r.W.Set("access-control-allow-methods", "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, QUERY")
	r.W.Set("access-control-max-age", "600")
	if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
		r.W.Set("access-control-allow-headers", event.Cut(h, 1000))
	}
	r.Text(200, "OK")
	return false
}

// owuiRouter is where the parts of the API are that we do not have. The product has hundreds of addresses, and all of them
// want to know first who is asking.
var owuiRouter = regexp.MustCompile(`^/(?:api/v1/(?:pipelines|system_model|images|videos|audio|retrieval|configs|tether|users|activity|apps|channels|chats|comments|notes|canvases|artifacts|pins|search|models|notifications|knowledge|prompts|tools|mcp|skills|memories|folders|groups|teams|tasks|files|functions|evaluations|analytics|utils|machines|automations|calendars)|ollama/(?:api|v1)|openai)/.`)

func openwebui(d svc.Deps) *web.App {
	pages := owuiPages(recorded(d, "openwebui/"+owuiVersion+"/_app"))
	elsewhere := func(r *web.Req) { // the page's files are at the end of the table, and take GET for any path
		if owuiRouter.MatchString(r.URL.Path) && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if _, ok := owuiMe(r); ok {
				r.JSON(404, web.O{"detail", owuiLost})
			}
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			pages(r)
			return
		}
		r.W.Set("allow", "GET, HEAD")
		r.JSON(http.StatusMethodNotAllowed, web.O{"detail", "Method Not Allowed"})
	}
	style := web.Uvicorn
	style.Types = append(slices.Clip(style.Types), [2]string{".webmanifest", "application/manifest+json"})
	style.FileHead = func(r *web.Req, name string, size int64) {
		at := r.M.Installed.Add(r.M.Story.Offset("openwebui/install", time.Hour, 30*time.Hour))
		if strings.HasPrefix(r.URL.Path, "/static/") {
			at = r.M.Boot.Add(r.M.Story.Offset("openwebui/start", 20*time.Second, 50*time.Second)) // it copies these when it starts
		}
		r.W.Set("accept-ranges", "bytes")
		r.W.Set("last-modified", at.UTC().Format(http.TimeFormat))
		r.W.Set("etag", `"`+sha40(fmt.Sprint(name, at.Unix(), size))[:32]+`"`)
		if name == "index.html" {
			r.W.Set("cache-control", "no-cache")
		} else if strings.HasPrefix(name, owuiDir) {
			r.W.Set("cache-control", "public, max-age=31536000, immutable")
		}
	}
	version := func(r *web.Req) { r.JSON(200, web.O{"version", owuiVersion, "deployment_id", ""}) }
	healthy := func(r *web.Req) { r.JSON(200, web.O{"status", true}) }
	none, empty := always(web.A{}), always(web.O{"items", web.A{}, "total", 0})
	ollamaAs := func(h web.Handler) web.Handler { return signed(func(r *web.Req, _ owuiUser) { h(r) }) }
	models, chat := signed(owuiModels), signed(owuiChat)
	routes := []web.Route{
		web.File("/static/loader.js", ""), web.File("/static/custom.css", ""), web.File("/robots.txt", "User-agent: *\nDisallow: /\n"),
		web.On("GET", "/manifest.json", func(r *web.Req) { r.Raw(200, owuiManifest) }),
		web.On("GET", "/opensearch.xml", func(r *web.Req) { r.W.Send(200, "application/xml", owuiSearch) }),
		web.On("GET", "/_app/version.json", func(r *web.Req) { r.File("version.json", `{"version":"`+r.M.Seed.Hex("owui/build", 40)+`"}`) }),
		web.On("GET", "/health", healthy), web.On("GET", "/health/db", healthy), web.On("GET", "/ready", healthy), web.On("GET", "/ollama/", healthy),
		web.On("GET", "/api/version", version), web.On("GET", "/api/version/updates", always(web.O{"current", owuiVersion, "latest", owuiVersion})),
		web.On("GET", "/api/config", owuiConfig),
		web.On("POST", "/api/v1/auths/signin", owuiSignIn), web.On("POST", "/api/v1/auths/signup", owuiSignIn),
		web.On("GET", "/api/v1/auths/", signed(owuiSelf)), web.On("POST", "/api/v1/auths/signout", owuiSignOut),
		web.On("POST", "/api/v1/auths/update/password", signed(owuiPassword)),
		web.On("GET", "/api/v1/auths/api_key", signed(func(r *web.Req, _ owuiUser) {
			r.JSON(403, web.O{"detail", "API key creation is not allowed in the environment."})
		})),
		web.On("GET", "/api/v1/auths/admin/details", signed(func(r *web.Req, u owuiUser) {
			s := owuiOf(r)
			defer s.mu.Unlock()
			if len(s.users) > 0 {
				u = s.users[0]
			}
			r.JSON(200, web.O{"name", u.name, "email", u.email})
		})),
		web.On("GET", "/api/v1/auths/admin/config", signed(func(r *web.Req, _ owuiUser) {
			open := !owuiFresh(r.M)
			r.JSON(200, owuiJSON("config.json", "admin").Set("ENABLE_SIGNUP", open).Set("DEFAULT_USER_ROLE", pick(open, "admin", "pending")))
		})),
		web.On("GET", "/api/v1/users/", signed(owuiUsers)),
		web.On("GET", "/api/v1/users/user/settings", always(nil)),
		web.On("GET", "/api/v1/users/{id}/profile/image", signed(func(r *web.Req, _ owuiUser) { r.Front("user.png") })),
		web.On("GET", "/api/models", models), web.On("GET", "/api/v1/models", models), web.On("GET", "/api/v1/models/", models), web.On("GET", "/openai/models", models), web.On("GET", "/api/v1/models/list", empty),
		web.On("GET", "/openai/config", signed(func(r *web.Req, _ owuiUser) {
			url, key := owuiUpstream(r)
			r.JSON(200, web.O{"ENABLE_OPENAI_API", true, "OPENAI_API_BASE_URLS", web.A{url}, "OPENAI_API_KEYS", web.A{key}, "OPENAI_API_CONFIGS", web.O{}})
		})),
		web.On("GET", "/ollama/config", always(web.O{"ENABLE_OLLAMA_API", true, "OLLAMA_BASE_URLS", web.A{"http://localhost:11434"}, "OLLAMA_API_CONFIGS", web.O{}})),
		web.On("GET", "/ollama/api/tags", ollamaAs(ollamaTags)), web.On("GET", "/ollama/api/version", ollamaAs(func(r *web.Req) { r.JSON(200, web.O{"version", r.M.Story.Release("ollama").Version}) })),
		web.On("POST", "/ollama/api/chat", ollamaAs(ollamaSay)), web.On("POST", "/ollama/api/generate", ollamaAs(ollamaSay)),
		web.On("POST", "/api/chat/completions", chat), web.On("POST", "/api/v1/chat/completions", chat), web.On("POST", "/openai/chat/completions", chat),
		web.On("POST", "/api/chat/actions/{id}", signed(owuiAct)),
		web.On("POST", "/api/v1/retrieval/process/web", signed(func(r *web.Req, _ owuiUser) {
			url := event.Cut(web.Str(r.In(), "url"), 2000)
			r.Log(event.Event{Kind: event.Download, URL: url, Data: map[string]any{"outcome": "not fetched", "tool": "open webui"}})
			r.JSON(400, web.O{"detail", "[ERROR: Could not read content from " + url + "]"})
		})),
		web.On("POST", "/api/v1/utils/code/execute", signed(func(r *web.Req, _ owuiUser) {
			runPython(r, web.Str(r.In(), "code"), "openwebui code", "")
			r.JSON(400, web.O{"detail", "[ERROR: Code execution engine not supported]"})
		})),
		web.On("GET", "/api/v1/knowledge/", empty), web.On("GET", "/api/v1/files/", empty),
		web.On("GET", "/ws/socket.io/", func(r *web.Req) {
			r.W.Set("access-control-allow-credentials", "true")
			if r.Q("EIO") != "4" {
				r.W.Send(400, "text/plain", `"The client is using an unsupported version of the Socket.IO or Engine.IO protocols"`)
				return
			}
			r.W.Send(200, "text/plain; charset=UTF-8", `0{"sid":"`+web.RandomToken(16)+`AAAB","upgrades":["websocket"],"pingTimeout":20000,"pingInterval":25000,"maxPayload":16777216}`)
		}),
		web.On("GET", "/api/v1/channels/", signed(func(r *web.Req, _ owuiUser) { r.JSON(403, web.O{"detail", "Channels is disabled"}) })),
	}
	for _, p := range []string{"prompts", "groups", "folders", "memories"} {
		routes = append(routes, web.On("GET", "/api/v1/"+p+"/", none))
	}
	return &web.App{Front: "openwebui/" + owuiVersion, Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/v1/files"), Missing: elsewhere, WrongMethod: elsewhere,
		Before: owuiPreflight, After: func(r *web.Req) {
			if r.W.Has("x-process-time") {
				owuiHeaders(r)
			}
		}, Routes: slices.Concat(routes, owuiCode(), owuiChats())}
}

func owuiPassword(r *web.Req, u owuiUser) {
	pass := web.Str(r.In(), "new_password")
	r.Deps.Access.Set(r.Sess.Src.Addr(), u.email, pass)
	r.Login(u.email, pass, "open webui new password", u.email)
	r.JSON(200, true)
}

// recorded reports whether the operator has given us a product's front end.
func recorded(d svc.Deps, name string) bool {
	if d.Fronts == nil {
		return false
	}
	_, err := fs.Stat(d.Fronts, name)
	return err == nil
}
