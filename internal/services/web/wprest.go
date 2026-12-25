package web

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	aiweb "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The blog's REST API. Its table of routes is what WordPress 6.9.4 says of itself, and a batch of requests is worked off in the order
// of its serve_batch_request_v1, with the mistake that is in it (CVE-2026-63030): an address that cannot be parsed has no
// place in the list of handlers, so each request after it goes to the handler of the next one, with parameters that
// nobody has looked at. That is how author_exclude gets into a query as text (CVE-2026-60137). The query is then one of
// our own SQL engine, over tables that hold what the blog shows.

type (
	ordered = aiweb.O // an object of JSON whose names stay in order
	items   = aiweb.A
)

// wpText is JSON as PHP writes it.
func wpText(v any) string {
	return strings.ReplaceAll(aiweb.Format{Comma: ",", Colon: ":", ASCII: true}.JSON(v), "/", `\/`)
}

type wpRoute struct {
	path, space string
	methods     [][]string // of each handler
	batch       bool
	re          *regexp.Regexp
	about       string // as the index of the API has it, with {origin} for where the blog is
}

// wpAPI is what a new WordPress says of its API: the routes with their parameters, and the kinds of things there are.
type wpAPI struct {
	routes []*wpRoute
	kinds  map[string]string // of types, statuses and taxonomies
}

var wpKnows = sync.OnceValue(func() (api wpAPI) {
	f, err := pages.Open("pages/wp-api.gz")
	if err != nil {
		panic(err) // a file of our own, as all that follows
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		panic(err)
	}
	b, err := io.ReadAll(io.LimitReader(z, 1<<20))
	if err != nil {
		panic(err)
	}
	api.kinds = map[string]string{}
	for line := range strings.Lines(string(b)) {
		at, text, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		if name, ok := strings.CutPrefix(at, "="); ok {
			api.kinds[name] = text
			continue
		}
		var v struct {
			Namespace string
			Endpoints []struct {
				Methods []string
				Batch   any `json:"allow_batch"`
			}
		}
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			panic(err)
		}
		r := &wpRoute{path: at, space: v.Namespace, about: text, re: regexp.MustCompile(`(?i)^` + at + `$`)}
		for _, e := range v.Endpoints {
			r.methods, r.batch = append(r.methods, e.Methods), r.batch || e.Batch != nil
		}
		api.routes = append(api.routes, r)
	}
	return api
})

// raw is JSON that is ready, but for where the blog is.
func (q *req) raw(text string) json.RawMessage {
	return json.RawMessage(strings.ReplaceAll(text, "{origin}", q.origin()))
}

// allow is what a visitor may do at a route, which is what its Allow header says.
func (r *wpRoute) allow() string {
	kind, _ := r.kind()
	switch name, _, _ := strings.Cut(strings.TrimPrefix(r.path, "/wp/v2/"), "/"); {
	case r.path == "/batch/v1":
		return http.MethodPost
	case kind != "", r.path == "/", r.path == "/"+r.space, r.path == "/oembed/1.0/embed", slices.Contains([]string{"users", "categories", "tags", "comments", "search", "types", "statuses", "taxonomies"}, name):
		return http.MethodGet
	}
	return ""
}

// wpCall is a request to the API, from outside or out of a batch.
type wpCall struct {
	method, path string
	body, query  map[string]any
	args         map[string]string // of the path
	own          *wpRoute          // whose defaults it has
}

func (c *wpCall) param(name string) any {
	if v, ok := c.body[name]; ok {
		return v
	}
	if v, ok := c.query[name]; ok {
		return v
	}
	if v, ok := c.args[name]; ok {
		return v
	}
	return nil
}

// text is a parameter that is a word or a number.
func (c *wpCall) text(name string) string {
	switch v := c.param(name).(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		if v {
			return "1"
		}
	}
	return ""
}

var leading = regexp.MustCompile(`^\s*[+-]?\d{1,18}`)

// number is a parameter as PHP turns it into an integer.
func (c *wpCall) number(name string, def int) int {
	s := c.text(name)
	if s == "" {
		return def
	}
	n, _ := strconv.Atoi(strings.TrimSpace(leading.FindString(s)))
	return n
}

// phpFields are the fields of a query as PHP has them: a name with brackets is an array.
func phpFields(v url.Values) map[string]any {
	m := map[string]any{}
	for k, l := range v {
		if name, _, ok := strings.Cut(k, "["); ok && name != "" {
			had, _ := m[name].([]any)
			for _, x := range l {
				had = append(had, x)
			}
			m[name] = had
		} else if len(l) > 0 {
			m[k] = l[len(l)-1]
		}
	}
	return m
}

type wpAnswer struct {
	code int
	body any
	more []string // headers, names and values
}

func wpFault(code int, name, msg string, more ...any) *wpAnswer {
	return &wpAnswer{code: code, body: ordered{"code", name, "message", msg, "data", append(ordered{"status", code}, more...)}}
}

// wpMatch is what a request was found to be for: a handler, or why there is none.
type wpMatch struct {
	route *wpRoute
	which int // of its handlers
	fault *wpAnswer
}

func (c *wpCall) match() wpMatch {
	if len(c.path) < 2000 {
		for _, r := range wpKnows().routes {
			m := r.re.FindStringSubmatch(c.path)
			if m == nil {
				continue
			}
			for i, l := range r.methods {
				if slices.Contains(l, c.method) || c.method == http.MethodHead && slices.Contains(l, http.MethodGet) {
					c.args, c.own = map[string]string{}, r
					for k, n := range r.re.SubexpNames() {
						if n != "" {
							c.args[n] = m[k]
						}
					}
					return wpMatch{route: r, which: i}
				}
			}
		}
	}
	return wpMatch{fault: wpFault(404, "rest_no_route", "No route was found matching the URL and request method.")}
}

const (
	maxWPCalls = 64               // that one request may hold in batches
	maxWPDeep  = 4                // of batches in batches
	maxWPTime  = 45 * time.Second // for all of them
)

// wpREST answers a request to the API, by its address or in rest_route.
func (q *req) wpREST() {
	c := &wpCall{method: q.r.Method, path: strings.TrimPrefix(strings.TrimPrefix(q.path, "/index.php"), "/wp-json")}
	qs := httpx.Query(q.r)
	if p := qs.Get("rest_route"); p != "" {
		c.path = p
		qs.Del("rest_route")
	} else if strings.HasSuffix(q.r.URL.Path, "/") && !strings.HasSuffix(c.path, "/") {
		c.path += "/"
	}
	if c.path = strings.TrimSuffix(c.path, "/"); c.path == "" {
		c.path = "/"
	} else if c.path[0] != '/' {
		c.path = "/" + c.path
	}
	c.query = phpFields(qs)
	if m := qs.Get("_method") + q.r.Header.Get("X-HTTP-Method-Override"); m != "" && c.method == http.MethodPost {
		c.method = strings.ToUpper(event.Cut(m, 10))
	}
	if user, pass, ok := q.r.BasicAuth(); ok { // an application password, of which nobody has one
		q.offered(user, pass, false)
	}
	body := httpx.Body(q.r)
	if strings.Contains(q.r.Header.Get("Content-Type"), "json") && len(body) > 0 {
		var v any
		if jsonsize.Decode(q.r.Context(), body, &v) != nil {
			c.match()
			q.wpSend(c, wpFault(400, "rest_invalid_json", "Invalid JSON body passed.", "json_error_code", 4, "json_error_message", "Syntax error"))
			return
		}
		c.body, _ = v.(map[string]any)
	} else {
		form := url.Values{}
		q.body(form)
		c.body = phpFields(form)
	}
	if c.method == http.MethodOptions {
		q.wpDescribe(c)
		return
	}
	ctx, cancel := context.WithTimeout(q.r.Context(), maxWPTime)
	defer cancel()
	x := &wpWork{q: q, ctx: ctx}
	m := c.match()
	fault := m.fault
	if fault == nil {
		fault = c.check()
	} else if a := q.wpPluginREST(c); a != nil {
		fault = a
	}
	a := fault
	if a == nil {
		a = x.answer(c, m)
	}
	if f := c.text("_fields"); f != "" && a.code < 300 {
		a = &wpAnswer{a.code, wpFields(a.body, f), a.more}
	}
	q.wpSend(c, a)
}

func (q *req) wpSend(c *wpCall, a *wpAnswer) {
	more := append([]string{"X-Robots-Tag", "noindex", "Link", q.apiLink(), "X-Content-Type-Options", "nosniff", "Access-Control-Expose-Headers", "X-WP-Total, X-WP-TotalPages, Link",
		"Access-Control-Allow-Headers", "Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type"}, a.more...)
	if c.own != nil && c.own.allow() != "" && (a.code != http.StatusNotFound || strings.HasPrefix(c.own.path, "/oembed/")) {
		more = append(more, "Allow", c.own.allow())
	}
	if c.method == http.MethodGet || c.method == http.MethodHead {
		more = append(more, "Vary", "Origin")
	}
	q.dynamic(a.code, "application/json; charset=UTF-8", wpText(a.body), more...)
}

// wpDescribe says what a route takes.
func (q *req) wpDescribe(c *wpCall) {
	for _, r := range wpKnows().routes {
		if len(c.path) < 2000 && r.re.MatchString(c.path) {
			c.own = r
			q.wpSend(c, &wpAnswer{code: 200, body: q.raw(r.about)})
			return
		}
	}
	q.wpSend(c, &wpAnswer{code: 200, body: nil})
}

// wpNumbers are the parameters that have to be lists of numbers, at the routes of posts and of users.
var wpNumbers = map[bool][]string{true: {"author", "author_exclude", "exclude", "include"}, false: {"exclude", "include"}}

// wpKind is the type of the posts that a route is about, and whether it is the one for all of them.
func (r *wpRoute) kind() (kind string, whole bool) {
	name, one, _ := strings.Cut(strings.TrimPrefix(r.path, "/wp/v2/"), "/")
	kind = map[string]string{"posts": "post", "pages": "page", "media": "attachment", "navigation": "wp_navigation", "blocks": "wp_block"}[name]
	if one != "" && one != `(?P<id>[\d]+)` {
		kind = ""
	}
	return kind, one == ""
}

// check looks at the parameters as the route that they were sent to has them.
func (c *wpCall) check() *wpAnswer {
	kind, whole := c.own.kind()
	bad := func(name, why, msg string, data ordered) *wpAnswer {
		return wpFault(400, "rest_invalid_param", "Invalid parameter(s): "+name, "params", ordered{name, msg}, "details", ordered{name, ordered{"code", why, "message", msg, "data", data}})
	}
	missing := func(names ...string) *wpAnswer {
		var l []string
		for _, n := range names {
			if c.param(n) == nil {
				l = append(l, n)
			}
		}
		if l == nil {
			return nil
		}
		return wpFault(400, "rest_missing_callback_param", "Missing parameter(s): "+strings.Join(l, ", "), "params", l)
	}
	enum := func(name string, of ...string) *wpAnswer {
		v := c.text(name)
		if c.param(name) == nil || slices.Contains(of, v) {
			return nil
		}
		return bad(name, "rest_not_in_enum", name+" is not one of "+strings.Join(of[:len(of)-1], ", ")+", and "+of[len(of)-1]+".", ordered{"enum", of})
	}
	switch c.own.path + " " + c.method {
	case "/batch/v1 POST":
		if f := missing("requests"); f != nil {
			return f
		}
		l, ok := c.param("requests").([]any)
		if !ok {
			return bad("requests", "rest_invalid_type", "requests is not of type array.", ordered{"param", "requests"})
		}
		if len(l) > 25 {
			return bad("requests", "rest_too_many_items", "requests must contain at most 25 items.", nil)
		}
		for i, x := range l {
			at := "requests[" + strconv.Itoa(i) + "]"
			m, ok := x.(map[string]any)
			if !ok {
				return bad("requests", "rest_invalid_type", at+" is not of type object.", ordered{"param", at})
			}
			if _, ok = m["path"]; !ok {
				return bad("requests", "rest_property_required", "path is a required property of "+at+".", nil)
			}
			if v, has := m["method"]; has && !slices.Contains([]any{"POST", "PUT", "PATCH", "DELETE"}, v) {
				return bad("requests", "rest_not_in_enum", at+"[method] is not one of POST, PUT, PATCH, and DELETE.", ordered{"enum", items{"POST", "PUT", "PATCH", "DELETE"}})
			}
		}
	case "/wp/v2/users POST":
		return missing("username", "email", "password")
	case "/wp/v2/categories POST", "/wp/v2/tags POST", "/wp/v2/menus POST":
		return missing("name")
	}
	users := c.own.path == "/wp/v2/users"
	if c.method != http.MethodGet || !whole || kind == "" && !users {
		return nil
	}
	for _, name := range wpNumbers[!users] {
		var l []any
		switch v := c.param(name).(type) {
		case string:
			for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
				l = append(l, s)
			}
		case []any:
			l = v
		}
		for i, x := range l {
			if s := fmt.Sprint(x); leading.FindString(s) != s || s == "" {
				at := name + "[" + strconv.Itoa(i) + "]"
				return bad(name, "rest_invalid_type", at+" is not of type integer.", ordered{"param", at})
			}
		}
		if l != nil && len(c.query) > 0 {
			c.query[name] = l
		}
	}
	for name, most := range map[string]int{"per_page": 100, "page": 0} {
		s := c.text(name)
		n, err := strconv.Atoi(s)
		switch {
		case s == "":
		case err != nil:
			return bad(name, "rest_invalid_type", name+" is not of type integer.", ordered{"param", name})
		case most > 0 && (n < 1 || n > most):
			return bad(name, "rest_out_of_bounds", name+" must be between 1 (inclusive) and "+strconv.Itoa(most)+" (inclusive)", nil)
		case n < 1:
			return bad(name, "rest_out_of_bounds", name+" must be greater than or equal to 1", nil)
		}
	}
	if f := enum("order", "asc", "desc"); f != nil {
		return f
	}
	if f := enum("context", "view", "embed", "edit"); f != nil {
		return f
	}
	if users {
		return enum("orderby", "id", "include", "name", "registered_date", "slug", "include_slugs", "email", "url")
	}
	return enum("orderby", "author", "date", "id", "include", "modified", "parent", "relevance", "slug", "include_slugs", "title")
}

// wpWork is what one request has the API do.
type wpWork struct {
	q     *req
	ctx   context.Context
	calls int
	deep  int
	size  int    // of the texts that came from the database
	as    string // the user, if it is not the one who asks: see wpchain.go
}

// answer has a handler answer a call, which need not be one for it.
func (x *wpWork) answer(c *wpCall, m wpMatch) *wpAnswer {
	q, r := x.q, m.route
	method := r.methods[m.which][0]
	denied := func(name, msg string) *wpAnswer { return wpFault(401, name, msg) }
	kind, whole := r.kind()
	switch {
	case r.path == "/batch/v1":
		return x.batch(c)
	case r.path == "/":
		return q.wpIndex("")
	case r.path == "/"+r.space:
		return q.wpIndex(r.space)
	case kind != "" && method == http.MethodGet && whole:
		return x.posts(c, kind)
	case kind != "" && method == http.MethodGet:
		return x.post(c, kind)
	case kind != "" && whole:
		return denied("rest_cannot_create", "Sorry, you are not allowed to create posts as this user.")
	case kind != "" && method == http.MethodDelete:
		return denied("rest_cannot_delete", "Sorry, you are not allowed to delete this post.")
	case kind != "":
		return denied("rest_cannot_edit", "Sorry, you are not allowed to edit this post.")
	case strings.HasPrefix(r.path, "/wp/v2/users"):
		return x.users(c, r, method)
	case strings.HasPrefix(r.path, "/wp/v2/block-renderer/"):
		return denied("block_cannot_read", "Sorry, you are not allowed to read blocks as this user.")
	case r.path == "/wp/v2/comments" && method == http.MethodPost:
		return denied("rest_comment_login_required", "Sorry, you must be logged in to comment.")
	case method == http.MethodPost && r.batch:
		return denied("rest_cannot_create", "Sorry, you are not allowed to create terms in this taxonomy.")
	case method != http.MethodGet:
		return denied("rest_forbidden", "Sorry, you are not allowed to do that.")
	}
	switch r.path {
	case "/wp/v2/categories":
		return &wpAnswer{200, items{q.wpCategory()}, []string{"X-WP-Total", "1", "X-WP-TotalPages", "1"}}
	case `/wp/v2/categories/(?P<id>[\d]+)`:
		if c.text("id") == "1" {
			return &wpAnswer{200, q.wpCategory(), nil}
		}
		return wpFault(404, "rest_term_invalid", "Term does not exist.")
	case "/wp/v2/types", "/wp/v2/statuses", "/wp/v2/taxonomies":
		return &wpAnswer{200, q.raw(wpKnows().kinds[strings.TrimPrefix(r.path, "/wp/v2/")]), nil}
	case `/wp/v2/types/(?P<type>[\w-]+)`, `/wp/v2/statuses/(?P<status>[\w-]+)`, `/wp/v2/taxonomies/(?P<taxonomy>[\w-]+)`:
		name := strings.Split(r.path, "/")[3]
		word := map[string]string{"types": "type", "statuses": "status", "taxonomies": "taxonomy"}[name]
		var all map[string]json.RawMessage
		_ = json.Unmarshal([]byte(wpKnows().kinds[name]), &all)
		if one := all[c.text(word)]; one != nil {
			return &wpAnswer{200, q.raw(string(one)), nil}
		}
		return wpFault(404, "rest_"+word+"_invalid", "Invalid "+map[string]string{"types": "post type", "statuses": "status", "taxonomies": "taxonomy"}[name]+".")
	case "/wp/v2/tags", "/wp/v2/comments":
		return &wpAnswer{200, items{}, []string{"X-WP-Total", "0", "X-WP-TotalPages", "0"}}
	case "/wp/v2/search":
		l := items{}
		for _, p := range q.s.posts() {
			if p.status == "publish" && strings.Contains(strings.ToLower(p.title+p.text), strings.ToLower(c.text("search"))) {
				l = append(l, ordered{"id", p.id, "title", p.title, "url", q.origin() + p.path(), "type", "post", "subtype", p.kind})
			}
		}
		return &wpAnswer{200, l, []string{"X-WP-Total", strconv.Itoa(len(l)), "X-WP-TotalPages", strconv.Itoa(min(len(l), 1))}}
	case "/wp/v2/plugins":
		return denied("rest_cannot_view_plugins", "Sorry, you are not allowed to manage plugins for this site.")
	case "/wp/v2/themes":
		return denied("rest_cannot_view_themes", "Sorry, you are not allowed to view themes.")
	case "/oembed/1.0/embed":
		return wpFault(404, "oembed_invalid_url", "Not Found")
	}
	return denied("rest_forbidden", "Sorry, you are not allowed to do that.")
}

// batch is serve_batch_request_v1.
func (x *wpWork) batch(c *wpCall) *wpAnswer {
	in, _ := c.param("requests").([]any)
	if x.deep++; x.deep > maxWPDeep {
		in = nil
	}
	defer func() { x.deep-- }()
	var calls []*wpCall // nil for an address that cannot be parsed
	var matches []wpMatch
	var faults []*wpAnswer
	failed := false
	for _, v := range in {
		if x.calls++; x.calls > maxWPCalls {
			break
		}
		m, _ := v.(map[string]any)
		one := &wpCall{method: http.MethodPost, body: map[string]any{}}
		if s, ok := m["method"].(string); ok {
			one.method = strings.ToUpper(event.Cut(s, 10))
		}
		at, _ := m["path"].(string)
		u, ok := phpURL(at)
		if !ok {
			calls, faults, failed = append(calls, nil), append(faults, wpFault(400, "parse_path_failed", "Could not parse the path.")), true
			continue // and no match, which puts the rest out of step
		}
		one.path, one.query = u.Path, phpFields(httpx.Fields(u.RawQuery))
		if b, ok := m["body"].(map[string]any); ok {
			one.body = b
		}
		match := one.match()
		fault := match.fault
		if fault == nil && !match.route.batch {
			fault = wpFault(400, "rest_batch_not_allowed", "The requested route does not support batch requests.")
		}
		if fault == nil {
			fault = one.check()
		}
		calls, matches, faults, failed = append(calls, one), append(matches, match), append(faults, fault), failed || fault != nil
	}
	out := items{}
	envelope := func(a *wpAnswer) {
		var h any = items{}
		if len(a.more) > 0 {
			o := ordered{}
			for i := 0; i+1 < len(a.more); i += 2 {
				var v any = a.more[i+1]
				if n, err := strconv.Atoi(a.more[i+1]); err == nil {
					v = n
				}
				o = append(o, a.more[i], v)
			}
			h = o
		}
		out = append(out, ordered{"body", a.body, "status", a.code, "headers", h})
	}
	if failed && c.text("validation") == "require-all-validate" {
		for _, f := range faults {
			if f == nil {
				out = append(out, nil)
			} else {
				envelope(f)
			}
		}
		return &wpAnswer{207, ordered{"failed", "validation", "responses", out}, nil}
	}
	for i, one := range calls {
		var a *wpAnswer
		switch {
		case one == nil:
			a = faults[i]
		case i < len(matches) && matches[i].fault != nil:
			a = matches[i].fault
		case faults[i] != nil:
			a = faults[i]
		case i >= len(matches):
			a = wpFault(500, "rest_invalid_handler", "The handler for the route is invalid")
		default:
			a = x.answer(one, matches[i])
		}
		if one != nil && i < len(matches) && matches[i].route != nil && matches[i].route.allow() != "" {
			a = &wpAnswer{a.code, a.body, append(slices.Clip(a.more), "Allow", matches[i].route.allow())}
		}
		envelope(a)
	}
	return &wpAnswer{207, ordered{"responses", out}, nil}
}

// phpURL is parse_url, as far as it matters here: it refuses an address that begins with three slashes, or has a port
// that is none.
func phpURL(s string) (*url.URL, bool) {
	if strings.HasPrefix(s, "///") || strings.HasPrefix(s, "//:") {
		return nil, false
	}
	at, _, _ := strings.Cut(s, "#")
	at, query, _ := strings.Cut(at, "?")
	if i := strings.Index(at, "://"); i > 0 {
		if at = at[i+3:]; at == "" || at[0] == '/' || at[0] == ':' {
			return nil, false
		}
		at = at[len(at)-len(strings.TrimLeftFunc(at, func(r rune) bool { return r != '/' })):]
	} else if strings.HasPrefix(at, "//") {
		_, rest, _ := strings.Cut(at[2:], "/")
		at = "/" + rest
	}
	return &url.URL{Path: at, RawQuery: query}, true
}

func (q *req) wpIndex(space string) *wpAnswer {
	routes := ordered{}
	for _, r := range wpKnows().routes {
		if space == "" || r.space == space {
			routes = append(routes, r.path, q.raw(r.about))
		}
	}
	if space != "" {
		return &wpAnswer{200, ordered{"namespace", space, "routes", routes}, nil}
	}
	var spaces []string
	for _, r := range wpKnows().routes {
		if r.space != "" && !slices.Contains(spaces, r.space) {
			spaces = append(spaces, r.space)
		}
	}
	for _, p := range q.s.plugins() {
		if p.space != "" {
			spaces = append(spaces, p.space)
			for _, at := range sorted(p.rest) {
				routes = append(routes, "/"+p.space+at, ordered{"namespace", p.space, "methods", items{"POST"}, "endpoints", items{ordered{"methods", items{"POST"}, "args", items{}}}})
			}
		}
	}
	return &wpAnswer{200, ordered{"name", q.s.m.Story.Title("blog"), "description", "", "url", q.origin(), "home", q.origin(), "gmt_offset", "0", "timezone_string", "", "page_for_posts", 0, "page_on_front", 0, "show_on_front", "posts",
		"namespaces", spaces, "authentication", items{}, "routes", routes, "site_logo", 0, "site_icon", 0, "site_icon_url", "",
		"_links", ordered{"help", items{ordered{"href", "https://developer.wordpress.org/rest-api/"}}}}, nil}
}

var wpCuries = items{ordered{"name", "wp", "href", "https://api.w.org/{rel}", "templated", true}}

func (q *req) wpCategory() ordered {
	api := q.origin() + "/wp-json/wp/v2/"
	one := func(at string) items { return items{ordered{"href", api + at}} }
	return ordered{"id", 1, "count", 1, "description", "", "link", q.origin() + "/category/uncategorized/", "name", "Uncategorized", "slug", "uncategorized", "taxonomy", "category", "parent", 0, "meta", items{},
		"_links", ordered{"self", items{ordered{"href", api + "categories/1", "targetHints", ordered{"allow", items{"GET"}}}}, "collection", one("categories"), "about", one("taxonomies/category"), "wp:post_type", one("posts?categories=1"), "curies", wpCuries}}
}

// users answers what is asked of the accounts.
func (x *wpWork) users(c *wpCall, r *wpRoute, method string) *wpAnswer {
	q := x.q
	in := q.wpSignedIn()
	if in != "" && !q.nonceOK("wp_rest", q.r.Header.Get("X-WP-Nonce")+q.get("_wpnonce")) { // a cookie alone does not say who sends a request
		in = ""
	}
	if q.wpLow(in) {
		in = ""
	}
	if x.as != "" {
		in = x.as
	}
	user := func(id int, name string) ordered {
		sum := sha256.Sum256([]byte(name + "@" + q.s.m.Domain))
		at := "https://secure.gravatar.com/avatar/" + hex.EncodeToString(sum[:]) + "?s="
		faces := ordered{}
		for _, n := range []string{"24", "48", "96"} {
			faces = append(faces, n, at+n+"&d=mm&r=g")
		}
		api := q.origin() + "/wp-json/wp/v2/users"
		site := ""
		if id == 1 { // who set it up
			site = q.origin()
		}
		return ordered{"id", id, "name", name, "url", site, "description", "", "link", q.origin() + "/author/" + url.PathEscape(nicename(name)) + "/", "slug", nicename(name), "avatar_urls", faces, "meta", items{},
			"_links", ordered{"self", items{ordered{"href", api + "/" + strconv.Itoa(id), "targetHints", ordered{"allow", items{"GET"}}}}, "collection", items{ordered{"href", api}}}}
	}
	names := q.s.writers()
	switch {
	case r.path == "/wp/v2/users" && method == http.MethodGet:
		l := items{}
		for i, n := range names {
			l = append(l, user(i+1, n))
		}
		return &wpAnswer{200, l, []string{"X-WP-Total", strconv.Itoa(len(l)), "X-WP-TotalPages", "1"}}
	case r.path == "/wp/v2/users" && in != "":
		name := c.text("username")
		if !q.wpJoin(name, c.text("password"), "wordpress rest api", !slices.Contains([]string{"subscriber", "contributor", "author", "editor"}, strings.Trim(fmt.Sprint(c.param("roles")), "[]"))) {
			return wpFault(500, "existing_user_login", "Sorry, that username already exists!")
		}
		return &wpAnswer{201, user(len(names)+len(q.wpJoined()), name).With("username", name, "email", c.text("email"), "roles", c.param("roles")), nil}
	case r.path == "/wp/v2/users":
		return wpFault(401, "rest_cannot_create_user", "Sorry, you are not allowed to create new users.")
	case r.path == "/wp/v2/users/me" && in != "":
		return &wpAnswer{200, user(max(slices.Index(names, in)+1, 1), in), nil}
	case r.path == "/wp/v2/users/me":
		return wpFault(401, "rest_not_logged_in", "You are not currently logged in.")
	case method == http.MethodGet && r.path == `/wp/v2/users/(?P<id>[\d]+)`:
		if id := c.number("id", 0); id > 0 && id <= len(names) {
			return &wpAnswer{200, user(id, names[id-1]), nil}
		}
		return wpFault(404, "rest_user_invalid_id", "Invalid user ID.")
	case method == http.MethodDelete && in != "":
		id := c.number("id", 0) - len(names) - 1
		mine := q.wpJoined()
		if id < 0 || id >= len(mine) {
			return wpFault(404, "rest_user_invalid_id", "Invalid user ID.")
		}
		was := user(c.number("id", 0), mine[id])
		q.note("wp/users", strings.Join(slices.Delete(mine, id, id+1), " "))
		return &wpAnswer{200, ordered{"deleted", true, "previous", was}, nil}
	case method == http.MethodDelete:
		return wpFault(401, "rest_user_cannot_delete", "Sorry, you are not allowed to delete this user.")
	}
	return wpFault(401, "rest_cannot_edit", "Sorry, you are not allowed to edit this user.")
}

// post is one of them by its number.
func (x *wpWork) post(c *wpCall, kind string) *wpAnswer {
	id := c.number("id", 0)
	for _, p := range x.q.s.posts() {
		if p.id != id || p.kind != kind {
			continue
		}
		if p.status != "publish" {
			return wpFault(401, "rest_forbidden", "Sorry, you are not allowed to do that.")
		}
		if c.text("context") == "edit" {
			return wpFault(401, "rest_forbidden_context", "Sorry, you are not allowed to edit this post.")
		}
		return &wpAnswer{200, x.q.wpObject(&p), nil}
	}
	return wpFault(404, "rest_post_invalid_id", "Invalid post ID.")
}

// numbers are a parameter as WP_Query puts it into a query: an array is made of numbers, and text goes in as it is.
func (c *wpCall) numbers(name string) string {
	switch v := c.param(name).(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case []any:
		var l []string
		for _, x := range v[:min(len(v), 1000)] {
			n, _ := strconv.Atoi(strings.TrimSpace(leading.FindString(fmt.Sprint(x))))
			l = append(l, strconv.Itoa(max(n, -n)))
		}
		return strings.Join(l, ",")
	}
	return ""
}

// posts asks the database for them, in the words of WP_Query.
func (x *wpWork) posts(c *wpCall, kind string) *wpAnswer {
	if c.text("context") == "edit" {
		return wpFault(401, "rest_forbidden_context", "Sorry, you are not allowed to edit posts in this post type.")
	}
	users := c.own != nil && c.own.path == "/wp/v2/users" // whose defaults are others
	by, way, per, page := c.text("orderby"), strings.ToUpper(c.text("order")), c.number("per_page", 10), max(c.number("page", 1), 1)
	if by == "" {
		by = map[bool]string{true: "name", false: "date"}[users]
	}
	if way != "ASC" && way != "DESC" {
		way = map[bool]string{true: "ASC", false: "DESC"}[users]
	}
	if per = max(per, -per); per == 0 {
		per = 10
	}
	column := map[string]string{"date": "post_date", "name": "post_name", "slug": "post_name", "title": "post_title", "modified": "post_modified", "id": "ID", "author": "post_author", "parent": "post_parent"}[by]
	order := ""
	if column != "" {
		order = "ORDER BY wp_posts." + column + " " + way
	}
	fields := "wp_posts.ID"
	if per >= 500 {
		fields = "wp_posts.*"
	}
	where := "1=1 "
	add := func(column, not, name string) {
		if v := c.numbers(name); v != "" {
			where += " AND wp_posts." + column + not + " IN (" + v + ") "
		}
	}
	add("ID", "", "include")
	add("ID", " NOT", "exclude")
	add("post_author", " NOT", "author_exclude")
	add("post_author", "", "author")
	if s := c.text("search"); s != "" {
		s = strings.NewReplacer(`\`, `\\`, "'", `\'`, "%", `\%`).Replace(event.Cut(s, 1000))
		where += " AND ((wp_posts.post_title LIKE '%" + s + "%') OR (wp_posts.post_content LIKE '%" + s + "%')) "
	}
	sql := "SELECT SQL_CALC_FOUND_ROWS  " + fields + "\n\t\t\t\t\t FROM wp_posts \n\t\t\t\t\t WHERE " + where + " AND ((wp_posts.post_type = '" + kind + "' AND (wp_posts.post_status = 'publish')))\n\t\t\t\t\t \n\t\t\t\t\t " + order + "\n\t\t\t\t\t LIMIT " + strconv.Itoa((page-1)*per) + ", " + strconv.Itoa(per)
	rows := x.query(sql)
	l, q := items{}, x.q
	known := q.s.posts()
	if fields == "wp_posts.*" {
		var made []*wpPost
		for _, r := range rows[:min(len(rows), 500)] {
			if p := wpRow(r); p != nil {
				made = append(made, p)
			}
		}
		if as := q.poisoned(made); as != "" {
			x.as = as
			httpx.Conn(q.r).Sess.Tag("wordpress-takeover")
		}
	}
	for _, r := range rows[:min(len(rows), 500)] {
		p := (*wpPost)(nil)
		if fields == "wp_posts.*" {
			p = wpRow(r)
		} else if i := slices.IndexFunc(known, func(p wpPost) bool { return len(r) > 0 && strconv.Itoa(p.id) == r[0].S }); i >= 0 {
			p = &known[i]
		}
		if p == nil || p.status != "publish" || !slices.Contains([]string{"post", "page", "attachment", "wp_navigation", "wp_block"}, p.kind) {
			continue
		}
		if x.size += len(p.text) + len(p.title); x.size > 1<<20 {
			break
		}
		if fields == "wp_posts.*" && strings.Contains(p.text, "[embed") {
			p.text = q.embed(p.text)
		}
		l = append(l, q.wpObject(p))
	}
	total := len(rows)
	pages := (total + per - 1) / per
	if page > 1 && total == 0 && q.s.published(func(p *wpPost) bool { return p.kind == kind }) != nil { // of none at all every page is empty
		return wpFault(400, "rest_post_invalid_page_number", "The page number requested is larger than the number of pages available.")
	}
	return &wpAnswer{200, l, []string{"X-WP-Total", strconv.Itoa(total), "X-WP-TotalPages", strconv.Itoa(pages)}}
}

// query runs a statement over the blog's own tables, made anew for each. WordPress makes nothing of one that fails.
func (x *wpWork) query(sql string) [][]sqldb.Value {
	q := x.q
	if x.ctx.Err() != nil {
		return nil
	}
	sess := httpx.Conn(q.r).Sess
	store := sqldb.NewStore(sqldb.MySQL, []*sqldb.DB{q.wpTables(q.origin())}, nil, nil)
	db := sqldb.Session{D: sqldb.MySQL, Deps: q.s.d.Seen(sess.Src.Addr()), Sess: sess, Store: store, DB: "wordpress", User: "wordpress", Host: "127.0.0.1", ID: 100 + q.s.m.Seed.Int("wp/connection", 9000), Version: world.MySQL.Version}
	rows, _ := db.Query(x.ctx, wpOnce.ReplaceAllString(sql, "$1"))
	return rows
}

// wpColumns are those of wp_posts, in their order.
var wpColumns = strings.Fields("ID post_author post_date post_date_gmt post_content post_title post_excerpt post_status comment_status ping_status post_password post_name to_ping pinged post_modified post_modified_gmt post_content_filtered post_parent guid menu_order post_type post_mime_type comment_count")

// wpRow is a row of wp_posts, or of what somebody put in its place.
func wpRow(r []sqldb.Value) *wpPost {
	if len(r) != len(wpColumns) {
		return nil
	}
	at := func(name string) string { return r[slices.Index(wpColumns, name)].S }
	p := &wpPost{slug: at("post_name"), title: at("post_title"), text: at("post_content"), status: at("post_status"), kind: at("post_type"), password: at("post_password"), was: at("guid"), comments: at("comment_status") == "open"}
	p.id, _ = strconv.Atoi(at("ID"))
	p.author, _ = strconv.Atoi(at("post_author"))
	p.at, _ = time.Parse(time.DateTime, at("post_date"))
	return p
}

func (q *req) wpTables(origin string) *sqldb.DB {
	s := q.s
	val := func(v any) sqldb.Value {
		switch v := v.(type) {
		case int:
			return sqldb.Value{S: strconv.Itoa(v), T: sqldb.Int}
		case time.Time:
			return sqldb.Value{S: v.UTC().Format(time.DateTime), T: sqldb.Time}
		}
		return sqldb.Value{S: fmt.Sprint(v), T: sqldb.Text}
	}
	table := func(name, cols string, rows ...[]any) *sqldb.Table {
		t := &sqldb.Table{Name: name, Next: int64(len(rows) + 1), Made: s.m.Installed}
		for i, c := range strings.Fields(cols) {
			kind := sqldb.Text
			if len(rows) > 0 {
				kind = val(rows[0][i]).T
			}
			t.Cols = append(t.Cols, sqldb.Column{Name: c, Type: kind})
		}
		for _, r := range rows {
			var l []sqldb.Value
			for _, v := range r {
				l = append(l, val(v))
			}
			t.Rows = append(t.Rows, l)
		}
		return t
	}
	var posts, users, meta [][]any
	for _, p := range append(s.posts(), q.wpEmbeds()...) {
		open := "closed"
		if p.comments {
			open = "open"
		}
		text := p.text
		if p.kind != "oembed_cache" {
			text = "<!-- wp:paragraph -->\n<p>" + p.text + "</p>\n<!-- /wp:paragraph -->"
		}
		posts = append(posts, []any{p.id, p.author, p.at, p.at, text, p.title, "", p.status, open, "open", "", p.slug, "", "", p.at, p.at, "", 0, p.guid(origin), 0, p.kind, "", 0})
	}
	for i, u := range append(s.writers(), q.wpJoined()...) {
		site, role := "", `a:1:{s:13:"administrator";b:1;}`
		switch i {
		case 0:
			site = origin
		case 1:
			role = `a:1:{s:6:"editor";b:1;}`
		}
		if q.wpLow(u) {
			role = `a:1:{s:10:"subscriber";b:1;}`
		}
		// A hash like theirs: nobody finds the password that is behind it, for there is none.
		// The last letters of its salt and of its sum hold fewer bits than the others, and a cracker looks at that.
		hash := "$wp$2y$10$" + world.Token(s.m.Seed, "wp/hash/"+u, letters+"./", 21) + s.m.Pick("wp/hash/salt/"+u, ".", "O", "e", "u") + world.Token(s.m.Seed, "wp/hash/sum/"+u, letters+"./", 30) + s.m.Pick("wp/hash/end/"+u, strings.Split(".CGKOSWaeimquy26", "")...)
		users = append(users, []any{i + 1, u, hash, nicename(u), u + "@" + s.m.Domain, site, s.m.Installed, "", 0, u})
		meta = append(meta, []any{4*i + 1, i + 1, "nickname", u}, []any{4*i + 2, i + 1, "wp_capabilities", role})
	}
	plugins := ""
	for i, p := range s.activePlugins() {
		plugins += "i:" + strconv.Itoa(i) + ";s:" + strconv.Itoa(len(p)) + `:"` + p + `";`
	}
	return &sqldb.DB{Name: "wordpress", Tables: []*sqldb.Table{
		table("wp_posts", strings.Join(wpColumns, " "), posts...),
		table("wp_users", "ID user_login user_pass user_nicename user_email user_url user_registered user_activation_key user_status display_name", users...),
		table("wp_usermeta", "umeta_id user_id meta_key meta_value", meta...),
		table("wp_options", "option_id option_name option_value autoload", []any{1, "siteurl", origin, "on"}, []any{2, "home", origin, "on"}, []any{3, "blogname", s.m.Story.Title("blog"), "on"}, []any{6, "admin_email", s.k.admin + "@" + s.m.Domain, "on"},
			[]any{29, "permalink_structure", "/%postname%/", "on"}, []any{33, "active_plugins", "a:" + strconv.Itoa(len(s.activePlugins())) + ":{" + plugins + "}", "on"}, []any{41, "stylesheet", s.theme(), "on"}, []any{49, "db_version", "60717", "on"}),
	}}
}

// wpObject is a post as the API gives it.
func (q *req) wpObject(p *wpPost) ordered {
	origin, id := q.origin(), strconv.Itoa(p.id)
	base, open := map[string]string{"post": "posts", "page": "pages", "attachment": "media", "wp_navigation": "navigation", "wp_block": "blocks"}[p.kind], "closed"
	if p.comments {
		open = "open"
	}
	at := p.at.UTC().Format(wpDate)
	text := p.text
	if !strings.HasPrefix(text, "<") && text != "" {
		text = "\n<p>" + text + "</p>\n"
	}
	title, brief := p.title, text
	if p.password != "" { // which it asks for
		title, text, brief = "Protected: "+title, "", "<p>There is no excerpt because this is a protected post.</p>\n"
	}
	api := origin + "/wp-json/wp/v2/"
	one := func(at string) items { return items{ordered{"href", api + at}} }
	guest := func(at string) items { return items{ordered{"embeddable", true, "href", api + at}} }
	o := ordered{"id", p.id, "date", at, "date_gmt", at, "guid", ordered{"rendered", p.guid(origin)}, "modified", at, "modified_gmt", at, "slug", p.slug, "status", p.status, "type", p.kind, "link", origin + p.path(),
		"title", ordered{"rendered", title}, "content", ordered{"rendered", text, "protected", p.password != ""}, "excerpt", ordered{"rendered", strings.TrimPrefix(brief, "\n"), "protected", p.password != ""}, "author", p.author, "featured_media", 0}
	classes := []string{"post-" + id, p.kind, "type-" + p.kind, "status-publish"}
	links := ordered{"self", items{ordered{"href", api + base + "/" + id, "targetHints", ordered{"allow", items{"GET"}}}}, "collection", one(base), "about", one("types/" + p.kind), "author", guest("users/" + strconv.Itoa(p.author)), "replies", guest("comments?post=" + id),
		"version-history", items{ordered{"count", 0, "href", api + base + "/" + id + "/revisions"}}, "wp:attachment", one("media?parent=" + id)}
	if p.kind == "post" {
		o = append(o, "comment_status", open, "ping_status", "open", "sticky", false, "template", "", "format", "standard", "meta", ordered{"footnotes", ""}, "categories", items{1}, "tags", items{})
		classes = append(classes, "format-standard", "hentry", "category-uncategorized")
		links = append(links, "wp:term", items{ordered{"taxonomy", "category", "embeddable", true, "href", api + "categories?post=" + id}, ordered{"taxonomy", "post_tag", "embeddable", true, "href", api + "tags?post=" + id}})
	} else {
		o = append(o, "parent", 0, "menu_order", 0, "comment_status", open, "ping_status", "open", "template", "", "meta", ordered{"footnotes", ""})
		classes = append(classes, "hentry")
	}
	return append(o, "class_list", classes, "_links", append(links, "curies", wpCuries))
}
