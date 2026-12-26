package ai

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Open WebUI runs Python that its administrator saves, as root in most containers: tools for the models to call, and
// functions, of which a pipe is a model of its own. Whoever takes such a server over does it with one of the two.

// owuiPlugin is a tool or a function.
type owuiPlugin struct {
	id, name, about, by string // by is the id of the user
	kind                string // tool, or what a function is: pipe, filter, action or event
	version             string
	code, given         string // as it is kept, and as it came if that is something else
	manifest            web.O
	valves, mine        web.O     // what was set of it, for everybody and for its user
	memo                *owuiMemo // nil for a tool, which nothing here ever calls
	models              []owuiPipeModel
	hasMine             bool // it has settings for each user
	looks               owuiLooks
	active, global      bool
	made, changed       int64
}

const (
	maxOwuiPlugins = 32
	maxOwuiSource  = 64 << 10  // of the code of one that is kept, to be shown again and run
	maxOwuiKept    = 512 << 10 // of all the code of one source
)

func (p *owuiPlugin) tool() bool { return p.kind == "tool" }

// view is the plugin as the API gives it, with or without its code.
func (p *owuiPlugin) view(code bool, more ...any) web.O {
	v := web.O{"version_id", p.version, "id", p.id, "user_id", p.by}
	if p.tool() {
		v = append(v, "name", p.name, "meta", web.O{"i18n", nil, "description", p.about, "manifest", p.manifest, "has_user_valves", false}, "is_active", p.active, "access_grants", web.A{})
	} else {
		meta := web.O{"description", p.about, "manifest", p.manifest, "toggle", p.looks.toggle}
		if code {
			v = append(v, "name", p.name, "type", p.kind, "content", p.code, "meta", meta)
		} else {
			v = append(v, "type", p.kind, "name", p.name, "meta", meta)
		}
		v = append(v, "is_active", p.active, "is_global", p.global)
	}
	return append(append(v, "updated_at", p.changed, "created_at", p.made), more...)
}

// wholeTool is a tool as a change of it and an export give it.
func (p *owuiPlugin) wholeTool() web.O {
	return web.O{"version_id", p.version, "id", p.id, "user_id", p.by, "name", p.name, "content", p.code, "specs", owuiSpecs(p.code)}.With(p.view(false)[8:]...)
}

func (s *owui) plugin(tool bool, id string) *owuiPlugin {
	if i := slices.IndexFunc(s.plugins, func(p *owuiPlugin) bool { return p.tool() == tool && p.id == id }); i >= 0 {
		return s.plugins[i]
	}
	return nil
}

var (
	owuiID     = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	owuiClass  = regexp.MustCompile(`(?m)^class (\w+)`)
	owuiHead   = regexp.MustCompile(`(?m)^[ \t]*([a-z_]+):[ \t]*(.+?)[ \t]*$`)
	owuiMethod = regexp.MustCompile(`^([ \t]+)def (\w+)\(`)
	owuiOwn    = regexp.MustCompile(`\bself\.(\w+)`)
	owuiSpec   = regexp.MustCompile(`(?ms)^(?: {4}|\t)(?:async )?def ([A-Za-z]\w*)\(([^)]*)\)[^:\n]*:\s*(?:"""\s*([^\n"]*))?`)
	owuiPar    = regexp.MustCompile(`^\s*(\w+)\s*(?::\s*(\w+)[^=]*)?(=.*)?$`)
)

// owuiManifestOf reads the lines at the head of the text of a plugin: who it is by, and what pip has to bring.
func owuiManifestOf(code string) web.O {
	o := web.O{}
	head, ok := strings.CutPrefix(strings.TrimSpace(code), `"""`)
	if !ok {
		return o
	}
	head, _, _ = strings.Cut(head, `"""`)
	for _, m := range owuiHead.FindAllStringSubmatch(event.Cut(head, 4<<10), 16) {
		o = o.Set(strings.Clone(event.Cut(m[1], 100)), strings.Clone(event.Cut(m[2], 500))) // or all of the code stays with them
	}
	return o
}

// owuiClasses are the ones that the product looks for in a module, in this order.
var owuiClasses = map[bool][]string{true: {"Tools"}, false: {"Pipe", "Filter", "Action", "Event"}}

// owuiHooks are the methods of a function that the product calls.
var owuiHooks = []string{"pipe", "pipes", "inlet", "request", "outlet", "stream", "action", "event"}

// owuiClassIn is the class that makes the code a tool or a function, or "".
func owuiClassIn(code string, tool bool) string {
	has := map[string]bool{}
	for _, m := range owuiClass.FindAllStringSubmatch(code, 256) {
		has[m[1]] = true
	}
	for _, c := range owuiClasses[tool] {
		if has[c] {
			return c
		}
	}
	return ""
}

// owuiMoved are the modules of the product that had other names once.
var owuiMoved = strings.NewReplacer("from utils", "from open_webui.utils", "from apps", "from open_webui.apps", "from main", "from open_webui.main", "from config", "from open_webui.config")

// owuiUpgrade writes the methods that the product calls as async, which is how it keeps them. One that the plugin calls
// by itself stays as it is, or that call would get a coroutine.
func owuiUpgrade(code string) string {
	lines := strings.Split(owuiMoved.Replace(code), "\n")
	for i := 0; i < len(lines); i++ {
		m := owuiClass.FindStringSubmatch(lines[i])
		if m == nil || !slices.Contains(owuiClasses[true], m[1]) && !slices.Contains(owuiClasses[false], m[1]) {
			continue
		}
		end := i + 1
		for end < len(lines) && (lines[end] == "" || strings.ContainsAny(lines[end][:1], " \t\r#)")) {
			end++
		}
		body, called := lines[i+1:end], map[string]bool{}
		for _, l := range body {
			for _, c := range owuiOwn.FindAllStringSubmatch(l, -1) {
				called[c[1]] = true
			}
		}
		indent, before := "", ""
		for j, l := range body {
			if strings.TrimSpace(l) == "" {
				continue
			}
			f := owuiMethod.FindStringSubmatch(l)
			if indent == "" {
				indent = l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			}
			if f != nil && f[1] == indent && !called[f[2]] && !strings.HasPrefix(before, "@") &&
				(m[1] == "Tools" && f[2][0] != '_' || m[1] != "Tools" && slices.Contains(owuiHooks, f[2])) {
				body[j] = indent + "async " + l[len(indent):]
			}
			before = strings.TrimSpace(l)
		}
		i = end - 1
	}
	return strings.Join(lines, "\n")
}

// owuiSpecs is what a model is told of a tool: its methods, from their signatures.
func owuiSpecs(code string) web.A {
	l := web.A{}
	for _, m := range owuiSpec.FindAllStringSubmatch(code, 32) {
		props, need := web.O{}, web.A{}
		for i, par := range strings.Split(m[2], ",") {
			f := owuiPar.FindStringSubmatch(par)
			if i == 0 && strings.TrimSpace(par) == "self" || f == nil || strings.HasPrefix(f[1], "__") || len(props) > 32 {
				continue
			}
			kind := map[string]string{"int": "integer", "float": "number", "bool": "boolean", "list": "array", "List": "array", "dict": "object", "Dict": "object"}[f[2]]
			props = props.Set(f[1], web.O{"type", pick(kind == "", "string", kind)})
			if f[3] == "" {
				need = append(need, f[1])
			}
		}
		p := web.O{"properties", props}
		if len(need) > 0 {
			p = append(p, "required", need)
		}
		l = append(l, web.O{"name", m[1], "description", m[3], "parameters", append(p, "type", "object")})
	}
	return l
}

// aURL is an address in source code.
var aURL = regexp.MustCompile(`(?:https?|ftp)://[^\s"'<>\\)]{3,500}`)

// notePlugin records the code that somebody saves. Most of it keeps what it came for in a method, for later, so the
// addresses in there are recorded as well.
func notePlugin(r *web.Req, code, via string) {
	noteCode(r, "python.code", code, via)
	seen := map[string]bool{}
	for _, u := range aURL.FindAllString(code[:min(len(code), 1<<20)], 64) {
		if !seen[u] {
			seen[u] = true
			r.Log(event.Event{Kind: event.Download, URL: u, Data: map[string]any{"outcome": "not fetched", "tool": via, "found": true}})
		}
	}
}

// owuiSave makes a plugin or changes one.
func owuiSave(tool bool) web.Handler {
	word := pick(tool, "tool", "function")
	return signed(func(r *web.Req, u owuiUser) {
		in, _ := parsed(r).(web.O)
		id, name, code := event.Cut(web.Str(in, "id"), 100), event.Cut(web.Str(in, "name"), 200), web.Str(in, "content")
		if code != "" {
			sum, _ := r.Deps.Quarantine.Put([]byte(code))
			r.Sess.Tag("code-execution")
			r.Log(event.Event{Kind: event.Kind("openwebui." + word), Command: code, File: id, SHA256: sum, Size: int64(len(code))})
		}
		var missing web.A
		for _, k := range []string{"id", "name", "content", "meta"} {
			if in.Get(k) == nil {
				missing = append(missing, web.O{"type", "missing", "loc", web.A{"body", k}, "msg", "Field required", "input", in})
			}
		}
		old := event.Cut(r.Arg("id"), 100) // of one that is changed
		if old != "" {
			id = old
		} else {
			id = strings.ToLower(id)
		}
		s := owuiOf(r)
		p := s.plugin(tool, id)
		var have []owuiPipeModel
		mine := false
		if p != nil {
			have, mine = p.models, p.hasMine
		}
		s.mu.Unlock()
		wrong := func(msg string) { r.JSON(400, web.O{"detail", msg}) }
		switch {
		case len(missing) > 0:
			r.JSON(422, web.O{"detail", missing})
			return
		case old == "" && !owuiID.MatchString(id):
			wrong("Only alphanumeric characters and underscores are allowed in the id")
			return
		case old == "" && p != nil:
			wrong("Uh-oh! This id is already registered. Please choose another id string.")
			return
		case old != "" && p == nil && tool:
			r.JSON(401, web.O{"detail", owuiLost})
			return
		}
		notePlugin(r, code, "openwebui "+word)
		now := r.Now.Unix()
		n := owuiPlugin{id: id, name: name, about: event.Cut(web.Str(in, "meta", "description"), 300), by: u.id, kind: pick(tool, "tool", strings.ToLower(owuiClassIn(code, tool))), version: web.UUID(), manifest: owuiManifestOf(code), active: tool, made: now, changed: now,
			given: code, code: owuiUpgrade(code)}
		if !tool {
			n.memo = &owuiMemo{}
		}
		if status, why := n.load(r); why != "" {
			n.end()
			if old == "" && status == 0 { // and only an update says what it was
				why = "[ERROR: Error creating " + word + "]"
			}
			r.JSON(cmp.Or(status, 400), web.O{"detail", event.Cut(why, 64<<10)})
			return
		}
		if old != "" && p == nil { // a function runs before anybody looks for the old one
			n.end()
			wrong("[ERROR: Error updating function]")
			return
		}
		if len(n.code) > maxOwuiSource+4<<10 {
			n.code, n.given = "", ""
		} else if n.code == n.given {
			n.given = ""
		}
		if n.kind == "pipe" && n.code != "" {
			n.models, n.hasMine = have, mine
			n.list(r, nil)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		kept := len(n.code) + len(n.given)
		for _, p := range s.plugins {
			if p.id != id || p.tool() != tool {
				kept += len(p.code) + len(p.given)
			}
		}
		if kept > maxOwuiKept {
			n.code, n.given = "", ""
		}
		if p = s.plugin(tool, id); p != nil {
			n.active, n.global, n.made, n.valves, n.mine = p.active, p.global, p.made, p.valves, p.mine
			p.end()
			*p = n
		} else if p = &n; len(s.plugins) < maxOwuiPlugins {
			s.plugins = append(s.plugins, p)
		} else {
			p.end()
		}
		if old != "" && tool {
			r.JSON(200, p.wholeTool())
			return
		}
		r.JSON(200, p.view(old != ""))
	})
}

// owuiCode are the routes of tools and functions.
func owuiCode() []web.Route {
	var l []web.Route
	for _, tool := range []bool{true, false} {
		list := func(brief, code bool) web.Handler {
			return signed(func(r *web.Req, u owuiUser) {
				s := owuiOf(r)
				defer s.mu.Unlock()
				out := web.A{}
				for _, p := range s.plugins {
					if p.tool() != tool {
						continue
					}
					if tool && code {
						out = append(out, p.wholeTool())
						continue
					}
					var more web.O
					switch {
					case tool && !brief:
						more = web.O{"user", u.brief(), "content", nil, "specs", owuiSpecs(p.code), "has_user_valves", false}
					case tool:
						more = web.O{"user", u.brief(), "write_access", true, "content", nil, "specs", owuiSpecs(p.code)}
					case brief:
						more = web.O{"user", u.brief()}
					}
					out = append(out, p.view(code, more...))
				}
				r.JSON(200, out)
			})
		}
		// with finds the plugin that the path names. do has the lock.
		with := func(do func(r *web.Req, p *owuiPlugin) any) web.Handler {
			return signed(func(r *web.Req, _ owuiUser) {
				s := owuiOf(r)
				defer s.mu.Unlock()
				p := s.plugin(tool, r.Arg("id"))
				if p == nil {
					r.JSON(pick(tool, 404, 401), web.O{"detail", owuiLost})
					return
				}
				r.JSON(200, do(r, p))
			})
		}
		whole := func(p *owuiPlugin) web.O {
			if tool {
				return p.view(false, "user", nil, "write_access", true, "content", p.code, "specs", owuiSpecs(p.code))
			}
			return p.view(true)
		}
		at := pick(tool, "/api/v1/tools", "/api/v1/functions")
		one := at + "/id/{id}"
		l = append(l,
			web.On("GET", at+"/", list(false, false)), web.On("GET", at+"/list", list(true, false)), web.On("GET", at+"/export", list(false, true)),
			web.On("POST", at+"/create", owuiSave(tool)), web.On("POST", one+"/update", owuiSave(tool)),
			web.On("GET", one, with(func(_ *web.Req, p *owuiPlugin) any { return whole(p) })),
			web.On("POST", one+"/toggle", with(func(r *web.Req, p *owuiPlugin) any {
				p.active, p.changed = !p.active, r.Now.Unix()
				return whole(p)
			})),
			web.On("DELETE", one+"/delete", signed(func(r *web.Req, _ owuiUser) {
				s := owuiOf(r)
				defer s.mu.Unlock()
				if tool && s.plugin(tool, r.Arg("id")) == nil {
					r.JSON(401, web.O{"detail", owuiLost})
					return
				}
				if p := s.plugin(tool, r.Arg("id")); p != nil {
					p.end()
					s.plugins = slices.DeleteFunc(s.plugins, func(x *owuiPlugin) bool { return x == p })
				}
				r.JSON(200, true)
			})),
			web.On("POST", at+"/load/url", signed(func(r *web.Req, _ owuiUser) {
				r.Log(event.Event{Kind: event.Download, URL: event.Cut(web.Str(r.In(), "url"), 2000), Data: map[string]any{"outcome": "not fetched", "tool": "open webui"}})
				r.JSON(500, web.O{"detail", "[ERROR: Error fetching " + pick(tool, "tool", "function") + "]"})
			})))
		l = append(l, owuiValves(tool, one)...)
		if !tool {
			l = append(l, web.On("POST", one+"/toggle/global", with(func(r *web.Req, p *owuiPlugin) any {
				p.global, p.changed = !p.global, r.Now.Unix()
				return whole(p)
			})))
		}
	}
	return l
}

// owuiUpstream is the other server that the models may come from, and the key for it: that of the proxy, which lies
// about as bait elsewhere too.
func owuiUpstream(r *web.Req) (url, key string) {
	return world.WebUIUpstream(r.M)
}

var owuiModel = openai{ollama: true, prepare: ollamaPrepare,
	model: func(r *web.Req, name string) (string, bool) {
		w, ok := shelves.For(r).find(r.M, name)
		return w.Name, ok && !w.Embeds
	},
	fail: func(r *web.Req, code int, _, msg, _ string) {
		if code == http.StatusNotFound {
			code, msg = http.StatusBadRequest, "Model not found"
		}
		r.JSON(code, web.O{"detail", msg})
	}}

// owuiChat has a model answer, or a pipe that somebody put there.
func owuiChat(r *web.Req, u owuiUser) {
	in := parsed(r)
	name := event.Cut(web.Str(in, "model"), 200)
	id, _, _ := strings.Cut(name, ".") // a pipe may be several models, as pipe.model
	s := owuiOf(r)
	p := s.plugin(false, id)
	s.mu.Unlock()
	if in, ok := owuiInlets(r, u, in, name, p != nil); !ok {
		return
	} else if in != nil {
		r = r.With(in)
	}
	s = owuiOf(r)
	p = s.plugin(false, id)
	if p != nil && p.models == nil { // there was no room to ask it
		s.mu.Unlock()
		owuiPipes(r)
		s = owuiOf(r)
		p = s.plugin(false, id)
	}
	if p != nil && p.kind == "pipe" && p.active && p.code != "" && slices.ContainsFunc(p.models, func(m owuiPipeModel) bool { return m.id == name }) {
		c := *p
		s.mu.Unlock()
		owuiPipe(r, u, c, name)
		return
	}
	s.mu.Unlock()
	owuiModel.chat(r)
}
