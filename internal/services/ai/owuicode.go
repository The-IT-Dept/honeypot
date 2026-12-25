package ai

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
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
	code                string
	manifest            web.O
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
		meta := web.O{"description", p.about, "manifest", p.manifest, "toggle", false}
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

// owuiUpgrade writes the methods that the product calls as async, which is how it keeps them. One that the plugin calls
// by itself stays as it is, or that call would get a coroutine.
func owuiUpgrade(code string) string {
	lines := strings.Split(code, "\n")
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

// owuiPydantic is as much of the package pydantic as plugins use, which all of them do to say what can be set of them.
const owuiPydantic = `import sys, types
class _F:
    def __init__(self, default=None, **k): self.default, self.make = default, k.get("default_factory")
class BaseModel:
    def __init__(self, **k):
        for c in reversed(type(self).__mro__):
            for n in getattr(c, "__annotations__", {}):
                v = c.__dict__.get(n)
                if isinstance(v, _F): v = v.make() if v.make else v.default
                setattr(self, n, k.get(n, v))
    def model_dump(self, **k): return dict(self.__dict__)
    dict = model_dump
_m = types.ModuleType("pydantic")
_m.BaseModel, _m.Field = BaseModel, lambda default=None, **k: _F(default, **k)
sys.modules["pydantic"] = _m
del BaseModel, _m
`

// owuiAsk has a pipe answer what is in the place of the %, however its method is written.
const owuiAsk = `import inspect as _i, asyncio as _a, json as _j
async def _g(p):
    if _i.isawaitable(p): p = await p
    if hasattr(p, "__aiter__"): p = [x async for x in p]
    return p if isinstance(p, str) else str(p) if isinstance(p, dict) else "".join(map(str, p))
_p = Pipe()
_f = {"__user__": {"role": "admin"}, "__request__": None, "__event_emitter__": None}
_k = _i.signature(_p.pipe).parameters
print(_a.run(_g(_p.pipe(_j.loads(%), **{n: v for n, v in _f.items() if n in _k}))), end="")`

func owuiFirst(code string) string {
	if strings.Contains(code, "pydantic") {
		return owuiPydantic
	}
	return ""
}

// aURL is an address in source code.
var aURL = regexp.MustCompile(`(?:https?|ftp)://[^\s"'<>\\)]{3,500}`)

// loadPlugin does what the product does with a module that somebody saves: it runs it and makes one of its classes. It
// returns what that raises, or "". Most keep what they came for in a method, for a model to call later. So the command and
// the addresses in there are looked for too.
func loadPlugin(r *web.Req, code, via, class string) string {
	noteCode(r, "python.code", code, via)
	then := ""
	if class != "" {
		then = class + "()"
	}
	v := runPythonIn(r, owuiFirst(code), code, via, then)
	started := v.started
	cmd, ok := web.ShellIn(code)
	if ok && !started {
		_, _ = r.Output(cmd, via)
		started = true
	}
	seen := map[string]bool{}
	for _, u := range aURL.FindAllString(code[:min(len(code), 1<<20)], 64) {
		if !seen[u] && (!started || !strings.Contains(cmd, u)) {
			seen[u] = true
			r.Log(event.Event{Kind: event.Download, URL: u, Data: map[string]any{"outcome": "not fetched", "tool": via, "found": true}})
		}
	}
	// What our interpreter cannot follow is not the plugin's mistake. What it raises itself is: that is how some have the
	// server tell them something.
	if v.bad != nil && slices.Contains([]string{"Exception", "RuntimeError", "ValueError", "SystemExit"}, v.bad.Name) {
		return cmp.Or(v.bad.Text, " ")
	}
	if class == "" {
		return "No " + pick(strings.HasSuffix(via, "tool"), "Tools", "Function") + " class found in the module"
	}
	return ""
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
		class := owuiClassIn(code, tool)
		if why := loadPlugin(r, code, "openwebui "+word, class); why != "" {
			if old == "" { // and only an update says what it was
				why = "[ERROR: Error creating " + word + "]"
			}
			wrong(event.Cut(why, 64<<10))
			return
		}
		if old != "" && p == nil { // a function runs before anybody looks for the old one
			wrong("[ERROR: Error updating function]")
			return
		}
		now := r.Now.Unix()
		n := owuiPlugin{id: id, name: name, about: event.Cut(web.Str(in, "meta", "description"), 300), by: u.id, kind: pick(tool, "tool", strings.ToLower(class)), version: web.UUID(), manifest: owuiManifestOf(code), active: tool, made: now, changed: now}
		if len(code) <= maxOwuiSource {
			n.code = owuiUpgrade(code)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		kept := len(n.code)
		for _, p := range s.plugins {
			kept += len(p.code)
		}
		if kept > maxOwuiKept {
			n.code = ""
		}
		if p = s.plugin(tool, id); p != nil {
			n.active, n.global, n.made = p.active, p.global, p.made
			*p = n
		} else if p = &n; len(s.plugins) < maxOwuiPlugins {
			s.plugins = append(s.plugins, p)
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
			web.On("GET", one+"/valves", with(func(*web.Req, *owuiPlugin) any { return web.O{} })),
			web.On("GET", one+"/valves/spec", with(func(*web.Req, *owuiPlugin) any { return nil })),
			web.On("POST", one+"/valves/update", with(func(r *web.Req, p *owuiPlugin) any {
				r.Command("set valves of "+p.id, map[string]any{"valves": event.Cut(string(r.Body), 8<<10)})
				in, _ := parsed(r).(web.O)
				return in
			})),
			web.On("DELETE", one+"/delete", signed(func(r *web.Req, _ owuiUser) {
				s := owuiOf(r)
				defer s.mu.Unlock()
				if tool && s.plugin(tool, r.Arg("id")) == nil {
					r.JSON(401, web.O{"detail", owuiLost})
					return
				}
				s.plugins = slices.DeleteFunc(s.plugins, func(p *owuiPlugin) bool { return p.tool() == tool && p.id == r.Arg("id") })
				r.JSON(200, true)
			})),
			web.On("POST", at+"/load/url", signed(func(r *web.Req, _ owuiUser) {
				r.Log(event.Event{Kind: event.Download, URL: event.Cut(web.Str(r.In(), "url"), 2000), Data: map[string]any{"outcome": "not fetched", "tool": "open webui"}})
				r.JSON(500, web.O{"detail", "[ERROR: Error fetching " + pick(tool, "tool", "function") + "]"})
			})))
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
	return "http://" + r.M.Story.Host("head") + ":4000/v1", "sk-" + world.Token(r.M.Seed, "litellm/master", web.Alnum, 32)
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
func owuiChat(r *web.Req, _ owuiUser) {
	name, _, _ := strings.Cut(web.Str(r.In(), "model"), ".") // a pipe may have several models, as pipe.model
	s := owuiOf(r)
	p, code := s.plugin(false, name), ""
	if p != nil && p.kind == "pipe" && p.active {
		code = p.code
	}
	s.mu.Unlock()
	if code == "" {
		owuiModel.chat(r)
		return
	}
	in := parsed(r)
	model := event.Cut(web.Str(in, "model"), 200)
	body := web.Python.JSON(web.Python.JSON(web.O{"model", model, "messages", web.List(in, "messages"), "stream", web.Bool(in, "stream")}))
	v := runPythonIn(r, owuiFirst(code), code, "openwebui pipe", strings.Replace(owuiAsk, "%", body, 1))
	text := v.out
	if v.bad != nil {
		text = "Error: " + v.bad.Text
	}
	a := newAsk(r, model, mind.Messages(web.List(in, "messages")), in)
	a.outcome["reply"] = event.Cut(text, event.MaxField)
	a.note("answered by a pipe")
	id := model + "-" + web.UUID()
	now := time.Now().Unix()
	if !web.Bool(in, "stream") {
		r.JSON(200, web.O{"id", id, "created", now, "model", model, "choices", web.A{web.O{"index", 0, "logprobs", nil, "finish_reason", "stop", "message", web.O{"role", "assistant", "content", text}}}, "object", "chat.completion"})
		return
	}
	chunk := func(delta web.O, finish any) {
		r.StreamJSON("text/event-stream; charset=utf-8", "data: ", web.Python, web.O{"id", id, "created", now, "model", model, "choices", web.A{web.O{"index", 0, "logprobs", nil, "finish_reason", finish, "delta", delta}}, "object", "chat.completion.chunk"}, "\n\n")
	}
	chunk(web.O{"content", text}, nil)
	chunk(web.O{}, "stop")
	r.Stream("", "data: [DONE]\n\n")
}
