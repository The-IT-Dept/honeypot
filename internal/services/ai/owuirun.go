package ai

import (
	"cmp"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// owuiMemo is the Python that a plugin was loaded in. The product keeps the object that it made, and what a function
// writes down in itself is there the next time.
type owuiMemo struct {
	mu sync.Mutex // held while it runs
	k  core.Kernel
}

// end is for a plugin that is gone or was changed.
func (p *owuiPlugin) end() {
	if p.memo != nil {
		p.memo.end()
	}
}

func (m *owuiMemo) end() {
	keepKernel(&m.k, true)
	m.k.Drop()
}

const (
	maxOwuiSaid = 8 << 20 // bytes of an answer
	owuiPart    = 256     // what a part of one counts for at least, as each is sent in a message of its own
)

// owuiAsking is how long the server goes on asking pipes which models they are. A variable, so that tests need not wait.
var owuiAsking = 10 * time.Second

// owuiSaid is one thing that function.py told: of what kind, and what.
type owuiSaid func(kind, text string)

// call has function.py do line with the plugin, which it loads first if that is not in memory. More than one may ask at
// a time: whoever finds the plugin's own Python busy gets another. It returns what was printed.
func (p *owuiPlugin) call(r *web.Req, line string, say owuiSaid) string {
	m := p.memo
	if m == nil || !m.mu.TryLock() {
		m = &owuiMemo{}
		m.mu.Lock()
		defer m.end()
	}
	defer m.mu.Unlock()
	if m.k.Args == nil {
		m.k.Args = owuiProgram(r)
	}
	src := line
	if m.k.Empty() || line == "" {
		src = p.loading(line != "") + line
	}
	ctx, stop := context.WithCancel(r.Context())
	defer stop()
	out, n := &web.Buffer{Max: 64 << 10}, 0
	via := "openwebui " + p.kind
	run := func(ctx context.Context, src, dir string, o, e io.Writer, quiet bool) int {
		return web.Run(ctx, r.Deps, r.Sess, src, web.Cmd{Via: via, Dir: dir, Out: o, Err: e, Quiet: quiet, Within: quiet})
	}
	c := &core.Cell{Src: src, Name: "<string>", Shell: func(ctx context.Context, src, dir string, o, e io.Writer) int {
		return run(ctx, src, dir, o, e, false)
	}, Saw: func(l string, status int) { noteStarted(r, l, via, status) },
		Show: func(_, kind string, data []py.Shown) {
			if len(data) == 0 {
				return
			}
			if n += owuiPart + len(data[0].Data); n > maxOwuiSaid {
				stop()
				return
			}
			say(kind, data[0].Data)
		}}
	for range 2 {
		whileLive(&m.k, func() { run(m.k.Run(ctx, c), core.KernelLine(web.UUID()), "", out, out, true) })
		if c.Bad == nil || c.Bad.Text != "name '_owui' is not defined" {
			break
		}
		c.Src, c.Bad = p.loading(true)+line, nil // others needed the room while it waited for its turn
	}
	if c.Bad != nil { // of function.py itself, or somebody else needed the room just now
		m.k.Drop()
		say("fault", c.Bad.Name+"\n"+c.Bad.Text)
	}
	return out.String()
}

// owuiProgram is the command line of the server, as ps has it.
func owuiProgram(r *web.Req) []string {
	if args := world.Serves(r.Deps, r.Sess); len(args) > 0 {
		return args
	}
	return []string{"/usr/bin/python3", "/usr/local/bin/open-webui", "serve"}
}

// loading is the Python that loads the plugin. quiet is for one that was loaded before.
func (p *owuiPlugin) loading(quiet bool) string {
	yes := func(b bool) string { return pick(b, "True", "False") }
	return "import sys as _sys, types as _types, json as _json\n" +
		"_owui = _sys.modules['open_webui.functions'] = _types.ModuleType('open_webui.functions')\n" +
		"exec(compile(" + owuiArg(owuiFile("function.py")) + ", '/usr/local/lib/python3.12/dist-packages/open_webui/functions.py', 'exec'), _owui.__dict__)\n" +
		"_owui.load(" + strings.Join([]string{yes(p.tool()), owuiArg(p.id), owuiArg(cmp.Or(p.given, p.code)), owuiArg(p.code), yes(quiet)}, ", ") + ")\n"
}

// owuiArg is v in Python.
func owuiArg(v any) string { return "_json.loads(" + web.Python.JSON(web.Python.JSON(v)) + ")" }

// load runs the code of a plugin that somebody saves, as the product does, and learns what it is. It returns the status
// and the words that the product refuses it with, if it does.
func (p *owuiPlugin) load(r *web.Req) (code int, why string) {
	kind := ""
	p.call(r, "", func(what, text string) {
		switch what {
		case "kept":
			p.code = p.given
		case "kind":
			kind = text
		case "looks":
			p.looks = owuiLooksOf(text)
		case "refused":
			v, _ := web.Parse([]byte(text))
			code, why = web.Int(v, 400, 200, 599, "0"), web.Str(v, "1")
		case "fault":
			name, words, _ := strings.Cut(text, "\n")
			// What our interpreter has not got is not the plugin's mistake.
			if !slices.Contains([]string{"ModuleNotFoundError", "ImportError", "NotImplementedError", "AttributeError", "TypeError", "MemoryError", "RecursionError"}, name) {
				code, why = 0, words
				if why == "" {
					why = " "
				}
			}
		}
	})
	if kind != "" {
		p.kind = kind
	}
	return code, why
}

// owuiPipeModel is one of the models that a pipe is.
type owuiPipeModel struct{ id, name string }

// list asks a pipe which models it is, as the product does whenever somebody asks for them. The caller has not got the lock.
// One that does not get to its answer, as there was no memory or time for it, is still what it was.
func (p *owuiPlugin) list(r *web.Req, stored any) {
	l, mine, told := []owuiPipeModel{}, false, false
	p.call(r, "_owui.models("+owuiArg(stored)+")", func(what, text string) {
		if what != "models" {
			return
		}
		told = true
		v, _ := web.Parse([]byte(text))
		all, _ := v.([]any)
		for i, x := range all {
			switch {
			case i == 0:
				mine = web.Bool(x, "has_user_valves")
				if web.Bool(x, "alone") {
					l = append(l, owuiPipeModel{p.id, p.name})
				}
			case len(l) < 256:
				l = append(l, owuiPipeModel{p.id + "." + event.Cut(web.Str(x, "id"), 200), event.Cut(web.Str(x, "name"), 200)})
			}
		}
	})
	if told {
		p.models, p.hasMine = l, mine
	}
}

// owuiPipes are the pipes that are on. Those that are several models are asked again which, one after the other: when that
// has taken long, the rest are what they said the last time.
func owuiPipes(r *web.Req) (l []owuiPlugin) {
	s := owuiOf(r)
	for _, p := range s.plugins {
		if p.kind == "pipe" && p.active && p.code != "" {
			l = append(l, *p)
		}
	}
	s.mu.Unlock()
	began := time.Now()
	for i := range l {
		p := &l[i]
		if len(p.models) == 1 && p.models[0].id == p.id || time.Since(began) > owuiAsking {
			continue
		}
		p.list(r, p.valves)
		s.mu.Lock()
		if x := s.plugin(false, p.id); x != nil && x.version == p.version {
			x.models, x.hasMine = p.models, p.hasMine
		}
		s.mu.Unlock()
	}
	return l
}

// owuiKeeps are the keys of a request that the server takes for itself before a model sees the rest.
var owuiKeeps = []string{"session_id", "chat_id", "id", "message_ids", "parent_id", "user_message", "parent_message", "background_tasks", "features", "variables", "chat_variables", "filter_ids", "tool_ids", "files", "folder_id",
	"machine_id", "terminal_id", "skill_ids", "params", "metadata", "queue", "new_chat", "assistant_message_id", "regeneration_message_id", "automation_id", "machine_cwd", "terminal_cwd"}

// owuiAbout is what a function is told of the request that it is called for: of a chat with a model of that name.
func owuiAbout(r *web.Req, u owuiUser, p owuiPlugin, in web.O, name string) web.O {
	body := web.O{}
	for i := 0; i+1 < len(in); i += 2 {
		if k, _ := in[i].(string); !slices.Contains(owuiKeeps, k) {
			body = append(body, k, in[i+1])
		}
	}
	or := func(k string, v any) any {
		if x := in.Get(k); x != nil {
			return x
		}
		return v
	}
	head := web.O{"host", r.Host}
	for k, v := range r.Header {
		head = append(head, strings.ToLower(k), strings.Join(v, ", "))
	}
	meta := web.O{"model_id", name, "tool_approval_resume", nil, "user_id", u.id, "user_agent", r.UserAgent(), "client_ip", r.Sess.Src.Addr().String(), "internal", false, "subagent", false, "chat_id", or("chat_id", ""),
		"user_message", nil, "user_message_id", nil, "assistant_message_id", nil, "regeneration_message_id", nil, "session_id", or("session_id", nil), "automation_id", nil, "folder_id", nil, "filter_ids", web.A{}, "tool_ids", or("tool_ids", nil),
		"files", or("files", nil), "features", or("features", web.O{}), "variables", or("variables", web.O{}), "chat_variables", web.O{}, "message_id", or("id", nil)}
	user := web.O{"id", u.id, "email", u.email, "username", nil, "role", "admin", "name", u.name, "profile_image_url", "/api/v1/users/" + u.id + "/profile/image", "profile_banner_image_url", nil, "bio", nil, "gender", nil, "date_of_birth", nil,
		"timezone", nil, "presence_state", nil, "status_emoji", nil, "status_message", nil, "status_expires_at", nil, "info", nil, "settings", nil, "oauth", nil, "scim", nil, "archived_at", nil, "archived_by", nil,
		"last_active_at", r.Now.Unix(), "updated_at", u.at.Unix(), "created_at", u.at.Unix()}
	base := "http://" + r.Host + "/"
	return web.O{"body", body, "valves", p.valves, "mine", p.mine, "request", web.O{"headers", head, "url", base + strings.TrimPrefix(r.URL.String(), "/"), "base", base, "from", r.Sess.Src.Addr().String(), "port", int64(r.Sess.Src.Port())},
		"extra", web.O{"__event_emitter__", nil, "__event_call__", nil, "__chat_id__", or("chat_id", nil), "__session_id__", or("session_id", nil), "__message_id__", or("id", nil), "__task__", nil, "__task_body__", nil,
			"__files__", or("files", web.A{}), "__user__", user, "__metadata__", meta, "__oauth_token__", nil, "__tools__", web.O{}}}
}

// owuiPipe has a pipe answer a chat. p is a copy of it, so nobody has the lock while it runs.
func owuiPipe(r *web.Req, u owuiUser, p owuiPlugin, name string) {
	in, _ := parsed(r).(web.O)
	about := owuiAbout(r, u, p, in, name)
	id, now, stream := name+"-"+web.UUID(), time.Now().Unix(), web.Bool(in, "stream")
	whole := func(kind string) web.O { // what every answer begins with
		return web.O{"id", id, "created", now, "model", name, "choices", web.A{web.O{"index", 0, "logprobs", nil, "finish_reason", nil}}, "object", kind}
	}
	const events = "text/event-stream; charset=utf-8"
	chunk := func(text string) {
		v, of := whole("chat.completion.chunk"), web.O{"index", 0, "logprobs", nil, "finish_reason", nil, "delta", web.O{"content", text}}
		if text == "" {
			of = web.O{"index", 0, "logprobs", nil, "finish_reason", "stop", "delta", web.O{}}
		}
		r.StreamJSON(events, "data: ", web.Python, v.Set("choices", web.A{of}), "\n\n")
	}
	var reply strings.Builder
	keep := func(s string) { reply.WriteString(event.Cut(s, max(0, event.MaxField-reply.Len()))) }
	code, answer, raw, over, sent := 200, any(nil), "", false, false
	printed := p.call(r, "_owui.chat("+owuiArg(about)+")", func(what, text string) {
		switch what {
		case "over":
			over = true
			return
		case "type":
			raw = text
			return
		case "end":
			over = true
		default:
			keep(text)
		}
		switch what {
		case "refused":
			v, _ := web.Parse([]byte(text))
			code, answer = web.Int(v, 400, 200, 599, "0"), web.O{"detail", web.At(v, "1")}
			return
		case "whole":
			answer, _ = web.Parse([]byte(text))
			return
		case "error", "fault":
			if what == "fault" { // the plugin could not be loaded
				_, text, _ = strings.Cut(text, "\n")
			}
			over, answer = true, web.O{"error", web.O{"detail", text}}
		case "text":
			if !stream {
				answer = whole("chat.completion").Set("choices", web.A{web.O{"index", 0, "logprobs", nil, "finish_reason", "stop", "message", web.O{"role", "assistant", "content", text}}})
			}
		}
		if !stream && what != "raw" {
			return
		}
		sent = true
		switch what {
		case "text":
			chunk(text)
		case "raw":
			r.Stream(pick(raw == "", events, raw), text)
		case "error", "fault":
			r.StreamJSON(events, "data: ", web.Python, answer, "\n\n")
		case "broken":
			r.Stream(events, "\n\ndata: {\"error\": {\"message\": \"Chat completion stream failed\"}}\n\ndata: [DONE]\n\n")
		case "end":
			chunk("")
			r.Stream(events, "data: [DONE]")
		}
	})
	a := newAsk(r, name, mind.Messages(web.List(in, "messages")), in)
	a.outcome["reply"] = reply.String()
	if printed != "" {
		a.outcome["printed"] = event.Cut(printed, event.MaxField)
	}
	a.note("answered by a pipe")
	switch {
	case sent:
	case code != 200 || answer != nil:
		r.JSON(code, answer)
	case !over: // it had no more memory or time
		if answer = (web.O{"error", web.O{"detail", ""}}); stream {
			r.StreamJSON(events, "data: ", web.Python, answer, "\n\n")
			return
		}
		r.JSON(200, answer)
	default: // something that is neither text nor made of texts is no message at all
		r.JSON(200, whole("chat.completion").Set("choices", web.A{web.O{"index", 0, "logprobs", nil, "finish_reason", "stop"}}))
	}
}

// owuiValves are the routes of what can be set of a plugin: by its administrator for everybody, and by each user.
func owuiValves(tool bool, one string) (l []web.Route) {
	for _, mine := range []bool{false, true} {
		at, class := one+"/valves", "Valves"
		if mine {
			at, class = at+"/user", "UserValves"
		}
		with := func(lost int, do func(r *web.Req, p owuiPlugin)) web.Handler {
			return signed(func(r *web.Req, _ owuiUser) {
				s := owuiOf(r)
				p := s.plugin(tool, r.Arg("id"))
				if p == nil {
					s.mu.Unlock()
					r.JSON(lost, web.O{"detail", owuiLost})
					return
				}
				c := *p
				s.mu.Unlock()
				do(r, c)
			})
		}
		ask := func(r *web.Req, p owuiPlugin, given string) (v any, there bool, why string) {
			p.call(r, "_owui.valves("+strconv.Quote(class)+", "+given+")", func(what, text string) {
				switch what {
				case "valves":
					v, _ = web.Parse([]byte(text))
					there = true
				case "fault":
					there, why = true, text
				}
			})
			return v, there, why
		}
		l = append(l,
			web.On("GET", at, with(pick(tool, 404, 401), func(r *web.Req, p owuiPlugin) {
				v := p.valves
				if mine {
					v = p.mine
				}
				if v == nil {
					v = web.O{}
				}
				r.JSON(200, v)
			})),
			web.On("GET", at+"/spec", with(pick(tool, 404, 401), func(r *web.Req, p owuiPlugin) {
				v, _, why := ask(r, p, "None")
				if why != "" {
					v = nil
				}
				r.JSON(200, v)
			})),
			web.On("POST", at+"/update", with(pick(tool && mine, 404, 401), func(r *web.Req, p owuiPlugin) {
				r.Command("set valves of "+p.id, map[string]any{"valves": event.Cut(string(r.Body), 8<<10)})
				in, _ := parsed(r).(web.O)
				v, there, why := ask(r, p, owuiArg(in))
				set, _ := v.(web.O)
				switch {
				case !there:
					r.JSON(401, web.O{"detail", owuiLost})
					return
				case why != "":
					r.JSON(400, web.O{"detail", "[ERROR: Error updating " + pick(tool, "tool", "function") + pick(mine, " user", "") + " valves]"})
					return
				}
				if len(web.Compact.JSON(set)) <= maxOwuiSource {
					s := owuiOf(r)
					if p := s.plugin(tool, p.id); p != nil {
						if mine {
							p.mine = set
						} else {
							p.valves = set
						}
					}
					s.mu.Unlock()
				}
				r.JSON(200, set)
			})))
	}
	return l
}
