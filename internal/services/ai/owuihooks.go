package ai

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// owuiLooks is what the page shows of a filter or an action, which the module says of itself.
type owuiLooks struct {
	toggle   bool // it is for each user to switch on, in each chat
	mine     bool // it has settings for each user
	icon     any
	priority int
	subs     []owuiButton // an action may be several
}

type owuiButton struct {
	id, name string
	icon     any
}

// maxOwuiIcons is how much of pictures every model of the list has beside it. One plugin holds a quarter of that.
const maxOwuiIcons = 64 << 10

func owuiLooksOf(text string) (l owuiLooks) {
	v, _ := web.Parse([]byte(text))
	left := maxOwuiIcons / 4
	icon := func(v any) any { // a picture may be in the address itself
		s := web.Str(v, "icon")
		if s == "" || len(s) > left {
			return nil
		}
		left -= len(s)
		return strings.Clone(s)
	}
	l = owuiLooks{toggle: web.Bool(v, "toggle"), mine: web.Bool(v, "mine"), icon: icon(v), priority: web.Int(v, 0, -1<<30, 1<<30, "priority")}
	for _, a := range web.List(v, "actions") {
		if len(l.subs) == 16 {
			break
		}
		b := owuiButton{strings.Clone(event.Cut(web.Str(a, "id"), 100)), strings.Clone(event.Cut(web.Str(a, "name"), 200)), l.icon}
		if web.Str(a, "icon") != web.Str(v, "icon") { // or it is that one, and not a copy for each
			b.icon = icon(a)
		}
		l.subs = append(l.subs, b)
	}
	return l
}

// owuiGlobal are the functions of a kind that are on for every model, in the order in which the product calls them.
// Nobody has the lock on what it returns.
func owuiGlobal(r *web.Req, kind string) (l []owuiPlugin) {
	s := owuiOf(r)
	defer s.mu.Unlock()
	for _, p := range s.plugins {
		if p.kind == kind && p.active && p.global {
			l = append(l, *p)
		}
	}
	order := func(p owuiPlugin) int { return web.Int(p.valves, p.looks.priority, -1<<30, 1<<30, "priority") }
	slices.SortFunc(l, func(a, b owuiPlugin) int { return cmp.Or(cmp.Compare(order(a), order(b)), cmp.Compare(a.id, b.id)) })
	return l
}

// owuiBeside is what each model has beside it in the page: the buttons below its answers, and the filters that can be
// switched on.
func owuiBeside(r *web.Req) (actions, filters web.A) {
	actions, filters = web.A{}, web.A{}
	left := maxOwuiIcons
	icon := func(of ...any) any { // the first there is, as long as there is room: there may be many models
		for _, x := range of {
			if s, _ := x.(string); s != "" && len(s) <= left {
				left -= len(s)
				return s
			}
		}
		return nil
	}
	for _, p := range owuiGlobal(r, "action") {
		if len(p.looks.subs) == 0 {
			actions = append(actions, web.O{"id", p.id, "name", p.name, "description", p.about, "icon", icon(p.manifest.Get("icon_url"), p.looks.icon)})
		}
		for _, b := range p.looks.subs {
			actions = append(actions, web.O{"id", p.id + "." + b.id, "name", cmp.Or(b.name, p.name+" ("+b.id+")"), "description", p.about, "icon", icon(b.icon, p.manifest.Get("icon_url"), p.looks.icon)})
		}
	}
	l := owuiGlobal(r, "filter")
	slices.SortFunc(l, func(a, b owuiPlugin) int { return cmp.Compare(a.id, b.id) })
	for _, p := range l {
		if p.looks.toggle {
			filters = append(filters, web.O{"id", p.id, "name", p.name, "description", p.about, "icon", icon(p.manifest.Get("icon_url"), p.looks.icon), "has_user_valves", p.looks.mine})
		}
	}
	return actions, filters
}

// hook calls a method of a filter or an action. there is false if it has none, or came to no end within what it may take.
func (p *owuiPlugin) hook(r *web.Req, which string, about web.O) (v any, there bool, why string) {
	printed := p.call(r, "_owui.hook("+owuiArg(which)+", "+owuiArg(about)+")", func(what, text string) {
		switch what {
		case "value":
			v, _ = web.Parse([]byte(text))
			there = true
		case "error":
			there, why = true, text
		case "fault": // the plugin could not be loaded
			_, why, _ = strings.Cut(text, "\n")
			there = true
		}
	})
	if there {
		r.Command(which+" of "+p.id, map[string]any{"printed": event.Cut(printed, event.MaxField), "failed": why})
	}
	return v, there, why
}

// owuiInlets has the filters that are on see a chat before its model does. It returns the request as they left it, or
// nil if none was there to look. ok is false after an answer: of a filter that would not let it pass.
func owuiInlets(r *web.Req, u owuiUser, in any, name string, pipe bool) (out web.O, ok bool) {
	asked, _ := in.(web.O)
	if _, known := shelves.For(r).find(r.M, name); asked == nil || !known && !pipe {
		return nil, true
	}
	began, on := time.Now(), web.Strs(asked, "filter_ids")
	for _, p := range owuiGlobal(r, "filter") {
		if p.code == "" || p.looks.toggle && !slices.Contains(on, p.id) || time.Since(began) > owuiAsking {
			continue
		}
		about := owuiAbout(r, u, p, asked, name)
		if extra, _ := about.Get("extra").(web.O); extra != nil {
			body, _ := about.Get("body").(web.O)
			about = about.Set("extra", append(extra, "__id__", p.id, "__model__", web.O{"id", name, "name", name})).Set("body", body.Set("metadata", extra.Get("__metadata__")))
		}
		v, there, why := p.hook(r, "inlet", about)
		if !there {
			continue
		}
		left, good := v.(web.O)
		if why == "" && !good {
			why = "'NoneType' object has no attribute 'pop'"
		}
		if why != "" {
			r.JSON(400, web.O{"detail", event.Cut(why, 64<<10)})
			return nil, false
		}
		out = web.O{}
		for i := 0; i+1 < len(left); i += 2 {
			if left[i] != "metadata" {
				out = append(out, left[i], left[i+1])
			}
		}
		for i := 0; i+1 < len(asked); i += 2 { // what the server had put aside
			if k, _ := asked[i].(string); slices.Contains(owuiKeeps, k) && k != "metadata" {
				out = append(out, k, asked[i+1])
			}
		}
		asked = out
	}
	return out, true
}

// owuiAct is a button below an answer.
func owuiAct(r *web.Req, u owuiUser) {
	in, _ := parsed(r).(web.O)
	wrong := func(why string) { r.JSON(400, web.O{"detail", event.Cut(why, 64<<10)}) }
	id, sub, _ := strings.Cut(event.Cut(r.Arg("id"), 200), ".")
	s := owuiOf(r)
	p := s.plugin(false, id)
	if p == nil {
		s.mu.Unlock()
		wrong("Action not found: " + id)
		return
	}
	c := *p
	s.mu.Unlock()
	name, named := in.Get("model").(string)
	if !named {
		wrong("'model'")
		return
	}
	_, known := shelves.For(r).find(r.M, name)
	if !known {
		first, _, _ := strings.Cut(name, ".")
		s = owuiOf(r)
		if p := s.plugin(false, first); p != nil && p.active {
			known = slices.ContainsFunc(p.models, func(m owuiPipeModel) bool { return m.id == name })
		}
		s.mu.Unlock()
	}
	switch {
	case !known:
		wrong("Model not found")
		return
	case c.kind != "action" || !c.active:
		wrong("Action not available: " + id)
		return
	}
	for _, k := range []string{"chat_id", "id", "session_id"} {
		if !slices.Contains(keysOf(in), k) {
			wrong("'" + k + "'")
			return
		}
	}
	about := owuiAbout(r, u, c, in, name).Set("body", in)
	if extra, _ := about.Get("extra").(web.O); extra != nil {
		about = about.Set("extra", append(extra, "__id__", cmp.Or(sub, id), "__model__", web.O{"id", name, "name", name}))
	}
	v, there, why := c.hook(r, "action", about)
	switch {
	case !there: // it has no such method, and then what came goes back
		r.JSON(200, in)
	case why != "":
		wrong("Error: " + why)
	default:
		r.JSON(200, v)
	}
}

func keysOf(o web.O) (l []string) {
	for i := 0; i+1 < len(o); i += 2 {
		k, _ := o[i].(string)
		l = append(l, k)
	}
	return l
}
