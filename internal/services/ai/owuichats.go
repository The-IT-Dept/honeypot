package ai

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// owuiChatKept is a chat that somebody saved. The page of the product does so for every one, and those who write a client
// of their own do it to leave something for others to find.
type owuiChatKept struct {
	id, by, title       string // by is the id of the user
	chat, vars          string // JSON, which is smaller than what it is parsed to
	current             any    // the message at the end of the branch that is shown
	archived, pinned    bool
	made, changed, read int64
}

const (
	maxOwuiChats  = 64
	maxOwuiChatty = 256 << 10 // of all the chats of one source
	owuiChatsPage = 60
)

const owuiOops = "Something went wrong :/"

func (c *owuiChatKept) brief() web.O {
	return web.O{"id", c.id, "title", c.title, "updated_at", c.changed, "created_at", c.made, "last_read_at", c.read, "snippet", nil, "active", false, "pending_approval", false, "archived", c.archived}
}

func (c *owuiChatKept) view(more ...any) web.O {
	chat, _ := web.Parse([]byte(c.chat))
	vars, _ := web.Parse([]byte(c.vars))
	return append(web.O{"id", c.id, "user_id", c.by, "title", c.title, "chat", chat, "updated_at", c.changed, "created_at", c.made, "share_id", nil, "archived", c.archived, "pinned", c.pinned, "meta", web.O{}, "variables", vars,
		"folder_id", nil, "task_id", nil, "todos", nil, "summary", nil, "current_message_id", c.current, "context_usage", nil}, more...)
}

// keepChat puts a chat among those of the source, for which the oldest make room. One that is too large by itself is
// answered as all are, and is not there later.
func (s *owui) keepChat(c owuiChatKept) {
	size := func(c *owuiChatKept) int { return len(c.chat) + len(c.vars) + len(c.title) }
	left := maxOwuiChatty - size(&c)
	if left < 0 {
		return
	}
	s.chats = slices.DeleteFunc(s.chats, func(x *owuiChatKept) bool { return x.id == c.id })
	from := len(s.chats) // they are in the order in which they were last written
	for from > 0 && len(s.chats)-from < maxOwuiChats-1 {
		if left -= size(s.chats[from-1]); left < 0 {
			break
		}
		from--
	}
	s.chats = slices.Delete(s.chats, 0, from)
	s.chats = append(s.chats, &c)
}

func (s *owui) chat(id string) *owuiChatKept {
	if i := slices.IndexFunc(s.chats, func(c *owuiChatKept) bool { return c.id == id }); i >= 0 {
		return s.chats[i]
	}
	return nil
}

// overlay is a with the keys of b in place of its own. It looks each up once, as there may be many.
func overlay(a, b web.O) web.O {
	out, at := slices.Clone(a), make(map[string]int, (len(a)+len(b))/2)
	for i := 0; i+1 < len(a); i += 2 {
		k, _ := a[i].(string)
		at[k] = i
	}
	for i := 0; i+1 < len(b); i += 2 {
		k, _ := b[i].(string)
		if j, ok := at[k]; ok {
			out[j+1] = b[i+1]
			continue
		}
		at[k] = len(out)
		out = append(out, k, b[i+1])
	}
	return out
}

// owuiAuthors says of every message that it is u's, as the product does whatever the client says. It is false for what is
// no chat.
func owuiAuthors(chat web.O, u owuiUser) (web.O, bool) {
	good := true
	mark := func(v any) any {
		m, ok := v.(web.O)
		if !ok {
			good = false
			return v
		}
		if m = m.Set("user_id", u.id); web.Str(m, "role") == "user" {
			m = m.Set("user", web.O{"id", u.id, "name", u.name})
		}
		return m
	}
	if h := chat.Get("history"); h != nil {
		history, ok := h.(web.O)
		if !ok {
			return nil, false
		}
		if v := history.Get("messages"); v != nil {
			messages, ok := v.(web.O)
			if !ok {
				return nil, false
			}
			for i := 1; i < len(messages); i += 2 {
				messages[i] = mark(messages[i])
			}
		}
	}
	if v := chat.Get("messages"); v != nil {
		messages, ok := v.(web.A)
		if !ok {
			return nil, false
		}
		for i := range messages {
			messages[i] = mark(messages[i])
		}
	}
	return chat, good
}

// owuiHistory puts the messages of a client to those that are there, so that none is lost, and works out anew which
// follows which.
func owuiHistory(old, in web.O) web.O {
	a, _ := old.Get("messages").(web.O)
	b, _ := in.Get("messages").(web.O)
	all := overlay(a, b)
	has, next := make(map[string]bool, len(all)/2), map[string]web.A{}
	for i := 0; i+1 < len(all); i += 2 {
		has[all[i].(string)] = true //nolint:forcetypeassert // overlay made it
	}
	for i := 0; i+1 < len(all); i += 2 {
		if up := web.Str(all[i+1], "parentId"); has[up] {
			next[up] = append(next[up], all[i])
		}
	}
	for i := 0; i+1 < len(all); i += 2 {
		l := next[all[i].(string)] //nolint:forcetypeassert // as above
		if l == nil {
			l = web.A{}
		}
		if m, ok := all[i+1].(web.O); ok {
			all[i+1] = m.Set("childrenIds", l)
		}
	}
	var current any
	for _, h := range []web.O{in, old} {
		if id := web.Str(h, "currentId"); has[id] {
			current = id
			break
		}
	}
	return overlay(overlay(old, in), web.O{"messages", all, "currentId", current})
}

// owuiCurrent is the message at which a chat goes on.
func owuiCurrent(chat web.O) any {
	for _, at := range [][]string{{"history", "currentId"}, {"currentId"}, {"branchPointMessageId"}} {
		if s := web.Str(chat, at...); s != "" {
			return s
		}
	}
	l := web.List(chat, "messages")
	for i := len(l) - 1; i >= 0; i-- {
		if s := web.Str(l[i], "id"); s != "" {
			return s
		}
	}
	return nil
}

// owuiChatIn is the chat in a request, or the end of it with an answer.
func owuiChatIn(r *web.Req) (in, chat web.O, ok bool) {
	in, _ = parsed(r).(web.O)
	v := in.Get("chat")
	if chat, ok = v.(web.O); ok {
		return in, chat, true
	}
	why := web.O{"type", "missing", "loc", web.A{"body", "chat"}, "msg", "Field required", "input", in}
	if in == nil {
		why = web.O{"type", "missing", "loc", web.A{"body"}, "msg", "Field required", "input", nil}
	} else if v != nil {
		why = web.O{"type", "dict_type", "loc", web.A{"body", "chat"}, "msg", "Input should be a valid dictionary", "input", v}
	}
	r.JSON(422, web.O{"detail", web.A{why}})
	return nil, nil, false
}

// owuiTitle is what a chat is called; ok is false for a title that is not text.
func owuiTitle(chat web.O) (title string, ok bool) {
	for i := 0; i+1 < len(chat); i += 2 {
		if chat[i] == "title" {
			title, ok = chat[i+1].(string)
			return title, ok
		}
	}
	return "New Chat", true
}

func owuiNewChat(r *web.Req, u owuiUser) {
	in, chat, ok := owuiChatIn(r)
	if !ok {
		return
	}
	if in.Get("folder_id") != nil || in.Get("task_id") != nil { // there are none
		r.JSON(404, web.O{"detail", owuiLost})
		return
	}
	chat, ok = owuiAuthors(chat, u)
	title, named := owuiTitle(chat)
	if !ok || !named {
		r.JSON(400, web.O{"detail", owuiOops})
		return
	}
	now := r.Now.Unix()
	vars, _ := in.Get("variables").(web.O)
	c := owuiChatKept{id: web.UUID(), by: u.id, title: strings.Clone(title), chat: web.Compact.JSON(chat), vars: web.Compact.JSON(append(web.O{}, vars...)), current: owuiCurrent(chat), made: now, changed: now, read: now}
	s := owuiOf(r)
	s.keepChat(c)
	s.mu.Unlock()
	r.JSON(200, c.view())
}

func owuiChangeChat(r *web.Req, u owuiUser) {
	in, chat, ok := owuiChatIn(r)
	if !ok {
		return
	}
	s := owuiOf(r)
	p := s.chat(r.Arg("id"))
	if p == nil {
		s.mu.Unlock()
		r.JSON(401, web.O{"detail", owuiForbidden})
		return
	}
	c := *p
	s.mu.Unlock()
	if chat, ok = owuiAuthors(chat, u); !ok {
		r.Text(500, "Internal Server Error")
		return
	}
	v, _ := web.Parse([]byte(c.chat))
	old, _ := v.(web.O)
	all := overlay(old, chat)
	if h, _ := chat.Get("history").(web.O); h != nil {
		was, _ := old.Get("history").(web.O)
		all = all.Set("history", owuiHistory(was, h))
		c.current = owuiCurrent(all)
	}
	if title, ok := owuiTitle(all); ok {
		c.title = strings.Clone(title)
	}
	if chat.Get("history") != nil || chat.Get("messages") != nil {
		c.changed = r.Now.Unix()
	}
	if vars, ok := in.Get("variables").(web.O); ok {
		c.vars = web.Compact.JSON(vars)
	}
	c.chat = web.Compact.JSON(all)
	s = owuiOf(r)
	if s.chat(c.id) != nil { // or somebody has deleted it by now
		s.keepChat(c)
	}
	s.mu.Unlock()
	r.JSON(200, c.view("write_access", true, "run_ids", nil, "stream_sequences", nil))
}

// says reports whether a chat has a text, which is in small letters, in its title or in a message.
func (c *owuiChatKept) says(text string) bool {
	if strings.Contains(strings.ToLower(c.title), text) {
		return true
	}
	v, _ := web.Parse([]byte(c.chat))
	in := func(m any) bool { return strings.Contains(strings.ToLower(web.Str(m, "content")), text) }
	messages, _ := web.At(v, "history", "messages").(web.O)
	for i := 1; i < len(messages); i += 2 {
		if in(messages[i]) {
			return true
		}
	}
	return slices.ContainsFunc(web.List(v, "messages"), in)
}

// owuiListChats gives those of the user's chats that are wanted, the last one first.
func owuiListChats(want func(r *web.Req, c *owuiChatKept) bool, paged bool) web.Handler {
	return signed(func(r *web.Req, u owuiUser) {
		s := owuiOf(r)
		var l []owuiChatKept
		for _, c := range s.chats {
			if c.by == u.id {
				l = append(l, *c)
			}
		}
		s.mu.Unlock()
		slices.SortStableFunc(l, func(a, b owuiChatKept) int {
			by := cmp.Compare(a.changed, b.changed)
			switch cmp.Or(r.Q("sort_by"), r.Q("order_by")) {
			case "title":
				by = cmp.Compare(a.title, b.title)
			case "created_at":
				by = cmp.Compare(a.made, b.made)
			}
			if cmp.Or(r.Q("sort_dir"), r.Q("direction")) != "asc" {
				by = -by
			}
			return cmp.Or(by, cmp.Compare(a.id, b.id))
		})
		out := web.A{}
		for i := range l {
			if want(r, &l[i]) {
				out = append(out, l[i].brief())
			}
		}
		if page, err := strconv.Atoi(r.Q("page")); err == nil || paged {
			size := owuiChatsPage
			if n, err := strconv.Atoi(r.Q("limit")); err == nil && n > 0 {
				size = min(n, size)
			}
			from := min((max(min(page, maxOwuiChats), 1)-1)*size, len(out))
			out = out[from:min(from+size, len(out))]
		}
		r.JSON(200, out)
	})
}

// owuiChats are the routes of the chats that are kept. The first that fits is taken, so those with a name are before
// those with an id.
func owuiChats() []web.Route {
	const at = "/api/v1/chats"
	yes := func(r *web.Req, name string) bool {
		return slices.Contains([]string{"true", "1", "yes", "on", "t", "y"}, strings.ToLower(r.Q(name)))
	}
	list := owuiListChats(func(r *web.Req, c *owuiChatKept) bool {
		state := r.Q("status")
		return (!c.pinned || yes(r, "include_pinned")) && (state == "all" || c.archived == (state == "archived"))
	}, false)
	archived := owuiListChats(func(r *web.Req, c *owuiChatKept) bool {
		return c.archived && strings.Contains(strings.ToLower(c.title), strings.ToLower(r.Q("query")))
	}, true)
	search := owuiListChats(func(r *web.Req, c *owuiChatKept) bool {
		return !c.archived && c.says(strings.ToLower(strings.TrimSpace(r.Q("text"))))
	}, true)
	// each runs do on the user's chats, with the lock.
	each := func(do func(r *web.Req, c *owuiChatKept)) web.Handler {
		return signed(func(r *web.Req, u owuiUser) {
			s := owuiOf(r)
			defer s.mu.Unlock()
			for _, c := range s.chats {
				if c.by == u.id {
					do(r, c)
				}
			}
			r.JSON(200, true)
		})
	}
	whole := func(only bool, each func(r *web.Req, c *owuiChatKept)) func(r *web.Req, u owuiUser) {
		return func(r *web.Req, u owuiUser) {
			s := owuiOf(r)
			l := make([]owuiChatKept, 0, len(s.chats))
			for _, c := range slices.Backward(s.chats) {
				if c.by == u.id && (c.archived || !only) {
					l = append(l, *c)
				}
			}
			s.mu.Unlock()
			for i := range l {
				each(r, &l[i])
			}
		}
	}
	// one runs do on the chat of the path, with the lock, and gives what it returns.
	one := func(code int, lost string, do func(s *owui, c *owuiChatKept) any) web.Handler {
		return signed(func(r *web.Req, _ owuiUser) {
			s := owuiOf(r)
			c := s.chat(r.Arg("id"))
			if c == nil {
				s.mu.Unlock()
				r.JSON(code, web.O{"detail", lost})
				return
			}
			v := do(s, c)
			s.mu.Unlock()
			r.JSON(200, v)
		})
	}
	return []web.Route{
		web.On("GET", at+"/", list), web.On("GET", at+"/list", list), web.On("GET", at+"/search", search),
		web.On("GET", at+"/pinned", owuiListChats(func(_ *web.Req, c *owuiChatKept) bool { return c.pinned && !c.archived }, false)),
		web.On("GET", at+"/archived", archived),
		web.On("GET", at+"/archived/count", signed(func(r *web.Req, u owuiUser) {
			n := 0
			whole(true, func(*web.Req, *owuiChatKept) { n++ })(r, u)
			r.JSON(200, n)
		})),
		web.On("GET", at+"/all", signed(func(r *web.Req, u owuiUser) {
			whole(false, func(r *web.Req, c *owuiChatKept) {
				r.Stream("application/x-ndjson", web.Compact.JSON(c.view())+"\n")
			})(r, u)
			r.Stream("application/x-ndjson", "")
		})),
		web.On("GET", at+"/all/archived", signed(func(r *web.Req, u owuiUser) {
			l := web.A{}
			whole(true, func(_ *web.Req, c *owuiChatKept) { l = append(l, c.view()) })(r, u)
			r.JSON(200, l)
		})),
		web.On("GET", at+"/all/tags", always(web.A{})), web.On("GET", at+"/shared", always(web.A{})),
		web.On("POST", at+"/new", signed(owuiNewChat)),
		web.On("POST", at+"/archive/all", each(func(_ *web.Req, c *owuiChatKept) { c.archived = true })),
		web.On("POST", at+"/unarchive/all", each(func(_ *web.Req, c *owuiChatKept) { c.archived = false })),
		web.On("DELETE", at+"/", signed(func(r *web.Req, u owuiUser) {
			s := owuiOf(r)
			s.chats = slices.DeleteFunc(s.chats, func(c *owuiChatKept) bool { return c.by == u.id })
			s.mu.Unlock()
			r.JSON(200, true)
		})),
		web.On("GET", at+"/{id}", one(401, owuiLost, func(_ *owui, c *owuiChatKept) any {
			return c.view("write_access", true, "run_ids", web.A{}, "stream_sequences", nil)
		})),
		web.On("GET", at+"/{id}/pinned", one(401, owuiOops, func(_ *owui, c *owuiChatKept) any { return c.pinned })),
		web.On("GET", at+"/{id}/tags", one(401, owuiLost, func(*owui, *owuiChatKept) any { return web.A{} })),
		web.On("POST", at+"/{id}/pin", one(401, owuiOops, func(_ *owui, c *owuiChatKept) any {
			c.pinned = !c.pinned
			return c.view()
		})),
		web.On("POST", at+"/{id}/archive", one(401, owuiOops, func(_ *owui, c *owuiChatKept) any {
			c.archived = !c.archived
			return c.view()
		})),
		web.On("DELETE", at+"/{id}", one(404, owuiLost, func(s *owui, c *owuiChatKept) any {
			s.chats = slices.DeleteFunc(s.chats, func(x *owuiChatKept) bool { return x == c })
			return true
		})),
		web.On("POST", at+"/{id}", signed(owuiChangeChat)),
	}
}
