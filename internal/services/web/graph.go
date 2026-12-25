package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/web/graphql"
	"github.com/the-it-dept/honeypot/internal/world"
)

// graphQL is the cluster's API once more, for its own front end, in the way of express-graphql. It tells its schema to
// anybody. The keys are for who has signed in, or so it was meant: asked for by way of their users they are for all, and
// with one of them a job can be started.
func (s *site) graphQL() product {
	p := product{name: "graphql", exact: map[string]func(*req){}}
	for _, at := range s.choose("graphql", 1, "/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql") {
		p.exact[at] = (*req).graph
	}
	return p
}

// graphNames are what one install calls a kind of thing: the list, one of it, and its type.
type graphNames struct{ many, one, kind string }

func graphName(at string) graphNames {
	w := strings.Split(path.Base(at), "-")
	for i := 1; i < len(w); i++ {
		w[i] = strings.ToUpper(w[i][:1]) + w[i][1:]
	}
	n := graphNames{many: strings.Join(w, "")}
	switch n.one = strings.TrimSuffix(n.many, "s"); n.many {
	case "people":
		n.one = "person"
	case n.one: // a queue
		n.many += "s"
	}
	n.kind = strings.ToUpper(n.one[:1]) + n.one[1:]
	return n
}

const mostLogins = 50 // tried in one request, by as many names for the one field

func (q *req) graph() {
	query, name, vars := q.graphAsked()
	refuse := func(code int, msg string, more ...string) {
		q.dynamic(code, "application/json; charset=utf-8", toJSON(map[string]any{"errors": []map[string]string{{"message": msg}}}), more...)
	}
	switch {
	case q.r.Method != http.MethodGet && q.r.Method != http.MethodPost:
		refuse(http.StatusMethodNotAllowed, "GraphQL only supports GET and POST requests.", "Allow", "GET, POST")
		return
	case query == "":
		refuse(http.StatusBadRequest, "Must provide query string.")
		return
	case q.r.Method == http.MethodGet && graphql.Changes(query):
		refuse(http.StatusMethodNotAllowed, "Can only perform a mutation operation from a POST request.", "Allow", "POST")
		return
	}
	data, problems := graphql.Do(q.graphSchema(), query, name, vars)
	out := graphql.Object{}
	if len(problems) > 0 {
		l := []any{}
		for _, p := range problems {
			o := graphql.Object{"message", p.Message}
			if p.Line > 0 {
				o = o.With("locations", []any{graphql.Object{"line", p.Line, "column", p.Column}})
			}
			if p.Path != nil {
				o = o.With("path", p.Path, "extensions", graphql.Object{"code", p.Code})
			}
			l = append(l, o)
		}
		out = out.With("errors", l)
	}
	code := http.StatusOK
	if data == nil {
		code = http.StatusBadRequest
	} else {
		out = out.With("data", data)
	}
	q.dynamic(code, "application/json; charset=utf-8", plainJSON(out))
}

// graphAsked takes the query out of the address, a form, JSON or the bare body.
func (q *req) graphAsked() (query, name string, vars map[string]any) {
	b := httpx.Body(q.r)
	var in struct {
		Query     string          `json:"query"`
		Name      string          `json:"operationName"`
		Variables json.RawMessage `json:"variables"`
	}
	switch ct := q.r.Header.Get("Content-Type"); {
	case strings.HasPrefix(ct, "application/graphql"):
		in.Query = string(b)
	case strings.Contains(ct, "json") || len(b) > 0 && b[0] == '{': // a field of another kind spoils only itself
		_ = jsonsize.Decode(q.r.Context(), b, &in)
	}
	if in.Query == "" {
		in.Query, in.Name, in.Variables = q.get("query"), q.get("operationName"), json.RawMessage(q.get("variables"))
	}
	_ = jsonsize.Decode(q.r.Context(), in.Variables, &vars)
	return in.Query, in.Name, vars
}

func (q *req) graphSchema() *graphql.Schema {
	s, m, o, k, now := q.s, q.s.m, q.s.own, q.s.skin, time.Now()
	in := sync.OnceValue(q.allowed)
	guarded := func(get func(map[string]any) (any, error)) func(map[string]any) (any, error) {
		return func(args map[string]any) (any, error) {
			if !in() {
				return nil, &graphql.Problem{Message: k.say(noKey), Code: "UNAUTHENTICATED"}
			}
			return get(args)
		}
	}
	type row = map[string]any
	node, jobn, user, key := graphName(o.Nodes), graphName(o.Jobs), graphName(o.Users), graphName(o.Keys)
	field := func(name, typ string, args ...graphql.Field) graphql.Field {
		return graphql.Field{Name: name, Type: typ, Args: args}
	}
	some := func(l []graphql.Field, may ...graphql.Field) []graphql.Field { // not every install has every field
		for _, f := range may {
			if m.Seed.Int("web/graph/"+f.Name+f.Type, 3) > 0 {
				l = append(l, f)
			}
		}
		return l
	}
	names := sync.OnceValue(func() (l []any) {
		l = append(l, row{"id": "1", "name": m.Hostname, "ip": m.PrivateIP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": "allocated"})
		for i, p := range world.Peers(m)[:3+m.Seed.Int("web/peers", 4)] {
			l = append(l, row{"id": fmt.Sprint(i + 2), "name": p.Name, "ip": p.IP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": m.Pick(fmt.Sprint("web/peer/", i), "allocated", "allocated", "idle", "mixed", "drained")})
		}
		return l
	})
	queue := sync.OnceValue(func() (l []any) {
		for _, j := range jobs(m, now) {
			r := row{"id": fmt.Sprint(j.id), "name": j.name, "user": j.user, "node": j.node, "gpus": j.gpus, "state": j.state}
			if j.started != "" {
				r["started"], r["elapsed"] = j.started+"Z", j.elapsed
			}
			l = append(l, r)
		}
		return l
	})
	used := now.UTC().Add(-m.Story.Ago("web/key", 40*time.Second, now)).Format(time.RFC3339)
	keys := []any{row{"id": fmt.Sprint(1 + m.Seed.Int("web/key/id", 40)), "name": k.say("gateway|default|inference|vllm|prod"), "key": s.k.gateway, "scopes": []any{k.say("inference|all|*|chat")}, "lastUsed": used}}
	staff := world.Staff(m)
	var people []any
	for i, role := range []string{"admin", k.say("user|member|viewer"), k.say("service|bot|automation")} {
		r := row{"id": fmt.Sprint(i + 1), "username": staff[i], "email": staff[i] + "@" + m.Domain, "role": role, key.many: []any{}}
		if i == 0 {
			r[key.many] = keys
		}
		people = append(people, r)
	}
	find := func(l func() []any, by string) func(map[string]any) (any, error) {
		return func(args map[string]any) (any, error) {
			for _, r := range l() {
				if r.(row)[by] == graphql.Text(args[by]) { //nolint:forcetypeassert // they were made above
					return r, nil
				}
			}
			return nil, nil //nolint:nilnil // as GraphQL has it
		}
	}
	all := func(l func() []any) func(map[string]any) (any, error) {
		return func(map[string]any) (any, error) { return l(), nil }
	}
	them := func() []any { return people }
	get := func(f graphql.Field, by func(map[string]any) (any, error)) graphql.Field { f.Get = by; return f }

	tried := 0
	login := func(args map[string]any) (any, error) {
		if tried++; tried > mostLogins {
			return nil, &graphql.Problem{Message: k.say("Too many requests|too many attempts|Rate limit exceeded"), Code: "TOO_MANY_REQUESTS"}
		}
		name := graphql.Text(args["username"])
		if !q.enter(name, graphql.Text(args["password"]), "admin") {
			return nil, &graphql.Problem{Message: k.say(wrongOnPage), Code: "UNAUTHENTICATED"}
		}
		who, _ := find(them, "username")(row{"username": name})
		if who == nil {
			who = people[0]
		}
		return row{"token": s.seal("token", 40), user.one: who}, nil
	}
	start := guarded(func(args map[string]any) (any, error) {
		what, _ := args["input"].(row)
		c := graphql.Text(what["command"])
		if c == "" {
			return nil, errors.New(k.say(noCommand))
		}
		out, status := q.runAs("www-data", c)
		state := "COMPLETED"
		if status != 0 {
			state = "FAILED"
		}
		return row{"id": fmt.Sprint(world.Jobs(m, now)[0].ID + 1), "name": graphql.Text(what["name"]), "state": state, "exitCode": status, "output": out}, nil
	})
	input := jobn.kind + "Input"
	return &graphql.Schema{Types: []graphql.Type{
		{Name: "Query", Kind: "OBJECT", Fields: []graphql.Field{
			get(field(node.many, "["+node.kind+"!]!"), all(names)), get(field(node.one, node.kind, field("name", "String!")), find(names, "name")),
			get(field(jobn.many, "["+jobn.kind+"!]!"), all(queue)), get(field(jobn.one, jobn.kind, field("id", "ID!")), find(queue, "id")),
			get(field(user.many, "["+user.kind+"!]!"), all(them)), get(field(user.one, user.kind, field("id", "ID!")), find(them, "id")),
			get(field(key.many, "["+key.kind+"!]"), guarded(func(map[string]any) (any, error) { return keys, nil })),
		}},
		{Name: node.kind, Kind: "OBJECT", Fields: some([]graphql.Field{field("id", "ID!"), field("name", "String!"), field("ip", "String!")}, field("model", "String"), field("gpus", "Int!"), field("state", "String!"))},
		{Name: jobn.kind, Kind: "OBJECT", Fields: some([]graphql.Field{field("id", "ID!"), field("name", "String!"), field("state", "String!")}, field("user", "String"), field("node", "String"), field("gpus", "Int"), field("started", "String"), field("elapsed", "String"), field("exitCode", "Int"))},
		{Name: user.kind, Kind: "OBJECT", Fields: some([]graphql.Field{field("id", "ID!"), field("username", "String!"), field("role", "String!"), field(key.many, "["+key.kind+"!]!")}, field("email", "String"))},
		{Name: key.kind, Kind: "OBJECT", Fields: some([]graphql.Field{field("id", "ID!"), field("name", "String!"), field("key", "String!")}, field("scopes", "[String!]"), field("lastUsed", "String"))},
		{Name: "Mutation", Kind: "OBJECT", Fields: []graphql.Field{
			get(field("login", "Session", field("username", "String!"), field("password", "String!")), login),
			get(field(k.say("submit|create|start")+jobn.kind, jobn.kind+"Result", field("input", input+"!")), start),
		}},
		{Name: "Session", Kind: "OBJECT", Fields: []graphql.Field{field("token", "String!"), field(user.one, user.kind+"!")}},
		{Name: input, Kind: "INPUT_OBJECT", Fields: some([]graphql.Field{field("command", "String!")}, field("name", "String"), field(node.one, "String"), field("gpus", "Int"))},
		{Name: jobn.kind + "Result", Kind: "OBJECT", Fields: []graphql.Field{field("id", "ID!"), field("state", "String!"), field("exitCode", "Int"), field("output", "String")}},
	}}
}
