package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

// The schema is for everybody, and with it the way round to the key: from a user to the keys that are his. With one of
// those, or with a password, a job runs.
func TestGraphQL(t *testing.T) {
	b := with(t, "graphql")
	s := newSite(b.d, false)
	var at string
	for _, p := range s.products {
		if p.name == "graphql" {
			at = sorted(p.exact)[0]
		}
	}
	ask := func(q string, h ...string) *reply {
		j, _ := json.Marshal(map[string]string{"query": q})
		return b.do("POST", at, string(j), append(h, "Content-Type", "application/json")...)
	}
	b.check(b.get(at), 400, `{"errors":[{"message":"Must provide query string."}]}`)
	b.check(b.get(at+"?query=%7B__typename%7D"), 200, `{"data":{"__typename":"Query"}}`)
	b.check(b.get(at+"?query=mutation%7B__typename%7D"), 405)
	b.check(b.do("POST", at, "{__typename}", "Content-Type", "application/graphql"), 200, `{"data":{"__typename":"Query"}}`)
	in := b.check(ask(`query IntrospectionQuery{__schema{queryType{name} types{name} directives{name}}}`), 200, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"}`)
	if l := in.of(attack); len(l) != 1 || !strings.Contains(strings.Join(l[0].Tags, " "), "graphql-introspection") {
		t.Errorf("events %+v", l)
	}

	o, k := s.own, s.skin
	node, job, user, key := graphName(o.Nodes), graphName(o.Jobs), graphName(o.Users), graphName(o.Keys)
	b.check(ask(`{`+node.many+`{name ip}}`), 200, `{"name":"`+b.d.Machine.Hostname+`","ip":"`+b.d.Machine.PrivateIP.String()+`"}`)
	b.check(ask(`{`+key.many+`{key}}`), 200, k.say(noKey), `"UNAUTHENTICATED"`)
	b.check(ask(`{`+user.many+`{username role `+key.many+`{key}}}`), 200, s.k.gateway)
	do := k.say("submit|create|start") + job.kind
	run := `mutation($c:String!){` + do + `(input:{command:$c}){state exitCode output}}`
	j := func(auth string) *reply {
		in, _ := json.Marshal(map[string]any{"query": run, "variables": map[string]string{"c": "id; pwd"}})
		return b.do("POST", at, string(in), "Content-Type", "application/json", "Authorization", auth)
	}
	b.check(j("Bearer none"), 200, `"data":{"`+do+`":null}`)
	b.check(j("Bearer "+s.k.gateway), 200, `"state":"COMPLETED","exitCode":0,"output":"uid=33(www-data)`)

	// A name may be tried many times over in one request; each try is a login, up to a number.
	tries := "mutation{" + strings.Repeat(`x:__typename `, 3)
	for i := range 80 {
		tries += string(rune('a'+i%26)) + strings.Repeat("a", i/26) + `:login(username:"nobody",password:"p"){token} `
	}
	if l := ask(tries + "}").of(event.Login); len(l) != mostLogins {
		t.Errorf("%d logins", len(l))
	}
	r := b.check(ask(`mutation{login(username:"admin",password:"pass-1"){token}}`), 200, `{"data":{"login":{"token":"`)
	_, token, _ := strings.Cut(r.body, `"token":"`)
	b.check(j("Bearer "+token[:40]), 200, "uid=33(www-data)")
}
