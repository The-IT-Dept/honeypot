package graphql

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	aiweb "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func schema() *Schema {
	return &Schema{Types: []Type{
		{Name: "Query", Kind: "OBJECT", Fields: []Field{
			{Name: "things", Type: "[Thing!]!", Get: func(map[string]any) (any, error) {
				return []any{map[string]any{"id": "1", "name": "a"}, map[string]any{"id": "2", "name": "b"}}, nil
			}},
			{Name: "thing", Type: "Thing", Args: []Field{{Name: "id", Type: "ID!"}}, Get: func(a map[string]any) (any, error) {
				return map[string]any{"id": Text(a["id"]), "name": "n" + Text(a["id"])}, nil
			}},
			{Name: "secret", Type: "String", Get: func(map[string]any) (any, error) {
				return nil, &Problem{Message: "no", Code: "UNAUTHENTICATED"}
			}},
		}},
		{Name: "Thing", Kind: "OBJECT", Fields: []Field{{Name: "id", Type: "ID!"}, {Name: "name", Type: "String"}}},
		{Name: "Mutation", Kind: "OBJECT", Fields: []Field{{Name: "add", Type: "Int", Args: []Field{{Name: "to", Type: "Int"}}, Get: func(a map[string]any) (any, error) { return a["to"], nil }}}},
	}}
}

func do(query string, vars map[string]any) string {
	data, problems := Do(schema(), query, "", vars)
	var l []string
	for _, p := range problems {
		l = append(l, p.Message)
	}
	return strings.TrimSpace(aiweb.Format{Comma: ",", Colon: ":"}.JSON(data) + " " + strings.Join(l, "|"))
}

func TestQueries(t *testing.T) {
	for _, c := range [][2]string{
		{`{__typename}`, `{"__typename":"Query"}`},
		{`query X { things { id, name } }`, `{"things":[{"id":"1","name":"a"},{"id":"2","name":"b"}]}`},
		{`{a:thing(id:7){name} b:thing(id:"x"){n:name __typename}}`, `{"a":{"name":"n7"},"b":{"n":"nx","__typename":"Thing"}}`},
		{`query($i:ID!=3){thing(id:$i){...F ...on Thing{id}}} fragment F on Thing{name}`, `{"thing":{"name":"n3","id":"3"}}`},
		{"{thing(id:1){id} # a word\n thing(id:1){name @skip(if:true) x:name @include(if:true)}}", `{"thing":{"id":"1","x":"n1"}}`},
		{`{secret things{id}}`, `{"secret":null,"things":[{"id":"1"},{"id":"2"}]} no`},
		{`mutation{add(to:4)}`, `{"add":4}`},
		{`{__type(name:"Thing"){name kind fields{name type{kind ofType{name}}}}}`, `{"__type":{"name":"Thing","kind":"OBJECT","fields":[{"name":"id","type":{"kind":"NON_NULL","ofType":{"name":"ID"}}},{"name":"name","type":{"kind":"SCALAR","ofType":null}}]}}`},
		{`{__type(name:"None"){name}}`, `{"__type":null}`},
		{`{thin}`, `{} Cannot query field "thin" on type "Query". Did you mean "things" or "thing"?`},
		{`{things}`, `{} Field "things" of type "[Thing!]!" must have a selection of subfields. Did you mean "things { ... }"?`},
		{`{thing{id}}`, `{} Field "thing" argument "id" of type "ID!" is required, but it was not provided.`},
		{`{thing(id:1){id}`, `{} Syntax Error: Expected Name, found <EOF>.`},
		{`hello`, `{} Syntax Error: Unexpected Name "hello".`},
		{`{...F}`, `{} Unknown fragment "F".`},
		{`subscription{x}`, `{} Schema is not configured to execute subscription operation.`},
	} {
		if got := do(c[0], nil); got != c[1] {
			t.Errorf("%s:\n got %s\nwant %s", c[0], got, c[1])
		}
	}
	if got := do(`query($i:ID!){thing(id:$i){id}}`, map[string]any{"i": "v"}); got != `{"thing":{"id":"v"}}` {
		t.Error(got)
	}
}

// Whoever asks for the whole schema has to find in it every type that it speaks of.
func TestSchemaIsWhole(t *testing.T) {
	var in struct {
		Schema struct {
			Types []struct{ Name string } `json:"types"`
		} `json:"__schema"`
	}
	all := do(`{__schema{queryType{name} mutationType{name} subscriptionType{name} types{...T} directives{name locations args{...I}}}}
fragment T on __Type{kind name description fields(includeDeprecated:true){name description args{...I} type{...R} isDeprecated deprecationReason} inputFields{...I} interfaces{...R} enumValues(includeDeprecated:true){name} possibleTypes{...R}}
fragment I on __InputValue{name description type{...R} defaultValue}
fragment R on __Type{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}`, nil)
	if err := json.Unmarshal([]byte(all), &in); err != nil {
		t.Fatalf("%v: %.300s", err, all)
	}
	have := map[string]bool{}
	for _, x := range in.Schema.Types {
		have[x.Name] = true
	}
	for _, l := range [][]Type{schema().Types, inside} {
		for _, x := range l {
			for _, f := range x.Fields {
				if !have[bare(f.Type)] {
					t.Errorf("%s.%s is a %s", x.Name, f.Name, f.Type)
				}
			}
		}
	}
}

func many(field string) string {
	var b strings.Builder
	for i := range 400 {
		fmt.Fprintf(&b, "a%d:%s{...F} ", i, field)
	}
	return b.String()
}

// What grows on its own is cut short.
func TestBounds(t *testing.T) {
	deep := "{__schema{types{" + strings.Repeat("fields{type{", 11) + "description" + strings.Repeat("}}", 11) + "}}}"
	for _, q := range []string{
		strings.Repeat("{", 100_000), "{a(b:" + strings.Repeat("[", 60_000), `{a(b:"` + strings.Repeat("x", 60_000),
		"{" + strings.Repeat("things{id}", 5000) + "}", "{__schema{types{...F}}} fragment F on __Type{fields{type{...F ...F}}}",
		"{" + strings.Repeat("...F ", 1000) + "} fragment F on Query{" + strings.Repeat("...F ", 1000) + "}", deep,
		"{__schema{" + many("types") + "}} fragment F on __Type{" + strings.Repeat("z", 50_000) + ":kind}", // a name that is written 20,000 times
		"{__schema{" + many("types") + "}} fragment F on __Type{" + strings.Repeat("z", 50_000) + ":__typename}",
	} {
		at := time.Now()
		if got := do(q, nil); len(got) > 3<<20 {
			t.Errorf("%.40s: %d bytes", q, len(got))
		}
		if d := time.Since(at); d > raced.Limit(2*time.Second) {
			t.Errorf("%.40s took %v", q, d)
		}
	}
}
