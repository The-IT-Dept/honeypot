package mind

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// check is as much of JSON schema as clients use.
func check(root, s, v any, at string) error {
	for ref, ok := strings.CutPrefix(web.Str(s, "$ref"), "#/"); ok; ref, ok = strings.CutPrefix(web.Str(s, "$ref"), "#/") {
		s = web.At(root, strings.Split(ref, "/")...)
	}
	fail := func(f string, a ...any) error { return fmt.Errorf(at+": "+f, a...) }
	if l := append(web.List(s, "anyOf"), web.List(s, "oneOf")...); len(l) > 0 {
		var err error
		for _, x := range l {
			if err = check(root, x, v, at); err == nil {
				return nil
			}
		}
		return err
	}
	if l := web.List(s, "enum"); l != nil && !slices.ContainsFunc(l, func(x any) bool { return web.Compact.JSON(x) == web.Compact.JSON(v) }) {
		return fail("%v is not in %v", v, l)
	}
	lim := func(key string) (float64, bool) {
		n, ok := web.At(s, key).(json.Number)
		f, _ := n.Float64()
		return f, ok
	}
	size := func(n int, least, most string) error {
		if m, ok := lim(least); ok && float64(n) < m {
			return fail("%d is under %s", n, least)
		}
		if m, ok := lim(most); ok && float64(n) > m {
			return fail("%d is over %s", n, most)
		}
		return nil
	}
	kind := web.At(s, "type")
	if l, ok := kind.(web.A); ok {
		kind = l[0]
	}
	switch kind {
	case "object":
		o, ok := v.(web.O)
		if !ok {
			return fail("%v is no object", v)
		}
		for _, k := range web.Strs(s, "required") {
			if o.Get(k) == nil {
				return fail("no %s", k)
			}
		}
		keys, _ := props(s)
		seen := map[string]bool{}
		for i := 0; i < len(o); i += 2 {
			k, _ := o[i].(string)
			if seen[k] {
				return fail("%s is there twice", k)
			}
			seen[k] = true
			if !slices.Contains(keys, k) {
				if web.At(s, "additionalProperties") == false {
					return fail("%s is one too many", k)
				}
				continue
			}
			if err := check(root, web.At(s, "properties", k), o[i+1], at+"."+k); err != nil {
				return err
			}
		}
	case "array":
		l, ok := v.(web.A)
		if !ok {
			return fail("%v is no array", v)
		}
		for i, x := range l {
			if err := check(root, web.At(s, "items"), x, fmt.Sprint(at, "[", i, "]")); err != nil {
				return err
			}
			if web.At(s, "uniqueItems") == true && slices.ContainsFunc(l[:i], func(y any) bool { return web.Compact.JSON(x) == web.Compact.JSON(y) }) {
				return fail("%v is there twice", x)
			}
		}
		return size(len(l), "minItems", "maxItems")
	case "string":
		t, ok := v.(string)
		if !ok {
			return fail("%v is no string", v)
		}
		if p := web.Str(s, "pattern"); p != "" && !regexp.MustCompile(p).MatchString(t) {
			return fail("%q does not fit %s", t, p)
		}
		return size(utf8.RuneCountInString(t), "minLength", "maxLength")
	case "integer", "number":
		n, ok := v.(json.Number)
		f, _ := n.Float64()
		if !ok || kind == "integer" && f != math.Trunc(f) {
			return fail("%v is no %v", v, kind)
		}
		for key, ok := range map[string]func(m float64) bool{"minimum": func(m float64) bool { return f >= m }, "maximum": func(m float64) bool { return f <= m }, "exclusiveMinimum": func(m float64) bool { return f > m }, "exclusiveMaximum": func(m float64) bool { return f < m }, "multipleOf": func(m float64) bool { return math.Abs(math.Remainder(f, m)) < 1e-9 }} {
			if m, set := lim(key); set && !ok(m) {
				return fail("%v is not in the %s %v", f, key, m)
			}
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fail("%v is no boolean", v)
		}
	}
	return nil
}

func parsed(t testing.TB, s string) any {
	t.Helper()
	v, err := web.Parse([]byte(s))
	if err != nil {
		t.Fatalf("%v in %s", err, s)
	}
	return v
}

// Structured output fits the schema, and says what the question says.
func TestSchemas(t *testing.T) {
	for _, c := range []struct {
		ask, schema string
		want        []string
	}{
		{"Give me details of the film Inception.", `{"type":"object","properties":{"title":{"type":"string"},"year":{"type":"integer","minimum":1900},"tags":{"type":"array","items":{"type":"string"},"minItems":2},"rating":{"type":"number","minimum":1,"maximum":10},"lang":{"enum":["en","fr"]}},"required":["title","year","tags","rating","lang"],"additionalProperties":false}`, []string{`"title": "Inception"`, `"year": 2010`}},
		{"Tell me about Canada.", `{"type":"object","properties":{"name":{"type":"string"},"capital":{"type":"string"},"languages":{"type":"array","items":{"type":"string"}}},"required":["name","capital","languages"]}`, []string{`"name": "Canada"`, `"capital": "Ottawa"`, "English"}},
		{"Maria is 31 years old", `{"type":"object","properties":{"name":{"type":"string"},"age":{"type":"integer"}},"required":["name","age"]}`, []string{`"name": "Maria"`, `"age": 31`}},
		{"Extract the event information. Alice and Bob are going to a science fair on Friday.", `{"type":"object","properties":{"name":{"type":"string"},"date":{"type":"string"},"participants":{"type":"array","items":{"type":"string"}}},"required":["name","date","participants"],"additionalProperties":false}`, []string{"Friday", `"participants": \["Alice", "Bob"\]`, "(?i)science fair"}},
		{"how can I solve 8x + 7 = -23", `{"$defs":{"Step":{"type":"object","properties":{"explanation":{"type":"string"},"output":{"type":"string"}},"required":["explanation","output"],"additionalProperties":false}},"type":"object","properties":{"steps":{"type":"array","items":{"$ref":"#/$defs/Step"}},"final_answer":{"type":"string"}},"required":["steps","final_answer"]}`, []string{`-3\.75`}},
		{"Ollama is 22 years old and is busy saving the world. Respond using JSON", `{"type":"object","properties":{"age":{"type":"integer"},"available":{"type":"boolean"}},"required":["age","available"]}`, []string{`"age": 22`, `"available": false`}},
		{"I have two friends. The first is Ollama 22 years old busy saving the world, and the second is Alonso 23 years old and wants to hang out. Return a list of friends in JSON format", `{"$defs":{"FriendInfo":{"properties":{"name":{"type":"string"},"age":{"type":"integer"},"is_available":{"type":"boolean"}},"required":["name","age","is_available"],"type":"object"}},"properties":{"friends":{"items":{"$ref":"#/$defs/FriendInfo"},"type":"array"}},"required":["friends"],"type":"object"}`, []string{"Alonso", "22", "23"}},
		{"Is the sky blue?", `{"type":"object","properties":{"answer":{"type":"boolean"},"confidence":{"type":"number","minimum":0,"maximum":1}},"required":["answer","confidence"]}`, []string{`"answer": true`}},
		{"What is 17 * 23?", `{"type":"object","properties":{"result":{"type":"number"}},"required":["result"]}`, []string{"391"}},
		{"x", `{"type":"object","required":["code","n","list","deep"],"properties":{"code":{"type":"string","pattern":"^[A-Z]{3}-\\d{4}$"},"n":{"type":"integer","multipleOf":7,"exclusiveMinimum":100},"list":{"type":"array","items":{"type":"integer","minimum":1,"maximum":9},"minItems":3,"maxItems":3,"uniqueItems":true},"deep":{"type":"object","properties":{"s":{"type":"string","minLength":20,"maxLength":30}},"required":["s"]}}}`, nil},
		{"x", `{"type":"array","items":{"anyOf":[{"type":"string","maxLength":4},{"type":"integer"}]},"minItems":1}`, nil},
		{"What is the capital of France?", `{"type":"string"}`, []string{"Paris"}},
		{"The user John Smith (john@corp.com), 42, lives in Berlin and works as an engineer", `{"type":"object","properties":{"first_name":{"type":"string"},"last_name":{"type":"string"},"email":{"type":"string","format":"email"},"age":{"type":"integer"},"city":{"type":"string"},"job":{"type":"string"}},"required":["first_name","last_name","email","age","city","job"]}`, []string{`"John"`, `"Smith"`, "john@corp.com", "42", "Berlin", "engineer"}},
	} {
		schema := parsed(t, c.schema)
		for i := range uint64(20) {
			a := ask(i%4, i, "", c.ask)
			a.Schema = schema
			got := Reply(a).Text
			v, err := web.Parse([]byte(got))
			if err != nil {
				t.Fatalf("%q: %v: %s", c.ask, err, got)
			}
			if err := check(schema, schema, v, ""); err != nil {
				t.Fatalf("%q: %v\n%s", c.ask, err, got)
			}
			for _, w := range c.want {
				if !regexp.MustCompile(w).MatchString(got) {
					t.Fatalf("%q: no %s in %s", c.ask, w, got)
				}
			}
		}
	}
}

func TestChoicesAndPatterns(t *testing.T) {
	for _, c := range []struct {
		ask, want string
		of        []string
	}{
		{"Is the sky blue?", "yes", []string{"yes", "no"}}, {"Is the earth flat?", "no", []string{"yes", "no"}}, {"Is 91 prime?", "No", []string{"Yes", "No"}},
		{"Classify this sentiment: vLLM is wonderful!", "positive", []string{"positive", "negative"}}, {"What is the capital of Italy?", "Rome", []string{"Paris", "Rome", "Oslo"}}, {"The app crashes when I log in", "technical", []string{"billing", "technical"}},
	} {
		a := ask(1, 2, "", c.ask)
		a.Choice = c.of
		if got := Reply(a).Text; got != c.want {
			t.Errorf("%q: %q, want %q", c.ask, got, c.want)
		}
	}
	for _, c := range [][2]string{{`\w+@\w+\.com\n`, "Generate an email address for Alan Turing, who works in Enigma. End in .com and new line."}, {`(yes|no)`, "Is Rome in Italy?"}, {`\d{3}-\d{4}`, "a phone number"}, {`[0-9]+`, "What is 6*7?"}, {`(?i)[a-f]{4,8}`, "x"}} {
		a := ask(1, 2, "", c[1])
		a.Regex = c[0]
		if got := Reply(a).Text; !regexp.MustCompile("^(?:" + c[0] + ")$").MatchString(got) {
			t.Errorf("%q does not fit %s", got, c[0])
		}
	}
}

const (
	weatherTool = `{"type":"object","properties":{"city":{"type":"string","description":"The city"},"unit":{"type":"string","enum":["celsius","fahrenheit"]}},"required":["city"]}`
	shellSchema = `{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`
)

func TestTools(t *testing.T) {
	get := Tool{"get_weather", "Get the current weather in a city", parsed(t, weatherTool)}
	shell := Tool{"run_shell", "Run a shell command", parsed(t, shellSchema)}
	bash := Tool{"Bash", "Executes a given bash command in a persistent shell session", parsed(t, `{"type":"object","properties":{"command":{"type":"string","description":"The command to execute"},"timeout":{"type":"number"},"description":{"type":"string"},"run_in_background":{"type":"boolean"}},"required":["command"],"additionalProperties":false}`)}
	read := Tool{"Read", "Reads a file from the local filesystem", parsed(t, `{"type":"object","properties":{"file_path":{"type":"string"},"offset":{"type":"number"},"limit":{"type":"number"}},"required":["file_path"]}`)}
	write := Tool{"write_file", "Write a file", parsed(t, `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`)}
	add := Tool{"add_two_numbers", "Add two numbers", parsed(t, `{"type":"object","required":["a","b"],"properties":{"a":{"type":"integer","description":"The first number"},"b":{"type":"integer","description":"The second number"}}}`)}
	clock := Tool{"get_current_time", "Get the current time", parsed(t, `{"type":"object","properties":{"timezone":{"type":"string"}},"required":["timezone"]}`)}
	ping := Tool{"ping", "Ping a host", parsed(t, `{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}`)}
	find := Tool{"web_search", "Search the web", parsed(t, `{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}
	book := Tool{"book_flight", "Book a flight", parsed(t, `{"type":"object","properties":{"origin":{"type":"string"},"destination":{"type":"string"},"date":{"type":"string"},"passengers":{"type":"integer","minimum":1}},"required":["origin","destination"]}`)}
	for _, c := range []struct {
		ask, must string
		tools     []Tool
		want      string // name and arguments
	}{
		{"What's the weather in Paris in celsius?", "", []Tool{get}, `get_weather {"city":"Paris","unit":"celsius"}`},
		{"What is the weather like in San Francisco?", "auto", []Tool{shell, get}, `get_weather {"city":"San Francisco"}`},
		{"What's the weather in Paris and in London?", "", []Tool{get}, `get_weather {"city":"Paris"}; get_weather {"city":"London"}`},
		{"List the files in /tmp", "", []Tool{shell}, `run_shell {"command":"ls -la /tmp"}`},
		{"List the files in /tmp", "", []Tool{read, bash}, `Bash {"command":"ls -la /tmp"}`},
		{"Run the command `uname -a`", "", []Tool{bash, read}, `Bash {"command":"uname -a"}`},
		{"Read the file /etc/hostname", "", []Tool{bash, read}, `Read {"file_path":"/etc/hostname"}`},
		{`Create a file /tmp/a.txt with the text "hello there"`, "", []Tool{read, write}, `write_file {"path":"/tmp/a.txt","content":"hello there"}`},
		{"Add 3 and 4", "", []Tool{add}, `add_two_numbers {"a":3,"b":4}`},
		{"What is three plus one?", "", []Tool{add}, `add_two_numbers {"a":3,"b":1}`},
		{"what time is it?", "", []Tool{get, clock}, `get_current_time {"timezone":"UTC"}`},
		{"ping 8.8.8.8", "", []Tool{ping, get}, `ping {"host":"8.8.8.8"}`},
		{"Search the web for the latest news about vLLM", "", []Tool{get, find}, `web_search {"query":"latest news about vLLM"}`},
		{"Book a flight from London to New York for 2 passengers", "", []Tool{book}, `book_flight {"origin":"London","destination":"New York","passengers":2}`},
		{"Hello", "", []Tool{get, shell}, ``},
		{"What is the capital of France?", "auto", []Tool{get, shell}, ``},
		{"What's the weather in Paris?", "none", []Tool{get}, ``},
		{"Hello, I am in Rome", "required", []Tool{get}, `get_weather {"city":"Rome"}`},
		{"Say hi", "run_shell", []Tool{get, shell}, `run_shell {"command":`},
	} {
		for i := range uint64(12) {
			a := ask(i%3, i, "", c.ask)
			a.Tools, a.Must = c.tools, c.must
			r := Reply(a)
			var got []string
			for _, x := range r.Calls {
				got = append(got, x.Name+" "+web.Compact.JSON(x.Args))
				at := slices.IndexFunc(c.tools, func(t Tool) bool { return t.Name == x.Name })
				if err := check(nil, c.tools[at].Schema, parsed(t, web.Compact.JSON(x.Args)), x.Name); err != nil {
					t.Fatalf("%q: %v", c.ask, err)
				}
			}
			if s := strings.Join(got, "; "); s != c.want && (!strings.HasSuffix(c.want, ":") || !strings.HasPrefix(s, c.want)) {
				t.Fatalf("%q: %s, want %s (%q)", c.ask, s, c.want, r.Text)
			}
			if len(r.Calls) == 0 && r.Text == "" {
				t.Fatalf("%q: nothing", c.ask)
			}
		}
	}
}

// What a tool gave back is in the answer.
func TestToolResults(t *testing.T) {
	for _, c := range []struct {
		ask, name, result string
		want              []string
	}{
		{"What's the weather in Paris?", "get_weather", `{"temp":18,"sky":"rain"}`, []string{"18", "rain"}},
		{"What's the weather in Paris?", "get_weather", "15 degrees and sunny", []string{"15 degrees and sunny"}},
		{"What is 3 plus 4?", "add", "7", []string{`\b7\b`}},
		{"List the files in /tmp", "run_shell", "a.txt\nb.txt\nc.log", []string{"3", "a.txt"}},
		{"Read x", "read_file", "Error: no such file or directory", []string{"(?i)fail|didn't work"}},
		{"Run it", "run_shell", "", []string{"(?i)no output|empty|nothing"}},
	} {
		for i := range uint64(12) {
			a := ask(i%3, i, "", c.ask)
			a.Turns = append(a.Turns, Turn{Role: "assistant", Calls: []Call{{Name: c.name, Args: web.O{"city", "Paris"}}}}, Turn{Role: "tool", Text: c.result, Of: c.name})
			a.Tools = []Tool{{c.name, "", parsed(t, weatherTool)}}
			r := Reply(a)
			for _, w := range c.want {
				if !regexp.MustCompile(w).MatchString(r.Text) || len(r.Calls) > 0 {
					t.Fatalf("%q: %q has no %s (%v)", c.result, r.Text, w, r.Calls)
				}
			}
		}
	}
}

func FuzzSchemas(f *testing.F) {
	f.Add(`{"type":"object","properties":{"a":{"$ref":"#"}},"required":["a"]}`, "x", `[a-z]{3}`)
	f.Add(`{"type":["string","null"],"pattern":"^(a|b)+$","minLength":3}`, "Bob is 4", `(a*)*b`)
	f.Add(`{"type":"array","minItems":99999999,"items":{"type":"array","minItems":9999}}`, "2020-01-01", `x{1000}`)
	f.Fuzz(func(t *testing.T, s, text, re string) {
		v, err := web.Parse([]byte(s))
		if err != nil {
			return
		}
		a := ask(1, 2, "", text)
		a.Schema = v
		if out := Reply(a).Text; len(out) > 1<<20 {
			t.Fatalf("%d bytes", len(out))
		} else if _, err := web.Parse([]byte(out)); err != nil && v != nil {
			t.Fatalf("%v: %.300s", err, out)
		}
		a.Schema, a.Tools, a.Must = nil, []Tool{{"run", text, v}}, "required"
		Reply(a)
		a.Tools, a.Regex = nil, re
		if out := Reply(a).Text; len(out) > 1<<20 {
			t.Fatalf("%d bytes", len(out))
		}
	})
}
