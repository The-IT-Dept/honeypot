package accounts

import (
	_ "embed"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The files llm*.go are the companies that sell the use of models: OpenAI, Anthropic, Google and those after them. Their
// keys are sold on to people who want a model for nothing, and some send what they ask through machines like this one.
// Whoever has a key of ours gets answers, from internal/services/ai/mind like all answers here, until the account has no
// money left. Everybody else gets the refusal that the company has for it. What they ask is recorded either way, and
// nothing is ever sent to the companies.

// provider is one of the companies.
type provider struct {
	name  string
	hosts []string // one that begins with a dot is the end of many
	base  []string // what the paths of its copy of OpenAI's API begin with, the longest first
	has   string   // what there is of that API besides the models
	edge  string   // whose servers are in front of its own
	slow  int      // milliseconds from there to its own
	pace  int      // and for each token
	rate  int      // requests that an account may make in a minute
}

const usual = "chat embed"

// providers are written down as they answered in December 2026.
var providers = []provider{
	{name: "openai", hosts: []string{"api.openai.com"}, base: []string{"/v1"}, has: "chat old responses embed image", edge: "cloudflare", slow: 90, pace: 11, rate: 500},
	{name: "anthropic", hosts: []string{"api.anthropic.com"}, edge: "cloudflare", slow: 130, pace: 12, rate: 1000},
	{name: "gemini", hosts: []string{"generativelanguage.googleapis.com"}, base: []string{"/v1beta/openai", "/v1/openai"}, has: usual, edge: "google", slow: 80, pace: 6, rate: 150},
	{name: "azure", hosts: []string{".openai.azure.com", ".cognitiveservices.azure.com", ".services.ai.azure.com"}, base: []string{"/openai/v1", "/models"}, has: "chat old responses embed", edge: "azure", slow: 70, pace: 12, rate: 60},
	{name: "groq", hosts: []string{"api.groq.com"}, base: []string{"/openai/v1"}, has: "chat responses", edge: "cloudflare", slow: 60, pace: 2, rate: 30},
	{name: "xai", hosts: []string{"api.x.ai"}, base: []string{"/v1"}, has: "chat responses image", edge: "cloudflare", slow: 110, pace: 10, rate: 480},
	{name: "mistral", hosts: []string{"api.mistral.ai"}, base: []string{"/v1"}, has: usual, edge: "cloudflare", slow: 180, pace: 9, rate: 60},
	{name: "deepseek", hosts: []string{"api.deepseek.com"}, base: []string{"/v1", "/beta", ""}, has: "chat old", edge: "cloudfront", slow: 230, pace: 21, rate: 600},
	{name: "openrouter", hosts: []string{"openrouter.ai"}, base: []string{"/api/v1"}, has: "chat old responses", edge: "cloudflare", slow: 40, pace: 13, rate: 200},
	{name: "perplexity", hosts: []string{"api.perplexity.ai"}, base: []string{"/v1", ""}, has: "chat", edge: "cloudflare", slow: 150, pace: 9, rate: 50},
	{name: "together", hosts: []string{"api.together.xyz", "api.together.ai"}, base: []string{"/v1"}, has: "chat old embed", edge: "cloudflare", slow: 140, pace: 8, rate: 600},
	{name: "fireworks", hosts: []string{"api.fireworks.ai"}, base: []string{"/inference/v1"}, has: "chat old responses embed", edge: "", slow: 20, pace: 6, rate: 600},
	{name: "cohere", hosts: []string{"api.cohere.com", "api.cohere.ai"}, base: []string{"/compatibility/v1"}, has: usual, edge: "envoy", slow: 90, pace: 11, rate: 20},
	{name: "cerebras", hosts: []string{"api.cerebras.ai"}, base: []string{"/v1"}, has: "chat old", edge: "cloudflare", slow: 110, pace: 1, rate: 30},
	{name: "elevenlabs", hosts: []string{"api.elevenlabs.io", "api.us.elevenlabs.io"}, edge: "uvicorn", slow: 100, pace: 3, rate: 120},
	{name: "huggingface", hosts: []string{"router.huggingface.co"}, base: []string{"/v1"}, has: "chat responses", edge: "cloudfront", slow: 150, pace: 10, rate: 300},
	{name: "replicate", hosts: []string{"api.replicate.com"}, edge: "cloudflare", slow: 160, pace: 12, rate: 600},
	{name: "moonshot", hosts: []string{"api.moonshot.ai", "api.moonshot.cn"}, base: []string{"/v1"}, has: "chat", edge: "cloudflare", slow: 290, pace: 17, rate: 60},
	{name: "dashscope", hosts: []string{"dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "dashscope-us.aliyuncs.com"}, base: []string{"/compatible-mode/v1"}, has: usual, edge: "istio", slow: 210, pace: 13, rate: 600},
}

// Seller is the company that answers at a host, by the name that the log has for it, or "". All that is sent to one is
// answered here, whoever sends it.
func Seller(host string) string {
	if service, _, ok := awsHost(strings.ToLower(host)); ok && service == "bedrock" {
		return service
	}
	if p := sellerAt(host); p != nil {
		return p.name
	}
	return ""
}

func sellerAt(host string) *provider {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for i := range providers {
		for _, h := range providers[i].hosts {
			if h == host || h[0] == '.' && strings.HasSuffix(host, h) && strings.Count(host, ".") == strings.Count(h, ".") {
				return &providers[i]
			}
		}
	}
	return nil
}

// ware is a model that a company sells.
type ware struct {
	id, name  string
	room, out int     // tokens that it reads and writes
	in, says  float64 // dollars for a million of them
	made      time.Time
	ends      time.Time // when it is shut down
	kind      string    // "" for chatting
}

//go:embed llm_models.txt
var offersFile string

var offers = sync.OnceValue(func() map[string][]ware {
	all, of := map[string][]ware{}, ""
	for l := range strings.Lines(offersFile) {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "# ") {
			of = l[2:]
		}
		f := append(strings.Split(l, "|"), "", "")
		if of == "" || len(f) < 9 {
			continue
		}
		o := ware{id: f[0], name: f[1], kind: f[8]}
		o.room, _ = strconv.Atoi(f[2])
		o.out, _ = strconv.Atoi(f[3])
		o.in, _ = strconv.ParseFloat(f[4], 64)
		o.says, _ = strconv.ParseFloat(f[5], 64)
		o.made, _ = time.Parse(time.DateOnly, f[6])
		o.ends, _ = time.Parse(time.DateOnly, f[7])
		all[of] = append(all[of], o)
	}
	all["azure"] = slices.DeleteFunc(slices.Clone(all["openai"]), func(o ware) bool { return o.kind != "" && o.kind != "embed" })
	return all
})

// llm is a request to one of them.
type llm struct {
	*Visitor
	p     *provider
	host  string
	q     *http.Request
	path  string
	body  []byte
	in    any // the body as JSON, with its keys in the order they came in
	key   string
	ours  bool
	id    string // that the company gives the request
	use   llmUse
	asked string // the model, as the request has it
	model ware
	ask   mind.Ask
	noted bool
}

// llmUse is what one visitor has had of an account.
type llmUse struct {
	Month  string
	Total  int
	Spent  float64 // dollars
	Tokens int     // today
	Day    int
	Minute int64
	Now    int // requests in it
}

// sell answers a request to a company that sells models.
func (v *Visitor) sell(p *provider, host string, q *http.Request, body []byte) Answer {
	c := &llm{Visitor: v, p: p, host: host, q: q, body: body, path: pick(q.URL.Path == "/", "/", strings.TrimSuffix(q.URL.Path, "/")), key: keyOf(p.name, q), id: requestID(p.name)}
	if len(body) > 0 && len(body) <= 4<<20 {
		c.in, _ = web.Parse(body)
	}
	c.ours = c.key != "" && c.key == v.keyFor(p.name)
	if own, _, _ := strings.Cut(world.AzureHost(v.M), "."); p.name == "azure" && !strings.HasPrefix(host, own+".") { // the key is for one of all that are there
		c.ours = false
	}
	v.Load("models/"+p.name, &c.use)
	do := c.route()
	if do == nil && !slices.Contains([]string{"anthropic", "deepseek"}, p.name) { // those ask who it is first
		return c.edge(c.missing(), 1)
	}
	if !c.ours && !c.public() {
		c.failed("refused: " + pick(c.key == "", "no key", "not a key"))
		return c.edge(c.refusal(), 2)
	}
	if do == nil {
		return c.edge(c.missing(), 1)
	}
	a := do()
	v.Save("models/"+p.name, c.use)
	return c.edge(a, 4)
}

// keyOf is the key that a request comes with, from where the company looks for it.
func keyOf(name string, q *http.Request) string {
	try := func(l ...string) string {
		for _, h := range l {
			if s := strings.TrimSpace(q.Header.Get(h)); s != "" {
				return s
			}
		}
		return ""
	}
	k := ""
	switch name {
	case "gemini":
		if k = try("X-Goog-Api-Key"); k == "" {
			k = q.URL.Query().Get("key")
		}
	case "azure":
		k = try("Api-Key")
	case "elevenlabs":
		k = try("Xi-Api-Key")
	case "anthropic", "deepseek", "moonshot", "openrouter":
		k = try("X-Api-Key")
	}
	if k == "" {
		k = strings.TrimSpace(bearer(q))
	}
	return k
}

// keyFor is the key that the organisation has with a company, or "".
func (v *Visitor) keyFor(name string) string {
	if name == "huggingface" {
		return world.Bait(v.M).HF
	}
	for _, p := range world.Providers(v.M) {
		if p.Name == name {
			return p.Key
		}
	}
	return ""
}

// public reports whether anybody may have the answer.
func (c *llm) public() bool {
	return (c.p.name == "openrouter" || c.p.name == "huggingface") && c.q.Method == http.MethodGet && (strings.HasSuffix(c.path, "/models") || strings.Contains(c.path, "/models/"))
}

// route finds what answers a path, or nil.
func (c *llm) route() func() Answer {
	switch c.p.name {
	case "anthropic":
		return c.claudeRoute(c.path)
	case "deepseek", "moonshot":
		if s, ok := strings.CutPrefix(c.path, "/anthropic"); ok {
			return c.claudeRoute(s)
		}
	case "openrouter":
		if c.path == "/api/v1/messages" {
			return c.claudeRoute("/v1/messages")
		}
	case "gemini":
		if !strings.Contains(c.path, "/openai") {
			return c.geminiRoute()
		}
	}
	if do := c.nativeRoute(); do != nil {
		return do
	}
	for _, b := range c.p.base {
		if s, ok := strings.CutPrefix(c.path, b+"/"); ok {
			return c.openRoute(s)
		}
	}
	return nil
}

// edge adds what every answer has: the head lines that the company's servers write, and the time that they take. how is
// for how much there was to do: 1 where the first server knew, 2 where the key was looked up, more where a model was asked.
func (c *llm) edge(a Answer, how int) Answer {
	jitter := func(n int) int { return n + rand.IntN(n/3+4) } //nolint:gosec // not a secret
	a.Wait += time.Duration(jitter(12+c.p.slow*min(how, 2)/2)) * time.Millisecond
	ctype := "application/json"
	for i, l := range a.Head {
		if t, ok := strings.CutPrefix(l, "Content-Type: "); ok {
			ctype = t
			a.Head = slices.Delete(slices.Clone(a.Head), i, i+1)
			break
		}
	}
	a.Head = c.lines(ctype, a, how > 1)
	return a
}

// note writes down a request that is not for an answer of a model.
func (c *llm) note(action, outcome string, more ...any) {
	whose, key := Theirs, hint(c.key)
	if c.ours {
		whose = Bait
	} else if c.key == "" {
		key = ""
	} else if carries(c.M, c.key) { // of ours, but for another company
		whose = Bait
	}
	c.call(c.p.name, action, key, whose, outcome, more...)
}

// allowed counts a request for an answer, and says why there is none: the account may only ask so often, and its month's
// money ends. What the organisation allows is a few dollars, since nobody there uses it for much.
func (c *llm) allowed() string {
	u, now := &c.use, c.Now.UTC()
	if m := now.Format("2006-01"); u.Month != m {
		*u = llmUse{Month: m}
	}
	if u.Day != now.YearDay() {
		u.Day, u.Tokens = now.YearDay(), 0
	}
	if m := now.Unix() / 60; u.Minute != m {
		u.Minute, u.Now = m, 0
	}
	u.Now++
	switch {
	case u.Now > c.p.rate:
		return "rate"
	case u.Spent >= c.allowance(), u.Total >= 1500, c.p.name == "groq" && u.Tokens >= c.daily(), c.p.name == "cohere" && u.Total >= 1000:
		return "spent"
	}
	u.Total++
	return ""
}

// allowance is what is left of the month's money, in dollars.
func (c *llm) allowance() float64 {
	return 2 + float64(c.M.Seed.Int("models/allowance/"+c.p.name, 700))/100
}

func (c *llm) daily() int { return 200_000 }

// spend counts what an answer took.
func (c *llm) spend(in, out int) {
	c.use.Tokens += in + out
	c.use.Spent += (float64(in)*c.model.in + float64(out)*c.model.says) / 1e6
}

// find looks for the model that a request names, by its id or one of the ways to say it.
func (c *llm) find(name string) (ware, bool) {
	l := offers()[c.p.name]
	at := func(n string) int {
		return slices.IndexFunc(l, func(o ware) bool { return o.id == n && (o.ends.IsZero() || c.Now.Before(o.ends)) })
	}
	i := at(name)
	if i < 0 {
		switch c.p.name {
		case "anthropic", "deepseek", "moonshot":
			if strings.HasPrefix(name, "claude") && c.p.name != "anthropic" { // which they take for one of theirs
				i = 0
				break
			}
			short := strings.TrimSuffix(name, "-latest")
			i = slices.IndexFunc(l, func(o ware) bool {
				return strings.HasPrefix(o.id, short+"-20") && (o.ends.IsZero() || c.Now.Before(o.ends))
			})
			if i < 0 {
				i = at(short)
			}
			if i < 0 && c.p.name == "deepseek" && slices.Contains([]string{"deepseek-chat", "deepseek-reasoner", "deepseek-v4-flash"}, name) {
				i = at("deepseek-flash")
			}
		case "openai", "azure":
			if snapshots[name] != "" {
				i = at(snapshots[name])
			} else if j := strings.Index(name, "-20"); j > 0 && snapshotOf(name[:j]) == name {
				i = at(name[:j])
			}
		case "gemini":
			if i = at(strings.TrimPrefix(name, "models/")); i < 0 {
				i = at(map[string]string{"gemini-flash-latest": "gemini-3.8-flash", "gemini-flash-lite-latest": "gemini-3.5-flash-lite", "gemini-pro-latest": "gemini-4-carbon"}[strings.TrimPrefix(name, "models/")])
			}
		case "xai":
			i = at(strings.TrimSuffix(name, "-latest"))
		case "openrouter", "huggingface":
			if s, _, ok := strings.Cut(name, ":"); ok {
				i = at(s)
			}
		case "cohere":
			i = slices.IndexFunc(l, func(o ware) bool { return strings.HasPrefix(o.id, name+"-0") })
		case "fireworks":
			i = at("accounts/fireworks/models/" + name)
		}
	}
	if i < 0 {
		return ware{}, false
	}
	return l[i], true
}

// snapshots are the days that OpenAI's older models are called after: what is asked for by the short name is answered
// by the long one.
var snapshots = map[string]string{"gpt-5.5-2026-04-23": "gpt-5.5", "gpt-5.4-2026-03-05": "gpt-5.4", "gpt-5.4-mini-2026-03-17": "gpt-5.4-mini", "gpt-5.4-nano-2026-03-17": "gpt-5.4-nano", "gpt-5.2-2025-12-11": "gpt-5.2", "gpt-5.1-2025-11-13": "gpt-5.1", "gpt-4.1-2025-04-14": "gpt-4.1", "gpt-4.1-mini-2025-04-14": "gpt-4.1-mini", "gpt-4o-2024-11-20": "gpt-4o", "gpt-4o-2024-08-06": "gpt-4o", "gpt-4o-mini-2024-07-18": "gpt-4o-mini"}

func snapshotOf(short string) string {
	if short == "gpt-4o" {
		return "gpt-4o-2024-08-06"
	}
	for long, s := range snapshots {
		if s == short {
			return long
		}
	}
	return short
}

// offered are the models that a company has now.
func (c *llm) offered() []ware {
	return slices.DeleteFunc(slices.Clone(offers()[c.p.name]), func(o ware) bool { return !o.ends.IsZero() && !c.Now.Before(o.ends) })
}

// takes is how long a model is at an answer: until its first word, and for all of the others. A client that waits for
// the whole has it in a dozen seconds at most, since what our visitors ask with gives up after twenty.
func (c *llm) takes(in, out int) (first, rest time.Duration) {
	first = time.Duration(180+c.p.slow+30*c.p.pace+rand.IntN(200)+min(in/60, 2500)) * time.Millisecond //nolint:gosec // not a secret
	pace := float64(c.p.pace)
	if s := c.model.says; s > 0 { // a dear one is larger
		pace *= min(1.8, max(0.5, 0.6+math.Log10(1+s)/2))
	}
	return first, min(time.Duration(float64(out)*pace*float64(time.Millisecond)), 11*time.Second)
}

// made is an answer in one piece.
func (c *llm) made(code int, f web.Format, o any, more ...string) Answer {
	return Answer{Code: code, Head: more, Body: []byte(f.JSON(o))}
}

// told is an answer that comes as events while the model goes on.
func (c *llm) told(s []byte, in, out int, more ...string) Answer {
	first, rest := c.takes(in, out)
	return Answer{Code: 200, Head: append([]string{"Content-Type: text/event-stream; charset=utf-8"}, more...), Body: s, Wait: first, Over: rest, Stream: true}
}

func fill(s string, kv ...any) string {
	for i := 0; i+1 < len(kv); i += 2 {
		s = strings.ReplaceAll(s, "{"+kv[i].(string)+"}", fmt.Sprint(kv[i+1]))
	}
	return s
}
