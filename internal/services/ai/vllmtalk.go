package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// json1 is one as Python writes a float.
var json1 = json.RawMessage("1.0")

// room is how many tokens the context of the served model holds.
func room(r *web.Req) int { return telemetry.JobOf(r.M).Room }

// reasons reports whether vLLM is told to take a model's thoughts apart from its answer, and muses whether that model
// thinks when nobody asks it to.
func reasons(model string) bool {
	return muses(model) || strings.Contains(strings.ToLower(model), "deepseek")
}

func muses(model string) bool {
	model = strings.ToLower(model)
	return strings.Contains(model, "glm") || strings.Contains(model, "kimi") && strings.Contains(model, "think")
}

// vllmPrepare is what vLLM looks at before it takes a request.
func vllmPrepare(a *ask) *fault {
	a.Thinks = muses(a.Model)
	for _, k := range []string{"enable_thinking", "thinking"} {
		if on, set := web.At(a.in, "chat_template_kwargs", k).(bool); set && reasons(a.Model) {
			a.Thinks = on
		}
	}
	if a.texts != nil {
		a.Thinks = false
	}
	return vllmFault(a, room(a.r))
}

// vllmFault finds what is out of bounds in the words of vLLM 0.31.
func vllmFault(a *ask, room int) *fault {
	bad := func(param, value, f string, args ...any) *fault {
		return &fault{400, "BadRequestError", fmt.Sprintf(f, args...) + " (parameter=" + param + ", value=" + value + ")", param}
	}
	if t := web.At(a.in, "tools"); t != nil && len(web.List(a.in, "tools")) == 0 {
		return &fault{400, "BadRequestError", "`tools` must not be an empty array. Either provide at least one tool or omit the field entirely.", "tools"}
	}
	for _, x := range []struct {
		name   string
		lo, hi float64
		says   string
	}{{"temperature", 0, 2, "temperature must be in [0, 2]"}, {"presence_penalty", -2, 2, "presence_penalty must be in [-2, 2]"}, {"frequency_penalty", -2, 2, "frequency_penalty must be in [-2, 2]"}, {"top_p", 1e-300, 1, "top_p must be in (0, 1]"}} {
		if v, set := number(a.in, x.name); set && (v < x.lo || v > x.hi) {
			says := x.says
			if x.name == "temperature" && v < 0 {
				says = "temperature must be non-negative"
			}
			return bad(x.name, web.PyNumber(v), "%s, got %s.", says, web.PyNumber(v))
		}
	}
	for _, k := range []string{"n", "max_tokens", "max_completion_tokens"} {
		if v, set := number(a.in, k); set && v < 1 && !(a.echoes && v == 0) {
			k = strings.Replace(k, "completion_", "", 1)
			return bad(k, itoa(int(v)), "%s must be at least 1, got %d.", k, int(v))
		}
	}
	if web.At(a.in, "stream_options") != nil && !web.Bool(a.in, "stream") {
		return &fault{400, "BadRequestError", "Stream options can only be defined when `stream=True`.", "stream_options"}
	}
	least := 0 // of the longest prompt
	for _, t := range a.texts {
		least = max(least, mind.Count(a.r.Context(), a.Model, t))
	}
	if a.texts == nil {
		least = a.tokens
	}
	switch asked := max(a.limit, 0); {
	case asked > room:
		return bad("max_tokens", itoa(asked), "max_tokens=%d cannot be greater than max_model_len=%d. Please request fewer output tokens.", asked, room)
	case least >= room:
		return bad("input_tokens", itoa(room+1), "This model's maximum context length is %d tokens. However, you requested %d output tokens and your prompt contains at least %d input tokens, for a total of at least %d tokens. Please reduce the length of the input prompt or the number of requested output tokens.", room, asked, room+1, room+1+asked)
	case least+asked > room:
		return bad("input_tokens", itoa(least), "This model's maximum context length is %d tokens. However, you requested %d output tokens and your prompt contains %d input tokens, for a total of %d tokens. Please reduce the length of the input prompt or the number of requested output tokens.", room, asked, least, least+asked)
	}
	return nil
}

// invalid is what vLLM says of a body that is not what the call takes.
func invalid(r *web.Req, kind, field, msg, rest string) {
	n := 0
	if o, ok := parsed(r).(web.O); ok {
		n = len(o) / 2
	}
	where := pick(field == "", "body.0", "body."+field)
	r.JSON(400, web.O{"error", web.O{"message", fmt.Sprintf("1 validation error:\n  {'type': '%s', 'loc': '%s', 'msg': '%s', 'input': '<dict of %d items>'%s}", kind, where, msg, n, rest), "type", "Bad Request", "param", where, "code", 400}})
}

// vllmFail answers with an error as vLLM does: what is wrong with the form of a request is said by its web framework.
func vllmFail(r *web.Req, code int, kind, msg, param string) {
	if field, missing := strings.CutSuffix(msg, ": Field required"); missing {
		invalid(r, "missing", field, "Field required", "")
		return
	}
	if strings.HasPrefix(msg, "Invalid request body") {
		invalid(r, "json_invalid", "", "JSON decode error", ", 'ctx': {'error': 'Expecting value'}")
		return
	}
	vllmError(r, code, kind, msg, param)
}

func vllmError(r *web.Req, code int, kind, msg, param string) {
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", or(param), "code", code}})
}

// marks are the tokens that the template of a family of models puts around a conversation and around each message. ROLE
// is whose the message is.
var marks = []struct {
	model                      string
	first, before, after, last []string
}{
	{"glm", []string{"[gMASK]", "<sop>"}, []string{"<|ROLE|>"}, nil, []string{"<|assistant|>", "<think>"}},
	{"kimi", nil, []string{"<|im_ROLE|>", "ROLE", "<|im_middle|>"}, []string{"<|im_end|>"}, []string{"<|im_assistant|>", "assistant", "<|im_middle|>"}},
	{"deepseek", []string{"<｜begin▁of▁sentence｜>"}, []string{"<｜ROLE｜>"}, nil, []string{"<｜Assistant｜>", "</think>"}},
	{"", nil, []string{"<|im_start|>", "ROLE", "\n"}, []string{"<|im_end|>", "\n"}, []string{"<|im_start|>", "assistant", "\n"}},
}

// toolMarks are how two of them mark what a tool said.
var toolMarks = strings.NewReplacer("<|tool|>", "<|observation|>", "<|im_tool|>", "<|im_system|>")

// pieces are the tokens of a conversation, with its tools.
func pieces(ctx context.Context, model string, turns []mind.Turn, in any) []string {
	i := 0
	for !strings.Contains(strings.ToLower(model), marks[i].model) {
		i++
	}
	m := marks[i]
	l := slices.Clone(m.first)
	if x := web.List(in, "tools"); len(x) > 0 {
		l = append(l, mind.Split(ctx, model, "# Tools\n\nYou may call one or more functions to assist with the user query.\n\nYou are provided with function signatures within <tools></tools> XML tags:\n<tools>\n"+web.Compact.JSON(x)+
			"\n</tools>\n\nFor each function call, return a json object with function name and arguments within <tool_call></tool_call> XML tags.")...)
	}
	for _, t := range turns {
		role := t.Role
		if m.model == "deepseek" { // which marks two of them, with a capital
			role = map[string]string{"user": "User", "assistant": "Assistant"}[role]
		}
		if role != "" {
			for _, x := range m.before {
				l = append(l, toolMarks.Replace(strings.Replace(x, "ROLE", role, 1)))
			}
		}
		l = append(l, mind.Split(ctx, model, t.Text)...)
		for _, c := range t.Calls {
			l = append(append(append(l, "<tool_call>", "\n", "{"), mind.Split(ctx, model, c.Name)...), mind.Split(ctx, model, web.Compact.JSON(c.Args))...)
			l = append(l, "}", "\n", "</tool_call>")
		}
		l = append(l, m.after...)
	}
	return append(l, m.last...)
}

// heard are the tokens that a source has seen the numbers of, so that it can have the text back.
var heard web.PerSource[glossary]

type glossary struct {
	mu   sync.Mutex
	text map[int]string
}

const maxGlossary = 16 << 10

// learn gives tokens their numbers, and keeps those that the model's own vocabulary does not tell.
func (g *glossary) learn(seed, model string, tokens []string) (ids web.A) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.text == nil {
		g.text = map[int]string{}
	}
	for _, t := range tokens {
		l := mind.Numbers(seed, model, t)
		for _, id := range l {
			ids = append(ids, id)
		}
		if _, is := mind.Text(model, l[0]); is || len(l) != 1 {
			continue
		}
		if _, is := g.text[l[0]]; is || len(g.text) < maxGlossary {
			g.text[l[0]] = t
		}
	}
	return ids
}

// detokenized is the text of numbers that nobody was given: words, but any.
func detokenized(ids []any) string {
	var b strings.Builder
	for _, x := range ids {
		n := web.Int(x, 0, 0, 1<<30)
		b.WriteString(likely[n%len(likely)])
	}
	return b.String()
}

// tokenize answers with the numbers of a text's tokens, or of a conversation's.
func (o openai) tokenize(r *web.Req) {
	const most = 512 << 10 // bytes
	in := parsed(r)
	var turns []mind.Turn
	a := o.begin(r, func(any) []mind.Turn {
		turns = mind.Messages(web.List(in, "messages"))
		return append(promptTurns(in), turns...)
	})
	if a == nil {
		return
	}
	text, plain := web.At(in, "prompt").(string)
	if !plain && len(turns) == 0 {
		a.refuse("refused: no prompt")
		invalid(r, "missing", "prompt", "Field required", "")
		return
	}
	if plain {
		a.Turns, a.texts = nil, []string{text}
	}
	a.outcome["tokenize"] = true
	a.note("counted")
	var l []string
	if plain {
		l = mind.Split(r.Context(), a.Model, text[:min(len(text), most)])
	} else {
		l = pieces(r.Context(), a.Model, turns, in)
	}
	ids := append(web.A{}, heard.For(r).learn(string(r.M.Seed), a.Model, l)...)
	n := len(ids)
	if len(text) > most {
		n = mind.Count(r.Context(), a.Model, text)
	}
	var strs any
	if web.Bool(in, "return_token_strs") {
		strs = mind.Inner(a.Model, l)
	}
	r.JSON(200, web.O{"count", n, "max_model_len", room(r), "tokens", ids, "token_strs", strs})
}

func (o openai) detokenize(r *web.Req) {
	in := parsed(r)
	a := o.begin(r, func(any) []mind.Turn { return nil })
	if a == nil {
		return
	}
	ids, ok := web.At(in, "tokens").([]any)
	if !ok {
		invalid(r, "missing", "tokens", "Field required", "")
		return
	}
	g := heard.For(r)
	g.mu.Lock()
	defer g.mu.Unlock()
	var b strings.Builder
	for _, x := range ids {
		id := web.Int(x, -1, 0, 1<<30)
		if t, known := mind.Text(a.Model, id); known {
			b.WriteString(t)
		} else if t, known = g.text[id]; known {
			b.WriteString(t)
		} else {
			b.WriteString(detokenized([]any{x}))
		}
	}
	r.Command("detokenize", map[string]any{"tokens": len(ids), "text": event.Cut(b.String(), 1024)})
	r.JSON(200, web.O{"prompt", b.String()})
}
