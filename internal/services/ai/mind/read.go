package mind

import (
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file reads the requests of the APIs for models, whose shapes have much in common.

// MaxTurns is how many of a conversation are read: the last ones.
const MaxTurns = 200

// Format reads the form that the client wants the answer in.
func (a *Ask) Format(in any) {
	kind := web.Str(in, "response_format", "type")
	a.JSON = strings.HasPrefix(kind, "json") || web.Str(in, "format") == "json" || web.Str(in, "text", "format", "type") == "json_object" || web.Bool(in, "structured_outputs", "json_object") || web.Bool(in, "guided_json_object")
	for _, k := range [][]string{{"response_format", "json_schema", "schema"}, {"response_format", "schema"}, {"guided_json"}, {"structured_outputs", "json"}, {"format"}, {"text", "format", "schema"}, {"output_config", "format", "schema"}, {"output_format", "schema"}} {
		v := web.At(in, k...)
		if s, ok := v.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") { // a schema may come as text
			v, _ = web.Parse([]byte(s))
		}
		if o, ok := v.(web.O); ok && a.Schema == nil {
			a.Schema, a.JSON = o, true
		}
	}
	a.Choice = append(web.Strs(in, "structured_outputs", "choice"), web.Strs(in, "guided_choice")...)
	a.Regex = web.Str(in, "structured_outputs", "regex") + web.Str(in, "guided_regex")
}

// Tools are those that the client offers, in the shape of any of the APIs.
func Tools(in any) []Tool {
	var out []Tool
	l := web.List(in, "tools")
	for _, t := range l[:min(len(l), 128)] {
		f := t
		if x := web.At(t, "function"); x != nil {
			f = x
		}
		schema := web.At(f, "parameters")
		if schema == nil {
			schema = web.At(f, "input_schema")
		}
		if n := web.Str(f, "name"); n != "" {
			out = append(out, Tool{Name: n, About: web.Str(f, "description"), Schema: schema})
		}
	}
	return out
}

// Must is what the client says of the tools: "none", "required", or the name of one.
func Must(in any) string {
	c := web.At(in, "tool_choice")
	s, ok := c.(string)
	if !ok {
		s = web.Str(c, "type")
		if n := web.Str(c, "function", "name") + web.Str(c, "name"); n != "" {
			return n
		}
	}
	return pick(s == "any", "required", pick(s == "none" || s == "required", s, ""))
}

// Messages reads the messages of a chat request, in the shape of any of the APIs. Content may be text or a list of
// parts, and a result names the tool that it is of by the call's id.
func Messages(l []any) []Turn {
	var out []Turn
	called := map[string]string{}
	add := func(role, id string, c Call) { // a call by the model
		if called[id] = c.Name; len(out) == 0 || out[len(out)-1].Role != "assistant" {
			out = append(out, Turn{Role: role})
		}
		out[len(out)-1].Calls = append(out[len(out)-1].Calls, c)
	}
	result := func(id, name, text string) {
		if called[id] != "" {
			name = called[id]
		}
		out = append(out, Turn{Role: "tool", Text: text, Of: name})
	}
	for _, m := range l[max(0, len(l)-MaxTurns):] {
		if s, ok := m.(string); ok {
			out = append(out, Turn{Role: "user", Text: s})
			continue
		}
		role, c := web.Str(m, "role"), web.At(m, "content")
		switch web.Str(m, "type") {
		case "function_call":
			add("assistant", web.Str(m, "call_id"), Call{Name: web.Str(m, "name"), Args: given(web.At(m, "arguments"))})
			continue
		case "function_call_output":
			result(web.Str(m, "call_id"), "", Content(web.At(m, "output")))
			continue
		case "reasoning":
			continue
		}
		if role == "tool" || role == "function" {
			result(web.Str(m, "tool_call_id"), web.Str(m, "tool_name")+web.Str(m, "name"), Content(c))
			continue
		}
		text := Content(c)
		parts, _ := c.([]any)
		results := false
		for _, p := range parts[:min(len(parts), 64)] {
			if web.Str(p, "type") == "tool_result" {
				result(web.Str(p, "tool_use_id"), "", Content(web.At(p, "content")))
				results = true
			}
		}
		if text != "" || !results {
			out = append(out, Turn{Role: role, Text: text})
		}
		for _, p := range parts[:min(len(parts), 64)] {
			if web.Str(p, "type") == "tool_use" {
				add(role, web.Str(p, "id"), Call{Name: web.Str(p, "name"), Args: given(web.At(p, "input"))})
			}
		}
		calls := web.List(m, "tool_calls")
		for _, x := range calls[:min(len(calls), 64)] {
			add(role, web.Str(x, "id"), Call{Name: web.Str(x, "function", "name"), Args: given(web.At(x, "function", "arguments"))})
		}
	}
	return out
}

// given are the arguments of a call, which some APIs have as text.
func given(v any) web.O {
	if s, ok := v.(string); ok {
		v, _ = web.Parse([]byte(s))
	}
	o, _ := v.(web.O)
	return o
}

// Content is the text of what may be text or a list of parts.
func Content(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	var b strings.Builder
	l, _ := v.([]any)
	for _, p := range l[:min(len(l), 64)] {
		if s := web.Str(p, "text"); s != "" {
			b.WriteString(s + "\n")
		}
	}
	return strings.TrimSuffix(b.String(), "\n")
}
