package accounts

import (
	"net/http"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file is how the models at Amazon are asked, and what somebody hears there whom Amazon does not know. The calls
// themselves are in services.go, with the others of the account.

// asked reads a conversation in the shape of any of the models there, or of Converse.
func (a *ask) asked(in any) mind.Ask {
	c := &llm{in: in}
	c.read()
	for _, t := range web.List(in, "toolConfig", "tools") {
		if n := web.Str(t, "toolSpec", "name"); n != "" && len(c.ask.Tools) < 128 {
			c.ask.Tools = append(c.ask.Tools, mind.Tool{Name: n, About: web.Str(t, "toolSpec", "description"), Schema: web.At(t, "toolSpec", "inputSchema", "json")})
		}
	}
	return c.ask
}

// talk asks one of the models, and records what it was asked, until the day's tokens are used up: the account is one
// that nobody had more of from Amazon.
func (a *ask) talk(model string, in any, long int) (said, *Fault) {
	c := &llm{Visitor: a.Visitor, p: &provider{name: "bedrock", rate: 50}, in: in}
	a.Load("models/bedrock", &c.use)
	q := a.asked(in)
	q.Model = model
	why := c.allowed()
	if c.use.Tokens > 400_000 {
		why = "spent"
	}
	defer func() { a.Save("models/bedrock", c.use) }()
	if why != "" {
		a.prompt("bedrock", a.Keys.ID, q, in, a.Body, "", "refused: "+pick(why == "rate", "too many requests", "no tokens left"), nil)
		return said{}, fault(429, "ThrottlingException", "%s", pick(why == "rate", "Too many requests, please wait before trying again.", "Too many tokens per day, please wait before trying again."))
	}
	s := a.answer(q, in, long)
	c.use.Tokens += s.in + s.out
	a.prompt("bedrock", a.Keys.ID, q, in, a.Body, "", pick(len(s.calls) > 0, "asked for a tool", "answered"), &s)
	return s, nil
}

// blocks are the parts of an answer as Anthropic's models have them, or as Converse does.
func (s said) blocks(use string) A {
	l := A{}
	if s.text != "" || len(s.calls) == 0 {
		l = append(l, pick(use == "toolUse", O{"text", s.text}, O{"type", "text", "text", s.text}))
	}
	for _, k := range s.calls {
		args := any(k.Args)
		if k.Args == nil {
			args = O{}
		}
		l = append(l, pick(use == "toolUse", O{"toolUse", O{"toolUseId", "tooluse_" + some(letters, 22), "name", k.Name, "input", args}}, O{"type", "tool_use", "id", "toolu_bdrk_01" + some(base58, 22), "name", k.Name, "input", args}))
	}
	return l
}

func (s said) ended() string {
	return pick(len(s.calls) > 0, "tool_use", pick(s.stop, "max_tokens", "end_turn"))
}

// bedrockStranger is what those hosts say without a key that is good there.
func (v *Visitor) bedrockStranger(host string, q *http.Request, body []byte) Answer {
	s, had := signed(q)
	head := []string{v.date(), "Content-Type: application/json", "", "Connection: keep-alive", "x-amzn-RequestId: " + web.UUID()}
	if strings.HasPrefix(host, "bedrock-runtime.") && !strings.HasPrefix(q.URL.Path, "/model/") {
		return Answer{Code: 404, Head: append(head[:1:1], head[2:]...), Body: []byte("<UnknownOperationException/>\n")}
	}
	key, text, kind := bearer(q), "Authorization header is missing", "AccessDeniedException"
	shown := pick(key == "", "", hint(key))
	switch {
	case had:
		key, shown, text, kind = s.id, s.id, "The security token included in the request is invalid.", "UnrecognizedClientException"
	case strings.HasPrefix(key, "bedrock-api-key-") || strings.HasPrefix(key, "ABSK"):
		text = "Authentication failed: Please make sure your API Key is valid."
	case key != "":
		text = "Invalid API Key format: Must start with pre-defined prefix"
	}
	why := "refused: " + pick(key == "", "no key", "not a key")
	v.call("aws", "bedrock:"+q.Method+" "+q.URL.Path, shown, Theirs, why)
	if in, err := web.Parse(body); err == nil && len(body) <= 4<<20 {
		a := (&ask{}).asked(in)
		if a.Model, _, _ = strings.Cut(strings.TrimPrefix(q.URL.Path, "/model/"), "/"); len(a.Turns) > 0 {
			v.prompt("bedrock", shown, a, in, body, "", why, nil)
		}
	}
	o := O{"Message", text}
	if had {
		o = O{"message", text}
	} else if !strings.HasPrefix(host, "bedrock-runtime.") {
		o = O{"Context", nil, "Message", text}
	}
	return Answer{Code: http.StatusForbidden, Head: append(head, "x-amzn-ErrorType: "+kind+":http://internal.amazon.com/coral/com.amazon.coral.service/"), Body: []byte(web.Compact.JSON(o))}
}
