package accounts

import (
	"context"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file asks the pretend models on behalf of the companies' APIs and of Amazon's, and records what they were asked.

// said is what a model answered, and how much of what it was.
type said struct {
	text    string
	pieces  []string // the text as the model's tokens
	calls   []mind.Call
	in, out int
	stop    bool   // it was cut short
	at      string // the words of the client's that it stopped at
}

// why is how it ended, in OpenAI's words.
func (s said) why() string {
	return pick(len(s.calls) > 0, "tool_calls", pick(s.stop, "length", "stop"))
}

// longest is the most that a model writes here at once, whatever a client is ready to pay for.
const longest = 32 << 10

// tokens is how many there are in what the model reads.
func tokens(a mind.Ask, in any) (n int) {
	long := 0
	for _, t := range a.Turns {
		long += len(t.Text)
	}
	for _, t := range a.Turns {
		n += 4
		if long > 256<<10 { // about right, and cheap
			n += len(t.Text) / 4
		} else {
			n += mind.Count(context.Background(), a.Model, t.Text)
		}
		for _, c := range t.Calls {
			n += 8 + len(web.Compact.JSON(c.Args))/4
		}
	}
	if len(a.Tools) > 0 {
		n += 160 + len(web.Compact.JSON(web.At(in, "tools")))/4
	}
	return n + 3
}

// answer asks the model. long is the most tokens that it may write, and 0 where nobody said.
func (v *Visitor) answer(a mind.Ask, in any, long int, stops ...string) said {
	last := ""
	if n := len(a.Turns); n > 0 {
		last = a.Turns[n-1].Text
	}
	a.Long, a.Home, a.Dice = long, mind.Hash(v.M.Seed.Hex("mind", 16)), mind.Hash(last, v.Now.String())
	w := mind.Reply(a)
	s := said{text: w.Text, calls: w.Calls, in: tokens(a, in)}
	for _, x := range stops[:min(len(stops), 8)] {
		if t, _, ok := strings.Cut(s.text, x); ok && x != "" {
			s.text, s.at, s.calls = t, x, nil
		}
	}
	if len(s.text) > longest {
		s.text, s.stop = strings.ToValidUTF8(s.text[:longest], ""), true
	}
	s.pieces = mind.Split(context.Background(), a.Model, s.text)
	if long > 0 && len(s.pieces) > long {
		s.pieces, s.stop, s.at, s.calls = s.pieces[:long], true, "", nil
		s.text = strings.Join(s.pieces, "")
	}
	s.out = len(s.pieces)
	for _, c := range s.calls {
		s.out += 12 + len(web.Compact.JSON(c.Args))/3
	}
	s.out = max(s.out, 1)
	return s
}

// prompt records what a model was asked, with its answer or with why there was none.
func (v *Visitor) prompt(service, key string, a mind.Ask, in any, body []byte, asked, outcome string, s *said) {
	last, before := "", ""
	for _, t := range a.Turns {
		switch t.Role {
		case "system", "developer":
			before = t.Text
		case "user", "":
			if t.Text != "" {
				last = t.Text
			}
		}
	}
	d := map[string]any{"model": event.Cut(a.Model, 200), "api": service, "key": key, "messages": len(a.Turns), "outcome": outcome}
	if asked != "" && asked != a.Model {
		d["asked_model"] = event.Cut(asked, 200)
	}
	if web.Bool(in, "stream") {
		d["stream"] = true
	}
	if v.Tool != "" {
		d["tool"] = v.Tool
	}
	if before != "" {
		d["system"] = event.Cut(before, event.MaxField)
	}
	if s != nil {
		d["tokens"], d["reply"] = s.in, event.Cut(s.text, event.MaxField)
		var l []string
		for _, c := range s.calls {
			l = append(l, event.Cut(c.Name+web.Compact.JSON(c.Args), 1024))
		}
		if l != nil {
			d["called"] = strings.Join(l, "\n")
		}
	}
	var names []string
	for _, t := range a.Tools {
		names = append(names, event.Cut(t.Name, 200))
	}
	if names != nil {
		d["tools"] = names
	}
	if len(a.Turns) > 1 {
		var all []string
		for _, t := range a.Turns[max(0, len(a.Turns)-12):] {
			l := t.Role + ": " + event.Cut(t.Text, 1024)
			for _, c := range t.Calls {
				l += event.Cut(" "+c.Name+web.Compact.JSON(c.Args), 1024)
			}
			all = append(all, l)
		}
		d["conversation"] = all
	}
	e := event.Event{Kind: event.Prompt, Command: event.Cut(last, event.MaxField), Data: d, Tags: []string{"llmjacking"}}
	if in != nil && len(body) <= event.MaxWhole {
		if b := []byte(web.Compact.JSON(in)); len(b) <= event.MaxWhole {
			e.Whole = b
		}
	}
	if e.Whole == nil && len(body) > 0 && v.Keep != nil {
		e.Size, e.SHA256 = int64(len(body)), v.Keep(body)
	}
	v.Log(e)
}

// shown is the key as the log may have it.
func (c *llm) shown() string {
	if c.key == "" {
		return ""
	}
	return hint(c.key)
}

// failed records a request that got no answer from a model, with the prompt if there was one.
func (c *llm) failed(outcome string) {
	if c.noted {
		return
	}
	c.noted = true
	if len(c.ask.Turns) == 0 {
		c.read()
	}
	if !c.ours || len(c.ask.Turns) == 0 {
		c.note(c.q.Method+" "+c.path, outcome, "model", c.asked)
	}
	if len(c.ask.Turns) > 0 {
		c.prompt(c.p.name, c.shown(), c.ask, c.in, c.body, "", outcome, nil)
	}
}

// answered asks the model that was found, counts it, and records it.
func (c *llm) answered(long int, stops ...string) said {
	if most := c.model.out; most > 0 && (long == 0 || long > most) {
		long = most
	}
	c.ask.Model = pick(c.p.name == "azure", c.model.id, c.asked)
	s := c.Visitor.answer(c.ask, c.in, long, stops...)
	c.spend(s.in, s.out)
	c.noted = true
	c.ask.Model = c.model.id
	c.prompt(c.p.name, c.shown(), c.ask, c.in, c.body, c.asked, pick(len(s.calls) > 0, "asked for a tool", "answered"), &s)
	return s
}

// prompt is Visitor's, which this would hide.
func (c *llm) prompt(service, key string, a mind.Ask, in any, body []byte, asked, outcome string, s *said) {
	c.Visitor.prompt(service, key, a, in, body, asked, outcome, s)
}

// read takes the model and the conversation out of a request in the shape of any of the APIs.
func (c *llm) read() {
	in := c.in
	if c.asked == "" {
		c.asked = web.Str(in, "model")
	}
	a := mind.Ask{Model: c.asked, Tools: mind.Tools(in), Must: mind.Must(in)}
	a.Format(in)
	system := func(s string) {
		if s != "" {
			a.Turns = append(a.Turns, mind.Turn{Role: "system", Text: s})
		}
	}
	system(mind.Content(web.At(in, "system")))
	system(web.Str(in, "instructions"))
	switch {
	case web.At(in, "contents") != nil:
		c.geminiRead(&a)
	case len(web.List(in, "messages")) > 0:
		a.Turns = append(a.Turns, mind.Messages(web.List(in, "messages"))...)
	case web.At(in, "input", "messages") != nil:
		a.Turns = append(a.Turns, mind.Messages(web.List(in, "input", "messages"))...)
	case len(web.List(in, "input")) > 0:
		a.Turns = append(a.Turns, mind.Messages(web.List(in, "input"))...)
	default:
		if web.At(in, "chat_history") != nil {
			for _, m := range web.List(in, "chat_history") {
				a.Turns = append(a.Turns, mind.Turn{Role: pick(strings.EqualFold(web.Str(m, "role"), "chatbot"), "assistant", strings.ToLower(web.Str(m, "role"))), Text: web.Str(m, "message")})
				if len(a.Turns) == mind.MaxTurns {
					break
				}
			}
		}
		for _, k := range [][]string{{"prompt"}, {"input"}, {"message"}, {"text"}, {"inputs"}, {"input", "prompt"}, {"prompt", "0"}, {"texts", "0"}} {
			if s := web.Str(in, k...); s != "" {
				a.Turns = append(a.Turns, mind.Turn{Role: "user", Text: s})
				break
			}
		}
	}
	c.ask = a
}

// picture is the number of the message that has an image in it, or -1.
func picture(in any) int {
	l := web.List(in, "messages")
	if len(l) == 0 {
		l = web.List(in, "input")
	}
	for i, m := range l[:min(len(l), 1000)] {
		p := web.List(m, "content")
		for _, x := range p[:min(len(p), 64)] {
			switch web.Str(x, "type") {
			case "image", "image_url", "input_image", "document", "file", "input_file", "input_audio":
				return i
			}
		}
	}
	return -1
}
