package core

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/py"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// maxAsked is what a pretend model of a program reads, in bytes.
const maxAsked = 64 << 10

// model is the language model that transformers and vLLM run in a Python program: the one that the API has.
type model struct {
	p    *shell.Proc
	home uint64
	mu   sync.Mutex
	n    uint64 // questions so far
}

func newModel(p *shell.Proc) *model {
	return &model{p: p, home: uint64(p.Deps.Machine.Seed.Int("mind", 1<<62))} //nolint:gosec // not negative
}

// Say answers the last of turns, or goes on with text when there are none.
func (m *model) Say(ctx context.Context, tool, name string, turns [][2]string, text string, most int, dice uint64) (said []string, whole bool) {
	if budget.Rest(ctx) != nil {
		return nil, true
	}
	m.mu.Lock()
	m.n++
	n := m.n
	m.mu.Unlock()
	a := mind.Ask{Model: name, Long: most, Home: m.home, Dice: dice}
	for _, t := range turns {
		a.Turns = append(a.Turns, mind.Turn{Role: t[0], Text: event.Cut(t[1], maxAsked)})
	}
	asked, reply := event.Cut(text, maxAsked), ""
	if len(turns) > 0 {
		asked, reply = turns[len(turns)-1][1], mind.Reply(a).Text
	} else {
		reply, _ = mind.Continue(a, asked, "")
	}
	said = mind.Split(ctx, name, reply)
	if whole = len(said) < most || most <= 0; !whole {
		said = said[:most]
	}
	if n <= 64 { // of a program that asks for thousands these are enough
		note(m.p, event.Event{Kind: event.Prompt, User: m.p.User.Name, Command: event.Cut(asked, event.MaxField), Data: map[string]any{"tool": tool, "model": event.Cut(name, 200), "messages": max(1, len(turns)), "tokens": len(said), "outcome": "answered", "reply": event.Cut(strings.Join(said, ""), event.MaxField)}})
	}
	return said, whole
}

// Tokens are the pieces of a text and the numbers of each.
func (m *model) Tokens(ctx context.Context, name, text string) (pieces []string, ids [][]int) {
	pieces = mind.Split(ctx, name, event.Cut(text, 4*maxAsked))
	for _, s := range pieces {
		ids = append(ids, mind.Numbers(m.p.Deps.Machine.Hostname, name, s))
	}
	return pieces, ids
}

// Text is what a number stands for, if the model's own tokenizer is known.
func (*model) Text(name string, id int) (string, bool) { return mind.Text(name, id) }

// Vector places a text among others.
func (*model) Vector(text string, n int) []float64 {
	return slices.Clip(mind.Vector(event.Cut(text, maxAsked), min(n, 4096)))
}

var _ py.Model = (*model)(nil)
