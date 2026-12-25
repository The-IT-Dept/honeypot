package py

import "context"

// Model is a pretend language model, for the libraries that run one.
type Model interface {
	Say(ctx context.Context, tool, name string, turns [][2]string, text string, most int, dice uint64) (said []string, whole bool)
	Tokens(ctx context.Context, name, text string) (pieces []string, ids [][]int)
	Text(name string, id int) (string, bool)
	Vector(text string, n int) []float64
}

func init() {
	m := library("_mind", nil)
	model := func(t *Thread) Model {
		if t.in.Model == nil {
			t.raise(RuntimeError, "no model")
		}
		return t.in.Model
	}
	m.fn("say", "tool, name, turns, text, most, dice", func(t *Thread, a []Value) Value { // the pieces of the answer, and whether that is all of it
		var turns [][2]string
		for _, v := range t.list(a[2]) {
			x := t.list(v)
			turns = push(t, turns, [2]string{t.str(x[0]), t.str(x[1])})
		}
		var said []string
		var whole bool
		m, tool, name, text, most, dice := model(t), t.str(a[0]), t.str(a[1]), t.str(a[3]), int(t.index(a[4])), uint64(t.index(a[5])) //nolint:gosec // any number will do
		t.away(func() { said, whole = m.Say(t.in.os.Ctx, tool, name, turns, text, most, dice) })
		t.stopped()
		return NewTuple(t.ofTexts(said), whole)
	})
	m.fn("tokens", "name, text", func(t *Thread, a []Value) Value { // pairs of a piece and its numbers
		pieces, ids := model(t).Tokens(t.in.os.Ctx, t.str(a[0]), t.str(a[1]))
		l := &List{}
		for i, s := range pieces {
			n := &List{}
			for _, id := range ids[i] {
				n.l = t.push(n.l, int64(id))
			}
			l.l = t.push(l.l, NewTuple(s, n))
		}
		return l
	})
	m.fn("text", "name, id", func(t *Thread, a []Value) Value {
		if s, ok := model(t).Text(t.str(a[0]), int(t.index(a[1]))); ok {
			return s
		}
		return None
	})
	m.fn("vector", "text, n", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, x := range model(t).Vector(t.str(a[0]), int(t.index(a[1]))) {
			l.l = t.push(l.l, x)
		}
		return l
	})
	m.fn("fetched", "tool, name", func(t *Thread, a []Value) Value { // for the log
		if t.in.Fetched != nil {
			t.in.Fetched(t.str(a[0]), t.str(a[1]))
		}
		return None
	})
}
