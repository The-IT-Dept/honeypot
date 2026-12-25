package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// What one request may cost, and how much of a connection is written down.
const (
	maxBatch  = 1000
	maxAnswer = 25 << 20 // bytes of a batch, as geth has it
	maxWork   = 160      // blocks that are made for one request
	oldWork   = 25       // an epoch, in blocks
	maxTold   = 60       // different calls of a connection
	maxEvents = 300      // of one request
	maxSame   = 5        // calls of one method that are written down with what was asked
	maxTime   = 20 * time.Second
)

// visit is one connection, or one request of the web server, as the node sees it.
type visit struct {
	ctx    context.Context //nolint:containedctx // it lives as long as the request
	d      svc.Deps
	s      *svc.Session
	p      *purse
	work   int
	told   map[string]int // what has been written down
	socket *socket        // nil over HTTP
	kept   budget.Meter   // for the answer to a batch, until done
	waits  bool           // it has a turn: see log
	events []event.Event
}

// room reports whether there is memory for n more bytes of an answer. Somebody who reads slowly keeps it for long.
func (v *visit) room(n int) bool { return v.kept.Take(v.ctx, 2*n) }

func (v *visit) done() { v.kept.Done(v.ctx) }

// working runs f in a turn at the processor. f makes the answer and sends nothing. A batch, which is up to a thousand
// calls, ends soon after the visitor has gone. Whoever holds the lock of a visitor's state has a turn already, or nobody
// would move.
func (v *visit) working(batch bool, f func()) {
	old := v.ctx
	v.waits = true
	defer func() {
		v.ctx, v.waits = old, false
		for _, e := range v.events {
			v.s.Log(e)
		}
		v.events = nil
	}()
	if !batch {
		ctx, leave := budget.Turn(old)
		defer leave()
		v.ctx = ctx
		f()
		return
	}
	budget.Work(old, maxTime, func(ctx context.Context) {
		v.ctx = ctx
		f()
	})
}

// log writes an event down: at once, or at the end of the turn, for a flood of them is kept waiting.
func (v *visit) log(e event.Event) {
	if !v.waits {
		v.s.Log(e)
	} else if len(v.events) < maxEvents {
		e.Time = time.Now().UTC()
		v.events = append(v.events, e)
	}
}

func (v *visit) theft(d map[string]any) {
	v.s.Tag("theft")
	v.log(stolen(d))
}

// request is a call in JSON-RPC.
type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	fine    bool            // it is an object
}

func (r *request) UnmarshalJSON(b []byte) error {
	type plain request
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '{' {
		return nil
	}
	r.fine = json.Unmarshal(b, (*plain)(r)) == nil
	return nil
}

var null = json.RawMessage("null")

// answers takes a request or a batch, and has do answer each call. It returns nothing when nothing was asked for an
// answer to.
func (v *visit) answers(body []byte, do func(r *request) (any, error)) (answer string) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return ""
	}
	if !v.waits {
		v.working(body[0] == '[', func() { answer = v.answers(body, do) })
		return answer
	}
	one := func(r *request) string {
		id := r.ID
		if len(id) > 0 && (id[0] == '{' || id[0] == '[') {
			id, r.fine = null, false
		}
		if !r.fine || r.Version != "2.0" || r.Method == "" {
			if len(id) == 0 {
				id = null
			}
			return reply(id, nil, &trouble{code: -32600, text: "invalid request"})
		}
		x, err := do(r)
		if len(r.ID) == 0 { // nobody waits for it
			return ""
		}
		return reply(id, x, err)
	}
	if body[0] != '[' {
		r := &request{}
		if !json.Valid(body) || jsonsize.Decode(v.ctx, body, r) != nil {
			return reply(null, nil, &trouble{code: -32700, text: "parse error"})
		}
		return one(r)
	}
	var l []*request
	switch err := jsonsize.Decode(v.ctx, body, &l); {
	case err != nil:
		return reply(null, nil, &trouble{code: -32700, text: "parse error"})
	case len(l) == 0:
		return reply(null, nil, &trouble{code: -32600, text: "empty batch"})
	case len(l) > maxBatch:
		id := null
		if l[0] != nil && len(l[0].ID) > 0 {
			id = l[0].ID
		}
		return "[" + reply(id, nil, &trouble{code: -32600, text: "batch too large"}) + "]"
	}
	var b strings.Builder
	n, full := 0, false
	for _, r := range l {
		if r == nil {
			r = &request{}
		}
		s := ""
		if full = full || budget.Rest(v.ctx) != nil; full {
			if len(r.ID) > 0 {
				s = reply(r.ID, nil, &trouble{code: -32003, text: "response too large"})
			}
		} else if s = one(r); !v.room(len(s)) {
			full, s = true, reply(r.ID, nil, &trouble{code: -32003, text: "response too large"})
		}
		if s == "" {
			continue
		}
		b.WriteString(pick(n == 0, "[", ","))
		b.WriteString(s)
		n++
		full = full || b.Len() > maxAnswer
	}
	if n == 0 {
		return ""
	}
	return b.String() + "]"
}

// reply is an answer as Go's encoder writes it.
func reply(id json.RawMessage, x any, err error) string {
	if len(id) == 0 {
		id = null
	}
	head := `{"jsonrpc":"2.0","id":` + string(id)
	if err == nil {
		return head + `,"result":` + web.Go.JSON(x) + "}"
	}
	t := asTrouble(err)
	o := web.O{"code", t.code, "message", t.text}
	if t.data != nil {
		o = append(o, "data", t.data)
	}
	return head + `,"error":` + web.Go.JSON(o) + "}"
}

func asTrouble(err error) *trouble {
	t := &trouble{}
	if !errors.As(err, &t) {
		t = fault(err.Error())
	}
	return t
}

// positional reads the arguments of a call by the letters of its method. What follows a ? may be left out, and is nil then.
func positional(raw json.RawMessage, kinds string) ([]any, error) {
	var l []json.RawMessage
	if b := bytes.TrimSpace(raw); len(b) > 0 && string(b) != "null" {
		if b[0] != '[' || json.Unmarshal(b, &l) != nil {
			return nil, wrong("non-array args")
		}
	}
	must := strings.IndexByte(kinds, '?')
	kinds = strings.Replace(kinds, "?", "", 1)
	if must < 0 {
		must = len(kinds)
	}
	if len(l) > len(kinds) {
		return nil, wrong("too many arguments, want at most " + strconv.Itoa(len(kinds)))
	}
	out := make([]any, len(kinds))
	for i := range kinds {
		if i >= len(l) || string(l[i]) == "null" {
			if i < must {
				return nil, wrong("missing value for required argument " + strconv.Itoa(i))
			}
			continue
		}
		x, err := readArg(kinds[i], l[i])
		if err != nil {
			return nil, wrong("invalid argument " + strconv.Itoa(i) + ": " + err.Error())
		}
		out[i] = x
	}
	return out, nil
}

// note writes a call down, once for each different one of a connection.
func (v *visit) note(method string, params json.RawMessage) {
	if v.told == nil {
		v.told = map[string]int{}
	}
	k := method + " " + string(params[:min(len(params), 200)])
	if v.told[k] > 0 || v.told[method] >= maxSame || len(v.told) >= maxTold {
		return
	}
	v.told[k]++
	v.told[method]++
	e := event.Event{Kind: event.Command, Command: event.Cut(method, 200), Tags: []string{WalletRPC}}
	if p := string(bytes.TrimSpace(params)); p != "" && p != "[]" && p != "null" {
		e.Data = map[string]any{"params": event.Cut(p, 2048)}
	}
	v.log(e)
}

// WalletRPC marks what was asked of a node: the addresses in it are not of necessity those of whoever asks.
const WalletRPC = "wallet-rpc"

// spend takes n blocks off what the request may cost, and has its turn at the processor.
func (v *visit) spend(n int) error {
	if v.work += n; v.work > maxWork || v.ctx.Err() != nil {
		return &trouble{code: -32002, text: "request timed out"}
	}
	return nil
}

// turn runs f when it is the visitor's turn: blocks take work.
func (v *visit) turn(f func()) {
	ctx, leave := budget.Turn(v.ctx)
	defer leave()
	old := v.ctx
	v.ctx = ctx
	defer func() { v.ctx = old }()
	f()
}
