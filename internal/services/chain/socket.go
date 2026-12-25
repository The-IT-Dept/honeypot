package chain

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

const maxSubscriptions = 16 // of a connection

// socket is a connection over which the node speaks by itself.
type socket struct {
	c    *websocket.Conn
	ctx  context.Context //nolint:containedctx // that of the connection: each message has its own
	mu   sync.Mutex
	subs map[string]*subscription
}

type subscription struct {
	kind  string // newHeads, logs, newPendingTransactions
	crit  criteria
	whole bool
	space string // whose method it was: eth
}

func (s *socket) write(ctx context.Context, text string) error {
	ctx, done := context.WithTimeout(ctx, 30*time.Second)
	defer done()
	return s.c.Write(ctx, websocket.MessageText, []byte(text))
}

func (v *visit) subscribe(g *geth, space string, r *request) (any, error) {
	if v.socket == nil {
		return nil, &trouble{code: -32601, text: "notifications not supported"}
	}
	var l []json.RawMessage
	var name string
	if json.Unmarshal(r.Params, &l) != nil {
		return nil, wrong("non-array args")
	}
	if len(l) == 0 || json.Unmarshal(l[0], &name) != nil {
		return nil, wrong("expected subscription name as first argument")
	}
	x := &subscription{kind: name, space: space}
	switch {
	case space != "eth" || name != "newHeads" && name != "logs" && name != "newPendingTransactions" && name != "syncing":
		return nil, &trouble{code: -32601, text: "no \"" + name[:min(len(name), 100)] + "\" subscription in " + space[:min(len(space), 100)] + " namespace"}
	case name == "logs" && len(l) > 1:
		c, err := readCriteria(l[1])
		if err != nil {
			return nil, wrong("invalid argument 1: " + err.Error())
		}
		x.crit = c
	case name == "newPendingTransactions" && len(l) > 1:
		_ = json.Unmarshal(l[1], &x.whole)
	}
	hold := budget.From(v.socket.ctx)
	if hold.Charge(int64(x.crit.size())) != nil {
		return nil, fault("too many subscriptions")
	}
	v.socket.mu.Lock()
	defer v.socket.mu.Unlock()
	if len(v.socket.subs) >= maxSubscriptions {
		hold.Release(int64(x.crit.size()))
		return nil, fault("too many subscriptions")
	}
	id := "0x" + web.RandomHex(16)
	v.socket.subs[id] = x
	return id, nil
}

func (v *visit) unsubscribe(r *request) (any, error) {
	if v.socket == nil {
		return nil, &trouble{code: -32601, text: "notifications not supported"}
	}
	a, err := positional(r.Params, "s")
	if err != nil {
		return nil, err
	}
	id, _ := a[0].(string)
	v.socket.mu.Lock()
	defer v.socket.mu.Unlock()
	x := v.socket.subs[id]
	if x == nil {
		return nil, fault("subscription not found")
	}
	budget.From(v.socket.ctx).Release(int64(x.crit.size()))
	delete(v.socket.subs, id)
	return true, nil
}

// talk serves a connection until it ends.
func (g *geth) talk(v *visit, c *websocket.Conn) {
	ctx, done := context.WithCancel(v.ctx)
	defer done()
	v.socket = &socket{c: c, ctx: ctx, subs: map[string]*subscription{}}
	told := &visit{ctx: ctx, d: v.d, s: v.s, p: v.p}
	v.s.Go(func() { g.tell(told, v.socket) })
	for {
		kind, r, err := c.Reader(ctx)
		if err != nil || !g.message(ctx, v, kind, r) {
			_ = c.CloseNow()
			return
		}
	}
}

// message answers one, which holds what it takes until the answer is sent.
func (g *geth) message(ctx context.Context, v *visit, kind websocket.MessageType, r io.Reader) bool {
	mine, hold := budget.From(ctx).Account().Open(ctx, v.s.Src.Addr())
	defer hold.Close()
	b, err := hold.ReadAll(r, maxBody+1)
	if err != nil || len(b) > maxBody || kind == websocket.MessageBinary && len(b) == 0 {
		return false
	}
	v.ctx, v.work, v.kept = mine, 0, budget.Meter{}
	s := v.answers(b, func(r *request) (any, error) { return g.ask(v, r) })
	return s == "" || v.socket.write(ctx, s) == nil
}

// tell sends the subscribers what is new, until the connection ends.
func (g *geth) tell(v *visit, s *socket) {
	last := time.Now()
	head := g.e.at(last)
	each, alive := time.NewTicker(400*time.Millisecond), time.NewTicker(30*time.Second)
	defer each.Stop()
	defer alive.Stop()
	for {
		select {
		case <-v.ctx.Done():
			return
		case <-alive.C: // whoever answers no ping is gone
			ctx, done := context.WithTimeout(v.ctx, 30*time.Second)
			err := s.c.Ping(ctx)
			if done(); err != nil {
				_ = s.c.CloseNow()
				return
			}
			continue
		case <-each.C:
		}
		s.mu.Lock()
		subs := make(map[string]*subscription, len(s.subs))
		for id, x := range s.subs {
			subs[id] = x
		}
		s.mu.Unlock()
		now := time.Now()
		if len(subs) == 0 {
			last, head = now, g.e.at(now)
			continue
		}
		for _, t := range g.news(v, subs, last, now, head) {
			if s.write(v.ctx, t) != nil {
				return
			}
		}
		last, head = now, max(head, g.e.at(now))
	}
}

// news is what the subscribers are to hear of what came since last.
func (g *geth) news(v *visit, subs map[string]*subscription, last, now time.Time, head uint64) (out []string) {
	ctx, leave := budget.Turn(v.ctx)
	defer leave()
	v.work = 0
	in := *v
	in.ctx = ctx
	q := &asking{visit: &in, g: g, m: v.d.Machine, now: now, head: g.e.at(now)}
	for id, x := range subs {
		add := func(o any) {
			out = append(out, `{"jsonrpc":"2.0","method":"`+x.space+`_subscription","params":{"subscription":"`+id+`","result":`+web.Go.JSON(o)+`}}`)
		}
		switch x.kind {
		case "newHeads":
			for n := head + 1; n <= q.head; n++ {
				h := g.e.header(n)
				add(h.told())
			}
		case "logs":
			v.p.mu.Lock()
			l, _ := q.search(&x.crit, head+1, q.head)
			v.p.mu.Unlock()
			for _, o := range l {
				add(o)
			}
		case "newPendingTransactions":
			l, _ := q.arrived(last, now)
			for _, t := range l {
				add(pick[any](x.whole, t.json(nil, 0), t.hash.String()))
			}
		}
	}
	return out
}

// told is the header as a subscriber gets it, which has another order than the answer to a question.
func (h *header) told() web.O {
	o := web.O{"parentHash", h.parent.String(), "sha3Uncles", coin.Hex(noUncles), "miner", h.miner.Hex(), "stateRoot", h.state.String(), "transactionsRoot", h.txs.String(), "receiptsRoot", h.receipts.String(), "logsBloom", coin.Hex(h.bloom), "difficulty", "0x0", "number", quantity(h.number), "gasLimit", quantity(gasLimit), "gasUsed", quantity(h.gas), "timestamp", quantity(h.time), "extraData", coin.Hex(h.extra), "mixHash", h.mix.String(), "nonce", "0x0000000000000000",
		"baseFeePerGas", quantity(h.fee), "withdrawalsRoot", h.withdraw.String(), "blobGasUsed", "0x0", "excessBlobGas", quantity(h.excess), "parentBeaconBlockRoot", h.beacon.String(), "requestsHash", coin.Hex(noRequests)}
	if h.time >= amsterdam {
		o = append(o, "blockAccessListHash", h.access.String(), "slotNumber", quantity(h.slot))
	}
	return append(o, "hash", h.hash.String())
}

func upgrades(connection, upgrade string) bool {
	return strings.Contains(strings.ToLower(connection), "upgrade") && strings.EqualFold(upgrade, "websocket")
}
