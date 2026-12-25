package py

import (
	"context"
	"encoding/json"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/raylet"
)

// This file is _raylet, on which the ray of lib/own is built: what the programs of a source share through the cluster.

// rayNode is one process's hold of a cluster. It is the same one in all that it forks.
type rayNode struct{ c *raylet.Cluster }

var rayNodeT = newType("_raylet.Node")

func (*rayNode) pyType() *Type { return rayNodeT }

func (*rayNode) weight(*weigher) int { return 64 }

// keeps charges what stays until the process ends, whatever becomes of the values that stand for it.
func (t *Thread) keeps(n int64) {
	if budget.From(t.in.os.Ctx).Charge(n) != nil {
		t.raise(MemoryError, "")
	}
}

// ownNode is a cluster that nobody else can find. It goes with the process, whose children have it too.
func (t *Thread) ownNode(total map[string]float64) *rayNode {
	t.keeps(48 << 10)
	c := raylet.New(t.in.Room, total)
	context.AfterFunc(t.in.os.Ctx, c.Clear)
	return &rayNode{c}
}

// raySizes reads {'CPU': 1.0, …}.
func (t *Thread) raySizes(v Value) map[string]float64 {
	m := map[string]float64{}
	d, ok := v.(*Dict)
	if !ok {
		return m
	}
	for _, e := range d.ents {
		k, ok := e.k.(string)
		if n := t.float(e.v); ok && len(k) <= 200 && len(m) < 64 && n >= 0 { // nor is it NaN
			m[k] = n
		}
	}
	return m
}

// rayFields is a dictionary as JSON, with lists and dictionaries of plain values in it. Python's library for that would
// take as much room as a small program, and every worker has all that its driver has.
func (t *Thread) rayFields(d *Dict) string {
	b := t.text()
	b.add("{")
	each := func(d *Dict, f func(v Value)) {
		first := true
		for _, e := range d.ents {
			if e.n == nil || b.Len() > 16<<10 {
				continue
			}
			if !first {
				b.add(", ")
			}
			first = false
			b.add(rayPlain(t.str(e.k)))
			b.add(": ")
			f(e.v)
		}
	}
	each(d, func(v Value) {
		switch x := v.(type) {
		case *Dict:
			b.add("{")
			each(x, func(v Value) { b.add(rayPlain(v)) })
			b.add("}")
		case *List:
			b.add("[")
			for i, y := range x.l[:min(len(x.l), 64)] {
				if i > 0 {
					b.add(", ")
				}
				b.add(rayPlain(y))
			}
			b.add("]")
		default:
			b.add(rayPlain(v))
		}
	})
	b.add("}")
	return b.String()
}

func rayPlain(v Value) string {
	switch x := v.(type) {
	case string:
		v = event.Cut(x, 4<<10)
	case bool, int64, float64:
	default:
		return "null"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func rayDict(m map[string]float64) Value {
	d := NewDict()
	for _, k := range raylet.Names(m) {
		d.SetStr(k, m[k])
	}
	return d
}

func (t *Thread) texts(v Value) []string {
	in := t.list(v)
	l := some[string](t, len(in))
	for i, x := range in {
		l[i] = t.str(x)
	}
	return l
}

func (t *Thread) ofTexts(l []string) Value {
	out := &List{}
	for _, s := range l {
		out.l = t.push(out.l, s)
	}
	return out
}

// living says which processes there are now.
func living(ps *shell.Procs) func(pid int) bool {
	there := map[int]bool{}
	for _, x := range ps.List() {
		there[x.PID] = true
	}
	return func(pid int) bool { return there[pid] }
}

func init() {
	m := library("_raylet", nil)
	m.fn("facts", "", func(t *Thread, _ []Value) Value {
		d := NewDict()
		if t.in.Ray != nil {
			_, facts := t.in.Ray(t.in.os.Sh)
			for _, f := range facts {
				d.SetStr(f.Key, f.Value)
			}
		}
		return d
	})
	m.fn("join", "", func(t *Thread, _ []Value) Value { // the cluster that this machine has
		if t.in.Ray == nil {
			return None
		}
		c, _ := t.in.Ray(t.in.os.Sh)
		if c == nil {
			return None
		}
		return &rayNode{c}
	})
	m.fn("start", "total", func(t *Thread, a []Value) Value { return t.ownNode(t.raySizes(a[0])) })
	m.fn("shared", "", func(t *Thread, _ []Value) Value { // what programs of one visitor have together without a cluster
		if t.in.Shared == nil {
			return t.ownNode(nil)
		}
		return &rayNode{t.in.Shared(t.in.os.Sh)}
	})
	m.fn("roomy", "", func(t *Thread, _ []Value) Value { // enough for one more like this program
		return budget.From(t.in.os.Ctx).Left() > t.in.used+t.in.used/2
	})
	m.fn("trim", "", func(t *Thread, _ []Value) Value { t.in.trim(t); return None })
	c := rayNodeT
	of := func(v Value) *raylet.Cluster { return v.(*rayNode).c }
	wait := func(t *Thread, v Value) time.Duration {
		if v == nil || v == None {
			return -1
		}
		return time.Duration(min(1e6, max(0, t.float(v))) * 1e9)
	}
	blocked := func(t *Thread, f func()) {
		t.away(func() {
			defer shell.Idle(t.in.os.Ctx)()
			f()
		})
		t.stopped()
	}
	full := func(t *Thread, err error) {
		if err != nil {
			t.raise(MemoryError, "%s", err.Error())
		}
	}
	c.def("put", "job, id, data", func(t *Thread, a []Value) Value {
		full(t, of(a[0]).Put(int(t.index(a[1])), t.str(a[2]), string(t.bytesOf(a[3]))))
		return None
	})
	c.def("get", "id", func(t *Thread, a []Value) Value {
		s, ok := of(a[0]).Get(t.str(a[1]))
		if !ok {
			return None
		}
		t.charge(len(s))
		return Bytes(s)
	})
	c.def("drop", "ids", func(t *Thread, a []Value) Value { of(a[0]).Drop(t.texts(a[1])); return None })
	c.def("wait", "ids, n, timeout=", func(t *Thread, a []Value) Value {
		ids, n, d := t.texts(a[1]), int(t.index(a[2])), wait(t, a[3])
		var there []string
		blocked(t, func() { there = of(a[0]).Wait(t.in.os.Ctx, ids, n, d) })
		return t.ofTexts(there)
	})
	c.def("push", "job, queue, data", func(t *Thread, a []Value) Value {
		open, err := of(a[0]).Push(int(t.index(a[1])), t.str(a[2]), string(t.bytesOf(a[3])))
		full(t, err)
		return open
	})
	c.def("pop", "queue, timeout=", func(t *Thread, a []Value) Value { // bytes, None for nothing yet and False at the end
		q, d := t.str(a[1]), wait(t, a[2])
		var s string
		var ok, open bool
		blocked(t, func() { s, ok, open = of(a[0]).Pop(t.in.os.Ctx, q, d) })
		if ok {
			t.charge(len(s))
			return Bytes(s)
		}
		if !open {
			return false
		}
		return None
	})
	c.def("close", "queue", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, s := range of(a[0]).Close(t.str(a[1])) {
			l.l = t.push(l.l, Bytes(s))
		}
		return l
	})
	c.def("fits", "need", func(t *Thread, a []Value) Value { return of(a[0]).Fits(t.raySizes(a[1])) })
	c.def("take", "pid, need", func(t *Thread, a []Value) Value {
		id, gpus, ok := of(a[0]).Take(int(t.index(a[1])), t.raySizes(a[2]))
		if !ok {
			return None
		}
		l := &List{}
		for _, i := range gpus {
			l.l = t.push(l.l, int64(i))
		}
		return NewTuple(id, l)
	})
	c.def("belong", "id, pid", func(t *Thread, a []Value) Value { of(a[0]).Belong(t.index(a[1]), int(t.index(a[2]))); return None })
	c.def("give", "id", func(t *Thread, a []Value) Value { of(a[0]).Give(t.index(a[1])); return None })
	c.def("reclaim", "", func(t *Thread, a []Value) Value {
		of(a[0]).Reclaim(living(t.in.os.Sh.Procs))
		return None
	})
	c.def("wake", "", func(_ *Thread, a []Value) Value { of(a[0]).Wake(); return None })
	c.def("changed", "since, timeout", func(t *Thread, a []Value) Value {
		since, d := t.index(a[1]), wait(t, a[2])
		var times int64
		blocked(t, func() { times = of(a[0]).Changed(t.in.os.Ctx, since, max(0, d)) })
		return times
	})
	c.def("total", "", func(_ *Thread, a []Value) Value { return rayDict(of(a[0]).Total()) })
	c.def("free", "", func(_ *Thread, a []Value) Value { return rayDict(of(a[0]).Free()) })
	c.def("driver", "pid, entry, submission", func(t *Thread, a []Value) Value {
		t.keeps(512)
		c, now := of(a[0]), t.in.Now
		n := c.Join(int(t.index(a[1])), t.str(a[2]), t.str(a[3]), now())
		procs := t.in.os.Sh.Procs
		context.AfterFunc(t.in.os.Ctx, func() { // for one that is killed
			c.Leave(n, now())
			time.AfterFunc(3*time.Second, func() { c.Reclaim(living(procs)) }) // its workers see it within a second
		})
		return int64(n)
	})
	c.def("leave", "job", func(t *Thread, a []Value) Value { of(a[0]).Leave(int(t.index(a[1])), t.in.Now()); return None })
	c.def("note", "job, kind, id, fields", func(t *Thread, a []Value) Value {
		of(a[0]).Note(int(t.index(a[1])), t.str(a[2]), t.str(a[3]), t.rayFields(a[4].(*Dict)))
		return None
	})
	c.def("noted", "kind", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, r := range of(a[0]).Noted(t.str(a[1])) {
			l.l = t.push(l.l, r.Fields)
		}
		return l
	})
	c.def("title", "text", func(t *Thread, a []Value) Value { // of this process, as setproctitle does it
		s := t.str(a[1])
		t.in.os.Sh.Rename(t.in.os.Ctx, s, []string{s})
		return None
	})
}
