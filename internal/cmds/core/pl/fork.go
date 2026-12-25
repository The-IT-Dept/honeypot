package pl

import (
	"maps"
	"sync"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// copier makes a second program of one that is in the middle of something, for fork.
type copier struct {
	seen map[any]any
	todo []func()
}

func made[T any](c *copier, old, n *T, fill func()) *T {
	c.seen[old] = n
	if fill != nil {
		c.todo = append(c.todo, fill)
	}
	return n
}

func had[T any](c *copier, old *T) (*T, bool) {
	if old == nil {
		return nil, true
	}
	n, ok := c.seen[old].(*T)
	return n, ok
}

func (c *copier) v(v any) any {
	switch v := v.(type) {
	case *cell:
		return c.cell(v)
	case *arr:
		return c.arr(v)
	case *hash:
		return c.hash(v)
	case *code:
		return c.code(v)
	case *glob:
		return c.glob(v)
	case globVal:
		return globVal{c.glob(v.g)}
	case sref:
		return sref{c.cell(v.c)}
	case *strbuf:
		return &strbuf{b: append([]byte(nil), v.b...)}
	case *regex:
		if n, ok := had(c, v); ok {
			return n
		}
		n := *v
		return made(c, v, &n, nil)
	}
	return v
}

func (c *copier) vs(l []any) []any {
	if l == nil {
		return nil
	}
	n := append([]any(nil), l...)
	for i, v := range n {
		n[i] = c.v(v)
	}
	return n
}

func (c *copier) cell(x *cell) *cell {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	return made(c, x, &n, func() {
		n.v = c.v(x.v)
		if x.x != nil {
			e := *x.x
			if e.m != nil {
				m := *e.m
				m.a, m.c = c.arr(m.a), c.cell(m.c)
				e.m = &m
			}
			n.x = &e
		}
	})
}

func (c *copier) arr(x *arr) *arr {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	return made(c, x, &n, func() {
		n.l = append([]*cell(nil), x.l...)
		for i, e := range n.l {
			n.l[i] = c.cell(e)
		}
	})
}

func (c *copier) hash(x *hash) *hash {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	return made(c, x, &n, func() {
		n.m = maps.Clone(x.m)
		n.ents = append([]entry(nil), x.ents...)
		for i, e := range n.ents {
			n.ents[i].c = c.cell(e.c)
		}
	})
}

func (c *copier) code(x *code) *code {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	return made(c, x, &n, func() { n.caps, n.value = c.vs(x.caps), c.v(x.value) })
}

func (c *copier) glob(x *glob) *glob {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	return made(c, x, &n, func() {
		n.sv, n.av, n.hv, n.cv, n.io = c.cell(x.sv), c.arr(x.av), c.hash(x.hv), c.code(x.cv), c.file(x.io)
	})
}

func (c *copier) file(x *file) *file {
	if n, ok := had(c, x); ok {
		return n
	}
	n := *x
	n.cleanup = nil
	n.buf, n.out = append([]byte(nil), x.buf...), nil
	return made(c, x, &n, func() { n.to = c.cell(x.to) })
}

func (c *copier) frame(x *frame, pads map[*any][]any) *frame {
	n := *x
	n.pad = c.pad(x.pad, pads)
	n.args, n.sub = c.arr(x.args), c.code(x.sub)
	n.blocks = append([]block(nil), x.blocks...)
	for i := range n.blocks {
		if it := n.blocks[i].it; it != nil {
			m := *it
			m.of, m.l, m.out, m.g = c.arr(it.of), c.vs(it.l), c.vs(it.out), c.glob(it.g)
			n.blocks[i].it = &m
		}
	}
	return &n
}

// pad copies the variables of a sub. A local may refer to the same ones.
func (c *copier) pad(x []any, pads map[*any][]any) []any {
	if len(x) == 0 {
		return nil
	}
	if n, ok := pads[&x[0]]; ok {
		return n
	}
	n := c.vs(x)
	pads[&x[0]] = n
	return n
}

// twin is the whole program again.
func (in *Interp) twin() *Interp {
	n := *in
	c := &copier{seen: map[any]any{}}
	pads := map[*any][]any{}
	n.globs = make(map[string]*glob, len(in.globs)+8)
	for s, g := range in.globs {
		n.globs[s] = c.glob(g)
	}
	n.units = map[*fnState][]any{}
	for f, p := range in.units {
		n.units[f] = c.pad(p, pads)
	}
	n.frames = append([]*frame(nil), in.frames...)
	for i, f := range n.frames {
		n.frames[i] = c.frame(f, pads)
	}
	if n.f = nil; len(n.frames) > 0 {
		n.f = n.frames[len(n.frames)-1]
	}
	n.stack, n.marks = c.vs(in.stack), append([]int(nil), in.marks...)
	n.undo = append([]undo(nil), in.undo...)
	for i, u := range n.undo {
		n.undo[i].g, n.undo[i].c, n.undo[i].h, n.undo[i].v = c.glob(u.g), c.cell(u.c), c.hash(u.h), c.v(u.v)
		if u.kind == '*' { // a whole glob, by value
			g := *u.v.(*glob)
			g.sv, g.av, g.hv, g.cv, g.io = c.cell(g.sv), c.arr(g.av), c.hash(g.hv), c.code(g.cv), c.file(g.io)
			n.undo[i].v = &g
		}
		n.undo[i].pad = c.pad(u.pad, pads)
	}
	n.consts = append([]*cell(nil), in.consts...)
	for i, x := range n.consts {
		n.consts[i] = c.cell(x)
	}
	n.flips = append([]int64(nil), in.flips...)
	n.protos, n.imports, n.cache = maps.Clone(in.protos), maps.Clone(in.imports), maps.Clone(in.cache)
	n.over = make(map[string]map[string]any, len(in.over))
	for p, m := range in.over {
		k := map[string]any{}
		for o, v := range m {
			k[o] = c.v(v)
		}
		n.over[p] = k
	}
	n.ends = append([]*code(nil), in.ends...)
	for i, e := range n.ends {
		n.ends[i] = c.code(e)
	}
	n.at, n.bang, n.stdout, n.argv, n.out, n.read = c.glob(in.at), c.glob(in.bang), c.glob(in.stdout), c.glob(in.argv), c.glob(in.out), c.glob(in.read)
	n.sig = c.hash(in.sig)
	n.dirty, n.files, n.begun, n.calls = map[*file]bool{}, map[*file]bool{}, map[int][]string{}, map[string]bool{}
	for f := range in.files {
		g := c.file(f)
		g.pid = 0
		n.files[g] = true
	}
	n.mach, n.globbing = nil, maps.Clone(in.globbing)
	in.told.Lock()
	n.hosts = maps.Clone(in.hosts)
	in.told.Unlock()
	n.inits = nil
	n.inPlace, n.alarm, n.charged, n.room, n.used, n.kin = nil, nil, 0, 0, in.used, true
	c.rest()
	return &n
}

// rest copies what the things that were copied hold.
func (c *copier) rest() {
	for len(c.todo) > 0 {
		f := c.todo[len(c.todo)-1]
		c.todo = c.todo[:len(c.todo)-1]
		f()
	}
}

// split is fork: the copy goes on with what first does. It gives the number of the new process.
func (in *Interp) split(first func(n *Interp)) (int, error) {
	if in.nest > 0 {
		panic(giveUp{"fork in what Perl itself calls"})
	}
	in.flushAll()
	in.kin = true
	in.look()
	hold := budget.From(in.os.Ctx)
	need := in.used
	if err := hold.Charge(need); err != nil {
		return 0, errAgain
	}
	defer hold.Release(need)
	n := in.twin()
	n.rnd ^= in.random()
	pid, err := in.os.Fork("perl", func(q *unix.Proc) int {
		n.os, n.Sh, n.Ctx = q, q.Sh, q.Ctx
		n.told, n.reach = &sync.Mutex{}, &atomic.Pointer[unix.Proc]{}
		n.reach.Store(q)
		q.Calls = n.reached
		defer n.free()
		st, how := n.guard(func() {
			n.glob("main::$").scalar().v = int64(n.Sh.PID)
			for f := range n.files {
				n.watch(f)
			}
			if n.caught != nil {
				n.rearm()
			}
			n.look()
			first(n)
			n.run(0)
		})
		return n.end(st, how)
	})
	return pid, err
}

// rearm has the shell keep the signals that the program handles.
func (in *Interp) rearm() {
	for _, e := range in.sig.ents {
		if e.c != nil {
			in.handle(e.k, in.get(e.c))
		}
	}
	in.caught = shell.Signalled(in.os.Ctx)
}
