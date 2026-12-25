package py

import "slices"

// This file is the module itertools.

func init() {
	m := library("itertools", nil)
	mk := func(name, par string, f func(t *Thread, a []Value) *Iter) {
		c := iterType("itertools."+name, func(t *Thread, _ *Type, a []Value, kw *Kw) *Iter {
			b := &Builtin{name: name, par: newSpec(par)}
			return f(t, b.bind(t, a, kw, 0))
		})
		m.set(name, c)
	}
	mk("count", "start=, step=", func(t *Thread, a []Value) *Iter {
		n := t.orElse(a[0], int64(0))
		if rank(n) == 0 {
			t.raise(TypeError, "a number is required")
		}
		return counting(n, t.orElse(a[1], int64(1)))
	})
	mk("cycle", "iterable, /", func(t *Thread, a []Value) *Iter {
		it, saved, i, over := t.iter(a[0]), &List{}, 0, false
		return newIter(nil, NewTuple(it, saved), func(t *Thread) (Value, bool) {
			if !over {
				if v, ok := t.next(it); ok {
					saved.l = t.put(saved.l, v)
					return v, true
				}
				over = true
			}
			if len(saved.l) == 0 {
				return nil, false
			}
			i++
			return saved.l[(i-1)%len(saved.l)], true
		})
	})
	mk("repeat", "object, times=", func(t *Thread, a []Value) *Iter {
		n := int64(-1)
		if a[1] != nil {
			n = max(0, t.index(a[1]))
		}
		return repeating(a[0], n)
	})
	mk("accumulate", "iterable, func=, *, initial=", func(t *Thread, a []Value) *Iter {
		it, first := t.iter(a[0]), true
		total := a[2]
		if total == None {
			total = nil
		}
		hold := &List{}
		return newIter(nil, NewTuple(it, hold), func(t *Thread) (Value, bool) {
			if first && total != nil {
				first = false
				return total, true
			}
			first = false
			v, ok := t.next(it)
			if !ok {
				return nil, false
			}
			switch {
			case total == nil:
				total = v
			case a[1] == nil || a[1] == None:
				total = t.binop(opAdd, total, v)
			default:
				total = t.call1(a[1], total, v)
			}
			hold.l = []Value{total}
			return total, true
		})
	})
	chain := func(its Value) *Iter {
		var cur Value
		hold := &List{l: []Value{nil}}
		return newIter(nil, NewTuple(its, hold), func(t *Thread) (Value, bool) {
			for {
				if cur == nil {
					v, ok := t.next(its)
					if !ok {
						return nil, false
					}
					cur = t.iter(v)
					hold.l[0] = cur
				}
				if v, ok := t.next(cur); ok {
					return v, true
				}
				cur = nil
				t.step(1)
			}
		})
	}
	mk("chain", "*iterables", func(t *Thread, a []Value) *Iter { return chain(t.iter(a[0])) })
	ct := first2(m.d.Str("chain")).(*Type)
	ct.class("from_iterable", "iterable, /", func(t *Thread, a []Value) Value {
		it := chain(t.iter(a[1]))
		it.typ = ct
		return it
	})
	mk("compress", "data, selectors", func(t *Thread, a []Value) *Iter {
		x, y := t.iter(a[0]), t.iter(a[1])
		return newIter(nil, NewTuple(x, y), func(t *Thread) (Value, bool) {
			for {
				v, ok := t.next(x)
				s, ok2 := Value(nil), false
				if ok {
					s, ok2 = t.next(y)
				}
				if !ok2 {
					return nil, false
				}
				if t.truth(s) {
					return v, true
				}
				t.step(1)
			}
		})
	})
	mk("dropwhile", "predicate, iterable, /", func(t *Thread, a []Value) *Iter {
		it, on := t.iter(a[1]), false
		return newIter(nil, NewTuple(a[0], it), func(t *Thread) (Value, bool) {
			for {
				v, ok := t.next(it)
				if !ok {
					return nil, false
				}
				if on || !t.truth(t.call1(a[0], v)) {
					on = true
					return v, true
				}
			}
		})
	})
	mk("takewhile", "predicate, iterable, /", func(t *Thread, a []Value) *Iter {
		it, over := t.iter(a[1]), false
		return newIter(nil, NewTuple(a[0], it), func(t *Thread) (Value, bool) {
			if over {
				return nil, false
			}
			v, ok := t.next(it)
			if !ok || !t.truth(t.call1(a[0], v)) {
				over = true
				return nil, false
			}
			return v, true
		})
	})
	mk("filterfalse", "function, iterable, /", func(t *Thread, a []Value) *Iter {
		it := t.iter(a[1])
		return newIter(nil, NewTuple(a[0], it), func(t *Thread) (Value, bool) {
			for {
				v, ok := t.next(it)
				if !ok {
					return nil, false
				}
				if a[0] == None && !t.truth(v) || a[0] != None && !t.truth(t.call1(a[0], v)) {
					return v, true
				}
				t.step(1)
			}
		})
	})
	mk("starmap", "function, iterable, /", func(t *Thread, a []Value) *Iter {
		it := t.iter(a[1])
		return newIter(nil, NewTuple(a[0], it), func(t *Thread) (Value, bool) {
			v, ok := t.next(it)
			if !ok {
				return nil, false
			}
			return t.call(a[0], t.list(v), nil), true
		})
	})
	mk("pairwise", "iterable, /", func(t *Thread, a []Value) *Iter {
		it := t.iter(a[0])
		var last Value
		hold := &List{l: []Value{nil}}
		return newIter(nil, NewTuple(it, hold), func(t *Thread) (Value, bool) {
			if last == nil {
				v, ok := t.next(it)
				if !ok {
					return nil, false
				}
				last, hold.l[0] = v, v
			}
			v, ok := t.next(it)
			if !ok {
				return nil, false
			}
			p := t.pair(last, v)
			last, hold.l[0] = v, v
			return p, true
		})
	})
	mk("batched", "iterable, n", func(t *Thread, a []Value) *Iter {
		n := t.index(a[1])
		if n < 1 {
			t.raise(ValueError, "n must be at least one")
		}
		it := t.iter(a[0])
		return newIter(nil, it, func(t *Thread) (Value, bool) {
			var l []Value
			for int64(len(l)) < n {
				v, ok := t.next(it)
				if !ok {
					break
				}
				l = t.push(l, v)
			}
			return &Tuple{l: l}, len(l) > 0
		})
	})
	mk("islice", "*args", func(t *Thread, a []Value) *Iter {
		l := a[0].(*Tuple).l
		if len(l) < 2 || len(l) > 4 {
			t.raise(TypeError, "islice expected at least 2 arguments, got %d", len(l))
		}
		num := func(i int, def int64, what string) int64 {
			if i >= len(l) || l[i] == None {
				return def
			}
			n, ok := t.intOf(l[i]).(int64)
			if !ok || n < 0 {
				t.raise(ValueError, "%s for islice() must be None or an integer: 0 <= x <= sys.maxsize.", what)
			}
			return n
		}
		lo, hi, step := int64(0), int64(-1), int64(1)
		if len(l) == 2 {
			hi = num(1, -1, "Stop argument")
		} else {
			lo, hi, step = num(1, 0, "Indices"), num(2, -1, "Stop argument"), num(3, 1, "Step")
			if step < 1 {
				t.raise(ValueError, "Step for islice() must be a positive integer or None.")
			}
		}
		it, at, next := t.iter(l[0]), int64(0), lo
		return newIter(nil, it, func(t *Thread) (Value, bool) {
			for {
				if hi >= 0 && next >= hi {
					for ; at < hi; at++ { // the ones before the end are taken too
						if _, ok := t.next(it); !ok {
							break
						}
					}
					at = hi
					return nil, false
				}
				v, ok := t.next(it)
				if !ok {
					next, hi = 0, 0
					return nil, false
				}
				at++
				if at-1 == next {
					next += step
					return v, true
				}
				t.step(1)
			}
		})
	})
	zl := iterType("itertools.zip_longest", func(t *Thread, _ *Type, a []Value, kw *Kw) *Iter {
		fill := t.orElse(kw.get("fillvalue"), None)
		its := t.values(len(a))
		for i, v := range a {
			its[i] = t.iter(v)
		}
		left := len(its)
		return newIter(nil, NewTuple(&Tuple{l: its}, fill), func(t *Thread) (Value, bool) {
			if left == 0 {
				return nil, false
			}
			out := t.values(len(its))
			for i, it := range its {
				out[i] = fill
				if it == nil {
					continue
				}
				v, ok := t.next(it)
				if ok {
					out[i] = v
					continue
				}
				its[i] = nil
				if left--; left == 0 {
					return nil, false
				}
			}
			return &Tuple{l: out}, true
		})
	})
	m.set("zip_longest", zl)
	m.set("product", iterType("itertools.product", func(t *Thread, _ *Type, a []Value, kw *Kw) *Iter {
		n := int64(1)
		if v := kw.get("repeat"); v != nil {
			if n = t.index(v); n < 0 {
				t.raise(ValueError, "repeat argument cannot be negative")
			}
		}
		var pools [][]Value
		for _, v := range a {
			pools = push(t, pools, t.list(v))
		}
		one := pools
		pools = nil
		for range min(n, 1<<16) {
			pools = push(t, pools, one...)
			t.step(len(one) / 64)
		}
		hold := t.values(len(one))
		for i, p := range one {
			hold[i] = &Tuple{l: p}
		}
		at, first := some[int](t, len(pools)), true
		x := newIter(nil, &Tuple{l: hold}, func(t *Thread) (Value, bool) {
			if !first {
				i := len(at) - 1
				for ; i >= 0; i-- {
					if at[i]++; at[i] < len(pools[i]) {
						break
					}
					at[i] = 0
				}
				if i < 0 {
					return nil, false
				}
			}
			first = false
			out := t.values(len(pools))
			for i, p := range pools {
				if len(p) == 0 {
					at = nil
					return nil, false
				}
				out[i] = p[at[i]]
			}
			return &Tuple{l: out}, true
		})
		x.size = 32 * len(pools)
		return x
	}))
	pick := func(name, par string, next func(t *Thread, at []int, n int) bool, first func(at []int)) {
		mk(name, par, func(t *Thread, a []Value) *Iter {
			pool := t.list(a[0])
			r := len(pool)
			if a[1] != nil && a[1] != None {
				k := t.index(a[1])
				if k < 0 {
					t.raise(ValueError, "r must be non-negative")
				}
				r = int(min(k, 1<<20))
			}
			var at []int
			ok := r <= len(pool) || r > 0 && len(pool) > 0 && name == "combinations_with_replacement"
			if ok {
				at = some[int](t, r)
				first(at)
			}
			begun := false
			x := newIter(nil, &Tuple{l: pool}, func(t *Thread) (Value, bool) {
				if begun && ok {
					t.step(len(pool) / 64)
					ok = next(t, at, len(pool))
				}
				begun = true
				if !ok {
					return nil, false
				}
				out := t.values(r)
				for i := range out {
					out[i] = pool[at[i]]
				}
				return &Tuple{l: out}, true
			})
			x.size = 8 * len(at)
			return x
		})
	}
	inOrder := func(at []int) {
		for i := range at {
			at[i] = i
		}
	}
	pick("combinations", "iterable, r", func(_ *Thread, at []int, n int) bool {
		i := len(at) - 1
		for ; i >= 0 && at[i] == n-len(at)+i; i-- {
		}
		if i < 0 {
			return false
		}
		at[i]++
		for j := i + 1; j < len(at); j++ {
			at[j] = at[j-1] + 1
		}
		return true
	}, inOrder)
	pick("combinations_with_replacement", "iterable, r", func(_ *Thread, at []int, n int) bool {
		i := len(at) - 1
		for ; i >= 0 && at[i] == n-1; i-- {
		}
		if i < 0 {
			return false
		}
		k := at[i] + 1
		for j := i; j < len(at); j++ {
			at[j] = k
		}
		return true
	}, func([]int) {})
	pick("permutations", "iterable, r=", func(t *Thread, at []int, n int) bool { // the next arrangement of r out of n in order
		used := some[bool](t, n)
		for _, x := range at {
			used[x] = true
		}
		for i := len(at) - 1; i >= 0; i-- {
			used[at[i]] = false
			for x := at[i] + 1; x < n; x++ {
				if used[x] {
					continue
				}
				at[i], used[x] = x, true
				for j, y := i+1, 0; j < len(at); j++ {
					for used[y] {
						y++
					}
					at[j], used[y] = y, true
				}
				return true
			}
		}
		return false
	}, inOrder)
	mk("groupby", "iterable, key=", func(t *Thread, a []Value) *Iter {
		it, key := t.iter(a[0]), orNone(a[1])
		var cur, val, want Value
		over, turn := false, 0
		hold := &List{}
		step := func(t *Thread) bool {
			v, ok := t.next(it)
			if !ok {
				over = true
				cur = nil
				return false
			}
			val, cur = v, v
			if key != None {
				cur = t.call1(key, v)
			}
			hold.l = []Value{val, cur, want}
			return true
		}
		return newIter(nil, NewTuple(it, key, hold), func(t *Thread) (Value, bool) {
			turn++
			if cur == nil && !over {
				if !step(t) {
					return nil, false
				}
			} else {
				for !over && want != nil && t.eq(cur, want) {
					if !step(t) {
						return nil, false
					}
				}
			}
			if over {
				return nil, false
			}
			want = cur
			mine, k := turn, cur
			g := newIter(grouperT, NewTuple(it, k, hold), func(t *Thread) (Value, bool) {
				if turn != mine || over || !t.eq(cur, k) {
					return nil, false
				}
				v := val
				step(t)
				return v, true
			})
			t.charge(200)
			return t.pair(k, g), true
		})
	})
	m.fn("tee", "iterable, n=, /", func(t *Thread, a []Value) Value {
		n := int64(2)
		if a[1] != nil {
			if n = t.index(a[1]); n < 0 {
				t.raise(ValueError, "n must be >= 0")
			}
		}
		it := t.iter(a[0])
		buf, off := &deque{most: -1}, 0 // what the slowest has not had yet
		at := some[int](t, int(min(n, 1000)))
		out := &Tuple{}
		for i := range at {
			out.l = t.push(out.l, newIter(teeT, NewTuple(it, buf), func(t *Thread) (Value, bool) {
				if at[i]-off >= len(buf.l) {
					v, ok := t.next(it)
					if !ok {
						return nil, false
					}
					buf.push(t, v)
				}
				v := buf.l[at[i]-off]
				at[i]++
				if low := slices.Min(at); low > off {
					buf.drop(t, low-off)
					off = low
				}
				return v, true
			}))
		}
		return out
	})
	iterator(grouperT)
	iterator(teeT)
	m.set("_grouper", grouperT)
	m.set("_tee", teeT)
}

var (
	grouperT = newType("itertools._grouper")
	teeT     = newType("itertools._tee")
)

func counting(n, step Value) *Iter {
	it := newIter(nil, NewTuple(n, step), func(t *Thread) (Value, bool) {
		v := n
		n = t.binop(opAdd, n, step)
		return v, true
	})
	it.dup = func(c *copier) *Iter { return counting(c.v(n), c.v(step)) }
	return it
}

func repeating(v Value, n int64) *Iter {
	it := newIter(nil, NewTuple(v), func(*Thread) (Value, bool) {
		if n == 0 {
			return nil, false
		}
		if n > 0 {
			n--
		}
		return v, true
	})
	it.dup = func(c *copier) *Iter { return repeating(c.v(v), n) }
	if n >= 0 {
		it.left = func(*Thread) int { return int(n) }
	}
	return it
}
