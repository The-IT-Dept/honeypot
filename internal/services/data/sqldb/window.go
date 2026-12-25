package sqldb

import (
	"slices"
	"strings"
)

// over is the window of a function: which rows it looks at beside its own.
type over struct {
	name        string // of a WINDOW clause, if it is that one
	part        []expr
	order       []order
	framed      bool
	first, last bound
}

// bound is an end of a frame: so many rows from the current one, or all there are if n is nil and side is not 0.
type bound struct {
	side int8 // -1 before, 0 the current row, 1 after
	n    expr
}

// pane is the value of a window function in the row being made.
type pane struct{ n int }

// windows are the functions that make no sense without a window.
var windows = strings.Fields("row_number rank dense_rank percent_rank cume_dist ntile lag lead first_value last_value nth_value")

// call reads a function's arguments, and its window if it has one.
func (p *parser) call(name string, at int) call {
	c := p.args(name, at)
	if p.peek().is("filter") && p.after(1).op("(") {
		p.next()
		p.next()
		if !p.has("where") {
			p.fail()
		}
		c.filter = p.expr()
		p.want(")")
	}
	switch {
	case p.peek().is("over") && (p.after(1).op("(") || p.after(1).kind == word):
		p.next()
		o := over{}
		if p.peek().op("(") {
			o = p.window()
		} else {
			o.name = p.ident()
		}
		c.over = &o
	case p.d == MySQL && slices.Contains(windows, c.name):
		p.fail()
	}
	return c
}

// window reads (PARTITION BY … ORDER BY … ROWS …).
func (p *parser) window() (o over) {
	p.want("(")
	if t := p.peek(); t.kind == word && !t.is("partition", "order", "rows", "range", "groups") {
		o.name = p.ident()
	}
	if p.has("partition", "by") {
		o.part = p.exprs()
	}
	if p.has("order", "by") {
		o.order = p.orders()
	}
	if p.has("rows") || p.has("range") || p.has("groups") {
		o.framed = true
		if p.has("between") {
			o.first = p.bound()
			if !p.has("and") {
				p.fail()
			}
			o.last = p.bound()
		} else {
			o.first = p.bound()
		}
		if p.has("exclude") {
			p.next()
			_ = p.has("row") || p.has("others")
		}
	}
	p.want(")")
	return o
}

func (p *parser) bound() (b bound) {
	if p.has("current", "row") {
		return b
	}
	if !p.has("unbounded") {
		b.n = p.postfix()
	}
	switch {
	case p.has("preceding"):
		b.side = -1
	case p.has("following"):
		b.side = 1
	default:
		p.fail()
	}
	return b
}

// at is the place of a bound for the row at i of n.
func (s *Session) at(b bound, i, n int) int {
	switch {
	case b.side == 0:
		return i
	case b.n != nil:
		return max(-1, min(n, i+int(b.side)*int(max(0, min(s.eval(b.n, nil).num(), 1e9)))))
	case b.side < 0:
		return 0
	}
	return n - 1
}

// sooner orders two rows by what ORDER BY made of them.
func (s *Session) sooner(by []order, a, b []Value) int {
	for k, o := range by {
		x, y := a[k], b[k]
		if x.T == Null || y.T == Null {
			if x.T == y.T {
				continue
			}
			first := o.nulls < 0 || o.nulls == 0 && s.D != ClickHouse && (s.D == MySQL) != o.desc // MySQL thinks NULL is small, the others that it is big
			if (x.T == Null) == first {
				return -1
			}
			return 1
		}
		if c := s.compared(x, y, s.D == MySQL); c != 0 {
			if o.desc {
				return -c
			}
			return c
		}
	}
	return 0
}

// panes works out a window function for every row of a query.
func (s *Session) panes(c call, named map[string]over, hits []scope) []Value {
	o := *c.over
	if w, ok := named[strings.ToLower(o.name)]; ok {
		part, by := w.part, o.order
		if len(by) == 0 {
			by = w.order
		}
		o.part, o.order = part, by
		if !o.framed {
			o.framed, o.first, o.last = w.framed, w.first, w.last
		}
	} else if o.name != "" {
		s.fail(fault(3579, map[bool]string{true: "HY000", false: "42704"}[s.D == MySQL], s.words("Window name '"+o.name+"' is not defined.", `window "`+o.name+`" does not exist`), ""))
	}
	s.spend(160 * len(hits))
	type row struct {
		at int
		by []Value
	}
	parts, order := map[string][]row{}, []string{}
	for i := range hits {
		var in []Value
		for _, x := range o.part {
			in = append(in, s.eval(x, &hits[i]))
		}
		r := row{at: i}
		for _, b := range o.order {
			r.by = append(r.by, s.eval(b.x, &hits[i]))
		}
		k := s.key(in)
		if parts[k] == nil {
			order = append(order, k)
		}
		parts[k] = append(parts[k], r)
	}
	out := make([]Value, len(hits))
	for _, k := range order {
		l := parts[k]
		slices.SortStableFunc(l, func(a, b row) int { s.step(); return s.sooner(o.order, a.by, b.by) })
		sorted := make([]scope, len(l))
		for i, r := range l {
			sorted[i] = hits[r.at]
		}
		start, end, group := 0, 0, 0 // of the rows that are equal in order
		var was Value
		from, to := -1, -1
		for i, r := range l {
			if i >= end {
				start, group = i, group+1
				for end = i + 1; end < len(l) && s.sooner(o.order, r.by, l[end].by) == 0; end++ {
					s.step()
				}
			}
			lo, hi := 0, end // up to the last equal row, which is all of them without an order
			if o.framed {
				lo, hi = max(0, s.at(o.first, i, len(l))), s.at(o.last, i, len(l))+1
				hi = max(lo, min(hi, len(l)))
				lo = min(lo, hi)
			}
			arg := func(k, at int) Value {
				if k < len(c.args) && at >= 0 && at < len(sorted) {
					return s.eval(c.args[k], &sorted[at])
				}
				return Value{}
			}
			v := Value{}
			switch c.name {
			case "row_number":
				v = integer(i + 1)
			case "rank":
				v = integer(start + 1)
			case "dense_rank":
				v = integer(group)
			case "percent_rank":
				v = float(float64(start) / float64(max(1, len(l)-1)))
			case "cume_dist":
				v = float(float64(end) / float64(len(l)))
			case "ntile":
				n := int(max(1, min(arg(0, i).num(), 1e9)))
				small, big := len(l)/n, len(l)%n
				if i < big*(small+1) {
					v = integer(i/(small+1) + 1)
				} else {
					v = integer(big + (i-big*(small+1))/max(1, small) + 1)
				}
			case "lag", "lead":
				n := 1
				if len(c.args) > 1 {
					n = int(max(-1e9, min(arg(1, i).num(), 1e9)))
				}
				if c.name == "lag" {
					n = -n
				}
				if v = arg(0, i+n); i+n < 0 || i+n >= len(l) {
					v = arg(2, i)
				}
			case "first_value":
				if lo < hi {
					v = arg(0, lo)
				}
			case "last_value":
				if lo < hi {
					v = arg(0, hi-1)
				}
			case "nth_value":
				if n := lo + int(max(1, min(arg(1, i).num(), 1e9))) - 1; n < hi {
					v = arg(0, n)
				}
			default:
				if !aggregates[c.name] {
					s.fail(s.errNoFunction(c, nil))
				}
				if v = was; lo != from || hi != to {
					g := sorted[i]
					g.group = sorted[lo:hi:hi]
					v = s.aggregate(c, &g)
				}
			}
			out[r.at], was, from, to = v, v, lo, hi
		}
	}
	return out
}
