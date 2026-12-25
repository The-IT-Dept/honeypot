package promql

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// longest is the query that is written out or taken apart: what comes of one is many times its length.
const longest = 4 << 10

// Reads reports whether a query is short enough for Format and Tree.
func Reads(q string) bool { return len(q) <= longest }

// Format writes a query the way Prometheus does: on one line, or over several where that would be long.
func (q *Query) Format() string { return q.e.pretty(0) }

// Tree is a query taken apart, for the API to write as JSON.
func (q *Query) Tree() any { return q.e.tree() }

func decimal(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// span writes a length of time with the largest units that it is made of. Years, weeks and days are only used for a whole
// number of them.
func span(s float64) string {
	ms := int64(s*1000 + 0.5)
	if ms == 0 {
		return "0s"
	}
	var b strings.Builder
	for _, u := range []struct {
		s     string
		n     int64
		whole bool
	}{{"y", 365 * 86400_000, true}, {"w", 7 * 86400_000, true}, {"d", 86400_000, true}, {"h", 3600_000, false}, {"m", 60_000, false}, {"s", 1000, false}, {"ms", 1, false}} {
		if n := ms / u.n; n > 0 && (!u.whole || ms%u.n == 0) {
			b.WriteString(strconv.FormatInt(n, 10) + u.s)
			ms %= u.n
		}
	}
	return b.String()
}

// tail is what stands behind a selector or a subquery.
func (e *expr) tail() (s string) {
	switch {
	case e.at != nil:
		s = fmt.Sprintf(" @ %.3f", *e.at)
	case e.whole != "":
		s = " @ " + e.whole + "()"
	}
	switch {
	case e.offset > 0:
		s += " offset " + span(e.offset)
	case e.offset < 0:
		s += " offset -" + span(-e.offset)
	}
	return s
}

func (e *expr) ranged() string {
	return "[" + span(e.window) + ":" + pick(e.step > 0, span(e.step), "") + "]" + e.tail()
}

func pick(b bool, x, y string) string {
	if b {
		return x
	}
	return y
}

// head is an aggregation up to what it is of, or a binary operator with what it matches.
func (e *expr) head() string {
	s := e.op
	if e.boolean {
		s += " bool"
	}
	if e.on && (e.what == binary && (len(e.by) > 0 || !e.without) || e.what == aggregate && (len(e.by) > 0 || e.without)) {
		s += " " + pick(e.what == aggregate, pick(e.without, "without", "by"), pick(e.without, "ignoring", "on")) + " (" + strings.Join(e.by, ", ") + ")"
		if e.what == aggregate {
			s += " "
		}
	}
	if e.group != "" {
		s += " " + e.group + " (" + strings.Join(e.include, ", ") + ")"
	}
	return s
}

func (e *expr) String() string {
	of := func() string {
		var l []string
		for _, a := range e.args {
			l = append(l, a.String())
		}
		return "(" + strings.Join(l, ", ") + ")"
	}
	switch e.what {
	case selector:
		var l []string
		for _, m := range e.match {
			if m.Name != "__name__" || e.s == "" {
				l = append(l, m.Name+m.Op+strconv.Quote(m.Value))
			}
		}
		slices.Sort(l)
		return e.s + pick(len(l) > 0, "{"+strings.Join(l, ",")+"}", "") + pick(e.window > 0, "["+span(e.window)+"]", "") + e.tail()
	case paren:
		return of()
	case unary:
		return e.op + e.args[0].String()
	case binary:
		return e.args[0].String() + " " + e.head() + " " + e.args[1].String()
	case call, aggregate:
		return e.head() + of()
	case subquery:
		return e.args[0].String() + e.ranged()
	}
	if e.t == str {
		return strconv.Quote(e.s)
	}
	return decimal(e.v)
}

// pretty puts what is longer than a hundred characters on lines of its own, each level two spaces further in.
func (e *expr) pretty(level int) string {
	in, s := strings.Repeat("  ", level), e.String()
	if len(s) <= 100 || e.what == leaf || e.what == selector {
		return in + s
	}
	switch e.what {
	case unary:
		return in + e.op + strings.TrimSpace(e.args[0].pretty(level))
	case binary:
		return e.args[0].pretty(level+1) + "\n" + in + e.head() + "\n" + e.args[1].pretty(level+1)
	case subquery:
		return e.args[0].pretty(level) + e.ranged()
	}
	var l []string
	for _, a := range e.args {
		l = append(l, a.pretty(level+1))
	}
	return in + e.head() + "(\n" + strings.Join(l, ",\n") + "\n" + in + ")"
}

func names(l []string) []string {
	out := []string{}
	for _, s := range l {
		if x, err := strconv.Unquote(s); err == nil {
			s = x
		}
		out = append(out, s)
	}
	return out
}

func (e *expr) tree() map[string]any {
	m := map[string]any{}
	of := func(l []*expr) []any {
		out := []any{}
		for _, a := range l {
			out = append(out, a.tree())
		}
		return out
	}
	if e.what == selector || e.what == subquery {
		m["offset"], m["timestamp"], m["startOrEnd"] = int64(e.offset*1000), any(nil), any(nil)
		if e.at != nil {
			m["timestamp"] = int64(*e.at * 1000)
		}
		if e.whole != "" {
			m["startOrEnd"] = e.whole
		}
		if e.window > 0 {
			m["range"] = int64(e.window*1000 + 0.5)
		}
	}
	short := func(t valueType) string { return [...]string{"scalar", "vector", "matrix", "string"}[t] }
	switch e.what {
	case selector:
		l := []any{}
		for _, x := range e.match {
			l = append(l, map[string]any{"name": x.Name, "type": x.Op, "value": x.Value})
		}
		m["type"], m["name"], m["matchers"] = pick(e.window > 0, "matrixSelector", "vectorSelector"), e.s, l
	case subquery:
		m["type"], m["expr"], m["step"] = "subquery", e.args[0].tree(), int64(e.step*1000+0.5)
	case paren:
		m["type"], m["expr"] = "parenExpr", e.args[0].tree()
	case unary:
		m["type"], m["op"], m["expr"] = "unaryExpr", e.op, e.args[0].tree()
	case aggregate:
		m["type"], m["op"], m["grouping"], m["without"], m["param"], m["expr"] = "aggregation", e.op, names(e.by), e.without, any(nil), e.args[len(e.args)-1].tree()
		if len(e.args) > 1 {
			m["param"] = e.args[0].tree()
		}
	case call:
		f, l := functions[e.op], []string{}
		for _, t := range f.args {
			l = append(l, short(t))
		}
		variadic := f.optional
		if e.op == "label_join" {
			variadic = -1 // as many as there are
		}
		m["type"], m["args"], m["func"] = "call", of(e.args), map[string]any{"name": e.op, "argTypes": l, "variadic": variadic, "returnType": short(f.gives)}
	case binary:
		m["type"], m["op"], m["bool"], m["lhs"], m["rhs"], m["matching"] = "binaryExpr", e.op, e.boolean, e.args[0].tree(), e.args[1].tree(), any(nil)
		if e.args[0].t == vector && e.args[1].t == vector {
			card := map[string]string{"": "one-to-one", "group_left": "many-to-one", "group_right": "one-to-many"}[e.group]
			if levels[e.op] < 3 {
				card = "many-to-many"
			}
			m["matching"] = map[string]any{"card": card, "labels": names(e.by), "on": e.on && !e.without, "include": names(e.include)}
		}
	default:
		m["type"], m["val"] = pick(e.t == str, "stringLiteral", "numberLiteral"), pick(e.t == str, e.s, decimal(e.v))
	}
	return m
}
