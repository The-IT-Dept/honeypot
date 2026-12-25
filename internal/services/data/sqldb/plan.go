package sqldb

import (
	"fmt"
	"hash/crc32"
	"strings"
)

// What EXPLAIN says, and what looking after a table says. Both are about the plainest of plans: a table read from its
// start to its end.

// simple is the one table a query reads without a join, a group or another query, or nil.
func (s *Session) simple(q *query) *Table {
	if len(q.parts) > 0 || len(q.from) != 1 || q.from[0].sub != nil || q.from[0].fn != nil {
		return nil
	}
	if _, ok := s.with[strings.ToLower(q.from[0].table)]; ok || len(q.with) > 0 {
		return nil
	}
	return s.findAt(q.from[0].schema, q.from[0].table, q.from[0].at)
}

// width is how many bytes the planner thinks a row has.
func (s *Session) width(t *Table) (n int) {
	for i := range t.Cols {
		size := 32
		if _, l, _ := s.attribute(t.decl(s.D, i).Type); l > 0 {
			size = l
		}
		n += size
	}
	return n
}

// explain is PostgreSQL's EXPLAIN. With ANALYZE the statement runs.
func (s *Session) explain(p *parser) Result {
	r := Result{Cols: []Column{{"QUERY PLAN", Text}}, Tag: "EXPLAIN"}
	say := func(f string, a ...any) { r.Rows = append(r.Rows, []Value{text(fmt.Sprintf(f, a...))}) }
	p.next()
	analyse := p.has("analyze")
	if p.peek().op("(") {
		analyse = strings.Contains(strings.ToLower(p.brackets()), "analyze")
	}
	p.has("verbose")
	from := p.i
	if analyse && !s.dry {
		s.dispatch(p, p.text(from, len(p.toks)))
		p.i = from
	}
	took := func(rows int) string {
		if !analyse {
			return ""
		}
		return fmt.Sprintf(" (actual time=0.0%d..0.0%d rows=%d loops=1)", 11+len(p.src)%9, 21+len(p.src)%17, rows)
	}
	scan := func(t *Table, in string, where expr, src string) {
		// A table nobody analysed is taken for ten pages of what fits in them.
		w := s.width(t)
		pages, rows := 10, 10*(8168/(w+28))
		if !t.brief && t.was != "" {
			rows = len(t.Rows)
			pages = 1 + rows*(w+28)/8168
		}
		cost := float64(pages) + 0.01*float64(rows)
		if where != nil {
			cost += 0.0025 * float64(rows)
			rows = max(1, rows/200)
		}
		say("%sSeq Scan on %s  (cost=0.00..%.2f rows=%d width=%d)%s", in, t.Name, cost, rows, w, took(len(t.Rows)))
		if where != nil {
			say("%s  Filter: (%s)", strings.ReplaceAll(in, "->", "  "), src)
		}
	}
	filter := func() (expr, string) {
		if !p.has("where") {
			return nil, ""
		}
		at := p.i
		x := p.expr()
		return x, p.text(at, p.i)
	}
	switch t := p.peek(); {
	case t.is("select", "with", "values") || t.op("("):
		q := p.query()
		p.done()
		t := s.simple(q)
		if t == nil {
			w := 0
			if s.run(q, nil); len(q.from) == 0 && len(q.items) > 0 {
				for range q.items {
					w += 4
				}
			}
			say("Result  (cost=0.00..0.01 rows=1 width=%d)%s", max(4, w), took(1))
			break
		}
		s.must(t, 'r')
		in, after := "", 2.0+float64(len(t.Rows))/40
		node := func(name string, rows int) {
			say("%s%s  (cost=%.2f..%.2f rows=%d width=%d)%s", in, name, after, after+0.01*float64(rows), rows, s.width(t), took(rows))
			in = strings.ReplaceAll(in, "->", "  ") + "  ->  "
		}
		if q.limit != nil {
			node("Limit", max(1, int(min(s.eval(q.limit, nil).num(), 1e6))))
		}
		if len(q.order) > 0 {
			node("Sort", max(1, len(t.Rows)))
		}
		if len(q.group) > 0 {
			node("HashAggregate", max(1, len(t.Rows)/10))
		} else if len(q.items) > 0 && aggregate(q.items[0].x) {
			node("Aggregate", 1)
		}
		src := ""
		if q.where != nil {
			at := p.toks[from:]
			for i := range at {
				if at[i].is("where") {
					n := from + i + 1
					last := n
					for last < len(p.toks)-1 && !p.toks[last].is("group", "order", "limit", "having", "window", "offset", "fetch", "for") {
						last++
					}
					src = p.text(n, last)
					break
				}
			}
		}
		scan(t, in, q.where, src)
	case t.is("insert"):
		p.next()
		p.has("into")
		t := s.find(p.name())
		say("Insert on %s  (cost=0.00..0.01 rows=0 width=0)%s", t.Name, took(0))
		say("  ->  Result  (cost=0.00..0.01 rows=1 width=%d)%s", s.width(t), took(1))
	case t.is("update", "delete"):
		p.next()
		p.has("from")
		t := s.find(p.name())
		for p.peek().kind != end && !p.peek().is("where") {
			p.next()
		}
		where, src := filter()
		say("%s on %s  (cost=0.00..%.2f rows=0 width=0)%s", map[bool]string{true: "Update", false: "Delete"}[p.toks[from].is("update")], t.Name, 10+0.0125*float64(len(t.Rows)), took(0))
		scan(t, "  ->  ", where, src)
	default:
		p.fail()
	}
	if analyse {
		say("Planning Time: 0.0%d ms", 31+len(p.src)%40)
		say("Execution Time: 0.0%d ms", 24+len(p.src)%50)
	}
	return r
}

// explained is MySQL's EXPLAIN.
func (s *Session) explained(p *parser) Result {
	p.next()
	_ = p.has("extended") || p.has("analyze")
	if p.has("format") {
		p.sym("=")
		p.next()
	}
	from := p.i
	line := []string{"1", "SIMPLE", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "No tables used"}
	table := func(kind string, t *Table, where bool) {
		line = []string{"1", kind, t.Name, "NULL", "ALL", "NULL", "NULL", "NULL", "NULL", fmt.Sprint(max(1, len(t.Rows))), "100.00", "NULL"}
		if where {
			line[10], line[11] = "10.00", "Using where"
		}
	}
	if t := p.peek(); t.is("select", "with", "values", "table") || t.op("(") {
		q := p.query()
		p.done()
		if t := s.simple(q); t != nil {
			table("SIMPLE", t, q.where != nil)
		} else {
			s.run(q, nil)
		}
	} else {
		p.next()
		_ = p.has("into") || p.has("from")
		t := s.find(p.name())
		for p.peek().kind != end && !p.peek().is("where") {
			p.next()
		}
		table(strings.ToUpper(p.toks[from].s), t, p.peek().is("where"))
		if p.toks[from].is("insert", "replace") {
			line[9], line[10] = "NULL", "NULL"
		}
	}
	r := listing("id:i|select_type|table|partitions|type|possible_keys|key|key_len|ref|rows:i|filtered:f|Extra", line)
	return Result{Cols: r.Cols, Rows: r.Rows}
}

// upkeep is MySQL's ANALYZE, CHECK, OPTIMIZE and REPAIR TABLE.
func (s *Session) upkeep(p *parser) Result {
	op := strings.ToLower(p.next().s)
	_ = p.has("no_write_to_binlog") || p.has("local")
	if !p.has("table") && !p.has("tables") {
		p.fail()
	}
	r := listing("Table|Op|Msg_type|Msg_text")
	if op == "checksum" {
		r = listing("Table|Checksum:i")
	}
	for {
		schema, name := p.name()
		d := s.target(schema, 0)
		full := d.Name + "." + name
		say := func(kind, msg string) {
			r.Rows = append(r.Rows, []Value{text(full), text(op), text(kind), text(msg)})
		}
		switch t := d.table(name); {
		case op == "checksum":
			sum := Value{}
			if t != nil {
				h := crc32.NewIEEE()
				for _, r := range t.Rows {
					_, _ = h.Write([]byte(s.key(r)))
				}
				sum = Value{fmt.Sprint(h.Sum32()), Int}
			}
			r.Rows = append(r.Rows, []Value{text(full), sum})
		case t == nil:
			say("Error", "Table '"+full+"' doesn't exist")
			say("status", "Operation failed")
		case t.View != "" && op != "check":
			say("Error", "'"+full+"' is not BASE TABLE")
			say("status", "Operation failed")
		case op == "repair":
			say("note", "The storage engine for the table doesn't support repair")
		default:
			if op == "optimize" {
				say("note", "Table does not support optimize, doing recreate + analyze instead")
			}
			say("status", "OK")
		}
		if !p.sym(",") {
			_ = p.has("quick") || p.has("extended")
			return Result{Cols: r.Cols, Rows: r.Rows}
		}
	}
}
