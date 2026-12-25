package sqldb

import (
	"strconv"
	"strings"
)

// PostgreSQL's sequences. One that CREATE SEQUENCE made is a table with a Step; that of a serial column is the number
// its table counts with.

// sequence is what the catalogue says of one.
type sequence struct {
	oid, table, column int // the last is a number from 1; both are 0 for one that belongs to no column
	name, typ          string
	next, step         int64
	of                 *Table
}

func (s *Session) sequences(tabs []*Table) (out []sequence) {
	for i, x := range tabs {
		for j, d := range x.Decl {
			if d.Auto {
				out = append(out, sequence{firstSeq + i*10 + j, firstTable + i, j + 1, x.Name + "_" + x.Cols[j].Name + "_seq", d.Type, max(1, x.Next), 1, x})
			}
		}
	}
	n := 0
	if d := s.Store.db(s.DB); d != nil {
		for _, x := range d.Tables {
			if x.Step != 0 {
				out = append(out, sequence{oid: firstOwn + n, name: x.Name, typ: "bigint", next: x.Next, step: x.Step, of: x})
				n++
			}
		}
	}
	return out
}

// sequence finds one by its name or its number.
func (s *Session) sequence(name string) *sequence {
	if n, err := strconv.Atoi(name); err == nil {
		name, _ = s.relation(n)
	}
	name = strings.ReplaceAll(strings.TrimPrefix(name, "public."), `"`, "")
	for _, q := range s.sequences(s.tables(s.DB)) {
		if q.name == name {
			return &q
		}
	}
	return nil
}

// put leaves a sequence at v. used says whether that number is taken already.
func (q *sequence) put(v int64, used bool) {
	next := v
	if used {
		next += q.step
	}
	if q.of.Next = next; q.of.Step != 0 {
		q.of.Rows = [][]Value{sequenceRow(v, used)}
	}
}

func sequenceRow(v int64, used bool) []Value {
	return []Value{integer(v), integer(map[bool]int{true: 32}[used]), {map[bool]string{true: "t", false: "f"}[used], Bool}}
}

var sequenceCols = []Column{{"last_value", Big}, {"log_cnt", Big}, {"is_called", Bool}}

// sequenceTable is the sequence of a column as SELECT sees it.
func (s *Session) sequenceTable(name string) *Table {
	q := s.sequence(name)
	if q == nil || q.of.Step != 0 {
		return nil
	}
	return &Table{Name: name, brief: true, Cols: sequenceCols, Rows: [][]Value{sequenceRow(max(1, q.next-1), q.of.Next > 1)}}
}

// count is nextval and its like. at is where the name is in the request.
func (s *Session) count(name string, a []Value, at int) Value {
	if name == "lastval" {
		if s.lastSeq == "" {
			s.fail(fault(0, "55000", "lastval is not yet defined in this session", ""))
		}
		return integer(s.seqs[s.lastSeq])
	}
	if a0(a).T == Null {
		return Value{}
	}
	q := s.sequence(a[0].S)
	if q == nil {
		if _, ok := s.oid(a[0].S); ok {
			s.fail(fault(0, "42809", `"`+a[0].S+`" is not a sequence`, ""))
		}
		s.fail(fault(0, "42P01", `relation "`+a[0].S+`" does not exist`, "").here(at))
	}
	if s.dry {
		return integer(0)
	}
	if !s.may(q.of, 'w') {
		s.fail(fault(0, "42501", "permission denied for sequence "+q.name, ""))
	}
	if s.seqs == nil {
		s.seqs = map[string]int64{}
	}
	key := s.DB + "\x00" + q.name
	switch name {
	case "currval":
		v, ok := s.seqs[key]
		if !ok {
			s.fail(fault(0, "55000", `currval of sequence "`+q.name+`" is not yet defined in this session`, ""))
		}
		return integer(v)
	case "setval":
		if len(a) < 2 || a[1].T == Null {
			return Value{}
		}
		v, used := int64(a[1].num()), len(a) < 3 || a[2].truth()
		if v < 1 && q.step > 0 {
			s.fail(fault(0, "22003", "setval: value "+a[1].S+` is out of bounds for sequence "`+q.name+`" (1..9223372036854775807)`, ""))
		}
		if q.put(v, used); used && len(s.seqs) < 256 {
			s.seqs[key] = v
		}
		s.Store.q.Add(0)
		return integer(v)
	}
	q.put(q.next, true)
	s.Store.q.Add(0)
	if len(s.seqs) < 256 {
		s.seqs[key], s.lastSeq = q.next, key
	}
	return integer(q.next)
}

// createSequence is CREATE SEQUENCE, from after the word.
func (s *Session) createSequence(p *parser, quiet bool) Result {
	r := Result{Tag: "CREATE SEQUENCE"}
	schema, name, at := p.nameAt()
	d := s.target(schema, at)
	if s.taken(name) {
		if !quiet {
			s.fail(s.errTableExists(name))
		}
		s.notices = append(s.notices, `relation "`+name+`" already exists, skipping`)
		return r
	}
	s.mayCreate(schema, 0)
	t := &Table{Name: strings.Clone(name), Cols: sequenceCols, Next: 1, more: more{Step: 1}}
	s.sequenceOptions(p, t)
	t.Rows = [][]Value{sequenceRow(t.Next, false)}
	s.newTable(d, t)
	return r
}

// sequenceOptions reads START, INCREMENT and RESTART. The bounds are not kept.
func (s *Session) sequenceOptions(p *parser, t *Table) {
	number := func() int64 {
		v := s.eval(p.postfix(), nil)
		return int64(max(-1e18, min(v.num(), 1e18)))
	}
	for p.peek().kind != end {
		switch {
		case p.has("increment"):
			p.has("by")
			if t.Step = number(); t.Step == 0 {
				s.fail(fault(0, "22023", "INCREMENT must not be zero", ""))
			}
		case p.has("start"), p.has("restart"):
			p.has("with")
			if t.Next = 1; !p.peek().is("increment", "no", "minvalue", "maxvalue", "cache", "cycle", "owned", "as") && p.peek().kind != end {
				t.Next = number()
			}
			t.Rows = [][]Value{sequenceRow(t.Next, false)}
		case p.has("no"): // MINVALUE, MAXVALUE or CYCLE, without a number
			p.next()
		case p.has("minvalue"), p.has("maxvalue"), p.has("cache"):
			number()
		case p.peek().op("("):
			p.fail()
		default: // CYCLE, AS bigint, OWNED BY t.a
			p.next()
		}
	}
}

// alterSequence is ALTER SEQUENCE, from after the word.
func (s *Session) alterSequence(p *parser) Result {
	r := Result{Tag: "ALTER SEQUENCE"}
	quiet := p.has("if", "exists")
	_, name, at := p.nameAt()
	q := s.sequence(name)
	if q == nil {
		if quiet {
			s.notices = append(s.notices, `relation "`+name+`" does not exist, skipping`)
			return r
		}
		s.fail(s.errNoTable(s.DB, name).here(at))
	}
	switch s.owned(q.of); {
	case p.has("owner"):
		s.newOwner(p, q.of)
	case p.has("rename", "to"):
		if n := p.ident(); q.of.Step != 0 {
			q.of.Name = strings.Clone(n[:min(len(n), 63)])
		}
	case q.of.Step != 0:
		s.sequenceOptions(p, q.of)
	default: // that of a column counts by one
		t := &Table{Next: q.of.Next}
		s.sequenceOptions(p, t)
		q.of.Next = t.Next
	}
	s.Store.q.Add(0)
	return r
}

// dropSequence takes one away, and the defaults that need it if that is asked for.
func (s *Session) dropSequence(d *DB, name string, quiet, cascade bool) {
	q := s.sequence(name)
	switch {
	case q == nil && quiet:
		s.notices = append(s.notices, `sequence "`+name+`" does not exist, skipping`)
		return
	case q == nil:
		s.fail(fault(0, "42P01", `sequence "`+name+`" does not exist`, ""))
	}
	s.owned(q.of)
	type use struct {
		t   *Table
		col int
	}
	var uses []use
	var says []string
	for _, t := range d.Tables {
		for i, c := range t.Decl {
			if strings.HasPrefix(c.Default, "nextval('"+q.name+"'") {
				uses, says = append(uses, use{t, i}), append(says, "default value for column "+t.Cols[i].Name+" of table "+t.Name)
			}
		}
	}
	if len(uses) > 0 && !cascade {
		s.fail(fault(0, "2BP01", "cannot drop sequence "+q.name+" because other objects depend on it", strings.Join(says, " depends on sequence "+q.name+"\n")+" depends on sequence "+q.name).hint("Use DROP ... CASCADE to drop the dependent objects too."))
	}
	for i, u := range uses {
		s.notices = append(s.notices, "drop cascades to "+says[i])
		s.own(u.t)
		u.t.Decl[u.col].Default, u.t.Decl[u.col].Auto = "", false
	}
	if q.of.Step != 0 {
		s.Store.dropTable(d, q.of)
	}
}
