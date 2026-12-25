package sqldb

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// copying is how COPY writes rows as text.
type copying struct {
	csv    bool
	header bool
	sep    byte
	null   string
	quote  byte
	force  bool // quote everything
}

// copyOptions reads WITH (FORMAT csv, …) or the older WITH CSV HEADER ….
func (s *Session) copyOptions(p *parser) copying {
	c := copying{sep: '\t', null: `\N`, quote: '"'}
	var sep, null *string
	p.has("with")
	list := p.sym("(")
	val := func() string {
		if p.peek().kind == str || p.peek().kind == word || p.peek().kind == num {
			return p.next().s
		}
		return ""
	}
	binary := false
	for p.peek().kind != end && !p.sym(")") {
		switch w := p.next(); {
		case w.is("format"):
			f := val()
			c.csv = strings.EqualFold(f, "csv")
			if binary = strings.EqualFold(f, "binary"); !c.csv && !binary && !strings.EqualFold(f, "text") {
				s.fail(fault(0, "22023", `COPY format "`+f+`" not recognized`, "").here(w.at))
			}
		case w.is("csv"):
			c.csv = true
		case w.is("binary"):
			binary = true
		case w.is("header"):
			c.header = true
			if list && p.peek().is("false", "off", "0") {
				c.header = false
			}
			if list && !p.peek().op(",", ")") {
				p.next()
			}
		case w.is("delimiter", "delimiters"):
			p.has("as")
			v := val()
			sep = &v
		case w.is("null"):
			p.has("as")
			v := val()
			null = &v
		case w.is("quote"):
			p.has("as")
			if v := val(); v != "" {
				c.quote = v[0]
			}
		case w.is("force"), w.is("force_quote"):
			c.force = true
			for p.peek().kind != end && !p.peek().op(",", ")") {
				p.next()
			}
		case w.is("encoding", "escape", "freeze"):
			val()
		case w.op(","):
		default:
			s.fail(fault(0, "42601", `option "`+strings.ToLower(w.s)+`" not recognized`, "").here(w.at))
		}
	}
	if c.csv {
		c.sep, c.null = ',', ""
	}
	if binary { // seldom used; the rows are what counts
		c.csv = false
	}
	if sep != nil {
		if len(*sep) != 1 {
			s.fail(fault(0, "0A000", "COPY delimiter must be a single one-byte character", ""))
		}
		c.sep = (*sep)[0]
	}
	if null != nil {
		c.null = *null
	}
	return c
}

var copyOut = strings.NewReplacer("\\", `\\`, "\b", `\b`, "\f", `\f`, "\n", `\n`, "\r", `\r`, "\t", `\t`, "\v", `\v`)

// text is what COPY gives.
func (s *Session) text(c copying, cols []Column, rows [][]Value) string {
	for _, r := range rows {
		for _, v := range r {
			s.touch(len(v.S))
			s.spend(len(v.S) + 1)
		}
	}
	return c.write(cols, rows)
}

func (c copying) write(cols []Column, rows [][]Value) string {
	var b strings.Builder
	cell := func(v string, always bool) {
		if !c.csv {
			v = copyOut.Replace(v)
			if c.sep != '\t' {
				v = strings.ReplaceAll(v, string(c.sep), `\`+string(c.sep))
			}
			b.WriteString(v)
			return
		}
		if q := string(c.quote); always || v == c.null || strings.ContainsAny(v, q+string(c.sep)+"\r\n") || v == `\.` {
			v = q + strings.ReplaceAll(v, q, q+q) + q
		}
		b.WriteString(v)
	}
	if c.header {
		for i, k := range cols {
			if i > 0 {
				b.WriteByte(c.sep)
			}
			cell(k.Name, false)
		}
		b.WriteByte('\n')
	}
	for _, r := range rows {
		for i, v := range r {
			if i > 0 {
				b.WriteByte(c.sep)
			}
			if v.T == Null {
				b.WriteString(c.null)
			} else {
				cell(v.Text(), c.force)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// field is one value read from text. null is set for the word that stands for NULL.
type field struct {
	s    string
	null bool
}

// read takes text apart into rows. bad is what is wrong with it, and line where.
func (c copying) read(v string, limit int) (rows [][]field, bad string, line int) {
	skip := c.header
	for v != "" && len(rows) < limit {
		var row []field
		var eof bool
		line++
		if c.csv {
			row, v, bad = c.csvLine(v)
			if bad != "" {
				return rows, bad, line
			}
			eof = len(row) == 1 && row[0].s == `\.`
		} else {
			l, rest, _ := strings.Cut(v, "\n")
			v = rest
			l = strings.TrimSuffix(l, "\r")
			if eof = l == `\.`; !eof {
				row = c.textLine(l)
			}
		}
		if eof {
			break
		}
		if skip {
			skip = false
			continue
		}
		rows = append(rows, row)
	}
	return rows, "", line
}

func (c copying) csvLine(v string) (row []field, rest, bad string) {
	var b strings.Builder
	quoted, in := false, false
	done := func() {
		row = append(row, field{b.String(), !quoted && b.String() == c.null})
		b.Reset()
		quoted = false
	}
	for i := 0; i < len(v); i++ {
		switch x := v[i]; {
		case in && x == c.quote && i+1 < len(v) && v[i+1] == c.quote:
			b.WriteByte(x)
			i++
		case in && x == c.quote:
			in = false
		case in:
			b.WriteByte(x)
		case x == c.quote:
			in, quoted = true, true
		case x == c.sep:
			done()
		case x == '\n':
			done()
			return row, v[i+1:], ""
		case x == '\r' && i+1 < len(v) && v[i+1] == '\n':
		default:
			b.WriteByte(x)
		}
	}
	if in {
		return nil, "", "unterminated CSV quoted field"
	}
	done()
	return row, "", ""
}

func (c copying) textLine(l string) (row []field) {
	for start, i := 0, 0; ; i++ {
		if i < len(l) && l[i] == '\\' {
			i++
			continue
		}
		if i >= len(l) || l[i] == c.sep {
			raw := l[start:min(i, len(l))]
			row = append(row, field{unescape(raw), raw == c.null})
			if start = i + 1; i >= len(l) {
				return row
			}
		}
	}
}

// unescape reads COPY's backslashes.
func unescape(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i+1 == len(v) {
			b.WriteByte(v[i])
			continue
		}
		i++
		switch e := v[i]; {
		case strings.IndexByte("bfnrtv", e) >= 0:
			b.WriteByte("\b\f\n\r\t\v"[strings.IndexByte("bfnrtv", e)])
		case e >= '0' && e <= '7':
			j := i
			for j < len(v) && j < i+3 && v[j] >= '0' && v[j] <= '7' {
				j++
			}
			n, _ := strconv.ParseUint(v[i:j], 8, 16)
			b.WriteByte(byte(n))
			i = j - 1
		case e == 'x' && i+1 < len(v) && strings.IndexByte("0123456789abcdefABCDEF", v[i+1]) >= 0:
			j := i + 1
			for j < len(v) && j < i+3 && strings.IndexByte("0123456789abcdefABCDEF", v[j]) >= 0 {
				j++
			}
			n, _ := strconv.ParseUint(v[i+1:j], 16, 8)
			b.WriteByte(byte(n))
			i = j - 1
		default:
			b.WriteByte(e)
		}
	}
	return b.String()
}

func (s *Session) copy(p *parser) Result {
	p.next()
	var t *Table
	var cols []Column
	var data [][]Value
	var at []int
	if p.peek().op("(") {
		p.next()
		cols, data = s.run(p.query(), nil)
		p.want(")")
	} else {
		t = s.findAt(p.nameAt())
		cols, data = t.Cols, t.Rows
		if p.peek().op("(") {
			at = s.columnList(p, t)
			cols, data = s.pick(t, at)
		} else {
			for i := range t.Cols {
				at = append(at, i)
			}
		}
	}
	from := p.has("from")
	if !from && !p.has("to") || from && t == nil {
		p.fail()
	}
	if t != nil {
		s.must(t, map[bool]byte{true: 'a', false: 'r'}[from])
	}
	program := p.has("program")
	stdio := !program && (p.has("stdin") || p.has("stdout"))
	target := token{}
	if !stdio {
		if target = p.next(); target.kind != str {
			p.refuse()
		}
	}
	c := s.copyOptions(p)
	var where expr
	if from && p.has("where") {
		where = p.expr()
	}
	p.done()
	take := func(text string) int { return s.take(t, at, c, text, where) }
	what, role := "COPY to a file", "pg_write_server_files"
	switch {
	case program:
		what, role = "COPY to or from an external program", "pg_execute_server_program"
	case from:
		what, role = "COPY from a file", "pg_read_server_files"
	}
	if !stdio && !s.super() && !slices.Contains(s.roles(s.who()), role) {
		s.fail(fault(0, "42501", "permission denied to "+what, "Only roles with privileges of the \""+role+"\" role may "+what+".").hint("Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone."))
	}
	switch {
	case program:
		in := ""
		if !from {
			in = s.text(c, cols, data)
		}
		s.Sess.Tag("rce")
		out, st := s.command("postgres", "COPY PROGRAM", target.s, in)
		if st != 0 {
			detail := fmt.Sprintf("child process exited with exit code %d", st)
			if st == 127 {
				detail = "command not found"
			}
			s.fail(fault(0, "38000", `program "`+target.s+`" failed`, detail))
		}
		if from {
			return Result{Tag: fmt.Sprintf("COPY %d", take(out))}
		}
		return Result{Tag: fmt.Sprintf("COPY %d", len(data))}
	case stdio && from:
		return Result{Copy: &Copy{In: true, Take: func(ctx context.Context, text string) (n int, e *Error) {
			s.alone(ctx, func(ctx context.Context) {
				defer func() {
					if e = caught(recover()); e != nil {
						s.failed = s.failed || s.tx != nil
					}
				}()
				s.ctx = ctx
				n = take(text)
			})
			return n, e
		}}, Cols: cols}
	case stdio:
		return Result{Copy: &Copy{Text: s.text(c, cols, data)}, Cols: cols, Tag: fmt.Sprintf("COPY %d", len(data))}
	case from:
		b, ok := s.readFile(target.s)
		if !ok {
			s.fail(fault(0, "58P01", `could not open file "`+target.s+`" for reading: No such file or directory`, "").hint("COPY FROM instructs the PostgreSQL server process to read a file. You may want a client-side facility such as psql's \\copy."))
		}
		return Result{Tag: fmt.Sprintf("COPY %d", take(b))}
	}
	if !strings.HasPrefix(target.s, "/") {
		s.fail(fault(0, "42602", "relative path not allowed for COPY to file", ""))
	}
	if s.writeFile(target.s, []byte(s.text(c, cols, data)), "COPY TO") != nil {
		s.fail(fault(0, "58P01", `could not open file "`+target.s+`" for writing: No such file or directory`, "").hint("COPY TO instructs the PostgreSQL server process to write a file. You may want a client-side facility such as psql's \\copy."))
	}
	return Result{Tag: fmt.Sprintf("COPY %d", len(data))}
}

// pick takes some of a table's columns.
func (s *Session) pick(t *Table, at []int) (cols []Column, rows [][]Value) {
	for _, i := range at {
		cols = append(cols, t.Cols[i])
	}
	for _, r := range t.Rows {
		s.step()
		row := make([]Value, len(at))
		for k, i := range at {
			row[k] = r[i]
		}
		rows = append(rows, row)
	}
	return cols, rows
}

// take stores the rows that a COPY read. One whose only column is text keeps a tab, though the real server would complain
// of it: that is nearly always the output of a command somebody wants to see.
func (s *Session) take(t *Table, at []int, c copying, src string, where expr) int {
	const limit = 200_000
	if len(at) == 1 && !c.csv && c.sep == '\t' && strings.Contains(src, "\t") {
		c.sep = 0
	}
	wire.Keep(s.Deps, s.Sess, src, "COPY "+t.Name)
	rows, bad, line := c.read(src, limit)
	fail := func(msg string, line int, raw string) {
		e := fault(0, "22P04", msg, "")
		e.Where = fmt.Sprintf("COPY %s, line %d", t.Name, line)
		if raw != "" {
			e.Where += `: "` + wire.OneLine(raw, 100) + `"`
		}
		s.fail(e)
	}
	if bad != "" {
		fail(bad, line, "")
	}
	var full [][]Value
	next := t.Next
	keep := s.keeper(t, t.Rows)
	for i, f := range rows {
		n := i + 1
		if c.header {
			n++
		}
		row, given := make([]Value, len(t.Cols)), make([]bool, len(t.Cols))
		for k, x := range f {
			if k >= len(at) {
				fail("extra data after last expected column", n, rawLine(f, c))
			}
			if given[at[k]] = true; !x.null {
				row[at[k]] = text(strings.Clone(x.s))
			}
		}
		if len(f) < len(at) {
			fail(`missing data for column "`+t.Cols[at[len(f)]].Name+`"`, n, rawLine(f, c))
		}
		for k := range row {
			row[k] = s.settle(t, k, row[k], given[k], n, &next, row)
		}
		if where != nil && !s.eval(where, &scope{names: []string{t.Name}, cols: [][]Column{t.Cols}, rows: [][]Value{row}}).truth() {
			continue
		}
		if i, _ := keep.clash(row, -1); i >= 0 {
			e := s.errDuplicate(t, keep.idx[i], row)
			e.Where = fmt.Sprintf("COPY %s, line %d", t.Name, n)
			s.fail(e)
		}
		keep.put(row, 0)
		full = append(full, row)
	}
	if !s.Store.insert(t, full) {
		s.full(t)
	}
	t.Next = next
	wire.Ransom(s.Sess, t.Name, src[:min(len(src), 8192)])
	return len(full)
}

func rawLine(f []field, c copying) string {
	var l []string
	for _, x := range f {
		l = append(l, x.s)
	}
	return strings.Join(l, string(c.sep))
}
