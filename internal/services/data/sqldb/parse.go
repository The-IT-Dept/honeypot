package sqldb

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// expr is a node of an expression.
type expr interface{}

type (
	lit    struct{ v Value }
	column struct {
		table, name string
		at          int // where it is in the request, for PostgreSQL's errors
	}
	vari   struct{ name string }
	assign struct { // MySQL's @x := 1
		name string
		x    expr
	}
	arg  struct{ n int }
	slot struct{ n int } // the value that a function returning a set has in this row
	call struct {
		name, as string // the second as it was written
		args     []expr
		order    []order
		star     bool
		distinct bool
		at       int
		over     *over
		filter   expr
	}
	unary struct {
		op string
		x  expr
	}
	binary struct {
		op   string
		l, r expr
	}
	in struct {
		x    expr
		list []expr
		sub  *query
		not  bool
	}
	between struct {
		x, lo, hi expr
		not       bool
	}
	cast struct {
		x  expr
		to typ
	}
	when struct {
		of         expr
		cond, then []expr
		other      expr
	}
	sub struct {
		q      *query
		exists bool
		array  bool // ARRAY(SELECT …), all of its rows
	}
)

type item struct {
	x     expr
	name  string
	star  bool
	table string // of table.*
}

type source struct {
	schema, table, alias string
	sub                  *query
	fn                   *call // a function in FROM
	cols                 []string
	on                   expr
	left                 bool
	at                   int
}

type order struct {
	x     expr
	desc  bool
	nulls int8 // -1 first, 1 last, 0 as the server likes it
}

type cte struct {
	name string
	cols []string
	q    *query
}

// part is what UNION and its like add to a query.
type part struct {
	op  string
	all bool
	q   *query
}

type query struct {
	with          []cte
	recursive     bool
	parts         []part
	items         []item
	from          []source
	where, having expr
	group         []expr
	order         []order
	limit, offset expr
	distinct      bool
	windows       map[string]over
	values        [][]expr
	outfile       expr
	dump          bool
}

var errSyntax = errors.New("syntax error")

// parser reads the tokens of one statement. It panics with errSyntax, which catch turns into an error.
type parser struct {
	src   string // the statement; its first token is at its start
	toks  []token
	i     int
	last  int // the token that next returned
	wrong int // the token that made it give up
	named int // where the last name is
	depth int
	marks int // how many ? so far
	d     Dialect
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) after(n int) token {
	return p.toks[min(p.i+n, len(p.toks)-1)]
}

func (p *parser) next() token {
	t := p.toks[p.i]
	p.last = p.i
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}

// fail gives up because of the token to come, and refuse because of the one just read.
func (p *parser) fail()   { p.wrong = p.i; panic(errSyntax) }
func (p *parser) refuse() { p.wrong = p.last; panic(errSyntax) }

// text is the source from one token up to another.
func (p *parser) text(from, to int) string {
	at := p.toks[0].at
	first := min(p.toks[from].at-at, len(p.src)) // the end may be past the blanks that were cut
	return p.src[first:max(first, min(p.toks[max(from, to-1)].stop-at, len(p.src)))]
}

func (t token) is(words ...string) bool {
	return t.kind == word && slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, t.s) })
}

func (t token) op(ops ...string) bool { return t.kind == op && slices.Contains(ops, t.s) }

// has reads a sequence of keywords if it is next.
func (p *parser) has(words ...string) bool {
	for i, w := range words {
		if !p.after(i).is(w) {
			return false
		}
	}
	for range words {
		p.next()
	}
	return true
}

func (p *parser) sym(s string) bool {
	if p.peek().op(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) want(s string) {
	if !p.sym(s) {
		p.fail()
	}
}

func (p *parser) done() {
	if p.peek().kind != end {
		p.fail()
	}
}

func (p *parser) enter() func() {
	if p.depth++; p.depth > 100 {
		p.fail()
	}
	return func() { p.depth-- }
}

// catch runs f and returns the syntax error it met.
func catch(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if r != errSyntax { //nolint:errorlint // it is a panic value
				panic(r)
			}
			err = errSyntax
		}
	}()
	f()
	return nil
}

// ident reads a name.
func (p *parser) ident() string {
	t := p.next()
	if t.kind != word && t.kind != quoted {
		p.refuse()
	}
	return p.fold(t)
}

// fold is a name as the server keeps it: PostgreSQL writes one without quotes in lower case.
func (p *parser) fold(t token) string {
	if p.d == Postgres && t.kind == word {
		return strings.ToLower(t.s)
	}
	return t.s
}

// name reads a table's name, with its schema or database if it has one.
func (p *parser) name() (schema, table string) {
	if p.peek().is("from", "where", "group", "order", "having", "union", "select", "on", "as", "and", "or", "not", "in", "then", "when", "else", "end", "into", "values", "set") {
		p.fail()
	}
	p.named = p.peek().at
	table = p.ident()
	for p.sym(".") {
		schema, table = table, p.ident()
	}
	return schema, table
}

// names reads a list of them in brackets.
func (p *parser) names() []string {
	p.want("(")
	var out []string
	for {
		out = append(out, strings.Clone(p.ident()))
		if !p.sym(",") {
			break
		}
	}
	p.want(")")
	return out
}

var reserved = strings.Fields(`from where group order limit offset having union into on join left right inner cross full natural using as and or not like is in
	between then when else end asc desc for format window fetch lock except intersect settings returning procedure set values outer rlike regexp ilike similar collate conflict`)

func (p *parser) alias() string {
	if p.has("as") {
		if t := p.peek(); t.kind == str && p.d != Postgres {
			return p.next().s
		}
		return p.ident()
	}
	t := p.peek()
	if t.kind == quoted || t.kind == str && p.d != Postgres || t.kind == word && !t.is(reserved...) {
		return p.fold(p.next())
	}
	return ""
}

func (p *parser) exprs() []expr {
	out := []expr{p.expr()}
	for p.sym(",") {
		out = append(out, p.expr())
	}
	return out
}

// query reads a whole query. When UNION joins several, or brackets hold one, what follows is about the result of all.
func (p *parser) query() *query {
	defer p.enter()()
	var with []cte
	recursive := false
	if p.has("with") {
		recursive = p.has("recursive")
		for {
			c := cte{name: strings.Clone(p.ident())}
			if p.peek().op("(") {
				c.cols = p.names()
			}
			if !p.has("as") {
				p.fail()
			}
			_ = p.has("materialized") || p.has("not", "materialized")
			p.want("(")
			c.q = p.query()
			p.want(")")
			with = append(with, c)
			if !p.sym(",") {
				break
			}
		}
	}
	brackets := p.peek().op("(")
	q := p.term()
	var parts []part
	for p.peek().is("union", "except", "intersect") {
		o := part{op: strings.ToLower(p.next().s)}
		if o.all = p.has("all"); !o.all {
			p.has("distinct")
		}
		o.q = p.term()
		parts = append(parts, o)
	}
	if len(parts) > 0 {
		q = &query{items: []item{{star: true}}, from: []source{{sub: &query{from: []source{{sub: q}}, parts: parts}}}}
		if l := parts[len(parts)-1].q; l.outfile != nil {
			q.outfile, q.dump = l.outfile, l.dump
		}
	} else if brackets && p.peek().is("order", "limit", "offset") {
		q = &query{items: []item{{star: true}}, from: []source{{sub: q}}}
	}
	p.tail(q)
	if len(with) > 0 {
		q.with, q.recursive = append(with, q.with...), recursive || q.recursive
	}
	return q
}

// term is one SELECT or VALUES, or a query in brackets.
func (p *parser) term() *query {
	defer p.enter()()
	q := &query{}
	if p.sym("(") {
		q = p.query()
		p.want(")")
	} else if p.has("values") {
		for {
			p.has("row")
			p.want("(")
			q.values = append(q.values, p.exprs())
			p.want(")")
			if !p.sym(",") {
				break
			}
		}
	} else {
		if !p.has("select") {
			p.fail()
		}
		p.body(q)
	}
	return q
}

func (p *parser) orders() (out []order) {
	for {
		o := order{x: p.expr()}
		o.desc = p.has("desc")
		p.has("asc")
		if p.has("nulls") {
			o.nulls = 1
			if p.next().is("first") {
				o.nulls = -1
			}
		}
		out = append(out, o)
		if !p.sym(",") {
			return out
		}
	}
}

// tail reads what may come after a query: its order, its limit and where it goes.
func (p *parser) tail(q *query) {
	if p.has("order", "by") {
		q.order = p.orders()
	}
	if p.has("limit") && !p.has("all") {
		q.limit = p.expr()
		if p.sym(",") {
			q.offset, q.limit = q.limit, p.expr()
		}
	}
	if p.has("offset") {
		q.offset = p.expr()
		_ = p.has("rows") || p.has("row")
	}
	if p.has("fetch") {
		_ = p.has("first") || p.has("next")
		if q.limit = (lit{Value{"1", Int}}); !p.peek().is("row", "rows") {
			q.limit = p.primary()
		}
		_ = p.has("rows") || p.has("row")
		p.has("only")
	}
	p.into(q)
	if p.has("for") {
		p.next()
	}
}

func (p *parser) into(q *query) {
	if p.peek().is("into") && p.after(1).is("outfile", "dumpfile") {
		p.next()
		q.dump = p.next().is("dumpfile")
		q.outfile = p.primary()
		for p.peek().is("fields", "columns", "lines", "terminated", "enclosed", "escaped", "optionally", "by", "starting", "character", "set", "charset") || p.peek().kind == str {
			p.next()
		}
	}
}

func (p *parser) body(q *query) {
	for p.peek().is("distinct", "all", "sql_no_cache", "sql_calc_found_rows", "high_priority", "distinctrow") {
		q.distinct = p.next().is("distinct") || q.distinct
	}
	q.items = p.items()
	p.into(q)
	if p.has("from") {
		q.from = append(q.from, p.source())
		for {
			if p.sym(",") {
				q.from = append(q.from, p.source())
				continue
			}
			p.has("natural")
			left := p.has("left") || p.has("full") || p.has("right")
			_ = p.has("outer") || p.has("inner") || p.has("cross")
			if !p.has("join") {
				break
			}
			s := p.source()
			s.left = left
			if p.has("on") {
				s.on = p.expr()
			} else if p.has("using") {
				prev := q.from[len(q.from)-1]
				for _, c := range p.names() {
					var on expr = binary{"=", column{table: prev.name(), name: c}, column{table: s.name(), name: c}}
					if s.on != nil {
						on = binary{"and", s.on, on}
					}
					s.on = on
				}
			}
			q.from = append(q.from, s)
		}
	}
	if p.has("where") {
		q.where = p.expr()
	}
	if p.has("group", "by") {
		q.group = p.exprs()
	}
	if p.has("having") {
		q.having = p.expr()
	}
	if p.has("window") {
		for q.windows = map[string]over{}; ; {
			n := strings.ToLower(p.ident())
			if !p.has("as") {
				p.fail()
			}
			if q.windows[n] = p.window(); !p.sym(",") {
				break
			}
		}
	}
}

// items reads what is selected, or returned.
func (p *parser) items() (out []item) {
	for {
		var it item
		switch {
		case p.sym("*"):
			it.star = true
		case p.after(1).op(".") && p.after(2).op("*"):
			it.star, it.table = true, p.ident()
			p.next()
			p.next()
		case p.peek().is(reserved...) && !p.peek().is("not") && (!p.peek().is("left", "right", "format") || !p.after(1).op("(")) || p.peek().kind == end:
			p.fail()
		default:
			from := p.i
			it.x = p.expr()
			it.name = p.text(from, p.i)
			if a := p.alias(); a != "" {
				it.name = a
			} else {
				it.name = p.label(it.x, it.name)
			}
		}
		out = append(out, it)
		if !p.sym(",") {
			return out
		}
	}
}

func (s source) name() string {
	if s.alias != "" {
		return s.alias
	}
	return s.table
}

func (p *parser) source() (s source) {
	p.has("lateral")
	if p.peek().op("(") {
		p.next()
		s.sub = p.query()
		p.want(")")
	} else {
		p.has("only")
		s.schema, s.table = p.name()
		s.at = p.named
		if p.peek().op("(") {
			c := p.args(s.table, s.at)
			s.fn = &c
		}
	}
	s.alias = p.alias()
	if s.alias != "" && p.peek().op("(") { // column names, with types when a function has none of its own
		p.next()
		for !p.sym(")") {
			s.cols = append(s.cols, strings.Clone(p.ident()))
			if !p.peek().op(",", ")") {
				p.typ()
			}
			p.sym(",")
		}
	}
	return s
}

// noName is what PostgreSQL calls a column that is no more than a sum.
const noName = "?column?"

// label is the column's name when the query gives none: the source text, or PostgreSQL's idea of a name.
func (p *parser) label(x expr, src string) string {
	switch x := x.(type) {
	case column:
		return x.name
	case call:
		if p.d == Postgres && x.as != noName {
			return x.name
		}
	case cast:
		if p.d == Postgres {
			if l := p.label(x.x, ""); l != noName {
				return l
			}
			return x.to.word
		}
	case when:
		if p.d == Postgres {
			return "case"
		}
	case sub:
		if p.d == Postgres && x.exists {
			return "exists"
		}
		if p.d == Postgres && len(x.q.items) == 1 && !x.q.items[0].star {
			return x.q.items[0].name
		}
	case binary:
		if p.d == Postgres && x.op == "[]" {
			return p.label(x.l, "")
		}
	}
	if p.d == Postgres {
		return noName
	}
	if b, ok := x.(binary); ok && p.d == ClickHouse {
		if l, ok := inWords(b, 0); ok {
			return l
		}
	}
	if l, ok := x.(lit); ok && p.d == MySQL && !strings.HasPrefix(src, "0x") && !strings.ContainsAny(src[:min(1, len(src))], "xXb") {
		switch l.v.T {
		case Null:
			return "NULL"
		case Text:
			first, _, _ := strings.Cut(src[strings.IndexAny(src, `'"`)+1:], src[max(0, strings.IndexAny(src, `'"`)):][:1])
			return first
		}
	}
	return src
}

// operators are the functions that ClickHouse makes of its operators, and names columns after.
var operators = map[string]string{"+": "plus", "-": "minus", "*": "multiply", "/": "divide", "%": "modulo", "=": "equals", "==": "equals", "!=": "notEquals", "<>": "notEquals", "<": "less", "<=": "lessOrEquals", ">": "greater", ">=": "greaterOrEquals", "||": "concat"}

// inWords writes a simple sum as the calls that ClickHouse makes of it.
func inWords(x expr, deep int) (string, bool) {
	switch x := x.(type) {
	case column:
		return x.name, x.table == ""
	case lit:
		return x.v.Text(), x.v.T == Int
	case binary:
		l, one := inWords(x.l, deep+1)
		r, two := inWords(x.r, deep+1)
		return operators[x.op] + "(" + l + ", " + r + ")", one && two && operators[x.op] != "" && deep < 20
	}
	return "", false
}

func (p *parser) expr() expr {
	defer p.enter()()
	l := p.and()
	for p.peek().is("or", "xor") {
		o := strings.ToLower(p.next().s)
		l = binary{o, l, p.and()}
	}
	return l
}

func (p *parser) and() expr {
	l := p.not()
	for p.peek().is("and") || p.peek().op("&&") {
		p.next()
		l = binary{"and", l, p.not()}
	}
	return l
}

func (p *parser) not() expr {
	if p.has("not") {
		defer p.enter()()
		return unary{"not", p.not()}
	}
	return p.compare()
}

func (p *parser) compare() expr {
	l := p.sum()
	for {
		not := false
		if p.peek().is("not") && p.after(1).is("like", "ilike", "in", "between", "regexp", "rlike") {
			p.next()
			not = true
		}
		t := p.peek()
		switch {
		case t.op("=", "==", "<>", "!=", "<", ">", "<=", ">=", "<=>", "~", "!~", "~*", "!~*"):
			p.next()
			l = p.right(t.s, l)
		case p.peek().is("operator") && p.after(1).op("("): // psql: OPERATOR(pg_catalog.~)
			p.next()
			p.next()
			o := ""
			for !p.sym(")") {
				t := p.next()
				if t.kind == end {
					p.fail()
				}
				if t.kind == op && t.s != "." {
					o = t.s
				}
			}
			l = p.right(o, l)
		case t.is("like", "ilike", "regexp", "rlike"):
			p.next()
			l = binary{strings.ToLower(t.s), l, p.sum()}
			if not {
				l = unary{"not", l}
			}
			if p.has("escape") {
				p.sum()
			}
		case t.is("in"):
			p.next()
			p.want("(")
			n := in{x: l, not: not}
			if p.peek().is("select", "with", "values") {
				n.sub = p.query()
			} else if !p.peek().op(")") {
				n.list = p.exprs()
			}
			p.want(")")
			l = n
		case t.is("between"):
			p.next()
			n := between{x: l, not: not, lo: p.sum()}
			if !p.has("and") {
				p.fail()
			}
			n.hi = p.sum()
			l = n
		case t.is("is"):
			p.next()
			not := p.has("not")
			var x expr = binary{"is", l, lit{}}
			switch {
			case p.has("null"):
			case p.has("true"):
				x = unary{"true", l}
			case p.has("false"):
				x = unary{"not", l}
			case p.has("distinct", "from"):
				x = unary{"not", binary{"<=>", l, p.sum()}}
			default:
				p.fail()
			}
			if not {
				x = unary{"not", x}
			}
			l = x
		case t.is("collate"):
			p.next()
			p.name()
		default:
			return l
		}
	}
}

// right reads what a comparison is with: a value, or ANY of an array.
func (p *parser) right(o string, l expr) expr {
	if p.peek().is("any", "all", "some") && p.after(1).op("(") {
		p.next()
		p.want("(")
		if p.peek().is("select", "with", "values") {
			n := in{x: l, sub: p.query()}
			p.want(")")
			return n
		}
		x := p.expr()
		p.want(")")
		return binary{"any", l, x}
	}
	return binary{o, l, p.sum()}
}

func (p *parser) sum() expr {
	l := p.added()
	for p.peek().op("<<", ">>") {
		o := p.next().s
		l = binary{o, l, p.added()}
	}
	return l
}

func (p *parser) added() expr {
	l := p.product()
	for p.peek().op("+", "-", "||", "&", "|", "->", "->>") {
		o := p.next().s
		l = binary{o, l, p.product()}
	}
	return l
}

func (p *parser) product() expr {
	l := p.postfix()
	for p.peek().op("*", "/", "%", "^") || p.peek().is("div", "mod") {
		o := strings.ToLower(p.next().s)
		l = binary{o, l, p.postfix()}
	}
	return l
}

func (p *parser) postfix() expr {
	x := p.primary()
	for {
		switch {
		case p.sym("::"):
			x = cast{x, p.typ()}
		case p.sym("["):
			i := p.expr()
			p.want("]")
			x = binary{"[]", x, i}
		default:
			return x
		}
	}
}

func (p *parser) args(name string, at int) call {
	c := call{name: strings.ToLower(name), as: name, at: at}
	p.want("(")
	if p.sym("*") {
		c.star = true
		p.want(")")
		return c
	}
	if c.name == "position" { // what comes first, and not a list to look in
		n := p.sum()
		if !p.has("in") {
			p.fail()
		}
		c.args = []expr{p.sum(), n}
		p.want(")")
		return c
	}
	c.distinct = p.has("distinct")
	if !p.peek().op(")") {
		c.args = p.exprs()
	}
	if p.has("order", "by") {
		c.order = p.orders()
	}
	for !p.sym(")") { // SEPARATOR ',' inside an aggregate, FROM and FOR in substring
		if p.next().kind == end {
			p.fail()
		}
		if p.after(-1).is("from", "for", "separator") {
			c.args = append(c.args, p.expr())
		}
	}
	return c
}

func (p *parser) primary() expr {
	t := p.next()
	switch t.kind {
	case str:
		s := t.s
		for p.peek().kind == str { // 'a' 'b'
			s += p.next().s
		}
		return lit{text(s)}
	case num:
		if strings.ContainsAny(t.s, ".eE") {
			return lit{Value{t.s, Float}}
		}
		return lit{Value{t.s, Int}}
	case variable:
		if p.d == Postgres && t.s == "@" {
			return call{name: "abs", as: noName, args: []expr{p.postfix()}, at: t.at}
		}
		if p.sym(":=") {
			return assign{t.s, p.expr()}
		}
		return vari{t.s}
	case param:
		n, _ := strconv.Atoi(t.s)
		return arg{n}
	case op:
		switch t.s {
		case "(":
			defer p.enter()()
			if p.peek().is("select", "values", "with") {
				q := p.query()
				p.want(")")
				return sub{q: q}
			}
			x := p.expr()
			for p.sym(",") { // a row: only the first matters here
				p.expr()
			}
			p.want(")")
			return x
		case "-", "+", "~", "!":
			defer p.enter()()
			return unary{t.s, p.postfix()}
		case "|/", "||/":
			defer p.enter()()
			return call{name: map[string]string{"|/": "sqrt", "||/": "cbrt"}[t.s], as: noName, args: []expr{p.postfix()}, at: t.at}
		case "?":
			p.marks++
			return arg{p.marks}
		}
	case quoted:
		return p.column(t)
	case word:
		if p.d == MySQL && t.is("interval") && !p.peek().op(".", ",", ")", "=") && p.peek().kind != end || t.is("interval") && p.peek().kind == str {
			defer p.enter()()
			return p.interval()
		}
		if p.peek().op("(") {
			switch strings.ToLower(t.s) {
			case "cast", "convert":
				p.next()
				x := p.expr()
				if !p.has("as") && !p.sym(",") && !p.has("using") {
					p.fail()
				}
				if p.d == MySQL && p.toks[p.last].is("using") { // to another character set
					p.ident()
					p.want(")")
					return x
				}
				c := cast{x, p.typ()}
				p.want(")")
				return c
			case "exists":
				p.next()
				q := p.query()
				p.want(")")
				return sub{q: q, exists: true}
			case "array":
				p.next()
				q := p.query()
				p.want(")")
				return sub{q: q, array: true}
			}
			return p.call(t.s, t.at)
		}
		if slices.Contains(bare[p.d], strings.ToLower(t.s)) {
			return call{name: strings.ToLower(t.s), at: t.at}
		}
		switch strings.ToLower(t.s) {
		case "schema", "database":
			if p.d == MySQL { // these are not names
				p.want("(")
			}
		case "null":
			return lit{}
		case "default":
			return lit{Value{S: isDefault}}
		case "true":
			return unary{"true", lit{Value{"1", Int}}}
		case "false":
			return unary{"true", lit{Value{"0", Int}}}
		case "case":
			return p.when()
		case "array":
			if p.sym("[") {
				c := call{name: "array"}
				if !p.peek().op("]") {
					c.args = p.exprs()
				}
				p.want("]")
				return c
			}
		case "binary", "_utf8", "_utf8mb4", "_latin1", "n", "date", "timestamp", "timestamptz":
			if k := p.peek().kind; k == str || k == quoted || k == word && t.is("binary") || k == variable {
				x := p.primary()
				if k == str && t.is("date", "timestamp", "timestamptz") && p.d != ClickHouse {
					w := strings.ToLower(t.s)
					return cast{x, typ{name: w, word: w, kind: Time, n: -1, dec: -1}}
				}
				return x
			}
		}
		if t.is(reserved...) || p.d == MySQL && !p.peek().op(".") && t.is("schema", "database", "databases", "table", "key", "keys", "index", "show", "drop", "create", "alter", "grant", "insert", "update", "delete") {
			p.refuse()
		}
		return p.column(t)
	}
	p.refuse()
	return nil
}

// isDefault is the text of the null that DEFAULT stands for among the values of an INSERT.
const isDefault = "\x00default"

// bare are the functions that each server lets one call without brackets. Any other word is a column.
var bare = map[Dialect][]string{
	MySQL:    strings.Fields("current_user current_timestamp current_date current_time localtime localtimestamp utc_date utc_time utc_timestamp"),
	Postgres: strings.Fields("current_user current_timestamp current_date current_time session_user user localtime localtimestamp current_role current_catalog current_schema"),
}

func (p *parser) column(first token) expr {
	c := column{name: p.fold(first), at: first.at}
	for p.peek().op(".") {
		p.next()
		c.table, c.name = c.name, p.ident()
		if p.peek().op("(") {
			return p.call(c.name, c.at)
		}
	}
	return c
}

func (p *parser) when() expr {
	defer p.enter()()
	var w when
	if !p.peek().is("when") {
		w.of = p.expr()
	}
	for p.has("when") {
		w.cond = append(w.cond, p.expr())
		if !p.has("then") {
			p.fail()
		}
		w.then = append(w.then, p.expr())
	}
	if p.has("else") {
		w.other = p.expr()
	}
	if !p.has("end") || len(w.cond) == 0 {
		p.fail()
	}
	return w
}
