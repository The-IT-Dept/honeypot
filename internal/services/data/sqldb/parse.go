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
	column struct{ table, name string }
	vari   struct{ name string }
	arg    struct{ n int }
	call   struct {
		name string
		args []expr
		star bool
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
		to string
	}
	when struct {
		of         expr
		cond, then []expr
		other      expr
	}
	sub struct {
		q      *query
		exists bool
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
	on                   expr
	left                 bool
}

type order struct {
	x    expr
	desc bool
}

type query struct {
	items         []item
	from          []source
	where, having expr
	group         []expr
	order         []order
	limit, offset expr
	distinct      bool
	values        [][]expr
	union         *query
	outfile       expr
	dump          bool
}

var errSyntax = errors.New("syntax error")

// parser reads the tokens of one statement. It panics with errSyntax, which catch turns into an error.
type parser struct {
	src   string // the statement; its first token is at its start
	toks  []token
	i     int
	depth int
	marks int // how many ? so far
	pg    bool
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) after(n int) token {
	return p.toks[min(p.i+n, len(p.toks)-1)]
}

func (p *parser) next() token {
	t := p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}

func (p *parser) fail() { panic(errSyntax) }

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
		p.fail()
	}
	return t.s
}

// name reads a table's name, with its schema or database if it has one.
func (p *parser) name() (schema, table string) {
	table = p.ident()
	for p.sym(".") {
		schema, table = table, p.ident()
	}
	return schema, table
}

var reserved = strings.Fields(`from where group order limit offset having union into on join left right inner cross full natural using as and or not like is in
	between then when else end asc desc for format window fetch lock except intersect settings returning procedure set values outer rlike regexp ilike similar collate`)

func (p *parser) alias() string {
	if p.has("as") {
		if t := p.peek(); t.kind == str {
			return p.next().s
		}
		return p.ident()
	}
	t := p.peek()
	if t.kind == quoted || t.kind == str || t.kind == word && !t.is(reserved...) {
		return p.next().s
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

func (p *parser) query() *query {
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
	if p.has("union") {
		_ = p.has("all") || p.has("distinct")
		q.union = p.query()
		return q
	}
	if p.has("order", "by") {
		for {
			o := order{x: p.expr()}
			o.desc = p.has("desc")
			p.has("asc")
			if p.has("nulls") {
				p.next()
			}
			q.order = append(q.order, o)
			if !p.sym(",") {
				break
			}
		}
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
	p.into(q)
	if p.has("for") {
		p.next()
	}
	return q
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
	for {
		var it item
		switch {
		case p.sym("*"):
			it.star = true
		case p.after(1).op(".") && p.after(2).op("*"):
			it.star, it.table = true, p.ident()
			p.next()
			p.next()
		case p.peek().is(reserved...) && !p.peek().is("not") || p.peek().kind == end:
			p.fail()
		default:
			from := p.peek().at
			it.x = p.expr()
			it.name = p.src[from-p.toks[0].at : p.toks[p.i-1].stop-p.toks[0].at]
			if a := p.alias(); a != "" {
				it.name = a
			} else {
				it.name = p.label(it.x, it.name)
			}
		}
		q.items = append(q.items, it)
		if !p.sym(",") {
			break
		}
	}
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
				p.want("(")
				c := p.ident()
				p.want(")")
				prev := q.from[len(q.from)-1]
				s.on = binary{"=", column{prev.name(), c}, column{s.name(), c}}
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
}

func (s source) name() string {
	if s.alias != "" {
		return s.alias
	}
	return s.table
}

func (p *parser) source() (s source) {
	if p.peek().op("(") {
		p.next()
		s.sub = p.query()
		p.want(")")
		s.alias = p.alias()
		return s
	}
	p.has("only")
	s.schema, s.table = p.name()
	if p.peek().op("(") {
		c := p.args(s.table)
		s.fn = &c
	}
	s.alias = p.alias()
	if s.alias != "" && p.sym("(") { // column names
		for !p.sym(")") {
			if p.next().kind == end {
				p.fail()
			}
		}
	}
	return s
}

// label is the column's name when the query gives none: the source text, or PostgreSQL's idea of a name.
func (p *parser) label(x expr, src string) string {
	switch x := x.(type) {
	case column:
		return x.name
	case call:
		if p.pg {
			return x.name
		}
	case cast:
		if p.pg {
			if l := p.label(x.x, ""); l != "?column?" {
				return l
			}
			return x.to
		}
	case when:
		if p.pg {
			return "case"
		}
	}
	if p.pg {
		return "?column?"
	}
	return src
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
			if p.peek().is("select") {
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
		x := p.expr()
		p.want(")")
		return binary{"any", l, x}
	}
	return binary{o, l, p.sum()}
}

func (p *parser) sum() expr {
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
			x = cast{x, p.typeName()}
		case p.sym("["):
			i := p.expr()
			p.want("]")
			x = binary{"[]", x, i}
		default:
			return x
		}
	}
}

func (p *parser) typeName() string {
	_, t := p.name()
	for p.peek().is("varying", "precision", "unsigned", "signed", "integer") {
		p.next()
	}
	if p.sym("(") {
		for !p.sym(")") {
			if p.next().kind == end {
				p.fail()
			}
		}
	}
	for p.peek().op("[") && p.after(1).op("]") {
		p.next()
		p.next()
	}
	return strings.ToLower(t)
}

func (p *parser) args(name string) call {
	c := call{name: strings.ToLower(name)}
	p.want("(")
	if p.sym("*") {
		c.star = true
		p.want(")")
		return c
	}
	p.has("distinct")
	if !p.peek().op(")") {
		c.args = p.exprs()
	}
	for !p.sym(")") { // SEPARATOR ',' and ORDER BY inside an aggregate, FROM and FOR in substring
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
		return vari{t.s}
	case param:
		n, _ := strconv.Atoi(t.s)
		return arg{n}
	case op:
		switch t.s {
		case "(":
			defer p.enter()()
			if p.peek().is("select", "values") {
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
		case "?":
			p.marks++
			return arg{p.marks}
		}
	case quoted:
		return p.column(t.s)
	case word:
		if p.peek().op("(") {
			switch strings.ToLower(t.s) {
			case "cast", "convert":
				p.next()
				x := p.expr()
				if !p.has("as") && !p.sym(",") && !p.has("using") {
					p.fail()
				}
				c := cast{x, p.typeName()}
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
				return sub{q: q}
			}
			return p.args(t.s)
		}
		switch strings.ToLower(t.s) {
		case "null", "default":
			return lit{}
		case "true":
			return unary{"true", lit{Value{"1", Int}}}
		case "false":
			return unary{"true", lit{Value{"0", Int}}}
		case "current_user", "current_timestamp", "current_date", "session_user", "current_database", "current_schema", "user", "localtime", "current_role", "current_catalog":
			return call{name: strings.ToLower(t.s)}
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
		case "binary", "_utf8", "_utf8mb4", "_latin1", "interval", "date", "timestamp":
			if k := p.peek().kind; k == str || k == quoted || k == word && t.is("binary") || k == variable {
				x := p.primary()
				if t.is("interval") && p.peek().kind == word && !p.peek().is(reserved...) {
					p.next()
				}
				return x
			}
		}
		if t.is(reserved...) {
			p.fail()
		}
		return p.column(t.s)
	}
	p.fail()
	return nil
}

func (p *parser) column(first string) expr {
	c := column{name: first}
	for p.peek().op(".") {
		p.next()
		c.table, c.name = c.name, p.ident()
		if p.peek().op("(") {
			return p.args(c.name)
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
