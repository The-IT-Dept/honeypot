package mssql

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

// What one request may cost.
const (
	maxTokens = 100_000
	maxSteps  = 20_000 // statements, terms and rows
	maxReply  = 4 << 20
	maxDepth  = 24
	maxString = 1 << 20
	maxVars   = 256
)

type kind byte

const (
	word   kind = iota // also @variables and @@globals
	quoted             // [name] or "name"
	str
	num
	hexa
	punct
)

type token struct {
	kind kind
	text string // without its quotes
}

// is compares a keyword or a mark.
func (t token) is(s string) bool {
	return (t.kind == word || t.kind == punct) && strings.EqualFold(t.text, s)
}

func isWord(c byte) bool {
	return c == '_' || c == '@' || c == '#' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// lexer is a text in tokens.
type lexer struct {
	tokens   []token
	unclosed string // the string that it ends in,
	left     bool   // if it does
}

// lex splits T-SQL into tokens, dropping comments.
func lex(s string) *lexer {
	var out []token
	l := &lexer{}
	for i := 0; i < len(s) && len(out) < maxTokens; {
		c := s[i]
		from := i
		switch {
		case c <= ' ':
			i++
		case strings.HasPrefix(s[i:], "--"):
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(s)
			}
		case strings.HasPrefix(s[i:], "/*"):
			if n := strings.Index(s[i+2:], "*/"); n >= 0 {
				i += n + 4
			} else {
				i = len(s)
			}
		case c == '\'' || c == '"' || c == '[' || (c == 'N' || c == 'n') && i+1 < len(s) && s[i+1] == '\'':
			k, end := quoted, c
			switch {
			case c == '[':
				end = ']'
			case c != '"':
				k, end = str, '\''
			}
			if c == 'N' || c == 'n' {
				i++
			}
			var b strings.Builder
			for i++; i < len(s); i++ {
				if s[i] == end {
					if i+1 >= len(s) || s[i+1] != end {
						break
					}
					i++
				}
				b.WriteByte(s[i])
			}
			if i >= len(s) {
				l.unclosed, l.left = b.String(), true
			}
			i++
			out = append(out, token{k, b.String()})
		case c == '0' && i+1 < len(s) && s[i+1]|0x20 == 'x':
			for i += 2; i < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[i]) >= 0; i++ {
			}
			out = append(out, token{hexa, s[from+2 : i]})
		case c >= '0' && c <= '9':
			for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
				i++
			}
			out = append(out, token{num, s[from:i]})
		case isWord(c):
			for i < len(s) && isWord(s[i]) {
				i++
			}
			out = append(out, token{word, s[from:i]})
		default:
			i++
			if two := s[from:min(from+2, len(s))]; two == "<>" || two == "<=" || two == ">=" || two == "!=" {
				i++
			}
			out = append(out, token{punct, s[from:i]})
		}
	}
	l.tokens = out
	return l
}

// session is what a request leaves behind for the next, and what it is doing.
type session struct {
	out      []byte
	last     int // where the last DONE token is, or -1
	steps    int
	depth    int
	inside   int // procedures being run
	vars     map[string]value
	objects  []*winshell.COM // OLE objects made
	com      *winshell.Shell // they live in
	oleErr   error           // the last of them raised
	prepared []string
	rowcount int64
	returned int32    // by the last procedure
	err      int64    // @@ERROR
	problem  problem  // the last error in a TRY
	trying   int      // TRY blocks being run
	caught   *table   // takes results instead of the client: INSERT … EXEC
	before   []string // who the user was before each EXECUTE AS
}

func (x *conn) begin() {
	x.out, x.last, x.steps, x.depth, x.inside, x.vars = nil, -1, 0, 0, 0, map[string]value{}
	x.trying, x.caught, x.problem = 0, nil, problem{}
}

// stop is panicked to end a request that has gone too far, or whose text makes no sense.
type stop struct{}

func (x *conn) step(n int) {
	if x.steps += n; x.steps > maxSteps || len(x.out) > maxReply || x.ctx.Err() != nil {
		panic(stop{})
	}
}

// done ends a statement.
func (x *conn) done(status, command uint16, rows int) {
	kind := byte(0xfd)
	if x.inside > 0 {
		kind = 0xff
	}
	x.ended(kind, status, command, rows)
}

func (x *conn) ended(kind byte, status, command uint16, rows int) {
	x.last = len(x.out)
	x.out = x.appendDone(x.out, kind, status|doneMore, command, rows)
	x.rowcount = int64(rows)
}

func (x *conn) finish() bool {
	if x.last < 0 {
		x.ended(0xfd, 0, 0, 0)
	}
	x.out[x.last+1] &^= doneMore
	return x.writeMessage(x.out)
}

func (x *conn) fail(number int, state, class byte, text string) {
	x.err = int64(number)
	if x.trying > 0 && number != 102 { // nothing that cannot be read is caught
		x.problem = problem{number, state, class, text}
		panic(thrown{})
	}
	x.out = x.notice(x.out, 0xaa, problem{number, state, class, text})
	x.done(doneError, 0, 0)
}

func (x *conn) say(number int, text string) {
	x.out = x.notice(x.out, 0xab, problem{number, 1, 0, text})
}

func (x *conn) result(t table) {
	if x.caught != nil {
		x.caught.rows = append(x.caught.rows, t.rows...)
		x.step(len(t.rows))
		return
	}
	x.out = x.appendTable(x.out, t)
	x.done(doneCount, 0xc1, len(t.rows))
}

// batch records and runs a client's text.
func (x *conn) batch(s string) {
	x.command(s, "")
	x.run(s)
}

func (x *conn) command(s, by string) {
	e := event.Event{Kind: event.Command, User: x.user, Command: s, Data: map[string]any{"database": x.db}}
	if by != "" {
		e.Data["procedure"] = by
	}
	x.c.Sess.Log(e)
}

// run runs text, which may be from inside other text.
func (x *conn) run(s string) {
	if x.depth++; x.depth > maxDepth {
		x.fail(217, 1, 16, "Maximum stored procedure, function, trigger, or view nesting level exceeded (limit 32).")
		x.depth--
		return
	}
	l := lex(s)
	if x.refused(l) {
		x.depth--
		return
	}
	p := &parser{conn: x, t: l.tokens}
	outer := x.depth == 1
	defer func() {
		x.depth--
		if outer {
			if e := recover(); e != nil {
				if _, ok := e.(stop); !ok {
					panic(e)
				}
			}
		}
	}()
	for first := true; p.i < len(p.t); first = false {
		p.statement(first)
	}
}

type parser struct {
	*conn
	t    []token
	i    int
	deep int    // brackets
	loop int    // where the innermost WHILE ends
	left bool   // by a BREAK
	from *table // whose columns an expression may name
	row  int
}

var end = token{punct, ""}

func (p *parser) peek() token { return p.at(0) }

func (p *parser) at(n int) token {
	if p.i+n < len(p.t) {
		return p.t[p.i+n]
	}
	return end
}

func (p *parser) next() token { t := p.peek(); p.i++; return t }

func (p *parser) take(s string) bool {
	if p.peek().is(s) {
		p.i++
		return true
	}
	return false
}

// starts are the words a statement begins with.
var starts = map[string]bool{"select": true, "exec": true, "execute": true, "declare": true, "set": true, "use": true, "create": true, "drop": true, "alter": true, "insert": true,
	"update": true, "delete": true, "if": true, "begin": true, "end": true, "else": true, "print": true, "reconfigure": true, "go": true, "waitfor": true, "grant": true, "revoke": true,
	"backup": true, "restore": true, "truncate": true, "while": true, "return": true, "raiserror": true, "merge": true, "bulk": true, "kill": true, "shutdown": true, "with": true, "deny": true, "commit": true, "revert": true, "rollback": true, "save": true, "throw": true,
	"break": true, "continue": true}

func (p *parser) atStart() bool {
	t := p.peek()
	return t.kind == word && starts[strings.ToLower(t.text)]
}

// skip passes the rest of a statement and returns its text. Words in but do not begin another.
func (p *parser) skip(but ...string) string {
	var b strings.Builder
	for deep := 0; p.i < len(p.t); p.i++ {
		t := p.peek()
		switch {
		case t.is("("):
			deep++
		case t.is(")"):
			deep--
		case deep <= 0 && (t.is(";") || p.atStart() && !slices.Contains(but, strings.ToLower(t.text))):
			return b.String()
		}
		if b.Len() < 4096 {
			b.WriteString(t.text[:min(len(t.text), 1024)] + " ")
		}
	}
	return b.String()
}

// name reads a name of up to four parts and returns them.
func (p *parser) name() []string {
	var parts []string
	for len(parts) < 4 {
		t := p.peek()
		if t.is(".") { // master..x
			p.i++
			continue
		}
		if t.kind != word && t.kind != quoted {
			break
		}
		parts = append(parts, t.text)
		p.i++
		if !p.peek().is(".") {
			break
		}
		p.i++
	}
	return parts
}

func last(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func (p *parser) syntax(t token) {
	near := t.text
	if near == "" {
		near = ";"
	}
	p.fail(102, 1, 15, "Incorrect syntax near '"+clip(near, 128)+"'.")
	p.i = len(p.t)
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// statement runs one, and always moves on. A name alone may be a procedure, if it comes first.
func (p *parser) statement(first bool) {
	p.step(1)
	t := p.next()
	switch w := strings.ToLower(t.text); {
	case t.is(";"), t.is("go"), t.is("end"), t.is("commit"), t.is("rollback"), t.is("return"):
		if t.is("return") {
			p.i = len(p.t)
		} else if t.is("commit") || t.is("rollback") {
			p.skip()
		}
	case t.kind != word || !starts[w]:
		if !first || t.kind != word && t.kind != quoted {
			p.syntax(t)
			return
		}
		p.i--
		p.exec()
	case w == "exec" || w == "execute":
		p.exec()
	case w == "select":
		if r, ok := p.query(); ok && r != nil {
			p.result(*r)
		}
	case w == "declare":
		p.declare()
	case w == "set":
		p.set()
	case w == "if":
		p.conditional()
	case w == "while":
		p.while()
	case w == "break" || w == "continue":
		p.left = w == "break"
		p.i = max(p.i, p.loop)
	case w == "else": // the condition held
		p.pass()
	case w == "begin":
		if p.take("try") {
			p.try()
			return
		}
		if p.take("tran") || p.take("transaction") || p.take("catch") {
			return
		}
	case w == "revert":
		p.revert()
	case w == "throw" || w == "raiserror":
		p.raise(w)
	case w == "insert":
		p.insert()
	case w == "bulk":
		p.bulk()
	case (w == "update" || w == "delete") && p.update(w):
	case w == "print":
		p.say(0, clip(text(p.expr()), 4000))
		p.done(0, 0, 0)
	case w == "use":
		if n, ok := p.in.database(last(p.name())); ok {
			was := p.db
			p.db = n
			p.out = p.changedDB(p.out, was)
			p.done(0, 0, 0)
			return
		}
		p.fail(911, 1, 16, "Database '"+clip(p.at(-1).text, 128)+"' does not exist. Make sure that the name is entered correctly.")
	case w == "waitfor":
		p.wait()
	case w == "reconfigure":
		p.skip()
		p.done(0, 0, 0)
	default:
		p.change(w)
	}
}

// pass skips a statement without running it.
func (p *parser) pass() {
	if !p.take("begin") {
		p.i++
		p.skip()
		return
	}
	for deep := 1; deep > 0 && p.i < len(p.t); {
		switch t := p.next(); {
		case t.is("begin"), t.is("case"):
			deep++
		case t.is("end"):
			deep--
		}
	}
}

func (p *parser) conditional() {
	at := p.i
	yes := p.condition()
	// Whatever of the condition was not understood goes by here.
	if p.skip("with"); p.i == at {
		p.syntax(p.peek())
		return
	}
	if yes {
		return // what follows runs, and an ELSE after it is passed over
	}
	p.pass()
	p.take(";")
	p.take("else")
}

// while runs a statement for as long as its condition holds, or until the request has cost too much.
func (p *parser) while() {
	at, outer := p.i, p.loop
	defer func() { p.loop, p.left = outer, false }()
	for {
		p.i = at
		yes := p.condition()
		if p.skip("with"); p.i == at {
			p.syntax(p.peek())
			return
		}
		body := p.i
		p.pass()
		if p.loop = p.i; !yes {
			return
		}
		p.i = body
		p.until(p.loop)
		if p.i = p.loop; p.left {
			return
		}
		p.step(1)
	}
}

func (p *parser) condition() bool {
	if p.take("not") {
		return !p.condition()
	}
	if p.take("exists") {
		if !p.take("(") || !p.take("select") {
			return true
		}
		mark := len(p.out)
		r, ok := p.query()
		p.out = p.out[:mark]
		if p.last >= mark {
			p.last = -1
		}
		p.take(")")
		return ok && r != nil && len(r.rows) > 0
	}
	a := p.expr()
	op := p.peek()
	if op.is("is") {
		p.i++
		not := p.take("not")
		p.take("null")
		return (a == nil) != not
	}
	if op.kind != punct || !strings.Contains("= <> != < > <= >=", op.text) {
		return true
	}
	p.i++
	return compare(a, op.text, p.expr())
}

func compare(a value, op string, b value) bool {
	if a == nil || b == nil {
		return false
	}
	c := strings.Compare(strings.ToLower(strings.TrimRight(text(a), " ")), strings.ToLower(strings.TrimRight(text(b), " ")))
	if x, ok := number(a); ok {
		if y, ok := number(b); ok {
			c = int(max(-1, min(1, x-y)))
		}
	}
	switch op {
	case "=":
		return c == 0
	case "<>", "!=":
		return c != 0
	case "<":
		return c < 0
	case ">":
		return c > 0
	case "<=":
		return c <= 0
	default:
		return c >= 0
	}
}

func (p *parser) declare() {
	for {
		t := p.next()
		if t.kind != word || !strings.HasPrefix(t.text, "@") {
			p.i--
			p.skip()
			return
		}
		p.assign(t.text, nil)
		// The type, up to a comma, a value or the next statement.
		for deep := 0; p.i < len(p.t); p.i++ {
			t := p.peek()
			if t.is("(") {
				deep++
			} else if t.is(")") {
				deep--
			} else if deep <= 0 && (t.is(",") || t.is("=") || t.is(";") || p.atStart()) {
				break
			}
		}
		if p.take("=") {
			p.assign(t.text, p.expr())
		}
		if !p.take(",") {
			return
		}
		p.step(1)
	}
}

func (x *conn) assign(name string, v value) {
	name = strings.ToLower(name)
	if _, ok := x.vars[name]; ok || len(x.vars) < maxVars {
		x.vars[name] = v
	}
}

func (p *parser) set() {
	t := p.peek()
	if t.kind == word && strings.HasPrefix(t.text, "@") {
		p.i++
		if p.at(0).is("+") && p.at(1).is("=") {
			p.i += 2
			p.assign(t.text, p.add(p.vars[strings.ToLower(t.text)], p.expr()))
			return
		}
		if p.take("=") {
			p.assign(t.text, p.expr())
			return
		}
	}
	p.skip() // SET NOCOUNT ON and the like
	p.done(0, 0, 0)
}

// wait is WAITFOR DELAY '0:0:5', which finds injection by its timing.
func (p *parser) wait() {
	p.skip()
	var d time.Duration
	unit := time.Hour
	for _, f := range strings.Split(p.at(-1).text, ":") {
		n, _ := strconv.ParseFloat(f, 64)
		d += time.Duration(max(0, min(n, 1000)) * float64(unit))
		unit /= 60
	}
	select {
	case <-time.After(min(d, 20*time.Second)):
	case <-p.ctx.Done():
		panic(stop{})
	}
	p.step(maxSteps / 4)
}

// expr reads a sum of terms.
func (p *parser) expr() value {
	if p.deep++; p.deep > 100 {
		panic(stop{})
	}
	defer func() { p.deep-- }()
	v := p.term()
	for {
		switch {
		case p.take("+"):
			v = p.add(v, p.term())
		case p.peek().is("-"), p.peek().is("*"), p.peek().is("/"), p.peek().is("%"):
			op := p.next().text
			a, ok := number(v)
			b, ok2 := number(p.term())
			switch {
			case ok && ok2 && b == 0 && (op == "/" || op == "%"):
				p.fail(8134, 1, 16, "Divide by zero error encountered.")
				panic(stop{})
			case !ok || !ok2:
				v = nil
			case op == "-":
				v = a - b
			case op == "*":
				v = a * b
			case op == "/":
				v = a / b
			default:
				v = a % b
			}
		case p.peek().is("collate"):
			p.i += 2
		default:
			return v
		}
	}
}

func (p *parser) add(a, b value) value {
	if a == nil || b == nil {
		return nil
	}
	if x, ok := a.(int64); ok {
		if y, ok := number(b); ok {
			return x + y
		}
	}
	if x, ok := a.([]byte); ok {
		if y, ok := b.([]byte); ok && len(x)+len(y) <= maxString {
			return slices.Concat(x, y)
		}
	}
	s, t := text(a), text(b)
	if len(s)+len(t) > maxString {
		panic(stop{})
	}
	p.step(1 + (len(s)+len(t))/1024)
	return s + t
}

func (p *parser) term() value {
	p.step(1)
	t := p.next()
	switch t.kind {
	case str:
		return t.text
	case hexa:
		if len(t.text)%2 == 1 {
			t.text = "0" + t.text
		}
		b, _ := hex.DecodeString(t.text)
		return b
	case num:
		if n, err := strconv.ParseInt(t.text, 10, 64); err == nil {
			return n
		}
		return t.text
	case punct:
		switch t.text {
		case "-":
			if n, ok := number(p.term()); ok {
				return -n
			}
			return nil
		case "(":
			var v value
			if p.take("select") {
				if r, ok := p.query(); ok && r != nil && len(r.rows) > 0 {
					v = r.rows[0][0]
				}
			} else {
				v = p.expr()
			}
			p.take(")")
			return v
		}
		p.i--
		p.bad(102, "Incorrect syntax near '"+clip(t.text, 128)+"'.")
	case word:
		if strings.HasPrefix(t.text, "@") && !strings.HasPrefix(t.text, "@@") {
			v, ok := p.vars[strings.ToLower(t.text)]
			if !ok {
				p.bad(137, `Must declare the scalar variable "`+clip(t.text, 128)+`".`)
			}
			return v
		}
	}
	p.i--
	if p.from != nil {
		if c := p.from.index(p, p.i); c >= 0 {
			p.name()
			if p.row < len(p.from.rows) {
				return p.from.rows[p.row][c]
			}
			return nil
		}
	}
	name := p.name()
	f := strings.ToLower(last(name))
	if !p.take("(") {
		if v, ok := p.global(f); ok {
			return v
		}
		if t.kind == quoted {
			return t.text // "text", as those who meant '' write it
		}
		p.bad(207, "Invalid column name '"+clip(last(name), 128)+"'.")
	}
	return p.function(f)
}

// bad ends a statement's evaluation, and the request with it.
func (p *parser) bad(number int, text string) {
	p.fail(number, 1, 15, text)
	panic(stop{})
}
