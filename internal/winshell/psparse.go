package winshell

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file reads as much of PowerShell's grammar as people type at a stolen login: pipelines, expressions, strings
// with variables in them, and the usual statements.

type (
	psList struct{ stmts []node }
	psPipe struct {
		stages  []node
		at, end int
	}
	psCmd struct {
		name     node // a literal, unless & or . called it
		args     []psArg
		at, end  int
		redirect []psRedir
	}
	psArg struct {
		param string // without its dash
		val   node   // nil for a switch
		raw   string
	}
	psRedir struct {
		op   string
		file node
	}
	psAssign struct {
		to  node
		op  string
		val node
	}
	psIf struct {
		cond []node
		body []node
		els  node
	}
	psEach struct {
		name string
		list node
		body node
	}
	psFor struct {
		init, cond, step node
		body             node
		after            bool // do … while
		until            bool
	}
	psFunc struct {
		name string
		body *psBlock
	}
	psTry struct {
		body, catch, finally node
	}
	psSwitch struct {
		val   node
		cases [][2]node // a nil test is default
	}
	psFlow struct {
		kind string // "return", "break", "continue", "throw", "exit"
		val  node
	}
	psLit    struct{ v any }
	psText   struct{ parts []node }
	psVar    struct{ name string }
	psMember struct {
		of     node
		name   node
		static bool
		call   bool
		args   []node
	}
	psIndex struct{ of, i node }
	psBin   struct {
		op   string
		l, r node
	}
	psUn struct {
		op string
		x  node
	}
	psArray struct{ items []node }
	psSub   struct {
		body  node
		array bool // @( )
	}
	psHash  struct{ keys, vals []node }
	psType  struct{ name string }
	psBlock struct {
		params []psParam
		body   node
		text   string
	}
	psParam struct {
		name string
		def  node
	}
	psCast struct {
		typ string
		x   node
	}
)

type psParser struct {
	s     string
	i     int
	depth int
	look  func(steps int) // lets others run, and does not return when the line has ended
	seen  int
}

// psSyntax is a parser error with the place it was found.
type psSyntax struct {
	msg, id string
	at      int
}

func (e *psSyntax) Error() string { return e.msg }

func parsePS(s string, look func(int)) (n node, err error) {
	p := &psParser{s: s, look: look}
	defer func() {
		switch e := recover().(type) {
		case nil:
		case *psSyntax:
			err = e
		default:
			panic(e)
		}
	}()
	l := p.list(0)
	return l, nil
}

func (p *psParser) fail(id, msg string) {
	panic(&psSyntax{msg, id, min(p.i, len(p.s))})
}

func (p *psParser) enter() func() {
	if p.seen++; p.seen%256 == 0 {
		p.look(0)
	}
	if p.depth++; p.depth > maxNest {
		p.fail("ScriptTooComplicated", "The script is too complicated to run.")
	}
	return func() { p.depth-- }
}

func (p *psParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *psParser) has(s string) bool { return strings.HasPrefix(p.s[p.i:], s) }

func (p *psParser) take(s string) bool {
	if p.has(s) {
		p.i += len(s)
		return true
	}
	return false
}

// blanks skips spaces, comments and continued lines, and with lines also line ends.
func (p *psParser) blanks(lines bool) {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || lines && c == '\n':
			p.i++
		case p.has("\u00a0"):
			p.i += 2
		case c == '`' && p.i+1 < len(p.s) && (p.s[p.i+1] == '\n' || p.has("`\r\n")):
			p.i += 2
			p.take("\n")
		case p.has("<#"):
			if j := strings.Index(p.s[p.i:], "#>"); j > 0 {
				p.i += j + 2
			} else {
				p.i = len(p.s)
			}
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

// list is statements up to the closing character, which it leaves.
func (p *psParser) list(end byte) *psList {
	defer p.enter()()
	l := &psList{}
	for {
		for {
			p.blanks(true)
			if !p.take(";") {
				break
			}
		}
		if p.i >= len(p.s) {
			if end != 0 {
				p.fail("MissingEndCurlyBrace", "Missing closing '"+string(end)+"' in statement block or type definition.")
			}
			return l
		}
		if c := p.peek(); c == end && end != 0 {
			return l
		} else if c == '}' || c == ')' {
			p.fail("UnexpectedToken", "Unexpected token '"+string(c)+"' in expression or statement.")
		}
		l.stmts = append(l.stmts, p.statement())
		p.blanks(false)
		if c := p.peek(); c != 0 && c != ';' && c != '\n' && c != end {
			// Something follows a whole statement: "1 2".
			t := p.s[p.i:]
			if i := strings.IndexAny(t, " \t\r\n;"); i > 0 {
				t = t[:i]
			}
			if _, isIf := l.stmts[len(l.stmts)-1].(*psPipe); isIf {
				p.fail("UnexpectedToken", "Unexpected token '"+t[:min(len(t), 100)]+"' in expression or statement.")
			}
		}
	}
}

func isWord(c byte) bool { return isLetter(c) || c >= '0' && c <= '9' || c == '_' || c >= 0x80 }

func (p *psParser) keyword() string {
	i := p.i
	for i < len(p.s) && isLetter(p.s[i]) {
		i++
	}
	if i < len(p.s) && strings.IndexByte(" \t\r\n({;})$\"'", p.s[i]) < 0 {
		return ""
	}
	return strings.ToLower(p.s[p.i:i])
}

func (p *psParser) braces() node {
	p.blanks(true)
	if !p.take("{") {
		p.fail("MissingStatementBlock", "Missing statement block after statement.")
	}
	l := p.list('}')
	p.i++
	return l
}

func (p *psParser) condition() node {
	p.blanks(true)
	if !p.take("(") {
		p.fail("MissingOpenParenthesisInIfStatement", "Missing '(' after statement.")
	}
	n := p.statement()
	p.blanks(true)
	if !p.take(")") {
		p.fail("MissingEndParenthesisInExpression", "Missing closing ')' in expression.")
	}
	return n
}

func (p *psParser) statement() node {
	defer p.enter()()
	p.blanks(false)
	switch k := p.keyword(); k {
	case "if":
		n := &psIf{}
		p.i += 2
		for {
			n.cond = append(n.cond, p.condition())
			n.body = append(n.body, p.braces())
			save := p.i
			p.blanks(true)
			switch p.keyword() {
			case "elseif":
				p.i += 6
				continue
			case "else":
				p.i += 4
				n.els = p.braces()
			default:
				p.i = save
			}
			return n
		}
	case "foreach":
		save := p.i
		p.i += 7
		if p.blanks(false); p.peek() != '(' {
			p.i = save
			break
		}
		p.i++
		p.blanks(true)
		v, ok := p.variable().(*psVar)
		if p.blanks(true); !ok || p.keyword() != "in" {
			p.fail("MissingVariableNameAfterForeach", "Missing variable name after foreach.")
		}
		p.i += 2
		l := p.statement()
		p.blanks(true)
		if !p.take(")") {
			p.fail("MissingEndParenthesisAfterStatement", "Missing ')' after expression in foreach loop.")
		}
		return &psEach{v.name, l, p.braces()}
	case "for":
		p.i += 3
		p.blanks(true)
		if !p.take("(") {
			p.fail("MissingOpenParenthesisAfterKeyword", "Missing opening '(' after keyword 'for'.")
		}
		var part [3]node
		for i := range part {
			p.blanks(true)
			if p.peek() != ';' && p.peek() != ')' {
				part[i] = p.statement()
			}
			p.blanks(true)
			if i < 2 {
				p.take(";")
			}
		}
		if !p.take(")") {
			p.fail("MissingEndParenthesisAfterStatement", "Missing ')' after expression in for loop.")
		}
		return &psFor{init: part[0], cond: part[1], step: part[2], body: p.braces()}
	case "while":
		p.i += 5
		c := p.condition()
		return &psFor{cond: c, body: p.braces()}
	case "do":
		p.i += 2
		b := p.braces()
		p.blanks(true)
		k := p.keyword()
		if k != "while" && k != "until" {
			p.fail("MissingWhileOrUntilInDoWhile", "The while or until keyword is missing in the do loop.")
		}
		p.i += 5
		return &psFor{cond: p.condition(), body: b, after: true, until: k == "until"}
	case "switch":
		p.i += 6
		n := &psSwitch{val: p.condition()}
		p.blanks(true)
		if !p.take("{") {
			p.fail("MissingCurlyBraceInSwitchStatement", "Missing opening '{' in switch statement.")
		}
		for {
			for p.blanks(true); p.take(";"); p.blanks(true) {
			}
			if p.take("}") {
				return n
			}
			if p.i >= len(p.s) {
				p.fail("MissingEndCurlyBrace", "Missing closing '}' in statement block or type definition.")
			}
			var t node
			if p.keyword() == "default" {
				p.i += 7
			} else {
				t = p.argument()
			}
			n.cases = append(n.cases, [2]node{t, p.braces()})
		}
	case "function", "filter":
		p.i += len(k)
		p.blanks(false)
		start := p.i
		for p.i < len(p.s) && strings.IndexByte(" \t\r\n({", p.s[p.i]) < 0 {
			p.i++
		}
		name := p.s[start:p.i]
		var params []psParam
		if p.blanks(true); p.peek() == '(' {
			params = p.params()
			p.blanks(true)
		}
		if p.peek() != '{' {
			p.fail("MissingFunctionBody", "Missing function body in function declaration.")
		}
		b := p.block()
		b.params = append(params, b.params...)
		return &psFunc{name, b}
	case "try":
		p.i += 3
		n := &psTry{body: p.braces()}
		for {
			save := p.i
			p.blanks(true)
			switch p.keyword() {
			case "catch":
				p.i += 5
				for p.blanks(true); p.peek() == '['; p.blanks(true) {
					p.typeName()
				}
				n.catch = p.braces()
				continue
			case "finally":
				p.i += 7
				n.finally = p.braces()
				continue
			}
			p.i = save
			return n
		}
	case "return", "break", "continue", "throw", "exit":
		p.i += len(k)
		p.blanks(false)
		n := &psFlow{kind: k}
		if c := p.peek(); c != 0 && c != ';' && c != '\n' && c != '}' && c != ')' {
			n.val = p.statement()
		}
		return n
	case "param":
		p.i += 5
		p.blanks(true)
		p.params()
		return &psList{}
	case "begin", "process", "end":
		save := p.i
		p.i += len(k)
		if p.blanks(true); p.peek() == '{' {
			return p.braces()
		}
		p.i = save
	}
	return p.pipeline()
}

// params reads a parameter list, brackets and all.
func (p *psParser) params() []psParam {
	if !p.take("(") {
		p.fail("MissingOpenParenthesis", "Missing '(' in parameter list.")
	}
	var out []psParam
	for {
		for p.blanks(true); p.peek() == '['; p.blanks(true) {
			p.brackets()
		}
		if p.take(")") {
			return out
		}
		v, ok := p.variable().(*psVar)
		if !ok {
			p.fail("MissingEndParenthesisInFunctionParameterList", "Missing ')' in function parameter list.")
		}
		q := psParam{name: v.name}
		if p.blanks(true); p.take("=") {
			p.blanks(true)
			q.def = p.binary(0, true)
			p.blanks(true)
		}
		out = append(out, q)
		p.take(",")
	}
}

// brackets skips [ … ] and what is inside.
func (p *psParser) brackets() {
	n := 0
	for ; p.i < len(p.s); p.i++ {
		switch p.s[p.i] {
		case '[':
			n++
		case ']':
			if n--; n == 0 {
				p.i++
				return
			}
		}
	}
	p.fail("MissingEndSquareBracket", "Missing ']' at end of attribute or type literal.")
}

func (p *psParser) pipeline() node {
	pipe := &psPipe{}
	for {
		p.blanks(len(pipe.stages) > 0)
		if len(pipe.stages) == 0 {
			pipe.at = p.i
		}
		n := p.stage(len(pipe.stages) == 0)
		if a, ok := n.(*psAssign); ok {
			return a
		}
		pipe.stages = append(pipe.stages, n)
		p.blanks(false)
		if p.has("||") || p.has("&&") { // PowerShell 7's; 5.1 says otherwise, but it runs them for us
			p.fail("InvalidEndOfLine", "The token '"+p.s[p.i:p.i+2]+"' is not a valid statement separator in this version.")
		}
		if !p.take("|") {
			pipe.end = len(strings.TrimRight(p.s[:p.i], " \t\r\n"))
			return pipe
		}
	}
}

var assignOps = []string{"=", "+=", "-=", "*=", "/=", "%="}

func (p *psParser) stage(first bool) node {
	c, start := p.peek(), p.i
	switch {
	case c == 0 || c == '|':
		if first && c == 0 {
			p.fail("MissingEndParenthesisInExpression", "Missing closing ')' in expression.")
		}
		p.fail("EmptyPipeElement", "An empty pipe element is not allowed.")
	case c == '&' || c == '.' && p.i+1 < len(p.s) && strings.IndexByte(" \t$\"'({", p.s[p.i+1]) >= 0:
		at := p.i
		p.i++
		p.blanks(false)
		return p.command(at, p.argument())
	case strings.IndexByte("$\"'(@[{+!,", c) >= 0 || c >= '0' && c <= '9' && p.number() || c == '-' && p.i+1 < len(p.s) && (p.s[p.i+1] == '(' || p.s[p.i+1] == '$' || p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9' || p.unaryWord() != "") ||
		p.quoteLen() > 0:
		n := p.binary(0, true)
		p.blanks(false)
		if first {
			for _, op := range assignOps {
				if p.has(op) && !p.has("==") {
					p.i += len(op)
					p.blanks(true)
					return &psAssign{n, op, p.statement()}
				}
			}
		}
		if out := (&psCmd{name: &psLit{"Write-Output"}, at: start}); p.redirect(out) { // "text" > file
			for p.blanks(false); p.redirect(out); p.blanks(false) {
			}
			out.args, out.end = []psArg{{val: n}}, p.i
			return out
		}
		return n
	}
	at := p.i
	return p.command(at, p.argument())
}

// number tells 5 from a command called 7z.
func (p *psParser) number() bool {
	i := p.i
	for i < len(p.s) && (isWord(p.s[i]) || p.s[i] == '.') {
		i++
	}
	_, ok := psNumber(strings.TrimRight(p.s[p.i:i], "."))
	return ok || strings.Contains(p.s[p.i:i], "..")
}

// redirect takes one of ">file", "2>&1" and their like.
func (p *psParser) redirect(c *psCmd) bool {
	ch, start := p.peek(), p.i
	switch {
	case ch == '>':
	case (ch >= '1' && ch <= '6' || ch == '*') && p.i+1 < len(p.s) && p.s[p.i+1] == '>':
		p.i++
	default:
		return false
	}
	p.i++
	p.take(">")
	if p.take("&") {
		p.i = min(p.i+1, len(p.s))
		c.redirect = append(c.redirect, psRedir{op: p.s[start:p.i]})
		return true
	}
	op := p.s[start:p.i]
	p.blanks(false)
	c.redirect = append(c.redirect, psRedir{op, p.argument()})
	return true
}

func (p *psParser) command(at int, name node) node {
	c := &psCmd{name: name, at: at}
	for {
		p.blanks(false)
		ch := p.peek()
		if ch == 0 || strings.IndexByte("\n;|)}", ch) >= 0 {
			break
		}
		if ch == '&' {
			p.fail("AmpersandNotAllowed", "The ampersand (&) character is not allowed. The & operator is reserved for future use; wrap an ampersand in double quotation marks (\"&\") to pass it as part of a string.")
		}
		if p.redirect(c) {
			continue
		}
		start := p.i
		if ch == '-' && p.i+1 < len(p.s) && (isLetter(p.s[p.i+1]) || p.s[p.i+1] == '?') || p.dash() > 0 {
			save := p.i
			p.i += max(1, p.dash())
			from := p.i
			for p.i < len(p.s) && (isWord(p.s[p.i]) || p.s[p.i] == '?' || p.s[p.i] == '-') {
				p.i++
			}
			if e := p.peek(); e == 0 || strings.IndexByte(" \t\r\n;|)}:,", e) >= 0 {
				a := psArg{param: p.s[from:p.i]}
				if p.take(":") {
					p.blanks(false)
					a.val = p.argument()
				}
				a.raw = p.s[start:p.i]
				c.args = append(c.args, a)
				p.take(",")
				continue
			}
			p.i = save
		}
		n := p.argument()
		if p.i == start {
			p.fail("UnexpectedToken", "Unexpected token '"+string(ch)+"' in expression or statement.")
		}
		c.args = append(c.args, psArg{val: n, raw: p.s[start:p.i]})
	}
	c.end = p.i
	return c
}

// dash is the length of a typographic dash, which PowerShell takes for a plain one.
func (p *psParser) dash() int {
	if p.has("–") || p.has("—") || p.has("―") {
		return 3
	}
	return 0
}

// argument reads one word of a command, or a list of them joined by commas.
func (p *psParser) argument() node {
	defer p.enter()()
	n := p.word()
	p.blanksBeforeComma()
	if p.peek() != ',' {
		return n
	}
	a := &psArray{items: []node{n}}
	for p.take(",") {
		p.blanks(true)
		a.items = append(a.items, p.word())
		p.blanksBeforeComma()
	}
	return a
}

func (p *psParser) blanksBeforeComma() {
	i := p.i
	for i < len(p.s) && p.s[i] == ' ' {
		i++
	}
	if i < len(p.s) && p.s[i] == ',' {
		p.i = i
	}
}

func (p *psParser) word() node {
	switch c := p.peek(); {
	case c == '$' || c == '(' || c == '@' && p.i+1 < len(p.s) && strings.IndexByte("({'\"", p.s[p.i+1]) >= 0 || c == '{':
		start := p.i
		n := p.postfix(p.primary())
		if e := p.peek(); e == 0 || strings.IndexByte(" \t\r\n;|)}],>", e) >= 0 {
			return n
		}
		if v, ok := n.(*psVar); !ok || v == nil {
			return n
		}
		p.i = start // $dir\file is text
	}
	t := &psText{}
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			t.parts = append(t.parts, &psLit{b.String()})
			b.Reset()
		}
	}
	quoted := false
	for p.i < len(p.s) {
		c := p.s[p.i]
		if n := p.quoteLen(); n > 0 {
			quoted = true
			switch q := p.quoted().(type) {
			case *psText:
				flush()
				t.parts = append(t.parts, q.parts...)
			case *psLit:
				b.WriteString(q.v.(string))
			}
			continue
		}
		if strings.IndexByte(" \t\r\n;|)}&,>", c) >= 0 || c == '{' || c == '(' && (b.Len() > 0 || len(t.parts) > 0) {
			break
		}
		if c == '`' && p.i+1 < len(p.s) {
			p.i++
			_, n := utf8.DecodeRuneInString(p.s[p.i:])
			b.WriteString(p.s[p.i : p.i+n])
			p.i += n
			continue
		}
		if c == '$' {
			if v := p.interpolated(); v != nil {
				flush()
				t.parts = append(t.parts, v)
				continue
			}
		}
		b.WriteByte(c)
		p.i++
	}
	flush()
	if len(t.parts) == 0 {
		return &psLit{""}
	}
	if l, ok := t.parts[0].(*psLit); ok && len(t.parts) == 1 {
		if !quoted {
			if v, ok := psNumber(l.v.(string)); ok {
				return &psLit{bareNumber{v, l.v.(string)}}
			}
		}
		return l
	}
	return t
}

// bareNumber is a number typed as an argument, which a program must be given as it was typed.
type bareNumber struct {
	v    any
	text string
}

func psNumber(s string) (any, bool) {
	l := strings.ToLower(s)
	mul := int64(1)
	for k, m := range map[string]int64{"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30, "tb": 1 << 40} {
		if strings.HasSuffix(l, k) && !strings.HasPrefix(l, "0x") {
			l, mul = l[:len(l)-2], m
		}
	}
	if l == "" || (l[0] < '0' || l[0] > '9') && l[0] != '.' && (l[0] != '-' || len(l) < 2) {
		return nil, false
	}
	if n, err := strconv.ParseInt(l, 0, 64); err == nil && !strings.Contains(l, "_") && (len(l) < 2 || l[0] != '0' || l[1] == 'x') {
		return n * mul, true
	}
	if n, err := strconv.ParseInt(l, 10, 64); err == nil {
		return n * mul, true
	}
	if strings.ContainsAny(l, "x_pin") {
		return nil, false
	}
	if f, err := strconv.ParseFloat(l, 64); err == nil {
		return f * float64(mul), true
	}
	return nil, false
}

var psOps = [][]string{
	{"-or", "-and", "-xor"},
	{"-bor", "-band", "-bxor"},
	{"-eq", "-ne", "-gt", "-ge", "-lt", "-le", "-like", "-notlike", "-match", "-notmatch", "-replace", "-contains", "-notcontains", "-in", "-notin", "-is", "-isnot", "-as", "-split", "-join",
		"-ceq", "-cne", "-ieq", "-ine", "-creplace", "-ireplace", "-cmatch", "-imatch", "-clike", "-ilike", "-csplit", "-isplit", "-shl", "-shr"},
	{"+", "-"},
	{"*", "/", "%"},
	{"-f"},
	{".."},
}

// binary reads an expression whose operators bind at least as tightly as level. comma allows lists.
func (p *psParser) binary(level int, comma bool) node {
	defer p.enter()()
	if level == len(psOps) {
		return p.listed(comma)
	}
	n := p.binary(level+1, comma)
next:
	for {
		save := p.i
		p.blanks(false)
		for _, op := range psOps[level] {
			if len(p.s)-p.i < len(op) || !strings.EqualFold(p.s[p.i:p.i+len(op)], op) {
				continue
			}
			after := p.i + len(op)
			if len(op) > 1 && op[0] == '-' && after < len(p.s) && isWord(p.s[after]) {
				continue
			}
			if len(op) == 1 && (after < len(p.s) && (p.s[after] == '=' || p.s[after] == op[0] && op != "*") || op == "-" && after < len(p.s) && isLetter(p.s[after])) {
				continue
			}
			p.i = after
			p.blanks(true)
			n = &psBin{op, n, p.binary(level+1, comma)}
			continue next
		}
		p.i = save
		return n
	}
}

func (p *psParser) listed(comma bool) node {
	if comma && p.take(",") {
		p.blanks(true)
		return &psArray{items: []node{p.unary()}}
	}
	n := p.unary()
	if !comma {
		return n
	}
	var a *psArray
	for {
		save := p.i
		p.blanks(false)
		if !p.take(",") {
			p.i = save
			break
		}
		p.blanks(true)
		if a == nil {
			a = &psArray{items: []node{n}}
		}
		a.items = append(a.items, p.unary())
	}
	if a != nil {
		return a
	}
	return n
}

func (p *psParser) unaryWord() string {
	for _, op := range []string{"-not", "-bnot", "-join", "-split"} {
		if len(p.s)-p.i > len(op) && strings.EqualFold(p.s[p.i:p.i+len(op)], op) && !isWord(p.s[p.i+len(op)]) {
			return op
		}
	}
	return ""
}

func (p *psParser) unary() node {
	defer p.enter()()
	p.blanks(false)
	if op := p.unaryWord(); op != "" {
		p.i += len(op)
		p.blanks(true)
		return &psUn{op, p.unary()}
	}
	switch c := p.peek(); {
	case p.has("++") || p.has("--"):
		op := p.s[p.i : p.i+2]
		p.i += 2
		return &psUn{op, p.unary()}
	case c == '!' || c == '-' || c == '+':
		p.i++
		return &psUn{string(c), p.unary()}
	case c == '[':
		t := p.typeName()
		if p.has("::") {
			return p.postfix(&psType{t})
		}
		if e := p.peek(); e != 0 && strings.IndexByte("$\"'(@[{ -", e) >= 0 || e >= '0' && e <= '9' {
			save := p.i
			p.blanks(false)
			if e := p.peek(); e != 0 && (strings.IndexByte("$\"'(@[{", e) >= 0 || e >= '0' && e <= '9' || e == '-' && p.i+1 < len(p.s) && p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9') {
				return &psCast{t, p.unary()}
			}
			p.i = save
		}
		return p.postfix(&psType{t})
	}
	return p.postfix(p.primary())
}

// typeName reads [Some.Type] or [byte[]].
func (p *psParser) typeName() string {
	start := p.i
	p.brackets()
	t := strings.TrimSpace(p.s[start+1 : p.i-1])
	if t == "" || len(t) > 512 {
		p.fail("MissingTypename", "Missing type name after '['.")
	}
	return t
}

func (p *psParser) postfix(n node) node {
	for count := 0; ; count++ {
		if count > 1000 {
			p.fail("ScriptTooComplicated", "The script is too complicated to run.")
		}
		switch {
		case p.has("::") || p.peek() == '.' && p.i+1 < len(p.s) && p.s[p.i+1] != '.' && (isWord(p.s[p.i+1]) || strings.IndexByte("$\"'(", p.s[p.i+1]) >= 0):
			m := &psMember{of: n}
			if p.take("::") {
				m.static = true
			} else {
				p.i++
			}
			switch c := p.peek(); {
			case p.quoteLen() > 0:
				m.name = p.quoted()
			case c == '$' || c == '(':
				m.name = p.primary()
			default:
				start := p.i
				for p.i < len(p.s) && isWord(p.s[p.i]) {
					p.i++
				}
				if start == p.i {
					p.fail("MissingPropertyName", "Missing property name after reference operator.")
				}
				m.name = &psLit{p.s[start:p.i]}
			}
			if p.take("(") {
				m.call = true
				for {
					p.blanks(true)
					if p.take(")") {
						break
					}
					if p.i >= len(p.s) {
						p.fail("MissingEndParenthesisInMethodCall", "Missing ')' in method call.")
					}
					m.args = append(m.args, p.binary(0, false))
					p.blanks(true)
					if !p.take(",") && p.peek() != ')' {
						p.fail("MissingEndParenthesisInMethodCall", "Missing ')' in method call.")
					}
				}
			}
			n = m
		case p.peek() == '[':
			p.i++
			p.blanks(true)
			i := p.binary(0, true)
			p.blanks(true)
			if !p.take("]") {
				p.fail("MissingEndSquareBracket", "Missing ']' after array index expression.")
			}
			n = &psIndex{n, i}
		case p.has("++") || p.has("--"):
			op := p.s[p.i : p.i+2]
			p.i += 2
			return &psUn{"post" + op, n}
		default:
			return n
		}
	}
}

func (p *psParser) primary() node {
	switch c := p.peek(); {
	case p.has("$("):
		p.i += 2
		l := p.list(')')
		p.i++
		return &psSub{body: l}
	case p.has("@("):
		p.i += 2
		l := p.list(')')
		p.i++
		return &psSub{body: l, array: true}
	case p.has("@{"):
		return p.hash()
	case p.has("@'") || p.has("@\""):
		return p.hereString()
	case c == '$' || c == '@':
		return p.variable()
	case c == '(':
		p.i++
		n := p.statement()
		p.blanks(true)
		if !p.take(")") {
			p.fail("MissingEndParenthesisInExpression", "Missing closing ')' in expression.")
		}
		return &psSub{body: n}
	case c == '{':
		return p.block()
	case p.quoteLen() > 0:
		return p.quoted()
	case c >= '0' && c <= '9' || c == '.':
		start := p.i
		for p.i < len(p.s) && (isWord(p.s[p.i]) || p.s[p.i] == '.' && !p.has("..") && p.i+1 < len(p.s) && p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9') {
			p.i++
		}
		if v, ok := psNumber(p.s[start:p.i]); ok {
			return &psLit{v}
		}
		p.i = start
	}
	t := p.s[p.i:]
	if i := strings.IndexAny(t, " \t\r\n;"); i > 0 {
		t = t[:i]
	}
	if t == "" {
		p.fail("ExpectedExpression", "An expression was expected.")
	}
	p.fail("UnexpectedToken", "Unexpected token '"+t[:min(len(t), 100)]+"' in expression or statement.")
	return nil
}

func (p *psParser) block() *psBlock {
	start := p.i
	p.i++
	b := &psBlock{}
	if p.blanks(true); p.keyword() == "param" {
		p.i += 5
		p.blanks(true)
		b.params = p.params()
	}
	b.body = p.list('}')
	p.i++
	b.text = p.s[start+1 : p.i-1]
	return b
}

func (p *psParser) hash() node {
	p.i += 2
	h := &psHash{}
	for {
		for p.blanks(true); p.take(";"); p.blanks(true) {
		}
		if p.take("}") {
			return h
		}
		var k node
		if c := p.peek(); isWord(c) {
			start := p.i
			for p.i < len(p.s) && (isWord(p.s[p.i]) || p.s[p.i] == '-' || p.s[p.i] == '.') {
				p.i++
			}
			k = &psLit{p.s[start:p.i]}
		} else {
			k = p.unary()
		}
		p.blanks(true)
		if !p.take("=") {
			p.fail("MissingEqualsInHashLiteral", "Missing '=' operator after key in hash literal.")
		}
		p.blanks(true)
		h.keys, h.vals = append(h.keys, k), append(h.vals, p.statement())
	}
}

// variable reads $name, ${name}, $env:NAME, $script:name or @splat.
func (p *psParser) variable() node {
	if c := p.peek(); c != '$' && c != '@' {
		p.fail("ExpectedExpression", "An expression was expected.")
	}
	p.i++
	if p.take("{") {
		j := strings.IndexByte(p.s[p.i:], '}')
		if j < 0 {
			p.fail("IncompleteDollarSubexpressionReference", "The variable reference is not valid.")
		}
		n := p.s[p.i : p.i+j]
		p.i += j + 1
		return &psVar{strings.ToLower(n)}
	}
	start := p.i
	if c := p.peek(); c == '_' && (p.i+1 >= len(p.s) || !isWord(p.s[p.i+1])) || c == '?' || c == '$' || c == '^' {
		p.i++
		return &psVar{string(c)}
	}
	for p.i < len(p.s) && (isWord(p.s[p.i]) || p.s[p.i] == ':' && p.i+1 < len(p.s) && isWord(p.s[p.i+1]) && !strings.Contains(p.s[start:p.i], ":")) {
		p.i++
	}
	if p.i == start {
		p.fail("InvalidVariableReference", "Variable reference is not valid. '$' was not followed by a valid variable name character. Consider using ${} to delimit the name.")
	}
	return &psVar{strings.ToLower(p.s[start:p.i])}
}

// quoteLen is the length of the quotation mark here, or 0. Typographic ones count.
func (p *psParser) quoteLen() int {
	switch p.peek() {
	case '"', '\'':
		return 1
	case 0xe2:
		if p.has("“") || p.has("”") || p.has("„") || p.has("‘") || p.has("’") {
			return 3
		}
	}
	return 0
}

func (p *psParser) quoted() node {
	single := p.peek() == '\'' || p.has("‘") || p.has("’")
	p.i += p.quoteLen()
	start := p.i
	if single {
		var b strings.Builder
		for p.i < len(p.s) {
			if n := p.quoteLen(); n > 0 && (p.peek() == '\'' || p.has("‘") || p.has("’")) {
				b.WriteString(p.s[start:p.i])
				p.i += n
				if p.peek() != '\'' {
					return &psLit{b.String()}
				}
				start = p.i
			}
			p.i++
		}
		p.fail("TerminatorExpectedAtEndOfString", "The string is missing the terminator: '.")
	}
	return p.expand(func() bool { return p.quoteLen() > 0 && p.peek() != '\'' && !p.has("‘") && !p.has("’") }, true)
}

func (p *psParser) hereString() node {
	single := p.s[p.i+1] == '\''
	p.i += 2
	nl := strings.IndexByte(p.s[p.i:], '\n')
	if nl < 0 || strings.TrimSpace(p.s[p.i:p.i+nl]) != "" {
		p.fail("UnexpectedCharactersAfterHereStringHeader", "No characters are allowed after a here-string header but before the end of the line.")
	}
	p.i += nl + 1
	mark := "\n\"@"
	if single {
		mark = "\n'@"
	}
	end := strings.Index(p.s[p.i-1:], mark)
	if end < 0 {
		p.fail("TerminatorExpectedAtEndOfString", "The string is missing the terminator: "+mark[1:]+".")
	}
	body := strings.TrimSuffix(p.s[p.i:max(p.i, p.i-1+end)], "\r")
	stop := p.i - 1 + end + 3
	if single {
		p.i = stop
		return &psLit{body}
	}
	q := &psParser{s: body, depth: p.depth}
	n := q.expand(func() bool { return false }, false)
	p.i = stop
	return n
}

// expand reads the inside of a double-quoted string up to what done finds.
func (p *psParser) expand(done func() bool, must bool) node {
	defer p.enter()()
	t := &psText{}
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			t.parts = append(t.parts, &psLit{b.String()})
			b.Reset()
		}
	}
	for {
		if p.i >= len(p.s) {
			if must {
				p.fail("TerminatorExpectedAtEndOfString", "The string is missing the terminator: \".")
			}
			break
		}
		c := p.s[p.i]
		if done() {
			p.i += p.quoteLen()
			if p.peek() == '"' {
				b.WriteByte('"')
				p.i++
				continue
			}
			break
		}
		if c == '`' && p.i+1 < len(p.s) {
			p.i++
			e := p.s[p.i]
			p.i++
			if x, ok := map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', '0': 0, 'a': 7, 'b': 8, 'f': 12, 'v': 11}[e]; ok {
				e = x
			}
			b.WriteByte(e)
			continue
		}
		if c == '$' {
			if v := p.interpolated(); v != nil {
				flush()
				t.parts = append(t.parts, v)
				continue
			}
		}
		b.WriteByte(c)
		p.i++
	}
	flush()
	if len(t.parts) == 0 {
		return &psLit{""}
	}
	if l, ok := t.parts[0].(*psLit); ok && len(t.parts) == 1 {
		return l
	}
	return t
}

// interpolated reads the $name or $(…) here, or returns nil when the $ is only a $.
func (p *psParser) interpolated() node {
	if p.has("$(") {
		return p.primary()
	}
	if p.i+1 >= len(p.s) {
		return nil
	}
	c := p.s[p.i+1]
	if !isWord(c) && c != '{' && c != '?' && c != '$' || c >= 0x80 {
		return nil
	}
	n := p.variable()
	if v := n.(*psVar); strings.HasSuffix(v.name, ":") {
		p.i--
		v.name = strings.TrimSuffix(v.name, ":")
	}
	return n
}

// psUnfinished reports whether more lines are needed: a bracket or a string is open, or the line ends in a pipe.
func psUnfinished(s string) bool {
	_, err := parsePS(s, func(int) {}) // of a line somebody typed
	if err == nil {
		t := strings.TrimRight(s, " \t")
		return strings.HasSuffix(t, "`") && strings.HasSuffix(s, "`")
	}
	e, ok := err.(*psSyntax) //nolint:errorlint // parsePS returns it bare
	if !ok || e.at < len(strings.TrimRight(s, " \t\r\n")) {
		return false
	}
	return strings.HasPrefix(e.id, "Missing") || e.id == "TerminatorExpectedAtEndOfString" || e.id == "EmptyPipeElement" && strings.HasSuffix(strings.TrimRight(s, " "), "|")
}
