package winshell

import (
	"strings"
)

// This file reads cmd.exe's grammar. Percent signs have been expanded before it sees a line; FOR variables and !VAR!
// are left for the moment a command runs.

type node interface{}

type (
	// seq is two commands joined by &, && or ||.
	seq struct {
		op   string
		l, r node
	}
	pipeNode struct{ l, r node }
	block    struct {
		body  node
		redir []redir
	}
	simple struct {
		text  string // the name and its arguments, quotes and all
		redir []redir
		quiet bool // @
	}
	ifNode struct {
		not, fold bool
		op        string // "exist", "defined", "errorlevel", "==", "equ" and so on
		a, b      string
		then, els node
	}
	forNode struct {
		kind byte // 0, 'd', 'r', 'l', 'f'
		opt  string
		name byte
		set  string
		body node
	}
	redir struct {
		fd   int
		op   string // ">", ">>", "<", ">&"
		file string
	}
)

type cmdParser struct {
	s     string
	i     int
	depth int
}

type syntaxError string

func (e syntaxError) Error() string { return string(e) }

// parseCmd reads a line, or a block of several lines.
func parseCmd(s string) (n node, err error) {
	p := &cmdParser{s: s}
	defer func() {
		switch e := recover().(type) {
		case nil:
		case syntaxError:
			err = e
		default:
			panic(e)
		}
	}()
	n = p.lines(0)
	return n, nil
}

func (p *cmdParser) fail(at string) {
	if at == "" {
		panic(syntaxError("The syntax of the command is incorrect."))
	}
	if len(at) > 200 {
		at = at[:200]
	}
	panic(syntaxError(at + " was unexpected at this time."))
}

func (p *cmdParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *cmdParser) blanks() {
	for p.i < len(p.s) && strings.IndexByte(" \t,;=\x0b\x0c\xff", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *cmdParser) enter() {
	if p.depth++; p.depth > maxNest {
		p.fail("(")
	}
}

// lines reads commands on lines of their own, up to a closing bracket when depth is not 0.
func (p *cmdParser) lines(brackets int) node {
	p.enter()
	defer func() { p.depth-- }()
	var out node
	for {
		for p.i < len(p.s) && strings.IndexByte(" \t,;=\r\n", p.s[p.i]) >= 0 {
			p.i++
		}
		if p.i >= len(p.s) {
			if brackets > 0 {
				p.fail("")
			}
			return out
		}
		if p.peek() == ')' {
			if brackets > 0 {
				return out
			}
			p.i = len(p.s) // a stray bracket makes the rest of a line a remark
			return out
		}
		n := p.list(brackets)
		if out == nil {
			out = n
		} else {
			out = &seq{"\n", out, n}
		}
	}
}

// list is commands joined by &.
func (p *cmdParser) list(b int) node {
	n := p.or(b)
	for {
		p.blanks()
		if p.peek() != '&' || strings.HasPrefix(p.s[p.i:], "&&") {
			return n
		}
		p.i++
		p.blanks()
		if c := p.peek(); c == 0 || c == '\n' || c == '\r' || c == ')' {
			return n
		}
		n = &seq{"&", n, p.or(b)}
	}
}

func (p *cmdParser) or(b int) node {
	n := p.and(b)
	for p.blanks(); strings.HasPrefix(p.s[p.i:], "||"); p.blanks() {
		p.i += 2
		n = &seq{"||", n, p.and(b)}
	}
	return n
}

func (p *cmdParser) and(b int) node {
	n := p.pipe(b)
	for p.blanks(); strings.HasPrefix(p.s[p.i:], "&&"); p.blanks() {
		p.i += 2
		n = &seq{"&&", n, p.pipe(b)}
	}
	return n
}

func (p *cmdParser) pipe(b int) node {
	n := p.command(b)
	for p.blanks(); p.peek() == '|' && !strings.HasPrefix(p.s[p.i:], "||"); p.blanks() {
		p.i++
		n = &pipeNode{n, p.command(b)}
	}
	return n
}

func (p *cmdParser) command(b int) node {
	p.enter()
	defer func() { p.depth-- }()
	p.blanks()
	quiet := false
	for p.peek() == '@' {
		quiet = true
		p.i++
		p.blanks()
	}
	switch c := p.peek(); c {
	case 0, '\r', '\n':
		p.fail("")
	case '&', '|', ')':
		at := string(c)
		if strings.HasPrefix(p.s[p.i:], at+at) && c != ')' {
			at += at
		}
		p.fail(at)
	case '(':
		p.i++
		body := p.lines(b + 1)
		if p.peek() != ')' {
			p.fail("")
		}
		p.i++
		n := &block{body: body}
		for {
			p.blanks()
			r, ok := p.redir(true)
			if !ok {
				return n
			}
			n.redir = append(n.redir, r)
		}
	}
	switch w := p.word(); w {
	case "if":
		p.i += 2
		return p.iff(b)
	case "for":
		save := p.i
		p.i += 3
		if n := p.forr(b); n != nil {
			return n
		}
		p.i = save
		p.fail(p.token(b))
	case "rem":
		start := p.i
		for p.i < len(p.s) && p.s[p.i] != '\n' && p.s[p.i] != '\r' {
			p.i++
		}
		return &simple{text: p.s[start:p.i], quiet: quiet}
	}
	n := &simple{quiet: quiet}
	var t strings.Builder
	quoted := false
	for p.i < len(p.s) {
		c := p.s[p.i]
		if !quoted {
			if c == '^' {
				p.i++
				if p.peek() == '\r' {
					p.i++
				}
				if p.peek() == '\n' { // the line goes on
					p.i++
				}
				if p.i < len(p.s) {
					t.WriteByte(p.s[p.i])
					p.i++
				}
				continue
			}
			if c == '&' || c == '|' || c == '\n' || c == '\r' || c == ')' && b > 0 {
				break
			}
			if r, ok := p.redir(t.Len() == 0 || strings.HasSuffix(t.String(), " ") || strings.HasSuffix(t.String(), "\t")); ok {
				n.redir = append(n.redir, r)
				continue
			}
		} else if c == '\n' || c == '\r' {
			break
		}
		if c == '"' {
			quoted = !quoted
		}
		t.WriteByte(c)
		p.i++
	}
	n.text = t.String()
	return n
}

// redir reads a redirection if there is one here. fd says that a digit may come first.
func (p *cmdParser) redir(fd bool) (redir, bool) {
	r, i := redir{fd: -1}, p.i
	if fd && i+1 < len(p.s) && p.s[i] >= '0' && p.s[i] <= '9' && (p.s[i+1] == '>' || p.s[i+1] == '<') {
		r.fd = int(p.s[i] - '0')
		i++
	}
	if i >= len(p.s) || p.s[i] != '>' && p.s[i] != '<' {
		return r, false
	}
	r.op = p.s[i : i+1]
	if r.fd < 0 {
		r.fd = map[string]int{">": 1, "<": 0}[r.op]
	}
	i++
	if i < len(p.s) && p.s[i] == '>' && r.op == ">" {
		r.op = ">>"
		i++
	}
	if i < len(p.s) && p.s[i] == '&' {
		r.op = ">&"
		i++
	}
	p.i = i
	p.blanks()
	if r.file = p.token(1); r.file == "" {
		c := p.peek()
		if c == 0 {
			p.fail("")
		}
		p.fail(string(c))
	}
	return r, true
}

// word is the letters here, in lower case.
func (p *cmdParser) word() string {
	i := p.i
	for i < len(p.s) && i < p.i+20 && (p.s[i]|0x20 >= 'a' && p.s[i]|0x20 <= 'z') {
		i++
	}
	if i < len(p.s) && strings.IndexByte(" \t,;=(/\"\r\n", p.s[i]) < 0 {
		return ""
	}
	return strings.ToLower(p.s[p.i:i])
}

// token reads up to a blank or an operator, leaving quotes in and taking carets out.
func (p *cmdParser) token(b int) string {
	var t strings.Builder
	quoted := false
	for p.i < len(p.s) {
		c := p.s[p.i]
		if !quoted {
			if c == '^' && p.i+1 < len(p.s) {
				t.WriteByte(p.s[p.i+1])
				p.i += 2
				continue
			}
			if strings.IndexByte(" \t,;=\r\n&|<>", c) >= 0 || c == ')' && b > 0 {
				break
			}
		} else if c == '\n' {
			break
		}
		if c == '"' {
			quoted = !quoted
		}
		t.WriteByte(c)
		p.i++
	}
	return t.String()
}

func (p *cmdParser) iff(b int) node {
	n := &ifNode{}
	for {
		p.blanks()
		save := p.i
		switch t := strings.ToLower(p.token(b)); t {
		case "/i":
			n.fold = true
			continue
		case "not":
			n.not = true
			continue
		case "exist", "defined", "errorlevel", "cmdextversion":
			n.op = t
			p.blanks()
			if n.a = p.token(b); n.a == "" {
				p.fail("")
			}
		default:
			p.i = save
			n.a = p.token(b)
			for p.peek() == ' ' || p.peek() == '\t' {
				p.i++
			}
			if strings.HasPrefix(p.s[p.i:], "==") {
				p.i += 2
				n.op = "=="
			} else {
				p.blanks()
				at := p.token(b)
				n.op = strings.ToLower(at)
				if !strings.Contains(" equ neq lss leq gtr geq ", " "+n.op+" ") || n.op == "" {
					p.fail(at)
				}
			}
			p.blanks()
			if n.b = p.token(b); n.b == "" {
				p.fail(strings.Trim(string(p.peek()), "\x00"))
			}
		}
		break
	}
	n.then = p.branch(b)
	save := p.i
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
	if p.word() == "else" {
		p.i += 4
		n.els = p.branch(b)
	} else {
		p.i = save
	}
	return n
}

// branch is what follows a condition: a block, or everything to the end of the line.
func (p *cmdParser) branch(b int) node {
	p.blanks()
	if p.peek() == '(' {
		return p.pipe(b)
	}
	return p.list(b)
}

func (p *cmdParser) forr(b int) node {
	n := &forNode{}
	p.blanks()
	for p.peek() == '/' {
		t := strings.ToLower(p.token(b))
		if len(t) != 2 || strings.IndexByte("drlf", t[1]) < 0 {
			return nil
		}
		n.kind = t[1]
		p.blanks()
		if n.kind == 'f' && p.peek() == '"' || n.kind == 'r' && p.peek() != '%' {
			n.opt = strings.Trim(p.token(b), `"`)
			p.blanks()
		}
	}
	t := p.token(b)
	if len(t) == 3 && t[0] == '%' && t[1] == '%' { // a batch file's %% typed at a prompt
		t = t[1:]
	}
	if len(t) != 2 || t[0] != '%' {
		return nil
	}
	n.name = t[1]
	p.blanks()
	if p.word() != "in" {
		return nil
	}
	p.i += 2
	p.blanks()
	if p.peek() != '(' {
		return nil
	}
	p.i++
	start, quoted := p.i, false
	for ; p.i < len(p.s) && (quoted || p.s[p.i] != ')'); p.i++ {
		if p.s[p.i] == '^' && !quoted {
			p.i++
		} else if p.s[p.i] == '"' {
			quoted = !quoted
		}
	}
	if p.i >= len(p.s) {
		p.i = len(p.s)
		return nil
	}
	n.set = strings.TrimSpace(unescape(p.s[start:p.i]))
	p.i++
	p.blanks()
	if p.word() != "do" {
		return nil
	}
	p.i += 2
	n.body = p.branch(b)
	return n
}

// unescape takes the carets out of a FOR's set, which is parsed again if it is a command.
func unescape(s string) string {
	var b strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			quoted = !quoted
		}
		if s[i] == '^' && !quoted && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// cmdUnfinished reports whether a line ends inside brackets or with a caret, so that cmd.exe asks for more.
func cmdUnfinished(s string) bool {
	if strings.HasSuffix(s, "^") && !strings.HasSuffix(s, "^^") {
		return true
	}
	depth, quoted, start := 0, false, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\n':
			quoted, start = false, true
			continue
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '^':
			i++
		case c == '(' && (start || depth > 0 || strings.HasSuffix(strings.TrimRight(strings.ToLower(s[:i]), " "), "do") ||
			strings.HasSuffix(strings.TrimRight(strings.ToLower(s[:i]), " "), "else") || ifLine(s[:i])):
			depth++
		case c == ')' && depth > 0:
			depth--
		}
		start = !quoted && (c == '&' || c == '|' || c == '(') || start && (c == ' ' || c == '@')
	}
	return depth > 0
}

func ifLine(s string) bool {
	s = strings.ToLower(strings.TrimLeft(s[strings.LastIndexAny(s, "&|\n")+1:], " @("))
	return strings.HasPrefix(s, "if ") && strings.HasSuffix(s, " ")
}
