package shell

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf8"
)

// The parser reads bash, or with dash set what dash accepts. It works on bytes and stops at the first token that does
// not fit, which is the one both shells name in their messages.

type tokenKind uint8

const (
	tokEOF tokenKind = iota
	tokNewline
	tokWord
	tokOp
	tokFD // the number, or {name}, before a redirection
)

type token struct {
	kind tokenKind
	text string // an operator, or a word's source
	word *word
	line int
}

// position is what the parser expects next, which decides what a word may turn out to be.
type position uint8

const (
	atCommand position = iota // keywords, aliases and assignments
	atPrefix                  // after an assignment or redirection: no keywords
	atArg
)

// How a parse failed.
type failKind uint8

const (
	failToken failKind = iota // an unexpected token
	failEOF                   // the end of the input inside a command
	failQuote                 // or inside a quote or bracket, whose end is tok
	failWords                 // tok is the whole message
	failLoop                  // the same for the inside of for ((…)), which is near
	failHalf                  // failEOF after ((…) alone on a line, which is near
	failCond                  // the same for [[ ]]: near is the token
	failDeep                  // nested or repeated past the limits
)

type parseError struct {
	kind failKind
	tok  string
	near string
	want string // what dash expected
	line int
	// value marks an error inside a=(…), which has a status of its own.
	value bool
}

func (e *parseError) Error() string { return e.tok }

type parser struct {
	src     string
	orig    []string // the lines as they were before aliases, for messages
	pos     int
	line    int
	dash    bool
	extglob bool
	alias   func(string) (string, bool)
	warn    func(line int, s string)

	tok     token
	docs    []*redir // whose text begins on the next line
	depth   int
	work    int
	words   int    // read since the command began
	zones   []zone // aliases being read
	nests   int    // how many $( ) deep
	lists   int    // how many a=( ) deep
	aliased int    // where a word may be an alias though it is not first, after an alias that ends in a blank
	open    string // the end of the here-document that the input ended inside
	again   bool   // this is text that was parsed already: see renumber
	quote   string // the one that until found no end of
	first   int    // the number of the first line
	decl    bool   // the command is one whose operands are assignments
}

type zone struct {
	name string
	left int // how much of src was unread when it ended
}

func newParser(src string, line int, dash, extglob bool) *parser {
	return &parser{src: src, line: line, first: line, dash: dash, extglob: extglob, aliased: -1}
}

func (p *parser) fail(e parseError) {
	if e.line == 0 {
		e.line = p.tok.line
	}
	if e.kind == failEOF && p.nests > 0 && !p.dash {
		e.kind, e.tok, e.line = failQuote, ")", p.lastLine()
	}
	e.value = e.value || p.lists > 0
	panic(&e)
}

// lastLine is the number of the line where the input ends.
func (p *parser) lastLine() int {
	if strings.HasSuffix(p.src, "\n") {
		return p.line
	}
	return p.line + 1
}

// unexpected fails at the current token. want is what dash says it was expecting.
func (p *parser) unexpected(want string) {
	switch p.tok.kind {
	case tokEOF:
		p.fail(parseError{kind: failEOF, want: want, line: p.line})
	case tokNewline:
		p.fail(parseError{tok: "newline", want: want})
	}
	p.fail(parseError{tok: p.tok.text, want: want})
}

func (p *parser) enter() {
	if p.depth++; p.depth > maxNest {
		p.fail(parseError{kind: failDeep})
	}
}

func (p *parser) spend(n int) {
	if p.work += n; p.work > maxGather {
		p.fail(parseError{kind: failDeep})
	}
}

// catch runs f, returning the error it failed with.
func (p *parser) catch(f func()) (err *parseError) {
	defer func() {
		if v := recover(); v != nil {
			e, ok := v.(*parseError)
			if !ok {
				panic(v)
			}
			err = e
		}
	}()
	f()
	return nil
}

// next reads the commands of one line, or of the lines one command takes. done is set at the end of the input.
func (p *parser) next() (list []*stmt, done bool, err *parseError) {
	err = p.catch(func() {
		p.depth, p.words = 0, 0
		p.advance(atCommand)
		for p.tok.kind == tokNewline {
			p.advance(atCommand)
		}
		if p.tok.kind == tokEOF {
			done = true
			return
		}
		for {
			st := p.andOr()
			list = append(list, st)
			switch {
			case p.isOp(";"), p.isOp("&"):
				st.bg = p.tok.text == "&"
				p.advance(atCommand)
			case p.tok.kind != tokNewline && p.tok.kind != tokEOF:
				p.unexpected("")
			}
			if p.tok.kind == tokNewline || p.tok.kind == tokEOF {
				return
			}
		}
	})
	return list, done, err
}

func (p *parser) isOp(s string) bool { return p.tok.kind == tokOp && p.tok.text == s }

// isWord reports whether the token is the keyword s.
func (p *parser) isWord(s string) bool {
	return p.tok.kind == tokWord && !p.tok.word.quoted && p.tok.text == s
}

func (p *parser) newlines() {
	for p.tok.kind == tokNewline {
		p.advance(atCommand)
	}
}

var closers = []string{"then", "else", "elif", "fi", "do", "done", "esac", "}"}

// list reads commands up to a token that cannot start one. At least one is needed unless empty is set.
func (p *parser) list(empty bool) (out []*stmt) {
	p.enter()
	defer func() { p.depth-- }()
	for {
		p.newlines()
		ends := p.tok.kind == tokEOF || p.isOp(")") || p.isOp(";;") || p.isOp(";&") || p.isOp(";;&")
		for _, c := range closers {
			ends = ends || p.isWord(c)
		}
		if ends {
			if len(out) == 0 && !empty {
				if p.tok.kind == tokEOF {
					return nil // whoever called knows what is missing
				}
				p.unexpected("")
			}
			return out
		}
		st := p.andOr()
		out = append(out, st)
		switch {
		case p.isOp(";"), p.isOp("&"):
			st.bg = p.tok.text == "&"
			p.advance(atCommand)
		case p.tok.kind != tokNewline:
			return out
		default:
			st.nl = true
		}
	}
}

func (p *parser) andOr() *stmt {
	x := p.pipeline()
	for p.isOp("&&") || p.isOp("||") {
		or := p.tok.text == "||"
		p.advance(atCommand)
		p.newlines()
		y := p.pipeline()
		x = &stmt{cmd: &both{x: x, y: y, or: or}, line: x.line}
	}
	return x
}

func (p *parser) pipeline() *stmt {
	c := &pipeline{}
	line := p.tok.line
prefix:
	for {
		switch {
		case p.isWord("!"):
			c.negated = !c.negated
			p.advance(atCommand)
			if p.dash && p.isWord("!") {
				p.unexpected("")
			}
		case p.isWord("time") && !p.dash:
			c.timed = true
			p.advance(atCommand)
			if p.isWord("-p") {
				c.posix = true
				p.advance(atCommand)
			}
			if p.isWord("--") {
				p.advance(atCommand)
			}
		default:
			break prefix
		}
		c.negatedOnly = !p.dash && (p.tok.kind == tokNewline || p.tok.kind == tokEOF || p.isOp(";") || p.isOp("&") || p.isOp(")") || p.isOp("&&") || p.isOp("||"))
	}
	if c.negatedOnly {
		return &stmt{cmd: c, line: line}
	}
	x := p.command()
	c.stages = []*stmt{x}
	for p.isOp("|") || p.isOp("|&") {
		if p.tok.text == "|&" {
			x.redirs = append(x.redirs, &redir{op: ">&", fd: 2, word: &word{src: "1", parts: []part{lit("1")}}, line: p.tok.line})
		}
		p.advance(atCommand)
		p.newlines()
		x = p.command()
		c.stages = append(c.stages, x)
	}
	if len(c.stages) == 1 && !c.negated && !c.timed {
		return c.stages[0]
	}
	return &stmt{cmd: c, line: line}
}

// keyword takes the keyword s, or fails.
func (p *parser) keyword(s string) {
	if !p.isWord(s) {
		p.unexpected(s)
	}
	p.advance(atCommand)
}

// command reads a compound or simple command with its redirections.
func (p *parser) command() *stmt {
	p.enter()
	defer func() { p.depth-- }()
	st := &stmt{line: p.tok.line}
	if st.cmd = p.compound(); st.cmd == nil {
		p.simple(st)
		return st
	}
	if _, ok := st.cmd.(*funcDef); ok {
		return st
	}
	p.redirections(st, atArg)
	return st
}

// redirections reads the redirections after a compound command.
func (p *parser) redirections(st *stmt, next position) {
	for p.redirection(st, next) {
	}
}

// subshell reads ( … ). half is ((…) when that is all there is on its line, for the error if nothing closes it.
func (p *parser) subshell(half string, line int) command {
	p.advance(atCommand)
	c := &subshell{list: p.list(false)}
	if p.tok.kind == tokEOF && half != "" && p.nests == 0 {
		p.fail(parseError{kind: failHalf, near: half, line: line})
	}
	if !p.isOp(")") {
		p.unexpected(")")
	}
	p.advance(atArg)
	return c
}

// compound returns nil when the token does not begin a compound command.
func (p *parser) compound() command {
	switch {
	case p.isOp("(") && !p.dash && strings.HasPrefix(p.src[p.pos:], "("):
		if x, ok := p.doubleParen(); ok {
			p.advance(atArg)
			return &arithCmd{expr: x}
		}
		pos, line := p.pos, p.line
		p.pos++
		if _, ok := p.until(')', '('); !ok {
			p.unclosed(")", line)
		}
		half := p.src[pos-1 : p.pos]
		if rest := strings.TrimLeft(p.src[p.pos:], " \t"); rest != "" && rest[0] != '\n' {
			half = ""
		}
		p.pos, p.line = pos, line
		return p.subshell(half, line)
	case p.isOp("("):
		return p.subshell("", 0)
	case p.tok.kind != tokWord || p.tok.word.quoted:
		return nil
	}
	switch p.tok.text {
	case "{":
		p.advance(atCommand)
		c := &braced{list: p.list(false)}
		p.closing("}")
		return c
	case "if":
		return p.ifClause("fi")
	case "while", "until":
		c := &whileCmd{until: p.tok.text == "until"}
		p.advance(atCommand)
		c.cond = p.list(false)
		c.body = p.doGroup()
		return c
	case "for", "select":
		if p.tok.text == "select" && p.dash {
			return nil
		}
		return p.forClause()
	case "case":
		return p.caseClause()
	case "function":
		if p.dash {
			return nil
		}
		return p.functionClause()
	case "[[":
		if p.dash {
			return nil
		}
		return p.condClause()
	case "coproc":
		if p.dash {
			return nil
		}
		return p.coprocClause()
	case "then", "else", "elif", "fi", "do", "done", "esac", "}":
		p.unexpected("")
	}
	return nil
}

// closing takes the keyword that ends a compound command.
func (p *parser) closing(s string) {
	if !p.isWord(s) {
		p.unexpected(s)
	}
	p.advance(atArg)
}

func (p *parser) doGroup() []*stmt {
	p.newlines()
	p.keyword("do")
	l := p.list(false)
	p.closing("done")
	return l
}

func (p *parser) ifClause(end string) command {
	p.advance(atCommand)
	c := &ifCmd{cond: p.list(false)}
	p.keyword("then")
	c.then = p.list(false)
	switch {
	case p.isWord("elif"):
		p.enter()
		line := p.tok.line
		c.alt = []*stmt{{cmd: p.ifClause(end), line: line}}
		p.depth--
		return c
	case p.isWord("else"):
		p.advance(atCommand)
		c.alt = p.list(false)
	}
	p.closing(end)
	return c
}

func (p *parser) forClause() command {
	c := &forCmd{choose: p.tok.text == "select", line: p.tok.line}
	p.advance(atArg)
	if p.isOp("(") && !p.dash && !c.choose && strings.HasPrefix(p.src[p.pos:], "(") {
		return p.cStyleFor(c.line)
	}
	if p.dash && (p.tok.kind != tokWord || p.tok.word.quoted || !validName(p.tok.text)) {
		p.fail(parseError{kind: failWords, tok: "Bad for loop variable"})
	}
	if p.tok.kind != tokWord {
		p.unexpected("")
	}
	c.name = p.tok.text
	p.advance(atCommand)
	p.newlines()
	switch {
	case p.isWord("in"):
		c.in = true
		p.advance(atArg)
		for p.tok.kind == tokWord {
			c.words = append(c.words, p.tok.word)
			p.advance(atArg)
		}
		if p.tok.kind != tokNewline && !p.isOp(";") {
			p.unexpected("")
		}
		p.advance(atCommand)
	case p.isOp(";"):
		p.advance(atCommand)
	}
	c.body = p.loopBody()
	return c
}

// loopBody is do … done, or { … } which bash takes too.
func (p *parser) loopBody() []*stmt {
	p.newlines()
	if p.isWord("{") && !p.dash {
		p.advance(atCommand)
		l := p.list(false)
		p.closing("}")
		return l
	}
	return p.doGroup()
}

func (p *parser) cStyleFor(line int) command {
	c := &cforCmd{line: line}
	at := p.pos + 1
	text, ok := p.doubleParenText()
	if !ok {
		p.unexpected("")
	}
	fs := splitOutside(text, ';')
	if len(fs) != 3 {
		s := "arithmetic expression required"
		if len(fs) > 3 {
			s = "`;' unexpected"
		}
		p.fail(parseError{kind: failLoop, tok: s, near: "((" + text + "))", line: line})
	}
	for i, w := range []**word{&c.init, &c.cond, &c.post} {
		*w = p.arithWord(strings.TrimLeft(fs[i], " \t\n"))
	}
	p.spend(p.pos - at)
	p.advance(atCommand)
	if p.isOp(";") {
		p.advance(atCommand)
	}
	c.body = p.loopBody()
	return c
}

func (p *parser) caseClause() command {
	p.advance(atArg)
	if p.tok.kind != tokWord {
		p.unexpected("word")
	}
	c := &caseCmd{word: p.tok.word}
	p.advance(atCommand)
	p.newlines()
	if !p.isWord("in") {
		p.unexpected("in")
	}
	p.advance(atCommand)
	for {
		p.newlines()
		if p.isWord("esac") {
			p.advance(atArg)
			return c
		}
		if p.isOp("(") {
			p.advance(atArg)
		}
		var it caseItem
		for {
			if p.tok.kind != tokWord {
				p.unexpected(map[bool]string{true: "esac", false: ""}[p.tok.kind == tokEOF])
			}
			it.pats = append(it.pats, p.tok.word)
			p.advance(atArg)
			if !p.isOp("|") {
				break
			}
			p.advance(atArg)
		}
		if !p.isOp(")") {
			p.unexpected(")")
		}
		p.advance(atCommand)
		it.body = p.list(true)
		it.op = ";;"
		ended := p.isOp(";;") || p.isOp(";&") || p.isOp(";;&")
		if ended {
			it.op = p.tok.text
			p.advance(atCommand)
		} else if !p.isWord("esac") {
			p.unexpected(map[bool]string{true: "", false: ";;"}[p.tok.kind != tokEOF && len(it.body) == 0])
		}
		c.items = append(c.items, it)
	}
}

func (p *parser) functionClause() command {
	p.advance(atArg)
	if p.tok.kind != tokWord {
		p.unexpected("")
	}
	name := p.tok.text
	p.advance(atCommand)
	if p.isOp("(") {
		if !strings.HasPrefix(strings.TrimLeft(p.src[p.pos:], " \t"), ")") {
			return p.function(name, false) // the body is a subshell
		}
		p.advance(atArg)
		p.advance(atCommand)
	}
	return p.function(name, false)
}

// function reads the body of a function. In bash that is a compound command.
func (p *parser) function(name string, any bool) command {
	start, words := p.pos, p.words
	p.newlines()
	if any {
		return &funcDef{name: name, body: p.command(), size: p.pos - start + wordCost*(p.words-words)}
	}
	st := &stmt{line: p.tok.line}
	p.enter()
	if st.cmd = p.compound(); st.cmd == nil {
		p.unexpected("")
	}
	p.depth--
	p.redirections(st, atArg)
	return &funcDef{name: name, body: st, size: p.pos - start + wordCost*(p.words-words)}
}

func (p *parser) coprocClause() command {
	p.advance(atCommand)
	c := &coproc{name: "COPROC"}
	st := &stmt{line: p.tok.line}
	if st.cmd = p.compound(); st.cmd != nil {
		p.redirections(st, atArg)
		c.body = st
		return c
	}
	if p.tok.kind == tokWord && !p.tok.word.quoted && validName(p.tok.text) {
		// coproc NAME { …; } names it; anything else is a simple command.
		rest := strings.TrimLeft(p.src[p.pos:], " \t")
		for _, k := range []string{"{", "(", "while", "until", "for", "if", "case", "[[", "select"} {
			if after, ok := strings.CutPrefix(rest, k); ok && (k == "(" || after != "" && strings.ContainsRune(" \t\n(", rune(after[0]))) {
				c.name = p.tok.text
				p.advance(atCommand)
				st.cmd = p.compound()
				p.redirections(st, atArg)
				c.body = st
				return c
			}
		}
	}
	p.simple(st)
	c.body = st
	return c
}

// assigners are the builtins whose operands may be assignments.
var assigners = map[string]bool{"declare": true, "typeset": true, "local": true, "export": true, "readonly": true, "alias": true, "eval": true}

func (p *parser) simple(st *stmt) {
	c := &simple{}
	st.cmd = c
	outer := p.decl
	p.decl = false
	defer func() { p.decl = outer }()
	next, first := atPrefix, !p.dash
	for {
		if n := len(c.words) + len(c.assigns) + len(st.redirs); first && n > 0 {
			// bash numbers a command by where it had read to when it knew that this was one: past its second token.
			first = false
			if st.line = p.line; p.tok.kind == tokNewline {
				st.line--
			}
			if len(st.redirs) > 0 {
				st.line = st.redirs[0].line
			}
		}
		switch {
		case p.tok.kind == tokWord:
			w := p.tok.word
			if len(c.words) == 0 && w.assign != nil {
				if first {
					first, st.line = false, p.line
				}
				c.assigns = append(c.assigns, w.assign)
				p.advance(atPrefix)
				continue
			}
			c.words = append(c.words, w)
			if len(c.words) == 1 {
				next = atArg
				p.decl = assigners[w.src] && (!p.dash || w.src == "local" || w.src == "export" || w.src == "readonly")
			}
			p.advance(atArg)
			if len(c.words) == 1 && p.isOp("(") && len(c.assigns) == 0 && len(st.redirs) == 0 {
				p.advance(atArg)
				if !p.isOp(")") {
					p.unexpected(")")
				}
				if p.dash && (w.quoted || !validName(w.src)) {
					p.fail(parseError{kind: failWords, tok: "Bad function name"})
				}
				p.decl = outer
				p.advance(atCommand)
				st.cmd = p.function(w.src, p.dash)
				return
			}
		case p.redirection(st, next):
		default:
			if len(c.words) == 0 && len(c.assigns) == 0 && len(st.redirs) == 0 {
				p.unexpected("")
			}
			return
		}
	}
}

var redirOps = []string{"<", ">", ">>", ">|", "<>", ">&", "<&", "&>", "&>>", "<<", "<<-", "<<<"}

// redirection takes one, reporting whether there was one.
func (p *parser) redirection(st *stmt, next position) bool {
	rd := &redir{fd: -1, line: p.tok.line}
	if p.tok.kind == tokFD {
		if p.tok.text[0] == '{' {
			rd.fdVar = strings.Trim(p.tok.text, "{}")
		} else if rd.fd = atoi(p.tok.text); len(p.tok.text) > 9 {
			rd.fd = 1 << 30
		}
		p.advance(atArg)
	} else if p.tok.kind != tokOp || !slices.Contains(redirOps, p.tok.text) {
		return false
	}
	rd.op = p.tok.text
	decl := p.decl
	p.decl = false
	p.advance(atArg)
	p.decl = decl
	if p.tok.kind != tokWord {
		p.unexpected("")
	}
	rd.word = p.tok.word
	if rd.op == "<<" || rd.op == "<<-" {
		rd.doc = &hereDoc{end: unquoteWord(rd.word), raw: rd.word.quoted}
		p.docs = append(p.docs, rd)
	}
	st.redirs = append(st.redirs, rd)
	p.advance(next)
	return true
}

// unquoteWord is a here-document's delimiter as it appears at its end.
func unquoteWord(w *word) string {
	var b strings.Builder
	var add func([]part)
	add = func(ps []part) {
		for _, x := range ps {
			switch x := x.(type) {
			case lit:
				b.WriteString(string(x))
			case quoted:
				b.WriteString(string(x))
			case dquote:
				add(x)
			case *param:
				b.WriteString(x.src)
			case *cmdSub:
				b.WriteString(x.src)
			}
		}
	}
	add(w.parts)
	return b.String()
}

// heredocs reads the text of the here-documents whose line has just ended.
func (p *parser) heredocs() {
	docs := p.docs
	p.docs = nil
	for _, rd := range docs {
		var b strings.Builder
		for {
			if p.pos >= len(p.src) {
				p.open = or(rd.doc.end, " ")
				if p.warn != nil {
					p.warn(max(p.line-1, p.first), "here-document at line "+itoa(rd.line)+" delimited by end-of-file (wanted `"+rd.doc.end+"')")
				}
				break
			}
			l, more := p.src[p.pos:], false
			if i := strings.IndexByte(l, '\n'); i >= 0 {
				l, more = l[:i], true
			}
			p.pos += len(l)
			if more {
				p.pos++
				p.line++
			}
			if rd.op == "<<-" {
				l = strings.TrimLeft(l, "\t")
			}
			if l == rd.doc.end {
				break
			}
			b.WriteString(l)
			if !rd.doc.raw && trailingBackslash(l) && more { // the next line is part of this one
				s := b.String()
				b.Reset()
				b.WriteString(s[:len(s)-1])
				continue
			}
			if more {
				b.WriteByte('\n')
			}
		}
		rd.doc.body = b.String()
	}
}

var operators = []string{";;&", "<<<", "<<-", "&>>", ";;", ";&", "&&", "||", "|&", "&>", ">>", "<<", ">&", "<&", ">|", "<>", ";", "&", "|", "(", ")", "<", ">"}

var dashLacks = map[string]bool{";;&": true, ";&": true, "<<<": true, "&>>": true, "|&": true, "&>": true}

// advance reads the next token. as is what a word there may be.
func (p *parser) advance(as position) {
	for {
		p.blanks()
		p.tok = token{line: p.line}
		if p.pos >= len(p.src) {
			if len(p.docs) > 0 {
				p.heredocs()
			}
			return
		}
		c := p.src[p.pos]
		if c == '\n' {
			p.pos++
			p.line++
			p.tok.kind, p.tok.text = tokNewline, "\n"
			if len(p.docs) > 0 {
				p.heredocs()
			}
			return
		}
		if (c == '<' || c == '>') && !p.dash && strings.HasPrefix(p.src[p.pos+1:], "(") {
			break
		}
		if strings.IndexByte(";&|()<>", c) >= 0 {
			for _, o := range operators {
				if strings.HasPrefix(p.src[p.pos:], o) && (!p.dash || !dashLacks[o]) {
					p.pos += len(o)
					p.tok.kind, p.tok.text = tokOp, o
					return
				}
			}
		}
		if p.descriptor() {
			return
		}
		if p.expandAlias(as) {
			continue
		}
		break
	}
	w := p.word(as)
	p.tok.kind, p.tok.word, p.tok.text = tokWord, w, w.src
}

// blanks skips spaces, comments and line continuations.
func (p *parser) blanks() {
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == ' ' || c == '\t':
			p.pos++
		case c == '\\' && strings.HasPrefix(p.src[p.pos+1:], "\n"):
			p.pos += 2
			p.line++
		case c == '#':
			i := strings.IndexByte(p.src[p.pos:], '\n')
			if i < 0 {
				i = len(p.src) - p.pos
			}
			p.pos += i
		default:
			return
		}
	}
}

// descriptor takes digits, or {name}, right before a redirection.
func (p *parser) descriptor() bool {
	s := p.src[p.pos:]
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 && s[0] == '{' && !p.dash {
		if j := strings.IndexByte(s[:min(len(s), 256)], '}'); j > 1 && validName(s[1:j]) {
			i = j + 1
		}
	}
	if i == 0 || i >= len(s) || s[i] != '<' && s[i] != '>' || strings.HasPrefix(s[i+1:], "(") && !p.dash {
		return false
	}
	p.tok.kind, p.tok.text = tokFD, s[:i]
	p.pos += i
	return true
}

// expandAlias replaces a word that is an alias with its value, which is then read as if it had been typed.
func (p *parser) expandAlias(as position) bool {
	if p.alias == nil || as == atArg && p.pos != p.aliased {
		return false
	}
	n := strings.IndexAny(p.src[p.pos:], " \t\n;&|()<>\\'\"`$")
	if n < 0 {
		n = len(p.src) - p.pos
	}
	name := p.src[p.pos : p.pos+n]
	if n == 0 || p.pos+n < len(p.src) && strings.IndexByte("\\'\"`$", p.src[p.pos+n]) >= 0 {
		return false
	}
	left := len(p.src) - p.pos
	p.zones = slices.DeleteFunc(p.zones, func(z zone) bool { return left <= z.left })
	for _, z := range p.zones {
		if z.name == name {
			return false
		}
	}
	val, ok := p.alias(name)
	if !ok {
		return false
	}
	if p.orig == nil {
		p.orig = strings.Split(p.src, "\n")
	}
	rest := p.src[p.pos+n:]
	before := "" // inside $( ) the word around it is still being read
	if p.nests > 0 {
		before = p.src[:p.pos]
	}
	p.spend(len(before) + len(rest) + len(val))
	p.zones = append(p.zones, zone{name, len(rest)})
	p.src = before + val + rest
	p.pos, p.aliased = len(before), -1
	if strings.HasSuffix(val, " ") || strings.HasSuffix(val, "\t") {
		p.aliased = len(p.src) - len(strings.TrimLeft(rest, " \t"))
	}
	return true
}

// count counts a word, or as much syntax as one takes.
func (p *parser) count() {
	if p.words++; p.words > maxFields {
		p.fail(parseError{kind: failDeep})
	}
}

// word reads a word.
func (p *parser) word(as position) *word {
	p.count()
	w := &word{}
	from := p.pos
	p.parts(w, func(c byte) bool { return strings.IndexByte(" \t\n;&|()<>", c) >= 0 }, wordMode{assign: as != atArg || p.decl, top: true})
	if w.src == "" {
		w.src = p.src[from:p.pos]
	}
	return w
}

// wordMode says what is special in the text being read.
type wordMode struct {
	assign  bool // name=(…) and name[…]= may begin it
	top     bool // a word of a command, where ( ) and < > end it
	inQuote bool // inside "…": only $ ` \ and " are special
	inBrace bool // the operand of ${…}: \} is }
	single  bool // '…' quotes even inside "…", as in ${x#'…'}
	arith   bool // " is dropped
	doc     bool // a here-document: " is ordinary
	regex   bool // the right side of =~: ( ) and | belong to it
	extglob bool // !(…) and the like, whatever shopt says
}

// parts reads parts into w until stop says so, or the end of the input. It leaves p.pos at what stopped it.
func (p *parser) parts(w *word, stop func(byte) bool, m wordMode) {
	var text []byte
	var src strings.Builder
	changed := false // w.src differs from the input
	from, parens := p.pos, 0
	flush := func() {
		if len(text) > 0 {
			w.parts = append(w.parts, lit(text))
			text = nil
		}
	}
	add := func(x part) {
		n := len(w.parts) / 4
		flush()
		if w.parts = append(w.parts, x); len(w.parts)/4 > n {
			p.count()
		}
	}
	splice := func(at int, s string) { // the source from at to here is shown as s
		changed = true
		src.WriteString(p.src[from:at])
		src.WriteString(s)
		from = p.pos
	}
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		pipe := m.top && !p.dash && (c == '<' || c == '>') && strings.HasPrefix(p.src[p.pos+1:], "(")
		if parens == 0 && stop(c) && !pipe {
			break
		}
		at := p.pos
		next := byte(0)
		if p.pos+1 < len(p.src) {
			next = p.src[p.pos+1]
		}
		switch {
		case c == '\\':
			p.pos++
			switch {
			case next == '\n':
				p.pos++
				p.line++
				splice(at, "")
			case p.pos == len(p.src):
				text = append(text, '\\')
			case m.regex && !m.inQuote:
				p.pos++
				add(quoted(p.src[at+1 : p.pos]))
			case (m.inQuote || m.doc || m.arith) && strings.IndexByte("$`\\", next) < 0 && (next != '"' || m.doc) && (next != '}' || !m.inBrace):
				text = append(text, '\\')
			default:
				_, n := utf8.DecodeRuneInString(p.src[p.pos:])
				p.pos += n
				w.quoted = true
				add(quoted(p.src[at+1 : p.pos]))
			}
		case c == '\'' && (!m.inQuote && !m.doc && !m.arith || m.single):
			line := p.line
			i := strings.IndexByte(p.src[p.pos+1:], '\'')
			if i < 0 {
				p.fail(parseError{kind: failQuote, tok: "'", line: line})
			}
			s := p.src[p.pos+1 : p.pos+1+i]
			p.line += strings.Count(s, "\n")
			p.pos += i + 2
			w.quoted = true
			add(quoted(s))
		case c == '"' && !m.doc:
			if m.arith && !m.inBrace {
				p.pos++
				continue
			}
			w.quoted = true
			d, shown := p.doubleQuoted()
			add(d)
			if shown != p.src[at:p.pos] {
				splice(at, shown)
			}
		case c == '`':
			add(p.backquoted(m.inQuote || m.doc))
		case c == '$':
			x, shown := p.dollar(m)
			if s, ok := x.(lit); ok {
				text = append(text, s...)
			} else {
				if _, ok := x.(quoted); ok {
					w.quoted = true
				}
				if _, ok := x.(dquote); ok {
					w.quoted = true
				}
				add(x)
			}
			if shown != p.src[at:p.pos] {
				splice(at, shown)
			}
		case m.top && (c == '<' || c == '>') && next == '(':
			p.pos += 2
			line := p.line
			list := p.nested()
			shown := string(c) + "(" + showSub(list) + ")"
			list, line = p.renumber(list, shown, line)
			add(&procSub{list: list, out: c == '>', src: shown, line: line})
			splice(at, shown)
		case !m.inQuote && next == '(' && strings.IndexByte("?*+@!", c) >= 0 && (p.extglob || m.extglob) && !p.dash && !m.doc && !m.arith && !m.regex:
			text = append(text, c, '(')
			p.pos += 2
			flush()
			p.extPattern(w, m)
			if p.pos >= len(p.src) {
				p.fail(parseError{kind: failQuote, tok: ")", line: p.line})
			}
			text = append(text, ')')
			p.pos++
		case m.regex && (c == '(' || c == ')'):
			if c == '(' {
				parens++
			} else {
				parens--
			}
			text = append(text, c)
			p.pos++
		case c == '[' && m.assign && len(w.parts) == 0 && !p.dash && named(text, true):
			if a, ok := p.subscripted(string(text), m); ok {
				w.assign, w.parts, text = a, nil, nil
				w.src = a.src
				return
			}
			text = append(text, c)
			p.pos++
		case c == '=' && m.assign && w.assign == nil && len(w.parts) == 0 && named(text, p.dash):
			name, add := strings.CutSuffix(string(text), "+")
			a := &assign{name: name, add: add}
			p.pos++
			if next == '(' && !p.dash {
				from := p.pos
				if p.compoundValue(a); p.pos < len(p.src) && !stop(p.src[p.pos]) { // a=(b)c is the text (b)c
					list := p.src[from:p.pos]
					v := &word{}
					if p.parts(v, stop, wordMode{top: true}); v.src == "" {
						v.src = p.src[from+len(list) : p.pos]
					}
					v.src, v.parts = list+v.src, append([]part{lit(list)}, v.parts...)
					*a = assign{name: name, add: add, value: v, src: string(text) + "=" + v.src}
					w.assign, w.src, w.parts = a, a.src, nil
					return
				}
				a.src = string(text) + "=(" + showElems(a.elems) + ")"
				w.assign, w.src, w.parts = a, a.src, nil
				return
			}
			w.assign = a
			text = append(text, c)
			flush()
			v := &word{}
			p.parts(v, stop, wordMode{top: true})
			if v.src == "" {
				v.src = p.src[at+1 : p.pos]
			}
			a.value = v
			a.src = string(w.parts[0].(lit)) + v.src
			w.parts = append(w.parts, v.parts...)
			w.src, w.quoted = a.src, v.quoted
			return
		default:
			if c == '\n' {
				p.line++
			}
			text = append(text, c)
			p.pos++
		}
	}
	flush()
	if changed {
		src.WriteString(p.src[from:p.pos])
		w.src = src.String()
	}
}

// named reports whether s is a name, or without dash a name and a plus: the start of an assignment.
// It is asked at each bracket and equals sign of a word, so it does not copy what it is given.
func named(s []byte, dash bool) bool {
	if t, ok := bytes.CutSuffix(s, []byte("+")); ok && !dash {
		s = t
	}
	return validName(s)
}

// extPattern reads the inside of !(a|b) as text, up to its closing bracket.
func (p *parser) extPattern(w *word, m wordMode) {
	p.enter()
	defer func() { p.depth-- }()
	sub := &word{}
	m.top, m.assign = false, false
	depth := 0
	p.parts(sub, func(c byte) bool {
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return true
			}
			depth--
		}
		return false
	}, m)
	w.parts = append(w.parts, sub.parts...)
	w.quoted = w.quoted || sub.quoted
}

// doubleQuoted reads "…". shown is its source with the commands in it laid out as bash does.
func (p *parser) doubleQuoted() (d dquote, shown string) {
	p.enter()
	defer func() { p.depth-- }()
	line := p.line
	p.pos++
	in := &word{}
	from := p.pos
	p.parts(in, func(c byte) bool { return c == '"' }, wordMode{inQuote: true})
	if p.pos >= len(p.src) {
		p.fail(parseError{kind: failQuote, tok: `"`, line: line})
	}
	if in.src == "" {
		in.src = p.src[from:p.pos]
	}
	p.pos++
	return in.parts, `"` + in.src + `"`
}

// backquoted reads `…`.
func (p *parser) backquoted(inQuote bool) part {
	line, at := p.line, p.pos
	var b strings.Builder
	for i := p.pos + 1; i < len(p.src); i++ {
		c := p.src[i]
		switch {
		case c == '`':
			p.pos = i + 1
			return &cmdSub{src: b.String(), back: true, line: line}
		case c == '\\' && i+1 < len(p.src):
			i++
			if n := p.src[i]; n == '\n' {
				p.line++
				continue
			} else if n != '$' && n != '`' && n != '\\' && (n != '"' || !inQuote) {
				b.WriteByte('\\')
			}
			b.WriteByte(p.src[i])
			continue
		case c == '\n':
			p.line++
		}
		b.WriteByte(c)
	}
	p.pos = at
	p.fail(parseError{kind: failQuote, tok: "`", line: line})
	return nil
}

// dollar reads what $ begins. A $ that begins nothing is a lit.
func (p *parser) dollar(m wordMode) (x part, shown string) {
	at := p.pos
	rest := p.src[at+1:]
	p.pos++
	c := byte(0)
	if rest != "" {
		c = rest[0]
	}
	switch {
	case c == '(':
		return p.parenSub()
	case c == '{':
		return p.braceParam(m.inQuote || m.doc || m.arith)
	case c == '[' && !p.dash:
		p.pos++
		text, ok := p.until(']', '[')
		if !ok {
			p.unclosed("]", p.line)
		}
		return &arithSub{expr: p.arithWord(text), old: true}, p.src[at:p.pos]
	case c == '\'' && !m.inQuote && !m.doc && !m.arith && !p.dash:
		s := rest[1:]
		i := 0
		for i < len(s) && s[i] != '\'' {
			if s[i] == '\\' {
				i++
			}
			i++
		}
		if i >= len(s) {
			p.fail(parseError{kind: failQuote, tok: "'", line: p.line})
		}
		p.pos += i + 2
		p.line += strings.Count(s[:i], "\n")
		out := ansiC(s[:i])
		return quoted(out), quoteSingle(out)
	case c == '"' && !m.inQuote && !m.doc && !m.arith && !p.dash:
		d, s := p.doubleQuoted()
		return d, s
	}
	n := 0
	switch {
	case c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z':
		for n < len(rest) && nameByte(rest[n]) {
			n++
		}
	case c >= '0' && c <= '9', c != 0 && strings.IndexByte("@*#?-$!", c) >= 0:
		n = 1
	default:
		return lit("$"), "$"
	}
	p.pos += n
	return &param{name: rest[:n], src: "$" + rest[:n]}, "$" + rest[:n]
}

func nameByte(c byte) bool {
	return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9'
}

// nested reads the commands of $(…) or <(…), up to and with the closing bracket.
func (p *parser) nested() []*stmt {
	tok, docs, line := p.tok, p.docs, p.line
	decl := p.decl
	p.docs, p.decl = nil, false
	p.nests++
	p.enter()
	p.advance(atCommand)
	list := p.list(true)
	p.depth--
	p.nests--
	if !p.isOp(")") {
		if p.tok.kind == tokEOF {
			if !p.dash {
				line = p.lastLine()
			}
			p.fail(parseError{kind: failQuote, tok: ")", line: line})
		}
		p.unexpected("")
	}
	p.tok, p.docs, p.decl = tok, append(docs, p.docs...), decl
	return list
}

// parenSub reads $(…) or $((…)). p.pos is at the bracket.
func (p *parser) parenSub() (part, string) {
	at := p.pos - 1
	if strings.HasPrefix(p.src[p.pos:], "((") {
		line := p.line
		p.pos++
		if text, ok := p.doubleParenText(); ok {
			return &arithSub{expr: p.arithWord(text)}, p.src[at:p.pos]
		}
		if p.dash {
			p.fail(parseError{kind: failQuote, tok: "))"})
		}
		p.pos, p.line = at+2, line
		if _, ok := p.until(')', '('); !ok {
			p.unclosed(")", line)
		}
		p.pos, p.line = at+1, line
	}
	line := p.line
	p.pos++
	list := p.nested()
	s := "$(" + showSub(list) + ")"
	list, line = p.renumber(list, s, line)
	return &cmdSub{list: list, src: s, line: line}, s
}

// renumber gives the commands of a substitution the lines they have in its text as bash lays it out, for that is what it
// runs, and counts from the line of the command around it.
func (p *parser) renumber(list []*stmt, shown string, line int) ([]*stmt, int) {
	if p.nests > 0 || p.again || p.dash || p.line == line && !strings.Contains(shown, "\n") {
		return list, line
	}
	q := p.sub(shown)
	q.line, q.first, q.again = 1, 1, true
	q.pos = 2
	var l []*stmt
	err := q.catch(func() { l = q.nested() })
	if p.work, p.words = q.work, q.words; err != nil {
		return list, line
	}
	return l, 1
}

// doubleParen reads ((…)) as arithmetic. It reports false, having moved nothing, when the two brackets are not closed
// together: ( (a); b ).
func (p *parser) doubleParen() (*word, bool) {
	text, ok := p.doubleParenText()
	if !ok {
		return nil, false
	}
	return p.arithWord(text), true
}

// doubleParenText is the text of ((…)); p.pos is at the second bracket.
func (p *parser) doubleParenText() (string, bool) {
	pos, line := p.pos, p.line
	p.pos++
	text, ok := p.until(')', '(')
	if ok && strings.HasPrefix(p.src[p.pos:], ")") {
		p.pos++
		return text, true
	}
	p.pos, p.line = pos, line
	return "", false
}

// until takes text up to the closing bracket that matches one already read, minding quotes.
func (p *parser) until(closing, opening byte) (string, bool) {
	from := p.pos
	depth := 0
	s := p.src
	i := p.pos
	p.quote = ""
	defer func() { p.spend(i - from + 1) }()
	for ; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			i++
		case '\'', '"', '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' && c != '\'' {
					j++
				}
				j++
			}
			if i = j; j >= len(s) {
				p.quote = string(c)
			}
		case opening:
			depth++
		case closing:
			if depth == 0 {
				text := s[from:i]
				p.line += strings.Count(text, "\n")
				p.pos = i + 1
				return text, true
			}
			depth--
		}
	}
	return "", false
}

// unclosed is what until did not find: end, or that of a quote that began before it.
func (p *parser) unclosed(end string, line int) {
	p.fail(parseError{kind: failQuote, tok: or(p.quote, end), line: line})
}

// sub is a parser for text taken from this one's.
func (p *parser) sub(text string) *parser {
	q := newParser(text, p.line-strings.Count(text, "\n"), p.dash, p.extglob)
	q.depth, q.work, q.words = p.depth, p.work+len(text), p.words
	if q.depth++; q.depth > maxNest || q.work > maxGather {
		p.fail(parseError{kind: failDeep})
	}
	return q
}

// arithWord parses an arithmetic expression as far as its expansions go; its meaning is worked out each time it is run.
func (p *parser) arithWord(text string) *word {
	q := p.sub(text)
	w := &word{}
	q.parts(w, func(byte) bool { return false }, wordMode{arith: true})
	p.work, p.words = q.work, q.words
	w.src = text
	return w
}

// subscripted reads name[index]= or name[index]+= with its value. p.pos is at the bracket.
func (p *parser) subscripted(name string, m wordMode) (*assign, bool) {
	at, line, start := p.pos, p.line, p.pos-len(name)
	p.pos++
	text, ok := p.until(']', '[')
	a := &assign{name: name}
	rest := p.src[p.pos:]
	switch {
	case !ok:
	case strings.HasPrefix(rest, "="):
		p.pos++
	case strings.HasPrefix(rest, "+="):
		p.pos += 2
		a.add = true
	default:
		ok = false
	}
	if !ok {
		p.pos, p.line = at, line
		return nil, false
	}
	a.index = p.subscript(text)
	head := p.src[start:p.pos]
	a.value = &word{}
	from := p.pos
	p.parts(a.value, func(c byte) bool { return strings.IndexByte(" \t\n;&|()<>", c) >= 0 }, wordMode{top: true})
	if a.value.src == "" {
		a.value.src = p.src[from:p.pos]
	}
	a.src = head + a.value.src
	return a, true
}

// subscript parses the text between square brackets.
func (p *parser) subscript(text string) *word {
	q := p.sub(text)
	w := &word{}
	q.parts(w, func(byte) bool { return false }, wordMode{})
	p.work, p.words = q.work, q.words
	w.src = text
	return w
}

// compoundValue reads (a b [2]=c). p.pos is at the opening bracket.
func (p *parser) compoundValue(a *assign) {
	a.array = true
	p.enter()
	defer func() { p.depth-- }()
	tok, decl, line := p.tok, p.decl, p.line
	p.decl = false
	p.lists++
	p.pos++
	for {
		p.blanks()
		if p.pos >= len(p.src) {
			p.fail(parseError{kind: failQuote, tok: ")", line: line})
		}
		if p.src[p.pos] == '\n' {
			p.pos++
			p.line++
			continue
		}
		if p.src[p.pos] == ')' {
			p.pos++
			p.lists--
			p.tok, p.decl = tok, decl
			return
		}
		var e elem
		at := p.pos
		if p.src[p.pos] == '[' {
			p.pos++
			text, ok := p.until(']', '[')
			rest := p.src[p.pos:]
			switch {
			case ok && strings.HasPrefix(rest, "="):
				p.pos++
				e.index = p.subscript(text)
			case ok && strings.HasPrefix(rest, "+="):
				p.pos += 2
				e.index, e.add = p.subscript(text), true
			default:
				p.pos = at
			}
		}
		if e.index != nil && (p.pos >= len(p.src) || strings.IndexByte(" \t\n)", p.src[p.pos]) >= 0) {
			e.value = &word{}
			a.elems = append(a.elems, e)
			continue
		}
		c := p.src[p.pos]
		pipe := (c == '<' || c == '>') && strings.HasPrefix(p.src[p.pos+1:], "(")
		if strings.IndexByte(";&|(<>", c) >= 0 && !pipe {
			p.advance(atArg)
			p.fail(parseError{tok: p.tok.text, value: true})
		}
		e.value = p.word(atArg)
		a.elems = append(a.elems, e)
	}
}

// splitOutside splits s at c where it is not inside brackets or quotes.
func splitOutside(s string, c byte) []string {
	var out []string
	from, depth := 0, 0
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch b := s[i]; {
		case b == '\\':
			i++
		case quote != 0:
			if b == quote {
				quote = 0
			}
		case b == '\'' || b == '"' || b == '`':
			quote = b
		case b == '(' || b == '[' || b == '{':
			depth++
		case b == ')' || b == ']' || b == '}':
			depth--
		case b == c && depth <= 0:
			out = append(out, s[from:i])
			from = i + 1
		}
	}
	return append(out, s[from:])
}

// specials are the parameters named by a sign.
const specials = "@*#?-$!"

// braceParam reads ${…}; p.pos is at the brace. Anything it cannot make sense of is a bad substitution, which is an
// error only when it is expanded.
func (p *parser) braceParam(inQuote bool) (part, string) {
	p.enter()
	defer func() { p.depth-- }()
	at, line := p.pos-1, p.line
	p.pos++
	x := &param{}
	show := ""
	if p.paramBody(x, inQuote, &show) {
		x.src = p.src[at:p.pos]
		if show != "" {
			show = "${" + show + "}"
		} else {
			show = x.src
		}
		return x, show
	}
	p.pos, p.line = at+2, line
	if _, ok := p.until('}', '{'); !ok {
		p.unclosed("}", line)
	}
	s := p.src[at:p.pos]
	return &param{src: s, bad: true}, s
}

// peek returns the byte n past the current one, or 0.
func (p *parser) peek(n int) byte {
	if p.pos+n < len(p.src) {
		return p.src[p.pos+n]
	}
	return 0
}

// paramBody reads the inside of ${…} and its end. show is set when the text to display differs from the source.
func (p *parser) paramBody(x *param, inQuote bool, show *string) bool {
	from := p.pos
	switch c := p.peek(0); {
	case c == '#' && p.peek(1) != '}' && (strings.IndexByte(":-?#%=+/", p.peek(1)) < 0 || p.peek(1) == 0 || p.peek(2) == '}'):
		x.length = true
		p.pos++
	case c == '!' && !p.dash && p.peek(1) != '}' && strings.IndexByte(":-?=+/", p.peek(1)) < 0:
		x.indirect = true
		p.pos++
	}
	n := p.pos
	switch c := p.peek(0); {
	case c >= '0' && c <= '9':
		for p.peek(0) >= '0' && p.peek(0) <= '9' {
			p.pos++
		}
	case nameByte(c):
		for nameByte(p.peek(0)) {
			p.pos++
		}
	case c != 0 && strings.IndexByte(specials, c) >= 0:
		p.pos++
	default:
		return false
	}
	x.name = p.src[n:p.pos]
	if p.peek(0) == '[' && !p.dash && validName(x.name) {
		line := p.line
		p.pos++
		text, ok := p.until(']', '[')
		if !ok {
			p.line = line
			return false
		}
		x.index = p.subscript(text)
	}
	end := func() bool {
		if p.peek(0) != '}' {
			return false
		}
		p.pos++
		return true
	}
	if x.length {
		return end()
	}
	if x.indirect && x.index == nil && (p.peek(0) == '*' || p.peek(0) == '@') && p.peek(1) == '}' {
		x.names = p.peek(0)
		p.pos += 2
		return true
	}
	c, d := p.peek(0), p.peek(1)
	switch {
	case c == '}':
		return end()
	case c == ':' && strings.IndexByte("-=?+", d) >= 0 && d != 0:
		x.op = p.src[p.pos : p.pos+2]
	case strings.IndexByte("-=?+", c) >= 0 && c != 0:
		x.op = string(c)
	case (c == '#' || c == '%') && d == c:
		x.op = p.src[p.pos : p.pos+2]
	case c == '#' || c == '%':
		x.op = string(c)
	case p.dash:
		return false
	case c == ':':
		p.pos++
		return p.sliceOf(x)
	case c == '/' && (d == '/' || d == '#' || d == '%'):
		x.op = p.src[p.pos : p.pos+2]
	case c == '/':
		x.op = "/"
	case (c == '^' || c == ',' || c == '~') && d == c:
		x.op = p.src[p.pos : p.pos+2]
	case c == '^' || c == ',' || c == '~':
		x.op = string(c)
	case c == '@' && p.peek(2) == '}' && strings.IndexByte("QEPAaKkUuL", d) >= 0:
		x.op = p.src[p.pos : p.pos+2]
		p.pos += 3
		return true
	default:
		return false
	}
	p.pos += len(x.op)
	head := p.src[from:p.pos]
	pattern := strings.IndexByte("#%/^,~", x.op[0]) >= 0
	m := wordMode{inQuote: inQuote, inBrace: true, single: pattern}
	x.arg = &word{}
	first := x.op[0] == '/' && p.peek(0) == '/' // ${x////_}: the pattern is a slash
	at, start := p.pos, p.pos
	p.parts(x.arg, func(c byte) bool {
		return c == '}' || c == '/' && x.op[0] == '/' && (!first || p.pos != start)
	}, m)
	shown := head + p.shown(x.arg, at)
	differs := x.arg.src != ""
	if x.op[0] == '/' && p.peek(0) == '/' {
		p.pos++
		at = p.pos
		x.repl = &word{}
		p.parts(x.repl, func(c byte) bool { return c == '}' }, m)
		shown += "/" + p.shown(x.repl, at)
		differs = differs || x.repl.src != ""
	}
	if !end() {
		p.fail(parseError{kind: failQuote, tok: "}", line: p.line})
	}
	if differs {
		*show = shown
	}
	return true
}

func (p *parser) shown(w *word, from int) string {
	if w.src != "" {
		return w.src
	}
	return p.src[from:p.pos]
}

// sliceOf reads offset and length of ${x:offset:length}.
func (p *parser) sliceOf(x *param) bool {
	text, ok := p.until('}', '{')
	if !ok {
		return false
	}
	x.op = ":"
	depth, cut := 0, -1
	for i := 0; i < len(text) && cut < 0; i++ {
		switch text[i] {
		case '\\':
			i++
		case '(', '[', '{', '?':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				cut = i
			} else {
				depth--
			}
		}
	}
	if cut >= 0 {
		x.repl = p.arithWord(text[cut+1:])
		text = text[:cut]
	}
	x.arg = p.arithWord(text)
	return true
}

// condClause reads [[ … ]].
func (p *parser) condClause() command {
	p.enter()
	defer func() { p.depth-- }()
	line := p.tok.line
	p.advance(atArg)
	x := p.condOr(line)
	if !p.isWord("]]") {
		if p.tok.kind == tokEOF {
			p.condEOF(line)
		}
		p.condFail("syntax error in conditional expression: unexpected token `" + p.name() + "'")
	}
	p.advance(atArg)
	return &condCmd{x: x}
}

func (p *parser) condEOF(line int) {
	p.fail(parseError{kind: failEOF, tok: "unexpected EOF while looking for `]]'", line: line})
}

func (p *parser) name() string {
	if p.tok.kind == tokNewline || p.tok.kind == tokEOF {
		return "newline"
	}
	return p.tok.text
}

func (p *parser) condNewlines() {
	for p.tok.kind == tokNewline {
		p.advance(atArg)
	}
}

func (p *parser) condOr(line int) *cond {
	x := p.condAnd(line)
	for p.isOp("||") {
		p.advance(atArg)
		x = &cond{op: "||", x: x, y: p.condAnd(line)}
	}
	return x
}

func (p *parser) condAnd(line int) *cond {
	x := p.condTerm(line)
	for p.isOp("&&") {
		p.advance(atArg)
		x = &cond{op: "&&", x: x, y: p.condTerm(line)}
	}
	return x
}

func (p *parser) condFail(said string) {
	p.fail(parseError{kind: failCond, tok: said, near: p.nearby()})
}

func (p *parser) condTerm(line int) *cond {
	p.enter()
	defer func() { p.depth-- }()
	p.condNewlines()
	switch {
	case p.tok.kind == tokEOF:
		p.condEOF(line)
	case p.isOp("("):
		p.advance(atArg)
		x := p.condOr(line)
		p.condNewlines()
		if !p.isOp(")") {
			if p.tok.kind == tokEOF {
				p.condEOF(line)
			}
			p.condFail("unexpected token `" + p.name() + "', expected `)'")
		}
		p.advance(atArg)
		p.condNewlines()
		return &cond{op: "(", x: x}
	case p.isWord("!"):
		p.advance(atArg)
		return &cond{op: "!", x: p.condTerm(line)}
	case p.tok.kind != tokWord:
		p.condFail("unexpected token `" + p.name() + "' in conditional command")
	case p.isWord("]]"):
		p.condFail("")
	}
	a := p.tok.word
	if !a.quoted && isUnary(a.src) {
		p.advance(atArg)
		if p.tok.kind != tokWord || p.isWord("]]") {
			if p.tok.kind == tokEOF {
				p.condEOF(line)
			}
			p.condFail("unexpected argument `" + p.name() + "' to conditional unary operator")
		}
		x := &cond{op: a.src, a: p.tok.word}
		p.advance(atArg)
		p.condNewlines()
		return x
	}
	p.advance(atArg)
	op := p.tok.text
	switch {
	case p.tok.kind == tokWord && !p.tok.word.quoted && (isBinary(op) || op == "=~"), p.isOp("<"), p.isOp(">"):
	case p.isWord("]]"), p.isOp("&&"), p.isOp("||"), p.isOp(")"):
		return &cond{a: a}
	case p.tok.kind == tokWord:
		p.condFail("conditional binary operator expected")
	default:
		p.condFail("unexpected token `" + p.name() + "', conditional binary operator expected")
	}
	x := &cond{op: op, a: a}
	switch op {
	case "=~", "=", "==", "!=":
		p.blanks()
		p.tok = token{line: p.line, kind: tokWord, word: &word{}}
		at := p.pos
		m := wordMode{extglob: true, top: true}
		stop := func(c byte) bool { return strings.IndexByte(" \t\n;&|()<>", c) >= 0 }
		if op == "=~" {
			m = wordMode{regex: true}
			stop = func(c byte) bool { return strings.IndexByte(" \t\n", c) >= 0 }
		}
		p.parts(p.tok.word, stop, m)
		if p.pos == at {
			p.advance(atArg)
		} else {
			if p.tok.word.src == "" {
				p.tok.word.src = p.src[at:p.pos]
			}
			p.tok.text = p.tok.word.src
		}
	default:
		p.advance(atArg)
	}
	if p.tok.kind != tokWord || p.isWord("]]") {
		if p.tok.kind == tokEOF {
			p.condEOF(line)
		}
		p.condFail("unexpected argument `" + p.name() + "' to conditional binary operator")
	}
	x.b = p.tok.word
	p.advance(atArg)
	p.condNewlines()
	return x
}
