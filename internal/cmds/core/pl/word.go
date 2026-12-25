package pl

import (
	"slices"
	"strings"
)

// declared says whether a sub of that name can be called without brackets.
func (p *parser) declared(w string) bool {
	if strings.Contains(w, "::") {
		return p.in.sub(w) != nil
	}
	return p.in.sub(p.full(w)) != nil
}

// argAhead says whether what follows a function without brackets is its argument.
func (p *parser) argAhead(unary bool) bool {
	if p.ends() {
		return false
	}
	c, d := p.next(0), p.next(1)
	blank := p.i > 0 && strings.IndexByte(" \t\n", p.src[p.i-1]) >= 0
	switch c {
	case ',', '=', '?', '|', '^', '>', ')':
		return false
	case '.':
		return digit(d)
	case '<':
		if !unary {
			return d != '=' && (d != ' ' || strings.IndexByte(p.src[p.i:], '>') > 0)
		}
		i := strings.IndexByte(p.src[p.i:], '>')
		return i > 0 && strings.Trim(p.src[p.i+1:p.i+i], "$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:") == "" || d == '<' && (p.next(2) == '"' || p.next(2) == '\'' || p.next(2) == '~' || letter(p.next(2)))
	case '/':
		return !unary
	case '*', '%', '&':
		if d == c || d == '=' {
			return false
		}
		return letter(d) || d == '{' || d == '$' || d == ':' || c == '%' && strings.IndexByte("+-!^", d) >= 0
	case '-', '+':
		if d == '=' || d == '>' && c == '-' {
			return false
		}
		return !unary || blank && d != ' ' || d == c
	case '!':
		return d != '=' && d != '~'
	case '~':
		return d != '~'
	}
	if letter(c) {
		if p.fatAfter(len(p.nextWord())) {
			return true
		}
		return p.operator() == "" && !strings.Contains(" cmp isa ", " "+p.nextWord()+" ")
	}
	return true
}

func (p *parser) word() *node {
	start := p.i
	if strings.HasPrefix(p.src[p.i:], "::") {
		p.i += 2
	}
	w := p.ident()
	if w == "" {
		p.fail()
	}
	if p.fatAfter(0) {
		return p.constant(w)
	}
	if strings.HasSuffix(w, "::") && len(w) > 2 {
		return p.constant(w[:len(w)-2])
	}
	if q := quoteWords[w]; q > 0 {
		if n := p.quote(w); n != nil {
			return n
		}
	}
	if r, ok := strings.CutPrefix(w, "CORE::"); ok {
		w = strings.TrimPrefix(r, "GLOBAL::")
	} else if own := p.in.glob(p.full(w)); own.cv != nil && p.in.imports[own.full()] && (builtins[w] != nil || w == "say") {
		return p.userCall(w)
	}
	switch w {
	case "my", "our", "local", "state":
		return p.variables(w)
	case "sub":
		n := p.at("anon")
		line := p.line()
		n.v = p.sub("", true)
		n.line = line
		return n
	case "do":
		if p.peek("{") {
			return p.at("do", p.block())
		}
		return p.op("fn", "dofile", p.unary())
	case "eval":
		if p.peek("{") {
			return p.at("eval", p.block())
		}
		var x *node
		if p.space(); p.next(0) == '(' {
			p.i++
			if l := p.args(")"); len(l.a) > 0 {
				x = l.a[0]
			}
		} else if p.argAhead(false) {
			x = p.binary(lShift)
		}
		if x == nil {
			x = p.at("$")
			p.resolve(x, "$", "_")
		}
		return p.evalOf(x)
	case "print", "printf", "say":
		if w == "say" && !p.say {
			break
		}
		return p.print(p.op("print", w))
	case "sort", "map", "grep":
		return p.each(p.op(w, w))
	case "return":
		n := p.at("return", nil)
		if !p.ends() {
			n.a[0] = p.comma()
		}
		return n
	case "last", "next", "redo":
		n := p.op(w, "")
		if p.space(); letter(p.next(0)) && !p.ends() {
			n.s = p.ident()
		}
		return n
	case "goto":
		p.space()
		if p.next(0) != '&' {
			panic(giveUp{"goto LABEL"})
		}
		n := p.ampersand()
		n.k = "goto" + n.k
		return n
	case "__PACKAGE__":
		return p.constant(p.pkg)
	case "__FILE__":
		return p.constant(p.file)
	case "__LINE__":
		return p.constant(int64(p.line()))
	case "__SUB__":
		panic(giveUp{"__SUB__"})
	case "qw":
		p.fail()
	case "if", "unless", "while", "until", "foreach", "for", "else", "elsif", "and", "or", "cmp", "eq", "ne", "lt", "gt", "le", "ge", "x", "xor":
		if !strings.HasPrefix(p.src[p.i:], "->") {
			p.i = start
			p.fail()
		}
	case "require":
		p.space()
		if letter(p.next(0)) {
			at := p.i
			name := p.ident()
			if p.space(); p.next(0) != '(' && builtins[name] == nil {
				return p.op("fn", "require", p.constant(strings.ReplaceAll(name, "::", "/")+".pm"))
			}
			p.i = at
		}
	case "undef", "defined", "exists", "delete", "scalar", "wantarray":
	}
	if b := builtins[w]; b != nil && !strings.HasPrefix(p.src[p.i:], "->") && !strings.HasPrefix(p.src[p.i:], "::") {
		return p.builtin(w, b)
	}
	p.space()
	arrow := strings.HasPrefix(p.src[p.i:], "->")
	if arrow && (!p.declared(w) || strings.Contains(w, "::")) {
		return p.constant(w)
	}
	next := p.next(0)
	if p.declared(w) || next == '(' {
		return p.userCall(w)
	}
	if n := p.indirect(w); n != nil {
		return n
	}
	if next == '"' || next == '\'' {
		s, _, _ := strings.Cut(strings.TrimSpace(p.src[start:]), "\n")
		p.bad("%s found where operator expected (Do you need to predeclare \"%s\"?) at %s line %d, near \"%s\"\nsyntax error at %s line %d, near \"%s\"", "String", w, p.file, p.line(), s, p.file, p.line(), s)
	}
	if next == '$' || digit(next) || next == '@' {
		p.fail()
	}
	n := p.op("c", "bare")
	n.v = w
	if p.subs && !strings.Contains(special, " "+w+" ") && !strings.Contains(w, "::") {
		p.later("Bareword \"%s\" not allowed while \"strict subs\" in use at %s line %d.", w, p.file, p.line())
	}
	return n
}

// quote reads what follows one of the quoteWords, or gives nil if the word is something else here.
func (p *parser) quote(w string) *node {
	at := p.i
	if p.next(0) != '#' {
		p.space()
	}
	c := p.next(0)
	if c == 0 || word(c) && p.i == at || c == '=' && p.next(1) == '>' {
		p.i = at
		return nil
	}
	if quoteWords[w] == 1 && w[0] == 'q' && w != "qr" {
		return p.quoted(c, w)
	}
	if w == "y" {
		w = "tr"
	}
	return p.regex(w)
}

// evalOf runs a text; the text may use what can be seen here.
func (p *parser) evalOf(x *node) *node {
	n := p.at("evals", x)
	pl := &place{scope: p.scope, fn: p.fn, pragmas: p.pragmas}
	for f := p.fn; f != nil && !f.file(); f = f.outer { // it may name anything of those around, which only have their variables while they run
		seen := 0
		for d := p.scope; d != nil; d = d.up {
			if seen++; d.our == "" && d.fn != f && !d.fn.file() {
				f.slot(d)
			}
		}
		p.in.step(seen / 32)
	}
	n.v = pl
	return n
}

func (p *parser) variables(w string) *node {
	if w == "local" {
		p.local = true
		n := p.at("local", p.postfix(p.term()))
		return n
	}
	n := p.op("my", w)
	one := func() {
		p.space()
		s := p.next(0)
		if s == 0 || strings.IndexByte("$@%", s) < 0 {
			p.fail()
		}
		p.i++
		p.blanks()
		name := p.ident()
		if name == "" {
			if c := p.next(0); digit(c) || c != 0 && strings.IndexByte("&/!.,;", c) >= 0 {
				p.bad("Can't use global $%s in \"%s\" at %s line %d, near \"%s %s%s\"", p.src[p.i:p.i+1], w, p.file, p.line(), w, string([]byte{s}), p.src[p.i:p.i+1])
			}
			p.fail()
		}
		n.a = append(n.a, p.declare(string([]byte{s})+name, w))
	}
	if p.space(); letter(p.next(0)) && w != "local" { // my Class $x
		p.ident()
	}
	if p.take("(") {
		n.v = true // a list
		for !p.take(")") {
			if p.take("undef") {
				n.a = append(n.a, p.op("fn", "undef"))
			} else {
				one()
			}
			if !p.take(",") && !p.peek(")") {
				p.fail()
			}
		}
	} else {
		one()
	}
	for p.peek(":") && letter(p.next(1)) {
		p.i++
		p.ident()
	}
	return n
}

// listArgs reads arguments without brackets around them.
func (p *parser) listArgs() *node {
	n := p.at("list")
	if p.ends() && !p.fatAfter(len(p.nextWord())) {
		return n
	}
	x := p.comma()
	if x.k == "list" {
		return x
	}
	n.a = []*node{x}
	return n
}

// handle reads a bare word that stands for a file, or gives nil.
func (p *parser) handle() *node {
	p.space()
	at := p.i
	w := p.ident()
	if w == "" || builtins[w] != nil || p.declared(w) || quoteWords[w] > 0 || strings.Contains(keywords, " "+w+" ") || strings.HasPrefix(w, "__") {
		p.i = at
		return nil
	}
	end := p.i
	if p.space(); p.next(0) == '(' && p.i == end || strings.HasPrefix(p.src[p.i:], "->") || strings.HasPrefix(p.src[p.i:], "=>") || strings.HasPrefix(p.src[p.i:], "::") {
		p.i = at
		return nil
	}
	return p.op("*", p.handleName(w))
}

// keywords are the words with a meaning of their own that are not in builtins, so none of them names a file handle.
const keywords = " my our local state sub do eval sort map grep print printf say return last next redo goto undef defined exists delete scalar wantarray require not if unless while until for foreach "

// builtin reads the arguments of one of Perl's own functions as its spec says, see builtins.
func (p *parser) builtin(w string, b *builtin) *node {
	n := p.op("fn", w)
	spec := strings.ReplaceAll(b.spec, ";", "")
	p.space()
	if spec == "" {
		if p.next(0) == '(' {
			at := p.i
			p.i++
			if !p.take(")") {
				p.i = at
				if w == "time" || w == "wantarray" || w == "fork" || w == "wait" {
					p.i++
					p.fail()
				}
			}
		}
		return n
	}
	unary := len(spec) == 1 && spec != "L"
	paren := p.next(0) == '('
	if paren {
		p.i++
	} else if !p.argAhead(unary) {
		if (w == "open" || w == "push" || w == "splice" || w == "join") && !p.ends() || w == "open" {
			p.fail()
		}
		return p.enough(n, b)
	}
	var first *node
	if w == "exec" || w == "system" {
		p.space()
		if first = p.beforeList(); first != nil { // the program, and then what it is told that it is called
			n.s += "{}"
			n.a = append(n.a, first)
			if paren {
				n.a = append(n.a, p.args(")").a...)
			} else {
				n.a = append(n.a, p.listArgs().a...)
			}
			return n
		}
	}
	if spec[0] == 'F' || w == "stat" || w == "lstat" {
		if paren && p.take(")") {
			n.i = 1 // eof() is not eof
			return p.enough(n, b)
		}
		if first = p.handle(); first != nil && len(spec) > 1 && spec[1] == 'F' && p.take(",") {
			n.a = append(n.a, first)
			first = p.handle()
		}
	}
	switch {
	case first != nil:
		n.a = append(n.a, first)
		if p.take(",") || p.take("=>") {
			if paren {
				n.a = append(n.a, p.args(")").a...)
			} else {
				n.a = append(n.a, p.listArgs().a...)
			}
		} else if paren {
			p.want(")")
		}
	case paren:
		n.a = append(n.a, p.args(")").a...)
	case unary:
		n.a = append(n.a, p.binary(lShift))
	default:
		n.a = append(n.a, p.listArgs().a...)
	}
	return p.enough(n, b)
}

// enough complains about a call that Perl does not compile.
func (p *parser) enough(n *node, b *builtin) *node {
	most := len(strings.ReplaceAll(b.spec, ";", ""))
	if strings.ContainsAny(b.spec, "LM") {
		most = 1 << 30
	}
	flat := !slices.ContainsFunc(n.a, func(x *node) bool { return x.k == "@" || x.k == "@*" || x.k == "call" || x.k == "paren" })
	switch {
	case len(n.a) < b.least() && flat && b.lib == "":
		p.later("Not enough arguments for %s at %s line %d, near \"%s\"", opNames(n.s), p.file, p.line(), p.near(n.s))
	case len(n.a) > most && b.lib == "":
		p.later("Too many arguments for %s at %s line %d, near \"%s\"", opNames(n.s), p.file, p.line(), p.near(""))
	}
	return n
}

func opNames(s string) string {
	if n := map[string]string{"lc": "lc", "index": "index", "rename": "rename", "opendir": "opendir"}[s]; n != "" {
		return n
	}
	return s
}

// near is the text that an error found after a call shows.
func (p *parser) near(w string) string {
	from := p.before()
	if w != "" {
		if i := strings.LastIndex(p.src[:p.i], w); i >= 0 {
			from = i
		}
	}
	to := p.i
	for to < len(p.src) && p.src[to] != '\n' && p.src[to] != ';' {
		to++
	}
	if to < len(p.src) && p.src[to] == ';' {
		to++
	}
	return p.src[from:to]
}

// userCall reads a call of one of the program's subs, as its prototype wants it.
func (p *parser) userCall(w string) *node {
	n := p.op("call", p.full(w), p.at("list"))
	proto, has := p.in.protos[n.s]
	if !has {
		if c := p.in.sub(n.s); c != nil {
			proto, has = p.in.protos[c.pkg+"::"+c.name]
		}
	}
	p.space()
	paren := p.next(0) == '('
	switch {
	case has && proto == "":
		if paren {
			p.i++
			p.want(")")
		}
		return n
	case has && proto[0] == '&' && !paren && p.next(0) == '{':
		f := p.at("anon")
		f.v = p.sub("", false)
		n.a[0].a = append(n.a[0].a, f)
		p.take(",")
		n.a[0].a = append(n.a[0].a, p.listArgs().a...)
		return n
	case paren:
		p.i++
		if n.a[0] = p.args(")"); has && proto[0] == '&' && len(n.a[0].a) == 1 && n.a[0].a[0].k == "{}" {
			break
		}
	case has && (proto == "$" || proto == "_" || proto == ";$"):
		if p.argAhead(true) {
			n.a[0].a = []*node{p.binary(lShift)}
		}
	case p.argAhead(false):
		n.a[0] = p.listArgs()
	}
	if has {
		p.apply(proto, n.a[0], w)
	}
	return n
}

// apply does with the arguments of a call what a prototype says.
func (p *parser) apply(proto string, l *node, w string) {
	i := 0
	optional := false
	for j := 0; j < len(proto); j++ {
		switch c := proto[j]; c {
		case ';':
			optional = true
			continue
		case '@', '%':
			return
		case '\\':
			if j++; j < len(proto) && proto[j] == '[' {
				for j < len(proto) && proto[j] != ']' {
					j++
				}
			}
			if i < len(l.a) {
				l.a[i] = p.at("ref", l.a[i])
			}
		case '$', '_', '+':
			if i < len(l.a) {
				if k := l.a[i].k; c != '+' || k != "@" && k != "%" && k != "@*" && k != "%*" {
					l.a[i] = p.at("scalar", l.a[i])
				} else {
					l.a[i] = p.at("ref", l.a[i])
				}
			} else if c == '_' {
				v := p.at("$")
				p.resolve(v, "$", "_")
				l.a = append(l.a, v)
			}
		}
		if i >= len(l.a) && !optional {
			p.later("Not enough arguments for %s at %s line %d, near \"%s\"", p.full(w), p.file, p.line(), p.near(w))
			return
		}
		i++
	}
	if i < len(l.a) {
		p.later("Too many arguments for %s at %s line %d, near \"%s\"", p.full(w), p.file, p.line(), p.near(""))
	}
}

// indirect reads new Foo(...), a method written before its object, if that is what follows.
func (p *parser) indirect(w string) *node {
	at := p.i
	p.space()
	if c := p.next(0); c == '$' && letter(p.next(1)) && w == "new" {
		p.i++
		x := p.variable("$")
		p.named1(x, "$")
		end := p.i
		if p.space(); p.next(0) == '(' && p.i == end || p.ends() {
			return p.objectCall(w, x)
		}
	} else if letter(c) && !p.ends() && p.operator() == "" {
		o := p.ident()
		if !p.fatAfter(0) && builtins[o] == nil && quoteWords[o] == 0 && (!p.declared(o) || p.in.isPackage(o)) && !strings.HasPrefix(strings.TrimLeft(p.src[p.i:], " "), "=") && !strings.Contains(w, "::") && o != "my" && o != "sub" && o != "do" && o != "eval" {
			if p.space(); p.next(0) != ',' {
				return p.objectCall(w, p.constant(strings.TrimSuffix(o, "::")))
			}
		}
	}
	p.i = at
	return nil
}

func (p *parser) objectCall(w string, x *node) *node {
	n := p.op("method", w, x, p.at("list"))
	n.v = p.pkg
	if p.take("(") {
		n.a[1] = p.args(")")
	} else if strings.HasPrefix(p.src[p.i:], "->") { // new Foo->bar is new(Foo->bar)
		n.a[0] = p.postfix(x)
	} else if !p.ends() && p.argAhead(false) {
		n.a[1] = p.listArgs()
	}
	return n
}

func (p *parser) print(n *node) *node {
	n.a = []*node{nil, nil}
	paren := false
	if p.space(); p.next(0) == '(' { // print (...) . "x" prints only what is in the brackets
		p.i++
		paren = true
	}
	p.space()
	start := p.i
	switch c := p.next(0); {
	case letter(c) && !p.ends():
		if h := p.handle(); h != nil {
			if n0 := p.next(0); (n0 == ',' || n0 == '.' && !digit(p.next(1)) || n0 == '=' || p.operator() != "" && strings.IndexByte("<%&*-+", n0) < 0) && !strings.HasPrefix(p.src[p.i:], "<<\"") {
				break
			}
			n.a[0] = h
		}
	case c == '{', c == '$':
		if n.a[0] = p.beforeList(); n.a[0] != nil {
			start = p.i
		}
	}
	if n.a[0] == nil {
		p.i = start
	}
	if paren {
		n.a[1] = p.args(")")
	} else {
		n.a[1] = p.listArgs()
	}
	return n
}

// beforeList reads the block or the variable that may stand before a list with no comma after it, or gives nil.
func (p *parser) beforeList() *node {
	switch c := p.next(0); {
	case c == '{' && !p.hashAhead():
		return p.at("do", p.block())
	case c == '$' && (letter(p.next(1)) || p.next(1) == ':'):
		start, mine, errs := p.i, p.pend, len(p.errs)
		p.i++
		x := p.variable("$")
		end := p.i
		p.space()
		c, d := p.next(0), p.next(1)
		if p.i > end && c != 0 && (strings.IndexByte("\"'$@\\", c) >= 0 || digit(c) || c == '<' && d == '<' && (p.next(2) == '"' || p.next(2) == '\'' || letter(p.next(2)) || p.next(2) == '~') || c == '<' && d == '$' || (c == '-' || c == '&' || c == '%') && d != ' ' && d != '=' && d != c && !digit(d) || letter(c) && !p.ends() && p.operator() == "") {
			p.named1(x, "$")
			return x
		}
		p.i, p.pend, p.errs = start, mine, p.errs[:errs]
	}
	return nil
}

// each reads sort, map and grep, whose first argument may be a block.
func (p *parser) each(n *node) *node {
	paren := p.take("(")
	n.a = []*node{nil, nil}
	switch {
	case p.peek("{") && (n.s == "sort" || !p.hashAhead()):
		n.a[0] = p.block()
		p.take(",")
	case n.s == "sort":
		n.a[0] = p.comparator()
	default:
		n.a[0] = p.assign()
		if !p.take(",") && !p.take("=>") {
			p.fail()
		}
	}
	if paren {
		n.a[1] = p.args(")")
	} else {
		n.a[1] = p.listArgs()
	}
	return n
}

// comparator reads the name or the variable that sort may be given in place of a block.
func (p *parser) comparator() *node {
	p.space()
	at := p.i
	errs := len(p.errs)
	if p.next(0) == '$' {
		p.i++
		x := p.variable("$")
		if p.space(); strings.IndexByte("@($'\"\\", p.next(0)) >= 0 && p.i < len(p.src) || digit(p.next(0)) || letter(p.next(0)) && !p.ends() && p.operator() == "" {
			p.named1(x, "$")
			return p.at("callref", x, p.at("list"))
		}
	} else if letter(p.next(0)) {
		if w := p.ident(); w != "" && builtins[w] == nil && quoteWords[w] == 0 && w != "map" && w != "grep" && w != "sort" && w != "do" {
			if p.space(); strings.IndexByte("@$'\"\\", p.next(0)) >= 0 || digit(p.next(0)) || p.next(0) == '(' && p.src[p.i-1] == ' ' && !p.declared(w) || p.next(0) == '(' && p.src[p.i-1] == ' ' || letter(p.next(0)) && !p.ends() && p.operator() == "" && !p.fatAfter(len(p.nextWord())) {
				return p.op("call", p.full(w), p.at("list"))
			}
		}
	}
	p.i, p.errs = at, p.errs[:errs]
	return nil
}
