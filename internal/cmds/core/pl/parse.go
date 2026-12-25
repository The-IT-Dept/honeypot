// Package pl runs the everyday part of Perl 5: the one-liners people and scripts try out a machine with. It touches
// nothing itself; files, commands and the network are the Host's. What it does not know ends the program as if there were no memory
// left, and the Host is told what it was.
package pl

import (
	"fmt"
	"strconv"
	"strings"
)

type node struct {
	k    string // what it is
	s    string // a name or an operator
	v    any    // a constant, or what a kind needs besides
	a    []*node
	line int
}

type (
	giveUp struct{} // something this package does not know; Run says so
	// syntax is an error found while reading.
	syntax struct{ text string }
)

type parser struct {
	src    string
	file   string
	first  int // the line the source starts on
	i      int
	depth  int
	subs   map[string]bool
	strict bool
	mine   []map[string]bool // names declared, by block
	say    bool
	docs   []*heredoc
	nodes  int
	ask    func(n int) // for the memory of the nodes, or nil
	seen   int
	lines  int
}

type heredoc struct {
	end    string
	raw    bool
	indent bool
	n      *node
}

const maxNodes = 200_000

// line counts from where it was asked for last.
func (p *parser) line() int {
	i := min(p.i, len(p.src))
	if i >= p.seen {
		p.lines += strings.Count(p.src[p.seen:i], "\n")
	} else {
		p.lines -= strings.Count(p.src[i:p.seen], "\n")
	}
	p.seen = i
	if i == len(p.src) && strings.HasSuffix(p.src, "\n") && p.lines > 0 {
		return p.first + p.lines - 1
	}
	return p.first + p.lines
}

func (p *parser) at(k string, a ...*node) *node {
	if p.nodes++; p.nodes > maxNodes {
		panic(giveUp{})
	}
	if p.nodes&511 == 0 && p.ask != nil {
		p.ask(512 * 128)
	}
	return &node{k: k, a: a, line: p.line()}
}

func (p *parser) op(k, s string, a ...*node) *node {
	n := p.at(k, a...)
	n.s = s
	return n
}

func (p *parser) bad(format string, a ...any) { panic(&syntax{fmt.Sprintf(format, a...)}) }

// fail is the error for what does not fit the grammar.
func (p *parser) fail() {
	p.space()
	if p.i >= len(p.src) {
		p.bad("syntax error at %s line %d, at EOF", p.file, p.line())
	}
	from, to := p.before(), p.after()
	near := p.src[from:to]
	what := map[byte]string{'"': "String", '\'': "String", '$': "Scalar", '@': "Array"}[p.src[p.i]]
	if digit(p.src[p.i]) {
		what = "Number"
	}
	if last := byte(0); from < p.i {
		if last = strings.TrimRight(p.src[from:p.i], " \t\n")[0]; what != "" && (word(last) || last == '"' || last == '\'' || last == '$') {
			p.bad("%s found where operator expected (Missing operator before \"%s\"?) at %s line %d, near \"%s\"\nsyntax error at %s line %d, near \"%s\"", what, p.src[p.i:to], p.file, p.line(), near, p.file, p.line(), near)
		}
	}
	p.bad("syntax error at %s line %d, near \"%s\"", p.file, p.line(), near)
}

// before is where the token before this one starts, and after is where this one ends.
func (p *parser) before() int {
	j := p.i
	for j > 0 && strings.IndexByte(" \t\n", p.src[j-1]) >= 0 {
		j--
	}
	if j == 0 {
		return p.i
	}
	j--
	switch c := p.src[j]; {
	case word(c):
		for j > 0 && word(p.src[j-1]) {
			j--
		}
		if j > 0 && strings.IndexByte("$@%&", p.src[j-1]) >= 0 {
			j--
		}
	case c == '"' || c == '\'':
		if k := strings.LastIndexByte(p.src[:j], c); k >= 0 {
			j = k
		}
	}
	return j
}

func (p *parser) after() int {
	j := p.i + 1
	switch c := p.src[p.i]; {
	case word(c), c == '$', c == '@':
		for j < len(p.src) && word(p.src[j]) {
			j++
		}
	case c == '"' || c == '\'':
		if k := strings.IndexByte(p.src[j:], c); k >= 0 {
			j += k + 1
		}
	}
	return j
}

func (p *parser) enter() func() {
	if p.depth++; p.depth > 200 {
		panic(giveUp{})
	}
	return func() { p.depth-- }
}

func word(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
func digit(c byte) bool { return c >= '0' && c <= '9' }

// space skips blanks, comments, documentation and the bodies of here-documents.
func (p *parser) space() {
	for p.i < len(p.src) {
		switch p.src[p.i] {
		case '\n':
			p.i++
			for _, d := range p.docs {
				p.heredoc(d)
			}
			p.docs = nil
			if p.i < len(p.src) && p.src[p.i] == '=' && p.i+1 < len(p.src) && word(p.src[p.i+1]) {
				if j := strings.Index(p.src[p.i:], "\n=cut"); j >= 0 {
					p.i += j + 5
				} else {
					p.i = len(p.src)
				}
			}
		case ' ', '\t', '\r':
			p.i++
		case '#':
			for p.i < len(p.src) && p.src[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *parser) heredoc(d *heredoc) {
	var body []string
	for {
		if p.i >= len(p.src) {
			p.bad("Can't find string terminator \"%s\" anywhere before EOF at %s line %d.", d.end, p.file, d.n.line)
		}
		l, _, _ := strings.Cut(p.src[p.i:], "\n")
		p.i = min(p.i+len(l)+1, len(p.src))
		if l == d.end || d.indent && strings.TrimSpace(l) == d.end {
			break
		}
		body = append(body, l+"\n")
	}
	if d.indent {
		cut := -1
		for _, l := range body {
			if n := len(l) - len(strings.TrimLeft(l, " \t")); strings.TrimSpace(l) != "" && (cut < 0 || n < cut) {
				cut = n
			}
		}
		for i, l := range body {
			body[i] = l[min(max(cut, 0), len(l)-1):]
		}
	}
	s := strings.Join(body, "")
	if d.raw {
		d.n.k, d.n.v = "c", s
		return
	}
	x := p.inside(s, d.n.line+1, false)
	d.n.k, d.n.a, d.n.v = x.k, x.a, x.v
}

func (p *parser) peek(s string) bool {
	p.space()
	if !strings.HasPrefix(p.src[p.i:], s) {
		return false
	}
	return !word(s[len(s)-1]) || p.i+len(s) >= len(p.src) || !word(p.src[p.i+len(s)])
}

func (p *parser) take(s string) bool {
	if !p.peek(s) {
		return false
	}
	p.i += len(s)
	return true
}

func (p *parser) want(s string) {
	if !p.take(s) {
		p.fail()
	}
}

// ident reads a name, which may have :: in it.
func (p *parser) ident() string {
	j := p.i
	for j < len(p.src) && (word(p.src[j]) || strings.HasPrefix(p.src[j:], "::") && j+2 < len(p.src) && word(p.src[j+2])) {
		if p.src[j] == ':' {
			j++
		}
		j++
	}
	s := p.src[p.i:j]
	if s != "" && digit(s[0]) {
		return ""
	}
	p.i = j
	return s
}

func (p *parser) name() string {
	p.space()
	return p.ident()
}

// Statements.

func (p *parser) program() *node {
	p.mine = append(p.mine, map[string]bool{})
	n := p.at("block")
	for p.space(); p.i < len(p.src); p.space() {
		if p.src[p.i] == '}' {
			p.bad("Unmatched right curly bracket at %s line %d, at end of line\nsyntax error at %s line %d, near \"%s\"", p.file, p.line(), p.file, p.line(), p.src[p.before():p.i+1])
		}
		if s := p.stmt(); s != nil {
			n.a = append(n.a, s)
		}
	}
	return n
}

func (p *parser) block() *node {
	defer p.enter()()
	line := p.line()
	p.want("{")
	n := p.at("block")
	p.mine = append(p.mine, map[string]bool{})
	defer func() { p.mine = p.mine[:len(p.mine)-1] }()
	for !p.take("}") {
		if p.space(); p.i >= len(p.src) {
			p.bad("Missing right curly or square bracket at %s line %d, at end of line\nsyntax error at %s line %d, at EOF", p.file, line, p.file, p.line())
		}
		if s := p.stmt(); s != nil {
			n.a = append(n.a, s)
		}
	}
	return n
}

func (p *parser) stmt() *node {
	p.space()
	line := p.line()
	n := p.statement()
	if n != nil {
		n.line = line
	}
	return n
}

func (p *parser) statement() *node {
	if p.take(";") {
		return nil
	}
	if p.peek("{") {
		return p.at("bare", p.block())
	}
	start := p.i
	label := ""
	w := p.ident()
	if w != "" && strings.ToUpper(w) == w && p.peek(":") && !p.peek("::") {
		p.i++
		label = w
		p.space()
		start = p.i
		w = p.ident()
	}
	switch w {
	case "if", "unless":
		return p.ifStmt(w)
	case "while", "until":
		p.want("(")
		c := p.at("c")
		c.v = int64(1)
		if !p.peek(")") {
			c = p.expr()
		}
		p.want(")")
		if w == "until" {
			c = p.at("not", c)
		}
		n := p.at("while", c, p.block())
		if n.s = label; p.take("continue") {
			n.a = append(n.a, p.block())
		}
		return n
	case "for", "foreach":
		return p.forStmt(label)
	case "sub":
		if p.space(); p.i < len(p.src) && word(p.src[p.i]) {
			n := p.op("sub", p.ident())
			p.subs[n.s] = true
			n.a = []*node{p.subBody()}
			return n
		}
	case "BEGIN", "END":
		if p.peek("{") {
			b := p.block()
			if w == "BEGIN" {
				return b
			}
			return p.at("end", b)
		}
	case "package":
		p.name()
		if !p.take(";") {
			return p.block()
		}
		return nil
	case "use", "no":
		return p.use(w)
	case "__END__", "__DATA__":
		p.i = len(p.src)
		return nil
	case "return":
		n := p.at("return")
		if !p.ends() {
			n.a = []*node{p.expr()}
		}
		return p.modifiers(n)
	case "last", "next", "redo":
		n := p.op(w, "")
		if p.space(); p.i < len(p.src) && p.src[p.i] >= 'A' && p.src[p.i] <= 'Z' {
			n.s = p.ident()
		}
		return p.modifiers(n)
	}
	p.i = start
	return p.modifiers(p.expr())
}

func (p *parser) ends() bool {
	return p.peek(";") || p.peek("}") || p.peek(")") || p.peek("]") || p.peek(":") || p.i >= len(p.src) || p.peek("if") || p.peek("unless") || p.peek("for") || p.peek("foreach") || p.peek("while") || p.peek("until") || p.peek("or") || p.peek("and")
}

func (p *parser) modifiers(n *node) *node {
	for {
		switch {
		case p.take("if"):
			n = p.at("if", p.expr(), n)
		case p.take("unless"):
			n = p.at("if", p.at("not", p.expr()), n)
		case p.take("while"), p.take("until"):
			word := p.src[p.i-5 : p.i]
			c := p.expr()
			if word == "until" {
				c = p.at("not", c)
			}
			k := "while"
			if n.k == "do" {
				k = "dowhile"
			}
			n = p.at(k, c, n)
		case p.take("foreach"), p.take("for"):
			n = p.at("foreach", nil, p.expr(), n)
		case p.take(";"), p.peek("}"):
			return n
		default:
			if p.space(); p.i >= len(p.src) {
				return n
			}
			p.fail()
		}
	}
}

func (p *parser) ifStmt(w string) *node {
	defer p.enter()()
	p.want("(")
	c := p.expr()
	p.want(")")
	if w == "unless" {
		c = p.at("not", c)
	}
	n := p.at("if", c, p.block())
	if p.take("elsif") {
		n.a = append(n.a, p.ifStmt("if"))
	} else if p.take("else") {
		n.a = append(n.a, p.block())
	}
	return n
}

func (p *parser) forStmt(label string) *node {
	p.mine = append(p.mine, map[string]bool{})
	defer func() { p.mine = p.mine[:len(p.mine)-1] }()
	var v *node
	my := p.take("my") || p.take("our")
	if p.peek("$") {
		p.i++
		v = p.op("$", p.ident())
		if my {
			p.declare("$" + v.s)
			v = p.at("my", v)
		}
	}
	p.want("(")
	if v == nil {
		var parts [3]*node
		for i := range parts {
			if !p.peek(";") && !p.peek(")") {
				parts[i] = p.expr()
			}
			if i == 0 && p.take(")") { // a list after all
				l := parts[0]
				if l == nil {
					l = p.at("list")
				}
				n := p.at("foreach", nil, l, p.block())
				n.s = label
				return n
			}
			if i < 2 {
				p.want(";")
			}
		}
		p.want(")")
		n := p.at("cfor", parts[0], parts[1], parts[2], p.block())
		n.s = label
		return n
	}
	l := p.at("list")
	if !p.peek(")") {
		l = p.expr()
	}
	p.want(")")
	n := p.at("foreach", v, l, p.block())
	n.s = label
	return n
}

func (p *parser) subBody() *node {
	if p.take("(") { // a prototype or a signature
		j := strings.IndexByte(p.src[p.i:], ')')
		if j < 0 {
			p.fail()
		}
		if strings.Trim(p.src[p.i:p.i+j], "$@%&;*\\ _+") != "" {
			panic(giveUp{})
		}
		p.i += j + 1
	}
	return p.block()
}

// modules that come with Perl, or with the packages of the machine, as far as anybody asks.
const modules = " strict warnings utf8 lib vars constant integer bytes Socket IO::Socket IO::Socket::INET IO::Handle IO::File IO::Select IO POSIX Time::HiRes Data::Dumper MIME::Base64 File::Basename File::Path File::Spec " +
	"File::Copy File::Temp File::Find Getopt::Long Getopt::Std List::Util Scalar::Util Sys::Hostname Cwd Digest::MD5 Digest::SHA Storable Encode Carp Text::Wrap Time::Local Time::Piece Term::ANSIColor Fcntl Errno Config " +
	"threads Thread Net::FTP HTTP::Tiny JSON::PP IPC::Open3 IPC::Open2 Math::BigInt Benchmark Exporter English feature overload parent base locale open sigtrap diagnostics Env Tie::File Symbol Sys::Syslog "

func (p *parser) use(w string) *node {
	n := p.at("use")
	p.space()
	if p.i < len(p.src) && (digit(p.src[p.i]) || p.src[p.i] == 'v') {
		for p.i < len(p.src) && p.src[p.i] != ';' {
			p.i++
		}
		p.say = true
		return nil
	}
	n.s = p.ident()
	if n.s == "" {
		p.fail()
	}
	if !strings.Contains(modules, " "+n.s+" ") {
		p.missing(n.s)
	}
	if n.s == "strict" {
		p.strict = w == "use"
	}
	if n.s == "feature" {
		p.say = true
	}
	if !p.peek(";") && !p.peek("}") && p.i < len(p.src) {
		x := p.expr()
		if n.s == "constant" || n.s == "vars" {
			n.a = []*node{x}
			if n.s == "constant" && len(x.a) > 0 {
				if name, ok := x.a[0].v.(string); ok {
					p.subs[name] = true
				}
			} else if n.s == "constant" {
				panic(giveUp{})
			} else if x.k == "list" {
				for _, v := range x.a {
					if s, ok := v.v.(string); ok {
						p.declare(s)
					}
				}
			}
		}
	}
	if !p.take(";") && !p.peek("}") && p.i < len(p.src) {
		p.fail()
	}
	return n
}

func (p *parser) missing(name string) {
	const inc = "/etc/perl /usr/local/lib/x86_64-linux-gnu/perl/5.38.2 /usr/local/share/perl/5.38.2 /usr/lib/x86_64-linux-gnu/perl5/5.38 /usr/share/perl5 /usr/lib/x86_64-linux-gnu/perl-base /usr/lib/x86_64-linux-gnu/perl/5.38 /usr/share/perl/5.38 /usr/local/lib/site_perl"
	at := fmt.Sprintf("at %s line %d.\nBEGIN failed--compilation aborted at %s line %d.", p.file, p.line(), p.file, p.line())
	if p.first == 0 { // -M
		at = "\nBEGIN failed--compilation aborted."
		at = strings.TrimPrefix(at, "\n")
		panic(&syntax{fmt.Sprintf("Can't locate %s.pm in @INC (you may need to install the %s module) (@INC entries checked: %s).\n%s\x00", strings.ReplaceAll(name, "::", "/"), name, inc, at)})
	}
	panic(&syntax{fmt.Sprintf("Can't locate %s.pm in @INC (you may need to install the %s module) (@INC entries checked: %s) %s\x00", strings.ReplaceAll(name, "::", "/"), name, inc, at)})
}

func (p *parser) declare(name string) { p.mine[len(p.mine)-1][name] = true }

// known complains about a variable that has not been declared, when strict is on.
func (p *parser) known(sigil, name string) {
	if !p.strict || name == "" || !word(name[0]) || digit(name[0]) || strings.Contains(name, "::") || strings.Contains(" _ ENV ARGV INC STDIN STDOUT STDERR F ", " "+name+" ") || sigil == "$" && (name == "a" || name == "b") {
		return
	}
	for _, m := range p.mine {
		if m[sigil+name] {
			return
		}
	}
	p.bad("Global symbol \"%s%s\" requires explicit package name (did you forget to declare \"my %s%s\"?) at %s line %d.", sigil, name, sigil, name, p.file, p.line())
}

// Expressions, from what binds least.

func (p *parser) expr() *node {
	defer p.enter()()
	x := p.andExpr()
	for {
		switch {
		case p.take("or"):
			x = p.op("or", "||", x, p.andExpr())
		case p.take("xor"):
			x = p.at("xor", x, p.andExpr())
		default:
			return x
		}
	}
}

func (p *parser) andExpr() *node {
	x := p.notExpr()
	for p.take("and") {
		x = p.op("and", "&&", x, p.notExpr())
	}
	return x
}

func (p *parser) notExpr() *node {
	if p.take("not") {
		return p.at("not", p.notExpr())
	}
	return p.comma()
}

func (p *parser) comma() *node {
	x := p.assign()
	if !p.peek(",") && !p.peek("=>") {
		return x
	}
	n := p.at("list", x)
	for p.take(",") || p.take("=>") {
		if p.ends() && !p.bareKey() {
			break
		}
		if p.peek(",") {
			continue
		}
		n.a = append(n.a, p.assign())
	}
	return n
}

// bareKey says whether a word that looks like the end of a list is a key in it.
func (p *parser) bareKey() bool {
	j := p.i
	for j < len(p.src) && word(p.src[j]) {
		j++
	}
	return j > p.i && strings.HasPrefix(strings.TrimLeft(p.src[j:], " \t\n"), "=>")
}

var assignOps = []string{"**=", "||=", "&&=", "//=", "<<=", ">>=", "+=", "-=", "*=", "/=", ".=", "%=", "x=", "&=", "|=", "^="}

func (p *parser) assign() *node {
	defer p.enter()()
	x := p.ternary()
	p.space()
	if p.peek("=") && !p.peek("==") && !p.peek("=~") && !p.peek("=>") {
		p.i++
		return p.at("assign", x, p.assign())
	}
	for _, o := range assignOps {
		if strings.HasPrefix(p.src[p.i:], o) && !strings.HasPrefix(p.src[p.i:], o+"=") && !strings.HasPrefix(p.src[p.i:], "x=>") {
			p.i += len(o)
			return p.op("opassign", o[:len(o)-1], x, p.assign())
		}
	}
	return x
}

func (p *parser) ternary() *node {
	c := p.binary(0)
	if !p.take("?") {
		return c
	}
	x := p.assign()
	p.want(":")
	return p.at("tern", c, x, p.assign())
}

// levels has the binary operators from the loosest. Longer operators come first within a level.
var levels = [][]string{{"...", ".."}, {"||", "//"}, {"&&"}, {"|", "^"}, {"&"}, {"<=>", "==", "!=", "eq", "ne", "cmp"}, {"<=", ">=", "<", ">", "lt", "gt", "le", "ge"}, {"\x00"}, {"<<", ">>"}, {"+", "-", "."}, {"*", "/", "%", "x"}, {"=~", "!~"}}

const named = 8 // the level above which the argument of a named operator binds

func (p *parser) binary(level int) *node {
	if level == len(levels) {
		return p.unary()
	}
	defer p.enter()()
	x := p.binary(level + 1)
next:
	p.space()
	for _, o := range levels[level] {
		r := p.src[p.i:]
		if !strings.HasPrefix(r, o) || o == "\x00" {
			continue
		}
		after := byte(0)
		if len(r) > len(o) {
			after = r[len(o)]
		}
		switch {
		case o == "x":
			if after == '=' && len(r) > 2 && r[2] != '=' && r[2] != '~' || word(after) && !digit(after) || strings.HasPrefix(strings.TrimLeft(r[1:], " "), "=>") {
				continue
			}
		case word(o[0]):
			if word(after) || strings.HasPrefix(strings.TrimLeft(r[len(o):], " "), "=>") {
				continue
			}
		case after == '=' && o != "==" && o != "!=" && o != "<=" && o != ">=" && o != "<=>" && o != "=~" && o != "!~" && o != "..", o == "|" && after == '|', o == "&" && after == '&', o == "." && after == '.', o == "<" && after == '<', o == "<=" && after == '>', o == ">" && after == '>',
			o == "*" && after == '*', o == "/" && after == '/', o == "%" && after == '=', o == "=" && after == '>':
			continue
		}
		p.i += len(o)
		y := p.binary(level + 1)
		k := "bin"
		switch o {
		case "||":
			k = "or"
		case "&&":
			k = "and"
		case "//":
			k = "dor"
		case "..", "...":
			k = "range"
		case "=~", "!~":
			switch y.k {
			case "match", "subst", "tr":
				y.a[0] = x
				x = y
			default:
				m := p.at("match", x, y)
				m.v = &pattern{}
				x = m
			}
			if o == "!~" {
				x = p.at("not", x)
			}
			goto next
		}
		if x = p.op(k, o, x, y); level == 5 || level == 6 {
			return x // these do not chain
		}
		goto next
	}
	return x
}

func (p *parser) unary() *node {
	defer p.enter()()
	p.space()
	r := p.src[p.i:]
	switch {
	case r == "":
		p.fail()
	case strings.HasPrefix(r, "++"), strings.HasPrefix(r, "--"):
		p.i += 2
		return p.op("pre", r[:1], p.unary())
	case r[0] == '!' && !strings.HasPrefix(r, "!~"):
		p.i++
		return p.at("not", p.unary())
	case r[0] == '~':
		p.i++
		return p.at("inv", p.unary())
	case r[0] == '\\':
		p.i++
		return p.at("ref", p.unary())
	case r[0] == '-' && len(r) > 2 && strings.IndexByte("edfrwxszlopSbc", r[1]) >= 0 && !word(r[2]) && !strings.HasPrefix(strings.TrimLeft(r[2:], " "), "=>"):
		p.i += 2
		n := p.op("filetest", r[1:2])
		if p.ends() {
			n.a = []*node{p.op("$", "_")}
		} else {
			n.a = []*node{p.unary()}
		}
		return n
	case r[0] == '-':
		p.i++
		return p.at("neg", p.power())
	case r[0] == '+':
		p.i++
		return p.unary()
	}
	return p.power()
}

func (p *parser) power() *node {
	x := p.postfix(p.term())
	p.space()
	if r := p.src[p.i:]; strings.HasPrefix(r, "++") || strings.HasPrefix(r, "--") {
		p.i += 2
		x = p.op("post", r[:1], x)
	}
	if p.peek("**") && !p.peek("**=") {
		p.i += 2
		return p.op("bin", "**", x, p.unary())
	}
	return x
}

// postfix reads the subscripts and calls after a term.
func (p *parser) postfix(x *node) *node {
	for {
		p.space()
		r := p.src[p.i:]
		sub := x.k == "el" || x.k == "hel"
		switch {
		case strings.HasPrefix(r, "->["), sub && strings.HasPrefix(r, "["):
			p.i += 1 + 2*map[bool]int{true: 1}[r[0] == '-']
			x = p.at("el", p.at("@*", x), p.expr())
			p.want("]")
		case strings.HasPrefix(r, "->{"), sub && strings.HasPrefix(r, "{"):
			p.i += 1 + 2*map[bool]int{true: 1}[r[0] == '-']
			x = p.at("hel", p.at("%*", x), p.key())
		case strings.HasPrefix(r, "->("), sub && strings.HasPrefix(r, "("):
			p.i += 1 + 2*map[bool]int{true: 1}[r[0] == '-']
			x = p.at("callref", x, p.args(")"))
		case strings.HasPrefix(r, "->@*"):
			p.i += 4
			x = p.at("@*", x)
		case strings.HasPrefix(r, "->%*"):
			p.i += 4
			x = p.at("%*", x)
		case strings.HasPrefix(r, "->") && len(r) > 2 && word(r[2]):
			p.i += 2
			n := p.op("method", p.ident(), x)
			if p.i < len(p.src) && p.src[p.i] == '(' {
				p.i++
				n.a = append(n.a, p.args(")"))
			}
			x = n
		default:
			return x
		}
	}
}

// args reads a list up to its closing bracket.
func (p *parser) args(end string) *node {
	n := p.at("list")
	if p.take(end) {
		return n
	}
	x := p.expr()
	p.want(end)
	if x.k == "list" {
		return x
	}
	n.a = []*node{x}
	return n
}

// key reads the subscript of a hash, where a bare word is a string.
func (p *parser) key() *node {
	p.space()
	j := p.i
	if j < len(p.src) && p.src[j] == '-' {
		j++
	}
	k := j
	for k < len(p.src) && word(p.src[k]) {
		k++
	}
	if k > j && k < len(p.src) && p.src[k] == '}' {
		n := p.at("c")
		n.v = p.src[p.i:k]
		p.i = k + 1
		return n
	}
	x := p.expr()
	p.want("}")
	return x
}

func (p *parser) variable(sigil string) *node {
	n := p.op(sigil, "")
	r := p.src[p.i:]
	switch {
	case r == "":
		p.fail()
	case r[0] == '{':
		p.i++
		p.space()
		j := p.i
		if name := p.ident(); name != "" && p.peek("}") {
			p.i++
			n.s = name
			break
		}
		p.i = j
		if p.i < len(p.src) && p.src[p.i] == '^' {
			panic(giveUp{})
		}
		p.i--
		b := p.block()
		if len(b.a) == 1 && b.a[0].k != "if" {
			b = b.a[0]
		}
		n.k, n.a = sigil+"*", []*node{b}
		return n
	case r[0] == '$' && len(r) > 1 && (word(r[1]) || r[1] == '$' || r[1] == '{'):
		p.i++
		x := p.variable("$")
		n.k, n.a = sigil+"*", []*node{x}
		return n
	case digit(r[0]):
		for p.i < len(p.src) && digit(p.src[p.i]) {
			n.s += p.src[p.i : p.i+1]
			p.i++
		}
	case word(r[0]):
		n.s = p.ident()
	case strings.HasPrefix(r, "::"):
		p.i += 2
		n.s = p.ident()
	case r[0] == '^' && len(r) > 1 && r[1] >= 'A' && r[1] <= 'Z':
		n.s = r[:2]
		p.i += 2
	case sigil == "$" && strings.IndexByte("&`'+!@/\\,;.0$<>()[]?|\"-:~=%", r[0]) >= 0:
		n.s = r[:1]
		p.i++
	default:
		p.fail()
	}
	n.s = strings.TrimPrefix(n.s, "main::")
	return n
}

// dollar reads what a $ starts, with its first subscript.
func (p *parser) dollar() *node {
	p.i++
	if strings.HasPrefix(p.src[p.i:], "#") && len(p.src) > p.i+1 && (word(p.src[p.i+1]) || p.src[p.i+1] == '{' || p.src[p.i+1] == '$') {
		p.i++
		x := p.variable("@")
		p.known("@", x.s)
		return p.at("$#", x)
	}
	x := p.variable("$")
	r := p.src[p.i:]
	switch {
	case strings.HasPrefix(r, "["):
		p.i++
		if x.k == "$*" {
			x.k = "@*"
		} else {
			p.known("@", x.s)
			x.k = "@"
		}
		x = p.at("el", x, p.expr())
		p.want("]")
	case strings.HasPrefix(r, "{"):
		p.i++
		if x.k == "$*" {
			x.k = "%*"
		} else {
			p.known("%", x.s)
			x.k = "%"
		}
		x = p.at("hel", x, p.key())
	default:
		p.known("$", x.s)
	}
	return x
}

func (p *parser) term() *node {
	defer p.enter()()
	p.space()
	if p.i >= len(p.src) {
		p.fail()
	}
	c := p.src[p.i]
	switch {
	case c == '$':
		return p.dollar()
	case c == '@':
		p.i++
		x := p.variable("@")
		r := p.src[p.i:]
		if strings.HasPrefix(r, "[") {
			p.i++
			return p.at("slice", x, p.args("]"))
		}
		if strings.HasPrefix(r, "{") {
			p.i++
			if x.k == "@" {
				x.k = "%"
			} else {
				x.k = "%*"
			}
			return p.at("hslice", x, p.args("}"))
		}
		p.known("@", x.s)
		return x
	case c == '%':
		p.i++
		x := p.variable("%")
		p.known("%", x.s)
		return x
	case c == '&' && p.i+1 < len(p.src) && p.src[p.i+1] != '&':
		p.i++
		if p.i < len(p.src) && (p.src[p.i] == '$' || p.src[p.i] == '{') {
			x := p.variable("$")
			if x.k == "$*" {
				x = x.a[0]
			}
			n := p.at("callref", x, p.op("@", "_"))
			if p.take("(") {
				n.a[1] = p.args(")")
			}
			return n
		}
		n := p.op("call", p.ident(), p.op("@", "_"))
		if p.take("(") {
			n.a[0] = p.args(")")
		}
		return n
	case c == '(':
		p.i++
		l := p.args(")")
		if p.i < len(p.src) && p.src[p.i] == '[' {
			p.i++
			return p.at("lslice", l, p.args("]"))
		}
		return p.at("paren", l)
	case c == '[':
		p.i++
		return p.at("[]", p.args("]"))
	case c == '{':
		p.i++
		return p.at("{}", p.args("}"))
	case c == '"', c == '\'', c == '`':
		return p.quoted(c, string(c))
	case c == '/':
		return p.regex("m")
	case c == '<':
		return p.angle()
	case digit(c) || c == '.' && p.i+1 < len(p.src) && digit(p.src[p.i+1]):
		return p.number()
	case word(c):
		return p.word()
	}
	p.fail()
	return nil
}

func (p *parser) number() *node {
	n := p.at("c")
	r := p.src[p.i:]
	j := 0
	if len(r) > 1 && r[0] == '0' && (r[1]|0x20 == 'x' || r[1]|0x20 == 'b' || digit(r[1])) {
		for j = 1; j < len(r) && word(r[j]); j++ {
		}
		v, err := strconv.ParseUint(strings.ReplaceAll(r[:j], "_", ""), 0, 64)
		if err != nil {
			panic(giveUp{})
		}
		n.v = int64(v)
		p.i += j
		return n
	}
	float := false
	for ; j < len(r); j++ {
		if c := r[j]; c == '.' && !float && !strings.HasPrefix(r[j:], "..") {
			float = true
		} else if c|0x20 == 'e' && j+1 < len(r) && (digit(r[j+1]) || j+2 < len(r) && (r[j+1] == '-' || r[j+1] == '+') && digit(r[j+2])) {
			float = true
			j++
		} else if !digit(c) && c != '_' {
			break
		}
	}
	s := strings.ReplaceAll(r[:j], "_", "")
	p.i += j
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		n.v = i
		return n
	}
	n.v, _ = strconv.ParseFloat(s, 64)
	return n
}

// angle is <FH>, <$fh>, <> or a pattern for file names.
func (p *parser) angle() *node {
	if r := p.src[p.i:]; strings.HasPrefix(r, "<<") && len(r) > 3 && (r[2] == '"' || r[2] == '\'' || r[2] == '~' || r[2] == '_' || r[2] >= 'A' && r[2] <= 'Z') {
		d := &heredoc{n: p.at("c")}
		p.i += 2
		if p.src[p.i] == '~' {
			d.indent = true
			p.i++
		}
		if c := p.src[p.i]; c == '"' || c == '\'' {
			s, _ := p.delimited()
			d.end, d.raw = s, c == '\''
		} else {
			d.end = p.ident()
		}
		p.docs = append(p.docs, d)
		return d.n
	}
	j := strings.IndexByte(p.src[p.i:], '>')
	if j < 0 {
		p.fail()
	}
	s := p.src[p.i+1 : p.i+j]
	p.i += j + 1
	n := p.op("read", s)
	if strings.Trim(strings.TrimPrefix(s, "$"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
		n.k, n.a = "fn", []*node{p.inside(s, n.line, false)}
		n.s = "glob"
		return n
	}
	if strings.HasPrefix(s, "$") {
		n.a = []*node{p.op("$", s[1:])}
	}
	return n
}

// delimited reads a quoted text from its opening delimiter on, and returns it as written.
func (p *parser) delimited() (string, byte) {
	open := p.src[p.i]
	shut, start, line := open, p.i+1, p.line()
	if i := strings.IndexByte("([{<", open); i >= 0 {
		shut = ")]}>"[i]
	}
	depth := 1
	for j := start; j < len(p.src); j++ {
		switch p.src[j] {
		case '\\':
			j++
		case shut:
			if depth--; depth == 0 {
				p.i = j + 1
				return p.src[start:j], open
			}
		case open: // which shut is too, when it has no pair
			depth++
		}
	}
	q := "'"
	if shut == '\'' {
		q = "\""
	}
	if shut == '"' {
		q = "'"
	}
	p.bad("Can't find string terminator %s%c%s anywhere before EOF at %s line %d.", q, shut, q, p.file, line)
	return "", 0
}

func (p *parser) quoted(c byte, kind string) *node {
	line := p.line()
	s, open := p.delimited()
	switch kind {
	case "'", "q":
		n := p.at("c")
		n.v = strings.NewReplacer(`\\`, `\`, `\`+string(open), string(open)).Replace(s)
		return n
	case "`", "qx":
		return p.at("bt", p.inside(s, line, false))
	case "qw":
		n := p.at("list")
		for _, w := range strings.Fields(s) {
			x := p.at("c")
			x.v = w
			n.a = append(n.a, x)
		}
		return p.at("paren", n)
	}
	if c != '"' {
		s = strings.ReplaceAll(s, `\`+string(c), string(c))
	}
	return p.inside(s, line, false)
}

// pattern is a match or a substitution.
type pattern struct {
	flags string
	from  string
	to    string // for tr
}

func (p *parser) flags() string {
	j := p.i
	for p.i < len(p.src) && p.src[p.i] >= 'a' && p.src[p.i] <= 'z' {
		p.i++
	}
	return p.src[j:p.i]
}

func (p *parser) regex(kind string) *node {
	line := p.line()
	at := p.i
	defer func() {
		if e, ok := recover().(*syntax); ok {
			if strings.HasPrefix(e.text, "Can't find string") {
				what := map[string]string{"m": "Search pattern", "qr": "Search pattern", "s": "Substitution pattern", "tr": "Transliteration pattern"}[kind]
				e.text = fmt.Sprintf("%s not terminated at %s line %d.", what, p.file, line)
			}
			panic(e)
		} else if p.i == at {
			panic(giveUp{})
		}
	}()
	s, open := p.delimited()
	pat := &pattern{}
	switch kind {
	case "m", "qr":
		pat.flags = p.flags()
		n := p.at("match", nil, p.inside(s, line, true))
		if n.v = pat; kind == "qr" {
			n.k = "qr"
		}
		return n
	}
	if open != '/' && strings.IndexByte("([{<", open) >= 0 {
		p.space()
	} else {
		p.i--
	}
	at = p.i - 1
	rep := ""
	func() {
		defer func() {
			if e, ok := recover().(*syntax); ok {
				e.text = fmt.Sprintf("%s not terminated at %s line %d.", map[string]string{"s": "Substitution replacement", "tr": "Transliteration replacement"}[kind], p.file, line)
				panic(e)
			}
		}()
		rep, _ = p.delimited()
	}()
	pat.flags = p.flags()
	if kind == "tr" {
		pat.from, pat.to = s, rep
		n := p.at("tr", nil)
		n.v = pat
		return n
	}
	n := p.at("subst", nil, p.inside(s, line, true), nil)
	n.v = pat
	switch {
	case strings.Contains(pat.flags, "e"):
		q := &parser{src: rep, file: p.file, first: line, subs: p.subs, mine: p.mine, strict: p.strict, depth: p.depth, say: p.say}
		n.a[2] = q.program()
	case open == '\'':
		n.a[2] = p.at("c")
		n.a[2].v = rep
	default:
		n.a[2] = p.inside(rep, line, false)
	}
	return n
}

// inside reads a text in which variables stand for their values. In a pattern the backslashes are left alone.
func (p *parser) inside(s string, line int, pattern bool) *node {
	defer p.enter()()
	n := p.at("i")
	n.line = line
	lit := []byte{}
	flush := func() {
		if len(lit) > 0 {
			c := p.at("c")
			c.v = string(lit)
			n.a = append(n.a, c)
			lit = nil
		}
	}
	q := &parser{src: s, file: p.file, first: line, subs: p.subs, mine: p.mine, strict: p.strict, depth: p.depth, say: p.say}
	for q.i < len(s) {
		c := s[q.i]
		next := byte(0)
		if q.i+1 < len(s) {
			next = s[q.i+1]
		}
		switch {
		case c == '\\' && next != 0:
			if pattern {
				lit = append(lit, c, next)
				q.i += 2
				continue
			}
			b, w := escape(s[q.i:])
			lit = append(lit, b...)
			q.i += w
		case c == '$' && next != 0 && (!pattern || next != ')' && next != '|') && (word(next) || next == '{' || next == '$' || next == '^' && !pattern && q.i+2 < len(s) && s[q.i+2] >= 'A' && s[q.i+2] <= 'Z' || next == ':' && strings.HasPrefix(s[q.i:], "$::") || !pattern && strings.IndexByte("&@!,;./\\0?|<>()]", next) >= 0 || next == '#' && q.i+2 < len(s) && (word(s[q.i+2]) || s[q.i+2] == '{' || s[q.i+2] == '$') || pattern && next == '&'),
			c == '@' && (next == '_' || next == '{' || next == '$' || word(next) && !digit(next)):
			flush()
			var x *node
			if c == '@' || next == '#' {
				x = q.term()
			} else {
				q.i++
				x = q.variable("$")
				r := s[q.i:]
				elem := strings.HasPrefix(r, "[") && (!pattern || indexLike(r))
				if strings.HasPrefix(r, "[") && !pattern && !strings.Contains(r, "]") {
					p.bad("Missing right curly or square bracket at %s line %d, within string\nsyntax error at %s line %d, at EOF", p.file, line, p.file, line)
				}
				if elem && !indexLike(r) {
					elem = false
				}
				switch {
				case elem:
					q.i++
					x.k = map[string]string{"$": "@", "$*": "@*"}[x.k]
					x = q.at("el", x, q.expr())
					q.want("]")
				case strings.HasPrefix(r, "{") && (!pattern || len(r) < 2 || !digit(r[1])):
					q.i++
					x.k = map[string]string{"$": "%", "$*": "%*"}[x.k]
					x = q.at("hel", x, q.key())
				default:
					q.known("$", x.s)
				}
				for {
					r := s[q.i:]
					sub := x.k == "el" || x.k == "hel"
					if strings.HasPrefix(r, "->[") || sub && strings.HasPrefix(r, "[") && indexLike(r) {
						q.i += strings.IndexByte(r, '[') + 1
						x = q.at("el", q.at("@*", x), q.expr())
						q.want("]")
					} else if strings.HasPrefix(r, "->{") || sub && strings.HasPrefix(r, "{") {
						q.i += strings.IndexByte(r, '{') + 1
						x = q.at("hel", q.at("%*", x), q.key())
					} else {
						break
					}
				}
			}
			n.a = append(n.a, x)
		default:
			lit = append(lit, c)
			q.i++
		}
	}
	flush()
	if len(n.a) == 0 {
		n.k, n.v = "c", ""
	} else if len(n.a) == 1 && n.a[0].k == "c" {
		n.k, n.v, n.a = "c", n.a[0].v, nil
	}
	return n
}

// indexLike tells an index from a class of characters.
func indexLike(r string) bool {
	i := strings.IndexByte(r, ']')
	if i < 2 {
		return false
	}
	s := r[1:i]
	return s[0] == '$' || strings.Trim(strings.TrimPrefix(s, "-"), "0123456789") == ""
}

// escape is what a backslash and what follows it stand for, and how much of the text that is.
func escape(s string) (string, int) {
	switch c := s[1]; c {
	case 'n':
		return "\n", 2
	case 't':
		return "\t", 2
	case 'r':
		return "\r", 2
	case 'a':
		return "\a", 2
	case 'e':
		return "\x1b", 2
	case 'f':
		return "\f", 2
	case 'b':
		return "\b", 2
	case 'x':
		if strings.HasPrefix(s[2:], "{") {
			if i := strings.IndexByte(s, '}'); i > 0 {
				n, _ := strconv.ParseUint(s[3:i], 16, 20)
				return string(rune(n)), i + 1
			}
		}
		j := 2
		for j < len(s) && j < 4 && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
			j++
		}
		n, _ := strconv.ParseUint(s[2:j], 16, 8)
		return string([]byte{byte(n)}), j
	case '0', '1', '2', '3', '4', '5', '6', '7':
		j := 1
		for j < len(s) && j < 4 && s[j] >= '0' && s[j] <= '7' {
			j++
		}
		n, _ := strconv.ParseUint(s[1:j], 8, 16)
		return string([]byte{byte(n)}), j
	case 'U', 'L', 'E', 'u', 'l', 'Q', 'N', 'c':
		panic(giveUp{})
	default:
		return string([]byte{c}), 2
	}
}

// The functions that take one argument, those that take none, and those that take a list.
const (
	unaries = " defined ref scalar lc uc lcfirst ucfirst length chr ord int hex oct abs sqrt log exp sin cos rand srand quotemeta chdir rmdir readline close exit umask sleep localtime gmtime caller shift pop fc exists delete each keys values " +
		"chomp chop undef lock require chroot readlink alarm fileno eof stat lstat readdir closedir getc study pos inet_aton inet_ntoa getprotobyname gethostbyname encode_base64 decode_base64 md5_hex sha1_hex sha256_hex floor ceil basename dirname "
	nones = " time times wait wantarray fork getppid hostname getcwd cwd PF_INET AF_INET SOCK_STREAM SOCK_DGRAM INADDR_ANY SOL_SOCKET SO_REUSEADDR SOMAXCONN __FILE__ __LINE__ setsid getlogin "
	lists = " print printf say sprintf system exec open die warn join split push unshift splice reverse unlink mkdir rename chmod chown kill waitpid substr index rindex pack unpack sort map grep binmode seek read sysread syswrite socket connect " +
		"sockaddr_in pack_sockaddr_in atan2 link symlink utime opendir select bless local printf tie bind listen accept shutdown send recv setsockopt sum max min first uniq shuffle Dumper strftime usleep mkpath rmtree copy move glob "
)

func (p *parser) word() *node {
	start := p.i
	w := p.ident()
	if w == "" {
		p.fail()
	}
	n := p.op("fn", w)
	p.space()
	if strings.HasPrefix(p.src[p.i:], "=>") {
		n.k, n.v = "c", w
		return n
	}
	next := byte(0)
	if p.i < len(p.src) {
		next = p.src[p.i]
	}
	if p.subs[w] && !strings.HasPrefix(p.src[p.i:], "->") {
		n.k = "call"
		if p.take("(") {
			n.a = []*node{p.args(")")}
		} else if p.ends() || strings.IndexByte(",=.?*/+-<>|&x", next) >= 0 {
			n.a = []*node{p.at("list")}
		} else {
			n.a = []*node{p.listArgs()}
		}
		return n
	}
	switch w {
	case "my", "our", "local", "state":
		return p.mine1(w)
	case "sub":
		return p.at("anon", p.subBody())
	case "do", "eval":
		if p.peek("{") {
			return p.at(w, p.block())
		}
		if w == "do" {
			panic(giveUp{})
		}
		n.k, n.a = "evals", []*node{p.op("$", "_")}
		if !p.ends() {
			n.a[0] = p.binary(named)
		}
		return n
	case "q", "qq", "qw", "qx", "m", "qr", "s", "tr", "y":
		if next == 0 || next == ',' || next == ';' || next == ')' || next == '=' && w != "s" {
			break
		}
		switch w {
		case "q", "qq", "qw", "qx":
			return p.quoted(next, w)
		case "y":
			w = "tr"
		}
		return p.regex(w)
	case "print", "printf", "say":
		if w == "say" && !p.say {
			break
		}
		return p.print(n)
	case "sort", "map", "grep", "first":
		return p.each(n)
	case "return":
		p.i = start
		return p.stmtExpr()
	case "last", "next":
		n.k, n.s = w, ""
		if next >= 'A' && next <= 'Z' {
			n.s = p.ident()
		}
		return n
	case "STDIN", "STDOUT", "STDERR":
		n.k = "fh"
		return n
	case "__PACKAGE__":
		n.k, n.v = "c", "main"
		return n
	case "__FILE__":
		n.k, n.v = "c", p.file
		return n
	case "__LINE__":
		n.k, n.v = "c", int64(p.line())
		return n
	case "if", "unless", "while", "until", "foreach", "for", "else", "elsif":
		p.i = start
		p.fail()
	}
	has := func(l string) bool { return strings.Contains(l, " "+w+" ") && (w != "say" || p.say) }
	i := strings.LastIndex(w, "::")
	switch {
	case strings.HasPrefix(p.src[p.i:], "->"), strings.HasPrefix(p.src[p.i:], "::"):
		n.k, n.v = "c", w
		return n
	case i > 0 && (has(modules) || !has(unaries) && next != '('):
		n.k, n.v = "c", w
		return n
	case i > 0:
		w = w[i+2:]
		n.s = w
	}
	switch {
	case has(nones):
		if p.take("(") {
			p.want(")")
		}
		return n
	case has(unaries):
		if p.take("(") {
			n.a = p.args(")").a
			return n
		}
		if !p.ends() && strings.IndexByte(",=?.*+|", next) < 0 && !strings.HasPrefix(p.src[p.i:], "&&") && (next != '<' || w == "chomp") && next != '>' && next != '/' && (next != 'x' || word(p.src[min(p.i+1, len(p.src)-1)])) {
			n.a = []*node{p.binary(named)}
		}
		return n
	case has(lists):
		if p.take("(") {
			n.a = p.args(")").a
			return n
		}
		if n.a = p.listArgs().a; w == "open" && len(n.a) == 0 {
			p.fail()
		}
		return n
	case next == '(':
		p.i++
		n.k, n.a = "call", []*node{p.args(")")}
		return n
	case next == '"' || next == '\'' || next == '$' || digit(next):
		if s := strings.TrimSpace(p.src[start:]); next == '"' || next == '\'' {
			s, _, _ = strings.Cut(s, "\n")
			p.bad("%s found where operator expected (Do you need to predeclare \"%s\"?) at %s line %d, near \"%s\"\nsyntax error at %s line %d, near \"%s\"", "String", w, p.file, p.line(), s, p.file, p.line(), s)
		}
		p.fail()
	case next != 0 && word(next) && !digit(next) && !p.ends() && !strings.Contains(" x eq ne lt gt le ge cmp ", " "+p.nextWord()+" "): // a method written before its object, if anything
		o := p.ident()
		if p.space(); p.i < len(p.src) && (p.src[p.i] == ';' || word(p.src[p.i])) && !p.ends() || p.ends() {
			for !p.ends() {
				p.i++
			}
			return p.op("method", w, &node{k: "c", v: o})
		}
		p.i = start
		p.ident()
		p.space()
		p.fail()
	}
	if p.strict && w[0] >= 'a' && w[0] <= 'z' {
		p.bad("Bareword \"%s\" not allowed while \"strict subs\" in use at %s line %d.", w, p.file, p.line())
	}
	n.k, n.v = "word", w
	return n
}

func (p *parser) nextWord() string {
	j := p.i
	for j < len(p.src) && word(p.src[j]) {
		j++
	}
	return p.src[p.i:j]
}

func (p *parser) stmtExpr() *node {
	p.want("return")
	n := p.at("return")
	if !p.ends() {
		n.a = []*node{p.assign()}
	}
	return n
}

func (p *parser) mine1(w string) *node {
	n := p.op("my", w)
	if w == "local" {
		n.k = "local"
		n.a = []*node{p.binary(named)}
		return n
	}
	one := func() {
		p.space()
		if p.i >= len(p.src) || strings.IndexByte("$@%", p.src[p.i]) < 0 {
			p.fail()
		}
		s := p.src[p.i : p.i+1]
		p.i++
		v := p.op(s, p.ident())
		if v.s == "" {
			p.fail()
		}
		n.a = append(n.a, v)
	}
	if p.take("(") {
		n.v = true // a list
		for !p.take(")") {
			if p.take("undef") {
				n.a = append(n.a, p.op("$", " undef"))
			} else {
				one()
			}
			p.take(",")
		}
	} else {
		one()
	}
	for _, v := range n.a {
		p.declare(v.k + v.s)
	}
	return n
}

// listArgs reads arguments without brackets around them.
func (p *parser) listArgs() *node {
	n := p.at("list")
	if p.ends() && !p.bareKey() {
		return n
	}
	x := p.comma()
	if x.k == "list" {
		return x
	}
	n.a = []*node{x}
	return n
}

func (p *parser) print(n *node) *node {
	n.k = "print"
	paren := false
	if p.peek("(") { // print (...) . "x" prints only what is in the brackets
		p.i++
		paren = true
	}
	p.space()
	start := p.i
	n.a = []*node{nil}
	if w := p.ident(); w != "" && (strings.ToUpper(w) == w) && !p.subs[w] {
		if p.space(); p.i < len(p.src) && strings.IndexByte(",.(=-+", p.src[p.i]) < 0 {
			n.a[0] = p.op("fh", w)
		}
	} else if strings.HasPrefix(p.src[p.i:], "{") {
		p.i++
		n.a[0] = p.expr()
		p.want("}")
		start = p.i
	} else if strings.HasPrefix(p.src[p.i:], "$") {
		p.i++
		name := p.ident()
		space := p.i
		if p.space(); name != "" && p.i > space && p.i < len(p.src) && (strings.IndexByte("\"'$@", p.src[p.i]) >= 0 || word(p.src[p.i]) && !p.ends() && !strings.Contains(" x eq ne lt gt le ge cmp and or ", " "+p.nextWord()+" ")) {
			n.a[0] = p.op("$", name)
		}
	}
	if n.a[0] == nil {
		p.i = start
	}
	if paren {
		n.a = append(n.a, p.args(")"))
	} else {
		n.a = append(n.a, p.listArgs())
	}
	return n
}

// each reads sort, map, grep and first, whose first argument may be a block.
func (p *parser) each(n *node) *node {
	n.k = "each"
	paren := p.take("(")
	n.a = []*node{nil, nil}
	switch {
	case p.peek("{") && (n.s != "map" || !p.hashAhead()):
		n.a[0] = p.block()
		p.take(",")
	case n.s == "sort":
		if p.peek("$") {
			j := p.i
			p.i++
			name := p.ident()
			if p.space(); p.i < len(p.src) && (p.src[p.i] == '@' || p.src[p.i] == '(') {
				n.a[0] = p.at("callref", p.op("$", name), p.at("list"))
			} else {
				p.i = j
			}
		} else if j := p.i; p.i < len(p.src) && word(p.src[p.i]) {
			if w := p.ident(); p.subs[w] && (p.peek("@") || p.peek("(")) {
				n.a[0] = p.op("call", w, p.at("list"))
			} else {
				p.i = j
			}
		}
	default:
		n.a[0] = p.assign()
		p.want(",")
	}
	if paren {
		n.a[1] = p.args(")")
	} else {
		n.a[1] = p.listArgs()
	}
	return n
}

// hashAhead guesses, as Perl does, whether { after map starts a hash.
func (p *parser) hashAhead() bool {
	j := matching(p.src, p.i)
	return j > 0 && strings.HasPrefix(strings.TrimLeft(p.src[j+1:], " \n"), ",")
}

func matching(s string, i int) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}
