package pl

import (
	"fmt"
	"slices"
	"strings"
)

type node struct {
	k    string // what it is
	s    string // a name or an operator
	v    any    // a constant, or what a kind needs besides
	a    []*node
	i    int // of a variable, 1 + its place in the pad, or 0 for one of a package
	line int
}

type (
	giveUp struct{ what string } // something this package does not know; the Host is told so
	// syntax is an error found while reading.
	syntax struct {
		text  string
		whole bool // nothing is to be said after it
		code  int
	}
)

// decl is a variable made by my, our or state. Each knows the one before it, so that all that can be seen from some
// place are a list that nobody changes.
type decl struct {
	up    *decl
	name  string // with its sigil
	slot  int
	fn    *fnState
	our   string // the full name
	state bool
}

// fnState is a sub that is being read.
type fnState struct {
	outer  *fnState
	n      int           // places in its pad
	caps   []capture     // what it takes from outside
	has    map[*decl]int // where those are
	pad    []any         // of what runs once, a file or the text of an eval: its variables exist while it is read
	once   bool
	name   string
	closed bool // it has been read, and can take nothing more
}

type capture struct {
	from, to int
	sigil    byte
	unit     *fnState // if set, the variable is of this file
}

// pragmas are what use and no switch within a block.
type pragmas struct {
	pkg                         string
	vars, refs, subs, say, sigs bool
	integer, state              bool
}

// place is all that the text of an eval needs to know of where it is.
type place struct {
	scope *decl
	fn    *fnState
	pragmas
}

type parser struct {
	in    *Interp
	src   string
	file  string
	first int // the line the source starts on
	i     int
	depth int
	scope *decl
	pend  []*decl // declared in this statement
	fn    *fnState
	pragmas
	docs   []*heredoc
	nodes  int
	seen   int
	lines  int
	errs   []string
	local  bool // the block being read has a local
	inText bool // within a string
}

type heredoc struct {
	end    string
	raw    bool
	indent bool
	n      *node
}

const (
	maxNodes  = 400_000
	maxErrors = 10
)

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
	p.nodes++
	p.in.parsed++
	if p.in.parsed > maxNodes {
		panic(outOfMemory{})
	}
	if p.nodes&511 == 0 {
		p.in.step(512)
		p.in.fixed += 512 * 120
		p.in.charge(512 * 120)
	}
	return &node{k: k, a: a, line: p.line()}
}

func (p *parser) op(k, s string, a ...*node) *node {
	n := p.at(k, a...)
	n.s = s
	return n
}

func (p *parser) constant(v any) *node {
	n := p.at("c")
	n.v = v
	return n
}

func (p *parser) bad(format string, a ...any) {
	panic(&syntax{text: strings.Join(append(p.errs, fmt.Sprintf(format, a...)), "\n")})
}

// later notes an error that reading goes on after.
func (p *parser) later(format string, a ...any) {
	if p.errs = append(p.errs, fmt.Sprintf(format, a...)); len(p.errs) >= maxErrors {
		panic(&syntax{text: strings.Join(p.errs, "\n") + "\n" + p.file + " has too many errors.", whole: true})
	}
}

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
	if from < p.i {
		if last := strings.TrimRight(p.src[from:p.i], " \t\n")[0]; what != "" && (word(last) || last == '"' || last == '\'' || last == '$') {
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
	if p.depth++; p.depth > 400 {
		panic(outOfMemory{})
	}
	return func() { p.depth-- }
}

func word(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}
func digit(c byte) bool  { return c >= '0' && c <= '9' }
func letter(c byte) bool { return word(c) && !digit(c) }

// next is the byte n places on, or 0.
func (p *parser) next(n int) byte {
	if p.i+n < len(p.src) {
		return p.src[p.i+n]
	}
	return 0
}

// space skips blanks, comments, documentation and the bodies of here-documents.
func (p *parser) space() {
	for p.i < len(p.src) {
		switch p.src[p.i] {
		case '\n':
			p.i++
			docs := p.docs
			p.docs = nil
			for _, d := range docs {
				p.heredoc(d)
			}
			p.pod()
		case ' ', '\t', '\r', '\f':
			p.i++
		case '#':
			if j := strings.IndexByte(p.src[p.i:], '\n'); j >= 0 {
				p.i += j
			} else {
				p.i = len(p.src)
			}
			if p.i < len(p.src) && p.i+1 < len(p.src) && strings.HasPrefix(p.src[p.i+1:], "# line ") {
				p.i++
			}
		case 0: // the end of a text that eval was given, as unpack leaves them
			if !strings.HasPrefix(p.file, "(eval ") || p.inText {
				return
			}
			p.src = p.src[:p.i]
			return
		case '_', 4, 26:
			p.end()
			return
		default:
			return
		}
	}
}

// end cuts the program off at __END__ or __DATA__, or at the ^D or ^Z that means the same: the rest is for it to read.
func (p *parser) end() {
	r := p.src[p.i:]
	n := 1
	for _, w := range []string{"__END__", "__DATA__"} {
		if strings.HasPrefix(r, w) && (len(r) == len(w) || !word(r[len(w)])) {
			n = len(w)
		}
	}
	if p.inText || r[0] == '_' && n == 1 {
		return
	}
	if _, rest, ok := strings.Cut(r[n:], "\n"); ok {
		p.in.data(p.pkg, rest)
	}
	p.src = p.src[:p.i]
}

// pod skips documentation, which begins at the start of a line.
func (p *parser) pod() {
	if p.next(0) == '=' && letter(p.next(1)) && !p.inText {
		if j := strings.Index(p.src[p.i:], "\n=cut"); j >= 0 {
			p.i += j + 5
			if j = strings.IndexByte(p.src[p.i:], '\n'); j >= 0 {
				p.i += j
				return
			}
		}
		p.i = len(p.src)
	}
}

func (p *parser) heredoc(d *heredoc) {
	var body []string
	line := p.line()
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
	x := p.inside(s, line, false)
	*d.n = node{k: x.k, s: x.s, v: x.v, a: x.a, i: x.i, line: d.n.line}
}

func (p *parser) peek(s string) bool {
	p.space()
	if !strings.HasPrefix(p.src[p.i:], s) {
		return false
	}
	return !word(s[len(s)-1]) || !word(p.next(len(s)))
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
	for j < len(p.src) {
		if word(p.src[j]) {
			j++
		} else if strings.HasPrefix(p.src[j:], "::") && (j+2 < len(p.src) && word(p.src[j+2]) || j > p.i) {
			j += 2
		} else if p.src[j] == '\'' && j > p.i && j+1 < len(p.src) && letter(p.src[j+1]) && p.inText {
			j++
		} else {
			break
		}
	}
	s := p.src[p.i:j]
	if s != "" && digit(s[0]) {
		return ""
	}
	p.i = j
	if strings.Contains(s, "'") {
		s = strings.ReplaceAll(s, "'", "::")
	}
	return s
}

func (p *parser) name() string {
	p.space()
	return p.ident()
}

// word at p.i, without moving on.
func (p *parser) nextWord() string {
	j := p.i
	for j < len(p.src) && word(p.src[j]) {
		j++
	}
	return p.src[p.i:j]
}

// Scopes.

// introduce makes what this statement declared visible.
func (p *parser) introduce() {
	for _, d := range p.pend {
		d.up = p.scope
		p.scope = d
	}
	p.pend = p.pend[:0]
}

func (p *parser) scoped(f func()) {
	p.introduce()
	scope, prag, local := p.scope, p.pragmas, p.local
	f()
	p.introduce()
	p.scope, p.pragmas, p.local = scope, prag, local
}

func (p *parser) declare(name, how string) *node {
	n := p.op(name[:1], name[1:])
	d := &decl{name: name, fn: p.fn}
	switch how {
	case "our":
		d.our = p.full(name[1:])
		n.s = d.our
	case "state":
		d.state = true
		fallthrough
	default:
		d.slot = p.fn.n
		p.fn.n++
		if p.fn.n > 1<<16 {
			panic(outOfMemory{})
		}
		if p.fn.once {
			p.fn.pad = append(p.fn.pad, nil)
		}
		n.i = d.slot + 1
	}
	p.pend = append(p.pend, d)
	return n
}

func (p *parser) lookup(name string) *decl {
	n := 0
	defer func() { p.in.step(n / 32) }()
	for d := p.scope; d != nil; d = d.up {
		if n++; d.name == name {
			return d
		}
	}
	return nil
}

// slot is where f keeps d, which it takes from outside if need be.
func (f *fnState) slot(d *decl) int {
	if d.fn == f {
		return d.slot
	}
	if i, ok := f.has[d]; ok {
		return i
	}
	c := capture{to: f.n, sigil: d.name[0]}
	f.n++
	if f.once {
		f.pad = append(f.pad, nil)
	}
	if f.outer == nil || f.outer.closed && !f.outer.knows(d) {
		c.from, c.unit = d.slot, d.fn
	} else {
		c.from = f.outer.slot(d)
	}
	if f.has == nil {
		f.has = map[*decl]int{}
	}
	f.has[d] = c.to
	f.caps = append(f.caps, c)
	return c.to
}

// file says whether f is that of a file, whose variables stay.
func (f *fnState) file() bool { return f.once && f.outer == nil }

func (f *fnState) knows(d *decl) bool {
	_, ok := f.has[d]
	return ok || d.fn == f
}

const special = " ENV ARGV INC SIG STDIN STDOUT STDERR ARGVOUT _ "

// full is the whole name of something of a package.
func (p *parser) full(name string) string { return qualify(name, p.pkg) }

func qualify(name, pkg string) string {
	switch {
	case strings.HasPrefix(name, "::"):
		return "main" + name
	case strings.HasPrefix(name, "main::"):
		if r := name[6:]; strings.Contains(r, "::") {
			return r
		}
		return name
	case strings.Contains(name, "::"):
		return name
	case name == "" || !letter(name[0]) || strings.Contains(special, " "+name+" "):
		return "main::" + name
	}
	return pkg + "::" + name
}

// variable makes n the variable of that name, and complains about one that has not been declared when strict is on.
func (p *parser) resolve(n *node, sigil, name string) {
	n.k = sigil
	if !strings.Contains(name, "::") {
		if d := p.lookup(sigil + name); d != nil {
			if d.our != "" {
				n.s = d.our
			} else {
				n.i = p.fn.slot(d) + 1
				n.s = name
			}
			return
		}
		if p.vars && name != "" && letter(name[0]) && !strings.Contains(special, " "+name+" ") && (sigil != "$" || name != "a" && name != "b") && !p.in.imported(p.pkg, sigil, name) {
			p.later("Global symbol \"%s%s\" requires explicit package name (did you forget to declare \"my %s%s\"?) at %s line %d.", sigil, name, sigil, name, p.file, p.line())
		}
	}
	n.s = p.full(name)
}

// Statements.

// program reads the whole source.
func (p *parser) program() *node {
	n := p.at("block")
	pr := p.pragmas
	n.v = &pr
	p.pod()
	for p.space(); p.i < len(p.src); p.space() {
		if p.src[p.i] == '}' {
			p.bad("Unmatched right curly bracket at %s line %d, at end of line\nsyntax error at %s line %d, near \"%s\"", p.file, p.line(), p.file, p.line(), p.src[p.before():p.i+1])
		}
		if s := p.stmt(); s != nil {
			n.a = append(n.a, s)
		}
	}
	if len(p.docs) > 0 {
		p.heredoc(p.docs[0])
	}
	if len(p.errs) > 0 {
		panic(&syntax{text: strings.Join(p.errs, "\n")})
	}
	if p.local {
		n.i = 1
	}
	return n
}

func (p *parser) block() *node {
	defer p.enter()()
	line := p.line()
	p.want("{")
	n := p.at("block")
	pr := p.pragmas
	n.v = &pr
	p.scoped(func() {
		p.local = false
		for !p.take("}") {
			if p.space(); p.i >= len(p.src) {
				p.bad("Missing right curly or square bracket at %s line %d, at end of line\nsyntax error at %s line %d, at EOF", p.file, line, p.file, p.line())
			}
			if s := p.stmt(); s != nil {
				n.a = append(n.a, s)
			}
		}
		if p.local {
			n.i = 1
		}
	})
	return n
}

func (p *parser) stmt() *node {
	p.space()
	line := p.line()
	n := p.statement()
	p.introduce()
	if n != nil {
		n.line = line
	}
	return n
}

// cond reads a condition in its brackets.
func (p *parser) cond() *node {
	p.want("(")
	c := p.expr()
	p.want(")")
	p.introduce()
	return c
}

func (p *parser) statement() *node {
	if p.take(";") {
		return nil
	}
	if p.peek("{") && !p.hashAhead() {
		return p.bare("")
	}
	start := p.i
	label := ""
	w := p.ident()
	if w != "" && !strings.Contains(w, "::") && p.peek(":") && !p.peek("::") && !strings.Contains(" default q qq qw qx m s y tr qr ", " "+w+" ") && !strings.Contains(p.src[start:p.i], "\n") {
		p.i++
		label = w
		if p.peek("{") {
			return p.bare(label)
		}
		if p.peek(";") || p.peek("}") {
			return nil
		}
		start = p.i
		w = p.ident()
	}
	if w != "" && p.peek("=>") {
		w = ""
	}
	switch w {
	case "if", "unless":
		var n *node
		p.scoped(func() { n = p.ifStmt(w) })
		return n
	case "while", "until":
		var n *node
		p.scoped(func() {
			p.want("(")
			c := p.constant(int64(1))
			if !p.peek(")") {
				c = p.expr()
			}
			p.want(")")
			p.introduce()
			c = p.whileCond(c)
			if w == "until" {
				c = p.at("not", c)
			}
			n = p.op("while", label, c, p.block(), nil)
			if p.take("continue") {
				n.a[2] = p.block()
			}
		})
		return n
	case "for", "foreach":
		var n *node
		p.scoped(func() { n = p.forStmt(label) })
		return n
	case "sub":
		if p.space(); letter(p.next(0)) || p.next(0) == ':' {
			p.named()
			return nil
		}
	case "BEGIN", "END", "INIT", "CHECK", "UNITCHECK":
		if p.peek("{") {
			f := p.sub(w, false)
			p.in.special(w, p, f)
			return nil
		}
	case "package":
		return p.packageStmt()
	case "use", "no":
		if p.space(); letter(p.next(0)) || digit(p.next(0)) {
			p.use(w)
			return p.pragmaNode()
		}
	case "format":
		if n := p.name(); (n != "" || p.peek("=")) && p.peek("=") {
			p.i = start
			p.i += len("format")
			p.space()
			if n != "" {
				p.ident()
				p.space()
			}
			p.fail()
		}
	}
	p.i = start
	return p.modifiers(p.expr())
}

func (p *parser) bare(label string) *node {
	n := p.op("bare", label, p.block(), nil)
	if p.take("continue") {
		n.a[1] = p.block()
	}
	return n
}

func (p *parser) packageStmt() *node {
	name := p.name()
	if name == "" {
		p.fail()
	}
	if p.space(); digit(p.next(0)) || p.next(0) == 'v' {
		v := p.expr()
		p.in.glob(name + "::VERSION").scalar().v = v.v
	}
	if p.peek("{") {
		old := p.pkg
		p.pkg = name
		b := p.block()
		p.pkg = old
		return p.op("bare", "", b, nil)
	}
	p.pkg = name
	if !p.take(";") && !p.peek("}") && p.i < len(p.src) {
		p.fail()
	}
	return p.pragmaNode()
}

// pragmaNode is a statement that does nothing, but from which on something else is in force.
func (p *parser) pragmaNode() *node {
	n := p.at("pragma")
	pr := p.pragmas
	n.v = &pr
	return n
}

// ends says whether nothing more belongs to the expression before this place.
func (p *parser) ends() bool {
	p.space()
	if p.i >= len(p.src) {
		return true
	}
	switch c := p.src[p.i]; c {
	case ';', ')', ']', '}':
		return true
	case ':':
		return p.next(1) != ':'
	default:
		if letter(c) {
			return strings.Contains(" if unless while until for foreach and or xor ", " "+p.nextWord()+" ")
		}
	}
	return false
}

func (p *parser) modifiers(n *node) *node {
	for {
		p.space()
		switch p.nextWord() {
		case "if":
			p.i += 2
			n = p.at("if", p.expr(), n, nil)
		case "unless":
			p.i += 6
			n = p.at("if", p.at("not", p.expr()), n, nil)
		case "while", "until":
			w := p.nextWord()
			p.i += 5
			c := p.whileCond(p.expr())
			if w == "until" {
				c = p.at("not", c)
			}
			k := "while"
			if n.k == "do" {
				k = "dowhile"
			}
			n = p.at(k, c, n, nil)
		case "foreach", "for":
			p.i += len(p.nextWord())
			n = p.at("foreach", nil, p.expr(), n, nil)
		default:
			if p.take(";") || p.peek("}") || p.i >= len(p.src) {
				return n
			}
			p.fail()
		}
	}
}

// whileCond adds what Perl does to a condition that only reads: it goes into $_, and is tried for being defined.
func (p *parser) whileCond(c *node) *node {
	reads := func(n *node) bool {
		return n.k == "read" || n.k == "fn" && (n.s == "readdir" || n.s == "shift" || n.s == "each" || n.s == "glob") && n.s != "shift"
	}
	switch {
	case reads(c):
		v := p.at("$")
		p.resolve(v, "$", "_")
		if c.k == "fn" && c.s == "each" {
			return c
		}
		return p.op("fn", "defined", p.at("assign", v, c))
	case c.k == "assign" && reads(c.a[1]) && (c.a[0].k == "$" || c.a[0].k == "my" && c.a[0].v == nil || c.a[0].k == "el" || c.a[0].k == "hel") && c.a[1].s != "each":
		return p.op("fn", "defined", c)
	}
	return c
}

func (p *parser) ifStmt(w string) *node {
	defer p.enter()()
	c := p.cond()
	if w == "unless" {
		c = p.at("not", c)
	}
	n := p.at("if", c, p.block(), nil)
	if p.take("elsif") {
		n.a[2] = p.ifStmt("if")
	} else if p.take("else") {
		n.a[2] = p.block()
	}
	return n
}

func (p *parser) forStmt(label string) *node {
	var v *node
	p.space()
	switch w := p.nextWord(); w {
	case "my", "our", "state":
		p.i += len(w)
		p.want("$")
		v = p.declare("$"+p.ident(), w)
		if v.i > 0 {
			v.v = true // its own for each round
		}
	default:
		if p.take("$") {
			v = p.at("$")
			p.resolve(v, "$", p.ident())
		}
	}
	pend := p.pend
	p.pend = nil // not in the list
	p.want("(")
	list := func(l *node) *node {
		p.pend = append(p.pend, pend...)
		p.introduce()
		n := p.op("foreach", label, v, l, p.block(), nil)
		if p.take("continue") {
			n.a[3] = p.block()
		}
		return n
	}
	if v == nil {
		var parts [3]*node
		for i := range parts {
			if !p.peek(";") && !p.peek(")") {
				parts[i] = p.expr()
				p.introduce()
			}
			if i == 0 && p.take(")") { // a list after all
				l := parts[0]
				if l == nil {
					l = p.at("list")
				}
				return list(l)
			}
			if i < 2 {
				p.want(";")
			}
		}
		p.want(")")
		if parts[1] != nil {
			parts[1] = p.whileCond(parts[1])
		}
		return p.op("cfor", label, parts[0], parts[1], parts[2], p.block())
	}
	l := p.at("list")
	if !p.peek(")") {
		l = p.expr()
	}
	p.want(")")
	return list(l)
}

// proto is a sub that has been read: its instructions, and where what it takes from outside goes.
type proto struct {
	ins  []ins
	fn   *fnState
	n    int // places in its pad
	caps []capture
	file string
	pkg  string
	size int64 // bytes that it takes, with the protos and patterns in it
}

// sub reads the body of a sub, with what comes before it.
func (p *parser) sub(name string, sig bool) *proto {
	outer := p.fn
	p.fn = &fnState{outer: outer, name: name}
	defer func() { p.fn = outer }()
	var body *node
	pend := p.pend
	p.pend = nil
	p.scoped(func() {
		var first []*node
		if sig {
			first = p.signature()
		}
		for p.take(":") {
			p.name()
			if p.next(0) == '(' {
				p.delimited()
			}
		}
		body = p.block()
		body.a = append(first, body.a...)
	})
	p.pend = pend
	return p.in.compile(p, body)
}

// signature reads what the arguments are to be called, and makes statements of it that do so.
func (p *parser) signature() []*node {
	if !p.take("(") {
		return nil
	}
	at := p.i
	j := strings.IndexByte(p.src[p.i:], ')')
	if j < 0 {
		p.fail()
	}
	if s := p.src[p.i : p.i+j]; strings.Trim(s, "$@%&;*\\ _+[]") == "" && !p.sigs || s == "" {
		p.i += j + 1
		return nil
	} else if !p.sigs {
		near := strings.TrimRight(p.src[at:min(len(p.src), at+j)], "\n")
		p.bad("Illegal character in prototype for %s : %s at %s line %d.", p.subName(), near, p.file, p.line())
	}
	args := p.op("@", "main::_")
	l := p.op("my", "my")
	l.v = true
	out := []*node{p.at("assign", l, args)}
	for i := 0; !p.take(")"); i++ {
		p.space()
		s := p.next(0)
		if strings.IndexByte("$@%", s) < 0 {
			p.fail()
		}
		p.i++
		name := p.ident()
		if name == "" {
			l.a = append(l.a, p.op("fn", "undef"))
		} else {
			l.a = append(l.a, p.declare(string([]byte{s})+name, "my"))
			p.introduce()
		}
		for _, o := range []string{"//=", "||=", "="} {
			if p.take(o) {
				v := p.at("$")
				p.resolve(v, "$", name)
				cond := p.op("bin", "<=", p.at("scalar", args), p.constant(int64(i)))
				if o != "=" {
					cond = p.at("not", p.op("fn", "defined", v))
				}
				out = append(out, p.at("if", cond, p.at("assign", v, p.assign()), nil))
				break
			}
		}
		if !p.take(",") && !p.peek(")") {
			p.fail()
		}
	}
	return out
}

func (p *parser) subName() string {
	if p.fn.name == "" {
		return "ANON"
	}
	return p.pkg + "::" + p.fn.name
}

// prototype looks at what is between the brackets of a sub, for how calls of it are to be read.
func (p *parser) prototype() (string, bool) {
	if p.space(); p.next(0) != '(' || p.sigs {
		return "", false
	}
	j := strings.IndexByte(p.src[p.i:], ')')
	if j < 0 {
		return "", false
	}
	s := strings.ReplaceAll(p.src[p.i+1:p.i+j], " ", "")
	return s, strings.Trim(s, "$@%&;*\\_+[]") == ""
}

func (p *parser) named() {
	name := p.ident()
	full := p.full(name)
	if strings.Contains(special, " "+name+" ") {
		full = p.pkg + "::" + name
	}
	c := p.in.declare(full)
	if s, ok := p.prototype(); ok {
		if p.in.protos == nil {
			p.in.protos = map[string]string{}
		}
		p.in.protos[full] = s
	}
	if j := p.i; p.peek(";") || p.peek("(") && p.forward() {
		p.want(";")
		return
	} else {
		p.i = j
	}
	f := p.sub(name, true)
	if p.fn.once { // it may run before the rest has been read
		*c = code{name: c.name, pkg: c.pkg, p: f, caps: p.in.captured(f, p.fn.pad), mark: c.mark, bless: c.bless}
		return
	}
	*c = code{name: c.name, pkg: c.pkg, p: f, caps: p.in.captured(f, nil), mark: c.mark, bless: c.bless}
}

func (p *parser) forward() bool {
	j := strings.IndexByte(p.src[p.i:], ')')
	if j < 0 {
		return false
	}
	at := p.i
	p.i += j + 1
	if p.peek(";") {
		return true
	}
	p.i = at
	return false
}

func (p *parser) use(w string) {
	line := p.line()
	at := fmt.Sprintf("at %s line %d.", p.file, line)
	if p.first == 0 { // -M
		at = "\x00"
	}
	if c := p.next(0); digit(c) || c == 'v' && digit(p.next(1)) {
		from := p.i
		for p.i < len(p.src) && (word(p.src[p.i]) || p.src[p.i] == '.') {
			p.i++
		}
		if v := strings.TrimPrefix(p.src[from:p.i], "v"); w == "use" {
			n := versionOf(v)
			if n > 5038002 {
				s := fmt.Sprintf("Perl v%d.%d.%d required--this is only v5.38.2, stopped %s\nBEGIN failed--compilation aborted %s", n/1000000, n/1000%1000, n%1000, at, at)
				panic(&syntax{text: s, whole: true, code: 255})
			}
			p.say, p.state = p.say || n >= 5010000, true
			if n >= 5012000 {
				p.vars, p.refs, p.subs = true, true, true
			}
			if n >= 5036000 {
				p.sigs = true
			}
		}
		p.semicolon()
		return
	}
	name := p.ident()
	if name == "" {
		p.fail()
	}
	p.space()
	if digit(p.next(0)) || p.next(0) == 'v' && digit(p.next(1)) { // a version
		for p.i < len(p.src) && (word(p.src[p.i]) || p.src[p.i] == '.') {
			p.i++
		}
	}
	var args []any
	given := false
	if p.space(); p.i < len(p.src) && p.src[p.i] != ';' && p.src[p.i] != '}' {
		given = true
		x := p.expr()
		args = p.in.now(p, x)
	}
	p.semicolon()
	p.introduce()
	if p.pragma(w == "use", name, args) {
		return
	}
	p.in.use(p, w == "use", name, args, given)
}

func (p *parser) semicolon() {
	if !p.take(";") && !p.peek("}") && p.i < len(p.src) {
		p.fail()
	}
}

func (p *parser) pragma(on bool, name string, args []any) bool {
	has := func(s string) bool {
		return slices.ContainsFunc(args, func(v any) bool { return strings.TrimPrefix(p.in.str(v), ":") == s })
	}
	switch name {
	case "strict":
		if len(args) == 0 || has("vars") {
			p.vars = on
		}
		if len(args) == 0 || has("refs") {
			p.refs = on
		}
		if len(args) == 0 || has("subs") {
			p.subs = on
		}
	case "feature", "experimental":
		for _, a := range args {
			switch s := p.in.str(a); {
			case s == "say":
				p.say = on
			case s == "state":
				p.state = on
			case s == "signatures":
				p.sigs = on
			case strings.HasPrefix(s, ":"):
				p.say, p.state = on, on
				if strings.Trim(s[1:], "0123456789.") == "" && s >= ":5.36" {
					p.sigs = on
				}
			}
		}
	case "integer":
		p.integer = on
	case "warnings", "utf8", "bytes", "diagnostics", "locale", "less", "sort", "re", "mro", "autodie", "bigint", "bignum", "bigrat", "encoding", "filetest", "autouse", "deprecate", "vmsish", "builtin", "charnames":
		switch name {
		case "bigint", "bignum", "bigrat":
			panic(giveUp{"use " + name})
		}
	case "lib":
		l := p.in.glob("main::INC").array()
		for i := len(args) - 1; i >= 0 && on; i-- {
			l.l = slices.Insert(l.l, 0, &cell{v: args[i]})
		}
	case "vars":
		for _, a := range args {
			if s := p.in.str(a); len(s) > 1 {
				p.in.export(p.pkg, s[:1], s[1:])
			}
		}
	case "subs":
		for _, a := range args {
			p.in.declare(p.full(p.in.str(a)))
			p.in.export(p.pkg, "&", p.in.str(a))
		}
	default:
		return false
	}
	return true
}

// versionOf is 5010001 for 5.10.1, 5.010001 and 5.010_001.
func versionOf(s string) int {
	s = strings.ReplaceAll(s, "_", "")
	l := strings.Split(s, ".")
	if len(l) == 2 && len(l[1]) >= 3 {
		f := l[1] + "000000"
		l = []string{l[0], f[:3], f[3:6]}
	}
	n := 0
	for i := range 3 {
		v := 0
		if i < len(l) {
			for _, c := range []byte(l[i]) {
				if digit(c) && v < 1000 {
					v = v*10 + int(c-'0')
				}
			}
		}
		n = n*1000 + v
	}
	return n
}
