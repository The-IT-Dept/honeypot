package cc

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

type macro struct {
	name   string
	params []string
	call   bool // it takes arguments
	rest   bool // the last takes all that is left
	body   []token
	at     place
	own    func(p *prep, at token) token // of those that are different each time
}

// bring is an #include of a file of the visitor's: where the directive is, and what came in its place.
type bring struct{ start, end, id int }

// source is a file that was read.
type source struct {
	name, src string
	fixed     bool
	in        []bring
	once      bool
	from      place   // the #include
	lines     []int32 // where each begins, once a message shows one
	quote     string  // the name as __FILE__ has it, once that is asked for
}

// prep turns a source into tokens: it follows directives and expands macros.
type prep struct {
	pushed map[string][]*macro
	*diag
	open   func(name string) (string, bool) // a file of the machine
	dirs   []string                         // of -I
	macros map[string]*macro
	in     []*file
	ahead  []token // the last comes first
	count  int     // of __COUNTER__
	made   int     // tokens
	size   int     // bytes
	once   map[string]bool
	now    time.Time
	main   string
	unread func(what string)
	narrow bool // for 32 bits
}

const (
	maxTokens = 600_000
	tokenSize = 96      // of a token in a list that grows
	maxText   = 4 << 20 // of all sources
	maxNested = 200
	maxName   = 4096 // of a file
)

// enter begins with a file.
func (p *prep) enter(name, src string, fixed bool, from place) *file {
	if p.size += len(src); p.size > maxText {
		panic(errTooLarge)
	}
	if !fixed {
		p.take(len(src))
	}
	p.take(256)
	p.files = append(p.files, &source{name: name, src: src, fixed: fixed, from: from})
	f := &file{name: name, src: src, fixed: fixed, line: 1, bol: true, id: int32(len(p.files) - 1)}
	p.in = append(p.in, f)
	return f
}

func (p *prep) live() bool {
	c := p.in[len(p.in)-1].conds
	return len(c) == 0 || c[len(c)-1].on
}

// raw is the next token before macros, and follows directives.
func (p *prep) raw() token {
	if n := len(p.ahead); n > 0 {
		t := p.ahead[n-1]
		p.ahead = p.ahead[:n-1]
		p.give(tokenSize)
		p.step(16)
		return t
	}
	for {
		f := p.in[len(p.in)-1]
		if !p.live() && !p.skip(f) {
			continue
		}
		t := f.token(p, false)
		if p.made++; p.made > maxTokens {
			panic(errTooLarge)
		}
		switch {
		case t.kind == eof:
			for i := len(f.conds) - 1; i >= 0; i-- {
				p.say(f.conds[i].at, "error", "unterminated #"+pick(f.conds[i].last, "else", "if"))
			}
			if len(p.in) == 1 {
				return t
			}
			p.in = p.in[:len(p.in)-1]
			continue
		case t.kind == punct && t.s == "#" && t.first:
			p.directive(f, t)
			continue
		}
		return t
	}
}

// skip passes over what a condition leaves out, up to the next directive. It is false when the file is over.
func (p *prep) skip(f *file) bool {
	for f.i < len(f.src) {
		l := f.src[f.i:]
		if i := strings.IndexByte(l, '\n'); i >= 0 {
			l = l[:i]
		}
		p.step(16 + len(l)/16)
		if f.bol {
			if s := strings.TrimLeft(l, " \t"); strings.HasPrefix(s, "#") {
				f.i += len(l) - len(s)
				t := f.token(p, true)
				p.directive(f, t)
				if p.live() {
					return true
				}
				continue
			}
		}
		if f.i += len(l); f.i < len(f.src) {
			f.i++
			f.line++
			f.start, f.bol = f.i, true
		}
	}
	return true
}

// rest reads what is left of a directive.
func (f *file) rest(p *prep) (l []token) {
	for {
		t := f.token(p, true)
		if t.kind == newline {
			return l
		}
		p.list(1)
		l = append(l, t)
	}
}

// list is told of n tokens more in a list that lasts until the directive or the macro is dealt with.
func (p *prep) list(n int) {
	if p.toll != nil {
		p.take(n * tokenSize)
		p.mark += int64(n * tokenSize)
	}
	p.step(8 * n)
}

// lists begins to count those of a directive or of a macro. What it returns gives them back.
func (p *prep) lists() (end func()) {
	if p.toll == nil {
		return func() {}
	}
	was := p.mark
	p.mark = 0
	return func() { p.give(int(p.mark)); p.mark = was }
}

func (p *prep) directive(f *file, hash token) {
	defer p.lists()()
	d := f.token(p, true)
	if d.kind == newline {
		return
	}
	live := p.live()
	top := func() *cond {
		if len(f.conds) == 0 {
			p.say(d.at, "error", "#"+d.s+" without #if")
			return nil
		}
		return &f.conds[len(f.conds)-1]
	}
	if d.kind == number && live { // a line marker, or what we make of an #include
		l := f.rest(p)
		n, _ := strconv.ParseInt(d.s, 10, 32)
		if len(l) > 0 && l[0].kind == text {
			f.name = strings.Trim(l[0].s, `"`)
			p.take(256)
			p.files = append(p.files, &source{name: f.name, src: f.src})
			f.id = int32(len(p.files) - 1)
		}
		f.line = int32(n) - 1
		return
	}
	switch d.s {
	case "if", "ifdef", "ifndef":
		on := false
		if live {
			l := f.rest(p)
			switch {
			case d.s != "if" && len(l) == 0:
				p.say(d.at, "error", "no macro name given in #"+d.s+" directive")
			case d.s != "if":
				on = (p.macros[l[0].s] != nil) == (d.s == "ifdef")
			default:
				on = p.truth(d, l)
			}
		} else {
			f.eol()
		}
		p.take(2 * 56)
		f.conds = append(f.conds, cond{at: d.at, on: live && on, seen: on, outer: live})
		return
	case "elif", "elifdef", "elifndef":
		c := top()
		if c == nil {
			f.eol()
			return
		}
		if c.last {
			p.say(d.at, "error", "#elif after #else")
		}
		if c.seen || !c.outer {
			c.on = false
			f.eol()
			return
		}
		l := f.rest(p)
		switch {
		case d.s == "elif":
			c.on = p.truth(d, l)
		case len(l) > 0:
			c.on = (p.macros[l[0].s] != nil) == (d.s == "elifdef")
		}
		c.seen = c.on
		return
	case "else":
		if c := top(); c != nil {
			if c.last {
				p.say(d.at, "error", "#else after #else")
			}
			c.on, c.seen, c.last = c.outer && !c.seen, true, true
		}
		p.surplus(d, f.rest(p))
		return
	case "endif":
		if c := top(); c != nil {
			f.conds = f.conds[:len(f.conds)-1]
		}
		p.surplus(d, f.rest(p))
		return
	}
	if !live {
		f.eol()
		return
	}
	switch d.s {
	case "define":
		p.define(f.rest(p), d)
	case "undef":
		if l := f.rest(p); len(l) > 0 {
			delete(p.macros, l[0].s)
		}
	case "include", "include_next", "import":
		p.include(f, hash, d)
	case "error", "warning":
		f.i = skipBlank(f.src, f.i)
		s := f.src[f.i:]
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		f.i += len(s)
		if d.s == "warning" {
			p.warn(d.at, "cpp", "#warning "+strings.TrimSpace(s))
			return
		}
		p.say(d.at, "error", "#error "+strings.TrimSpace(s))
	case "pragma":
		l := f.rest(p)
		if len(l) > 0 && l[0].s == "once" {
			p.once[p.files[f.id].name] = true
			p.files[f.id].once = true
		} else if len(l) > 1 && l[0].s == "omp" {
			p.omp = true
		} else if len(l) == 4 && l[2].kind == text && (l[0].s == "push_macro" || l[0].s == "pop_macro") {
			n := strings.Trim(l[2].s, `"`)
			old := p.pushed[n]
			switch {
			case l[0].s == "push_macro" && len(old) < 100:
				if p.pushed == nil {
					p.pushed = map[string][]*macro{}
				}
				p.take(128)
				p.pushed[n] = append(old, p.macros[n])
			case len(old) > 0:
				p.pushed[n] = old[:len(old)-1]
				if p.macros[n] = old[len(old)-1]; p.macros[n] == nil {
					delete(p.macros, n)
				}
			}
		}
	case "line":
		l := p.expanded(f.rest(p))
		if len(l) == 0 || l[0].kind != number {
			p.say(d.at, "error", "unexpected end of file after #line")
			break
		}
		n, _ := strconv.Atoi(l[0].s)
		if len(l) > 1 && l[1].kind == text {
			p.take(256)
			p.files = append(p.files, &source{name: strings.Trim(l[1].s, `"`), src: f.src})
			f.id = int32(len(p.files) - 1)
		}
		f.line = int32(min(n, 1<<30)) - 1
	case "ident", "sccs", "assert", "unassert":
		f.eol()
	default:
		p.say(d.at, "error", "invalid preprocessing directive #"+d.s)
		f.eol()
	}
}

func skipBlank(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// eol goes to the end of the line.
func (f *file) eol() {
	for f.i < len(f.src) && f.src[f.i] != '\n' {
		if f.joined(); f.i < len(f.src) && f.src[f.i] != '\n' {
			f.i++
		}
	}
}

func (p *prep) surplus(d token, l []token) {
	if len(l) > 0 && !d.fixed {
		p.warn(l[0].at, "endif-labels", "extra tokens at end of #"+d.s+" directive")
	}
}

func (p *prep) define(l []token, d token) {
	if len(l) == 0 {
		p.say(d.at, "error", "no macro name given in #define directive")
		return
	}
	if l[0].kind != name {
		p.say(l[0].at, "error", "macro names must be identifiers")
		return
	}
	m := &macro{name: l[0].s, at: l[0].at}
	l = l[1:]
	if len(l) > 0 && l[0].s == "(" && !l[0].space {
		m.call = true
		i := 1
		for ; i < len(l) && l[i].s != ")"; i++ {
			switch t := l[i]; {
			case t.s == "...":
				if m.rest = true; i > 1 && l[i-1].kind == name {
					break // args...
				}
				m.params = append(m.params, "__VA_ARGS__")
			case t.kind == name:
				m.params = append(m.params, t.s)
			case t.s != ",":
				p.say(t.at, "error", "expected parameter name, found \""+t.s+"\"")
				return
			}
		}
		if i >= len(l) {
			p.say(d.at, "error", "expected ')' before end of line")
			return
		}
		l = l[i+1:]
	}
	m.body = l
	p.take(256 + tokenSize*len(l) + 32*len(m.params))
	if old := p.macros[m.name]; old != nil && !d.fixed && !old.same(m) && old.own == nil {
		p.warn(m.at, "", "\""+m.name+"\" redefined")
		if old.at.line > 0 {
			p.say(old.at, "note", "this is the location of the previous definition")
		}
	}
	p.macros[m.name] = m
}

func (m *macro) same(o *macro) bool {
	if len(m.body) != len(o.body) || m.call != o.call || !slices.Equal(m.params, o.params) {
		return false
	}
	for i, t := range m.body {
		if t.s != o.body[i].s || t.space != o.body[i].space && i > 0 {
			return false
		}
	}
	return true
}

func (p *prep) include(f *file, hash, d token) {
	begin := f.i
	for begin > 0 && f.src[begin-1] != '\n' {
		begin--
	}
	i := skipBlank(f.src, f.i)
	at := place{f.id, f.line, int32(i - f.start + 1), 1}
	var file string
	angle := false
	if i < len(f.src) && (f.src[i] == '<' || f.src[i] == '"') {
		end := byte('"')
		if angle = f.src[i] == '<'; angle {
			end = '>'
		}
		s, _, _ := strings.Cut(f.src[i+1:], "\n")
		n := strings.IndexByte(s, end)
		if n < 0 {
			p.say(at, "error", "missing terminating "+string(end)+" character")
			f.eol()
			return
		}
		file, at.n = s[:n], int32(n+2)
		f.eol()
	} else {
		s := p.text(maxName)
		l := p.expanded(f.rest(p))
		for _, t := range l {
			s.WriteString(t.s)
		}
		file = s.String()
		if len(l) == 0 || len(file) < 2 || file[0] != '<' && file[0] != '"' {
			p.say(d.at, "error", "#"+d.s+" expects \"FILENAME\" or <FILENAME>")
			return
		}
		angle, file, at = file[0] == '<', file[1:len(file)-1], l[0].at
	}
	if len(p.in) >= maxNested {
		p.say(at, "error", "#include nested depth "+strconv.Itoa(maxNested)+" exceeds maximum of "+strconv.Itoa(maxNested)+" (use -fmax-include-depth=DEPTH to increase the maximum)")
		panic(stopped{})
	}
	if file == "" {
		p.say(at, "error", "empty filename in #"+d.s)
		return
	}
	if len(file) > maxName {
		panic(errTooLarge)
	}
	try := func(name string) bool {
		if p.open == nil {
			return false
		}
		src, ok := p.open(name)
		if !ok {
			return false
		}
		b := bring{start: begin, end: f.i, id: -1}
		p.take(64)
		if !p.once[name] {
			p.enter(name, src, false, at)
			b.id = len(p.files) - 1
		}
		p.files[f.id].in = append(p.files[f.id].in, b)
		return true
	}
	if !f.fixed {
		if !angle && try(strings.TrimPrefix(path.Join(path.Dir(f.name), file), "./")) || strings.HasPrefix(file, "/") && try(file) {
			return
		}
		for _, d := range p.dirs {
			if try(path.Join(d, file)) {
				return
			}
		}
	}
	if src, ok := p.system(file); ok {
		if !p.once[file] {
			p.once[file] = true
			p.enter(headerPath(file), src, true, at)
		}
		return
	}
	if p.unread != nil && !p.narrow {
		p.unread("#include <" + file + ">")
	}
	p.say(at, "fatal error", file+": No such file or directory")
	panic(stopped{})
}

// system is a header of the system's.
func (p *prep) system(name string) (string, bool) {
	if p.narrow {
		return narrow(name)
	}
	return header(name)
}

// next is a token after the macros.
func (p *prep) next() token {
	for {
		t := p.raw()
		if t.kind != name || !p.expand(t) {
			return t
		}
	}
}

// expand puts what a macro stands for in the place of its name.
func (p *prep) expand(t token) bool {
	m := p.macros[t.s]
	if m == nil || p.hides(t.hide, m) {
		return false
	}
	defer p.lists()()
	if m.own != nil {
		r := m.own(p, t)
		r.at, r.space, r.hide = t.at, t.space, &hidden{m, t.hide}
		p.before(r)
		return true
	}
	hide := t.hide
	var args [][]token
	if m.call {
		open := p.raw()
		if open.s != "(" || open.kind != punct {
			if open.kind != eof || len(p.in) > 1 {
				p.before(open)
			}
			return false
		}
		var ok bool
		var end token
		if args, end, ok = p.args(m, t); !ok {
			return true
		}
		hide = p.both(hide, end.hide)
	}
	p.push(m.fill(p, args, t, &hidden{m, hide}))
	return true
}

// push puts tokens before all others.
func (p *prep) push(l []token) {
	if p.made += len(l); p.made > maxTokens {
		panic(errTooLarge)
	}
	for i := len(l) - 1; i >= 0; i-- {
		p.before(l[i])
	}
}

// before puts a token before all others.
func (p *prep) before(t token) {
	p.take(tokenSize)
	p.ahead = append(p.ahead, t)
}

func (p *prep) args(m *macro, at token) (args [][]token, end token, ok bool) {
	depth := 0
	cur := []token{}
	for {
		t := p.raw()
		switch {
		case t.kind == eof:
			p.say(at.at, "error", "unterminated argument list invoking macro \""+m.name+"\"")
			panic(stopped{})
		case t.kind == punct && t.s == "(":
			depth++
		case t.kind == punct && t.s == ")" && depth == 0:
			args = append(args, cur)
			n := len(m.params)
			if n == 0 && len(args) == 1 && len(args[0]) == 0 {
				return nil, t, true
			}
			if m.rest && len(args) == n-1 {
				args = append(args, nil)
			}
			if len(args) < n {
				p.say(t.at, "error", "macro \""+m.name+"\" requires "+strconv.Itoa(n)+" arguments, but only "+strconv.Itoa(len(args))+" given")
				p.noted(m)
				return nil, t, false
			}
			if len(args) > n {
				p.say(t.at, "error", "macro \""+m.name+"\" passed "+strconv.Itoa(len(args))+" arguments, but takes just "+strconv.Itoa(n))
				p.noted(m)
				return nil, t, false
			}
			return args, t, true
		case t.kind == punct && t.s == ")":
			depth--
		case t.kind == punct && t.s == "," && depth == 0 && (!m.rest || len(args) < len(m.params)-1):
			args = append(args, cur)
			cur = []token{}
			continue
		}
		p.list(1)
		cur = append(cur, t)
	}
}

func (p *prep) noted(m *macro) {
	if m.at.line > 0 && !p.files[m.at.file].fixed {
		p.say(m.at, "note", "macro \""+m.name+"\" defined here")
	}
}

// expanded is what an argument is by itself.
func (p *prep) expanded(l []token) []token {
	q := *p
	q.ahead = nil
	q.in = []*file{{conds: nil}}
	for i := len(l) - 1; i >= 0; i-- {
		q.before(l[i])
	}
	var out []token
	for len(q.ahead) > 0 {
		if t := q.next(); t.kind != eof {
			p.list(1)
			out = append(out, t)
		}
	}
	p.made, p.count = q.made, q.count
	return out
}

// quoted is an argument as a string.
func (p *prep) quoted(l []token) string {
	b := p.text(maxText)
	b.WriteByte('"')
	for i, t := range l {
		if t.space && i > 0 {
			b.WriteByte(' ')
		}
		if t.kind != text && t.kind != letter {
			b.WriteString(t.s)
			continue
		}
		at := 0
		for i := range len(t.s) {
			if t.s[i] == '\\' || t.s[i] == '"' {
				b.WriteString(t.s[at:i])
				b.WriteByte('\\')
				at = i
			}
		}
		b.WriteString(t.s[at:])
	}
	b.WriteByte('"')
	return p.kept(b)
}

func (m *macro) fill(p *prep, args [][]token, at token, hide *hidden) []token {
	param := func(t token) int {
		if t.kind == name {
			p.step(len(m.params))
			for i, n := range m.params {
				if n == t.s {
					return i
				}
			}
			if t.s == "__VA_ARGS__" && m.rest {
				return len(m.params) - 1
			}
		}
		return -1
	}
	var out []token
	add := func(l []token, space bool) {
		p.list(len(l))
		for i, t := range l {
			if i == 0 {
				t.space = space
			}
			t.at = at.at
			out = append(out, t)
		}
	}
	p.list(len(args))
	made := make([]struct { // of each argument
		full []token
		seen bool
		text string
	}, len(args))
	for i := 0; i < len(m.body); i++ {
		t := m.body[i]
		if len(out) > maxTokens {
			panic(errTooLarge)
		}
		if m.call && t.kind == punct && t.s == "#" && i+1 < len(m.body) {
			if n := param(m.body[i+1]); n >= 0 {
				if made[n].text == "" {
					made[n].text = p.quoted(args[n])
				}
				add([]token{{kind: text, s: made[n].text}}, t.space)
				i++
				continue
			}
		}
		if t.kind == punct && t.s == "##" && len(out) > 0 && i+1 < len(m.body) {
			i++
			r := []token{m.body[i]}
			if n := param(r[0]); n >= 0 {
				if r = args[n]; len(r) == 0 {
					if m.rest && n == len(m.params)-1 && out[len(out)-1].s == "," {
						out = out[:len(out)-1] // , ## __VA_ARGS__
					}
					continue
				}
				if out[len(out)-1].s == "," && m.rest && n == len(m.params)-1 {
					add(p.expanded(r), r[0].space)
					continue
				}
			}
			l := &out[len(out)-1]
			if l.kind == eof {
				*l = r[0]
				l.at = at.at
			} else {
				if len(l.s)+len(r[0].s) > maxWord {
					panic(errTooLarge)
				}
				p.take(len(l.s) + len(r[0].s))
				f := &file{src: l.s + r[0].s, bol: false, line: 1}
				q := *p
				q.in = []*file{f}
				g := f.token(&q, false)
				if f.i < len(f.src) {
					p.say(at.at, "error", "pasting \""+l.s+"\" and \""+r[0].s+"\" does not give a valid preprocessing token")
					add(r[:1], false)
				} else {
					l.kind, l.s, l.hide = g.kind, g.s, nil
				}
			}
			add(r[1:], len(r) > 1 && r[1].space)
			continue
		}
		if n := param(t); n >= 0 {
			if i+1 < len(m.body) && m.body[i+1].s == "##" {
				if len(args[n]) == 0 {
					p.list(1)
					out = append(out, token{at: at.at}) // nothing, to be joined
				} else {
					add(args[n], t.space)
				}
				continue
			}
			if !made[n].seen {
				made[n].full, made[n].seen = p.expanded(args[n]), true
			}
			add(made[n].full, t.space)
			continue
		}
		add([]token{t}, t.space)
	}
	w := out[:0]
	for _, t := range out {
		if t.kind != eof {
			t.hide = p.join(t.hide, hide)
			w = append(w, t)
		}
	}
	if len(w) > 0 {
		w[0].space = at.space
	}
	return w
}

// truth is what the condition of an #if comes to.
func (p *prep) truth(d token, l []token) bool {
	var e []token
	for i := 0; i < len(l); i++ {
		t := l[i]
		if t.kind == name && t.s == "defined" {
			i++
			paren := i < len(l) && l[i].s == "("
			if paren {
				i++
			}
			if i >= len(l) || l[i].kind != name {
				p.say(d.at, "error", "operator \"defined\" requires an identifier")
				return false
			}
			e = append(e, token{kind: number, s: pick(p.macros[l[i].s] != nil || l[i].s == "__has_include", "1", "0")})
			if paren {
				i++
			}
			continue
		}
		if t.kind == name && (t.s == "__has_include" || t.s == "__has_attribute" || t.s == "__has_builtin") {
			s := p.text(maxName)
			for i++; i < len(l) && l[i].s != ")"; i++ {
				s.WriteString(l[i].s)
			}
			_, ok := p.system(strings.Trim(s.String(), `(<>"`))
			e = append(e, token{kind: number, s: pick(ok, "1", "0")})
			continue
		}
		e = append(e, t)
	}
	x := &sum{p: p, l: p.expanded(e), at: d}
	if len(x.l) == 0 {
		p.say(d.at, "error", "#"+d.s+" with no expression")
		return false
	}
	v := x.expr(0, true)
	if x.i < len(x.l) && !x.bad {
		if t := x.l[x.i]; t.kind == punct {
			p.say(t.at, "error", "missing binary operator before token \""+t.s+"\"")
		} else {
			p.say(t.at, "error", "missing binary operator before token \""+t.s+"\"")
		}
		return false
	}
	return v.i != 0 && !x.bad
}

// sum works out an #if.
type sum struct {
	p     *prep
	l     []token
	i     int
	at    token
	bad   bool
	depth int
}

type sumVal struct {
	i int64
	u bool
}

var binding = map[string]int{"?": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "<<": 9, ">>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11}

func (x *sum) fail(m string) sumVal {
	if !x.bad {
		x.p.say(x.at.at, "error", m)
	}
	x.bad = true
	x.i = len(x.l)
	return sumVal{}
}

func (x *sum) expr(least int, live bool) sumVal {
	if x.depth++; x.depth > 200 {
		return x.fail("#if expression too complex")
	}
	defer func() { x.depth-- }()
	v := x.unary(live)
	for x.i < len(x.l) {
		x.p.step(50)
		op := x.l[x.i].s
		n := binding[op]
		if n == 0 || n <= least || x.l[x.i].kind != punct {
			break
		}
		x.i++
		switch op {
		case "?":
			a := x.expr(0, live && v.i != 0)
			if x.i >= len(x.l) || x.l[x.i].s != ":" {
				return x.fail("'?' without following ':'")
			}
			x.i++
			b := x.expr(0, live && v.i == 0)
			v = pick(v.i != 0, a, b)
			continue
		case "||":
			b := x.expr(n, live && v.i == 0)
			v = sumVal{i: flag(v.i != 0 || b.i != 0)}
			continue
		case "&&":
			b := x.expr(n, live && v.i != 0)
			v = sumVal{i: flag(v.i != 0 && b.i != 0)}
			continue
		}
		b := x.expr(n, live)
		t := &typ{kind: kLong, size: 8}
		if v.u || b.u {
			t = &typ{kind: kULong, size: 8}
		}
		if (op == "/" || op == "%") && b.i == 0 {
			if live {
				return x.fail("division by zero in #" + x.at.s)
			}
			v = sumVal{}
			continue
		}
		r, _ := fold(op, t, v.i, b.i)
		v = sumVal{r, t.kind == kULong && n >= 9 || t.kind == kULong && n >= 4 && n <= 6}
	}
	return v
}

func (x *sum) unary(live bool) sumVal {
	if x.i >= len(x.l) {
		if x.i > 0 {
			return x.fail("operator '" + x.l[x.i-1].s + "' has no right operand")
		}
		return x.fail("#" + x.at.s + " with no expression")
	}
	t := x.l[x.i]
	x.i++
	switch {
	case t.kind == name:
		return sumVal{}
	case t.kind == number:
		v, y, ok := integer(t.s)
		if !ok {
			return x.fail("floating constant in preprocessor expression")
		}
		return sumVal{v, y.unsigned()}
	case t.kind == letter:
		s, _ := x.p.unquote(t.s)
		if len(s) == 0 {
			return x.fail("empty character constant")
		}
		return sumVal{i: int64(int8(s[len(s)-1]))}
	case t.s == "(":
		v := x.expr(0, live)
		if x.i >= len(x.l) || x.l[x.i].s != ")" {
			return x.fail("missing ')' in expression")
		}
		x.i++
		return v
	case t.s == "!" || t.s == "-" || t.s == "~" || t.s == "+":
		if x.depth++; x.depth > 200 {
			return x.fail("#if expression too complex")
		}
		v := x.unary(live)
		x.depth--
		switch t.s {
		case "!":
			return sumVal{i: flag(v.i == 0)}
		case "-":
			v.i = -v.i
		case "~":
			v.i = ^v.i
		}
		return v
	}
	return x.fail("token \"" + t.s + "\" is not valid in preprocessor expressions")
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func pick[T any](b bool, x, y T) T {
	if b {
		return x
	}
	return y
}

func (p *prep) predefine(flags []string) {
	p.macros = map[string]*macro{}
	own := func(n string, f func(p *prep, at token) token) { p.macros[n] = &macro{name: n, own: f} }
	str := func(s string) token {
		if len(s) > maxName {
			panic(errTooLarge)
		}
		return token{kind: text, s: strconv.Quote(s)}
	}
	num := func(n int) token { return token{kind: number, s: strconv.Itoa(n)} }
	own("__FILE__", func(p *prep, t token) token {
		f := p.files[t.at.file]
		if f.quote == "" { // one for all: a name can be long, and be asked for often
			f.quote = str(f.name).s
			p.take(len(f.quote))
		}
		return token{kind: text, s: f.quote}
	})
	own("__BASE_FILE__", func(p *prep, _ token) token { return str(p.main) }) // of the command line
	own("__LINE__", func(_ *prep, t token) token { return num(int(t.at.line)) })
	own("__COUNTER__", func(p *prep, _ token) token { p.count++; return num(p.count - 1) })
	own("__DATE__", func(p *prep, _ token) token { return str(p.now.Format("Jan _2 2006")) })
	own("__TIME__", func(p *prep, _ token) token { return str(p.now.Format("15:04:05")) })
	own("__INCLUDE_LEVEL__", func(p *prep, _ token) token { return num(len(p.in) - 1) })
	p.run("<built-in>", builtInMacros)
	if len(flags) > 0 {
		b := p.text(maxText)
		for _, f := range flags {
			b.WriteString(f)
			b.WriteByte('\n')
		}
		p.run("<command-line>", p.kept(b))
	}
}

// run reads what only defines.
func (p *prep) run(name, src string) {
	f := p.enter(name, src, true, place{})
	for f.i < len(f.src) {
		if t := f.token(p, false); t.s == "#" {
			p.directive(f, t)
		}
	}
	p.in = p.in[:len(p.in)-1]
}

// bundle writes the source with the visitor's own headers in it, which reads the same anywhere else.
func (p *prep) bundle(id int, b *budget.Text) {
	s := p.files[id]
	at, line := 0, 2
	for _, in := range s.in {
		if in.start < at {
			continue
		}
		b.WriteString(s.src[at:in.start])
		if in.id >= 0 {
			b.WriteString("# 1 " + strconv.Quote(p.files[in.id].name) + "\n")
			p.bundle(in.id, b)
			b.WriteByte('\n')
		}
		line += strings.Count(s.src[at:in.end], "\n")
		b.WriteString("# " + strconv.Itoa(line) + " " + strconv.Quote(s.name))
		at = in.end
	}
	b.WriteString(s.src[at:])
}
