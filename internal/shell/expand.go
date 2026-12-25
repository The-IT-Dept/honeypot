package shell

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// chunk is text in a word being expanded. Quoted text is not looked at again: not for file names, not as a pattern.
type chunk struct {
	s      string
	quoted bool
}

type field []chunk

func (f field) text() string {
	if len(f) == 1 {
		return f[0].s
	}
	var b strings.Builder
	for _, c := range f {
		b.WriteString(c.s)
	}
	return b.String()
}

// pattern is the field as a pattern in which what was quoted stands for itself.
func (f field) pattern() string {
	var b strings.Builder
	for _, c := range f {
		if c.quoted {
			escapePattern(&b, c.s)
		} else {
			b.WriteString(c.s)
		}
	}
	return b.String()
}

func escapePattern(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x80 && !nameByte(c) && c != '/' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
}

// What the words of a statement take, and what is made on the way to them, belongs to the statement: lend counts it before it
// is made, and repay gives it back when the statement is over. A thousand words may stand for a megabyte each.
const (
	maxWords  = 32 << 20
	freeWords = 64 << 10 // which is less than stageCost, so that nearly all commands need not ask
)

func (r *runner) lend(n int64) bool {
	r.words += n
	if r.words <= r.paid+freeWords {
		return true
	}
	more := r.words - r.paid
	if r.words > maxWords || !r.sh.lim.charge(more) {
		r.words -= n
		r.tooBig(max(n, r.words))
		return false
	}
	r.paid += more
	return true
}

func (r *runner) repay(was int64) {
	r.words = was
	if r.paid > was {
		r.sh.lim.charge(was - r.paid)
		r.paid = was
	}
}

// setArgs is set --. The words are the shell's own from then on, until it gets others.
func (r *runner) setArgs(args []string) bool {
	n := int64(0)
	for _, a := range args {
		n += int64(len(a)) + 16
	}
	if n < 4<<10 {
		n = 0
	}
	if !r.charge(n) {
		return false
	}
	r.charge(-r.argSize)
	r.args, r.argSize = slices.Clone(args), n
	return true
}

// fieldCost is what a field takes besides its text.
const fieldCost = 80

// expansion turns the parts of one word into fields.
type expansion struct {
	r      *runner
	ctx    context.Context
	ifs    string
	whole  bool // a value, not arguments: it stays one field
	assign bool // the value of an assignment, where ~ also counts after a colon
	out    []field
	cur    field
	has    bool // cur is a field even if it is empty
	pend   bool // blanks ended the last field; one more separator may follow
	none   bool // "$@" stood for nothing
	size   int
}

func (r *runner) expansion(ctx context.Context, whole bool) *expansion {
	return &expansion{r: r, ctx: ctx, ifs: r.ifs(), whole: whole}
}

func (x *expansion) grow(n int) bool {
	if !x.r.lend(int64(n)) {
		return false
	}
	if x.size += n; x.size > maxVars || len(x.out) > maxFields {
		x.r.tooBig(int64(max(x.size, len(x.out)*16)))
		return false
	}
	return true
}

func (x *expansion) add(s string, quoted bool) bool {
	if s != "" || quoted {
		x.has, x.pend = true, false
	}
	if s == "" {
		return true
	}
	x.cur = append(x.cur, chunk{s, quoted})
	return x.grow(len(s))
}

// end finishes the current field, if there is one.
func (x *expansion) end(empty bool) bool {
	if x.has || empty {
		x.out = append(x.out, x.cur)
		x.cur, x.has = nil, false
	}
	return x.r.lend(fieldCost) && x.grow(1)
}

// splitting adds the result of an unquoted expansion, cut at the characters of IFS. Blanks among them only separate;
// any other ends a field even if that is empty.
func (x *expansion) splitting(s string) bool {
	if x.whole || x.ifs == "" {
		return x.add(s, false)
	}
	from := 0
	for i := 0; i < len(s); {
		n := 1
		if s[i] >= utf8.RuneSelf {
			n = x.r.char(s[i:])
		}
		c := s[i : i+n]
		if !strings.Contains(x.ifs, c) {
			i += n
			continue
		}
		if !x.add(s[from:i], false) {
			return false
		}
		if i += n; space(c[0]) && c != "\r" {
			if x.has {
				if !x.end(false) {
					return false
				}
				x.pend = true
			}
		} else if x.pend {
			x.pend = false
		} else if !x.end(true) {
			return false
		}
		from = i
	}
	return x.add(s[from:], false)
}

// list adds the elements of $@ and its like.
func (x *expansion) list(vals []string, star, inQuote bool) bool {
	switch {
	case len(vals) == 0:
		x.none = x.none || inQuote
		return true
	case x.whole || inQuote && star:
		sep := " "
		if star || !inQuote && x.r.vars.find("IFS") != nil && !x.whole {
			sep = x.r.firstIFS()
		}
		size := 0
		for _, v := range vals {
			if size += len(v) + len(sep); size > maxVars {
				x.r.tooBig(int64(size))
				return false
			}
		}
		if !x.r.lend(int64(size)) {
			return false
		}
		return x.add(strings.Join(vals, sep), inQuote)
	}
	for i, v := range vals {
		if i > 0 {
			if inQuote {
				x.end(true)
			} else {
				x.end(!strings.ContainsAny(x.ifs, " \t\n") && x.ifs != "")
				x.pend = false
			}
		}
		if inQuote {
			if !x.add(v, true) {
				return false
			}
		} else if !x.splitting(v) {
			return false
		}
	}
	return true
}

// firstIFS joins "$*".
func (r *runner) firstIFS() string {
	s := r.ifs()
	if s == "" {
		return ""
	}
	return s[:r.char(s)]
}

// parts expands ps. operand says that they are the word of ${x:-word}, whose plain text is split like a value.
func (x *expansion) parts(ps []part, inQuote, operand bool) bool {
	for i, p := range ps {
		ok := true
		switch p := p.(type) {
		case lit:
			s := string(p)
			if !inQuote && strings.IndexByte(s, '~') >= 0 {
				if s, ok = x.tildes(s, i == 0, i == len(ps)-1, operand); !ok {
					return false
				}
			}
			if operand && !inQuote {
				ok = x.splitting(s)
			} else {
				ok = x.add(s, inQuote && s != "")
			}
		case quoted:
			ok = x.add(string(p), true)
		case dquote:
			none := x.none
			x.none = false
			size := x.size + len(x.out)
			ok = x.parts(p, true, false)
			if x.size+len(x.out) == size && !x.none {
				x.has, x.pend = true, false
			}
			x.none = none
		case *param:
			ok = x.param(p, inQuote)
		case *cmdSub:
			var s string
			if s, ok = x.r.cmdSubst(x.ctx, p); ok {
				ok = x.result(s, inQuote)
			}
		case *arithSub:
			var n int64
			if n, ok = x.r.arithSubst(x.ctx, p); ok {
				ok = x.result(strconv.FormatInt(n, 10), inQuote)
			}
		case *procSub:
			var s string
			if s, ok = x.r.procSubst(x.ctx, p); ok {
				ok = x.add(s, true)
			}
		}
		if !ok || x.r.stopped(x.ctx) {
			return false
		}
	}
	return true
}

func (x *expansion) result(s string, inQuote bool) bool {
	if inQuote {
		if s == "" {
			return true
		}
		return x.add(s, true)
	}
	return x.splitting(s)
}

// tildes expands ~ and ~user at the start of a word and, in the value of an assignment, after each colon. What it finds
// is added to the field; the rest is returned.
func (x *expansion) tildes(s string, first, last, operand bool) (string, bool) {
	for {
		at := -1
		if first && s[0] == '~' {
			at = 0
		} else if x.assign && !operand {
			if i := strings.Index(s, ":~"); i >= 0 {
				at = i + 1
			}
		}
		if at < 0 {
			return s, true
		}
		stop := "/"
		if x.assign {
			stop = "/:"
		}
		n := strings.IndexAny(s[at:], stop)
		if n < 0 {
			if !last { // ~"user" is no user
				return s, true
			}
			n = len(s) - at
		}
		if at > 0 && !x.add(s[:at], false) {
			return "", false
		}
		if dir, ok := x.r.home(s[at+1 : at+n]); ok {
			if dir != "" && !x.add(dir, true) {
				return "", false
			}
			x.has = true
		} else if !x.add(s[at:at+n], false) {
			return "", false
		}
		if s, first = s[at+n:], false; s == "" {
			return "", true
		}
	}
}

// home is where ~name leads.
func (r *runner) home(name string) (string, bool) {
	switch name {
	case "":
		if v := r.lookup("HOME"); v.Set {
			return v.Str, true
		}
		return r.sys.User.Home, true
	case "+":
		return r.dir, true
	case "-":
		s := r.getVar("OLDPWD")
		return s, s != ""
	}
	if n := atoi(name); n > 0 && n <= len(r.dirs) && !r.dash {
		return r.dirs[n-1], true
	}
	if u, ok := lookupUser(r.root(), name); ok {
		return u.Home, true
	}
	return "", false
}

// fields expands words to a command's arguments.
func (r *runner) fields(ctx context.Context, words []*word) ([]string, bool) {
	var out []string
	for _, w := range words {
		for _, w := range r.braces(w) {
			if len(w.parts) == 1 {
				if s, ok := w.parts[0].(lit); ok && !strings.ContainsAny(string(s), "~*?[\\(") {
					out = append(out, string(s))
					continue
				}
			}
			x := r.expansion(ctx, false)
			if len(w.parts) > 0 {
				if s, ok := w.parts[0].(lit); ok && !r.dash {
					// a=~/x means the same as an argument as it does in an assignment.
					if i := strings.IndexByte(string(s), '='); i > 0 && strings.HasPrefix(string(s[i+1:]), "~") && validName(string(s[:i])) {
						x.assign = true
						x.add(string(s[:i+1]), false)
						parts := slices.Clone(w.parts)
						parts[0] = s[i+1:]
						w = &word{parts: parts}
					}
				}
			}
			if !x.parts(w.parts, false, false) || !x.end(false) {
				return nil, false
			}
			for _, f := range x.out {
				l, ok := r.glob(ctx, f)
				if !ok {
					return nil, false
				}
				for i := 1; i < len(l); i++ {
					if !r.lend(int64(len(l[i]) + 16)) {
						return nil, false
					}
				}
				if out = append(out, l...); len(out) > maxFields {
					r.tooBig(int64(len(out)) * 16)
					return nil, false
				}
			}
		}
		if r.stopped(ctx) {
			return nil, false
		}
	}
	return out, true
}

// whole expands a word that stays one, whatever is in it.
func (r *runner) whole(ctx context.Context, w *word, assign bool) (field, bool) {
	if w == nil {
		return nil, true
	}
	x := r.expansion(ctx, true)
	x.assign = assign
	if !x.parts(w.parts, false, false) {
		return nil, false
	}
	return x.cur, true
}

func (r *runner) literal(ctx context.Context, w *word) (string, bool) {
	f, ok := r.whole(ctx, w, false)
	return f.text(), ok
}

// value is what an assignment stores.
func (r *runner) value(ctx context.Context, w *word) (string, bool) {
	f, ok := r.whole(ctx, w, true)
	return f.text(), ok
}

func (r *runner) pattern(ctx context.Context, w *word) (string, bool) {
	f, ok := r.whole(ctx, w, false)
	return f.pattern(), ok
}

// document expands text in which only $ and ` are special: a here-document, PS1, PS4.
func (r *runner) document(ctx context.Context, text string) (string, bool) {
	ps, ok := r.docParts(text)
	if !ok {
		return "", false
	}
	x := r.expansion(ctx, true)
	if !x.parts(ps, true, false) {
		return "", false
	}
	return x.cur.text(), true
}

func (r *runner) docParts(text string) ([]part, bool) {
	p := r.parser(text, max(r.line, 1))
	w := &word{}
	if err := p.catch(func() { p.parts(w, func(byte) bool { return false }, wordMode{doc: true}) }); err != nil {
		r.syntaxError(p, err)
		return nil, false
	}
	return w.parts, true
}

// arithSubst is $((…)).
func (r *runner) arithSubst(ctx context.Context, a *arithSub) (int64, bool) {
	n, ok := r.arithm(ctx, "", a.expr)
	if !ok && r.flow == flowNone {
		r.discard(1)
	}
	return n, ok
}

// arithm evaluates an expression for the command named by who, or for an expansion.
func (r *runner) arithm(ctx context.Context, who string, w *word) (int64, bool) {
	if w == nil {
		return 1, true
	}
	s, ok := r.literal(ctx, w)
	if !ok {
		return 0, false
	}
	n, e := r.evaluate(ctx, s)
	if e == nil {
		return n, true
	}
	r.arithErr(who, e)
	return 0, false
}

func (r *runner) arithErr(who string, e *arithError) {
	switch {
	case e.quiet: // the reason has been given
		if r.flow == flowNone && who == "" {
			r.discard(1)
		}
	case r.dash:
		said := "expecting primary"
		switch {
		case e.msg == "division by 0":
			said = "division by zero"
		case strings.HasPrefix(e.msg, "syntax error in expression"), strings.HasPrefix(e.msg, "attempted"), strings.Contains(e.msg, "invalid arithmetic operator"):
			said = "expecting EOF"
		case strings.HasPrefix(e.msg, "missing"):
			said = "expecting ')'"
		case strings.HasPrefix(e.msg, "`:'"), e.msg == "expression expected":
			said = "expecting ':'"
		}
		r.errorf(`arithmetic expression: %s: "%s"`, said, e.expr)
		r.discard(2)
	default:
		if who != "" {
			who += ": "
		}
		r.errorf(`%s%s: %s (error token is "%s")`, who, e.expr, e.msg, e.tok)
	}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// unbound reports a parameter that is not set, which ends a script.
func (r *runner) unbound(name string) {
	if name != "" && name[0] >= '0' && name[0] <= '9' && !r.dash {
		name = "$" + name
	}
	if r.dash {
		r.errorf("%s: parameter not set", name)
	} else {
		r.errorf("%s: unbound variable", name)
	}
	r.fatal(127)
}

// fatal is an expansion error that ends a script, but at a prompt only the line.
func (r *runner) fatal(status int) {
	r.status = status
	if r.mode == modePrompt && r.top == 0 {
		r.status, r.flow = 1, flowDiscard
		return
	}
	r.flow = flowExit
	switch {
	case r.dash:
		r.status = 2
	case r.mode != modeString || r.level > 0:
		r.status = 1
	}
}

func (r *runner) badSubst(src string) bool {
	if r.dash {
		r.errorf("Bad substitution")
	} else {
		r.errorf("%s: bad substitution", src)
	}
	r.discard(1)
	return false
}

// values is what a parameter stands for before its operator is applied.
type values struct {
	l    []string
	list bool // $@, $* or a whole array
	star bool // * rather than @
	set  bool
}

func (v values) one() string {
	if len(v.l) == 0 {
		return ""
	}
	return v.l[0]
}

func one(s string) values { return values{l: []string{s}, set: true} }

// elements reads a parameter. index is nil for none.
func (r *runner) elements(ctx context.Context, name string, index *word) (values, bool) {
	if name == "@" || name == "*" {
		return values{l: r.args, list: true, star: name == "*", set: len(r.args) > 0}, true
	}
	v := r.get(name)
	if index == nil {
		s, set := r.scalar(v)
		if !set {
			return values{}, true
		}
		return one(s), true
	}
	if index.src == "@" || index.src == "*" {
		l := v.elements()
		return values{l: l, list: true, star: index.src == "*", set: len(l) > 0}, true
	}
	s, set, ok := r.at(ctx, name, v, index)
	if !set {
		return values{}, ok
	}
	return one(s), ok
}

func (x *expansion) fail(format string, a ...any) bool {
	x.r.errorf(format, a...)
	x.r.discard(1)
	return false
}

// param expands $x or ${…}.
func (x *expansion) param(p *param, inQuote bool) bool {
	r := x.r
	switch {
	case p.bad:
		return r.badSubst(p.src)
	case p.names != 0:
		return x.list(r.names(p.name), p.names == '*', inQuote)
	case p.indirect && p.index != nil && (p.index.src == "@" || p.index.src == "*") && p.op == "":
		return x.list(r.get(p.name).keys(), p.index.src == "*", inQuote)
	}
	name, index := p.name, p.index
	if p.indirect {
		v, ok := r.elements(x.ctx, name, index)
		if !ok {
			return false
		}
		if t := r.lookup(name); t.Kind == kindRef && index == nil {
			return x.result(t.Str, inQuote)
		}
		if name, index, ok = r.target(v.one()); !ok {
			if !v.set && strings.Contains(p.op, "-+=?") {
				return true
			}
			if v.one() == "" {
				return x.fail("%s: invalid indirect expansion", p.name)
			}
			return x.fail("%s: invalid variable name", v.one())
		}
	}
	v, ok := r.elements(x.ctx, name, index)
	if !ok {
		return false
	}
	guarded := p.op != "" && strings.IndexByte(":-=?+", p.op[0]) >= 0 && p.op != ":"
	if !v.set && r.opts.nounset && !guarded && name != "@" && name != "*" && !v.list {
		if index != nil && !p.length {
			name += "[" + index.src + "]"
		}
		r.unbound(name)
		return false
	}
	if p.length && v.list && r.opts.nounset && !v.set && name != "@" && name != "*" && !r.get(name).Set {
		return x.fail("%s: unbound variable", name)
	}
	switch {
	case p.length:
		n := len(v.l)
		if !v.list {
			n = r.length(v.one())
		}
		return x.result(strconv.Itoa(n), inQuote)
	case p.op == "":
		return x.emit(v, inQuote)
	case guarded:
		return x.guarded(p, name, index, v, inQuote)
	case p.op == ":":
		return x.slice(p, name, v, inQuote)
	case p.op[0] == '@':
		return x.transform(p, name, index, v, inQuote)
	}
	pat, ok := r.pattern(x.ctx, p.arg)
	if !ok {
		return false
	}
	var change func(string) string
	switch c := p.op[0]; c {
	case '#', '%':
		change = func(s string) string { return r.trim(s, pat, c == '%', len(p.op) == 2) }
	case '/':
		f, ok := r.whole(x.ctx, p.repl, false)
		if !ok {
			return false
		}
		change = func(s string) string { return x.replace(s, pat, f, p.op) }
	default:
		m := r.matcher(r.opts.extglob)
		change = func(s string) string { return m.recase(s, pat, p.op) }
	}
	out, size := values{l: make([]string, len(v.l)), list: v.list, star: v.star, set: v.set}, 0
	for i, s := range v.l {
		if !r.b.step(x.ctx, int64(len(s)>>14)) || len(s) > freeWords && !r.lend(int64(len(s))) {
			return false
		}
		out.l[i] = change(s)
		if size += len(out.l[i]); size > maxVars {
			r.tooBig(int64(size))
			return false
		}
	}
	return x.emit(out, inQuote)
}

func (x *expansion) emit(v values, inQuote bool) bool {
	if v.list {
		return x.list(v.l, v.star, inQuote)
	}
	return x.result(v.one(), inQuote)
}

// target reads the name an indirect expansion leads to: x, 1, @ or a[2].
func (r *runner) target(s string) (string, *word, bool) {
	name, sub, elem := strings.Cut(s, "[")
	if elem && strings.HasSuffix(sub, "]") && validName(name) {
		p := r.parser(sub[:len(sub)-1], r.line)
		var w *word
		if err := p.catch(func() { w = p.subscript(sub[:len(sub)-1]) }); err != nil {
			return "", nil, false
		}
		return name, w, true
	}
	return s, nil, validName(s) || s != "" && strings.Trim(s, "0123456789") == "" || len(s) == 1 && strings.Contains(specials, s)
}

// guarded is ${x:-…}, ${x:=…}, ${x:?…} and ${x:+…}, with or without the colon.
func (x *expansion) guarded(p *param, name string, index *word, v values, inQuote bool) bool {
	r := x.r
	op := p.op[len(p.op)-1]
	missing := !v.set || len(p.op) == 2 && len(v.l) < 2 && v.one() == ""
	if missing == (op == '+') {
		if op == '+' {
			x.none = x.none || inQuote && v.list
			return true
		}
		return x.emit(v, inQuote)
	}
	switch op {
	case '-', '+':
		if !inQuote {
			return x.parts(p.arg.parts, false, true)
		}
		size := x.size + len(x.out)
		if !x.parts(p.arg.parts, true, false) {
			return false
		}
		x.none = x.none && x.size+len(x.out) == size
		return true
	case '=':
		if !validName(name) {
			return x.fail("$%s: cannot assign in this way", name)
		}
		s, ok := r.quotedWhole(x.ctx, p.arg, inQuote)
		if !ok {
			return false
		}
		if !r.storeAt(x.ctx, name, index, s) {
			r.discard(1)
			return false
		}
		return x.result(s, inQuote)
	}
	s, ok := r.quotedWhole(x.ctx, p.arg, inQuote)
	if !ok {
		return false
	}
	if s == "" {
		if s = "parameter null or not set"; len(p.op) == 1 {
			s = "parameter not set"
		}
	}
	if index != nil {
		name += "[" + index.src + "]"
	}
	r.errorf("%s: %s", name, s)
	r.fatal(127)
	return false
}

// quotedWhole expands an operand that is used as text, inside "…" or not.
func (r *runner) quotedWhole(ctx context.Context, w *word, inQuote bool) (string, bool) {
	x := r.expansion(ctx, true)
	ok := x.parts(w.parts, inQuote, false)
	return x.cur.text(), ok
}

// slice is ${x:offset:length}, by characters or by elements.
func (x *expansion) slice(p *param, name string, v values, inQuote bool) bool {
	r := x.r
	if !v.set && !v.list {
		return true
	}
	from, ok := r.arithm(x.ctx, name, p.arg)
	if !ok {
		if r.flow == flowNone {
			r.discard(1)
		}
		return false
	}
	var keys []int
	n := int64(0)
	l := v.l
	switch {
	case !v.list:
		n = int64(r.length(v.one()))
	case name == "@" || name == "*":
		if from == 0 {
			l = append([]string{r.name}, l...)
		} else if from > 0 {
			from--
		}
		n = int64(len(l))
	default:
		a := asList(r.get(name))
		keys, n = a.keys, int64(a.next())
	}
	if from < 0 {
		from += n
	}
	size := n
	if p.repl != nil {
		s, ok := r.literal(x.ctx, p.repl)
		if !ok {
			return false
		}
		k, e := r.evaluate(x.ctx, s)
		if e != nil {
			r.arithErr(name, e)
			r.discard(1)
			return false
		}
		if size = k; k < 0 {
			if v.list || from+(n+k-from) < from {
				return x.fail("%s: substring expression < 0", strings.TrimSpace(p.repl.src))
			}
			size = n + k - from
		}
	}
	if from < 0 || from > n || size <= 0 {
		return x.emit(values{list: v.list, star: v.star}, inQuote)
	}
	if !v.list {
		return x.result(r.cut(v.one(), int(from), int(min(size, n-from))), inQuote)
	}
	if keys != nil { // the offset is a subscript, the length a count
		i, _ := slices.BinarySearch(keys, int(from))
		from = int64(i)
	}
	end := min(from+min(size, int64(len(l))), int64(len(l)))
	return x.emit(values{l: l[min(from, end):end], list: true, star: v.star}, inQuote)
}

// replace is ${s/pat/repl} and its relatives. An unquoted & in repl is what was matched.
func (x *expansion) replace(s, pat string, repl field, op string) string {
	m := x.r.matcher(x.r.opts.extglob)
	// & is one byte, and what it stands for may be megabytes.
	b := budget.NewText(x.ctx, maxVars, func(error) { x.r.tooBig(maxVars + 1) })
	put := func(s string) { _, _ = b.WriteString(s) }
	fill := func(hit string) {
		for _, c := range repl {
			if c.quoted || !strings.ContainsAny(c.s, `&\`) {
				put(c.s)
				continue
			}
			for i := 0; i < len(c.s); i++ {
				switch {
				case c.s[i] == '&':
					put(hit)
				case c.s[i] == '\\' && i+1 < len(c.s) && c.s[i+1] == '&':
					i++
					put("&")
				default:
					put(c.s[i : i+1])
				}
			}
		}
	}
	switch op {
	case "/#":
		for j := len(s); j >= 0 && m.work >= 0; j-- {
			if m.match(pat, s[:j]) {
				fill(s[:j])
				put(s[j:])
				return b.String()
			}
		}
		return s
	case "/%":
		for i := 0; i <= len(s) && m.work >= 0; i++ {
			if m.match(pat, s[i:]) {
				put(s[:i])
				fill(s[i:])
				return b.String()
			}
		}
		return s
	}
	if pat == "" {
		return s
	}
	literal := !hasMeta(pat, m.extglob) && !m.fold
	at := 0
	for at <= len(s) {
		i, j, ok := m.find(s, pat, at, literal)
		if !ok || i == len(s) && at > 0 {
			break
		}
		put(s[at:i])
		fill(s[i:j])
		if b.Err() != nil {
			return ""
		}
		if at = j; i == j {
			if j < len(s) {
				put(s[j : j+1])
			}
			at++
		}
		if op == "/" {
			break
		}
	}
	put(s[min(at, len(s)):])
	return b.String()
}

// recase is ${s^pat} and its relatives: ^ upper, comma lower, ~ the other one; doubled for every character.
func (m *matcher) recase(s, pat, op string) (out string) {
	if m.bytes { // only ASCII has case
		s = encodeBytes(s)
		defer func() { out = decodeRaw(out) }()
	}
	var b strings.Builder
	for i, c := range s {
		if len(op) == 1 && i > 0 {
			b.WriteString(s[i:])
			break
		}
		n := utf8.RuneLen(c)
		if c == utf8.RuneError && !strings.HasPrefix(s[i:], "\ufffd") {
			b.WriteByte(s[i])
			continue
		}
		if pat != "" && !m.match(pat, s[i:i+n]) {
			b.WriteRune(c)
			continue
		}
		switch {
		case op[0] == '^', op[0] == '~' && unicode.IsLower(c):
			c = unicode.ToUpper(c)
		case op[0] == ',', op[0] == '~':
			c = unicode.ToLower(c)
		}
		b.WriteRune(c)
	}
	return b.String()
}

// transform is ${x@Q} and the other @ operators.
func (x *expansion) transform(p *param, name string, index *word, v values, inQuote bool) bool {
	r := x.r
	op := p.op[1]
	t := r.get(name)
	if op == 'a' {
		out := values{list: v.list, star: v.star, set: true}
		for range max(len(v.l), b2i(!v.list)) {
			out.l = append(out.l, t.flags())
		}
		return x.emit(out, inQuote)
	}
	if !v.set {
		return true
	}
	if v.list && name != "@" && name != "*" && strings.IndexByte("AKk", op) >= 0 {
		switch op {
		case 'A':
			return x.result(strings.TrimSuffix(r.showVar(name, t), "\n"), inQuote)
		case 'K':
			var l []string
			for i, k := range t.keys() {
				if t.Kind == kindMap {
					k = quoteKey(k)
				}
				l = append(l, k+" "+quoteDouble(v.l[i]))
			}
			s := strings.Join(l, " ")
			if t.Kind == kindMap {
				s += " "
			}
			return x.result(s, inQuote)
		}
		var l []string
		for i, k := range t.keys() {
			l = append(l, k, v.l[i])
		}
		return x.list(l, v.star, inQuote)
	}
	out, size := values{l: make([]string, len(v.l)), list: v.list, star: v.star, set: true}, 0
	for i, s := range v.l {
		if size += len(s); size > maxVars || len(s) > freeWords && !r.lend(2*int64(len(s))) {
			r.tooBig(int64(size))
			return false
		}
		switch op {
		case 'Q', 'K', 'k':
			s = quoteValue(s)
		case 'E':
			s = ansiC(s)
		case 'P':
			s = r.expandPrompt(x.ctx, s, false)
		case 'U':
			s = strings.ToUpper(s)
		case 'L':
			s = strings.ToLower(s)
		case 'u':
			m := matcher{bytes: r.narrow()}
			s = m.recase(s, "", "^")
		case 'A':
			switch f := t.flags(); {
			case name == "@" || name == "*":
				s = quoteValue(s)
				if i == 0 {
					s = "set -- " + s
				}
			case index != nil:
				s = "declare -" + f + " " + name + "=" + quoteValue(s)
			case f != "":
				s = "declare -" + f + " " + name + "=" + quoteValue(s)
			default:
				s = name + "=" + quoteValue(s)
			}
		}
		out.l[i] = s
	}
	return x.emit(out, inQuote)
}

// cmdSubst runs $(…) in a subshell and returns its output without the line feeds at its end.
func (r *runner) cmdSubst(ctx context.Context, cs *cmdSub) (string, bool) {
	list := cs.list
	if cs.back {
		var ok bool
		if list, ok = r.backquoted(cs); !ok {
			return "", r.flow == flowNone
		}
	}
	if len(list) == 0 {
		r.subst = 0
		return "", true
	}
	var out []byte
	first, isSimple := list[0].cmd.(*simple)
	if len(list) == 1 && isSimple && len(first.words)+len(first.assigns) == 0 && len(list[0].redirs) == 1 && list[0].redirs[0].op == "<" && !r.dash {
		c := r.fork() // $(<file) is the file's content
		defer c.end()
		undo, ok := c.redirect(ctx, list[0])
		defer undo(false)
		if r.subst = b2i(!ok); ok {
			out, _ = io.ReadAll(io.LimitReader(c.stream(ctx, 0), maxValue))
		}
	} else {
		if r.depth >= maxDepth || r.nest+1 > maxNest {
			r.crash()
			return "", false
		}
		c := r.fork()
		c.depth, c.nest = r.depth+1, r.nest+1
		c.opts.errexit = r.opts.errexit && (r.dash || r.opts.inheritErrexit)
		c.indent++
		buf := newCapture(maxValue, r.sh.lim)
		c.fds.set(1, newFile(buf))
		c.inherited = r.jobs
		if !r.dash {
			c.offset = r.line - cs.line
		}
		c.live(ctx, nil, func(ctx context.Context) {
			c.tail = r.lastOf(list)
			c.stmts(ctx, list)
		})
		if r.subst = c.status; !r.dash {
			r.status = c.status
		}
		jobs := c.jobs.running()
		c.end()
		if jobs { // something in the background still has the pipe open
			wake := r.b.idle()
			select {
			case <-buf.done:
			case <-ctx.Done():
			}
			wake()
		}
		out = buf.take()
	}
	if ctx.Err() != nil {
		return "", false
	}
	s := string(out)
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
		if !r.dash {
			r.errorf("warning: command substitution: ignored null byte in input")
		}
	}
	return strings.TrimRight(s, "\n"), true
}

// backquoted parses `…`. An error in it is reported by the subshell that would have run it.
func (r *runner) backquoted(cs *cmdSub) ([]*stmt, bool) {
	if l := cs.read.Load(); l != nil {
		return *l, true
	}
	line := max(cs.line, 1)
	if r.dash {
		line = 1
	}
	p := r.parser(r.lines(cs.src), line)
	list := []*stmt{}
	for {
		l, done, err := p.next()
		if err != nil {
			if r.dash {
				if err.kind == failToken && err.tok == ")" { // which ends it, as it would end $(
					return list, true
				}
				r.syntaxError(p, err)
				return nil, false
			}
			in := r.in
			r.in = "command substitution"
			r.syntaxError(p, err)
			r.in = in
			r.flow, r.subst = flowNone, r.status
			return nil, false
		}
		list = append(list, l...)
		if done {
			cs.read.Store(&list)
			return list, true
		}
	}
}

// root is the same files seen by root, for what the kernel does on a user's behalf.
func (r *runner) root() *vfs.FS { return r.sys.overlay().As(0, 0) }

func (s *Sys) overlay() *vfs.Overlay { return s.Deps.Homes.For(HomeKey(s.Sess.Src.Addr())) }

// maxMatch bounds the work of matching a pattern.
const maxMatch = 1 << 24

// procSubst runs the command of <(…) at the same time as the one that is given the name of its pipe.
func (r *runner) procSubst(ctx context.Context, ps *procSub) (string, bool) {
	if r.depth >= maxDepth || r.nest >= maxNest-1 {
		r.crash()
		return "", false
	}
	fd := 63
	for r.fds[fd] != nil && fd > 10 {
		fd--
	}
	if r.fds[fd] != nil || r.b.stage(ctx) != nil {
		if r.flow == flowNone && ctx.Err() == nil {
			r.errorf("cannot make pipe for process substitution: Too many open files")
			r.discard(1)
		}
		return "", false
	}
	c, p := r.fork(), newPipe(64<<10)
	c.depth, c.nest, c.offset = r.depth+1, r.nest+1, r.line-ps.line
	mine, theirs, their := newFile(readEnd{p: p}), newFile(writeEnd{p: p}), 1
	if ps.out {
		mine, theirs, their = theirs, mine, 0
	}
	c.fds.set(their, theirs)
	r.fds.set(fd, mine)
	b, done := r.b, make(chan struct{})
	b.hold()
	live := c.birth(ctx, nil)
	r.lastBg = c.pid
	r.sys.Sess.Go(func() {
		defer close(done)
		defer b.release()
		defer b.unstage()
		b.enter()
		defer b.leave()
		defer c.end()
		defer live()
		c.within(func(ctx context.Context) {
			c.tail = r.lastOf(ps.list)
			c.stmts(ctx, ps.list)
		})(c.proc.ctx)
	})
	r.temps = append(r.temps, func() {
		r.fds.set(fd, nil)
		if ps.out { // what is written to it should be seen before the next command
			wake := b.idle()
			select {
			case <-done:
			case <-ctx.Done():
			}
			wake()
		}
	})
	return fmt.Sprintf("/dev/fd/%d", fd), true
}

// cleanup closes the pipes of the process substitutions made since there were n.
func (r *runner) cleanup(n int) {
	for len(r.temps) > n {
		f := r.temps[len(r.temps)-1]
		r.temps = r.temps[:len(r.temps)-1]
		f()
	}
}

// encodeRaw makes text whose stray bytes are private runes, for the line editor, which works in runes. decodeRaw turns
// it back.
func encodeRaw(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && n == 1 {
			c = rawBase + rune(s[i])
		}
		b.WriteRune(c)
		i += n
	}
	return b.String()
}

// encodeBytes does so for every byte that is not ASCII.
func encodeBytes(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := rune(s[i])
		if c >= utf8.RuneSelf {
			c += rawBase
		}
		b.WriteRune(c)
	}
	return b.String()
}

const rawBase = 0xf700

func decodeRaw(s string) string {
	if !strings.ContainsFunc(s, isRaw) {
		return s
	}
	b := make([]byte, 0, len(s))
	for _, c := range s {
		if isRaw(c) {
			b = append(b, byte(c-rawBase))
		} else {
			b = utf8.AppendRune(b, c)
		}
	}
	return string(b)
}

func isRaw(c rune) bool { return c >= rawBase+0x80 && c <= rawBase+0xff }
