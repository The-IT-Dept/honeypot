package cc

import (
	"strconv"
	"strings"
)

type what uint8

const (
	isVar what = iota
	isFunc
	isType
	isNumber // of an enum
)

// sym is something with a name.
type sym struct {
	name     string
	t        *typ
	at       place
	from     place // where the declaration of a parameter begins
	what     what
	value    int64
	global   bool
	static   bool
	outside  bool // extern
	thread   bool // one for each thread
	register bool
	addr     bool // it has to be in memory
	read     bool
	used     bool
	param    bool
	fixed    bool // of a system header
	defined  bool
	implicit bool
	unit     int

	fn   *fn
	data *data
	reg  int32
	off  int64
}

// data is a global variable or a text.
type data struct {
	b     []byte // nil for zeros
	size  int64
	align int64
	fixed bool // it cannot be written
	rel   []reloc
	at    int64
}

// reloc is an address in data or code that is known when everything is put together.
type reloc struct {
	at  int64
	s   *sym
	add int64
}

type fn struct {
	s      *sym
	params []*sym
	body   *node
	end    place

	labels map[string]*node
	places map[string]int64 // the labels of which somebody takes the address
	code   []ins
	rel    []reloc
	regs   int32
	frame  int64
	guard  bool
	jumps  []map[int64]int32
	done   bool
}

type scope struct {
	names map[string]*sym
	tags  map[string]*typ
	order []*sym
}

type parser struct {
	*prep
	tok, ahead1 token
	has         bool
	prev        place // of the token before
	before      place
	err         bool
	depth       int
	nodes       int
	scopes      []*scope
	fn          *fn
	loops       int
	cases       []*choice
	gotos       []token
	told        map[string]bool
	unit        *unit
	builtins    map[string]*sym
	known0      map[string]*sym
	eachTold    bool
	lack        func(what string)
	telling     bool
	late        []func() // warnings that come when all has been read
	pack        int64
	guessed     int   // letters that were compared to find what a name was meant to be
	room        int64 // of all variables
}

type choice struct {
	t    *typ
	seen map[int64]place
	def  bool
	n    *node
}

// unit is a source that has been read.
type unit struct {
	name  string
	fns   []*fn
	datas []*sym
	names map[string]*sym
	texts map[string]*sym
}

const (
	maxNodes   = 400_000
	maxNesting = 900
	maxDeep    = 256      // types inside one another
	maxSize    = 1 << 40  // of a variable, and of all of them
	maxData    = 32 << 20 // of a variable that has a value
	wordSize   = 128      // of what one word of a declaration makes: a type, a name, a member
)

var reserved = map[string]bool{}

func init() {
	for _, s := range strings.Fields("auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while _Bool _Complex _Atomic _Alignas _Alignof _Generic _Noreturn _Static_assert _Thread_local " +
		"__thread __inline __inline__ __const __const__ __volatile__ __volatile __restrict __restrict__ __signed__ __attribute__ __attribute __extension__ asm __asm__ __asm typeof __typeof__ __typeof __alignof__ __alignof __int128 __auto_type __label__ __builtin_va_arg __builtin_offsetof __builtin_types_compatible_p __builtin_choose_expr __func__ __FUNCTION__ __PRETTY_FUNCTION__") {
		reserved[s] = true
	}
}

func (p *parser) advance() {
	p.prev = p.tok.at
	p.take(wordSize)
	p.step(200)
	if p.has {
		p.tok, p.has = p.ahead1, false
		return
	}
	p.tok = p.next()
	for p.tok.kind == stray {
		if p.tok.s != "" {
			p.sayf(p.tok.at, "stray ‘%s’ in program", p.tok.s)
		}
		p.tok = p.next()
	}
	p.lexed(p.tok)
}

func (p *parser) peek() token {
	if !p.has {
		p.ahead1, p.has = p.next(), true
		for p.ahead1.kind == stray {
			if p.ahead1.s != "" {
				p.sayf(p.ahead1.at, "stray ‘%s’ in program", p.ahead1.s)
			}
			p.ahead1 = p.next()
		}
		p.lexed(p.ahead1)
	}
	return p.ahead1
}

func (t token) is(s string) bool     { return t.kind == punct && t.s == s }
func (p *parser) is(s string) bool   { return p.tok.kind == punct && p.tok.s == s }
func (p *parser) word(s string) bool { return p.tok.kind == name && p.tok.s == s }

// near is the end of a message about a syntax error.
func (t token) near() string {
	switch t.kind {
	case eof:
		return " at end of input"
	case letter:
		return " before " + t.s
	case text:
		return " before string constant"
	case number:
		return " before numeric constant"
	case name:
		return " before ‘" + t.s + "’"
	}
	return " before ‘" + t.s + "’ token"
}

func (p *parser) fail(m string) { p.fail0(m, p.tok) }

// fail0 tells of a syntax error, unless one was just told of.
func (p *parser) fail0(m string, t token) {
	if !p.err {
		at := t.at
		if t.kind == eof && p.prev.line > 0 {
			at = p.prev
		}
		p.say(at, "error", m+t.near())
	}
	p.err = true
}

// want takes a token that has to be there.
func (p *parser) want(s, m string) bool { return p.wanted(s, m, place{}) }

func (p *parser) wanted(s, m string, open place) bool {
	if p.is(s) {
		p.advance()
		return true
	}
	if p.err {
		return false
	}
	p.err = true
	at := p.tok.at
	if p.tok.kind == eof {
		at = p.prev
	}
	h := hint{marks: []place{at}}
	if s == ";" || s == ")" || s == "]" || s == "}" || s == ":" {
		h.put, h.at = s, at
		if (s == ";" || s == ")") && p.tok.kind != eof && p.tok.at.file == p.prev.file {
			at = place{p.prev.file, p.prev.line, p.prev.col + p.prev.n, 1}
			h.at = at
			h.marks = []place{at, p.tok.at}
		}
		if open.line > 0 && open.file == at.file {
			h.marks = append(h.marks, open)
		}
	}
	p.show(at, "error", m+p.tok.near(), h)
	return false
}

// closing takes the token that ends something, or skips to it.
func (p *parser) closing(s string, open place) {
	if p.wanted(s, "expected ‘"+s+"’", open) {
		return
	}
	depth := 0
	for {
		if p.is(s) && depth == 0 {
			p.advance()
			break
		}
		if p.tok.kind == eof {
			return
		}
		if p.is("{") || p.is("(") || p.is("[") {
			depth++
		} else if p.is("}") || p.is(")") || p.is("]") {
			if depth--; depth < 0 {
				break
			}
		}
		p.advance()
	}
	p.err = false
}

// skip goes to the end of a statement or a block that cannot be read.
func (p *parser) skip() {
	depth := 0
	for p.tok.kind != eof {
		if p.is(";") && depth == 0 {
			p.advance()
			break
		}
		if p.is("{") {
			depth++
		} else if p.is("}") {
			if depth--; depth <= 0 {
				p.advance()
				break
			}
		}
		p.advance()
	}
	p.err = false
}

func (p *parser) open1() {
	p.scopes = append(p.scopes, &scope{names: map[string]*sym{}, tags: map[string]*typ{}})
}
func (p *parser) close1() {
	s := p.scopes[len(p.scopes)-1]
	p.scopes = p.scopes[:len(p.scopes)-1]
	if p.all && p.fn != nil {
		for i := len(s.order) - 1; i >= 0; i-- {
			if v := s.order[i]; v.what == isVar && !v.param && !v.outside && !v.used {
				p.warn(v.at, "unused-variable", "unused variable ‘"+v.name+"’")
			} else if v.what == isVar && !v.param && !v.outside && !v.read && !v.addr && v.t.scalar() {
				p.warn(v.at, "unused-but-set-variable", "variable ‘"+v.name+"’ set but not used")
			}
		}
	}
}

func (p *parser) find(name string) *sym {
	p.step(20 * len(p.scopes))
	for i := len(p.scopes) - 1; i >= 0; i-- {
		if s := p.scopes[i].names[name]; s != nil {
			return s
		}
	}
	return nil
}

func (p *parser) known(s string) bool { return !reserved[s] && p.find(s) != nil }

func (p *parser) top() *scope { return p.scopes[len(p.scopes)-1] }

func (p *parser) outer() bool { return len(p.scopes) == 1 }

// lacks notes that a program needs something that is not done here.
func (p *parser) lacks(what string) {
	if p.lack != nil && !p.files[p.tok.at.file].fixed {
		l := strings.TrimSpace(p.line(p.tok.at))
		p.lack(worded("%s: line %d: %.200s", what, p.tok.at.line, l))
	}
}

var typeWords = map[string]bool{}

func init() {
	for _, s := range strings.Fields("void char short int long float double signed unsigned _Bool _Complex __signed__ struct union enum const volatile __const __const__ __volatile__ __volatile __restrict restrict __restrict__ typeof __typeof__ __typeof __int128 _Atomic __auto_type") {
		typeWords[s] = true
	}
}

var storeWords = map[string]bool{"typedef": true, "extern": true, "static": true, "register": true, "auto": true, "inline": true, "__inline": true, "__inline__": true, "_Noreturn": true, "_Thread_local": true, "__thread": true, "_Alignas": true, "__attribute__": true, "__attribute": true, "__extension__": true}

func (p *parser) typeAt(t token) bool {
	if t.kind != name {
		return false
	}
	if reserved[t.s] {
		return typeWords[t.s] || t.s == "__attribute__" || t.s == "__extension__" && t.s != p.tok.s
	}
	s := p.find(t.s)
	return s != nil && s.what == isType
}

func (p *parser) declares() bool {
	t := p.tok
	if t.kind != name {
		return false
	}
	if t.s == "__extension__" {
		n := p.peek()
		return n.kind == name && (storeWords[n.s] || p.typeAt(n))
	}
	if storeWords[t.s] || typeWords[t.s] || t.s == "_Static_assert" {
		return true
	}
	if p.typeAt(t) {
		return !p.peek().is(":")
	}
	if n := p.peek(); !reserved[t.s] && (n.is("*") || n.kind == name && !reserved[n.s]) && p.find(t.s) == nil { // it was meant to be one
		return true
	}
	return !reserved[t.s] && p.find(t.s) == nil && p.peek().kind == name && !reserved[p.peek().s]
}

// spec is what comes before the names in a declaration.
type spec struct {
	t                                             *typ
	typedef, outside, static, inline, reg, thread bool
	at                                            place
	some, noType, tag                             bool
	align                                         int64
}

func (p *parser) specs() (s spec) {
	s.at = p.tok.at
	words := map[string]int{}
	con := false
	base := func() bool { return s.t != nil || len(words) > 0 }
loop:
	for p.tok.kind == name {
		w := p.tok.s
		switch w {
		case "typedef":
			s.typedef = true
		case "extern":
			s.outside = true
		case "static":
			s.static = true
		case "inline", "__inline", "__inline__":
			s.inline = true
		case "register":
			s.reg = true
		case "_Thread_local", "__thread":
			s.thread = true
		case "const", "__const", "__const__":
			con = true
		case "auto", "volatile", "__volatile__", "__volatile", "_Noreturn", "__extension__", "restrict", "__restrict", "__restrict__":
		case "_Atomic":
			if p.peek().is("(") {
				p.advance()
				p.advance()
				s.t = p.typeName()
				if !p.is(")") {
					p.fail("expected ‘)’")
				}
			}
		case "_Alignas":
			p.advance()
			at := p.tok.at
			p.want("(", "expected ‘(’")
			if p.typeAt(p.tok) {
				s.align = max(s.align, p.typeName().edge())
			} else {
				s.align = max(s.align, p.constant("alignment"))
			}
			p.closing(")", at)
			s.some = true
			continue
		case "__attribute__", "__attribute":
			if a := p.attributes(); a.align > 0 {
				s.align = a.align
			}
			continue
		case "void", "char", "short", "int", "long", "float", "double", "signed", "__signed__", "unsigned", "_Bool", "__int128", "_Complex":
			if s.t != nil {
				if s.t != badT {
					p.sayf(p.tok.at, "two or more data types in declaration specifiers")
				}
				break
			}
			if w == "__signed__" {
				w = "signed"
			}
			if words[w]++; w != "long" && words[w] > 1 || w == "long" && words[w] > 2 {
				p.say(p.tok.at, "error", pick(w == "long", "‘long long long’ is too long for GCC", "duplicate ‘"+w+"’"))
			}
			if w == "_Complex" {
				p.lacks("complex numbers")
			}
		case "struct", "union":
			s.t, s.tag = p.record(), true
			s.some = true
			continue
		case "enum":
			s.t, s.tag = p.enum(), true
			s.some = true
			continue
		case "__auto_type":
			s.t = nil
			words["__auto_type"]++
		case "typeof", "__typeof__", "__typeof":
			p.advance()
			at := p.tok.at
			p.want("(", "expected ‘(’")
			if p.typeAt(p.tok) {
				s.t = p.typeName()
			} else if n := p.expression(); n.isBad() {
				s.t = badT
			} else {
				s.t = n.t
			}
			p.closing(")", at)
			s.some = true
			continue
		default:
			if base() {
				break loop
			}
			d := p.find(w)
			if d == nil && !reserved[w] {
				if n := p.peek(); n.kind == name && !reserved[n.s] || n.is("*") || s.some && (n.is(",") || n.is(")")) || !p.outer() && n.kind == name {
					p.unknownType(p.tok)
					s.t = badT
					s.some = true
					p.advance()
					continue
				}
				break loop
			}
			if d == nil || d.what != isType {
				break loop
			}
			s.t = d.t
			if d.t.kind == kArray && d.t.n < 0 { // each variable gets a length of its own
				c := *d.t
				s.t = &c
			}
		}
		s.some = true
		p.advance()
	}
	if s.t == nil {
		s.t = p.basicOf(words, s.at)
		s.noType = len(words) == 0
	}
	if s.t.deep > maxDeep { // whatever is made of a type begins here
		panic(errTooLarge)
	}
	if con {
		if s.t.kind == kArray {
			p.take(wordSize * int(s.t.deep))
		}
		s.t = s.t.constant()
	}
	return s
}

func (p *parser) basicOf(w map[string]int, at place) *typ {
	u := w["unsigned"] > 0
	switch {
	case w["void"] > 0:
		return voidT
	case w["_Bool"] > 0:
		return boolT
	case w["char"] > 0:
		return pick(u, ucharT, pick(w["signed"] > 0, scharT, charT))
	case w["short"] > 0:
		return pick(u, ushortT, shortT)
	case w["float"] > 0:
		return floatT
	case w["double"] > 0:
		return pick(w["long"] > 0, ldoubleT, doubleT)
	case w["__int128"] > 0:
		return pick(u, uwideT, wideT)
	case w["long"] > 1:
		return pick(u, ullongT, llongT)
	case w["long"] == 1:
		return pick(u, ulongT, longT)
	}
	return pick(u, uintT, intT)
}

type attr struct {
	align          int64
	packed, unused bool
	start, end     bool
}

func (p *parser) attributes() (a attr) {
	for p.word("__attribute__") || p.word("__attribute") {
		p.advance()
		if !p.want("(", "expected ‘(’") {
			return a
		}
		p.want("(", "expected ‘(’")
		for !p.is(")") && p.tok.kind != eof {
			w := strings.Trim(p.tok.s, "_")
			at := p.tok.at
			if p.tok.kind != name {
				if !p.is(",") {
					p.fail("expected ‘)’")
					return a
				}
				p.advance()
				continue
			}
			p.advance()
			args := p.is("(")
			switch {
			case w == "packed":
				a.packed = true
			case w == "aligned" && args:
				p.advance()
				a.align = p.constant("alignment")
				p.closing(")", at)
				args = false
			case w == "aligned":
				a.align = 16
			case w == "constructor":
				a.start = true
			case w == "destructor":
				a.end = true
			case w == "unused":
				a.unused = true
			case w == "vector_size":
				p.lacks("vectors")
			}
			if args = args && p.is("("); args {
				depth := 0
				for p.tok.kind != eof {
					if p.is("(") {
						depth++
					} else if p.is(")") {
						if depth--; depth == 0 {
							p.advance()
							break
						}
					}
					p.advance()
				}
			}
		}
		p.closing(")", p.tok.at)
		p.closing(")", p.tok.at)
	}
	return a
}

func (p *parser) constant(what string) int64 {
	at := p.tok.at
	n := p.value(p.conditional())
	if n.isBad() {
		return 0
	}
	if n.op != nNum {
		p.sayf(at, "%s", map[string]string{"case": "case label does not reduce to an integer constant", "enum": "enumerator value is not an integer constant", "width": "bit-field width not an integer constant", "alignment": "requested alignment is not an integer constant", "assert": "expression in static assertion is not constant", "index": "nonconstant array index in initializer"}[what])
		return 0
	}
	return n.i
}

func (p *parser) record() *typ {
	word := p.tok.s
	p.advance()
	a := p.attributes()
	at := p.tok.at
	tag := ""
	if p.tok.kind == name && !reserved[p.tok.s] {
		tag = p.tok.s
		p.advance()
	} else if !p.is("{") {
		p.fail("expected identifier or ‘{’")
		return badT
	}
	var t *typ
	key := tag
	if tag != "" {
		if p.is("{") || p.is(";") {
			t = p.top().tags[key]
		} else {
			for i := len(p.scopes) - 1; i >= 0 && t == nil; i-- {
				t = p.scopes[i].tags[key]
			}
		}
	}
	if t != nil && (t.kind != kStruct || t.rec.word != word) {
		p.sayf(at, "‘%s’ defined as wrong kind of tag", tag)
		return badT
	}
	if t == nil {
		t = &typ{kind: kStruct, rec: &record{word: word, tag: tag, at: at}}
		if tag != "" {
			p.top().tags[key] = t
		}
	}
	if !p.is("{") {
		return t
	}
	if t.rec.done {
		p.sayf(at, "redefinition of ‘%s %s’", word, tag)
		p.note(t.rec.at, "originally defined here")
		t = &typ{kind: kStruct, rec: &record{word: word, tag: tag, at: at}}
	}
	t.rec.at = at
	open := p.tok.at
	p.advance()
	p.fields(t.rec, open)
	b := p.attributes()
	if t.rec.lay(a.packed || b.packed, max(a.align, b.align), p.pack); t.rec.size < 0 || t.rec.size > maxSize {
		panic(errTooLarge)
	}
	return t
}

func (p *parser) fields(r *record, open place) {
	seen := map[string]place{}
	for !p.is("}") {
		if p.tok.kind == eof {
			p.fail("expected specifier-qualifier-list")
			return
		}
		if p.is(";") {
			p.advance()
			continue
		}
		if p.word("_Static_assert") {
			p.staticAssert()
			continue
		}
		if !p.declares() && !p.typeAt(p.tok) {
			p.fail("expected specifier-qualifier-list")
			p.skip()
			if p.is("}") {
				break
			}
			continue
		}
		s := p.specs()
		if p.is(";") {
			if s.t.kind == kStruct && s.t.rec.tag == "" {
				r.fields = append(r.fields, field{t: s.t})
			} else if s.t != badT {
				p.warn(s.at, "", "declaration does not declare anything")
			}
			p.advance()
			continue
		}
		for {
			f := field{t: s.t, where: p.tok.at}
			if !p.is(":") {
				t, n := p.declarator(s.t, false)
				f.t, f.name, f.where = t, n.s, n.at
			}
			if p.is(":") {
				p.advance()
				w := p.constant("width")
				if f.t.whole() && w > f.t.size*8 {
					p.sayf(f.where, "width of ‘%s’ exceeds its type", f.name)
					w = f.t.size * 8
				}
				f.width = max(w, 0)
				if f.width == 0 {
					f.width = -1
				}
			}
			if a := p.attributes(); a.align > 0 {
				c := *f.t
				c.align = max(a.align, f.t.edge())
				if f.t = &c; c.kind != kStruct && c.kind != kArray {
					c.align = a.align
				}
			}
			if s.align > 0 {
				c := *f.t
				c.align = s.align
				f.t = &c
			}
			if old, ok := seen[f.name]; ok && f.name != "" {
				p.sayf(f.where, "duplicate member ‘%s’", f.name)
				_ = old
			}
			seen[f.name] = f.where
			switch {
			case f.t.kind == kFunc:
				p.sayf(f.where, "field ‘%s’ declared as a function", f.name)
				f.t = intT
			case f.t.kind == kArray && f.t.n < 0 && f.t.vla == nil:
				r.flex = true
			case !f.t.complete():
				if f.t.kind == kVoid {
					p.sayf(f.where, "variable or field ‘%s’ declared void", f.name)
				} else {
					p.sayf(f.where, "field ‘%s’ has incomplete type", f.name)
				}
				f.t = intT
			}
			r.fields = append(r.fields, f)
			if len(r.fields) > 20_000 {
				panic(errTooLarge)
			}
			if !p.is(",") {
				break
			}
			p.advance()
		}
		if p.is("}") {
			p.warn(p.tok.at, "", "no semicolon at end of struct or union")
			break
		}
		if !p.is(";") {
			p.fail("expected ‘:’, ‘,’, ‘;’, ‘}’ or ‘__attribute__’")
			p.skip()
			continue
		}
		p.advance()
	}
	p.closing("}", open)
}

// lay puts the members of a struct in their places.
func (r *record) lay(packed bool, align, pack int64) {
	at, edge, bits := int64(0), int64(1), int64(0) // bits: the next free one
	for i := range r.fields {
		f := &r.fields[i]
		e := f.t.edge()
		if packed {
			e = 1
		} else if pack > 0 {
			e = min(e, pack)
		}
		if f.width != 0 {
			unit := max(f.t.size, 1) * 8 // of none after a mistake
			if f.width < 0 {
				bits = up(bits, unit)
				f.width = 0
				f.name = ""
				continue
			}
			if r.word == "union" {
				f.bit, f.at = 0, 0
				at, edge = max(at, f.t.size), max(edge, e)
				continue
			}
			if bits/unit != (bits+f.width-1)/unit && !packed {
				bits = up(bits, unit)
			}
			f.at = bits / unit * f.t.size
			f.bit = bits % unit
			if f.bit+f.width > unit { // packed, across the border: as near as it goes
				bits = up(bits, 8)
				f.at, f.bit = bits/8, 0
			}
			bits += f.width
			edge = max(edge, e)
			continue
		}
		if r.word == "union" {
			at, edge = max(at, f.t.width()), max(edge, e)
			continue
		}
		at = up(up(bits, 8)/8, e)
		f.at = at
		if at += f.t.width(); at > maxSize {
			r.size = -1
			return
		}
		bits = at * 8
		edge = max(edge, e)
	}
	if r.word != "union" {
		at = up(bits, 8) / 8
	}
	edge = max(edge, align)
	r.align, r.size, r.done = edge, up(at, edge), true
}

// up rounds up; what a wrong program left without a size has no border either.
func up(n, to int64) int64 {
	if to <= 1 {
		return n
	}
	return (n + to - 1) / to * to
}

func (p *parser) enum() *typ {
	p.advance()
	p.attributes()
	tag, at := "", p.tok.at
	if p.tok.kind == name && !reserved[p.tok.s] {
		tag = p.tok.s
		p.advance()
	}
	if !p.is("{") {
		if tag == "" {
			p.fail("expected identifier or ‘{’")
			return badT
		}
		for i := len(p.scopes) - 1; i >= 0; i-- {
			if t := p.scopes[i].tags[tag]; t != nil {
				return t
			}
		}
		return &typ{kind: kUInt, size: 4, align: 4, enum: tag}
	}
	open := p.tok.at
	p.advance()
	t := &typ{kind: kUInt, size: 4, align: 4, enum: tag}
	if tag == "" {
		t.enum = "<anonymous>"
	} else {
		if p.top().tags[tag] != nil {
			p.sayf(at, "redeclaration of ‘enum %s’", tag)
		}
		p.top().tags[tag] = t
	}
	next, low := int64(0), int64(0)
	for !p.is("}") {
		if p.tok.kind != name || reserved[p.tok.s] {
			p.fail("expected identifier")
			break
		}
		n := p.tok
		p.advance()
		if p.is("=") {
			p.advance()
			next = p.constant("enum")
		}
		low = min(low, next)
		s := &sym{name: n.s, what: isNumber, t: pick(next == int64(int32(next)), intT, longT), value: next, at: n.at, fixed: n.fixed}
		if old := p.top().names[n.s]; old != nil {
			p.sayf(n.at, "%s of enumerator ‘%s’", pick(old.what == isNumber, "redeclaration", "redeclaration"), n.s)
		}
		p.top().names[n.s] = s
		next++
		if !p.is(",") {
			break
		}
		p.advance()
	}
	if low < 0 {
		t.kind = kInt
	}
	if !p.is("}") {
		p.fail("expected ‘,’ or ‘}’")
	}
	p.closing("}", open)
	p.attributes()
	return t
}

func (p *parser) typeName() *typ {
	s := p.specs()
	if s.noType {
		p.fail("expected specifier-qualifier-list")
		return badT
	}
	t, _ := p.declarator(s.t, true)
	return t
}

// declarator reads one, and gives the type and the name.
func (p *parser) declarator(t *typ, abstract bool) (*typ, token) {
	defer p.deeper()()
	p.attributes()
	for p.is("*") || p.is("^") {
		p.advance()
		q := pointer(t)
		if q.deep > maxDeep {
			panic(errTooLarge)
		}
		for p.tok.kind == name {
			switch p.tok.s {
			case "const", "__const", "__const__":
				q.con = true
			case "restrict", "__restrict", "__restrict__":
				q.tight = true
			case "volatile", "__volatile__", "__volatile", "_Atomic":
			case "__attribute__":
				p.attributes()
				continue
			default:
				goto done
			}
			p.advance()
		}
	done:
		t = q
	}
	p.attributes()
	var n token
	switch {
	case p.tok.kind == name && !reserved[p.tok.s]:
		n = p.tok
		p.advance()
	case p.is("(") && (p.peek().is("*") || p.peek().is("(") || p.peek().is("[") || p.peek().is("^") || p.peek().kind == name && !p.typeAt(p.peek()) && (!reserved[p.peek().s] || p.peek().s == "__attribute__") && !abstract || p.peek().s == "__attribute__"):
		open := p.tok.at
		p.advance()
		hole := &typ{alias: "\x00"} // what comes after the parentheses is not known yet
		in, m := p.declarator(hole, abstract)
		p.closing(")", open)
		*hole = *p.suffix(t, m, false)
		if in == hole {
			return hole, m
		}
		return in, m
	default:
		n.at = p.tok.at
		if !abstract {
			if !p.err {
				p.fail(pick(p.fn == nil && p.outer() || len(p.scopes) > 0, "expected identifier or ‘(’", ""))
			}
			return t, n
		}
	}
	return p.suffix(t, n, true), n
}

func (p *parser) suffix(t *typ, n token, named bool) *typ {
	switch {
	case p.is("["):
		open := p.tok.at
		p.advance()
		for p.word("static") || p.word("const") || p.word("restrict") || p.word("__restrict") || p.word("volatile") {
			p.advance()
		}
		var size *node
		if !p.is("]") {
			if p.is("*") && p.peek().is("]") {
				p.advance()
			} else {
				size = p.value(p.assign())
			}
		}
		p.closing("]", open)
		t = p.suffix(t, n, named)
		at := n.at
		if at.line == 0 {
			at = open
		}
		if t.kind == kFunc {
			p.sayf(at, "declaration of ‘%s’ as array of functions", n.s)
			return badT
		}
		if t.kind == kVoid && t.alias != "\x00" {
			p.sayf(at, "declaration of ‘%s’ as array of voids", n.s)
			return badT
		}
		if t.kind == kStruct && !t.complete() {
			p.sayf(at, "array type has incomplete element type ‘%s’", t.bare())
			return badT
		}
		if size == nil {
			return array(t, -1)
		}
		if size.isBad() {
			return badT
		}
		if !size.t.whole() {
			p.sayf(at, "size of array ‘%s’ has non-integer type", n.s)
			return badT
		}
		if size.op != nNum {
			if p.fn == nil && len(p.scopes) == 1 {
				p.sayf(at, "variably modified ‘%s’ at file scope", n.s)
				return badT
			}
			r := array(t, 0)
			r.vla = p.cast(size, longT)
			return r
		}
		if size.i < 0 {
			p.sayf(at, "size of array ‘%s’ is negative", n.s)
			return badT
		}
		if w := t.width(); w > 0 && size.i > 1<<62/w {
			p.sayf(at, "size of array ‘%s’ is too large", n.s)
			return badT
		}
		if t.deep > maxDeep {
			panic(errTooLarge)
		}
		return array(t, size.i)
	case p.is("("):
		f := &typ{kind: kFunc, size: 1, align: 1}
		p.params(f)
		p.attributes()
		f.of = p.suffix(t, n, named)
		f.deep = f.of.deep + 1
		for _, v := range f.params {
			f.deep = max(f.deep, v.t.deep+1)
		}
		if f.deep > maxDeep {
			panic(errTooLarge)
		}
		switch f.of.kind {
		case kFunc:
			p.sayf(n.at, "‘%s’ declared as function returning a function", n.s)
			f.of = intT
		case kArray:
			p.sayf(n.at, "‘%s’ declared as function returning an array", n.s)
			f.of = intT
		}
		return f
	}
	return t
}

func (p *parser) params(f *typ) {
	open := p.tok.at
	p.advance()
	p.open1()
	defer func() { p.scopes = p.scopes[:len(p.scopes)-1] }()
	if p.is(")") {
		f.old = true
		p.advance()
		return
	}
	if p.tok.kind == name && !p.typeAt(p.tok) && !storeWords[p.tok.s] && (p.peek().is(",") || p.peek().is(")")) { // as before 1989
		f.old = true
		for p.tok.kind == name {
			f.params = append(f.params, &sym{name: p.tok.s, t: intT, at: p.tok.at, param: true})
			if p.advance(); p.is(",") {
				p.advance()
			}
		}
		p.closing(")", open)
		return
	}
	for {
		if p.is("...") {
			f.dots = true
			p.advance()
			break
		}
		if !p.declares() && !p.typeAt(p.tok) {
			if p.tok.kind == name && !reserved[p.tok.s] {
				p.unknownType(p.tok)
				p.advance()
				p.declarator(intT, true)
				f.old = true
			} else {
				p.fail("expected declaration specifiers or ‘...’")
				break
			}
		} else {
			first := p.tok.at
			s := p.specs()
			t, n := p.declaratorOr(s.t)
			p.attributes()
			if t.kind == kVoid && n.s == "" && len(f.params) == 0 && p.is(")") {
				break
			}
			switch t.kind {
			case kArray:
				if t.of.kind == kArray && t.of.vla != nil {
					touchAll(t.of.vla)
				}
				t = pointer(t.of)
			case kFunc:
				t = pointer(t)
			case kVoid:
				p.sayf(pick(n.at.line > 0, n.at, open), "parameter %d (‘%s’) has incomplete type", len(f.params)+1, n.s)
				t = intT
			}
			v := &sym{name: n.s, t: t, at: n.at, from: first, param: true, defined: true, fixed: p.tok.fixed}
			if n.s != "" {
				if p.top().names[n.s] != nil {
					p.sayf(n.at, "redefinition of parameter ‘%s’", n.s)
				}
				p.top().names[n.s] = v
			}
			f.params = append(f.params, v)
		}
		if !p.is(",") {
			break
		}
		p.advance()
	}
	if !p.is(")") && !p.err {
		p.fail("expected ‘;’, ‘,’ or ‘)’")
	}
	p.closing(")", open)
}

func touchAll(*node) {}

// declaratorOr is a declarator that may be without a name.
func (p *parser) declaratorOr(t *typ) (*typ, token) {
	defer p.deeper()()
	return p.declarator(t, true)
}

// declare makes a name known.
func (p *parser) declare(s spec, t *typ, n token, body bool) *sym {
	d := &sym{name: n.s, t: t, at: n.at, static: s.static, outside: s.outside, register: s.reg, thread: s.thread, fixed: n.fixed, unit: 0}
	switch {
	case s.typedef:
		d.what = isType
		if t != badT {
			c := *t
			c.alias = n.s
			d.t = &c
			if t.kind == kStruct && t.rec.tag == "" { // it is named after this
				t.rec.tag = ""
			}
		}
	case t.kind == kFunc:
		d.what, d.global = isFunc, true
	default:
		d.global = p.outer() || s.outside || s.static
	}
	sc := p.top()
	old := sc.names[n.s]
	if old == nil && (d.what == isFunc || s.outside) && !p.outer() {
		if g := p.scopes[0].names[n.s]; g != nil && g.what == d.what && p.same(g.t, t) {
			sc.names[n.s] = g
			return g
		}
	}
	if old != nil {
		if old.implicit && d.what == isFunc && !p.same(old.t, t) {
			p.warn(n.at, "", "conflicting types for ‘"+n.s+"’; have ‘"+t.full()+"’")
			p.note(old.at, "previous implicit declaration of ‘%s’ with type ‘%s’", n.s, old.t.full())
			old.t, old.implicit, old.at = t, false, n.at
			return old
		}
		if old.what != d.what {
			p.sayf(n.at, "‘%s’ redeclared as different kind of symbol", n.s)
			p.note(old.at, "previous %s of ‘%s’ with type ‘%s’", pick(old.fn != nil, "definition", "declaration"), n.s, old.t.full())
			return d
		}
		if d.what != isType && !p.same(old.t, t) || d.what == isType && !p.same(old.t, d.t) {
			if old.fixed && n.fixed || d.t == badT || old.t == badT {
				return old
			}
			if old.fixed && d.what == isFunc && builtInNames[n.s] != "" {
				p.sayf(n.at, "conflicting types for ‘%s’; have ‘%s’", n.s, t.full())
			} else {
				p.sayf(n.at, "conflicting types for ‘%s’; have ‘%s’", n.s, d.t.full())
			}
			p.note(old.at, "previous %s of ‘%s’ with type ‘%s’", pick(old.fn != nil, "definition", "declaration"), n.s, old.t.full())
			if d.what == isVar && !d.global {
				old.t = badT
			}
			return d
		}
		if d.what == isType {
			return old
		}
		if !d.global {
			p.sayf(n.at, "redeclaration of ‘%s’ with no linkage", n.s)
			p.note(old.at, "previous declaration of ‘%s’ with type ‘%s’", n.s, old.t.full())
			return d
		}
		if d.what == isFunc && !t.old && (old.t.old || body) || d.what == isFunc && body {
			old.t = t
		}
		if d.what == isVar && old.t.kind == kArray && old.t.n < 0 {
			old.t = t
		}
		if !s.outside && d.what == isVar {
			old.outside = false
		}
		old.fixed = old.fixed && n.fixed
		if old.at.file != n.at.file && !n.fixed || body {
			old.at = n.at
		}
		return old
	}
	sc.names[n.s] = d
	sc.order = append(sc.order, d)
	if d.global && d.what == isVar && !p.outer() && !s.outside {
		d.name = n.s
	}
	return d
}

// ini is what a variable is set up with: an expression, or a list of more. by tells for which part it is.
type ini struct {
	at place
	x  *node
	l  []*ini
	by []by

	first place // of by
}

type by struct {
	name string
	i, j int64
	at   place // of the name or the index
}

func (p *parser) initializer() *ini {
	defer p.deeper()()
	if !p.is("{") {
		at := p.tok.at
		return &ini{at: at, x: p.assign()}
	}
	r := &ini{at: p.tok.at}
	open := p.tok.at
	p.advance()
	for !p.is("}") {
		var l []by
		first := p.tok.at
		for p.is(".") || p.is("[") {
			from := p.tok.at
			if p.is(".") {
				p.advance()
				if p.tok.kind != name {
					p.fail("expected identifier")
					break
				}
				l = append(l, by{name: p.tok.s, at: p.tok.at})
				p.advance()
				continue
			}
			p.advance()
			b := by{at: p.tok.at}
			b.i = p.constant("index")
			if b.j = b.i; p.is("...") {
				p.advance()
				b.j = p.constant("index")
			}
			p.closing("]", from)
			l = append(l, b)
		}
		if len(l) == 0 && p.tok.kind == name && p.peek().is(":") {
			l = append(l, by{name: p.tok.s, at: p.tok.at})
			p.advance()
			p.advance()
		} else if len(l) > 0 && !p.want("=", "expected ‘=’") {
			break
		}
		x := p.initializer()
		x.by, x.first = l, first
		if r.l = append(r.l, x); x.x != nil && x.x.isBad() && p.err {
			break
		}
		if !p.is(",") {
			break
		}
		p.advance()
	}
	p.closing("}", open)
	if r.l == nil {
		r.l = []*ini{}
	}
	return r
}

// part is one value of a variable that is set up.
type part struct {
	at, bit int64
	t       *typ
	x       *node
}

type filler struct {
	p     *parser
	parts []part
	name  string
	part  string // of it, that is being filled
	end   int64  // how far an array of no length goes
	open  *typ
}

func (f *filler) put(t *typ, at, bit int64, x *node, from *ini) {
	if len(f.parts) > 1<<18 {
		panic(errTooLarge)
	}
	f.p.take(2 * 72)
	f.parts = append(f.parts, part{at, bit, t, x})
}

func (f *filler) excess(at place, what string) {
	f.p.warn(at, "", "excess elements in "+what+" initializer")
	f.p.note(at, "(near initialization for ‘%s’)", f.name)
}

func (f *filler) braced(t *typ, at, bit int64, in *ini) {
	switch {
	case in.x != nil:
		i := 0
		f.element(t, at, bit, []*ini{in}, &i)
	case t.kind == kArray && t.of.size == 1 && t.of.whole() && len(in.l) == 1 && in.l[0].x != nil && in.l[0].x.op == nText:
		i := 0
		f.element(t, at, bit, in.l, &i)
	case t.kind == kArray || t.kind == kStruct:
		i := 0
		f.group(t, at, in.l, &i, true)
	default:
		if len(in.l) == 0 {
			f.put(t, at, bit, f.p.cast(f.p.num(0, intT, in.at), t.plain()), in)
			return
		}
		if len(in.l[0].by) > 0 {
			f.within(t, at, in.l, new(int))
			return
		}
		f.braced(t, at, bit, in.l[0])
		if len(in.l) > 1 {
			f.excess(in.l[1].at, "scalar")
		}
	}
}

func (f *filler) element(t *typ, at, bit int64, l []*ini, i *int) {
	in := l[*i]
	if in.x == nil {
		*i++
		whole := f.name
		if len(f.name)+len(f.part) > maxWord {
			panic(errTooLarge)
		}
		f.name += f.part
		f.braced(t, at, bit, in)
		f.name = whole
		return
	}
	p := f.p
	switch t.kind {
	case kArray:
		if in.x.op == nText && in.x.t.kind == kArray && in.x.t.of.size == t.of.size && t.of.whole() {
			*i++
			if n := int64(len(in.x.word)) / t.of.size; t.n >= 0 && n > t.n {
				p.warn(in.x.at, "", "initializer-string for array of ‘"+t.of.plain().bare()+"’ is too long")
			} else if f.open == t {
				f.end = max(f.end, n+1)
			}
			f.put(t, at, 0, in.x, in)
			return
		}
		f.group(t, at, l, i, false)
		return
	case kStruct:
		if in.x.isBad() {
			*i++
			return
		}
		if v := in.x; v.t.kind == kStruct && p.same(v.t, t) {
			*i++
			f.put(t, at, 0, p.value(v), in)
			return
		}
		f.group(t, at, l, i, false)
		return
	}
	*i++
	v := in.x
	x := p.converted(v, t, v.at, "initialization", nil, 0)
	if !x.isBad() {
		f.put(t, at, bit, x, in)
	}
}

// within goes on to a part of a part, as [1].x does, which a scalar does not have.
func (f *filler) within(t *typ, at int64, l []*ini, i *int) {
	if t.kind == kArray || t.kind == kStruct {
		f.group(t, at, l, i, true)
		return
	}
	f.misfit(l[*i], "")
	*i++
}

// misfit is said of a value that is meant for a part of another kind.
func (f *filler) misfit(in *ini, what string) {
	at := in.by[0].at
	switch {
	case what != "":
	case in.by[0].name != "":
		at, what = in.first, "field name not in record or union initializer"
	default:
		what = "array index in non-array initializer"
	}
	f.p.say(at, "error", what)
	f.p.note(at, "(near initialization for ‘%s’)", f.name)
}

// group fills a struct or an array from the values that are left, up to its end or the end of its braces.
func (f *filler) group(t *typ, at int64, l []*ini, i *int, braces bool) {
	defer f.p.deeper()()
	n := int64(0)
	first := true
	for *i < len(l) {
		in := l[*i]
		if len(in.by) > 0 && (!first || braces) {
			if !braces {
				return
			}
			b := in.by[0]
			rest := *in
			rest.by = in.by[1:]
			one := []*ini{&rest}
			if t.kind == kArray {
				if b.name != "" {
					f.misfit(in, "")
					*i++
					continue
				}
				if t.n >= 0 && (b.j >= t.n || b.i < 0) || b.j < b.i {
					f.misfit(in, "array index in initializer exceeds array bounds")
					*i++
					continue
				}
				for n = b.i; n <= b.j; n++ {
					k := 0
					f.p.step(200)
					f.part = "[" + strconv.FormatInt(n, 10) + "]"
					if len(rest.by) > 0 {
						f.within(t.of, at+n*t.of.width(), one, &k)
					} else {
						f.element(t.of, at+n*t.of.width(), 0, one, &k)
					}
				}
				if t == f.open {
					f.end = max(f.end, n)
				}
				*i++
				continue
			}
			if b.name == "" {
				f.misfit(in, "")
				*i++
				continue
			}
			k := -1
			f.p.step(4 * len(t.rec.fields))
			for j, g := range t.rec.fields {
				if g.name == b.name {
					k = j
				} else if g.name == "" && g.t.kind == kStruct {
					if _, _, ok := f.p.inside(g.t.rec, b.name); ok {
						k = j
						rest.by = in.by
					}
				}
			}
			if k < 0 {
				f.p.sayf(b.at, "‘%s’ has no member named ‘%s’", t.bare(), b.name)
				*i++
				continue
			}
			g := t.rec.fields[k]
			j := 0
			f.part = "." + g.name
			if len(rest.by) > 0 {
				f.within(g.t, at+g.at, one, &j)
			} else {
				f.element(g.t, at+g.at, bitsOf(g), one, &j)
			}
			n = int64(k) + 1
			*i++
			continue
		}
		first = false
		if t.kind == kArray {
			if t.n == 0 || t.n > 0 && n >= t.n {
				if braces {
					f.excess(in.at, "array")
				}
				return
			}
			f.part = "[" + strconv.FormatInt(n, 10) + "]"
			f.element(t.of, at+n*t.of.width(), 0, l, i)
			if n++; t == f.open {
				f.end = max(f.end, n)
			}
			continue
		}
		for n < int64(len(t.rec.fields)) && t.rec.fields[n].name == "" && t.rec.fields[n].t.kind != kStruct {
			n++
		}
		if n >= int64(len(t.rec.fields)) || n > 0 && t.rec.word == "union" {
			if braces {
				f.excess(in.at, t.rec.word)
			}
			return
		}
		g := t.rec.fields[n]
		f.part = "." + g.name
		f.element(g.t, at+g.at, bitsOf(g), l, i)
		n++
		if !braces && n >= int64(len(t.rec.fields)) {
			return
		}
	}
}

func bitsOf(f field) int64 {
	if f.width > 0 {
		return f.bit<<8 | f.width
	}
	return 0
}

// setUp makes the parts of a variable, and gives its type, which now has a length.
func (p *parser) setUp(name string, t *typ, in *ini) ([]part, *typ) {
	f := &filler{p: p, name: name}
	if t.kind == kArray && t.n < 0 {
		f.open = t
	}
	if t.kind == kArray && in.x != nil && in.x.op != nText && !in.x.isBad() {
		if in.x.op == nMake && p.same(in.x.t.of, t.of) {
			f.put(in.x.t, 0, 0, in.x, in)
			return f.parts, in.x.t
		}
		p.say(in.x.at, "error", "invalid initializer")
		return nil, badT
	}
	if t.kind == kStruct && in.x != nil && !in.x.isBad() && !p.same(in.x.t, t) {
		p.say(in.x.at, "error", "invalid initializer")
		return nil, badT
	}
	f.braced(t, 0, 0, in)
	if f.open != nil {
		c := *t
		c.n = f.end
		c.size = f.end * t.of.width()
		for i := range f.parts {
			if f.parts[i].t == t {
				f.parts[i].t = &c
			}
		}
		return f.parts, &c
	}
	return f.parts, t
}

// store is the statement that sets a variable of a function up.
func (p *parser) store(s *sym, parts []part, list bool, at place) *node {
	v := p.node(nVar, s.t.plain(), at)
	v.s = s
	n := p.node(sInit, voidT, at)
	n.s = s
	if list || s.t.kind == kArray {
		z := p.node(nZero, s.t, at)
		z.a = v
		s.addr = true
		n.l = append(n.l, z)
	}
	for _, x := range parts {
		to := v
		if list || s.t.kind == kArray {
			to = p.node(nMember, x.t.plain(), at)
			if to.a, to.i = v, x.at; x.bit != 0 {
				to.b = p.num(x.bit, longT, at)
			}
		}
		set := p.node(nSet, x.t.plain(), at)
		set.a, set.b = to, x.x
		n.l = append(n.l, set)
	}
	return n
}

func (p *parser) compound(t *typ, at place) *node { return p.compoundOf(t, p.initializer(), at) }

func (p *parser) compoundOf(t *typ, in *ini, at place) *node {
	parts, t := p.setUp("(anonymous)", t, in)
	s := &sym{t: t, at: at, used: true, read: true, addr: true, defined: true}
	x := p.node(nMake, t, at)
	if x.s = s; p.fn == nil {
		s.global = true
		p.global(s, parts)
		x.op = nVar
		return x
	}
	x.b = p.store(s, parts, true, at)
	return x
}

// literal is where a text is kept. The same one is kept once.
func (p *parser) literal(s string, zeros int) *sym {
	p.take(3*len(s) + 512)
	s += "\x00\x00\x00\x00"[:zeros]
	if d := p.unit.texts[s]; d != nil {
		return d
	}
	d := &sym{global: true, static: true, defined: true, data: &data{b: []byte(s), size: int64(len(s)), align: 1, fixed: true}}
	p.unit.texts[s] = d
	p.unit.datas = append(p.unit.datas, d)
	return d
}

// longer is the data of a variable with zeros behind it, up to size bytes.
func (p *parser) longer(b []byte, size int64) []byte {
	if size > maxData || size < 0 {
		panic(errTooLarge)
	}
	p.take(int(size))
	l := make([]byte, size)
	copy(l, b)
	p.give(len(b))
	return l
}

// global puts values in the data of a program, which it starts with.
func (p *parser) global(s *sym, parts []part) {
	s.defined, s.outside = true, false
	if s.data == nil {
		p.unit.datas = append(p.unit.datas, s)
	}
	d := &data{size: s.t.width(), align: s.t.edge()}
	s.data = d
	if p.room += max(d.size, 0); d.size > maxSize || p.room > maxSize || d.align > maxSize {
		panic(errTooLarge)
	}
	if s.t.con && s.t.kind != kArray || s.t.kind == kArray && s.t.of.con {
		d.fixed = true
	}
	for _, x := range parts {
		if x.x.op == nNum && x.x.i == 0 && x.t.scalar() && !(x.t.wide()) {
			continue
		}
		if need := x.at + x.t.width(); int64(len(d.b)) < need && x.t.kind != kArray || d.b == nil {
			if x.t.kind != kArray { // what stands in a flexible array makes it longer
				d.size = max(d.size, need)
			}
			d.b = p.longer(d.b, d.size)
		}
		if !p.keep(d, x) && !p.err {
			p.say(x.x.at, "error", "initializer element is not constant")
		}
	}
}

func (p *parser) keep(d *data, x part) bool {
	switch {
	case x.x.op == nText && x.t.kind == kArray:
		w := x.x.word
		if x.t.n < 0 { // a flexible array
			if need := x.at + int64(len(w)) + 1; int64(len(d.b)) < need {
				d.b, d.size = p.longer(d.b, need), need
			}
			copy(d.b[x.at:], w)
			return true
		}
		copy(d.b[x.at:min(int64(len(d.b)), x.at+x.t.width())], w)
		return true
	case x.t.kind == kStruct || x.t.kind == kArray:
		n := x.x
		if n.op == nVar && n.s.data != nil && n.s.name == "" { // a compound literal
			copy(d.b[x.at:], n.s.data.b)
			p.take(2 * 32 * len(n.s.data.rel))
			for _, r := range n.s.data.rel {
				d.rel = append(d.rel, reloc{x.at + r.at, r.s, r.add})
			}
			return true
		}
		return false
	}
	v, s, ok := p.fixedValue(x.x)
	if !ok {
		return false
	}
	if x.x.op == nReal {
		v = realBits(x.x.f, x.t)
	}
	n := x.t.width()
	if s != nil {
		if n != 8 {
			return false
		}
		p.take(2 * 32)
		d.rel = append(d.rel, reloc{x.at, s, v})
		return true
	}
	if x.bit != 0 {
		bit, w := x.bit>>8, x.bit&255
		var old uint64
		for i := range n {
			old |= uint64(d.b[x.at+i]) << (8 * i)
		}
		mask := uint64(1)<<w - 1
		v = int64(old&^(mask<<bit) | (uint64(v)&mask)<<bit)
	}
	for i := range min(n, 8) {
		d.b[x.at+i] = byte(v >> (8 * i))
	}
	return true
}

// fixedValue is an expression that is known before the program runs: a number, or an address and what is added to it.
func (p *parser) fixedValue(n *node) (v int64, s *sym, ok bool) {
	p.step(8) // both sides can be the same one, and so on inside it
	switch n.op {
	case nNum:
		return n.i, nil, true
	case nReal:
		return 0, nil, true
	case nText:
		return 0, n.s, true
	case nAddr:
		return p.fixedPlace(n.a)
	case nCast:
		if n.t.width() == 8 || n.a.op == nNum {
			return p.fixedValue(n.a)
		}
	case nBin:
		a, s, ok := p.fixedValue(n.a)
		b, u, more := p.fixedValue(n.b)
		if !ok || !more || s != nil && u != nil && (s != u || n.word != "-") {
			return 0, nil, false
		}
		if s == u {
			s, u = nil, nil
		}
		switch {
		case n.word == "+":
			return a + b, pick(s != nil, s, u), true
		case n.word == "-" && u == nil:
			return a - b, s, true
		case s == nil && u == nil:
			r, ok := fold(n.word, n.a.t, a, b)
			return r, nil, ok
		}
	}
	return 0, nil, false
}

func (p *parser) fixedPlace(n *node) (int64, *sym, bool) {
	switch n.op {
	case nVar:
		return 0, n.s, n.s.global && !n.s.thread
	case nMember:
		at, s, ok := p.fixedPlace(n.a)
		return at + n.i, s, ok
	case nDeref:
		return p.fixedValue(n.a)
	case nText:
		return 0, n.s, true
	}
	return 0, nil, false
}

func (p *parser) staticAssert() {
	at := p.tok.at
	p.advance()
	open := p.tok.at
	p.want("(", "expected ‘(’")
	v := p.constant("assert")
	m := ""
	if p.is(",") {
		p.advance()
		m = ": " + p.tok.s
		for p.tok.kind == text {
			p.advance()
		}
	}
	p.closing(")", open)
	p.want(";", "expected ‘;’")
	if v == 0 && !p.err {
		p.say(at, "error", "static assertion failed"+m)
	}
}

// program reads a whole source.
func (p *parser) program() {
	for p.tok.kind != eof {
		p.err = false
		p.external()
	}
	g := p.scopes[0]
	for _, s := range g.order {
		if s.what != isVar || s.fixed && !s.used && s.outside || s.data != nil || s.outside {
			continue
		}
		if s.t.kind == kArray && s.t.n < 0 {
			if p.within != "" {
				p.within = ""
			}
			p.warn(s.at, "", "array ‘"+s.name+"’ assumed to have one element")
			s.t = array(s.t.of, 1)
		} else if !s.t.complete() {
			p.sayf(s.at, "storage size of ‘%s’ isn’t known", s.name)
			continue
		}
		p.global(s, nil)
	}
	for _, s := range g.order {
		if s.what == isFunc && s.static && s.fn == nil && s.used && !s.fixed {
			p.warn(s.at, "", "‘"+s.name+"’ used but never defined")
		}
	}
	p.unit.names = g.names
	for _, f := range p.late {
		f()
	}
}

func (p *parser) external() {
	switch {
	case p.is(";"):
		if p.pedantic {
			p.warn(p.tok.at, "pedantic", "ISO C does not allow extra ‘;’ outside of a function")
		}
		p.advance()
		return
	case p.word("asm") || p.word("__asm__") || p.word("__asm"):
		p.lacks("assembly")
		p.skip()
		return
	case p.word("_Static_assert"):
		p.staticAssert()
		return
	}
	if p.tok.kind != name || reserved[p.tok.s] && !typeWords[p.tok.s] && !storeWords[p.tok.s] {
		if p.is("*") || p.is("(") {
			p.declaration(true)
			return
		}
		p.fail("expected identifier or ‘(’")
		if p.is("}") || p.is(")") || p.is("]") {
			p.advance()
			p.err = false
			return
		}
		p.skip()
		return
	}
	p.declaration(true)
}

// declaration reads one, and gives what it does when it is reached.
func (p *parser) declaration(outer bool) *node {
	first := p.tok
	s := p.specs()
	all := p.node(sBlock, voidT, first.at)
	all.word = "same"
	if p.is(";") {
		if !s.tag || s.t == badT {
			if s.some && s.t != badT {
				p.warn(s.at, "", pick(s.noType, "useless type name in empty declaration", "useless type name in empty declaration"))
			}
		} else if s.t.kind == kStruct && s.t.rec.tag == "" && !s.typedef {
			p.warn(s.at, "", "unnamed struct/union that defines no instances")
		}
		p.advance()
		return all
	}
	for i := 0; ; i++ {
		t, n := p.declarator(s.t, false)
		if n.s == "" {
			p.skip()
			return all
		}
		if a := p.attributes(); a.align > 0 {
			s.align = a.align
		} else if a.start || a.end {
			p.lacks("constructors")
		}
		if p.word("asm") || p.word("__asm__") {
			p.advance()
			open := p.tok.at
			p.want("(", "expected ‘(’")
			for p.tok.kind == text {
				p.advance()
			}
			p.closing(")", open)
			p.attributes()
		}
		if s.noType {
			if t.kind == kFunc && (p.is("{") || p.typeAt(p.tok)) {
				p.warn(n.at, "implicit-int", "return type defaults to ‘int’")
			} else {
				if !s.some {
					p.warn(n.at, "", "data definition has no type or storage class")
				}
				p.warn(n.at, "implicit-int", "type defaults to ‘int’ in declaration of ‘"+n.s+"’")
			}
		}
		if t.kind == kFunc && i == 0 && (p.is("{") || t.old && len(t.params) > 0 && p.typeAt(p.tok)) && !s.typedef {
			if !outer {
				p.lacks("functions in functions")
				p.sayf(p.tok.at, "nested functions are not supported here")
				panic(stopped{})
			}
			p.function(s, t, n)
			return all
		}
		if s.align > 0 && t.kind != kFunc {
			c := *t
			c.align = max(s.align, 1)
			t = &c
		}
		if t.kind == kVoid && !s.typedef {
			p.sayf(n.at, "variable or field ‘%s’ declared void", n.s)
			t = badT
		}
		d := p.declare(s, t, n, false)
		if p.is("=") {
			at := p.tok.at
			p.advance()
			if d.what != isVar {
				p.sayf(n.at, "%s ‘%s’ is initialized", pick(d.what == isFunc, "function", "typedef"), n.s)
			}
			in := p.initializer()
			if d.what == isVar && t != badT {
				if d.global && d.defined && d.data != nil {
					p.sayf(n.at, "redefinition of ‘%s’", n.s)
					p.note(d.at, "previous definition of ‘%s’ with type ‘%s’", n.s, d.t.full())
				}
				if !d.t.complete() && (d.t.kind != kArray || d.t.n >= 0) {
					p.sayf(n.at, "variable ‘%s’ has initializer but incomplete type", n.s)
					d.t = badT
				} else {
					if d.t.vla != nil {
						p.sayf(in.at, "variable-sized object may not be initialized")
						d.t = badT
						goto next
					}
					parts, u := p.setUp(n.s, d.t, in)
					if d.t = u; u.vla != nil {
						u = badT
					}
					if u == badT {
						goto next
					}
					if d.global {
						p.global(d, parts)
					} else {
						all.l = append(all.l, p.store(d, parts, in.x == nil && (u.kind == kStruct || u.kind == kArray), at))
					}
				}
			}
		} else if !outer && d.what == isVar && t != badT {
			switch {
			case d.global && !d.outside && d.data == nil:
				p.global(d, nil)
			case d.outside:
			case t.vla != nil || t.kind == kArray && t.of.kind == kArray && t.of.vla != nil:
				x := p.node(sRoom, voidT, n.at)
				p.once1(t, x)
				x.s = d
				x.a = p.cast(p.sizeOf(t, n.at), longT)
				all.l = append(all.l, x)
			case !t.complete():
				if t.kind == kArray {
					p.sayf(n.at, "array size missing in ‘%s’", n.s)
				} else {
					p.sayf(n.at, "storage size of ‘%s’ isn’t known", n.s)
				}
				d.t = badT
			}
		}
	next:
		if p.is(",") {
			p.advance()
			p.attributes()
			continue
		}
		if p.is(";") {
			p.advance()
			return all
		}
		if !p.err {
			p.fail(pick(d.what != isType && p.tok.kind != eof && n.s != "" && p.lastWasValue(d), "expected ‘,’ or ‘;’", "expected ‘=’, ‘,’, ‘;’, ‘asm’ or ‘__attribute__’"))
		}
		p.skip()
		return all
	}
}

// lastWasValue reports whether a declaration has got as far as its value.
func (p *parser) lastWasValue(d *sym) bool {
	return p.prev.line > d.at.line || p.prev.col > d.at.col+d.at.n && d.t.kind != kFunc && d.t.kind != kArray || p.prev.col == d.at.col && d.global && d.data != nil && d.data.b != nil
}

// once1 works the lengths of an array out once, where it is declared.
func (p *parser) once1(t *typ, x *node) {
	for ; t.kind == kArray; t = t.of {
		if t.vla == nil || t.vla.op == nVar && t.vla.s.name == "" {
			continue
		}
		s := &sym{t: longT, used: true, read: true}
		v := p.node(nVar, longT, x.at)
		v.s = s
		set := p.node(nSet, longT, x.at)
		set.a, set.b = v, t.vla
		x.l = append(x.l, set)
		t.vla = v
	}
}

func (p *parser) function(s spec, t *typ, n token) {
	if t.old && len(t.params) > 0 { // as before 1989
		p.open1()
		for p.typeAt(p.tok) {
			q := p.specs()
			for {
				u, m := p.declarator(q.t, false)
				if u.kind == kArray {
					u = pointer(u.of)
				}
				for _, v := range t.params {
					if v.name == m.s {
						v.t = u
					}
				}
				if !p.is(",") {
					break
				}
				p.advance()
			}
			p.want(";", "expected ‘;’")
		}
		p.scopes = p.scopes[:len(p.scopes)-1]
	}
	old := p.scopes[0].names[n.s]
	if old != nil && old.fn != nil {
		if p.same(old.t, t) || old.t.old {
			p.sayf(n.at, "redefinition of ‘%s’", n.s)
		} else {
			p.sayf(n.at, "conflicting types for ‘%s’; have ‘%s’", n.s, t.full())
		}
		p.note(old.at, "previous definition of ‘%s’ with type ‘%s’", n.s, old.fn.s.t.full())
		p.scopes[0].names[n.s] = nil
		delete(p.scopes[0].names, n.s)
	}
	d := p.declare(s, t, n, true)
	d.at = n.at
	if d.static = d.static || s.static; s.inline && !s.outside {
		d.static = true
	}
	d.fixed = n.fixed
	if n.s == "main" && !p.same(t.of, intT) && !n.fixed {
		p.warn(n.at, "main", "return type of ‘main’ is not ‘int’")
	}
	f := &fn{s: d, params: t.params, labels: map[string]*node{}}
	d.fn, d.defined, d.t = f, true, t
	if p.all && t.old && false {
		p.warn(n.at, "strict-prototypes", "")
	}
	p.fn, p.within, p.gotos, p.told = f, n.s, nil, map[string]bool{}
	p.open1()
	for i, v := range t.params {
		if v.name == "" {
			if !s.typedef && p.extra {
				_ = i
			}
			continue
		}
		c := *v
		f.params[i] = &c
		p.top().names[v.name] = &c
	}
	f.body = p.block(false)
	p.scopes = p.scopes[:len(p.scopes)-1]
	for _, g := range p.gotos {
		if f.labels[g.s] == nil {
			p.sayf(g.at, "label ‘%s’ used but not defined", g.s)
		}
	}
	if p.extra {
		for _, v := range f.params {
			if !v.used && v.name != "" && !n.fixed {
				all := v.at
				if v.from.line == v.at.line && v.from.file == v.at.file {
					all = place{v.at.file, v.at.line, v.from.col, v.at.col + v.at.n - v.from.col}
				}
				p.warned(v.at, "unused-parameter", "unused parameter ‘"+v.name+"’", hint{marks: []place{all}})
			}
		}
	}
	if p.all && t.of.kind != kVoid && n.s != "main" && !n.fixed && goesOn(f.body) {
		p.late = append(p.late, func() {
			p.within = n.s
			p.warn(f.end, "return-type", "control reaches end of non-void function")
		})
	}
	p.unit.fns = append(p.unit.fns, f)
	p.fn, p.within = nil, ""
	p.err = false
}

// goesOn reports whether the end of a statement can be reached, as far as that is plain.
func goesOn(n *node) bool {
	if n == nil {
		return true
	}
	switch n.op {
	case sReturn, sGoto, sBreak, sContinue, sJump:
		return false
	case sBlock:
		on := true
		for _, s := range n.l {
			if s.op == sLabel || s.op == sCase {
				on = true
			}
			if on {
				on = goesOn(s)
			}
		}
		return on
	case sLabel, sCase:
		return goesOn(n.c)
	case sIf:
		return n.c == nil || goesOn(n.b) || goesOn(n.c)
	case sLoop:
		return n.a != nil && (n.a.op != nNum || n.a.i == 0) || breaks(n.c)
	case sSwitch:
		return !hasDefault(n.c) || breaks(n.c) || goesOn(n.c)
	case sExpr:
		if n.a != nil && n.a.op == nCall && n.a.a.op == nAddr && n.a.a.a.op == nVar {
			switch n.a.a.a.s.name {
			case "exit", "_exit", "abort", "_Exit", "pthread_exit", "err", "errx", "longjmp", "__builtin_unreachable", "__assert_fail":
				return false
			}
		}
	}
	return true
}

func breaks(n *node) bool {
	if n == nil || n.op == sLoop || n.op == sSwitch {
		return false
	}
	if n.op == sBreak {
		return true
	}
	for _, s := range n.l {
		if breaks(s) {
			return true
		}
	}
	return n.op >= sExpr && (n.op == sIf && breaks(n.b) || breaks(n.c))
}

func hasDefault(n *node) bool {
	if n == nil || n.op == sSwitch {
		return false
	}
	if n.op == sCase && n.word == "default" {
		return true
	}
	for _, s := range n.l {
		if hasDefault(s) {
			return true
		}
	}
	return n.op >= sExpr && (n.op == sIf && hasDefault(n.b) || hasDefault(n.c))
}

func (p *parser) block(inside bool) *node {
	n := p.node(sBlock, voidT, p.tok.at)
	if !p.is("{") {
		p.want("{", "expected ‘{’")
		return n
	}
	p.advance()
	p.open1()
	for !p.is("}") {
		if p.tok.kind == eof {
			p.fail("expected declaration or statement")
			break
		}
		if p.word("else") {
			p.say(p.tok.at, "error", "‘else’ without a previous ‘if’")
			p.advance()
			continue
		}
		if s := p.inBlock(); s != nil {
			n.l = append(n.l, s)
		}
		p.err = false
	}
	p.fn.end = p.tok.at
	if p.is("}") {
		if !inside && len(p.scopes) == 3 { // the end of a function: nothing is read beyond it before its warnings are told
			p.close1()
			p.advance()
			return n
		}
		p.advance()
	}
	p.close1()
	return n
}

func (p *parser) inBlock() *node {
	if p.word("__label__") {
		p.skip()
		return nil
	}
	if p.word("_Static_assert") {
		p.staticAssert()
		return nil
	}
	if p.tok.kind == name && !p.peek().is(":") && p.declares() {
		return p.declaration(false)
	}
	return p.statement()
}

func (p *parser) condition() *node {
	open := p.tok.at
	if !p.want("(", "expected ‘(’") {
		p.closing(")", place{})
		return p.bad(open)
	}
	n := p.truth(p.expression())
	p.closing(")", open)
	return n
}

func (p *parser) body() *node {
	p.open1()
	n := p.statement()
	p.close1()
	return n
}

func (p *parser) statement() *node {
	defer p.deeper()()
	at := p.tok.at
	if p.tok.kind == name && !reserved[p.tok.s] && p.peek().is(":") {
		n := p.node(sLabel, voidT, at)
		n.word = p.tok.s
		if old := p.fn.labels[n.word]; old != nil {
			p.sayf(at, "duplicate label ‘%s’", n.word)
			p.note(old.at, "previous definition of ‘%s’ with type ‘%s’", n.word, "void")
		}
		p.fn.labels[n.word] = n
		p.advance()
		p.advance()
		p.attributes()
		if p.is("}") {
			return n
		}
		n.c = p.inBlock()
		return n
	}
	if p.tok.kind == punct {
		switch p.tok.s {
		case "{":
			return p.block(true)
		case ";":
			p.advance()
			return p.node(sExpr, voidT, at)
		case ")", "]":
			p.fail("expected statement")
			p.advance()
			return nil
		}
	}
	w := ""
	if p.tok.kind == name {
		w = p.tok.s
	}
	switch w {
	case "if":
		p.advance()
		n := p.node(sIf, voidT, at)
		n.a = p.condition()
		if p.is(";") && p.extra {
			p.warn(p.tok.at, "empty-body", "suggest braces around empty body in an ‘if’ statement")
		}
		n.b = p.body()
		if p.word("else") {
			p.advance()
			n.c = p.body()
		}
		return n
	case "while":
		p.advance()
		n := p.node(sLoop, voidT, at)
		n.a = p.condition()
		p.loops++
		n.c = p.body()
		p.loops--
		return n
	case "do":
		p.advance()
		n := p.node(sLoop, voidT, at)
		n.post = true
		p.loops++
		n.c = p.body()
		p.loops--
		if !p.word("while") {
			p.fail("expected ‘while’")
			p.closing(";", place{})
			return n
		}
		p.advance()
		n.a = p.condition()
		p.closing(";", place{})
		return n
	case "for":
		return p.forLoop()
	case "switch":
		p.advance()
		n := p.node(sSwitch, voidT, at)
		open := p.tok.at
		p.want("(", "expected ‘(’")
		v := p.value(p.expression())
		p.closing(")", open)
		c := &choice{t: intT, seen: map[int64]place{}, n: n}
		if !v.isBad() {
			if !v.t.whole() {
				p.say(v.at, "error", "switch quantity not an integer")
				v = p.bad(at)
			} else {
				c.t = p.promoted(v.t)
				v = p.cast(v, c.t)
			}
		}
		n.a = v
		p.cases = append(p.cases, c)
		p.loops++
		n.c = p.body()
		p.loops--
		p.cases = p.cases[:len(p.cases)-1]
		return n
	case "case", "default":
		p.advance()
		n := p.node(sCase, voidT, at)
		n.word = w
		var c *choice
		if len(p.cases) > 0 {
			c = p.cases[len(p.cases)-1]
		}
		if w == "case" {
			lo := p.constant("case")
			hi := lo
			if p.is("...") {
				p.advance()
				hi = p.constant("case")
			}
			if c == nil {
				p.say(at, "error", "case label not within a switch statement")
			} else {
				lo, hi = c.t.norm(lo), c.t.norm(hi)
				if old, ok := c.seen[lo]; ok && !p.err {
					p.say(at, "error", "duplicate case value")
					p.note(old, "previously used here")
				}
				if hi-lo > 100_000 || hi > lo && hi-lo < 0 {
					p.lacks("wide case ranges")
					hi = lo + 100_000
				}
				for v := int64(0); v <= hi-lo; v++ {
					p.take(2 * 24)
					p.step(50)
					c.seen[lo+v] = at
				}
				n.i, n.f = lo, float64(hi)
				n.a = p.num(hi, longT, at)
				c.n.l = append(c.n.l, n)
			}
		} else if c == nil {
			p.say(at, "error", "‘default’ label not within a switch statement")
		} else {
			if c.def {
				p.say(at, "error", "multiple default labels in one switch")
			}
			c.def = true
			c.n.l = append(c.n.l, n)
		}
		if !p.want(":", "expected ‘:’") {
			return n
		}
		if p.is("}") {
			return n
		}
		n.c = p.inBlock()
		return n
	case "break", "continue":
		p.advance()
		if p.loops == 0 {
			p.say(at, "error", pick(w == "break", "break statement not within loop or switch", "continue statement not within a loop"))
		}
		p.closing(";", place{})
		return p.node(pick(w == "break", sBreak, sContinue), voidT, at)
	case "goto":
		p.advance()
		n := p.node(sGoto, voidT, at)
		switch {
		case p.is("*"):
			p.advance()
			n.a = p.value(p.expression())
		case p.tok.kind == name:
			n.word = p.tok.s
			p.gotos = append(p.gotos, token{s: p.tok.s, at: at})
			p.advance()
		default:
			p.fail("expected identifier or ‘*’")
		}
		p.closing(";", place{})
		return n
	case "return":
		return p.returns()
	case "asm", "__asm__", "__asm":
		return p.assembly()
	}
	n := p.node(sExpr, voidT, at)
	x := p.expression()
	n.a = x
	if !x.isBad() && x.t.kind != kVoid {
		n.a = p.value(x)
	}
	if p.all && !x.isBad() {
		p.idle(x)
	}
	if p.hard && x.op == nCall && x.a.op == nAddr && x.a.a.op == nVar && x.a.a.s.fixed && wantsUse[x.a.a.s.name] {
		p.warned(x.at, "unused-result", "ignoring return value of ‘"+x.a.a.s.name+"’ declared with attribute ‘warn_unused_result’", hint{marks: x.marks()})
	}
	p.closing(";", place{})
	return n
}

// idle warns of a statement that does nothing.
func (p *parser) idle(x *node) {
	switch x.op {
	case nVar, nNum, nBin, nMember, nDeref, nReal, nNot, nNeg, nText:
		p.warned(x.at, "unused-value", "statement with no effect", hint{marks: x.marks()})
	}
}

var wantsUse = map[string]bool{}

func init() {
	for _, s := range strings.Fields("system read write pread pwrite scanf fscanf sscanf fgets fread getcwd chdir pipe realpath readlink setuid setgid seteuid setegid setreuid setresuid truncate ftruncate nice dup symlink link lockf mkstemp asprintf fwrite getline realloc chown fchown lchown daemon chroot") {
		wantsUse[s] = true
	}
	for _, s := range []string{"fwrite", "getline", "realloc", "daemon"} {
		wantsUse[s] = false
	}
}

func (p *parser) returns() *node {
	at := p.tok.at
	p.advance()
	n := p.node(sReturn, voidT, at)
	t := p.fn.s.t.of
	if !p.is(";") {
		x := p.value(p.expression())
		switch {
		case x.isBad():
		case t.kind == kVoid:
			if x.t.kind != kVoid {
				p.warned(x.at, "", "‘return’ with a value, in function returning void", hint{marks: x.marks()})
				p.note(p.fn.s.at, "declared here")
			}
			n.a = x
		default:
			if x.op == nAddr && x.a.op == nVar && x.a.t.kind != kFunc && !x.a.s.global {
				p.warned(x.at, "return-local-addr", "function returns address of local variable", hint{marks: x.marks()})
			}
			n.a = p.converted(x, t, x.at, "return", nil, 0)
		}
	} else if t.kind != kVoid {
		p.warn(at, "", "‘return’ with no value, in function returning non-void")
		p.note(p.fn.s.at, "declared here")
	}
	p.closing(";", place{})
	return n
}

func (p *parser) forLoop() *node {
	at := p.tok.at
	p.advance()
	n := p.node(sLoop, voidT, at)
	out := p.node(sBlock, voidT, at)
	p.open1()
	defer p.close1()
	open := p.tok.at
	if !p.want("(", "expected ‘(’") {
		p.skip()
		return out
	}
	switch {
	case p.is(";"):
		p.advance()
	case p.declares():
		out.l = append(out.l, p.declaration(false))
	default:
		x := p.node(sExpr, voidT, at)
		x.a = p.expression()
		out.l = append(out.l, x)
		p.closing(";", place{})
	}
	if p.is(")") {
		p.fail("expected expression")
	}
	if !p.is(";") && !p.err {
		n.a = p.truth(p.expression())
	}
	p.closing(";", place{})
	if !p.is(")") {
		n.b = p.expression()
	}
	p.closing(")", open)
	p.loops++
	n.c = p.body()
	p.loops--
	out.l = append(out.l, n)
	return out
}
