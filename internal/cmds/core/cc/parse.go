package cc

// The parser turns a program into closures. They share what a call of a function has: its variables, by number.

type frame struct {
	*machine
	vars []*mem
	ret  val
}

type (
	expr func(*frame) val
	ref  func(*frame) *val // where a value is kept
	stmt func(*frame) flow
)

type flow byte

const (
	next flow = iota
	broken
	again
	done
)

type function struct {
	name   string
	ret    ctype
	params []int
	types  []ctype
	vars   int
	body   stmt
}

type variable struct {
	at     int
	t      ctype
	array  bool
	length int
	global bool
}

type parser struct {
	l      []token
	i      int
	funcs  map[string]*function
	scopes []map[string]variable
	vars   int // of the function that is being read
	global []*mem
	inits  []stmt
	depth  int
}

// refuse gives the whole program up.
func refuse() { panic(errUnknown) }

func (p *parser) peek() token { return p.l[p.i] }

func (p *parser) take() token {
	t := p.l[p.i]
	if t.kind != 0 {
		p.i++
	}
	return t
}

func (p *parser) at(s string) bool {
	t := p.l[p.i]
	return (t.kind == 'p' || t.kind == 'i') && t.text == s
}

func (p *parser) got(s string) bool {
	if p.at(s) {
		p.i++
		return true
	}
	return false
}

func (p *parser) want(s string) {
	if !p.got(s) {
		refuse()
	}
}

func (p *parser) name() string {
	t := p.take()
	if t.kind != 'i' {
		refuse()
	}
	return t.text
}

var typedefs = map[string]ctype{"size_t": tULong, "ssize_t": tLong, "off_t": tLong, "time_t": tLong, "pid_t": tInt, "uid_t": {size: 4, uns: true}, "gid_t": {size: 4, uns: true}, "mode_t": {size: 4, uns: true}, "useconds_t": {size: 4, uns: true}, "clock_t": tLong, "bool": {size: 1, uns: true}, "_Bool": {size: 1, uns: true},
	"int8_t": {size: 1}, "int16_t": {size: 2}, "int32_t": tInt, "int64_t": tLong, "uint8_t": {size: 1, uns: true}, "uint16_t": {size: 2, uns: true}, "uint32_t": {size: 4, uns: true}, "uint64_t": tULong, "uintptr_t": tULong, "intptr_t": tLong, "FILE": tLong}

// typ reads a type without its stars, if there is one.
func (p *parser) typ() (t ctype, ok bool) {
	t = tInt
	for ; ; ok = true {
		k := p.peek()
		if k.kind != 'i' {
			return t, ok
		}
		switch k.text {
		case "const", "volatile", "register", "extern", "inline", "restrict", "auto", "signed":
		case "static": // one that is kept between calls is told apart by whoever declares it
		case "unsigned":
			t.uns = true
		case "int":
		case "char":
			t.size = 1
		case "short":
			t.size = 2
		case "long":
			t.size = 8
		case "void":
			t.size = 0
		case "float":
			t.size, t.flt = 4, true
		case "double":
			t.size, t.flt = 8, true
		case "struct", "union", "enum", "typedef", "goto", "asm", "__asm__", "namespace", "using", "class", "template":
			refuse()
		default:
			d, known := typedefs[k.text]
			if _, v := p.find(k.text); !known || v || ok && t != tInt {
				return t, ok
			}
			t = d
		}
		p.i++
	}
}

func (p *parser) stars(t ctype) ctype {
	for {
		switch {
		case p.got("*"):
			if t.ptr++; t.ptr > 8 {
				refuse()
			}
		case p.got("const"), p.got("restrict"), p.got("volatile"):
		default:
			return t
		}
	}
}

func (p *parser) find(name string) (variable, bool) {
	for i := len(p.scopes) - 1; i >= 0; i-- {
		if v, ok := p.scopes[i][name]; ok {
			return v, true
		}
	}
	return variable{}, false
}

func (p *parser) declare(name string, v variable) variable {
	if v.global {
		v.at = len(p.global)
		p.global = append(p.global, &mem{v: make([]val, max(v.length, 1))})
	} else {
		v.at = p.vars
		p.vars++
	}
	if v.at > 4096 {
		refuse()
	}
	p.scopes[len(p.scopes)-1][name] = v
	return v
}

// program reads the whole of it.
func (p *parser) program() {
	p.scopes = []map[string]variable{{}}
	for p.peek().kind != 0 {
		t, ok := p.typ()
		if !ok {
			refuse()
		}
		if p.got(";") {
			continue
		}
		start := p.i
		u := p.stars(t)
		name := p.name()
		if !p.at("(") {
			p.i = start
			p.inits = append(p.inits, p.declaration(t, true))
			continue
		}
		p.function(name, u)
	}
}

func (p *parser) function(name string, ret ctype) {
	p.want("(")
	f := p.funcs[name]
	if f == nil {
		f = &function{name: name, ret: ret}
		p.funcs[name] = f
	}
	p.vars = 0
	p.scopes = append(p.scopes, map[string]variable{})
	var params []int
	var types []ctype
	for !p.got(")") {
		t, ok := p.typ()
		if !ok {
			refuse()
		}
		t = p.stars(t)
		n := ""
		if p.peek().kind == 'i' {
			n = p.name()
		}
		for p.got("[") {
			if !p.at("]") {
				p.ternary()
			}
			p.want("]")
			t.ptr++
		}
		if t != (ctype{}) {
			params, types = append(params, p.declare(n, variable{t: t}).at), append(types, t)
		}
		if !p.at(")") {
			p.want(",")
		}
	}
	if !p.got(";") {
		if f.body != nil || !p.at("{") {
			refuse()
		}
		f.params, f.types = params, types
		f.body = p.block()
		f.vars = p.vars
	}
	p.scopes = p.scopes[:len(p.scopes)-1]
}

// declaration reads what follows a type, up to its semicolon.
func (p *parser) declaration(base ctype, global bool) stmt {
	var all []stmt
	for {
		t := p.stars(base)
		name := p.name()
		v := variable{t: t, global: global}
		sized := false
		if p.got("[") {
			v.array = true
			if !p.at("]") {
				n := constant(p.ternary())
				if n < 1 || n > maxCells {
					refuse()
				}
				v.length, sized = int(n), true
			}
			p.want("]")
			if p.at("[") {
				refuse()
			}
		}
		if t.width() == 0 || t.size == 0 && t.ptr == 0 {
			refuse()
		}
		if !v.array {
			if v = p.declare(name, v); p.got("=") {
				e := p.assignment()
				all = append(all, func(f *frame) flow { f.at(v).v[0] = e(f).as(v.t); return next })
			} else {
				all = append(all, func(f *frame) flow { f.at(v).v[0] = val{t: v.t}; return next })
			}
		} else {
			var from []expr
			if p.got("=") {
				if k := p.peek(); k.kind == 's' && t == (ctype{size: 1, uns: t.uns}) {
					p.take()
					for _, c := range append([]byte(k.text), 0) {
						x := val{i: int64(int8(c)), t: t}
						from = append(from, func(*frame) val { return x })
					}
				} else {
					p.want("{")
					for !p.got("}") {
						if from = append(from, p.assignment()); !p.at("}") {
							p.want(",")
						}
					}
				}
			} else if !sized {
				refuse()
			}
			if !sized {
				v.length = len(from)
			}
			if len(from) > v.length+1 {
				refuse()
			}
			from = from[:min(len(from), v.length)]
			v = p.declare(name, v)
			all = append(all, func(f *frame) flow {
				m := f.room(v.length, v.t)
				if v.global {
					f.global[v.at] = m
				} else {
					f.vars[v.at] = m
				}
				for i, e := range from {
					m.v[i] = e(f).as(v.t)
				}
				return next
			})
		}
		if p.got(";") {
			return sequence(all)
		}
		p.want(",")
	}
}

// constant is the value of an expression that needs no variables.
func constant(e expr) (n int64) {
	defer func() {
		if recover() != nil {
			refuse()
		}
	}()
	return e(&frame{}).i
}

func sequence(l []stmt) stmt {
	if len(l) == 1 {
		return l[0]
	}
	return func(f *frame) flow {
		for _, s := range l {
			if w := s(f); w != next {
				return w
			}
		}
		return next
	}
}

func (p *parser) block() stmt {
	p.want("{")
	p.scopes = append(p.scopes, map[string]variable{})
	var l []stmt
	for !p.got("}") {
		l = append(l, p.statement())
	}
	p.scopes = p.scopes[:len(p.scopes)-1]
	return sequence(l)
}

func (p *parser) statement() stmt {
	if p.depth++; p.depth > 60 {
		refuse()
	}
	defer func() { p.depth-- }()
	switch {
	case p.at("{"):
		return p.block()
	case p.got(";"):
		return func(*frame) flow { return next }
	case p.got("return"):
		if p.got(";") {
			return func(f *frame) flow { f.ret = val{t: tInt}; return done }
		}
		e := p.expression()
		p.want(";")
		return func(f *frame) flow { f.ret = e(f); return done }
	case p.got("break"):
		p.want(";")
		return func(*frame) flow { return broken }
	case p.got("continue"):
		p.want(";")
		return func(*frame) flow { return again }
	case p.got("if"):
		p.want("(")
		c := p.expression()
		p.want(")")
		yes, no := p.statement(), stmt(nil)
		if p.got("else") {
			no = p.statement()
		}
		return func(f *frame) flow {
			if c(f).truth() {
				return yes(f)
			} else if no != nil {
				return no(f)
			}
			return next
		}
	case p.got("while"):
		p.want("(")
		c := p.expression()
		p.want(")")
		return loop(nil, c, nil, p.statement(), false)
	case p.got("do"):
		body := p.statement()
		p.want("while")
		p.want("(")
		c := p.expression()
		p.want(")")
		p.want(";")
		return loop(nil, c, nil, body, true)
	case p.got("for"):
		return p.forLoop()
	case p.got("switch"):
		return p.choice()
	}
	if t, ok := p.typ(); ok {
		if p.l[p.i-1].text == "static" || p.i > 1 && p.l[p.i-2].text == "static" {
			refuse()
		}
		return p.declaration(t, false)
	}
	e := p.expression()
	p.want(";")
	return func(f *frame) flow { e(f); return next }
}

func (p *parser) forLoop() stmt {
	p.want("(")
	p.scopes = append(p.scopes, map[string]variable{})
	defer func() { p.scopes = p.scopes[:len(p.scopes)-1] }()
	var first stmt
	if !p.got(";") {
		if t, ok := p.typ(); ok {
			first = p.declaration(t, false)
		} else {
			e := p.expression()
			p.want(";")
			first = func(f *frame) flow { e(f); return next }
		}
	}
	var c, step expr
	if !p.got(";") {
		c = p.expression()
		p.want(";")
	}
	if !p.got(")") {
		step = p.expression()
		p.want(")")
	}
	return loop(first, c, step, p.statement(), false)
}

func loop(first stmt, c, step expr, body stmt, late bool) stmt {
	return func(f *frame) flow {
		if first != nil {
			first(f)
		}
		for skip := late; ; skip = false {
			f.step()
			if !skip && c != nil && !c(f).truth() {
				return next
			}
			switch body(f) {
			case broken:
				return next
			case done:
				return done
			}
			if step != nil {
				step(f)
			}
		}
	}
}

func (p *parser) choice() stmt {
	p.want("(")
	on := p.expression()
	p.want(")")
	p.want("{")
	p.scopes = append(p.scopes, map[string]variable{})
	defer func() { p.scopes = p.scopes[:len(p.scopes)-1] }()
	at, other := map[int64]int{}, -1
	var l []stmt
	for !p.got("}") {
		switch {
		case p.got("case"):
			at[constant(p.ternary())] = len(l)
			p.want(":")
		case p.got("default"):
			other = len(l)
			p.want(":")
		default:
			l = append(l, p.statement())
		}
	}
	return func(f *frame) flow {
		i, ok := at[on(f).i]
		if !ok {
			i = other
		}
		if i < 0 {
			return next
		}
		for _, s := range l[i:] {
			switch w := s(f); w {
			case broken:
				return next
			case again, done:
				return w
			}
		}
		return next
	}
}
