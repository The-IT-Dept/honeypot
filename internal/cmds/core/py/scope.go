package py

import "slices"

// scope is what the names in a module, a class, a function or a comprehension mean.
type scope struct {
	kind     byte // m, c, f, or g for a comprehension
	node     *Node
	src      *source
	up       *scope
	bound    map[string]bool
	params   []string
	globals  map[string]bool
	outer    map[string]bool // declared nonlocal
	used     map[string]bool
	order    []string // of what is bound
	kids     map[*Node]*scope
	cells    map[string]bool
	free     []string
	yields   bool
	async    bool // it awaits
	class    string
	lazy     bool
	needsCls bool
}

func newScope(kind byte, n *Node, src *source, up *scope) *scope {
	src.cost(800)
	s := &scope{kind: kind, node: n, src: src, up: up, bound: map[string]bool{}, globals: map[string]bool{}, outer: map[string]bool{}, used: map[string]bool{}, kids: map[*Node]*scope{}, cells: map[string]bool{}}
	if up != nil {
		if s.class = up.class; kind == 'c' {
			s.class = n.s
		}
		up.kids[n] = s
	}
	return s
}

func (s *scope) bind(name string) {
	name = s.src.mangle(s.class, name)
	if !s.bound[name] {
		s.src.cost(100)
		s.bound[name] = true
		s.order = append(s.order, name)
	}
}

func (s *scope) use(name string) {
	if !s.used[name] {
		s.src.cost(60)
		s.used[name] = true
	}
}

// function is the nearest scope that a walrus binds in.
func (s *scope) function() *scope {
	for s.kind == 'g' {
		s = s.up
	}
	return s
}

// mangle hides a name that begins with two underscores in its class.
func mangle(class, name string) string {
	if class == "" || len(name) < 3 || name[0] != '_' || name[1] != '_' || name[len(name)-1] == '_' && name[len(name)-2] == '_' {
		return name
	}
	for i := range len(name) {
		if name[i] == '.' {
			return name
		}
	}
	for class != "" && class[0] == '_' {
		class = class[1:]
	}
	if class == "" {
		return name
	}
	return "_" + class + name
}

func (s *source) mangle(class, name string) string {
	n := mangle(class, name)
	if len(n) > len(name) {
		s.cost(len(n))
	}
	return n
}

func (s *scope) block(l []*Node) {
	for _, n := range l {
		s.visit(n)
	}
}

func (s *scope) params1(a *arguments, defaults bool) {
	for _, l := range [][]*Node{a.pos, a.kwonly} {
		for _, p := range l {
			if defaults {
				s.visit(p.a)
				s.visit(p.b)
			} else {
				s.bind(p.s)
				s.params = append(s.params, p.s)
			}
		}
	}
	for _, p := range []*Node{a.star, a.kw} {
		if p != nil {
			if defaults {
				s.visit(p.a)
			} else {
				s.bind(p.s)
				s.params = append(s.params, p.s)
			}
		}
	}
}

func (s *scope) visit(n *Node) {
	if n == nil {
		return
	}
	switch n.k {
	case kName:
		s.src.look(16)
		s.use(s.src.mangle(s.class, n.s))
		if n.s == "super" {
			s.needsCls = true
			s.used["__class__"] = true
		}
		return
	case kGlobal, kNonlocal:
		for _, name := range n.x.([]string) {
			m := s.src.mangle(s.class, name)
			word := "nonlocal"
			if n.k == kGlobal {
				word = "global"
			}
			s.src.cost(60)
			s.src.look(len(s.params))
			switch {
			case slices.Contains(s.params, name):
				s.fail(n, "name '%s' is parameter and %s", name, word)
			case s.bound[m]:
				s.fail(n, "name '%s' is assigned to before %s declaration", name, word)
			case s.used[m]:
				s.fail(n, "name '%s' is used prior to %s declaration", name, word)
			case n.k == kNonlocal && s.kind == 'm':
				s.fail(n, "nonlocal declaration not allowed at module level")
			}
			if n.k == kGlobal {
				s.globals[m] = true
			} else {
				s.outer[m] = true
			}
		}
		return
	case kFunctionDef:
		s.bind(n.s)
		s.block(n.m)
		in := s
		if n.o != nil {
			in = s.generic(n)
		}
		a := n.x.(*arguments)
		in.params1(a, true)
		in.visit(n.a)
		f := newScope('f', n, s.src, in)
		f.params1(a, false)
		if n.lazy != nil {
			f.lazy = true
			return
		}
		f.async = n.n == 1
		f.block(n.l)
		return
	case kLambda:
		a := n.x.(*arguments)
		s.params1(a, true)
		f := newScope('f', n, s.src, s)
		f.params1(a, false)
		f.visit(n.a)
		return
	case kClassDef:
		s.bind(n.s)
		s.block(n.m)
		in := s
		if n.o != nil {
			in = s.generic(n)
		}
		p := n.x.(*classParts)
		in.block(p.bases)
		in.block(p.keywords)
		c := newScope('c', n, s.src, in)
		for _, x := range n.o { // __type_params__ holds them
			c.used[x.s] = true
		}
		c.block(n.l)
		return
	case kTypeAlias:
		s.bind(n.a.s)
		in := s.generic(n)
		f := newScope('f', n.b, s.src, in)
		f.visit(n.b)
		return
	case kListComp, kSetComp, kDictComp, kGeneratorExp:
		s.visit(n.o[0].b)
		g := newScope('g', n, s.src, s)
		for i, c := range n.o {
			if c.n == 1 {
				g.async = true
			}
			if i > 0 {
				g.visit(c.b)
			}
			g.target(c.a)
			g.block(c.l)
		}
		g.visit(n.a)
		g.visit(n.b)
		if g.async && n.k != kGeneratorExp || g.async && s.kind == 'g' {
			s.function().async = s.function().async || s.kind == 'f'
		}
		return
	case kNamedExpr:
		f := s.function()
		if f.kind == 'c' && s.kind == 'g' {
			s.fail(n, "assignment expression within a comprehension cannot be used in a class body")
		}
		m := s.src.mangle(s.class, n.a.s)
		if s.kind == 'g' {
			if s.bound[m] {
				s.fail(n, "assignment expression cannot rebind comprehension iteration variable '%s'", n.a.s)
			}
			if !f.globals[m] {
				f.bind(n.a.s)
			}
			s.outer[m] = true
		} else {
			f.bind(n.a.s)
		}
		s.used[m] = true
		s.visit(n.b)
		return
	case kYield, kYieldFrom:
		if s.kind == 'g' {
			s.fail(n, "'yield' inside %s", map[kind]string{kListComp: "list comprehension", kSetComp: "set comprehension", kDictComp: "dict comprehension", kGeneratorExp: "generator expression"}[s.node.k])
		}
		if s.kind != 'f' {
			s.fail(n, "'yield' outside function")
		}
		s.yields = true
	case kAwait:
		s.async = true
	case kAssign:
		s.visit(n.a)
		for _, x := range n.l {
			s.target(x)
		}
		return
	case kAugAssign:
		s.visit(n.a)
		s.target(n.a)
		s.visit(n.b)
		return
	case kAnnAssign:
		if n.n == 1 {
			s.bind(n.a.s)
		} else {
			s.visit(n.a)
		}
		if s.kind != 'f' || n.n == 0 {
			s.visit(n.b)
		}
		s.visit(n.c)
		return
	case kFor:
		s.target(n.a)
		s.visit(n.b)
		s.block(n.l)
		s.block(n.m)
		return
	case kDelete:
		for _, x := range n.l {
			s.target(x)
		}
		return
	case kWithItem:
		s.visit(n.a)
		s.target(n.b)
		return
	case kHandler:
		s.visit(n.a)
		if n.s != "" {
			s.bind(n.s)
		}
		s.block(n.l)
		return
	case kImport, kImportFrom:
		for _, a := range n.o {
			name, _ := a.v.(string)
			if name == "" {
				if name = a.s; n.k == kImport {
					name = first(a.s)
				}
			}
			if name == "*" {
				if s.kind != 'm' {
					s.fail(n, "import * only allowed at module level")
				}
				continue
			}
			s.bind(name)
		}
		return
	case kMatchStar, kMatchAs, kMatchMapping:
		if n.s != "" {
			s.bind(n.s)
		}
	}
	s.visit(n.a)
	s.visit(n.b)
	s.visit(n.c)
	s.block(n.l)
	s.block(n.m)
	s.block(n.o)
	if x, ok := n.x.([]*Node); ok {
		s.block(x)
	}
}

// generic is the scope of the type parameters of a def, a class or a type.
func (s *scope) generic(n *Node) *scope {
	g := newScope('f', &Node{k: kNone, s: n.s, at: n.at}, s.src, s)
	delete(s.kids, g.node)
	n.c = g.node
	s.kids[n.c] = g
	if s.kind == 'c' {
		g.class = s.class
	}
	for _, p := range n.o {
		g.bind(p.s)
		g.visit(p.a)
	}
	g.bind(".value")
	return g
}

func (s *scope) target(n *Node) {
	if n == nil {
		return
	}
	switch n.k {
	case kName:
		s.bind(n.s)
	case kTuple, kList:
		for _, x := range n.l {
			s.target(x)
		}
	case kStarred:
		s.target(n.a)
	default:
		s.visit(n)
	}
}

func (s *scope) fail(n *Node, format string, a ...any) {
	panic(&syntaxError{kind: "SyntaxError", msg: sprintf(format, a...), line: int(n.at.line), c0: int(n.at.c0), eline: int(n.at.eline), c1: int(n.at.c1), noText: true})
}

// resolve finds out which names live in cells, for a scope whose outer ones are done, and those inside it.
func (s *scope) resolve() {
	for name := range s.outer {
		if s.kind == 'g' { // from a walrus
			continue
		}
		if s.owner(name) == nil {
			s.fail(s.declared(name), "no binding for nonlocal '%s' found", name)
		}
	}
	for _, name := range s.src.sorted(s.used) {
		if s.used[name] && (!s.bound[name] || s.outer[name]) && !s.globals[name] {
			s.reach(name)
		}
	}
	for _, name := range s.src.sorted(s.outer) {
		s.reach(name)
	}
	for _, k := range s.sortedKids() {
		k.resolve()
	}
}

func (s *scope) declared(name string) *Node {
	var found *Node
	var look func(l []*Node)
	look = func(l []*Node) {
		for _, n := range l {
			if n == nil || found != nil {
				continue
			}
			s.src.look(64)
			if n.k == kNonlocal && slices.Contains(n.x.([]string), name) {
				found = n
				return
			}
			if n.k != kFunctionDef && n.k != kClassDef {
				look(n.l)
				look(n.m)
				look(n.o)
				if x, ok := n.x.([]*Node); ok {
					look(x)
				}
			}
		}
	}
	look(s.node.l)
	if found == nil {
		return s.node
	}
	return found
}

func (s *scope) sortedKids() []*scope {
	s.src.cost(8 * len(s.kids))
	l := make([]*scope, 0, len(s.kids))
	for _, k := range s.kids {
		l = append(l, k)
	}
	slices.SortFunc(l, func(a, b *scope) int {
		if d := int(a.node.at.line - b.node.at.line); d != 0 {
			return d
		}
		return int(a.node.at.c0 - b.node.at.c0)
	})
	return l
}

func (s *source) sorted(m map[string]bool) []string {
	s.cost(16 * len(m))
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// owner is the function around s that has a name, or nil.
func (s *scope) owner(name string) *scope {
	for u := s.up; u != nil; u = u.up {
		if u.kind == 'c' && name == "__class__" {
			return u
		}
		if (u.kind == 'f' || u.kind == 'g') && u.bound[name] && !u.globals[name] && !u.outer[name] {
			return u
		}
		if u.kind != 'c' && u.globals[name] {
			return nil
		}
	}
	return nil
}

// reach takes a name of an outer function into s, through the scopes between.
func (s *scope) reach(name string) {
	o := s.owner(name)
	if o == nil {
		return
	}
	o.cells[name] = true
	for u := s; u != o; u = u.up {
		s.src.cost(60)
		s.src.look(len(u.free))
		if !slices.Contains(u.free, name) {
			u.free = append(u.free, name)
		}
	}
}

func first(s string) string {
	for i := range len(s) {
		if s[i] == '.' {
			return s[:i]
		}
	}
	return s
}
