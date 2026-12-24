package shell

import (
	"strconv"
	"strings"
)

// printing lays commands out as bash does: over several lines for "type f", on one for jobs and $(…).
type printing struct {
	b      strings.Builder
	indent int
	step   int  // what a level adds to indent
	fn     bool // inside a function's body, where ; ends a line
	docs   []*redir
	wasDoc bool
	keep   bool // inside $(…), where the line feeds between commands stay
}

func (p *printing) put(s string) { p.b.WriteString(s) }

func (p *printing) line(s string) {
	p.put("\n")
	p.margin()
	p.put(s)
}

func (p *printing) margin() { p.put(strings.Repeat(" ", p.indent)) }

func (p *printing) semicolon() {
	if s := p.b.String(); !strings.HasSuffix(s, "&") && !strings.HasSuffix(s, "\n") {
		p.put(";")
	}
}

// showList is commands on one line, as in $(…).
func showList(l []*stmt) string {
	if len(l) == 1 && l[0].cmd != nil {
		if c, ok := l[0].cmd.(*simple); ok && len(c.words)+len(c.assigns) == 0 && len(l[0].redirs) == 1 && l[0].redirs[0].op == "<" {
			return "< " + l[0].redirs[0].word.src
		}
	}
	p := printing{step: 4}
	p.list(l)
	p.heredocs("")
	return p.b.String()
}

// showSub is what $(…) or <(…) has between its brackets.
func showSub(l []*stmt) string {
	p := printing{step: 4, keep: true}
	if len(l) != 1 || !strings.HasPrefix(showList(l), "< ") {
		p.list(l)
		p.heredocs("")
	} else {
		p.put(showList(l))
	}
	s := p.b.String()
	if strings.HasPrefix(s, "(") {
		s = " " + s
	}
	return s
}

func showStmt(s *stmt) string {
	c := *s
	c.bg = false
	return showList([]*stmt{&c})
}

// showFunc is a function the way "declare -f" prints it.
func showFunc(name string, body *stmt) string {
	p := printing{indent: 4, step: 4, fn: true}
	if isKeyword(name) {
		p.put("function ")
	}
	p.put(name + " () \n{ \n")
	p.function(body)
	p.put("\n")
	return p.b.String()
}

// exportFunc is a function as it goes into the environment, where nothing is indented by more than one space.
func exportFunc(body *stmt) string {
	p := printing{indent: 1, fn: true}
	p.put("() { ")
	p.function(body)
	return p.b.String()
}

func (p *printing) function(body *stmt) {
	g, isGroup := body.cmd.(*braced)
	if isGroup {
		p.margin()
		p.list(g.list)
	} else {
		p.margin()
		p.stmt(body)
	}
	p.heredocs("")
	p.indent = 0
	if isGroup && len(body.redirs) > 0 {
		p.line("}")
		p.redirs(body.redirs)
	} else {
		p.line("}")
	}
}

func isKeyword(s string) bool {
	for _, k := range keywords {
		if k == s {
			return true
		}
	}
	return false
}

func (p *printing) list(l []*stmt) {
	for i, s := range l {
		p.stmt(s)
		last := i == len(l)-1
		switch {
		case s.bg:
			p.put(" &")
			p.heredocs("")
			if !last {
				p.put(" ")
			}
		case last:
		case len(p.docs) > 0:
			end := ";"
			if p.fn || p.keep {
				end = ""
			}
			p.heredocs(end)
			p.wasDoc = false
			p.between(s.nl)
		default:
			if !p.wasDoc && (!p.keep || !s.nl) {
				p.put(";")
			}
			p.wasDoc = false
			p.between(s.nl)
		}
	}
}

// between separates two commands of a list, which a line feed did in the source if nl is set.
func (p *printing) between(nl bool) {
	switch {
	case p.fn:
		p.put("\n")
		p.margin()
	case p.keep && nl:
		p.put("\n")
	default:
		p.put(" ")
	}
}

func (p *printing) heredocs(end string) {
	if len(p.docs) == 0 {
		return
	}
	for _, r := range p.docs {
		p.put("\n" + r.doc.body + r.doc.end)
	}
	p.docs = nil
	p.put("\n" + end)
	p.wasDoc = true
}

func (p *printing) block(l []*stmt) {
	p.indent += p.step
	p.margin()
	p.list(l)
	p.heredocs("")
	p.indent -= p.step
}

func words(l []*word) string {
	s := make([]string, len(l))
	for i, w := range l {
		s[i] = w.src
	}
	return strings.Join(s, " ")
}

func (p *printing) stmt(s *stmt) {
	switch c := s.cmd.(type) {
	case *simple:
		var l []string
		for _, a := range c.assigns {
			l = append(l, a.src)
		}
		if len(c.words) > 0 {
			l = append(l, words(c.words))
		}
		p.put(strings.Join(l, " "))
		p.redirs2(s.redirs, len(l) > 0)
		return
	case *both:
		p.stmt(c.x)
		p.put(map[bool]string{true: " || ", false: " && "}[c.or])
		p.stmt(c.y)
	case *pipeline:
		if c.timed {
			p.put("time ")
			if c.posix {
				p.put("-p ")
			}
		}
		if c.negated {
			p.put("! ")
		}
		for i, x := range c.stages {
			if i > 0 {
				p.put(" | ")
			}
			p.stmt(x)
		}
	case *braced:
		p.put("{ ")
		if p.fn {
			p.put("\n")
			p.block(c.list)
			p.line("}")
		} else {
			p.list(c.list)
			p.semicolon()
			p.put(" }")
		}
	case *subshell:
		p.put("( ")
		p.list(c.list)
		p.heredocs("")
		p.put(" )")
	case *ifCmd:
		p.put("if ")
		p.list(c.cond)
		p.semicolon()
		p.put(" then\n")
		p.block(c.then)
		if c.alt != nil {
			p.semicolon()
			p.line("else\n")
			p.block(c.alt)
		}
		p.semicolon()
		p.line("fi")
	case *whileCmd:
		p.put(map[bool]string{true: "until ", false: "while "}[c.until])
		p.list(c.cond)
		p.semicolon()
		p.put(" do\n")
		p.block(c.body)
		p.semicolon()
		p.line("done")
	case *forCmd:
		p.put(map[bool]string{true: "select ", false: "for "}[c.choose] + c.name + " in ")
		if c.in {
			p.put(words(c.words))
		} else {
			p.put(`"$@"`)
		}
		p.put(";")
		p.line("do\n")
		p.block(c.body)
		p.semicolon()
		p.line("done")
	case *cforCmd:
		p.put("for ((" + c.init.src + "; " + c.cond.src + "; " + c.post.src + "))")
		p.line("do\n")
		p.block(c.body)
		p.semicolon()
		p.line("done")
	case *caseCmd:
		p.put("case " + c.word.src + " in ")
		p.indent += p.step
		for _, it := range c.items {
			var pats []string
			for _, w := range it.pats {
				pats = append(pats, w.src)
			}
			p.line(strings.Join(pats, " | ") + ")\n")
			p.block(it.body)
			p.line(it.op)
		}
		p.indent -= p.step
		p.line("esac")
	case *funcDef:
		p.put("function " + c.name + " () \n")
		p.margin()
		p.put("{ \n")
		fn := p.fn
		p.fn = true
		if g, ok := c.body.cmd.(*braced); ok {
			p.block(g.list)
		} else {
			p.block([]*stmt{c.body})
		}
		p.fn = fn
		p.line("}")
		if _, ok := c.body.cmd.(*braced); ok {
			p.redirs(c.body.redirs)
		}
		return
	case *arithCmd:
		p.put("((" + c.expr.src + "))")
	case *condCmd:
		p.put("[[ " + c.x.show() + " ]]")
	case *coproc:
		p.put("coproc ")
		if _, ok := c.body.cmd.(*simple); !ok {
			p.put(c.name + " ")
		}
		p.stmt(c.body)
	}
	p.redirs(s.redirs)
}

func (c *cond) show() string {
	switch c.op {
	case "":
		return c.a.src
	case "(":
		return "( " + c.x.show() + " )"
	case "!":
		return "! " + c.x.show()
	case "&&", "||":
		return c.x.show() + " " + c.op + " " + c.y.show()
	}
	if c.b == nil {
		return c.op + " " + c.a.src
	}
	return c.a.src + " " + c.op + " " + c.b.src
}

func (p *printing) redirs(l []*redir) { p.redirs2(l, true) }

func (p *printing) redirs2(l []*redir, space bool) {
	for i, r := range l {
		if i > 0 || space {
			p.put(" ")
		}
		p.put(r.show())
		if r.doc != nil {
			p.docs = append(p.docs, r)
		}
	}
}

func (r *redir) show() string {
	def, op, target := 1, r.op, " "+r.word.src
	if strings.HasPrefix(op, "<") && op != "<>" {
		def = 0
	}
	fd := ""
	switch {
	case r.fdVar != "":
		fd = "{" + r.fdVar + "}"
	case r.fd >= 0 && r.fd != def:
		fd = strconv.Itoa(r.fd)
	}
	switch op {
	case ">&", "<&":
		if fd == "" {
			if t := r.word.src; strings.Trim(t, "0123456789") == "" || t == "-" {
				fd = strconv.Itoa(def)
			} else if r.fd < 0 && op == ">&" && !strings.HasPrefix(t, "$") {
				return "&> " + t
			}
		}
		if r.word.src == "-" {
			op = ">&"
		}
		target = r.word.src
	case "<<", "<<-":
		target = r.word.src
	}
	return fd + op + target
}

// showElems is the inside of a=(…).
func showElems(l []elem) string {
	s := make([]string, len(l))
	for i, e := range l {
		if e.index != nil {
			s[i] = "[" + e.index.src + "]" + map[bool]string{true: "+=", false: "="}[e.add]
		}
		s[i] += e.value.src
	}
	return strings.Join(s, " ")
}
