package mssql

import "strings"

// refused looks for what makes the server refuse a text before any of it runs, and tells the client: a string that does
// not end, and something after the arguments of a procedure. Both come from a quote that nobody doubled, which happens to
// most who put one shell's text in another's, and half of a command is not what they meant to run.
func (x *conn) refused(l *lexer) bool {
	near, bad := x.stray(l.tokens)
	rest, open := l.unclosed, l.left
	if !bad && !open {
		return false
	}
	syntax := func(near string) problem {
		return problem{102, 1, 15, "Incorrect syntax near '" + clip(near, 128) + "'."}
	}
	quote := problem{105, 1, 15, "Unclosed quotation mark after the character string '" + clip(rest, 128) + "'."}
	all := []problem{quote, syntax(rest)}
	switch {
	case bad && open:
		all = []problem{syntax(near), quote}
	case bad:
		all = []problem{syntax(near)}
	}
	for _, e := range all {
		x.out = x.notice(x.out, 0xaa, e)
	}
	x.err = 102
	x.done(doneError, 0, 0)
	return true
}

// stray finds the first thing that follows the arguments of an EXEC and is not another statement.
func (x *conn) stray(t []token) (string, bool) {
	p := &parser{conn: x, t: t}
	for p.i < len(t) {
		first := p.i == 0
		w := p.next()
		if first && w.kind == word && !starts[strings.ToLower(w.text)] { // a procedure's name alone
			p.i--
		} else if !w.is("exec") && !w.is("execute") {
			continue
		}
		if a := p.peek(); a.is("(") || a.is("as") || a.is("on") || a.is("to") || a.is(",") || a.is("::") || a.is(":") { // text to run, another user, or a permission
			continue
		}
		if strings.HasPrefix(p.peek().text, "@") && p.at(1).is("=") {
			p.i += 2
		}
		if len(p.name()) == 0 {
			continue
		}
		if p.take(";") && p.peek().kind == num { // one of several of that name
			p.i++
		}
		for more := !p.ends(); more; more = p.take(",") {
			if strings.HasPrefix(p.peek().text, "@") && p.at(1).is("=") {
				p.i += 2
			}
			p.take("-")
			if v := p.next(); v.kind == punct {
				return v.text, true
			}
			if !p.take("output") {
				p.take("out")
			}
		}
		if !p.ends() {
			return p.peek().text, true
		}
	}
	return "", false
}

// ends reports whether a statement may be over here.
func (p *parser) ends() bool { return p.i >= len(p.t) || p.peek().is(";") || p.atStart() }
