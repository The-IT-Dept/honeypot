package shell

import (
	"fmt"
	"strings"
)

// syntaxError reports source text that does not parse, in bash's words or dash's. Its status is 2.
func (r *runner) syntaxError(p *parser, e *parseError) {
	if e.kind == failDeep {
		r.crash()
		return
	}
	r.status = 2
	if r.dash {
		r.dashError(p, e)
		if r.flow == flowNone {
			if r.flow = flowExit; r.mode == modePrompt && r.top == 0 {
				r.flow = flowDiscard
			}
		}
		return
	}
	defer func() {
		if r.flow == flowNone && r.in == "" && len(r.calls) == 0 && r.mode != modePrompt {
			r.flow = flowExit
		}
	}()
	if e.value {
		r.status = 1
	}
	in := r.where(e.line)
	show := true
	if e.kind == failHalf {
		if e.kind = failEOF; r.in == "" && r.mode == modeString && len(r.calls) == 0 {
			e.kind = failCond
		}
	}
	switch e.kind {
	case failEOF:
		if e.tok != "" { // [[ has a word of its own for it
			r.printErr(in + e.tok + "\n")
		}
		r.printErr(r.where(p.line) + "syntax error: unexpected end of file\n")
		return
	case failQuote:
		r.printErr(in + "unexpected EOF while looking for matching `" + e.tok + "'\n")
		return
	case failLoop:
		r.printErr(in + "syntax error: " + e.tok + "\n" + in + "syntax error: `" + e.near + "'\n")
		return
	case failCond:
		if e.tok != "" {
			r.printErr(in + e.tok + "\n")
		}
		r.printErr(in + "syntax error near `" + e.near + "'\n")
	default:
		r.printErr(in + "syntax error near unexpected token `" + e.tok + "'\n")
		show = !r.opts.interactive
	}
	if show && !r.opts.interactive {
		r.printErr(in + "`" + p.lineAt(e.line) + "'\n")
	}
}

// where is how bash begins a syntax error.
func (r *runner) where(line int) string {
	in := r.in
	if in == "" && r.mode == modeString && len(r.calls) == 0 {
		in = "-c"
	}
	switch {
	case r.opts.interactive:
		return r.prefix()
	case in == "":
		return fmt.Sprintf("%s: line %d: ", r.source(), line)
	}
	return fmt.Sprintf("%s: %s: line %d: ", r.source(), in, line)
}

func (r *runner) dashError(p *parser, e *parseError) {
	line := e.line
	said := ""
	expecting := func() string {
		switch e.want {
		case "":
			return ""
		case "word":
			return " (expecting word)"
		}
		return ` (expecting "` + e.want + `")`
	}
	switch e.kind {
	case failEOF:
		line = p.line
		said = "end of file unexpected" + expecting()
	case failQuote:
		line = p.line + strings.Count(p.src[p.pos:], "\n")
		switch e.tok {
		case "`":
			said = "EOF in backquote substitution"
		case "}":
			said = "Missing '}'"
		case "))":
			said = "Missing '))'"
		case ")":
			said = `end of file unexpected (expecting ")")`
		default:
			said = "Unterminated quoted string"
		}
	case failWords:
		said = e.tok
	default:
		said = `"` + e.tok + `" unexpected`
		switch {
		case e.tok == "newline":
			said = "newline unexpected"
			line++
		case strings.IndexByte("<>", e.tok[0]) >= 0:
			said = "redirection unexpected"
		case strings.IndexByte("();&|", e.tok[0]) < 0 && !isKeyword(e.tok):
			said = "word unexpected"
		}
		if e.want != e.tok {
			said += expecting()
		}
	}
	old := r.line
	r.line = line
	r.errorf("Syntax error: %s", said)
	r.line = old
}

// lineAt is a line of the input as it was typed.
func (p *parser) lineAt(n int) string {
	l := p.orig
	if l == nil {
		l = strings.Split(p.src, "\n")
	}
	return l[max(0, min(n-p.first, len(l)-1))]
}

// nearby is what bash takes for the token in error when it only knows how far it has read.
func (p *parser) nearby() string {
	from := strings.LastIndexByte(p.src[:max(0, p.pos-1)], '\n') + 1
	t := p.src[from:]
	if i := strings.IndexByte(t, '\n'); i >= 0 {
		t = t[:i]
	}
	i := p.pos - from
	if i >= len(t) {
		i = len(t) - 1
	}
	blank := func(c byte) bool { return c == ' ' || c == '\t' }
	for i > 0 && blank(t[i]) {
		i--
	}
	if i < 0 {
		return ""
	}
	end := i + 1
	for i > 0 && strings.IndexByte(" \t;|&", t[i]) < 0 {
		i--
	}
	for i < end && blank(t[i]) {
		i++
	}
	return t[i:end]
}

// unfinished reports whether a command read so far needs another line. until is the word that ends the here-document
// it is in, if it is in one.
func (r *runner) unfinished(src string) (more bool, until string) {
	if t := strings.TrimSuffix(src, "\n"); trailingBackslash(t) {
		return true, ""
	}
	p := r.parser(src, 1)
	p.warn = nil
	for {
		_, done, err := p.next()
		switch {
		case p.open != "":
			return true, p.open
		case err != nil:
			return err.kind == failEOF || err.kind == failHalf || err.kind == failQuote, ""
		case done:
			return false, ""
		}
	}
}

// gatherer collects lines until they make a whole command, without parsing the lot again for every line of a long
// here-document or string.
type gatherer struct {
	r     *runner
	buf   strings.Builder
	until string // a here-document's end, "" when not in one
	work  int    // bytes parsed so far
}

// maxGather bounds the parsing one command may cost while it is typed.
const maxGather = 64 << 20

// add takes a line with its line feed, and reports whether the command is complete.
func (g *gatherer) add(line string) bool {
	g.buf.WriteString(line)
	if g.until != "" && strings.TrimLeft(strings.TrimRight(line, "\r\n"), "\t") != g.until {
		return g.buf.Len() > maxSource
	}
	g.work += g.buf.Len()
	if g.work > maxGather || g.buf.Len() > maxSource {
		return true
	}
	more, until := g.r.unfinished(g.buf.String())
	g.until = until
	return !more
}

func (g *gatherer) take() string {
	s := g.buf.String()
	*g = gatherer{r: g.r}
	return s
}
