package shell

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The parser says what is wrong in its own words; an attacker must see bash's or dash's. The position it gives is
// either the token that does not fit, or the keyword before it.

var (
	reFollow   = regexp.MustCompile("^`([^`]+)`.* must be followed by (?:`([^`]+)`)?")
	reUnclosed = regexp.MustCompile("^reached (.*?) without (?:closing quote (.*)|matching `(.+)` with `(.+)`)$")
	reMustEnd  = regexp.MustCompile("^`(.+)` statement must end with `(.+)`$")
)

// syntaxError reports a script that does not parse. Its status is 2.
func (r *runner) syntaxError(src string, err error) {
	r.status = 2
	defer func() {
		if r.flow != flowNone || r.mode == modePrompt {
			return
		}
		if r.dash {
			r.flow = flowExit
		} else if r.in == "" {
			r.flow = flowDiscard
		}
	}()
	pos, text, eof := syntax.Pos{}, err.Error(), false
	var pe syntax.ParseError
	var le syntax.LangError
	switch {
	case errors.As(err, &pe):
		pos, text, eof = pe.Pos, pe.Text, pe.Incomplete
	case errors.As(err, &le):
		pos = le.Pos
	}
	if r.dash {
		bad := ""
		switch {
		case strings.Contains(le.Feature, "fors"), strings.HasPrefix(text, "`for` must be followed"):
			bad = "Bad for loop variable"
		case strings.Contains(text, "invalid func name"):
			bad = "Bad function name"
		}
		if bad != "" {
			r.printErr(fmt.Sprintf("%s: %d: Syntax error: %s\n", r.name, r.base+int(pos.Line()), bad))
			return
		}
	}
	line := r.base + max(int(pos.Line()), 1)
	at := int(min(pos.Offset(), uint(len(src))))
	if x, op, ok := arithIn(src, at); ok && !r.dash && !eof {
		r.line = line
		r.errorf(`%s: syntax error: operand expected (error token is "%s")`, x, op)
		r.status = 1
		return
	}
	if !r.dash && r.testError(src, text, at, line) {
		return
	}
	if strings.Contains(text, "invalid var name") {
		r.line = line
		verb := strings.Fields(lineOf(src, at) + " export")[0]
		r.errorf("%s: `%s': not a valid identifier", verb, token(src[at:]))
		r.status = 1
		return
	}
	want := ""
	if m := reUnclosed.FindStringSubmatch(text); m != nil {
		quote := strings.Trim(m[2], "`")
		if m[2] == "```" || m[2] == "\"`\"" {
			quote = "`"
		}
		if quote != "" || m[1] == "EOF" && m[3] != "(" && m[3] != "{" || m[1] == "EOF" && r.dash {
			r.unclosed(line, quote, m[3], m[4])
			return
		}
		want = m[4]
		if m[1] == "EOF" {
			eof = true
		}
	}
	if strings.Contains(le.Feature, "extended glob") {
		at++
	}
	if m := reFollow.FindStringSubmatch(text); m != nil {
		at += len(m[1])
		want = m[2]
	}
	if m := reMustEnd.FindStringSubmatch(text); m != nil {
		want, eof = m[2], true
	}
	tok := token(src[min(at, len(src)):])
	if tok == "" || eof {
		if last := strings.TrimRight(src, " \t\r"); tok == "" && last != "" && (strings.IndexByte("<>", last[len(last)-1]) >= 0 ||
			strings.HasSuffix(last, "function") || strings.HasSuffix(last, "for") || strings.HasSuffix(last, "select")) {
			tok = "newline"
		} else {
			r.unexpectedEOF(src, want)
			return
		}
	}
	line = r.base + 1 + strings.Count(src[:min(at, len(src))], "\n")
	r.unexpected(line, tok, want, lineOf(src, at))
}

// where is how bash starts a syntax error.
func (r *runner) where(line int) string {
	name := r.name
	switch {
	case r.in == "eval":
		name += ": eval"
	case r.in != "" && r.mode == modePrompt:
		name += ": " + r.in
	case r.in != "":
		name = r.in
	case r.mode == modePrompt:
		return name + ": "
	case r.mode == modeString:
		name += ": -c"
	}
	return fmt.Sprintf("%s: line %d: ", name, line)
}

func (r *runner) unexpected(line int, tok, want, text string) {
	if r.dash {
		what := `"` + tok + `" unexpected`
		switch {
		case tok == "newline":
			what = "newline unexpected"
		case tok[0] == '<' || tok[0] == '>':
			what = "redirection unexpected"
		case strings.IndexByte("();&|", tok[0]) < 0 && !isKeyword(tok):
			what = "word unexpected"
		}
		if want != "" && want != tok {
			what += ` (expecting "` + want + `")`
		}
		r.printErr(fmt.Sprintf("%s: %d: Syntax error: %s\n", r.name, line, what))
		return
	}
	r.printErr(fmt.Sprintf("%ssyntax error near unexpected token `%s'\n", r.where(line), decodeRaw(tok)))
	if r.mode != modePrompt || r.in != "" {
		r.printErr(fmt.Sprintf("%s`%s'\n", r.where(line), decodeRaw(text)))
	}
}

// testError words the errors bash has for [[ ]] alone.
func (r *runner) testError(src, text string, at, line int) bool {
	said := ""
	tok := ""
	switch {
	case strings.HasPrefix(text, "not a valid test operator"):
		tok = token(src[at:])
		said = fmt.Sprintf("unexpected token `%s', conditional binary operator expected", tok)
	case strings.Contains(text, "matching `[[` with"):
		if !strings.Contains(src[at:], "]]") {
			return false
		}
		tok = "]]"
		said = "unexpected argument `]]' to conditional unary operator"
		in, _, _ := strings.Cut(src[at:], "]]")
		if f := strings.Fields(in); len(f) > 2 {
			said = "unexpected argument `]]' to conditional binary operator"
		}
	default:
		return false
	}
	r.printErr(r.where(line) + said + "\n")
	r.printErr(fmt.Sprintf("%ssyntax error near `%s'\n", r.where(line), tok))
	if r.mode != modePrompt || r.in != "" {
		r.printErr(fmt.Sprintf("%s`%s'\n", r.where(line), decodeRaw(lineOf(src, at))))
	}
	return true
}

// arithIn finds the arithmetic an error is in, and its last token. That is a run-time error in bash.
func arithIn(src string, at int) (expr, tok string, ok bool) {
	from := strings.LastIndex(src[:min(at+1, len(src))], "((")
	if from < 0 || strings.Contains(src[from:max(from, min(at, len(src)))], "))") {
		return "", "", false
	}
	expr, _, ok = strings.Cut(src[from+2:], "))")
	expr = strings.TrimSpace(expr)
	if !ok || expr == "" || strings.Contains(expr, "\n") {
		return "", "", false
	}
	i := strings.LastIndexAny(expr, "+-*/%=<>&|^,?:( ")
	return expr, strings.TrimSpace(expr[max(i, 0):]), true
}

func isKeyword(s string) bool {
	for _, k := range keywords {
		if k == s {
			return true
		}
	}
	return false
}

func (r *runner) unexpectedEOF(src, want string) {
	line := r.base + strings.Count(strings.TrimRight(src, "\n"), "\n") + 1
	if r.dash {
		if want != "" {
			want = ` (expecting "` + want + `")`
		}
		r.printErr(fmt.Sprintf("%s: %d: Syntax error: end of file unexpected%s\n", r.name, line, want))
		return
	}
	r.printErr(r.where(line+1) + "syntax error: unexpected end of file\n")
}

// unclosed is a quote, or a bracket opened by left, that the script ends inside.
func (r *runner) unclosed(line int, quote, left, right string) {
	if r.dash {
		what := "Unterminated quoted string"
		switch {
		case quote == "`":
			what = "EOF in backquote substitution"
		case left == "${":
			what = "Missing '}'"
		case quote == "":
			what = `end of file unexpected (expecting ")")`
		}
		r.printErr(fmt.Sprintf("%s: %d: Syntax error: %s\n", r.name, line, what))
		return
	}
	if quote == "" {
		quote = right[:1]
	}
	r.printErr(fmt.Sprintf("%sunexpected EOF while looking for matching `%s'\n", r.where(line), quote))
}

var operators = []string{";;&", "<<<", "<<-", "&>>", ";;", ";&", "&&", "||", "|&", "&>", ">>", "<<", ">&", "<&", ">|", "<>", ";", "&", "|", "(", ")", "<", ">"}

// token returns the first token of s, "newline" for a line feed, or "" at the end.
func token(s string) string {
	s = strings.TrimLeft(s, " \t\r")
	if s == "" {
		return ""
	}
	if s[0] == '\n' {
		if strings.TrimSpace(s) == "" {
			return ""
		}
		return "newline"
	}
	for _, o := range operators {
		if strings.HasPrefix(s, o) {
			return o
		}
	}
	if i := strings.IndexAny(s, " \t\r\n;&|()<>"); i > 0 {
		s = s[:i]
	}
	return s
}

func lineOf(src string, at int) string {
	at = min(at, len(src))
	from := strings.LastIndexByte(src[:at], '\n') + 1
	if i := strings.IndexByte(src[from:], '\n'); i >= 0 {
		return src[from : from+i]
	}
	return src[from:]
}

// unfinished reports whether a command read so far needs another line. until is the word that ends the here-document
// it is in, if it is in one.
func (r *runner) unfinished(src string) (more bool, until string) {
	if t := strings.TrimSuffix(src, "\n"); trailingBackslash(t) {
		return true, ""
	}
	text := encodeRaw(src)
	if r.dash {
		text = r.posix(text)
	}
	f, err := r.parser().Parse(strings.NewReader(text), "")
	if err != nil {
		return syntax.IsIncomplete(err), ""
	}
	if !strings.Contains(src, "<<") {
		return false, ""
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		rd, ok := n.(*syntax.Redirect)
		if ok && (rd.Op == syntax.Hdoc || rd.Op == syntax.DashHdoc) && !rd.ClosePos.IsValid() && !more {
			more, until = true, unquoteWord(rd.Word)
		}
		return !more
	})
	return more, until
}

// unquoteWord is a here-document's delimiter as it appears at its end.
func unquoteWord(w *syntax.Word) string {
	var b strings.Builder
	var add func([]syntax.WordPart)
	add = func(ps []syntax.WordPart) {
		for _, p := range ps {
			switch p := p.(type) {
			case *syntax.Lit:
				b.WriteString(strings.ReplaceAll(p.Value, `\`, ""))
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				add(p.Parts)
			}
		}
	}
	add(w.Parts)
	return b.String()
}

// gatherer collects lines until they make a whole command, without parsing the lot again for every line of a long
// here-document or string.
type gatherer struct {
	r     *runner
	buf   strings.Builder
	until string // a here-document's end, "" when not in one
	open  bool
	work  int // bytes parsed so far
}

// maxGather bounds the parsing one command may cost while it is typed.
const maxGather = 64 << 20

// add takes a line with its line feed, and reports whether the command is complete.
func (g *gatherer) add(line string) bool {
	g.buf.WriteString(line)
	if g.open && g.until != "" {
		if strings.TrimLeft(strings.TrimRight(line, "\r\n"), "\t") != g.until {
			return g.buf.Len() > maxSource
		}
	}
	g.work += g.buf.Len()
	if g.work > maxGather || g.buf.Len() > maxSource {
		return true
	}
	g.open, g.until = g.r.unfinished(g.buf.String())
	return !g.open
}

func (g *gatherer) take() string {
	s := g.buf.String()
	*g = gatherer{r: g.r}
	return s
}

// badSubst stands for an expansion that dash does not have. Dash complains only when it comes to it.
const badSubst = "BADSUBST_"

// posix rewrites bash syntax that dash reads differently rather than refuses: [[ and function are ordinary commands to
// it, &> is & and then >, and ${a:0:2} fails only when it is expanded.
func (r *runner) posix(src string) string {
	var le syntax.LangError
	for work := 0; work < maxGather/2; work += len(src) + 1<<14 {
		_, err := r.parser().Parse(strings.NewReader(src), "")
		if !errors.As(err, &le) {
			break
		}
		at := int(min(le.Pos.Offset(), uint(len(src))))
		rest := src[at:]
		switch {
		case strings.HasPrefix(rest, "[["), strings.HasPrefix(rest, "function"), strings.HasPrefix(rest, "select"):
			src = src[:at] + `\` + rest
		case strings.HasPrefix(rest, "&>"):
			src = src[:at] + "& " + rest[1:]
		case strings.HasPrefix(rest, "{") && strings.Contains(le.Feature, "varname"):
			i := strings.IndexByte(rest, '}') + 1
			src = src[:at+i] + " " + rest[i:]
		default:
			from := strings.LastIndex(src[:min(at+2, len(src))], "${")
			if from < 0 || strings.HasPrefix(rest, "(") || strings.HasPrefix(src[from:], "${"+badSubst) || strings.Contains(le.Feature, "fors") {
				return src
			}
			end := braceEnd(src, from+2)
			if end <= at {
				return src
			}
			lines := strings.Count(src[from:end], "\n")
			src = src[:from] + "${" + badSubst + "?" + strings.Repeat("\n", lines) + "}" + src[end:]
		}
	}
	return src
}

// braceEnd is just past the } that ends the expansion whose inside starts at i.
func braceEnd(s string, i int) int {
	quote := byte(0)
	for depth := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}
