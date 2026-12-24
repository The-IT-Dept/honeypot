package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/pattern"
	"mvdan.cc/sh/v3/syntax"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// config is how words are expanded: every hook goes to the pretend machine. ReadDir2 must be set, or globbing would be
// off, and Env must answer "HOME user" (it does), or a tilde would be looked up on the host.
func (r *runner) config(ctx context.Context) *expand.Config {
	c := &expand.Config{Env: environ{r: r}, NoUnset: r.opts.nounset, GlobStar: r.opts.globstar, DotGlob: r.opts.dotglob,
		NoCaseGlob: r.opts.nocaseglob, NullGlob: r.opts.nullglob, ExtGlob: !r.opts.noextglob,
		CmdSubst:  func(w io.Writer, cs *syntax.CmdSubst) error { return r.cmdSubst(ctx, w, cs) },
		ProcSubst: func(ps *syntax.ProcSubst) (string, error) { return r.procSubst(ctx, ps) },
		ReadDir2: func(dir string) ([]fs.DirEntry, error) {
			if !r.b.step(ctx, 1) {
				return nil, context.Cause(ctx)
			}
			return r.readDir(dir)
		},
	}
	if r.opts.noglob {
		c.ReadDir2 = nil
	}
	return c
}

type dirEntry struct{ file vfs.Info }

func (e dirEntry) Name() string      { return e.file.Name }
func (e dirEntry) IsDir() bool       { return e.file.Mode.IsDir() }
func (e dirEntry) Type() fs.FileMode { return e.file.Mode.Type() }

// Info is part of fs.DirEntry; the expand package has no use for it.
func (dirEntry) Info() (fs.FileInfo, error) { return nil, syscall.ENOSYS }

func (r *runner) readDir(dir string) ([]fs.DirEntry, error) {
	l, err := r.sys.FS.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, len(l))
	for i, f := range l {
		out[i] = dirEntry{f}
	}
	return out, nil
}

// fields expands words to a command's arguments.
func (r *runner) fields(ctx context.Context, words []*syntax.Word) ([]string, bool) {
	var out []string
	cfg := r.config(ctx)
	for _, w := range words {
		w, ok := r.prepare(ctx, w)
		if !ok {
			return nil, false
		}
		for s, err := range expand.FieldsSeq(cfg, w) {
			if err != nil {
				r.expandErr(ctx, err)
				return nil, false
			}
			if len(out) >= maxFields {
				r.tooBig(int64(len(out)) * 16)
				return nil, false
			}
			out = append(out, r.decode(s))
		}
		if r.stopped(ctx) {
			return nil, false
		}
	}
	return out, true
}

type expander func(*expand.Config, *syntax.Word) (string, error)

func (r *runner) one(ctx context.Context, w *syntax.Word, f expander) (string, bool) {
	if w == nil {
		return "", true
	}
	w, ok := r.prepare(ctx, w)
	if !ok {
		return "", false
	}
	s, err := f(r.config(ctx), w)
	if err != nil {
		r.expandErr(ctx, err)
		return "", false
	}
	return r.decode(s), !r.stopped(ctx)
}

func (r *runner) literal(ctx context.Context, w *syntax.Word) (string, bool) {
	return r.one(ctx, w, expand.Literal)
}
func (r *runner) value(ctx context.Context, w *syntax.Word) (string, bool) {
	return r.one(ctx, w, expand.AssignValue)
}
func (r *runner) document(ctx context.Context, w *syntax.Word) (string, bool) {
	return r.one(ctx, w, expand.Document)
}
func (r *runner) pattern(ctx context.Context, w *syntax.Word) (string, bool) {
	return r.one(ctx, w, expand.Pattern)
}

// arithm evaluates an expression for the command named by who.
func (r *runner) arithm(ctx context.Context, who string, x syntax.ArithmExpr) (int, bool) {
	n, err := expand.Arithm(r.config(ctx), x)
	if err == nil {
		return n, !r.stopped(ctx)
	}
	var unset expand.UnsetParameterError
	if errors.As(err, &unset) || r.stopped(ctx) {
		r.expandErr(ctx, err)
		return 0, false
	}
	r.errorf("%s: %s", who, r.arithErr(err, r.text(x)))
	return 0, false
}

// text returns the source of a node, if it is from the script being run.
func (r *runner) text(n syntax.Node) string {
	a, b := n.Pos().Offset(), n.End().Offset()
	if a > b || b > uint(len(r.src)) {
		return ""
	}
	return r.src[a:b]
}

// arithErr words an arithmetic error as bash 5.2 does: the expression, what is wrong, and where.
func (r *runner) arithErr(err error, src string) string {
	msg := err.Error()
	src = strings.TrimSpace(src)
	after := func(ops string) string {
		if i := strings.LastIndexAny(src, ops); i >= 0 && i+1 < len(src) {
			return strings.TrimSpace(src[i+1:])
		}
		return src
	}
	switch {
	case msg == "division by zero":
		return fmt.Sprintf(`%s: division by 0 (error token is "%s")`, src, after("/%"))
	case strings.Contains(msg, "attempted assignment"):
		tok := src
		if i := strings.IndexByte(src, '='); i >= 0 {
			tok = src[i:]
		}
		return fmt.Sprintf(`%s: attempted assignment to non-variable (error token is "%s")`, src, tok)
	case strings.HasSuffix(msg, "value too great for base"):
		tok, _, _ := strings.Cut(msg, ":")
		return fmt.Sprintf(`%s: value too great for base (error token is "%s")`, or(src, tok), tok)
	case strings.Contains(msg, "arithmetic syntax error"):
		tok, _, _ := strings.Cut(msg, ": arithmetic")
		if strings.Contains(msg, "operand expected") {
			return fmt.Sprintf(`%s: syntax error: operand expected (error token is "%s")`, tok, tok)
		}
		if f := strings.Fields(tok); len(f) > 1 {
			return fmt.Sprintf(`%s: syntax error in expression (error token is "%s")`, tok, strings.Join(f[1:], " "))
		}
		return fmt.Sprintf(`%s: syntax error: operand expected (error token is "%s")`, tok, tok)
	case strings.Contains(msg, "exponent less than 0"):
		return fmt.Sprintf(`%s: exponent less than 0 (error token is "%s")`, src, after("*"))
	}
	return msg
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// expandErr reports a failed expansion, which abandons the line, or the script for an unset parameter.
func (r *runner) expandErr(ctx context.Context, err error) {
	if r.stopped(ctx) {
		return
	}
	var unset expand.UnsetParameterError
	var assign assignError
	msg := err.Error()
	switch {
	case errors.As(err, &unset):
		m := unset.Message
		if m == "" {
			m = "parameter null or not set"
			if x := unset.Node.Exp; x != nil && x.Op == syntax.ErrorUnset {
				m = "parameter not set"
			}
		}
		if unset.Node.Param.Value == badSubst {
			r.errorf("Bad substitution")
			r.discard(2)
			return
		}
		if r.dash && m == "unbound variable" {
			m = "parameter not set"
		}
		name := unset.Node.Param.Value
		if m == "unbound variable" && name[0] >= '0' && name[0] <= '9' {
			name = "$" + name
		}
		r.errorf("%s: %s", name, m)
		r.status = 127
		if r.mode == modePrompt {
			r.status = 1
			r.flow = flowDiscard
		} else {
			r.flow = flowExit
			if r.dash {
				r.status = 2
			}
		}
		return
	case errors.As(err, &assign):
		r.errorf("%s", msg)
	case msg == "unsupported":
		if r.dash {
			r.errorf("Bad substitution")
		} else {
			r.errorf("bad substitution")
		}
	case strings.HasPrefix(msg, "expansion would exceed"), strings.HasPrefix(msg, "pattern would exceed"):
		r.tooBig(1 << 24)
		return
	case msg == "negative array index":
		r.errorf("bad array subscript")
		r.discard(1)
		return
	case r.dash && msg == "division by zero":
		r.errorf(`arithmetic expression: division by zero: "%s"`, r.exprIn(r.word))
	default:
		r.errorf("%s", r.arithErr(err, r.exprIn(r.word)))
	}
	r.discard(1)
}

// exprIn returns the text of the first $((…)) in w.
func (r *runner) exprIn(w *syntax.Word) string {
	out := ""
	if w == nil {
		return ""
	}
	syntax.Walk(w, func(n syntax.Node) bool {
		if a, ok := n.(*syntax.ArithmExp); ok && out == "" && a.X != nil {
			out = r.text(a.X)
		}
		return out == ""
	})
	return out
}

// prepare looks for expansions that would cost too much, which the expand package cannot be stopped in the middle of,
// and returns the word to expand. In dash it also takes away the special meaning of braces.
func (r *runner) prepare(ctx context.Context, w *syntax.Word) (*syntax.Word, bool) {
	r.word = w
	plain := true
	for _, p := range w.Parts {
		if l, ok := p.(*syntax.Lit); !ok || strings.ContainsRune(l.Value, '{') {
			plain = false
			break
		}
	}
	if plain {
		return w, true
	}
	if r.dash {
		c := &syntax.Word{Parts: slices.Clone(w.Parts)}
		for i, p := range c.Parts {
			if l, ok := p.(*syntax.Lit); ok && strings.ContainsRune(l.Value, '{') {
				v := *l
				v.Value = strings.ReplaceAll(strings.ReplaceAll(l.Value, `\{`, "{"), "{", `\{`)
				c.Parts[i] = &v
			}
		}
		w = c
	} else {
		b := &syntax.Word{Parts: w.Parts}
		if syntax.SplitBraces(b) {
			if n := braceCount(b, 0); n > maxFields {
				r.errorf("brace expansion: failed to allocate memory for %d elements", n)
				r.discard(1)
				return nil, false
			}
		}
	}
	ok := true
	syntax.Walk(w, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			return false // these come back here for themselves
		case *syntax.ParamExp:
			ok = ok && r.cheap(ctx, n)
		}
		return ok
	})
	return w, ok
}

// braceCount is how many words a split word makes, stopping once it is plainly too many.
func braceCount(w *syntax.Word, depth int) int {
	n := 1
	for _, p := range w.Parts {
		b, ok := p.(*syntax.BraceExp)
		if !ok {
			continue
		}
		k := 0
		if b.Sequence {
			k = seqCount(b)
		} else {
			for _, e := range b.Elems {
				if depth < 100 {
					k += braceCount(e, depth+1)
				} else {
					k++
				}
			}
		}
		if n *= max(k, 1); n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

func seqCount(b *syntax.BraceExp) int {
	if len(b.Elems) < 2 {
		return 1
	}
	from, err1 := strconv.ParseInt(b.Elems[0].Lit(), 10, 64)
	to, err2 := strconv.ParseInt(b.Elems[1].Lit(), 10, 64)
	if err1 != nil || err2 != nil {
		return 128 // {a..z}
	}
	by := int64(1)
	if len(b.Elems) > 2 {
		if v, err := strconv.ParseInt(b.Elems[2].Lit(), 10, 64); err == nil && v != 0 {
			by = v
		}
	}
	if by < 0 {
		by = -max(by, -1<<62)
	}
	d := to/2 - from/2 // halves, so that it cannot overflow
	if d < 0 {
		d = -d
	}
	return int(min(d/by*2+2, 1<<30))
}

// maxMatch bounds a pattern's length times that of the text it is matched against.
const maxMatch = 1 << 26

// cheap refuses to match a long pattern against a long value: ${x##pattern}, ${x//pattern/y}.
func (r *runner) cheap(ctx context.Context, p *syntax.ParamExp) bool {
	if p.Param == nil {
		return true
	}
	var pat *syntax.Word
	switch {
	case p.Repl != nil:
		pat = p.Repl.Orig
	case p.Exp != nil:
		switch p.Exp.Op {
		case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix,
			syntax.UpperFirst, syntax.UpperAll, syntax.LowerFirst, syntax.LowerAll:
			pat = p.Exp.Word
		}
	}
	if pat == nil {
		return true
	}
	_, v := environ{r: r}.Get(p.Param.Value).Resolve(environ{r: r})
	size := varSize("", v)
	if size < 1024 {
		return true
	}
	s, err := expand.Pattern(r.config(ctx), pat)
	if err != nil || size*int64(len(s)) <= maxMatch {
		return err == nil || !r.stopped(ctx)
	}
	r.tooBig(size * int64(len(s)))
	return false
}

// match tests s against a shell pattern.
func (r *runner) match(pat, s string) bool {
	if len(pat)*len(s) > maxMatch {
		return false
	}
	if !pattern.HasMeta(pat, 0) && !strings.Contains(pat, `\`) && !strings.Contains(pat, "(") && !r.opts.nocasematch {
		return pat == s
	}
	mode := pattern.EntireString | pattern.ExtendedOperators
	if r.opts.nocasematch {
		mode |= pattern.NoGlobCase
	}
	expr, err := pattern.Regexp(pat, mode)
	if err != nil {
		var neg *pattern.NegExtGlobError
		if errors.As(err, &neg) && strings.HasPrefix(pat, "!(") && strings.HasSuffix(pat, ")") && len(neg.Groups) == 1 {
			return !r.match("@("+pat[2:], s)
		}
		return pat == s
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return pat == s
	}
	return re.MatchString(s)
}

// cmdSubst runs $(…) in a subshell and gives its output to w.
func (r *runner) cmdSubst(ctx context.Context, w io.Writer, cs *syntax.CmdSubst) error {
	if len(cs.Stmts) == 0 {
		r.subst = 0
		return nil
	}
	// $(<file) is the file's content.
	if st := cs.Stmts[0]; len(cs.Stmts) == 1 && st.Cmd == nil && len(st.Redirs) == 1 && st.Redirs[0].Op == syntax.RdrIn {
		c := r.fork()
		defer c.end()
		undo, ok := c.redirect(ctx, st.Redirs)
		defer undo()
		if r.subst = b2i(!ok); ok {
			_, _ = io.Copy(w, io.LimitReader(c.stream(ctx, 0), maxValue))
		}
		return nil
	}
	nest := 1
	if n, ok := w.(interface{ Nesting() int }); ok {
		nest += n.Nesting()
	}
	if r.depth >= maxDepth || r.nest+nest > maxNest {
		r.crash()
		return errKilled
	}
	c := r.fork()
	c.depth, c.nest = r.depth+1, r.nest+nest
	c.opts.errexit = r.opts.errexit && r.dash
	out := newCapture(maxValue)
	c.fds.set(1, newFile(out))
	c.guard(func() { c.stmts(ctx, cs.Stmts); c.exitTrap(ctx) })
	r.subst = c.status
	jobs := c.jobs.running()
	c.end()
	if jobs { // something in the background still has the pipe open
		wake := r.b.idle()
		select {
		case <-out.done:
		case <-ctx.Done():
		}
		wake()
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	_, err := w.Write(out.bytes())
	return err
}

// procSubst gives <(…) a name to read its output from: a file made for the length of the command.
func (r *runner) procSubst(ctx context.Context, ps *syntax.ProcSubst) (string, error) {
	if r.depth >= maxDepth || r.nest >= maxNest-1 {
		r.crash()
		return "", errKilled
	}
	run := func(set func(*runner)) {
		c := r.fork()
		defer c.end()
		c.depth, c.nest = r.depth+1, r.nest+1
		set(c)
		c.guard(func() { c.stmts(ctx, ps.Stmts) })
	}
	root := r.root()
	var data []byte
	if ps.Op != syntax.CmdOut {
		out := newCapture(maxValue)
		run(func(c *runner) { c.fds.set(1, newFile(out)) })
		data = out.bytes()
	}
	n := 63 - len(r.temps)%32
	path := ""
	for _, p := range []string{fmt.Sprintf("/dev/fd/%d", n), fmt.Sprintf("/proc/self/fd/%d", n), fmt.Sprintf("/tmp/sh-np.%06x", r.sh.rand(1<<24))} {
		if root.WriteFile(p, data, 0o644) == nil {
			path = p
			break
		}
	}
	if path == "" {
		return "", fmt.Errorf("cannot make pipe for process substitution: Too many open files")
	}
	r.temps = append(r.temps, func() {
		if ps.Op == syntax.CmdOut {
			b, _ := root.ReadFile(path)
			run(func(c *runner) { c.fds.set(0, newFile(newContent(b))) })
		}
		_ = root.Remove(path)
	})
	return path, nil
}

// cleanup ends the process substitutions made since there were n.
func (r *runner) cleanup(n int) {
	for len(r.temps) > n {
		f := r.temps[len(r.temps)-1]
		r.temps = r.temps[:len(r.temps)-1]
		f()
	}
}

// encode makes a script that is not UTF-8, which the parser refuses, one that is: each stray byte becomes a private
// rune, and decode turns it back after expansion.
func (r *runner) encode(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	r.raw = true
	return encodeRaw(s)
}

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

const rawBase = 0xf700

func (r *runner) decode(s string) string {
	if !r.raw {
		return s
	}
	return decodeRaw(s)
}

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

// root is the same files seen by root, for what the kernel does on a user's behalf.
func (r *runner) root() *vfs.FS { return r.sys.overlay().As(0, 0) }

func (s *Sys) overlay() *vfs.Overlay { return s.Deps.Homes.For(HomeKey(s.Sess.Src.Addr())) }
