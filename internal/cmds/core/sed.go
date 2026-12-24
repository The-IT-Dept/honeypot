package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(sed, "sed") }

type sedAddr struct {
	line       int // 0 for none
	step       int // first~step
	last       bool
	plus       int // addr1,+N
	mult       int // addr1,~N
	zero       bool
	re         *rx.Regexp
	useLast    bool // the empty regular expression
	set, regex bool
}

type sedCmd struct {
	a, b sedAddr
	not  bool
	op   byte
	text string // a, i, c; the label of b, t, T; the file of w, r
	n    int    // q, Q, l
	jump int    // where { goes when it does not match, or a branch's target

	re     *rx.Regexp
	repl   []sedPart
	global bool
	print  bool
	nth    int
	write  string
	to     [256]byte // y

	on  bool // inside a range
	end int  // the line it ends at
}

// sedPart is a piece of a replacement: text, a group, or a change of case.
type sedPart struct {
	text  string
	group int // -1 for text
	fold  byte
}

const (
	maxSed      = 64 << 10
	maxSedSteps = 5_000_000
	maxSedSpace = 4 << 20
)

type sedParser struct {
	s     string
	i     int
	ere   bool
	cmds  []*sedCmd
	open  []int
	marks map[string]int
}

func (s *sedParser) err(format string, a ...any) error {
	return fmt.Errorf("-e expression #1, char %d: %s", s.i, fmt.Sprintf(format, a...))
}

func (s *sedParser) peek() byte {
	if s.i < len(s.s) {
		return s.s[s.i]
	}
	return 0
}

func (s *sedParser) spaces() {
	for s.i < len(s.s) && (s.s[s.i] == ' ' || s.s[s.i] == '\t') {
		s.i++
	}
}

func (s *sedParser) num() int {
	n := 0
	for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
		n = min(n*10+int(s.s[s.i]-'0'), 1<<40)
		s.i++
	}
	return n
}

// until reads up to an unescaped delimiter. In a regular expression a bracket hides one, and \n stays as it is.
func (s *sedParser) until(d byte, regex bool) (string, bool) {
	var b strings.Builder
	class := false
	for s.i < len(s.s) {
		c := s.s[s.i]
		s.i++
		switch {
		case c == '\\' && s.i < len(s.s):
			n := s.s[s.i]
			s.i++
			if n == d && d != '\\' && !class {
				if regex && strings.IndexByte("|+?(){}", d) >= 0 {
					b.WriteByte('\\')
				}
				b.WriteByte(n)
				continue
			}
			if class {
				s.i--
				b.WriteByte(c)
				continue
			}
			b.WriteByte(c)
			b.WriteByte(n)
			continue
		case c == d && !class:
			return b.String(), true
		case c == '\n' && regex && !class:
			return "", false
		case regex && c == '[' && !class:
			class = true
			b.WriteByte(c)
			if s.peek() == '^' {
				b.WriteByte('^')
				s.i++
			}
			if s.peek() == ']' {
				b.WriteByte(']')
				s.i++
			}
			if !strings.Contains(s.s[s.i:], "]") {
				class = false
			}
			continue
		case class && c == '[' && s.i < len(s.s) && strings.IndexByte(":.=", s.s[s.i]) >= 0:
			if j := strings.Index(s.s[s.i+1:], s.s[s.i:s.i+1]+"]"); j >= 0 {
				b.WriteString(s.s[s.i-1 : s.i+j+3])
				s.i += j + 3
				continue
			}
		case class && c == ']':
			class = false
		}
		b.WriteByte(c)
	}
	return "", false
}

func (s *sedParser) regex(src string, o rx.Options) (*rx.Regexp, error) {
	syn := rx.Basic
	if s.ere {
		syn = rx.Extended
	}
	o.Groups, o.Escapes = 9, true
	re, err := rx.Compile(src, syn, o)
	if err != nil {
		return nil, s.err("%s", err)
	}
	return re, nil
}

func (s *sedParser) addr() (a sedAddr, err error) {
	c := s.peek()
	switch {
	case c >= '0' && c <= '9':
		a.line, a.set = s.num(), true
		a.zero = a.line == 0
		if s.peek() == '~' {
			s.i++
			a.step = s.num()
			a.zero = false
			if a.step == 0 {
				a.step = -1
			}
		}
	case c == '$':
		s.i++
		a.last, a.set = true, true
	case c == '/' || c == '\\':
		s.i++
		if c == '\\' {
			c = s.peek()
			s.i++
		}
		src, ok := s.until(c, true)
		if !ok {
			return a, s.err("unterminated address regex")
		}
		var o rx.Options
		for ; s.peek() == 'I' || s.peek() == 'M'; s.i++ {
			if s.peek() == 'I' {
				o.Fold = true
			} else {
				o.Multiline = true
			}
		}
		a.set, a.regex, a.useLast = true, true, src == ""
		if src != "" {
			a.re, err = s.regex(src, o)
		}
	}
	return a, err
}

func (s *sedParser) parse() error {
	for {
		for s.i < len(s.s) && strings.IndexByte(" \t\n;", s.s[s.i]) >= 0 {
			s.i++
		}
		if s.i >= len(s.s) {
			break
		}
		if s.s[s.i] == '#' {
			s.comment()
			continue
		}
		c := &sedCmd{nth: 1, jump: -1}
		var err error
		if c.a, err = s.addr(); err != nil {
			return err
		}
		s.spaces()
		if c.a.set && s.peek() == ',' {
			s.i++
			s.spaces()
			switch s.peek() {
			case '+':
				s.i++
				c.b = sedAddr{plus: s.num() + 1, set: true}
			case '~':
				s.i++
				c.b = sedAddr{mult: max(1, s.num()), set: true}
			default:
				if c.b, err = s.addr(); err != nil {
					return err
				}
			}
			if !c.b.set {
				return s.err("unexpected `,'")
			}
			s.spaces()
		}
		if c.a.zero && !c.b.regex {
			return s.err("invalid usage of line address 0")
		}
		for s.peek() == '!' {
			c.not = true
			s.i++
			s.spaces()
		}
		if s.i >= len(s.s) {
			return s.err("missing command")
		}
		c.op = s.s[s.i]
		s.i++
		if err := s.command(c); err != nil {
			return err
		}
		if len(s.cmds) > 4096 {
			return s.err("too many commands")
		}
	}
	if len(s.open) > 0 {
		s.i = 0
		return s.err("unmatched `{'")
	}
	for _, c := range s.cmds {
		if strings.IndexByte("btT", c.op) >= 0 {
			c.jump = len(s.cmds)
			if c.text != "" {
				at, ok := s.marks[c.text]
				if !ok {
					return fmt.Errorf("-e expression #1, char %d: can't find label for jump to `%s'", len(s.s), c.text)
				}
				c.jump = at
			}
		}
	}
	return nil
}

func (s *sedParser) comment() {
	for s.i < len(s.s) && s.s[s.i] != '\n' {
		s.i++
	}
}

func (s *sedParser) word() string {
	s.spaces()
	i := s.i
	for s.i < len(s.s) && s.s[s.i] != '\n' && s.s[s.i] != ';' {
		s.i++
	}
	return strings.TrimSpace(s.s[i:s.i])
}

func (s *sedParser) command(c *sedCmd) error {
	switch c.op {
	case '{':
		s.open = append(s.open, len(s.cmds))
		s.cmds = append(s.cmds, c)
		return nil
	case '}':
		if len(s.open) == 0 {
			return s.err("unexpected `}'")
		}
		if c.a.set {
			return s.err("} doesn't want any addresses")
		}
		s.cmds[s.open[len(s.open)-1]].jump = len(s.cmds)
		s.open = s.open[:len(s.open)-1]
		return s.finish()
	case ':':
		if c.a.set {
			return s.err(": doesn't want any addresses")
		}
		s.marks[s.word()] = len(s.cmds)
		return nil
	case 'b', 't', 'T':
		c.text = strings.TrimSuffix(s.word(), "}")
		if s.i > 0 && s.s[s.i-1] == '}' {
			s.i--
		}
		s.cmds = append(s.cmds, c)
		return nil
	case 'a', 'i', 'c':
		s.spaces()
		if s.peek() == '\\' {
			s.i++
			j := s.i
			s.spaces()
			if s.peek() == '\n' {
				s.i++
			} else {
				s.i = j
				s.spaces()
			}
		}
		if s.i >= len(s.s) {
			return s.err("expected \\ after `a', `c' or `i'")
		}
		var b strings.Builder
		for ; s.i < len(s.s) && s.s[s.i] != '\n'; s.i++ {
			if s.s[s.i] == '\\' && s.i+1 < len(s.s) {
				s.i++
				if s.s[s.i] == 't' {
					b.WriteByte('\t')
					continue
				}
			}
			b.WriteByte(s.s[s.i])
		}
		c.text = b.String() + "\n"
		s.cmds = append(s.cmds, c)
		return nil
	case 'r', 'w', 'R', 'W':
		s.spaces()
		i := s.i
		s.comment()
		if c.text = s.s[i:s.i]; c.text == "" {
			return s.err("missing filename in r/R/w/W commands")
		}
		s.cmds = append(s.cmds, c)
		return nil
	case 's':
		if err := s.subst(c); err != nil {
			return err
		}
	case 'y':
		d := s.peek()
		s.i++
		a, ok1 := s.until(d, false)
		b, ok2 := s.until(d, false)
		if !ok1 || !ok2 {
			return s.err("unterminated `y' command")
		}
		un := strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t")
		a, b = un.Replace(a), un.Replace(b)
		if len(a) != len(b) {
			return s.err("strings for `y' command are different lengths")
		}
		for i := range c.to {
			c.to[i] = byte(i)
		}
		for i := 0; i < len(a); i++ {
			c.to[a[i]] = b[i]
		}
	case 'q', 'Q', 'l', 'L':
		s.spaces()
		c.n = s.num()
	case 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', '=', 'z', 'F':
	default:
		return s.err("unknown command: `%c'", c.op)
	}
	s.cmds = append(s.cmds, c)
	return s.finish()
}

// finish checks that nothing follows a command but a separator.
func (s *sedParser) finish() error {
	s.spaces()
	switch s.peek() {
	case 0, '\n', ';', '}', '#':
		if s.i < len(s.s) || s.peek() == 0 {
			return nil
		}
	}
	s.i++
	return s.err("extra characters after command")
}

func (s *sedParser) subst(c *sedCmd) error {
	d := s.peek()
	if d == 0 || d == '\n' || d == '\\' {
		return s.err("unterminated `s' command")
	}
	s.i++
	src, ok := s.until(d, true)
	if !ok {
		return s.err("unterminated `s' command")
	}
	repl, ok := s.until(d, false)
	if !ok {
		return s.err("unterminated `s' command")
	}
	var o rx.Options
flags:
	for s.i < len(s.s) {
		switch f := s.s[s.i]; {
		case f == 'g':
			c.global = true
		case f == 'p':
			c.print = true
		case f == 'i' || f == 'I':
			o.Fold = true
		case f == 'm' || f == 'M':
			o.Multiline = true
		case f == 'e': // would run the result as a command; it is only edited here
		case f >= '0' && f <= '9':
			if c.nth = s.num(); c.nth == 0 {
				return s.err("number option to `s' command may not be zero")
			}
			continue
		case f == 'w':
			s.i++
			s.spaces()
			i := s.i
			s.comment()
			c.write = s.s[i:s.i]
			break flags
		case strings.IndexByte(" \t\n;}#", f) >= 0:
			break flags
		default:
			s.i++
			return s.err("unknown option to `s'")
		}
		s.i++
	}
	groups := 0
	if src != "" {
		re, err := s.regex(src, o)
		if err != nil {
			return err
		}
		c.re, groups = re, re.Groups
	}
	parts, most := sedRepl(repl)
	if most > groups && c.re != nil {
		return s.err("invalid reference \\%d on `s' command's RHS", most)
	}
	c.repl = parts
	return nil
}

func sedRepl(s string) (parts []sedPart, most int) {
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			parts = append(parts, sedPart{text: b.String(), group: -1})
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '&':
			flush()
			parts = append(parts, sedPart{group: 0})
		case s[i] == '\\' && i+1 < len(s):
			i++
			switch c := s[i]; {
			case c >= '0' && c <= '9':
				flush()
				parts = append(parts, sedPart{group: int(c - '0')})
				most = max(most, int(c-'0'))
			case c == 'n':
				b.WriteByte('\n')
			case c == 't':
				b.WriteByte('\t')
			case c == 'r':
				b.WriteByte('\r')
			case strings.IndexByte("ULEul", c) >= 0:
				flush()
				parts = append(parts, sedPart{group: -1, fold: c})
			default:
				b.WriteByte(c)
			}
		default:
			b.WriteByte(s[i])
		}
	}
	flush()
	return parts, most
}

type sedRun struct {
	ctx    context.Context
	p      *shell.Proc
	cmds   []*sedCmd
	quiet  bool
	o      *out
	ps, hs []byte
	line   int
	last   *rx.Regexp
	after  []byte // what a and r queued
	steps  int
	quit   bool
	status int
	files  map[string]*bytes.Buffer
	name   string

	in      func() ([]byte, bool, bool)
	pending *sedLine // one line of lookahead, for $
	ended   bool     // the current line had a newline
}

type sedLine struct {
	b     []byte
	ended bool
}

func (r *sedRun) isLast() bool {
	if r.pending == nil {
		if b, ended, ok := r.in(); ok {
			r.pending = &sedLine{bytes.Clone(b), ended}
		}
	}
	return r.pending == nil
}

func (r *sedRun) read() ([]byte, bool) {
	if l := r.pending; l != nil {
		r.pending = nil
		r.ended = l.ended
		r.line++
		return l.b, true
	}
	b, ended, ok := r.in()
	if !ok {
		return nil, false
	}
	r.ended = ended
	r.line++
	return bytes.Clone(b), true
}

func (r *sedRun) hit(a *sedAddr) bool {
	switch {
	case a.regex:
		re := a.re
		if a.useLast {
			re = r.last
		}
		if re == nil {
			return false
		}
		r.last = re
		return re.Match(r.ps)
	case a.last:
		return r.isLast()
	case a.step > 0:
		return r.line >= a.line && (r.line-a.line)%a.step == 0
	}
	return r.line == a.line
}

func (r *sedRun) selected(c *sedCmd) bool {
	if !c.a.set {
		return true
	}
	if !c.b.set {
		return r.hit(&c.a)
	}
	if !c.on {
		if c.a.zero && r.line == 1 {
			c.on = !r.hit(&c.b)
			return true
		}
		if !r.hit(&c.a) {
			return false
		}
		switch {
		case c.b.plus > 0:
			c.end = r.line + c.b.plus - 1
		case c.b.mult > 0:
			c.end = (r.line + c.b.mult - 1) / c.b.mult * c.b.mult
		case c.b.regex, c.b.last:
			c.on = !c.b.last || !r.isLast()
			return true
		default:
			c.end = c.b.line
		}
		c.on = c.end > r.line
		return true
	}
	if c.b.regex || c.b.last {
		c.on = !r.hit(&c.b)
		return true
	}
	if r.line >= c.end {
		c.on = false
		return r.line == c.end
	}
	return true
}

func (r *sedRun) put(b []byte) {
	r.o.w(b)
	if r.ended || r.pending != nil {
		r.o.s("\n")
	}
}

func (r *sedRun) flushAfter() {
	r.o.w(r.after)
	r.after = nil
}

func (r *sedRun) toFile(name string, b []byte) {
	switch name {
	case "/dev/stdout":
		r.o.w(b)
		return
	case "/dev/stderr":
		_, _ = r.p.Stderr.Write(b)
		return
	}
	f := r.files[name]
	if f == nil {
		if len(r.files) > 32 {
			return
		}
		f = &bytes.Buffer{}
		r.files[name] = f
	}
	if f.Len()+len(b) <= maxSlurp/2 {
		f.Write(b)
	}
}

func (r *sedRun) subst(c *sedCmd) bool {
	re := c.re
	if re == nil {
		if re = r.last; re == nil {
			return false
		}
	}
	r.last = re
	n := c.nth
	if c.global {
		n = rx.MaxMatches
	}
	ms := re.FindAllSubmatchIndex(r.ps, n)
	if len(ms) < c.nth {
		return false
	}
	var o bytes.Buffer
	at := 0
	for i, m := range ms {
		if i+1 < c.nth {
			continue
		}
		o.Write(r.ps[at:m[0]])
		at = m[1]
		var span, once byte
		add := func(s string) {
			switch span {
			case 'U':
				s = strings.ToUpper(s)
			case 'L':
				s = strings.ToLower(s)
			}
			if once != 0 && s != "" {
				if once == 'u' {
					s = strings.ToUpper(s[:1]) + s[1:]
				} else {
					s = strings.ToLower(s[:1]) + s[1:]
				}
				once = 0
			}
			o.WriteString(s)
		}
		for _, q := range c.repl {
			switch {
			case q.fold == 'E':
				span = 0
			case q.fold == 'u' || q.fold == 'l':
				once = q.fold
			case q.fold != 0:
				span = q.fold
			case q.group < 0:
				add(q.text)
			case 2*q.group+1 < len(m) && m[2*q.group] >= 0:
				add(string(r.ps[m[2*q.group]:m[2*q.group+1]]))
			}
		}
		if !c.global || o.Len() > maxSedSpace {
			break
		}
	}
	o.Write(r.ps[at:])
	r.ps = o.Bytes()
	return true
}

// cycle runs the script over the pattern space. It reports whether to print it at the end, and whether D asked for
// another go without reading a line.
func (r *sedRun) cycle() (show, again bool) {
	changed := false
	for pc := 0; pc < len(r.cmds); {
		if r.steps++; r.steps > maxSedSteps || r.steps&1023 == 0 && r.ctx.Err() != nil || len(r.ps)+len(r.hs) > maxSedSpace {
			r.quit, r.status = true, 137
			if len(r.ps)+len(r.hs) > maxSedSpace {
				r.status = errf(r.p, "couldn't re-allocate memory") + 3
			}
			return false, false
		}
		c := r.cmds[pc]
		pc++
		if r.selected(c) == c.not {
			if c.op == '{' {
				pc = c.jump
			}
			continue
		}
		switch c.op {
		case 's':
			if r.subst(c) {
				changed = true
				if c.print {
					r.put(r.ps)
				}
				if c.write != "" {
					r.toFile(c.write, append(bytes.Clone(r.ps), '\n'))
				}
			}
		case 'y':
			for i, b := range r.ps {
				r.ps[i] = c.to[b]
			}
		case 'p':
			r.put(r.ps)
		case 'P':
			b, _, _ := bytes.Cut(r.ps, []byte("\n"))
			r.o.w(b)
			r.o.s("\n")
		case 'd':
			return false, false
		case 'D':
			_, rest, ok := bytes.Cut(r.ps, []byte("\n"))
			if !ok {
				return false, false
			}
			r.ps = bytes.Clone(rest)
			return false, true
		case 'q':
			r.quit, r.status = true, c.n&0xff
			return true, false
		case 'Q':
			r.quit, r.status = true, c.n&0xff
			return false, false
		case 'a':
			r.after = append(r.after, c.text...)
		case 'i':
			r.o.s(c.text)
		case 'c':
			if !c.b.set || !c.on || c.not {
				r.o.s(c.text)
			}
			return false, false
		case 'r':
			if rd, err := open(r.ctx, r.p, c.text); err == nil {
				b, _ := slurp(r.ctx, rd)
				if len(r.after)+len(b) < maxSedSpace {
					r.after = append(r.after, b...)
				}
			}
		case 'w':
			r.toFile(c.text, append(bytes.Clone(r.ps), '\n'))
		case 'n':
			if r.isLast() {
				r.quit = true
				return true, false
			}
			if !r.quiet {
				r.put(r.ps)
			}
			r.flushAfter()
			r.ps, _ = r.read()
		case 'N':
			if r.isLast() {
				r.quit = true
				return true, false
			}
			r.flushAfter()
			b, _ := r.read()
			r.ps = append(append(r.ps, '\n'), b...)
		case 'g':
			r.ps = bytes.Clone(r.hs)
		case 'G':
			r.ps = append(append(r.ps, '\n'), r.hs...)
		case 'h':
			r.hs = bytes.Clone(r.ps)
		case 'H':
			r.hs = append(append(r.hs, '\n'), r.ps...)
		case 'x':
			r.ps, r.hs = r.hs, r.ps
		case 'z':
			r.ps = nil
		case '=':
			r.o.s(strconv.Itoa(r.line), "\n")
		case 'F':
			r.o.s(r.name, "\n")
		case 'l':
			r.o.s(sedList(r.ps))
		case 'b':
			pc = c.jump
		case 't':
			if changed {
				changed = false
				pc = c.jump
			}
		case 'T':
			if !changed {
				pc = c.jump
			}
			changed = false
		}
	}
	return true, false
}

// sedList is the l command: escapes, and lines folded at 70 columns.
func sedList(b []byte) string {
	var o strings.Builder
	col := 0
	for _, c := range b {
		s := string(rune(c))
		if i := strings.IndexByte("\\\a\b\f\n\r\t\v", c); i >= 0 {
			s = `\` + `\abfnrtv`[i:i+1]
		} else if c < 32 || c > 126 {
			s = fmt.Sprintf(`\%03o`, c)
		}
		if col+len(s) > 69 {
			o.WriteString("\\\n")
			col = 0
		}
		o.WriteString(s)
		col += len(s)
	}
	return o.String() + "$\n"
}

// run processes one stream, or several joined.
func (r *sedRun) run() {
	again := false
	for !r.quit && r.o.ok && r.ctx.Err() == nil {
		if !again {
			b, ok := r.read()
			if !ok {
				return
			}
			r.ps = b
		}
		var show bool
		show, again = r.cycle()
		if show && !r.quiet {
			r.put(r.ps)
		}
		r.flushAfter()
	}
}

func sed(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "n,quiet,silent e:,expression f:,file i?,in-place E,r,regexp-extended s,separate u,unbuffered z,null-data l:,line-length ,posix ,debug ,follow-symlinks ,sandbox", 1)
	if f == nil {
		return st
	}
	var script []string
	for _, o := range f.seq {
		switch o.key {
		case "e":
			script = append(script, o.val)
		case "f":
			b, err := slurpFile(ctx, p, o.val)
			if err != nil {
				return errf(p, "couldn't open file %s: %s", o.val, errno(err))
			}
			script = append(script, strings.TrimSuffix(string(b), "\n"))
		}
	}
	files := f.args
	if script == nil {
		if len(files) == 0 {
			_, _ = io.WriteString(p.Stderr, sedUsage(p.Name))
			return 1
		}
		script, files = files[:1], files[1:]
	}
	src := strings.Join(script, "\n")
	quiet := f.has("n") || strings.HasPrefix(src, "#n\n")
	parser := &sedParser{s: src, ere: f.has("E"), marks: map[string]int{}}
	err := errors.New("script too long")
	if len(src) <= maxSed {
		err = parser.parse()
	}
	if err != nil {
		return errf(p, "%s", err)
	}
	r := &sedRun{ctx: ctx, p: p, cmds: parser.cmds, quiet: quiet, o: stdout(p), files: map[string]*bytes.Buffer{}, ended: true, name: "-"}
	defer r.o.flush()
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	status := 0
	if f.has("i") || f.has("s") {
		suffix := f.get("i", "")
		if len(files) == 0 {
			return errf(p, "no input files") + 3
		}
		for _, name := range files {
			full := p.Path(name)
			i, err := p.FS.Stat(full)
			if err != nil {
				status = errf(p, "can't read %s: %s", name, errno(err)) + 1
				continue
			}
			if !i.Mode.IsRegular() && f.has("i") {
				status = errf(p, "couldn't edit %s: not a regular file", name) + 3
				continue
			}
			rd, err := openFile(ctx, p, name)
			if err != nil {
				status = errf(p, "can't read %s: %s", name, errno(err)) + 1
				continue
			}
			var buf bytes.Buffer
			main := r.o
			if f.has("i") {
				r.o = &out{b: newBounded(&buf), ok: true}
			}
			r.line, r.pending, r.name = 0, nil, name
			for _, c := range r.cmds {
				c.on = false
			}
			l := newLines(ctx, rd, nil)
			l.delim = delim
			r.in = l.next
			r.run()
			if f.has("i") {
				ok := r.o.flush()
				r.o = main
				if !ok {
					return errf(p, "couldn't flush %s: No space left on device", name) + 3
				}
				if suffix != "" {
					old, _ := p.FS.ReadFile(full)
					bak := name + suffix
					if strings.Contains(suffix, "*") {
						bak = strings.ReplaceAll(suffix, "*", name)
					}
					_ = save(p, bak, old, i.Mode, false)
				}
				if err := save(p, name, buf.Bytes(), i.Mode, false); err != nil {
					status = errf(p, "cannot rename ./sedQ7xWgk: %s", errno(err)) + 3
				}
			}
			if r.quit {
				break
			}
		}
	} else {
		if len(files) == 0 {
			files = []string{"-"}
		}
		var cur *lines
		r.in = func() ([]byte, bool, bool) {
			for {
				if cur == nil {
					if len(files) == 0 {
						return nil, false, false
					}
					name := files[0]
					files = files[1:]
					rd, err := open(ctx, p, name)
					if err != nil {
						r.o.flush()
						if isDir(p, name) {
							status = errf(p, "read error on %s: Is a directory", name) + 1
						} else {
							status = errf(p, "can't read %s: %s", name, errno(err)) + 1
						}
						continue
					}
					r.name = name
					cur = newLines(ctx, rd, r.o)
					cur.delim = delim
				}
				if b, ended, ok := cur.next(); ok {
					return b, ended, true
				}
				cur = nil
			}
		}
		r.run()
	}
	for name, b := range r.files {
		if err := save(p, name, b.Bytes(), 0o644, false); err != nil {
			status = errf(p, "couldn't open file %s: %s", name, errno(err)) + 3
		}
	}
	if r.status != 0 {
		return r.status
	}
	return status
}

func sedUsage(name string) string {
	return "Usage: " + name + ` [OPTION]... {script-only-if-no-other-script} [input-file]...

  -n, --quiet, --silent
                 suppress automatic printing of pattern space
      --debug
                 annotate program execution
  -e script, --expression=script
                 add the script to the commands to be executed
  -f script-file, --file=script-file
                 add the contents of script-file to the commands to be executed
  --follow-symlinks
                 follow symlinks when processing in place
  -i[SUFFIX], --in-place[=SUFFIX]
                 edit files in place (makes backup if SUFFIX supplied)
  -l N, --line-length=N
                 specify the desired line-wrap length for the ` + "`l'" + ` command
  --posix
                 disable all GNU extensions.
  -E, -r, --regexp-extended
                 use extended regular expressions in the script
                 (for portability use POSIX -E).
  -s, --separate
                 consider files as separate rather than as a single
                 continuous long stream.
      --sandbox
                 operate in sandbox mode (disable e/r/w commands).
  -u, --unbuffered
                 load minimal amounts of data from the input files and flush
                 the output buffers more often
  -z, --null-data
                 separate lines by NUL characters
      --help     display this help and exit
      --version  output version information and exit

If no -e, --expression, -f, or --file option is given, then the first
non-option argument is taken as the sed script to interpret.  All
remaining arguments are names of input files; if no input files are
specified, then the standard input is read.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
`
}
