package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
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
	run    bool      // s///e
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
	parts []sedSource
}

// sedSource is a part of the script: an -e, or a file.
type sedSource struct {
	file string // "" for an -e
	nth  int    // which -e
	from int    // where it starts in the whole
}

// errSed is a complaint that says for itself where it is, or needs no place.
type errSed struct {
	text   string
	status int
}

func (e errSed) Error() string { return e.text }

func (s *sedParser) err(format string, a ...any) error {
	at := sedSource{nth: 1}
	for _, p := range s.parts {
		if p.from <= max(s.i-1, 0) {
			at = p
		}
	}
	what := fmt.Sprintf(format, a...)
	if at.file != "" {
		return fmt.Errorf("file %s line %d: %s", at.file, 1+strings.Count(s.s[at.from:min(s.i, len(s.s))], "\n"), what)
	}
	return fmt.Errorf("-e expression #%d, char %d: %s", at.nth, s.i-at.from, what)
}

// errNext is err for what is found wrong once the next character has been read.
func (s *sedParser) errNext(format string, a ...any) error {
	s.i = min(s.i+1, len(s.s))
	return s.err(format, a...)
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
		case c == '\n' && regex:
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
	if errors.Is(err, rx.ErrClassSyntax) {
		return nil, errSed{err.Error(), 4}
	}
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
				return s.errNext("unexpected `,'")
			}
			s.spaces()
		}
		if c.a.zero && !c.b.regex {
			return s.errNext("invalid usage of line address 0")
		}
		for s.peek() == '!' {
			if c.not {
				return s.errNext("multiple `!'s")
			}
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
					return errSed{"can't find label for jump to `" + c.text + "'", 4}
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
			return s.err("`}' doesn't want any addresses")
		}
		s.cmds[s.open[len(s.open)-1]].jump = len(s.cmds)
		s.open = s.open[:len(s.open)-1]
		return s.finish()
	case ':':
		if c.a.set {
			return s.err(": doesn't want any addresses")
		}
		s.spaces()
		i := s.i
		for s.i < len(s.s) && strings.IndexByte(" \t\n;", s.s[s.i]) < 0 {
			s.i++
		}
		if i == s.i {
			return s.err("\":\" lacks a label")
		}
		s.marks[s.s[i:s.i]] = len(s.cmds)
		if s.peek() != '\n' { // what follows a label is no part of anything
			for s.i < len(s.s) && s.s[s.i] != '\n' && s.s[s.i] != ';' {
				s.i++
			}
		}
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
		if s.i >= len(s.s) {
			return s.err("expected \\ after `a', `c' or `i'")
		}
		if s.peek() == '\\' {
			s.i++
			j := s.i
			if s.spaces(); s.peek() == '\n' {
				s.i++
			} else {
				s.i = j // a one-line text whose leading spaces count
			}
			if s.i >= len(s.s) {
				s.cmds = append(s.cmds, c)
				return nil
			}
		}
		var b strings.Builder
		for ; s.i < len(s.s) && s.s[s.i] != '\n'; s.i++ {
			if s.s[s.i] == '\\' && s.i+1 < len(s.s) {
				s.i++
				if e := strings.IndexByte("afnrtv", s.s[s.i]); e >= 0 {
					b.WriteByte("\a\f\n\r\t\v"[e])
					continue
				}
			}
			b.WriteByte(s.s[s.i])
		}
		c.text = b.String() + "\n"
		s.cmds = append(s.cmds, c)
		return nil
	case 'e':
		s.spaces()
		i := s.i
		s.comment()
		c.text = s.s[i:s.i]
		s.cmds = append(s.cmds, c)
		return nil
	case 'v':
		if v := s.word(); v != "" && versionCompare(v, "4.9") > 0 {
			return s.err("expected newer version of sed")
		}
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
		if s.spaces(); s.peek() >= '0' && s.peek() <= '9' {
			c.n = s.num()
		} else if c.op == 'l' {
			c.n = -1
		}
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
	counted := false
flags:
	for s.i < len(s.s) {
		switch f := s.s[s.i]; {
		case f == 'g' && c.global, f == 'p' && c.print:
			s.i++
			return s.err("multiple `%c' options to `s' command", f)
		case f == 'g':
			c.global = true
		case f == 'p':
			c.print = true
		case f == 'i' || f == 'I':
			o.Fold = true
		case f == 'm' || f == 'M':
			o.Multiline = true
		case f == 'e':
			c.run = true
		case f >= '0' && f <= '9' && counted:
			s.i++
			return s.err("multiple number options to `s' command")
		case f >= '0' && f <= '9':
			counted = true
			if c.nth = s.num(); c.nth == 0 {
				return s.err("number option to `s' command may not be zero")
			}
			continue
		case f == 'w':
			s.i++
			s.spaces()
			i := s.i
			s.comment()
			if c.write = s.s[i:s.i]; c.write == "" {
				return s.err("missing filename in r/R/w/W commands")
			}
			break flags
		case f == ' ':
		case strings.IndexByte("\t\n;}#", f) >= 0:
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
			case strings.IndexByte("afnrtv", c) >= 0:
				b.WriteByte("\a\f\n\r\t\v"[strings.IndexByte("afnrtv", c)])
			case c == 'c' && i+1 < len(s):
				i++
				b.WriteByte(upperByte(s[i]) ^ 0x40)
			case strings.IndexByte("dox", c) >= 0:
				base, most := map[byte]int{'d': 10, 'o': 8, 'x': 16}[c], 3
				if c == 'x' {
					most = 2
				}
				n := 0
				for n < most && i+1+n < len(s) {
					if _, err := strconv.ParseUint(s[i+1:i+2+n], base, 16); err != nil {
						break
					}
					n++
				}
				if n == 0 {
					b.WriteByte(c)
					continue
				}
				v, _ := strconv.ParseUint(s[i+1:i+1+n], base, 16)
				b.WriteByte(byte(v))
				i += n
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
	open   bool   // the last line written had no end, and gets one if more follows
	delim  rune
	steps  int
	work   int // bytes that commands went over since somebody looked at the time
	held   int // bytes that the spaces have been charged for
	quit   bool
	status int
	files  map[string]*bytes.Buffer
	short  bool // there was no room for what s was to make
	name   string
	fold   int // -l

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
			r.noPrevious()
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

func (r *sedRun) noPrevious() {
	if !r.quit {
		r.o.flush()
		r.quit, r.status = true, errf(r.p, "-e expression #1, char 0: no previous regular expression")
		r.quiet = true
	}
}

// shell runs a command for e and s///e and returns what it printed.
func (r *sedRun) shell(command string) []byte {
	r.o.flush()
	var b bytes.Buffer
	q := *r.p
	q.Stdout = &bounded{r.ctx, &b}
	q.Script(r.ctx, command)
	defer shell.Release(r.ctx, int64(b.Len()))
	return b.Bytes()
}

func (r *sedRun) put(b []byte) {
	r.say(string(b))
	if r.open = !r.ended && r.pending == nil; !r.open {
		r.o.s(string(r.delim))
	}
}

// say writes some text, on a new line if the one before came from a file whose last line has no end.
func (r *sedRun) say(text ...string) {
	if r.open {
		r.open = false
		r.o.s(string(r.delim))
	}
	r.o.s(text...)
}

func (r *sedRun) flushAfter() {
	if len(r.after) > 0 {
		r.say(string(r.after))
	}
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
	if f.Len()+len(b) <= maxSlurp/2 && shell.Charge(r.ctx, int64(len(b))) {
		f.Write(b)
	}
}

func (r *sedRun) subst(c *sedCmd) bool {
	re := c.re
	if re == nil {
		if re = r.last; re == nil {
			r.noPrevious()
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
	o := budget.NewText(r.ctx, maxSedSpace, nil) // & is one byte, and what it stands for may be megabytes
	at := 0
	for i, m := range ms {
		if i+1 < c.nth {
			continue
		}
		_, _ = o.Write(r.ps[at:m[0]])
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
			_, _ = o.WriteString(s)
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
				if part := r.ps[m[2*q.group]:m[2*q.group+1]]; o.Room(len(part)) {
					add(string(part))
				}
			}
		}
		if !c.global || o.Err() != nil {
			break
		}
	}
	_, _ = o.Write(r.ps[at:])
	if r.short = o.Err() != nil; r.short {
		return false
	}
	r.ps = []byte(o.String())
	return true
}

// large reports whether the two spaces have no room any more.
func (r *sedRun) large() bool {
	return r.short || len(r.ps)+len(r.hs) > maxSedSpace || len(r.after) > maxSedSpace
}

// may counts a command, which goes over the spaces it may copy, and pays for what they have grown by.
func (r *sedRun) may() bool {
	n := len(r.ps) + len(r.hs) + len(r.after)
	if n > r.held {
		more := n - r.held + 32<<10
		if !shell.Charge(r.ctx, int64(more)) {
			return false
		}
		r.held += more
	}
	r.steps++
	if r.work += 64 + n; r.work >= 64<<10 {
		r.work = 0
		if budget.Rest(r.ctx) != nil {
			return false
		}
	}
	return r.steps <= maxSedSteps
}

// cycle runs the script over the pattern space. It reports whether to print it at the end, and whether D asked for
// another go without reading a line.
func (r *sedRun) cycle() (show, again bool) {
	changed := false
	for pc := 0; pc < len(r.cmds); {
		if !r.may() || r.large() {
			r.quit, r.status = true, 137
			if r.large() {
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
				if c.run {
					r.ps = bytes.TrimSuffix(r.shell(string(r.ps)), []byte("\n"))
				}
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
			r.say(string(b), string(r.delim))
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
			r.say(c.text)
		case 'c':
			if !c.b.set || !c.on || c.not {
				r.say(c.text)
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
			r.say(strconv.Itoa(r.line), string(r.delim))
		case 'F':
			r.say(r.name, string(r.delim))
		case 'l':
			n := c.n
			if n < 0 {
				n = r.fold
			}
			r.list(n)
		case 'e':
			if c.text == "" {
				r.ps = bytes.TrimSuffix(r.shell(string(r.ps)), []byte("\n"))
			} else {
				r.say(string(r.shell(c.text)))
			}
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

// list is the l command: escapes, and lines folded at some column unless that is 0 or 1.
func (r *sedRun) list(fold int) {
	r.say()
	var o []byte
	col := 0
	for _, c := range r.ps {
		if len(o) > 32<<10 { // four bytes for one at most, and none of them kept
			if r.o.w(o); !r.o.ok || budget.Rest(r.ctx) != nil {
				return
			}
			o = o[:0]
		}
		var s [4]byte
		e := append(s[:0], c)
		if i := strings.IndexByte("\\\a\b\f\n\r\t\v", c); i >= 0 {
			e = append(s[:0], '\\', `\abfnrtv`[i])
		} else if c < 32 || c > 126 {
			e = append(s[:0], '\\', '0'+c>>6, '0'+c>>3&7, '0'+c&7)
		}
		if fold > 1 && col+len(e) > fold-1 {
			o = append(o, "\\\n"...)
			col = 0
		}
		o = append(o, e...)
		col += len(e)
	}
	r.o.w(append(o, '$', byte(r.delim)))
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
	fold := 70
	if v := f.get("l", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return errf(p, "invalid line length: %s", v)
		}
		fold = n
	}
	var src strings.Builder
	parser := &sedParser{ere: f.has("E"), marks: map[string]int{}}
	add := func(file, text string) {
		if len(parser.parts) > 0 {
			src.WriteByte('\n')
		}
		at := sedSource{file: file, from: src.Len()}
		if file == "" {
			at.nth = 1 + len(f.all("e"))
			for _, p := range parser.parts {
				if p.file == "" {
					at.nth = p.nth + 1
				}
			}
			if len(parser.parts) == 0 {
				at.nth = 1
			}
		}
		parser.parts = append(parser.parts, at)
		src.WriteString(text)
	}
	for _, o := range f.seq {
		switch o.key {
		case "e":
			add("", o.val)
		case "f":
			b, err := slurpFile(ctx, p, o.val)
			if err != nil {
				if isDir(p, o.val) {
					return errf(p, "couldn't read %s: Is a directory", o.val)
				}
				return errf(p, "couldn't open file %s: %s", o.val, errno(err)) + 3
			}
			add(o.val, strings.TrimSuffix(string(b), "\n"))
		}
	}
	files := f.args
	if len(parser.parts) == 0 {
		if len(files) == 0 {
			_, _ = io.WriteString(p.Stderr, usageText(p))
			return 1
		}
		add("", files[0])
		files = files[1:]
	}
	parser.s = src.String()
	quiet := f.has("n") || strings.HasPrefix(parser.s, "#n\n")
	err := errors.New("script too long")
	if len(parser.s) <= maxSed {
		err = parser.parse()
	}
	if err != nil {
		errf(p, "%s", err)
		var e errSed
		if errors.As(err, &e) {
			return e.status
		}
		return 1
	}
	r := &sedRun{ctx: ctx, p: p, cmds: parser.cmds, quiet: quiet, o: stdout(p), files: map[string]*bytes.Buffer{}, ended: true, name: "-", fold: fold}
	for _, c := range r.cmds { // these exist from the start, even if nothing is written to them
		if n := or(c.write, map[bool]string{true: c.text}[c.op == 'w' || c.op == 'W']); n != "" {
			r.toFile(n, nil)
		}
	}
	defer r.o.flush()
	delim := byte('\n')
	if f.has("z") {
		delim = 0
	}
	r.delim = rune(delim)
	status := 0
	if f.has("i") || f.has("s") {
		suffix := f.get("i", "")
		if len(files) == 0 && !f.has("i") {
			files = []string{"-"}
		}
		if len(files) == 0 {
			return errf(p, "no input files") + 3
		}
		for _, name := range files {
			full := loc(p, name)
			i, err := p.FS.Stat(full)
			if name == "-" && !f.has("i") {
				i.Node, err = &vfs.Node{}, nil
			}
			if err != nil {
				status = errf(p, "can't read %s: %s", name, errno(err)) + 1
				continue
			}
			if !i.Mode.IsRegular() && f.has("i") {
				status = errf(p, "couldn't edit %s: not a regular file", name) + 3
				continue
			}
			if tmp := path.Dir(name) + "/sed" + randomName(6); f.has("i") {
				if err := p.FS.MayWrite(loc(p, tmp), false); err != nil {
					return errf(p, "couldn't open temporary file %s: %s", tmp, errno(err)) + 3
				}
			}
			rd, err := open(ctx, p, name)
			if err != nil {
				status = errf(p, "can't read %s: %s", name, errno(err)) + 1
				continue
			}
			var buf bytes.Buffer
			main := r.o
			if f.has("i") {
				r.o = &out{b: newBounded(ctx, &buf), ok: true}
			}
			r.line, r.pending, r.name, r.open = 0, nil, name, false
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
				// The new file takes the name, and other links to the old one keep what it held.
				if f.has("follow-symlinks") {
					name, _ = p.FS.Resolve(full)
				}
				_ = p.FS.Remove(loc(p, name))
				if err := save(p, name, buf.Bytes(), i.Mode, false); err != nil {
					status = errf(p, "cannot rename %s: %s", path.Dir(name)+"/sed"+randomName(6), errno(err)) + 3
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
							r.status = errf(p, "read error on %s: Is a directory", name) + 3
							return nil, false, false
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
		if err := save(p, name, b.Bytes(), umasked, false); err != nil {
			status = errf(p, "couldn't open file %s: %s", name, errno(err)) + 3
		}
	}
	if r.status != 0 {
		return r.status
	}
	return status
}

func upperByte(c byte) byte {
	if c >= 'a' && c <= 'z' {
		c -= 32
	}
	return c
}
