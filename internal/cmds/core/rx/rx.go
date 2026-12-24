// Package rx turns the regular expressions of grep, sed and awk into Go's. Go's engine runs in linear time, so no
// pattern an attacker writes can stall it, and Compile refuses programs too large to run quickly.
package rx

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Syntax is a dialect.
type Syntax int

// The dialects.
const (
	Basic    Syntax = iota // grep, sed
	Extended               // grep -E, sed -E
	Awk                    // extended, with C escapes everywhere
	Fixed                  // grep -F
	Perl                   // grep -P, approximately
)

// Options modify a pattern.
type Options struct {
	Fold      bool // ignore case
	Multiline bool // ^ and $ match at newlines
	Escapes   bool // \n and \t mean newline and tab, as sed has it
	Word      bool // whole words only
	Line      bool // whole lines only
	Groups    int  // how many groups to capture; later ones group only
}

// Regexp is a compiled pattern. Report is the group whose span is the match to show: 0, or 1 when the Perl
// translation had to consume text that \K or a lookaround would not.
type Regexp struct {
	*regexp.Regexp
	Report int
	Groups int // how many groups the pattern has
}

// maxProgram bounds the work for each byte of input.
const maxProgram = 2000

// MaxMatches is how many matches to ask for in one line.
const MaxMatches = 1 << 16

var errTooBig = errors.New("Regular expression too big") //nolint:staticcheck // the text the tools print

// Compile translates and compiles pat.
func Compile(pat string, syn Syntax, o Options) (*Regexp, error) {
	var body string
	report, groups := 0, 0
	switch syn {
	case Fixed:
		var alts []string
		for _, l := range strings.Split(pat, "\n") {
			alts = append(alts, quote(l))
		}
		body = strings.Join(alts, "|")
	case Perl:
		body, report = perl(pat)
	default:
		// grep separates alternatives with newlines; sed and awk never pass one unescaped.
		var alts []string
		pats := []string{pat}
		if syn != Awk && !o.Escapes {
			pats = strings.Split(pat, "\n")
		}
		for _, p := range pats {
			t := translator{in: p, ere: syn != Basic, awk: syn == Awk, esc: o.Escapes || syn == Awk, max: o.Groups}
			s, err := t.run()
			if err != nil {
				return nil, err
			}
			groups = max(groups, t.groups)
			alts = append(alts, s)
		}
		body = strings.Join(alts, "|")
	}
	if o.Word {
		body = `(?:^|\b)(?:` + body + `)(?:\b|$)`
	}
	if o.Line {
		body = `^(?:` + body + `)$`
	}
	fl := "(?s"
	if o.Fold {
		fl += "i"
	}
	if o.Multiline {
		fl += "m"
	}
	src := fl + ")" + body
	tree, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil, explain(err)
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > maxProgram {
		return nil, errTooBig
	}
	re, err := regexp.Compile(src)
	if err != nil {
		return nil, explain(err)
	}
	if syn != Perl {
		re.Longest()
	}
	return &Regexp{Regexp: re, Report: report, Groups: groups}, nil
}

func explain(err error) error {
	var e *syntax.Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Code {
	case syntax.ErrMissingParen:
		return errors.New("Unmatched ( or \\(") //nolint:staticcheck // the text the tools print
	case syntax.ErrMissingBracket:
		return errors.New("Unmatched [, [^, [:, [., or [=") //nolint:staticcheck // the text the tools print
	case syntax.ErrInvalidCharRange:
		return errors.New("Invalid range end") //nolint:staticcheck // the text the tools print
	case syntax.ErrLarge, syntax.ErrNestingDepth:
		return errTooBig
	}
	return errors.New("Invalid preceding regular expression") //nolint:staticcheck // the text the tools print
}

// quote makes text literal. Bytes that are not UTF-8 can only be matched as "some invalid byte".
func quote(s string) string { return regexp.QuoteMeta(strings.ToValidUTF8(s, "\uFFFD")) }

type translator struct {
	in     string
	i      int
	ere    bool
	awk    bool
	esc    bool
	max    int
	groups int
	out    []byte
	last   int  // where the last atom starts in out, or -1
	rep    byte // the repetition already applied to it
	stack  []open
}

type open struct {
	at    int
	group int
}

var classes = map[string]string{"alpha": "[:alpha:]", "digit": "[:digit:]", "alnum": "[:alnum:]", "upper": "[:upper:]",
	"lower": "[:lower:]", "space": "[:space:]", "blank": "[:blank:]", "punct": "[:punct:]", "print": "[:print:]",
	"graph": "[:graph:]", "cntrl": "[:cntrl:]", "xdigit": "[:xdigit:]"}

func (t *translator) atom(s string) {
	t.last, t.rep = len(t.out), 0
	t.out = append(t.out, s...)
}

func (t *translator) anchor(s string) {
	t.out = append(t.out, s...)
	t.last = -1
}

func (t *translator) rest(s string) bool { return strings.HasPrefix(t.in[t.i:], s) }

func (t *translator) run() (string, error) {
	t.last = -1
	var bodies [10]string // what each group matches, for back-references
	for t.i < len(t.in) {
		c := t.in[t.i]
		if c >= utf8.RuneSelf {
			_, n := utf8.DecodeRuneInString(t.in[t.i:])
			t.atom(quote(t.in[t.i : t.i+n]))
			t.i += n
			continue
		}
		t.i++
		switch {
		case c == '[':
			s, err := t.bracket()
			if err != nil {
				return "", err
			}
			t.atom(s)
		case c == '.':
			t.atom(".")
		case c == '*':
			if t.last < 0 {
				t.atom(`\*`)
			} else {
				t.repeat("*")
			}
		case c == '^':
			if t.ere || t.i == 1 || strings.HasSuffix(t.in[:t.i-1], `\(`) || strings.HasSuffix(t.in[:t.i-1], `\|`) {
				t.anchor("^")
			} else {
				t.atom(`\^`)
			}
		case c == '$':
			if t.ere || t.i == len(t.in) || t.rest(`\)`) || t.rest(`\|`) {
				t.anchor("$")
			} else {
				t.atom(`\$`)
			}
		case t.ere && (c == '+' || c == '?'):
			if t.last < 0 {
				t.atom(`\` + string(c))
			} else {
				t.repeat(string(c))
			}
		case t.ere && c == '{':
			t.interval("}")
		case t.ere && c == '|':
			t.anchor("|")
		case t.ere && c == '(':
			t.open()
		case t.ere && c == ')':
			if len(t.stack) == 0 {
				if t.awk {
					return "", errors.New("Unmatched ) or \\)") //nolint:staticcheck // the text the tools print
				}
				t.atom(`\)`)
				continue
			}
			t.close(&bodies)
		case c == '\\':
			if t.i >= len(t.in) {
				return "", errors.New("Trailing backslash") //nolint:staticcheck // the text the tools print
			}
			if err := t.escape(&bodies); err != nil {
				return "", err
			}
		default:
			t.atom(quote(string(c)))
		}
		if len(t.out) > 1<<16 {
			return "", errTooBig
		}
	}
	if len(t.stack) > 0 {
		return "", errors.New("Unmatched ( or \\(") //nolint:staticcheck // the text the tools print
	}
	return string(t.out), nil
}

func (t *translator) open() {
	t.groups++
	t.stack = append(t.stack, open{len(t.out), t.groups})
	if t.groups <= t.max {
		t.out = append(t.out, '(')
	} else {
		t.out = append(t.out, "(?:"...)
	}
	t.last = -1
}

func (t *translator) close(bodies *[10]string) {
	o := t.stack[len(t.stack)-1]
	t.stack = t.stack[:len(t.stack)-1]
	t.out = append(t.out, ')')
	t.last, t.rep = o.at, 0
	if o.group < len(bodies) {
		body := string(t.out[o.at:])
		if !strings.HasPrefix(body, "(?:") {
			body = "(?:" + body[1:]
		}
		bodies[o.group] = body
	}
}

// repeat applies q to the last atom. A second repetition needs its own group: in Go a*? is not (a*)?.
func (t *translator) repeat(q string) {
	if t.rep != 0 {
		if t.rep == '*' || q[0] == t.rep {
			return // (a*)*, (a*)+ and (a*)? are all a*
		}
		inner := string(t.out[t.last:])
		t.out = append(append(append(t.out[:t.last], "(?:"...), inner...), ')')
	}
	t.out = append(t.out, q...)
	t.rep = q[0]
}

func (t *translator) interval(end string) {
	j := strings.Index(t.in[t.i:], end)
	if j < 0 || t.last < 0 {
		t.atom(`\{`)
		return
	}
	lo, hi, comma := strings.Cut(t.in[t.i:t.i+j], ",")
	if lo == "" && comma {
		lo = "0"
	}
	a, err := strconv.ParseUint(lo, 10, 16)
	b, err2 := a, error(nil)
	if hi != "" {
		b, err2 = strconv.ParseUint(hi, 10, 16)
	}
	if err != nil || err2 != nil || b < a {
		t.atom(`\{`)
		return
	}
	t.i += j + len(end)
	switch {
	case !comma:
		t.repeat(fmt.Sprintf("{%d}", a))
	case hi == "":
		t.repeat(fmt.Sprintf("{%d,}", a))
	default:
		t.repeat(fmt.Sprintf("{%d,%d}", a, b))
	}
}

func (t *translator) escape(bodies *[10]string) error {
	c := t.in[t.i]
	t.i++
	if !t.ere {
		switch c {
		case '(':
			t.open()
			return nil
		case ')':
			if len(t.stack) == 0 {
				return errors.New("Unmatched ) or \\)") //nolint:staticcheck // the text the tools print
			}
			t.close(bodies)
			return nil
		case '|':
			t.anchor("|")
			return nil
		case '{':
			t.interval(`\}`)
			return nil
		case '+', '?':
			if t.last < 0 {
				t.atom(`\` + string(c))
			} else {
				t.repeat(string(c))
			}
			return nil
		}
	}
	if t.esc {
		if s, n := cEscape(t.in[t.i-1:], t.awk); n > 0 {
			t.i += n - 1
			t.atom(quote(s))
			return nil
		}
	}
	switch c {
	case 'w':
		t.atom(`[0-9A-Za-z_]`)
	case 'W':
		t.atom(`[^0-9A-Za-z_]`)
	case 's':
		t.atom(`[[:space:]]`)
	case 'S':
		t.atom(`[^[:space:]]`)
	case 'b', '<', '>':
		t.anchor(`\b`)
	case 'B':
		t.anchor(`\B`)
	case '`':
		t.anchor(`\A`)
	case '\'':
		t.anchor(`\z`)
	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if t.awk {
			t.atom(quote(string(c)))
			return nil
		}
		b := bodies[c-'0']
		if b == "" {
			return errors.New("Invalid back reference") //nolint:staticcheck // the text the tools print
		}
		t.atom(b) // Go has no back-references: anything the group could match is accepted
	default:
		_, n := utf8.DecodeRuneInString(t.in[t.i-1:])
		t.atom(quote(t.in[t.i-1 : t.i-1+n]))
		t.i += n - 1
	}
	return nil
}

// cEscape decodes the escape whose letter starts s, returning how many bytes it took, or 0 if it is not one.
func cEscape(s string, awk bool) (string, int) {
	switch s[0] {
	case 'n':
		return "\n", 1
	case 't':
		return "\t", 1
	case 'r':
		return "\r", 1
	case 'f':
		return "\f", 1
	case 'v':
		return "\v", 1
	case 'a':
		return "\a", 1
	case 'x':
		n := 1
		for n < 3 && n < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[n]) >= 0 {
			n++
		}
		if n == 1 {
			return "", 0
		}
		v, _ := strconv.ParseUint(s[1:n], 16, 8)
		return string(rune(v)), n
	}
	if awk && s[0] >= '0' && s[0] <= '7' {
		n := 1
		for n < 3 && n < len(s) && s[n] >= '0' && s[n] <= '7' {
			n++
		}
		v, _ := strconv.ParseUint(s[:n], 8, 16)
		return string(rune(v & 0xff)), n
	}
	return "", 0
}

var errBracket = errors.New("Unmatched [, [^, [:, [., or [=") //nolint:staticcheck // the text the tools print

// bracket translates a bracket expression; the '[' has been read. A backslash in one is an ordinary character, except
// for awk, and for \n and friends in sed.
func (t *translator) bracket() (string, error) {
	var b strings.Builder
	b.WriteByte('[')
	if t.i < len(t.in) && t.in[t.i] == '^' {
		b.WriteByte('^')
		t.i++
	}
	put := func(r rune) { fmt.Fprintf(&b, `\x{%X}`, r) }
	for first := true; ; first = false {
		if t.i >= len(t.in) {
			return "", errBracket
		}
		if t.in[t.i] == ']' && !first {
			t.i++
			b.WriteByte(']')
			return b.String(), nil
		}
		if t.rest("[:") {
			end := strings.Index(t.in[t.i+2:], ":]")
			if end < 0 {
				return "", errBracket
			}
			c, ok := classes[t.in[t.i+2:t.i+2+end]]
			if !ok {
				return "", errors.New("Invalid character class name") //nolint:staticcheck // the text the tools print
			}
			b.WriteString(c)
			t.i += end + 4
			continue
		}
		lo, ok := t.member()
		if !ok {
			return "", errBracket
		}
		if t.rest("-") && t.i+1 < len(t.in) && t.in[t.i+1] != ']' {
			t.i++
			hi, ok := t.member()
			if !ok {
				return "", errBracket
			}
			if hi < lo {
				return "", errors.New("Invalid range end") //nolint:staticcheck // the text the tools print
			}
			put(lo)
			b.WriteByte('-')
			put(hi)
			continue
		}
		put(lo)
	}
}

func (t *translator) member() (rune, bool) {
	if t.i >= len(t.in) {
		return 0, false
	}
	for _, d := range []string{".", "="} {
		if t.rest("[" + d) {
			end := strings.Index(t.in[t.i+2:], d+"]")
			if end < 1 {
				return 0, false
			}
			r, _ := utf8.DecodeRuneInString(t.in[t.i+2:])
			t.i += end + 4
			return r, true
		}
	}
	if t.in[t.i] == '\\' && t.esc && t.i+1 < len(t.in) {
		if s, n := cEscape(t.in[t.i+1:], t.awk); n > 0 {
			t.i += 1 + n
			r, _ := utf8.DecodeRuneInString(s)
			return r, true
		}
		if t.awk {
			t.i++
		}
	}
	r, n := utf8.DecodeRuneInString(t.in[t.i:])
	t.i += n
	return r, true
}

// perl rewrites the parts of a Perl pattern that Go lacks and scripts use: \K, a lookbehind at the start and a
// lookahead at the end. Each becomes ordinary text around a group, and the group is what the caller reports.
func perl(p string) (string, int) {
	pre, post := "", ""
	if i := strings.Index(p, `\K`); i >= 0 && (i == 0 || p[i-1] != '\\') {
		pre, p = p[:i], p[i+2:]
	} else if strings.HasPrefix(p, "(?<=") {
		if e := closing(p, 0); e > 0 {
			pre, p = p[4:e], p[e+1:]
		}
	}
	if i := strings.LastIndex(p, "(?="); i >= 0 && closing(p, i) == len(p)-1 {
		p, post = p[:i], p[i+3:len(p)-1]
	}
	if pre == "" && post == "" {
		return p, 0
	}
	if strings.Contains(pre, "(") {
		pre = strings.NewReplacer(`\(`, `\(`, "(?", "(?", "(", "(?:").Replace(pre)
	}
	return "(?:" + pre + ")(" + p + ")(?:" + post + ")", 1
}

// closing finds the parenthesis that ends the group opening at i, or -1.
func closing(p string, i int) int {
	depth, class := 0, false
	for ; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}
