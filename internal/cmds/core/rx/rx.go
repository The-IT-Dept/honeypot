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

	"github.com/the-it-dept/honeypot/internal/rxsize"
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

// Options modify a pattern. Escapes also makes the syntax as strict as the C library's own, where grep is lenient.
type Options struct {
	Fold      bool // ignore case
	Multiline bool // ^ and $ match at newlines
	Escapes   bool // \n and \t mean newline and tab, as sed has it
	Word      bool // whole words only
	Line      bool // whole lines only
	Groups    int  // how many groups to capture; later ones group only
}

// Regexp is a compiled pattern.
type Regexp struct {
	Groups   int      // how many groups the pattern has
	Warnings []string // what grep says about it

	re   *regexp.Regexp
	size int          // instructions in re
	need [][]byte     // every match of re has one of these; none if nothing is known
	back *backtracker // used instead of re when it is not nil
}

// maxProgram bounds the work for each byte of input.
const maxProgram = 2000

// maxPattern is the length of a pattern before it is translated. After that, rxsize allows a quarter of it.
const maxPattern = 256 << 10

// MaxMatches is how many matches to ask for in one line.
const MaxMatches = 1 << 16

// What the tools print about a bad pattern.
var (
	errTooBig   = errors.New("Regular expression too big")           //nolint:staticcheck // the tools' own words
	errParen    = errors.New("Unmatched ( or \\(")                   //nolint:staticcheck // the tools' own words
	errClose    = errors.New("Unmatched ) or \\)")                   //nolint:staticcheck // the tools' own words
	errBracket  = errors.New("Unmatched [, [^, [:, [., or [=")       //nolint:staticcheck // the tools' own words
	errInvalid  = errors.New("Invalid regular expression")           //nolint:staticcheck // the tools' own words
	errRange    = errors.New("Invalid range end")                    //nolint:staticcheck // the tools' own words
	errClass    = errors.New("Invalid character class name")         //nolint:staticcheck // the tools' own words
	errCollate  = errors.New("Invalid collation character")          //nolint:staticcheck // the tools' own words
	errBrace    = errors.New("Unmatched \\{")                        //nolint:staticcheck // the tools' own words
	errContent  = errors.New("Invalid content of \\{\\}")            //nolint:staticcheck // the tools' own words
	errRepeat   = errors.New("Invalid preceding regular expression") //nolint:staticcheck // the tools' own words
	errTrailing = errors.New("Trailing backslash")                   //nolint:staticcheck // the tools' own words
	errRef      = errors.New("Invalid back reference")               //nolint:staticcheck // the tools' own words
	errMissing  = errors.New("missing operand")                      // awk's
	errNoGroup  = errors.New("reference to non-existent subpattern") // PCRE's, from here on
	errNoParen  = errors.New("missing closing parenthesis")
	errBehind   = errors.New("lookbehind assertion is not fixed length")

	// ErrClassSyntax is [:space:] outside a bracket expression. sed says it without a place.
	ErrClassSyntax = errors.New("character class syntax is [[:space:]], not [:space:]")
)

// Compile translates and compiles pat.
func Compile(pat string, syn Syntax, o Options) (*Regexp, error) {
	if len(pat) > maxPattern {
		return nil, errTooBig
	}
	fl := "(?s"
	if o.Fold {
		fl += "i"
	}
	if o.Multiline {
		fl += "m"
	}
	if syn == Perl {
		fl = strings.Replace(fl, "s", "", 1)
	}
	if fl += ")"; fl == "(?)" {
		fl = ""
	}
	r := &Regexp{}
	var exact, loose string // the same but for back-references
	var looks []look
	marked := false
	switch syn {
	case Fixed:
		var alts []string
		for _, l := range strings.Split(pat, "\n") {
			alts = append(alts, quote(l))
		}
		exact = strings.Join(alts, "|")
	case Perl:
		var err error
		if exact, looks, marked, err = perl(pat, fl, 0); err != nil {
			return nil, err
		}
	default:
		// grep separates alternatives with newlines; sed and awk never pass one unescaped.
		var alts, like []string
		pats := []string{pat}
		if syn != Awk && !o.Escapes {
			pats = strings.Split(pat, "\n")
		}
		refs := hasRef(pat) && syn != Awk
		for _, p := range pats {
			t := translator{in: p, ere: syn != Basic, awk: syn == Awk, esc: o.Escapes || syn == Awk, max: o.Groups, base: r.Groups}
			if refs {
				t.max = max(t.max, 9)
			}
			s, err := t.run()
			if err != nil {
				return nil, err
			}
			r.Groups += t.groups
			r.Warnings = append(r.Warnings, t.warn...)
			marked = marked || t.marked
			alts = append(alts, s)
			like = append(like, t.loosen(s))
		}
		exact, loose = strings.Join(alts, "|"), strings.Join(like, "|")
	}
	wrap := func(body string) string {
		if o.Word {
			if marked { // a mark is no character of the text
				body = `(?:^|\b)(?:` + body + `)(?:\b|$)`
			} else {
				body = words(fl, body)
			}
		}
		if o.Line {
			body = `^(?:` + body + `)$`
		}
		return fl + body
	}
	why := explain
	if syn == Perl {
		why = explainPerl
	}
	tree, err := rxsize.Parse(wrap(exact), syntax.Perl)
	if err != nil {
		return nil, why(err)
	}
	if marked {
		r.back = &backtracker{groups: tree.MaxCap(), longest: syn != Perl}
		if prog, err := syntax.Compile(tree.Simplify()); err != nil || len(prog.Inst) > maxProgram {
			return nil, errTooBig
		}
		again, err := rxsize.Parse(wrap(exact), syntax.Perl) // Simplify may have changed the first
		if err != nil {
			return nil, why(err)
		}
		r.back.n = build(again, looks)
		if syn == Perl {
			return r, nil
		}
		if tree, err = rxsize.Parse(wrap(loose), syntax.Perl); err != nil {
			return r, nil //nolint:nilerr // the hint is not needed
		}
		if prog, err := syntax.Compile(tree.Simplify()); err == nil && len(prog.Inst) <= maxProgram {
			r.back.may, _ = rxsize.Compile(wrap(loose))
		}
		return r, nil
	}
	need := rxsize.Needs(tree)
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > maxProgram {
		return nil, errTooBig
	}
	re, err := rxsize.Compile(wrap(exact))
	if err != nil {
		return nil, why(err)
	}
	if syn != Perl {
		re.Longest()
	}
	r.re, r.size = re, len(prog.Inst)
	if len(need) <= 8 {
		for _, w := range need {
			if r.need = append(r.need, []byte(w)); len(w) < 2 {
				r.need = nil // which is in nearly every line
				break
			}
		}
	}
	return r, nil
}

// words lets body match only what has no letter, digit or underscore beside it. An alternative that begins or ends
// with some other character, as /tmp does, needs the opposite of a word boundary there.
func words(fl, body string) string {
	bound, inside := [2]string{`(?:^|\b)`, `(?:\b|$)`}, [2]string{`(?:^|\B)`, `(?:\B|$)`}
	plain := bound[0] + `(?:` + body + `)` + bound[1]
	tree, err := rxsize.Parse(fl+body, syntax.Perl)
	if err != nil {
		return plain
	}
	alts, other := []*syntax.Regexp{tree}, false
	if tree.Op == syntax.OpAlternate {
		alts = tree.Sub
	}
	l := make([]string, len(alts))
	for i, a := range alts {
		ends := bound
		for k := range ends {
			if punctuated(a, k == 1) {
				ends[k], other = inside[k], true
			}
		}
		l[i] = ends[0] + `(?:` + a.String() + `)` + ends[1]
	}
	if !other {
		return plain
	}
	return strings.Join(l, "|")
}

// punctuated reports whether all that re matches begins, or ends, with a character that is not of a word.
func punctuated(re *syntax.Regexp, last bool) bool {
	pick := func(n int) int {
		if last {
			return n - 1
		}
		return 0
	}
	word := func(r rune) bool {
		return r == '_' || r < 128 && (r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z')
	}
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune) > 0 && !word(re.Rune[pick(len(re.Rune))])
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= min(re.Rune[i+1], 128); r++ {
				if word(r) {
					return false
				}
			}
		}
		return len(re.Rune) > 0
	case syntax.OpCapture, syntax.OpPlus:
		return punctuated(re.Sub[0], last)
	case syntax.OpConcat:
		return punctuated(re.Sub[pick(len(re.Sub))], last)
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if !punctuated(s, last) {
				return false
			}
		}
		return true
	}
	return false
}

// hasRef reports whether a pattern may hold a back-reference, and so needs its groups captured.
func hasRef(p string) bool {
	for i := 0; i+1 < len(p); i++ {
		if p[i] == '\\' {
			if i++; p[i] >= '1' && p[i] <= '9' {
				return true
			}
		}
	}
	return false
}

func explain(err error) error {
	var e *syntax.Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Code {
	case syntax.ErrMissingParen:
		return errParen
	case syntax.ErrMissingBracket:
		return errBracket
	case syntax.ErrInvalidCharRange:
		return errRange
	case syntax.ErrLarge, syntax.ErrNestingDepth, syntax.ErrInvalidRepeatSize:
		return errTooBig
	}
	return errRepeat
}

// explainPerl is explain in PCRE's words.
func explainPerl(err error) error {
	var e *syntax.Error
	if !errors.As(err, &e) {
		return err
	}
	s := "unrecognized character follows \\"
	switch e.Code {
	case syntax.ErrMissingParen:
		return errNoParen
	case syntax.ErrUnexpectedParen:
		s = "unmatched closing parenthesis"
	case syntax.ErrMissingBracket:
		s = "missing terminating ] for character class"
	case syntax.ErrInvalidCharRange:
		if s = "range out of order in character class"; strings.HasPrefix(e.Expr, "[:") {
			s = "unknown POSIX class name"
		}
	case syntax.ErrInvalidRepeatSize:
		s = "numbers out of order in {} quantifier"
	case syntax.ErrMissingRepeatArgument:
		s = "quantifier does not follow a repeatable item"
	case syntax.ErrInvalidPerlOp:
		s = "unrecognized character after (? or (?-"
	case syntax.ErrTrailingBackslash:
		s = "\\ at end of pattern"
	case syntax.ErrLarge, syntax.ErrNestingDepth:
		return errTooBig
	}
	return errors.New(s)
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
	base   int // groups of the patterns before this one
	groups int
	out    []byte
	last   int  // where the last atom starts in out, or -1
	rep    byte // the repetition already applied to it
	stack  []open
	marked bool       // it has back-references
	bodies [10]string // what each finished group matches
	warn   []string
}

// loosen puts what a group may match in the place of each reference to it.
func (t *translator) loosen(s string) string {
	for g := 9; g > 0 && t.marked; g-- {
		s = strings.ReplaceAll(s, mark(markRef+rune(t.base+g)), t.bodies[g])
	}
	return s
}

// leading deals with a repetition that has nothing to repeat. grep ignores it, others do not take it.
func (t *translator) leading(q string) error {
	switch {
	case t.awk:
		return errMissing
	case t.esc:
		return errRepeat
	}
	t.warn = append(t.warn, q+" at start of expression")
	return nil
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
			if t.last < 0 && !t.ere {
				t.atom(`\*`)
			} else if err := t.repeat("*"); err != nil {
				return "", err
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
			if err := t.repeat(string(c)); err != nil {
				return "", err
			}
		case t.ere && c == '{':
			if err := t.interval("}"); err != nil {
				return "", err
			}
		case t.ere && c == '|':
			if t.awk && (t.i == 1 || t.i == len(t.in) || strings.IndexByte("(|", t.in[t.i-2]) >= 0 || strings.IndexByte("|)", t.in[t.i]) >= 0) {
				return "", errMissing
			}
			t.anchor("|")
		case t.ere && c == '(':
			t.open()
		case t.ere && c == ')':
			if len(t.stack) == 0 {
				if t.esc && !t.awk {
					return "", errClose
				}
				t.atom(`\)`)
				continue
			}
			if t.awk && t.in[t.i-2] == '(' {
				return "", errMissing
			}
			t.close()
		case c == '\\':
			if t.i >= len(t.in) {
				return "", errTrailing
			}
			if err := t.escape(); err != nil {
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
		return "", errParen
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

func (t *translator) close() {
	o := t.stack[len(t.stack)-1]
	t.stack = t.stack[:len(t.stack)-1]
	t.out = append(t.out, ')')
	t.last, t.rep = o.at, 0
	if o.group < len(t.bodies) {
		body := string(t.out[o.at:])
		if !strings.HasPrefix(body, "(?:") {
			body = "(?:" + body[1:]
		}
		t.bodies[o.group] = t.loosen(body)
	}
}

// repeat applies q to the last atom. A second repetition needs its own group: in Go a*? is not (a*)?.
func (t *translator) repeat(q string) error {
	if t.last < 0 {
		show := q
		if q[0] == '{' {
			show = "{...}"
		}
		return t.leading(show)
	}
	if t.rep != 0 {
		if t.esc && !t.ere && (q == "*" || q[0] == '{') {
			return errRepeat
		}
		if t.rep == '*' || q[0] == t.rep && q[0] != '{' {
			return nil // (a*)*, (a*)+ and (a*)? are all a*
		}
		inner := string(t.out[t.last:])
		t.out = append(append(append(t.out[:t.last], "(?:"...), inner...), ')')
	}
	t.out = append(t.out, q...)
	t.rep = q[0]
	return nil
}

// interval reads {2}, {2,} or {2,3}; the brace has been read. grep -E takes what is not one as text.
func (t *translator) interval(end string) error {
	text := func(err error) error {
		if !t.ere || t.esc && !t.awk {
			return err
		}
		t.atom(`\{`)
		return nil
	}
	if t.last < 0 && !t.ere {
		t.atom(`\{`)
		return nil
	}
	j := strings.Index(t.in[t.i:], end)
	if j < 0 {
		return text(errBrace)
	}
	lo, hi, comma := strings.Cut(t.in[t.i:t.i+j], ",")
	if strings.Trim(lo+hi, "0123456789") != "" || lo+hi == "" && !comma {
		return text(errContent)
	}
	number := func(s string, def int) int {
		if s == "" {
			return def
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 1 << 20
		}
		return n
	}
	a, b := number(lo, 0), number(hi, -1)
	if a > 32767 || b > 32767 {
		return errTooBig
	}
	if b >= 0 && b < a {
		return errContent
	}
	t.i += j + len(end)
	switch {
	case !comma:
		return t.repeat(fmt.Sprintf("{%d}", a))
	case b < 0:
		return t.repeat(fmt.Sprintf("{%d,}", a))
	}
	return t.repeat(fmt.Sprintf("{%d,%d}", a, b))
}

func (t *translator) escape() error {
	c := t.in[t.i]
	t.i++
	if !t.ere {
		switch c {
		case '(':
			t.open()
			return nil
		case ')':
			if len(t.stack) == 0 {
				return errClose
			}
			t.close()
			return nil
		case '|':
			t.anchor("|")
			return nil
		case '{':
			return t.interval(`\}`)
		case '+', '?':
			if t.last < 0 {
				t.atom(`\` + string(c))
				return nil
			}
			return t.repeat(string(c))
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
		if t.bodies[c-'0'] == "" {
			return errRef
		}
		t.marked = true
		t.atom(mark(markRef + rune(t.base) + rune(c-'0')))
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
	if !awk && len(s) > 1 {
		switch s[0] {
		case 'c': // a control character
			return string(rune(upper(s[1]) ^ 0x40)), 2
		case 'o', 'd':
			base, n := 8, 1
			if s[0] == 'd' {
				base = 10
			}
			for n < 4 && n < len(s) && s[n] >= '0' && int(s[n]-'0') < base {
				n++
			}
			if n == 1 {
				return "", 0
			}
			v, _ := strconv.ParseUint(s[1:n], base, 16)
			return string(rune(v & 0xff)), n
		}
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

// bracket translates a bracket expression; the '[' has been read. A backslash in one is an ordinary character, except
// for awk, and for \n and friends in sed.
func (t *translator) bracket() (string, error) {
	if t.i == len(t.in) && !t.esc {
		return "", errInvalid
	}
	if t.rest(":") {
		if end := strings.IndexByte(t.in[t.i:], ']'); end > 1 && t.in[t.i+end-1] == ':' && !t.awk {
			return "", ErrClassSyntax
		}
	}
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
				return "", errClass
			}
			b.WriteString(c)
			t.i += end + 4
			if t.rest("-") && !t.rest("-]") {
				return "", errRange
			}
			continue
		}
		lo, err := t.member()
		if err != nil {
			return "", err
		}
		if t.rest("-") && t.i+1 < len(t.in) && t.in[t.i+1] != ']' {
			t.i++
			if t.rest("[:") {
				return "", errRange
			}
			hi, err := t.member()
			if err != nil {
				return "", err
			}
			if hi < lo {
				return "", errRange
			}
			put(lo)
			b.WriteByte('-')
			put(hi)
			continue
		}
		put(lo)
	}
}

func (t *translator) member() (rune, error) {
	if t.i >= len(t.in) {
		return 0, errBracket
	}
	for _, d := range []string{".", "="} {
		if t.rest("[" + d) {
			end := strings.Index(t.in[t.i+2:], d+"]")
			if end < 1 {
				return 0, errBracket
			}
			r, n := utf8.DecodeRuneInString(t.in[t.i+2:])
			if n != end {
				return 0, errCollate
			}
			t.i += end + 4
			return r, nil
		}
	}
	if t.in[t.i] == '\\' && t.esc && t.i+1 < len(t.in) {
		if s, n := cEscape(t.in[t.i+1:], t.awk); n > 0 {
			t.i += 1 + n
			r, _ := utf8.DecodeRuneInString(s)
			return r, nil
		}
		if t.awk {
			t.i++
		}
	}
	r, n := utf8.DecodeRuneInString(t.in[t.i:])
	t.i += n
	return r, nil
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

func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 32
	}
	return c
}
