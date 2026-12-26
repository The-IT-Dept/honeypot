package rx

import (
	"bytes"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// Go's engine has no back-references and no lookaround, because they cannot be matched in linear time. A pattern that
// uses one is matched here by backtracking instead, for no more than maxSteps steps in a line. Each such construct is
// a pair of private runes in the translated pattern, which this matcher knows and ordinary text does not hold.
const (
	markRef  = 0x10F100 // + the group
	markLook = 0x10F200 // + the index in looks
	markKeep = 0x10F300 // \K
	markEnd  = 0x10F400
)

const (
	maxSteps = 400_000
	maxNest  = 20_000
	maxLooks = 64
)

func mark(r rune) string { return "(?:" + string(r) + string(rune(markEnd)) + ")" }

// look is a lookahead or lookbehind.
type look struct {
	n              node
	behind, negate bool
}

type backtracker struct {
	n       node
	groups  int
	longest bool           // POSIX wants the longest match, Perl the first
	may     *regexp.Regexp // matches wherever n does, and in more places, or nil
}

// state is one search.
type state struct {
	b     []byte
	caps  []int
	keep  int // where \K says the match starts, or -1
	steps int
	depth int
}

// node matches at i and calls k with where the match ends, trying other ways while k says no.
type node func(s *state, i int, k func(int) bool) bool

func (s *state) spend() bool { s.steps++; return s.steps <= maxSteps }

// find is the first match at or after at, as the offsets of its groups. steps counts the work of a whole line.
func (t *backtracker) find(b []byte, at int, steps *int) []int {
	s := &state{b: b, caps: make([]int, 2*t.groups+2), steps: *steps}
	defer func() { *steps = s.steps }()
	for at <= len(b) && s.steps <= maxSteps {
		if t.may != nil {
			// Text before at still counts for ^ and \b, so the hint is only taken from the start of a line.
			if at == 0 {
				m := t.may.FindIndex(b)
				if m == nil {
					return nil
				}
				at = m[0]
			}
		}
		for i := range s.caps {
			s.caps[i] = -1
		}
		s.keep = -1
		var best []int
		t.n(s, at, func(end int) bool {
			if best != nil && end <= best[1] {
				return false
			}
			best = append(best[:0], s.caps...)
			best[0], best[1] = at, end
			if s.keep >= 0 {
				best[0] = s.keep
			}
			return !t.longest || end == len(b)
		})
		if best != nil {
			return best
		}
		if at == len(b) {
			break
		}
		_, n := utf8.DecodeRune(b[at:])
		at += n
	}
	return nil
}

func (t *backtracker) all(b []byte, most int) [][]int {
	var l [][]int
	last, steps := -1, 0
	for at := 0; at <= len(b) && (most < 0 || len(l) < most); {
		m := t.find(b, at, &steps)
		if m == nil {
			break
		}
		if m[1] > m[0] || m[1] != last { // an empty match right after another does not count
			l = append(l, m)
		}
		last = m[1]
		if at = m[1]; m[1] == m[0] {
			if at == len(b) {
				break
			}
			_, n := utf8.DecodeRune(b[at:])
			at += n
		}
	}
	return l
}

// build turns a parsed pattern into nodes. It never fails: Compile has bounded the size of the tree.
func build(re *syntax.Regexp, looks []look) node {
	fold := re.Flags&syntax.FoldCase != 0
	switch re.Op {
	case syntax.OpNoMatch:
		return func(*state, int, func(int) bool) bool { return false }
	case syntax.OpLiteral:
		return literal(re.Rune, fold, looks)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		one := single(re)
		return func(s *state, i int, k func(int) bool) bool {
			n := one(s.b, i)
			return n > 0 && s.spend() && k(i+n)
		}
	case syntax.OpBeginLine:
		return assert(func(b []byte, i int) bool { return i == 0 || b[i-1] == '\n' })
	case syntax.OpEndLine:
		return assert(func(b []byte, i int) bool { return i == len(b) || b[i] == '\n' })
	case syntax.OpBeginText:
		return assert(func(_ []byte, i int) bool { return i == 0 })
	case syntax.OpEndText:
		return assert(func(b []byte, i int) bool { return i == len(b) })
	case syntax.OpWordBoundary:
		return assert(boundary)
	case syntax.OpNoWordBoundary:
		return assert(func(b []byte, i int) bool { return !boundary(b, i) })
	case syntax.OpCapture:
		in, g := build(re.Sub[0], looks), 2*re.Cap
		return func(s *state, i int, k func(int) bool) bool {
			if g+1 >= len(s.caps) {
				return in(s, i, k)
			}
			was := [2]int{s.caps[g], s.caps[g+1]}
			if in(s, i, func(j int) bool {
				before := [2]int{s.caps[g], s.caps[g+1]}
				s.caps[g], s.caps[g+1] = i, j
				if k(j) {
					return true
				}
				s.caps[g], s.caps[g+1] = before[0], before[1]
				return false
			}) {
				return true
			}
			s.caps[g], s.caps[g+1] = was[0], was[1]
			return false
		}
	case syntax.OpStar:
		return repeat(re.Sub[0], 0, -1, re.Flags&syntax.NonGreedy != 0, looks)
	case syntax.OpPlus:
		return repeat(re.Sub[0], 1, -1, re.Flags&syntax.NonGreedy != 0, looks)
	case syntax.OpQuest:
		return repeat(re.Sub[0], 0, 1, re.Flags&syntax.NonGreedy != 0, looks)
	case syntax.OpRepeat:
		return repeat(re.Sub[0], re.Min, re.Max, re.Flags&syntax.NonGreedy != 0, looks)
	case syntax.OpConcat:
		var l []node
		for _, x := range re.Sub {
			l = append(l, build(x, looks))
		}
		return sequence(l)
	case syntax.OpAlternate:
		var l []node
		for _, x := range re.Sub {
			l = append(l, build(x, looks))
		}
		return func(s *state, i int, k func(int) bool) bool {
			for _, n := range l {
				if s.spend() && n(s, i, k) {
					return true
				}
			}
			return false
		}
	}
	return func(_ *state, i int, k func(int) bool) bool { return k(i) }
}

func sequence(l []node) node {
	if len(l) == 1 {
		return l[0]
	}
	var from func(s *state, n, i int, k func(int) bool) bool
	from = func(s *state, n, i int, k func(int) bool) bool {
		if n == len(l) {
			return k(i)
		}
		return l[n](s, i, func(j int) bool { return from(s, n+1, j, k) })
	}
	return func(s *state, i int, k func(int) bool) bool { return from(s, 0, i, k) }
}

func assert(ok func(b []byte, i int) bool) node {
	return func(s *state, i int, k func(int) bool) bool { return ok(s.b, i) && k(i) }
}

func boundary(b []byte, i int) bool {
	word := func(i int) bool {
		return i >= 0 && i < len(b) && (b[i] == '_' || b[i] >= '0' && b[i] <= '9' || b[i]|0x20 >= 'a' && b[i]|0x20 <= 'z')
	}
	return word(i-1) != word(i)
}

func literal(rs []rune, fold bool, looks []look) node {
	var l []node
	var text []byte
	flush := func() {
		if len(text) == 0 {
			return
		}
		t := text
		text = nil
		l = append(l, func(s *state, i int, k func(int) bool) bool {
			if fold {
				j := i
				for _, r := range string(t) {
					c, n := utf8.DecodeRune(s.b[min(j, len(s.b)):])
					if n == 0 || !sameRune(r, c) {
						return false
					}
					j += n
				}
				return s.spend() && k(j)
			}
			return bytes.HasPrefix(s.b[i:], t) && s.spend() && k(i+len(t))
		})
	}
	for n := 0; n < len(rs); n++ {
		r := rs[n]
		if n+1 == len(rs) || rs[n+1] != markEnd || r < markRef || r > markKeep {
			text = utf8.AppendRune(text, r)
			continue
		}
		n++
		flush()
		switch {
		case r == markKeep:
			l = append(l, func(s *state, i int, k func(int) bool) bool {
				was := s.keep
				s.keep = i
				if k(i) {
					return true
				}
				s.keep = was
				return false
			})
		case r >= markLook:
			if int(r-markLook) < len(looks) {
				l = append(l, looks[r-markLook].match)
			}
		default:
			l = append(l, backref(int(r-markRef), fold))
		}
	}
	flush()
	return sequence(l)
}

func backref(g int, fold bool) node {
	return func(s *state, i int, k func(int) bool) bool {
		if 2*g+1 >= len(s.caps) || s.caps[2*g] < 0 {
			return false
		}
		t := s.b[s.caps[2*g]:s.caps[2*g+1]]
		if len(s.b)-i < len(t) || !bytes.Equal(s.b[i:i+len(t)], t) && (!fold || !bytes.EqualFold(s.b[i:i+len(t)], t)) {
			return false
		}
		s.steps += len(t) / 16
		return s.spend() && k(i+len(t))
	}
}

func (l look) match(s *state, i int, k func(int) bool) bool {
	hit := false
	if l.behind { // from the nearest start to the furthest; what it matches is short
		for j := i; j >= max(0, i-255) && !hit && s.spend(); j-- {
			hit = l.n(s, j, func(e int) bool { return e == i })
		}
	} else {
		hit = l.n(s, i, func(int) bool { return true })
	}
	return hit != l.negate && k(i)
}

// single matches one character, returning its length or 0.
func single(re *syntax.Regexp) func(b []byte, i int) int {
	return func(b []byte, i int) int {
		if i >= len(b) {
			return 0
		}
		r, n := utf8.DecodeRune(b[i:])
		switch re.Op {
		case syntax.OpAnyChar:
			return n
		case syntax.OpAnyCharNotNL:
			if r == '\n' {
				return 0
			}
			return n
		}
		for j := 0; j < len(re.Rune); j += 2 {
			if r >= re.Rune[j] && r <= re.Rune[j+1] {
				return n
			}
		}
		return 0
	}
}

func repeat(re *syntax.Regexp, lo, hi int, lazy bool, looks []look) node {
	if hi < 0 {
		hi = 1 << 30
	}
	if re.Op == syntax.OpCharClass || re.Op == syntax.OpAnyChar || re.Op == syntax.OpAnyCharNotNL ||
		re.Op == syntax.OpLiteral && len(re.Rune) == 1 && re.Flags&syntax.FoldCase == 0 && re.Rune[0] < utf8.RuneSelf {
		one := single(re)
		if re.Op == syntax.OpLiteral {
			c := byte(re.Rune[0])
			one = func(b []byte, i int) int {
				if i < len(b) && b[i] == c {
					return 1
				}
				return 0
			}
		}
		return run(one, lo, hi, lazy)
	}
	in := build(re, looks)
	var more func(s *state, n, i int, k func(int) bool) bool
	more = func(s *state, n, i int, k func(int) bool) bool {
		if s.depth >= maxNest || !s.spend() {
			return false
		}
		again := func() bool {
			if n >= hi {
				return false
			}
			s.depth++
			defer func() { s.depth-- }()
			return in(s, i, func(j int) bool {
				if j == i && n >= lo { // an empty turn leads nowhere new
					return false
				}
				return more(s, n+1, j, k)
			})
		}
		if n < lo {
			return again()
		}
		if lazy {
			return k(i) || again()
		}
		return again() || k(i)
	}
	return func(s *state, i int, k func(int) bool) bool { return more(s, 0, i, k) }
}

// run repeats a single character without nesting a call for each.
func run(one func(b []byte, i int) int, lo, hi int, lazy bool) node {
	return func(s *state, i int, k func(int) bool) bool {
		n := 0
		for ; n < lo; n++ {
			w := one(s.b, i)
			if w == 0 {
				return false
			}
			i += w
		}
		if lazy {
			for {
				if !s.spend() {
					return false
				}
				if k(i) {
					return true
				}
				w := one(s.b, i)
				if n++; w == 0 || n > hi {
					return false
				}
				i += w
			}
		}
		from := i
		for ; n < hi; n++ {
			w := one(s.b, i)
			if w == 0 {
				break
			}
			i += w
		}
		s.steps += (i - from) / 16
		for {
			if !s.spend() {
				return false
			}
			if k(i) {
				return true
			}
			if i == from {
				return false
			}
			for i--; i > from && !utf8.RuneStart(s.b[i]); i-- {
			}
		}
	}
}

func sameRune(a, b rune) bool {
	for r := unicode.SimpleFold(a); r != a; r = unicode.SimpleFold(r) {
		if r == b {
			return true
		}
	}
	return a == b
}

// The methods the commands use, for both engines.

// reach is as much of a text as may be gone through, which for all but long ones is the whole.
func (r *Regexp) reach(n int) int { return rxsize.Reach(r.size, n) }

// Match reports whether b holds a match.
func (r *Regexp) Match(b []byte) bool {
	if r.back != nil {
		return r.back.find(b, 0, new(int)) != nil
	}
	b = b[:r.reach(len(b))]
	return (r.need == nil || slices.ContainsFunc(r.need, func(w []byte) bool { return bytes.Contains(b, w) })) && r.re.Match(b)
}

// MatchString is Match for a string.
func (r *Regexp) MatchString(s string) bool {
	if r.back != nil {
		return r.Match([]byte(s))
	}
	return r.re.MatchString(s[:r.reach(len(s))])
}

// FindSubmatchIndex returns the offsets of the first match and of its groups.
func (r *Regexp) FindSubmatchIndex(b []byte) []int {
	if r.back != nil {
		return r.back.find(b, 0, new(int))
	}
	return r.re.FindSubmatchIndex(b[:r.reach(len(b))])
}

// FindIndex returns the offsets of the first match.
func (r *Regexp) FindIndex(b []byte) []int { return head(r.FindSubmatchIndex(b)) }

// FindStringIndex is FindIndex for a string.
func (r *Regexp) FindStringIndex(s string) []int {
	if r.back != nil {
		return head(r.back.find([]byte(s), 0, new(int)))
	}
	return r.re.FindStringIndex(s[:r.reach(len(s))])
}

// FindStringSubmatch returns the text of the first match and of its groups.
func (r *Regexp) FindStringSubmatch(s string) []string {
	if r.back == nil {
		return r.re.FindStringSubmatch(s[:r.reach(len(s))])
	}
	m := r.back.find([]byte(s), 0, new(int))
	if m == nil {
		return nil
	}
	l := make([]string, len(m)/2)
	for i := range l {
		if m[2*i] >= 0 {
			l[i] = s[m[2*i]:m[2*i+1]]
		}
	}
	return l
}

// FindAllSubmatchIndex returns up to n matches with their groups, and no more than rxsize.Ask, also if n is negative.
func (r *Regexp) FindAllSubmatchIndex(b []byte, n int) [][]int {
	if r.back != nil {
		return r.back.all(b, rxsize.Most(r.back.groups, n))
	}
	b = b[:r.reach(len(b))]
	if n = rxsize.Most(r.re.NumSubexp(), n); len(b) > rxsize.Short {
		n, _ = rxsize.Ask(r.re, string(b), n)
	}
	return r.re.FindAllSubmatchIndex(b, n)
}

// FindStringSubmatchIndex is FindSubmatchIndex for a string.
func (r *Regexp) FindStringSubmatchIndex(s string) []int {
	if r.back != nil {
		return r.back.find([]byte(s), 0, new(int))
	}
	return r.re.FindStringSubmatchIndex(s[:r.reach(len(s))])
}

// FindAllStringSubmatchIndex is FindAllSubmatchIndex for a string.
func (r *Regexp) FindAllStringSubmatchIndex(s string, n int) [][]int {
	if r.back != nil {
		return r.FindAllSubmatchIndex([]byte(s), n)
	}
	s = s[:r.reach(len(s))]
	n, _ = rxsize.Ask(r.re, s, n)
	return r.re.FindAllStringSubmatchIndex(s, n)
}

// FindAllStringIndex is FindAllSubmatchIndex for a string, without the groups.
func (r *Regexp) FindAllStringIndex(s string, n int) [][]int {
	if r.back == nil {
		s = s[:r.reach(len(s))]
		n, _ = rxsize.Ask(r.re, s, n)
		return r.re.FindAllStringIndex(s, n)
	}
	l := r.back.all([]byte(s), rxsize.Most(r.back.groups, n))
	for i := range l {
		l[i] = head(l[i])
	}
	return l
}

func head(m []int) []int {
	if m == nil {
		return nil
	}
	return m[:2]
}

// perl prepares a Perl pattern: lookaround, back-references and \K become marks, and the little else that Go spells
// otherwise is rewritten.
func perl(p string, fl string, depth int) (string, []look, bool, error) {
	var b strings.Builder
	var looks []look
	marked := false
	class := false
	groups := groupNames(p)
	for i := 0; i < len(p); i++ {
		rest := p[i:]
		switch {
		case p[i] == '\\' && i+1 < len(p):
			c := p[i+1]
			switch {
			case class:
			case c == 'K':
				b.WriteString(mark(markKeep))
				marked = true
				i++
				continue
			case c >= '1' && c <= '9':
				if int(c-'0') >= len(groups) {
					return "", nil, false, errNoGroup
				}
				b.WriteString(mark(markRef + rune(c-'0')))
				marked = true
				i++
				continue
			case (c == 'k' || c == 'g') && i+2 < len(p) && strings.IndexByte("<{'", p[i+2]) >= 0:
				if e := strings.IndexAny(p[i+3:], ">}'"); e > 0 {
					name := p[i+3 : i+3+e]
					for g, n := range groups {
						if g > 0 && (n == name || len(name) == 1 && int(name[0]-'0') == g) {
							b.WriteString(mark(markRef + rune(g)))
							marked, name = true, ""
							break
						}
					}
					if name != "" {
						return "", nil, false, errNoGroup
					}
					i += 3 + e
					continue
				}
			case c == 'h':
				b.WriteString(`[ \t]`)
				i++
				continue
			case c == 'R':
				b.WriteString(`(?:\r\n|\n|\r)`)
				i++
				continue
			case c == 'Z':
				b.WriteString(`\z`)
				i++
				continue
			}
			b.WriteString(p[i : i+2])
			i++
		case class:
			class = p[i] != ']'
			b.WriteByte(p[i])
		case p[i] == '[':
			class = true
			b.WriteByte('[')
			for _, x := range []string{"^", "]"} { // a ] that comes first is a member
				if strings.HasPrefix(p[i+1:], x) {
					if x == "]" {
						b.WriteByte('\\')
					}
					b.WriteString(x)
					i++
				}
			}
		case hasAny(rest, "(?=", "(?!", "(?<=", "(?<!"):
			e := closing(p, i)
			if e < 0 {
				return "", nil, false, errNoParen
			}
			l := look{behind: p[i+2] == '<'}
			from := i + 3
			if l.behind {
				from++
			}
			l.negate = p[from-1] == '!'
			if len(looks) >= maxLooks || depth > 3 {
				return "", nil, false, errTooBig
			}
			body := p[from:e]
			if l.behind && strings.ContainsAny(strings.ReplaceAll(body, `\`, ""), "*+") {
				return "", nil, false, errBehind
			}
			src, more, _, err := perl(body, fl, depth+1)
			if err != nil {
				return "", nil, false, err
			}
			tree, err := rxsize.Parse(fl+"(?:"+strings.NewReplacer(`\(`, `\(`, "(?", "(?", "(", "(?:").Replace(src)+")", syntax.Perl)
			if err != nil {
				return "", nil, false, explainPerl(err)
			}
			l.n = build(tree, more)
			looks = append(looks, l)
			b.WriteString(mark(markLook + rune(len(looks)-1)))
			marked = true
			i = e
		case strings.HasPrefix(rest, "(?>"): // atomic: it only gives up sooner
			b.WriteString("(?:")
			i += 2
		case p[i] == '+' && i > 0 && strings.IndexByte("*+?}", p[i-1]) >= 0 && (i < 2 || p[i-2] != '\\'): // possessive
		default:
			b.WriteByte(p[i])
		}
	}
	return b.String(), looks, marked, nil
}

func hasAny(s string, l ...string) bool {
	for _, x := range l {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

// groupNames lists the capturing groups of a Perl pattern, "" for one with no name. The first is the whole match.
func groupNames(p string) []string {
	l := []string{""}
	class := false
	for i := 0; i < len(p); i++ {
		switch {
		case p[i] == '\\':
			i++
		case class:
			class = p[i] != ']'
		case p[i] == '[':
			class = true
		case p[i] == '(' && !strings.HasPrefix(p[i:], "(?"):
			l = append(l, "")
		case p[i] == '(' && hasAny(p[i:], "(?<", "(?P<", "(?'") && !hasAny(p[i:], "(?<=", "(?<!"):
			from := i + strings.IndexAny(p[i:], "<'") + 1
			if e := strings.IndexAny(p[from:], ">'"); e > 0 {
				l = append(l, p[from:from+e])
			}
		}
	}
	return l
}
