package shell

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Shell patterns: * ? [set] and, where they are on, ?(a|b) *(…) +(…) @(…) !(…). A backslash makes the next character
// ordinary. Text is matched a character at a time; a byte that is not UTF-8 is a character of its own.

type matcher struct {
	fold    bool // ignore case
	extglob bool
	bytes   bool // a character is a byte
	work    int  // what is left to spend
}

func (r *runner) matcher(extglob bool) matcher {
	return matcher{fold: r.opts.nocasematch, extglob: extglob, bytes: r.narrow(), work: maxMatch}
}

// char is the first character of s and its size.
func (m *matcher) char(s string) (rune, int) {
	if m.bytes && s != "" && s[0] >= utf8.RuneSelf {
		return utf8.RuneError, 1
	}
	return utf8.DecodeRuneInString(s)
}

// inside reports whether s[i] is in the middle of a character.
func (m *matcher) inside(s string, i int) bool {
	return i > 0 && i < len(s) && !m.bytes && !utf8.RuneStart(s[i])
}

// match tests the whole of s.
func (r *runner) match(pat, s string) bool {
	m := r.matcher(true)
	return m.match(pat, s)
}

// hasMeta reports whether pat is more than literal text.
func hasMeta(pat string, extglob bool) bool {
	last := strings.LastIndexByte(pat, ']')
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		case '[':
			if last > i {
				return true
			}
		case '+', '@', '!':
			if extglob && i+1 < len(pat) && pat[i+1] == '(' {
				return true
			}
		}
	}
	return false
}

func (m *matcher) match(p, s string) bool {
	// starP and starS are where to go on after the last *, giving it one more character.
	starP, starS := "", ""
	star := false
	for {
		if m.work--; m.work < 0 {
			return false
		}
		if len(p) > 1 && p[1] == '(' && m.extglob && strings.IndexByte("?*+@!", p[0]) >= 0 {
			if end := closeGroup(p, 1, &m.work); end > 0 {
				if m.group(p[0], alternatives(p[2:end]), p[end+1:], s) {
					return true
				}
				if !star || starS == "" {
					return false
				}
				_, n := m.char(starS)
				starS = starS[n:]
				p, s = starP, starS
				continue
			}
		}
		if p != "" && p[0] == '*' {
			for p != "" && p[0] == '*' && (!m.extglob || !strings.HasPrefix(p[1:], "(")) {
				p = p[1:]
			}
			if p == "" {
				return true
			}
			star, starP, starS = true, p, s
			continue
		}
		if p == "" && s == "" {
			return true
		}
		if p != "" && s != "" {
			c, n := m.char(s)
			if ok, rest := m.one(p, c, s[:n]); ok {
				p, s = rest, s[n:]
				continue
			}
		}
		if !star || starS == "" {
			return false
		}
		_, n := m.char(starS)
		starS = starS[n:]
		p, s = starP, starS
	}
}

// one matches a single character, whose bytes are raw, and returns the rest of the pattern.
func (m *matcher) one(p string, c rune, raw string) (bool, string) {
	switch p[0] {
	case '?':
		return true, p[1:]
	case '[':
		if ok, n := m.set(p, c); n > 0 {
			return ok, p[n:]
		}
	case '\\':
		if len(p) > 1 {
			p = p[1:]
		}
	}
	x, n := m.char(p)
	if x == utf8.RuneError && n == 1 || c == utf8.RuneError && len(raw) == 1 {
		return p[:n] == raw, p[n:]
	}
	return m.same(x, c), p[n:]
}

func (m *matcher) same(a, b rune) bool {
	return a == b || m.fold && unicode.ToLower(a) == unicode.ToLower(b)
}

// set matches [abc], [!a-z] and [[:alpha:]]. n is how long the set is, or 0 when the bracket does not begin one. That
// takes reading all the rest, so it counts as work.
func (m *matcher) set(p string, c rune) (ok bool, n int) {
	i := 1
	defer func() { m.work -= i }()
	not := i < len(p) && (p[i] == '!' || p[i] == '^')
	if not {
		i++
	}
	hit := false
	for first := true; ; first = false {
		if i >= len(p) {
			return false, 0
		}
		if p[i] == ']' && !first {
			return hit != not, i + 1
		}
		if strings.HasPrefix(p[i:], "[:") {
			if j := classEnd(p[i:]); j > 0 {
				hit = hit || class(p[i+2:i+j], c) || m.fold && (p[i+2:i+j] == "upper" || p[i+2:i+j] == "lower") && unicode.IsLetter(c)
				i += j + 2
				continue
			}
		}
		if (strings.HasPrefix(p[i:], "[.") || strings.HasPrefix(p[i:], "[=")) && i+5 <= len(p) && p[i+3] == p[i+1] && p[i+4] == ']' {
			hit = hit || rune(p[i+2]) == c
			i += 5
			continue
		}
		lo, n := setRune(p[i:])
		if n == 0 {
			return false, 0
		}
		i += n
		hi := lo
		if i+1 < len(p) && p[i] == '-' && p[i+1] != ']' {
			var k int
			if hi, k = setRune(p[i+1:]); k == 0 {
				return false, 0
			}
			i += k + 1
		}
		hit = hit || lo <= c && c <= hi
		if m.fold && !hit {
			l, u := unicode.ToLower(c), unicode.ToUpper(c)
			hit = lo <= l && l <= hi || lo <= u && u <= hi
		}
	}
}

// classEnd finds the :] of the [:name:] that s begins with. The longest name has six letters.
func classEnd(s string) int { return strings.Index(s[:min(len(s), 32)], ":]") }

func setRune(p string) (rune, int) {
	if p == "" {
		return 0, 0
	}
	if p[0] == '\\' && len(p) > 1 {
		c, n := utf8.DecodeRuneInString(p[1:])
		return c, n + 1
	}
	return utf8.DecodeRuneInString(p)
}

func class(name string, c rune) bool {
	switch name {
	case "alpha":
		return unicode.IsLetter(c)
	case "digit":
		return c >= '0' && c <= '9'
	case "alnum":
		return unicode.IsLetter(c) || c >= '0' && c <= '9'
	case "upper":
		return unicode.IsUpper(c)
	case "lower":
		return unicode.IsLower(c)
	case "space":
		return unicode.IsSpace(c)
	case "blank":
		return c == ' ' || c == '\t'
	case "punct":
		return c > 32 && c < 127 && !class("alnum", c) || c > 127 && unicode.IsPunct(c)
	case "cntrl":
		return unicode.IsControl(c)
	case "print":
		return unicode.IsPrint(c)
	case "graph":
		return unicode.IsPrint(c) && c != ' '
	case "xdigit":
		return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
	case "word":
		return unicode.IsLetter(c) || c >= '0' && c <= '9' || c == '_'
	case "ascii":
		return c < 128
	}
	return false
}

// closeGroup finds the ) that ends the ( at i, or -1 if there is none or the work is spent.
func closeGroup(p string, i int, work *int) int {
	depth := 0
	for ; i < len(p) && *work > 0; i++ {
		*work--
		switch p[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		case '[':
			if j := setEnd(p, i, work); j > 0 {
				i = j
			}
		}
	}
	return -1
}

// setEnd finds the ] that ends the set at i, or -1, as closeGroup does.
func setEnd(p string, i int, work *int) int {
	j := i + 1
	if j < len(p) && (p[j] == '!' || p[j] == '^') {
		j++
	}
	for first := true; j < len(p) && *work > 0; first = false {
		*work--
		switch {
		case p[j] == ']' && !first:
			return j
		case p[j] == '\\':
			j++
		case strings.HasPrefix(p[j:], "[:"):
			if k := classEnd(p[j:]); k > 0 {
				j += k + 1
			}
		}
		j++
	}
	return -1
}

func alternatives(s string) []string {
	var out []string
	from, depth := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
		case '|':
			if depth == 0 {
				out = append(out, s[from:i])
				from = i + 1
			}
		}
	}
	return append(out, s[from:])
}

// group matches kind(alts) and then rest against s.
func (m *matcher) group(kind byte, alts []string, rest, s string) bool {
	if m.work -= len(s) + 1; m.work < 0 {
		return false
	}
	if kind == '?' || kind == '*' {
		if m.match(rest, s) {
			return true
		}
	}
	for n := 0; n <= len(s); n++ {
		if m.inside(s, n) {
			continue
		}
		hit := false
		for _, a := range alts {
			if m.match(a, s[:n]) {
				hit = true
				break
			}
		}
		if m.work < 0 {
			return false
		}
		if hit == (kind == '!') {
			continue
		}
		if m.match(rest, s[n:]) {
			return true
		}
		if (kind == '*' || kind == '+') && n > 0 && m.group('*', alts, rest, s[n:]) {
			return true
		}
	}
	return false
}

// prefixes and suffixes: trim removes what pat matches at one end of s, the shortest or the longest.
func (r *runner) trim(s, pat string, end, longest bool) string {
	m := r.matcher(r.opts.extglob)
	if !hasMeta(pat, r.opts.extglob) && !m.fold {
		lit := unescapePattern(pat)
		if end {
			return strings.TrimSuffix(s, lit)
		}
		return strings.TrimPrefix(s, lit)
	}
	try := func(i int) bool {
		if m.inside(s, i) {
			return false
		}
		if end {
			return m.match(pat, s[i:])
		}
		return m.match(pat, s[:i])
	}
	cut := func(i int) string {
		if end {
			return s[:i]
		}
		return s[i:]
	}
	if end == longest { // from the left: the longest suffix, or the shortest prefix
		for i := 0; i <= len(s) && m.work >= 0; i++ {
			if try(i) {
				return cut(i)
			}
		}
		return s
	}
	for i := len(s); i >= 0 && m.work >= 0; i-- {
		if try(i) {
			return cut(i)
		}
	}
	return s
}

func unescapePattern(p string) string {
	if !strings.Contains(p, `\`) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' && i+1 < len(p) {
			i++
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

// find returns the leftmost, longest match of pat in s at or after from.
func (m *matcher) find(s, pat string, from int, literal bool) (start, end int, ok bool) {
	if literal {
		lit := unescapePattern(pat)
		if i := strings.Index(s[from:], lit); i >= 0 {
			return from + i, from + i + len(lit), true
		}
		return 0, 0, false
	}
	// Most places can be ruled out by asking whether anything at all begins there.
	more := pat
	if !strings.HasSuffix(pat, "*") {
		more += "*"
	}
	for i := from; i <= len(s) && m.work >= 0; i++ {
		if m.inside(s, i) {
			continue
		}
		if more != pat && !m.match(more, s[i:]) {
			continue
		}
		for j := len(s); j >= i && m.work >= 0; j-- {
			if m.inside(s, j) {
				continue
			}
			if m.match(pat, s[i:j]) {
				return i, j, true
			}
		}
	}
	return 0, 0, false
}
