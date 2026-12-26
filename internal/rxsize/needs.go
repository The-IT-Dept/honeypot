package rxsize

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

// Quick is an expression that is searched for only in texts with one of the words it cannot match without. Most
// expressions that are looked for are not there, and to see that by the words takes a hundredth of the time.
type Quick struct {
	re    *regexp.Regexp
	words []string // in lower case; none if there is nothing to go by
}

// Text is one that several expressions are searched for in.
type Text struct{ s, low string }

// In prepares s.
func In(s string) Text { return Text{s, lower(s)} }

// lower makes one letter of all that count as the same: even the long s, which strings.ToLower lets be.
func lower(s string) string { return strings.ReplaceAll(strings.ToLower(s), "ſ", "s") }

// MustQuick compiles pat, or panics.
func MustQuick(pat string) *Quick {
	q := &Quick{re: regexp.MustCompile(pat)}
	if re, err := syntax.Parse(pat, syntax.Perl); err == nil {
		exact, need := cased(false).words(re)
		q.words = better(exact, need)
	}
	return q
}

// may reports whether t has one of the words.
func (q *Quick) may(t Text) bool {
	return q.words == nil || slices.ContainsFunc(q.words, func(w string) bool { return strings.Contains(t.low, w) })
}

// Match reports whether t has a match.
func (q *Quick) Match(t Text) bool { return q.may(t) && q.re.MatchString(t.s) }

// Find is regexp.FindStringSubmatchIndex.
func (q *Quick) Find(t Text) []int {
	if !q.may(t) {
		return nil
	}
	return q.re.FindStringSubmatchIndex(t.s)
}

const maxWords = 64

// Needs is a list of which every text that re matches has one, letter for letter, or nil if none can be told.
func Needs(re *syntax.Regexp) []string { return better(cased(true).words(re)) }

// cased is whether words are taken as they stand and not in lower case.
type cased bool

func (c cased) of(r ...rune) string {
	if c {
		return string(r)
	}
	return lower(string(r))
}

// words returns everything that re matches, if that is a short list, or else a list of which every match has one.
func (c cased) words(re *syntax.Regexp) (exact, need []string) {
	switch re.Op {
	case syntax.OpLiteral:
		if bool(c) && (re.Flags&syntax.FoldCase != 0 || slices.Contains(re.Rune, unicode.ReplacementChar)) {
			return nil, nil
		}
		return []string{c.of(re.Rune...)}, nil
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if len(exact) == 8 {
					return nil, nil
				}
				if w := c.of(r); !slices.Contains(exact, w) {
					exact = append(exact, w)
				}
				if r == unicode.MaxRune {
					break
				}
			}
		}
		return exact, nil
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}, nil
	case syntax.OpCapture:
		return c.words(re.Sub[0])
	case syntax.OpQuest:
		if exact, _ = c.words(re.Sub[0]); exact != nil {
			return append(slices.Clone(exact), ""), nil
		}
	case syntax.OpPlus:
		return nil, better(c.words(re.Sub[0]))
	case syntax.OpRepeat:
		if re.Min > 0 {
			return nil, better(c.words(re.Sub[0]))
		}
	case syntax.OpConcat:
		whole := true
		exact = []string{""} // of the parts since the last that is not a short list
		for _, x := range re.Sub {
			e, n := c.words(x)
			if e != nil && len(e)*len(exact) <= maxWords {
				var both []string
				for _, a := range exact {
					for _, b := range e {
						both = append(both, a+b)
					}
				}
				exact = both
				continue
			}
			whole, need = false, better(better(need, exact), n)
			if exact = e; e == nil {
				exact = []string{""}
			}
		}
		if whole {
			return exact, nil
		}
		return nil, better(need, exact)
	case syntax.OpAlternate:
		whole := true
		var all []string
		for _, x := range re.Sub {
			e, n := c.words(x)
			whole = whole && e != nil
			if n = better(e, n); n == nil && e == nil {
				return nil, nil
			}
			if e != nil {
				n = e
			}
			all = append(all, n...)
		}
		if whole && len(all) <= maxWords {
			return all, nil
		}
		return nil, better(all, nil)
	}
	return nil, nil
}

// better is the list that rules out more: whose shortest word is longer. A list with the empty word rules out nothing.
func better(a, b []string) []string {
	short := func(l []string) int {
		if len(l) == 0 || len(l) > 2*maxWords {
			return 0
		}
		return min(8, len(slices.MinFunc(l, func(x, y string) int { return len(x) - len(y) })))
	}
	switch x, y := short(a), short(b); {
	case x == 0 && y == 0:
		return nil
	case x > y || x == y && len(a) <= len(b):
		return a
	}
	return b
}
