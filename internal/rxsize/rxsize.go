// Package rxsize compiles regular expressions that a visitor sent. Go's own take time in proportion to the text, but a
// pattern of twenty bytes can come to a hundred megabytes when it is compiled: x{1000} is a thousand times x, and \pL is
// a table of five kilobytes.
package rxsize

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"
)

const (
	// Max is how many instructions a program may have.
	Max = 20_000
	// maxCaps bounds the places of groups that all the threads of a match hold at once.
	maxCaps = 2 << 20
	// maxText is the length of a pattern, and maxTables how many tables of Unicode's it may name.
	maxText   = 64 << 10
	maxTables = 200
	// maxFolds is how many ranges may be looked through for the other case, a rune at a time.
	maxFolds = 500
)

// ErrLarge is for a pattern whose program would be too large. The engines have such an error too, for other sizes.
var ErrLarge = errors.New("error parsing regexp: expression too large")

// Compile is regexp.Compile for what a visitor sent.
func Compile(pat string) (*regexp.Regexp, error) {
	if _, err := Parse(pat, syntax.Perl); err != nil {
		return nil, err
	}
	return regexp.Compile(pat)
}

// Parse is syntax.Parse, but for a pattern whose program would be too large.
func Parse(pat string, fl syntax.Flags) (*syntax.Regexp, error) {
	if len(pat) > maxText || strings.Count(pat, `\p`)+strings.Count(pat, `\P`) > maxTables {
		return nil, ErrLarge
	}
	if strings.Contains(pat, "i") && strings.Count(pat, "-") > maxFolds {
		return nil, ErrLarge
	}
	tree, err := syntax.Parse(pat, fl)
	if err != nil {
		return nil, err
	}
	if n := size(tree); n > Max || n*(1+tree.MaxCap()) > maxCaps {
		return nil, ErrLarge
	}
	return tree, nil
}

// size is about how many instructions re compiles to, or some number past Max.
func size(re *syntax.Regexp) int {
	n := 1
	if re.Op == syntax.OpLiteral {
		n = len(re.Rune)
	}
	for _, s := range re.Sub {
		if n += size(s); n > Max {
			return Max + 1
		}
	}
	if re.Op == syntax.OpRepeat {
		n = min(n*max(re.Min, re.Max, 1)+re.Max, Max+1)
	}
	return n + 1
}

// maxFound is how many bytes the places of the matches in one text may take. An x is one byte, and where it is takes
// forty; with a thousand groups it takes sixteen thousand.
const maxFound = 6 << 20

// Most is how many of n matches to ask for (all of them if n is negative) of a pattern with so many groups.
func Most(groups, n int) int {
	most := maxFound / (24 + 16*(1+groups))
	if n < 0 {
		return most
	}
	return min(n, most)
}

const (
	// maxWork is how many bytes times instructions one search may go through: a quarter of a second or so. A search
	// cannot be stopped, and nobody else has the processor while it lasts.
	maxWork = 16 << 20
	// maxFind is how long all the searches for the matches of a text may take, each of which may go on to its end.
	maxFind = 200 * time.Millisecond
	// Short is the length of a text for which none of this matters.
	Short = 4 << 10
)

// Reach is how much of a text of n bytes a search may go through that comes to size instructions.
func Reach(size, n int) int { return min(n, max(Short, maxWork/max(size, 1))) }

// Within is as much of s as re may be held against, for one who does not know the size of re.
func Within(re *regexp.Regexp, s string) string {
	if len(s) <= Short {
		return s
	}
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return s[:Short]
	}
	return s[:Reach(size(tree), len(s))]
}

type late struct{}

// Ask is how many of n matches of re in s to ask for, which must be Within it: no more than Most says, and no more than
// can be found in a moment. all is false if there are others.
func Ask(re *regexp.Regexp, s string, n int) (most int, all bool) {
	most = Most(re.NumSubexp(), n)
	if len(s) <= Short || most <= 1 {
		return most, true
	}
	seen, end := 0, time.Now().Add(maxFind)
	defer func() {
		if p := recover(); p != nil {
			if p != (late{}) {
				panic(p)
			}
			most, all = seen, false
		}
	}()
	re.ReplaceAllStringFunc(s, func(string) string {
		if seen++; seen == most || time.Now().After(end) {
			panic(late{})
		}
		return ""
	})
	return most, true
}
