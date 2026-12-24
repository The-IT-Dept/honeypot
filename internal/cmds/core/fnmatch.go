package core

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// fnmatch matches a name against a shell pattern, where * and ? also match a slash and a leading dot. It takes no
// more than the product of the two lengths, whatever the pattern.
func fnmatch(pat, s string, fold bool) bool {
	if fold {
		pat, s = strings.ToLower(pat), strings.ToLower(s)
	}
	p, i := 0, 0
	star, from := -1, 0 // where to go on after a mismatch
	for i < len(s) {
		if p < len(pat) && pat[p] == '*' {
			p++
			star, from = p, i
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if k, ok := fnmatchOne(pat[p:], r); ok {
			p += k
			i += n
			continue
		}
		if star < 0 {
			return false
		}
		_, n = utf8.DecodeRuneInString(s[from:])
		from += n
		p, i = star, from
	}
	return strings.Trim(pat[p:], "*") == ""
}

// fnmatchOne matches one character against the front of a pattern, and is how much of the pattern that took.
func fnmatchOne(pat string, r rune) (int, bool) {
	if pat == "" {
		return 0, false
	}
	switch pat[0] {
	case '?':
		return 1, true
	case '\\':
		if len(pat) == 1 {
			return 0, false
		}
		c, n := utf8.DecodeRuneInString(pat[1:])
		return n + 1, c == r
	case '[':
		if n, in, ok := fnmatchSet(pat, r); ok {
			return n, in
		}
	}
	c, n := utf8.DecodeRuneInString(pat)
	return n, c == r
}

var classes = map[string]func(rune) bool{
	"alpha": unicode.IsLetter, "digit": func(r rune) bool { return r >= '0' && r <= '9' }, "lower": unicode.IsLower, "upper": unicode.IsUpper,
	"alnum": func(r rune) bool { return unicode.IsLetter(r) || r >= '0' && r <= '9' }, "space": unicode.IsSpace, "punct": func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) },
	"blank": func(r rune) bool { return r == ' ' || r == '\t' }, "cntrl": unicode.IsControl, "print": unicode.IsPrint,
	"graph":  func(r rune) bool { return unicode.IsPrint(r) && r != ' ' },
	"xdigit": func(r rune) bool { return strings.ContainsRune("0123456789abcdefABCDEF", r) },
}

// fnmatchSet matches a bracket expression. ok is false for a [ that nothing closes, which stands for itself.
func fnmatchSet(pat string, r rune) (n int, in, ok bool) {
	i := 1
	not := i < len(pat) && (pat[i] == '!' || pat[i] == '^')
	if not {
		i++
	}
	for first := true; ; first = false {
		if i >= len(pat) {
			return 0, false, false
		}
		if pat[i] == ']' && !first {
			return i + 1, in != not, true
		}
		if strings.HasPrefix(pat[i:], "[:") {
			if e := strings.Index(pat[i:], ":]"); e > 1 {
				if is := classes[pat[i+2:i+e]]; is != nil {
					in = in || is(r)
					i += e + 2
					continue
				}
			}
		}
		next := func() rune {
			if pat[i] == '\\' && i+1 < len(pat) {
				i++
			}
			c, k := utf8.DecodeRuneInString(pat[i:])
			i += k
			return c
		}
		lo := next()
		hi := lo
		if i+1 < len(pat) && pat[i] == '-' && pat[i+1] != ']' {
			i++
			hi = next()
		}
		in = in || r >= lo && r <= hi
	}
}
