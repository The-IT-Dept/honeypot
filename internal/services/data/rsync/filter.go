package rsync

import "strings"

// rule is one of --exclude, --include or --filter. Clients refuse a list with names in it that they have excluded.
type rule struct {
	keep     bool
	dir      bool // only directories
	anchored bool // from where the transfer begins
	slashes  int
	deep     bool // it has a **
	pattern  string
}

// maxRule is how long a pattern may be, and maxRules how many there are.
const (
	maxRule  = 512
	maxRules = 1000
)

// ruleOf reads one as it comes from a client: "- *.json", "+ */". ok is false for what has no meaning here.
func ruleOf(s string) (r rule, ok bool) {
	kind, pattern, two := strings.Cut(s, " ")
	if !two || kind == "" || kind[0] != '-' && kind[0] != '+' || strings.ContainsAny(kind[1:], "rx!C") { // for the other side, or for attributes
		return r, false
	}
	r.keep = kind[0] == '+'
	if n := strings.TrimSuffix(pattern, "/***"); n != pattern { // the directory and all in it
		pattern = n + "/***"
	} else if n := strings.TrimSuffix(pattern, "/"); n != pattern && n != "" {
		r.dir, pattern = true, n
	}
	if n := strings.TrimPrefix(pattern, "/"); n != pattern {
		r.anchored, pattern = true, n
	}
	r.slashes, r.deep, r.pattern = strings.Count(pattern, "/"), strings.Contains(pattern, "**"), pattern
	return r, pattern != "" && len(pattern) <= maxRule
}

func (r rule) match(name string, dir bool) bool {
	if r.dir && !dir {
		return false
	}
	if n, all := strings.CutSuffix(r.pattern, "/***"); all {
		if dir && (rule{pattern: n, slashes: r.slashes - 1, anchored: r.anchored, deep: strings.Contains(n, "**")}).match(name, dir) {
			return true
		}
	}
	if r.anchored {
		return wild(r.pattern, name)
	}
	if !r.deep { // as many names at the end as the pattern has
		at := len(name)
		for range r.slashes + 1 {
			if at = strings.LastIndexByte(name[:max(at, 0)], '/'); at < 0 {
				break
			}
		}
		return wild(r.pattern, name[at+1:])
	}
	for at := 0; ; {
		if wild(r.pattern, name[at:]) {
			return true
		}
		i := strings.IndexByte(name[at:], '/')
		if i < 0 {
			return false
		}
		at += i + 1
	}
}

// leaves reports whether the rules leave a name out. The first that fits it decides.
func leaves(rules []rule, name string, dir bool) bool {
	for _, r := range rules {
		if r.match(name, dir) {
			return !r.keep
		}
	}
	return false
}

// wild matches a name with a pattern: * and ? stop at a slash, ** does not. It goes back only to the last star of each
// kind, so that no pattern takes long.
func wild(p, s string) bool {
	type place struct{ p, s int }
	star, deep := place{-1, 0}, place{-1, 0}
	i, j := 0, 0
	for j < len(s) || i < len(p) {
		if i < len(p) && p[i] == '*' {
			if n := len(p[i:]) - len(strings.TrimLeft(p[i:], "*")); n > 1 {
				i += n
				deep, star = place{i, j}, place{-1, 0}
			} else {
				i++
				star = place{i, j}
			}
			continue
		}
		if i < len(p) && j < len(s) {
			if n, ok := one(p[i:], s[j]); ok {
				i, j = i+n, j+1
				continue
			}
		}
		switch {
		case star.p >= 0 && star.s < len(s) && s[star.s] != '/':
			star.s++
			i, j = star.p, star.s
		case deep.p >= 0 && deep.s < len(s):
			deep.s++
			i, j, star = deep.p, deep.s, place{-1, 0}
		default:
			return false
		}
	}
	return true
}

// one matches the first part of a pattern with one byte, and says how long that part is.
func one(p string, c byte) (n int, ok bool) {
	switch p[0] {
	case '?':
		return 1, c != '/'
	case '\\':
		if len(p) > 1 {
			return 2, p[1] == c
		}
	case '[':
		end := strings.IndexByte(p[min(2, len(p)):], ']') // one at the beginning means itself
		if end < 0 {
			break
		}
		set := p[1 : end+2]
		not := set[0] == '!' || set[0] == '^'
		if not {
			set = set[1:]
		}
		in := false
		for k := 0; k < len(set); k++ {
			if k+2 < len(set) && set[k+1] == '-' {
				in = in || set[k] <= c && c <= set[k+2]
				k += 2
				continue
			}
			in = in || set[k] == c
		}
		return end + 3, in != not && c != '/'
	}
	return 1, p[0] == c
}
