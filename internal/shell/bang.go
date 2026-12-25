package shell

import (
	"path"
	"strings"
)

// Substitutions remembered for :& and !% between lines.
type bangState struct {
	from, to string
	sought   string // of the last !?text?
}

// banged is what became of the history references in a line.
type banged struct {
	line      string
	changed   bool
	printOnly bool   // :p
	bad       string // what is wrong with one, for a message
}

// bang does history expansion: !!, !n, !-n, !text, !?text?, !#, ^old^new, with words (:1, :$, :2-4) and modifiers (:s/a/b/).
func (r *runner) bang(line string) banged {
	if !strings.ContainsAny(line, "!^") {
		return banged{line: line}
	}
	r.sh.mu.Lock()
	b := banger{history: r.sh.history, state: &r.bangs}
	r.sh.mu.Unlock()
	if line[0] == '^' {
		line = "!!:s" + line
		b.quick = true
	}
	return b.expand(line)
}

type banger struct {
	history []string
	state   *bangState
	quick   bool // it was ^old^new
	line    string
	i       int
	out     strings.Builder
}

func (b *banger) expand(line string) banged {
	b.line = line
	x := banged{}
	double := false
	for b.i < len(line) {
		c := line[b.i]
		rest := line[b.i+1:]
		switch {
		case c == '\\' && rest != "":
			b.out.WriteString(line[b.i : b.i+2])
			b.i += 2
			continue
		case c == '\'' && !double:
			n := strings.IndexByte(rest, '\'')
			if n < 0 {
				n = len(rest) - 1
			}
			b.out.WriteString(line[b.i : b.i+n+2])
			b.i += n + 2
			continue
		case c == '"':
			double = !double
		case c == '#' && !double && (b.i == 0 || strings.IndexByte(" \t\n;&|()", line[b.i-1]) >= 0):
			b.out.WriteString(line[b.i:])
			b.i = len(line)
			continue
		}
		if c != '!' || !b.refers(rest, double) {
			b.out.WriteByte(c)
			b.i++
			continue
		}
		start := b.i
		text, only, bad := b.reference(double)
		if bad != "" {
			return banged{line: line, bad: bad}
		}
		if b.i == start { // a lone !
			b.out.WriteByte('!')
			b.i++
			continue
		}
		if b.out.Len()+len(text) > maxEdit {
			return banged{line: line, bad: line[start:b.i] + ": event not found"}
		}
		b.out.WriteString(text)
		x.changed, x.printOnly = true, x.printOnly || only
	}
	x.line = b.out.String()
	return x
}

// refers says whether the ! at b.i, with rest after it, is a reference.
func (b *banger) refers(rest string, double bool) bool {
	if rest == "" || strings.IndexByte(" \t\n\r=", rest[0]) >= 0 || double && rest[0] == '"' || rest[0] == '(' {
		return false
	}
	if b.i == 0 {
		return true
	}
	switch b.line[b.i-1] {
	case '$':
		return false
	case '{':
		return b.i < 2 || b.line[b.i-2] != '$'
	case '[':
		return !strings.Contains(rest, "]")
	}
	return true
}

// reference expands the one at b.i and goes past it.
func (b *banger) reference(double bool) (text string, only bool, bad string) {
	start := b.i
	b.i++
	line := b.line
	h := b.history
	ok := len(h) > 0
	if ok {
		text = h[len(h)-1]
	}
	found := ""
	switch c := line[b.i]; {
	case c == '!':
		b.i++
	case c == '#':
		text, ok = b.out.String(), true
		b.i++
	case strings.IndexByte("$^*%:", c) >= 0: // words of the last command
	case c == '-' && b.i+1 < len(line) && isDigit(line[b.i+1]), isDigit(c):
		from := b.i
		for b.i++; b.i < len(line) && isDigit(line[b.i]); b.i++ {
		}
		k := atoi(strings.TrimPrefix(line[from:b.i], "-"))
		if c == '-' {
			k = len(h) + 1 - k
		}
		if ok = k >= 1 && k <= len(h); ok {
			text = h[k-1]
		}
	default:
		inside := c == '?'
		if inside {
			b.i++
		}
		from := b.i
		stop := " \t\n:;&|()<>"
		if double {
			stop += `"`
		}
		if inside {
			stop = "\n?"
		}
		for b.i < len(line) && strings.IndexByte(stop, line[b.i]) < 0 {
			b.i++
		}
		want := line[from:b.i]
		if inside {
			if b.i < len(line) && line[b.i] == '?' {
				b.i++
			}
			if want == "" {
				want = b.state.sought
			}
			b.state.sought, found = want, want
		}
		if want == "" && !inside {
			b.i = start
			return "", false, ""
		}
		ok = false
		for j := len(h) - 1; j >= 0 && !ok && want != ""; j-- {
			if !inside && strings.HasPrefix(h[j], want) || inside && strings.Contains(h[j], want) {
				text, ok = h[j], true
			}
		}
	}
	if !ok {
		return "", false, line[start:b.i] + ": event not found"
	}
	if text, bad = b.words(text, found); bad != "" {
		return "", false, bad
	}
	return b.modify(text)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// words takes the words that are asked for out of a command.
func (b *banger) words(text, found string) (string, string) {
	line, start := b.line, b.i
	i := b.i
	if i < len(line) && line[i] == ':' {
		if i++; i == len(line) || !isDigit(line[i]) && strings.IndexByte("$^*-%", line[i]) < 0 {
			return text, ""
		}
	} else if i == len(line) || strings.IndexByte("$^*-%", line[i]) < 0 {
		return text, ""
	}
	w := historyWords(text)
	last := len(w) - 1
	number := func() int {
		from := i
		for i < len(line) && isDigit(line[i]) {
			i++
		}
		return atoi(line[from:i])
	}
	from, to := 0, 0
	switch c := line[i]; c {
	case '$':
		from, to = last, last
		i++
	case '%':
		if i++; found != "" {
			for _, s := range w {
				if strings.Contains(s, found) {
					b.i = i
					return s, ""
				}
			}
		}
		from = last + 1
	case '*':
		if i++; last == 0 {
			b.i = i
			return "", ""
		}
		from, to = 1, last
	default:
		if c == '^' {
			from = 1
			i++
		} else if c != '-' {
			from = number()
		}
		switch to = from; {
		case i < len(line) && line[i] == '*':
			to = last
			i++
			if from == last+1 {
				b.i = i
				return "", ""
			}
		case i < len(line) && line[i] == '-':
			switch i++; {
			case i < len(line) && isDigit(line[i]):
				to = number()
			case i < len(line) && line[i] == '$':
				to = last
				i++
			case i < len(line) && line[i] == '^':
				to = 1
				i++
			default:
				to = last - 1
			}
		}
	}
	b.i = i
	if from > last || to > last || from > to || from < 0 {
		return "", line[start:i] + ": bad word specifier"
	}
	return strings.Join(w[from:to+1], " "), ""
}

// modify applies :h, :t, :r, :e, :p, :q, :x, :s and :&, the last two with g, a or G before them.
func (b *banger) modify(text string) (string, bool, string) {
	only := false
	line := b.line
	for b.i < len(line) && line[b.i] == ':' {
		start := b.i
		b.i++
		all, each := false, false
		for b.i < len(line) && strings.IndexByte("gaG", line[b.i]) >= 0 {
			all = all || line[b.i] != 'G'
			each = each || line[b.i] == 'G'
			b.i++
		}
		if b.i == len(line) {
			return "", false, ": unrecognized history modifier"
		}
		c := line[b.i]
		b.i++
		switch c {
		case 'p':
			only = true
		case 'q', 'x':
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
			if c == 'q' {
				text = quote(text)
				break
			}
			w := strings.Fields(text)
			for i := range w {
				w[i] = quote(w[i])
			}
			text = strings.Join(w, " ")
		case 'h':
			if i := strings.LastIndexByte(text, '/'); i >= 0 {
				text = text[:max(i, 1)]
			}
		case 't':
			text = text[strings.LastIndexByte(text, '/')+1:]
		case 'r':
			text = strings.TrimSuffix(text, path.Ext(text))
		case 'e':
			if x := path.Ext(text); x != "" {
				text = x
			}
		case 's':
			b.pattern()
			fallthrough
		case '&':
			from, to := b.state.from, b.state.to
			if from == "" {
				return "", false, line[start:b.i] + ": no previous substitution"
			}
			if !strings.Contains(text, from) {
				if b.quick {
					start = strings.Index(line, ":s")
				}
				return "", false, line[start:b.i] + ": substitution failed"
			}
			if n := strings.Count(text, from); n*len(to) > maxEdit {
				return "", false, line[start:b.i] + ": substitution failed"
			}
			switch {
			case each:
				w := strings.Split(text, " ")
				for i := range w {
					w[i] = strings.Replace(w[i], from, to, 1)
				}
				text = strings.Join(w, " ")
			case all:
				text = strings.ReplaceAll(text, from, to)
			default:
				text = strings.Replace(text, from, to, 1)
			}
		default:
			return "", false, string(c) + ": unrecognized history modifier"
		}
	}
	return text, only, ""
}

// pattern reads /old/new/ with any delimiter.
func (b *banger) pattern() {
	if b.i >= len(b.line) {
		return
	}
	delim := b.line[b.i]
	b.i++
	part := func() string {
		var s strings.Builder
		for b.i < len(b.line) && b.line[b.i] != delim && b.line[b.i] != '\n' {
			if b.line[b.i] == '\\' && b.i+1 < len(b.line) && b.line[b.i+1] == delim {
				b.i++
			}
			s.WriteByte(b.line[b.i])
			b.i++
		}
		if b.i < len(b.line) && b.line[b.i] == delim {
			b.i++
		}
		return s.String()
	}
	from := part()
	to := part()
	if from != "" {
		b.state.from = from
	}
	// & in the new text is the old, unless it is quoted.
	const quoted = "\x00"
	to = strings.ReplaceAll(to, `\&`, quoted)
	to = strings.ReplaceAll(to[:min(len(to), 4096)], "&", b.state.from)
	b.state.to = strings.ReplaceAll(to, quoted, "&")
}

// historyWords splits a command the way history references count words: operators are words, and quotes stay.
func historyWords(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		if strings.IndexByte(" \t\n", s[i]) >= 0 {
			i++
			continue
		}
		start := i
		if op := historyOperator(s[i:]); op > 0 {
			i += op
			out = append(out, s[start:i])
			continue
		}
		quote := byte(0)
		for ; i < len(s); i++ {
			c := s[i]
			switch {
			case quote != 0:
				if c == '\\' && quote == '"' && i+1 < len(s) {
					i++
				} else if c == quote {
					quote = 0
				}
				continue
			case c == '\\' && i+1 < len(s):
				i++
				continue
			case c == '"' || c == '\'' || c == '`':
				quote = c
				continue
			case (c == '$' || c == '<' || c == '>') && i+1 < len(s) && s[i+1] == '(':
				depth := 0
				for ; i < len(s); i++ {
					if s[i] == '(' {
						depth++
					} else if s[i] == ')' {
						if depth--; depth == 0 {
							break
						}
					}
				}
				i = min(i, len(s)-1)
				continue
			}
			if strings.IndexByte(" \t\n()<>;&|", c) >= 0 {
				break
			}
		}
		out = append(out, s[start:i])
	}
	return out
}

func historyOperator(s string) int {
	switch s[0] {
	case '(', ')':
		return 1
	case '<', '>', ';', '&', '|', '$':
		if len(s) == 1 {
			return map[bool]int{true: 0, false: 1}[s[0] == '$']
		}
		if s[0] == '$' || s[1] == '(' && s[0] != ';' && s[0] != '&' && s[0] != '|' {
			return 0
		}
		if s[1] == s[0] {
			if s[0] == '<' && len(s) > 2 && (s[2] == '-' || s[2] == '<') {
				return 3
			}
			return 2
		}
		if s[1] == '&' && s[0] != ';' || s[0] == '&' && s[1] == '>' || s[0] == '>' && s[1] == '|' {
			return 2
		}
		return 1
	}
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	if n > 0 && n < len(s) && (s[n] == '<' || s[n] == '>') {
		return n + max(1, historyOperator(s[n:]))
	}
	return 0
}
