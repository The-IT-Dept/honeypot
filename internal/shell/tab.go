package shell

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// wordBreaks end a word for completion.
const wordBreaks = " \t\n@><=;|&(:`"

// tab is a word that is being completed.
type tab struct {
	from   int  // where it starts in the line
	quote  rune // it is inside these
	word   string
	before string // the line up to it
	all    []string
	brace  bool // it is ${name
	exact  bool // no blank after it
}

// candidates finds what a word at the cursor could be.
func (e *editor) candidates(filesOnly bool) tab {
	t := tab{}
	line := e.buf[:e.pos]
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && t.quote != '\'':
			i++
		case t.quote != 0:
			if c == t.quote {
				t.quote = 0
			}
		case c == '"' || c == '\'':
			t.quote, t.from = c, i+1
		case strings.ContainsRune(wordBreaks, c):
			t.from = i + 1
		}
	}
	t.from = min(t.from, len(line))
	t.word = string(line[t.from:])
	if t.quote == 0 {
		t.word = strings.ReplaceAll(t.word, `\`, "")
	}
	word := decodeRaw(t.word)
	t.word = word
	t.before = strings.TrimRight(string(line[:t.from]), " \t")
	first := t.before == "" || strings.ContainsAny(t.before[len(t.before)-1:], ";&|(`\n") || strings.HasSuffix(t.before, "sudo")
	toDirs := func() bool { return t.before == "cd" || strings.HasSuffix(t.before, " cd") }
	switch {
	case filesOnly:
		t.all = e.r.fileNames(word, false)
	case strings.HasPrefix(word, "$"):
		open := "$"
		if t.brace = strings.HasPrefix(word, "${"); t.brace {
			open = "${"
		}
		for _, k := range e.r.candidates("variable", "") {
			if strings.HasPrefix(k, word[len(open):]) {
				t.all = append(t.all, open+k)
			}
		}
	case strings.HasPrefix(word, "~") && !strings.Contains(word, "/"):
		for _, k := range e.r.candidates("user", "") {
			if strings.HasPrefix(k, word[1:]) {
				t.all = append(t.all, "~"+k+"/")
			}
		}
	case first && !strings.Contains(word, "/"):
		if t.all = e.r.commandNames(word); len(t.all) == 0 {
			t.all = e.r.fileNames(word, true)
		}
	default:
		line := t.before[strings.LastIndexAny(t.before, ";&|(`\n")+1:]
		l, set, ok := e.r.tabs(e.ctx, strings.Fields(line), word)
		if t.all, t.exact = l, slices.Contains(set.options, "nospace"); !ok || len(l) == 0 && (slices.Contains(set.options, "default") || slices.Contains(set.options, "bashdefault")) {
			t.all = e.r.fileNames(word, toDirs())
		}
	}
	slices.SortFunc(t.all, func(a, b string) int { return strings.Compare(strings.TrimSuffix(a, "/"), strings.TrimSuffix(b, "/")) })
	t.all = slices.Compact(t.all)
	return t
}

// complete is Tab and what is like it: '?' lists, '*' puts in everything, '/' looks at files only.
func (e *editor) complete(how rune) ending {
	e.listing = true
	if how == '\t' && e.pos == 0 {
		e.bell()
		return endNot
	}
	t := e.candidates(how == '/')
	if len(t.all) == 0 {
		e.bell()
		return endNot
	}
	written := func(s string) string {
		if t.quote == 0 && !strings.HasPrefix(s, "$") && !strings.HasPrefix(s, "~") {
			s = escapeWord(s)
		}
		return encodeRaw(s)
	}
	switch how {
	case '?':
		return e.list(t.all)
	case '*':
		var b strings.Builder
		for _, s := range t.all {
			b.WriteString(written(s) + " ")
			if b.Len() > maxEdit {
				break
			}
		}
		e.splice(t.from, e.pos, []rune(b.String()))
		return endNot
	}
	same := t.all[0]
	for _, s := range t.all[1:] {
		for !strings.HasPrefix(s, same) {
			_, n := utf8.DecodeLastRuneInString(same)
			same = same[:len(same)-n]
		}
	}
	was := string(e.buf)
	if len(t.all) > 1 {
		e.bell()
		if len(same) > len(t.word) {
			e.splice(t.from, e.pos, []rune(written(same)))
		}
		e.listing = string(e.buf) == was
		return endNot
	}
	text, dir := strings.CutSuffix(written(same), "/")
	switch {
	case t.brace:
		text += "}"
	case t.quote != 0:
		text += string(t.quote)
	}
	switch {
	case dir:
		text += "/"
	case !t.exact:
		text += " "
	}
	e.splice(t.from, e.pos, []rune(text))
	e.listing = string(e.buf) == was
	return endNot
}

func escapeWord(s string) string {
	var b strings.Builder
	for i, c := range s {
		if strings.ContainsRune(" \t\n\\'\"`$&|;()<>*?[]{}!#", c) || c == '~' && i > 0 {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// answer waits for a yes or a no. In the pager Enter is a line more, and q a no.
func (e *editor) answer(pager bool) (yes, line bool, end ending) {
	for {
		c, ok := e.key()
		switch {
		case !ok:
			return false, false, endGone
		case c == 3:
			return false, false, endInterrupt
		case c == 'y' || c == 'Y' || c == ' ':
			return true, false, endNot
		case c == 'n' || c == 'N' || c == 127 || pager && (c == 'q' || c == 'Q'):
			return false, false, endNot
		case pager && (c == '\r' || c == '\n'):
			return true, true, endNot
		}
		e.bell()
	}
}

// list shows the possible completions under the line, then the line again.
func (e *editor) list(all []string) ending {
	e.refresh()
	var b strings.Builder
	e.vertical(&b, e.bottom)
	e.put(b.String() + "\n")
	e.pic = picture{} // the line is not what the cursor is at
	names := make([]string, len(all))
	wide := 0
	for i, s := range all {
		if j := strings.LastIndexByte(strings.TrimSuffix(s, "/"), '/'); j >= 0 {
			s = s[j+1:]
		}
		names[i] = strings.ToValidUTF8(s, "?")
		wide = max(wide, textWidth(strings.TrimSuffix(names[i], "/"))+2)
	}
	if len(all) == 1 {
		e.put(names[0] + "\n")
		e.anew()
		return endNot
	}
	if len(all) >= 100 {
		e.put("Display all " + strconv.Itoa(len(all)) + " possibilities? (y or n)")
		yes, _, end := e.answer(false)
		if end != endNot {
			return end
		}
		if e.put("\n"); !yes {
			e.anew()
			return endNot
		}
	}
	across := e.cols() / wide
	if across > 1 && across*wide == e.cols() {
		across--
	}
	across = max(1, across)
	rows, shown := (len(names)+across-1)/across, 0
	for y := range rows {
		var b strings.Builder
		for x, i := 0, y; x < across && i < len(names); x, i = x+1, i+rows {
			b.WriteString(names[i])
			if x+1 < across {
				b.WriteString(strings.Repeat(" ", wide-textWidth(names[i])))
			}
		}
		e.put(b.String() + "\n")
		if shown++; shown < e.height()-1 || y == rows-1 {
			continue
		}
		e.put("--More--")
		yes, line, end := e.answer(true)
		if end != endNot {
			return end
		}
		if e.put("\r\x1b[K\r"); !yes {
			break
		}
		if shown = 0; line {
			shown = e.height() - 2
		}
	}
	e.anew()
	return endNot
}
