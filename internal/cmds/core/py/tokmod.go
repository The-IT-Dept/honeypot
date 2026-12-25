package py

import (
	"strings"
	"unicode/utf8"
)

// This file is _tokenize: what the lexer makes, with the comments and the empty lines that it leaves out.

// tokenRows gives every token as tokenize wants it: its type, text, start, end and line.
func (t *Thread) tokenRows(src string) []Value {
	var lines []string
	for l := range strings.Lines(src) {
		lines = push(t, lines, l)
		t.step(len(l) / 1024)
	}
	var out []Value
	at, line, start := 0, 1, 0 // how far the text has been given
	row := func(kind int, s string, l0, c0 int) {
		t.charge(300)
		text := ""
		if l0 <= len(lines) {
			text = lines[l0-1]
		}
		t.step(min(c0, len(text))/1024 + 1)
		col := func(b int) int64 { return int64(utf8.RuneCountInString(text[:min(b, len(text))])) }
		l1, last := l0, strings.LastIndexByte(s, '\n')
		b, e := col(c0), int64(0)
		if last >= 0 && kind != 4 && kind != 65 {
			l1 += strings.Count(s, "\n")
			e = int64(utf8.RuneCountInString(s[last+1:]))
		} else {
			e = b + int64(utf8.RuneCountInString(s))
		}
		out = t.push(out, NewTuple(int64(kind), s, NewTuple(int64(l0), b), NewTuple(int64(l1), e), text))
	}
	bare := true // nothing but room and comments so far on this line
	gap := func(to int) {
		for at < to {
			switch c := src[at]; c {
			case '#':
				e := at
				for e < to && src[e] != '\n' {
					e++
				}
				row(64, src[at:e], line, at-start)
				at = e
			case '\n':
				row(65, "\n", line, at-start)
				at++
				line, start, bare = line+1, at, true
			case '\\':
				at++
				if at < to && src[at] == '\r' {
					at++
				}
				if at < to {
					at++
				}
				line, start = line+1, at
			default:
				at++
			}
		}
	}
	l, left, i := newLexer(&source{text: src, t: t}), 0, 0
	for {
		if i == len(l.out) {
			l.out, i = l.out[:0], 0
			l.next()
			continue
		}
		k := l.out[i]
		i++
		switch k.k {
		case tEnd:
			gap(len(src))
			if !bare && !strings.HasSuffix(src, "\n") {
				n := len(lines)
				w := int64(utf8.RuneCountInString(lines[n-1]))
				out = t.push(out, NewTuple(int64(4), "", NewTuple(int64(n), w), NewTuple(int64(n), w+1), lines[n-1]))
			}
			end := NewTuple(int64(len(lines)+1), int64(0))
			for range left {
				out = t.push(out, NewTuple(int64(6), "", end, end, ""))
			}
			return t.push(out, NewTuple(int64(0), "", end, end, ""))
		case tNewline:
			if k.end > len(src) || k.start >= len(src) {
				continue
			}
			if i := strings.IndexByte(src[at:], '\n'); i >= 0 && strings.HasPrefix(strings.TrimLeft(src[at:], " \t\f"), "#") {
				gap(at + i)
			}
			for at < len(src) && src[at] != '\n' {
				at++
			}
			row(4, "\n", line, at-start)
			at++
			line, start, bare = line+1, at, true
			continue
		case tDedent:
			if k.start >= len(src) {
				left++
				continue
			}
			gap(k.start)
			p := NewTuple(int64(line), int64(at-start))
			out = t.push(out, NewTuple(int64(6), "", p, p, lines[line-1]))
			continue
		case tIndent:
			for i := at; i < k.start; i++ {
				if src[i] == '\n' {
					gap(i + 1)
				}
			}
			row(5, src[start:k.start], line, 0)
			at = k.start
			continue
		}
		gap(k.start)
		bare = false
		kind := map[uint8]int{tName: 1, tNum: 2, tStr: 3, tOp: 55}[k.k]
		s := src[k.start:k.end]
		if k.k == tFstr {
			q := strings.IndexAny(s, `'"`)
			n := 1
			if len(s) >= q+6 && s[q:q+3] == t.times(s[q:q+1], 3) {
				n = 3
			}
			row(61, s[:q+n], line, k.start-start)
			mid := s[q+n : len(s)-n]
			l0, c0 := line, k.start+q+n-start
			if mid != "" {
				row(62, mid, l0, c0)
			}
			if i := strings.LastIndexByte(s, '\n'); i >= 0 {
				l0, c0 = line+strings.Count(s, "\n"), len(s)-n-i-1
			} else {
				c0 += len(mid)
			}
			row(63, s[len(s)-n:], l0, c0)
		} else {
			row(kind, s, line, k.start-start)
		}
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			line += strings.Count(s, "\n")
			start = k.start + i + 1
		}
		at = k.end
	}
}

func init() {
	m := library("_tokenize", nil)
	m.fn("TokenizerIter", "readline, /, *, encoding=, extra_tokens=", func(t *Thread, a []Value) Value {
		b := t.text()
		for {
			var v Value
			if o := t.catch(func() { v = t.call(a[0], nil, nil) }, StopIteration); o != nil {
				break
			}
			s, ok := base(v).(string)
			if !ok {
				s = t.copied(t.bytesOf(v))
			}
			if s == "" {
				break
			}
			t.sized(b.Len() + len(s))
			b.add(s)
		}
		var l []Value
		t.parsing(&source{name: "<string>", text: b.String()}, func() { l = t.tokenRows(b.String()) })
		return sliceIter(tupleIterT, l)
	})
	for _, s := range []string{"_symtable", "_curses", "_curses_panel", "_lsprof", "audioop", "ossaudiodev", "nis", "xxsubtype"} {
		library(s, nil).constants(s) // what they lack is named when it is asked for
	}
}
