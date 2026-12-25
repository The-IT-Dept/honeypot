package py

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// marks are the carets below a line of a traceback, or "".
func (t *Thread) marks(l string, at place) string {
	trim := len(l) - len(strings.TrimLeft(l, " \t\f"))
	text := strings.TrimRight(l[trim:], " \t\r\n\f")
	from, to := int(at.c0), int(at.c1)
	if at.eline != at.line {
		to = trim + len(text)
	}
	if from < trim || to <= from || from > len(l) {
		return ""
	}
	to = min(to, len(l))
	width := func(a, b int) int {
		n := 0
		for _, r := range l[max(0, min(a, len(l))):max(0, min(b, len(l)))] {
			if n++; r >= 0x1100 && (r < 0x2000 || r >= 0x2e80 && r < 0xa4d0 || r >= 0xac00 && r < 0xd7a4 || r >= 0xf900 && r < 0xfb00 || r >= 0xfe30 && r < 0xfe70 || r >= 0xff00 && r < 0xff61 || r >= 0x1f300 && r < 0x1f650) {
				n++
			}
		}
		return n
	}
	pad := t.times(" ", width(trim, from))
	if at.opEnd > 0 && at.opLine == at.line && at.eline == at.line {
		a, b := int(at.op), int(at.opEnd)
		if a < len(l) && l[a] == '[' {
			b = to
		}
		return t.cat(pad, t.times("~", width(from, a)), t.times("^", width(a, b)), t.times("~", width(b, to)))
	}
	if to-from == len(text) {
		return ""
	}
	return t.cat(pad, t.times("^", width(from, to)))
}

// sourceLine is a line of the file that code came from, if there is one to read.
func (t *Thread) sourceLine(s *source, n int) string {
	if (s.lib || s.shown) && !s.frozen {
		t.step(len(s.text) / 4096)
		return s.line(n)
	}
	return ""
}

func (t *Thread) tbText(tb *Traceback) string {
	b := t.text()
	last, same := "", 0
	more := func() {
		if same > 2 {
			b.add(t.sprintf("  [Previous line repeated %d more time%s]\n", same-2, plural(same-2)))
		}
	}
	for ; tb != nil; tb = tb.next {
		t.step(8)
		c := tb.frame.code
		key := t.sprintf("  File \"%s\", line %d, in %s\n", c.src.name, tb.pos.line, c.name)
		if key != last {
			more()
			last, same = key, 0
		} else if same++; same > 2 {
			continue
		}
		b.add(key)
		if l := t.sourceLine(c.src, int(tb.pos.line)); strings.TrimSpace(l) != "" {
			b.line("    ", strings.TrimSpace(l))
			if m := t.marks(l, tb.pos); m != "" {
				b.line("    ", m)
			}
		}
	}
	more()
	return b.String()
}

// line writes a line that begins with before.
func (x *text) line(before, s string) {
	x.add(before)
	x.add(s)
	x.put('\n')
}

// excLine is the last line of a traceback, with the notes below it.
func (t *Thread) excLine(o *Object) string {
	name := o.cls.qual
	if m := o.cls.mod(); m != "builtins" && m != "__main__" && m != "" {
		name = t.cat(m, ".", name)
	}
	text, hint := "", ""
	if t.catch(func() { text = t.str(o) }, ExceptionT) != nil {
		text = "<exception str() failed>"
	}
	if o.cls.is(SyntaxError) {
		if s := t.syntaxText(o); s != "" {
			return t.cat(s, name, ": ", t.str(orNone(o.exc().f["msg"])), "\n")
		}
	}
	hint = t.hint(o)
	b := t.text()
	if b.add(name); text != "" || hint != "" {
		b.add(": ")
		b.add(text)
		b.add(hint)
	}
	b.put('\n')
	if n, ok := o.dict.Str("__notes__"); ok {
		if l, ok := n.(*List); ok {
			for _, x := range l.l {
				b.line("", t.str(x))
			}
		}
	}
	return b.String()
}

func orNone(v Value) Value {
	if v == nil {
		return None
	}
	return v
}

func (t *Thread) syntaxText(o *Object) string {
	f := o.exc().f
	line, ok := f["lineno"].(int64)
	if !ok {
		return ""
	}
	name, ok := f["filename"].(string)
	if !ok {
		name = "<string>"
	}
	s := t.sprintf("  File \"%s\", line %d\n", name, line)
	text, ok := f["text"].(string)
	if !ok {
		return s
	}
	text = strings.TrimRight(text, "\n\r")
	bare := strings.TrimLeft(text, " \t\f")
	cut := utf8.RuneCountInString(text) - utf8.RuneCountInString(bare)
	s = t.cat(s, "    ", bare, "\n")
	from, ok := f["offset"].(int64)
	if !ok || from < 1 {
		return s
	}
	to, ok := f["end_offset"].(int64)
	end, _ := f["end_lineno"].(int64)
	switch {
	case !ok || o.cls != SyntaxError || to == 0 || to <= from && end == line:
		to = from + 1
	case end != line && end > 0:
		to = int64(utf8.RuneCountInString(text)) + 1
	}
	at := int(from) - 1 - cut
	if at < 0 {
		return s
	}
	return t.cat(s, "    ", t.times(" ", at), t.times("^", max(1, int(min(to-from, maxText)))), "\n")
}

// syntaxExc makes the exception of a mistake in the source.
func (t *Thread) syntaxExc(e *syntaxError, s *source) *Object {
	t.charge(len(e.msg))
	c := excTypes[e.kind]
	if c == nil {
		c = SyntaxError
	}
	if e.kind == "MemoryError" || e.kind == "RecursionError" {
		return newExc(c, e.msg)
	}
	var text Value
	if e.line > 0 && (!e.noText || s.shown) {
		l := s.line(e.line)
		col := func(line, c int) int64 {
			x := s.line(line)
			if c < 0 {
				return 0
			}
			return int64(utf8.RuneCountInString(x[:min(max(c, 0), len(x))]) + max(0, min(c-len(x), 1)) + 1)
		}
		if strings.HasPrefix(s.text, "\ufeff") && e.line == 1 {
			l = strings.TrimPrefix(l, "\ufeff")
		}
		text = t.cat(l, "\n")
		if end := e.line > strings.Count(s.text, "\n") && !strings.HasSuffix(s.text, "\n"); end && (e.lexed && !strings.HasPrefix(e.msg, "unexpected character after") || s.bare) || strings.HasPrefix(e.msg, "unterminated string") && !s.shown {
			text = l
		}
		to := col(max(e.eline, e.line), e.c1)
		switch {
		case strings.HasSuffix(e.msg, "was never closed"), e.msg == "':' expected after dictionary key", strings.HasPrefix(e.msg, "unexpected character after line cont"), e.kind == "TabError":
			to = 0
		case e.atEnd && e.msg != "invalid syntax", e.msg == "unexpected indent":
			to = -1
		case e.lexed && !strings.HasPrefix(e.msg, "leading zeros"):
			to = col(e.line, e.c0)
		}
		o := newExc(c, e.msg, NewTuple(s.name, int64(e.line), col(e.line, e.c0), text, int64(max(e.eline, e.line)), to))
		if strings.HasPrefix(e.msg, "unindent does not") {
			o.exc().put("end_offset", int64(-1))
		}
		return o
	}
	return newExc(c, e.msg, NewTuple(s.name, int64(e.line), int64(e.c0+1), None, int64(e.eline), int64(e.c1+1)))
}

// parsing turns a mistake in the source into an exception.
func (t *Thread) parsing(s *source, f func()) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(*syntaxError)
			if !ok {
				panic(r)
			}
			t.throw(t.syntaxExc(e, s))
		}
	}()
	if !s.lib {
		s.warns = &warned{}
	}
	s.t = t
	f()
	s.t = nil
	if s.warns != nil && len(s.warns.l) > 0 {
		l := s.warns.l
		s.warns = nil
		for _, w := range l {
			t.call(t.getattr(t.module("warnings"), "warn_explicit"), []Value{w.text, syntaxWarning, s.name, int64(w.line)}, nil)
		}
	}
}

// Traceback is what Python prints about an exception.
func (t *Thread) traceback(o *Object, seen []*Object) string {
	if slices.Contains(seen, o) || len(seen) > 20 {
		return ""
	}
	seen = append(seen, o)
	e := o.exc()
	s := ""
	if e.cause != nil {
		if c := t.traceback(e.cause, seen); c != "" {
			s = t.cat(c, "\nThe above exception was the direct cause of the following exception:\n\n")
		}
	} else if e.context != nil && !e.suppress {
		if c := t.traceback(e.context, seen); c != "" {
			s = t.cat(c, "\nDuring handling of the above exception, another exception occurred:\n\n")
		}
	}
	if e.tb != nil {
		s = t.cat(s, "Traceback (most recent call last):\n", t.tbText(e.tb))
	}
	return t.cat(s, t.excLine(o))
}

// hint is CPython's guess at what a wrong name was meant to be.
func (t *Thread) hint(o *Object) string {
	e := o.exc()
	name, ok := e.f["name"].(string)
	if !ok && !e.cls.is(ImportError) {
		return ""
	}
	var l []string
	add := func(d *Dict) {
		if d == nil {
			return
		}
		for _, x := range d.ents {
			if s, ok := x.k.(string); ok && x.n != nil {
				l = push(t, l, s)
			}
		}
	}
	switch {
	case e.cls.is(AttributeError):
		obj := e.f["obj"]
		if obj == nil {
			return ""
		}
		if t.catch(func() {
			for _, v := range t.dir(obj) {
				if s, ok := v.(string); ok {
					l = push(t, l, s)
				}
			}
		}) != nil {
			return ""
		}
	case e.cls.is(ImportError):
		from, ok := e.f["name_from"].(string)
		if !ok {
			return ""
		}
		m, ok := t.in.modules.Str(name)
		if !ok {
			return ""
		}
		if x, ok := m.(*Module); ok {
			add(x.d)
		}
		name = from
	case e.cls.is(NameError):
		tb := e.tb
		if tb == nil {
			return ""
		}
		for tb.next != nil {
			tb = tb.next
			t.step(1)
		}
		f := tb.frame
		if self := t.selfOf(f); self != nil && t.maybe(func() Value { return t.attr(self, name) }) != nil {
			return t.cat(". Did you mean: 'self.", name, "'?")
		}
		for i, v := range f.locals {
			if v != nil && i < len(f.code.vars) {
				l = push(t, l, f.code.vars[i])
			}
		}
		add(f.names)
		add(f.globals)
		add(f.builtin)
		s := suggest(name, l)
		if stdlib(name) {
			if s != "" && s != name {
				return t.cat(". Did you mean: '", s, "'? Or did you forget to import '", name, "'?")
			}
			return t.cat(". Did you forget to import '", name, "'?")
		}
		if s == "" {
			return ""
		}
		return t.cat(". Did you mean: '", s, "'?")
	default:
		return ""
	}
	if s := suggest(name, l); s != "" {
		return t.cat(". Did you mean: '", s, "'?")
	}
	return ""
}

func (t *Thread) selfOf(f *Frame) Value {
	for i, s := range f.code.vars {
		if s == "self" && i < len(f.locals) {
			if c, ok := f.locals[i].(*cell); ok {
				return c.v
			}
			return f.locals[i]
		}
	}
	return nil
}

// suggest finds the name that is nearest to a wrong one, or "".
func suggest(wrong string, l []string) string {
	if len(l) > 750 || len(wrong) > 40 {
		return ""
	}
	best, found := 0, ""
	for _, s := range l {
		if s == wrong || len(s) > 40 {
			continue
		}
		most := (len(s) + len(wrong) + 3) * 2 / 6
		if found != "" {
			most = min(most, best-1)
		}
		if d := distance(wrong, s, most); d <= most && (found == "" || d < best) {
			best, found = d, s
		}
	}
	return found
}

func distance(a, b string, most int) int {
	if a == b {
		return 0
	}
	cost := func(x, y byte) int {
		if x == y {
			return 0
		}
		if x|32 == y|32 && x|32 >= 'a' && x|32 <= 'z' {
			return 1
		}
		return 2
	}
	for a != "" && b != "" && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	for a != "" && b != "" && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	if a == "" || b == "" {
		return 2 * (len(a) + len(b))
	}
	if d := len(a) - len(b); max(d, -d)*2 > most {
		return most + 1
	}
	row := make([]int, len(a)+1)
	for i := range row {
		row[i] = 2 * i
	}
	for j := range len(b) {
		prev := row[0]
		row[0] = 2 * (j + 1)
		for i := range len(a) {
			was := row[i+1]
			row[i+1] = min(prev+cost(a[i], b[j]), row[i]+2, was+2)
			prev = was
		}
	}
	return row[len(a)]
}
