package py

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/runenames"
)

// runes are the characters of s.
func runes(s string) []rune {
	out := make([]rune, 0, len(s))
	for s != "" {
		r, n := firstRune(s)
		out = append(out, r)
		s = s[n:]
	}
	return out
}

// quote is repr() of a string.
func quote(s string) string {
	q := quoteOf(s)
	return string(append(quoted([]byte{q}, s, q), q))
}

func quoteOf(s string) byte {
	if strings.IndexByte(s, '\'') >= 0 && strings.IndexByte(s, '"') < 0 {
		return '"'
	}
	return '\''
}

// quoted appends s to b as it is between two of q.
func quoted(b []byte, s string, q byte) []byte {
	b = slices.Grow(b, len(s)+2)
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, n := firstRune(s[i:])
			i += n
			switch {
			case printable(r):
				b = append(b, s[i-n:i]...)
			case r < 0x100:
				b = append(b, sprintf("\\x%02x", r)...)
			case r < 0x10000:
				b = append(b, sprintf("\\u%04x", r)...)
			default:
				b = append(b, sprintf("\\U%08x", r)...)
			}
			continue
		}
		i++
		switch {
		case c == q || c == '\\':
			b = append(b, '\\', c)
		case c == '\n':
			b = append(b, `\n`...)
		case c == '\r':
			b = append(b, `\r`...)
		case c == '\t':
			b = append(b, `\t`...)
		case c < 0x20 || c == 0x7f:
			b = append(b, sprintf("\\x%02x", c)...)
		default:
			b = append(b, c)
		}
	}
	return b
}

func printable(r rune) bool { return r == ' ' || r != 0xad && unicode.IsPrint(r) }

// ascii writes what is not ASCII as escapes.
func ascii(s string) string {
	if isASCII(s) {
		return s
	}
	var b strings.Builder
	for _, r := range runes(s) {
		switch {
		case r < 0x80:
			b.WriteByte(byte(r))
		case r < 0x100:
			b.WriteString(sprintf("\\x%02x", r))
		case r < 0x10000:
			b.WriteString(sprintf("\\u%04x", r))
		default:
			b.WriteString(sprintf("\\U%08x", r))
		}
	}
	return b.String()
}

// runeNamed finds a character by its name in Unicode.
func runeNamed(name string) (rune, bool) {
	if len(name) > 100 { // the longest has 88
		return 0, false
	}
	name = strings.ToUpper(name)
	if h, ok := strings.CutPrefix(name, "CJK UNIFIED IDEOGRAPH-"); ok {
		r := rune(0)
		for _, c := range h {
			d := strings.IndexRune("0123456789ABCDEF", c)
			if d < 0 || len(h) > 5 {
				return 0, false
			}
			r = r<<4 | rune(d)
		}
		return r, unicode.Is(unicode.Han, r)
	}
	for r := range rune(0x1fc00) {
		if runenames.Name(r) == name {
			return r, true
		}
	}
	return 0, false
}

func (t *Thread) wantStr(v Value, f string, n int) string {
	s, ok := base(v).(string)
	if !ok {
		if n > 0 {
			t.raise(TypeError, "%s() argument %d must be str, not %s", f, n, t.typeName(v))
		}
		t.raise(TypeError, "%s() argument must be str, not %s", f, t.typeName(v))
	}
	return s
}

// concat is a + b for what can be joined.
func (t *Thread) concat(a, b Value) Value {
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			if x == "" || y == "" {
				return x + y
			}
			t.sized(len(x) + len(y))
			return x + y
		}
	case *List:
		if y, ok := b.(*List); ok {
			return &List{l: t.joined(x.l, y.l)}
		}
	case *Tuple:
		if y, ok := b.(*Tuple); ok {
			return &Tuple{l: t.joined(x.l, y.l)}
		}
	case Bytes:
		if t.isBytes(b) {
			y := t.view(b)
			t.sized(len(x) + len(y))
			return x + Bytes(y)
		}
	case *ByteArray:
		if t.isBytes(b) {
			return &ByteArray{b: t.together(x.b, t.bytesOf(b))}
		}
	}
	return NotImplemented
}

func (t *Thread) repeatBy(v Value) Value {
	if rank(v) == 1 {
		return v
	}
	if _, ok := v.(*Object); ok {
		return t.intOf(v)
	}
	return nil
}

func (t *Thread) repeat(a, by Value) Value {
	k, ok := by.(int64)
	if !ok {
		if b, is := by.(bool); is {
			k = t.index(b)
		} else {
			k = 1 << 40
		}
	}
	size := 0
	switch x := a.(type) {
	case string:
		size = len(x)
	case Bytes:
		size = len(x)
	case *ByteArray:
		size = len(x.b)
	case *List:
		size = 16 * len(x.l)
	case *Tuple:
		size = 16 * len(x.l)
	default:
		return NotImplemented
	}
	if k <= 0 {
		k = 0
	}
	if size > 0 && k > int64(maxMemory/size) {
		t.raise(MemoryError, "")
	}
	if size == 0 {
		k = min(k, 1)
	}
	n := int(k)
	switch x := a.(type) {
	case string:
		return t.times(x, n)
	case Bytes:
		return Bytes(t.times(string(x), n))
	case *ByteArray:
		b := t.zeros(size * n)
		for i := 0; i < len(b); i += copy(b[i:], x.b) {
			t.step(size / 1024)
		}
		return &ByteArray{b: b}
	case *List:
		return &List{l: t.repeated(x.l, n)}
	case *Tuple:
		return &Tuple{l: t.repeated(x.l, n)}
	}
	return nil
}

func (t *Thread) repeated(l []Value, n int) []Value {
	if len(l) > 0 && n > maxSlots/len(l) {
		t.raise(MemoryError, "")
	}
	c := t.values(len(l) * n)
	for i := 0; i < len(c); i += copy(c[i:], l) {
		t.step(len(l) / 64)
	}
	return c
}

func isCased(r rune) bool { return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) }

func (t *Thread) identifier(s string) bool {
	first := true
	for r := range t.chars(s) {
		if r != '_' && !unicode.IsLetter(r) && (first || !unicode.IsDigit(r) && !unicode.Is(unicode.Mn, r)) {
			return false
		}
		first = false
	}
	return s != ""
}

// window resolves the start and the end that find and others take, as places in bytes.
func (t *Thread) window(s string, lo, hi Value) (from, to int, ok bool) {
	if (lo == nil || lo == None) && (hi == nil || hi == None) {
		return 0, len(s), true
	}
	t.idx.of(t, s)
	a, b := t.span(lo, hi, t.idx.n)
	if a > b {
		return 0, 0, false
	}
	return t.idx.byteAt(a), t.idx.byteAt(b), true
}

func (t *Thread) span(lo, hi Value, n int) (int, int) {
	a, b := 0, n
	at := func(v Value) int {
		i := t.intOf(v)
		if i == nil {
			t.raise(TypeError, "slice indices must be integers or None or have an __index__ method")
		}
		k, ok := i.(int64)
		if !ok {
			return n
		}
		if k < 0 {
			k = max(0, k+int64(n))
		}
		return int(min(k, 1<<40))
	}
	if lo != nil && lo != None {
		a = at(lo)
	}
	if hi != nil && hi != None {
		b = min(n, at(hi))
	}
	return a, b
}

func (t *Thread) findIn(a []Value, last bool, name string) int64 {
	s := a[0].(string)
	x, ok := base(a[1]).(string)
	if !ok {
		t.raise(TypeError, "must be str, not %s", t.typeName(a[1]))
	}
	t.step(len(s) / 64)
	from, to, ok := t.window(s, a[2], a[3])
	i := -1
	if ok {
		if last {
			i = strings.LastIndex(s[from:to], x)
		} else {
			i = strings.Index(s[from:to], x)
		}
	}
	if i < 0 {
		if name != "" {
			t.raise(ValueError, "substring not found")
		}
		return -1
	}
	return int64(t.long(s[:from+i]))
}

// affix is startswith and endswith.
func affix(suffix bool) func(t *Thread, a []Value) Value {
	return func(t *Thread, a []Value) Value {
		name := "startswith"
		if suffix {
			name = "endswith"
		}
		s := a[0].(string)
		from, to, ok := t.window(s, a[2], a[3])
		if !ok {
			return false
		}
		test := func(v Value) bool {
			x, ok := base(v).(string)
			if !ok {
				if _, is := a[1].(*Tuple); is {
					t.raise(TypeError, "tuple for %s must only contain str, not %s", name, t.typeName(v))
				}
				t.raise(TypeError, "%s first arg must be str or a tuple of str, not %s", name, t.typeName(v))
			}
			if suffix {
				return strings.HasSuffix(s[from:to], x)
			}
			return strings.HasPrefix(s[from:to], x)
		}
		if l, ok := base(a[1]).(*Tuple); ok {
			return slices.ContainsFunc(l.l, test)
		}
		return test(a[1])
	}
}

func (t *Thread) strs(l []string) *List {
	n := 24 * len(l)
	for _, s := range l {
		n += len(s)
	}
	t.charge(n) // CPython copies them, and here so many of them count as if they were copies
	out := t.values(len(l))
	for i, s := range l {
		if out[i] = s; i&1023 == 1023 {
			t.step(64)
		}
	}
	return &List{l: out}
}

func (t *Thread) limitOf(v Value) int {
	if v == nil {
		return -1
	}
	return int(max(-1, min(t.index(v), 1<<40)))
}

func (t *Thread) split(s string, sep, most Value, right bool) []string {
	n := t.limitOf(most)
	t.step(len(s) / 32)
	if sep == nil || sep == None {
		var out []string
		if right {
			for s = strings.TrimRightFunc(s, isSpace); s != ""; s = strings.TrimRightFunc(s, isSpace) {
				t.step(0)
				if n >= 0 && len(out) == n {
					out = push(t, out, s)
					break
				}
				i := strings.LastIndexFunc(s, isSpace)
				if i >= 0 {
					_, w := firstRune(s[i:])
					i += w
				} else {
					i = 0
				}
				out = push(t, out, s[i:])
				s = s[:i]
			}
			slices.Reverse(out)
			return out
		}
		for s = strings.TrimLeftFunc(s, isSpace); s != ""; s = strings.TrimLeftFunc(s, isSpace) {
			t.step(0)
			i := strings.IndexFunc(s, isSpace)
			if i < 0 || n >= 0 && len(out) == n {
				out = push(t, out, s)
				break
			}
			out = push(t, out, s[:i])
			s = s[i:]
		}
		return out
	}
	p, ok := base(sep).(string)
	if !ok {
		t.raise(TypeError, "must be str or None, not %s", t.typeName(sep))
	}
	if p == "" {
		t.raise(ValueError, "empty separator")
	}
	if !right {
		if n >= 0 {
			n++
		}
		return t.parts(s, p, n)
	}
	if n < 0 {
		return t.parts(s, p, -1)
	}
	var out []string
	for ; n > 0; n-- {
		t.step(0)
		i := strings.LastIndex(s, p)
		if i < 0 {
			break
		}
		out = push(t, out, s[i+len(p):])
		s = s[:i]
	}
	out = append(out, s)
	slices.Reverse(out)
	return out
}

// splitLines cuts at every kind of line end. For bytes only those of ASCII count.
func (t *Thread) splitLines(s string, keep, bytes bool) []string {
	var out []string
	from := 0
	for i, n := 0, 0; i < len(s); n++ {
		r, w := rune(s[i]), 1
		if !bytes && r >= 0x80 {
			r, w = firstRune(s[i:])
		}
		if n&(1<<14-1) == 0 {
			t.step(256)
		}
		end := r == '\n' || r == '\r' || !bytes && (r == '\v' || r == '\f' || r >= 0x1c && r <= 0x1e || r == 0x85 || r == 0x2028 || r == 0x2029)
		i += w
		if !end {
			continue
		}
		stop := i - w
		if r == '\r' && i < len(s) && s[i] == '\n' {
			i++
		}
		if keep {
			stop = i
		}
		out = push(t, out, s[from:stop])
		from = i
	}
	if from < len(s) {
		out = push(t, out, s[from:])
	}
	return out
}

func (t *Thread) title(s string) string {
	b := t.text()
	in := false
	for r := range t.chars(s) {
		switch {
		case in:
			b.char(unicode.ToLower(r))
		case r == 0xdf:
			b.add("Ss")
		default:
			b.char(unicode.ToTitle(r))
		}
		in = isCased(r)
	}
	return b.String()
}

var (
	upperCase = cases.Upper(language.Und)
	lowerCase = cases.Lower(language.Und)
	foldCase  = cases.Fold()
)

// recased changes s by a function for ASCII, or another for all the rest.
func (t *Thread) recased(s string, ascii func(string) string, full cases.Caser) string {
	if !isASCII(s) && utf8.ValidString(s) {
		return t.changed(s, full.String)
	}
	return t.changed(s, ascii)
}

func (t *Thread) upper(s string) string { return t.recased(s, strings.ToUpper, upperCase) }
func (t *Thread) lower(s string) string { return t.recased(s, strings.ToLower, lowerCase) }

func init() {
	c := strT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		var v, enc, errs Value
		if len(a) > 1 {
			v = a[1]
		}
		if len(a) > 2 {
			enc = a[2]
		}
		if len(a) > 3 {
			errs = a[3]
		}
		for i := range kw.len() {
			switch kw.k[i] {
			case "object":
				v = kw.v[i]
			case "encoding":
				enc = kw.v[i]
			case "errors":
				errs = kw.v[i]
			default:
				t.raise(TypeError, "'%s' is an invalid keyword argument for str()", kw.k[i])
			}
		}
		if v == nil {
			return ""
		}
		if enc == nil && errs == nil {
			s := t.strValue(v)
			if o, ok := s.(*Object); ok && a[0] == Value(strT) {
				return o
			}
			return base(s)
		}
		if _, ok := base(v).(string); ok {
			t.raise(TypeError, "decoding str is not supported")
		}
		if !t.isBytes(base(v)) {
			t.raise(TypeError, "decoding to str: need a bytes-like object, %s found", t.typeName(v))
		}
		return t.decode(t.copied(t.bytesOf(base(v))), t.optStr(enc, "utf-8"), t.optStr(errs, "strict"))
	}
	test := func(name string, ok func(r rune) bool) {
		c.def(name, "", func(t *Thread, a []Value) Value {
			for r := range t.chars(a[0].(string)) {
				if !ok(r) {
					return false
				}
			}
			return a[0].(string) != ""
		})
	}
	test("isalnum", func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsNumber(r) })
	test("isalpha", unicode.IsLetter)
	test("isdecimal", unicode.IsDigit)
	test("isdigit", func(r rune) bool {
		return unicode.IsDigit(r) || r == 0xb2 || r == 0xb3 || r == 0xb9 || r >= 0x2070 && r <= 0x2089 && r != 0x2071 || r >= 0x2460 && r <= 0x2468
	})
	test("isnumeric", unicode.IsNumber)
	test("isspace", isSpace)
	c.def("isascii", "", func(_ *Thread, a []Value) Value { return isASCII(a[0].(string)) })
	c.def("isprintable", "", func(t *Thread, a []Value) Value {
		for r := range t.chars(a[0].(string)) {
			if !printable(r) {
				return false
			}
		}
		return true
	})
	c.def("isidentifier", "", func(t *Thread, a []Value) Value { return t.identifier(a[0].(string)) })
	cased := func(name string, bad, good func(rune) bool) {
		c.def(name, "", func(t *Thread, a []Value) Value {
			any := false
			for r := range t.chars(a[0].(string)) {
				if bad(r) {
					return false
				}
				any = any || good(r)
			}
			return any
		})
	}
	cased("islower", func(r rune) bool { return unicode.IsUpper(r) || unicode.IsTitle(r) }, unicode.IsLower)
	cased("isupper", func(r rune) bool { return unicode.IsLower(r) || unicode.IsTitle(r) }, unicode.IsUpper)
	c.def("istitle", "", func(t *Thread, a []Value) Value {
		any, in := false, false
		for r := range t.chars(a[0].(string)) {
			switch {
			case unicode.IsUpper(r) || unicode.IsTitle(r):
				if in {
					return false
				}
				in, any = true, true
			case unicode.IsLower(r):
				if !in {
					return false
				}
				any = true
			default:
				in = false
			}
		}
		return any
	})
	change := func(name string, f func(t *Thread, s string) string) {
		c.def(name, "", func(t *Thread, a []Value) Value { return f(t, a[0].(string)) })
	}
	change("upper", (*Thread).upper)
	change("lower", (*Thread).lower)
	change("title", (*Thread).title)
	change("casefold", func(t *Thread, s string) string { return t.recased(s, strings.ToLower, foldCase) })
	change("capitalize", func(t *Thread, s string) string {
		if s == "" {
			return s
		}
		r, n := firstRune(s)
		first := "Ss"
		if r != 0xdf {
			first = chr(unicode.ToTitle(r))
		}
		b := t.text()
		b.room(len(s))
		b.add(first)
		b.add(t.lower(s[n:]))
		return b.String()
	})
	change("swapcase", func(t *Thread, s string) string {
		return t.mapped(s, func(r rune) rune {
			if unicode.IsUpper(r) {
				return unicode.ToLower(r)
			}
			return unicode.ToUpper(r)
		})
	})
	strip := func(name string, left, right bool) {
		c.def(name, "chars=, /", func(t *Thread, a []Value) Value {
			s := a[0].(string)
			cut := isSpace
			if a[1] != nil && a[1] != None {
				set, ok := base(a[1]).(string)
				if !ok {
					t.raise(TypeError, "%s arg must be None or str", name)
				}
				if cut = func(r rune) bool { return strings.ContainsRune(set, r) }; len(set) > 64 {
					in := map[rune]bool{} // of which there are no more than Unicode has
					for r := range t.chars(set) {
						in[r] = true
					}
					cut = func(r rune) bool { return in[r] }
				}
			}
			t.step(len(s) / 1024)
			if left {
				s = strings.TrimLeftFunc(s, cut)
			}
			if right {
				s = strings.TrimRightFunc(s, cut)
			}
			return s
		})
	}
	strip("strip", true, true)
	strip("lstrip", true, false)
	strip("rstrip", false, true)
	just := func(name string, align byte) {
		c.def(name, "width, fillchar=, /", func(t *Thread, a []Value) Value {
			f := fspec{fill: " ", align: align, width: int(max(0, min(t.index(a[1]), maxField+1)))}
			if a[2] != nil {
				s, ok := base(a[2]).(string)
				if !ok {
					t.raise(TypeError, "The fill character must be a unicode character, not %s", t.typeName(a[2]))
				}
				if t.long(s) != 1 {
					t.raise(TypeError, "The fill character must be exactly one character long")
				}
				f.fill = s
			}
			if n := f.width - t.long(a[0].(string)); align == '^' && n > 0 { // the odd one goes to the left when the width is odd
				left := n/2 + n&f.width&1
				b := t.text()
				b.repeat(f.fill, left)
				b.add(a[0].(string))
				b.repeat(f.fill, n-left)
				return b.String()
			}
			return t.pad(f, "", a[0].(string), align)
		})
	}
	just("ljust", '<')
	just("rjust", '>')
	just("center", '^')
	c.def("zfill", "width, /", func(t *Thread, a []Value) Value {
		s, sign := a[0].(string), ""
		if s != "" && (s[0] == '-' || s[0] == '+') {
			sign, s = s[:1], s[1:]
		}
		return t.pad(fspec{fill: "0", align: '=', width: int(max(0, min(t.index(a[1]), maxField+1)))}, sign, s, '=')
	})
	c.def("find", "sub, start=, end=, /", func(t *Thread, a []Value) Value { return t.findIn(a, false, "") })
	c.def("rfind", "sub, start=, end=, /", func(t *Thread, a []Value) Value { return t.findIn(a, true, "") })
	c.def("index", "sub, start=, end=, /", func(t *Thread, a []Value) Value { return t.findIn(a, false, "index") })
	c.def("rindex", "sub, start=, end=, /", func(t *Thread, a []Value) Value { return t.findIn(a, true, "rindex") })
	c.def("count", "sub, start=, end=, /", func(t *Thread, a []Value) Value {
		x := t.wantStr(a[1], "count", 1)
		s := a[0].(string)
		from, to, ok := t.window(s, a[2], a[3])
		if !ok {
			return int64(0)
		}
		return int64(t.countOf(s[from:to], x))
	})
	c.def("startswith", "prefix, start=, end=, /", affix(false))
	c.def("endswith", "suffix, start=, end=, /", affix(true))
	c.def("removeprefix", "prefix, /", func(t *Thread, a []Value) Value {
		return strings.TrimPrefix(a[0].(string), t.wantStr(a[1], "removeprefix", 0))
	})
	c.def("removesuffix", "suffix, /", func(t *Thread, a []Value) Value {
		return strings.TrimSuffix(a[0].(string), t.wantStr(a[1], "removesuffix", 0))
	})
	c.def("split", "sep=, maxsplit=", func(t *Thread, a []Value) Value { return t.strs(t.split(a[0].(string), a[1], a[2], false)) })
	c.def("rsplit", "sep=, maxsplit=", func(t *Thread, a []Value) Value { return t.strs(t.split(a[0].(string), a[1], a[2], true)) })
	c.def("splitlines", "keepends=", func(t *Thread, a []Value) Value {
		return t.strs(t.splitLines(a[0].(string), a[1] != nil && t.truth(a[1]), false))
	})
	part := func(name string, last bool) {
		c.def(name, "sep, /", func(t *Thread, a []Value) Value {
			s, sep := a[0].(string), t.wantStr(a[1], name, 0)
			if sep == "" {
				t.raise(ValueError, "empty separator")
			}
			t.step(len(s) / 1024)
			i := 0
			if last {
				i = strings.LastIndex(s, sep)
			} else {
				i = strings.Index(s, sep)
			}
			if i < 0 {
				if last {
					return NewTuple("", "", s)
				}
				return NewTuple(s, "", "")
			}
			return NewTuple(s[:i], sep, s[i+len(sep):])
		})
	}
	part("partition", false)
	part("rpartition", true)
	c.def("replace", "old, new, count=, /", func(t *Thread, a []Value) Value {
		s, old, to := a[0].(string), t.wantStr(a[1], "replace", 1), t.wantStr(a[2], "replace", 2)
		return t.replaced(s, old, to, t.limitOf(a[3]))
	})
	c.def("join", "iterable, /", func(t *Thread, a []Value) Value {
		if t.special(a[1], "__iter__") == nil && t.special(a[1], "__getitem__") == nil {
			t.raise(TypeError, "can only join an iterable")
		}
		l := t.list(a[1])
		sep := a[0].(string)
		parts := some[string](t, len(l))
		for i, v := range l {
			s, ok := base(v).(string)
			if !ok {
				t.raise(TypeError, "sequence item %d: expected str instance, %s found", i, t.typeName(v))
			}
			parts[i] = s
		}
		return t.joinedBy(parts, sep)
	})
	c.def("expandtabs", "tabsize=", func(t *Thread, a []Value) Value {
		n := 8
		if a[1] != nil {
			n = int(min(t.index(a[1]), 1<<16))
		}
		b := t.text()
		col := 0
		for r := range t.chars(a[0].(string)) {
			switch r {
			case '\t':
				if n > 0 {
					k := n - col%n
					col += k
					b.repeat(" ", k)
				}
			case '\n', '\r':
				col = 0
				b.char(r)
			default:
				col++
				b.char(r)
			}
		}
		return b.String()
	})
	c.def("encode", "encoding=, errors=", func(t *Thread, a []Value) Value {
		return Bytes(t.encode(a[0].(string), t.optStr(a[1], "utf-8"), t.optStr(a[2], "strict")))
	})
	c.defRaw("format", func(t *Thread, a []Value, kw *Kw) Value {
		l := a[1:]
		if l == nil {
			l = []Value{}
		}
		return t.formatWith(a[0].(string), &fields{args: l, kw: func(name string) Value {
			v := kw.get(name)
			if v == nil {
				t.throw(newExc(KeyError, name))
			}
			return v
		}}, 2)
	})
	c.def("format_map", "mapping, /", func(t *Thread, a []Value) Value {
		return t.formatWith(a[0].(string), &fields{kw: func(name string) Value { return t.item(a[1], name) }}, 2)
	})
	c.static("maketrans", "x, y=, z=, /", func(t *Thread, a []Value) Value {
		d := NewDict()
		if a[1] == nil {
			x, ok := a[0].(*Dict)
			if !ok {
				t.raise(TypeError, "if you give only one argument to maketrans it must be a dict")
			}
			for _, e := range x.ents {
				if s, ok := e.k.(string); ok {
					if t.long(s) != 1 {
						t.raise(ValueError, "string keys in translate table must be of length 1")
					}
					r, _ := firstRune(s)
					t.set(d, int64(r), e.v)
				} else if e.n != nil {
					t.set(d, e.k, e.v)
				}
			}
			return d
		}
		from, to := t.runes(t.wantStr(a[0], "maketrans", 1)), t.runes(t.wantStr(a[1], "maketrans", 2))
		if len(from) != len(to) {
			t.raise(ValueError, "the first two maketrans arguments must have equal length")
		}
		for i, r := range from {
			t.set(d, int64(r), int64(to[i]))
		}
		if a[2] != nil {
			for r := range t.chars(t.wantStr(a[2], "maketrans", 3)) {
				t.set(d, int64(r), None)
			}
		}
		return d
	})
	c.def("translate", "table, /", func(t *Thread, a []Value) Value {
		b := t.text()
		for r := range t.chars(a[0].(string)) {
			t.step(1)
			var v Value
			if d, ok := a[1].(*Dict); ok {
				v, _ = t.get(d, int64(r))
			} else {
				t.catch(func() { v = t.item(a[1], int64(r)) }, LookupError)
			}
			switch x := base(v).(type) {
			case nil:
				b.char(r)
			case noneT:
			case int64:
				b.char(rune(x))
			case string:
				b.add(x)
			default:
				t.raise(TypeError, "character mapping must return integer, None or str")
			}
		}
		return b.String()
	})
	arithmetic(strT, opAdd, opMul, opMod)
	c.def("__rmul__", "value, /", func(t *Thread, a []Value) Value { return t.native(opMul, a[0], base(a[1])) })
	c.def("__getnewargs__", "", func(_ *Thread, a []Value) Value { return NewTuple(a[0]) })
}

func (t *Thread) optStr(v Value, def string) string {
	if v == nil || v == None {
		return def
	}
	s, ok := base(v).(string)
	if !ok {
		t.raise(TypeError, "argument must be str, not %s", t.typeName(v))
	}
	return s
}
