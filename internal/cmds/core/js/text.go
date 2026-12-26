package js

import (
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// byteAt is where unit i of s is among its bytes, and unitAt2 the other way round.
func (in *Interp) byteAt(s string, i int) int {
	if in.wide(s) == nil {
		return min(i, len(s))
	}
	in.step(i / 16)
	at := 0
	for i > 0 && at < len(s) {
		r, n := decode(s[at:])
		if at += n; r >= 0x10000 {
			i--
		}
		i--
	}
	return at
}

func (in *Interp) unitsBefore(s string, at int) int {
	if at < 0 {
		return at
	}
	if in.wide(s) == nil {
		return at
	}
	in.step(at / 16)
	n := 0
	for i := 0; i < at; {
		r, w := decode(s[i:])
		if i += w; r >= 0x10000 {
			n++
		}
		n++
	}
	return n
}

func (in *Interp) thisText(this any, method string) string {
	switch x := this.(type) {
	case string:
		return x
	case nil, nullT:
		panic(in.typeError("String.prototype." + method + " called on null or undefined"))
	}
	return in.str(this)
}

func (in *Interp) isRegex(v any) (*Object, *regex) {
	if o, ok := v.(*Object); ok {
		if r, ok := o.in.(*regex); ok {
			return o, r
		}
	}
	return nil, nil
}

func (in *Interp) texts() {
	p := &in.p
	p.str = in.proto(p.object, "String")
	p.str.in = ""
	text := func(a []any) string {
		if len(a) == 0 {
			return ""
		}
		if y, ok := a[0].(*Symbol); ok {
			return plain(y)
		}
		return in.str(a[0])
	}
	c := in.class("String", 1, p.str, func(a []any, _ *Object) any {
		o := in.objectOf(text(a))
		return o
	}, func(_ any, a []any) any { return text(a) })
	in.methods(c, "String",
		m{"fromCharCode", 1, func(_ any, a []any) any {
			in.sized(3 * len(a))
			b := make([]byte, 0, len(a)+4)
			for _, v := range a {
				b = putUnit(b, uint16(uint32Of(in.num(v)))) //nolint:gosec // as the language has it
			}
			return string(b)
		}},
		m{"fromCodePoint", 1, func(_ any, a []any) any {
			in.sized(4 * len(a))
			b := make([]byte, 0, len(a)+4)
			for _, v := range a {
				f := in.num(v)
				if f < 0 || f > 0x10ffff || f != float64(int(f)) {
					panic(in.rangeError("Invalid code point " + in.str(v)))
				}
				if f < 0x10000 {
					b = putUnit(b, uint16(f))
				} else {
					b = utf8.AppendRune(b, rune(f))
				}
			}
			return string(b)
		}},
		m{"raw", 1, func(_ any, a []any) any {
			if nullish(arg(a, 0)) {
				panic(in.typeError("Cannot convert undefined or null to object"))
			}
			l := in.items(in.get(arg(a, 0), k("raw")))
			b := in.build()
			for i, s := range l {
				_, _ = b.WriteString(in.str(s))
				if i < len(l)-1 && i+1 < len(a) {
					_, _ = b.WriteString(in.str(a[i+1]))
				}
			}
			return in.built(b)
		}},
	)
	// of gives a method the text that it is for.
	of := func(name string, n int, f func(s string, a []any) any) m {
		return m{name, n, func(this any, a []any) any { return f(in.thisText(this, name), a) }}
	}
	pad := func(front bool) func(string, []any) any {
		return func(s string, a []any) any {
			fill := " "
			if arg(a, 1) != nil {
				fill = in.str(a[1])
			}
			n := in.int(arg(a, 0), 0) - in.length(s)
			if n <= 0 || fill == "" {
				return s
			}
			u := in.length(fill)
			if n > maxText || n*len(fill) > 1<<29-24 {
				panic(in.rangeError("Invalid string length"))
			}
			b := in.build()
			if !front {
				_, _ = b.WriteString(s)
			}
			b.Repeat(fill, n/u)
			_, _ = b.WriteString(in.cut(fill, 0, n%u))
			if front {
				_, _ = b.WriteString(s)
			}
			return in.built(b)
		}
	}
	noRegex := func(v any, name string) string {
		if o, _ := in.isRegex(v); o != nil {
			panic(in.typeError("First argument to String.prototype." + name + " must not be a regular expression"))
		}
		return in.str(v)
	}
	mapped := func(f func(string) string) func(string, []any) any {
		return func(s string, _ []any) any {
			in.sized(2 * len(s))
			return f(s)
		}
	}
	in.methods(p.str, "String",
		m{"toString", 0, func(this any, _ []any) any { return in.boxed(this) }},
		m{"valueOf", 0, func(this any, _ []any) any { return in.boxed(this) }},
		of("at", 1, func(s string, a []any) any {
			i := in.int(arg(a, 0), 0)
			if i < 0 {
				i += in.length(s)
			}
			if i < 0 || i >= in.length(s) {
				return nil
			}
			return in.charAt(s, i)
		}),
		of("charAt", 1, func(s string, a []any) any {
			if i := in.int(arg(a, 0), 0); i >= 0 && i < in.length(s) {
				return in.charAt(s, i)
			}
			return ""
		}),
		of("charCodeAt", 1, func(s string, a []any) any {
			if i := in.int(arg(a, 0), 0); i >= 0 && i < in.length(s) {
				return float64(in.unitAt(s, i))
			}
			return parse("x")
		}),
		of("codePointAt", 1, func(s string, a []any) any {
			i := in.int(arg(a, 0), 0)
			if i < 0 || i >= in.length(s) {
				return nil
			}
			c := in.unitAt(s, i)
			if c >= 0xd800 && c < 0xdc00 && i+1 < in.length(s) {
				if d := in.unitAt(s, i+1); d >= 0xdc00 && d < 0xe000 {
					return float64(0x10000 + (int(c)-0xd800)<<10 + int(d) - 0xdc00)
				}
			}
			return float64(c)
		}),
		of("concat", 1, func(s string, a []any) any {
			for _, v := range a {
				s = in.join(s, in.str(v))
			}
			return s
		}),
		of("startsWith", 1, func(s string, a []any) any {
			t := noRegex(arg(a, 0), "startsWith")
			return strings.HasPrefix(s[in.byteAt(s, max(0, in.int(arg(a, 1), 0))):], t)
		}),
		of("endsWith", 1, func(s string, a []any) any {
			t := noRegex(arg(a, 0), "endsWith")
			if arg(a, 1) != nil {
				s = s[:in.byteAt(s, max(0, in.int(a[1], 0)))]
			}
			return strings.HasSuffix(s, t)
		}),
		of("includes", 1, func(s string, a []any) any {
			t := noRegex(arg(a, 0), "includes")
			in.step(len(s) / 64)
			return strings.Contains(s[in.byteAt(s, max(0, in.int(arg(a, 1), 0))):], t)
		}),
		of("indexOf", 1, func(s string, a []any) any {
			at := in.byteAt(s, max(0, in.int(arg(a, 1), 0)))
			in.step((len(s) - at) / 64)
			i := strings.Index(s[at:], in.str(arg(a, 0)))
			if i < 0 {
				return -1.0
			}
			return float64(in.unitsBefore(s, at+i))
		}),
		of("lastIndexOf", 1, func(s string, a []any) any {
			t := in.str(arg(a, 0))
			end := len(s)
			if v := arg(a, 1); v != nil {
				end = min(len(s), in.byteAt(s, max(0, in.int(v, 0)))+len(t))
			}
			in.step(len(s) / 64)
			return float64(in.unitsBefore(s, strings.LastIndex(s[:end], t)))
		}),
		of("localeCompare", 1, func(s string, a []any) any { return float64(in.collate(s, in.str(arg(a, 0)))) }),
		of("normalize", 0, func(s string, a []any) any {
			how := "NFC"
			if arg(a, 0) != nil {
				how = in.str(a[0])
			}
			f, ok := map[string]norm.Form{"NFC": norm.NFC, "NFD": norm.NFD, "NFKC": norm.NFKC, "NFKD": norm.NFKD}[how]
			if !ok {
				panic(in.rangeError("The normalization form should be one of NFC, NFD, NFKC, NFKD."))
			}
			if f.IsNormalString(s) {
				return s
			}
			in.sized(4 * len(s))
			in.step(len(s) / 4)
			return fixPairs(f.String(s))
		}),
		of("isWellFormed", 0, func(s string, _ []any) any { return clean(s) == s }),
		of("toWellFormed", 0, func(s string, _ []any) any { return clean(s) }),
		of("padStart", 2, pad(true)), of("padEnd", 2, pad(false)),
		of("repeat", 1, func(s string, a []any) any {
			n := in.whole(arg(a, 0))
			if n < 0 || n > 1<<40 {
				if in.major() == "18" {
					panic(in.rangeError("Invalid count value"))
				}
				panic(in.rangeError("Invalid count value: " + in.str(arg(a, 0))))
			}
			if s == "" || n == 0 {
				return ""
			}
			if n*float64(len(s)) > 1<<29 {
				panic(in.rangeError("Invalid string length"))
			}
			b := in.build()
			b.Repeat(s, int(n))
			return fixPairs(in.built(b))
		}),
		of("slice", 2, func(s string, a []any) any {
			n := in.length(s)
			return in.cut(s, in.from(arg(a, 0), n, 0), in.from(arg(a, 1), n, n))
		}),
		of("substring", 2, func(s string, a []any) any {
			n := in.length(s)
			i, j := max(0, min(n, in.int(arg(a, 0), 0))), max(0, min(n, in.int(arg(a, 1), n)))
			return in.cut(s, min(i, j), max(i, j))
		}),
		of("substr", 2, func(s string, a []any) any {
			n := in.length(s)
			i := in.from(arg(a, 0), n, 0)
			return in.cut(s, i, min(n, i+max(0, in.int(arg(a, 1), n))))
		}),
		of("toLowerCase", 0, mapped(strings.ToLower)), of("toUpperCase", 0, mapped(upper)),
		of("toLocaleLowerCase", 0, mapped(strings.ToLower)), of("toLocaleUpperCase", 0, mapped(upper)),
		of("trim", 0, func(s string, _ []any) any { return in.piece(s, trim(s)) }),
		of("trimStart", 0, func(s string, _ []any) any { return in.piece(s, strings.TrimLeft(s, white)) }),
		of("trimEnd", 0, func(s string, _ []any) any { return in.piece(s, strings.TrimRight(s, white)) }),
		of("split", 2, func(s string, a []any) any {
			most := maxSlots
			if v := arg(a, 1); v != nil {
				most = min(most, int(uint32Of(in.num(v))))
			}
			if o, r := in.isRegex(arg(a, 0)); o != nil {
				return in.splitBy(s, r, most)
			}
			o := in.array(nil)
			switch sep := arg(a, 0); {
			case most == 0:
			case sep == nil:
				in.append(o, s)
			case sep == "":
				if u := in.wide(s); u != nil {
					for i := range min(most, len(u)) {
						in.append(o, in.fromUnits(u[i:i+1]))
					}
					break
				}
				for i := range min(most, len(s)) {
					in.append(o, in.piece(s, s[i:i+1]))
				}
			default:
				t := in.str(sep)
				in.step(len(s) / 64)
				for rest := s; len(o.arr) < most; {
					before, after, ok := strings.Cut(rest, t)
					if in.append(o, in.piece(s, before)); !ok {
						break
					}
					rest = after
				}
			}
			return o
		}),
		of("search", 1, func(s string, a []any) any {
			c := in.match(in.regexOf(arg(a, 0), "").p, s, 0, false)
			if c == nil {
				return -1.0
			}
			return float64(in.unitsBefore(s, c[0]))
		}),
		of("match", 1, func(s string, a []any) any {
			r := in.regexOf(arg(a, 0), "")
			if !strings.Contains(r.flags, "g") {
				if o, _ := in.isRegex(arg(a, 0)); o != nil {
					return in.execute(o, r, s)
				}
				return in.found(r, s, in.match(r.p, s, 0, false))
			}
			o := in.array(nil)
			in.matches(r, s, func(c []int) bool { in.append(o, s[c[0]:c[1]]); return true })
			if len(o.arr) == 0 {
				return null
			}
			return o
		}),
		of("matchAll", 1, func(s string, a []any) any {
			r := in.regexOf(arg(a, 0), "g")
			if !strings.Contains(r.flags, "g") {
				panic(in.typeError("String.prototype.matchAll called with a non-global RegExp argument"))
			}
			at := 0
			return in.walk("RegExp String Iterator", s, func() (any, bool) {
				if at > len(s) {
					return nil, false
				}
				c := in.match(r.p, s, at, strings.Contains(r.flags, "y"))
				if c == nil {
					at = len(s) + 1
					return nil, false
				}
				at = pastMatch(s, c)
				return in.found(r, s, c), true
			})
		}),
		of("replace", 2, func(s string, a []any) any { return in.replace(s, arg(a, 0), arg(a, 1), false) }),
		of("replaceAll", 2, func(s string, a []any) any {
			if o, r := in.isRegex(arg(a, 0)); o != nil && !strings.Contains(r.flags, "g") {
				panic(in.typeError("String.prototype.replaceAll called with a non-global RegExp argument"))
			}
			return in.replace(s, arg(a, 0), arg(a, 1), true)
		}),
	)
	p.str.put(key{y: p.iterator}, in.func_("[Symbol.iterator]", 0, func(this any, _ []any) any {
		s := in.thisText(this, "[Symbol.iterator]")
		i := 0
		return in.walk("String Iterator", s, func() (any, bool) {
			if i >= len(s) {
				return nil, false
			}
			_, n := decode(s[i:])
			i += n
			return in.piece(s, s[i-n:i]), true
		})
	}), fHid)
}

func (in *Interp) boxed(this any) string {
	if o, ok := this.(*Object); ok {
		this = o.in
	}
	s, ok := this.(string)
	if !ok {
		panic(in.typeError("String.prototype.toString requires that 'this' be a String"))
	}
	return s
}

// collate compares as people do: letters before their capitals, whatever else is different counting for more.
func (in *Interp) collate(a, b string) int {
	in.step(min(len(a), len(b)) / 8)
	in.sized(len(a) + len(b))
	if c := strings.Compare(strings.ToLower(a), strings.ToLower(b)); c != 0 {
		return c
	}
	return -strings.Compare(a, b)
}

// Regular expressions.

func (in *Interp) newRegex(src, flags string) *Object {
	for i, c := range flags {
		if !strings.ContainsRune("dgimsuvy", c) || strings.ContainsRune(flags[:i], c) {
			panic(in.fail(in.p.syntaxError, "Invalid flags supplied to RegExp constructor '"+flags+"'"))
		}
	}
	p, bad := in.pattern(src, flags)
	if bad != "" {
		panic(in.fail(in.p.syntaxError, "Invalid regular expression: /"+src+"/"+flags+": "+bad))
	}
	o := in.object()
	b := []byte(flags)
	slices.Sort(b)
	o.class, o.proto, o.in = "RegExp", in.p.regexp, &regex{src, string(b), p}
	o.put(k("lastIndex"), 0.0, fWrite)
	return o
}

func (in *Interp) regexOf(v any, flags string) *regex {
	if _, r := in.isRegex(v); r != nil {
		return r
	}
	s := ""
	if v != nil {
		s = in.str(v)
	}
	return in.newRegex(s, flags).in.(*regex)
}

func pastMatch(s string, c []int) int {
	if c[1] > c[0] {
		return c[1]
	}
	if c[1] >= len(s) {
		return len(s) + 1
	}
	_, n := decode(s[c[1]:])
	return c[1] + n
}

// matches calls f with each match.
func (in *Interp) matches(r *regex, s string, f func(c []int) bool) {
	for at := 0; at <= len(s); {
		c := in.match(r.p, s, at, strings.Contains(r.flags, "y"))
		if c == nil || !f(c) {
			return
		}
		at = pastMatch(s, c)
	}
}

func (in *Interp) group(s string, c []int, i int) any {
	if 2*i+1 >= len(c) || c[2*i] < 0 || c[2*i+1] < 0 {
		return nil
	}
	return in.piece(s, s[c[2*i]:c[2*i+1]])
}

func (in *Interp) namedGroups(r *regex, s string, c []int) any {
	var g *Object
	for i, n := range r.p.names {
		if n != "" {
			if g == nil {
				g = in.object()
				g.proto = nil
			}
			g.put(k(n), in.group(s, c, i), fAll)
		}
	}
	if g == nil {
		return nil
	}
	return g
}

// found is what exec gives.
func (in *Interp) found(r *regex, s string, c []int) any {
	if c == nil {
		return null
	}
	o := in.array(nil)
	for i := range r.p.names {
		in.append(o, in.group(s, c, i))
	}
	o.put(k("index"), float64(in.unitsBefore(s, c[0])), fAll)
	o.put(k("input"), s, fAll)
	o.put(k("groups"), in.namedGroups(r, s, c), fAll)
	return o
}

func (in *Interp) execute(o *Object, r *regex, s string) any {
	c := in.advance(o, r, s)
	return in.found(r, s, c)
}

// advance is a match from lastIndex on, for expressions that have it.
func (in *Interp) advance(o *Object, r *regex, s string) []int {
	keeps := strings.ContainsAny(r.flags, "gy")
	at := 0
	if keeps {
		u := in.int(in.get(o, k("lastIndex")), 0)
		if u < 0 || u > in.length(s) {
			in.set(o, k("lastIndex"), 0.0)
			return nil
		}
		at = in.byteAt(s, u)
	}
	c := in.match(r.p, s, at, strings.Contains(r.flags, "y"))
	if keeps {
		end := 0.0
		if c != nil {
			end = float64(in.unitsBefore(s, c[1]))
		}
		in.set(o, k("lastIndex"), end)
	}
	return c
}

func (in *Interp) splitBy(s string, r *regex, most int) *Object {
	o := in.array(nil)
	if s == "" {
		if in.match(r.p, s, 0, true) == nil && most > 0 {
			in.append(o, s)
		}
		return o
	}
	last := 0
	for at := 0; at < len(s) && len(o.arr) < most; {
		c := in.match(r.p, s, at, false)
		if c == nil || c[0] >= len(s) {
			break
		}
		if c[1] == last || c[1] == c[0] && c[0] == last {
			at = pastMatch(s, []int{max(at, c[1]), max(at, c[1])})
			continue
		}
		in.append(o, in.piece(s, s[last:c[0]]))
		for i := 1; i < len(r.p.names) && len(o.arr) < most; i++ {
			in.append(o, in.group(s, c, i))
		}
		last = c[1]
		at = pastMatch(s, c)
	}
	if len(o.arr) < most {
		in.append(o, in.piece(s, s[last:]))
	}
	return o
}

func (in *Interp) replace(s string, what, with any, all bool) string {
	b := in.build()
	last := 0
	f := callable(with)
	t := ""
	if !f {
		t = in.str(with)
	}
	one := func(c []int, r *regex) {
		_, _ = b.WriteString(s[last:c[0]])
		last = c[1]
		if !f {
			in.expand(b, t, s, c, r)
			return
		}
		a := []any{s[c[0]:c[1]]}
		var groups any
		if r != nil {
			for i := 1; i < len(r.p.names); i++ {
				a = append(a, in.group(s, c, i))
			}
			groups = in.namedGroups(r, s, c)
		}
		if a = append(a, float64(in.unitsBefore(s, c[0])), s); groups != nil {
			a = append(a, groups)
		}
		in.charge(16 * len(a))
		_, _ = b.WriteString(in.str(in.call(with, nil, a...)))
	}
	if o, r := in.isRegex(what); o != nil {
		if strings.Contains(r.flags, "g") {
			in.set(o, k("lastIndex"), 0.0)
			in.matches(r, s, func(c []int) bool { one(c, r); return true })
		} else if c := in.advance(o, r, s); c != nil {
			one(c, r)
		}
	} else {
		w := in.str(what)
		in.step(len(s) / 64)
		for at := 0; at <= len(s); {
			i := strings.Index(s[at:], w)
			if i < 0 {
				break
			}
			c := []int{at + i, at + i + len(w)}
			if one(c, nil); !all {
				break
			}
			in.step(1)
			at = pastMatch(s, c)
		}
	}
	if last == 0 {
		return s
	}
	_, _ = b.WriteString(s[last:])
	return fixPairs(in.built(b))
}

type writer interface{ WriteString(s string) (int, error) }

// expand writes what $1 and its like mean in the text to put in.
func (in *Interp) expand(b writer, t, s string, c []int, r *regex) {
	for {
		i := strings.IndexByte(t, '$')
		if i < 0 || i+1 >= len(t) {
			_, _ = b.WriteString(t)
			return
		}
		_, _ = b.WriteString(t[:i])
		in.step(1)
		n := 2
		out := t[i : i+2]
		switch x := t[i+1]; {
		case x == '$':
			out = "$"
		case x == '&':
			out = s[c[0]:c[1]]
		case x == '`':
			out = s[:c[0]]
		case x == '\'':
			out = s[c[1]:]
		case x >= '0' && x <= '9' && r != nil:
			g := int(x - '0')
			if i+2 < len(t) && t[i+2] >= '0' && t[i+2] <= '9' && g*10+int(t[i+2]-'0') < len(r.p.names) && g*10+int(t[i+2]-'0') > 0 {
				g, n = g*10+int(t[i+2]-'0'), 3
			}
			if g > 0 && g < len(r.p.names) {
				out, _ = in.group(s, c, g).(string)
			}
		case x == '<' && r != nil && len(r.p.names) > 1:
			end := strings.IndexByte(t[i:], '>')
			if g := slices.Index(r.p.names, t[i+2:i+max(end, 2)]); end > 2 && g > 0 {
				out, _ = in.group(s, c, g).(string)
				n = end + 1
			}
		}
		_, _ = b.WriteString(out)
		t = t[i+n:]
	}
}

func (in *Interp) regexes() {
	proto := in.proto(in.p.object, "Object")
	in.p.regexp = proto
	for _, p := range in.laterRegex {
		proto.add(p)
	}
	in.laterRegex = nil
	build := func(a []any) any {
		src, flags := "(?:)", ""
		if _, r := in.isRegex(arg(a, 0)); r != nil {
			src, flags = r.src, r.flags
		} else if arg(a, 0) != nil {
			if src = in.str(a[0]); src == "" {
				src = "(?:)"
			}
		}
		if arg(a, 1) != nil {
			flags = in.str(a[1])
		}
		return in.newRegex(src, flags)
	}
	in.class("RegExp", 2, proto, func(a []any, _ *Object) any { return build(a) }, func(_ any, a []any) any { return build(a) })
	self := func(this any, s string) (*Object, *regex) {
		o, r := in.isRegex(this)
		if o == nil {
			panic(in.typeError("Method RegExp.prototype." + s + " called on incompatible receiver " + in.brief2(this)))
		}
		return o, r
	}
	in.methods(proto, "RegExp",
		m{"exec", 1, func(this any, a []any) any {
			o, r := self(this, "exec")
			return in.execute(o, r, in.str(arg(a, 0)))
		}},
		m{"test", 1, func(this any, a []any) any {
			o, r := self(this, "test")
			return in.advance(o, r, in.str(arg(a, 0))) != nil
		}},
		m{"toString", 0, func(this any, _ []any) any {
			_, r := self(this, "toString")
			return "/" + r.show() + "/" + r.flags
		}},
	)
	in.getter(proto, "source", func(this any, _ []any) any { _, r := self(this, "source"); return r.show() })
	in.getter(proto, "flags", func(this any, _ []any) any { _, r := self(this, "flags"); return r.flags })
	for name, f := range map[string]string{"global": "g", "ignoreCase": "i", "multiline": "m", "dotAll": "s", "unicode": "u", "sticky": "y", "hasIndices": "d"} {
		in.getter(proto, name, func(this any, _ []any) any { _, r := self(this, name); return strings.Contains(r.flags, f) })
	}
}

func (r *regex) show() string {
	if !strings.ContainsAny(r.src, "/\n") {
		return r.src
	}
	var b strings.Builder
	class := false
	for i := 0; i < len(r.src); i++ {
		switch c := r.src[i]; {
		case c == '\\' && i+1 < len(r.src):
			b.WriteByte(c)
			i++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			b.WriteByte('\\')
		case c == '\n':
			b.WriteString("\\n")
			continue
		}
		b.WriteByte(r.src[i])
	}
	return b.String()
}
