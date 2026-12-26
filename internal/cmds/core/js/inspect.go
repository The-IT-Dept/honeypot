package js

import (
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// inspector shows values as util.inspect does, with its rules for what goes on one line.
type inspector struct {
	in      *Interp
	depth   int // -1 for all
	width   int
	compact int
	most    int // elements of an array
	text    int // characters of a string
	colors  bool
	hidden  bool
	sorted  bool
	ind     int
	now     int // how deep the last object was
	up      []*Object
	loops   []*Object
	custom  bool
	made    int
}

func (in *Interp) inspector() *inspector {
	return &inspector{in: in, depth: 2, width: 80, compact: 3, most: 100, text: 10_000, custom: true}
}

// inspect is a value on its own.
func (in *Interp) inspect(v any, _ int) string {
	x := in.inspector()
	x.width = 128
	return x.value(v, 0, true)
}

var ansi = regexp.MustCompile("\x1b\\[\\d+m")

func (x *inspector) wide(s string) int {
	if x.colors {
		s = ansi.ReplaceAllString(s, "")
	}
	return utf8.RuneCountInString(s)
}

func (x *inspector) paint(s, style string) string {
	if !x.colors {
		return s
	}
	c := map[string][2]string{"special": {"36", "39"}, "number": {"33", "39"}, "null": {"1", "22"}, "undefined": {"90", "39"}, "string": {"32", "39"}, "date": {"35", "39"}, "regexp": {"31", "39"}}[style]
	return "\x1b[" + c[0] + "m" + s + "\x1b[" + c[1] + "m"
}

// quote puts the marks round a string that it has the fewest of.
func quote(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") {
		if !strings.Contains(s, `"`) {
			q = '"'
		} else if !strings.Contains(s, "`") && !strings.Contains(s, "${") {
			q = '`'
		}
	}
	var b strings.Builder
	b.WriteByte(q)
	for i := 0; i < len(s); {
		c := s[i]
		n := 1
		switch {
		case c == q || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			if j := strings.IndexByte("\b\t\n\f\r", c); j >= 0 {
				b.WriteString(`\` + "btnfr"[j:j+1])
			} else {
				b.WriteString(`\x` + strings.ToUpper(strconv.FormatInt(int64(c)+0x100, 16)[1:]))
			}
		case c >= 0x80:
			var r rune
			if r, n = decode(s[i:]); r >= 0xd800 && r < 0xe000 {
				b.WriteString(`\u` + strings.ToUpper(strconv.FormatInt(int64(r), 16)))
			} else if r < 0xa0 {
				b.WriteString(`\x` + strings.ToUpper(strconv.FormatInt(int64(r), 16)))
			} else {
				b.WriteString(s[i : i+n])
			}
		default:
			b.WriteByte(c)
		}
		i += n
	}
	b.WriteByte(q)
	return b.String()
}

func (x *inspector) prim(v any) string {
	switch y := v.(type) {
	case nil:
		return x.paint("undefined", "undefined")
	case nullT:
		return x.paint("null", "null")
	case float64:
		if y == 0 && math.Signbit(y) {
			return x.paint("-0", "number")
		}
		return x.paint(number(y), "number")
	case *big.Int:
		return x.paint(x.in.bigText(y, 10)+"n", "number")
	case bool:
		return x.paint(strconv.FormatBool(y), "number")
	case *Symbol:
		return x.paint(plain(y), "string")
	case string:
		more := ""
		if n := x.in.length(y); n > x.text {
			more = "... " + strconv.Itoa(n-x.text) + " more character" + plural(n-x.text)
			y = x.in.cut(y, 0, x.text)
		}
		x.in.charge(len(y))
		if n := strings.Count(y, "\n"); n > 0 {
			x.in.charge(3*len(y) + n*(64+x.ind))
		}
		if len(y) > 16 && len(y) > x.width-x.ind-4 && strings.Contains(y, "\n") {
			var l []string
			for s := range strings.SplitAfterSeq(y, "\n") {
				if s != "" {
					l = append(l, x.paint(quote(s), "string"))
				}
			}
			return strings.Join(l, " +\n"+spaces(x.ind+2)) + more
		}
		return x.paint(quote(y), "string") + more
	}
	return plain(v)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func spaces(n int) string {
	const s = "                                                                "
	b := ""
	for ; n > len(s); n -= len(s) {
		b += s
		if len(b) > 4096 {
			break
		}
	}
	return b + s[:max(0, n)]
}

var plainKey = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)

func (x *inspector) value(v any, depth int, typed bool) string {
	x.in.step(8)
	o, ok := v.(*Object)
	if !ok {
		return x.prim(v)
	}
	if x.made > maxText {
		panic(outOfMemory{})
	}
	for q := proxyOf(o); q != nil; q = proxyOf(o) {
		o = q.target
	}
	in := x.in
	if x.custom {
		if f := in.get(o, key{y: in.p.custom}); callable(f) && f != in.p.inspectFn {
			if in.p.inspectFn == nil {
				in.p.inspectFn, _ = in.get(in.require("util"), k("inspect")).(*Object)
			}
			d := any(float64(x.depth - depth))
			if x.depth < 0 {
				d = null
			}
			opts := in.object()
			opts.put(k("depth"), d, fAll)
			st := in.func_("stylize", 2, func(_ any, a []any) any { return in.str(arg(a, 0)) })
			opts.put(k("stylize"), st, fAll)
			opts.put(k("colors"), x.colors, fAll)
			r := in.call(f, o, d, opts, in.p.inspectFn)
			if r != o {
				if s, ok := r.(string); ok {
					x.in.sized(len(s) + strings.Count(s, "\n")*x.ind)
					return strings.ReplaceAll(s, "\n", "\n"+spaces(x.ind))
				}
				return x.value(r, depth, typed)
			}
		}
	}
	if slices.Contains(x.up, o) {
		i := slices.Index(x.loops, o)
		if i < 0 {
			i = len(x.loops)
			x.loops = append(x.loops, o)
		}
		return x.paint("[Circular *"+strconv.Itoa(i+1)+"]", "special")
	}
	in.deep()
	s := x.raw(o, depth)
	in.nest--
	x.made += len(s)
	in.charge(len(s))
	return s
}

func (x *inspector) prefix(ctor, tag, fallback, size string) string {
	if ctor == "" {
		if tag != "" && tag != fallback {
			return "[" + fallback + size + ": null prototype] [" + tag + "] "
		}
		return "[" + fallback + size + ": null prototype] "
	}
	if tag != "" && ctor != tag {
		return ctor + size + " [" + tag + "] "
	}
	return ctor + size + " "
}

func (x *inspector) raw(o *Object, depth int) string {
	in := x.in
	ctor := in.className(o)
	tag, _ := in.get(o, key{y: in.p.tag}).(string)
	if tag == ctor {
		tag = ""
	}
	var keys []key
	for _, q := range in.keys(o, x.hidden, true) {
		if _, ok := index(q.s); ok && q.y == nil && (o.isArray() || o.in != nil) {
			if _, view := o.in.(*view); view || o.isArray() {
				continue
			}
		}
		if x.hidden && (q.s == "stack" || q.s == "message" || q.s == "prototype") {
			continue
		}
		keys = append(keys, q)
	}
	base, open, shut := "", "{", "}"
	array := false
	var list func() []string
	own := func(want string) string { // the name, unless it is what is to be expected
		if ctor == want && tag == "" {
			return ""
		}
		return x.prefix(ctor, tag, want, "")
	}
	switch y := o.in.(type) {
	case *table:
		n := "(" + strconv.Itoa(len(y.m)) + ")"
		kind := "Map"
		if _, ok := in.get(o, k("set")).(*Object); !ok {
			kind = "Set"
		}
		if strings.HasPrefix(o.class, "Weak") {
			open = x.prefix(ctor, tag, o.class, "") + "{"
			list = func() []string { return []string{x.paint("<items unknown>", "special")} }
			break
		}
		open = x.prefix(ctor, tag, kind, n) + "{"
		if len(y.m) == 0 && len(keys) == 0 {
			return open + "}"
		}
		list = func() (l []string) {
			x.ind += 2
			for _, e := range y.l {
				if e.gone {
					continue
				}
				if len(l) >= x.most {
					l = append(l, "... "+strconv.Itoa(len(y.m)-x.most)+" more item"+plural(len(y.m)-x.most))
					break
				}
				s := x.value(e.k, depth+1, false)
				if kind == "Map" {
					s += " => " + x.value(e.v, depth+1, false)
				}
				l = append(l, s)
			}
			x.ind -= 2
			return l
		}
	case *view:
		if in.isBuffer(o) && x.custom {
			return x.buffer(o, y)
		}
		if y.kind < 0 {
			open = "DataView {"
			list = func() []string {
				x.ind += 2
				defer func() { x.ind -= 2 }()
				return []string{"byteLength: " + x.prim(float64(y.n)), "byteOffset: " + x.prim(float64(y.off)), "buffer: " + x.value(y.of, depth+1, false)}
			}
			break
		}
		array = true
		open, shut = x.prefix(ctor, tag, viewNames[y.kind], "("+strconv.Itoa(y.n)+")")+"[", "]"
		if y.n == 0 && len(keys) == 0 {
			return open + "]"
		}
		list = func() (l []string) {
			for i := range min(y.n, x.most) {
				l = append(l, x.prim(y.get(i)))
			}
			if y.n > x.most {
				l = append(l, "... "+strconv.Itoa(y.n-x.most)+" more item"+plural(y.n-x.most))
			}
			return l
		}
	case *walker:
		if y.rest == nil {
			if open = x.prefix(ctor, tag, "Object", "") + "{"; len(keys) == 0 {
				return open + "}"
			}
			break
		}
		open = "[" + tag + "] {"
		if y.pairs {
			open = "[" + strings.TrimSuffix(tag, "Iterator") + "Entries] {"
		}
		if y.end {
			y.rest = func(int) []any { return nil }
		}
		list = func() (l []string) {
			x.ind += 2
			for _, v := range y.rest(x.most) {
				l = append(l, x.value(v, depth+1, false))
			}
			x.ind -= 2
			return l
		}
	case *abuf:
		open = x.prefix(ctor, tag, "ArrayBuffer", "") + "{"
		list = func() []string {
			return []string{x.paint("[Uint8Contents]", "special") + ": <" + hexed(y.b, 50) + ">", "byteLength: " + x.prim(float64(len(y.b)))}
		}
	case *promise:
		open = x.prefix(ctor, tag, "Promise", "") + "{"
		list = func() []string {
			if y.state == pending {
				return []string{x.paint("<pending>", "special")}
			}
			x.ind += 2
			s := x.value(y.v, depth+1, false)
			x.ind -= 2
			if y.state == broken {
				s = x.paint("<rejected>", "special") + " " + s
			}
			return []string{s}
		}
	case *fn:
		base = x.function(o, y, ctor)
		if len(keys) == 0 {
			return x.paint(base, "special")
		}
		base = x.paint(base, "special")
	case *regex:
		base = x.paint("/"+y.show()+"/"+y.flags, "regexp")
		if p := own("RegExp"); p != "" {
			base = p + base
		}
		if len(keys) == 0 {
			return base
		}
	case *date:
		base = "Invalid Date"
		if y.ms == y.ms {
			base = isoText(y.ms)
		}
		if p := own("Date"); p != "" {
			base = p + base
		}
		if base = x.paint(base, "date"); len(keys) == 0 {
			return base
		}
	case string, float64, bool, *big.Int, *Symbol:
		if o == in.p.str || o == in.p.num || o == in.p.boolean {
			break
		}
		if isText(y) {
			keys = slices.DeleteFunc(keys, func(q key) bool { _, ok := index(q.s); return ok && q.y == nil })
		}
		class := o.class
		if ctor != "" && ctor != class {
			class += " (" + ctor + ")"
		}
		base = "[" + class + ": " + (&inspector{in: in, width: 1 << 30, text: x.text}).prim(y) + "]"
		if base = x.paint(base, "number"); len(keys) == 0 {
			return base
		}
	default:
		switch {
		case o.isArray():
			array = true
			p := ""
			if in.get(o, key{y: in.p.tag}) == "Arguments" {
				c := in.object()
				in.charge(80 * len(o.arr))
				for i, v := range o.arr {
					c.put(k(strconv.Itoa(i)), v, fAll)
				}
				return "[Arguments] " + x.value(c, depth, false)
			} else if ctor != "Array" || tag != "" {
				p = x.prefix(ctor, tag, "Array", "("+strconv.Itoa(len(o.arr))+")")
			}
			open, shut = p+"[", "]"
			if len(o.arr) == 0 && len(keys) == 0 {
				return open + "]"
			}
			list = func() []string { return x.elements(o, depth) }
		case o.class == "Error":
			base = x.problem(o, &keys, ctor)
			if len(keys) == 0 {
				return base
			}
		default:
			p := ""
			if o.class == "Module" {
				p = "[Module: null prototype] "
			} else if ctor != "Object" || tag != "" {
				p = x.prefix(ctor, tag, "Object", "")
			}
			open = p + "{"
			if len(keys) == 0 {
				return open + "}"
			}
		}
	}
	if x.depth >= 0 && depth > x.depth {
		n := ctor
		if n == "" {
			n = "Object: null prototype"
		}
		if o.isArray() {
			n = "Array"
		}
		if tag != "" && ctor != "" {
			n += " [" + tag + "]"
		}
		return x.paint("["+n+"]", "special")
	}
	x.up = append(x.up, o)
	x.now = depth
	var l []string
	if list != nil {
		l = list()
	}
	if x.sorted {
		slices.SortFunc(keys, func(a, b key) int { return strings.Compare(name(a), name(b)) })
	}
	for _, q := range keys {
		l = append(l, x.property(o, q, depth))
	}
	x.up = x.up[:len(x.up)-1]
	if i := slices.Index(x.loops, o); i >= 0 {
		ref := x.paint("<ref *"+strconv.Itoa(i+1)+">", "special")
		if base == "" {
			open = ref + " " + open
		} else {
			base = ref + " " + base
		}
	}
	return x.lines(l, base, open, shut, array, depth, o)
}

func (x *inspector) property(o *Object, q key, depth int) string {
	p, _ := x.in.own(o, q)
	var s string
	switch {
	case p.f&fAcc != 0 && p.get != nil && p.set != nil:
		s = x.paint("[Getter/Setter]", "special")
	case p.f&fAcc != 0 && p.get != nil:
		s = x.paint("[Getter]", "special")
	case p.f&fAcc != 0:
		s = x.paint("[Setter]", "special")
	default:
		x.ind += 2
		s = x.value(p.v, depth+1, false)
		x.ind -= 2
	}
	n := q.s
	switch {
	case q.y != nil:
		n = "[" + x.paint(name(q), "string") + "]"
		if p.f&fEnum == 0 {
			n = "[" + n + "]"
		}
	case q.s == "__proto__":
		n = "['__proto__']"
	case p.f&fEnum == 0:
		n = "[" + q.s + "]"
	case !plainKey.MatchString(q.s):
		n = x.paint(quote(q.s), "string")
	}
	return n + ": " + s
}

func (x *inspector) elements(o *Object, depth int) (l []string) {
	x.ind += 2
	defer func() { x.ind -= 2 }()
	n := len(o.arr)
	for i := 0; i < n && len(l) < x.most; {
		if o.arr[i] == hole {
			from := i
			for i < n && o.arr[i] == hole {
				i++
			}
			l = append(l, x.paint("<"+strconv.Itoa(i-from)+" empty item"+plural(i-from)+">", "undefined"))
			continue
		}
		l = append(l, x.value(o.arr[i], depth+1, false))
		i++
		if i < n && len(l) == x.most {
			l = append(l, "... "+strconv.Itoa(n-i)+" more item"+plural(n-i))
			break
		}
	}
	return l
}

func hexed(b []byte, most int) string {
	var s strings.Builder
	for i, c := range b[:min(most, len(b))] {
		if i > 0 {
			s.WriteByte(' ')
		}
		s.WriteString(strconv.FormatInt(int64(c)+0x100, 16)[1:])
	}
	if n := len(b) - most; n > 0 {
		s.WriteString(" ... " + strconv.Itoa(n) + " more byte" + plural(n))
	}
	return s.String()
}

func (x *inspector) buffer(o *Object, v *view) string {
	n := x.in.className(o)
	if len(v.bytes()) == 0 {
		return "<" + n + " >"
	}
	return "<" + n + " " + hexed(v.bytes(), 50) + ">"
}

func (x *inspector) function(o *Object, f *fn, ctor string) string {
	if f.c != nil && f.c.class {
		s := "[class " + f.name
		if f.name == "" {
			s = "[class (anonymous)"
		}
		if p := o.proto; p != nil && p != x.in.p.function && x.in.function(p) != nil {
			s += " extends " + x.in.function(p).name
		}
		return s + "]"
	}
	kind := "Function"
	if f.c != nil {
		switch {
		case f.c.gen && f.c.async:
			kind = "AsyncGeneratorFunction"
		case f.c.gen:
			kind = "GeneratorFunction"
		case f.c.async:
			kind = "AsyncFunction"
		}
	}
	var s string
	if n, _ := x.in.get(o, k("name")).(string); n != "" {
		s = "[" + kind + ": " + n
	} else {
		s = "[" + kind + " (anonymous)"
	}
	s += "]"
	if ctor == "" {
		s = "[" + kind + " (null prototype)" + s[len(kind)+1:]
	}
	return s
}

var errorName = regexp.MustCompile(`^[A-Z][a-z_ A-Z0-9[\]()-]+:`)

// problem is an error: its stack, or its first line in brackets if it has none.
func (x *inspector) problem(o *Object, keys *[]key, ctor string) string {
	in := x.in
	s, ok := in.get(o, k("stack")).(string)
	if !ok || s == "" {
		s = in.headline(o)
	}
	*keys = slices.DeleteFunc(*keys, func(q key) bool {
		if q.y != nil || q.s != "name" && q.s != "message" && q.s != "stack" {
			return false
		}
		v, ok := in.get(o, q).(string)
		return ok && strings.Contains(s, v)
	})
	for _, n := range []string{"cause", "errors"} {
		if o.find(k(n)) >= 0 && !slices.Contains(*keys, k(n)) {
			*keys = append(*keys, k(n))
		}
	}
	// The name may have been changed since, or the class have another.
	name, _ := in.get(o, k("name")).(string)
	tag, _ := in.get(o, key{y: in.p.tag}).(string)
	if rest, ok := strings.CutPrefix(s, name); ctor == "" || strings.HasSuffix(name, "Error") && ok && (rest == "" || rest[0] == ':' || rest[0] == '\n') {
		fallback := "Error"
		if ctor == "" {
			if fallback = errorName.FindString(s); fallback == "" {
				fallback = "Error"
			} else {
				fallback = strings.TrimSuffix(fallback, ":")
			}
			rest = strings.TrimPrefix(s, fallback)
		}
		if p := strings.TrimSuffix(x.prefix(ctor, tag, fallback, ""), " "); p == name {
			_ = p
		} else if strings.Contains(p, name) {
			s = p + rest
		} else {
			s = p + " [" + name + "]" + rest
		}
	}
	// What the cause has as well is not said twice.
	if c, ok := in.get(o, k("cause")).(*Object); ok && c.class == "Error" {
		cs, _ := in.get(c, k("stack")).(string)
		if i := strings.Index(cs, "\n    at"); i >= 0 && len(s)+len(cs) < 1<<16 {
			a, b := strings.Split(s, "\n"), strings.Split(cs[i+1:], "\n")
		look:
			for i := range a {
				for j := range b {
					n := 0
					for i+n < len(a) && j+n < len(b) && a[i+n] == b[j+n] {
						n++
					}
					if n > 3 {
						s = strings.Join(slices.Concat(a[:i+1], []string{x.paint("    ... "+strconv.Itoa(n-2)+" lines matching cause stack trace ...", "undefined")}, a[i+n-1:]), "\n")
						break look
					}
				}
			}
		}
	}
	if !strings.Contains(s, "\n    at ") {
		s = "[" + s + "]"
	}
	if x.ind > 0 {
		x.in.sized(len(s) + strings.Count(s, "\n")*x.ind)
		s = strings.ReplaceAll(s, "\n", "\n"+spaces(x.ind))
	}
	return s
}

func (x *inspector) lines(l []string, base, open, shut string, array bool, depth int, o *Object) string {
	n := len(l)
	if x.compact > 0 {
		if array && n > 6 {
			l = x.group(l, o)
		}
		if x.now-depth < x.compact && n == len(l) {
			total := len(l) + len(l) + x.ind + len(open) + len(base) + 10
			fits := total+len(l) <= x.width
			for i := 0; fits && i < len(l); i++ {
				total += x.wide(l[i])
				fits = total <= x.width
			}
			if fits && !strings.Contains(base, "\n") {
				if s := strings.Join(l, ", "); !strings.Contains(s, "\n") {
					if base != "" {
						base += " "
					}
					return base + open + " " + s + " " + shut
				}
			}
		}
	}
	nl := "\n" + spaces(x.ind)
	if base != "" {
		base += " "
	}
	size := 0
	for _, s := range l {
		size += len(s) + len(nl) + 3
	}
	x.in.sized(size)
	return base + open + nl + "  " + strings.Join(l, ","+nl+"  ") + nl + shut
}

// group puts many short elements of an array into columns.
func (x *inspector) group(l []string, o *Object) []string {
	total, longest := 0, 0
	n := len(l)
	size := len(o.arr)
	if v, ok := o.in.(*view); ok {
		size = v.n
	}
	more := size > x.most
	if more {
		n--
	}
	wide := make([]int, n)
	for i := range n {
		wide[i] = x.wide(l[i])
		total += wide[i] + 2
		longest = max(longest, wide[i])
	}
	most := longest + 2
	if most*3+x.ind >= x.width || float64(total)/float64(most) <= 5 && longest > 6 {
		return l
	}
	bias := math.Sqrt(float64(most) - float64(total)/float64(len(l)))
	biased := max(float64(most)-3-bias, 1)
	columns := min(int(math.Round(math.Sqrt(2.5*biased*float64(n))/biased)), (x.width-x.ind)/most, x.compact*4, 15)
	if columns <= 1 {
		return l
	}
	lines := make([]int, columns)
	for i := range columns {
		for j := i; j < n; j += columns {
			lines[i] = max(lines[i], wide[j]+2)
		}
	}
	left := true
	if o.isArray() {
		left = false
		for i := range min(len(l), len(o.arr)) {
			if _, ok := o.arr[i].(float64); !ok && !isBig(o.arr[i]) {
				left = true
				break
			}
		}
		if more && len(l) > len(o.arr) {
			left = true
		}
	} else if _, ok := o.in.(*view); ok {
		left = false
	}
	var out []string
	for i := 0; i < n; i += columns {
		var b strings.Builder
		last := min(i+columns, n)
		for j := i; j < last; j++ {
			s, pad := l[j], lines[j-i]-wide[j]-2
			if left {
				if b.WriteString(s); j < last-1 {
					b.WriteString(", " + spaces(pad))
				}
			} else {
				b.WriteString(spaces(pad) + s)
				if j < last-1 {
					b.WriteString(", ")
				}
			}
		}
		out = append(out, b.String())
	}
	if more {
		out = append(out, l[n])
	}
	return out
}

// options sets what the caller of util.inspect wants.
func (x *inspector) options(v any) {
	o, ok := v.(*Object)
	if !ok {
		return
	}
	in := x.in
	number := func(name string, to *int) {
		switch y := in.get(o, k(name)).(type) {
		case float64:
			if math.IsInf(y, 0) {
				*to = -1
				if name != "depth" {
					*to = 1 << 30
				}
			} else {
				*to = max(0, int(min(1<<30, y)))
			}
		case nullT:
			if *to = 1 << 30; name == "depth" {
				*to = -1
			}
		}
	}
	number("depth", &x.depth)
	number("breakLength", &x.width)
	number("compact", &x.compact)
	number("maxArrayLength", &x.most)
	number("maxStringLength", &x.text)
	if c := in.get(o, k("compact")); c == false {
		x.compact = 0
	}
	x.colors = truth(in.get(o, k("colors")))
	x.hidden = truth(in.get(o, k("showHidden")))
	x.sorted = truth(in.get(o, k("sorted")))
	if in.get(o, k("customInspect")) == false {
		x.custom = false
	}
}

// format is util.format.
func (in *Interp) format(a []any, colors bool) string {
	b := in.build()
	show := func(v any) string {
		x := in.inspector()
		x.colors = colors
		return x.value(v, 0, false)
	}
	i := 0
	if s, ok := arg(a, 0).(string); ok {
		if len(a) == 1 {
			return s
		}
		i = 1
		for {
			at := strings.IndexByte(s, '%')
			if at < 0 || at+1 >= len(s) {
				break
			}
			_, _ = b.WriteString(s[:at])
			c := s[at+1]
			s = s[at+2:]
			if c == '%' {
				_ = b.WriteByte('%')
				continue
			}
			if i >= len(a) || strings.IndexByte("sdifjoOc", c) < 0 {
				_, _ = b.WriteString("%" + string(rune(c)))
				continue
			}
			v := a[i]
			i++
			var t string
			switch c {
			case 's':
				switch y := v.(type) {
				case string:
					t = y
				case *Object:
					if y.class == "Error" || in.function(y) == nil && y.in == nil && in.get(y, k("toString")) != in.get(in.p.object, k("toString")) && !y.isArray() {
						t = in.str(y)
						break
					}
					x := in.inspector()
					x.depth = 0
					t = x.value(v, 0, false)
				default:
					t = (&inspector{in: in, width: 80, text: 10000}).prim(v)
				}
			case 'd', 'i', 'f':
				switch y := v.(type) {
				case *big.Int:
					t = plain(y) + "n"
				case *Object, *Symbol:
					t = "NaN"
				default:
					f := in.num(v)
					if s, ok := v.(string); ok && c != 'd' {
						f, _ = in.call(in.get(in.global, k("parseFloat")), nil, s).(float64)
					}
					if c == 'i' && f == f {
						f = math.Trunc(f)
					}
					t = number(f)
				}
			case 'j':
				t = "undefined"
				if err, bad := in.protect(func() {
					if s, ok := in.stringify(v, nil, nil); ok {
						t = s
					}
				}); bad {
					if !strings.Contains(in.str(in.get(err, k("message"))), "circular structure") {
						panic(thrown{err})
					}
					t = "[Circular]"
				}
			case 'o':
				x := in.inspector()
				x.depth, x.hidden = 4, true
				t = x.value(v, 0, false)
			case 'O':
				t = show(v)
			}
			_, _ = b.WriteString(t)
		}
		_, _ = b.WriteString(s)
	}
	for ; i < len(a); i++ {
		if i > 0 {
			_ = b.WriteByte(' ')
		}
		if s, ok := a[i].(string); ok {
			_, _ = b.WriteString(s)
		} else {
			_, _ = b.WriteString(show(a[i]))
		}
	}
	return in.built(b)
}
