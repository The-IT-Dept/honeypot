package pl

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const maxDeep = 500 // how deep what is printed may be nested

// dumper is what Data::Dumper is told, and how far it has got.
type dumper struct {
	in              *Interp
	b               *budget.Text
	indent          int64
	terse, sort, qq bool
	most            int64
	pair            string
	by              *code
	seen            map[any]string // where each reference was first
	quoteKeys       bool
}

// dump gives the text for each value of a list. What came up in one is only named in those after it.
func (in *Interp) dump(a []any) any {
	d := &dumper{in: in, seen: map[any]string{}, indent: in.int(arg(a, 2)), terse: in.truth(arg(a, 3)), qq: in.truth(arg(a, 5)), most: in.int(arg(a, 6)), pair: in.str(arg(a, 7)), quoteKeys: true}
	switch s := in.plain(arg(a, 4)).(type) {
	case *code:
		d.sort, d.by = true, s
	default:
		d.sort = in.truth(s)
	}
	if v := in.plain(arg(a, 8)); v != nil {
		d.quoteKeys = in.truth(v)
	}
	out := &arr{}
	vals, _ := in.plain(arg(a, 0)).(*arr)
	names, _ := in.plain(arg(a, 1)).(*arr)
	if vals == nil || names == nil {
		return out
	}
	for i := range min(len(vals.l), len(names.l)) {
		in.charge(56)
		out.l = append(out.l, &cell{v: d.one(in.get(in.elem(vals, i)), in.str(in.get(in.elem(names, i))))})
	}
	return out
}

func (d *dumper) one(v any, name string) any {
	in := d.in
	d.b = in.build()
	v = in.plain(v)
	lead := ""
	if !d.terse {
		switch v.(type) {
		case *arr, *hash:
			if k := kind(v); name[0] == '*' && blessed(v) == "" {
				name = map[string]string{"ARRAY": "@", "HASH": "%"}[k] + name[1:]
			}
		}
		if name[0] != '@' && name[0] != '%' {
			name = "$" + strings.TrimLeft(name, "*$")
		}
		lead = name + " = "
		_, _ = d.b.WriteString(lead)
	}
	pad := 0
	if d.indent >= 2 {
		pad = len(lead)
	}
	if name != "" && (name[0] == '@' || name[0] == '%') {
		d.seen[v] = `\` + name
		d.inside(v, "$"+name[1:], pad, "()", 0)
	} else {
		d.value(v, name, pad, 0)
	}
	if !d.terse {
		_ = d.b.WriteByte(';')
	}
	if d.indent > 0 {
		_ = d.b.WriteByte('\n')
	}
	return in.built(d.b)
}

func (d *dumper) value(v any, path string, pad, deep int) {
	in := d.in
	if in.step(4); deep > maxDeep {
		in.die("Recursion limit of 1000 exceeded")
	}
	say := func(s string) { _, _ = d.b.WriteString(s) }
	if !isRef(v) {
		switch x := v.(type) {
		case nil:
			say("undef")
		case globVal:
			say("\\*" + strings.Replace(x.g.full(), "main::", "::", 1))
		default:
			s := in.str(v)
			if n, err := strconv.ParseInt(s, 10, 64); err == nil && strconv.FormatInt(n, 10) == s && len(s) <= 10 {
				if _, text := v.(string); text && !d.qq || math.Abs(float64(n)) > 999999999 {
					say("'" + s + "'")
				} else {
					say(s)
				}
				return
			}
			d.quoted(s)
		}
		return
	}
	if at, ok := d.seen[v]; ok {
		say(at)
		return
	}
	in.charge(64 + len(path))
	d.seen[v] = path
	b := blessed(v)
	if _, ok := v.(*regex); ok && b == "Regexp" {
		b = ""
	}
	if b != "" {
		say("bless( ")
		if d.indent >= 2 {
			pad += 7
		}
	}
	switch x := v.(type) {
	case *arr, *hash:
		if d.most > 0 && int64(deep) >= d.most {
			say("'" + in.address(v) + "'")
			break
		}
		at := path
		if deep == 0 || !strings.HasSuffix(path, "]") && !strings.HasSuffix(path, "}") {
			at += "->"
		}
		d.inside(v, at, pad, map[bool]string{true: "[]", false: "{}"}[kind(v) == "ARRAY"], deep)
	case *code:
		say(`sub { "DUMMY" }`)
	case *glob:
		say("\\*" + strings.Replace(x.full(), "main::", "::", 1))
	case *regex:
		src, flags := x.src, ""
		if r, ok := strings.CutPrefix(src, "(?^"); ok {
			flags, src, _ = strings.Cut(r, ":")
			src = strings.TrimSuffix(src, ")")
		}
		src = strings.ReplaceAll(strings.ReplaceAll(src, `\/`, "/"), "/", `\/`)
		say("qr/" + src + "/" + flags)
	case sref:
		if b != "" {
			say("do{\\(my $o = ")
		} else {
			say(`\`)
		}
		d.value(in.get(x.c), "${"+path+"}", pad+2, deep+1)
		if b != "" {
			say(")}")
		}
	}
	if b != "" {
		say(", ")
		d.quoted(b)
		say(" )")
	}
}

// inside is the content of an array or a hash between brackets.
func (d *dumper) inside(v any, path string, pad int, brackets string, deep int) {
	in := d.in
	say := func(s string) { _, _ = d.b.WriteString(s) }
	line := func(more int) {
		switch d.indent {
		case 0:
			return
		case 1:
			say("\n")
			d.b.Repeat(" ", 2*(deep+more/2))
		default:
			say("\n")
			d.b.Repeat(" ", min(pad+more, 4096))
		}
	}
	say(brackets[:1])
	n := 0
	each := func(name string) {
		if n++; n > 1 {
			say(",")
		}
		line(2)
		say(name)
	}
	switch x := v.(type) {
	case *arr:
		for i, c := range x.l {
			each("")
			if d.indent >= 3 {
				say("#" + strconv.Itoa(i))
				line(2)
			}
			var y any
			if c != nil {
				y = in.get(c)
			}
			d.value(y, path+"["+strconv.Itoa(i)+"]", pad+2, deep+1)
		}
	case *hash:
		l := make([]string, 0, 16)
		if d.by != nil {
			if a, ok := in.scalarOf(d.by, v).(*arr); ok {
				for _, c := range a.l {
					in.charge(16)
					l = append(l, in.str(c))
				}
			}
		} else {
			for _, e := range x.ents {
				if e.c != nil {
					in.charge(16)
					l = append(l, e.k)
				}
			}
			if d.sort {
				slices.Sort(l)
			}
		}
		for _, k := range l {
			c := x.find(k)
			if c == nil {
				continue
			}
			key := d.key(k)
			each(key + d.pair)
			d.value(in.get(c), path+"{"+key+"}", pad+2+len(key)+len(d.pair), deep+1)
		}
	}
	if n > 0 {
		line(0)
	}
	say(brackets[1:])
}

func (d *dumper) key(k string) string {
	if !d.quoteKeys {
		if parsed, all := parseNum(k); all && d.in.str(parsed) == k || k != "" && strings.IndexFunc(k, func(r rune) bool { return r > 127 || !word(byte(r)) }) < 0 && !digit(k[0]) { //nolint:gosec // it is a byte
			return k
		}
	}
	b := d.in.build()
	d.quoteTo(b, k)
	return d.in.built(b)
}

func (d *dumper) quoted(s string) { d.quoteTo(d.b, s) }

func (d *dumper) quoteTo(b *budget.Text, s string) {
	if !d.qq {
		_ = b.WriteByte('\'')
		for i := range len(s) {
			if s[i] == '\'' || s[i] == '\\' {
				_ = b.WriteByte('\\')
			}
			_ = b.WriteByte(s[i])
		}
		_ = b.WriteByte('\'')
		return
	}
	_ = b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"' || c == '\\' || c == '$' || c == '@':
			_, _ = b.Write([]byte{'\\', c})
		case c == '\n':
			_, _ = b.WriteString(`\n`)
		case c == '\t':
			_, _ = b.WriteString(`\t`)
		case c == '\r':
			_, _ = b.WriteString(`\r`)
		case c == 27:
			_, _ = b.WriteString(`\e`)
		case c < 32 && (i+1 == len(s) || !digit(s[i+1])):
			_, _ = b.WriteString(`\` + strconv.FormatInt(int64(c), 8))
		case c < 32 || c > 126:
			o := strconv.FormatInt(int64(c), 8)
			_, _ = b.WriteString(`\` + "000"[len(o):] + o)
		default:
			_ = b.WriteByte(c)
		}
	}
	_ = b.WriteByte('"')
}

// JSON. The options are the hash that an object of JSON::PP is.

type jsonOut struct {
	in                               *Interp
	b                                *budget.Text
	pretty, sorted, blessed, convert bool
	ascii, before, after             bool
}

func (in *Interp) toJSON(v, opt any) any {
	j := &jsonOut{in: in, b: in.build()}
	if h, ok := opt.(*hash); ok {
		on := func(k string) bool { return in.truth(in.key(h, k)) }
		j.pretty, j.before, j.after, j.sorted, j.blessed, j.convert, j.ascii = on("indent"), on("space_before"), on("space_after"), on("canonical"), on("allow_blessed"), on("convert_blessed"), on("ascii")
		if !isRef(v) && !on("allow_nonref") {
			in.die("hash- or arrayref expected (not a simple scalar, use allow_nonref to allow this)")
		}
	}
	j.value(v, 0)
	if j.pretty {
		_ = j.b.WriteByte('\n')
	}
	return in.built(j.b)
}

func (j *jsonOut) line(deep int) {
	if j.pretty {
		_ = j.b.WriteByte('\n')
		j.b.Repeat("   ", deep)
	}
}

func (j *jsonOut) value(v any, deep int) {
	in := j.in
	if in.step(4); deep > maxDeep {
		in.die("json text or perl structure exceeds maximum nesting level (max_depth set too low?)")
	}
	say := func(s string) { _, _ = j.b.WriteString(s) }
	switch b := blessed(v); {
	case b == "JSON::PP::Boolean":
		say(map[bool]string{true: "true", false: "false"}[in.truth(in.get(v.(sref).c))])
		return
	case b != "":
		if c := in.method(b, "TO_JSON"); c != nil && j.convert {
			j.value(in.scalarOf(c, v), deep+1)
			return
		}
		if !j.blessed {
			in.die("encountered object '" + in.str(v) + "', but neither allow_blessed, convert_blessed nor allow_tags settings are enabled (or TO_JSON/FREEZE method missing)")
		}
		say("null")
		return
	}
	switch x := v.(type) {
	case nil:
		say("null")
	case string:
		j.text(x)
	case int64, uint64, float64:
		say(in.str(x))
	case *arr:
		if len(x.l) == 0 {
			say("[]")
			return
		}
		for i, c := range x.l {
			say(map[bool]string{true: "[", false: ","}[i == 0])
			j.line(deep + 1)
			var y any
			if c != nil {
				y = in.get(c)
			}
			j.value(y, deep+1)
		}
		j.line(deep)
		say("]")
	case *hash:
		if x.live == 0 {
			say("{}")
			return
		}
		l := make([]string, 0, 16)
		for _, e := range x.ents {
			if e.c != nil {
				in.charge(16)
				l = append(l, e.k)
			}
		}
		if j.sorted {
			slices.Sort(l)
		}
		for i, k := range l {
			say(map[bool]string{true: "{", false: ","}[i == 0])
			j.line(deep + 1)
			j.text(k)
			say(map[bool]string{true: " :", false: ":"}[j.before] + map[bool]string{true: " ", false: ""}[j.after])
			j.value(in.get(x.find(k)), deep+1)
		}
		j.line(deep)
		say("}")
	case sref:
		if t := in.str(in.get(x.c)); t == "1" || t == "0" {
			say(map[string]string{"1": "true", "0": "false"}[t])
			return
		}
		in.die("cannot encode reference to scalar '" + in.address(v) + "' unless the scalar is 0 or 1")
	case globVal, errnum:
		j.text(in.str(v))
	default:
		in.die("encountered " + in.address(v) + ", but JSON can only represent references to arrays or hashes")
	}
}

func (j *jsonOut) text(s string) {
	b := j.b
	_ = b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			_, _ = b.Write([]byte{'\\', c})
		case c == '\n':
			_, _ = b.WriteString(`\n`)
		case c == '\r':
			_, _ = b.WriteString(`\r`)
		case c == '\t':
			_, _ = b.WriteString(`\t`)
		case c == '\f':
			_, _ = b.WriteString(`\f`)
		case c == '\b':
			_, _ = b.WriteString(`\b`)
		case c < 32 || c == 127:
			_, _ = b.WriteString(`\u00` + string([]byte{"0123456789abcdef"[c>>4], "0123456789abcdef"[c&15]}))
		case c > 127:
			r, n := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && n == 1 {
				r = rune(c)
			}
			if j.ascii {
				h := strconv.FormatInt(int64(r), 16)
				_, _ = b.WriteString(`\u` + "0000"[min(len(h), 4):] + h)
			} else {
				_, _ = b.WriteRune(r)
			}
			i += n - 1
		default:
			_ = b.WriteByte(c)
		}
	}
	_ = b.WriteByte('"')
}

type jsonIn struct {
	in      *Interp
	s       string
	i       int
	relaxed bool
}

func (in *Interp) fromJSON(s string, opt any) any {
	j := &jsonIn{in: in, s: s}
	loose := false
	if h, ok := opt.(*hash); ok {
		j.relaxed, loose = in.truth(in.key(h, "relaxed")), in.truth(in.key(h, "allow_nonref"))
	}
	v := j.value(0)
	if !isRef(v) && !loose {
		in.die("JSON text must be an object or array (but found number, string, true, false or null, use allow_nonref to allow this), at character offset 0 (before \"" + j.near(0) + "\")")
	}
	if j.space(); j.i < len(s) {
		j.fail("garbage after JSON object")
	}
	return v
}

func (j *jsonIn) near(i int) string {
	if i >= len(j.s) {
		return "(end of string)"
	}
	s := j.s[i:]
	if len(s) > 20 {
		s = s[:20] + "..."
	}
	return s
}

func (j *jsonIn) fail(s string) {
	j.in.die(s + ", at character offset " + strconv.Itoa(j.i) + " (before \"" + j.near(j.i) + "\")")
}

func (j *jsonIn) space() {
	for j.i < len(j.s) && (j.s[j.i] == ' ' || j.s[j.i] == '\n' || j.s[j.i] == '\t' || j.s[j.i] == '\r') {
		j.i++
	}
}

func (j *jsonIn) next() byte {
	if j.space(); j.i < len(j.s) {
		return j.s[j.i]
	}
	return 0
}

func (j *jsonIn) value(deep int) any {
	in := j.in
	if in.charge(64); deep > maxDeep {
		in.die("json text or perl structure exceeds maximum nesting level (max_depth set too low?)")
	}
	in.step(2)
	switch c := j.next(); {
	case c == '{':
		j.i++
		in.charge(200)
		h := newHash()
		if j.next() == '}' {
			j.i++
			return h
		}
		for {
			if j.next() != '"' {
				if j.i >= len(j.s) || j.s[j.i] != '}' && j.s[j.i] != ',' {
					j.i = min(j.i+1, len(j.s))
				}
				j.fail("unexpected end of string while parsing JSON string")
			}
			k := j.text()
			if j.next() != ':' {
				j.fail("':' expected")
			}
			j.i++
			v := j.value(deep + 1)
			in.charge(len(k) + 100)
			h.put(k, &cell{v: v})
			if c := j.next(); c == ',' {
				j.i++
				if j.next() == '}' && j.relaxed {
					j.i++
					return h
				}
				continue
			} else if c == '}' {
				j.i++
				return h
			}
			j.fail(", or } expected while parsing object/hash")
		}
	case c == '[':
		j.i++
		a := &arr{}
		if j.next() == ']' {
			j.i++
			return a
		}
		for {
			v := j.value(deep + 1)
			a.l = append(a.l, &cell{v: v})
			if c := j.next(); c == ',' {
				j.i++
				if j.next() == ']' && j.relaxed {
					j.i++
					return a
				}
				continue
			} else if c == ']' {
				j.i++
				return a
			}
			j.fail(", or ] expected while parsing array")
		}
	case c == '"':
		return j.text()
	case c == '-' || digit(c):
		k := j.i
		if c == '-' {
			k++
		}
		whole := true
		for k < len(j.s) && (digit(j.s[k]) || strings.IndexByte("+-.eE", j.s[k]) >= 0) {
			whole = whole && digit(j.s[k])
			k++
		}
		s := j.s[j.i:k]
		n, all := parseNum(s)
		if !all || s == "-" {
			j.fail("malformed number")
		}
		if j.i = k; !whole && len(s) > 17 {
			return s
		}
		return n
	}
	for _, w := range []string{"true", "false", "null"} {
		if strings.HasPrefix(j.s[j.i:], w) {
			j.i += len(w)
			switch w {
			case "null":
				return nil
			default:
				return in.get(in.glob("JSON::PP::" + w).scalar())
			}
		}
	}
	j.fail("malformed JSON string, neither array, object, number, string or atom")
	return nil
}

func (j *jsonIn) text() string {
	j.i++
	from := j.i
	for j.i < len(j.s) && j.s[j.i] != '"' && j.s[j.i] != '\\' {
		j.i++
	}
	if j.i < len(j.s) && j.s[j.i] == '"' {
		j.i++
		j.in.charge(j.i - from)
		return strings.Clone(j.s[from : j.i-1])
	}
	b := j.in.build()
	_, _ = b.WriteString(j.s[from:j.i])
	for j.i < len(j.s) {
		c := j.s[j.i]
		j.i++
		switch {
		case c == '"':
			return j.in.built(b)
		case c != '\\' || j.i >= len(j.s):
			_ = b.WriteByte(c)
			continue
		}
		c = j.s[j.i]
		j.i++
		switch c {
		case 'n':
			_ = b.WriteByte('\n')
		case 't':
			_ = b.WriteByte('\t')
		case 'r':
			_ = b.WriteByte('\r')
		case 'b':
			_ = b.WriteByte('\b')
		case 'f':
			_ = b.WriteByte('\f')
		case 'u':
			hex := func() rune {
				n, err := strconv.ParseUint(j.s[j.i:min(len(j.s), j.i+4)], 16, 16)
				if err != nil {
					j.fail("malformed \\uXXXX character in JSON string")
				}
				j.i += 4
				return rune(n)
			}
			r := hex()
			if r >= 0xd800 && r < 0xdc00 && strings.HasPrefix(j.s[min(j.i, len(j.s)):], `\u`) {
				j.i += 2
				r = 0x10000 + (r-0xd800)<<10 + hex() - 0xdc00
			}
			_, _ = b.WriteRune(r)
		case '"', '\\', '/':
			_ = b.WriteByte(c)
		default:
			j.i--
			j.fail("illegal backslash escape sequence in string")
		}
	}
	j.fail("unexpected end of string while parsing JSON string")
	return ""
}
