package py

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

// fspec is a format specification: [[fill]align][sign][z][#][0][width][grouping][.precision][type].
type fspec struct {
	fill  string
	align byte
	sign  byte
	alt   bool
	noNeg bool // z
	width int
	group byte
	prec  int // -1 when there is none
	verb  byte
}

const maxField = 1 << 26

func (t *Thread) spec(s, typ string) fspec {
	f := fspec{fill: " ", prec: -1}
	all := s
	if s != "" {
		_, w := firstRune(s)
		if len(s) > w && strings.IndexByte("<>=^", s[w]) >= 0 {
			f.fill, f.align = s[:w], s[w]
			s = s[w+1:]
		} else if strings.IndexByte("<>=^", s[0]) >= 0 {
			f.align = s[0]
			s = s[1:]
		}
	}
	take := func(set string) byte {
		if s != "" && strings.IndexByte(set, s[0]) >= 0 {
			c := s[0]
			s = s[1:]
			return c
		}
		return 0
	}
	num := func() int {
		n, i := 0, 0
		for ; i < len(s) && digit(s[i]); i++ {
			n = n*10 + int(s[i]-'0')
			if n > math.MaxInt32 {
				t.raise(ValueError, "Too many decimal digits in format string")
			}
		}
		s = s[i:]
		return n
	}
	f.sign = take("+- ")
	f.noNeg = take("z") != 0
	f.alt = take("#") != 0
	if s != "" && s[0] == '0' && f.align == 0 {
		f.fill, f.align = "0", '='
		s = s[1:]
	}
	f.width = num()
	if f.group = take(",_"); f.group != 0 {
		if c := take(",_"); c != 0 {
			if c == f.group {
				t.raise(ValueError, "Cannot specify '%c' with '%c'.", c, f.group)
			}
			t.raise(ValueError, "Cannot specify both ',' and '_'.")
		}
	}
	if take(".") != 0 {
		if s == "" || !digit(s[0]) {
			t.raise(ValueError, "Format specifier missing precision")
		}
		f.prec = num()
	}
	if s != "" {
		if len(s) > 1 && t.long(s) > 1 {
			t.raise(ValueError, "Invalid format specifier '%s' for object of type '%s'", all, typ)
		}
		if f.verb = s[0]; f.verb >= 0x80 {
			r, _ := firstRune(s)
			t.raise(ValueError, "Unknown format code '\\x%x' for object of type '%s'", r, typ)
		}
	}
	if f.group != 0 && f.verb != 0 && strings.IndexByte("defgEG%F", f.verb) < 0 && (f.group == ',' || strings.IndexByte("bxXo", f.verb) < 0) {
		t.raise(ValueError, "Cannot specify '%c' with '%c'.", f.group, f.verb)
	}
	return f
}

// pad puts text into its field. sign is what stays at the front with '='.
func (t *Thread) pad(f fspec, sign, s string, def byte) string {
	n := f.width - t.long(sign) - t.long(s)
	if n <= 0 {
		return t.cat(sign, s)
	}
	if n > maxField {
		t.raise(MemoryError, "")
	}
	t.sized(n)
	a := f.align
	if a == 0 {
		a = def
	}
	switch a {
	case '<':
		return t.cat(sign, s, t.times(f.fill, n))
	case '^':
		return t.cat(t.times(f.fill, n/2), sign, s, t.times(f.fill, n-n/2))
	case '=':
		return t.cat(sign, t.times(f.fill, n), s)
	}
	return t.cat(t.times(f.fill, n), sign, s)
}

// grouped puts a separator between every so many digits. With zeros for padding it fills the width with them too.
func (t *Thread) grouped(s string, sep byte, every, width int) string {
	if sep == 0 {
		return s
	}
	// As few zeros as make it, with the separators among them, as wide as asked for.
	zeros := 0
	if n := len(s) + (len(s)-1)/every; n < width {
		zeros = width - width/(every+1) - len(s)
		if width%(every+1) == 0 {
			zeros++ // a separator does not come first
		}
	}
	b, n := t.text(), zeros+len(s)
	for i := range n {
		if i > 0 && (n-i)%every == 0 {
			b.put(sep)
		}
		if i < zeros {
			b.put('0')
		} else {
			b.put(s[i-zeros])
		}
	}
	return b.String()
}

func signOf(neg bool, want byte) string {
	switch {
	case neg:
		return "-"
	case want == '+' || want == ' ':
		return string(want)
	}
	return ""
}

func (t *Thread) formatIntSpec(n Value, f fspec) string {
	if f.verb != 0 && strings.IndexByte("eEfFgG%", f.verb) >= 0 {
		return t.formatFloatSpec(t.floatOf(n), f)
	}
	if f.prec >= 0 {
		t.raise(ValueError, "Precision not allowed in integer format specifier")
	}
	if x, ok := n.(int64); ok && (f.verb == 0 || f.verb == 'd') && f.width <= 0 && f.group == 0 && f.sign != '+' && f.sign != ' ' {
		return formatInt(x)
	}
	x := toBig(n)
	if f.verb == 'c' {
		if f.sign != 0 {
			t.raise(ValueError, "Sign not allowed with integer format specifier 'c'")
		}
		if !x.IsInt64() || x.Int64() < 0 || x.Int64() > unicode.MaxRune {
			t.raise(OverflowError, "%%c arg not in range(0x110000)")
		}
		return t.pad(f, "", chr(rune(x.Int64())), '<')
	}
	neg := x.Sign() < 0
	if neg {
		x = t.bits(x.BitLen()).Abs(x)
	}
	s, pre, every := "", "", 4
	switch f.verb {
	case 'b':
		s, pre = t.digits(x, 2), "0b"
	case 'o':
		s, pre = t.digits(x, 8), "0o"
	case 'x':
		s, pre = t.digits(x, 16), "0x"
	case 'X':
		s, pre = t.changed(t.digits(x, 16), strings.ToUpper), "0X"
	case 0, 'd', 'n':
		s, every = t.bigText(x), 3
	default:
		t.raise(ValueError, "Unknown format code '%c' for object of type 'int'", f.verb)
	}
	if !f.alt {
		pre = ""
	}
	sign := t.cat(signOf(neg, f.sign), pre)
	w := 0
	if f.fill == "0" && f.align == '=' {
		w = f.width - len(sign)
	}
	return t.pad(f, sign, t.grouped(s, f.group, every, w), '>')
}

func (t *Thread) formatFloatSpec(x float64, f fspec) string {
	verb := f.verb
	if verb != 0 && strings.IndexByte("eEfFgGn%", verb) < 0 {
		t.raise(ValueError, "Unknown format code '%c' for object of type 'float'", verb)
	}
	t.sized(max(f.prec, 0))
	neg := math.Signbit(x) && !math.IsNaN(x)
	s := t.floatText(math.Abs(x), verb, f.prec, f.alt)
	if f.noNeg && neg && strings.Trim(s, "0.") == "" {
		neg = false
	}
	sign := signOf(neg, f.sign)
	whole, rest := s, ""
	if i := strings.IndexAny(s, ".e%E"); i >= 0 {
		whole, rest = s[:i], s[i:]
	}
	if whole != "" && digit(whole[0]) {
		w := 0
		if f.fill == "0" && f.align == '=' {
			w = f.width - len(sign) - len(rest)
		}
		whole = t.grouped(whole, f.group, 3, w)
	}
	return t.pad(f, sign, t.cat(whole, rest), '>')
}

// floatText formats what is not negative.
func (t *Thread) floatText(x float64, verb byte, prec int, alt bool) string {
	if math.IsInf(x, 0) || math.IsNaN(x) {
		s := "inf"
		if math.IsNaN(x) {
			s = "nan"
		}
		if verb == 'E' || verb == 'F' || verb == 'G' {
			s = t.changed(s, strings.ToUpper)
		}
		if verb == '%' {
			s += "%"
		}
		return s
	}
	dot := func(s string) string {
		if alt && !strings.Contains(s, ".") {
			if i := strings.IndexAny(s, "eE"); i >= 0 {
				return t.cat(s[:i], ".", s[i:])
			}
			return t.cat(s, ".")
		}
		return s
	}
	switch verb {
	case 0:
		if prec < 0 {
			return dot(floatRepr(x))
		}
		prec = max(prec, 1)
		s := general(x, prec, prec-1, 'e', alt)
		if !strings.ContainsAny(s, ".e") {
			s += ".0"
		}
		return s
	case 'f', 'F', '%':
		if prec < 0 {
			prec = 6
		}
		if verb == '%' {
			return t.cat(dot(strconv.FormatFloat(x*100, 'f', prec, 64)), "%")
		}
		return dot(strconv.FormatFloat(x, 'f', prec, 64))
	case 'e', 'E':
		if prec < 0 {
			prec = 6
		}
		return dot(strconv.FormatFloat(x, verb, prec, 64))
	}
	if prec < 0 {
		prec = 6
	}
	e := byte('e')
	if verb == 'G' {
		e = 'E'
	}
	prec = max(prec, 1)
	return general(x, prec, prec, e, alt)
}

// general is %g. From 10**most on it has an exponent.
func general(x float64, prec, most int, e byte, alt bool) string {
	s := strconv.FormatFloat(x, 'e', prec-1, 64)
	m, exp, _ := strings.Cut(s, "e")
	n, _ := strconv.Atoi(exp)
	if n < -4 || n >= most {
		if !alt && strings.Contains(m, ".") {
			m = strings.TrimRight(strings.TrimRight(m, "0"), ".")
		}
		if alt && !strings.Contains(m, ".") {
			m += "."
		}
		return m + string(e) + exp
	}
	s = strconv.FormatFloat(x, 'f', prec-1-n, 64)
	if !alt && strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if alt && !strings.Contains(s, ".") {
		s += "."
	}
	return s
}

func (t *Thread) formatStr(s string, f fspec) string {
	if f.sign != 0 {
		if f.sign == ' ' {
			t.raise(ValueError, "Space not allowed in string format specifier")
		}
		t.raise(ValueError, "Sign not allowed in string format specifier")
	}
	if f.alt {
		t.raise(ValueError, "Alternate form (#) not allowed in string format specifier")
	}
	if f.verb != 0 && f.verb != 's' {
		t.raise(ValueError, "Unknown format code '%c' for object of type 'str'", f.verb)
	}
	if f.align == '=' && f.fill != "0" {
		t.raise(ValueError, "'=' alignment not allowed in string format specifier")
	}
	if f.align == '=' {
		f.align = '<'
	}
	if f.prec >= 0 {
		t.idx.of(t, s)
		s = s[:t.idx.byteAt(min(f.prec, t.idx.n))]
	}
	return t.pad(f, "", s, '<')
}

// format is format(v, spec).
func (t *Thread) format(v Value, spec string) string {
	switch x := v.(type) {
	case string:
		if spec == "" {
			return x
		}
		return t.formatStr(x, t.spec(spec, "str"))
	case int64, *big.Int:
		if spec == "" {
			return t.str(x)
		}
		return t.formatIntSpec(x, t.spec(spec, "int"))
	case float64:
		if spec == "" {
			return floatRepr(x)
		}
		return t.formatFloatSpec(x, t.spec(spec, "float"))
	case bool:
		if spec == "" {
			return t.str(x)
		}
		return t.formatIntSpec(x, t.spec(spec, "bool"))
	}
	if f := t.special(v, "__format__"); f != nil {
		s, ok := base(t.callSpecial(f, v, spec)).(string)
		if !ok {
			t.raise(TypeError, "__format__ must return a str, not %s", t.typeName(v))
		}
		return s
	}
	return t.str(v)
}

func init() {
	objectT.def("__format__", "format_spec, /", func(t *Thread, a []Value) Value {
		spec, ok := base(a[1]).(string)
		if !ok {
			t.raise(TypeError, "__format__() argument must be str, not %s", t.typeName(a[1]))
		}
		if spec != "" {
			t.raise(TypeError, "unsupported format string passed to %s.__format__", t.typeName(a[0]))
		}
		return t.str(a[0])
	}).whole = true
	for _, c := range []*Type{strT, intT, floatT} {
		c.def("__format__", "format_spec, /", func(t *Thread, a []Value) Value {
			s := t.wantStr(a[1], "__format__", 0)
			if s == "" {
				return t.str(a[0])
			}
			return t.format(base(a[0]), s)
		}).whole = true
	}
	complexT.def("__format__", "format_spec, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[1], "__format__", 0)
		c := a[0].(complex128)
		if s == "" {
			return complexRepr(c)
		}
		f := t.spec(s, "complex")
		g := f
		g.width, g.align, g.fill = 0, 0, " "
		if g.verb == 0 {
			g.verb = 'g'
		}
		re := t.formatFloatSpec(real(c), g)
		g.sign = '+'
		s = t.cat(re, t.formatFloatSpec(imag(c), g), "j")
		if f.verb == 0 {
			s = t.cat("(", s, ")")
		}
		return t.pad(f, "", s, '>')
	})
}

// fields is what str.format works through.
type fields struct {
	args  []Value
	kw    func(name string) Value
	auto  int
	named bool // numbers were given
}

// formatWith is s.format(...).
func (t *Thread) formatWith(s string, x *fields, depth int) string {
	if depth < 0 {
		t.raise(ValueError, "Max string recursion exceeded")
	}
	b := t.text()
	for i := 0; i < len(s); {
		j := strings.IndexAny(s[i:], "{}")
		if j < 0 {
			b.add(s[i:])
			break
		}
		b.add(s[i : i+j])
		i += j
		if i+1 < len(s) && s[i+1] == s[i] {
			b.put(s[i])
			i += 2
			continue
		}
		if s[i] == '}' {
			t.raise(ValueError, "Single '}' encountered in format string")
		}
		if i++; i >= len(s) {
			t.raise(ValueError, "Single '{' encountered in format string")
		}
		from, open, brack := i, 1, false
		for ; i < len(s); i++ {
			switch {
			case s[i] == '[':
				brack = true
			case s[i] == ']':
				brack = false
			case s[i] == '{' && !brack:
				open++
			case s[i] == '}' && !brack:
				open--
			}
			if open == 0 {
				break
			}
		}
		if open > 0 {
			t.raise(ValueError, "expected '}' before end of string")
		}
		f := s[from:i]
		i++
		name, spec, conv := f, "", byte(0)
		brack = false
		for k := range len(f) {
			brack = f[k] == '[' || brack && f[k] != ']'
			if !brack && (f[k] == ':' || f[k] == '!') {
				name = f[:k]
				if f[k] == '!' {
					if k+1 >= len(f) {
						t.raise(ValueError, "end of string while looking for conversion specifier")
					}
					if conv = f[k+1]; k+2 < len(f) && f[k+2] != ':' {
						t.raise(ValueError, "expected ':' after conversion specifier")
					}
					k += 2
				}
				if k < len(f) {
					spec = f[k+1:]
				}
				break
			}
		}
		v := t.field(name, x)
		switch conv {
		case 0:
		case 's':
			v = t.str(v)
		case 'r':
			v = t.repr(v)
		case 'a':
			v = t.ascii(t.repr(v))
		default:
			t.raise(ValueError, "Unknown conversion specifier '%c'", conv)
		}
		if strings.ContainsAny(spec, "{}") {
			spec = t.formatWith(spec, x, depth-1)
		}
		r := t.format(v, spec)
		t.charge(len(r))
		b.add(r)
		if b.Len() > maxText {
			t.raise(MemoryError, "")
		}
	}
	return b.String()
}

func (t *Thread) field(name string, x *fields) Value {
	end := strings.IndexAny(name, ".[")
	if end < 0 {
		end = len(name)
	}
	first, rest := name[:end], name[end:]
	var v Value
	n, err := strconv.Atoi(first)
	if first == "" || err == nil && digit(first[0]) {
		if x.args == nil {
			t.raise(ValueError, "Format string contains positional fields")
		}
		if first == "" {
			if x.named {
				t.raise(ValueError, "cannot switch from manual field specification to automatic field numbering")
			}
			n = x.auto
			x.auto++
		} else {
			if x.auto > 0 {
				t.raise(ValueError, "cannot switch from automatic field numbering to manual field specification")
			}
			x.named = true
		}
		if n >= len(x.args) {
			t.raise(IndexError, "Replacement index %d out of range for positional args tuple", n)
		}
		v = x.args[n]
	} else {
		v = x.kw(first)
	}
	for rest != "" {
		if rest[0] == '.' {
			rest = rest[1:]
			end := strings.IndexAny(rest, ".[")
			if end < 0 {
				end = len(rest)
			}
			if end == 0 {
				t.raise(ValueError, "Empty attribute in format string")
			}
			v = t.getattr(v, rest[:end])
			rest = rest[end:]
			continue
		}
		if rest[0] != '[' {
			t.raise(ValueError, "Only '.' or '[' may follow ']' in format field specifier")
		}
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			t.raise(ValueError, "Missing ']' in format string")
		}
		key := rest[1:end]
		if key == "" {
			t.raise(ValueError, "Empty attribute in format string")
		}
		if n, err := strconv.ParseInt(key, 10, 64); err == nil && digit(key[0]) {
			v = t.item(v, n)
		} else {
			v = t.item(v, key)
		}
		rest = rest[end+1:]
	}
	return v
}

// conversions works through a % format.
func (t *Thread) conversions(s string, args Value, conv func(verb byte, f fspec, v Value) string) string {
	b := t.text()
	tup, isTup := args.(*Tuple)
	at := 0
	next := func() Value {
		if !isTup {
			if at++; at > 1 {
				t.raise(TypeError, "not enough arguments for format string")
			}
			return args
		}
		if at >= len(tup.l) {
			t.raise(TypeError, "not enough arguments for format string")
		}
		at++
		return tup.l[at-1]
	}
	used := false
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '%')
		if j < 0 {
			b.add(s[i:])
			break
		}
		b.add(s[i : i+j])
		i += j + 1
		var v Value
		f := fspec{fill: " ", prec: -1}
		if i < len(s) && s[i] == '(' {
			depth, from := 1, i+1
			for i++; i < len(s) && depth > 0; i++ {
				switch s[i] {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			if depth > 0 {
				t.raise(ValueError, "incomplete format key")
			}
			if isTup || !t.isMapping(args) {
				t.raise(TypeError, "format requires a mapping")
			}
			v, used = t.item(args, s[from:i-1]), true
		}
		zero := false
	flags:
		for ; i < len(s); i++ {
			switch s[i] {
			case '-':
				f.align = '<'
			case '+':
				f.sign = '+'
			case ' ':
				if f.sign == 0 {
					f.sign = ' '
				}
			case '#':
				f.alt = true
			case '0':
				zero = true
			default:
				break flags
			}
		}
		num := func() int {
			if i < len(s) && s[i] == '*' {
				i++
				n, ok := t.intOf(next()).(int64)
				if !ok {
					t.raise(TypeError, "* wants int")
				}
				return int(max(min(n, maxField), -maxField))
			}
			n := 0
			for ; i < len(s) && digit(s[i]); i++ {
				if n = n*10 + int(s[i]-'0'); n > maxField {
					t.raise(ValueError, "width too big")
				}
			}
			return n
		}
		if f.width = num(); f.width < 0 {
			f.width, f.align = -f.width, '<'
		}
		if i < len(s) && s[i] == '.' {
			i++
			f.prec = max(num(), 0)
		}
		for i < len(s) && strings.IndexByte("hlL", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			t.raise(ValueError, "incomplete format")
		}
		verb := s[i]
		if verb == '%' {
			i++
			b.put('%')
			continue
		}
		if v == nil {
			v = next()
		}
		if zero && f.align == 0 && strings.IndexByte("diouxXeEfFgG", verb) >= 0 {
			f.fill, f.align = "0", '='
		}
		if strings.IndexByte("diouxXeEfFgGcrsab", verb) < 0 {
			r, _ := firstRune(s[i:])
			t.raise(ValueError, "unsupported format character '%s' (0x%x) at index %d", chr(r), r, t.long(s[:i]))
		}
		i++
		r := conv(verb, f, v)
		t.charge(len(r))
		b.add(r)
		if b.Len() > maxText {
			t.raise(MemoryError, "")
		}
	}
	if isTup && at < len(tup.l) && !used || !isTup && at == 0 && !used && (t.isA(args, strT) || t.special(args, "__getitem__") == nil) {
		t.raise(TypeError, "not all arguments converted during string formatting")
	}
	return b.String()
}

// percentNumber formats what %d, %x and %f do.
func (t *Thread) percentNumber(verb byte, f fspec, v Value) string {
	if strings.IndexByte("eEfFgG", verb) >= 0 {
		f.verb = verb
		return t.formatFloatSpec(t.float(v), f)
	}
	n := base(v)
	if rank(n) != 1 {
		if strings.IndexByte("xXo", verb) >= 0 {
			if n = t.intOf(v); n == nil {
				t.raise(TypeError, "%%%c format: an integer is required, not %s", verb, t.typeName(v))
			}
		} else {
			if x, ok := n.(float64); ok {
				n = t.truncate(x)
			} else if t.special(v, "__int__") != nil || t.special(v, "__index__") != nil {
				n = t.toInt(v)
			} else {
				t.raise(TypeError, "%%%c format: a real number is required, not %s", verb, t.typeName(v))
			}
		}
	}
	if f.verb = verb; verb == 'i' || verb == 'u' {
		f.verb = 'd'
	}
	if p := f.prec; p >= 0 {
		f.prec = -1
		g := fspec{fill: "0", align: '=', width: p, prec: -1, verb: f.verb}
		x, neg := toBig(n), false
		if x.Sign() < 0 {
			x, neg = t.bits(x.BitLen()).Abs(x), true
		}
		pre := ""
		if f.alt && f.verb != 'd' {
			pre = t.cat("0", string(f.verb))
		}
		return t.pad(f, t.cat(signOf(neg, f.sign), pre), t.formatIntSpec(norm(x), g), '>')
	}
	return t.formatIntSpec(n, f)
}

func (t *Thread) percent(s string, args Value) Value {
	return t.conversions(s, args, func(verb byte, f fspec, v Value) string {
		text := ""
		switch verb {
		case 's':
			text = t.str(v)
		case 'r':
			text = t.repr(v)
		case 'a':
			text = t.ascii(t.repr(v))
		case 'c':
			if x, ok := base(v).(string); ok {
				if t.long(x) != 1 {
					t.raise(TypeError, "%%c requires int or char")
				}
				text = x
			} else {
				n := t.intOf(v)
				if n == nil {
					t.raise(TypeError, "%%c requires int or char")
				}
				if i := t.index(n); i < 0 || i > unicode.MaxRune {
					t.raise(OverflowError, "%%c arg not in range(0x110000)")
				}
				text = chr(rune(t.index(n)))
			}
			f.prec = -1
		case 'b':
			t.raise(ValueError, "unsupported format character 'b' (0x62) at index %d", strings.IndexByte(s, 'b'))
		default:
			return t.percentNumber(verb, f, v)
		}
		if f.prec >= 0 {
			t.idx.of(t, text)
			text = text[:t.idx.byteAt(min(f.prec, t.idx.n))]
		}
		return t.pad(f, "", text, '>')
	})
}

func (t *Thread) percentBytes(s string, args Value) string {
	return t.conversions(s, args, func(verb byte, f fspec, v Value) string {
		text := ""
		switch verb {
		case 's', 'b':
			if !t.isBytes(base(v)) {
				if g := t.special(v, "__bytes__"); g != nil {
					v = t.callSpecial(g, v)
				} else {
					t.raise(TypeError, "%%b requires a bytes-like object, or an object that implements __bytes__, not '%s'", t.typeName(v))
				}
			}
			text = t.copied(t.bytesOf(base(v)))
		case 'r', 'a':
			text = t.ascii(t.repr(v))
		case 'c':
			if n, ok := base(v).(int64); ok {
				if n < 0 || n > 255 {
					t.raise(OverflowError, "%%c arg not in range(256)")
				}
				text = t.copied([]byte{byte(n)})
			} else if b, ok := base(v).(Bytes); ok && len(b) == 1 {
				text = string(b)
			} else {
				t.raise(TypeError, "%%c requires an integer in range(256) or a single byte")
			}
		default:
			return t.percentNumber(verb, f, v)
		}
		if f.prec >= 0 {
			text = text[:min(f.prec, len(text))]
		}
		if n := f.width - len(text); n > 0 {
			if f.align == '<' {
				return t.cat(text, t.times(" ", n))
			}
			return t.cat(t.times(" ", n), text)
		}
		return text
	})
}
