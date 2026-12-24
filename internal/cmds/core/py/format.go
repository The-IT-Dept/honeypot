package py

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// spec is a format like >10,.2f.
type spec struct {
	fill              string
	align, sign, kind byte
	alt, comma, under bool
	width, prec       int
}

func (in *Interp) readSpec(s string, v any) spec {
	f := spec{fill: " ", prec: -1}
	whole := s
	if _, n := utf8.DecodeRuneInString(s); s != "" && len(s) > n && strings.IndexByte("<>^=", s[n]) >= 0 {
		f.fill, f.align = s[:n], s[n]
		s = s[n+1:]
	} else if s != "" && strings.IndexByte("<>^=", s[0]) >= 0 {
		f.align = s[0]
		s = s[1:]
	}
	if s != "" && strings.IndexByte("+- ", s[0]) >= 0 {
		f.sign = s[0]
		s = s[1:]
	}
	if strings.HasPrefix(s, "#") {
		f.alt = true
		s = s[1:]
	}
	if strings.HasPrefix(s, "0") && f.align == 0 {
		f.fill, f.align = "0", '='
		s = s[1:]
	}
	num := func() int {
		i := 0
		for i < len(s) && digit(s[i]) {
			i++
		}
		n, err := strconv.Atoi(s[:i])
		if err != nil || n > maxText {
			in.Raise("ValueError", "Too many decimal digits in format string")
		}
		s = s[i:]
		return n
	}
	if s != "" && digit(s[0]) {
		f.width = num()
	}
	if strings.HasPrefix(s, ",") {
		f.comma, s = true, s[1:]
	} else if strings.HasPrefix(s, "_") {
		f.under, s = true, s[1:]
	}
	if len(s) > 1 && s[0] == '.' && digit(s[1]) {
		s = s[1:]
		if f.prec = num(); f.prec > 10_000 {
			in.Raise("ValueError", "precision too big")
		}
	}
	if len(s) > 1 {
		in.Raise("ValueError", "Invalid format specifier '%s' for object of type '%s'", whole, typeName(v))
	}
	if s != "" {
		f.kind = s[0]
	}
	return f
}

func group(digits, sep string, n int) string {
	var b strings.Builder
	for i := 0; i < len(digits); i++ {
		if i > 0 && (len(digits)-i)%n == 0 {
			b.WriteString(sep)
		}
		b.WriteByte(digits[i])
	}
	return b.String()
}

func (in *Interp) pad(s string, f spec, def byte) string {
	n := f.width - utf8.RuneCountInString(s)
	if n <= 0 {
		return s
	}
	in.charge(n)
	if f.align == 0 {
		f.align = def
	}
	switch f.align {
	case '<':
		return s + strings.Repeat(f.fill, n)
	case '^':
		return strings.Repeat(f.fill, n/2) + s + strings.Repeat(f.fill, n-n/2)
	case '=':
		k := 0
		if s != "" && strings.IndexByte("+- ", s[0]) >= 0 {
			k = 1
		}
		if len(s) > k+1 && s[k] == '0' && strings.IndexByte("xXbo", s[k+1]) >= 0 {
			k += 2
		}
		return s[:k] + strings.Repeat(f.fill, n) + s[k:]
	}
	return strings.Repeat(f.fill, n) + s
}

func (in *Interp) format(v any, s string) string {
	if s == "" {
		return in.Str(v)
	}
	if o, ok := v.(*Obj); ok {
		if f := o.Cls.find("__format__"); f != nil {
			return in.text(in.Call(in.bind(o, f), []any{s}, nil))
		}
		in.Raise("TypeError", "unsupported format string passed to %s.__format__", o.Cls.Name)
	}
	f := in.readSpec(s, v)
	wrong := func() {
		in.Raise("ValueError", "Unknown format code '%c' for object of type '%s'", f.kind, typeName(v))
	}
	switch x := v.(type) {
	case string:
		if f.kind != 0 && f.kind != 's' {
			wrong()
		}
		if r := []rune(x); f.prec >= 0 && len(r) > f.prec {
			x = string(r[:f.prec])
		}
		return in.pad(x, f, '<')
	case float64:
		if strings.IndexByte("\x00eEfFgG%n", f.kind) < 0 {
			wrong()
		}
		return in.pad(in.float(x, f), f, '>')
	case nil, *List, Tuple, *Dict, *Set, Bytes:
		in.Raise("TypeError", "unsupported format string passed to %s.__format__", typeName(v))
	}
	n, ok := toBig(v)
	if !ok {
		in.Raise("TypeError", "unsupported format string passed to %s.__format__", typeName(v))
	}
	if _, b := v.(bool); b && f.kind == 0 {
		return in.pad(in.Str(v), f, '<')
	}
	if f.kind != 0 && strings.IndexByte("eEfFgG%", f.kind) >= 0 {
		g, _ := toFloat(n)
		return in.pad(in.float(g, f), f, '>')
	}
	return in.pad(in.integer(n, f), f, '>')
}

func (in *Interp) integer(n *big.Int, f spec) string {
	base, pre := 10, ""
	switch f.kind {
	case 0, 'd', 'n':
		in.Repr(n) // which complains about one that is too long
	case 'x', 'X':
		base, pre = 16, "0"+string(f.kind)
	case 'o':
		base, pre = 8, "0o"
	case 'b':
		base, pre = 2, "0b"
	case 'c':
		return string(rune(n.Int64()))
	default:
		in.Raise("ValueError", "Unknown format code '%c' for object of type 'int'", f.kind)
	}
	s := new(big.Int).Abs(n).Text(base)
	if f.kind == 'X' {
		s = strings.ToUpper(s)
	}
	if f.comma {
		s = group(s, ",", 3)
	} else if f.under {
		s = group(s, "_", map[bool]int{true: 3, false: 4}[base == 10])
	}
	if f.alt {
		s = pre + s
	}
	return sign(n.Sign() < 0, f) + s
}

func sign(neg bool, f spec) string {
	switch {
	case neg:
		return "-"
	case f.sign == '+' || f.sign == ' ':
		return string(f.sign)
	}
	return ""
}

func (in *Interp) float(v float64, f spec) string {
	neg := math.Signbit(v) && !math.IsNaN(v)
	v = math.Abs(v)
	if math.IsInf(v, 0) || math.IsNaN(v) {
		return sign(neg, f) + floatRepr(v)
	}
	prec := f.prec
	if prec < 0 {
		prec = 6
	}
	end := ""
	s := ""
	switch f.kind {
	case 0:
		if f.prec < 0 {
			s = floatRepr(v)
			break
		}
		s = general(v, max(prec, 1), f.alt)
		if !strings.ContainsAny(s, ".e") {
			s += ".0"
		}
	case 'e', 'E':
		s = strconv.FormatFloat(v, f.kind, prec, 64)
	case 'g', 'G', 'n':
		if s = general(v, max(prec, 1), f.alt); f.kind == 'G' {
			s = strings.ToUpper(s)
		}
	case '%':
		v, end = v*100, "%"
		fallthrough
	default:
		s = strconv.FormatFloat(v, 'f', prec, 64)
	}
	if f.comma || f.under {
		i := strings.IndexAny(s, ".e")
		if i < 0 {
			i = len(s)
		}
		s = group(s[:i], map[bool]string{true: ",", false: "_"}[f.comma], 3) + s[i:]
	}
	return sign(neg, f) + s + end
}

// general is C's %g.
func general(v float64, prec int, alt bool) string {
	s := strconv.FormatFloat(v, 'e', prec-1, 64)
	e, _ := strconv.Atoi(s[strings.IndexByte(s, 'e')+1:])
	exp := ""
	if v != 0 && (e < -4 || e >= prec) {
		s, exp, _ = strings.Cut(s, "e")
		exp = "e" + exp
	} else {
		s = strconv.FormatFloat(v, 'f', max(0, prec-1-e), 64)
	}
	if !alt && strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s + exp
}

// percent is the older way: "%d of %s" % (1, "x").
func (in *Interp) percent(s string, v any) string {
	args, many := v.(Tuple)
	if !many {
		args = Tuple{v}
	}
	d, _ := v.(*Dict)
	used := 0
	next := func() any {
		if used >= len(args) {
			in.Raise("TypeError", "not enough arguments for format string")
		}
		used++
		return args[used-1]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i++; i >= len(s) {
			in.Raise("ValueError", "incomplete format")
		}
		if s[i] == '%' {
			b.WriteByte('%')
			continue
		}
		var x any
		named := false
		if s[i] == '(' {
			j := strings.IndexByte(s[i:], ')')
			if d == nil {
				in.Raise("TypeError", "format requires a mapping")
			}
			if j < 0 {
				in.Raise("ValueError", "incomplete format key")
			}
			x, named = in.index(d, s[i+1:i+j]), true
			i += j + 1
			used = len(args)
		}
		f := spec{fill: " ", prec: -1}
		for ; i < len(s) && strings.IndexByte("-+ #0", s[i]) >= 0; i++ {
			switch s[i] {
			case '-':
				f.align = '<'
			case '0':
				if f.align == 0 {
					f.align, f.fill = '=', "0"
				}
			case '#':
				f.alt = true
			default:
				f.sign = s[i]
			}
		}
		if f.align == '<' {
			f.fill = " "
		}
		num := func() int {
			if i < len(s) && s[i] == '*' {
				i++
				n, _ := toInt(next())
				return int(min(n, maxText))
			}
			n := 0
			for ; i < len(s) && digit(s[i]); i++ {
				if n = n*10 + int(s[i]-'0'); n > maxText {
					in.Raise("ValueError", "width too big")
				}
			}
			return n
		}
		if f.width = num(); f.width < 0 {
			f.width, f.align, f.fill = -f.width, '<', " "
		}
		if i < len(s) && s[i] == '.' {
			i++
			f.prec = min(num(), 10_000)
		}
		for i < len(s) && strings.IndexByte("lhL", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			in.Raise("ValueError", "incomplete format")
		}
		c := s[i]
		if strings.IndexByte("diouxXeEfFgGcrsab", c) < 0 {
			in.Raise("ValueError", "unsupported format character '%c' (0x%x) at index %d", c, c, i)
		}
		if !named {
			x = next()
		}
		out := ""
		switch c {
		case 's', 'r', 'a', 'b':
			if out = in.Str(x); c == 'r' || c == 'a' {
				out = in.Repr(x)
			} else if y, ok := x.(Bytes); ok && c == 'b' {
				out = string(y)
			}
			if r := []rune(out); f.prec >= 0 && len(r) > f.prec {
				out = string(r[:f.prec])
			}
			if f.fill = " "; f.align == '=' {
				f.align = '>'
			}
		case 'c':
			if n, ok := toInt(x); ok {
				out = string(rune(n))
			} else {
				out = in.Str(x)
			}
		case 'd', 'i', 'u', 'o', 'x', 'X':
			n, ok := toBig(x)
			if g, isFloat := x.(float64); !ok && isFloat && c != 'x' && c != 'X' && c != 'o' {
				n, _ = big.NewFloat(math.Trunc(g)).Int(nil)
				ok = true
			}
			if !ok {
				if c == 'x' || c == 'X' || c == 'o' {
					in.Raise("TypeError", "%%%c format: an integer is required, not %s", c, typeName(x))
				}
				in.Raise("TypeError", "%%%c format: a real number is required, not %s", c, typeName(x))
			}
			if f.kind = c; c == 'i' || c == 'u' {
				f.kind = 'd'
			}
			out = in.integer(n, f)
		default:
			g, ok := toFloat(x)
			if !ok {
				in.Raise("TypeError", "must be real number, not %s", typeName(x))
			}
			f.kind = c
			out = in.float(g, f)
		}
		if b.WriteString(in.pad(out, f, '>')); b.Len() > maxText {
			in.Raise("MemoryError", "")
		}
	}
	if used < len(args) && d == nil {
		in.Raise("TypeError", "not all arguments converted during string formatting")
	}
	return in.big(b.String())
}

// fields is str.format.
func (in *Interp) fields(s string, c *Call, depth int) string {
	if depth > 2 {
		in.Raise("ValueError", "Max string recursion exceeded")
	}
	var b strings.Builder
	auto := 0
	for i := 0; i < len(s); i++ {
		if (s[i] == '{' || s[i] == '}') && i+1 < len(s) && s[i+1] == s[i] {
			b.WriteByte(s[i])
			i++
			continue
		}
		if s[i] == '}' {
			in.Raise("ValueError", "Single '}' encountered in format string")
		}
		if s[i] != '{' {
			b.WriteByte(s[i])
			continue
		}
		j, open := i+1, 0
		for ; j < len(s) && (s[j] != '}' || open > 0); j++ {
			switch s[j] {
			case '{':
				open++
			case '}':
				open--
			}
		}
		if j >= len(s) {
			in.Raise("ValueError", "%s", map[bool]string{true: "Single '{' encountered in format string", false: "expected '}' before end of string"}[i+1 >= len(s)])
		}
		name, sp, _ := strings.Cut(s[i+1:j], ":")
		name, conv, _ := strings.Cut(name, "!")
		i = j
		head := name[:len(name)-len(strings.TrimLeft(name, "0123456789"))]
		if head == "" {
			head = word(name)
		}
		rest := name[len(head):]
		var v any
		n, err := strconv.Atoi(head)
		switch {
		case head == "":
			n = auto
			auto++
			fallthrough
		case err == nil:
			if n >= len(c.A) {
				in.Raise("IndexError", "Replacement index %d out of range for positional args tuple", n)
			}
			v = c.A[n]
		default:
			x, ok := c.K[head]
			if !ok {
				in.throw(in.newErr(in.excs["KeyError"], head))
			}
			v = x
		}
		for rest != "" {
			if rest[0] == '.' {
				k := word(rest[1:])
				if k == "" {
					in.Raise("ValueError", "Empty attribute in format string")
				}
				v = in.getattr(v, k)
				rest = rest[1+len(k):]
				continue
			}
			e := strings.IndexByte(rest, ']')
			if rest[0] != '[' || e < 0 {
				in.Raise("ValueError", "Only '.' or '[' may follow ']' in format field specifier")
			}
			var k any = rest[1:e]
			if n, err := strconv.ParseInt(rest[1:e], 10, 64); err == nil {
				k = n
			}
			v = in.index(v, k)
			rest = rest[e+1:]
		}
		switch conv {
		case "r":
			v = in.Repr(v)
		case "s":
			v = in.Str(v)
		}
		if strings.Contains(sp, "{") {
			sp = in.fields(sp, &Call{in, c.A[min(auto, len(c.A)):], c.K}, depth+1)
		}
		if b.WriteString(in.format(v, sp)); b.Len() > maxText {
			in.Raise("MemoryError", "")
		}
	}
	return in.big(b.String())
}
