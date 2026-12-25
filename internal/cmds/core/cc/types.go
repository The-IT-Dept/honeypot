package cc

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

type basic uint8

const (
	kVoid basic = iota
	kBool
	kChar
	kSChar
	kUChar
	kShort
	kUShort
	kInt
	kUInt
	kLong
	kULong
	kLLong
	kULLong
	kWide // __int128
	kUWide
	kFloat
	kDouble
	kLDouble
	kPtr
	kArray
	kFunc
	kStruct // and unions
)

// typ is a type. Values of one that is not a struct are in a register.
type typ struct {
	kind        basic
	size, align int64
	of          *typ // what it points to, holds or returns
	n           int64
	vla         *node // the length of an array that is only known when it is made
	rec         *record
	enum        string
	params      []*sym
	dots        bool
	old         bool // a function of which the parameters are not told
	con         bool
	tight       bool // restrict
	alias       string
	deep        int32 // how many types are inside one another
}

// record is what is in a struct or union.
type record struct {
	word, tag string
	fields    []field
	done      bool
	size      int64
	align     int64
	flex      bool
	at        place
}

type field struct {
	name  string
	t     *typ
	at    int64
	bit   int64 // the first, if width is not 0
	width int64
	where place
}

var (
	voidT, boolT, charT, scharT, ucharT, shortT, ushortT = num1(kVoid, 1), num1(kBool, 1), num1(kChar, 1), num1(kSChar, 1), num1(kUChar, 1), num1(kShort, 2), num1(kUShort, 2)
	intT, uintT, longT, ulongT, llongT, ullongT          = num1(kInt, 4), num1(kUInt, 4), num1(kLong, 8), num1(kULong, 8), num1(kLLong, 8), num1(kULLong, 8)
	wideT, uwideT, floatT, doubleT, ldoubleT             = num1(kWide, 16), num1(kUWide, 16), num1(kFloat, 4), num1(kDouble, 8), num1(kLDouble, 16)
	charPtr, voidPtr                                     = pointer(charT), pointer(voidT)
	badT                                                 = &typ{kind: kInt, size: 4, align: 4, alias: "<error>"}
	basicNames                                           = []string{"void", "_Bool", "char", "signed char", "unsigned char", "short int", "short unsigned int", "int", "unsigned int", "long int", "long unsigned int", "long long int", "long long unsigned int", "__int128", "__int128 unsigned", "float", "double", "long double"}
	sizeType                                             = &typ{kind: kULong, size: 8, align: 8}
)

func num1(k basic, n int64) *typ { return &typ{kind: k, size: n, align: n} }

func pointer(t *typ) *typ { return &typ{kind: kPtr, size: 8, align: 8, of: t, deep: t.deep + 1} }

func array(t *typ, n int64) *typ {
	return &typ{kind: kArray, size: max(n, 0) * t.width(), align: t.edge(), of: t, n: n, deep: t.deep + 1}
}

// width is the size, which for a struct is known when it has been read to its end.
func (t *typ) width() int64 {
	switch t.kind {
	case kStruct:
		return t.rec.size
	case kArray:
		return max(t.n, 0) * t.of.width()
	}
	return t.size
}

func (t *typ) edge() int64 {
	switch t.kind {
	case kStruct:
		return max(t.rec.align, t.align, 1)
	case kArray:
		return max(t.of.edge(), t.align)
	case kFunc:
		return 1
	}
	return t.align
}

func (t *typ) whole() bool    { return t.kind >= kBool && t.kind <= kUWide }
func (t *typ) floating() bool { return t.kind >= kFloat && t.kind <= kLDouble }
func (t *typ) arith() bool    { return t.kind >= kBool && t.kind <= kLDouble }
func (t *typ) scalar() bool   { return t.arith() || t.kind == kPtr }
func (t *typ) wide() bool     { return t.kind == kWide || t.kind == kUWide }

// lies reports whether values are in memory, and what stands for one is where.
func (t *typ) lies() bool { return t.kind == kStruct || t.wide() }

func (t *typ) unsigned() bool {
	switch t.kind {
	case kBool, kUChar, kUShort, kUInt, kULong, kULLong, kUWide, kPtr:
		return true
	}
	return false
}

func (t *typ) complete() bool {
	switch t.kind {
	case kVoid:
		return false
	case kStruct:
		return t.rec.done
	case kArray:
		return t.n >= 0 && t.of.complete() || t.vla != nil
	}
	return true
}

// plain is t without what a declaration says about the variable rather than the value.
func (t *typ) plain() *typ {
	if !t.con && !t.tight {
		return t
	}
	c := *t
	c.con, c.tight = false, false
	return &c
}

func (t *typ) constant() *typ {
	if t.con {
		return t
	}
	c := *t
	c.con = true
	if t.kind == kArray {
		c.of = t.of.constant()
	}
	return &c
}

// same compares two types. They can have the same one inside twice, and that one another, so it may take for ever.
func (o *toll) same(a, b *typ) bool {
	o.step(4)
	if a == b {
		return true
	}
	if a.kind != b.kind {
		return false
	}
	switch a.kind {
	case kPtr:
		return o.same(a.of, b.of)
	case kArray:
		return o.same(a.of, b.of) && (a.n == b.n || a.n < 0 || b.n < 0)
	case kStruct:
		return a.rec == b.rec
	case kFunc:
		if !o.same(a.of, b.of) {
			return false
		}
		if a.old || b.old {
			return true
		}
		if len(a.params) != len(b.params) || a.dots != b.dots {
			return false
		}
		for i := range a.params {
			if !o.same(a.params[i].t, b.params[i].t) {
				return false
			}
		}
	}
	return true
}

// name is how gcc writes a type.
func (t *typ) bare() string {
	if t.alias != "" {
		s := t.alias
		if t.con {
			s = "const " + s
		}
		return s
	}
	return t.full()
}

func (t *typ) full() string { return t.around("", false) }

// around is t with in where the name would be. A type of which the parts are the same few again and again has a name that is
// twice as long at each step.
func (t *typ) around(in string, deep bool) string {
	if len(in) > maxWord {
		panic(errTooLarge)
	}
	if deep && t.alias != "" || t.kind < kPtr || t.kind == kStruct {
		s := t.alias
		switch {
		case deep && s != "":
		case t.enum != "":
			s = "enum " + t.enum
		case t.kind == kStruct:
			if s = t.rec.word + " " + t.rec.tag; t.rec.tag == "" {
				s = t.rec.word + " <anonymous>"
			}
		default:
			s = basicNames[t.kind]
		}
		if t.con {
			s = "const " + s
		}
		if in != "" && in[0] != '[' && in[0] != '(' || strings.HasPrefix(in, "(*") {
			s += " "
		}
		return s + in
	}
	switch t.kind {
	case kPtr:
		s := "*"
		if t.con {
			s += " const"
		}
		if t.tight {
			s += " restrict"
		}
		if in != "" && len(s) > 1 {
			s += " "
		}
		if s += in; t.of.kind == kArray || t.of.kind == kFunc {
			s = "(" + s + ")"
		}
		return t.of.around(s, true)
	case kArray:
		if t.n < 0 {
			return t.of.around(in+"[]", true)
		}
		return t.of.around(in+"["+strconv.FormatInt(t.n, 10)+"]", true)
	}
	in += "("
	for i, p := range t.params {
		if i > 0 {
			in += ", "
		}
		if in += p.t.bare(); len(in) > maxWord {
			panic(errTooLarge)
		}
	}
	if t.dots {
		in += pick(len(t.params) > 0, ", ...", "...")
	} else if len(t.params) == 0 && !t.old {
		in += "void"
	}
	return t.of.around(in+")", true)
}

// told is the type for a message, with what a typedef stands for.
func (t *typ) told() string {
	s := t.bare()
	base := t
	for base.kind == kPtr || base.kind == kArray {
		base = base.of
	}
	hidden := base.kind == kStruct && strings.HasPrefix(base.rec.tag, "_") // names of the system's own are not shown
	if u := t.unalias().full(); u != s && !hidden {
		return "‘" + s + "’ {aka ‘" + u + "’}"
	}
	return "‘" + s + "’"
}

// unalias is t without the names of typedefs.
func (t *typ) unalias() *typ {
	c := *t
	c.alias = ""
	if t.kind == kPtr || t.kind == kArray {
		c.of = t.of.unalias()
	}
	return &c
}

// integer reads a number that has no fraction.
func integer(s string) (v int64, t *typ, ok bool) {
	v, t, bad := wholeNumber(s)
	return v, t, bad == ""
}

func wholeNumber(s string) (v int64, t *typ, bad string) {
	base, i, word := uint64(10), 0, "integer constant"
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		base, i = 16, 2
	case strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0B"):
		base, i = 2, 2
	case len(s) > 1 && s[0] == '0' && digit(s[1]):
		base, i = 8, 1
	}
	start := i
	var n uint64
	large := false
	for ; i < len(s); i++ {
		d := uint64(99)
		switch c := s[i] | 0x20; {
		case digit(s[i]):
			d = uint64(s[i] - '0')
		case c >= 'a' && c <= 'f' && base == 16:
			d = uint64(c-'a') + 10
		}
		if d == 99 {
			break
		}
		if d >= base {
			return 0, intT, "invalid digit \"" + s[i:i+1] + "\" in " + map[uint64]string{8: "octal", 2: "binary"}[base] + " constant"
		}
		if n > (math.MaxUint64-d)/base {
			large = true
		}
		n = n*base + d
	}
	end := strings.ToLower(s[i:min(len(s), i+8)]) // what is wrong with a longer one can be seen there
	if i == start && base != 8 || strings.Trim(end, "ul") != "" || len(end) > 3 || len(s)-i > 3 || strings.Count(end, "u") > 1 || strings.Contains(end, "lul") {
		if i == start && base != 8 {
			i = max(start-1, 0)
		}
		return 0, intT, "invalid suffix \"" + s[i:] + "\" on " + word
	}
	if large {
		return int64(n), ullongT, "integer constant is too large for its type"
	}
	u, l := strings.Contains(end, "u"), strings.Count(end, "l")
	switch {
	case l == 0 && !u && n <= math.MaxInt32:
		t = intT
	case l == 0 && (u || base != 10) && n <= math.MaxUint32:
		t = uintT
	case !u && n <= math.MaxInt64:
		t = pick(l == 2, llongT, longT)
	default:
		t = pick(l == 2, ullongT, ulongT)
	}
	return int64(n), t, ""
}

// unquote is what a string or a character is, without what is before its quote, and an escape in it that is none.
func (o *toll) unquote(s string) (string, byte) {
	i := strings.IndexAny(s, `"'`)
	s = s[i+1 : len(s)-1]
	if !strings.Contains(s, `\`) {
		return s, 0
	}
	b := o.text(maxText)
	bad := byte(0)
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; {
		case c >= '0' && c <= '7':
			n := 0
			for j := 0; j < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7'; j++ {
				n = n*8 + int(s[i]-'0')
				i++
			}
			i--
			b.WriteByte(byte(n))
		case c == 'x':
			n := 0
			for i++; i < len(s); i++ {
				d := strings.IndexByte("0123456789abcdef", s[i]|0x20)
				if digit(s[i]) {
					d = int(s[i] - '0')
				}
				if d < 0 {
					break
				}
				n = n<<4 | d
			}
			i--
			b.WriteByte(byte(n))
		case c == 'u' || c == 'U':
			w := pick(c == 'u', 4, 8)
			if n, err := strconv.ParseUint(s[i+1:min(len(s), i+1+w)], 16, 32); err == nil {
				b.WriteString(string(utf8.AppendRune(nil, rune(n))))
				i += w
			}
		default:
			if j := strings.IndexByte(`abfnrtve"'\?`, c); j >= 0 {
				b.WriteByte("\a\b\f\n\r\t\v\x1b\"'\\?"[j])
			} else {
				bad = c
				b.WriteByte(c)
			}
		}
	}
	return b.String(), bad
}

// norm is v as a register holds a value of t.
func (t *typ) norm(v int64) int64 {
	switch t.kind {
	case kBool:
		return flag(v != 0)
	case kChar, kSChar:
		return int64(int8(v))
	case kUChar:
		return int64(uint8(v))
	case kShort:
		return int64(int16(v))
	case kUShort:
		return int64(uint16(v))
	case kInt:
		return int64(int32(v))
	case kUInt:
		return int64(uint32(v))
	}
	return v
}

// fold works out an operation on two values of t.
func fold(op string, t *typ, a, b int64) (int64, bool) {
	u := t.unsigned()
	switch op {
	case "+":
		return t.norm(a + b), true
	case "-":
		return t.norm(a - b), true
	case "*":
		return t.norm(a * b), true
	case "/", "%":
		if b == 0 || !u && b == -1 && a == math.MinInt64 {
			return 0, false
		}
		switch {
		case u && op == "/":
			return t.norm(int64(uint64(a) / uint64(b))), true
		case u:
			return t.norm(int64(uint64(a) % uint64(b))), true
		case op == "/":
			return t.norm(a / b), true
		}
		return t.norm(a % b), true
	case "&":
		return a & b, true
	case "|":
		return a | b, true
	case "^":
		return a ^ b, true
	case "<<":
		return t.norm(a << (uint64(b) & uint64(t.size*8-1))), true
	case ">>":
		n := uint64(b) & uint64(t.size*8-1)
		if u {
			return int64(uint64(a) >> n), true
		}
		return a >> n, true
	case "==":
		return flag(a == b), true
	case "!=":
		return flag(a != b), true
	case "<":
		return flag(pick(u, uint64(a) < uint64(b), a < b)), true
	case ">":
		return flag(pick(u, uint64(a) > uint64(b), a > b)), true
	case "<=":
		return flag(pick(u, uint64(a) <= uint64(b), a <= b)), true
	case ">=":
		return flag(pick(u, uint64(a) >= uint64(b), a >= b)), true
	}
	return 0, false
}
