package js

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// fail makes an error of one of the classes.
func (in *Interp) fail(class *Object, msg string) thrown {
	return thrown{in.newError(class, msg)}
}

func (in *Interp) typeError(msg string) thrown  { return in.fail(in.p.typeError, msg) }
func (in *Interp) rangeError(msg string) thrown { return in.fail(in.p.rangeError, msg) }

// coded is an error of node's own, which has a code.
func (in *Interp) coded(class *Object, code, msg string) thrown {
	o := in.newError(class, msg)
	o.put(k("code"), code, fAll) // before anybody looks at the trace, which depends on it
	s, _ := in.get(o, k("stack")).(string)
	name := in.str(in.get(o, k("name")))
	o.put(k("stack"), name+" ["+code+"]"+strings.TrimPrefix(s, name), fHid)
	return thrown{o}
}

func (in *Interp) argType(name, want string, v any) thrown {
	return in.coded(in.p.typeError, "ERR_INVALID_ARG_TYPE", "The "+name+" argument must be "+want+"."+in.received(v))
}

func (in *Interp) received(v any) string {
	switch x := v.(type) {
	case nil, nullT:
		return " Received " + plain(v)
	case *Object:
		if f, ok := x.in.(*fn); ok {
			return " Received function " + f.name
		}
		if n := in.className(x); n != "" {
			return " Received an instance of " + n
		}
		return " Received " + in.inspect(v, 0)
	}
	s := in.inspect(v, 0)
	if len(s) > 28 {
		s = s[:25] + "..."
	}
	return " Received type " + kind(v) + " (" + s + ")"
}

// kind is typeof v.
func kind(v any) string {
	switch x := v.(type) {
	case nil:
		return "undefined"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case *Symbol:
		return "symbol"
	case *big.Int:
		return "bigint"
	case *Object:
		if _, ok := x.in.(*fn); ok {
			return "function"
		}
	}
	return "object"
}

// plain is a value that is no object, for a message.
func plain(v any) string {
	switch x := v.(type) {
	case nil:
		return "undefined"
	case nullT:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return number(x)
	case string:
		return x
	case *big.Int:
		if x.BitLen() > 1<<16 {
			return "a large number"
		}
		return x.String()
	case *Symbol:
		return "Symbol(" + x.desc + ")"
	}
	return "#<Object>"
}

func truth(v any) bool {
	switch x := v.(type) {
	case nil, nullT:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && x == x
	case string:
		return x != ""
	case *big.Int:
		return x.Sign() != 0
	}
	return true
}

func nullish(v any) bool { return v == nil || v == null }

// number is a number as String has it.
func number(f float64) string {
	switch {
	case f != f:
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	case f == math.Trunc(f) && math.Abs(f) < 1e15:
		return strconv.FormatInt(int64(f), 10)
	}
	b := strconv.AppendFloat(nil, f, 'e', -1, 64)
	sign := ""
	if b[0] == '-' {
		sign, b = "-", b[1:]
	}
	s := string(b)
	at := strings.IndexByte(s, 'e')
	exp, _ := strconv.Atoi(s[at+1:])
	digits := strings.Replace(s[:at], ".", "", 1) // seventeen at most
	n := len(digits)
	switch exp++; {
	case n <= exp && exp <= 21:
		return sign + digits + zeros[:exp-n]
	case 0 < exp && exp <= 21:
		return sign + digits[:exp] + "." + digits[exp:]
	case -6 < exp && exp <= 0:
		return sign + "0." + zeros[:-exp] + digits
	}
	e := strconv.Itoa(exp - 1)
	if exp > 0 {
		e = "+" + e
	}
	if n > 1 {
		digits = digits[:1] + "." + digits[1:]
	}
	return sign + digits + "e" + e
}

const zeros = "0000000000000000000000000"

// parse is what Number makes of a text.
func parse(s string) float64 {
	s = trim(s)
	if s == "" {
		return 0
	}
	if len(s) > 2 && s[0] == '0' {
		if base := map[byte]int{'x': 16, 'X': 16, 'b': 2, 'B': 2, 'o': 8, 'O': 8}[s[1]]; base > 0 {
			return digits(s[2:], base)
		}
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if strings.Trim(s, "0123456789.eE+-") != "" {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) {
		return math.NaN()
	}
	return f
}

// digits is a whole number in a base, or NaN.
func digits(s string, base int) float64 {
	if s == "" {
		return math.NaN()
	}
	f := 0.0
	for i := range len(s) {
		d := digit(s[i])
		if d >= base {
			return math.NaN()
		}
		f = f*float64(base) + float64(d)
	}
	return f
}

func digit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	}
	return 99
}

const white = " \t\n\r\v\f\u00a0\ufeff\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"

func trim(s string) string { return strings.Trim(s, white) }

// num is Number(v), but throws for a BigInt.
func (in *Interp) num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case nil:
		return math.NaN()
	case nullT:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		in.step(len(x) / 64)
		return parse(x)
	case *big.Int:
		panic(in.typeError("Cannot convert a BigInt value to a number"))
	case *Symbol:
		panic(in.typeError("Cannot convert a Symbol value to a number"))
	case *Object:
		return in.num(in.prim(x, "number"))
	}
	return math.NaN()
}

// whole is a number without what is behind the point, and 0 for none.
func (in *Interp) whole(v any) float64 {
	f := in.num(v)
	if f != f {
		return 0
	}
	return math.Trunc(f)
}

// int is whole within what an int holds, or def if there is no v.
func (in *Interp) int(v any, def int) int {
	if v == nil {
		return def
	}
	return int(max(-1<<53, min(1<<53, in.whole(v))))
}

func int32Of(f float64) int32 {
	if f == f && math.Abs(f) < 1<<31 {
		return int32(f)
	}
	return int32(uint32Of(f)) //nolint:gosec // as the language has it
}

func uint32Of(f float64) uint32 {
	if f != f || math.IsInf(f, 0) {
		return 0
	}
	f = math.Mod(math.Trunc(f), 1<<32)
	if f < 0 {
		f += 1 << 32
	}
	return uint32(f)
}

// str is String(v), but throws for a symbol.
func (in *Interp) str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case *Symbol:
		panic(in.typeError("Cannot convert a Symbol value to a string"))
	case *big.Int:
		return in.bigText(x, 10)
	case *Object:
		return in.str(in.prim(x, "string"))
	}
	return plain(v)
}

func (in *Interp) bigText(x *big.Int, base int) string {
	n := x.BitLen()
	in.sized(n / 2)
	in.step(n / 64 * (n / 4096))
	return x.Text(base)
}

// prim is an object as a value that is none.
func (in *Interp) prim(v any, hint string) any {
	o, ok := v.(*Object)
	if !ok {
		return v
	}
	if f := in.get(o, key{y: in.p.toPrimitive}); !nullish(f) {
		if r := in.call(f, o, hint); !isObject(r) {
			return r
		}
		panic(in.typeError("Cannot convert object to primitive value"))
	}
	order := []string{"valueOf", "toString"}
	if hint == "string" {
		order = []string{"toString", "valueOf"}
	}
	for _, m := range order {
		if f := in.get(o, k(m)); callable(f) {
			if r := in.call(f, o); !isObject(r) {
				return r
			}
		}
	}
	panic(in.typeError("Cannot convert object to primitive value"))
}

func isObject(v any) bool { _, ok := v.(*Object); return ok }

func callable(v any) bool {
	o, ok := v.(*Object)
	if ok {
		_, ok = o.in.(*fn)
	}
	return ok
}

func (in *Interp) key(v any) key {
	switch x := v.(type) {
	case string:
		return key{s: x}
	case *Symbol:
		return key{y: x}
	case *Object:
		return in.key(in.prim(x, "string"))
	}
	return key{s: in.str(v)}
}

// object is Object(v).
func (in *Interp) objectOf(v any) *Object {
	switch x := v.(type) {
	case *Object:
		return x
	case nil, nullT:
		panic(in.typeError("Cannot convert undefined or null to object"))
	}
	o := in.object()
	o.in, o.proto = v, in.protoOf(v)
	o.class = map[string]string{"string": "String", "number": "Number", "boolean": "Boolean", "bigint": "BigInt", "symbol": "Symbol"}[kind(v)]
	return o
}

// Texts. Places in them count the units of UTF-16, which for ASCII are the bytes.

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// wide is a text in units, or nil if those are its bytes. The last few are kept: a loop asks for each letter.
func (in *Interp) wide(s string) []uint16 {
	if len(s) < 24 {
		if isASCII(s) {
			return nil
		}
	} else {
		for i := range in.seen {
			if x := &in.seen[i]; len(x.s) == len(s) && x.s == s {
				return x.u
			}
		}
	}
	in.step(len(s) / 128)
	var u []uint16
	if !isASCII(s) {
		in.charge(2 * len(s))
		u = units(s)
	}
	if len(s) >= 24 {
		in.seen[in.nextSeen%len(in.seen)] = seen{s, u}
		in.nextSeen++
	}
	return u
}

type seen struct {
	s string
	u []uint16
}

// units is s in UTF-16.
func units(s string) []uint16 {
	u := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			u = append(u, uint16(c))
			i++
			continue
		}
		r, n := decode(s[i:])
		if r >= 0x10000 {
			r -= 0x10000
			u = append(u, uint16(0xd800+r>>10), uint16(0xdc00+r&0x3ff)) //nolint:gosec // ten bits
		} else {
			u = append(u, uint16(r)) //nolint:gosec // below 1<<16
		}
		i += n
	}
	return u
}

// decode is utf8.DecodeRuneInString that knows halves of pairs.
func decode(s string) (rune, int) {
	if len(s) >= 3 && s[0] == 0xed && s[1] >= 0xa0 && s[1] < 0xc0 {
		return rune(s[0]&0xf)<<12 | rune(s[1]&0x3f)<<6 | rune(s[2]&0x3f), 3
	}
	return utf8.DecodeRuneInString(s)
}

// putUnit adds a unit to b, and makes one character of the two halves of a pair.
func putUnit(b []byte, c uint16) []byte {
	switch {
	case c < 0x80:
		return append(b, byte(c))
	case c >= 0xdc00 && c < 0xe000:
		if n := len(b); n >= 3 && b[n-3] == 0xed && b[n-2] >= 0xa0 && b[n-2] < 0xb0 {
			hi := rune(b[n-2]&0xf)<<6 | rune(b[n-1]&0x3f)
			return utf8.AppendRune(b[:n-3], 0x10000+hi<<10+rune(c-0xdc00))
		}
		fallthrough
	case c >= 0xd800 && c < 0xdc00:
		return append(b, 0xed, byte(0x80|c>>6&0x3f), byte(0x80|c&0x3f))
	}
	return utf8.AppendRune(b, rune(c))
}

func (in *Interp) fromUnits(u []uint16) string {
	in.sized(3 * len(u))
	b := make([]byte, 0, len(u)+8)
	for _, c := range u {
		b = putUnit(b, c)
	}
	return string(b)
}

func (in *Interp) length(s string) int {
	if u := in.wide(s); u != nil {
		return len(u)
	}
	return len(s)
}

func (in *Interp) charAt(s string, i int) string {
	if u := in.wide(s); u != nil {
		return in.fromUnits(u[i : i+1])
	}
	return in.piece(s, s[i:i+1])
}

func (in *Interp) unitAt(s string, i int) uint16 {
	if u := in.wide(s); u != nil {
		return u[i]
	}
	return uint16(s[i])
}

// cut is s[from:to] in units.
func (in *Interp) cut(s string, from, to int) string {
	if from >= to {
		return ""
	}
	if u := in.wide(s); u != nil {
		return in.fromUnits(u[from:to])
	}
	return in.piece(s, s[from:to])
}

// ascii is the characters of one byte, for piece.
var ascii = func() string {
	var b [utf8.RuneSelf]byte
	for i := range b {
		b[i] = byte(i)
	}
	return string(b[:])
}()

// piece is part, which was taken from s. Ten bytes are not to hold on to the megabytes that they came from, so it is a
// copy, unless a program is taking a little off the same text again and again.
func (in *Interp) piece(s, part string) string {
	switch {
	case len(part) == len(s) || part == "":
		return part
	case len(part) == 1 && part[0] < utf8.RuneSelf:
		return ascii[part[0] : part[0]+1]
	case len(s) == len(in.taken) && len(part) >= in.takenOf/2 && s == in.taken:
		in.taken = part
		return part
	}
	in.charge(16 + len(part))
	part = strings.Clone(part)
	if len(part) > 256 {
		in.taken, in.takenOf = part, len(part)
	}
	return part
}

// join is a + b.
func (in *Interp) join(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	in.sized(len(a) + len(b))
	if n := len(a); b[0] == 0xed && len(b) >= 3 && b[1] >= 0xb0 && n >= 3 && a[n-3] == 0xed && a[n-2] >= 0xa0 && a[n-2] < 0xb0 {
		lo, _ := decode(b)
		return string(putUnit([]byte(a), uint16(lo))) + b[3:] //nolint:gosec // half of a pair
	}
	return a + b
}

// clean is s as a file or a connection gets it, where halves of pairs have no form.
func clean(s string) string {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == 0xed && s[i+1] >= 0xa0 {
			return strings.ToValidUTF8(s, "\ufffd")
		}
	}
	return s
}

// same is ===.
func same(a, b any) bool {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case *big.Int:
		y, ok := b.(*big.Int)
		return ok && x.Cmp(y) == 0
	}
	return a == b
}

// alike is Object.is, but for the two zeros if they are the same to who asks.
func alike(a, b any, zero bool) bool {
	x, ok := a.(float64)
	y, ok2 := b.(float64)
	if ok && ok2 {
		return x != x && y != y || x == y && (zero || math.Signbit(x) == math.Signbit(y))
	}
	return same(a, b)
}

// equal is ==.
func (in *Interp) equal(a, b any) bool {
	for range 8 {
		if kind(a) == kind(b) && isObject(a) == isObject(b) || nullish(a) && nullish(b) {
			return same(a, b) || nullish(a) && nullish(b)
		}
		if nullish(a) || nullish(b) {
			return false
		}
		switch {
		case isObject(a) && isObject(b):
			return a == b
		case isObject(a):
			a = in.prim(a, "default")
		case isObject(b):
			b = in.prim(b, "default")
		default:
			x, ok := a.(*big.Int)
			y, ok2 := b.(*big.Int)
			if !ok && !ok2 {
				if _, ok := a.(*Symbol); ok {
					return false
				}
				if _, ok := b.(*Symbol); ok {
					return false
				}
				return in.num(a) == in.num(b)
			}
			if ok {
				c, fine := in.against(x, b)
				return fine && c == 0
			}
			c, fine := in.against(y, a)
			return fine && c == 0
		}
	}
	return false
}

// against compares a BigInt with a value that is none.
func (in *Interp) against(x *big.Int, v any) (int, bool) {
	if s, ok := v.(string); ok {
		y, ok := in.bigOf(s)
		if !ok {
			return 0, false
		}
		return x.Cmp(y), true
	}
	f := in.num(v)
	if f != f {
		return 0, false
	}
	if math.IsInf(f, 0) {
		return -int(math.Copysign(1, f)), true
	}
	return new(big.Float).SetInt(x).Cmp(big.NewFloat(f)), true
}

const maxBig = 1 << 20 // bits

func (in *Interp) bigOf(s string) (*big.Int, bool) {
	s = trim(s)
	if s == "" {
		return new(big.Int), true
	}
	if len(s) > 1<<17 {
		panic(in.rangeError("Maximum BigInt size exceeded"))
	}
	in.step(len(s) / 8 * (1 + len(s)/512))
	in.charge(len(s) + 64)
	base := 10
	if len(s) > 2 && s[0] == '0' {
		if b := map[byte]int{'x': 16, 'X': 16, 'b': 2, 'B': 2, 'o': 8, 'O': 8}[s[1]]; b > 0 {
			base, s = b, s[2:]
		}
	}
	if strings.Contains(s, "_") {
		return nil, false
	}
	return new(big.Int).SetString(s, base)
}

// less is a < b. fine is false if they cannot be compared.
func (in *Interp) less(a, b any) (less, fine bool) {
	a, b = in.prim(a, "number"), in.prim(b, "number")
	if x, ok := a.(string); ok {
		if y, ok := b.(string); ok {
			in.step(min(len(x), len(y)) / 64)
			return x < y, true // the order of bytes is that of units but for characters above U+FFFF
		}
	}
	if x, ok := a.(*big.Int); ok {
		if y, ok := b.(*big.Int); ok {
			return x.Cmp(y) < 0, true
		}
		c, ok := in.against(x, b)
		return c < 0, ok
	}
	if y, ok := b.(*big.Int); ok {
		c, ok := in.against(y, a)
		return c > 0, ok
	}
	x, y := in.num(a), in.num(b)
	return x < y, x == x && y == y
}
