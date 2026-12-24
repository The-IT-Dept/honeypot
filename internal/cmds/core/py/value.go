package py

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Values are Go's nil, bool, int64, *big.Int, float64 and string, and these.
type (
	Bytes    string
	Tuple    []any
	ellipsis struct{}
	List     struct{ L []any }
	Slice    struct{ a, b, c any }
	Range    struct{ from, to, step int64 }
)

// Named is a tuple whose parts have names, such as os.uname gives.
type Named struct {
	Name   string
	Fields []string
	Tuple
}

// plain is the tuple inside a named one, and anything else as it is.
func plain(v any) any {
	if n, ok := v.(*Named); ok {
		return n.Tuple
	}
	return v
}

type item struct {
	k, v any
	ok   bool
}

// Dict keeps the order things were put in. A set is one without values.
type Dict struct {
	at    map[string]int
	items []item
	n     int
	Miss  any // what makes a missing value, for a defaultdict
	name  string
}

type Set struct{ Dict }

type Class struct {
	Name  string
	bases []*Class
	attrs map[string]any
	mod   string
	make  func(c *Call) any // for a class of Go's
}

type Obj struct {
	Cls   *Class
	Attrs map[string]any
}

type Func struct {
	name     string
	par      *params
	defs     []any
	body     *node
	env      *env
	yields   bool
	self     any
	bound    bool
	home     *Class
	src      *source
	locals   map[string]bool
	wrapKind string // staticmethod, classmethod or property
}

// ascii writes what is not ASCII as escapes.
func ascii(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteByte(byte(r))
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	return b.String()
}

// Native is a function of Go's.
type Native struct {
	Name string
	F    func(c *Call) any
}

// Module gives its attributes when asked.
type Module struct {
	Name string
	Get  func(name string) (any, bool)
}

type Call struct {
	In *Interp
	A  []any
	K  map[string]any
}

// Iter is an iterator over what is left of a list.
type Iter struct {
	name string
	l    []any
	next func() (any, bool)
}

func pyInt(n int) string { return strconv.Itoa(n) }

// norm makes an int64 of a big number that fits.
func norm(n *big.Int) any {
	if n.IsInt64() {
		return n.Int64()
	}
	return n
}

func toBig(v any) (*big.Int, bool) {
	switch v := v.(type) {
	case int64:
		return big.NewInt(v), true
	case *big.Int:
		return v, true
	case bool:
		if v {
			return big.NewInt(1), true
		}
		return new(big.Int), true
	}
	return nil, false
}

func toInt(v any) (int64, bool) {
	switch v := v.(type) {
	case int64:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func toFloat(v any) (float64, bool) {
	switch v := v.(type) {
	case float64:
		return v, true
	case *big.Int:
		f, _ := new(big.Float).SetInt(v).Float64()
		return f, true
	}
	n, ok := toInt(v)
	return float64(n), ok
}

func typeName(v any) string {
	switch v := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case int64, *big.Int:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case Bytes:
		return "bytes"
	case Tuple:
		return "tuple"
	case *List:
		return "list"
	case *Dict:
		if v.name != "" {
			return v.name
		}
		return "dict"
	case *Set:
		return "set"
	case Range:
		return "range"
	case *Slice:
		return "slice"
	case *Class:
		return "type"
	case *Obj:
		return v.Cls.Name
	case *Func:
		if v.bound {
			return "method"
		}
		return "function"
	case *Native:
		return "builtin_function_or_method"
	case *Module:
		return "module"
	case *File:
		return "_io.TextIOWrapper"
	case *Iter:
		return v.name
	case *view:
		return v.name
	case *Named:
		return v.Name
	case ellipsis:
		return "ellipsis"
	}
	return "object"
}

func truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case int64:
		return v != 0
	case float64:
		return v != 0
	case string:
		return v != ""
	case Bytes:
		return v != ""
	case Tuple:
		return len(v) > 0
	case *List:
		return len(v.L) > 0
	case *view:
		return len(v.L) > 0
	case *Dict:
		return v.n > 0
	case *Set:
		return v.n > 0
	case Range:
		return v.len() > 0
	}
	return true
}

func (r Range) len() int64 {
	if r.step > 0 && r.from < r.to {
		return (r.to-r.from-1)/r.step + 1
	}
	if r.step < 0 && r.from > r.to {
		return (r.from-r.to-1)/-r.step + 1
	}
	return 0
}

// key is what a dictionary knows a value by.
func (in *Interp) key(v any) string {
	switch v := v.(type) {
	case nil:
		return "0"
	case string:
		return "s" + v
	case Bytes:
		return "b" + string(v)
	case bool, int64, *big.Int:
		n, _ := toBig(v)
		return "n" + n.String()
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e18 {
			return "n" + strconv.FormatInt(int64(v), 10)
		}
		return "f" + strconv.FormatFloat(v, 'g', -1, 64)
	case Tuple:
		in.deeper()
		defer in.up()
		var b strings.Builder
		b.WriteString("t")
		for _, x := range v {
			k := in.key(x)
			b.WriteString(strconv.Itoa(len(k)) + ":" + k)
		}
		in.charge(b.Len())
		return b.String()
	case *List, *Dict, *Set:
		in.Raise("TypeError", "unhashable type: '%s'", typeName(v))
	}
	return fmt.Sprintf("p%p", v)
}

func (d *Dict) find(k string) int {
	if i, ok := d.at[k]; ok {
		return i
	}
	return -1
}

func (in *Interp) put(d *Dict, k, v any) {
	h := in.key(k)
	if i := d.find(h); i >= 0 {
		d.items[i].v = v
		return
	}
	in.charge(64 + len(h))
	if d.at == nil {
		d.at = map[string]int{}
	}
	d.at[h] = len(d.items)
	d.items = append(d.items, item{k, v, true})
	d.n++
}

func (in *Interp) get(d *Dict, k any) (any, bool) {
	if i := d.find(in.key(k)); i >= 0 {
		return d.items[i].v, true
	}
	return nil, false
}

func (in *Interp) remove(d *Dict, k any) (any, bool) {
	h := in.key(k)
	i := d.find(h)
	if i < 0 {
		return nil, false
	}
	v := d.items[i].v
	delete(d.at, h)
	d.items[i] = item{}
	if d.n--; len(d.items) > 32 && d.n < len(d.items)/2 {
		l := d.items[:0]
		for _, x := range d.items {
			if x.ok {
				d.at[in.key(x.k)] = len(l)
				l = append(l, x)
			}
		}
		d.items = l
	}
	return v, true
}

func (d *Dict) each(f func(k, v any)) {
	for _, x := range d.items {
		if x.ok {
			f(x.k, x.v)
		}
	}
}

func (d *Dict) keys() (l []any) {
	d.each(func(k, _ any) { l = append(l, k) })
	return l
}

// members are a set's, small numbers in order, as Python's hashing has them.
func (s *Set) members() []any {
	l := s.keys()
	for _, x := range l {
		if _, ok := x.(int64); !ok {
			return l
		}
	}
	sort.SliceStable(l, func(i, j int) bool { return l[i].(int64) < l[j].(int64) })
	return l
}

func floatRepr(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	e, _ := strconv.Atoi(s[strings.IndexByte(s, 'e')+1:])
	if f != 0 && (e < -4 || e >= 16) {
		return s
	}
	if s = strconv.FormatFloat(f, 'f', -1, 64); !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

func quote(s string, bytes bool) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for i := 0; i < len(s); {
		r, n := rune(s[i]), 1
		if r >= 0x80 && !bytes {
			r, n = utf8.DecodeRuneInString(s[i:])
		}
		switch {
		case r == rune(q) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < ' ' || r == 0x7f || bytes && r > 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\udc%02x`, s[i])
		case r > 0x7f && !unicode.IsPrint(r):
			if r < 0x100 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else if r < 0x10000 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += n
	}
	b.WriteByte(q)
	return b.String()
}

// repr of the plain values, for messages.
func repr(v any) string { return (&Interp{Host: Host{}, room: 1 << 20}).Repr(v) }

const maxText = 8 << 20

func (in *Interp) Repr(v any) string {
	in.deeper()
	defer in.up()
	join := func(open string, l []any, end string) string {
		var b strings.Builder
		b.WriteString(open)
		for i, x := range l {
			if i > 0 {
				b.WriteString(", ")
			}
			if b.WriteString(in.Repr(x)); b.Len() > maxText {
				in.Raise("MemoryError", "")
			}
		}
		b.WriteString(end)
		in.charge(b.Len())
		return b.String()
	}
	switch v := v.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case int64:
		return strconv.FormatInt(v, 10)
	case *big.Int:
		if v.BitLen() > 14284 {
			in.Raise("ValueError", "Exceeds the limit (4300 digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit")
		}
		return v.String()
	case float64:
		return floatRepr(v)
	case string:
		in.charge(len(v))
		return quote(v, false)
	case Bytes:
		in.charge(len(v))
		return "b" + quote(string(v), true)
	case Tuple:
		if len(v) == 1 {
			return join("(", v, ",)")
		}
		return join("(", v, ")")
	case *List:
		return join("[", v.L, "]")
	case *view:
		return v.name + join("([", v.L, "])")
	case *Set:
		if v.n == 0 {
			return "set()"
		}
		return join("{", v.members(), "}")
	case *Dict:
		var b strings.Builder
		b.WriteByte('{')
		v.each(func(k, x any) {
			if b.Len() > 1 {
				b.WriteString(", ")
			}
			if b.WriteString(in.Repr(k) + ": " + in.Repr(x)); b.Len() > maxText {
				in.Raise("MemoryError", "")
			}
		})
		b.WriteByte('}')
		if v.name == "defaultdict" {
			return "defaultdict(" + in.Repr(v.Miss) + ", " + b.String() + ")"
		} else if v.name != "" {
			return v.name + "(" + b.String() + ")"
		}
		return b.String()
	case *Named:
		var b strings.Builder
		b.WriteString(v.Name + "(")
		for i, f := range v.Fields {
			b.WriteString(map[bool]string{true: ", "}[i > 0] + f + "=" + in.Repr(v.Tuple[i]))
		}
		return b.String() + ")"
	case Range:
		if v.step != 1 {
			return fmt.Sprintf("range(%d, %d, %d)", v.from, v.to, v.step)
		}
		return fmt.Sprintf("range(%d, %d)", v.from, v.to)
	case *Slice:
		return "slice(" + in.Repr(v.a) + ", " + in.Repr(v.b) + ", " + in.Repr(v.c) + ")"
	case *Class:
		if v.mod != "" {
			return "<class '" + v.mod + "." + v.Name + "'>"
		}
		return "<class '" + v.Name + "'>"
	case *Obj:
		if f := v.Cls.find("__repr__"); f != nil {
			return in.text(in.Call(in.bind(v, f), nil, nil))
		}
		if v.Cls.is("BaseException") {
			a, _ := v.Attrs["args"].(Tuple)
			if len(a) == 1 {
				return v.Cls.Name + "(" + in.Repr(a[0]) + ")"
			}
			return v.Cls.Name + in.Repr(a)
		}
		m := or(v.Cls.mod, "__main__")
		return fmt.Sprintf("<%s.%s object at 0x7f%s>", m, v.Cls.Name, address(v))
	case *Func:
		if v.bound {
			return "<bound method " + v.name + " of " + in.Repr(v.self) + ">"
		}
		return "<function " + v.name + " at 0x7f" + address(v) + ">"
	case *Native:
		if v.Name == "exit" || v.Name == "quit" {
			return "Use " + v.Name + "() or Ctrl-D (i.e. EOF) to exit"
		}
		if strings.Contains(" int str list dict set tuple float bool bytes bytearray frozenset range type object complex enumerate zip map filter reversed slice property staticmethod classmethod super memoryview ", " "+v.Name+" ") {
			return "<class '" + v.Name + "'>"
		}
		return "<built-in function " + v.Name[strings.LastIndexByte(v.Name, '.')+1:] + ">"
	case *Module:
		if strings.Contains(" sys time math builtins ", " "+v.Name+" ") {
			return "<module '" + v.Name + "' (built-in)>"
		}
		return "<module '" + v.Name + "' from '/usr/lib/python3.12/" + strings.ReplaceAll(v.Name, ".", "/") + ".py'>"
	case *File:
		return "<_io.TextIOWrapper name=" + in.Repr(v.name) + " mode='" + v.mode + "' encoding='UTF-8'>"
	case *Iter:
		return "<" + v.name + " object at 0x7f" + address(v) + ">"
	case ellipsis:
		return "Ellipsis"
	}
	return "<object>"
}

// address looks like one of the process's, not of ours.
func address(v any) string {
	h := uint64(14695981039346656037)
	for _, c := range fmt.Sprintf("%p", v) {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return fmt.Sprintf("%010x", h>>24&^0xf)
}

func or(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func (in *Interp) Str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case *Obj:
		if f := v.Cls.find("__str__"); f != nil {
			return in.text(in.Call(in.bind(v, f), nil, nil))
		}
		if v.Cls.is("BaseException") && v.Cls.find("__repr__") == nil {
			a, _ := v.Attrs["args"].(Tuple)
			switch {
			case len(a) == 0:
				return ""
			case len(a) == 1 && v.Cls.is("KeyError"):
				return in.Repr(a[0])
			case len(a) == 1:
				return in.Str(a[0])
			case v.Cls.is("OSError") && v.Attrs["filename"] != nil:
				return "[Errno " + in.Str(a[0]) + "] " + in.Str(a[1]) + ": " + in.Repr(v.Attrs["filename"])
			case v.Cls.is("OSError") && len(a) == 2:
				return "[Errno " + in.Str(a[0]) + "] " + in.Str(a[1])
			}
			return in.Repr(a)
		}
	}
	return in.Repr(v)
}

func (in *Interp) text(v any) string {
	s, ok := v.(string)
	if !ok {
		in.Raise("TypeError", "__str__ returned non-string (type %s)", typeName(v))
	}
	return s
}

func (c *Class) find(name string) any {
	for _, k := range c.order() {
		if v, ok := k.attrs[name]; ok {
			return v
		}
	}
	return nil
}

// order is the class and those above it, each once.
func (c *Class) order() []*Class {
	l := []*Class{c}
	for i := 0; i < len(l) && len(l) < 64; i++ {
	next:
		for _, b := range l[i].bases {
			for _, x := range l {
				if x == b {
					continue next
				}
			}
			l = append(l, b)
		}
	}
	return l
}

func (c *Class) is(name string) bool {
	for _, k := range c.order() {
		if k.Name == name {
			return true
		}
	}
	return false
}

func (in *Interp) equal(a, b any) bool {
	in.deeper()
	defer in.up()
	in.step(1)
	a, b = plain(a), plain(b)
	all := func(x, y []any) bool {
		if len(x) != len(y) {
			return false
		}
		for i := range x {
			if !in.equal(x[i], y[i]) {
				return false
			}
		}
		return true
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case Bytes:
		y, ok := b.(Bytes)
		return ok && x == y
	case Tuple:
		y, ok := b.(Tuple)
		return ok && all(x, y)
	case *List:
		y, ok := b.(*List)
		return ok && (x == y || all(x.L, y.L))
	case Range:
		y, ok := b.(Range)
		return ok && x == y
	case *Set:
		y, ok := b.(*Set)
		if !ok || x.n != y.n {
			return false
		}
		for k := range x.at {
			if y.find(k) < 0 {
				return false
			}
		}
		return true
	case *Dict:
		y, ok := b.(*Dict)
		if !ok || x.n != y.n {
			return false
		}
		for k, i := range x.at {
			j := y.find(k)
			if j < 0 || !in.equal(x.items[i].v, y.items[j].v) {
				return false
			}
		}
		return true
	case *Obj:
		if f := x.Cls.find("__eq__"); f != nil {
			return truth(in.Call(in.bind(x, f), []any{b}, nil))
		}
		return a == b
	case ellipsis:
		_, ok := b.(ellipsis)
		return ok
	case *Slice, *Class, *Func, *Native, *Module, *File, *Iter:
		return a == b
	}
	if x, ok := toBig(a); ok {
		if y, ok := toBig(b); ok {
			return x.Cmp(y) == 0
		}
	}
	x, ok1 := toFloat(a)
	y, ok2 := toFloat(b)
	return ok1 && ok2 && x == y
}

// less orders two values; op is for the complaint.
func (in *Interp) less(a, b any, op string) bool {
	in.step(1)
	a, b = plain(a), plain(b)
	lists := func(x, y []any) bool {
		for i := range x {
			if i >= len(y) {
				return false
			}
			if !in.equal(x[i], y[i]) {
				return in.less(x[i], y[i], op)
			}
		}
		return len(x) < len(y)
	}
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			return x < y
		}
	case Bytes:
		if y, ok := b.(Bytes); ok {
			return x < y
		}
	case *List:
		if y, ok := b.(*List); ok {
			return lists(x.L, y.L)
		}
	case Tuple:
		if y, ok := b.(Tuple); ok {
			return lists(x, y)
		}
	case *Set:
		if y, ok := b.(*Set); ok {
			for k := range x.at {
				if y.find(k) < 0 {
					return false
				}
			}
			return x.n < y.n
		}
	case *Obj:
		if f := x.Cls.find("__lt__"); f != nil {
			return truth(in.Call(in.bind(x, f), []any{b}, nil))
		}
	default:
		if x, ok := toBig(a); ok {
			if y, ok := toBig(b); ok {
				return x.Cmp(y) < 0
			}
		}
		f, ok1 := toFloat(a)
		g, ok2 := toFloat(b)
		if ok1 && ok2 {
			return f < g
		}
	}
	if op == ">" || op == ">=" {
		a, b = b, a
	}
	in.Raise("TypeError", "'%s' not supported between instances of '%s' and '%s'", op, typeName(a), typeName(b))
	return false
}

// binary does a op b for everything but comparisons.
func (in *Interp) binary(op string, a, b any) any {
	if o, ok := a.(*Obj); ok {
		if f := o.Cls.find(map[string]string{"+": "__add__", "-": "__sub__", "*": "__mul__", "/": "__truediv__", "//": "__floordiv__", "%": "__mod__", "**": "__pow__", "|": "__or__", "&": "__and__", "^": "__xor__"}[op]); f != nil {
			return in.Call(in.bind(o, f), []any{b}, nil)
		}
	}
	switch op {
	case "+":
		switch x := a.(type) {
		case string:
			if y, ok := b.(string); ok {
				return in.big(x + y)
			}
			in.Raise("TypeError", `can only concatenate str (not "%s") to str`, typeName(b))
		case Bytes:
			if y, ok := b.(Bytes); ok {
				return Bytes(in.big(string(x + y)))
			}
			in.Raise("TypeError", "can't concat %s to bytes", typeName(b))
		case *List:
			if y, ok := b.(*List); ok {
				in.charge(16 * (len(x.L) + len(y.L)))
				return &List{append(append(make([]any, 0, len(x.L)+len(y.L)), x.L...), y.L...)}
			}
			in.Raise("TypeError", `can only concatenate list (not "%s") to list`, typeName(b))
		case Tuple:
			if y, ok := b.(Tuple); ok {
				in.charge(16 * (len(x) + len(y)))
				return append(append(make(Tuple, 0, len(x)+len(y)), x...), y...)
			}
			in.Raise("TypeError", `can only concatenate tuple (not "%s") to tuple`, typeName(b))
		}
	case "*":
		if _, ok := toInt(a); ok {
			switch b.(type) {
			case string, Bytes, *List, Tuple:
				a, b = b, a
			}
		}
		if n, ok := toInt(b); ok {
			n = max(n, 0)
			room := func(l int) int {
				if l > 0 && n > maxText/int64(l) {
					in.Raise("MemoryError", "")
				}
				if l == 0 {
					n = 0
				}
				in.charge(int(n) * l)
				return int(n)
			}
			switch x := a.(type) {
			case string:
				return strings.Repeat(x, room(len(x)))
			case Bytes:
				return Bytes(strings.Repeat(string(x), room(len(x))))
			case *List:
				return &List{repeat(x.L, room(16*len(x.L)))}
			case Tuple:
				return Tuple(repeat(x, room(16*len(x))))
			}
		} else {
			switch a.(type) {
			case string, Bytes, *List, Tuple:
				in.Raise("TypeError", "can't multiply sequence by non-int of type '%s'", typeName(b))
			}
		}
	case "%":
		if s, ok := a.(string); ok {
			return in.percent(s, b)
		}
		if s, ok := a.(Bytes); ok {
			return Bytes(in.percent(string(s), b))
		}
	case "|", "&", "-", "^":
		if x, ok := a.(*Set); ok {
			if y, ok := b.(*Set); ok {
				r := &Set{}
				x.each(func(k, _ any) {
					has := y.find(in.key(k)) >= 0
					if op == "|" || op == "&" && has || op != "&" && !has {
						in.put(&r.Dict, k, nil)
					}
				})
				if op == "|" || op == "^" {
					y.each(func(k, _ any) {
						if op == "|" || x.find(in.key(k)) < 0 {
							in.put(&r.Dict, k, nil)
						}
					})
				}
				return r
			}
		}
		if x, ok := a.(*Dict); ok && op == "|" {
			if y, ok := b.(*Dict); ok {
				r := &Dict{}
				x.each(func(k, v any) { in.put(r, k, v) })
				y.each(func(k, v any) { in.put(r, k, v) })
				return r
			}
		}
	}
	if v, ok := in.numbers(op, a, b); ok {
		return v
	}
	if op == "**" {
		op = "** or pow()"
	}
	in.Raise("TypeError", "unsupported operand type(s) for %s: '%s' and '%s'", op, typeName(a), typeName(b))
	return nil
}

func repeat(l []any, n int) []any {
	r := make([]any, 0, n*len(l))
	for ; n > 0; n-- {
		r = append(r, l...)
	}
	return r
}

func (in *Interp) numbers(op string, a, b any) (any, bool) {
	x, ok1 := toInt(a)
	y, ok2 := toInt(b)
	if ok1 && ok2 { // the everyday case
		switch op {
		case "+":
			if s := x + y; (s > x) == (y > 0) {
				return s, true
			}
		case "-":
			if s := x - y; (s < x) == (y > 0) {
				return s, true
			}
		case "*":
			if x == 0 || y == 0 {
				return int64(0), true
			}
			if s := x * y; s/y == x && (x != -1 || y != math.MinInt64) && (y != -1 || x != math.MinInt64) {
				return s, true
			}
		}
	}
	p, ok1 := toBig(a)
	q, ok2 := toBig(b)
	if ok1 && ok2 {
		r := new(big.Int)
		_, b1 := a.(bool)
		_, b2 := b.(bool)
		switch op {
		case "+":
			r.Add(p, q)
		case "-":
			r.Sub(p, q)
		case "*":
			in.charge((p.BitLen() + q.BitLen()) / 8)
			r.Mul(p, q)
		case "//", "%":
			if q.Sign() == 0 {
				in.Raise("ZeroDivisionError", "%s", map[string]string{"//": "integer division or modulo by zero", "%": "integer modulo by zero"}[op])
			}
			m := new(big.Int)
			r.DivMod(p, q, m) // Euclidean, so the remainder is not negative
			if q.Sign() < 0 && m.Sign() != 0 {
				m.Add(m, q)
				r.Sub(r, big.NewInt(1))
			}
			if op == "%" {
				r = m
			}
		case "/":
			if q.Sign() == 0 {
				in.Raise("ZeroDivisionError", "division by zero")
			}
			f, _ := new(big.Rat).SetFrac(p, q).Float64()
			return f, true
		case "**":
			if q.Sign() < 0 {
				goto floats
			}
			if p.BitLen() > 1 && (!q.IsInt64() || q.Int64()*int64(p.BitLen()) > 1<<20) {
				in.Raise("MemoryError", "")
			}
			in.step(int(int64(p.BitLen()) * min(q.Int64(), 1<<20) / 512))
			r.Exp(p, q, nil)
		case "<<", ">>":
			if q.Sign() < 0 {
				in.Raise("ValueError", "negative shift count")
			}
			if !q.IsInt64() || q.Int64() > 1<<20 && op == "<<" {
				in.Raise("MemoryError", "")
			}
			if n := uint(q.Int64()); op == "<<" {
				in.charge(int(n) / 8)
				r.Lsh(p, n)
			} else {
				r.Rsh(p, n)
			}
		case "&":
			r.And(p, q)
		case "|":
			r.Or(p, q)
		case "^":
			r.Xor(p, q)
		default:
			return nil, false
		}
		if b1 && b2 && strings.Contains("&|^", op) {
			return r.Sign() != 0, true
		}
		if r.BitLen() > 1<<21 {
			in.Raise("MemoryError", "")
		}
		return norm(r), true
	}
floats:
	f, ok1 := toFloat(a)
	g, ok2 := toFloat(b)
	if !ok1 || !ok2 {
		return nil, false
	}
	switch op {
	case "+":
		return f + g, true
	case "-":
		return f - g, true
	case "*":
		return f * g, true
	case "/", "//", "%":
		if g == 0 {
			in.Raise("ZeroDivisionError", "%s", map[string]string{"/": "float division by zero", "//": "float floor division by zero", "%": "float modulo"}[op])
		}
		if op == "/" {
			return f / g, true
		}
		m := math.Mod(f, g)
		if m != 0 && (m < 0) != (g < 0) {
			m += g
		}
		if op == "%" {
			return m, true
		}
		return math.Floor((f-m)/g + 0.5), true
	case "**":
		if f == 0 && g < 0 {
			in.Raise("ZeroDivisionError", "0.0 cannot be raised to a negative power")
		}
		r := math.Pow(f, g)
		if math.IsInf(r, 0) && !math.IsInf(f, 0) && !math.IsInf(g, 0) {
			in.Raise("OverflowError", "(34, 'Numerical result out of range')")
		}
		return r, true
	}
	return nil, false
}
