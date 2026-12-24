package py

import (
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (c *Call) Arg(i int, name string) (any, bool) {
	if i < len(c.A) {
		return c.A[i], true
	}
	v, ok := c.K[name]
	return v, ok
}

// Need checks the number of arguments.
func (c *Call) Need(name string, least, most int) {
	n := len(c.A)
	if n >= least && n <= most {
		return
	}
	if least == most {
		c.In.Raise("TypeError", "%s() takes %s (%d given)", name, map[int]string{0: "no arguments", 1: "exactly one argument"}[least]+map[bool]string{true: "exactly " + pyInt(least) + " arguments"}[least > 1], n)
	}
	if n < least {
		c.In.Raise("TypeError", "%s expected at least %d argument%s, got %d", name, least, map[bool]string{true: "s"}[least != 1], n)
	}
	c.In.Raise("TypeError", "%s expected at most %d argument%s, got %d", name, most, map[bool]string{true: "s"}[most != 1], n)
}

// Text is an argument that has to be a string.
func (c *Call) Text(i int) string {
	if i < len(c.A) {
		switch s := c.A[i].(type) {
		case string:
			return s
		case Bytes:
			return string(s)
		}
		c.In.Raise("TypeError", "expected str, bytes or os.PathLike object, not %s", typeName(c.A[i]))
	}
	c.In.Raise("TypeError", "missing required argument (pos %d)", i+1)
	return ""
}

func (c *Call) Int(i int, def int64) int64 {
	if i >= len(c.A) || c.A[i] == nil {
		return def
	}
	n, ok := toInt(c.A[i])
	if !ok {
		c.In.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(c.A[i]))
	}
	return n
}

// types are the built-in types, which are also functions.
var types = map[string]bool{"int": true, "str": true, "float": true, "bool": true, "list": true, "dict": true, "tuple": true, "set": true, "frozenset": true, "bytes": true, "bytearray": true, "range": true, "type": true}

const builtins = " abs all any ascii bin bool bytearray bytes callable chr compile dict dir divmod enumerate eval exec exit filter float format frozenset getattr globals hasattr hash help hex id input int isinstance issubclass iter len list locals map max min next oct open ord pow print property quit range repr reversed round set setattr sorted staticmethod classmethod str sum super tuple type vars zip __import__ complex memoryview object slice delattr breakpoint copyright credits license "

// These are for the modules of the host.

func (in *Interp) Builtin(name string) (any, bool) { return in.builtin(name) }
func (in *Interp) All(v any) []any                 { return in.all(v) }
func (in *Interp) SetItem(o, k, v any)             { in.setIndex(o, k, v) }
func (in *Interp) Throw(e *Obj)                    { in.throw(e) }
func TypeName(v any) string                        { return typeName(v) }
func (c *Class) Set(name string, v any)            { c.attrs[name] = v }
func NewClass(mod, name string) *Class             { return &Class{Name: name, mod: mod, attrs: map[string]any{}} }

func (in *Interp) builtin(name string) (any, bool) {
	switch name {
	case "Ellipsis":
		return ellipsis{}, true
	case "EnvironmentError", "IOError":
		return in.excs["OSError"], true
	case "__builtins__":
		return in.module("builtins"), true
	}
	if !strings.Contains(builtins, " "+name+" ") {
		return nil, false
	}
	k := "builtin." + name
	if v, ok := in.mods[k]; ok {
		return v, true
	}
	v := &Native{name, func(c *Call) any { return in.call(name, c) }}
	in.mods[k] = v
	return v, true
}

func (in *Interp) call(name string, c *Call) any {
	var first any
	if len(c.A) > 0 {
		first = c.A[0]
	}
	switch name {
	case "print":
		for k := range c.K {
			if !strings.Contains(" sep end file flush ", " "+k+" ") {
				in.Raise("TypeError", "'%s' is an invalid keyword argument for print()", k)
			}
		}
		sep, end := " ", "\n"
		if s, ok := c.K["sep"].(string); ok {
			sep = s
		}
		if s, ok := c.K["end"].(string); ok {
			end = s
		}
		var b strings.Builder
		for i, x := range c.A {
			if i > 0 {
				b.WriteString(sep)
			}
			if b.WriteString(in.Str(x)); b.Len() > maxText {
				in.Raise("MemoryError", "")
			}
		}
		b.WriteString(end)
		in.charge(b.Len() / 16)
		if f, ok := c.K["file"].(*File); ok {
			f.write(in, b.String())
			return nil
		}
		in.print(b.String())
		if truth(c.K["flush"]) {
			_ = in.flushOut()
		}
		return nil
	case "len":
		c.Need(name, 1, 1)
		switch v := plain(first).(type) {
		case string:
			return int64(utf8.RuneCountInString(v))
		case Bytes:
			return int64(len(v))
		case *List:
			return int64(len(v.L))
		case *view:
			return int64(len(v.L))
		case Tuple:
			return int64(len(v))
		case *Dict:
			return int64(v.n)
		case *Set:
			return int64(v.n)
		case Range:
			return v.len()
		case *Obj:
			if f := v.Cls.find("__len__"); f != nil {
				return in.Call(in.bind(v, f), nil, nil)
			}
		}
		in.Raise("TypeError", "object of type '%s' has no len()", typeName(first))
	case "range":
		c.Need(name, 1, 3)
		for _, a := range c.A {
			if _, ok := toInt(a); !ok {
				in.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(a))
			}
		}
		r := Range{0, c.Int(0, 0), c.Int(2, 1)}
		if len(c.A) > 1 {
			r.from, r.to = c.Int(0, 0), c.Int(1, 0)
		}
		if r.step == 0 {
			in.Raise("ValueError", "range() arg 3 must not be zero")
		}
		return r
	case "str":
		if len(c.A) == 0 {
			return ""
		}
		if b, ok := first.(Bytes); ok && (len(c.A) > 1 || c.K["encoding"] != nil) {
			return string(b)
		}
		return in.Str(first)
	case "ascii":
		return ascii(in.Repr(first))
	case "repr":
		return in.Repr(first)
	case "int":
		return in.toInteger(c, first)
	case "float":
		if s, ok := first.(string); ok {
			t := strings.ReplaceAll(strings.TrimSpace(s), "_", "")
			f, err := strconv.ParseFloat(t, 64)
			if err != nil && !math.IsInf(f, 0) || strings.ContainsAny(t, "xXpP") {
				in.Raise("ValueError", "could not convert string to float: %s", in.Repr(s))
			}
			return f
		}
		if len(c.A) == 0 {
			return 0.0
		}
		f, ok := toFloat(first)
		if !ok {
			in.Raise("TypeError", "float() argument must be a string or a real number, not '%s'", typeName(first))
		}
		return f
	case "bool":
		return in.true(first)
	case "list":
		if len(c.A) == 0 {
			return &List{}
		}
		return &List{slices.Clone(in.all(first))}
	case "tuple":
		if len(c.A) == 0 {
			return Tuple{}
		}
		return Tuple(slices.Clone(in.all(first)))
	case "set", "frozenset":
		s := &Set{}
		if len(c.A) > 0 {
			for _, x := range in.all(first) {
				in.put(&s.Dict, x, nil)
			}
		}
		return s
	case "dict":
		d := &Dict{}
		if m, ok := first.(*Dict); ok {
			m.each(func(k, v any) { in.put(d, k, v) })
		} else if len(c.A) > 0 {
			for _, x := range in.all(first) {
				kv := in.all(x)
				if len(kv) != 2 {
					in.Raise("ValueError", "dictionary update sequence element #0 has length %d; 2 is required", len(kv))
				}
				in.put(d, kv[0], kv[1])
			}
		}
		for _, k := range sortedKeys(c.K) {
			in.put(d, k, c.K[k])
		}
		return d
	case "bytes", "bytearray":
		switch v := first.(type) {
		case nil:
			return Bytes("")
		case string:
			if len(c.A) < 2 && c.K["encoding"] == nil {
				in.Raise("TypeError", "string argument without an encoding")
			}
			return Bytes(v)
		case Bytes:
			return v
		case int64:
			if v > maxText {
				in.Raise("MemoryError", "")
			}
			in.charge(int(max(v, 0)))
			return Bytes(strings.Repeat("\x00", int(max(v, 0))))
		}
		var b []byte
		for _, x := range in.all(first) {
			n, ok := toInt(x)
			if !ok {
				in.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(x))
			}
			if n < 0 || n > 255 {
				in.Raise("ValueError", "bytes must be in range(0, 256)")
			}
			b = append(b, byte(n))
		}
		return Bytes(b)
	case "type":
		c.Need(name, 1, 3)
		if o, ok := first.(*Obj); ok {
			return o.Cls
		}
		t := typeName(first)
		if types[t] {
			v, _ := in.builtin(t)
			return v
		}
		return &Class{Name: t, attrs: map[string]any{}}
	case "isinstance", "issubclass":
		c.Need(name, 2, 2)
		return in.isinstance(first, c.A[1])
	case "abs":
		c.Need(name, 1, 1)
		if n, ok := toBig(first); ok {
			return norm(new(big.Int).Abs(n))
		}
		if f, ok := first.(float64); ok {
			return math.Abs(f)
		}
		in.Raise("TypeError", "bad operand type for abs(): '%s'", typeName(first))
	case "all", "any":
		next := in.iter(first)
		for v, ok := next(); ok; v, ok = next() {
			if truth(v) != (name == "all") {
				return name == "any"
			}
		}
		return name == "all"
	case "bin", "hex", "oct":
		n, ok := toBig(first)
		if !ok {
			in.Raise("TypeError", "'%s' object cannot be interpreted as an integer", typeName(first))
		}
		return in.integer(n, spec{kind: map[string]byte{"bin": 'b', "hex": 'x', "oct": 'o'}[name], alt: true, prec: -1})
	case "chr":
		n := c.Int(0, -1)
		if n < 0 || n > unicode.MaxRune {
			in.Raise("ValueError", "chr() arg not in range(0x110000)")
		}
		return string(rune(n))
	case "ord":
		s := ""
		if b, ok := first.(Bytes); ok && len(b) == 1 {
			return int64(b[0])
		}
		if s, _ = first.(string); utf8.RuneCountInString(s) != 1 {
			in.Raise("TypeError", "ord() expected a character, but string of length %d found", utf8.RuneCountInString(s))
		}
		r, _ := utf8.DecodeRuneInString(s)
		return int64(r)
	case "sum":
		var t any = int64(0)
		if len(c.A) > 1 {
			t = c.A[1]
		}
		next := in.iter(first)
		for v, ok := next(); ok; v, ok = next() {
			in.step(1)
			t = in.binary("+", t, v)
		}
		return t
	case "max", "min":
		l := c.A
		if len(c.A) == 1 {
			l = in.all(first)
		}
		if len(l) == 0 {
			if v, ok := c.K["default"]; ok {
				return v
			}
			in.Raise("ValueError", "%s() iterable argument is empty", name)
		}
		by := func(v any) any {
			if f := c.K["key"]; f != nil {
				return in.Call(f, []any{v}, nil)
			}
			return v
		}
		best, k := l[0], by(l[0])
		for _, v := range l[1:] {
			if x := by(v); name == "max" && in.less(k, x, ">") || name == "min" && in.less(x, k, "<") {
				best, k = v, x
			}
		}
		return best
	case "sorted":
		return &List{in.sort(slices.Clone(in.all(first)), c)}
	case "reversed":
		l := slices.Clone(in.all(first))
		slices.Reverse(l)
		return &Iter{name: "list_reverseiterator", l: l}
	case "enumerate":
		n := int64(0)
		if v, ok := c.Arg(1, "start"); ok {
			n, _ = toInt(v)
		}
		next := in.iter(first)
		return &Iter{name: "enumerate", next: func() (any, bool) {
			v, ok := next()
			n++
			return Tuple{n - 1, v}, ok
		}}
	case "zip":
		var ns []func() (any, bool)
		for _, a := range c.A {
			ns = append(ns, in.iter(a))
		}
		return &Iter{name: "zip", next: func() (any, bool) {
			t := make(Tuple, len(ns))
			for i, n := range ns {
				v, ok := n()
				if !ok {
					return nil, false
				}
				t[i] = v
			}
			return t, len(ns) > 0
		}}
	case "map":
		c.Need(name, 2, 20)
		var ns []func() (any, bool)
		for _, a := range c.A[1:] {
			ns = append(ns, in.iter(a))
		}
		return &Iter{name: "map", next: func() (any, bool) {
			t := make([]any, len(ns))
			for i, n := range ns {
				v, ok := n()
				if !ok {
					return nil, false
				}
				t[i] = v
			}
			return in.Call(first, t, nil), true
		}}
	case "filter":
		c.Need(name, 2, 2)
		next := in.iter(c.A[1])
		return &Iter{name: "filter", next: func() (any, bool) {
			for {
				in.step(1)
				v, ok := next()
				if !ok {
					return nil, false
				}
				if first == nil && truth(v) || first != nil && truth(in.Call(first, []any{v}, nil)) {
					return v, true
				}
			}
		}}
	case "iter":
		if i, ok := first.(*Iter); ok {
			return i
		}
		return &Iter{name: typeName(first) + "_iterator", next: in.iter(first)}
	case "next":
		v, ok := any(nil), false
		switch i := first.(type) {
		case *Iter:
			v, ok = i.take()
		case *File:
			l := i.line(in)
			v, ok = i.kind(l), l != ""
		case *Obj:
			if i.Cls.find("__next__") == nil {
				in.Raise("TypeError", "'%s' object is not an iterator", typeName(first))
			}
			v, ok = in.next(i)
		default:
			in.Raise("TypeError", "'%s' object is not an iterator", typeName(first))
		}
		if !ok {
			if len(c.A) > 1 {
				return c.A[1]
			}
			in.Raise("StopIteration", "")
		}
		return v
	case "round":
		n, digits := first, c.Int(1, 0)
		f, ok := n.(float64)
		if !ok {
			if _, ok := toBig(n); !ok {
				in.Raise("TypeError", "type %s doesn't define __round__ method", typeName(n))
			}
			return n
		}
		if len(c.A) < 2 {
			if math.IsInf(f, 0) || math.IsNaN(f) {
				in.Raise("OverflowError", "cannot convert float infinity to integer")
			}
			b, _ := big.NewFloat(math.RoundToEven(f)).Int(nil)
			return norm(b)
		}
		if digits < 0 {
			p := math.Pow10(int(min(-digits, 300)))
			return math.RoundToEven(f/p) * p
		}
		r, _ := strconv.ParseFloat(strconv.FormatFloat(f, 'f', int(max(0, min(digits, 300))), 64), 64)
		return r
	case "divmod":
		c.Need(name, 2, 2)
		return Tuple{in.binary("//", first, c.A[1]), in.binary("%", first, c.A[1])}
	case "pow":
		c.Need(name, 2, 3)
		if len(c.A) == 3 {
			a, ok1 := toBig(first)
			b, ok2 := toBig(c.A[1])
			m, ok3 := toBig(c.A[2])
			if !ok1 || !ok2 || !ok3 || m.Sign() == 0 || b.Sign() < 0 || max(b.BitLen(), m.BitLen(), a.BitLen()) > 8192 {
				in.Raise("ValueError", "pow() 3rd argument cannot be 0")
			}
			in.step(m.BitLen() * b.BitLen() / 16)
			return norm(new(big.Int).Exp(a, b, m))
		}
		return in.binary("**", first, c.A[1])
	case "input":
		if len(c.A) > 0 {
			in.print(in.Str(first))
		}
		_ = in.flushOut()
		s, err := in.In()
		if err != nil {
			in.Raise("EOFError", "EOF when reading a line")
		}
		return strings.TrimSuffix(s, "\n")
	case "open":
		return in.open(c)
	case "getattr":
		c.Need(name, 2, 3)
		v, ok := in.attr(first, c.Text(1))
		if !ok {
			if len(c.A) > 2 {
				return c.A[2]
			}
			return in.getattr(first, c.Text(1))
		}
		return v
	case "hasattr":
		c.Need(name, 2, 2)
		_, ok := in.attr(first, c.Text(1))
		return ok
	case "setattr":
		c.Need(name, 3, 3)
		if o, ok := first.(*Obj); ok {
			in.charge(48)
			o.Attrs[c.Text(1)] = c.A[2]
		}
		return nil
	case "callable":
		switch first.(type) {
		case *Func, *Native, *Class:
			return true
		}
		return false
	case "id", "hash":
		if n, ok := toInt(first); ok && name == "hash" {
			return n
		}
		h := uint64(14695981039346656037)
		for _, b := range []byte(in.key(first)) {
			h = (h ^ uint64(b)) * 1099511628211
		}
		if name == "id" {
			return int64(0x7f0000000000 | h&0xffffffff0)
		}
		return int64(h)
	case "exit", "quit":
		e := in.newErr(in.excs["SystemExit"])
		if len(c.A) > 0 {
			e.Attrs["args"] = Tuple{first}
		}
		in.throw(e)
	case "__import__":
		return in.module(c.Text(0))
	case "compile":
		return first
	case "exec", "eval":
		return in.evaluate(name, c)
	case "format":
		c.Need(name, 1, 2)
		s := ""
		if len(c.A) > 1 {
			s = c.Text(1)
		}
		return in.format(first, s)
	case "staticmethod", "classmethod", "property":
		if f, ok := first.(*Func); ok {
			g := *f
			g.wrapKind = name
			return &g
		}
		return first
	case "dir":
		return in.dir(c)
	case "vars":
		if first != nil {
			v, _ := in.attr(first, "__dict__")
			return v
		}
	case "help":
		in.print("Type help() for interactive help, or help(object) for help about object.\n")
		return nil
	}
	in.Stop()
	return nil
}

func (in *Interp) true(v any) bool {
	if o, ok := v.(*Obj); ok {
		if f := o.Cls.find("__bool__"); f != nil {
			return truth(in.Call(in.bind(o, f), nil, nil))
		}
	}
	return truth(v)
}

func (in *Interp) print(s string) {
	if err := in.put1(s); err != nil {
		in.Exit(120)
	}
}

func sortedKeys(m map[string]any) []string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

func (in *Interp) dir(c *Call) any {
	var l []string
	if len(c.A) == 0 {
		l = append(l, "__annotations__", "__builtins__", "__doc__", "__loader__", "__name__", "__package__", "__spec__")
		for k := range in.global.vars {
			if !slices.Contains(l, k) {
				l = append(l, k)
			}
		}
	} else if o, ok := c.A[0].(*Obj); ok {
		for k := range o.Attrs {
			l = append(l, k)
		}
		for _, k := range o.Cls.order() {
			for n := range k.attrs {
				l = append(l, n)
			}
		}
	} else {
		in.Stop()
	}
	slices.Sort(l)
	r := &List{}
	for _, s := range slices.Compact(l) {
		r.L = append(r.L, s)
	}
	return r
}

func (in *Interp) evaluate(name string, c *Call) any {
	src := strings.TrimLeft(c.Text(0), " \t")
	if name == "exec" {
		src = c.Text(0)
	}
	if in.Exec != nil {
		in.Exec(in, src)
	}
	in.deeper()
	defer in.up()
	in.charge(4 * len(src))
	b, err := func() (b *node, err *syntaxError) {
		defer func() {
			if e, ok := recover().(*syntaxError); ok {
				err = e
			}
		}()
		b, _ = parse(src)
		return b, nil
	}()
	if err != nil {
		e := in.newErr(in.excs[err.kind], fmt.Sprintf("%s (<string>, line %d)", err.msg, err.line))
		e.Attrs["__at__"], e.Attrs["msg"] = syntaxText(err, "<string>", src), err.msg
		in.throw(e)
	}
	e := in.global
	in.frames = append(in.frames, &frame{name: "<module>", src: &source{file: "<string>"}})
	if name == "eval" {
		if len(b.a) != 1 || b.a[0].k != "expr" {
			in.Raise("SyntaxError", "invalid syntax (<string>, line 1)")
		}
		v := in.eval(b.a[0].a[0], e)
		in.frames = in.frames[:len(in.frames)-1]
		return v
	}
	func() {
		n := len(in.frames)
		defer func() {
			if r := recover(); r != nil {
				if x, ok := r.(*raised); ok {
					in.frames = in.frames[:n]
					in.trace(x.e)
				}
				in.frames = in.frames[:n-1]
				panic(r)
			}
		}()
		in.exec(b, e, false)
	}()
	in.frames = in.frames[:len(in.frames)-1]
	return nil
}

func (in *Interp) isinstance(v, t any) bool {
	switch t := t.(type) {
	case Tuple:
		for _, x := range t {
			if in.isinstance(v, x) {
				return true
			}
		}
		return false
	case *Class:
		if c, ok := v.(*Class); ok {
			return slices.Contains(c.order(), t)
		}
		o, ok := v.(*Obj)
		return t.Name == "object" || ok && slices.Contains(o.Cls.order(), t)
	case *Native:
		n := typeName(v)
		return n == t.Name || n == "bool" && t.Name == "int"
	}
	in.Raise("TypeError", "isinstance() arg 2 must be a type, a tuple of types, or a union")
	return false
}

func (in *Interp) toInteger(c *Call, v any) any {
	switch v := v.(type) {
	case string, Bytes:
		s, ok := v.(string)
		if !ok {
			s = string(v.(Bytes))
		}
		base := 10
		if b, ok := c.Arg(1, "base"); ok {
			n, _ := toInt(b)
			if base = int(n); n != 0 && (n < 2 || n > 36) {
				in.Raise("ValueError", "int() base must be >= 2 and <= 36, or 0")
			}
		}
		t := strings.ReplaceAll(strings.TrimSpace(s), "_", "")
		neg := strings.HasPrefix(t, "-")
		t = strings.TrimPrefix(strings.TrimPrefix(t, "-"), "+")
		if len(t) > 1 && t[0] == '0' && (base == 16 && t[1]|0x20 == 'x' || base == 8 && t[1]|0x20 == 'o' || base == 2 && t[1]|0x20 == 'b') {
			t = t[2:]
		}
		if len(t) > 4300 && base == 10 {
			in.Raise("ValueError", "Exceeds the limit (4300 digits) for integer string conversion: value has %d digits; use sys.set_int_max_str_digits() to increase the limit", len(t))
		}
		in.charge(len(t))
		n, ok := new(big.Int).SetString(t, base)
		if !ok || strings.ContainsAny(t, "+-") {
			in.Raise("ValueError", "invalid literal for int() with base %d: %s", base, in.Repr(v))
		}
		if neg {
			n.Neg(n)
		}
		return norm(n)
	case float64:
		if math.IsNaN(v) {
			in.Raise("ValueError", "cannot convert float NaN to integer")
		}
		if math.IsInf(v, 0) {
			in.Raise("OverflowError", "cannot convert float infinity to integer")
		}
		b, _ := big.NewFloat(math.Trunc(v)).Int(nil)
		return norm(b)
	case nil:
		if len(c.A) == 0 {
			return int64(0)
		}
	case *Obj:
		if f := v.Cls.find("__int__"); f != nil {
			return in.Call(in.bind(v, f), nil, nil)
		}
	}
	n, ok := toBig(v)
	if !ok {
		in.Raise("TypeError", "int() argument must be a string, a bytes-like object or a real number, not '%s'", typeName(v))
	}
	return norm(n)
}

func (in *Interp) sort(l []any, c *Call) []any {
	keys := l
	if f := c.K["key"]; f != nil {
		keys = make([]any, len(l))
		for i, x := range l {
			keys[i] = in.Call(f, []any{x}, nil)
		}
	}
	at := make([]int, len(l))
	for i := range at {
		at[i] = i
	}
	down := truth(c.K["reverse"])
	slices.SortStableFunc(at, func(i, j int) int {
		a, b := keys[i], keys[j]
		if down {
			a, b = b, a
		}
		if in.less(a, b, "<") {
			return -1
		}
		if in.less(b, a, "<") {
			return 1
		}
		return 0
	})
	r := make([]any, len(l))
	for i, k := range at {
		r[i] = l[k]
	}
	return r
}

// method finds a method of a built-in value.
func (in *Interp) method(o any, name string) (any, bool) {
	known := ""
	var f func(c *Call) any
	switch o := o.(type) {
	case string:
		known = " upper lower strip lstrip rstrip split rsplit splitlines join replace find rfind index rindex count startswith endswith encode format isdigit isalpha isalnum isspace isupper islower isnumeric isdecimal isidentifier title capitalize swapcase center ljust rjust zfill partition rpartition removeprefix removesuffix casefold expandtabs translate "
		f = func(c *Call) any { return in.strMethod(o, name, c, func(s string) any { return s }) }
	case Bytes:
		known = " upper lower strip lstrip rstrip split rsplit splitlines join replace find rfind index count startswith endswith decode hex title capitalize center ljust rjust zfill partition isdigit isalpha isalnum isspace "
		f = func(c *Call) any { return in.strMethod(string(o), name, c, func(s string) any { return Bytes(s) }) }
	case *List:
		known = " append extend insert remove pop clear index count sort reverse copy "
		f = func(c *Call) any { return in.listMethod(o, name, c) }
	case Tuple:
		known = " index count "
		f = func(c *Call) any { return in.listMethod(&List{o}, name, c) }
	case *Dict:
		known = " get keys values items pop popitem update setdefault clear copy most_common "
		f = func(c *Call) any { return in.dictMethod(o, name, c) }
	case *Set:
		known = " add remove discard pop clear copy union intersection difference symmetric_difference update issubset issuperset isdisjoint "
		f = func(c *Call) any { return in.setMethod(o, name, c) }
	case *File:
		switch name {
		case "name", "mode":
			return map[string]string{"name": o.name, "mode": o.mode}[name], true
		case "closed":
			return o.closed, true
		case "status":
			return o.Code, true
		case "encoding":
			return "utf-8", true
		case "buffer":
			b := *o
			b.binary = true
			return &b, true
		}
		known = " read readline readlines write writelines close flush seek tell fileno isatty readable writable truncate communicate getcode "
		f = func(c *Call) any { return in.fileMethod(o, name, c) }
	case *Iter:
		known = " throw close "
		f = func(c *Call) any { return in.iterMethod(o, name, c) }
	case int64, *big.Int, bool:
		switch name {
		case "real", "numerator":
			return o, true
		case "bit_length", "to_bytes", "is_integer":
			f = func(c *Call) any {
				n, _ := toBig(o)
				if name == "bit_length" {
					return int64(n.BitLen())
				}
				if name == "is_integer" {
					return true
				}
				size, _ := toInt(append(slices.Clone(c.A), int64(1))[0])
				b := n.Bytes()
				if n.Sign() < 0 || int64(len(b)) > size || size > maxText {
					in.Raise("OverflowError", "int too big to convert")
				}
				in.charge(int(size))
				b = append(make([]byte, int(size)-len(b)), b...)
				if v, _ := c.Arg(1, "byteorder"); v == "little" {
					slices.Reverse(b)
				}
				return Bytes(b)
			}
			return &Native{name, f}, true
		}
	case float64:
		if name == "is_integer" {
			return &Native{name, func(*Call) any { return o == math.Trunc(o) }}, true
		}
	case *Native:
		switch {
		case o.Name == "bytes" && name == "fromhex":
			return &Native{name, func(c *Call) any {
				b, err := hex.DecodeString(strings.Join(strings.Fields(c.Text(0)), ""))
				if err != nil {
					in.Raise("ValueError", "non-hexadecimal number found in fromhex() arg at position %d", 0)
				}
				return Bytes(b)
			}}, true
		case o.Name == "dict" && name == "fromkeys":
			return &Native{name, func(c *Call) any {
				d := &Dict{}
				for _, k := range in.all(c.A[0]) {
					in.put(d, k, append(slices.Clone(c.A), nil)[1])
				}
				return d
			}}, true
		case o.Name == "int" && name == "from_bytes":
			return &Native{name, func(c *Call) any {
				b := []byte(c.Text(0))
				if v, _ := c.Arg(1, "byteorder"); v == "little" {
					slices.Reverse(b)
				}
				return norm(new(big.Int).SetBytes(b))
			}}, true
		case name == "__name__":
			return o.Name, true
		case o.Name == "str" || o.Name == "list" || o.Name == "dict" || o.Name == "bytes": // str.upper as a function
			return &Native{name, func(c *Call) any {
				if len(c.A) == 0 {
					in.Raise("TypeError", "unbound method %s.%s() needs an argument", o.Name, name)
				}
				return in.Call(in.getattr(c.A[0], name), c.A[1:], c.K)
			}}, true
		}
	}
	if name == "__class__" {
		return in.call("type", &Call{in, []any{o}, nil}), true
	}
	if name == "__len__" || name == "__str__" || name == "__repr__" {
		return &Native{name, func(*Call) any { return in.call(strings.Trim(name, "_"), &Call{in, []any{o}, nil}) }}, true
	}
	if known == "" || !strings.Contains(known, " "+name+" ") {
		return nil, false
	}
	return &Native{typeName(o) + "." + name, f}, true
}

func (in *Interp) strMethod(s, name string, c *Call, mk func(string) any) any {
	in.charge(len(s) / 8)
	arg := func(i int) string {
		if i >= len(c.A) {
			in.Raise("TypeError", "%s expected at least %d argument%s, got %d", name, i+1, map[bool]string{true: "s"}[i > 0], len(c.A))
		}
		_, wantBytes := mk("").(Bytes)
		switch v := c.A[i].(type) {
		case string:
			if !wantBytes {
				return v
			}
			in.Raise("TypeError", "a bytes-like object is required, not 'str'")
		case Bytes:
			if wantBytes {
				return string(v)
			}
		}
		switch name {
		case "startswith", "endswith":
			in.Raise("TypeError", "%s first arg must be str or a tuple of str, not %s", name, typeName(c.A[i]))
		case "find", "count", "index", "rfind":
			in.Raise("TypeError", "must be str, not %s", typeName(c.A[i]))
		}
		in.Raise("TypeError", "%s() argument %d must be str, not %s", name, i+1, typeName(c.A[i]))
		return ""
	}
	list := func(l []string) any {
		in.charge(24*len(l) + len(s))
		r := &List{make([]any, len(l))}
		for i, x := range l {
			r.L[i] = mk(x)
		}
		return r
	}
	every := func(f func(r rune) bool) any {
		for _, r := range s {
			if !f(r) {
				return false
			}
		}
		return s != ""
	}
	part := func() string { // of the text, for a start and an end
		if len(c.A) < 2 {
			return s
		}
		from, to, _ := in.slice(&Slice{c.A[1], append(slices.Clone(c.A), nil)[2], nil}, len(s))
		return s[from:max(from, to)]
	}
	place := func(i int) any { // a byte offset as one of characters
		if i < 0 {
			return int64(-1)
		}
		if len(c.A) > 1 {
			n, _, _ := in.slice(&Slice{c.A[1], nil, nil}, len(s))
			i += n
		}
		return int64(utf8.RuneCountInString(s[:i]))
	}
	switch name {
	case "upper":
		return mk(in.big(strings.ToUpper(s)))
	case "lower", "casefold":
		return mk(in.big(strings.ToLower(s)))
	case "title", "capitalize", "swapcase":
		var b strings.Builder
		start := true
		for _, r := range s {
			switch {
			case name == "swapcase" && unicode.IsUpper(r):
				r = unicode.ToLower(r)
			case name == "swapcase", start:
				r = unicode.ToUpper(r)
			default:
				r = unicode.ToLower(r)
			}
			b.WriteRune(r)
			if start = name == "title" && !unicode.IsLetter(r); name == "capitalize" {
				start = false
			}
		}
		return mk(in.big(b.String()))
	case "strip", "lstrip", "rstrip":
		set := " \t\n\r\f\v"
		if len(c.A) > 0 && c.A[0] != nil {
			set = arg(0)
		}
		if name != "rstrip" {
			s = strings.TrimLeft(s, set)
		}
		if name != "lstrip" {
			s = strings.TrimRight(s, set)
		}
		return mk(s)
	case "split", "rsplit":
		most := int64(-1)
		if v, ok := c.Arg(1, "maxsplit"); ok {
			most, _ = toInt(v)
		}
		sep, _ := c.Arg(0, "sep")
		if sep == nil {
			l := strings.Fields(s)
			if most >= 0 && int64(len(l)) > most+1 {
				if name == "rsplit" {
					in.Stop()
				}
				t := strings.TrimLeft(s, " \t\n\r\f\v")
				for _, w := range l[:most] {
					t = strings.TrimLeft(t[len(w):], " \t\n\r\f\v")
				}
				l = append(l[:most:most], t)
			}
			return list(l)
		}
		c.A = append(c.A[:0:0], sep)
		x := arg(0)
		if x == "" {
			in.Raise("ValueError", "empty separator")
		}
		if most < 0 {
			return list(strings.Split(s, x))
		}
		if name == "split" {
			return list(strings.SplitN(s, x, int(min(most, 1<<30))+1))
		}
		var l []string
		for ; most > 0; most-- {
			i := strings.LastIndex(s, x)
			if i < 0 {
				break
			}
			l = append(l, s[i+len(x):])
			s = s[:i]
		}
		l = append(l, s)
		slices.Reverse(l)
		return list(l)
	case "splitlines":
		keep := len(c.A) > 0 && truth(c.A[0]) || truth(c.K["keepends"])
		var l []string
		for s != "" {
			i := strings.IndexAny(s, "\r\n")
			if i < 0 {
				l = append(l, s)
				break
			}
			n := 1
			if strings.HasPrefix(s[i:], "\r\n") {
				n = 2
			}
			l = append(l, s[:i+map[bool]int{true: n}[keep]])
			s = s[i+n:]
		}
		return list(l)
	case "join":
		c.Need(name, 1, 1)
		l := in.all(c.A[0])
		parts := make([]string, len(l))
		total := 0
		for i, x := range l {
			if mk("") == any("") {
				t, ok := x.(string)
				if !ok {
					in.Raise("TypeError", "sequence item %d: expected str instance, %s found", i, typeName(x))
				}
				parts[i] = t
			} else {
				t, ok := x.(Bytes)
				if !ok {
					in.Raise("TypeError", "sequence item %d: expected a bytes-like object, %s found", i, typeName(x))
				}
				parts[i] = string(t)
			}
			if total += len(parts[i]) + len(s); total > maxText {
				in.Raise("MemoryError", "")
			}
		}
		return mk(in.big(strings.Join(parts, s)))
	case "replace":
		a, b := arg(0), arg(1)
		n := -1
		if len(c.A) > 2 {
			n = int(max(-1, min(c.Int(2, -1), 1<<30)))
		}
		if grow := int64(strings.Count(s, a)) * int64(len(b)); grow > maxText {
			in.Raise("MemoryError", "")
		}
		return mk(in.big(strings.Replace(s, a, b, n)))
	case "find":
		return place(strings.Index(part(), arg(0)))
	case "rfind":
		return place(strings.LastIndex(part(), arg(0)))
	case "index", "rindex":
		i := strings.Index(part(), arg(0))
		if name == "rindex" {
			i = strings.LastIndex(part(), arg(0))
		}
		if i < 0 {
			in.Raise("ValueError", "substring not found")
		}
		return place(i)
	case "count":
		return int64(strings.Count(part(), arg(0)))
	case "startswith", "endswith":
		c.Need(name, 1, 3)
		l, ok := c.A[0].(Tuple)
		if !ok {
			l = Tuple{c.A[0]}
		}
		t := part()
		for _, x := range l {
			c.A = []any{x}
			if y := arg(0); name == "startswith" && strings.HasPrefix(t, y) || name == "endswith" && strings.HasSuffix(t, y) {
				return true
			}
		}
		return false
	case "encode":
		enc, _ := c.Arg(0, "encoding")
		if e, _ := enc.(string); strings.HasPrefix(e, "ascii") {
			for i, r := range s {
				if r > 0x7f {
					in.Raise("UnicodeEncodeError", "'ascii' codec can't encode character %s in position %d: ordinal not in range(128)", "'"+ascii(string(r))+"'", i)
				}
			}
		} else if e == "latin-1" || e == "latin1" || e == "iso-8859-1" {
			b := make([]byte, 0, len(s))
			for _, r := range s {
				b = append(b, byte(r))
			}
			return Bytes(b)
		} else if e == "hex" || strings.HasPrefix(e, "utf-16") {
			in.Stop()
		}
		return Bytes(s)
	case "decode":
		enc, _ := c.Arg(0, "encoding")
		how, _ := c.Arg(1, "errors")
		if e, _ := enc.(string); e == "latin-1" || e == "latin1" || e == "iso-8859-1" {
			r := make([]rune, len(s))
			for i := range r {
				r[i] = rune(s[i])
			}
			return in.big(string(r))
		}
		if how != nil {
			return strings.ToValidUTF8(s, map[bool]string{true: "\ufffd"}[how == "replace"])
		}
		for i, r := range s {
			if r == utf8.RuneError {
				if _, n := utf8.DecodeRuneInString(s[i:]); n == 1 {
					in.Raise("UnicodeDecodeError", "'utf-8' codec can't decode byte 0x%02x in position %d: invalid %s byte", s[i], i, map[bool]string{true: "start", false: "continuation"}[s[i] >= 0xf8 || s[i] < 0xc0])
				}
			}
		}
		return s
	case "hex":
		return in.big(hex.EncodeToString([]byte(s)))
	case "format":
		return in.fields(s, c, 0)
	case "isdigit", "isnumeric", "isdecimal":
		return every(unicode.IsDigit)
	case "isalpha":
		return every(unicode.IsLetter)
	case "isalnum":
		return every(func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
	case "isspace":
		return every(unicode.IsSpace)
	case "isidentifier":
		return s != "" && word(s) == s && !digit(s[0])
	case "isupper":
		return strings.ToUpper(s) == s && strings.ToLower(s) != s
	case "islower":
		return strings.ToLower(s) == s && strings.ToUpper(s) != s
	case "center", "ljust", "rjust", "zfill":
		n := c.Int(0, 0)
		if n > maxText {
			in.Raise("MemoryError", "")
		}
		f := spec{fill: " ", width: int(max(n, 0)), align: map[string]byte{"center": '^', "ljust": '<', "rjust": '>', "zfill": '='}[name]}
		if len(c.A) > 1 {
			f.fill = arg(1)
		}
		if name == "zfill" {
			f.fill = "0"
		} else if k := f.width - utf8.RuneCountInString(s); name == "center" && k > 0 && k%2 == 1 && f.width%2 == 1 { // Python puts the odd one to the left here
			s = f.fill + s
		}
		return mk(in.pad(s, f, '<'))
	case "partition", "rpartition":
		i := strings.Index(s, arg(0))
		if name == "rpartition" {
			i = strings.LastIndex(s, arg(0))
		}
		if i < 0 {
			if name == "partition" {
				return Tuple{mk(s), mk(""), mk("")}
			}
			return Tuple{mk(""), mk(""), mk(s)}
		}
		return Tuple{mk(s[:i]), mk(arg(0)), mk(s[i+len(arg(0)):])}
	case "removeprefix":
		return mk(strings.TrimPrefix(s, arg(0)))
	case "removesuffix":
		return mk(strings.TrimSuffix(s, arg(0)))
	}
	in.Stop()
	return nil
}

func (in *Interp) listMethod(l *List, name string, c *Call) any {
	in.step(1 + len(l.L)/64)
	find := func() int {
		c.Need(name, 1, 3)
		for i, x := range l.L {
			if in.equal(x, c.A[0]) {
				return i
			}
		}
		return -1
	}
	switch name {
	case "append":
		c.Need("list.append", 1, 1)
		in.charge(24)
		l.L = append(l.L, c.A[0])
	case "extend":
		c.Need("list.extend", 1, 1)
		more := in.all(c.A[0])
		in.charge(16 * len(more))
		l.L = append(l.L, more...)
	case "insert":
		c.Need(name, 2, 2)
		from, _, _ := in.slice(&Slice{c.A[0], nil, nil}, len(l.L))
		in.charge(16)
		l.L = slices.Insert(l.L, from, c.A[1])
	case "remove":
		i := find()
		if i < 0 {
			in.Raise("ValueError", "list.remove(x): x not in list")
		}
		l.L = slices.Delete(l.L, i, i+1)
	case "pop":
		i := c.Int(0, -1)
		if len(l.L) == 0 {
			in.Raise("IndexError", "pop from empty list")
		}
		if i < 0 {
			i += int64(len(l.L))
		}
		if i < 0 || i >= int64(len(l.L)) {
			in.Raise("IndexError", "pop index out of range")
		}
		v := l.L[i]
		l.L = slices.Delete(l.L, int(i), int(i)+1)
		return v
	case "clear":
		l.L = nil
	case "index":
		i := find()
		if i < 0 {
			in.Raise("ValueError", "%s is not in list", in.Repr(c.A[0]))
		}
		return int64(i)
	case "count":
		n := int64(0)
		c.Need(name, 1, 1)
		for _, x := range l.L {
			if in.equal(x, c.A[0]) {
				n++
			}
		}
		return n
	case "sort":
		l.L = in.sort(l.L, c)
	case "reverse":
		slices.Reverse(l.L)
	case "copy":
		in.charge(16 * len(l.L))
		return &List{slices.Clone(l.L)}
	}
	return nil
}

func (in *Interp) dictMethod(d *Dict, name string, c *Call) any {
	switch name {
	case "get":
		c.Need(name, 1, 2)
		if v, ok := in.get(d, c.A[0]); ok {
			return v
		}
		return append(slices.Clone(c.A), nil)[1]
	case "keys", "values", "items":
		in.charge(16 * d.n)
		l := []any{}
		d.each(func(k, v any) {
			switch name {
			case "values":
				k = v
			case "items":
				k = Tuple{k, v}
			}
			l = append(l, k)
		})
		return &view{"dict_" + name, List{l}}
	case "pop":
		c.Need(name, 1, 2)
		v, ok := in.remove(d, c.A[0])
		if !ok {
			if len(c.A) > 1 {
				return c.A[1]
			}
			in.throw(in.newErr(in.excs["KeyError"], c.A[0]))
		}
		return v
	case "popitem":
		l := d.keys()
		if len(l) == 0 {
			in.throw(in.newErr(in.excs["KeyError"], "popitem(): dictionary is empty"))
		}
		v, _ := in.remove(d, l[len(l)-1])
		return Tuple{l[len(l)-1], v}
	case "update":
		if len(c.A) > 0 {
			m, ok := c.A[0].(*Dict)
			if !ok {
				m = in.call("dict", &Call{in, c.A[:1], nil}).(*Dict)
			}
			m.each(func(k, v any) { in.put(d, k, v) })
		}
		for _, k := range sortedKeys(c.K) {
			in.put(d, k, c.K[k])
		}
	case "setdefault":
		c.Need(name, 1, 2)
		if v, ok := in.get(d, c.A[0]); ok {
			return v
		}
		v := append(slices.Clone(c.A), nil)[1]
		in.put(d, c.A[0], v)
		return v
	case "clear":
		*d = Dict{Miss: d.Miss, name: d.name}
	case "copy":
		r := &Dict{Miss: d.Miss, name: d.name}
		d.each(func(k, v any) { in.put(r, k, v) })
		return r
	case "most_common":
		var l []any
		d.each(func(k, v any) { l = append(l, Tuple{k, v}) })
		slices.SortStableFunc(l, func(a, b any) int {
			x, _ := toInt(a.(Tuple)[1])
			y, _ := toInt(b.(Tuple)[1])
			return int(y - x)
		})
		if n := c.Int(0, int64(len(l))); n >= 0 && n < int64(len(l)) {
			l = l[:n]
		}
		return &List{l}
	}
	return nil
}

// view is what dict.keys and its like give.
type view struct {
	name string
	List
}

func (in *Interp) setMethod(s *Set, name string, c *Call) any {
	other := func() *Set {
		if len(c.A) == 0 {
			return &Set{}
		}
		if o, ok := c.A[0].(*Set); ok {
			return o
		}
		return in.call("set", &Call{in, c.A[:1], nil}).(*Set)
	}
	switch name {
	case "add":
		c.Need("set.add", 1, 1)
		in.put(&s.Dict, c.A[0], nil)
	case "remove", "discard":
		c.Need(name, 1, 1)
		if _, ok := in.remove(&s.Dict, c.A[0]); !ok && name == "remove" {
			in.throw(in.newErr(in.excs["KeyError"], c.A[0]))
		}
	case "pop":
		l := s.members()
		if len(l) == 0 {
			in.throw(in.newErr(in.excs["KeyError"], "pop from an empty set"))
		}
		in.remove(&s.Dict, l[0])
		return l[0]
	case "clear":
		s.Dict = Dict{}
	case "copy":
		return in.binary("|", s, &Set{})
	case "union":
		return in.binary("|", s, other())
	case "intersection":
		return in.binary("&", s, other())
	case "difference":
		return in.binary("-", s, other())
	case "symmetric_difference":
		return in.binary("^", s, other())
	case "update":
		other().each(func(k, _ any) { in.put(&s.Dict, k, nil) })
	case "issubset":
		return in.binary("-", s, other()).(*Set).n == 0
	case "issuperset":
		return in.binary("-", other(), s).(*Set).n == 0
	case "isdisjoint":
		return in.binary("&", s, other()).(*Set).n == 0
	}
	return nil
}

// File is a file, a pipe's output or one of the standard streams.
type File struct {
	name, mode string
	data       string // still to be read
	out        func(s string) error
	in         func() (string, error)
	path       string
	held       strings.Builder
	end        bool // writes go to its end
	wrote      bool
	binary     bool
	closed     bool
	Status     any // what close gives, for os.popen
	Code       any // the status of a web page
}

// NewFile is something to read, such as what a command printed.
// Environ names a dictionary as the one of the environment.
func Environ(d any) any {
	d.(*Dict).name = "environ"
	return d
}

// Module gives a module, and Attr something in it.
func (in *Interp) Module(name string) any      { return in.module(name) }
func (in *Interp) Item(o, k any) any           { return in.index(o, k) }
func (in *Interp) Attr(o any, name string) any { return in.getattr(o, name) }

// iterMethod has what a generator is asked to do from outside. All that it makes is made at once here, so what is thrown
// into it finds nobody to catch it.
func (in *Interp) iterMethod(it *Iter, name string, c *Call) any {
	it.l, it.next = nil, nil
	if name == "close" {
		return nil
	}
	v, _ := c.Arg(0, "typ")
	if k, ok := v.(*Class); ok {
		v = in.Call(k, nil, nil)
	}
	x, ok := v.(*Obj)
	if !ok || !x.Cls.is("BaseException") {
		in.Raise("TypeError", "exceptions must be classes or instances deriving from BaseException, not %s", typeName(v))
	}
	in.throw(x)
	return nil
}

func NewFile(name, data string, binary bool) *File {
	return &File{name: name, mode: "r", data: data, binary: binary}
}

func (f *File) kind(s string) any {
	if f.binary {
		return Bytes(s)
	}
	return s
}

func (in *Interp) open(c *Call) any {
	c.Need("open", 1, 8)
	name := c.Text(0)
	mode := "r"
	if v, ok := c.Arg(1, "mode"); ok {
		mode, _ = v.(string)
	}
	if strings.Trim(mode, "rwaxbt+") != "" || mode == "" {
		in.Raise("ValueError", "invalid mode: '%s'", mode)
	}
	in.FlushFiles()
	f := &File{name: name, mode: mode, path: name, binary: strings.Contains(mode, "b")}
	if len(in.files) > 1000 {
		in.OSErr(errTooMany, name)
	}
	in.charge(200)
	if strings.ContainsAny(mode, "wax") {
		if strings.Contains(mode, "x") {
			if _, err := in.Read(name); err == nil {
				in.OSErr(errExists, name)
			}
		}
		f.end = strings.Contains(mode, "a")
		if err := in.Save(name, "", f.end); err != nil {
			in.OSErr(err, name)
		}
		f.end = true
		f.wrote = true
		in.files = append(in.files, f)
		return f
	}
	s, err := in.Read(name)
	if err != nil {
		in.OSErr(err, name)
	}
	in.charge(len(s))
	f.data = s
	if strings.Contains(mode, "+") {
		f.wrote = true
		in.files = append(in.files, f)
	}
	return f
}

func (f *File) write(in *Interp, s string) {
	if f.closed {
		in.Raise("ValueError", "I/O operation on closed file.")
	}
	if f.out != nil {
		if err := f.out(s); err != nil {
			in.Exit(120)
		}
		return
	}
	if !f.wrote {
		in.Raise("io.UnsupportedOperation", "not writable")
	}
	in.charge(len(s))
	if f.held.WriteString(s); f.held.Len() > 64<<10 {
		f.flush(in)
	}
}

func (f *File) flush(in *Interp) {
	if f.name == "<stdout>" {
		_ = in.flushOut()
	}
	if f.held.Len() == 0 {
		return
	}
	s := f.held.String()
	f.held.Reset()
	if err := in.Save(f.path, s, true); err != nil {
		in.OSErr(err, nil)
	}
}

func (f *File) close(in *Interp) {
	f.flush(in)
	f.closed = f.out == nil
}

func (f *File) line(in *Interp) string {
	if f.in != nil {
		s, err := f.in()
		if err != nil {
			return ""
		}
		return s
	}
	i := strings.IndexByte(f.data, '\n') + 1
	if i == 0 {
		i = len(f.data)
	}
	l := f.data[:i]
	f.data = f.data[i:]
	in.charge(len(l) + 16)
	return l
}

func (in *Interp) fileMethod(f *File, name string, c *Call) any {
	if f.closed && name != "close" {
		in.Raise("ValueError", "I/O operation on closed file.")
	}
	switch name {
	case "read":
		if f.in != nil {
			var b strings.Builder
			for l := f.line(in); l != ""; l = f.line(in) {
				if b.WriteString(l); b.Len() > maxText {
					break
				}
			}
			return f.kind(in.big(b.String()))
		}
		if strings.ContainsAny(f.mode, "wax") && !strings.Contains(f.mode, "+") {
			in.Raise("io.UnsupportedOperation", "not readable")
		}
		s := f.data
		if n := c.Int(0, -1); n >= 0 && n < int64(len(s)) {
			s = s[:n]
		}
		f.data = f.data[len(s):]
		in.charge(len(s))
		return f.kind(s)
	case "readline":
		return f.kind(f.line(in))
	case "readlines":
		l := &List{}
		for s := f.line(in); s != ""; s = f.line(in) {
			l.L = append(l.L, f.kind(s))
		}
		return l
	case "write":
		c.Need(name, 1, 1)
		s, ok := c.A[0].(string)
		if b, is := c.A[0].(Bytes); is && f.binary {
			s, ok = string(b), true
		} else if f.binary {
			in.Raise("TypeError", "a bytes-like object is required, not '%s'", typeName(c.A[0]))
		}
		if !ok {
			in.Raise("TypeError", "write() argument must be str, not %s", typeName(c.A[0]))
		}
		f.write(in, s)
		return int64(utf8.RuneCountInString(s))
	case "writelines":
		for _, x := range in.all(append(c.A, nil)[0]) {
			f.write(in, in.Str(x))
		}
	case "close":
		f.close(in)
		return f.Status
	case "flush":
		f.flush(in)
	case "fileno":
		return map[string]int64{"<stdin>": 0, "<stdout>": 1, "<stderr>": 2}[f.name]
	case "getcode":
		return f.Code
	case "isatty":
		n := map[string]int{"<stdin>": 0, "<stdout>": 1, "<stderr>": 2}
		i, ok := n[f.name]
		return ok && in.TTY != nil && in.TTY(i)
	case "readable":
		return !f.wrote && f.out == nil
	case "writable":
		return f.wrote || f.out != nil
	case "communicate":
		return Tuple{f.kind(f.data), nil}
	case "seek", "tell", "truncate":
		if name == "seek" && c.Int(0, 0) == 0 && f.path != "" {
			f.flush(in)
			if s, err := in.Read(f.path); err == nil {
				f.data = s
			}
			return int64(0)
		}
		in.Stop()
	}
	return nil
}
