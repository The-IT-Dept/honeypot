package lua

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// New makes a VM with the parts of the library that a script inside Redis has.
func New(steps, bytes int) *VM {
	vm := &VM{Ctx: context.Background(), Globals: &Table{}, Steps: steps, Bytes: bytes}
	g := vm.Globals
	lib := func(name string, m map[string]Native) *Table {
		t := &Table{}
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		for _, k := range ks {
			t.Set(k, m[k])
		}
		if name != "" {
			g.Set(name, t)
		}
		return t
	}
	base := lib("", map[string]Native{
		"tostring": func(_ *VM, a []any) []any { return []any{text(arg(a, 0))} },
		"tonumber": func(vm *VM, a []any) []any {
			vm.over(arg(a, 0))
			if b, ok := number(arg(a, 1)); ok && b != 10 {
				n, err := strconv.ParseInt(strings.ToLower(strings.TrimSpace(text(arg(a, 0)))), int(min(max(b, 2), 36)), 64)
				if err != nil {
					return []any{nil}
				}
				return []any{float64(n)}
			}
			if n, ok := number(arg(a, 0)); ok {
				return []any{n}
			}
			return []any{nil}
		},
		"type": func(_ *VM, a []any) []any { return []any{kind(arg(a, 0))} },
		"error": func(vm *VM, a []any) []any {
			v := arg(a, 0)
			if s, ok := v.(string); ok && arg(a, 1) != 0.0 {
				vm.spend(1+len(s)/256, len(s))
				vm.Fail("%s", s)
			}
			panic(&Error{v})
		},
		"assert": func(vm *VM, a []any) []any {
			if !truth(arg(a, 0)) {
				if len(a) > 1 {
					panic(&Error{a[1]})
				}
				panic(fail("assertion failed!"))
			}
			return a
		},
		"pcall": func(vm *VM, a []any) (out []any) {
			depth := vm.depth
			defer func() {
				if r := recover(); r != nil {
					e, ok := r.(*Error)
					if !ok || vm.Steps < 0 {
						panic(r)
					}
					vm.depth = depth
					out = []any{false, e.Value}
				}
			}()
			return append([]any{true}, vm.call(arg(a, 0), a[min(1, len(a)):])...)
		},
		"next": func(vm *VM, a []any) []any {
			t := vm.table(a, 0, "next")
			i := 0
			if k := arg(a, 1); k != nil {
				vm.over(k)
				n, ok := t.at[key(k)]
				if !ok {
					vm.Fail("invalid key to 'next'")
				}
				i = n + 1
			}
			for ; i < len(t.e); i++ {
				if t.e[i].v != nil {
					return []any{t.e[i].k, t.e[i].v}
				}
				vm.spend(1, 0)
			}
			return []any{nil}
		},
		"unpack": func(vm *VM, a []any) []any {
			t := vm.table(a, 0, "unpack")
			i, j := vm.opt(a, 1, 1), vm.opt(a, 2, t.n)
			if j-i >= 7000 {
				vm.Fail("too many results to unpack")
			}
			vm.spend(max(0, j-i)/4, 0)
			var out []any
			for ; i <= j; i++ {
				out = append(out, t.Get(float64(i)))
			}
			return out
		},
		"select": func(vm *VM, a []any) []any {
			if arg(a, 0) == "#" {
				return []any{float64(len(a) - 1)}
			}
			i := vm.int(a, 0, "select")
			if i < 1 {
				vm.Fail("bad argument #1 to 'select' (index out of range)")
			}
			return a[min(i, len(a)):]
		},
		"rawget": func(vm *VM, a []any) []any { vm.over(arg(a, 1)); return []any{vm.table(a, 0, "rawget").Get(arg(a, 1))} },
		"rawset": func(vm *VM, a []any) []any {
			vm.over(arg(a, 1))
			vm.spend(1, place)
			vm.table(a, 0, "rawset").Set(arg(a, 1), arg(a, 2))
			return a[:1]
		},
		"rawequal":       func(vm *VM, a []any) []any { vm.either(arg(a, 0), arg(a, 1)); return []any{same(arg(a, 0), arg(a, 1))} },
		"setmetatable":   func(_ *VM, a []any) []any { return a[:min(1, len(a))] },
		"getmetatable":   func(*VM, []any) []any { return []any{nil} },
		"collectgarbage": func(*VM, []any) []any { return []any{0.0} },
		"loadstring": func(vm *VM, a []any) []any {
			src := vm.string(a, 0, "loadstring")
			vm.spend(len(src)/8, 32*len(src))
			s, err := Compile(src)
			if err != nil {
				return []any{nil, err.Error()}
			}
			return []any{&closure{s.f, nil}}
		},
	})
	base.Each(func(k, v any) { g.Set(k, v) })
	next := g.Get("next")
	g.Set("pairs", Native(func(vm *VM, a []any) []any { return []any{next, vm.table(a, 0, "pairs"), nil} }))
	g.Set("ipairs", Native(func(vm *VM, a []any) []any {
		return []any{Native(func(_ *VM, a []any) []any {
			i := a[1].(float64) + 1
			if v := a[0].(*Table).Get(i); v != nil {
				return []any{i, v}
			}
			return []any{nil}
		}), vm.table(a, 0, "ipairs"), 0.0}
	}))
	g.Set("_G", g)
	g.Set("_VERSION", "Lua 5.1")
	f := func(name string, do func(float64) float64) Native {
		return func(vm *VM, a []any) []any { return []any{do(vm.num(a, 0, name))} }
	}
	pick := func(name string, better func(a, b float64) bool) Native {
		return func(vm *VM, a []any) []any {
			r := vm.num(a, 0, name)
			for i := range a {
				if n := vm.num(a, i, name); better(n, r) {
					r = n
				}
			}
			return []any{r}
		}
	}
	seed := uint64(0)
	m := lib("math", map[string]Native{"floor": f("floor", math.Floor), "ceil": f("ceil", math.Ceil), "abs": f("abs", math.Abs), "sqrt": f("sqrt", math.Sqrt), "exp": f("exp", math.Exp), "log": f("log", math.Log), "log10": f("log10", math.Log10),
		"sin": f("sin", math.Sin), "cos": f("cos", math.Cos), "tan": f("tan", math.Tan), "max": pick("max", func(a, b float64) bool { return a > b }), "min": pick("min", func(a, b float64) bool { return a < b }),
		"pow":        func(vm *VM, a []any) []any { return []any{math.Pow(vm.num(a, 0, "pow"), vm.num(a, 1, "pow"))} },
		"fmod":       func(vm *VM, a []any) []any { return []any{math.Mod(vm.num(a, 0, "fmod"), vm.num(a, 1, "fmod"))} },
		"modf":       func(vm *VM, a []any) []any { i, r := math.Modf(vm.num(a, 0, "modf")); return []any{i, r} },
		"randomseed": func(vm *VM, a []any) []any { seed = uint64(int64(vm.num(a, 0, "randomseed"))); return nil },
		"random": func(vm *VM, a []any) []any { // the same numbers in every run, as in Redis
			seed = seed*0x5DEECE66D + 0xB&(1<<48-1)
			r := float64(seed>>17) / (1 << 31)
			switch len(a) {
			case 0:
				return []any{r}
			case 1:
				return []any{math.Floor(r*vm.num(a, 0, "random")) + 1}
			}
			lo, hi := vm.num(a, 0, "random"), vm.num(a, 1, "random")
			return []any{math.Floor(r*(hi-lo+1)) + lo}
		}})
	m.Set("pi", math.Pi)
	m.Set("huge", math.Inf(1))
	lib("table", map[string]Native{
		"concat": func(vm *VM, a []any) []any {
			t := vm.table(a, 0, "concat")
			sep := ""
			if len(a) > 1 {
				sep = vm.string(a, 1, "concat")
			}
			var b strings.Builder
			i, j := vm.opt(a, 2, 1), vm.opt(a, 3, t.n)
			for k := i; k <= j; k++ {
				v := t.Get(float64(k))
				if n := kind(v); n != "string" && n != "number" {
					vm.Fail("invalid value (%s) at index %d in table for 'concat'", n, k)
				}
				if k > i {
					b.WriteString(sep)
				}
				s := text(v)
				vm.spend(1+len(s)/256, len(s)+len(sep))
				b.WriteString(s)
			}
			return []any{b.String()}
		},
		"insert": func(vm *VM, a []any) []any {
			t := vm.table(a, 0, "insert")
			vm.spend(1, place)
			if len(a) < 3 {
				t.Set(float64(t.n+1), arg(a, 1))
				return nil
			}
			at := vm.int(a, 1, "insert")
			vm.spend(max(0, t.n-at), 0)
			for i := t.n; i >= max(at, 1); i-- {
				t.Set(float64(i+1), t.Get(float64(i)))
			}
			t.Set(float64(at), a[2])
			return nil
		},
		"remove": func(vm *VM, a []any) []any {
			t := vm.table(a, 0, "remove")
			n := t.n
			at := vm.opt(a, 1, n)
			if n == 0 || at < 1 || at > n {
				return []any{nil}
			}
			vm.spend(n-at, 0)
			v := t.Get(float64(at))
			for i := at; i < n; i++ {
				t.Set(float64(i), t.Get(float64(i+1)))
			}
			t.Set(float64(n), nil)
			return []any{v}
		},
		"getn": func(vm *VM, a []any) []any { return []any{float64(vm.table(a, 0, "getn").n)} },
		"sort": func(vm *VM, a []any) []any { vm.sort(vm.table(a, 0, "sort"), arg(a, 1)); return nil },
	})
	each := func(name string, do func(string) string) Native {
		return func(vm *VM, a []any) []any {
			s := vm.string(a, 0, name)
			vm.spend(1+len(s)/256, len(s))
			return []any{do(s)}
		}
	}
	lib("string", map[string]Native{
		"len":   func(vm *VM, a []any) []any { return []any{float64(len(vm.string(a, 0, "len")))} },
		"upper": each("upper", upper), "lower": each("lower", lower),
		"reverse": each("reverse", func(s string) string { b := []byte(s); slices.Reverse(b); return string(b) }),
		"sub": func(vm *VM, a []any) []any {
			s := vm.string(a, 0, "sub")
			i, j := span(vm.opt(a, 1, 1), vm.opt(a, 2, -1), len(s))
			return []any{s[i:j]}
		},
		"rep": func(vm *VM, a []any) []any {
			s, n := vm.string(a, 0, "rep"), vm.int(a, 1, "rep")
			if n <= 0 || s == "" {
				return []any{""}
			}
			if n > vm.Bytes/len(s) {
				vm.spend(0, vm.Bytes+1)
			}
			vm.spend(1, n*len(s))
			return []any{strings.Repeat(s, n)}
		},
		"byte": func(vm *VM, a []any) []any {
			s := vm.string(a, 0, "byte")
			i := vm.opt(a, 1, 1)
			i, j := span(i, vm.opt(a, 2, i), len(s))
			var out []any
			for _, c := range []byte(s[i:min(j, i+7000)]) {
				out = append(out, float64(c))
			}
			return out
		},
		"char": func(vm *VM, a []any) []any {
			b := make([]byte, len(a))
			for i := range a {
				b[i] = byte(vm.int(a, i, "char"))
			}
			return []any{string(b)}
		},
		"format": func(vm *VM, a []any) []any { return []any{vm.format(a)} },
		"find":   func(vm *VM, a []any) []any { return vm.find(a, "find") },
		"match":  func(vm *VM, a []any) []any { return vm.find(a, "match") },
		"gmatch": gmatch,
		"gsub":   gsub,
	})
	bits := func(name string, do func(a, b uint32) uint32) Native {
		return func(vm *VM, a []any) []any {
			r := uint32(int64(vm.num(a, 0, name)))
			for i := 1; i < len(a); i++ {
				r = do(r, uint32(int64(vm.num(a, i, name))))
			}
			return []any{float64(int32(r))}
		}
	}
	lib("bit", map[string]Native{"band": bits("band", func(a, b uint32) uint32 { return a & b }), "bor": bits("bor", func(a, b uint32) uint32 { return a | b }), "bxor": bits("bxor", func(a, b uint32) uint32 { return a ^ b }),
		"lshift": bits("lshift", func(a, b uint32) uint32 { return a << (b & 31) }), "rshift": bits("rshift", func(a, b uint32) uint32 { return a >> (b & 31) }), "arshift": bits("arshift", func(a, b uint32) uint32 { return uint32(int32(a) >> (b & 31)) }),
		"tobit": bits("tobit", func(a, _ uint32) uint32 { return a }), "bnot": func(vm *VM, a []any) []any { return []any{float64(int32(^uint32(int64(vm.num(a, 0, "bnot")))))} },
		"tohex": func(vm *VM, a []any) []any { return []any{fmt.Sprintf("%08x", uint32(int64(vm.num(a, 0, "tohex"))))} }})
	lib("cjson", map[string]Native{
		"encode": func(vm *VM, a []any) []any {
			var b strings.Builder
			vm.encode(&b, arg(a, 0), 0)
			return []any{b.String()}
		},
		"decode": func(vm *VM, a []any) []any {
			s := vm.string(a, 0, "decode")
			vm.spend(1+len(s)/8, 8*len(s))
			var v any
			if err := json.Unmarshal([]byte(s), &v); err != nil {
				vm.Fail("Expected value but found invalid token at character 1")
			}
			return []any{vm.fromJSON(v)}
		}})
	return vm
}

// key makes a value safe to look up.
func key(k any) any {
	if _, ok := k.(Native); ok {
		return nil
	}
	return k
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] -= 32
		}
	}
	return string(b)
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

// span turns Lua's first and last, which may count from the end, into a slice's.
func span(i, j, n int) (int, int) {
	if i < 0 {
		i = max(n+i+1, 1)
	} else if i == 0 {
		i = 1
	}
	if j < 0 {
		j = n + j + 1
	}
	j = min(j, n)
	if i > j {
		return 0, 0
	}
	return i - 1, j
}

func (vm *VM) bad(i int, f, want string, a []any) {
	got := "no value"
	if i < len(a) {
		got = kind(a[i])
	}
	vm.Fail("bad argument #%d to '%s' (%s expected, got %s)", i+1, f, want, got)
}

func (vm *VM) table(a []any, i int, f string) *Table {
	t, ok := arg(a, i).(*Table)
	if !ok {
		vm.bad(i, f, "table", a)
	}
	return t
}

func (vm *VM) string(a []any, i int, f string) string {
	switch v := arg(a, i).(type) {
	case string:
		return v
	case float64:
		return text(v)
	}
	vm.bad(i, f, "string", a)
	return ""
}

func (vm *VM) num(a []any, i int, f string) float64 {
	n, ok := number(arg(a, i))
	if !ok {
		vm.bad(i, f, "number", a)
	}
	return n
}

func (vm *VM) int(a []any, i int, f string) int { return clamp(vm.num(a, i, f)) }

func clamp(n float64) int {
	if math.IsNaN(n) {
		return 0
	}
	return int(min(max(n, -1<<40), 1<<40))
}

func (vm *VM) opt(a []any, i, d int) int {
	if n, ok := number(arg(a, i)); ok {
		return clamp(n)
	}
	return d
}

func (vm *VM) format(a []any) string {
	f := vm.string(a, 0, "format")
	var b strings.Builder
	n := 0
	for i := 0; i < len(f); i++ {
		if plain := strings.IndexByte(f[i:], '%'); plain != 0 {
			if plain < 0 {
				plain = len(f) - i
			}
			vm.spend(1+plain/256, plain)
			b.WriteString(f[i : i+plain])
			i += plain - 1
			continue
		}
		j, digits := i+1, 0
		for ; j < len(f) && strings.IndexByte("-+ #0123456789.", f[j]) >= 0; j++ {
			if digits++; f[j] < '0' {
				digits = 0
			}
			if digits > 2 || j > i+8 {
				vm.Fail("invalid format (width or precision too long)")
			}
		}
		if j >= len(f) {
			vm.Fail("invalid option '%%' to 'format'")
		}
		spec, c := f[i:j], f[j]
		i = j
		if c == '%' {
			b.WriteByte('%')
			continue
		}
		n++
		before := b.Len()
		switch c {
		case 'd', 'i':
			fmt.Fprintf(&b, spec+"d", int64(vm.num(a, n, "format")))
		case 'u', 'x', 'X', 'o':
			if c == 'u' {
				c = 'd'
			}
			fmt.Fprintf(&b, spec+string(c), uint64(int64(vm.num(a, n, "format"))))
		case 'c':
			b.WriteByte(byte(vm.int(a, n, "format")))
		case 'e', 'E', 'f', 'g', 'G':
			if x := vm.num(a, n, "format"); c|0x20 == 'g' && spec == "%" {
				b.WriteString(Format(x, 6))
			} else {
				fmt.Fprintf(&b, spec+string(c), x)
			}
		case 's':
			if n >= len(a) {
				vm.bad(n, "format", "string", a)
			}
			vm.over(a[n])
			fmt.Fprintf(&b, spec+"s", text(a[n]))
		case 'q':
			vm.spend(1, len(vm.string(a, n, "format")))
			b.WriteString(`"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", "\\\n", "\r", `\r`, "\x00", `\000`).Replace(vm.string(a, n, "format")) + `"`)
		default:
			vm.Fail("invalid option '%%%c' to 'format'", c)
		}
		vm.spend(1+(b.Len()-before)/256, b.Len()-before)
	}
	return b.String()
}

func (vm *VM) encode(b *strings.Builder, v any, depth int) {
	vm.spend(1, 8)
	switch v := v.(type) {
	case string:
		vm.spend(0, len(v))
		b.WriteByte('"')
		for _, c := range []byte(v) {
			switch {
			case c == '"' || c == '\\' || c == '/':
				b.WriteString(`\` + string(rune(c)))
			case strings.IndexByte("\b\f\n\r\t", c) >= 0:
				b.WriteString(`\` + string("bfnrt"[strings.IndexByte("\b\f\n\r\t", c)]))
			case c < ' ' || c == 0x7f:
				vm.spend(0, 5)
				fmt.Fprintf(b, `\u%04x`, c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
	case *Table:
		if depth > 100 {
			vm.Fail("Cannot serialise, excessive depth (1001)")
		}
		if v.n > 0 {
			b.WriteByte('[')
			for i := 1; i <= v.n; i++ {
				if i > 1 {
					b.WriteByte(',')
				}
				vm.encode(b, v.Get(float64(i)), depth+1)
			}
			b.WriteByte(']')
			return
		}
		b.WriteByte('{')
		some := false
		v.Each(func(k, x any) {
			if some {
				b.WriteByte(',')
			}
			some = true
			vm.encode(b, text(k), depth+1)
			b.WriteByte(':')
			vm.encode(b, x, depth+1)
		})
		b.WriteByte('}')
	case nil:
		b.WriteString("null")
	case bool, float64:
		b.WriteString(text(v))
	default:
		vm.Fail("Cannot serialise function: type not supported")
	}
}

func (vm *VM) fromJSON(v any) any {
	vm.spend(1, place)
	switch v := v.(type) {
	case []any:
		t := &Table{}
		for i, x := range v {
			t.Set(float64(i+1), vm.fromJSON(x))
		}
		return t
	case map[string]any:
		t := &Table{}
		ks := make([]string, 0, len(v))
		for k := range v {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		for _, k := range ks {
			t.Set(k, vm.fromJSON(v[k]))
		}
		return t
	}
	return v
}
