package js

import (
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/jsonsize"
)

func (m *vm) newError(l []any) any { return m.failure("Error", m.str(arg(l, 0))) }

func (m *vm) failure(name, msg string) *object {
	return fields("message", msg, "name", name, "stack", m.text(name+": "+msg+"\n    at <anonymous>"))
}

// lookup gives a name its value.
func (m *vm) lookup(n string) any {
	v, ok := m.known(n)
	if !ok {
		panic(thrown{m.newError([]any{n + " is not defined"})})
	}
	return v
}

// known is what a name means: a variable, something the script put in the global object, or what the language has. There
// is one of each, so that what a script changes stays changed.
func (m *vm) known(n string) (any, bool) {
	if s := m.vars.find(n); s != nil {
		return s.m[n], true
	}
	if v, ok := m.singles[n]; ok {
		return v, true
	}
	if g, ok := m.singles["globalThis"].(*object); ok {
		if v, ok := g.m[n]; ok {
			return v, true
		}
	}
	v, ok := m.builtin(n)
	if ok {
		m.singles[n] = v
	}
	return v, ok
}

func (m *vm) builtin(n string) (any, bool) {
	switch n {
	case "undefined", "null":
		return nil, true
	case "true", "false":
		return n == "true", true
	case "NaN":
		return math.NaN(), true
	case "Infinity":
		return math.Inf(1), true
	case "globalThis", "global", "window", "self", "this":
		if g, ok := m.singles["globalThis"]; ok {
			return g, true
		}
		g := fields("process", m.lookup("process"), "require", m.lookup("require"), "Buffer", m.lookup("Buffer"))
		for _, k := range []string{"Object", "Array", "String", "Function", "eval", "JSON", "Promise", "setTimeout", "fetch", "atob", "btoa"} {
			g.set(k, m.lookup(k))
		}
		g.set("global", g)
		m.singles["globalThis"] = g
		return g, true
	case "process":
		return m.process(), true
	case "module":
		load := native(m.require)
		return fields("exports", &object{}, "require", load, "constructor", fields("_load", load, "createRequire", native(func([]any) any { return load }))), true
	case "exports":
		return m.member(m.lookup("module"), "exports"), true
	case "require":
		f := m.class(n, m.require)
		f.props["main"] = m.lookup("module")
		return f, true
	case "import":
		return native(func(l []any) any { return m.promised(func() any { return m.require(l) }) }), true
	case "Buffer", "Uint8Array":
		return m.buffers(), true
	case "atob", "btoa":
		return native(func(l []any) any {
			if n == "atob" {
				return m.text(decode(m.str(arg(l, 0)), "base64"))
			}
			return m.text(encode(m.str(arg(l, 0)), "base64"))
		}), true
	case "Number":
		return m.class(n, func(l []any) any {
			if len(l) == 0 {
				return 0.0
			}
			return m.num(l[0])
		}, "isInteger,isSafeInteger", func(l []any) any { f, ok := arg(l, 0).(float64); return ok && f == math.Trunc(f) },
			"isNaN", func(l []any) any { f, ok := arg(l, 0).(float64); return ok && math.IsNaN(f) },
			"parseInt", func(l []any) any { return m.parseInt(l) }, "MAX_SAFE_INTEGER", float64(1<<53-1)), true
	case "Boolean":
		return m.class(n, func(l []any) any { return truth(arg(l, 0)) }), true
	case "String":
		return m.class(n, func(l []any) any {
			if len(l) == 0 {
				return ""
			}
			return m.str(l[0])
		}, "fromCharCode,fromCodePoint", func(l []any) any {
			b := m.build()
			for _, c := range l {
				_, _ = b.WriteRune(rune(m.count(c)))
			}
			return m.text(b.String())
		}, "raw", func(l []any) any { return m.str(arg(l, 0)) }), true
	case "decodeURIComponent", "decodeURI", "unescape":
		return native(func(l []any) any { return m.text(decodeURI(m.str(arg(l, 0)))) }), true
	case "encodeURIComponent", "escape":
		return native(func(l []any) any {
			return m.text(plainMarks.Replace(url.QueryEscape(m.str(arg(l, 0)))))
		}), true
	case "encodeURI":
		return native(func(l []any) any { return m.text((&url.URL{Path: m.str(arg(l, 0))}).String()) }), true
	case "parseInt":
		return native(m.parseInt), true
	case "parseFloat":
		return native(func(l []any) any {
			s := strings.TrimSpace(m.str(arg(l, 0)))
			i := 0
			for i < len(s) && strings.IndexByte("0123456789.-+eE", s[i]) >= 0 {
				i++
			}
			return m.num(s[:i] + map[bool]string{true: "x"}[i == 0])
		}), true
	case "isNaN":
		return native(func(l []any) any { return math.IsNaN(m.num(arg(l, 0))) }), true
	case "Error", "TypeError", "RangeError", "SyntaxError":
		return m.class(n, func(l []any) any {
			e := m.failure(n, "")
			if len(l) > 0 {
				e = m.failure(n, m.str(l[0]))
			}
			return e
		}, "captureStackTrace", func([]any) any { return nil }), true
	case "Object":
		return m.objects(), true
	case "Reflect":
		o := m.objects()
		return fields("ownKeys", o.props["keys"], "get", native(func(l []any) any { return m.member(arg(l, 0), m.str(arg(l, 1))) }),
			"apply", native(func(l []any) any { return m.callOn(arg(l, 1), arg(l, 0), m.items(arg(l, 2))) })), true
	case "Array":
		return m.class(n, func(l []any) any {
			if n, ok := arg(l, 0).(float64); ok && len(l) == 1 {
				size := max(0, min(m.count(n), 10000))
				m.more(size)
				return &list{l: make([]any, size)}
			}
			m.more(len(l))
			return &list{l: slices.Clone(l)}
		}, "isArray", func(l []any) any { _, ok := arg(l, 0).(*list); return ok },
			"of", func(l []any) any { m.more(len(l)); return &list{l: slices.Clone(l)} },
			"from", func(l []any) any {
				v := slices.Clone(m.items(arg(l, 0)))
				if m.more(len(v)); len(l) > 1 {
					for i, w := range v {
						v[i] = m.call(l[1], []any{w, float64(i)})
					}
				}
				return &list{l: v}
			}), true
	case "Set", "WeakSet", "Map", "WeakMap":
		return m.class(n, func(l []any) any {
			s := &set{at: map[string]int{}, pairs: strings.HasSuffix(n, "Map")}
			if arg(l, 0) == nil {
				return s
			}
			for _, v := range m.items(l[0]) {
				if s.pairs {
					s.add(m, m.member(v, "0"), m.member(v, "1"))
				} else {
					s.add(m, v, nil)
				}
			}
			return s
		}), true
	case "RegExp":
		return m.class(n, func(l []any) any {
			flags := ""
			if len(l) > 1 {
				flags = m.str(l[1])
			}
			if r, ok := arg(l, 0).(*regex); ok {
				return m.regex(r.source, r.flags+flags)
			}
			return m.regex(m.str(arg(l, 0)), flags)
		}), true
	case "Math":
		return m.maths(), true
	case "Date":
		return m.class(n, func(l []any) any {
			t := time.Now()
			if len(l) > 0 {
				t = time.UnixMilli(int64(m.count(m.num(l[0])/1000)) * 1000)
			}
			ms, iso := float64(t.UnixMilli()), t.UTC().Format("2006-01-02T15:04:05.000Z")
			return fields("getTime", native(func([]any) any { return ms }), "valueOf", native(func([]any) any { return ms }), "toISOString", native(func([]any) any { return iso }), "toJSON", native(func([]any) any { return iso }),
				"toString", native(func([]any) any {
					return t.UTC().Format("Mon Jan 02 2006 15:04:05 GMT+0000 (Coordinated Universal Time)")
				}))
		}, "now", func([]any) any { return float64(time.Now().UnixMilli()) }), true
	case "JSON":
		return fields("stringify", native(func(l []any) any {
			b := m.build()
			unit := ""
			switch v := arg(l, 2).(type) {
			case string:
				unit = v[:min(len(v), 10)]
			case float64:
				unit = "          "[:max(0, min(m.count(v), 10))]
			}
			m.json(b, arg(l, 0), 0, unit)
			return m.text(b.String())
		}), "parse", native(func(l []any) any {
			var v any
			if s := m.str(arg(l, 0)); jsonsize.Decode(m.ctx, []byte(s), &v) != nil {
				panic(thrown{m.failure("SyntaxError", "Unexpected token in JSON at position 0")})
			}
			return m.from(v)
		})), true
	case "Promise":
		return m.promises(), true
	case "console":
		none := native(func([]any) any { return nil })
		return fields("log", none, "error", none, "warn", none, "info", none, "debug", none), true
	case "setTimeout", "setImmediate", "queueMicrotask", "setInterval": // nobody waits for the clock here
		return native(func(l []any) any {
			m.call(arg(l, 0), l[min(2, len(l)):])
			none := native(func([]any) any { return nil })
			return fields("unref", none, "ref", none)
		}), true
	case "clearTimeout", "clearInterval", "clearImmediate":
		return native(func([]any) any { return nil }), true
	case "Function", "AsyncFunction":
		return m.class(n, func(l []any) any {
			f := &function{whole: true, async: n == "AsyncFunction", vars: m.root}
			if len(l) == 0 {
				return native(func([]any) any { return nil })
			}
			for _, p := range l[:len(l)-1] {
				for n := range strings.SplitSeq(m.str(p), ",") {
					m.more(8)
					f.params = append(f.params, pattern{name: strings.TrimSpace(n)})
				}
			}
			f.toks = m.lex(m.str(l[len(l)-1]))
			return f
		}), true
	case "eval":
		return native(func(l []any) any {
			if s, ok := arg(l, 0).(string); ok {
				return m.source(s)
			}
			return arg(l, 0)
		}), true
	case "fetch":
		return native(m.fetch), true
	case "URL":
		return m.class(n, func(l []any) any {
			u, err := url.Parse(m.str(arg(l, 0)))
			if err != nil || u.Host == "" {
				panic(thrown{m.failure("TypeError", "Invalid URL")})
			}
			return fields("href", u.String(), "protocol", u.Scheme+":", "host", u.Host, "hostname", u.Hostname(), "port", u.Port(), "pathname", "/"+strings.TrimPrefix(u.Path, "/"), "search", map[bool]string{true: "?" + u.RawQuery}[u.RawQuery != ""],
				"origin", u.Scheme+"://"+u.Host, "toString", native(func([]any) any { return u.String() }))
		}), true
	case "TextDecoder", "TextEncoder":
		return m.class(n, func([]any) any {
			return fields("decode", native(func(l []any) any { return m.str(arg(l, 0)) }), "encode", native(func(l []any) any { return buffer(m.str(arg(l, 0))) }))
		}), true
	case "__dirname":
		return m.dir(), true
	case "__filename":
		return m.dir() + "/server.js", true
	}
	return nil, false
}

func (m *vm) parseInt(l []any) any {
	s := strings.TrimSpace(m.str(arg(l, 0)))
	base := 10
	if len(l) > 1 {
		base = max(2, min(m.count(l[1]), 36))
	} else if strings.HasPrefix(s, "0x") {
		s, base = s[2:], 16
	}
	i := 0
	for i < len(s) && i < 20 {
		if _, err := strconv.ParseUint(s[i:i+1], base, 64); err != nil && (i > 0 || s[0] != '-' && s[0] != '+') {
			break
		}
		i++
	}
	n, err := strconv.ParseInt(s[:i], base, 64)
	if err != nil && n == 0 {
		return math.NaN()
	}
	return float64(n)
}

// from makes a value of what the JSON decoder gives.
func (m *vm) from(v any) any {
	switch v := v.(type) {
	case []any:
		m.more(len(v))
		for i, w := range v {
			v[i] = m.from(w)
		}
		return &list{l: v}
	case map[string]any:
		o := &object{}
		m.more(4 * len(v))
		for _, k := range sorted(v) {
			o.set(k, m.from(v[k]))
		}
		return o
	}
	return v
}

func (m *vm) objects() *function {
	fill := func(l []any) any {
		var to any = &object{}
		if len(l) > 0 && l[0] != nil {
			to = l[0]
		}
		for _, v := range l[min(1, len(l)):] {
			o, ok := v.(*object)
			if !ok {
				continue
			}
			m.more(4 * len(o.keys))
			for _, k := range slices.Clone(o.keys) {
				m.assign(ref{on: to, key: k}, o.m[k])
			}
		}
		return to
	}
	same := func(l []any) any { return arg(l, 0) }
	return m.class("Object", func(l []any) any { return fill(l[:min(1, len(l))]) }, "assign", fill, "keys,values,entries,getOwnPropertyNames", func(l []any, how string) any {
		v := arg(l, 0)
		if v == nil {
			panic(thrown{m.failure("TypeError", "Cannot convert undefined or null to object")})
		}
		out := &list{}
		for _, k := range m.keysOf(v) {
			m.more(4)
			var w any = k
			if how == "values" || how == "entries" {
				w = m.member(v, k)
			}
			if how == "entries" {
				w = &list{l: []any{k, w}}
			}
			out.l = append(out.l, w)
		}
		return out
	}, "fromEntries", func(l []any) any {
		o := &object{}
		for _, w := range m.items(arg(l, 0)) {
			m.grow(64)
			o.set(m.str(m.member(w, "0")), m.member(w, "1"))
		}
		return o
	}, "defineProperty", func(l []any) any {
		if o, ok := arg(l, 2).(*object); ok {
			v := o.m["value"]
			if g, ok := o.m["get"]; ok {
				v = m.call(g, nil)
			}
			m.assign(ref{on: arg(l, 0), key: m.str(arg(l, 1))}, v)
		}
		return arg(l, 0)
	}, "freeze,seal,setPrototypeOf", same, "create", func([]any) any { return &object{} },
		"getPrototypeOf", func(l []any) any { return fields("constructor", m.constructorOf(arg(l, 0))) }, "prototype", &object{})
}

// constructorOf gives an async function another one than the rest: (async()=>{}).constructor is how one is made.
func (m *vm) constructorOf(v any) any {
	if f, ok := v.(*function); ok {
		if f.async {
			return m.lookup("AsyncFunction")
		}
		return m.lookup("Function")
	}
	return m.lookup("Object")
}

func (m *vm) maths() any {
	o := &object{}
	for n, f := range map[string]func(float64) float64{"floor": math.Floor, "ceil": math.Ceil, "round": func(f float64) float64 { return math.Floor(f + .5) }, "trunc": math.Trunc, "abs": math.Abs, "sqrt": math.Sqrt, "log": math.Log, "log2": math.Log2, "log10": math.Log10} {
		o.set(n, native(func(l []any) any { return f(m.num(arg(l, 0))) }))
	}
	for n, f := range map[string]func(a, b float64) float64{"max": math.Max, "min": math.Min} {
		o.set(n, native(func(l []any) any {
			v := math.Inf(map[string]int{"max": -1, "min": 1}[n])
			for _, w := range l {
				v = f(v, m.num(w))
			}
			return v
		}))
	}
	o.set("pow", native(func(l []any) any { return math.Pow(m.num(arg(l, 0)), m.num(arg(l, 1))) }))
	o.set("random", native(func([]any) any { return random() }))
	o.set("PI", math.Pi)
	return o
}

// kindOf is instanceof, by the name of the class.
func (m *vm) kindOf(v, class any) bool {
	f, ok := class.(*function)
	if !ok {
		return false
	}
	switch v := v.(type) {
	case *object:
		n, _ := v.m["name"].(string)
		_, bad := v.m["stack"]
		return f.name == "Object" || bad && (f.name == "Error" || f.name == n)
	case *list:
		return f.name == "Array" || f.name == "Object"
	case *promise:
		return f.name == "Promise"
	case *regex:
		return f.name == "RegExp"
	case *set:
		return f.name == map[bool]string{true: "Map", false: "Set"}[v.pairs]
	case buffer:
		return f.name == "Buffer"
	case *function:
		return f.name == "Function"
	}
	return false
}

func (m *vm) buffers() any {
	from := func(l []any) any {
		switch v := arg(l, 0).(type) {
		case *list:
			m.grow(len(v.l))
			b := make([]byte, len(v.l))
			for i, w := range v.l {
				b[i] = byte(whole(m.num(w)))
			}
			return buffer(b)
		case float64:
			b := m.build()
			b.Repeat("\x00", max(0, m.count(v)))
			return buffer(m.text(b.String()))
		}
		how := ""
		if len(l) > 1 {
			how = m.str(l[1])
		}
		return buffer(m.text(decode(m.str(arg(l, 0)), how)))
	}
	return m.class("Buffer", from, "from", from, "alloc,allocUnsafe", func(l []any) any { return from(l[:min(1, len(l))]) },
		"concat", func(l []any) any {
			b := m.build()
			for _, w := range m.items(arg(l, 0)) {
				_, _ = b.WriteString(m.str(w))
			}
			return buffer(m.text(b.String()))
		}, "isBuffer", func(l []any) any { _, ok := arg(l, 0).(buffer); return ok }, "byteLength", func(l []any) any { return float64(len(m.str(arg(l, 0)))) })
}
