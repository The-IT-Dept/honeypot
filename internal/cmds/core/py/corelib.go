package py

import (
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/text/unicode/runenames"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is the modules under the language itself: _abc, _codecs, _weakref, _contextvars, _string, _imp, gc, atexit
// and other small ones.

// abcData is what an abstract class knows about the classes registered with it.
type abcData struct {
	reg   []*Type
	yes   map[*Type]bool
	no    map[*Type]bool
	since int64
}

func (t *Thread) abcOf(v Value) (*Type, *abcData) {
	c, ok := v.(*Type)
	if !ok || c.abc == nil {
		t.raise(TypeError, "_abc_data is required")
	}
	return c, c.abc
}

func (t *Thread) abcSubclass(c *Type, d *abcData, v Value) bool {
	k, ok := v.(*Type)
	if !ok {
		t.raise(TypeError, "issubclass() arg 1 must be a class")
	}
	if d.yes[k] {
		return true
	}
	if d.since != t.in.registered {
		d.no, d.since = map[*Type]bool{}, t.in.registered
	} else if d.no[k] {
		return false
	}
	keep := func(r bool) bool {
		m := &d.no
		if r {
			m = &d.yes
		}
		if *m == nil || len(*m) > 5000 {
			*m = map[*Type]bool{}
		}
		(*m)[k] = r
		return r
	}
	if r := t.method(c, "__subclasshook__", k); r != NotImplemented {
		return keep(t.truth(r))
	}
	if k.is(c) {
		return keep(true)
	}
	for _, x := range d.reg {
		if t.isSubclass(k, x) {
			return keep(true)
		}
	}
	for _, x := range t.in.subs[c] {
		if t.isSubclass(k, x) {
			return keep(true)
		}
	}
	return keep(false)
}

func init() {
	m := library("_abc", nil)
	m.fn("get_cache_token", "", func(t *Thread, _ []Value) Value { return t.in.registered })
	m.fn("_abc_init", "self, /", func(t *Thread, a []Value) Value {
		c, ok := a[0].(*Type)
		if !ok {
			return None
		}
		names := &Set{frozen: true}
		names.d = *NewDict()
		each := func(d *Dict) {
			t.eachItem(d, func(k, v Value) {
				if t.isAbstract(v) {
					t.add(names, k)
				}
			})
		}
		each(c.dict)
		for _, b := range c.bases {
			if l, ok := b.dict.Str("__abstractmethods__"); ok {
				t.each(l, func(k Value) bool {
					if s, ok := k.(string); ok {
						if v := t.attr(c, s); v != nil && t.isAbstract(v) {
							t.add(names, k)
						}
					}
					return true
				})
			}
		}
		c.dict.SetStr("__abstractmethods__", names)
		c.abc = &abcData{since: t.in.registered}
		return None
	})
	m.fn("_abc_register", "self, subclass, /", func(t *Thread, a []Value) Value {
		c, d := t.abcOf(a[0])
		k, ok := a[1].(*Type)
		if !ok {
			t.raise(TypeError, "Can only register classes")
		}
		if t.isSubclass(k, c) {
			return k
		}
		if t.isSubclass(c, k) {
			t.raise(RuntimeError, "Refusing to create an inheritance cycle")
		}
		d.reg = append(d.reg, k)
		t.in.registered++
		return k
	})
	m.fn("_abc_instancecheck", "self, instance, /", func(t *Thread, a []Value) Value {
		c, d := t.abcOf(a[0])
		k := t.typeOf(a[1])
		if t.abcSubclass(c, d, k) {
			return true
		}
		if o, ok := a[1].(*Object); ok {
			if x, ok := t.attr(o, "__class__").(*Type); ok && x != k {
				return t.abcSubclass(c, d, x)
			}
		}
		return false
	})
	m.fn("_abc_subclasscheck", "self, subclass, /", func(t *Thread, a []Value) Value {
		c, d := t.abcOf(a[0])
		return t.abcSubclass(c, d, a[1])
	})
	m.fn("_reset_registry", "self, /", func(t *Thread, a []Value) Value { _, d := t.abcOf(a[0]); d.reg = nil; return None })
	m.fn("_reset_caches", "self, /", func(t *Thread, a []Value) Value { _, d := t.abcOf(a[0]); d.yes, d.no = nil, nil; return None })
	m.fn("_get_dump", "self, /", func(t *Thread, a []Value) Value {
		_, d := t.abcOf(a[0])
		s := &Set{d: *NewDict()}
		for _, c := range d.reg {
			t.add(s, c)
		}
		return NewTuple(s, &Set{d: *NewDict()}, &Set{d: *NewDict()}, d.since)
	})
	codecsModule()
	weakModule()
	contextModule()
	smallModules()
}

func codecsModule() {
	m := library("_codecs", nil)
	handlers := map[string]*Builtin{}
	put := func(name string, f func(t *Thread, enc bool, l []rune, b []byte) Value) {
		handlers[name] = fn(map[bool]string{true: name, false: name}[true]+"_errors", "exception, /", func(t *Thread, a []Value) Value {
			o, ok := a[0].(*Object)
			if !ok || !o.cls.is(UnicodeError) {
				t.raise(TypeError, "don't know how to handle %s in error callback", t.typeName(a[0]))
			}
			from, to := int(t.index(t.getattr(o, "start"))), int(t.index(t.getattr(o, "end")))
			what := t.getattr(o, "object")
			if o.cls.is(UnicodeDecodeError) {
				b := t.bytesOf(what)
				return NewTuple(f(t, false, nil, b[from:min(to, len(b))]), int64(to))
			}
			l := t.runes(t.str(what))
			return NewTuple(f(t, true, l[from:min(to, len(l))], nil), int64(to))
		})
	}
	handlers["strict"] = fn("strict_errors", "exception, /", func(t *Thread, a []Value) Value { t.throw(t.exceptionOf(a[0])); return nil })
	put("ignore", func(*Thread, bool, []rune, []byte) Value { return "" })
	put("replace", func(t *Thread, enc bool, l []rune, _ []byte) Value {
		if enc {
			return t.times("?", len(l))
		}
		return "\ufffd"
	})
	put("backslashreplace", func(t *Thread, _ bool, l []rune, b []byte) Value {
		s := t.text()
		for _, r := range l {
			s.add(t.ascii(chr(r)))
		}
		for _, c := range b {
			s.add(t.sprintf("\\x%02x", c))
		}
		return s.String()
	})
	put("xmlcharrefreplace", func(t *Thread, _ bool, l []rune, _ []byte) Value {
		s := t.text()
		for _, r := range l {
			s.add(t.sprintf("&#%d;", r))
		}
		return s.String()
	})
	put("namereplace", func(t *Thread, _ bool, l []rune, _ []byte) Value {
		s := t.text()
		for _, r := range l {
			if n := runenames.Name(r); n != "" {
				s.add("\\N{" + n + "}")
			} else {
				s.add(t.ascii(chr(r)))
			}
		}
		return s.String()
	})
	put("surrogateescape", func(t *Thread, enc bool, l []rune, b []byte) Value {
		if enc {
			var out []byte
			for _, r := range l {
				out = push(t, out, byte(r))
			}
			return Bytes(t.copied(out))
		}
		s := t.text()
		for _, c := range b {
			s.char(0xdc00 + rune(c))
		}
		return s.String()
	})
	put("surrogatepass", func(t *Thread, _ bool, l []rune, b []byte) Value {
		if l != nil {
			return Bytes(t.textOf(l))
		}
		return t.copied(b)
	})
	m.init = func(t *Thread, _ *Dict) {
		for k, h := range handlers {
			if _, ok := t.in.errHandlers[k]; !ok {
				t.in.errHandlers[k] = h
			}
		}
		t.in.codecSeen = NewDict()
	}
	m.fn("register", "search_function, /", func(t *Thread, a []Value) Value {
		if !t.callable(a[0]) {
			t.raise(TypeError, "argument must be callable")
		}
		t.in.codecs = t.put(t.in.codecs, a[0])
		return None
	})
	m.fn("unregister", "search_function, /", func(t *Thread, a []Value) Value {
		t.in.codecs = slices.DeleteFunc(t.in.codecs, func(v Value) bool { return is(v, a[0]) })
		t.in.codecSeen = NewDict()
		return None
	})
	m.fn("lookup", "encoding, /", func(t *Thread, a []Value) Value {
		s, ok := base(a[0]).(string)
		if !ok {
			t.raise(TypeError, "lookup() argument must be str, not %s", t.typeName(a[0]))
		}
		name := t.replaced(t.changed(s, strings.ToLower), " ", "-", -1)
		if t.in.codecSeen == nil {
			t.in.codecSeen = NewDict()
		}
		if v, ok := t.in.codecSeen.Str(name); ok {
			return v
		}
		t.module("encodings")
		for _, f := range t.in.codecs {
			if v := t.call1(f, name); v != None {
				t.set(t.in.codecSeen, name, v)
				return v
			}
		}
		t.throw(newExc(LookupError, t.cat("unknown encoding: ", s)))
		return nil
	})
	m.fn("register_error", "errors, handler, /", func(t *Thread, a []Value) Value {
		if !t.callable(a[1]) {
			t.raise(TypeError, "handler must be callable")
		}
		if len(t.in.errHandlers) > 1000 {
			t.raise(MemoryError, "")
		}
		t.in.errHandlers[t.str(a[0])] = a[1]
		return None
	})
	m.fn("lookup_error", "name, /", func(t *Thread, a []Value) Value {
		h, ok := t.in.errHandlers[t.str(a[0])]
		if !ok {
			t.throw(newExc(LookupError, t.cat("unknown error handler name '", t.str(a[0]), "'")))
		}
		return h
	})
	m.fn("encode", "obj, encoding=, errors=", func(t *Thread, a []Value) Value {
		enc, errs := t.optStr(a[1], "utf-8"), t.optStr(a[2], "strict")
		if s, ok := base(a[0]).(string); ok && slices.Contains([]string{"utf_8", "ascii", "latin_1"}, codecName(enc)) {
			return Bytes(t.encode(s, enc, errs))
		}
		return t.item(t.call(t.item(t.lookupCodec(enc), int64(0)), []Value{a[0], errs}, nil), int64(0))
	})
	m.fn("decode", "obj, encoding=, errors=", func(t *Thread, a []Value) Value {
		enc, errs := t.optStr(a[1], "utf-8"), t.optStr(a[2], "strict")
		if t.isBytes(a[0]) && slices.Contains([]string{"utf_8", "ascii", "latin_1"}, codecName(enc)) {
			return t.decode(t.copied(t.bytesOf(a[0])), enc, errs)
		}
		return t.item(t.call(t.item(t.lookupCodec(enc), int64(1)), []Value{a[0], errs}, nil), int64(0))
	})
	for _, name := range []string{"utf_8", "ascii", "latin_1"} {
		m.fn(name+"_encode", "str, errors=, /", func(t *Thread, a []Value) Value {
			s := t.wantStr(a[0], t.cat(name, "_encode"), 1)
			return NewTuple(Bytes(t.encode(s, name, t.optStr(a[1], "strict"))), int64(t.long(s)))
		})
		m.fn(name+"_decode", "data, errors=, final=, /", func(t *Thread, a []Value) Value {
			s, n := t.decodeSome(t.copied(t.bytesOf(a[0])), name, t.optStr(a[1], "strict"), a[2] != nil && t.truth(a[2]) || name != "utf_8")
			return NewTuple(s, int64(n))
		})
	}
	for _, w := range []int{2, 4} {
		for _, end := range []string{"", "_le", "_be"} {
			name := map[int]string{2: "utf_16", 4: "utf_32"}[w] + end
			shown := map[int]string{2: "utf-16", 4: "utf-32"}[w] + map[string]string{"": "", "_le": "-le", "_be": "-be"}[end]
			m.fn(name+"_encode", "str, errors=, byteorder=, /", func(t *Thread, a []Value) Value {
				s := t.wantStr(a[0], t.cat(name, "_encode"), 1)
				l, errs := t.runes(s), t.optStr(a[1], "strict")
				big := end == "_be"
				var b []byte
				add := func(n uint32, w int) {
					var x [4]byte
					putInt(x[:w], uint64(n), big)
					b = push(t, b, x[:w]...)
				}
				if end == "" && (a[2] == nil || t.index(a[2]) == 0) {
					add(0xfeff, w)
				} else if end == "" {
					big = t.index(a[2]) > 0
				}
				for i := 0; i < len(l); i++ {
					t.step(0)
					r := l[i]
					if r >= 0xd800 && r < 0xe000 && errs != "surrogatepass" {
						if errs == "strict" {
							t.unicodeError(UnicodeEncodeError, shown, s, i, i+1, "surrogates not allowed")
						}
						x, at := t.codeError(UnicodeEncodeError, errs, shown, s, i, i+1, "surrogates not allowed")
						if x, raw := strings.CutPrefix(x, "\x00"); raw {
							b = t.write(b, x)
						} else {
							for r := range t.chars(x) {
								add(uint32(r), w)
							}
						}
						i = at - 1
						continue
					}
					if w == 2 && r > 0xffff {
						add(uint32(0xd800+(r-0x10000)>>10), 2)
						add(uint32(0xdc00+(r-0x10000)&0x3ff), 2)
					} else {
						add(uint32(r), w)
					}
				}
				return NewTuple(Bytes(t.copied(b)), int64(len(l)))
			})
			decode := func(t *Thread, b []byte, errs string, final, big bool) (string, int) {
				var out []rune
				i := 0
				bad := func(n int, why string) {
					x, at := t.codeError(UnicodeDecodeError, errs, shown, Bytes(t.copied(b)), i, i+n, why)
					out = push(t, out, t.runes(x)...)
					i = at
				}
				for i < len(b) {
					t.step(0)
					if i+w > len(b) {
						if !final {
							break
						}
						bad(len(b)-i, "truncated data")
						continue
					}
					r := rune(getInt(b[i:i+w], big))
					switch {
					case w == 2 && r >= 0xdc00 && r < 0xe000:
						if errs != "surrogatepass" {
							bad(2, "illegal encoding")
							continue
						}
					case w == 2 && r >= 0xd800 && r < 0xdc00:
						if i+4 > len(b) {
							if !final {
								return t.textOf(out), i
							}
							bad(len(b)-i, "unexpected end of data")
							continue
						}
						if lo := rune(getInt(b[i+2:i+4], big)); lo >= 0xdc00 && lo < 0xe000 {
							r = 0x10000 + (r-0xd800)<<10 + lo - 0xdc00
							i += 2
						} else if errs != "surrogatepass" {
							bad(2, "illegal UTF-16 surrogate")
							continue
						}
					case r > utf8.MaxRune || r < 0:
						bad(4, "code point not in range(0x110000)")
						continue
					}
					out = push(t, out, r)
					i += w
				}
				return t.textOf(out), i
			}
			order := func(t *Thread, b []byte, big, known bool) (int, bool, int64) {
				if !known && len(b) >= w {
					if x := getInt(b[:w], false); x == 0xfeff {
						return w, false, -1
					} else if getInt(b[:w], true) == 0xfeff {
						return w, true, 1
					}
				}
				return 0, big, 0
			}
			m.fn(name+"_decode", "data, errors=, final=, /", func(t *Thread, a []Value) Value {
				b := t.bytesOf(a[0])
				skip, big, _ := order(t, b, end == "_be", end != "")
				s, n := decode(t, b[skip:], t.optStr(a[1], "strict"), a[2] != nil && t.truth(a[2]), big)
				return NewTuple(s, int64(n+skip))
			})
			if end == "" {
				m.fn(name+"_ex_decode", "data, errors=, byteorder=, final=, /", func(t *Thread, a []Value) Value {
					b := t.bytesOf(a[0])
					o := int64(0)
					if a[2] != nil {
						o = t.index(a[2])
					}
					skip, big, found := order(t, b, o > 0, o != 0)
					if o != 0 {
						found = o
					}
					s, n := decode(t, b[skip:], t.optStr(a[1], "strict"), a[3] != nil && t.truth(a[3]), big)
					return NewTuple(s, int64(n+skip), found)
				})
			}
		}
	}
	m.fn("utf_7_encode", "str, errors=, /", func(t *Thread, a []Value) Value {
		t.unknown("codec utf-7")
		t.throw(newExc(LookupError, "unknown encoding: utf-7"))
		return nil
	})
	m.set("utf_7_decode", first2(m.d.Str("utf_7_encode")))
	m.fn("readbuffer_encode", "data, errors=, /", func(t *Thread, a []Value) Value {
		if s, ok := base(a[0]).(string); ok {
			return NewTuple(Bytes(s), int64(len(s)))
		}
		return NewTuple(Bytes(t.copied(t.bytesOf(a[0]))), int64(len(t.bytesOf(a[0]))))
	})
	m.fn("escape_encode", "data, errors=, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		s := t.byteRepr(t.view(a[0]))
		return NewTuple(Bytes(t.replaced(s[2:len(s)-1], "\\\"", "\"", -1)), int64(len(b)))
	})
	m.fn("escape_decode", "data, errors=, /", func(t *Thread, a []Value) Value {
		var b []byte
		if s, ok := base(a[0]).(string); ok {
			b = t.octets(s)
		} else {
			b = t.bytesOf(a[0])
		}
		out, at, why := t.unescapeBytes(t.copied(b))
		if why != "" {
			t.raise(ValueError, "%s at position %d", why, at)
		}
		return NewTuple(Bytes(out), int64(len(b)))
	})
	m.fn("unicode_escape_encode", "str, errors=, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[0], "unicode_escape_encode", 1)
		t.sized(len(s))
		b := t.text()
		for r := range t.chars(s) {
			switch {
			case r == '\\':
				b.add(`\\`)
			case r == '\n':
				b.add(`\n`)
			case r == '\r':
				b.add(`\r`)
			case r == '\t':
				b.add(`\t`)
			case r >= 0x20 && r < 0x7f:
				b.char(r)
			case r < 0x100:
				b.add(t.sprintf(`\x%02x`, r))
			case r < 0x10000:
				b.add(t.sprintf(`\u%04x`, r))
			default:
				b.add(t.sprintf(`\U%08x`, r))
			}
		}
		return NewTuple(Bytes(b.String()), int64(t.long(s)))
	})
	m.fn("raw_unicode_escape_encode", "str, errors=, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[0], "raw_unicode_escape_encode", 1)
		t.sized(len(s))
		var b []byte
		for r := range t.chars(s) {
			switch {
			case r < 0x100:
				b = push(t, b, byte(r))
			case r < 0x10000:
				b = t.write(b, t.sprintf(`\u%04x`, r))
			default:
				b = t.write(b, t.sprintf(`\U%08x`, r))
			}
		}
		return NewTuple(Bytes(t.copied(b)), int64(t.long(s)))
	})
	for _, raw := range []bool{false, true} {
		m.fn(map[bool]string{true: "raw_", false: ""}[raw]+"unicode_escape_decode", "data, errors=, final=, /", func(t *Thread, a []Value) Value {
			var s string
			if x, ok := base(a[0]).(string); ok {
				s = x
			} else {
				s = t.copied(t.bytesOf(a[0]))
			}
			t.sized(len(s))
			out := t.text()
			for i := 0; i < len(s); {
				c := s[i]
				if c != '\\' || i+1 == len(s) && raw {
					out.char(rune(c))
					i++
					continue
				}
				if i+1 == len(s) {
					t.unicodeError(UnicodeDecodeError, "unicodeescape", Bytes(s), i, i+1, "\\ at end of string")
				}
				e := s[i+1]
				if raw && e != 'u' && e != 'U' {
					out.put('\\')
					out.add(chr(rune(e)))
					i += 2
					continue
				}
				if p := strings.IndexByte("\n\\'\"abfnrtv", e); p >= 0 {
					if p > 0 {
						out.put("\n\\'\"\a\b\f\n\r\t\v"[p])
					}
					i += 2
					continue
				}
				if e >= '0' && e <= '7' {
					n, j := 0, i+1
					for ; j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7'; j++ {
						n = n*8 + int(s[j]-'0')
					}
					out.add(chr(rune(n)))
					i = j
					continue
				}
				if e == 'N' && i+2 < len(s) && s[i+2] == '{' {
					if j := strings.IndexByte(s[i:], '}'); j > 0 {
						t.step(20000)
						if r, ok := runeNamed(s[i+3 : i+j]); ok {
							out.add(chr(r))
							i += j + 1
							continue
						}
					}
					t.unicodeError(UnicodeDecodeError, "unicodeescape", Bytes(s), i, len(s), "unknown Unicode character name")
				}
				w := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
				if w == 0 {
					out.put('\\')
					out.add(chr(rune(e)))
					i += 2
					continue
				}
				j := i + 2
				for j < len(s) && j < i+2+w && digitOf(rune(s[j])) < 16 && digitOf(rune(s[j])) >= 0 {
					j++
				}
				n, err := strconv.ParseUint(s[i+2:j], 16, 32)
				if j < i+2+w || err != nil {
					t.unicodeError(UnicodeDecodeError, "unicodeescape", Bytes(s), i, j, t.cat("truncated \\", string(rune(e)), t.times("X", w), " escape"))
				}
				if n > utf8.MaxRune {
					t.unicodeError(UnicodeDecodeError, "unicodeescape", Bytes(s), i, j, "illegal Unicode character")
				}
				out.add(chr(rune(n)))
				i = j
			}
			return NewTuple(out.String(), int64(len(s)))
		})
	}
	m.fn("charmap_build", "map, /", func(t *Thread, a []Value) Value {
		d := NewDict()
		t.root(d)
		for i, r := range t.runes(t.str(a[0])) {
			if t.step(0); r != 0xfffe {
				t.set(d, int64(r), int64(i))
			}
		}
		return d
	})
	m.fn("charmap_encode", "str, errors=, mapping=, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[0], "charmap_encode", 1)
		errs := t.optStr(a[1], "strict")
		t.sized(len(s))
		if a[2] == nil || a[2] == None {
			return NewTuple(Bytes(t.encode(s, "latin-1", errs)), int64(t.long(s)))
		}
		l := t.runes(s)
		var b []byte
		one := func(r rune) bool {
			var v Value
			if t.catch(func() { v = t.item(a[2], int64(r)) }, LookupError) != nil || v == None {
				return false
			}
			if n, ok := v.(int64); ok {
				b = push(t, b, byte(n))
			} else {
				b = push(t, b, t.bytesOf(v)...)
			}
			return true
		}
		for i := 0; i < len(l); i++ {
			if one(l[i]) {
				continue
			}
			x, at := t.codeError(UnicodeEncodeError, errs, "charmap", s, i, i+1, "character maps to <undefined>")
			if y, raw := strings.CutPrefix(x, "\x00"); raw {
				b = t.write(b, y)
			} else {
				for r := range t.chars(x) {
					if !one(r) {
						t.unicodeError(UnicodeEncodeError, "charmap", s, i, i+1, "character maps to <undefined>")
					}
				}
			}
			i = at - 1
		}
		return NewTuple(Bytes(t.copied(b)), int64(len(l)))
	})
	m.fn("charmap_decode", "data, errors=, mapping=, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		errs := t.optStr(a[1], "strict")
		t.sized(len(b) * 2)
		if a[2] == nil || a[2] == None {
			return NewTuple(t.decode(t.copied(b), "latin-1", errs), int64(len(b)))
		}
		var table []rune
		if s, ok := a[2].(string); ok {
			table = t.runes(s)
		}
		var out []rune
		for i := 0; i < len(b); i++ {
			r := rune(0xfffe)
			if table != nil {
				if int(b[i]) < len(table) {
					r = table[b[i]]
				}
			} else {
				var v Value
				t.catch(func() { v = t.item(a[2], int64(b[i])) }, LookupError)
				if n, ok := v.(int64); ok {
					r = rune(n)
				} else if s, ok := v.(string); ok {
					out = push(t, out, t.runes(s)...)
					continue
				}
			}
			if r == 0xfffe {
				x, at := t.codeError(UnicodeDecodeError, errs, "charmap", Bytes(t.copied(b)), i, i+1, "character maps to <undefined>")
				out = push(t, out, t.runes(x)...)
				i = at - 1
				continue
			}
			out = push(t, out, r)
		}
		return NewTuple(t.textOf(out), int64(len(b)))
	})
}

// unescapeBytes reads the escapes of a bytes literal.
func (t *Thread) unescapeBytes(s string) (out string, at int, why string) {
	b := t.text()
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.put(s[i])
			continue
		}
		if i++; i == len(s) {
			return "", i - 1, "Trailing \\ in string"
		}
		e := s[i]
		if p := strings.IndexByte("\n\\'\"abfnrtv", e); p >= 0 {
			if p > 0 {
				b.put("\n\\'\"\a\b\f\n\r\t\v"[p])
			}
			continue
		}
		switch {
		case e >= '0' && e <= '7':
			n, j := 0, i
			for ; j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7'; j++ {
				n = n*8 + int(s[j]-'0')
			}
			b.put(byte(n))
			i = j - 1
		case e == 'x':
			if i+2 >= len(s) {
				return "", i - 1, "invalid \\x escape"
			}
			n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", i - 1, "invalid \\x escape"
			}
			b.put(byte(n))
			i += 2
		default:
			b.put('\\')
			b.put(e)
		}
	}
	return b.String(), 0, ""
}

// weak is a weak reference. What it refers to dies when a program deletes the last name of it; see sweep.
type weak struct {
	in   *Interp
	to   Value
	cb   Value
	self *Object // of a class below ref
	hash Value
	mark
}

var (
	refT       = holding("weakref.ReferenceType")
	weakProxyT = newType("weakref.ProxyType")
	weakCallT  = newType("weakref.CallableProxyType")
)

func (*weak) pyType() *Type { return refT }

func (r *weak) weight(w *weigher) int {
	if r.in.sweeping == nil && r.to != nil {
		w.add(r.to)
	}
	if r.cb != nil {
		w.add(r.cb)
	}
	return 80
}

type weakProxy struct{ w *weak }

func (*weakProxy) pyType() *Type           { return weakProxyT }
func (p *weakProxy) weight(w *weigher) int { return p.w.weight(w) }

func (t *Thread) weakTo(v, cb Value) *weak {
	switch v.(type) {
	case nil, noneT, bool, int64, float64, string, Bytes, *Tuple, *List, *Dict, complex128:
		t.raise(TypeError, "cannot create weak reference to '%s' object", t.typeName(v))
	}
	if cb == None {
		cb = nil
	}
	w := &weak{in: t.in, to: v, cb: cb}
	if o, ok := v.(*Object); ok && len(t.in.weaks) < 10000 {
		o.watched, t.in.watching = true, true
		t.in.weaks = append(t.in.weaks, w)
	}
	return w
}

// sweep finds what a program cannot reach any more, once it has deleted a name, and calls __del__ and the callbacks of
// weak references. Without any of those there is nothing to do.
func (t *Thread) sweep() {
	in := t.in
	if len(in.named) == 0 && len(in.weaks) == 0 || in.sweeping != nil {
		return
	}
	for _, x := range in.threads { // what a function of Go's holds is not seen
		n := 0
		for _, f := range x.entries {
			if !f.bare {
				n++
			}
		}
		if n > 1 {
			return
		}
	}
	in.sweeping = t
	w := &weigher{most: maxMemory}
	n := in.walk(w)
	in.sweeping = nil
	if n > maxMemory {
		return
	}
	// Everything is decided before anything runs, for what runs, and other threads meanwhile, find new names.
	var ended []*Object
	in.named = slices.DeleteFunc(in.named, func(o *Object) bool {
		ok := o.seen(w.walk)
		if !ok {
			ended = append(ended, o)
		}
		return !ok
	})
	var gone []*weak
	in.weaks = slices.DeleteFunc(in.weaks, func(r *weak) bool {
		o, ok := r.to.(*Object)
		if ok = ok && o.seen(w.walk); !ok {
			r.to = nil
			gone = append(gone, r)
		}
		return !ok
	})
	for _, o := range ended {
		t.del1(o)
	}
	for _, r := range slices.Backward(gone) {
		there := r.seen(w.walk)
		if r.self != nil {
			there = r.self.seen(w.walk)
		}
		if r.cb != nil && there {
			var self Value = r
			if r.self != nil {
				self = r.self
			}
			t.ignoring(r.cb, func() { t.call1(r.cb, self) })
		}
	}
	t.step(int(n / 200))
}

// drop is sweep for when o has lost a name. A worker of a pool lets go of the pool after each thing that it does, and to
// go through all of the program each time was a quarter of what a scan of a few hundred ports took: as long as some frame
// has o in plain sight, nothing has come to its end. Every so often it is looked at all the same, for what others have lost.
func (t *Thread) drop(o *Object) {
	if in := t.in; in.dropped < 16 && in.sees(o) {
		in.dropped++
		return
	}
	t.in.dropped = 0
	t.sweep()
}

// sees reports whether a function that runs has o in a variable or in the making.
func (in *Interp) sees(o *Object) bool {
	is := func(v Value) bool {
		if c, ok := v.(*cell); ok {
			v = c.v
		}
		x, ok := v.(*Object)
		return ok && x == o
	}
	most := 4096
	for _, x := range in.threads {
		for f := x.frame; f != nil && most > 0; f = f.back {
			if slices.ContainsFunc(f.locals, is) || slices.ContainsFunc(f.stack, is) {
				return true
			}
			if most -= 1 + len(f.locals) + len(f.stack); f.names != nil {
				if most -= len(f.names.ents); most > 0 && slices.ContainsFunc(f.names.ents, func(e ent) bool { return e.n != nil && is(e.v) }) {
					return true
				}
			}
		}
	}
	return false
}

// del1 calls __del__.
func (t *Thread) del1(o *Object) {
	if f := t.special(o, "__del__"); f != nil {
		t.ignoring(f, func() { t.callSpecial(f, o) })
	}
}

// ignoring runs what nobody can catch the errors of.
func (t *Thread) ignoring(what Value, f func()) {
	if o := t.catch(f); o != nil {
		t.in.say(t, func() string { return t.cat("Exception ignored in: ", t.repr(what), "\n", t.traceback(o, nil)) })
	}
}

// finals calls __del__ of what is still there at the end.
func (in *Interp) finals(t *Thread) {
	for len(in.named) > 0 {
		o := in.named[0]
		in.named = in.named[1:]
		t.del1(o)
	}
}

func weakModule() {
	m := library("_weakref", nil)
	m.set("ref", refT)
	m.set("ReferenceType", refT)
	m.set("ProxyType", weakProxyT)
	m.set("CallableProxyType", weakCallT)
	of := func(v Value) *weak { return base(v).(*weak) }
	c := refT
	refT.name, refT.qual = "ReferenceType", "ReferenceType"
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) < 2 {
			t.raise(TypeError, "ReferenceType expected at least 1 argument, got 0")
		}
		var cb Value
		if len(a) > 2 {
			cb = a[2]
		}
		if k := a[0].(*Type); k == refT && cb == nil {
			for _, w := range t.in.weaks {
				if w.cb == nil && w.self == nil && w.to == a[1] {
					return w
				}
			}
		}
		return t.weakTo(a[1], cb)
	}
	c.defRaw("__init__", func(_ *Thread, a []Value, _ *Kw) Value {
		if o, ok := a[0].(*Object); ok {
			of(o).self = o
		}
		return None
	}).whole = true
	c.def("__call__", "", func(_ *Thread, a []Value) Value { return orNone(of(a[0]).to) })
	c.attr("__callback__", func(_ *Thread, v Value) Value { return orNone(of(v).cb) })
	c.def("__hash__", "", func(t *Thread, a []Value) Value {
		w := of(a[0])
		if w.hash == nil {
			if w.to == nil {
				t.raise(TypeError, "weak object has gone away")
			}
			w.hash = t.hashOf(w.to)
		}
		return w.hash
	})
	c.def("__eq__", "other, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		y, ok := base(a[1]).(*weak)
		if !ok {
			return NotImplemented
		}
		if x.to == nil || y.to == nil {
			return x == y
		}
		return t.eq(x.to, y.to)
	})
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		w := of(a[0])
		if w.to == nil {
			return t.cat("<weakref at ", t.at0x(w), "; dead>")
		}
		return t.cat("<weakref at ", t.at0x(w), "; to '", t.typeOf(w.to).full(), "' at ", t.at0x(w.to), ">")
	})
	m.fn("proxy", "object, callback=, /", func(t *Thread, a []Value) Value { return &weakProxy{w: t.weakTo(a[0], a[1])} })
	m.fn("getweakrefcount", "object, /", func(t *Thread, a []Value) Value {
		n := int64(0)
		for _, w := range t.in.weaks {
			if w.to == a[0] {
				n++
			}
		}
		return n
	})
	m.fn("getweakrefs", "object, /", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, w := range t.in.weaks {
			if w.to == a[0] {
				l.l = t.push(l.l, w)
			}
		}
		return l
	})
	m.fn("_remove_dead_weakref", "dct, key, /", func(t *Thread, a []Value) Value {
		if d, ok := base(a[0]).(*Dict); ok {
			if v, ok := t.get(d, a[1]); ok {
				if w, ok := base(v).(*weak); ok && w.to == nil {
					t.del(d, a[1])
				}
			}
		}
		return None
	})
	p := weakProxyT
	to := func(t *Thread, v Value) Value {
		w := v.(*weakProxy).w
		if w.to == nil {
			t.raise(ReferenceError, "weakly-referenced object no longer exists")
		}
		return w.to
	}
	p.def("__getattribute__", "name, /", func(t *Thread, a []Value) Value { return t.getattr(to(t, a[0]), t.str(a[1])) })
	p.def("__setattr__", "name, value, /", func(t *Thread, a []Value) Value { t.setattr(to(t, a[0]), t.str(a[1]), a[2]); return None })
	p.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.call(to(t, a[0]), a[1:], kw) })
	for _, s := range []string{"__str__", "__len__", "__iter__", "__getitem__", "__contains__", "__bool__", "__eq__", "__add__"} {
		p.defRaw(s, func(t *Thread, a []Value, _ *Kw) Value {
			switch s {
			case "__str__":
				return t.str(to(t, a[0]))
			case "__bool__":
				return t.truth(to(t, a[0]))
			case "__eq__":
				return t.eq(to(t, a[0]), a[1])
			}
			return t.method(to(t, a[0]), s, a[1:]...)
		})
	}
}

// ctxVar is a contextvars.ContextVar.
type (
	ctxVar struct {
		name string
		def  Value
	}
	context1 struct {
		d       *Dict
		entered bool
	}
	ctxToken struct {
		v    *ctxVar
		old  Value
		in   *context1
		used bool
	}
	missingT struct{}
)

var (
	ctxVarT   = newType("_contextvars.ContextVar")
	contextT  = newType("_contextvars.Context")
	ctxTokenT = newType("_contextvars.Token")
	missingTT = newType("Token.MISSING")
)

func (*ctxVar) pyType() *Type             { return ctxVarT }
func (*context1) pyType() *Type           { return contextT }
func (*ctxToken) pyType() *Type           { return ctxTokenT }
func (missingT) pyType() *Type            { return missingTT }
func (c *context1) weight(w *weigher) int { w.add(c.d); return 32 }
func (k *ctxToken) weight(w *weigher) int {
	w.add(k.v)
	w.add(k.old)
	w.add(k.in)
	return 64
}
func (c *ctxVar) weight(w *weigher) int { w.add(c.def); return 32 + len(c.name) }

func (t *Thread) context1() *context1 {
	c, ok := t.ctx.(*context1)
	if !ok {
		c = &context1{d: NewDict(), entered: true}
		t.ctx = c
	}
	return c
}

func contextModule() {
	m := library("_contextvars", nil)
	m.set("ContextVar", ctxVarT)
	m.set("Context", contextT)
	m.set("Token", ctxTokenT)
	m.fn("copy_context", "", func(t *Thread, _ []Value) Value { return &context1{d: t.copyOf(t.context1().d)} })
	ctxTokenT.dict.SetStr("MISSING", missingT{})
	missingTT.def("__repr__", "", func(*Thread, []Value) Value { return "<Token.MISSING>" })
	c := ctxVarT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("ContextVar", "cls, name, *, default=", nil).bind(t, a, kw, 1)
		s, ok := base(b[1]).(string)
		if !ok {
			t.raise(TypeError, "context variable name must be a str")
		}
		return &ctxVar{name: s, def: b[2]}
	}
	c.class("__class_getitem__", "item, /", func(t *Thread, a []Value) Value { return t.makeAlias(a[0], a[1]) })
	c.attr("name", func(_ *Thread, v Value) Value { return v.(*ctxVar).name })
	c.def("get", "default=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ctxVar)
		if v, ok := t.get(t.context1().d, x); ok {
			return v
		}
		if a[1] != nil {
			return a[1]
		}
		if x.def != nil {
			return x.def
		}
		t.throw(newExc(LookupError, x))
		return nil
	})
	c.def("set", "value, /", func(t *Thread, a []Value) Value {
		x, ctx := a[0].(*ctxVar), t.context1()
		tok := &ctxToken{v: x, in: ctx}
		if v, ok := t.get(ctx.d, x); ok {
			tok.old = v
		}
		t.set(ctx.d, x, a[1])
		return tok
	})
	c.def("reset", "token, /", func(t *Thread, a []Value) Value {
		x, ok := a[1].(*ctxToken)
		if !ok {
			t.raise(TypeError, "expected an instance of Token, got %s", t.repr(a[1]))
		}
		switch {
		case x.used:
			t.raise(RuntimeError, "%s has already been used once", t.repr(x))
		case x.v != a[0]:
			t.raise(ValueError, "%s was created by a different ContextVar", t.repr(x))
		case x.in != t.context1():
			t.raise(ValueError, "%s was created in a different Context", t.repr(x))
		}
		if x.used = true; x.old == nil {
			t.del(x.in.d, x.v)
		} else {
			t.set(x.in.d, x.v, x.old)
		}
		return None
	})
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		x := a[0].(*ctxVar)
		s := t.cat("<ContextVar name=", t.quote(x.name))
		if x.def != nil {
			s += t.cat(" default=", t.repr(x.def))
		}
		return t.cat(s, " at ", t.at0x(x), ">")
	})
	ctxTokenT.attr("var", func(_ *Thread, v Value) Value { return v.(*ctxToken).v })
	ctxTokenT.attr("old_value", func(_ *Thread, v Value) Value {
		if x := v.(*ctxToken); x.old != nil {
			return x.old
		}
		return missingT{}
	})
	ctxTokenT.def("__repr__", "", func(t *Thread, a []Value) Value {
		x := a[0].(*ctxToken)
		return t.cat("<Token", map[bool]string{true: " used"}[x.used], " var=", t.repr(x.v), " at ", t.at0x(x), ">")
	})
	c = contextT
	c.make = func(*Thread, []Value, *Kw) Value { return &context1{d: NewDict()} }
	of := func(v Value) *context1 { return v.(*context1) }
	c.defRaw("run", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) < 2 {
			t.raise(TypeError, "run() missing 1 required positional argument")
		}
		x := of(a[0])
		if x.entered {
			t.raise(RuntimeError, "cannot enter context: %s is already entered", t.repr(x))
		}
		old := t.context1()
		x.entered, t.ctx = true, x
		defer func() { x.entered, t.ctx = false, old }()
		return t.call(a[1], a[2:], kw)
	})
	c.def("copy", "", func(t *Thread, a []Value) Value { return &context1{d: t.copyOf(of(a[0]).d)} })
	c.def("get", "key, default=, /", func(t *Thread, a []Value) Value {
		if v, ok := t.get(of(a[0]).d, a[1]); ok {
			return v
		}
		return orNone(a[2])
	})
	for _, s := range []string{"__getitem__", "__contains__", "__iter__", "__len__", "keys", "values", "items"} {
		c.defRaw(s, func(t *Thread, a []Value, _ *Kw) Value { return t.method(of(a[0]).d, s, a[1:]...) })
	}
}

var (
	passwdT = structSeq("pwd.struct_passwd", 7, "pw_name", "pw_passwd", "pw_uid", "pw_gid", "pw_gecos", "pw_dir", "pw_shell")
	groupT  = structSeq("grp.struct_group", 4, "gr_name", "gr_passwd", "gr_gid", "gr_mem")
	spwdT   = structSeq("spwd.struct_spwd", 9, "sp_namp", "sp_pwdp", "sp_lstchg", "sp_min", "sp_max", "sp_warn", "sp_inact", "sp_expire", "sp_flag")
	usageT  = structSeq("resource.struct_rusage", 16, "ru_utime", "ru_stime", "ru_maxrss", "ru_ixrss", "ru_idrss", "ru_isrss", "ru_minflt", "ru_majflt", "ru_nswap", "ru_inblock", "ru_oublock", "ru_msgsnd", "ru_msgrcv", "ru_nsignals", "ru_nvcsw", "ru_nivcsw")
)

func (t *Thread) usage(cpu float64) Value {
	n := int64(cpu * 1000)
	return usageT.record(cpu*0.8, cpu*0.2, 9800+t.in.used/1024, int64(0), int64(0), int64(0), 1100+n, int64(0), int64(0), int64(0), n/8, int64(0), int64(0), int64(0), 3+n/4, 5+n/3)
}

// accounts reads a file like /etc/passwd.
func (t *Thread) accounts(file string) [][]string {
	b, err := t.readFile(file)
	t.check(err)
	var out [][]string
	for l := range strings.Lines(t.copied(b)) {
		t.step(8)
		if f := t.parts(strings.TrimSpace(l), ":", -1); len(f) > 3 {
			out = push(t, out, f)
		}
	}
	return out
}

func number(s string, def int64) int64 {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return def
}

func smallModules() {
	m := library("_string", nil)
	m.fn("formatter_parser", "format_string, /", func(t *Thread, a []Value) Value {
		s, l := t.str(a[0]), &List{}
		for s != "" {
			lit := t.text()
			field := None
			spec, conv := None, None
			t.step(1)
			for s != "" {
				i := strings.IndexAny(s, "{}")
				if i < 0 {
					lit.add(s)
					s = ""
					break
				}
				lit.add(s[:i])
				c := s[i]
				if i+1 < len(s) && s[i+1] == c {
					lit.put(c)
					s = s[i+2:]
					break
				}
				if c == '}' {
					t.raise(ValueError, "Single '}' encountered in format string")
				}
				s = s[i+1:]
				if s == "" {
					t.raise(ValueError, "Single '{' encountered in format string")
				}
				deep, j := 1, 0
				for ; j < len(s); j++ {
					if s[j] == '{' {
						deep++
					} else if s[j] == '}' {
						if deep--; deep == 0 {
							break
						}
					}
				}
				if deep > 0 {
					t.raise(ValueError, "expected '}' before end of string")
				}
				f := s[:j]
				s = s[j+1:]
				name, sp := f, ""
				in := 0
				for k := range len(f) {
					if f[k] == '[' {
						in++
					} else if f[k] == ']' {
						in--
					} else if in == 0 && (f[k] == ':' || f[k] == '!') {
						if name = f[:k]; f[k] == '!' {
							if k+1 >= len(f) {
								t.raise(ValueError, "end of string while looking for conversion specifier")
							}
							conv = f[k+1 : k+2]
							if rest := f[k+2:]; rest != "" {
								if rest[0] != ':' {
									t.raise(ValueError, "expected ':' after conversion specifier")
								}
								sp = rest[1:]
							}
						} else {
							sp = f[k+1:]
						}
						break
					}
				}
				field, spec = name, sp
				break
			}
			l.l = t.push(l.l, t.pair(lit.String(), field, spec, conv))
		}
		return t.iter(l)
	})
	m.fn("formatter_field_name_split", "field_name, /", func(t *Thread, a []Value) Value {
		s := t.str(a[0])
		i := strings.IndexAny(s, ".[")
		if i < 0 {
			i = len(s)
		}
		num := func(s string) Value {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil && s[0] != '-' && s[0] != '+' {
				return n
			}
			return s
		}
		l := &List{}
		for rest := s[i:]; rest != ""; {
			if rest[0] == '.' {
				j := strings.IndexAny(rest[1:], ".[")
				if j < 0 {
					j = len(rest) - 1
				}
				l.l = t.push(l.l, NewTuple(true, rest[1:1+j]))
				rest = rest[1+j:]
				continue
			}
			j := strings.IndexByte(rest, ']')
			if j < 0 {
				t.raise(ValueError, "Missing ']' in format string")
			}
			l.l = t.push(l.l, NewTuple(false, num(rest[1:j])))
			if rest = rest[j+1:]; rest != "" && rest[0] != '.' && rest[0] != '[' {
				t.raise(ValueError, "Only '.' or '[' may follow ']' in format field specifier")
			}
		}
		return NewTuple(num(s[:i]), t.iter(l))
	})

	m = library("_imp", nil)
	m.set("check_hash_based_pycs", "default")
	none := func(*Thread, []Value) Value { return None }
	for _, s := range []string{"acquire_lock", "release_lock"} {
		m.fn(s, "", none)
	}
	m.fn("lock_held", "", func(*Thread, []Value) Value { return false })
	m.fn("extension_suffixes", "", func(t *Thread, _ []Value) Value {
		return t.strs([]string{t.cat(".cpython-312-", t.in.Arch, "-linux-gnu.so"), ".abi3.so", ".so"})
	})
	m.fn("is_builtin", "name, /", func(t *Thread, a []Value) Value {
		if slices.Contains(builtinNames, t.str(a[0])) {
			return int64(1)
		}
		return int64(0)
	})
	m.fn("is_frozen", "name, /", func(t *Thread, a []Value) Value { return frozen[t.str(a[0])] })
	m.fn("is_frozen_package", "name, /", func(*Thread, []Value) Value { return false })
	m.fn("source_hash", "key, source", func(t *Thread, a []Value) Value {
		b := make([]byte, 8)
		putInt(b, uint64(hashTuple(1, func(int) int64 { return t.hashStr(t.copied(t.bytesOf(a[1]))) })), false)
		return Bytes(t.copied(b))
	})
	m.fn("_fix_co_filename", "code, path, /", none)

	m = library("gc", nil)
	for _, s := range []string{"DEBUG_STATS", "DEBUG_COLLECTABLE", "DEBUG_UNCOLLECTABLE", "DEBUG_SAVEALL"} {
		m.set(s, int64(1<<slices.Index([]string{"DEBUG_STATS", "DEBUG_COLLECTABLE", "DEBUG_UNCOLLECTABLE", "", "", "DEBUG_SAVEALL"}, s)))
	}
	m.set("DEBUG_LEAK", int64(38))
	m.init = func(_ *Thread, d *Dict) {
		d.SetStr("garbage", &List{})
		d.SetStr("callbacks", &List{})
	}
	m.fn("enable", "", func(t *Thread, _ []Value) Value { t.in.still = false; return None })
	m.fn("disable", "", func(t *Thread, _ []Value) Value { t.in.still = true; return None })
	m.fn("isenabled", "", func(t *Thread, _ []Value) Value { return !t.in.still })
	m.fn("get_debug", "", func(t *Thread, _ []Value) Value {
		if t.in.debug == nil {
			return int64(0)
		}
		return t.in.debug
	})
	m.fn("set_debug", "flags, /", func(t *Thread, a []Value) Value { t.in.debug = a[0]; return None })
	thresholds := func(t *Thread) []Value {
		if t.in.thresholds == nil {
			return []Value{int64(700), int64(10), int64(10)}
		}
		return t.in.thresholds
	}
	m.fn("get_threshold", "", func(t *Thread, _ []Value) Value { return NewTuple(thresholds(t)...) })
	m.fn("set_threshold", "*thresholds", func(t *Thread, a []Value) Value {
		l := slices.Clone(thresholds(t))
		for i, v := range a[0].(*Tuple).l[:min(len(a[0].(*Tuple).l), 3)] {
			l[i] = t.index(v)
		}
		t.in.thresholds = l
		return None
	})
	m.fn("collect", "generation=", func(t *Thread, _ []Value) Value {
		t.sweep()
		return int64(0)
	})
	m.fn("freeze", "", none)
	m.fn("unfreeze", "", none)
	m.fn("get_freeze_count", "", func(*Thread, []Value) Value { return int64(0) })
	m.fn("get_count", "", func(t *Thread, _ []Value) Value {
		return NewTuple((t.in.steps+int64(t.ticks))%700, t.in.steps/700%10, t.in.steps/7000%10)
	})
	m.fn("get_stats", "", func(t *Thread, _ []Value) Value {
		l := &List{}
		for i, n := range []int64{40, 3, 1} {
			d := NewDict()
			d.SetStr("collections", n+t.in.steps/70000>>(3*i))
			d.SetStr("collected", int64(200>>i))
			d.SetStr("uncollectable", int64(0))
			l.l = t.push(l.l, d)
		}
		return l
	})
	reached := func(t *Thread) []Value {
		var l []Value
		t.in.walk(&weigher{most: maxMemory, t: t, each: func(v Value) {
			switch v.(type) {
			case *Object, *Dict, *List, *Tuple, *Function, *Type, *Module, *Set, *cell:
				l = t.push(l, v)
			}
		}})
		return l
	}
	m.fn("get_objects", "generation=", func(t *Thread, _ []Value) Value { return &List{l: reached(t)} })
	m.fn("is_tracked", "obj, /", func(t *Thread, a []Value) Value {
		switch a[0].(type) {
		case *Object, *Dict, *List, *Tuple, *Function, *Type, *Module, *Set:
			return true
		}
		return false
	})
	m.fn("is_finalized", "obj, /", func(*Thread, []Value) Value { return false })
	m.fn("get_referents", "*objs", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, v := range a[0].(*Tuple).l {
			switch x := v.(type) {
			case *List:
				l.l = t.push(l.l, x.l...)
			case *Tuple:
				l.l = t.push(l.l, x.l...)
			case *Dict:
				t.eachItem(x, func(k, v Value) { l.l = t.push(l.l, k, v) })
			case *Object:
				if x.dict != nil {
					l.l = t.push(l.l, x.dict)
				}
				l.l = t.push(l.l, x.cls)
			}
		}
		return l
	})
	m.fn("get_referrers", "*objs", func(t *Thread, a []Value) Value {
		l := &List{}
		for _, v := range reached(t) {
			t.step(4)
			has := func(x Value) bool {
				return slices.ContainsFunc(a[0].(*Tuple).l, func(o Value) bool { return is(o, x) })
			}
			found := false
			switch x := v.(type) {
			case *List:
				found = slices.ContainsFunc(x.l, has)
			case *Tuple:
				found = slices.ContainsFunc(x.l, has)
			case *Dict:
				t.eachItem(x, func(_, v Value) { found = found || has(v) })
			case *Object:
				found = x.dict != nil && has(x.dict)
			}
			if found {
				l.l = t.push(l.l, v)
			}
		}
		return l
	})

	m = library("atexit", nil)
	m.raw("register", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) == 0 {
			t.raise(TypeError, "register() takes at least 1 argument (0 given)")
		}
		if !t.callable(a[0]) {
			t.raise(TypeError, "the first argument must be callable")
		}
		t.in.atexit = append(t.in.atexit, exitHook{a[0], t.clone(a[1:]), kw})
		return a[0]
	})
	m.fn("unregister", "func, /", func(t *Thread, a []Value) Value {
		t.in.atexit = slices.DeleteFunc(t.in.atexit, func(h exitHook) bool { return t.eq(h.f, a[0]) })
		return None
	})
	m.fn("_clear", "", func(t *Thread, _ []Value) Value { t.in.atexit = nil; return None })
	m.fn("_ncallbacks", "", func(t *Thread, _ []Value) Value { return int64(len(t.in.atexit)) })
	m.fn("_run_exitfuncs", "", func(t *Thread, _ []Value) Value {
		for len(t.in.atexit) > 0 {
			h := t.in.atexit[len(t.in.atexit)-1]
			t.in.atexit = t.in.atexit[:len(t.in.atexit)-1]
			t.call(h.f, h.a, h.kw)
		}
		return None
	})

	m = library("errno", nil)
	m.constants("errno")
	codes := NewDict()
	for l := range strings.Lines(constText) {
		if s, ok := strings.CutPrefix(l, "errno "); ok {
			k, v, _ := strings.Cut(strings.TrimSpace(s), " ")
			n, _ := strconv.ParseInt(v, 10, 64)
			if n > 0 && !slices.Contains([]string{"EWOULDBLOCK", "EDEADLOCK", "ENOTSUP"}, k) {
				codes.put(n, n, k)
			}
		}
	}
	m.init = func(t *Thread, d *Dict) { d.SetStr("errorcode", t.copyOf(codes)) }

	pw := func(f []string) Value {
		if len(f) < 7 {
			f = append(f, make([]string, 7)...)
		}
		return passwdT.record(f[0], f[1], number(f[2], 0), number(f[3], 0), f[4], f[5], f[6])
	}
	m = library("pwd", nil)
	m.set("struct_passwd", passwdT)
	m.fn("getpwall", "", func(t *Thread, _ []Value) Value {
		l := &List{}
		for _, f := range t.accounts("/etc/passwd") {
			l.l = t.push(l.l, pw(f))
		}
		return l
	})
	m.fn("getpwnam", "name, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[0], "getpwnam", 1)
		for _, f := range t.accounts("/etc/passwd") {
			if f[0] == s {
				return pw(f)
			}
		}
		t.throw(newExc(KeyError, t.cat("getpwnam(): name not found: ", t.quote(s))))
		return nil
	})
	m.fn("getpwuid", "uidobj, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		for _, f := range t.accounts("/etc/passwd") {
			if number(f[2], -1) == n {
				return pw(f)
			}
		}
		t.throw(newExc(KeyError, t.sprintf("getpwuid(): uid not found: %d", n)))
		return nil
	})
	gr := func(t *Thread, f []string) Value {
		var l []string
		if f[3] != "" {
			l = t.parts(f[3], ",", -1)
		}
		return groupT.record(f[0], f[1], number(f[2], 0), t.strs(l))
	}
	m = library("grp", nil)
	m.set("struct_group", groupT)
	m.fn("getgrall", "", func(t *Thread, _ []Value) Value {
		l := &List{}
		for _, f := range t.accounts("/etc/group") {
			l.l = t.push(l.l, gr(t, f))
		}
		return l
	})
	m.fn("getgrnam", "name", func(t *Thread, a []Value) Value {
		for _, f := range t.accounts("/etc/group") {
			if f[0] == t.str(a[0]) {
				return gr(t, f)
			}
		}
		t.throw(newExc(KeyError, t.cat("getgrnam(): name not found: ", t.repr(a[0]))))
		return nil
	})
	m.fn("getgrgid", "id", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		for _, f := range t.accounts("/etc/group") {
			if number(f[2], -1) == n {
				return gr(t, f)
			}
		}
		t.throw(newExc(KeyError, t.sprintf("getgrgid(): gid not found: %d", n)))
		return nil
	})
	sp := func(f []string) Value {
		if len(f) < 9 {
			f = append(f, make([]string, 9)...)
		}
		l := make([]Value, 9)
		l[0], l[1] = f[0], f[1]
		for i, s := range f[2:9] {
			l[2:][i] = number(s, -1)
		}
		return spwdT.record(l...)
	}
	m = library("spwd", nil)
	m.set("struct_spwd", spwdT)
	m.fn("getspall", "", func(t *Thread, _ []Value) Value {
		l := &List{}
		for _, f := range t.accounts("/etc/shadow") {
			l.l = t.push(l.l, sp(f))
		}
		return l
	})
	m.fn("getspnam", "arg, /", func(t *Thread, a []Value) Value {
		for _, f := range t.accounts("/etc/shadow") {
			if f[0] == t.str(a[0]) {
				return sp(f)
			}
		}
		t.throw(newExc(KeyError, "getspnam(): name not found"))
		return nil
	})

	m = library("resource", nil)
	m.constants("resource")
	m.set("error", OSError)
	m.set("struct_rusage", usageT)
	m.fn("getrusage", "who, /", func(t *Thread, a []Value) Value {
		if n := t.index(a[0]); n == -1 {
			return t.usage(0.002)
		} else if n != 0 && n != 1 {
			t.raise(ValueError, "invalid who parameter")
		}
		return t.usage(t.cpuTime().Seconds())
	})
	limits := map[int64][2]int64{3: {8 << 20, -1}, 4: {0, -1}, 6: {1 << 20, 1 << 20}, 7: {1024, 1 << 20}, 8: {4125 << 20, 4125 << 20}, 11: {1 << 20, 1 << 20}, 12: {819200, 819200}, 13: {0, 0}, 14: {0, 0}}
	get := func(t *Thread, v Value) (int64, [2]int64) {
		n := t.index(v)
		if n < 0 || n > 15 {
			t.raise(ValueError, "invalid resource specified")
		}
		if l, ok := t.in.limits[n]; ok {
			return n, l
		}
		if l, ok := limits[n]; ok {
			return n, l
		}
		return n, [2]int64{-1, -1}
	}
	m.fn("getrlimit", "resource, /", func(t *Thread, a []Value) Value {
		_, l := get(t, a[0])
		return NewTuple(l[0], l[1])
	})
	set := func(t *Thread, n int64, old [2]int64, v Value) {
		l := t.list(v)
		if len(l) != 2 {
			t.raise(ValueError, "expected a tuple of 2 integers")
		}
		lo, hi := t.index(l[0]), t.index(l[1])
		if uint64(lo) > uint64(hi) {
			t.raise(ValueError, "current limit exceeds maximum limit")
		}
		if uint64(hi) > uint64(old[1]) && t.in.os.Sh.User.UID != 0 {
			t.raise(ValueError, "not allowed to raise maximum limit")
		}
		if t.in.limits == nil {
			t.in.limits = map[int64][2]int64{}
		}
		t.in.limits[n] = [2]int64{lo, hi}
	}
	m.fn("setrlimit", "resource, limits, /", func(t *Thread, a []Value) Value {
		n, old := get(t, a[0])
		set(t, n, old, a[1])
		return None
	})
	m.fn("prlimit", "pid, resource, limits=, /", func(t *Thread, a []Value) Value {
		n, old := get(t, a[1])
		if a[2] != nil && a[2] != None {
			set(t, n, old, a[2])
		}
		return NewTuple(old[0], old[1])
	})
	m.fn("getpagesize", "", func(*Thread, []Value) Value { return int64(4096) })

	m = library("syslog", nil)
	m.constants("syslog")
	for _, s := range []string{"openlog", "closelog"} {
		m.raw(s, func(*Thread, []Value, *Kw) Value { return None })
	}
	m.fn("syslog", "priority, message=, /", none)
	m.fn("setlogmask", "maskpri, /", func(*Thread, []Value) Value { return int64(255) })
	m.fn("LOG_MASK", "pri, /", func(t *Thread, a []Value) Value { return int64(1) << (t.index(a[0]) & 63) })
	m.fn("LOG_UPTO", "pri, /", func(t *Thread, a []Value) Value { return int64(1)<<(t.index(a[0])&63+1) - 1 })

	m = library("_locale", nil)
	m.constants("_locale")
	m.set("Error", excType("locale.Error", ExceptionT))
	m.fn("setlocale", "category, locale=, /", func(t *Thread, a []Value) Value {
		if a[1] == nil || a[1] == None {
			return "C.UTF-8"
		}
		s := t.str(a[1])
		if s == "" {
			return "C.UTF-8"
		}
		if !slices.Contains([]string{"C", "POSIX", "C.UTF-8", "C.utf8", "en_US.UTF-8", "en_US.utf8"}, s) {
			v, _ := natives["_locale"].d.Str("Error")
			t.raise(v.(*Type), "unsupported locale setting")
		}
		return s
	})
	m.fn("localeconv", "", func(*Thread, []Value) Value {
		d := NewDict()
		for _, k := range []string{"int_curr_symbol", "currency_symbol", "mon_decimal_point", "mon_thousands_sep", "positive_sign", "negative_sign", "thousands_sep"} {
			d.SetStr(k, "")
		}
		d.SetStr("decimal_point", ".")
		d.SetStr("grouping", &List{})
		d.SetStr("mon_grouping", &List{})
		for _, k := range []string{"int_frac_digits", "frac_digits", "p_cs_precedes", "p_sep_by_space", "n_cs_precedes", "n_sep_by_space", "p_sign_posn", "n_sign_posn"} {
			d.SetStr(k, int64(127))
		}
		return d
	})
	m.fn("getencoding", "", func(*Thread, []Value) Value { return "UTF-8" })
	m.fn("nl_langinfo", "key, /", func(t *Thread, a []Value) Value {
		if n, ok := natives["_locale"].d.Str("CODESET"); ok && t.eq(n, a[0]) {
			return "UTF-8"
		}
		return ""
	})
	m.fn("strcoll", "os1, os2, /", func(t *Thread, a []Value) Value { return int64(strings.Compare(t.str(a[0]), t.str(a[1]))) })
	m.fn("strxfrm", "string, /", func(_ *Thread, a []Value) Value { return a[0] })
	for _, s := range []string{"gettext", "dgettext", "dcgettext", "textdomain", "bindtextdomain", "bind_textdomain_codeset"} {
		m.fn(s, "*args", func(_ *Thread, a []Value) Value {
			l := a[0].(*Tuple).l
			if s == "gettext" && len(l) > 0 {
				return l[0]
			}
			if s == "dgettext" && len(l) > 1 {
				return l[1]
			}
			return None
		})
	}

	m = library("_opcode", nil)
	m.fn("stack_effect", "opcode, oparg=, /, *, jump=", func(*Thread, []Value) Value { return int64(0) })
	m.fn("is_valid", "opcode", func(*Thread, []Value) Value { return true })
	m.fn("get_specialization_stats", "", none)
	m.fn("get_executor", "*, code, offset", none)

	m = library("_crypt", nil)
	m.fn("crypt", "word, salt, /", func(t *Thread, a []Value) Value {
		word, ok := base(a[0]).(string)
		salt, too := base(a[1]).(string)
		if !ok || !too {
			t.raise(TypeError, "crypt() arguments must be str")
		}
		h, ok := unix.Crypt(t.in.os.Ctx, word, salt)
		if !ok {
			t.check(syscall.EINVAL)
		}
		return h
	})

	// warnings does without this one, and what asks for it wants the same functions.
	m = library("_warnings", nil)
	for _, s := range []string{"warn", "warn_explicit"} {
		m.raw(s, func(t *Thread, a []Value, kw *Kw) Value {
			return t.call(t.getattr(t.importAll("warnings"), s), a, kw)
		})
	}

	m = library("faulthandler", nil)
	m.raw("enable", func(t *Thread, _ []Value, _ *Kw) Value { t.in.faults = true; return None })
	m.raw("disable", func(t *Thread, _ []Value, _ *Kw) Value { was := t.in.faults; t.in.faults = false; return was })
	m.raw("is_enabled", func(t *Thread, _ []Value, _ *Kw) Value { return t.in.faults })
	for _, s := range []string{"register", "unregister", "dump_traceback_later", "cancel_dump_traceback_later"} {
		m.raw(s, func(*Thread, []Value, *Kw) Value { return None })
	}
	m.raw("dump_traceback", func(t *Thread, _ []Value, _ *Kw) Value {
		s := t.text()
		s.add(t.sprintf("Current thread 0x%016x (most recent call first):\n", t.ident(t.id)))
		for f := t.frame; f != nil; f = f.back {
			s.add(t.sprintf("  File \"%s\", line %d in %s\n", f.code.src.name, f.place().line, f.code.name))
		}
		_, err := t.in.os.Write(2, t.octets(s.String()))
		t.check(err)
		return None
	})

	m = library("_tracemalloc", nil)
	m.fn("start", "nframe=, /", func(t *Thread, _ []Value) Value { t.in.tracing = true; return None })
	m.fn("stop", "", func(t *Thread, _ []Value) Value { t.in.tracing = false; return None })
	m.fn("is_tracing", "", func(t *Thread, _ []Value) Value { return t.in.tracing })
	m.fn("get_traced_memory", "", func(t *Thread, _ []Value) Value {
		if !t.in.tracing {
			return NewTuple(int64(0), int64(0))
		}
		n := t.in.weigh(maxMemory) / 4
		return NewTuple(n, max(n, t.in.used/4))
	})
	m.fn("clear_traces", "", none)
	m.fn("reset_peak", "", none)
	m.fn("get_traceback_limit", "", func(*Thread, []Value) Value { return int64(1) })
	m.fn("get_tracemalloc_memory", "", func(*Thread, []Value) Value { return int64(28672) })
	m.fn("_get_traces", "", func(*Thread, []Value) Value { return &List{} })
	m.fn("_get_object_traceback", "obj, /", none)

	m = library("_uuid", nil)
	m.set("has_uuid_generate_time_safe", int64(1))
	m.fn("generate_time_safe", "", func(t *Thread, _ []Value) Value {
		var b [16]byte
		unix.Random(b[8:])
		n := uint64(t.in.Now().UnixNano()/100) + 0x01b21dd213814000
		putInt(b[0:4], n, true)
		putInt(b[4:6], n>>32, true)
		putInt(b[6:8], n>>48&0xfff|0x1000, true)
		b[8] = b[8]&0x3f | 0x80
		if s, ok := t.fileText("/sys/class/net/eth0/address"); ok {
			for i := range 6 {
				if x, err := strconv.ParseUint(s[min(3*i, len(s)):min(3*i+2, len(s))], 16, 8); err == nil {
					b[10+i] = byte(x)
				}
			}
		} else {
			b[10] |= 1
		}
		return NewTuple(Bytes(t.copied(b[:])), None)
	})
}

// readFile is a file of the machine, which can be as large as a visitor could make it.
func (t *Thread) readFile(name string) ([]byte, error) {
	if i, err := t.in.os.FS().Stat(name); err == nil {
		n := i.Size
		if n == vfs.Measured {
			n = i.Len()
		}
		t.sized(int(min(n, maxOne+1)))
	}
	return t.in.os.FS().ReadFile(name)
}

func (t *Thread) fileText(name string) (string, bool) {
	b, err := t.readFile(name)
	return t.copied(b), err == nil
}
