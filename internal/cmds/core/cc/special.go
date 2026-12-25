package cc

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

// native is a call of something that the library here has and headers do not tell of.
func (p *parser) native(name string, t *typ, at place, args ...*node) *node {
	s := p.builtins[name]
	if s == nil {
		s = &sym{name: name, what: isFunc, global: true, fixed: true, t: &typ{kind: kFunc, of: t, old: true}}
		if p.builtins == nil {
			p.builtins = map[string]*sym{}
		}
		p.builtins[name] = s
	}
	f := p.node(nVar, s.t, at)
	f.s = s
	a := p.node(nAddr, pointer(s.t), at)
	a.a = f
	x := p.node(nCall, t, at)
	x.a, x.l = a, args
	return x
}

func (p *parser) arguments() (l []*node, end place) {
	open := p.tok.at
	if !p.want("(", "expected ‘(’") {
		return nil, open
	}
	for !p.is(")") {
		if p.typeAt(p.tok) {
			n := p.node(nZero, p.typeName(), p.tok.at)
			l = append(l, n)
		} else {
			l = append(l, p.value(p.assign()))
		}
		if !p.is(",") {
			break
		}
		p.advance()
	}
	end = p.tok.at
	p.closing(")", open)
	return l, end
}

// special reads names that mean something without a declaration.
func (p *parser) special(t token) *node {
	at := t.at
	switch t.s {
	case "__func__", "__FUNCTION__", "__PRETTY_FUNCTION__":
		p.advance()
		s := ""
		if p.fn != nil {
			s = p.fn.s.name
		}
		n := p.node(nText, array(charT, int64(len(s))+1), at)
		n.word, n.s = s, p.literal(s, 1)
		return n
	case "_Generic":
		return p.generic()
	case "__builtin_va_arg":
		p.advance()
		open := p.tok.at
		p.want("(", "expected ‘(’")
		a := p.value(p.assign())
		p.want(",", "expected ‘,’")
		u := p.typeName()
		p.closing(")", open)
		x := p.node(nVaArg, u.plain(), at)
		x.a = a
		if a.isBad() || a.t.kind != kPtr {
			if !a.isBad() {
				p.say(a.at, "error", "first argument to ‘va_arg’ not of type ‘va_list’")
			}
			return p.bad(at)
		}
		return x
	case "__builtin_offsetof":
		p.advance()
		open := p.tok.at
		p.want("(", "expected ‘(’")
		u := p.typeName()
		p.want(",", "expected ‘,’")
		zero := p.num(0, longT, at)
		n := p.deref(p.cast(zero, pointer(u)), at, "unary *")
		if p.tok.kind == name && !n.isBad() {
			n = p.member(n, p.tok.s, p.tok.at)
			p.advance()
			n = p.postfix(n)
		} else {
			p.fail("expected identifier")
		}
		p.closing(")", open)
		if n.isBad() {
			return n
		}
		if v, _, ok := p.fixedPlace(n); ok {
			return p.num(v, sizeType, at)
		}
		x := p.node(nAddr, pointer(n.t), at)
		x.a = n
		return p.cast(x, sizeType)
	case "__builtin_types_compatible_p":
		p.advance()
		open := p.tok.at
		p.want("(", "expected ‘(’")
		a := p.typeName()
		p.want(",", "expected ‘,’")
		b := p.typeName()
		p.closing(")", open)
		return p.num(flag(p.same(a.plain(), b.plain())), intT, at)
	case "__builtin_choose_expr", "__builtin_expect", "__builtin_constant_p", "__builtin_expect_with_probability", "__builtin_assume_aligned", "__builtin_object_size", "__builtin_dynamic_object_size",
		"__builtin_va_start", "__builtin_va_end", "__builtin_va_copy", "__builtin_unreachable", "__builtin_trap", "__builtin_isnan", "__builtin_isinf", "__builtin_inf", "__builtin_inff", "__builtin_huge_val", "__builtin_huge_valf", "__builtin_nan", "__builtin_nanf",
		"__builtin_add_overflow", "__builtin_sub_overflow", "__builtin_mul_overflow", "__builtin_bswap16", "__builtin_signbit", "__builtin_isfinite", "__builtin_prefetch", "__builtin_cpu_init", "__builtin_cpu_supports", "__builtin_cpu_is",
		"__builtin_isgreater", "__builtin_isless", "__builtin_isunordered", "__builtin_isnormal", "__builtin_isinf_sign":
		p.advance()
		if !p.is("(") {
			return nil
		}
		l, end := p.arguments()
		for _, a := range l {
			if a.isBad() {
				return p.bad(at)
			}
		}
		n := p.builtin(t.s, l, at)
		if n != nil && end.line == at.line {
			n.hi = max(n.hi, end.col+1)
		}
		return n
	}
	if strings.HasPrefix(t.s, "__sync_") || strings.HasPrefix(t.s, "__atomic_") {
		p.advance()
		l, _ := p.arguments()
		for _, a := range l {
			if a.isBad() {
				return p.bad(at)
			}
		}
		return p.atomic(t.s, l, at)
	}
	if s, ok := strings.CutPrefix(t.s, "__builtin_"); ok {
		if d := p.find(t.s); d != nil {
			return nil
		}
		d := p.library(t.s)
		if d == nil {
			d = p.library(s)
		}
		if d == nil {
			p.lacks(t.s)
			p.advance()
			if p.is("(") {
				l, _ := p.arguments()
				return p.native(t.s, longT, at, l...)
			}
			return p.bad(at)
		}
		p.advance()
		n := p.node(nVar, d.t, at)
		n.s = d
		return n
	}
	return nil
}

func (p *parser) builtin(name string, l []*node, at place) *node {
	need := func(n int) bool {
		if len(l) >= n {
			return true
		}
		p.sayf(at, "too few arguments to function ‘%s’", name)
		return false
	}
	zero := p.num(0, intT, at)
	switch name {
	case "__builtin_choose_expr":
		if !need(3) {
			return p.bad(at)
		}
		return pick(l[0].i != 0, l[1], l[2])
	case "__builtin_expect", "__builtin_expect_with_probability":
		if !need(2) {
			return p.bad(at)
		}
		return p.cast(l[0], longT)
	case "__builtin_constant_p":
		if !need(1) {
			return p.bad(at)
		}
		return p.num(flag(l[0].op == nNum || l[0].op == nReal || l[0].op == nText), intT, at)
	case "__builtin_assume_aligned":
		if !need(1) {
			return p.bad(at)
		}
		return p.cast(l[0], voidPtr)
	case "__builtin_object_size", "__builtin_dynamic_object_size":
		return p.num(-1, sizeType, at)
	case "__builtin_va_start", "__builtin_va_copy":
		if !need(2) {
			return p.bad(at)
		}
		if l[0].t.kind != kPtr {
			p.sayf(l[0].at, "incompatible type for argument 1 of ‘%s’", name)
			return p.bad(at)
		}
		to := p.deref(p.cast(l[0], pointer(voidPtr)), at, "unary *")
		from := p.node(nMissing, voidPtr, at)
		from.word = "varargs"
		if name == "__builtin_va_copy" {
			from = p.deref(p.cast(l[1], pointer(voidPtr)), at, "unary *")
		} else if p.fn == nil || !p.fn.s.t.dots {
			p.say(at, "error", "‘va_start’ used in function with fixed arguments")
			return p.bad(at)
		}
		x := p.node(nSet, voidPtr, at)
		x.a, x.b = to, from
		return p.castTo(x, voidT, at)
	case "__builtin_va_end", "__builtin_prefetch", "__builtin_cpu_init":
		return p.castTo(zero, voidT, at)
	case "__builtin_unreachable", "__builtin_trap":
		return p.native("__builtin_trap", voidT, at)
	case "__builtin_inf", "__builtin_huge_val", "__builtin_inff", "__builtin_huge_valf", "__builtin_nan", "__builtin_nanf":
		n := p.node(nReal, pick(strings.HasSuffix(name, "f") && name != "__builtin_inf", floatT, doubleT), at)
		if n.f = math.Inf(1); strings.Contains(name, "nan") {
			n.f = math.NaN()
		}
		return n
	case "__builtin_isnan", "__builtin_isinf", "__builtin_isinf_sign", "__builtin_isfinite", "__builtin_signbit", "__builtin_isnormal":
		if !need(1) {
			return p.bad(at)
		}
		return p.native(name, intT, at, p.cast(l[0], doubleT))
	case "__builtin_isgreater", "__builtin_isless":
		if !need(2) {
			return p.bad(at)
		}
		return p.binary(pick(name == "__builtin_isless", "<", ">"), l[0], l[1], at)
	case "__builtin_isunordered":
		if !need(2) {
			return p.bad(at)
		}
		return p.binary("|", p.binary("!=", l[0], l[0], at), p.binary("!=", l[1], l[1], at), at)
	case "__builtin_add_overflow", "__builtin_sub_overflow", "__builtin_mul_overflow":
		if !need(3) {
			return p.bad(at)
		}
		if l[2].t.kind != kPtr || !l[0].t.whole() || !l[1].t.whole() {
			p.sayf(l[2].at, "argument 3 in call to function ‘%s’ does not have pointer to integral type", name)
			return p.bad(at)
		}
		of := l[2].t.of
		return p.native("__overflow", intT, at, p.num(int64(name[10]), intT, at), p.cast(l[0], longT), p.num(flag(l[0].t.unsigned()), intT, at), p.cast(l[1], longT), p.num(flag(l[1].t.unsigned()), intT, at),
			l[2], p.num(of.width(), intT, at), p.num(flag(of.unsigned()), intT, at))
	case "__builtin_bswap16":
		if !need(1) {
			return p.bad(at)
		}
		return p.native("__bswap16", ushortT, at, p.cast(l[0], ushortT))
	case "__builtin_cpu_supports", "__builtin_cpu_is":
		if !need(1) || l[0].op != nText {
			return zero
		}
		return p.native("__cpu_has", intT, at, l[0])
	}
	return p.bad(at)
}

// atomic makes the operations that other threads do not see half done. None of them is ever seen so here.
func (p *parser) atomic(name string, l []*node, at place) *node {
	zero := p.castTo(p.num(0, intT, at), voidT, at)
	op := strings.TrimPrefix(strings.TrimPrefix(name, "__sync_"), "__atomic_")
	if op == "synchronize" || strings.HasSuffix(op, "_fence") {
		return zero
	}
	if strings.HasSuffix(op, "lock_free") {
		return p.num(1, intT, at)
	}
	if len(l) == 0 || l[0].t.kind != kPtr {
		p.sayf(at, "too few arguments to function ‘%s’", name)
		return p.bad(at)
	}
	to := p.deref(l[0], at, "unary *")
	if to.isBad() {
		return to
	}
	to = p.lvalue(to)
	arg := func(i int) *node {
		if i >= len(l) {
			return p.num(0, intT, at)
		}
		return l[i]
	}
	word := strings.TrimSuffix(strings.TrimSuffix(op, "_n"), "_explicit")
	ops := map[string]string{"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}
	through := func(i int) *node { return p.lvalue(p.deref(arg(i), at, "unary *")) }
	set := func(a, b *node) *node {
		x := p.node(nSet, a.t.plain(), at)
		x.a, x.b = a, p.as(b, a.t)
		return x
	}
	if o := ops[strings.TrimPrefix(word, "fetch_and_")]; o != "" && strings.HasPrefix(word, "fetch_and_") {
		return p.setOp(nPost, o, to, arg(1), at)
	}
	if o := ops[strings.TrimPrefix(word, "fetch_")]; o != "" && strings.HasPrefix(word, "fetch_") {
		return p.setOp(nPost, o, to, arg(1), at)
	}
	for _, end := range []string{"_and_fetch", "_fetch"} {
		if o := ops[strings.TrimSuffix(word, end)]; o != "" && strings.HasSuffix(word, end) {
			return p.setOp(nSetOp, o, to, arg(1), at)
		}
	}
	size := p.num(to.t.width(), intT, at)
	switch word {
	case "load":
		if strings.HasSuffix(op, "_n") {
			return p.value(to)
		}
		return p.castTo(set(through(1), to), voidT, at)
	case "store":
		return p.castTo(set(to, pick(strings.HasSuffix(op, "_n"), arg(1), nil2(func() *node { return through(1) }))), voidT, at)
	case "clear", "lock_release":
		return p.castTo(set(to, p.num(0, intT, at)), voidT, at)
	case "test_and_set":
		return p.native("__swap", boolT, at, l[0], p.num(1, intT, at), p.num(1, intT, at))
	case "lock_test_and_set", "exchange":
		if to.t.lies() {
			break
		}
		return p.cast(p.native("__swap", longT, at, l[0], p.cast(arg(1), longT), size), to.t.plain())
	case "bool_compare_and_swap", "val_compare_and_swap":
		return p.cast(p.native("__cas", longT, at, l[0], p.cast(arg(1), longT), p.cast(arg(2), longT), size, p.num(flag(word[0] == 'b'), intT, at)), pick(word[0] == 'b', boolT, to.t.plain()))
	case "compare_exchange":
		v := arg(2)
		if !strings.HasSuffix(op, "_n") {
			v = p.value(through(2))
		}
		return p.native("__casx", boolT, at, l[0], arg(1), p.cast(v, longT), size)
	}
	p.lacks(name)
	return p.native(name, longT, at)
}

func nil2(f func() *node) *node { return f() }

// lvalue is n without const.
func (p *parser) lvalue(n *node) *node {
	if n.isBad() || !n.t.con {
		return n
	}
	c := *n
	c.t = n.t.plain()
	return &c
}

func (p *parser) generic() *node {
	at := p.tok.at
	p.advance()
	open := p.tok.at
	p.want("(", "expected ‘(’")
	x := p.value(p.assign())
	var got, other *node
	for p.is(",") {
		p.advance()
		if p.word("default") {
			p.advance()
			p.want(":", "expected ‘:’")
			other = p.assign()
			continue
		}
		t := p.typeName()
		p.want(":", "expected ‘:’")
		n := p.assign()
		if got == nil && !x.isBad() && p.same(t.plain(), x.t.plain()) && (t.kind != kPtr || t.of.con == x.t.of.con) {
			got = n
		}
	}
	p.closing(")", open)
	if got == nil {
		got = other
	}
	if got == nil {
		if !x.isBad() {
			p.sayf(x.at, "‘_Generic’ selector of type ‘%s’ is not compatible with any association", x.t.bare())
		}
		return p.bad(at)
	}
	return got
}

// implied is a function that is called without a declaration.
func (p *parser) implied(t token) *sym {
	flag := "implicit-function-declaration"
	msg := "implicit declaration of function ‘" + t.s + "’"
	of := builtInNames[t.s]
	h := hint{marks: []place{t.at}}
	if of == "" {
		l := func() []string { return p.names(func(s *sym) bool { return s.what == isFunc && !s.implicit }) }
		if s := p.nearest(t.s, l); s != "" {
			msg += "; did you mean ‘" + s + "’?"
			h.put, h.at = s, t.at
		}
	}
	told := p.warned(t.at, flag, msg, h)
	s := &sym{name: t.s, what: isFunc, global: true, at: t.at, implicit: true, t: &typ{kind: kFunc, size: 1, align: 1, of: intT, old: true}}
	if of != "" {
		if told {
			p.header(t.at, of, t.s)
		}
		if d := p.library(t.s); d != nil {
			odd := !p.same(d.t.of, intT) || d.t.dots
			for _, a := range d.t.params {
				odd = odd || a.t.whole() && a.t.size < 4 || a.t.kind == kFloat
			}
			s.t, s.fixed, s.implicit = d.t, true, false
			if odd && told {
				p.warn(t.at, "builtin-declaration-mismatch", "incompatible implicit declaration of built-in function ‘"+t.s+"’")
				p.say(t.at, "note", "include ‘<"+of+">’ or provide a declaration of ‘"+t.s+"’")
			}
		}
	}
	p.scopes[0].names[t.s] = s
	return s
}

// builtInOnly are the functions that no header has.
const builtInOnly = `int __builtin_popcount(unsigned), __builtin_popcountl(unsigned long), __builtin_popcountll(unsigned long long), __builtin_clz(unsigned), __builtin_clzl(unsigned long), __builtin_clzll(unsigned long long),
	__builtin_ctz(unsigned), __builtin_ctzl(unsigned long), __builtin_ctzll(unsigned long long), __builtin_parity(unsigned), __builtin_parityl(unsigned long), __builtin_parityll(unsigned long long);
unsigned __builtin_bswap32(unsigned);
unsigned long __builtin_bswap64(unsigned long);
void *__builtin_alloca(unsigned long), *__builtin_return_address(unsigned), *__builtin_frame_address(unsigned);
`

// library is a function that the compiler knows itself.
func (p *parser) library(name string) *sym {
	if p.known0 == nil {
		q := &parser{prep: &prep{diag: newDiag(context.Background()), once: map[string]bool{}, now: p.now}, unit: &unit{texts: map[string]*sym{}}}
		q.quiet = true
		q.predefine(nil)
		q.enter("<built-in>", "#define _GNU_SOURCE\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <strings.h>\n#include <math.h>\n#include <ctype.h>\n#include <unistd.h>\n"+builtInOnly, true, place{})
		q.scopes = []*scope{{names: map[string]*sym{}, tags: map[string]*typ{}}}
		q.advance()
		for q.tok.kind != eof {
			q.external()
		}
		p.known0 = q.scopes[0].names
	}
	if s := p.known0[name]; s != nil && s.what == isFunc {
		return s
	}
	return nil
}

func (p *parser) names(of func(*sym) bool) (l []string) {
	for i := len(p.scopes) - 1; i >= 0; i-- {
		for j := len(p.scopes[i].order) - 1; j >= 0; j-- {
			if s := p.scopes[i].order[j]; of(s) {
				l = append(l, s.name)
			}
		}
	}
	return l
}

func (p *parser) unknownType(t token) {
	if p.err {
		return
	}
	msg := "unknown type name ‘" + t.s + "’"
	h := hint{marks: []place{t.at}}
	if of := typeHeader[t.s]; of != "" {
		p.say(t.at, "error", msg)
		if of != "-" {
			p.header1(t.at, "‘"+t.s+"’ is defined in header ‘<"+of+">’; did you forget to ‘#include <"+of+">’?", of)
		}
		return
	}
	list := func() []string {
		l := p.names(func(s *sym) bool { return s.what == isType })
		for _, w := range slices.Sorted(maps.Keys(typeWords)) {
			if !strings.HasPrefix(w, "_") {
				l = append(l, w)
			}
		}
		return l
	}
	if s := p.nearest(t.s, list); s != "" {
		msg += "; did you mean ‘" + s + "’?"
		h.put, h.at = s, t.at
	}
	p.show(t.at, "error", msg, h)
}

var typeHeader = map[string]string{"bool": "stdbool.h", "uint8_t": "stdint.h", "uint16_t": "stdint.h", "uint32_t": "stdint.h", "uint64_t": "stdint.h", "int8_t": "stdint.h", "int16_t": "stdint.h", "int32_t": "stdint.h", "int64_t": "stdint.h", "size_t": "stddef.h", "uintptr_t": "stdint.h", "intptr_t": "stdint.h", "FILE": "stdio.h", "va_list": "stdarg.h", "ptrdiff_t": "stddef.h", "wchar_t": "stddef.h"}

var nameHeader = map[string]string{"NULL": "stddef.h", "true": "stdbool.h", "false": "stdbool.h", "INT_MAX": "limits.h", "INT_MIN": "limits.h", "UINT_MAX": "limits.h", "LONG_MAX": "limits.h", "LONG_MIN": "limits.h", "CHAR_BIT": "limits.h", "CHAR_MAX": "limits.h", "errno": "errno.h", "EOF": "stdio.h", "stdin": "stdio.h", "stdout": "stdio.h", "stderr": "stdio.h", "BUFSIZ": "stdio.h", "FILE": "stdio.h", "SEEK_SET": "stdio.h", "SEEK_END": "stdio.h", "EXIT_SUCCESS": "stdlib.h", "EXIT_FAILURE": "stdlib.h", "RAND_MAX": "stdlib.h", "UINT64_MAX": "stdint.h", "UINT32_MAX": "stdint.h", "assert": "assert.h"}

func (p *parser) undeclared(t token) *node {
	if p.told == nil {
		p.told = map[string]bool{}
	}
	if p.err || p.told[t.s] {
		return p.bad(t.at)
	}
	p.told[t.s] = true
	inside := pick(p.fn != nil, " (first use in this function)", "")
	if p.fn == nil {
		msg := "‘" + t.s + "’ undeclared here (not in a function)"
		h := hint{marks: []place{t.at}}
		if s := p.nearest(t.s, p.candidates); s != "" && nameHeader[t.s] == "" {
			msg += "; did you mean ‘" + s + "’?"
			h.put, h.at = s, t.at
		}
		p.show(t.at, "error", msg, h)
		return p.bad(t.at)
	}
	msg, h := "‘"+t.s+"’ undeclared"+inside, hint{marks: []place{t.at}}
	of := nameHeader[t.s]
	if of == "" {
		if of = typeHeader[t.s]; of == "-" {
			of = ""
		}
	}
	if of == "" {
		if s := p.nearest(t.s, p.candidates); s != "" {
			msg += "; did you mean ‘" + s + "’?"
			h.put, h.at = s, t.at
		}
	}
	p.show(t.at, "error", msg, h)
	if of != "" {
		p.header1(t.at, "‘"+t.s+"’ is defined in header ‘<"+of+">’; did you forget to ‘#include <"+of+">’?", of)
	}
	if !p.eachTold {
		p.eachTold = true
		p.say(t.at, "note", "each undeclared identifier is reported only once for each function it appears in")
	}
	return p.bad(t.at)
}

func (p *parser) candidates() []string {
	l := p.names(func(*sym) bool { return true })
	for _, n := range slices.Sorted(maps.Keys(p.macros)) {
		if m := p.macros[n]; m.own == nil && !strings.HasPrefix(n, "_") {
			l = append(l, n)
		}
	}
	return l
}

// conversion is a % in a format.
type conversion struct {
	from, to    int // where it is in the text
	flags, size string
	c           byte
	stars       int
}

func conversions(s string, scan bool) (l []conversion) {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		v := conversion{from: i}
		for i++; i < len(s) && strings.IndexByte(pick(scan, "*0123456789'", " -+#0123456789.*'I"), s[i]) >= 0; i++ {
			if s[i] == '*' {
				v.stars++
			}
		}
		v.flags = s[v.from+1 : min(i, len(s))]
		n := i
		for i < len(s) && strings.IndexByte("hlLqjzt", s[i]) >= 0 {
			i++
		}
		v.size = s[min(n, len(s)):i]
		if i < len(s) {
			if v.c = s[i]; v.c == '[' && scan {
				j := i + 1
				if j < len(s) && s[j] == '^' {
					j++
				}
				if j < len(s) && s[j] == ']' {
					j++
				}
				for j < len(s) && s[j] != ']' {
					j++
				}
				i = min(j, len(s)-1)
			}
		}
		if v.to = i; v.c != '%' {
			l = append(l, v)
		}
		if len(l) > 1000 {
			break
		}
	}
	return l
}

var formats = map[string][2]int{"printf": {0, 1}, "fprintf": {1, 2}, "sprintf": {1, 2}, "snprintf": {2, 3}, "dprintf": {1, 2}, "asprintf": {1, 2}, "syslog": {1, 2}, "scanf": {0, 1}, "sscanf": {1, 2}, "fscanf": {1, 2}, "err": {1, 2}, "errx": {1, 2}, "warn": {0, 1}, "warnx": {0, 1}}

// checked compares a format with what is printed.
func (p *parser) checked(f, call *node) {
	name := strings.TrimPrefix(f.s.name, "__builtin_")
	at, ok := formats[name]
	if !ok || p.quiet || len(call.l) <= at[0] {
		return
	}
	format := call.l[at[0]]
	for format.op == nCast {
		format = format.a
	}
	args := call.l[at[1]:]
	scan := strings.HasSuffix(name, "scanf")
	if format.op != nText {
		if len(args) == 0 && !scan && format.op != nCond {
			p.warn(f.at, "format-security", "format not a string literal and no format arguments")
		}
		return
	}
	used := 0
	for _, c := range conversions(format.word, scan) {
		if strings.Contains(c.flags, "$") || strings.HasPrefix(format.word[c.from:c.to], "%") && c.c == 0 {
			if c.c == 0 {
				p.warned(p.inText(format, c.to, c.from), "format=", "spurious trailing ‘%’ in format", hint{})
			}
			return
		}
		if scan && c.stars > 0 {
			continue
		}
		for range c.stars {
			if used < len(args) {
				if t := args[used].t; !t.whole() || t.size > 4 {
					p.warned(p.inText(format, c.to, c.from), "format=", worded("field width specifier ‘*’ expects argument of type ‘int’, but argument %d has type %s", at[1]+used+1, t.told()), hint{marks: []place{p.inText(format, c.to, c.from)}})
				}
			}
			used++
		}
		want, wantName := wanted(c, scan)
		where := p.inText(format, c.to, c.from)
		if want == nil {
			if c.c != 'm' {
				p.warned(where, "format=", worded("unknown conversion type character ‘%c’ in format", c.c), hint{marks: []place{where}})
			} else {
				continue
			}
			continue
		}
		from := where
		from.col, from.n = p.inText(format, c.from, c.from).col, where.col+1-p.inText(format, c.from, c.from).col
		spec := "%" + c.flags + c.size + string(c.c)
		if c.c == '[' {
			spec = "%" + c.flags + c.size + format.word[c.from+1+len(c.flags)+len(c.size):c.to+1]
		}
		short := "%" + c.size + string(c.c)
		if c.c == '[' {
			short = "%" + c.size + "["
		}
		if used >= len(args) {
			if p.warned(where, "format=", worded("format ‘%s’ expects a matching ‘%s’ argument", short, wantName), hint{marks: []place{from}}) {
				p.labels(where, []label{{where.col, wantName}}, "", from.col)
			}
			used++
			continue
		}
		a := args[used]
		used++
		if fits(a.t, want, c, scan) {
			continue
		}
		t := a.t
		if t.kind == kPtr && a.op == nAddr && a.a.t.kind == kArray && a.word == "" {
			t = a.t
		}
		if p.warned(where, "format=", worded("format ‘%s’ expects argument of type ‘%s’, but argument %d has type %s", short, wantName, at[1]+used, t.told()), hint{marks: append([]place{from}, a.marks()...)}) {
			l := []label{{where.col, wantName}}
			have := t.bare()
			if u := t.unalias().full(); u != have {
				have += " {aka " + u + "}"
			}
			if a.at.line == where.line {
				l = append(l, label{a.at.col, have})
			}
			better := ""
			if s := suits(t, scan); s != "" {
				better = "%" + c.flags + s
			}
			_ = spec
			p.labels(where, l, better, from.col)
		}
	}
	if used < len(args) && !strings.Contains(format.word, "$") {
		if format.word == "" {
			return
		}
		p.warned(format.at, "format-extra-args", "too many arguments for format", hint{marks: format.marks()})
	}
}

type label struct {
	col int32
	s   string
}

// labels writes what is meant below the marks of a message.
func (p *parser) labels(at place, l []label, put string, putAt int32) {
	src := p.line(at)
	if src == "" || len(src) > maxLine {
		return
	}
	bars := func(l []label) string {
		b := []byte{}
		for _, x := range l {
			c := column(src, x.col)
			for len(b) < c {
				b = append(b, ' ')
			}
			b[c-1] = '|'
		}
		return string(b)
	}
	slices.SortStableFunc(l, func(a, b label) int { return cmp.Compare(a.col, b.col) })
	fmt.Fprintf(p.out, "      | %s\n", bars(l))
	if first, second := l[0], l[len(l)-1]; len(l) == 2 {
		a, b := column(src, first.col), column(src, second.col)
		if a+len(first.s) >= b {
			fmt.Fprintf(p.out, "      | %s%s\n", pad(bars(l[:1]), b-1), second.s)
			fmt.Fprintf(p.out, "      | %s%s\n", blanks(a-1), first.s)
		} else {
			fmt.Fprintf(p.out, "      | %s%s\n", pad(blanks(a-1)+first.s, b-1), second.s)
		}
	} else {
		fmt.Fprintf(p.out, "      | %s%s\n", blanks(column(src, l[0].col)-1), l[0].s)
	}
	if put != "" {
		fmt.Fprintf(p.out, "      | %s%s\n", blanks(column(src, putAt)-1), put)
	}
}

func pad(s string, n int) string { return s + blanks(n-len(s)) }

// inText is where a byte of a text is in the source.
func (p *parser) inText(n *node, i, or int) place {
	at := n.at
	at.n = 1
	l := p.line(at)
	k := int(at.col) - 1
	p.step(i)
	if k < 0 || k >= len(l) || l[k] != '"' {
		return at
	}
	k++
	for ; i > 0 && k < len(l); i-- {
		if l[k] == '"' {
			at.col = int32(k + 1)
			return at
		}
		if l[k] == '\\' {
			k++
			if k < len(l) && l[k] == 'x' {
				for k+1 < len(l) && strings.IndexByte("0123456789abcdefABCDEF", l[k+1]) >= 0 {
					k++
				}
			} else {
				for j := 0; j < 2 && k+1 < len(l) && l[k] >= '0' && l[k] <= '7' && l[k+1] >= '0' && l[k+1] <= '7'; j++ {
					k++
				}
			}
		}
		k++
	}
	at.col = int32(k + 1)
	return at
}

// wanted is the type that a conversion is for.
func wanted(c conversion, scan bool) (*typ, string) {
	var t *typ
	switch c.c {
	case 'd', 'i':
		t = map[string]*typ{"": intT, "h": pick(scan, shortT, intT), "hh": pick(scan, scharT, intT), "l": longT, "ll": llongT, "q": llongT, "j": longT, "z": longT, "t": longT, "L": llongT}[c.size]
	case 'u', 'x', 'X', 'o', 'b':
		t = map[string]*typ{"": uintT, "h": pick(scan, ushortT, intT), "hh": pick(scan, ucharT, intT), "l": ulongT, "ll": ullongT, "q": ullongT, "j": ulongT, "z": ulongT, "t": ulongT, "L": ullongT}[c.size]
	case 'f', 'F', 'e', 'E', 'g', 'G', 'a', 'A':
		if t = doubleT; c.size == "L" {
			t = ldoubleT
		} else if scan && c.size != "l" {
			t = floatT
		}
	case 'c':
		if t = intT; scan {
			t = charT
		}
	case 's', '[':
		if c.c == '[' && !scan {
			return nil, ""
		}
		if t = charPtr; scan {
			t = charT
		}
	case 'p':
		if t = voidPtr; scan {
			t = voidPtr
		}
	case 'n':
		return pointer(intT), "int *"
	default:
		return nil, ""
	}
	if t == nil {
		return nil, ""
	}
	if scan {
		t = pointer(t)
	}
	s := t.full()
	if c.size == "z" && !scan {
		s = pick(c.c == 'd' || c.c == 'i', "signed size_t", "size_t")
	}
	return t, s
}

func fits(t, want *typ, c conversion, scan bool) bool {
	if want.kind == kPtr {
		if t.kind != kPtr {
			return false
		}
		a, b := t.of, want.of
		switch {
		case c.c == 'p' && !scan:
			return true
		case a.kind == kVoid && !scan:
			return c.c == 's' && false || b.kind == kVoid
		case b.kind == kChar || a.kind == kChar:
			return a.size == 1 && a.whole() && b.size == 1
		}
		return a.kind == b.kind || a.whole() && b.whole() && a.size == b.size && (a.kind == kLong || a.kind == kULong) == (b.kind == kLong || b.kind == kULong) && a.kind < kWide
	}
	if !t.arith() {
		return false
	}
	if want.floating() {
		return t.floating() && (t.kind == kLDouble) == (want.kind == kLDouble)
	}
	if !t.whole() || t.wide() {
		return false
	}
	if t.size < 4 {
		t = intT
	}
	long := func(t *typ) int { return int(t.kind+1) / 2 }
	if c.size == "j" || c.size == "z" || c.size == "t" {
		return t.kind == kLong || t.kind == kULong
	}
	return long(t) == long(want) || t.kind == kInt && want.kind == kUInt
}

// suits is the conversion for a type.
func suits(t *typ, scan bool) string {
	if scan {
		if t.kind != kPtr {
			return ""
		}
		if t = t.of; t.kind == kDouble {
			return "lf"
		}
	}
	switch t.kind {
	case kChar, kSChar, kUChar:
		if scan {
			return "s"
		}
		return "d"
	case kInt, kShort, kBool:
		return pick(scan && t.size == 2, "hd", "d")
	case kUInt, kUShort:
		return pick(scan && t.size == 2, "hu", "u")
	case kLong:
		return "ld"
	case kULong:
		return "lu"
	case kLLong:
		return "lld"
	case kULLong:
		return "llu"
	case kFloat, kDouble:
		return "f"
	case kLDouble:
		return "Lf"
	case kPtr:
		if t.of.size == 1 && t.of.whole() {
			return "s"
		}
		return "p"
	}
	return ""
}

// mathed works out the functions of libm on constants, which need no library.
func (p *parser) mathed(name string, x *node) *node {
	name = strings.TrimPrefix(name, "__builtin_")
	single := strings.HasSuffix(name, "f") && mathOf[strings.TrimSuffix(name, "f")] != nil && mathOf[name] == nil
	f := mathOf[pick(single, strings.TrimSuffix(name, "f"), name)]
	if f == nil || len(x.l) == 0 || !x.t.floating() {
		return nil
	}
	a := [2]float64{}
	for i, v := range x.l {
		if v.op != nReal || i > 1 {
			return nil
		}
		a[i] = v.f
	}
	r := f(a[0], a[1])
	if math.IsNaN(r) || math.IsInf(r, 0) {
		return nil
	}
	n := p.node(nReal, x.t, x.at)
	if n.f = r; single {
		n.f = float64(float32(r))
	}
	n.lo, n.hi = x.lo, x.hi
	return n
}

// assembly reads an asm statement. A few of them are known by what they say.
func (p *parser) assembly() *node {
	at := p.tok.at
	p.advance()
	for p.word("volatile") || p.word("__volatile__") || p.word("__volatile") || p.word("goto") || p.word("inline") {
		p.advance()
	}
	open := p.tok.at
	p.want("(", "expected ‘(’")
	code := p.text(maxWord)
	for p.tok.kind == text {
		s, _ := p.unquote(p.tok.s)
		code.WriteString(s)
		p.advance()
	}
	type operand struct {
		c string
		n *node
	}
	var parts [3][]operand
	for i := 0; i < 3 && p.is(":"); i++ {
		p.advance()
		for !p.is(":") && !p.is(")") && p.tok.kind != eof {
			if p.is("[") {
				p.advance()
				p.advance()
				p.closing("]", p.tok.at)
			}
			if p.tok.kind != text {
				p.fail("expected string literal")
				break
			}
			o := operand{}
			o.c, _ = p.unquote(p.tok.s)
			p.advance()
			if i < 2 {
				q := p.tok.at
				p.want("(", "expected ‘(’")
				o.n = p.expression()
				p.closing(")", q)
			}
			parts[i] = append(parts[i], o)
			if p.is(",") {
				p.advance()
			}
		}
	}
	p.closing(")", open)
	p.closing(";", place{})
	n := p.node(sBlock, voidT, at)
	n.word = "same"
	say := instructions(code.String())
	line := strings.Join(say, " ") // no longer than what it was made from
	quiet := true
	for _, w := range say {
		quiet = quiet && strings.Contains(" nop pause mfence lfence sfence rep; rep lock cld sti cli ", " "+w+" ")
	}
	if quiet {
		return n
	}
	kind := map[string]int64{"cpuid": 1, "rdtsc": 2, "rdtscp": 3, "syscall": 4, "int $0x80": 5, "int $128": 5}[line]
	const letters = "abcdSDr"
	slot := func(c string) int { return strings.IndexByte(letters, strings.TrimLeft(c, "=+&%")[0]) }
	var in [6]*node
	for i := range in {
		in[i] = p.num(0, longT, at)
	}
	for _, o := range append(parts[0], parts[1]...) {
		if o.n == nil || o.n.isBad() || o.c == "" || strings.TrimLeft(o.c, "=+&%") == "" {
			return n
		}
		c := strings.TrimLeft(o.c, "=+&%")
		if digit(c[0]) && int(c[0]-'0') < len(parts[0]) {
			c = strings.TrimLeft(parts[0][c[0]-'0'].c, "=+&%")
		}
		if c == "" || slot(c) < 0 || slot(c) > 5 {
			kind = 0
			break
		}
		if o.c[0] != '=' {
			v := p.value(o.n)
			if !v.t.scalar() {
				kind = 0
				break
			}
			in[slot(c)] = p.cast(v, longT)
		}
	}
	if kind == 0 {
		p.lacks("assembly \"" + line + "\"")
		x := p.node(sExpr, voidT, at)
		x.a = p.native("__assembly", voidT, at)
		n.l = append(n.l, x)
		return n
	}
	x := p.node(sExpr, voidT, at)
	x.a = p.native("__asm", voidT, at, append([]*node{p.num(kind, longT, at)}, in[:]...)...)
	n.l = append(n.l, x)
	for _, o := range parts[0] {
		if !p.settable(o.n, at, "assignment") {
			continue
		}
		touched(o.n)
		y := p.node(sExpr, voidT, at)
		set := p.node(nSet, o.n.t.plain(), at)
		set.a, set.b = o.n, p.cast(p.native("__asmreg", longT, at, p.num(int64(slot(o.c)), longT, at)), o.n.t.plain())
		y.a = set
		n.l = append(n.l, y)
	}
	return n
}

// instructions are the words of an asm statement, of maxWord bytes at most.
func instructions(s string) []string {
	return strings.Fields(strings.NewReplacer(";", " ", "%%", "%").Replace(s))
}
