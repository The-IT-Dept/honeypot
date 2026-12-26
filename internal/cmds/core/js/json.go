package js

import (
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

func (in *Interp) json() {
	o := in.object()
	o.put(key{y: in.p.tag}, "JSON", fConf)
	in.global.put(k("JSON"), o, fHid)
	in.methods(o, "JSON",
		m{"parse", 2, func(_ any, a []any) any {
			v := in.parseJSON(in.str(arg(a, 0)), "")
			if f := arg(a, 1); callable(f) {
				top := in.object()
				top.put(k(""), v, fAll)
				return in.revive(top, k(""), f)
			}
			return v
		}},
		m{"stringify", 3, func(_ any, a []any) any {
			s, ok := in.stringify(arg(a, 0), arg(a, 1), arg(a, 2))
			if !ok {
				return nil
			}
			return s
		}},
	)
}

func (in *Interp) revive(o *Object, key key, f any) any {
	in.deep()
	if x, ok := in.get(o, key).(*Object); ok {
		for _, q := range in.keys(x, false, false) {
			if v := in.revive(x, q, f); v == nil {
				in.remove(x, q)
			} else {
				in.set(x, q, v)
			}
		}
	}
	in.nest--
	return in.call(f, o, in.keyValue(key), in.get(o, key))
}

type reader struct {
	in   *Interp
	s    string
	i    int
	what string // the file it is from, for errors
}

func (r *reader) fail() thrown {
	s := r.s
	var msg string
	switch {
	case r.i < len(s) && r.in.major() == "18":
		return r.old()
	case s == "undefined" || s == "NaN" || s == "Infinity" || s == "[object Object]":
		msg = strconv.Quote(s) + " is not valid JSON"
	case r.i >= len(s):
		msg = "Unexpected end of JSON input"
	default:
		_, n := decode(s[r.i:])
		at := r.in.unitsBefore(s, r.i)
		c := s[r.i : r.i+n]
		msg = "Unexpected token '" + c + "', "
		if len(s) <= 40 {
			msg += "\"" + s + "\" is not valid JSON"
		} else {
			from, to := max(0, r.i-10), min(len(s), r.i+10)
			msg += map[bool]string{true: "...", false: ""}[from > 0] + "\"" + strings.ToValidUTF8(s[from:to], "") + "\"" + map[bool]string{true: "...", false: ""}[to < len(s)] + " is not valid JSON"
		}
		switch {
		case c == "\"":
			msg = "Unexpected string in JSON at position " + strconv.Itoa(at)
		case c[0] >= '0' && c[0] <= '9':
			msg = "Unexpected number in JSON at position " + strconv.Itoa(at)
		}
	}
	return r.wrong(msg)
}

// old is how the V8 of 18 says it: with the character and its place, and nothing of what was expected.
func (r *reader) old() thrown {
	_, n := decode(r.s[r.i:])
	what := "token " + r.s[r.i:r.i+n]
	switch c := r.s[r.i]; {
	case c == '"':
		what = "string"
	case c >= '0' && c <= '9' || c == '-' && r.i+1 < len(r.s) && digit(r.s[r.i+1]) < 10:
		what = "number"
	}
	return r.wrong("Unexpected " + what + " in JSON at position " + strconv.Itoa(r.in.unitsBefore(r.s, r.i)))
}

// wrong is the error, which shows the text if nobody catches it.
func (r *reader) wrong(msg string) thrown {
	e := r.in.fail(r.in.p.syntaxError, r.what+msg)
	r.in.lastThrown, r.in.thrownAt = e.v, where{&source{file: r.in.nameless(), text: r.s}, r.i, false}
	return e
}

func (r *reader) at(msg string) thrown {
	if r.in.major() == "18" {
		if r.i >= len(r.s) {
			return r.wrong("Unexpected end of JSON input")
		}
		return r.old()
	}
	line, col, _ := (&source{text: r.s}).line(r.i)
	if !strings.HasSuffix(msg, " after JSON") {
		msg += " in JSON"
	}
	return r.wrong(msg + " at position " + strconv.Itoa(r.in.unitsBefore(r.s, r.i)) + " (line " + strconv.Itoa(line) + " column " + strconv.Itoa(col) + ")")
}

func (in *Interp) parseJSON(s, what string) any {
	r := &reader{in: in, s: s, what: what}
	v := r.value()
	r.space()
	if r.i < len(s) {
		panic(r.at("Unexpected non-whitespace character after JSON"))
	}
	return v
}

func (r *reader) space() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\n' || r.s[r.i] == '\t' || r.s[r.i] == '\r') {
		r.i++
	}
}

func (r *reader) value() any {
	in := r.in
	in.step(2)
	r.space()
	if r.i >= len(r.s) {
		panic(r.fail())
	}
	switch c := r.s[r.i]; {
	case c == '{':
		o := in.object()
		in.hold(o)
		in.deep()
		r.i++
		for first := true; ; first = false {
			r.space()
			if r.i < len(r.s) && r.s[r.i] == '}' && first {
				break
			}
			if r.i >= len(r.s) || r.s[r.i] != '"' {
				if r.i < len(r.s) {
					panic(r.at(map[bool]string{true: "Expected property name or '}'", false: "Expected double-quoted property name"}[first]))
				}
				panic(r.at("Expected property name or '}'"))
			}
			key := r.text()
			r.space()
			if r.i >= len(r.s) || r.s[r.i] != ':' {
				panic(r.at("Expected ':' after property name"))
			}
			r.i++
			in.charge(80)
			o.put(k(key), r.value(), fAll)
			r.space()
			if r.i < len(r.s) && r.s[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.s) && r.s[r.i] == '}' {
				break
			}
			panic(r.at("Expected ',' or '}' after property value"))
		}
		r.i++
		in.nest--
		in.release(1)
		return o
	case c == '[':
		o := in.array(nil)
		in.hold(o)
		in.deep()
		r.i++
		for first := true; ; first = false {
			r.space()
			if first && r.i < len(r.s) && r.s[r.i] == ']' {
				break
			}
			in.append(o, r.value())
			r.space()
			if r.i < len(r.s) && r.s[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.s) && r.s[r.i] == ']' {
				break
			}
			panic(r.at("Expected ',' or ']' after array element"))
		}
		r.i++
		in.nest--
		in.release(1)
		return o
	case c == '"':
		return r.text()
	case c == '-' || c >= '0' && c <= '9':
		from := r.i
		for r.i < len(r.s) && strings.IndexByte("0123456789+-.eE", r.s[r.i]) >= 0 {
			r.i++
		}
		t := r.s[from:r.i]
		u := strings.TrimPrefix(t, "-")
		f, err := strconv.ParseFloat(t, 64)
		if u == "" || u[0] == '.' || u[len(u)-1] == '.' || len(u) > 1 && u[0] == '0' && u[1] >= '0' && u[1] <= '9' || err != nil && !math.IsInf(f, 0) {
			if r.i = from + 1; r.i >= len(r.s) {
				panic(r.at("No number after minus sign"))
			}
			panic(r.fail())
		}
		return f
	}
	for s, v := range map[string]any{"true": true, "false": false, "null": null} {
		if strings.HasPrefix(r.s[r.i:], s) {
			r.i += len(s)
			return v
		}
		if s[0] == r.s[r.i] {
			for i := range len(s) {
				if r.i+i >= len(r.s) || r.s[r.i+i] != s[i] {
					r.i += i
					break
				}
			}
			break
		}
	}
	panic(r.fail())
}

func (r *reader) text() string {
	r.i++
	from := r.i
	for r.i < len(r.s) && r.s[r.i] != '"' && r.s[r.i] != '\\' && r.s[r.i] >= 0x20 {
		r.i++
	}
	r.in.step((r.i - from) / 32)
	if r.i < len(r.s) && r.s[r.i] == '"' {
		t := r.s[from:r.i]
		r.i++
		return r.in.piece(r.s, t)
	}
	b := []byte(r.s[from:r.i])
	for r.i < len(r.s) {
		c := r.s[r.i]
		switch {
		case c == '"':
			r.i++
			r.in.sized(len(b))
			return string(b)
		case c < 0x20:
			panic(r.at("Bad control character in string literal"))
		case c != '\\':
			b = append(b, c)
			r.i++
			continue
		}
		r.i++
		if r.i >= len(r.s) {
			break
		}
		if i := strings.IndexByte(`"\/bfnrt`, r.s[r.i]); i >= 0 {
			b = append(b, "\"\\/\b\f\n\r\t"[i])
			r.i++
			continue
		}
		if r.s[r.i] != 'u' {
			panic(r.at("Bad escaped character"))
		}
		f := math.NaN()
		if r.i+5 <= len(r.s) {
			f = digits(r.s[r.i+1:r.i+5], 16)
		}
		if f != f {
			panic(r.at("Bad Unicode escape"))
		}
		b = putUnit(b, uint16(f))
		r.i += 5
	}
	panic(r.at("Unterminated string"))
}

type jsonWriter struct {
	in   *Interp
	b    *budget.Text
	f    any
	only map[string]bool
	gap  string
	up   []*Object
}

func (in *Interp) stringify(v, f, space any) (string, bool) {
	w := &jsonWriter{in: in, b: in.build()}
	if callable(f) {
		w.f = f
	} else if o, ok := f.(*Object); ok && o.isArray() {
		w.only = map[string]bool{}
		for _, x := range o.arr {
			in.charge(48)
			w.only[in.str(x)] = true
		}
	}
	switch x := space.(type) {
	case float64:
		w.gap = strings.Repeat(" ", int(max(0, min(10, x)))) //nolint:revive // ten at most
	case string:
		w.gap = x[:min(10, len(x))]
	}
	top := in.object()
	top.put(k(""), v, fAll)
	if !w.value(top, "", v, "") {
		return "", false
	}
	return in.built(w.b), true
}

func (w *jsonWriter) value(of *Object, key string, v any, ind string) bool {
	in := w.in
	in.step(2)
	if _, ok := v.(*Object); ok || isBig(v) {
		if f := in.get(v, k("toJSON")); callable(f) {
			v = in.call(f, v, key)
		}
	}
	if w.f != nil {
		v = in.call(w.f, of, key, v)
	}
	o, ok := v.(*Object)
	for x := proxyOf(o); x != nil && in.function(o) == nil; x = proxyOf(o) {
		if !in.isArray(o) {
			break
		}
		o = in.array(in.items(o))
		v = o
	}
	if ok {
		switch o.in.(type) {
		case string, float64, bool, *big.Int:
			v, ok = o.in, false
		case *fn:
			return false
		}
	}
	if !ok {
		switch x := v.(type) {
		case nil, *Symbol:
			return false
		case string:
			w.text(x)
		case float64:
			if x != x || math.IsInf(x, 0) {
				_, _ = w.b.WriteString("null")
			} else {
				_, _ = w.b.WriteString(number(x))
			}
		case *big.Int:
			panic(in.typeError("Do not know how to serialize a BigInt"))
		default:
			_, _ = w.b.WriteString(plain(v))
		}
		return true
	}
	for i, x := range w.up {
		if x == o {
			names := "\n    --> starting at object with constructor '" + in.className(o) + "'"
			_ = i
			panic(in.typeError("Converting circular structure to JSON" + names + "\n    --- property '" + key + "' closes the circle"))
		}
	}
	w.up = append(w.up, o)
	in.deep()
	deeper := ind + w.gap
	sep := func(first bool) {
		if !first {
			_ = w.b.WriteByte(',')
		}
		if w.gap != "" {
			_ = w.b.WriteByte('\n')
			_, _ = w.b.WriteString(deeper)
		}
	}
	first := true
	open, shut := byte('{'), byte('}')
	if o.isArray() {
		open, shut = '[', ']'
	}
	_ = w.b.WriteByte(open)
	if o.isArray() {
		for i := 0; i < len(o.arr); i++ {
			sep(first)
			first = false
			v := o.arr[i]
			if v == hole {
				v = nil
			}
			name := ""
			if isObject(v) || w.f != nil {
				name = strconv.Itoa(i)
			}
			if !w.value(o, name, v, deeper) {
				_, _ = w.b.WriteString("null")
			}
		}
	} else {
		for _, q := range in.keys(o, false, false) {
			if w.only != nil && !w.only[q.s] {
				continue
			}
			v := in.get(o, q)
			if w.f == nil {
				if x, ok := v.(*Object); v == nil || kind(v) == "symbol" || ok && x.in != nil && in.function(x) != nil && in.get(x, k("toJSON")) == nil {
					continue
				}
			}
			before, was := w.b.Len(), first
			sep(first)
			first = false
			w.text(q.s)
			_ = w.b.WriteByte(':')
			if w.gap != "" {
				_ = w.b.WriteByte(' ')
			}
			if !w.value(o, q.s, v, deeper) { // toJSON or the function of the caller gave nothing: take the name back
				s := w.b.String()[:before]
				w.b = in.build()
				_, _ = w.b.WriteString(s)
				first = was
			}
		}
	}
	if !first && w.gap != "" {
		_ = w.b.WriteByte('\n')
		_, _ = w.b.WriteString(ind)
	}
	_ = w.b.WriteByte(shut)
	in.nest--
	w.up = w.up[:len(w.up)-1]
	return true
}

func (w *jsonWriter) text(s string) {
	w.in.step(len(s) / 16)
	quoteJSON(w.b, s)
}

func quoteJSON(b interface {
	writer
	WriteByte(c byte) error
}, s string) {
	_ = b.WriteByte('"')
	from := 0
	for i := 0; i < len(s); {
		c := s[i]
		n := 1
		esc := ""
		switch {
		case c == '"':
			esc = `\"`
		case c == '\\':
			esc = `\\`
		case c < 0x20:
			if j := strings.IndexByte("\b\f\n\r\t", c); j >= 0 {
				esc = `\` + "bfnrt"[j:j+1]
			} else {
				esc = `\u00` + strconv.FormatInt(int64(c)+0x100, 16)[1:]
			}
		case c >= 0x80:
			var r rune
			if r, n = decode(s[i:]); r >= 0xd800 && r < 0xe000 {
				esc = `\u` + strconv.FormatInt(int64(r), 16)
			}
			n = max(n, 1)
		}
		if esc != "" {
			_, _ = b.WriteString(s[from:i])
			_, _ = b.WriteString(esc)
			from = i + n
		}
		i += n
	}
	_, _ = b.WriteString(s[from:])
	_ = b.WriteByte('"')
}
