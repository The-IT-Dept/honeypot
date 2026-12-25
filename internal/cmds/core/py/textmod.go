package py

import (
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// This file is the modules _json and _csv.

// jsonScan reads JSON for json.loads. Its places are of bytes; at makes them the characters that Python counts.
type jsonScan struct {
	t      *Thread
	s      string
	strict bool
	object, pairs,
	float, whole, constant Value
	keys map[string]Value
}

func (j *jsonScan) at(i int) int64 {
	if isASCII(j.s) {
		return int64(i)
	}
	return int64(j.t.long(j.s[:i]))
}

func (j *jsonScan) fail(why string, i int) {
	j.t.throw(j.t.call1(j.t.getattr(j.t.module("json.decoder"), "JSONDecodeError"), why, j.s, j.at(i)).(*Object))
}

func (j *jsonScan) space(i int) int {
	for i < len(j.s) && (j.s[i] == ' ' || j.s[i] == '\t' || j.s[i] == '\n' || j.s[i] == '\r') {
		i++
	}
	return i
}

// want reads a value where there must be one.
func (j *jsonScan) want(i int) (v Value, end int) {
	v, end, ok := j.value(i)
	if !ok {
		j.fail("Expecting value", i)
	}
	return v, end
}

func (j *jsonScan) value(i int) (v Value, end int, ok bool) {
	t := j.t
	t.step(1)
	if i >= len(j.s) {
		return nil, i, false
	}
	switch c := j.s[i]; {
	case c == '"':
		s, e := j.text(i + 1)
		return s, e, true
	case c == '{':
		t.nest(" while decoding a JSON object from a unicode string")
		v, end = j.dict(i + 1)
		t.depth -= nested
		return v, end, true
	case c == '[':
		t.nest(" while decoding a JSON array from a unicode string")
		defer func() { t.depth -= nested }()
		out := &List{}
		if i = j.space(i + 1); i < len(j.s) && j.s[i] == ']' {
			return out, i + 1, true
		}
		for {
			v, i = j.want(i)
			out.l = t.push(out.l, v)
			if i = j.space(i); i < len(j.s) && j.s[i] == ']' {
				return out, i + 1, true
			}
			if i >= len(j.s) || j.s[i] != ',' {
				j.fail("Expecting ',' delimiter", i)
			}
			i = j.space(i + 1)
		}
	case strings.HasPrefix(j.s[i:], "null"):
		return None, i + 4, true
	case strings.HasPrefix(j.s[i:], "true"):
		return true, i + 4, true
	case strings.HasPrefix(j.s[i:], "false"):
		return false, i + 5, true
	}
	for _, s := range []string{"NaN", "Infinity", "-Infinity"} {
		if strings.HasPrefix(j.s[i:], s) {
			return t.call1(j.constant, s), i + len(s), true
		}
	}
	return j.number(i)
}

func (j *jsonScan) number(i int) (Value, int, bool) {
	s, k := j.s, i
	if k < len(s) && s[k] == '-' {
		k++
	}
	if k >= len(s) || !digit(s[k]) {
		return nil, i, false
	}
	if s[k] == '0' {
		k++
	} else {
		for k < len(s) && digit(s[k]) {
			k++
		}
	}
	float := false
	if k+1 < len(s) && s[k] == '.' && digit(s[k+1]) {
		float = true
		for k++; k < len(s) && digit(s[k]); k++ {
		}
	}
	if k < len(s) && (s[k] == 'e' || s[k] == 'E') {
		e := k + 1
		if e < len(s) && (s[e] == '+' || s[e] == '-') {
			e++
		}
		if e < len(s) && digit(s[e]) {
			for float = true; e < len(s) && digit(s[e]); e++ {
			}
			k = e
		}
	}
	x := s[i:k]
	if float {
		if j.float != Value(floatT) {
			return j.t.call1(j.float, x), k, true
		}
		f, _ := strconv.ParseFloat(x, 64)
		return f, k, true
	}
	if j.whole != Value(intT) {
		return j.t.call1(j.whole, x), k, true
	}
	if n, err := strconv.ParseInt(x, 10, 64); err == nil {
		return n, k, true
	}
	return j.t.parseInt(x, 10), k, true
}

func (j *jsonScan) dict(i int) (Value, int) {
	t := j.t
	d := NewDict()
	var pairs []Value
	i = j.space(i)
	end := func() (Value, int) {
		if j.pairs != None {
			return t.call1(j.pairs, &List{l: pairs}), i + 1
		}
		if j.object != None {
			return t.call1(j.object, d), i + 1
		}
		return d, i + 1
	}
	if i < len(j.s) && j.s[i] == '}' {
		return end()
	}
	for {
		if i >= len(j.s) || j.s[i] != '"' {
			j.fail("Expecting property name enclosed in double quotes", i)
		}
		k, e := j.text(i + 1)
		if old, ok := j.keys[k]; ok {
			k = old.(string)
		} else if len(j.keys) < 10_000 {
			j.keys[k] = k
		}
		if i = j.space(e); i >= len(j.s) || j.s[i] != ':' {
			j.fail("Expecting ':' delimiter", i)
		}
		v, e := j.want(j.space(i + 1))
		if j.pairs != None {
			t.charge(48)
			pairs = t.push(pairs, NewTuple(k, v))
		} else {
			t.charge(100)
			d.SetStr(k, v)
		}
		if i = j.space(e); i < len(j.s) && j.s[i] == '}' {
			return end()
		}
		if i >= len(j.s) || j.s[i] != ',' {
			j.fail("Expecting ',' delimiter", i)
		}
		i = j.space(i + 1)
	}
}

// text reads a string after its first quote.
func (j *jsonScan) text(i int) (string, int) {
	s, from := j.s, i-1
	k := i
	for k < len(s) && s[k] != '"' && s[k] != '\\' && s[k] >= 0x20 {
		k++
	}
	if k < len(s) && s[k] == '"' {
		j.t.charge(k - i + 16)
		return s[i:k], k + 1
	}
	b := j.t.text()
	b.add(s[i:k])
	for ; ; k++ {
		for i = k; k < len(s) && s[k] != '"' && s[k] != '\\' && s[k] >= 0x20; {
			k++
		}
		b.add(s[i:k])
		switch {
		case k >= len(s):
			j.fail("Unterminated string starting at", from)
		case s[k] == '"':
			j.t.charge(16)
			return b.String(), k + 1
		case s[k] < 0x20:
			if j.strict {
				j.fail("Invalid control character at", k)
			}
			b.put(s[k])
			continue
		}
		if k++; k >= len(s) {
			j.fail("Unterminated string starting at", from)
		}
		if p := strings.IndexByte(`"\/bfnrt`, s[k]); p >= 0 {
			b.put("\"\\/\b\f\n\r\t"[p])
			continue
		}
		if s[k] != 'u' {
			j.fail("Invalid \\escape", k-1)
		}
		r, ok := hex4(s, k+1)
		if !ok {
			j.fail("Invalid \\uXXXX escape", k)
		}
		k += 4
		if r >= 0xd800 && r < 0xdc00 && strings.HasPrefix(s[k+1:], `\u`) {
			if lo, ok := hex4(s, k+3); ok && lo >= 0xdc00 && lo < 0xe000 {
				r = 0x10000 + (r-0xd800)<<10 + lo - 0xdc00
				k += 6
			}
		}
		b.char(r)
	}
}

func hex4(s string, i int) (rune, bool) {
	if i+4 > len(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s[i:i+4], 16, 16)
	return rune(n), err == nil && s[i] != '+'
}

// jsonQuote writes s as a string of JSON.
func (b *text) jsonQuote(s string, plain bool) {
	b.put('"')
	for i, from := 0, 0; ; i++ { // from is where what goes as it is begins
		c := byte('"')
		if i < len(s) {
			if c = s[i]; c >= 0x20 && c != '"' && c != '\\' && (plain || c < 0x7f) {
				continue
			}
		}
		b.add(s[from:i])
		if i == len(s) {
			b.put('"')
			return
		}
		from = i + 1
		if p := strings.IndexByte("\"\\\n\r\t\f\b", c); p >= 0 {
			b.put('\\')
			b.put(`"\nrtfb`[p])
			continue
		}
		r, w := firstRune(s[i:])
		i, from = i+w-1, i+w
		if r > 0xffff {
			b.escape(0xd800 + (r-0x10000)>>10)
			r = 0xdc00 + (r-0x10000)&0x3ff
		}
		b.escape(r)
	}
}

// escape writes \uXXXX.
func (b *text) escape(r rune) {
	b.add(`\u`)
	for sh := 12; sh >= 0; sh -= 4 {
		b.put("0123456789abcdef"[r>>sh&15])
	}
}

// jsonMake is what json.dumps uses without indent.
type jsonMake struct {
	def, enc       Value
	plain          bool // the encoder leaves other characters as they are
	native         bool
	key, item      string
	sort, skip, ok bool // ok: NaN is allowed
	markers        Value
	inside         map[any]bool
}

var (
	jsonMakeT = newType("_json.Encoder")
	jsonScanT = newType("_json.Scanner")
)

func (*jsonMake) pyType() *Type { return jsonMakeT }
func (*jsonScan) pyType() *Type { return jsonScanT }

func (m *jsonMake) text(t *Thread, b *text, s string) {
	if m.native {
		b.jsonQuote(s, m.plain)
		return
	}
	b.add(t.str(t.call1(m.enc, s)))
}

func (m *jsonMake) float(t *Thread, f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		if !m.ok {
			t.raise(ValueError, "Out of range float values are not JSON compliant: %s", floatRepr(f))
		}
		return map[string]string{"nan": "NaN", "inf": "Infinity", "-inf": "-Infinity"}[floatRepr(f)]
	}
	return floatRepr(f)
}

func (m *jsonMake) put(t *Thread, b *text, v Value) {
	t.step(1)
	switch x := base(v).(type) {
	case noneT:
		b.add("null")
		return
	case bool:
		b.add(strconv.FormatBool(x))
		return
	case string:
		m.text(t, b, x)
		return
	case int64:
		b.add(formatInt(x))
		return
	case *big.Int:
		b.add(t.bigText(x))
		return
	case float64:
		b.add(m.float(t, x))
		return
	}
	enter := func() func() {
		if m.markers == None {
			return func() {}
		}
		if m.inside[v] {
			t.raise(ValueError, "Circular reference detected")
		}
		m.inside[v] = true
		return func() { delete(m.inside, v) }
	}
	t.nest(" while encoding a JSON object")
	defer func() { t.depth -= nested }()
	list := func(l []Value) {
		if len(l) == 0 {
			b.add("[]")
			return
		}
		defer enter()()
		b.put('[')
		for i, y := range l {
			if i > 0 {
				b.add(m.item)
			}
			m.put(t, b, y)
		}
		b.put(']')
	}
	switch x := base(v).(type) {
	case *List:
		list(x.l)
		return
	case *Tuple:
		list(x.l)
		return
	case *Dict:
		if x.Len() == 0 {
			b.add("{}")
			return
		}
		defer enter()()
		b.put('{')
		var l [][2]Value
		t.eachItem(v, func(k, y Value) { l = push(t, l, [2]Value{k, y}) })
		if m.sort {
			ks := t.values(len(l))
			for i := range l {
				ks[i] = t.pair(l[i][0], int64(i))
			}
			t.sort(ks, fn("key", "x, /", func(_ *Thread, a []Value) Value { return a[0].(*Tuple).l[0] }), false)
			old := clone(t, l)
			for i, k := range ks {
				l[i] = old[k.(*Tuple).l[1].(int64)]
			}
		}
		first := true
		for _, e := range l {
			var k string
			switch y := base(e[0]).(type) {
			case string:
				k = y
			case noneT:
				k = "null"
			case bool:
				k = strconv.FormatBool(y)
			case int64:
				k = strconv.FormatInt(y, 10)
			case *big.Int:
				k = t.bigText(y)
			case float64:
				k = m.float(t, y)
			default:
				if m.skip {
					continue
				}
				t.raise(TypeError, "keys must be str, int, float, bool or None, not %s", t.typeName(e[0]))
			}
			if !first {
				b.add(m.item)
			}
			first = false
			m.text(t, b, k)
			b.add(m.key)
			m.put(t, b, e[1])
		}
		b.put('}')
		return
	}
	defer enter()()
	m.put(t, b, t.call1(m.def, v))
}

func (m *jsonMake) weight(w *weigher) int {
	w.add(m.def)
	w.add(m.enc)
	w.add(m.markers)
	return 200 + len(m.key) + len(m.item)
}

func (j *jsonScan) weight(w *weigher) int {
	for _, v := range []Value{j.object, j.pairs, j.float, j.whole, j.constant} {
		w.add(v)
	}
	return 200
}

func init() {
	m := library("_json", nil)
	m.fn("encode_basestring_ascii", "s, /", func(t *Thread, a []Value) Value {
		s, ok := base(a[0]).(string)
		if !ok {
			t.raise(TypeError, "first argument must be a string, not %s", t.typeName(a[0]))
		}
		b := t.text()
		b.jsonQuote(s, false)
		return b.String()
	})
	m.fn("encode_basestring", "s, /", func(t *Thread, a []Value) Value {
		s, ok := base(a[0]).(string)
		if !ok {
			t.raise(TypeError, "first argument must be a string, not %s", t.typeName(a[0]))
		}
		b := t.text()
		b.jsonQuote(s, true)
		return b.String()
	})
	m.fn("scanstring", "string, end, strict=, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[0], "scanstring", 1)
		j := &jsonScan{t: t, s: s, strict: a[2] == nil || t.truth(a[2])}
		t.idx.of(t, s)
		v, e := j.text(t.idx.byteAt(int(t.index(a[1]))))
		return NewTuple(v, j.at(e))
	})
	m.set("make_scanner", jsonScanT)
	m.set("make_encoder", jsonMakeT)
	jsonScanT.make = func(t *Thread, a []Value, _ *Kw) Value {
		c := a[1]
		return &jsonScan{strict: t.truth(t.getattr(c, "strict")), object: t.getattr(c, "object_hook"), pairs: t.getattr(c, "object_pairs_hook"), float: t.getattr(c, "parse_float"), whole: t.getattr(c, "parse_int"), constant: t.getattr(c, "parse_constant")}
	}
	jsonScanT.def("__call__", "string, idx", func(t *Thread, a []Value) Value {
		j := *a[0].(*jsonScan)
		j.t, j.s, j.keys = t, t.wantStr(a[1], "scan_once", 1), map[string]Value{}
		t.idx.of(t, j.s)
		at := t.index(a[2])
		if at < 0 {
			t.raise(ValueError, "idx cannot be negative")
		}
		v, end, ok := j.value(t.idx.byteAt(int(min(at, int64(len(j.s))))))
		if !ok {
			t.throw(newExc(StopIteration, at))
		}
		return NewTuple(v, j.at(end))
	})
	jsonMakeT.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("make_encoder", "cls, markers, default, encoder, indent, key_separator, item_separator, sort_keys, skipkeys, allow_nan", nil).bind(t, a, kw, 1)
		j := &jsonMake{markers: b[1], def: b[2], enc: b[3], key: t.str(b[5]), item: t.str(b[6]), sort: t.truth(b[7]), skip: t.truth(b[8]), ok: t.truth(b[9])}
		if f, ok := b[3].(*Builtin); ok {
			j.native, j.plain = f.name == "encode_basestring" || f.name == "encode_basestring_ascii", f.name == "encode_basestring"
		}
		return j
	}
	jsonMakeT.def("__call__", "obj, _current_indent_level", func(t *Thread, a []Value) Value {
		j := *a[0].(*jsonMake)
		j.inside = map[any]bool{}
		b := t.text()
		j.put(t, &b, a[1])
		return NewTuple(b.String())
	})
	csvModule()
}

var csvError = excType("_csv.Error", ExceptionT)

// dialect is a _csv.Dialect. A character that is not set is 0.
type dialect struct {
	delim, quote, escape rune
	double, skip, strict bool
	end                  string
	quoting              int64
}

type (
	csvReader struct {
		d    *dialect
		it   Value
		line int64
	}
	csvWriter struct {
		d     *dialect
		write Value
	}
)

var (
	dialectT   = newType("_csv.Dialect")
	csvReaderT = newType("_csv.reader")
	csvWriterT = newType("_csv.writer")
)

func (*dialect) pyType() *Type             { return dialectT }
func (*csvReader) pyType() *Type           { return csvReaderT }
func (*csvWriter) pyType() *Type           { return csvWriterT }
func (d *dialect) weight(*weigher) int     { return 64 + len(d.end) }
func (r *csvReader) weight(w *weigher) int { w.add(r.it); w.add(r.d); return 64 }
func (o *csvWriter) weight(w *weigher) int { w.add(o.write); w.add(o.d); return 64 }

const (
	quoteMinimal = iota
	quoteAll
	quoteNonnumeric
	quoteNone
	quoteStrings
	quoteNotnull
)

func (t *Thread) dialect(v Value, kw *Kw) *dialect {
	if s, ok := base(v).(string); ok {
		x, ok := t.in.dialects().Str(s)
		if !ok {
			t.raise(csvError, "unknown dialect")
		}
		v = x
	}
	if d, ok := v.(*dialect); ok && kw.len() == 0 {
		return d
	}
	d := &dialect{delim: ',', quote: '"', double: true, end: "\r\n"}
	get := func(name string) Value {
		if x := kw.get(name); x != nil {
			return x
		}
		if v == nil || v == None {
			return nil
		}
		return t.attr(v, name)
	}
	char := func(name string, def rune, none bool) rune {
		x := get(name)
		if x == nil {
			return def
		}
		if x == None && none {
			return 0
		}
		s, ok := base(x).(string)
		if !ok {
			if none {
				t.raise(TypeError, "\"%s\" must be string or None, not %s", name, t.typeName(x))
			}
			t.raise(TypeError, "\"%s\" must be string, not %s", name, t.typeName(x))
		}
		if s == "" && none {
			return 0
		}
		if i, _ := t.first(s, 1); s == "" || i != len(s) {
			t.raise(TypeError, "\"%s\" must be a 1-character string", name)
		}
		r, _ := firstRune(s)
		return r
	}
	flag := func(name string, def bool) bool {
		if x := get(name); x != nil {
			return t.truth(x)
		}
		return def
	}
	d.delim, d.quote, d.escape = char("delimiter", ',', false), char("quotechar", '"', true), char("escapechar", 0, true)
	d.double, d.skip, d.strict = flag("doublequote", true), flag("skipinitialspace", false), flag("strict", false)
	if x := get("lineterminator"); x != nil {
		s, ok := base(x).(string)
		if !ok {
			t.raise(TypeError, "\"lineterminator\" must be a string, not %s", t.typeName(x))
		}
		d.end = s
	}
	if x := get("quoting"); x != nil {
		if t.intOf(x) == nil {
			t.raise(TypeError, "\"quoting\" must be an integer, not %s", t.typeName(x))
		}
		if d.quoting = t.index(x); d.quoting < 0 || d.quoting > 5 {
			t.raise(TypeError, "bad \"quoting\" value")
		}
	}
	if d.quote == 0 && d.quoting != quoteNone {
		if get("quoting") != nil {
			t.raise(TypeError, "quotechar must be set if quoting enabled")
		}
		d.quoting = quoteNone
	}
	for i := range kw.len() {
		if !slices.Contains([]string{"delimiter", "quotechar", "escapechar", "doublequote", "skipinitialspace", "strict", "lineterminator", "quoting"}, kw.k[i]) {
			t.raise(TypeError, "'%s' is an invalid keyword argument for this function", kw.k[i])
		}
	}
	return d
}

func (in *Interp) dialects() *Dict {
	if in.csv == nil {
		in.csv = NewDict()
	}
	return in.csv
}

// row reads one record, of more than one line if a field has one in it.
func (r *csvReader) row(t *Thread) Value {
	d := r.d
	const (
		start = iota
		inField
		inQuotes
		afterQuote
		escaped
		escapedIn
	)
	out := &List{}
	var b []byte
	state, quoted, numeric := start, false, false
	save := func() {
		t.charge(32)
		if numeric && d.quoting == quoteNonnumeric {
			out.l = t.push(out.l, t.toFloat(t.copied(b)))
		} else {
			out.l = t.push(out.l, t.copied(b))
		}
		b, state, quoted, numeric = nil, start, false, false
	}
	add := func(c rune) {
		if b = t.write(b, chr(c)); len(b) > int(t.in.csvLimit()) {
			t.raise(csvError, "field larger than field limit (%d)", t.in.csvLimit())
		}
	}
	for {
		v, ok := t.next(r.it)
		if !ok {
			if len(b) > 0 || state == inQuotes || quoted {
				if d.strict {
					t.raise(csvError, "unexpected end of data")
				}
				save()
				return out
			}
			return nil
		}
		line, ok := base(v).(string)
		if !ok {
			t.raise(csvError, "iterator should return strings, not %s (the file should be opened in text mode)", t.typeName(v))
		}
		r.line++
		t.step(1)
		s := line
		ended := false
		if s == "" || s == "\n" || s == "\r\n" || s == "\r" {
			if state != inQuotes && state != escapedIn && len(out.l) == 0 && len(b) == 0 {
				return out
			}
		}
		for i := 0; i <= len(s); {
			c, w := rune(0), 1
			end := i == len(s)
			if !end {
				c, w = firstRune(s[i:])
			}
			i += w
			if i&4095 == 0 {
				t.step(256)
			}
			if ended && !end {
				if c != '\n' && c != '\r' {
					t.raise(csvError, "new-line character seen in unquoted field - do you need to open the file with newline=''?")
				}
				continue
			}
			nl := !end && (c == '\n' || c == '\r')
			switch state {
			case start:
				switch {
				case end || nl:
					if !ended && (len(out.l) > 0 || !end) {
						save()
					}
					ended = true
				case c == d.quote && d.quoting != quoteNone && d.quote != 0:
					state, quoted = inQuotes, true
				case c == d.escape && d.escape != 0:
					state = escaped
				case c == ' ' && d.skip:
				case c == d.delim:
					save()
				default:
					numeric = true
					add(c)
					state = inField
				}
			case inField, afterQuote:
				switch {
				case end || nl:
					if !ended {
						save()
					}
					ended = true
				case state == afterQuote && c == d.quote && d.quoting != quoteNone:
					add(c)
					state = inQuotes
				case c == d.escape && d.escape != 0 && state == inField:
					state = escaped
				case c == d.delim:
					save()
				case state == afterQuote && d.strict:
					t.raise(csvError, "'%s' expected after '%s'", chr(d.delim), chr(d.quote))
				default:
					add(c)
					state = inField
				}
			case inQuotes:
				switch {
				case end:
				case c == d.escape && d.escape != 0:
					state = escapedIn
				case c == d.quote && d.quoting != quoteNone:
					if state = afterQuote; !d.double {
						state = inField
					}
				default:
					add(c)
				}
			case escaped, escapedIn:
				if end {
					c = '\n'
				}
				add(c)
				if state = inField; end && state == escapedIn {
					state = inQuotes
				} else if state == escapedIn {
					state = inQuotes
				}
			}
		}
		if state != inQuotes && state != escapedIn {
			return out
		}
	}
}

func (in *Interp) csvLimit() int64 {
	if in.csvMost == 0 {
		return 131072
	}
	return in.csvMost
}

func (w *csvWriter) row(t *Thread, v Value) string {
	d := w.d
	var l []Value
	if o := t.catch(func() { l = t.list(v) }, TypeError); o != nil {
		t.raise(csvError, "iterable expected, not %s", t.typeName(v))
	}
	b := t.text()
	for i, x := range l {
		if i > 0 {
			b.add(chr(d.delim))
		}
		s, number, text := "", false, false
		switch y := base(x).(type) {
		case noneT:
		case string:
			s, text = y, true
		case int64, *big.Int, bool, float64:
			s, number = t.str(x), true
			if _, ok := y.(float64); ok {
				s = t.repr(y)
			}
		default:
			s = t.str(x)
		}
		quote := false
		switch d.quoting {
		case quoteAll:
			quote = true
		case quoteNonnumeric:
			quote = !number
		case quoteStrings:
			quote = text
		case quoteNotnull:
			quote = x != None
		}
		f := t.text()
		for c := range t.chars(s) {
			if len(d.end) > 64 {
				t.step(len(d.end) / 2048)
			}
			special := c == d.delim || c == d.escape && c != 0 || c == d.quote && c != 0 || c == '\n' || c == '\r' || strings.ContainsRune(d.end, c)
			if special {
				if d.quoting == quoteNone {
					if d.escape == 0 {
						t.raise(csvError, "need to escape, but no escapechar set")
					}
					f.char(d.escape)
				} else {
					if c == d.quote {
						if d.double {
							f.char(d.quote)
						} else {
							if d.escape == 0 {
								t.raise(csvError, "need to escape, but no escapechar set")
							}
							f.char(d.escape)
						}
					} else if c == d.escape && c != 0 {
						f.char(d.escape)
					}
					if c != d.escape {
						quote = true
					}
				}
			}
			f.char(c)
		}
		if s == "" && len(l) == 1 && !quote {
			if d.quoting == quoteNone {
				t.raise(csvError, "single empty field record must be quoted")
			}
			quote = true
		}
		if quote {
			b.char(d.quote)
			b.add(f.String())
			b.char(d.quote)
		} else {
			b.add(f.String())
		}
		t.step(1)
	}
	b.add(d.end)
	return b.String()
}

func second(a []Value) Value {
	if len(a) < 2 {
		return nil
	}
	return a[1]
}

func csvModule() {
	m := library("_csv", nil)
	m.set("__version__", "1.0")
	m.set("Error", csvError)
	m.set("Dialect", dialectT)
	m.set("Reader", csvReaderT)
	m.set("Writer", csvWriterT)
	m.ints(map[string]int64{"QUOTE_MINIMAL": 0, "QUOTE_ALL": 1, "QUOTE_NONNUMERIC": 2, "QUOTE_NONE": 3, "QUOTE_STRINGS": 4, "QUOTE_NOTNULL": 5})
	m.init = func(t *Thread, d *Dict) { d.SetStr("_dialects", t.in.dialects()) }
	m.raw("register_dialect", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) < 1 || len(a) > 2 {
			t.raise(TypeError, "register_dialect() expected at least 1 argument, got %d", len(a))
		}
		s, ok := base(a[0]).(string)
		if !ok {
			t.raise(TypeError, "dialect name must be a string")
		}
		t.in.dialects().SetStr(s, t.dialect(second(a), kw))
		return None
	})
	m.fn("unregister_dialect", "name, /", func(t *Thread, a []Value) Value {
		if !t.in.dialects().DelStr(t, t.str(a[0])) {
			t.raise(csvError, "unknown dialect")
		}
		return None
	})
	m.fn("get_dialect", "name, /", func(t *Thread, a []Value) Value { return t.dialect(a[0], nil) })
	m.fn("list_dialects", "", func(t *Thread, _ []Value) Value { return &List{l: t.keys(t.in.dialects())} })
	m.fn("field_size_limit", "new_limit=, /", func(t *Thread, a []Value) Value {
		old := t.in.csvLimit()
		if a[0] != nil {
			t.in.csvMost = t.index(a[0])
		}
		return old
	})
	split := func(t *Thread, kw *Kw) (Value, *Kw) {
		var d Value
		rest := &Kw{}
		for i := range kw.len() {
			if kw.k[i] == "dialect" {
				d = kw.v[i]
				continue
			}
			rest.k, rest.v = push(t, rest.k, kw.k[i]), t.push(rest.v, kw.v[i])
		}
		return d, rest
	}
	m.raw("reader", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) < 1 || len(a) > 2 {
			t.raise(TypeError, "reader expected at least 1 argument, got %d", len(a))
		}
		in, d := a[0], second(a)
		if x, rest := split(t, kw); true {
			if kw = rest; x != nil {
				d = x
			}
		}
		return &csvReader{d: t.dialect(d, kw), it: t.iter(in)}
	})
	m.raw("writer", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) < 1 || len(a) > 2 {
			t.raise(TypeError, "writer expected at least 1 argument, got %d", len(a))
		}
		out, d := a[0], second(a)
		if x, rest := split(t, kw); true {
			if kw = rest; x != nil {
				d = x
			}
		}
		w := t.attr(out, "write")
		if w == nil || !t.callable(w) {
			t.raise(TypeError, "argument 1 must have a \"write\" method")
		}
		return &csvWriter{d: t.dialect(d, kw), write: w}
	})
	c := dialectT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		x, rest := split(t, kw)
		if len(a) > 1 {
			x = a[1]
		}
		return t.dialect(x, rest)
	}
	opt := func(r rune) Value {
		if r == 0 {
			return None
		}
		return chr(r)
	}
	for name, f := range map[string]func(d *dialect) Value{
		"delimiter": func(d *dialect) Value { return chr(d.delim) }, "quotechar": func(d *dialect) Value { return opt(d.quote) }, "escapechar": func(d *dialect) Value { return opt(d.escape) },
		"doublequote": func(d *dialect) Value { return d.double }, "skipinitialspace": func(d *dialect) Value { return d.skip }, "strict": func(d *dialect) Value { return d.strict },
		"lineterminator": func(d *dialect) Value { return d.end }, "quoting": func(d *dialect) Value { return d.quoting },
	} {
		c.attr(name, func(_ *Thread, v Value) Value { return f(v.(*dialect)) })
	}
	iterator := func(c *Type) {
		c.def("__iter__", "", func(_ *Thread, a []Value) Value { return a[0] })
		c.def("__next__", "", func(t *Thread, a []Value) Value {
			v := a[0].(*csvReader).row(t)
			if v == nil {
				t.throw(newExc(StopIteration))
			}
			return v
		})
	}
	iterator(csvReaderT)
	csvReaderT.attr("line_num", func(_ *Thread, v Value) Value { return v.(*csvReader).line })
	csvReaderT.attr("dialect", func(_ *Thread, v Value) Value { return v.(*csvReader).d })
	csvWriterT.attr("dialect", func(_ *Thread, v Value) Value { return v.(*csvWriter).d })
	csvWriterT.def("writerow", "row, /", func(t *Thread, a []Value) Value {
		w := a[0].(*csvWriter)
		return t.call1(w.write, w.row(t, a[1]))
	})
	csvWriterT.def("writerows", "rows, /", func(t *Thread, a []Value) Value {
		w := a[0].(*csvWriter)
		t.each(a[1], func(v Value) bool { t.call1(w.write, w.row(t, v)); return true })
		return None
	})
}
