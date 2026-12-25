package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
)

// O is a JSON object whose keys stay in the order given: O{"id", 1, "name", "x"}.
type O []any

// A is a JSON array.
type A = []any

// With returns o with more pairs at the end.
func (o O) With(kv ...any) O { return append(slices.Clone(o), kv...) }

// Get returns the value of a key.
func (o O) Get(key string) any {
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] == key {
			return o[i+1]
		}
	}
	return nil
}

// Set replaces a key's value in place, or adds it.
func (o O) Set(key string, v any) O {
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] == key {
			o[i+1] = v
			return o
		}
	}
	return append(o, key, v)
}

// Format is how a product writes its JSON.
type Format struct {
	Comma, Colon string // ", " and ": " for Python's json.dumps
	Indent       string
	HTML         bool // < > & as escapes, as Go's encoder does
	ASCII        bool // everything else as \u escapes, as json.dumps does
	End          string
}

// The formats of the usual encoders.
var (
	Go      = Format{Comma: ",", Colon: ":", HTML: true}
	GoLine  = Format{Comma: ",", Colon: ":", HTML: true, End: "\n"}
	Compact = Format{Comma: ",", Colon: ":"}
	Python  = Format{Comma: ", ", Colon: ": ", ASCII: true}
	Pretty  = Format{Comma: ",", Colon: ": ", Indent: "  ", HTML: true, End: "\n"}
)

// JSON writes v, which is made of O, []any, maps, strings, numbers, booleans and nil.
func (f Format) JSON(v any) string {
	var b strings.Builder
	f.write(&b, v, "\n")
	b.WriteString(f.End)
	return b.String()
}

// Text is JSON for whoever ctx is of: what it takes is charged as it grows. An answer of a few pieces that each stand in
// it a thousand times is much larger than what it is made of. err is why there is none.
func (f Format) Text(ctx context.Context, v any) (s string, err error) {
	type short struct{ error }
	defer func() {
		switch e := recover().(type) {
		case nil:
		case short:
			err = e.error
		default:
			panic(e)
		}
	}()
	b := budget.NewText(ctx, 40<<20, func(err error) { panic(short{err}) })
	f.write(b, v, "\n")
	_, _ = b.WriteString(f.End)
	return b.String(), nil
}

// text is what JSON is written to: a strings.Builder, or a budget.Text that counts it.
type text interface {
	io.Writer
	io.StringWriter
	io.ByteWriter
}

func (f Format) write(b text, v any, nl string) {
	list := func(open, end byte, n int, item func(i int, in string)) {
		_ = b.WriteByte(open)
		in := nl + f.Indent
		for i := range n {
			if i > 0 {
				_, _ = b.WriteString(f.Comma)
			}
			if f.Indent != "" {
				_, _ = b.WriteString(in)
			}
			item(i, in)
		}
		if f.Indent != "" && n > 0 {
			_, _ = b.WriteString(nl)
		}
		_ = b.WriteByte(end)
	}
	pair := func(k string, v any, in string) {
		f.quote(b, k)
		_, _ = b.WriteString(f.Colon)
		f.write(b, v, in)
	}
	switch t := v.(type) {
	case O:
		list('{', '}', len(t)/2, func(i int, in string) { k, _ := t[2*i].(string); pair(k, t[2*i+1], in) })
	case []O:
		list('[', ']', len(t), func(i int, in string) { f.write(b, t[i], in) })
	case []any:
		list('[', ']', len(t), func(i int, in string) { f.write(b, t[i], in) })
	case [][]float64:
		list('[', ']', len(t), func(i int, in string) { f.write(b, t[i], in) })
	case []string:
		list('[', ']', len(t), func(i int, _ string) { f.quote(b, t[i]) })
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		list('{', '}', len(t), func(i int, in string) { pair(keys[i], t[keys[i]], in) })
	case string:
		f.quote(b, t)
	case json.RawMessage:
		_, _ = b.Write(t)
	case float64:
		s := strconv.FormatFloat(t, 'f', -1, 64)
		if !strings.Contains(s, ".") && f.ASCII {
			s += ".0"
		}
		_, _ = b.WriteString(s)
	default:
		j, err := json.Marshal(v)
		if err != nil {
			j = []byte("null")
		}
		_, _ = b.Write(j)
	}
}

func (f Format) quote(b text, s string) {
	const hexd = "0123456789abcdef"
	_ = b.WriteByte('"')
	u := func(r rune) {
		_, _ = b.Write([]byte{'\\', 'u', hexd[r>>12&15], hexd[r>>8&15], hexd[r>>4&15], hexd[r&15]})
	}
	from := 0 // of what needs no escape
	for i, r := range s {
		width := utf8.RuneLen(r)
		bad := r == utf8.RuneError && (i+3 > len(s) || s[i:i+3] != "\uFFFD")
		if bad {
			width = 1
		}
		plain := r >= 0x20 && r != '"' && r != '\\' && r != 0x2028 && r != 0x2029 && (!f.HTML || r != '<' && r != '>' && r != '&') && (!f.ASCII || r < 0x7f) && !bad
		if plain {
			continue
		}
		_, _ = b.WriteString(s[from:i])
		from = i + width
		switch {
		case r == '"':
			_, _ = b.WriteString(`\"`)
		case r == '\\':
			_, _ = b.WriteString(`\\`)
		case r == '\n':
			_, _ = b.WriteString(`\n`)
		case r == '\r':
			_, _ = b.WriteString(`\r`)
		case r == '\t':
			_, _ = b.WriteString(`\t`)
		case r > 0xffff:
			r -= 0x10000
			u(0xd800 + r>>10)
			u(0xdc00 + r&0x3ff)
		case bad && !f.ASCII:
			_, _ = b.WriteString("\uFFFD")
		default:
			u(r)
		}
	}
	_, _ = b.WriteString(s[from:])
	_ = b.WriteByte('"')
}

var errDeep = errors.New("web: JSON nested too deeply")

// Parse reads JSON, keeping the order of object keys (O) and the text of numbers (json.Number). It is for documents
// that are given back to the client. A document may hold 64 levels.
func Parse(b []byte) (any, error) {
	if s := jsonsize.Of(b, 0); s.Values > jsonsize.MaxValues {
		return nil, jsonsize.ErrTooMuch
	}
	if !utf8.Valid(b) {
		b = bytes.ToValidUTF8(b, []byte("\uFFFD"))
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := parse(d, 0)
	if err == nil && d.More() {
		err = errors.New("web: more than one JSON value")
	}
	return v, err
}

func parse(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errDeep
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		o := O{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			v, err := parse(d, depth+1)
			if err != nil {
				return nil, err
			}
			o = append(o, k, v)
		}
		_, err = d.Token()
		return o, err
	case json.Delim('['):
		a := A{}
		for d.More() {
			v, err := parse(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err = d.Token()
		return a, err
	}
	return t, nil
}

// At follows keys into parsed JSON and returns what is there, or nil. A number as a key indexes an array.
func At(v any, keys ...string) any {
	for _, k := range keys {
		switch t := v.(type) {
		case map[string]any:
			v = t[k]
		case O:
			v = t.Get(k)
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		default:
			return nil
		}
	}
	return v
}

// Str is the string at keys, or "".
func Str(v any, keys ...string) string { s, _ := At(v, keys...).(string); return s }

// Bool is the boolean at keys, or false.
func Bool(v any, keys ...string) bool { b, _ := At(v, keys...).(bool); return b }

// List is the array at keys, or nil.
func List(v any, keys ...string) []any { l, _ := At(v, keys...).([]any); return l }

// Int is the whole number at keys, or def when there is none or it is outside [lo, hi].
func Int(v any, def, lo, hi int, keys ...string) int {
	var f float64
	switch t := At(v, keys...).(type) {
	case float64:
		f = t
	case int:
		f = float64(t)
	case int64:
		f = float64(t)
	case json.Number:
		f, _ = t.Float64()
	default:
		return def
	}
	if !(f >= float64(lo) && f <= float64(hi)) {
		return def
	}
	return int(f)
}

// Strs is the array of strings at keys. A single string counts as one of them.
func Strs(v any, keys ...string) []string {
	switch t := At(v, keys...).(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, min(len(t), 64))
		for _, x := range t[:min(len(t), 1024)] {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Raw is JSON written already, for numbers such as 1.0.
type Raw = json.RawMessage
