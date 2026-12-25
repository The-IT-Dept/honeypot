package sqldb

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// JSON_SCHEMA_VALID crashes some releases of MySQL when the schema has an enum. The one this server says it is has the
// fix, so the function has to answer as that one does.

// jsonSchema is the function, and with report the one that says why.
func (s *Session) jsonSchema(name string, args []Value, report bool) Value {
	if len(args) != 2 {
		s.fail(fault(1582, "42000", "Incorrect parameter count in the call to native function '"+strings.ToUpper(name)+"'", ""))
	}
	if args[0].T == Null || args[1].T == Null {
		return Value{}
	}
	var in [2]any
	for i, a := range args {
		in[i] = s.jsonArg(name, i+1, a.S)
	}
	schema, ok := in[0].(map[string]any)
	if !ok {
		s.fail(fault(3853, "22032", "Invalid JSON type in argument 1 to function "+name+"; an object is required.", ""))
	}
	s.schema = schema
	defer func() { s.schema = nil }()
	f := s.fits(schema, in[1], "#", "#", 0)
	switch {
	case !report && f == nil:
		return integer(1)
	case !report:
		return integer(0)
	case f == nil:
		return text(`{"valid": true}`)
	}
	q := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	why := "The JSON document location '" + f.doc + "' failed requirement '" + f.word + "' at JSON Schema location '" + f.schema + "'"
	s.spend(2 * (len(f.doc) + len(f.schema) + len(why)))
	return s.made(`{"valid": false, "reason": ` + q(why) + `, "schema-location": ` + q(f.schema) + `, "document-location": ` + q(f.doc) + `, "schema-failed-keyword": ` + q(f.word) + `}`)
}

// jsonArg reads an argument that has to be JSON.
func (s *Session) jsonArg(name string, i int, doc string) any {
	var v any
	if s.decode(doc, &v) {
		s.spend(8 * len(doc))
		d := json.NewDecoder(strings.NewReader(doc))
		d.UseNumber()
		_ = d.Decode(&v)
		return v
	}
	if json.Valid([]byte(doc)) { // the decoder takes less than MySQL does, and its numbers are doubles as well
		switch size := jsonsize.Of([]byte(doc), 0); {
		case size.Depth > maxNested:
			s.fail(tooDeep())
		case size.Depth <= jsonsize.MaxDepth && size.Values <= jsonsize.MaxValues:
			s.fail(fault(3141, "22032", "Invalid JSON text in argument "+strconv.Itoa(i)+" to function "+name+`: "Number too big to be stored in double." at position `+strconv.Itoa(tooBig(doc))+".", ""))
		}
		s.fail(fault(1038, "HY001", "Out of sort memory, consider increasing server sort buffer size", ""))
	}
	what, at := jsonFault(doc)
	s.fail(fault(3141, "22032", "Invalid JSON text in argument "+strconv.Itoa(i)+" to function "+name+`: "`+what+`" at position `+strconv.Itoa(at)+".", ""))
	return nil
}

func tooDeep() *Error {
	return fault(3157, "22032", "The JSON document exceeds the maximum depth.", "")
}

// tooBig is where the first number begins that no double holds.
func tooBig(doc string) int {
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	for {
		t, err := d.Token()
		if err != nil {
			return 0
		}
		if n, ok := t.(json.Number); ok {
			if _, err := n.Float64(); err != nil {
				return int(d.InputOffset()) - len(n)
			}
		}
	}
}

// jsonFault is what MySQL's parser says of text that is not JSON.
func jsonFault(doc string) (what string, at int) {
	var e *json.SyntaxError
	var v json.RawMessage
	if strings.TrimSpace(doc) == "" {
		return "The document is empty.", 0
	}
	if err := json.Unmarshal([]byte(doc+"\x00"), &v); !errors.As(err, &e) { // the zero says where it stopped, if it only ended
		return "Terminate parsing due to Handler error.", 0
	}
	if at = max(0, int(e.Offset)-1); at == len(doc) && openString(doc) {
		return "Missing a closing quotation mark in string.", at
	}
	for _, k := range [][2]string{{"beginning of object key", "Missing a name for object member."}, {"after object key:value", "Missing a comma or '}' after an object member."}, {"after object key", "Missing a colon after a name of object member."},
		{"after array element", "Missing a comma or ']' after an array element."}, {"after top-level", "The document root must not be followed by other values."}, {"in string escape", "Invalid escape character in string."}, {"in string literal", "Missing a closing quotation mark in string."}} {
		if strings.Contains(e.Error(), k[0]) {
			return k[1], at
		}
	}
	return "Invalid value.", at
}

// openString reports whether text ends within a string.
func openString(doc string) (open bool) {
	for i := 0; i < len(doc); i++ {
		switch {
		case doc[i] == '"':
			open = !open
		case doc[i] == '\\' && open:
			i++
		}
	}
	return open
}

// pointed is what a reference within the schema leads to, or nil.
func (s *Session) pointed(ref string) map[string]any {
	at := any(s.schema)
	for k := range strings.SplitSeq(strings.Trim(ref, "#/"), "/") {
		if k == "" {
			continue
		}
		s.step()
		m, ok := at.(map[string]any)
		if !ok {
			return nil
		}
		at = m[strings.NewReplacer("~1", "/", "~0", "~").Replace(k)]
	}
	m, _ := at.(map[string]any)
	return m
}

// unfit is the first requirement that a document does not meet, and where.
type unfit struct{ doc, schema, word string }

const maxNested = 100 // MySQL's own limit for JSON

// fits holds v against a schema, which has the words of the fourth draft.
func (s *Session) fits(schema map[string]any, v any, doc, at string, depth int) *unfit {
	if s.step(); depth > maxNested {
		s.fail(tooDeep())
	}
	s.touch(len(doc) + len(at))
	if ref, ok := schema["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "#") {
			s.fail(fault(1235, "42000", "This version of MySQL doesn't yet support 'references in JSON Schema'", ""))
		}
		s.spend(len(ref))
		if m := s.pointed(ref); m != nil {
			return s.fits(m, v, doc, "#"+strings.TrimSuffix(ref[1:], "/"), depth+1)
		}
		return nil
	}
	no := func(word string) *unfit { return &unfit{doc, at, word} }
	sub := func(x any, v any, doc, at string) *unfit {
		m, ok := x.(map[string]any)
		if !ok {
			return nil
		}
		s.spend(len(doc) + len(at))
		return s.fits(m, v, doc, at, depth+1)
	}
	count := func(word string) (int, bool) {
		n, ok := schema[word].(json.Number)
		k, err := n.Int64()
		return int(k), ok && err == nil && k >= 0
	}
	outside := func(n int, least, most string) string {
		if k, ok := count(least); ok && n < k {
			return least
		}
		if k, ok := count(most); ok && n > k {
			return most
		}
		return ""
	}
	if l, ok := schema["enum"].([]any); ok && len(l) > 0 && !slices.ContainsFunc(l, func(x any) bool { return s.equal(x, v) }) {
		return no("enum")
	}
	if t, ok := schema["type"]; ok && !isType(t, v) {
		return no("type")
	}
	if w := s.combined(schema, v, doc, at, sub); w != "" {
		return no(w)
	}
	switch v := v.(type) {
	case string:
		if w := outside(utf8.RuneCountInString(v), "minLength", "maxLength"); w != "" {
			return no(w)
		}
		if p, ok := schema["pattern"].(string); ok && !s.finds(p, v) {
			return no("pattern")
		}
	case json.Number:
		if w := s.number(schema, v); w != "" {
			return no(w)
		}
	case []any:
		if w := outside(len(v), "minItems", "maxItems"); w != "" {
			return no(w)
		}
		each, _ := schema["items"].([]any)
		for i, x := range v {
			n := strconv.Itoa(i)
			switch {
			case i < len(each):
				if f := sub(each[i], x, doc+"/"+n, at+"/items/"+n); f != nil {
					return f
				}
			case each == nil:
				if f := sub(schema["items"], x, doc+"/"+n, at+"/items"); f != nil {
					return f
				}
			case schema["additionalItems"] == false:
				return &unfit{doc + "/" + n, at, "additionalItems"}
			default:
				if f := sub(schema["additionalItems"], x, doc+"/"+n, at+"/additionalItems"); f != nil {
					return f
				}
			}
			if schema["uniqueItems"] == true && slices.ContainsFunc(v[:i], func(o any) bool { return s.equal(o, x) }) {
				return no("uniqueItems")
			}
		}
	case map[string]any:
		return s.members(schema, v, doc, at, no, outside, sub)
	}
	return nil
}

// combined are the words that put schemas together. It returns the one that is not met.
func (s *Session) combined(schema map[string]any, v any, doc, at string, sub func(any, any, string, string) *unfit) string {
	met := func(word string) (n, of int) {
		l, _ := schema[word].([]any)
		for _, x := range l {
			if sub(x, v, doc, at+"/"+word) == nil {
				n++
			}
		}
		return n, len(l)
	}
	if n, of := met("allOf"); n < of {
		return "allOf"
	}
	if n, of := met("anyOf"); of > 0 && n == 0 {
		return "anyOf"
	}
	if n, of := met("oneOf"); of > 0 && n != 1 {
		return "oneOf"
	}
	if x, ok := schema["not"].(map[string]any); ok && sub(x, v, doc, at+"/not") == nil {
		return "not"
	}
	return ""
}

func (s *Session) members(schema, v map[string]any, doc, at string, no func(string) *unfit, outside func(int, string, string) string, sub func(any, any, string, string) *unfit) *unfit {
	if w := outside(len(v), "minProperties", "maxProperties"); w != "" {
		return no(w)
	}
	need, _ := schema["required"].([]any)
	for _, k := range need {
		if n, ok := k.(string); ok && !has(v, n) {
			return no("required")
		}
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	known, _ := schema["properties"].(map[string]any)
	like, _ := schema["patternProperties"].(map[string]any)
	needs, _ := schema["dependencies"].(map[string]any)
	for _, k := range keys {
		s.spend(len(doc) + len(at) + 2*len(k))
		below := doc + "/" + k
		found := has(known, k)
		if f := sub(known[k], v[k], below, at+"/properties/"+k); f != nil {
			return f
		}
		for p, x := range like {
			if s.finds(p, k) {
				found = true
				if f := sub(x, v[k], below, at+"/patternProperties/"+p); f != nil {
					return f
				}
			}
		}
		if !found && schema["additionalProperties"] == false {
			return &unfit{below, at, "additionalProperties"}
		} else if !found {
			if f := sub(schema["additionalProperties"], v[k], below, at+"/additionalProperties"); f != nil {
				return f
			}
		}
		if l, ok := needs[k].([]any); ok && slices.ContainsFunc(l, func(x any) bool { n, ok := x.(string); return ok && !has(v, n) }) {
			return no("dependencies")
		}
		if f := sub(needs[k], v, doc, at+"/dependencies/"+k); f != nil {
			return no("dependencies")
		}
	}
	return nil
}

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// number holds one against the limits of a schema.
func (s *Session) number(schema map[string]any, v json.Number) string {
	n, ok := rational(v)
	if !ok {
		return ""
	}
	limit := func(word string) (*big.Rat, bool) {
		k, _ := schema[word].(json.Number)
		return rational(k)
	}
	if l, ok := limit("minimum"); ok && (n.Cmp(l) < 0 || n.Cmp(l) == 0 && schema["exclusiveMinimum"] == true) {
		return "minimum"
	}
	if l, ok := limit("maximum"); ok && (n.Cmp(l) > 0 || n.Cmp(l) == 0 && schema["exclusiveMaximum"] == true) {
		return "maximum"
	}
	if l, ok := limit("multipleOf"); ok && l.Sign() > 0 && !new(big.Rat).Quo(n, l).IsInt() {
		return "multipleOf"
	}
	return ""
}

// rational reads a number that is not absurd: 1e999999999 would fill the memory.
func rational(v json.Number) (*big.Rat, bool) {
	f, err := v.Float64()
	if err != nil || len(v) > 64 || f != 0 && (f > 1e100 || f < -1e100 || f > -1e-100 && f < 1e-100) {
		return nil, false
	}
	return new(big.Rat).SetString(string(v))
}

// finds searches for a pattern of a schema. One that is no expression matches everything, as in the real thing.
func (s *Session) finds(pat, v string) bool {
	s.search(len(v), len(pat))
	re, err := rxsize.Compile(pat)
	return err != nil || re.MatchString(rxsize.Within(re, v))
}

func isType(t, v any) bool {
	if l, ok := t.([]any); ok {
		return slices.ContainsFunc(l, func(x any) bool { return isType(x, v) })
	}
	switch v := v.(type) {
	case nil:
		return t == "null"
	case bool:
		return t == "boolean"
	case string:
		return t == "string"
	case json.Number:
		return t == "number" || t == "integer" && !strings.ContainsAny(string(v), ".eE")
	case []any:
		return t == "array"
	}
	return t == "object"
}

// equal compares two values by what they are written as, with the names of an object in order.
func (s *Session) equal(a, b any) bool {
	x, ok := a.(json.Number)
	if y, both := b.(json.Number); ok && both {
		p, _ := x.Float64()
		q, _ := y.Float64()
		return p == q
	}
	if t, ok := a.(string); ok {
		s.step()
		s.touch(len(t))
		return a == b
	}
	if _, ok := b.(string); ok {
		return false
	}
	p, _ := json.Marshal(a)
	q, _ := json.Marshal(b)
	s.step()
	s.touch(len(p) + len(q))
	return bytes.Equal(p, q)
}
