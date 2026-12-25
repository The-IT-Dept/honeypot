package jq

import (
	"cmp"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Values are nil, bool, float64, number, string, *array and *object. They never change once somebody else has them.

// number is one that was read and not reckoned with: jq 1.7 prints it as it was written.
type number struct {
	f    float64
	text string
}

// array holds its values, and about how many bytes they take with all that is in them.
type array struct {
	l      []any
	weight int
	deep   int
	last   *int // how much of what lies behind l is taken, so that adding to the newest array need not copy it
}

type object struct {
	keys   []string // in the order they came in
	m      map[string]any
	weight int
	deep   int
}

const (
	maxWeight = 48 << 20 // of one value
	maxText   = 16 << 20 // of one string
	maxDeep   = 10_000   // values inside one another: what goes through one takes that much stack
)

// deep is how many values are inside one another in v.
func deep(v any) int {
	switch v := v.(type) {
	case *array:
		return v.deep
	case *object:
		return v.deep
	}
	return 0
}

// heavier is the weight of what weighed so much before v came into it, and how deep it is then. Too deep is too heavy.
func heavier(weight, depth, more int, v any) (int, int) {
	depth = max(depth, deep(v)+1)
	if depth > maxDeep {
		return maxWeight + 1, depth
	}
	return min(maxWeight+1, weight+more+weigh(v)), depth
}

// part is p, which is a part of a string of n bytes. Were it kept as it is, all of the string would be kept with it, and
// only p counts.
func part(p string, n int) string {
	if n > 128 && 2*len(p) < n {
		return strings.Clone(p)
	}
	return p
}

func weigh(v any) int {
	switch v := v.(type) {
	case string:
		return 24 + len(v)
	case number:
		return 40 + len(v.text)
	case *array:
		return v.weight
	case *object:
		return v.weight
	}
	return 16
}

// tooBig is the error of a value that nobody gets to hold.
var tooBig = &failure{fatal: TooBig}

func list(l ...any) *array {
	a := &array{l: l, weight: 48}
	for _, v := range l {
		a.weight, a.deep = heavier(a.weight, a.deep, 16, v)
	}
	n := len(l)
	a.last = &n
	return a
}

// with is a and one more.
func (a *array) with(l ...any) *array {
	b := &array{l: a.l, weight: a.weight, deep: a.deep, last: a.last}
	if a.last == nil || *a.last != len(a.l) {
		b.l = slices.Clone(a.l)
		b.last = new(int)
	}
	for _, v := range l {
		b.weight, b.deep = heavier(b.weight, b.deep, 16, v)
	}
	b.l = append(b.l, l...)
	*b.last = len(b.l)
	return b
}

func newObject() *object { return &object{m: map[string]any{}, weight: 64} }

// put is for an object that nobody else has yet.
func (o *object) put(k string, v any) {
	old, ok := o.m[k]
	if ok {
		o.weight -= weigh(old)
	} else {
		o.keys = append(o.keys, k)
		o.weight = min(maxWeight+1, o.weight+64+len(k))
	}
	o.m[k] = v
	o.weight, o.deep = heavier(o.weight, o.deep, 0, v)
}

func (o *object) clone() *object {
	c := &object{keys: slices.Clone(o.keys), m: make(map[string]any, len(o.m)+1), weight: o.weight, deep: o.deep}
	for k, v := range o.m {
		c.m[k] = v
	}
	return c
}

func (o *object) without(k string) *object {
	if _, ok := o.m[k]; !ok {
		return o
	}
	c := o.clone()
	c.weight -= weigh(c.m[k])
	delete(c.m, k)
	c.keys = slices.DeleteFunc(c.keys, func(x string) bool { return x == k })
	return c
}

func (o *object) sorted() []string {
	l := slices.Clone(o.keys)
	slices.Sort(l)
	return l
}

func plain(v any) any {
	if n, ok := v.(number); ok {
		return n.f
	}
	return v
}

func toFloat(v any) (float64, bool) {
	switch v := v.(type) {
	case float64:
		return v, true
	case number:
		return v.f, true
	}
	return 0, false
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64, number:
		return "number"
	case string:
		return "string"
	case *array:
		return "array"
	}
	return "object"
}

func truth(v any) bool { return v != nil && v != false }

func rank(v any) int {
	switch v := v.(type) {
	case nil:
		return 0
	case bool:
		if v {
			return 2
		}
		return 1
	case float64, number:
		return 3
	case string:
		return 4
	case *array:
		return 5
	}
	return 6
}

// compare has the order that jq sorts by.
func compare(a, b any) int {
	if d := cmp.Compare(rank(a), rank(b)); d != 0 {
		return d
	}
	switch x := plain(a).(type) {
	case float64:
		y, _ := toFloat(b)
		if x < y || math.IsNaN(x) { // jq has nan below every number
			return -1
		}
		if x == y {
			return exactly(a, b)
		}
		return 1
	case string:
		return strings.Compare(x, b.(string))
	case *array:
		if y := b.(*array); x != y {
			return slices.CompareFunc(x.l, y.l, compare)
		}
	case *object:
		y := b.(*object)
		if x == y {
			return 0
		}
		k, l := x.sorted(), y.sorted()
		if d := slices.Compare(k, l); d != 0 {
			return d
		}
		for _, n := range k {
			if d := compare(x.m[n], y.m[n]); d != 0 {
				return d
			}
		}
	}
	return 0
}

// exactly compares numbers that are the same but for the digits that a float has no room for.
func exactly(a, b any) int {
	x, y := written(a), written(b)
	if x == y || len(x)+len(y) > 1000 || strings.Contains(x+y, "E") {
		return 0
	}
	p, ok := new(big.Rat).SetString(x)
	q, too := new(big.Rat).SetString(y)
	if !ok || !too {
		return 0
	}
	return p.Cmp(q)
}

func written(v any) string {
	if n, ok := v.(number); ok {
		return n.text
	}
	f, _ := v.(float64)
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// formatNumber writes a number as jq does: 17 digits at most, the fewest that read back the same.
func formatNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "null"
	case math.IsInf(f, 0):
		f = math.Copysign(math.MaxFloat64, f)
	case f == 0:
		if math.Signbit(f) {
			return "-0"
		}
		return "0"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	sign := ""
	if s[0] == '-' {
		sign, s = "-", s[1:]
	}
	m, x, _ := strings.Cut(s, "e")
	digits := strings.Replace(m, ".", "", 1)
	e, _ := strconv.Atoi(x)
	switch at := e + 1; {
	case at <= -5 || at > len(digits)+15:
		if len(digits) > 1 {
			digits = digits[:1] + "." + digits[1:]
		}
		if e < 0 {
			return sign + digits + "e-" + pad(-e)
		}
		return sign + digits + "e+" + pad(e)
	case at <= 0:
		return sign + "0." + strings.Repeat("0", -at) + digits
	case at >= len(digits):
		return sign + digits + strings.Repeat("0", at-len(digits))
	default:
		return sign + digits[:at] + "." + digits[at:]
	}
}

func pad(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// style is how values are written.
type style struct {
	indent string // "" is all in one line
	sort   bool
	ascii  bool
	hues   *[8]string
	limit  int
	spill  func([]byte) []byte
}

const plainHue = "\x1b[0m"

// Hues are the colours of null, false, true, numbers, strings, arrays, objects and keys, unless spec, which is what
// $JQ_COLORS has, says others.
func Hues(spec string) (h *[8]string, ok bool) {
	usual := [8]string{"0;90", "0;39", "0;39", "0;39", "0;32", "1;39", "1;39", "1;34"}
	mine := usual
	ok = strings.Trim(spec, "0123456789;:") == ""
	if ok && spec != "" {
		for i, c := range strings.SplitN(spec, ":", 9)[:min(8, strings.Count(spec, ":")+1)] {
			mine[i] = c
		}
	}
	for i := range mine {
		mine[i] = "\x1b[" + mine[i][:min(len(mine[i]), 32)] + "m"
	}
	return &mine, ok
}

func (s *style) write(b []byte, v any, depth int) []byte {
	if s.limit > 0 && len(b) > s.limit {
		return b
	}
	put := func(l ...string) {
		for _, x := range l {
			b = append(b, x...)
		}
	}
	hue, key, plain := "", "", ""
	if s.hues != nil {
		hue, key, plain = s.hues[rank(v)], s.hues[7], plainHue
	}
	line := func(n int) {
		if s.indent != "" {
			b = append(b, '\n')
			for range n {
				b = append(b, s.indent...)
			}
		}
	}
	put(hue)
	switch v := v.(type) {
	case nil:
		put("null")
	case bool:
		b = strconv.AppendBool(b, v)
	case float64:
		put(formatNumber(v))
	case number:
		put(v.text)
	case string:
		if s.limit > 0 && len(v) > s.limit { // no more is looked at
			v = v[:s.limit]
		}
		b = s.quoted(b, v)
	case *array:
		put("[")
		for i, x := range v.l {
			if i > 0 {
				put(hue, ",")
			}
			line(depth + 1)
			if b = s.write(b, x, depth+1); s.spill != nil && len(b) > 64<<10 {
				b = s.spill(b)
			}
		}
		if len(v.l) > 0 {
			put(hue)
			line(depth)
			put(hue)
		}
		put("]")
	case *object:
		put("{")
		keys := v.keys
		if s.sort {
			keys = v.sorted()
		}
		for i, k := range keys {
			if i > 0 {
				put(hue, ",")
			}
			line(depth + 1)
			put(plain, key)
			b = s.quoted(b, k)
			put(plain, hue, ":")
			if s.indent != "" {
				put(" ")
			}
			put(plain)
			if b = s.write(b, v.m[k], depth+1); s.spill != nil && len(b) > 64<<10 {
				b = s.spill(b)
			}
		}
		if len(keys) > 0 {
			put(hue)
			line(depth)
			put(hue)
		}
		put("}")
	}
	put(plain)
	return b
}

// quoted writes a string, and a long one a piece at a time.
func (s *style) quoted(b []byte, v string) []byte {
	const piece = 32 << 10
	b = append(b, '"')
	for s.spill != nil && len(v) > piece {
		n := piece
		for !utf8.RuneStart(v[n]) && n > piece-utf8.UTFMax {
			n--
		}
		b, v = s.spill(appendText(b, v[:n], s.ascii)), v[n:]
	}
	return append(appendText(b, v, s.ascii), '"')
}

func appendText(b []byte, s string, ascii bool) []byte {
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\n':
				b = append(b, `\n`...)
			case '\t':
				b = append(b, `\t`...)
			case '\r':
				b = append(b, `\r`...)
			case '\b':
				b = append(b, `\b`...)
			case '\f':
				b = append(b, `\f`...)
			default:
				if c < 0x20 || c == 0x7f {
					b = appendEscape(b, rune(c))
				} else {
					b = append(b, c)
				}
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if i += n; !ascii {
			b = utf8.AppendRune(b, r)
		} else if r > 0xffff {
			b = appendEscape(appendEscape(b, 0xd800+(r-0x10000)>>10), 0xdc00+(r-0x10000)&0x3ff)
		} else {
			b = appendEscape(b, r)
		}
	}
	return b
}

func appendEscape(b []byte, r rune) []byte {
	const hex = "0123456789abcdef"
	return append(b, '\\', 'u', hex[r>>12&15], hex[r>>8&15], hex[r>>4&15], hex[r&15])
}

// text is the JSON of a value, no longer than about most. That of any other in.text makes.
func text(v any, most int) string {
	s := style{limit: most}
	return string(s.write(nil, v, 0))
}

// short is what an error shows of a value.
func short(v any) string {
	s := text(v, 64)
	if len(s) <= 14 {
		return s
	}
	n := 14 - 3
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// Style is how values are written.
type Style struct {
	Indent      string // "" puts all in one line
	Sort, ASCII bool
	Hues        *[8]string // nil for none
	// Spill, if set, takes what there is of a long text, and gives the buffer for the rest.
	Spill func([]byte) []byte
}

// Append writes v after b.
func (s Style) Append(b []byte, v any) []byte {
	x := style{indent: s.Indent, sort: s.Sort, ascii: s.ASCII, hues: s.Hues, spill: s.Spill}
	return x.write(b, v, 0)
}

// Truth is what a condition makes of v.
func Truth(v any) bool { return truth(v) }

// List and Object make values of others.
func List(l ...any) any { return list(l...) }

// Object makes one of keys and values in turn.
func Object(kv ...any) any {
	o := newObject()
	for p := range slices.Chunk(kv, 2) {
		o.put(p[0].(string), p[1])
	}
	return o
}

// Parse reads one value.
func Parse(s string) (any, bool) {
	v, bad := fromJSON(s, nil)
	return v, bad == "" && strings.TrimSpace(s) != ""
}

// Stream takes v apart as --stream does, or fails when there is too much of it: room says whether there is any for so many
// bytes in all.
func Stream(v any, room func(int) bool) ([]any, bool) {
	var l []any
	weight := 0
	add := func(path []any, more ...any) {
		x := list(append([]any{list(slices.Clone(path)...)}, more...)...)
		if weight += x.weight; !room(weight) {
			weight = maxWeight + 1
		}
		l = append(l, x)
	}
	var walk func(v any, path []any)
	inside := func(path []any, n int, key func(int) any, at func(int) any) {
		for i := 0; i < n && weight <= maxWeight; i++ {
			walk(at(i), append(path, key(i)))
		}
		add(append(path, key(n-1)))
	}
	walk = func(v any, path []any) {
		switch x := v.(type) {
		case *array:
			if len(x.l) > 0 {
				inside(path, len(x.l), func(i int) any { return float64(i) }, func(i int) any { return x.l[i] })
				return
			}
		case *object:
			if len(x.keys) > 0 {
				inside(path, len(x.keys), func(i int) any { return x.keys[i] }, func(i int) any { return x.m[x.keys[i]] })
				return
			}
		}
		add(path, v)
	}
	walk(v, nil)
	return l, weight <= maxWeight
}
