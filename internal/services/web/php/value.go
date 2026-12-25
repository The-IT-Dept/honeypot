package php

import (
	"math"
	"strconv"
	"strings"
)

// A value is nil, bool, int64, float64, string, *Array, *object, *closure or *stream.

// Array is PHP's: an ordered map whose keys are int64 or string. Assigning one copies it, which happens when one of the
// two is next changed: until then both are shared.
type Array struct {
	keys   []any // gone{} where one was removed
	vals   []any
	at     map[any]int
	free   int64 // the next number
	shared bool
	cursor int
}

type gone struct{}

// NewArray makes an array that counts from 0.
func NewArray(vals ...any) *Array {
	a := &Array{}
	for _, v := range vals {
		a.push(v)
	}
	return a
}

// FromMap makes an array of one value for each name, in the order of names.
func FromMap(names []string, get func(string) any) *Array {
	a := &Array{}
	for _, n := range names {
		a.Set(n, get(n))
	}
	return a
}

// key makes of a value what an array files it under: "7" is 7.
func key(v any) any {
	switch v := v.(type) {
	case int64:
		return v
	case string:
		if n := len(v); n > 0 && n < 20 && (isDigit(v[0]) || v[0] == '-' && n > 1) {
			if i, err := strconv.ParseInt(v, 10, 64); err == nil && strconv.FormatInt(i, 10) == v {
				return i
			}
		}
		return v
	case nil:
		return ""
	}
	return integer(v)
}

func (a *Array) len() int { return len(a.at) }

func (a *Array) get(k any) (any, bool) {
	i, ok := a.at[key(k)]
	if !ok {
		return nil, false
	}
	return a.vals[i], true
}

// Set files v under k.
func (a *Array) Set(k, v any) {
	k = key(k)
	if i, ok := a.at[k]; ok {
		a.vals[i] = v
		return
	}
	if a.at == nil {
		a.at = map[any]int{}
	}
	a.at[k] = len(a.keys)
	a.keys, a.vals = append(a.keys, k), append(a.vals, v)
	if n, ok := k.(int64); ok && n >= a.free && n < math.MaxInt64 {
		a.free = n + 1
	}
}

func (a *Array) push(v any) { a.Set(a.free, v) }

func (a *Array) del(k any) {
	k = key(k)
	i, ok := a.at[k]
	if !ok {
		return
	}
	delete(a.at, k)
	a.keys[i], a.vals[i] = gone{}, nil
	if len(a.keys) > 16 && len(a.at) < len(a.keys)/2 {
		*a = *a.copy()
	}
}

func (a *Array) copy() *Array {
	b := &Array{free: a.free, at: make(map[any]int, len(a.at)), keys: make([]any, 0, len(a.at)), vals: make([]any, 0, len(a.at))}
	for i, k := range a.keys {
		if k != (gone{}) {
			b.at[k] = len(b.keys)
			b.keys, b.vals = append(b.keys, k), append(b.vals, share(a.vals[i]))
		}
	}
	return b
}

// each calls f with every entry until it says no.
func (a *Array) each(f func(k, v any) bool) {
	keys, vals := a.keys, a.vals
	for i, k := range keys {
		if k != (gone{}) && !f(k, vals[i]) {
			return
		}
	}
}

// values are the values in order.
func (a *Array) values() []any {
	l := make([]any, 0, a.len())
	a.each(func(_, v any) bool { l = append(l, v); return true })
	return l
}

// share marks an array as having one more holder.
func share(v any) any {
	if a, ok := v.(*Array); ok {
		a.shared = true
	}
	return v
}

type object struct {
	class *class
	props *Array
	id    int64
}

type closure struct {
	f    *function
	this *object
	vars map[string]*slot
	name string // of a function by that name, if there is no f
}

// slot holds the value of a variable. A string that is built up or changed byte by byte is kept as buf, so that a loop
// over a long one does not copy it each time round.
type slot struct {
	v     any
	buf   []byte
	stale bool // v is older than buf
}

func (s *slot) get() any {
	if s.stale {
		s.v, s.stale = string(s.buf), false
	}
	return s.v
}

func (s *slot) set(v any) { s.v, s.buf, s.stale = v, nil, false }

// bytes readies the slot's string for changes.
func (s *slot) bytes() []byte {
	if s.buf == nil {
		t := str(s.v)
		s.buf = append(make([]byte, 0, len(t)*2+16), t...)
	}
	return s.buf
}

func str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case bool:
		if v {
			return "1"
		}
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return decimal(v, 14)
	case *Array:
		return "Array"
	case *stream:
		return "Resource id #" + strconv.FormatInt(v.id, 10)
	case *object, *closure:
		return "Object"
	}
	return ""
}

// decimal writes a number with so many digits, as echo does with 14; or, with 17, as exactly as need be, as var_dump does.
func decimal(v float64, digits int) string {
	switch {
	case math.IsNaN(v):
		return "NAN"
	case math.IsInf(v, 1):
		return "INF"
	case math.IsInf(v, -1):
		return "-INF"
	}
	n := digits - 1
	if digits == 17 {
		n = -1
	}
	m, e, _ := strings.Cut(strconv.FormatFloat(v, 'e', n, 64), "e")
	exp, _ := strconv.Atoi(e)
	if strings.Contains(m, ".") {
		m = strings.TrimRight(strings.TrimRight(m, "0"), ".")
	}
	if exp >= -4 && exp < digits {
		f, _ := strconv.ParseFloat(m+"e"+e, 64)
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	if !strings.Contains(m, ".") {
		m += ".0"
	}
	return m + "E" + e[:1] + strconv.Itoa(max(exp, -exp))
}

// exact is str, but for the digits of a number.
func exact(v any) string {
	if f, ok := v.(float64); ok {
		return decimal(f, 17)
	}
	return str(v)
}

// numeric reads the number a string begins with. whole says that there is nothing else in it.
func numeric(s string) (v any, whole bool) {
	t := strings.TrimLeft(s, " \t\n\r\v\f")
	n, dot, exp := 0, false, false
	if n < len(t) && (t[n] == '-' || t[n] == '+') {
		n++
	}
	digits := 0
	for ; n < len(t); n++ {
		switch c := t[n]; {
		case isDigit(c):
			digits++
			continue
		case c == '.' && !dot && !exp:
			dot = true
			continue
		case (c == 'e' || c == 'E') && digits > 0 && !exp:
			m := n + 1
			if m < len(t) && (t[m] == '-' || t[m] == '+') {
				m++
			}
			if m < len(t) && isDigit(t[m]) {
				exp, n = true, m
				continue
			}
		}
		break
	}
	if digits == 0 {
		return int64(0), false
	}
	whole = strings.TrimRight(t[n:], " \t\n\r\v\f") == ""
	if !dot && !exp {
		if i, err := strconv.ParseInt(t[:n], 10, 64); err == nil {
			return i, whole
		}
	}
	f, _ := strconv.ParseFloat(t[:n], 64)
	return f, whole
}

// num is a value as int64 or float64.
func num(v any) any {
	switch v := v.(type) {
	case int64, float64:
		return v
	case string:
		n, _ := numeric(v)
		return n
	case nil:
		return int64(0)
	}
	if truth(v) {
		return int64(1)
	}
	return int64(0)
}

func integer(v any) int64 {
	switch n := num(v).(type) {
	case int64:
		return n
	case float64:
		if n > -9.2e18 && n < 9.2e18 { // false for NAN
			return int64(n)
		}
	}
	return 0
}

func float(v any) float64 {
	switch n := num(v).(type) {
	case int64:
		return float64(n)
	case float64:
		return n
	}
	return 0
}

func truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case int64:
		return v != 0
	case float64:
		return v != 0
	case string:
		return v != "" && v != "0"
	case *Array:
		return v.len() > 0
	}
	return true
}

func typeName(v any) string {
	switch v := v.(type) {
	case nil:
		return "NULL"
	case bool:
		return "boolean"
	case int64:
		return "integer"
	case float64:
		return "double"
	case string:
		return "string"
	case *Array:
		return "array"
	case *stream:
		if v.closed {
			return "resource (closed)"
		}
		return "resource"
	}
	return "object"
}

// size is how long a value is that is gone over byte by byte.
func size(v any) int {
	if s, ok := v.(string); ok {
		return len(s)
	}
	return 0
}

// same is ===.
func (m *vm) same(a, b any, depth int) bool {
	m.step(1)
	m.over(min(size(a), size(b)))
	x, ok := a.(*Array)
	y, ok2 := b.(*Array)
	if ok != ok2 || !ok {
		return !ok && !ok2 && a == b
	}
	if x == y {
		return true
	}
	if x.len() != y.len() || depth > maxDepth {
		return false
	}
	equal := true
	x.each(func(k, v any) bool {
		w, ok := y.get(k)
		equal = ok && m.same(v, w, depth+1)
		return equal
	})
	return equal
}

// compare is <=>, by the rules of PHP 8. ok is false for what is neither less nor more nor the same.
func (m *vm) compare(a, b any, depth int) (c int, ok bool) {
	m.step(1)
	m.over(size(a) + size(b))
	order := func(less, more bool) (int, bool) {
		switch {
		case less:
			return -1, true
		case more:
			return 1, true
		}
		return 0, true
	}
	if s, isS := a.(string); isS && b == nil {
		return order(false, s != "")
	}
	if s, isS := b.(string); isS && a == nil {
		return order(s != "", false)
	}
	_, boolA := a.(bool)
	_, boolB := b.(bool)
	if boolA || boolB || a == nil || b == nil {
		x, y := truth(a), truth(b)
		return order(!x && y, x && !y)
	}
	x, arrA := a.(*Array)
	y, arrB := b.(*Array)
	switch {
	case arrA && arrB:
		if x.len() != y.len() || depth > maxDepth {
			return order(x.len() < y.len(), x.len() >= y.len())
		}
		c, ok = 0, true
		x.each(func(k, v any) bool {
			w, there := y.get(k)
			if !there {
				c, ok = 1, false
				return false
			}
			c, ok = m.compare(v, w, depth+1)
			return c == 0 && ok
		})
		return c, ok
	case arrA:
		return 1, true
	case arrB:
		return -1, true
	}
	s, strA := a.(string)
	t, strB := b.(string)
	na, okA := a, true
	nb, okB := b, true
	if strA {
		na, okA = numeric(s)
	}
	if strB {
		nb, okB = numeric(t)
	}
	if strA && strB && (!okA || !okB) || strA && !okA || strB && !okB {
		s, t = str(a), str(b)
		return order(s < t, s > t)
	}
	switch na.(type) {
	case int64, float64:
	default: // objects
		if a == b {
			return 0, true
		}
		return 1, false
	}
	if i, isI := na.(int64); isI {
		if j, isJ := nb.(int64); isJ {
			return order(i < j, i > j)
		}
	}
	f, g := float(na), float(nb)
	return order(f < g, f > g)
}

func (m *vm) equal(a, b any) bool { c, ok := m.compare(a, b, 0); return ok && c == 0 }
