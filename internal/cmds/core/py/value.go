package py

import (
	"math/big"
	"reflect"
	"sync"
	"unicode/utf8"
)

// Value is a Python object. Go's bool, int64, *big.Int (only when it does not fit in an int64), float64, complex128
// and string stand for themselves; the rest are the types below. nil is no value at all.
type Value = any

type (
	noneT    struct{}
	notImplT struct{}
	ellipsis struct{}
)

// The singletons.
var (
	None           Value = noneT{}
	NotImplemented Value = notImplT{}
	Ellipsis       Value = ellipsis{}
)

type (
	// Bytes is an immutable string of bytes.
	Bytes string
	// ByteArray is a mutable one.
	ByteArray struct {
		b []byte
		mark
	}
	// Tuple is what it says.
	Tuple struct {
		l []Value
		mark
	}
	// List is what it says.
	List struct {
		l []Value
		mark
	}
	// Slice is a[lo:hi:step].
	Slice struct {
		lo, hi, step Value
		mark
	}
	// Range is that of range().
	Range struct{ lo, hi, step int64 }
	// Set is a set or a frozenset.
	Set struct {
		d      Dict
		frozen bool
		tidied int // how many places d had when tidy last put it in order
	}
	cell struct {
		v Value
		mark
	}
	// Method is a function with its self.
	Method struct {
		fn, self Value
		mark
	}
	// Property is a property().
	Property struct {
		get, set, del, doc, name Value
		mark
	}
	// StaticMethod and ClassMethod wrap a function of a class.
	StaticMethod struct {
		fn Value
		mark
	}
	// ClassMethod is the other one.
	ClassMethod struct {
		fn Value
		mark
	}
	// Module is a module.
	Module struct {
		d    *Dict
		busy *Thread // that runs it, until it has
		was  int64
		mark
	}
	mapProxy struct {
		d *Dict
		mark
	}
	super struct {
		cls     *Type
		obj     Value
		objType *Type
		mark
	}
	// memView is a memoryview over the bytes of something.
	memView struct {
		of     Value
		b      []byte
		all    *ByteArray // the array that b is a part of
		format string
		size   int
		fixed  bool
		freed  bool
		common *sync.Mutex // that of the mapping it shows, whose bytes other processes change
		mark
	}
	// Iter is an iterator of Go's.
	Iter struct {
		typ  *Type
		next func(t *Thread) (Value, bool)
		left func(t *Thread) int // about how many there are, if known
		at   Value               // what is iterated over
		more func(t *Thread, name string) (Value, bool)
		dup  func(c *copier) *Iter // makes it again for a child of os.fork
		size int                   // bytes that it holds besides at
		mark
	}
	dictView struct {
		d    *Dict
		kind byte // k, v or i
		mark
	}
	// alias is list[int].
	alias struct {
		origin Value
		args   *Tuple
		params *Tuple
		star   bool
		mark
	}
	union struct {
		args   *Tuple
		params *Tuple
		mark
	}
)

// Object is an instance of a class. val is what it holds of the builtin type its class comes from, if that has one.
type Object struct {
	cls     *Type
	dict    *Dict // nil when its class has only slots
	slots   *Dict
	val     Value
	watched bool  // its end matters: it has __del__, or a weak reference
	was     int64 // where it was before a fork, which is where it still seems to be
	mark
}

// Function is made by def.
type Function struct {
	name, qual string
	code       *Code
	globals    *Dict
	defs       []Value
	kwdefs     *Dict
	closure    []*cell
	dict       *Dict
	doc        Value
	module     Value
	ann        *Dict
	params     *Tuple
	was        int64
	mark
}

func (f *Function) attrs() *Dict {
	if f.dict == nil {
		f.dict = NewDict()
	}
	return f.dict
}

// NewList and NewTuple keep the slice.
func NewList(l ...Value) *List { return &List{l: l} }

// NewTuple keeps the slice.
func NewTuple(l ...Value) *Tuple { return &Tuple{l: l} }

// norm makes an int of n: small ones are int64.
func norm(n *big.Int) Value {
	if n.IsInt64() {
		return n.Int64()
	}
	return n
}

// base is what an instance of a class below a builtin type holds, or v.
func base(v Value) Value {
	if o, ok := v.(*Object); ok && o.val != nil {
		return o.val
	}
	return v
}

// chr is one character. Half of a surrogate pair, which UTF-8 does not have, is written the same way as other
// characters of its size.
func chr(r rune) string {
	if r >= 0xd800 && r < 0xe000 {
		b := [3]byte{0xe0 | byte(r>>12), 0x80 | byte(r>>6)&0x3f, 0x80 | byte(r)&0x3f}
		return string(b[:])
	}
	return string(r)
}

// firstRune decodes a character, knowing those of chr.
func firstRune(s string) (rune, int) {
	r, n := utf8.DecodeRuneInString(s)
	if n == 1 && r == utf8.RuneError && len(s) >= 3 && s[0] == 0xed && s[1] >= 0xa0 && s[1] < 0xc0 && s[2]&0xc0 == 0x80 {
		return rune(s[0]&0xf)<<12 | rune(s[1]&0x3f)<<6 | rune(s[2]&0x3f), 3
	}
	if n == 1 && r == utf8.RuneError {
		return rune(s[0]), 1
	}
	return r, n
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// count is the length of a string.
func count(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			i++
		} else {
			_, w := firstRune(s[i:])
			i += w
		}
		n++
	}
	return n
}

// index remembers where the characters of the string that was indexed last begin.
type index struct {
	s     string
	ascii bool
	n     int
	at    []int32 // of every 32nd
}

func (x *index) of(t *Thread, s string) {
	if x.s == s && (s == "" || x.n > 0) {
		return
	}
	if t.step(len(s) / 4096); isASCII(s) {
		x.s, x.ascii, x.n, x.at = s, true, len(s), nil
		return
	}
	at := some[int32](t, t.long(s)/32+1)
	n := 0
	for i := 0; i < len(s); n++ {
		if n%32 == 0 {
			at[n/32] = int32(i)
		}
		_, w := firstRune(s[i:])
		i += w
	}
	x.s, x.ascii, x.n, x.at = s, false, n, at
}

// byteAt is where character i begins.
func (x *index) byteAt(i int) int {
	if x.ascii {
		return i
	}
	if i >= x.n {
		return len(x.s)
	}
	at := int(x.at[i/32])
	for range i % 32 {
		_, w := firstRune(x.s[at:])
		at += w
	}
	return at
}

// address is a number for an object that no other has while it lives. It looks like CPython's, not like Go's.
func (t *Thread) address(v Value) int64 {
	was := int64(0)
	switch x := v.(type) {
	case *Object:
		was = x.was
	case *Type:
		was = x.was
	case *Function:
		was = x.was
	case *Module:
		was = x.was
	}
	if was != 0 {
		return was
	}
	r := reflect.ValueOf(v)
	var p uintptr
	switch r.Kind() {
	case reflect.Pointer:
		p = r.Pointer()
	case reflect.String:
		h := uint64(14695981039346656037)
		s := r.String()
		for i := range min(len(s), 64) {
			h = (h ^ uint64(s[i])) * 1099511628211
		}
		return t.in.home + int64(h%(1<<28))&^15
	default:
		h := int64(len(r.Type().Name())) * 77 // a thing of which there is one
		switch v.(type) {
		case int64, float64, bool, complex128, noneT, Range:
			h = t.hashOf(v)
		}
		return 0x960000 + (h&0xffff)*32
	}
	return t.in.home + int64(p&0x3fffffff)&^15
}

// is reports whether two values are one object.
func is(a, b Value) bool {
	switch x := a.(type) {
	case *big.Int:
		y, ok := b.(*big.Int)
		return ok && x.Cmp(y) == 0
	case float64:
		y, ok := b.(float64)
		return ok && (x == y || x != x && y != y)
	}
	if reflectComparable(a) && reflectComparable(b) {
		return a == b
	}
	return false
}

func reflectComparable(v Value) bool {
	switch v.(type) {
	case nil, bool, int64, float64, string, Bytes, noneT, notImplT, ellipsis, complex128:
		return true
	}
	return reflect.TypeOf(v).Kind() == reflect.Pointer || reflect.TypeOf(v).Comparable()
}
