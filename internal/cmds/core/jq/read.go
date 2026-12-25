package jq

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Reader takes JSON apart as jq's own parser does, whose complaints name the place where it noticed.
type Reader struct {
	src      string
	at       int
	line     int // from 1, of the next character
	col      int
	stack    []frame
	next     any
	has      bool
	token    []byte // a literal
	inString bool
	escaped  bool
	done     bool // nothing more is to come
	more     func() string
	room     func(int) bool
	weight   int // of what was read since Forget
	paid     int
}

type frame struct {
	a   *array
	o   *object
	key *string
}

const deepest = 256

// TooBig is the complaint about a value that nobody gets to hold.
const TooBig = "cannot allocate memory"

// NewReader reads what more gives, until that is nothing. room, if given, is asked whether so many bytes in all may be
// taken for what is read.
func NewReader(more func() string, room func(int) bool) *Reader {
	return &Reader{line: 1, more: more, room: room}
}

// Forget is called when what was read is no longer held.
func (r *Reader) Forget() { r.weight, r.paid = 0, 0 }

// Lines is how many it has read.
func (r *Reader) Lines() int {
	if r.col > 0 && strings.Contains(r.src[r.at:], "\n") { // jq takes whole lines
		return r.line
	}
	return r.line - 1
}

// Value is the next value, false at the end, or the complaint of the parser.
func (r *Reader) Value() (v any, ok bool, bad string) {
	for n := 0; ; n++ {
		if n&(32<<10-1) == 32<<10-1 || r.weight > r.paid {
			r.paid = r.weight + r.weight/8 + 64<<10
			if r.room != nil && !r.room(r.paid) {
				r.stack, r.has, r.token, r.inString = nil, false, nil, false
				return nil, false, TooBig
			}
		}
		if r.at >= len(r.src) {
			if r.done || r.more == nil {
				break
			}
			if r.src, r.at = r.more(), 0; r.src == "" {
				break
			}
			if r.line == 1 && r.col == 0 {
				r.src = strings.TrimPrefix(r.src, "\ufeff")
			}
			continue
		}
		c := r.src[r.at]
		r.at++
		if r.col++; c == '\n' {
			r.line++
			r.col = 0
		}
		v, ok, bad := r.scan(c)
		if bad != "" {
			if bad != TooBig {
				bad = fmt.Sprintf("%s at line %d, column %d", bad, r.line, r.col)
			}
			r.stack, r.has, r.token, r.inString = nil, false, nil, false
			return nil, false, bad
		}
		if ok {
			r.place(v) // whoever reads may gather them
			return v, true, ""
		}
	}
	if r.done {
		return nil, false, ""
	}
	r.done = true
	end := func(s string) (any, bool, string) {
		return nil, false, fmt.Sprintf("%s at EOF at line %d, column %d", s, r.line, r.col)
	}
	if r.inString {
		return end("Unfinished string")
	}
	if bad := r.literal(); bad != "" {
		return end(bad)
	}
	switch {
	case len(r.stack) > 0:
		return end("Unfinished JSON term")
	case r.has:
		r.has = false
		return r.next, true, ""
	}
	return nil, false, ""
}

func (r *Reader) scan(c byte) (v any, ok bool, bad string) {
	if r.inString {
		switch {
		case r.escaped:
			r.escaped = false
			r.token = append(r.token, c)
		case c == '"':
			r.inString = false
			if slices.ContainsFunc(r.token, func(c byte) bool { return c < ' ' }) {
				return nil, false, "Invalid string: control characters from U+0000 through U+001F must be escaped"
			}
			s, bad := unquote(string(r.token))
			r.token = r.token[:0]
			if bad != "" {
				return nil, false, bad
			}
			return r.took(s)
		default:
			r.escaped = c == '\\'
			r.weight += 3 // the token grows by moving, and then a string is made of it
			r.token = append(r.token, c)
		}
		return nil, false, ""
	}
	switch c {
	case ' ', '\t', '\r', '\n', '[', '{', ':', ',', ']', '}', '"':
	default:
		r.token = append(r.token, c)
		return nil, false, ""
	}
	top := len(r.stack) == 0
	was := r.next
	had := r.has && top
	if bad := r.literal(); bad != "" {
		return nil, false, bad
	}
	if top && r.has && !had { // a number at the top ends where something else begins
		had, was = true, r.next
	}
	switch c {
	case '"':
		if had {
			r.has = false
		}
		r.inString = true
	case '[', '{':
		if had {
			r.has = false
		}
		if r.has {
			return nil, false, "Expected separator between values"
		}
		if len(r.stack) >= deepest {
			return nil, false, "Exceeds depth limit for parsing"
		}
		f := frame{a: list()}
		r.weight += 160
		if c == '{' {
			f = frame{o: newObject()}
		}
		r.stack = append(r.stack, f)
	case ':':
		if top {
			return nil, false, "Expected string key before ':'"
		}
		f := &r.stack[len(r.stack)-1]
		if f.o == nil {
			return nil, false, "':' not as part of an object"
		}
		if !r.has {
			return nil, false, "Expected string key before ':'"
		}
		if f.key != nil {
			return nil, false, "':' should follow a key"
		}
		s, ok := r.next.(string)
		if !ok {
			return nil, false, "Object keys must be strings"
		}
		f.key, r.has = &s, false
	case ',':
		if top {
			return nil, false, "Expected value before ','"
		}
		if !r.has {
			return nil, false, "Expected value before ','"
		}
		if bad := r.add(); bad != "" {
			return nil, false, bad
		}
	case ']', '}':
		if top {
			return nil, false, "Unmatched '" + string(c) + "'"
		}
		f := r.stack[len(r.stack)-1]
		if (c == ']') != (f.a != nil) {
			return nil, false, "Unmatched '" + string(c) + "'"
		}
		if r.has {
			if bad := r.add(); bad != "" {
				return nil, false, bad
			}
		} else if f.a != nil && len(f.a.l) > 0 {
			return nil, false, "Expected another array element"
		} else if f.o != nil && f.key != nil {
			return nil, false, "Unmatched '}'"
		} else if f.o != nil && len(f.o.keys) > 0 {
			return nil, false, "Expected another key-value pair"
		}
		r.stack = r.stack[:len(r.stack)-1]
		if f.a != nil {
			r.next = f.a
		} else {
			r.next = f.o
		}
		r.has = true
		if len(r.stack) == 0 {
			r.has = false
			return r.next, true, ""
		}
	}
	if had {
		r.has = r.has && c != ' ' && c != '\t' && c != '\r' && c != '\n'
		return was, true, ""
	}
	return nil, false, ""
}

// took has a value that was read whole: a string, or what a literal says.
func (r *Reader) took(v any) (any, bool, string) {
	if r.has {
		return nil, false, "Expected separator between values"
	}
	if len(r.stack) == 0 {
		if _, ok := v.(string); ok {
			return v, true, ""
		}
	}
	r.next, r.has = v, true
	return nil, false, ""
}

// place counts what a value takes in a list, which grows by moving, besides what was counted while it was read.
func (r *Reader) place(v any) {
	r.weight += 32
	if n, ok := v.(number); ok {
		r.weight += weigh(n)
	}
}

// add puts the value that was read into what is open.
func (r *Reader) add() string {
	f := &r.stack[len(r.stack)-1]
	r.has = false
	r.place(r.next)
	if f.a != nil {
		f.a.l = append(f.a.l, r.next)
		*f.a.last = len(f.a.l)
		if f.a.weight, f.a.deep = heavier(f.a.weight, f.a.deep, 16, r.next); f.a.weight > maxWeight {
			return TooBig
		}
		return ""
	}
	if f.key == nil {
		return "Objects must consist of key:value pairs"
	}
	r.weight += 128
	f.o.put(*f.key, r.next)
	f.key = nil
	return pick(f.o.weight > maxWeight, TooBig, "")
}

// literal ends one, if there is any.
func (r *Reader) literal() string {
	if len(r.token) == 0 {
		return ""
	}
	s := string(r.token)
	r.token = r.token[:0]
	var v any
	word := ""
	switch s[0] {
	case 't':
		v, word = true, "true"
	case 'f':
		v, word = false, "false"
	case 'n':
		if strings.HasPrefix(s, "nu") {
			word = "null"
		}
	}
	if word != "" {
		if s != word {
			return "Invalid literal"
		}
	} else if v = parseNumber(s); v == nil {
		return "Invalid numeric literal"
	}
	_, _, bad := r.took(v)
	return bad
}

// parseNumber reads a number, and keeps how it was written when that says more than its value.
func parseNumber(s string) any {
	switch t := strings.ToLower(strings.TrimLeft(s, "+-")); {
	case len(s)-len(t) > 1:
		return nil
	case t == "nan":
		return number{f: nan, text: "null"}
	case t == "infinity" || t == "inf":
		return math.Inf(pick(s[0] == '-', -1, 1))
	}
	i := 0
	if i < len(s) && (s[i] == '-' || s[i] == '+') {
		i++
	}
	digits, dot, end := 0, false, len(s)
	for j := i; j < len(s); j++ {
		c := s[j]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' && !dot {
			dot = true
		} else if (c == 'e' || c == 'E') && digits > 0 {
			end = j
			break
		} else {
			return nil
		}
	}
	if digits == 0 {
		return nil
	}
	if end < len(s) {
		x := strings.TrimLeft(s[end+1:], "+-")
		if len(s)-end-1-len(x) > 1 || x == "" || strings.Trim(x, "0123456789") != "" {
			return nil
		}
	}
	f, _ := strconv.ParseFloat(s, 64)
	n := canonical(s[i:min(end, len(s))], s[min(end, len(s)):])
	if s[0] == '-' {
		n = "-" + n
	}
	if n == formatNumber(f) {
		return f
	}
	if len(n) > 1<<16 || digits > 1<<16 {
		return f
	}
	return number{f: f, text: n}
}

// canonical writes a decimal as the library of jq does: with a point where that is near, or in powers of ten.
func canonical(m, x string) string {
	whole, part, _ := strings.Cut(m, ".")
	e := 0
	if x != "" {
		e, _ = strconv.Atoi(strings.TrimPrefix(x[1:], "+"))
	}
	digits := strings.TrimLeft(whole+part, "0")
	if digits == "" {
		digits = "0"
	}
	e -= len(part) // digits × 10^e
	at := len(digits) + e
	switch {
	case e == 0:
		return digits
	case e < 0 && at > -6:
		if at > 0 {
			return digits[:at] + "." + digits[at:]
		}
		return "0." + strings.Repeat("0", -at) + digits
	}
	s := digits[:1]
	if len(digits) > 1 {
		s += "." + digits[1:]
	}
	if at-1 >= 0 {
		return s + "E+" + strconv.Itoa(at-1)
	}
	return s + "E" + strconv.Itoa(at-1)
}

// unquote reads what is between the quotes of a JSON string.
func unquote(s string) (string, string) {
	if strings.IndexByte(s, '\\') < 0 && utf8.ValidString(s) {
		return s, ""
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			r, n := utf8.DecodeRuneInString(s[i:])
			b = utf8.AppendRune(b, r)
			i += n
			continue
		}
		if i++; i >= len(s) {
			return "", "Expected escape character at end of string"
		}
		c := s[i]
		i++
		switch c {
		case '\\', '"', '/':
			b = append(b, c)
		case 'b':
			b = append(b, '\b')
		case 'f':
			b = append(b, '\f')
		case 't':
			b = append(b, '\t')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 'u':
			r, ok := hex4(s[i:])
			if !ok {
				return "", pick(len(s)-i < 4, `Invalid \uXXXX escape`, `Invalid characters in \uXXXX escape`)
			}
			i += 4
			if r >= 0xd800 && r < 0xdc00 {
				low, ok := rune(0), false
				if strings.HasPrefix(s[i:], `\u`) {
					low, ok = hex4(s[i+2:])
				}
				if !ok || low < 0xdc00 || low >= 0xe000 {
					return "", `Invalid \uXXXX\uXXXX surrogate pair escape`
				}
				r = 0x10000 + (r-0xd800)<<10 + (low - 0xdc00)
				i += 6
			}
			b = utf8.AppendRune(b, r)
		default:
			return "", "Invalid escape"
		}
	}
	return string(b), ""
}

func hex4(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(s[:4], 16, 16)
	return rune(n), err == nil
}

// fromJSON is a value of one text.
func fromJSON(s string, room func(int) bool) (any, string) {
	r := &Reader{src: s, line: 1, room: room}
	v, ok, bad := r.Value()
	if bad != "" || !ok {
		return nil, bad
	}
	if _, more, bad := r.Value(); bad != "" {
		return nil, bad
	} else if more {
		return nil, "Unexpected extra JSON values"
	}
	return v, ""
}
