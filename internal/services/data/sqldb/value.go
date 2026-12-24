package sqldb

import (
	"math"
	"strconv"
	"strings"
)

// Type is a column's type, as far as a client needs to know.
type Type uint8

// The types.
const (
	Null Type = iota
	Text
	Int
	Float
	Bool
	Time
)

// Value is a cell. Its text is what the client is sent.
type Value struct {
	S string
	T Type
}

// Column is a column of a table or a result.
type Column struct {
	Name string
	Type Type
}

func text(s string) Value { return Value{s, Text} }
func integer[T int | int64](n T) Value {
	return Value{strconv.FormatInt(int64(n), 10), Int}
}

func (s *Session) boolean(b bool) Value {
	switch {
	case s.D == Postgres && b:
		return Value{"t", Bool}
	case s.D == Postgres:
		return Value{"f", Bool}
	case b:
		return Value{"1", Int}
	}
	return Value{"0", Int}
}

func number(v Value) Value {
	f := v.num()
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return integer(int64(f))
	}
	return Value{strconv.FormatFloat(f, 'f', -1, 64), Float}
}

func float(f float64) Value {
	switch {
	case math.IsNaN(f) || math.IsInf(f, 0):
		return Value{}
	case f == math.Trunc(f) && math.Abs(f) < 1e15:
		return integer(int64(f))
	}
	return Value{strconv.FormatFloat(f, 'f', -1, 64), Float}
}

// num reads the number a value starts with, as MySQL does.
func (v Value) num() float64 {
	if v.T == Bool {
		if v.S == "t" {
			return 1
		}
		return 0
	}
	s := strings.TrimSpace(v.S)
	i := 0
	for i < len(s) && i < 64 && (digit(s[i]) || s[i] == '.' || i == 0 && (s[i] == '-' || s[i] == '+')) {
		i++
	}
	f, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0
	}
	return f
}

func (v Value) truth() bool { return v.T != Null && v.num() != 0 }

func numeric(v Value) bool { return v.T == Int || v.T == Float || v.T == Bool }

// compare orders two values: as numbers if either is one, otherwise as text.
func compare(a, b Value, fold bool) int {
	if numeric(a) || numeric(b) {
		x, y := a.num(), b.num()
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	}
	if fold {
		return strings.Compare(strings.ToLower(a.S), strings.ToLower(b.S))
	}
	return strings.Compare(a.S, b.S)
}

// like matches a LIKE pattern in time proportional to the product of the lengths at worst.
func like(s, p string, fold bool) bool {
	if fold {
		s, p = strings.ToLower(s), strings.ToLower(p)
	}
	i, j, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case j < len(p) && p[j] == '%':
			star, mark = j, i
			j++
		case j < len(p) && p[j] == '\\' && j+1 < len(p) && p[j+1] == s[i]:
			i++
			j += 2
		case j < len(p) && (p[j] == '_' || p[j] == s[i]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = mark, star+1
		default:
			return false
		}
	}
	for j < len(p) && p[j] == '%' {
		j++
	}
	return j == len(p)
}
