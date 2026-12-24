package cfmt

import (
	"math"
	"testing"
)

func TestFormat(t *testing.T) {
	for _, c := range []struct {
		f    string
		v    any
		want string
	}{
		{"d", int64(42), "42"}, {"05d", int64(-42), "-0042"}, {"-5d", int64(42), "42   "}, {".3d", int64(7), "007"},
		{"+d", int64(7), "+7"}, {"x", int64(255), "ff"}, {"#x", int64(255), "0xff"}, {"#o", int64(8), "010"},
		{"u", int64(-1), "18446744073709551615"}, {"x", int64(-1), "ffffffffffffffff"}, {"ld", int64(3), "3"},
		{"f", 3.14159265, "3.141593"}, {".2f", 2.0, "2.00"}, {"8.3f", 3.14159, "   3.142"}, {"g", 100000.0, "100000"},
		{"g", 1000000.0, "1e+06"}, {"g", 0.0001, "0.0001"}, {"g", 0.00001, "1e-05"}, {"e", 12345.678, "1.234568e+04"},
		{"f", math.Inf(1), "inf"}, {"5s", "ab", "   ab"}, {"-5s", "ab", "ab   "}, {".1s", "ab", "a"}, {"05s", "ab", "   ab"},
	} {
		s, n := Parse(c.f)
		if n != len(c.f) {
			t.Fatalf("%%%s: took %d bytes", c.f, n)
		}
		var got string
		switch v := c.v.(type) {
		case int64:
			got = s.Int(v)
		case float64:
			got = s.Float(v)
		case string:
			got = s.Str(v)
		}
		if got != c.want {
			t.Errorf("%%%s of %v: %q, want %q", c.f, c.v, got, c.want)
		}
	}
}

func TestWidthIsBounded(t *testing.T) {
	s, _ := Parse("99999999999999999999.99999999999999999999f")
	if n := len(s.Float(1)); n > maxWidth+10 {
		t.Errorf("%d bytes", n)
	}
	if _, n := Parse("-0"); n != 0 {
		t.Error("an unfinished conversion was accepted")
	}
}
