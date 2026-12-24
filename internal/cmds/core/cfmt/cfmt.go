// Package cfmt formats values the way C's printf does, for printf, awk and seq.
package cfmt

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Spec is one conversion: %-08.3f.
type Spec struct {
	Flags     string
	Width     int
	Prec      int // -1 for none
	StarWidth bool
	StarPrec  bool
	Verb      byte
}

// maxWidth bounds the padding one conversion can ask for.
const maxWidth = 1 << 16

// Parse reads the conversion after a '%'. It returns how many bytes it took, or 0 if the format ends too soon.
func Parse(f string) (Spec, int) {
	s := Spec{Prec: -1}
	i := 0
	for i < len(f) && strings.IndexByte("-+ #0'", f[i]) >= 0 {
		i++
	}
	s.Flags = f[:i]
	if len(s.Flags) > 8 {
		s.Flags = s.Flags[:8]
	}
	num := func() int {
		n := 0
		for i < len(f) && f[i] >= '0' && f[i] <= '9' {
			n = min(n*10+int(f[i]-'0'), maxWidth)
			i++
		}
		return n
	}
	if i < len(f) && f[i] == '*' {
		s.StarWidth = true
		i++
	} else {
		s.Width = num()
	}
	if i < len(f) && f[i] == '.' {
		i++
		if i < len(f) && f[i] == '*' {
			s.StarPrec = true
			i++
		} else {
			s.Prec = num()
		}
	}
	for i < len(f) && strings.IndexByte("hlLqjzt", f[i]) >= 0 {
		i++
	}
	if i >= len(f) {
		return s, 0
	}
	s.Verb = f[i]
	return s, i + 1
}

// SetWidth and SetPrec apply a '*' argument.
func (s *Spec) SetWidth(n int64) {
	if n < 0 {
		s.Flags += "-"
		n = -max(n, -maxWidth)
	}
	s.Width = int(min(n, maxWidth))
}

// SetPrec applies a '*' precision; a negative one counts as none.
func (s *Spec) SetPrec(n int64) { s.Prec = int(max(-1, min(n, maxWidth))) }

func (s Spec) verb(v byte, drop string) string {
	fl := strings.Map(func(r rune) rune {
		if strings.ContainsRune(drop+"'", r) {
			return -1
		}
		return r
	}, s.Flags)
	b := "%" + fl
	if s.Width > 0 {
		b += strconv.Itoa(s.Width)
	}
	if s.Prec >= 0 {
		b += "." + strconv.Itoa(s.Prec)
	}
	return b + string(v)
}

// Int formats d, i, o, u, x, X.
func (s Spec) Int(n int64) string {
	drop := ""
	if s.Prec >= 0 {
		drop = "0"
	}
	switch s.Verb {
	case 'd', 'i':
		if n == 0 && s.Prec == 0 {
			return s.Str("")
		}
		return fmt.Sprintf(s.verb('d', drop+"#"), n)
	case 'u':
		return fmt.Sprintf(s.verb('d', drop+"#+ "), uint64(n))
	}
	if n == 0 {
		drop += "#"
	}
	return fmt.Sprintf(s.verb(s.Verb, drop+"+ "), uint64(n))
}

// Float formats e, f, g, a and their capitals.
func (s Spec) Float(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		t := "nan"
		if !math.IsNaN(f) {
			t = "inf"
		}
		if math.Signbit(f) {
			t = "-" + t
		} else if strings.Contains(s.Flags, "+") {
			t = "+" + t
		}
		if s.Verb < 'a' {
			t = strings.ToUpper(t)
		}
		s.Prec = -1
		return s.Str(t)
	}
	if s.Prec < 0 && s.Verb != 'a' && s.Verb != 'A' {
		s.Prec = 6
	}
	s.Prec = min(s.Prec, 1100)
	if (s.Verb == 'g' || s.Verb == 'G') && s.Prec == 0 {
		s.Prec = 1
	}
	v := s.Verb
	switch v {
	case 'a':
		v = 'x'
	case 'A':
		v = 'X'
	}
	if v == 'x' || v == 'X' { // C writes the exponent of a hexadecimal number without a leading zero
		w := s.Width
		s.Width = 0
		t := fmt.Sprintf(s.verb(v, ""), f)
		if n := len(t); n > 3 && t[n-2] == '0' && (t[n-3] == '+' || t[n-3] == '-') {
			t = t[:n-2] + t[n-1:]
		}
		s.Prec, s.Width = -1, w
		return s.Str(t)
	}
	return fmt.Sprintf(s.verb(v, ""), f)
}

// Str formats s; the precision cuts bytes.
func (s Spec) Str(v string) string {
	if s.Prec >= 0 && len(v) > s.Prec {
		v = v[:s.Prec]
	}
	pad := s.Width - len(v)
	if pad <= 0 {
		return v
	}
	if strings.Contains(s.Flags, "-") {
		return v + strings.Repeat(" ", pad)
	}
	return strings.Repeat(" ", pad) + v
}
