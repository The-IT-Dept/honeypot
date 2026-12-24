package cfmt

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Time is strftime with GNU date's extensions, in the C locale.
func Time(f string, t time.Time) string {
	var b strings.Builder
	for i := 0; i < len(f) && b.Len() < 1<<16; i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		start := i
		i++
		x := timeField{t: t}
		for ; i < len(f) && strings.IndexByte("-_0^#+", f[i]) >= 0; i++ {
			switch f[i] {
			case '^':
				x.upper = true
			case '#':
				x.swap = true
			default:
				x.pad = f[i]
			}
		}
		for ; i < len(f) && f[i] >= '0' && f[i] <= '9'; i++ {
			x.width = min(x.width*10+int(f[i]-'0'), 1024)
		}
		mod := byte(0)
		for ; i < len(f) && f[i] == ':'; i++ {
			x.colons++
		}
		if x.colons == 0 && i < len(f) && (f[i] == 'E' || f[i] == 'O') {
			mod = f[i]
			i++
		}
		s, ok := "", i < len(f)
		if ok {
			c := f[i]
			ok = x.colons == 0 || c == 'z' && x.colons < 4
			switch mod {
			case 'E':
				ok = strings.IndexByte("CcxXyY", c) >= 0
			case 'O':
				ok = strings.IndexByte("BbdeHIklmMSuUVwWy", c) >= 0
			}
			if ok {
				s, ok = x.part(c)
			}
		}
		if !ok {
			s = f[start:min(i+1, len(f))]
			if s == "%%" {
				s = "%"
			}
			s = x.text(s)
		}
		b.WriteString(s)
	}
	return b.String()
}

// timeField is a conversion: how it is padded, and what of.
type timeField struct {
	t             time.Time
	pad           byte
	upper, swap   bool
	width, colons int
}

// num is a number, by default w wide.
func (x *timeField) num(v, w int, fill byte) string {
	sign := ""
	if x.pad == '+' && fill == 'y' && (v > 9999 || x.width > w) {
		sign = "+"
	}
	if fill == 'y' {
		fill = '0'
	}
	w = max(w, x.width)
	switch x.pad {
	case '-':
		w = 0
	case '_':
		fill = ' '
	case '0', '+':
		fill = '0'
	}
	if v < 0 {
		sign, v = "-", -v
	}
	s := strconv.Itoa(v)
	room := strings.Repeat(string(fill), max(0, w-len(s)-len(sign)))
	if fill == ' ' {
		return room + sign + s
	}
	return sign + room + s
}

// text is anything else.
func (x *timeField) text(s string) string {
	if x.upper {
		s = strings.ToUpper(s)
	}
	fill := " "
	if x.pad == '0' || x.pad == '+' {
		fill = "0"
	}
	if x.pad == '-' {
		return s
	}
	return strings.Repeat(fill, max(0, x.width-len(s))) + s
}

// name is a word, which # makes capitals of.
func (x *timeField) name(layout string) string {
	x.upper = x.upper || x.swap
	return x.text(x.t.Format(layout))
}

func (x *timeField) part(c byte) (string, bool) {
	t := x.t
	h12 := (t.Hour()+11)%12 + 1
	y, w := t.ISOWeek()
	switch c {
	case '%':
		// Only a bare %% is a percent sign: %5% is that text, padded.
		return "", false
	case 'n':
		return x.text("\n"), true
	case 't':
		return x.text("\t"), true
	case 'a':
		return x.name("Mon"), true
	case 'A':
		return x.name("Monday"), true
	case 'b', 'h':
		return x.name("Jan"), true
	case 'B':
		return x.name("January"), true
	case 'c':
		return x.text(t.Format("Mon Jan _2 15:04:05 2006")), true
	case 'C':
		return x.num(t.Year()/100, 2, 'y'), true
	case 'd':
		return x.num(t.Day(), 2, '0'), true
	case 'D', 'x':
		return x.text(t.Format("01/02/06")), true
	case 'e':
		return x.num(t.Day(), 2, ' '), true
	case 'F':
		if x.pad == 0 {
			x.pad = '0'
			if t.Year() > 9999 {
				x.pad = '+'
			}
		}
		x.width -= 6
		return x.num(t.Year(), 4, 'y') + t.Format("-01-02"), true
	case 'g':
		return x.num(y%100, 2, '0'), true
	case 'G':
		return x.num(y, 4, 'y'), true
	case 'H':
		return x.num(t.Hour(), 2, '0'), true
	case 'I':
		return x.num(h12, 2, '0'), true
	case 'j':
		return x.num(t.YearDay(), 3, '0'), true
	case 'k':
		return x.num(t.Hour(), 2, ' '), true
	case 'l':
		return x.num(h12, 2, ' '), true
	case 'm':
		return x.num(int(t.Month()), 2, '0'), true
	case 'M':
		return x.num(t.Minute(), 2, '0'), true
	case 'N':
		w := x.width
		if w == 0 {
			w = 9
		}
		s := fmt.Sprintf("%09d", t.Nanosecond())
		s = (s + strings.Repeat("0", max(0, w-9)))[:w]
		if x.pad == '_' {
			short := strings.TrimRight(s, "0")
			s = short + strings.Repeat(" ", len(s)-len(short))
		}
		return s, true
	case 'p':
		s := t.Format("PM")
		if x.swap {
			s, x.upper = strings.ToLower(s), false
		}
		return x.text(s), true
	case 'P':
		x.upper = false
		return x.text(t.Format("pm")), true
	case 'q':
		return x.num((int(t.Month())+2)/3, 1, '0'), true
	case 'r':
		return x.text(t.Format("03:04:05 PM")), true
	case 'R':
		return x.text(t.Format("15:04")), true
	case 's':
		return x.num(int(t.Unix()), 1, '0'), true
	case 'S':
		return x.num(t.Second(), 2, '0'), true
	case 'T', 'X':
		return x.text(t.Format("15:04:05")), true
	case 'u':
		return x.num((int(t.Weekday())+6)%7+1, 1, '0'), true
	case 'U':
		return x.num((t.YearDay()+6-int(t.Weekday()))/7, 2, '0'), true
	case 'V':
		return x.num(w, 2, '0'), true
	case 'w':
		return x.num(int(t.Weekday()), 1, '0'), true
	case 'W':
		return x.num((t.YearDay()+6-(int(t.Weekday())+6)%7)/7, 2, '0'), true
	case 'y':
		return x.num((t.Year()%100+100)%100, 2, '0'), true
	case 'Y':
		return x.num(t.Year(), 4, 'y'), true
	case 'z':
		return x.offset(), true
	case 'Z':
		s, _ := t.Zone()
		if x.swap {
			s, x.upper = strings.ToLower(s), false
		}
		return x.text(s), true
	}
	return "", false
}

// offset is %z and its forms with colons.
func (x *timeField) offset() string {
	_, off := x.t.Zone()
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	h, m, s := off/3600, off/60%60, off%60
	rest, v, w := "", h, 2
	switch {
	case x.colons == 0:
		v, w = h*100+m, 4
	case x.colons == 1, x.colons == 3 && m > 0 && s == 0:
		rest = fmt.Sprintf(":%02d", m)
	case x.colons == 2, s > 0:
		rest = fmt.Sprintf(":%02d:%02d", m, s)
	}
	n := strconv.Itoa(v)
	w = max(w, x.width-len(rest)-1)
	switch x.pad {
	case '-':
		return sign + n + rest
	case '_':
		return strings.Repeat(" ", max(0, w-len(n))) + sign + n + rest
	}
	return sign + strings.Repeat("0", max(0, w-len(n))) + n + rest
}
