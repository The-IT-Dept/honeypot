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
		pad, colons := byte(0), 0
		upper := false
		for ; i < len(f) && strings.IndexByte("-_0^#+", f[i]) >= 0; i++ {
			if f[i] == '^' {
				upper = true
			} else {
				pad = f[i]
			}
		}
		width := 0
		for ; i < len(f) && f[i] >= '0' && f[i] <= '9'; i++ {
			width = min(width*10+int(f[i]-'0'), 1024)
		}
		for ; i < len(f) && (f[i] == ':' || f[i] == 'E' || f[i] == 'O'); i++ {
			if f[i] == ':' {
				colons++
			}
		}
		if i == len(f) {
			b.WriteString(f[start:])
			break
		}
		s, ok := timePart(f[i], t, pad, width, colons)
		if !ok {
			s = f[start : i+1]
		}
		if upper {
			s = strings.ToUpper(s)
		}
		b.WriteString(s)
	}
	return b.String()
}

func timePart(c byte, t time.Time, pad byte, width, colons int) (string, bool) {
	n := func(v, w int, fill byte) string {
		if width > 0 {
			w = width
		}
		switch pad {
		case '-':
			return strconv.Itoa(v)
		case '_':
			fill = ' '
		case '0':
			fill = '0'
		}
		s := strconv.Itoa(v)
		if len(s) < w {
			s = strings.Repeat(string(fill), w-len(s)) + s
		}
		return s
	}
	h12 := (t.Hour()+11)%12 + 1
	y, w := t.ISOWeek()
	switch c {
	case '%':
		return "%", true
	case 'n':
		return "\n", true
	case 't':
		return "\t", true
	case 'a':
		return t.Format("Mon"), true
	case 'A':
		return t.Format("Monday"), true
	case 'b', 'h':
		return t.Format("Jan"), true
	case 'B':
		return t.Format("January"), true
	case 'c':
		return t.Format("Mon Jan _2 15:04:05 2006"), true
	case 'C':
		return n(t.Year()/100, 2, '0'), true
	case 'd':
		return n(t.Day(), 2, '0'), true
	case 'D', 'x':
		return t.Format("01/02/06"), true
	case 'e':
		return n(t.Day(), 2, ' '), true
	case 'F':
		return t.Format("2006-01-02"), true
	case 'g':
		return n(y%100, 2, '0'), true
	case 'G':
		return n(y, 4, '0'), true
	case 'H':
		return n(t.Hour(), 2, '0'), true
	case 'I':
		return n(h12, 2, '0'), true
	case 'j':
		return n(t.YearDay(), 3, '0'), true
	case 'k':
		return n(t.Hour(), 2, ' '), true
	case 'l':
		return n(h12, 2, ' '), true
	case 'm':
		return n(int(t.Month()), 2, '0'), true
	case 'M':
		return n(t.Minute(), 2, '0'), true
	case 'N':
		s := fmt.Sprintf("%09d", t.Nanosecond())
		if width > 0 && width < 9 {
			s = s[:width]
		}
		return s, true
	case 'p':
		return t.Format("PM"), true
	case 'P':
		return t.Format("pm"), true
	case 'q':
		return n((int(t.Month())+2)/3, 1, '0'), true
	case 'r':
		return t.Format("03:04:05 PM"), true
	case 'R':
		return t.Format("15:04"), true
	case 's':
		return strconv.FormatInt(t.Unix(), 10), true
	case 'S':
		return n(t.Second(), 2, '0'), true
	case 'T', 'X':
		return t.Format("15:04:05"), true
	case 'u':
		return n((int(t.Weekday())+6)%7+1, 1, '0'), true
	case 'U':
		return n((t.YearDay()+6-int(t.Weekday()))/7, 2, '0'), true
	case 'V':
		return n(w, 2, '0'), true
	case 'w':
		return n(int(t.Weekday()), 1, '0'), true
	case 'W':
		return n((t.YearDay()+6-(int(t.Weekday())+6)%7)/7, 2, '0'), true
	case 'y':
		return n(t.Year()%100, 2, '0'), true
	case 'Y':
		return n(t.Year(), 4, '0'), true
	case 'z':
		return t.Format([]string{"-0700", "-07:00", "-07:00:00", "-07"}[min(colons, 3)]), true
	case 'Z':
		return t.Format("MST"), true
	}
	return "", false
}
