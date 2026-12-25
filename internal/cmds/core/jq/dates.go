package jq

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// broken is the array that stands for a time.
func brokenDown(t time.Time, part float64) *array {
	return list(float64(t.Year()), float64(t.Month()-1), float64(t.Day()), float64(t.Hour()), float64(t.Minute()), float64(t.Second())+part, float64(t.Weekday()), float64(t.YearDay()-1))
}

func (in *interp) broken(v any, name string, local bool) (any, error) {
	f, ok := toFloat(v)
	if !ok {
		return nil, fails("%s() requires a number", name)
	}
	if math.Abs(f) > 1e14 || math.IsNaN(f) {
		return nil, fails("error converting number of seconds since epoch to datetime")
	}
	s := math.Floor(f)
	t := time.Unix(int64(s), 0).UTC()
	if local {
		t = t.In(in.Zone)
	}
	return brokenDown(t, f-s), nil
}

// moment is the time that an array stands for.
func moment(v any, name string, zone *time.Location) (time.Time, error) {
	a, ok := v.(*array)
	if !ok || len(a.l) < 6 {
		return time.Time{}, fails("%s requires %s", name, pick(kind(v) == "array", "parsed datetime inputs", "array inputs"))
	}
	var n [6]int
	for i := range n {
		f, ok := toFloat(a.l[i])
		if !ok || math.Abs(f) > 1e9 {
			return time.Time{}, fails("%s requires parsed datetime inputs", name)
		}
		n[i] = int(math.Floor(f))
	}
	return time.Date(n[0], time.Month(n[1]+1), n[2], n[3], n[4], n[5], 0, zone), nil
}

func mktime(in *interp, v any, _ []any) (any, error) {
	if _, ok := v.(*array); !ok {
		return nil, fails("mktime requires %s", pick(kind(v) == "array", "parsed datetime inputs", "array inputs"))
	}
	t, err := moment(v, "mktime", time.UTC)
	if err != nil {
		return nil, err
	}
	return float64(t.Unix()), nil
}

func (in *interp) strftime(v, format any, name string, local bool) (any, error) {
	zone := time.UTC
	if local {
		zone = in.Zone
	}
	if _, ok := toFloat(v); ok {
		var err error
		if v, err = in.broken(v, name, local); err != nil {
			return nil, err
		}
	} else if _, ok := v.(*array); !ok {
		return nil, fails("%s/1 requires parsed datetime inputs", name)
	}
	f, ok := format.(string)
	if !ok {
		return nil, fails("%s/1 requires a string format", name)
	}
	t, err := moment(v, name+"/1", zone)
	if err != nil {
		return nil, fails("%s/1 requires parsed datetime inputs", name)
	}
	if len(f) > 4096 {
		return nil, fails("%s/1: unknown system failure", name)
	}
	return strftime(t, f), nil
}

func strftime(t time.Time, f string) string {
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 == len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		for (f[i] == 'E' || f[i] == 'O') && i+1 < len(f) {
			i++
		}
		pad := byte(0)
		if (f[i] == '-' || f[i] == '_' || f[i] == '0') && i+1 < len(f) {
			pad = f[i]
			i++
		}
		num := func(n, w int, by byte) {
			switch pad {
			case '-':
				w = 0
			case '_':
				by = ' '
			case '0':
				by = '0'
			}
			s := strconv.Itoa(n)
			for range w - len(s) {
				b.WriteByte(by)
			}
			b.WriteString(s)
		}
		hour := (t.Hour()+11)%12 + 1
		switch f[i] {
		case 'Y':
			num(t.Year(), 0, '0')
		case 'C':
			num(t.Year()/100, 2, '0')
		case 'y':
			num(t.Year()%100, 2, '0')
		case 'm':
			num(int(t.Month()), 2, '0')
		case 'd':
			num(t.Day(), 2, '0')
		case 'e':
			num(t.Day(), 2, ' ')
		case 'H':
			num(t.Hour(), 2, '0')
		case 'k':
			num(t.Hour(), 2, ' ')
		case 'I':
			num(hour, 2, '0')
		case 'l':
			num(hour, 2, ' ')
		case 'M':
			num(t.Minute(), 2, '0')
		case 'S':
			num(t.Second(), 2, '0')
		case 'j':
			num(t.YearDay(), 3, '0')
		case 'u':
			num((int(t.Weekday())+6)%7+1, 1, '0')
		case 'w':
			num(int(t.Weekday()), 1, '0')
		case 'U':
			num((t.YearDay()+6-int(t.Weekday()))/7, 2, '0')
		case 'W':
			num((t.YearDay()+6-(int(t.Weekday())+6)%7)/7, 2, '0')
		case 'V':
			_, w := t.ISOWeek()
			num(w, 2, '0')
		case 'G':
			y, _ := t.ISOWeek()
			num(y, 4, '0')
		case 'g':
			y, _ := t.ISOWeek()
			num(y%100, 2, '0')
		case 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case '%':
			b.WriteByte('%')
		default:
			layout := map[byte]string{'a': "Mon", 'A': "Monday", 'b': "Jan", 'h': "Jan", 'B': "January", 'p': "PM", 'P': "pm", 'Z': "MST", 'z': "-0700", 'F': "2006-01-02", 'T': "15:04:05", 'R': "15:04", 'D': "01/02/06", 'r': "03:04:05 PM",
				'c': "Mon Jan _2 15:04:05 2006", 'x': "01/02/06", 'X': "15:04:05"}[f[i]]
			if layout == "" {
				b.WriteString("%" + string(f[i]))
				continue
			}
			b.WriteString(t.Format(layout))
		}
	}
	return b.String()
}

func strptime(in *interp, v any, a []any) (any, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fails("strptime/1 requires string inputs and arguments")
	}
	f, ok := a[0].(string)
	if !ok {
		return nil, fails("strptime/1 requires string inputs and arguments")
	}
	n := map[byte]int{'Y': 1900, 'm': 1, 'd': 1}
	rest := s
	bad := false
	pm := -1
	number := func(most int) int {
		i := 0
		for i < len(rest) && i < most && isDigit(rest[i]) {
			i++
		}
		if i == 0 {
			bad = true
			return 0
		}
		x, _ := strconv.Atoi(rest[:i])
		rest = rest[i:]
		return x
	}
	name := func(full func(i int) string, count int) int {
		for i := range count {
			long := full(i)
			for _, x := range []string{long, long[:3]} {
				if len(rest) >= len(x) && strings.EqualFold(rest[:len(x)], x) {
					rest = rest[len(x):]
					return i
				}
			}
		}
		bad = true
		return 0
	}
	since := int64(math.MinInt64)
	f = f[:min(len(f), 4<<10)]
	f = strings.NewReplacer("%T", "%H:%M:%S", "%R", "%H:%M", "%F", "%Y-%m-%d", "%D", "%m/%d/%y", "%c", "%a %b %e %H:%M:%S %Y", "%r", "%I:%M:%S %p").Replace(f)
	for i := 0; i < len(f) && !bad; i++ {
		c := f[i]
		if c == ' ' || c == '\t' || c == '\n' {
			rest = strings.TrimLeft(rest, " \t\n")
			continue
		}
		if c != '%' || i+1 == len(f) {
			if bad = rest == "" || rest[0] != c; !bad {
				rest = rest[1:]
			}
			continue
		}
		i++
		if f[i] != 'Z' && f[i] != '%' {
			rest = strings.TrimLeft(rest, " ")
		}
		switch f[i] {
		case 'Y':
			n['Y'] = number(4)
		case 'y':
			if n['Y'] = 1900 + number(2); n['Y'] < 1969 {
				n['Y'] += 100
			}
		case 'm':
			n['m'] = number(2)
		case 'd', 'e':
			n['d'] = number(2)
		case 'H', 'k':
			n['H'] = number(2)
		case 'I', 'l':
			n['H'] = number(2) % 12
		case 'M':
			n['M'] = number(2)
		case 'S':
			n['S'] = number(2)
		case 'j':
			n['m'], n['d'] = 1, number(3)
		case 's':
			since = int64(number(12))
		case 'p':
			bad = len(rest) < 2 || !strings.EqualFold(rest[1:2], "m")
			if !bad {
				pm = 0
				if rest[0]|0x20 == 'p' {
					pm = 12
				}
				rest = rest[2:]
			}
		case 'b', 'B', 'h':
			n['m'] = 1 + name(func(i int) string { return time.Month(i + 1).String() }, 12)
		case 'a', 'A':
			name(func(i int) string { return time.Weekday(i).String() }, 7)
		case 'Z':
			j := 0
			for j < len(rest) && isLetter(rest[j]) {
				j++
			}
			rest = rest[j:]
		case 'z':
			if strings.HasPrefix(rest, "Z") {
				rest = rest[1:]
				break
			}
			if bad = rest == "" || rest[0] != '+' && rest[0] != '-'; !bad {
				rest = rest[1:]
				number(2)
				rest = strings.TrimPrefix(rest, ":")
				number(2)
			}
		case '%':
			bad = !strings.HasPrefix(rest, "%")
			rest = strings.TrimPrefix(rest, "%")
		default:
			bad = true
		}
	}
	if bad || n['m'] < 1 || n['m'] > 12 || n['d'] < 1 || n['d'] > 366 || n['H'] > 23 || n['M'] > 59 || n['S'] > 61 {
		return nil, fails("date \"%s\" does not match format \"%s\"", clip(s), clip(a[0].(string)))
	}
	if rest != "" {
		return nil, fails("date \"%s\" does not match format \"%s\"", clip(s), clip(a[0].(string)))
	}
	t := time.Date(n['Y'], time.Month(n['m']), n['d'], n['H']+max(0, pm), n['M'], n['S'], 0, time.UTC)
	if since != math.MinInt64 {
		t = time.Unix(since, 0).UTC()
	}
	return brokenDown(t, 0), nil
}

func clip(s string) string { return fmt.Sprintf("%.4000s", s) }
