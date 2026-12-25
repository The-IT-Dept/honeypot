package py

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	timeNames = []string{"tm_year", "tm_mon", "tm_mday", "tm_hour", "tm_min", "tm_sec", "tm_wday", "tm_yday", "tm_isdst", "tm_zone", "tm_gmtoff"}
	timeT     = structSeq("time.struct_time", 9, timeNames...)
)

// zone is where the program thinks it is: $TZ or the machine's own.
func (t *Thread) zone() *time.Location {
	return t.in.Now().Location()
}

func (t *Thread) timeTuple(x time.Time) Value {
	dst := int64(0)
	if x.IsDST() {
		dst = 1
	}
	z, off := x.Zone()
	if x.Location() == time.UTC {
		z = "GMT"
	}
	return timeT.seq(timeNames, 9, int64(x.Year()), int64(x.Month()), int64(x.Day()), int64(x.Hour()), int64(x.Minute()), int64(x.Second()), int64((x.Weekday()+6)%7), int64(x.YearDay()), dst, z, int64(off))
}

// clock reads the fields of a struct_time.
func (t *Thread) broken(v Value, what string) (f [9]int64) {
	l, ok := base(v).(*Tuple)
	if !ok {
		t.raise(TypeError, "Tuple or struct_time argument required")
	}
	if len(l.l) != 9 {
		t.raise(TypeError, "%s(): illegal time tuple argument", what)
	}
	for i := range f {
		f[i] = t.index(l.l[i])
	}
	return f
}

func (t *Thread) timeOf(v Value, loc *time.Location) time.Time {
	now := t.in.Now()
	if v == nil || v == None {
		return now.In(loc)
	}
	f := t.float(v)
	if math.IsNaN(f) {
		t.raise(ValueError, "Invalid value NaN (not a number)")
	}
	if math.Abs(f) > 1e14 {
		t.raise(OverflowError, "timestamp out of range for platform time_t")
	}
	return time.Unix(int64(math.Floor(f)), 0).In(loc)
}

// cpuTime is the processor time that the program has used: what an interpreter in C would have taken.
func (t *Thread) cpuTime() time.Duration {
	return 11*time.Millisecond + time.Duration(t.in.steps+int64(t.ticks))*25*time.Nanosecond
}

func asc(x [9]int64) string {
	return fmt.Sprintf("%s %s%3d %.2d:%.2d:%.2d %d", []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}[(x[6]%7+7)%7], time.Month(max(1, x[1])).String()[:3], x[2], x[3], x[4], x[5], x[0])
}

func init() {
	m := library("time", func(t *Thread, d *Dict) {
		x := t.in.Now()
		loc := t.zone()
		jan, jul := time.Date(x.Year(), 1, 1, 0, 0, 0, 0, loc), time.Date(x.Year(), 7, 1, 0, 0, 0, 0, loc)
		if jan.IsDST() {
			jan, jul = jul, jan
		}
		n1, o1 := jan.Zone()
		n2, o2 := jul.Zone()
		d.SetStr("tzname", NewTuple(n1, n2))
		d.SetStr("timezone", int64(-o1))
		d.SetStr("altzone", int64(-o2))
		d.SetStr("daylight", map[bool]int64{true: 1}[o1 != o2])
	})
	m.set("struct_time", timeT)
	m.set("_STRUCT_TM_ITEMS", int64(11))
	m.ints(map[string]int64{"CLOCK_REALTIME": 0, "CLOCK_MONOTONIC": 1, "CLOCK_PROCESS_CPUTIME_ID": 2, "CLOCK_THREAD_CPUTIME_ID": 3, "CLOCK_MONOTONIC_RAW": 4, "CLOCK_BOOTTIME": 7, "CLOCK_TAI": 11})
	clocks := map[string]func(t *Thread) int64{
		"time":         func(t *Thread) int64 { return t.in.Now().UnixNano() },
		"monotonic":    func(t *Thread) int64 { return int64(t.in.Up()) },
		"perf_counter": func(t *Thread) int64 { return int64(t.in.Up()) },
		"process_time": func(t *Thread) int64 { return int64(t.cpuTime()) },
		"thread_time":  func(t *Thread) int64 { return int64(t.cpuTime()) },
	}
	for name, f := range clocks {
		m.fn(name, "", func(t *Thread, _ []Value) Value { return float64(f(t)) / 1e9 })
		m.fn(name+"_ns", "", func(t *Thread, _ []Value) Value { return f(t) })
	}
	byID := func(t *Thread, v Value) int64 {
		switch t.index(v) {
		case 0, 11:
			return clocks["time"](t)
		case 1, 4, 7:
			return clocks["monotonic"](t)
		case 2, 3:
			return clocks["process_time"](t)
		}
		t.throw(osError(22))
		return 0
	}
	m.fn("clock_gettime", "clk_id, /", func(t *Thread, a []Value) Value { return float64(byID(t, a[0])) / 1e9 })
	m.fn("clock_gettime_ns", "clk_id, /", func(t *Thread, a []Value) Value { return byID(t, a[0]) })
	m.fn("clock_getres", "clk_id, /", func(t *Thread, a []Value) Value { byID(t, a[0]); return 1e-09 })
	for _, s := range []string{"clock_settime", "clock_settime_ns"} {
		m.fn(s, "clk_id, time, /", func(t *Thread, _ []Value) Value { t.throw(osError(1)); return nil })
	}
	m.fn("get_clock_info", "name, /", func(t *Thread, a []Value) Value {
		n := t.wantStr(a[0], "get_clock_info", 1)
		if clocks[n] == nil {
			t.raise(ValueError, "unknown clock")
		}
		id := map[string]string{"time": "CLOCK_REALTIME", "monotonic": "CLOCK_MONOTONIC", "perf_counter": "CLOCK_MONOTONIC", "process_time": "CLOCK_PROCESS_CPUTIME_ID", "thread_time": "CLOCK_THREAD_CPUTIME_ID"}[n]
		return t.newObj(simpleT, "implementation", t.cat("clock_gettime(", id, ")"), "monotonic", n != "time", "adjustable", n == "time", "resolution", 1e-09)
	})
	m.fn("sleep", "secs, /", func(t *Thread, a []Value) Value {
		s := t.float(a[0])
		if s < 0 {
			t.raise(ValueError, "sleep length must be non-negative")
		}
		if math.IsNaN(s) {
			t.raise(ValueError, "Invalid value NaN (not a number)")
		}
		if s > 9e9 {
			t.raise(OverflowError, "timestamp too large to convert to C PyTime_t")
		}
		t.flushIdle()
		t.nap(time.Duration(s*1e9) - t.idle(s))
		return None
	})
	m.fn("gmtime", "seconds=, /", func(t *Thread, a []Value) Value { return t.timeTuple(t.timeOf(a[0], time.UTC)) })
	m.fn("localtime", "seconds=, /", func(t *Thread, a []Value) Value { return t.timeTuple(t.timeOf(a[0], t.zone())) })
	m.fn("ctime", "seconds=, /", func(t *Thread, a []Value) Value {
		return asc(t.broken(t.timeTuple(t.timeOf(a[0], t.zone())), "ctime"))
	})
	m.fn("asctime", "tuple=, /", func(t *Thread, a []Value) Value {
		if a[0] == nil {
			a[0] = t.timeTuple(t.timeOf(nil, t.zone()))
		}
		return asc(t.broken(a[0], "asctime"))
	})
	m.fn("mktime", "tuple, /", func(t *Thread, a []Value) Value {
		f := t.broken(a[0], "mktime")
		return float64(time.Date(int(f[0]), time.Month(f[1]), int(f[2]), int(f[3]), int(f[4]), int(f[5]), 0, t.zone()).Unix())
	})
	m.fn("tzset", "", func(*Thread, []Value) Value { return None })
	m.fn("strftime", "format, tuple=, /", func(t *Thread, a []Value) Value {
		format := t.wantStr(a[0], "strftime", 1)
		if a[1] == nil {
			a[1] = t.timeTuple(t.timeOf(nil, t.zone()))
		}
		f := t.broken(a[1], "strftime")
		for i, r := range [][2]int64{{}, {0, 12}, {0, 31}, {0, 23}, {0, 59}, {0, 61}, {-1 << 40, 1 << 40}, {0, 366}} {
			if i > 0 && (f[i] < r[0] || f[i] > r[1]) {
				t.raise(ValueError, "%s out of range", []string{"", "month", "day of month", "hour", "minute", "seconds", "day of week", "day of year"}[i])
			}
		}
		zone, off := "", int64(0)
		if o, ok := a[1].(*Object); ok && o.slots != nil {
			zone, _ = first2(o.slots.Str("tm_zone")).(string)
			off, _ = first2(o.slots.Str("tm_gmtoff")).(int64)
		}
		if zone == "" {
			z, n := t.in.Now().Zone()
			zone, off = z, int64(n)
		}
		return t.strftime(format, f, zone, off)
	})
	m.fn("strptime", "string, format=, /", func(t *Thread, a []Value) Value {
		return t.method(t.module("_strptime"), "_strptime_time", a[0], t.orElse(a[1], "%a %b %d %H:%M:%S %Y"))
	})
}

func (t *Thread) orElse(v, def Value) Value {
	if v == nil {
		return def
	}
	return v
}

// newObj makes an instance with attributes, without running anything.
func (t *Thread) newObj(c *Type, kv ...Value) *Object {
	o := &Object{cls: c, dict: NewDict()}
	for p := range slices.Chunk(kv, 2) {
		o.dict.SetStr(p[0].(string), p[1])
	}
	return o
}

// flushIdle does nothing for a program whose output goes to a pipe: it comes in blocks there, as it really does.
func (t *Thread) flushIdle() { t.sync() }

var (
	days   = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
	months = []string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
)

func (t *Thread) strftime(format string, f [9]int64, zone string, off int64) string {
	b := t.text()
	t.sized(len(format) * 4)
	day := (f[6]%7 + 7) % 7
	yday := f[7]
	hour12 := f[3] % 12
	if hour12 == 0 {
		hour12 = 12
	}
	iso := func() (int, int) {
		return time.Date(int(f[0]), time.Month(max(1, f[1])), int(max(1, f[2])), 0, 0, 0, 0, time.UTC).ISOWeek()
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' || i+1 == len(format) {
			b.put(format[i])
			continue
		}
		i++
		flag, width := byte(0), 0
		for i < len(format)-1 && strings.IndexByte("-_0^#", format[i]) >= 0 {
			flag = format[i]
			i++
		}
		for i < len(format)-1 && digit(format[i]) {
			width = min(width*10+int(format[i]-'0'), 200)
			i++
		}
		if (format[i] == 'E' || format[i] == 'O') && i < len(format)-1 {
			i++
		}
		num := func(n int64, w int, pad byte) {
			switch flag {
			case '-':
				w = 0
			case '_':
				pad = ' '
			case '0':
				pad = '0'
			}
			w = max(w, width)
			s := strconv.FormatInt(n, 10)
			for range w - len(s) {
				b.put(pad)
			}
			b.add(s)
		}
		text := func(s string) {
			if flag == '^' {
				s = t.changed(s, strings.ToUpper)
			}
			b.add(s)
		}
		sub := func(s string) { b.add(t.strftime(s, f, zone, off)) }
		switch format[i] {
		case 'a':
			text(days[day][:3])
		case 'A':
			text(days[day])
		case 'b', 'h':
			text(months[max(1, f[1])-1][:3])
		case 'B':
			text(months[max(1, f[1])-1])
		case 'c':
			sub("%a %b %e %H:%M:%S %Y")
		case 'C':
			num(f[0]/100, 2, '0')
		case 'd':
			num(f[2], 2, '0')
		case 'D', 'x':
			sub("%m/%d/%y")
		case 'e':
			num(f[2], 2, ' ')
		case 'F':
			sub("%Y-%m-%d")
		case 'g':
			y, _ := iso()
			num(int64(y%100), 2, '0')
		case 'G':
			y, _ := iso()
			num(int64(y), 4, '0')
		case 'H':
			num(f[3], 2, '0')
		case 'I':
			num(hour12, 2, '0')
		case 'j':
			num(yday, 3, '0')
		case 'k':
			num(f[3], 2, ' ')
		case 'l':
			num(hour12, 2, ' ')
		case 'm':
			num(f[1], 2, '0')
		case 'M':
			num(f[4], 2, '0')
		case 'n':
			b.put('\n')
		case 'p':
			s := "AM"
			if f[3] >= 12 {
				s = "PM"
			}
			if flag == '#' {
				s = t.changed(s, strings.ToLower)
			}
			b.add(s)
		case 'P':
			b.add(map[bool]string{true: "pm", false: "am"}[f[3] >= 12])
		case 'r':
			sub("%I:%M:%S %p")
		case 'R':
			sub("%H:%M")
		case 's':
			num(time.Date(int(f[0]), time.Month(f[1]), int(f[2]), int(f[3]), int(f[4]), int(f[5]), 0, t.zone()).Unix(), 0, '0')
		case 'S':
			num(f[5], 2, '0')
		case 't':
			b.put('\t')
		case 'T', 'X':
			sub("%H:%M:%S")
		case 'u':
			num(day+1, 1, '0')
		case 'U':
			num((yday-1+7-(day+1)%7)/7, 2, '0')
		case 'V':
			_, w := iso()
			num(int64(w), 2, '0')
		case 'w':
			num((day+1)%7, 1, '0')
		case 'W':
			num((yday-1+7-day)/7, 2, '0')
		case 'y':
			num((f[0]%100+100)%100, 2, '0')
		case 'Y':
			num(f[0], 0, '0')
		case 'z':
			s, n := "+", off
			if n < 0 {
				s, n = "-", -n
			}
			b.add(t.sprintf("%s%02d%02d", s, n/3600, n/60%60))
		case 'Z':
			b.add(zone)
		case '%':
			b.put('%')
		default:
			b.put('%')
			b.put(format[i])
		}
	}
	return b.String()
}
