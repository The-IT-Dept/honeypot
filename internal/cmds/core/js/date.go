package js

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type date struct{ ms float64 }

func (d *date) weigh(w *weigher) { w.n += 16 }

func (in *Interp) dateOf(this any) *date {
	if o, ok := this.(*Object); ok {
		if d, ok := o.in.(*date); ok {
			return d
		}
	}
	panic(in.typeError("this is not a Date object."))
}

func (in *Interp) nowMS() float64 { return float64(in.now().UnixMilli()) }

func clip(f float64) float64 {
	if f != f || math.Abs(f) > 8.64e15 {
		return math.NaN()
	}
	return math.Trunc(f)
}

var isoDate = regexp.MustCompile(`^([+-]\d{6}|\d{4})(?:-(\d\d?)(?:-(\d\d?))?)?(?:[T ](\d\d?):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?)?\s*(Z|[+-]\d\d:?\d\d)?$`)

// parseDate is Date.parse.
func (in *Interp) parseDate(s string) float64 {
	if len(s) > 200 {
		return math.NaN()
	}
	s = trim(s)
	if m := isoDate.FindStringSubmatch(s); m != nil {
		n := [6]int{0, 1, 1}
		for i := range 6 {
			if m[i+1] != "" {
				n[i], _ = strconv.Atoi(m[i+1])
			}
		}
		if n[1] < 1 || n[1] > 12 || n[2] < 1 || n[2] > 31 || n[3] > 24 || n[4] > 59 || n[5] > 59 {
			return math.NaN()
		}
		zone := in.zone()
		switch {
		case m[8] == "Z" || m[8] == "" && m[4] == "" && !strings.Contains(s, " ") && (len(m[3]) == 2 || m[3] == ""):
			zone = time.UTC
		case m[8] != "":
			z := strings.Replace(m[8][1:], ":", "", 1)
			h, _ := strconv.Atoi(z[:2])
			q, _ := strconv.Atoi(z[2:])
			off := h*3600 + q*60
			if m[8][0] == '-' {
				off = -off
			}
			zone = time.FixedZone("", off)
		}
		ms := 0
		if m[7] != "" {
			ms, _ = strconv.Atoi((m[7] + "00")[:3])
		}
		return float64(time.Date(n[0], time.Month(n[1]), n[2], n[3], n[4], n[5], ms*1e6, zone).UnixMilli())
	}
	if i := strings.IndexByte(s, '('); i > 0 {
		s = trim(s[:i])
	}
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, ",", " ")), " ")
	for _, l := range []string{"Mon 2 Jan 2006", "Mon Jan 2 2006", "2 Jan 2006", "Jan 2 2006", "January 2 2006", "2 January 2006", "1/2/2006", "2006/1/2"} {
		for _, t := range []string{"", " 15:04", " 15:04:05", " 3:04 PM", " 3:04:05 PM"} {
			for _, z := range []string{"", " MST", " -0700", " MST-0700"} {
				if x, err := time.ParseInLocation(l+t+z, s, in.zone()); err == nil {
					return float64(x.UnixMilli())
				}
			}
		}
	}
	return math.NaN()
}

func (in *Interp) zone() *time.Location { return in.now().Location() }

func (in *Interp) local(ms float64) time.Time { return time.UnixMilli(int64(ms)).In(in.zone()) }

func offset(t time.Time) string { return t.Format("GMT-0700") }

func (in *Interp) zoneName(t time.Time) string {
	n, off := t.Zone()
	if off == 0 && (n == "UTC" || n == "GMT") {
		return "Coordinated Universal Time"
	}
	if l := map[string]string{"CET": "Central European Standard Time", "CEST": "Central European Summer Time", "EST": "Eastern Standard Time", "EDT": "Eastern Daylight Time", "PST": "Pacific Standard Time", "PDT": "Pacific Daylight Time", "CST": "Central Standard Time", "CDT": "Central Daylight Time", "JST": "Japan Standard Time", "MSK": "Moscow Standard Time"}[n]; l != "" {
		return l
	}
	return offset(t)
}

func isoText(ms float64) string {
	t := time.UnixMilli(int64(ms)).UTC()
	if y := t.Year(); y < 0 || y > 9999 {
		return strings.Replace(t.Format("-01-02T15:04:05.000Z"), "-", map[bool]string{true: "-", false: "+"}[y < 0]+strconv.Itoa(1_000_000 + max(y, -y))[1:]+"-", 1)
	}
	return t.Format("2006-01-02T15:04:05.000Z")
}

func (in *Interp) dates() {
	proto := in.proto(in.p.object, "Object")
	in.p.date = proto
	from := func(a []any, zone *time.Location) float64 {
		n := [7]float64{0, 0, 1}
		for i := range min(7, len(a)) {
			if n[i] = in.num(a[i]); n[i] != n[i] || math.Abs(n[i]) > 1e15 {
				return math.NaN()
			}
		}
		if n[0] >= 0 && n[0] <= 99 {
			n[0] += 1900
		}
		if math.Abs(n[0]) > 280_000 || math.Abs(n[1]) > 4e6 || math.Abs(n[2]) > 1e8 || math.Abs(n[3]) > 2.4e9 {
			return math.NaN()
		}
		t := time.Date(int(n[0]), time.Month(int(n[1])+1), int(n[2]), int(n[3]), 0, 0, 0, zone)
		return clip(float64(t.UnixMilli()) + math.Trunc(n[4])*6e4 + math.Trunc(n[5])*1e3 + math.Trunc(n[6]))
	}
	text := func(ms float64) string {
		if ms != ms {
			return "Invalid Date"
		}
		t := in.local(ms)
		return t.Format("Mon Jan 02 2006 15:04:05 ") + offset(t) + " (" + in.zoneName(t) + ")"
	}
	c := in.class("Date", 7, proto, func(a []any, _ *Object) any {
		d := &date{}
		switch {
		case len(a) == 0:
			d.ms = in.nowMS()
		case len(a) == 1:
			v := a[0]
			if o, ok := v.(*Object); ok {
				if x, ok := o.in.(*date); ok {
					d.ms = x.ms
					break
				}
			}
			v = in.prim(v, "default")
			if s, ok := v.(string); ok {
				d.ms = in.parseDate(s)
			} else {
				d.ms = clip(in.num(v))
			}
		default:
			d.ms = from(a, in.zone())
		}
		o := in.object()
		o.class, o.proto, o.in = "Date", proto, d
		return o
	}, func(any, []any) any { return text(in.nowMS()) })
	in.methods(c, "Date",
		m{"now", 0, func(any, []any) any { return in.nowMS() }},
		m{"parse", 1, func(_ any, a []any) any { return in.parseDate(in.str(arg(a, 0))) }},
		m{"UTC", 7, func(_ any, a []any) any { return from(a, time.UTC) }},
	)
	show := func(name string, f func(ms float64, a []any) string) {
		in.methods(proto, "Date", m{name, 0, func(this any, a []any) any {
			d := in.dateOf(this)
			if d.ms != d.ms {
				if name == "toISOString" {
					panic(in.rangeError("Invalid time value"))
				}
				if name == "toJSON" {
					return null
				}
				return "Invalid Date"
			}
			return f(d.ms, a)
		}})
	}
	show("toString", func(ms float64, _ []any) string { return text(ms) })
	show("toDateString", func(ms float64, _ []any) string { return in.local(ms).Format("Mon Jan 02 2006") })
	show("toTimeString", func(ms float64, _ []any) string {
		t := in.local(ms)
		return t.Format("15:04:05 ") + offset(t) + " (" + in.zoneName(t) + ")"
	})
	show("toISOString", func(ms float64, _ []any) string { return isoText(ms) })
	show("toJSON", func(ms float64, _ []any) string { return isoText(ms) })
	utc := func(ms float64, _ []any) string {
		return time.UnixMilli(int64(ms)).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	}
	show("toUTCString", utc)
	show("toGMTString", utc)
	show("toLocaleString", func(ms float64, a []any) string { return in.locale(ms, arg(a, 0), arg(a, 1), 3) })
	show("toLocaleDateString", func(ms float64, a []any) string { return in.locale(ms, arg(a, 0), arg(a, 1), 1) })
	show("toLocaleTimeString", func(ms float64, a []any) string { return in.locale(ms, arg(a, 0), arg(a, 1), 2) })
	whole := func(name string, f func(t time.Time) int) {
		for _, u := range []bool{true, false} {
			n := "get"
			if u {
				n = "getUTC"
			}
			in.methods(proto, "Date", m{n + name, 0, func(this any, _ []any) any {
				d := in.dateOf(this)
				if d.ms != d.ms {
					return d.ms
				}
				t := in.local(d.ms)
				if u {
					t = t.UTC()
				}
				return float64(f(t))
			}})
		}
	}
	whole("FullYear", time.Time.Year)
	whole("Month", func(t time.Time) int { return int(t.Month()) - 1 })
	whole("Date", time.Time.Day)
	whole("Day", func(t time.Time) int { return int(t.Weekday()) })
	whole("Hours", time.Time.Hour)
	whole("Minutes", time.Time.Minute)
	whole("Seconds", time.Time.Second)
	whole("Milliseconds", func(t time.Time) int { return t.Nanosecond() / 1e6 })
	value := func(this any, _ []any) any { return in.dateOf(this).ms }
	in.methods(proto, "Date", m{"getTime", 0, value}, m{"valueOf", 0, value},
		m{"getTimezoneOffset", 0, func(this any, _ []any) any {
			_, off := in.local(in.dateOf(this).ms).Zone()
			return float64(-off / 60)
		}},
		m{"setTime", 1, func(this any, a []any) any {
			d := in.dateOf(this)
			d.ms = clip(in.num(arg(a, 0)))
			return d.ms
		}})
	for i, name := range []string{"FullYear", "Month", "Date", "Hours", "Minutes", "Seconds", "Milliseconds"} {
		for _, u := range []bool{true, false} {
			n, zone := "set", (*time.Location)(nil)
			if u {
				n, zone = "setUTC", time.UTC
			}
			in.methods(proto, "Date", m{n + name, 1, func(this any, a []any) any {
				d := in.dateOf(this)
				z := zone
				if z == nil {
					z = in.zone()
				}
				t := time.UnixMilli(int64(d.ms)).In(z)
				l := []any{float64(t.Year()), float64(t.Month() - 1), float64(t.Day()), float64(t.Hour()), float64(t.Minute()), float64(t.Second()), float64(t.Nanosecond() / 1e6)}
				for j, v := range a[:min(len(a), len(l)-i)] {
					l[i+j] = in.num(v)
				}
				d.ms = from(l, z)
				return d.ms
			}})
		}
	}
	proto.put(key{y: in.p.toPrimitive}, in.func_("[Symbol.toPrimitive]", 1, func(this any, a []any) any {
		if arg(a, 0) == "number" {
			return in.dateOf(this).ms
		}
		return text(in.dateOf(this).ms)
	}), fConf)
	in.intl()
}

// locale is a time as people write it, in American English unless they say otherwise. parts is 1 for the date and 2 for
// the time of day.
func (in *Interp) locale(ms float64, lang, options any, parts int) string {
	in.tongue(lang)
	t := in.local(ms)
	day, clock := "1/2/2006", "3:04:05 PM"
	sep := ", "
	switch s, _ := lang.(string); s {
	case "en-GB", "fr-FR", "fr", "es-ES":
		day, clock = "02/01/2006", "15:04:05"
	case "de-DE", "de":
		day, clock = "2.1.2006", "15:04:05"
	case "sv-SE", "sv":
		day, clock, sep = "2006-01-02", "15:04:05", " "
	case "ru-RU", "ru":
		day, clock = "02.01.2006", "15:04:05"
	case "zh-CN", "zh":
		day, clock, sep = "2006/1/2", "15:04:05", " "
	}
	if o, ok := options.(*Object); ok {
		opt := func(s string) string { x, _ := in.get(o, k(s)).(string); return x }
		if z := opt("timeZone"); z != "" {
			l := time.UTC
			if z != "UTC" && in.Zone != nil {
				if l = in.Zone(z); l == nil {
					panic(in.rangeError("Invalid time zone specified: " + z))
				}
			}
			t = t.In(l)
		}
		if in.get(o, k("hour12")) == false || opt("hourCycle") == "h23" {
			clock = "15:04:05"
		}
		month, year, date, week := opt("month"), opt("year"), opt("day"), opt("weekday")
		if style := opt("dateStyle"); style != "" {
			day = map[string]string{"full": "Monday, January 2, 2006", "long": "January 2, 2006", "medium": "Jan 2, 2006", "short": "1/2/06"}[style]
			if opt("timeStyle") == "" {
				parts = 1
			}
		} else if month+year+date+week != "" {
			m := map[string]string{"long": "January", "short": "Jan", "2-digit": "01", "numeric": "1"}[month]
			d := map[string]string{"2-digit": "02", "numeric": "2"}[date]
			y := map[string]string{"2-digit": "06", "numeric": "2006"}[year]
			w := map[string]string{"long": "Monday", "short": "Mon"}[week]
			switch month {
			case "long", "short":
				day = strings.TrimSuffix(strings.TrimSpace(m+" "+d), " ")
				if y != "" {
					day += ", " + y
				}
			default:
				day = strings.Trim(strings.ReplaceAll(m+"/"+d+"/"+y, "//", "/"), "/")
			}
			if w != "" {
				day = strings.TrimSuffix(w+", "+day, ", ")
			}
			if opt("hour") == "" && parts == 3 {
				parts = 1
			}
		}
	}
	switch parts {
	case 1:
		return t.Format(day)
	case 2:
		return t.Format(clock)
	}
	return t.Format(day) + sep + t.Format(clock)
}

func (in *Interp) zoneID() string {
	n := in.zone().String()
	if n == "" || n == "Local" {
		return "UTC"
	}
	return n
}

var tongues = regexp.MustCompile(`(?i)^(?:[a-z]{2,3}|[a-z]{5,8})(?:-[a-z0-9]{1,8})*$`)

// tongue fails for what cannot be the name of a language.
func (in *Interp) tongue(lang any) {
	if o, ok := lang.(*Object); ok && o.isArray() {
		if len(o.arr) == 0 {
			return
		}
		lang = o.arr[0]
	}
	s, ok := lang.(string)
	switch {
	case ok && !tongues.MatchString(s):
		panic(in.rangeError("Incorrect locale information provided"))
	case !ok && lang != nil:
		panic(in.typeError("Incorrect locale information provided"))
	}
}

func (in *Interp) intl() {
	x := in.object()
	x.put(key{y: in.p.tag}, "Intl", fConf)
	in.global.put(k("Intl"), x, fHid)
	class := func(name string, format func(v any, lang, options any) any) {
		p := in.proto(in.p.object, "Object")
		make1 := func(a []any) any {
			o := in.object()
			o.proto = p
			lang, options := arg(a, 0), arg(a, 1)
			in.tongue(lang)
			f := in.func_("", 1, func(_ any, b []any) any { return format(arg(b, 0), lang, options) })
			f.in.(*fn).this = options
			o.put(k("format"), f, fHid)
			in.methods(o, "", m{"resolvedOptions", 0, func(any, []any) any {
				r := in.object()
				if lang == nil {
					lang = "en-US"
				}
				r.put(k("locale"), lang, fAll)
				if name == "DateTimeFormat" {
					r.put(k("calendar"), "gregory", fAll)
				}
				r.put(k("numberingSystem"), "latn", fAll)
				if name == "DateTimeFormat" {
					r.put(k("timeZone"), in.zoneID(), fAll)
				}
				return r
			}})
			return o
		}
		c := in.class(name, 0, p, func(a []any, _ *Object) any { return make1(a) }, func(_ any, a []any) any { return make1(a) })
		in.global.drop(in.global.find(k(name)))
		x.put(k(name), c, fHid)
	}
	class("DateTimeFormat", func(v any, lang, options any) any {
		ms := in.nowMS()
		if o, ok := v.(*Object); ok {
			ms = in.dateOf(o).ms
		} else if v != nil {
			ms = in.num(v)
		}
		if ms != ms {
			panic(in.rangeError("Invalid time value"))
		}
		return in.locale(ms, lang, options, 1)
	})
	class("NumberFormat", func(v any, _, options any) any { return in.grouped(in.num(v), options) })
	class("Collator", func(any, any, any) any { return nil })
}
