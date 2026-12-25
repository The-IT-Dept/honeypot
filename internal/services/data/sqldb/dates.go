package sqldb

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// span is an interval. Its three parts are kept apart, because months and days have no fixed length.
type span struct {
	months, days int
	rest         time.Duration
}

var units = map[string]span{
	"year": {months: 12}, "quarter": {months: 3}, "month": {months: 1}, "mon": {months: 1}, "week": {days: 7}, "day": {days: 1}, "decade": {months: 120}, "century": {months: 1200},
	"hour": {rest: time.Hour}, "minute": {rest: time.Minute}, "min": {rest: time.Minute}, "second": {rest: time.Second}, "sec": {rest: time.Second}, "millisecond": {rest: time.Millisecond}, "microsecond": {rest: time.Microsecond},
	"y": {months: 12}, "d": {days: 1}, "h": {rest: time.Hour}, "m": {rest: time.Minute}, "s": {rest: time.Second}, "hr": {rest: time.Hour}, "w": {days: 7},
}

const maxSpan = 1e7 // of one part, which keeps the sums far from overflowing

// times is a span n times over. A part of a month is days, and a part of a day hours.
func (a span) times(n float64) span {
	n = max(-maxSpan, min(n, maxSpan))
	m, d := math.Modf(float64(a.months) * n)
	d, h := math.Modf(d*30 + float64(a.days)*n)
	bound := func(v float64) int { return int(max(-12e4, min(v, 12e4))) }
	rest := h*24*float64(time.Hour) + float64(a.rest)*n
	return span{bound(m), int(max(-4e6, min(d, 4e6))), time.Duration(math.Round(max(-9e18, min(rest, 9e18))/1000) * 1000)}
}

func (a span) plus(b span) span {
	return span{a.months + b.months, a.days + b.days, a.rest + b.rest}
}

// spanOf reads one: 1 day 02:30:00, 3 months, -2 hours, 5 days ago.
func spanOf(v string) (out span, ok bool) {
	f := strings.Fields(strings.ToLower(strings.TrimPrefix(v, "@ ")))
	if len(f) == 0 || len(f) > 32 {
		return out, false
	}
	back := f[len(f)-1] == "ago"
	if back {
		f = f[:len(f)-1]
	}
	for i := 0; i < len(f); i++ {
		w := f[i]
		if strings.Contains(w, ":") {
			neg := strings.HasPrefix(w, "-")
			sum, by := 0.0, 3600.0
			for p := range strings.SplitSeq(strings.TrimLeft(w, "+-"), ":") {
				n, err := strconv.ParseFloat(p, 64)
				if err != nil || by < 1 {
					return out, false
				}
				sum, by = sum+n*by, by/60
			}
			if neg {
				sum = -sum
			}
			out = out.plus(units["second"].times(sum))
			continue
		}
		j := len(w)
		for j > 0 && !digit(w[j-1]) && w[j-1] != '.' {
			j--
		}
		n, err := strconv.ParseFloat(w[:j], 64)
		if err != nil {
			return out, false
		}
		name := w[j:]
		if name == "" {
			if name = "second"; i+1 < len(f) {
				i++
				name = f[i]
			}
		}
		u, known := units[name]
		if !known {
			u, known = units[strings.TrimSuffix(name, "s")]
		}
		if !known {
			return out, false
		}
		out = out.plus(u.times(n))
	}
	if back {
		out = out.times(-1)
	}
	return out, true
}

// String is how PostgreSQL writes one. After a part that is negative, one that is not has a plus.
func (a span) String() string {
	var l []string
	minus := false
	add := func(n int, one string) {
		if n == 0 {
			return
		}
		plus := ""
		if minus && n > 0 {
			plus = "+"
		}
		if n != 1 {
			one += "s"
		}
		l = append(l, plus+strconv.Itoa(n)+" "+one)
		minus = n < 0
	}
	add(a.months/12, "year")
	add(a.months%12, "mon")
	add(a.days, "day")
	if a.rest != 0 || len(l) == 0 {
		r, sign := a.rest, ""
		if r < 0 {
			r, sign = -r, "-"
		} else if minus {
			sign = "+"
		}
		t := fmt.Sprintf("%s%02d:%02d:%02d", sign, int(r/time.Hour), int(r/time.Minute)%60, int(r/time.Second)%60)
		if us := int(r/time.Microsecond) % 1e6; us != 0 {
			t += "." + strings.TrimRight(fmt.Sprintf("%06d", us), "0")
		}
		l = append(l, t)
	}
	return strings.Join(l, " ")
}

// after is a time that much later. The 31st of a month and a month is the last day of the next.
func (a span) after(t time.Time) time.Time {
	if a.months != 0 {
		y, m, d := t.Date()
		first := time.Date(y, m+time.Month(a.months), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
		t = first.AddDate(0, 0, min(d, first.AddDate(0, 1, -1).Day())-1)
	}
	return t.AddDate(0, 0, a.days).Add(a.rest)
}

// aged is what age() says: years, months and days as one counts them on a calendar.
func aged(a, b time.Time) span {
	if a.Before(b) {
		return aged(b, a).times(-1)
	}
	months := (a.Year()-b.Year())*12 + int(a.Month()) - int(b.Month())
	days := a.Day() - b.Day()
	clock := func(t time.Time) time.Duration {
		return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second + time.Duration(t.Nanosecond())
	}
	rest := clock(a) - clock(b)
	if rest < 0 {
		rest += 24 * time.Hour
		days--
	}
	if days < 0 {
		days += time.Date(b.Year(), b.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
		months--
	}
	return span{months, days, rest}
}

// stamped writes a time as the server does, in the shape of the value it comes from.
func (s *Session) stamped(t time.Time, like string) Value {
	if len(like) == len(time.DateOnly) && t.Hour()+t.Minute()+t.Second()+t.Nanosecond() == 0 {
		return Value{t.Format(time.DateOnly), Time}
	}
	f := "2006-01-02 15:04:05"
	if s.D != MySQL {
		f += ".999999"
	}
	out := t.Format(f)
	if len(like) > 3 && s.D == Postgres && like[len(like)-3] == '+' {
		out += like[len(like)-3:]
	}
	return Value{out, Time}
}

// timed makes a date or a time of a value, if it can be read as one.
func (s *Session) timed(v Value, to string) Value {
	if s.D == Postgres && v.T == Text {
		switch strings.ToLower(v.S) {
		case "now", "today":
			v.S = time.Now().UTC().Format(map[string]string{"now": "2006-01-02 15:04:05.000000", "today": time.DateOnly}[strings.ToLower(v.S)])
		}
	}
	t, ok := moment(v.S)
	if !ok || s.D == ClickHouse {
		return Value{v.S, Time}
	}
	switch to {
	case "date":
		return Value{t.Format(time.DateOnly), Time}
	case "timestamp", "datetime":
		return s.stamped(t, "")
	case "timestamptz":
		return s.stamped(t, "+00")
	}
	return Value{v.S, Time}
}

// dated is adding and subtracting when one side is a date, a time or an interval. ok is false when neither is.
func (s *Session) dated(o string, x binary, l, r Value) (v Value, ok bool) {
	if s.D == ClickHouse || o != "+" && o != "-" && o != "*" {
		return v, false
	}
	is := func(e expr) bool { c, ok := e.(call); return ok && c.name == "interval" }
	if o == "*" {
		if r.T == Text {
			l, r = r, l
		}
		if a, ok := spanOf(l.S); ok && s.D == Postgres && l.T == Text && numeric(r) && !plain(l.S) {
			return text(a.times(r.num()).String()), true
		}
		return v, false
	}
	if o == "+" && (r.T == Time || is(x.l)) {
		l, r, x.r = r, l, x.l
	}
	if s.D == MySQL && !is(x.r) || s.D == Postgres && l.T != Time {
		a, one := spanOf(l.S)
		b, two := spanOf(r.S)
		if s.D == MySQL || !one || !two || l.T != Text || r.T != Text || plain(l.S) || plain(r.S) {
			return v, false
		}
		if o == "-" {
			b = b.times(-1)
		}
		return text(a.plus(b).String()), true
	}
	t, ok := moment(l.S)
	if !ok {
		return v, s.D == MySQL
	}
	by := span{}
	switch r.T {
	case Time:
		u, ok := moment(r.S)
		if !ok {
			return v, false
		}
		if d := t.Sub(u); len(l.S) > len(time.DateOnly) || len(r.S) > len(time.DateOnly) {
			return text(span{0, int(d / (24 * time.Hour)), d % (24 * time.Hour)}.String()), true
		} else {
			return integer(int(d / (24 * time.Hour))), true
		}
	case Int:
		by.days = int(max(-4e6, min(r.num(), 4e6)))
	default:
		if by, ok = spanOf(r.S); !ok {
			s.fail(fault(0, "22007", `invalid input syntax for type interval: "`+r.S+`"`, ""))
		}
	}
	if o == "-" {
		by = by.times(-1)
	}
	like := l.S
	if s.D == Postgres && r.T != Int && len(like) == len(time.DateOnly) { // a date and an interval are a time
		like = ""
	}
	return s.stamped(by.after(t), like), true
}

// plain reports whether text is a number and nothing else.
func plain(v string) bool {
	_, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return err == nil
}

// interval reads what follows the word: '1 day', or MySQL's 1 DAY.
func (p *parser) interval() expr {
	x := p.postfix()
	unit := ""
	if t := p.peek(); t.is("year", "quarter", "month", "week", "day", "hour", "minute", "second", "microsecond") {
		unit = strings.ToLower(p.next().s)
	} else if p.d == MySQL {
		p.fail()
	}
	return call{name: "interval", args: []expr{x, lit{text(unit)}}}
}

// clock are the functions about dates and times.
func (s *Session) clock(c call, a []Value) (Value, bool) {
	at := func(i int) (time.Time, bool) {
		if i < len(a) {
			return moment(a[i].S)
		}
		return time.Time{}, false
	}
	part := func(f string) (Value, bool) { return s.extract(f, a[0]), true }
	switch c.name {
	case "interval":
		v, ok := spanOf(strings.TrimSpace(a0(a).S + " " + a[len(a)-1].S))
		if !ok {
			s.fail(fault(0, "22007", `invalid input syntax for type interval: "`+a0(a).S+`"`, ""))
		}
		return text(v.String()), true
	case "date_part":
		if len(a) > 1 {
			return s.extract(a[0].S, a[1]), true
		}
	case "year", "month", "day", "hour", "minute", "second", "quarter", "week":
		return part(c.name)
	case "dayofmonth":
		return part("day")
	case "dayofyear":
		return part("doy")
	case "dayofweek":
		return integer(int(s.extract("dow", a[0]).num()) + 1), true
	}
	t, ok := at(0)
	switch c.name {
	case "date_add", "adddate", "date_sub", "subdate":
		if len(a) < 2 {
			return Value{}, false
		}
		by := a[1]
		if numeric(by) { // days
			by = text(by.S + " day")
		}
		return s.dated(map[bool]string{true: "-", false: "+"}[strings.Contains(c.name, "sub")], binary{r: call{name: "interval"}}, a[0], by)
	case "datediff":
		u, two := at(1)
		if !ok || !two {
			return Value{}, true
		}
		return integer(int(t.Truncate(24*time.Hour).Sub(u.Truncate(24*time.Hour)) / (24 * time.Hour))), true
	case "date", "last_day":
		if !ok {
			return Value{}, true
		}
		if c.name == "last_day" {
			t = time.Date(t.Year(), t.Month()+1, 0, 0, 0, 0, 0, time.UTC)
		}
		return Value{t.Format(time.DateOnly), Time}, true
	case "age":
		if a[0].T == Int { // of a transaction
			v, _ := s.pgFunc("txid_current", nil)
			return integer(int64(max(0, v.num()-a[0].num()))), true
		}
		u, two := at(1)
		if len(a) == 1 {
			t, u, two = time.Now().UTC().Truncate(24*time.Hour), t, ok
		}
		if !ok || !two {
			return Value{}, false
		}
		return text(aged(t, u).String()), true
	case "date_trunc":
		u, two := at(1)
		if !two {
			return Value{}, false
		}
		y, m, d := u.Date()
		switch f := strings.ToLower(a[0].S); f {
		case "year":
			m, d = 1, 1
		case "quarter":
			m, d = (m-1)/3*3+1, 1
		case "month":
			d = 1
		case "week":
			d -= (int(u.Weekday()) + 6) % 7
		case "day":
		case "hour", "minute", "second":
			return s.stamped(u.Truncate(units[f].rest), a[1].S+" "), true
		default:
			s.fail(fault(0, "22023", `unit "`+a[0].S+`" not recognized for type `+pgNames[Time], ""))
		}
		return s.stamped(time.Date(y, m, d, 0, 0, 0, 0, time.UTC), " "+a[1].S), true
	case "to_char":
		if a[0].T != Time || len(a) < 2 || !ok {
			return Value{}, false
		}
		s.room(5 * len(a[1].S))
		return s.made(strings.NewReplacer("YYYY", t.Format("2006"), "YY", t.Format("06"), "MM", t.Format("01"), "DD", t.Format("02"), "HH24", t.Format("15"), "HH12", t.Format("03"), "HH", t.Format("03"), "MI", t.Format("04"), "SS", t.Format("05"),
			"MS", t.Format("000"), "US", t.Format("000000"), "Month", fmt.Sprintf("%-9s", t.Month()), "Mon", t.Format("Jan"), "Day", fmt.Sprintf("%-9s", t.Weekday()), "Dy", t.Format("Mon"), "AM", t.Format("PM"), "PM", t.Format("PM"), "TZ", "UTC").Replace(a[1].S)), true
	}
	return Value{}, false
}

// since is MySQL's TIMESTAMPDIFF(unit, a, b), whose first argument is a word.
func (s *Session) since(unit string, a, b Value) Value {
	t, ok := moment(a.S)
	u, two := moment(b.S)
	w, known := units[strings.TrimPrefix(strings.ToLower(unit), "sql_tsi_")]
	if !ok || !two || !known {
		return Value{}
	}
	if w.months > 0 {
		return integer(aged(u, t).months / w.months)
	}
	return integer(int(u.Sub(t) / (w.rest + time.Duration(w.days)*24*time.Hour)))
}
