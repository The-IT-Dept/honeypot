package mssql

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// key is a rule that no two rows of a table may have the same values in some columns.
type key struct {
	name    string
	columns []string
	primary bool
	index   bool // made by CREATE INDEX, which has an error of its own
}

// named gives a rule the name that the server makes up for one without.
func (x *conn) named(k key, table string) key {
	if k.name == "" {
		kind := "UQ"
		if k.primary {
			kind = "PK"
		}
		k.name = fmt.Sprintf("%s__%s__%s", kind, clip(table, 8), strings.ToUpper(x.d.Machine.Seed.Hex("mssql/key/"+table+"/"+strings.Join(k.columns, ","), 16)))
	}
	return k
}

// columnList reads the columns of a rule in brackets, each with ASC or DESC.
func (p *parser) columnList() (cols []string) {
	if !p.take("(") {
		return nil
	}
	for p.i < len(p.t) && !p.take(")") {
		if t := p.next(); t.kind == word && !t.is("asc") && !t.is("desc") || t.kind == quoted {
			cols = append(cols, clip(t.text, 128))
		}
	}
	return cols
}

// twice finds the first of the new rows that a rule of the table forbids beside those that are there, and tells the
// client. The rest of the statement is not done then.
func (p *parser) twice(name []string, t *made, there, more [][]value) bool {
	for _, k := range t.keys {
		var at []int
		for _, c := range k.columns {
			if i := slices.IndexFunc(t.cols, func(n string) bool { return strings.EqualFold(n, c) }); i >= 0 {
				at = append(at, i)
			}
		}
		if len(at) == 0 {
			continue
		}
		p.step(1 + (len(there)+len(more))/16)
		seen := make(map[string]bool, len(there)+len(more))
		for i := range len(there) + len(more) {
			r := more[max(0, i-len(there)):]
			if i < len(there) {
				r = there[i:]
			}
			vals := make([]string, len(at))
			for j, c := range at {
				if vals[j] = text(r[0][c]); r[0][c] == nil {
					vals[j] = "<NULL>"
				}
			}
			v := strings.Join(vals, ", ")
			if fold := strings.ToLower(strings.TrimRight(v, " ")); !seen[fold] || i < len(there) {
				seen[fold] = true
				continue
			}
			object, value := "dbo."+clip(last(name), 128), "The duplicate key value is ("+clip(v, 900)+")."
			switch {
			case k.index:
				p.terminated(2601, "Cannot insert duplicate key row in object '"+object+"' with unique index '"+k.name+"'. "+value)
			case k.primary:
				p.terminated(2627, "Violation of PRIMARY KEY constraint '"+k.name+"'. Cannot insert duplicate key in object '"+object+"'. "+value)
			default:
				p.terminated(2627, "Violation of UNIQUE KEY constraint '"+k.name+"'. Cannot insert duplicate key in object '"+object+"'. "+value)
			}
			return true
		}
	}
	return false
}

// terminated is an error that ends a statement and says so.
func (x *conn) terminated(number int, text string) {
	if x.trying > 0 {
		x.fail(number, 1, 14, text)
	}
	x.err = int64(number)
	x.out = x.notice(x.out, 0xaa, problem{number, 1, 14, text})
	x.say(3621, "The statement has been terminated.")
	x.done(doneError, 0, 0)
}

// uniqueIndex is CREATE UNIQUE INDEX name, from ON on.
func (p *parser) uniqueIndex(index string) {
	p.take("on")
	name := p.name()
	t := p.own(name)
	if t == nil {
		p.skip("with")
		if p.tableNamed(name) == nil {
			p.fail(1088, 12, 16, `Cannot find the object "`+clip(strings.Join(name, "."), 256)+`" because it does not exist or you do not have permissions.`)
			return
		}
		p.done(0, 0, 0)
		return
	}
	k := key{name: clip(index, 128), columns: p.columnList(), index: true}
	p.skip("with")
	p.in.mu.Lock()
	if len(t.keys) < maxCols {
		t.keys = append(slices.Clone(t.keys), k)
	}
	p.in.mu.Unlock()
	p.done(0, 0, 0)
}

// dateParts are the names a part of a date goes by.
var dateParts = map[string]string{"yy": "year", "yyyy": "year", "qq": "quarter", "q": "quarter", "mm": "month", "m": "month", "dy": "dayofyear", "y": "dayofyear", "dd": "day", "d": "day", "wk": "week", "ww": "week", "dw": "weekday", "w": "weekday",
	"hh": "hour", "mi": "minute", "n": "minute", "ss": "second", "s": "second", "ms": "millisecond", "mcs": "microsecond", "ns": "nanosecond"}

// date reads what may be one.
func date(v value) (time.Time, bool) {
	if t, ok := v.(time.Time); ok {
		return t, true
	}
	for _, l := range []string{time.DateTime + ".999999999", time.DateOnly, "20060102", "20060102 15:04:05", "2006-01-02T15:04:05.999999999", "Jan _2 2006  3:04PM", "15:04:05"} {
		if t, err := time.Parse(l, strings.TrimSpace(text(v))); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ofDate are the functions whose first argument is the name of a part.
func (p *parser) ofDate(name string) value {
	part := strings.ToLower(p.next().text)
	if long := dateParts[part]; long != "" {
		part = long
	}
	var args [2]value
	for i := range args {
		if p.take(",") {
			args[i] = p.expr()
		}
	}
	p.close()
	units := map[string]time.Duration{"hour": time.Hour, "minute": time.Minute, "second": time.Second, "millisecond": time.Millisecond, "microsecond": time.Microsecond, "nanosecond": 1}
	at := args[0]
	if name == "dateadd" {
		at = args[1]
	}
	t, ok := date(at)
	switch {
	case at == nil:
		return nil
	case !ok:
		p.fail(241, 1, 16, "Conversion failed when converting date and/or time from character string.")
		panic(stop{})
	}
	_, week := t.AddDate(0, 0, 6-int(t.Weekday())).ISOWeek()
	parts := map[string]int64{"year": int64(t.Year()), "quarter": int64(t.Month()+2) / 3, "month": int64(t.Month()), "dayofyear": int64(t.YearDay()), "day": int64(t.Day()), "week": int64(week), "weekday": int64(t.Weekday()) + 1,
		"hour": int64(t.Hour()), "minute": int64(t.Minute()), "second": int64(t.Second()), "millisecond": int64(t.Nanosecond() / 1e6), "microsecond": int64(t.Nanosecond() / 1e3), "nanosecond": int64(t.Nanosecond())}
	v, known := parts[part]
	if !known {
		p.bad(155, "'"+clip(part, 128)+"' is not a recognized "+name+" option.")
	}
	switch name {
	case "datename":
		switch part {
		case "month":
			return t.Month().String()
		case "weekday":
			return t.Weekday().String()
		}
		return fmt.Sprint(v)
	case "dateadd":
		n, ok := number(args[0])
		if !ok {
			return nil
		}
		n = max(-1<<31, min(n, 1<<31-1))
		switch part {
		case "year":
			t = addMonths(t, 12*n)
		case "quarter":
			t = addMonths(t, 3*n)
		case "month":
			t = addMonths(t, n)
		case "day", "dayofyear", "weekday":
			t = t.AddDate(0, 0, int(min(max(n, -4e6), 4e6)))
		case "week":
			t = t.AddDate(0, 0, int(min(max(7*n, -4e6), 4e6)))
		default:
			t = t.Add(time.Duration(n) * units[part])
		}
		if t.Year() < 1753 || t.Year() > 9999 {
			p.fail(517, 1, 16, "Adding a value to a 'datetime' column caused an overflow.")
			panic(stop{})
		}
		return t
	case "datediff", "datediff_big": // how many times the part turned over between the two
		u, ok := date(args[1])
		if !ok {
			return nil
		}
		days := func(t time.Time) int64 { return t.Truncate(24*time.Hour).Unix() / 86400 }
		switch part {
		case "year":
			return int64(u.Year() - t.Year())
		case "quarter":
			return int64((u.Year()-t.Year())*4 + (int(u.Month())+2)/3 - (int(t.Month())+2)/3)
		case "month":
			return int64((u.Year()-t.Year())*12 + int(u.Month()) - int(t.Month()))
		case "day", "dayofyear", "weekday":
			return days(u) - days(t)
		case "week": // from Sunday
			return (days(u)+4)/7 - (days(t)+4)/7
		}
		d := units[part]
		return int64(u.Truncate(d).Sub(t.Truncate(d)) / d)
	}
	return v
}

// addMonths keeps the day, or takes the last one of a month that is shorter.
func addMonths(t time.Time, n int64) time.Time {
	n = min(max(n, -120_000), 120_000)
	first := time.Date(t.Year(), t.Month()+time.Month(n), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
	return first.AddDate(0, 0, min(t.Day(), first.AddDate(0, 1, -1).Day())-1)
}
