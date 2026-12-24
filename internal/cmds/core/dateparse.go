package core

import (
	"strings"
	"time"
)

// The words date knows, as GNU's parser has them.
var (
	months   = []string{"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"}
	weekdays = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

	dateUnits    = map[string]dateToken{"year": {kind: 'y', n: 1}, "month": {kind: 'm', n: 1}, "fortnight": {kind: 'd', n: 14}, "week": {kind: 'd', n: 7}, "day": {kind: 'd', n: 1}, "hour": {kind: 'h', n: 1}, "minute": {kind: 'i', n: 1}, "min": {kind: 'i', n: 1}, "second": {kind: 's', n: 1}, "sec": {kind: 's', n: 1}}
	dateRelative = map[string]dateToken{"tomorrow": {kind: 'S', n: 1}, "yesterday": {kind: 'S', n: -1}, "today": {kind: 'S'}, "now": {kind: 'S'}, "last": {kind: 'O', n: -1}, "this": {kind: 'O'}, "next": {kind: 'O', n: 1}, "first": {kind: 'O', n: 1},
		"third": {kind: 'O', n: 3}, "fourth": {kind: 'O', n: 4}, "fifth": {kind: 'O', n: 5}, "sixth": {kind: 'O', n: 6}, "seventh": {kind: 'O', n: 7}, "eighth": {kind: 'O', n: 8}, "ninth": {kind: 'O', n: 9}, "tenth": {kind: 'O', n: 10}, "eleventh": {kind: 'O', n: 11}, "twelfth": {kind: 'O', n: 12},
		"ago": {kind: 'A'}, "dst": {kind: 'T'}, "am": {kind: 'P', n: 0}, "a.m.": {kind: 'P', n: 0}, "pm": {kind: 'P', n: 12}, "p.m.": {kind: 'P', n: 12}}
	// Minutes east of Greenwich. Zones that keep summer time then are an hour more.
	dateZones = map[string]int64{"gmt": 0, "ut": 0, "utc": 0, "wet": 0, "west": 60, "bst": 60, "art": -180, "brt": -180, "brst": -120, "nst": -210, "ndt": -150, "ast": -240, "adt": -180, "clt": -240, "clst": -180, "est": -300, "edt": -240, "cst": -360, "cdt": -300,
		"mst": -420, "mdt": -360, "pst": -480, "pdt": -420, "akst": -540, "akdt": -480, "hst": -600, "hast": -600, "hadt": -540, "sst": -720, "wat": 60, "cet": 60, "cest": 120, "met": 60, "mez": 60, "mest": 120, "mesz": 120, "eet": 120, "eest": 180, "cat": 120, "sast": 120,
		"eat": 180, "msk": 180, "msd": 240, "ist": 330, "sgt": 480, "kst": 540, "jst": 540, "gst": 600, "nzst": 720, "nzdt": 780}
)

// dateToken is a word, number or sign of a date.
type dateToken struct {
	kind   byte // '0' a number, 'n' a month, 'w' a weekday, 'Z' a zone, 'T' DST, 'P' am or pm, units and relative words as above, or the character itself
	n      int64
	digits int
	signed bool
	frac   bool // it has decimals: ns
	ns     int64
}

func index3(names []string, s string) int {
	if len(s) < 3 {
		return -1
	}
	for i, n := range names {
		if strings.HasPrefix(n, s) {
			return i
		}
	}
	return -1
}

// dateWord finds what a word means.
func dateWord(w string, now time.Time) (dateToken, bool) {
	w = strings.ToLower(w)
	if t, ok := dateRelative[w]; ok && t.kind == 'P' {
		return t, true
	}
	short := w
	if len(w) == 4 && w[3] == '.' {
		short = w[:3]
	}
	for k, names := range [][]string{months, weekdays} {
		for i, n := range names {
			if n == w || len(short) == 3 && n[:3] == short {
				return dateToken{kind: "nw"[k], n: int64(i)}, true
			}
		}
	}
	switch w {
	case "sept":
		return dateToken{kind: 'n', n: 8}, true
	case "tues":
		return dateToken{kind: 'w', n: 2}, true
	case "wednes":
		return dateToken{kind: 'w', n: 3}, true
	case "thur", "thurs":
		return dateToken{kind: 'w', n: 4}, true
	}
	zoneOf := func(w string) (dateToken, bool) {
		if name, off := now.Zone(); strings.EqualFold(name, w) && w != "" {
			return dateToken{kind: 'Z', n: int64(off / 60)}, true
		}
		n, ok := dateZones[w]
		return dateToken{kind: 'Z', n: n}, ok
	}
	if w == "dst" {
		return dateRelative[w], true
	}
	if t, ok := zoneOf(w); ok {
		return t, true
	}
	if t, ok := dateUnits[w]; ok {
		return t, true
	}
	if t, ok := dateUnits[strings.TrimSuffix(w, "s")]; ok {
		return t, true
	}
	if t, ok := dateRelative[w]; ok {
		return t, true
	}
	if len(w) == 1 { // a military zone
		switch c := w[0]; {
		case c >= 'a' && c <= 'i':
			return dateToken{kind: 'Z', n: int64(c-'a'+1) * 60}, true
		case c >= 'k' && c <= 'm':
			return dateToken{kind: 'Z', n: int64(c-'k'+10) * 60}, true
		case c >= 'n' && c <= 'y' && c != 't':
			return dateToken{kind: 'Z', n: -int64(c-'n'+1) * 60}, true
		case c == 't':
			return dateToken{kind: 't'}, true
		case c == 'z':
			return dateToken{kind: 'Z'}, true
		case c == 'j':
			_, off := now.Zone()
			return dateToken{kind: 'Z', n: int64(off / 60)}, true
		}
	}
	if strings.Contains(w, ".") {
		return zoneOf(strings.ReplaceAll(w, ".", ""))
	}
	return dateToken{}, false
}

func dateTokens(s string, now time.Time) (l []dateToken, ok bool) {
	digit := func(i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	space := func(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case space(c):
			i++
		case digit(i), c == '-', c == '+':
			t := dateToken{kind: '0', signed: c == '-' || c == '+'}
			if t.signed {
				if i++; i < len(s) && space(s[i]) {
					for i < len(s) && space(s[i]) {
						i++
					}
				}
				if !digit(i) { // a sign with nothing to it is skipped
					continue
				}
			}
			from := i
			for ; digit(i); i++ {
				if t.n > 1<<59 {
					return nil, false
				}
				t.n = t.n*10 + int64(s[i]-'0')
			}
			t.digits = i - from
			if i < len(s) && (s[i] == '.' || s[i] == ',') && digit(i+1) {
				t.frac = true
				for k, unit := i+1, int64(1e8); ; k++ {
					if i = k; !digit(k) {
						break
					}
					t.ns += int64(s[k]-'0') * unit
					unit /= 10
				}
			}
			if c == '-' {
				t.n, t.ns = -t.n, -t.ns
			}
			l = append(l, t)
		case c|0x20 >= 'a' && c|0x20 <= 'z':
			from := i
			for i < len(s) && (s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z' || s[i] == '.') {
				i++
			}
			t, ok := dateWord(s[from:min(i, from+19)], now)
			if !ok {
				return nil, false
			}
			l = append(l, t)
		case c == '(': // a comment
			for depth := 0; i < len(s); i++ {
				if s[i] == '(' {
					depth++
				} else if s[i] == ')' {
					if depth--; depth == 0 {
						i++
						break
					}
				}
			}
		default:
			l = append(l, dateToken{kind: c})
			i++
		}
	}
	return l, true
}

// dateParts is what the words of a date come to.
type dateParts struct {
	year, month, day             int64
	yearDigits                   int
	hour, min, sec, ns, meridian int64
	weekday, ordinal             int64
	zone                         int64 // minutes east

	dates, times, days, zones, rels int

	dy, dm, dd, dh, di, ds, dns int64
}

func (d *dateParts) relative(kind byte, n, ns int64) bool {
	const most = 1 << 44
	add := func(to *int64, n int64) bool {
		*to += n
		return n < most && n > -most && *to < most && *to > -most
	}
	d.rels++
	switch kind {
	case 'y':
		return add(&d.dy, n)
	case 'm':
		return add(&d.dm, n)
	case 'd', 'S':
		return add(&d.dd, n)
	case 'h':
		return add(&d.dh, n)
	case 'i':
		return add(&d.di, n)
	}
	d.dns += ns
	return add(&d.ds, n)
}

// parse goes through the tokens. The rules are those of GNU's grammar, and so is what wins when two fit.
func (d *dateParts) parse(l []dateToken) bool {
	at := func(i int) dateToken {
		if i < len(l) {
			return l[i]
		}
		return dateToken{}
	}
	unit := func(k byte) bool { return k != 0 && strings.IndexByte("ymdhis", k) >= 0 }
	number := func(t dateToken) bool { return t.kind == '0' && !t.signed && !t.frac }
	signed := func(t dateToken) bool { return t.kind == '0' && t.signed && !t.frac }
	offset := func() bool { // +hh, +hhmm or +hh:mm
		t := l[0]
		l = l[1:]
		n := t.n
		if n < 0 {
			n = -n
		}
		if at(0).kind == ':' && number(at(1)) {
			n = n*60 + l[1].n
			l = l[2:]
		} else if t.digits <= 2 {
			n *= 60
		} else {
			n = n/100*60 + n%100
		}
		if t.n < 0 {
			n = -n
		}
		d.zone += n
		return n <= 24*60 && n >= -24*60
	}
	clock := func() bool { // hh:mm[:ss] and what may follow
		d.times++
		d.hour, d.min, d.sec, d.ns, d.meridian = l[0].n, l[2].n, 0, 0, 24
		if l = l[3:]; at(0).kind == ':' && at(1).kind == '0' && !at(1).signed {
			d.sec, d.ns = l[1].n, l[1].ns
			l = l[2:]
		}
		if at(0).kind == 'P' {
			d.meridian = l[0].n
			l = l[1:]
		} else if signed(at(0)) {
			d.zones++
			return offset()
		}
		return true
	}
	for len(l) > 0 {
		t := l[0]
		ok := true
		switch k := at(1).kind; {
		case t.kind == 'S':
			ok = d.relative('S', t.n, 0)
			l = l[1:]
		case t.kind == 'O' && k == 'w':
			d.days++
			d.ordinal, d.weekday = t.n, l[1].n
			l = l[2:]
		case t.kind == 'w':
			d.days++
			d.ordinal, d.weekday = 0, t.n
			if l = l[1:]; k == ',' {
				l = l[1:]
			}
		case t.kind == 'O' && unit(k), t.kind == '0' && unit(k), unit(t.kind):
			n, ns, u := int64(1), int64(0), t
			if !unit(t.kind) {
				n, ns, u = t.n, t.ns, l[1]
				l = l[1:]
			}
			if t.kind == '0' && t.frac && u.kind != 's' {
				return false
			}
			if l = l[1:]; at(0).kind == 'A' {
				n, ns = -n, -ns
				l = l[1:]
			}
			if n > 1<<44 || n < -1<<44 {
				return false
			}
			ok = d.relative(u.kind, n*u.n, ns)
		case t.kind == 'Z', t.kind == 't':
			d.zones++
			d.zone = t.n
			if l = l[1:]; k == 'T' {
				d.zone += 60
				l = l[1:]
			} else if signed(at(0)) && !unit(at(1).kind) {
				ok = offset()
			}
		case t.kind == 'n' && signed(at(1)) && signed(at(2)):
			d.dates++
			d.month, d.day, d.year, d.yearDigits = t.n+1, -l[1].n, -l[2].n, l[2].digits
			l = l[3:]
		case t.kind == 'n' && number(at(1)):
			d.dates++
			d.month, d.day = t.n+1, l[1].n
			if l = l[2:]; at(0).kind == ',' {
				if !number(at(1)) {
					return false
				}
				d.year, d.yearDigits = l[1].n, l[1].digits
				l = l[2:]
			}
		case !number(t):
			return false
		case k == '/':
			if !number(at(2)) {
				return false
			}
			d.dates++
			d.month, d.day = t.n, l[2].n
			if l = l[3:]; at(0).kind == '/' {
				if !number(at(1)) {
					return false
				}
				if y := l[1]; t.digits >= 4 {
					d.year, d.yearDigits, d.month, d.day = t.n, t.digits, d.day, y.n
				} else {
					d.year, d.yearDigits = y.n, y.digits
				}
				l = l[2:]
			}
		case k == ':':
			if !number(at(2)) {
				return false
			}
			ok = clock()
		case k == 'P':
			d.times++
			d.hour, d.min, d.sec, d.ns, d.meridian = t.n, 0, 0, 0, l[1].n
			l = l[2:]
		case k == 'w':
			d.days++
			d.ordinal, d.weekday = t.n, l[1].n
			l = l[2:]
		case k == 'n':
			d.dates++
			d.day, d.month = t.n, l[1].n+1
			if l = l[2:]; number(at(0)) {
				d.year, d.yearDigits = l[0].n, l[0].digits
				l = l[1:]
			} else if signed(at(0)) {
				d.year, d.yearDigits = -l[0].n, l[0].digits
				l = l[1:]
			}
		case signed(at(1)) && signed(at(2)):
			d.dates++
			d.year, d.yearDigits, d.month, d.day = t.n, t.digits, -l[1].n, -l[2].n
			if l = l[3:]; at(0).kind == 't' && (len(l) == 1 || number(at(1))) {
				if l = l[1:]; at(1).kind != ':' || !number(at(2)) {
					return false
				}
				ok = clock()
			}
		case signed(at(1)) && !unit(at(2).kind):
			d.times++
			d.hour, d.min, d.sec, d.ns, d.meridian = t.n, 0, 0, 0, 24
			d.zones++
			l = l[1:]
			ok = offset()
		default: // a bare number is a year, a day or a time
			l = l[1:]
			switch {
			case d.dates > 0 && d.yearDigits == 0 && d.rels == 0 && (d.times > 0 || t.digits > 2):
				d.year, d.yearDigits = t.n, t.digits
			case t.digits > 4:
				d.dates++
				d.day, d.month, d.year, d.yearDigits = t.n%100, t.n/100%100, t.n/10000, t.digits-4
			default:
				d.times++
				d.hour, d.min, d.sec, d.ns, d.meridian = t.n, 0, 0, 0, 24
				if t.digits > 2 {
					d.hour, d.min = t.n/100, t.n%100
				}
			}
		}
		if !ok {
			return false
		}
	}
	return d.times <= 1 && d.dates <= 1 && d.days <= 1 && d.zones <= 1
}

// parseDate understands what GNU's date -d and touch -d do.
func parseDate(s string, now time.Time) (time.Time, bool) {
	if len(s) > 1000 {
		return now, false
	}
	s = strings.TrimLeft(s, " \t\n\v\f\r")
	loc := now.Location()
	if r, ok := strings.CutPrefix(s, `TZ="`); ok {
		var tz strings.Builder
		i := 0
		for ; i < len(r) && r[i] != '"'; i++ {
			if r[i] == '\\' {
				if i++; i >= len(r) || r[i] != '\\' && r[i] != '"' {
					return now, false
				}
			}
			tz.WriteByte(r[i])
		}
		if i >= len(r) {
			return now, false
		}
		loc, s = zone(tz.String()), r[i+1:]
		now = now.In(loc)
	}
	l, ok := dateTokens(s, now)
	if !ok {
		return now, false
	}
	const last = 2147485547 // years, as many as fit in the C type
	if len(l) > 0 && l[0].kind == '@' {
		const most = 67767976233532799
		if len(l) != 2 || l[1].kind != '0' || l[1].n > most || l[1].n < -most {
			return now, false
		}
		return time.Unix(l[1].n, l[1].ns).In(loc), true
	}
	y, mo, day := now.Date()
	d := dateParts{year: int64(y), month: int64(mo), day: int64(day), hour: int64(now.Hour()), min: int64(now.Minute()), sec: int64(now.Second()), ns: int64(now.Nanosecond()), meridian: 24}
	if !d.parse(l) || d.year > last || d.month < 1 || d.month > 12 || d.day < 1 || d.day > 31 {
		return now, false
	}
	if d.yearDigits == 2 {
		if d.year += 1900; d.year < 1969 {
			d.year += 100
		}
	}
	if d.times == 0 && (d.rels == 0 || d.dates > 0 || d.days > 0) {
		d.hour, d.min, d.sec, d.ns = 0, 0, 0, 0
	}
	switch {
	case d.meridian == 24:
		if d.hour > 23 {
			return now, false
		}
	case d.hour < 1 || d.hour > 12:
		return now, false
	default:
		d.hour = d.hour%12 + d.meridian
	}
	if d.min > 59 || d.sec > 59 {
		return now, false
	}
	in := loc
	if d.zones > 0 {
		in = time.UTC
	}
	make := func(y, m, day int64) time.Time {
		return time.Date(int(y), time.Month(m), int(day), int(d.hour), int(d.min), int(d.sec), int(d.ns), in)
	}
	t := make(d.year, d.month, d.day)
	if int64(t.Day()) != d.day || int64(t.Hour()) != d.hour || int64(t.Minute()) != d.min { // no such day, or the clocks skipped it
		return now, false
	}
	if d.days > 0 && d.dates == 0 {
		n := d.ordinal
		if n > 0 && int64(t.Weekday()) != d.weekday {
			n--
		}
		if n > 1<<40 {
			return now, false
		}
		d.day += (d.weekday-int64(t.Weekday())+7)%7 + 7*n
	}
	if d.dy > last || d.dm > last*12 || d.dd > last*366 || d.dy < -last || d.dm < -last*12 || d.dd < -last*366 {
		return now, false
	}
	if t = make(d.year+d.dy, d.month+d.dm, d.day+d.dd); int64(t.Year()) > last || int64(t.Year()) < -last {
		return now, false
	}
	secs := t.Unix() - d.zone*60
	secs += d.dh*3600 + d.di*60 + d.ds
	if t = time.Unix(secs, int64(t.Nanosecond())+d.dns).In(loc); int64(t.Year()) > last || int64(t.Year()) < -last {
		return now, false
	}
	return t, true
}
