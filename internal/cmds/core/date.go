package core

import (
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(date, "date") }

// zones are the names people set TZ to. The real database is on the host, where an attacker's text must not go.
var zones = map[string]struct {
	name  string
	hours float64
}{"UTC": {"UTC", 0}, "GMT": {"GMT", 0}, "Etc/UTC": {"UTC", 0}, "Asia/Shanghai": {"CST", 8}, "PRC": {"CST", 8}, "Asia/Hong_Kong": {"HKT", 8},
	"Asia/Singapore": {"+08", 8}, "Asia/Tokyo": {"JST", 9}, "Asia/Seoul": {"KST", 9}, "Asia/Kolkata": {"IST", 5.5}, "Asia/Ho_Chi_Minh": {"+07", 7},
	"Asia/Jakarta": {"WIB", 7}, "Asia/Dubai": {"+04", 4}, "Asia/Tehran": {"+0330", 3.5}, "Europe/Moscow": {"MSK", 3}, "Europe/Istanbul": {"+03", 3},
	"America/Sao_Paulo": {"-03", -3}, "America/Phoenix": {"MST", -7}, "Pacific/Honolulu": {"HST", -10}, "Australia/Brisbane": {"AEST", 10}}

// now is the time in the zone the command's TZ names; the machine itself keeps UTC.
func now(p *shell.Proc) time.Time { return p.Now().In(zone(p.Getenv("TZ"))) }

func zone(tz string) *time.Location {
	tz = strings.TrimPrefix(tz, ":")
	if z, ok := zones[tz]; ok {
		return time.FixedZone(z.name, int(z.hours*3600))
	}
	// POSIX: a name, then hours west of Greenwich. CST-8 is eight hours ahead.
	name := strings.TrimRight(tz, "0123456789:+-")
	if name == "" || name == tz || len(name) > 8 || strings.Contains(name, "/") {
		return time.UTC
	}
	n, err := strconv.Atoi(strings.TrimPrefix(tz[len(name):], "+"))
	if err != nil || n < -14 || n > 14 {
		return time.UTC
	}
	return time.FixedZone(name, -n*3600)
}

func date(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,date f:,file I?,iso-8601? r:,reference R,rfc-email,rfc-2822 s:,set u,utc,universal ,rfc-3339: ,debug", 1)
	if f == nil {
		return st
	}
	at := now(p)
	if f.has("u") {
		at = at.UTC()
	}
	bad := func(s string) int { return errf(p, "invalid date %s", curly(s)) }
	if s := f.get("d", ""); f.has("d") {
		t, ok := parseDate(s, at)
		if !ok {
			return bad(s)
		}
		at = t.In(at.Location())
	}
	if s := f.get("s", ""); s != "" {
		t, ok := parseDate(s, at)
		if !ok {
			return bad(s)
		}
		at = t.In(at.Location())
		if p.User.UID != 0 {
			errf(p, "cannot set date: Operation not permitted")
			st = 1
		}
	}
	if n := f.get("r", ""); n != "" {
		i, err := p.FS.Stat(p.Path(n))
		if err != nil {
			return errf(p, "%s: %s", n, errno(err))
		}
		at = i.MTime.In(at.Location())
	}
	format := "%a %b %e %H:%M:%S %Z %Y"
	for _, k := range []string{"LC_ALL", "LC_TIME", "LANG"} {
		if l := p.Getenv(k); l != "" {
			if strings.HasPrefix(l, "en_US") {
				format = "%a %b %e %I:%M:%S %p %Z %Y"
			}
			break
		}
	}
	switch f.last("R", "I", "rfc-3339") {
	case "R":
		format = "%a, %d %b %Y %H:%M:%S %z"
	case "I":
		switch v := f.get("I", ""); v {
		case "", "date":
			format = "%Y-%m-%d"
		case "hours":
			format = "%Y-%m-%dT%H%:z"
		case "minutes":
			format = "%Y-%m-%dT%H:%M%:z"
		case "seconds":
			format = "%Y-%m-%dT%H:%M:%S%:z"
		case "ns":
			format = "%Y-%m-%dT%H:%M:%S,%N%:z"
		default:
			return errf(p, "invalid argument %s for %s", curly(v), curly("--iso-8601"))
		}
	case "rfc-3339":
		switch v := f.get("rfc-3339", ""); v {
		case "date":
			format = "%Y-%m-%d"
		case "seconds":
			format = "%Y-%m-%d %H:%M:%S%:z"
		case "ns":
			format = "%Y-%m-%d %H:%M:%S.%N%:z"
		default:
			return errf(p, "invalid argument %s for %s", curly(v), curly("--rfc-3339"))
		}
	}
	for _, a := range f.args {
		if strings.HasPrefix(a, "+") {
			format = a[1:]
			continue
		}
		t, ok := parseClock(a, at)
		if !ok {
			return bad(a)
		}
		if at = t; p.User.UID != 0 {
			errf(p, "cannot set date: Operation not permitted")
			st = 1
		}
	}
	_, _ = io.WriteString(p.Stdout, cfmt.Time(format, at)+"\n")
	return st
}

// parseClock reads date's MMDDhhmm[[CC]YY][.ss].
func parseClock(s string, now time.Time) (time.Time, bool) {
	d, sec, _ := strings.Cut(s, ".")
	if len(d) == 10 || len(d) == 12 {
		d = d[8:] + d[:8]
	}
	if sec != "" {
		d += "." + sec
	}
	return parseStamp(d, now)
}

// parseStamp reads touch's [[CC]YY]MMDDhhmm[.ss].
func parseStamp(s string, now time.Time) (time.Time, bool) {
	d, sec, dot := strings.Cut(s, ".")
	layout := map[int]string{8: "01021504", 10: "0601021504", 12: "200601021504"}[len(d)]
	if layout == "" {
		return now, false
	}
	if len(d) == 8 {
		layout, d = "2006"+layout, strconv.Itoa(now.Year())+d
	}
	if dot {
		layout, d = layout+".05", d+"."+sec
	}
	t, err := time.ParseInLocation(layout, d, now.Location())
	return t, err == nil
}

var months = []string{"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"}
var weekdays = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

// index3 finds a name by its first three letters or more.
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

// parseDate understands the forms people give date -d and touch -d: 2026-12-24 03:04, @0, yesterday, "2 days ago",
// "next month", "Jan 2 2026", and those together.
func parseDate(s string, now time.Time) (time.Time, bool) {
	if len(s) > 200 {
		return now, false
	}
	loc := now.Location()
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "@") {
		v, err := strconv.ParseFloat(s[1:], 64)
		if err != nil || v > 1e11 || v < -1e11 {
			return now, false
		}
		return time.Unix(int64(v), 0).In(loc), true
	}
	for _, l := range []string{time.RFC3339, "2006-01-02t15:04:05.999999999z07:00", "2006-01-02 15:04:05.999999999 -0700", "2006-01-02 15:04:05 -0700"} {
		if t, err := time.Parse(l, strings.ToUpper(s)); err == nil {
			return t, true
		}
	}
	y, mo, d := now.Date()
	h, mi, sec, ns := now.Hour(), now.Minute(), now.Second(), now.Nanosecond()
	dated, timed := false, false
	var dy, dm, dd int
	var dt time.Duration
	words := strings.Fields(strings.ReplaceAll(s, ",", " "))
	if s == "" {
		return time.Date(y, mo, d, 0, 0, 0, 0, loc), true
	}
	if len(words) > 0 && len(words[0]) > 11 && words[0][10] == 't' && words[0][4] == '-' { // 2026-12-24t03:04
		words = append([]string{words[0][:10], words[0][11:]}, words[1:]...)
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if t, err := time.Parse("2006-01-02", w); err == nil {
			y, mo, d = t.Date()
			dated = true
			continue
		}
		if t, err := time.Parse("20060102", w); err == nil && len(w) == 8 {
			y, mo, d = t.Date()
			dated = true
			continue
		}
		if t, err := time.Parse("1/2/2006", w); err == nil {
			y, mo, d = t.Date()
			dated = true
			continue
		}
		clock := false
		for _, l := range []string{"15:04:05.999999999", "15:04", "3:04pm", "3pm", "3:04:05pm"} {
			if t, err := time.Parse(l, w); err == nil {
				h, mi, sec, ns = t.Hour(), t.Minute(), t.Second(), t.Nanosecond()
				clock, timed = true, true
				break
			}
		}
		if clock {
			if i+1 < len(words) && (words[i+1] == "am" || words[i+1] == "pm") {
				h = h%12 + map[string]int{"am": 0, "pm": 12}[words[i+1]]
				i++
			}
			continue
		}
		switch w {
		case "now", "today":
			continue
		case "yesterday":
			dd--
			continue
		case "tomorrow":
			dd++
			continue
		case "midnight":
			h, mi, sec, ns, timed = 0, 0, 0, 0, true
			continue
		case "noon":
			h, mi, sec, ns, timed = 12, 0, 0, 0, true
			continue
		case "utc", "gmt", "z", "utc+0", "+0000":
			loc = time.UTC
			continue
		case "ago":
			dy, dm, dd, dt = -dy, -dm, -dd, -dt
			continue
		}
		if m := index3(months, w); m >= 0 {
			mo, dated = time.Month(m+1), true
			if i+1 < len(words) {
				if n, err := strconv.Atoi(words[i+1]); err == nil && n >= 1 && n <= 31 {
					d = n
					i++
				}
			}
			if i+1 < len(words) && len(words[i+1]) == 4 {
				if n, err := strconv.Atoi(words[i+1]); err == nil {
					y = n
					i++
				}
			}
			continue
		}
		n, unit := 1, w
		if w == "next" || w == "last" || w == "this" {
			n = map[string]int{"next": 1, "last": -1, "this": 0}[w]
			if i++; i >= len(words) {
				return now, false
			}
			unit = words[i]
		} else {
			k := len(w) - len(strings.TrimLeft(w, "+-0123456789"))
			if k > 0 {
				v, err := strconv.Atoi(w[:k])
				if err != nil || v > 1_000_000_000 || v < -1_000_000_000 {
					return now, false
				}
				n = v
				if unit = w[k:]; unit == "" {
					if i++; i >= len(words) {
						return now, false
					}
					unit = words[i]
				}
			}
			if m := index3(months, unit); m >= 0 && n >= 1 && n <= 31 { // 24 Dec 2026
				d, mo, dated = n, time.Month(m+1), true
				if i+1 < len(words) && len(words[i+1]) == 4 {
					if v, err := strconv.Atoi(words[i+1]); err == nil {
						y = v
						i++
					}
				}
				continue
			}
		}
		if day := index3(weekdays, unit); day >= 0 {
			ahead := (day - int(now.Weekday()) + 7) % 7
			if n == 1 && w == "next" && ahead == 0 {
				ahead = 7
			}
			if n < 0 {
				ahead -= 7
			}
			dd += ahead
			dated = true
			continue
		}
		n = max(-100_000_000, min(n, 100_000_000))
		switch strings.TrimSuffix(unit, "s") {
		case "year":
			dy += n
		case "month":
			dm += n
		case "fortnight":
			dd += 14 * n
		case "week":
			dd += 7 * n
		case "day":
			dd += n
		case "hour":
			dt += time.Duration(n) * time.Hour
		case "min", "minute":
			dt += time.Duration(n) * time.Minute
		case "sec", "second":
			dt += time.Duration(n) * time.Second
		default:
			return now, false
		}
	}
	if dated && !timed {
		h, mi, sec, ns = 0, 0, 0, 0
	}
	if dy > 100_000 || dy < -100_000 || dm > 1_000_000 || dm < -1_000_000 {
		return now, false
	}
	return time.Date(y+dy, mo+time.Month(dm), d+dd, h, mi, sec, ns, loc).Add(dt), true
}
