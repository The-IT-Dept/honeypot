package core

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(date, "date") }

// now is the time in the zone the command's TZ names; the machine itself keeps UTC.
func now(p *shell.Proc) time.Time { return p.Now().In(zone(p.Getenv("TZ"))) }

func date(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,date f:,file I? ,iso-8601? r:,reference R,rfc-email,rfc-822,rfc-2822 s:,set u,utc,uct,universal ,rfc-3339: ,resolution ,debug", 1)
	if f == nil {
		return st
	}
	from := 0
	for _, k := range []string{"d", "f", "r", "resolution"} {
		from += b2i(f.has(k))
	}
	format, given := "", 0
	for _, o := range f.seq {
		what, words := "", ""
		switch o.key {
		case "R":
			format = "%a, %d %b %Y %H:%M:%S %z"
		case "I", "iso-8601":
			format, what, words = "%Y-%m-%d", "--iso-8601", "hours minutes date seconds ns"
		case "rfc-3339":
			format, what, words = "%Y-%m-%d", "--rfc-3339", "date seconds ns"
		default:
			continue
		}
		if given++; what == "" {
			continue
		}
		v, ok := choice(p, &flags{seq: []opt{o}}, o.key, what, words)
		if !ok {
			return 1
		}
		sep := "T"
		if o.key == "rfc-3339" {
			sep = " "
		}
		switch v {
		case "hours":
			format += "T%H%:z"
		case "minutes":
			format += "T%H:%M%:z"
		case "seconds":
			format += sep + "%H:%M:%S%:z"
		case "ns":
			format += sep + "%H:%M:%S" + map[string]string{"T": ",", " ": "."}[sep] + "%N%:z"
		}
	}
	if given > 1 {
		return errf(p, "multiple output formats specified")
	}
	switch set := f.has("s"); {
	case from > 1:
		errf(p, "the options to specify dates for printing are mutually exclusive")
		return mistake(p, 1)
	case set && from > 0:
		errf(p, "the options to print and set the time may not be used together")
		return mistake(p, 1)
	}
	args := f.args
	clock, setClock := "", false
	if len(args) > 0 {
		if strings.HasPrefix(args[0], "+") {
			if given > 0 {
				return errf(p, "multiple output formats specified")
			}
			if len(args) > 1 {
				errf(p, "extra operand %s", curly(args[1]))
				return mistake(p, 1)
			}
			format, given = args[0][1:], 1
		} else if from > 0 || f.has("s") {
			lacks := args[0]
			if len(args) > 1 {
				lacks = args[1]
			}
			errf(p, "the argument %s lacks a leading '+';\nwhen using an option to specify date(s), any non-option\nargument must be a format string beginning with '+'", curly(lacks))
			return mistake(p, 1)
		} else {
			if clock, setClock = args[0], true; len(args) > 1 {
				errf(p, "extra operand %s", curly(args[1]))
				return mistake(p, 1)
			}
		}
	}
	at := now(p)
	if f.has("u") {
		at = at.UTC()
	}
	if given == 0 {
		format = "%a %b %e %H:%M:%S %Z %Y"
		for _, k := range []string{"LC_ALL", "LC_TIME", "LANG"} {
			if l := p.Getenv(k); l != "" {
				if strings.HasPrefix(l, "en_US") {
					format = "%a %b %e %I:%M:%S %p %Z %Y"
				}
				break
			}
		}
	}
	o := stdout(p)
	defer o.flush()
	show := func(t time.Time) { o.s(cfmt.Time(format, t.In(at.Location())), "\n") }
	bad := func(s string) int { return errf(p, "invalid date %s", curly(s)) }
	setting := func() {
		if p.User.UID != 0 {
			st = errf(p, "cannot set date: Operation not permitted")
		}
	}
	switch {
	case f.has("resolution"):
		if given == 0 {
			format = "%s.%N"
		}
		show(time.Unix(0, 1))
	case f.has("f"):
		name := f.get("f", "")
		r, err := open(ctx, p, name)
		if err != nil {
			return errf(p, "%s: %s", quoteName(name), errno(err))
		}
		l := newLines(ctx, r, o)
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			if t, ok := parseDate(string(b), at); ok {
				show(t)
			} else {
				st = bad(string(b))
			}
		}
	case f.has("d"):
		s := f.get("d", "")
		if f.has("debug") {
			warn(p, "date: input timezone: %s", map[bool]string{true: "TZ=\"" + p.Getenv("TZ") + "\" environment value or -u", false: "system default"}[p.Getenv("TZ") != "" || f.has("u")])
		}
		t, ok := parseDate(s, at)
		if !ok {
			return bad(s)
		}
		show(t)
	case f.has("r"):
		n := f.get("r", "")
		i, err := p.FS.Stat(loc(p, n))
		if err != nil {
			return errf(p, "%s: %s", quoteName(n), errno(err))
		}
		show(i.MTime)
	case f.has("s"):
		t, ok := parseDate(f.get("s", ""), at)
		if !ok {
			return bad(f.get("s", ""))
		}
		setting()
		show(t)
	case setClock:
		t, ok := parseClock(clock, at)
		if !ok {
			return bad(clock)
		}
		setting()
		show(t)
	default:
		show(at)
	}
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
