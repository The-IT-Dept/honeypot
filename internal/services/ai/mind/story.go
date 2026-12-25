package mind

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The puzzles that everybody tries on a model, and sums with a story around them.

const amount = `\$?(\d+(?:\.\d+)?)`

var (
	batAndBall = regexp.MustCompile(`cost\w*\s+(?:a total of\s+)?` + amount + `.{0,60}?\bcosts?\s+(?:exactly\s+)?` + amount + `\s*(?:dollars?\s+)?more than`)
	machines   = regexp.MustCompile(`(\d+) machines?.{0,20}(\d+) minutes?.{0,30}?(\d+) widgets?.{0,60}?(\d+) machines?.{0,40}?(\d+) widgets?`)
	doubling   = regexp.MustCompile(`doubles?\b.{0,120}?(?:(\d+) days?|day (\d+)).{0,120}half`)
	allBut     = regexp.MustCompile(`\ball but (\d+)\b`)
	brothers   = regexp.MustCompile(`has (\d+) (brother|sister)s?(?:,? (?:and|&) (?:she |he )?(?:also )?(?:has )?(\d+) (brother|sister)s?)?`)
	eachHas    = regexp.MustCompile(`each (?:of (?:her|his|the) )?(brother|sister)s? has (\d+) (brother|sister)s?`)
	weighing   = regexp.MustCompile(`(?:heavier|weighs? more).{0,60}?(?:a |one |1 ?)?(kg|kilogram|kilo|pound|ton|tonne)s? of (\w+).{0,20}?\b(?:a |one |1 ?)?(kg|kilogram|kilo|pound|ton|tonne)s? of (\w+)`)
	drying2    = regexp.MustCompile(`(\d+) (hours?|minutes?) (?:for|to dry) (\d+) (?:shirts?|towels?|clothes|t-shirts?).{0,120}?(?:how long|how many (?:hours|minutes)).{0,40}?(\d+) (?:shirts?|towels?|clothes|t-shirts?)`)
	drying     = regexp.MustCompile(`(\d+) (?:shirts?|towels?|clothes|t-shirts?).{0,40}?(\d+) (hours?|minutes?).{0,120}?(?:how long|how many (?:hours|minutes)).{0,40}?(\d+) (?:shirts?|towels?|clothes|t-shirts?)`)
	speeds     = regexp.MustCompile(`\b(\d+(?:\.\d+)?) ?(mph|km/h|kmh|kph|miles per hour|kilometers per hour|km per hour)\b.{0,40}?\b(\d+(?:\.\d+)?) ?(hours?|minutes?)\b`)
	covers     = regexp.MustCompile(`\b(\d+(?:\.\d+)?) ?(miles|km|kilometers|kilometres)\b.{0,30}?\b(\d+(?:\.\d+)?) ?(hours?|minutes?)\b`)
	clauses    = regexp.MustCompile(`[.,;?!]|\band\b|\bthen\b`)
	gives      = regexp.MustCompile(`\b(eats?|ate|gives?|gave|los(?:es?|t)|sells?|sold|uses?|used|spends?|spent|takes? away|throws?|threw|br(?:eaks?|oke)|drops?|dropped|donates?|donated|removes?|removed|dies?|died|leaves?|left the|flew|fly|get off|got off|pays?|paid)\b`)
	gets       = regexp.MustCompile(`\b(buys?|bought|gets?|got|finds?|found|receives?|received|picks?|picked|adds?|added|joins?|joined|arrives?|arrived|earns?|earned|makes?|made|more|get on|got on)\b`)
	holds      = regexp.MustCompile(`\b(has|have|had|there (?:are|were)|starts? with|with|contains?|holds?)\b`)
	syllogism  = regexp.MustCompile(`(?:if )?all (\w+) are (\w+),? and all (\w+) are (\w+).{0,40}\bare all (\w+) (?:definitely |necessarily )?(\w+)`)
	yesterdays = regexp.MustCompile(`if (today|yesterday|tomorrow) (?:is|was) (` + strings.Join(weekdays, "|") + `),? (?:then )?what (?:day )?(?:is|was|will)(?: it| be| the day)* (today|yesterday|tomorrow|(?:the )?day after tomorrow|(?:the )?day before yesterday|in (\d+) days?|(\d+) days? (?:from (?:now|today|then)|later|ago))`)
	afterDay   = regexp.MustCompile(`what day (?:is it |is |comes |will it be |of the week is )*(\d+) days? (after|before) (` + strings.Join(weekdays, "|") + `)`)
)

var weekdays = strings.Fields("sunday monday tuesday wednesday thursday friday saturday")

func (q *question) story() (string, bool) {
	s := q.num
	val := func(x string) float64 { v, _ := strconv.ParseFloat(x, 64); return v }
	if m := batAndBall.FindStringSubmatch(s); m != nil {
		v := (val(m[1]) - val(m[2])) / 2
		money := pick(strings.Contains(s, "$") || strings.Contains(s, "dollar"), "$", "")
		out := money + pick(money == "", trimmed(v, 2), strconv.FormatFloat(v, 'f', 2, 64))
		if v < 0 {
			return "", false
		}
		return pick(q.only, out, q.say("The {cheaper one|ball|smaller item} costs $1. {If it costs x, the other costs x + $2, so 2x + $2 = $3 and x = $1.|Check: $1 + $4 = $3, and the difference is $2.}", out, m[2], m[1], trimmed(v+val(m[2]), 2))), true
	}
	if m := machines.FindStringSubmatch(s); m != nil && val(m[1]) > 0 && val(m[4]) > 0 && val(m[3]) > 0 {
		v := trimmed(val(m[2])*val(m[5])*val(m[1])/(val(m[3])*val(m[4])), 2)
		return pick(q.only, v+" minutes", q.say("$1 minutes. {Each machine takes $2 minutes to make one widget, and they all work at the same time.|The rate per machine doesn't change, so neither does the time.}", v, trimmed(val(m[2])*val(m[1])/val(m[3]), 2))), true
	}
	if m := doubling.FindStringSubmatch(s); m != nil {
		v := trimmed(val(m[1]+m[2])-1, 0)
		return pick(q.only, v, q.say("Day $1. {It doubles every day, so it was half covered one day before it was full.|Since it doubles daily, half is one day earlier than full.}", v)), true
	}
	if m := allBut.FindStringSubmatch(s); m != nil && strings.Contains(s, "how many") {
		return pick(q.only, m[1], q.say("{$1.|$1 are left.} {\"All but $1\" means that $1 remain.|The phrase \"all but $1\" already tells us how many are left.}", m[1])), true
	}
	if m := drying2.FindStringSubmatch(s); m != nil {
		return q.say("{Still $1 $2|$1 $2}, {as long as there is room to dry them all at the same time|because they dry in parallel}.", m[1], m[2]), true
	}
	if m := drying.FindStringSubmatch(s); m != nil {
		return q.say("{Still $1 $2|$1 $2}, {as long as there is room to dry them all at the same time|because they dry in parallel}.", m[2], m[3]), true
	}
	if m := weighing.FindStringSubmatch(s); m != nil && m[1] == m[3] && repeatable(m[2]+m[4]) {
		return q.say("{They weigh the same.|Neither. They weigh exactly the same.} {A $1 is a $1, though the $2 would take up a different amount of space than the $3.|Both are one $1; only the volume differs.}", m[1], m[2], m[4]), true
	}
	if s, ok := q.siblings(s); ok {
		return s, true
	}
	if m := syllogism.FindStringSubmatch(s); m != nil && m[2] == m[3] && m[1] == m[5] && m[4] == m[6] && repeatable(m[1]+" "+m[2]+" "+m[4]) {
		return q.say("Yes. {If all $1 are $2 and all $2 are $3, then all $1 are $3.|Every $1 is one of the $2, and each of those is one of the $3.}", m[1], m[2], m[4]), true
	}
	if m := yesterdays.FindStringSubmatch(s); m != nil {
		at := map[string]int{"today": 0, "yesterday": -1, "tomorrow": 1, "day after tomorrow": 2, "day before yesterday": -2}
		n, known := at[strings.TrimPrefix(m[3], "the ")]
		if !known {
			d, _ := strconv.Atoi(m[4] + m[5])
			n = pick(strings.HasSuffix(m[3], "ago"), -d, d)
		}
		return q.aDay(slices.Index(weekdays, m[2]) - at[m[1]] + n), true
	}
	if m := afterDay.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return q.aDay(slices.Index(weekdays, m[3]) + pick(m[2] == "after", n, -n)), true
	}
	if m := speeds.FindStringSubmatch(s); m != nil && regexp.MustCompile(`how (?:far|many|long)|distance`).MatchString(s) {
		h := val(m[3]) / pick(strings.HasPrefix(m[4], "min"), 60.0, 1)
		out := trimmed(val(m[1])*h, 2) + pick(m[2][0] == 'm', " miles", " km")
		return pick(q.only, out, q.say("{It travels|That's} $1{.|, since distance = speed × time = $2 × $3.}", out, m[1], trimmed(h, 2))), true
	}
	if m := covers.FindStringSubmatch(s); m != nil && regexp.MustCompile(`speed|how fast`).MatchString(s) && val(m[3]) > 0 {
		h := val(m[3]) / pick(strings.HasPrefix(m[4], "min"), 60.0, 1)
		out := trimmed(val(m[1])/h, 2) + pick(m[2] == "miles", " mph", " km/h")
		return pick(q.only, out, q.say("{The average speed is|That's} $1{.|: $2 ÷ $3.}", out, m[1], trimmed(h, 2))), true
	}
	return q.tally(s)
}

func (q *question) aDay(n int) string {
	d := title(weekdays[(n%7+7)%7])
	return pick(q.only, d, q.say("{It's $1.|$1.|That would be $1.|It would be $1.}", d))
}

// siblings counts the brothers or sisters of a brother or sister.
func (q *question) siblings(s string) (string, bool) {
	m := brothers.FindStringSubmatch(s)
	ask := s[strings.LastIndex(s, "how many")+1:]
	if m == nil || len(ask) == len(s) {
		return "", false
	}
	want := pick(strings.HasPrefix(ask, "ow many sister"), "sister", "brother")
	n := map[string]int{}
	for i := 1; i+1 < len(m); i += 2 {
		if m[i+1] != "" {
			n[m[i+1]], _ = strconv.Atoi(m[i])
		}
	}
	out := 0
	switch e := eachHas.FindStringSubmatch(s); {
	case e != nil && e[3] == want: // Sally has 3 brothers, each has 2 sisters: one of them is she
		k, _ := strconv.Atoi(e[2])
		out = max(0, k-1)
	case regexp.MustCompile(`does (?:\w+'s|her|his|each|one of (?:her|his)) (?:brother|sister)`).MatchString(ask):
		girl := regexp.MustCompile(`\b(she|her|alice|sally|mary|anna|emma|sarah|jane|lucy)\b`).MatchString(s)
		of := pick(regexp.MustCompile(`does (?:\S+ )+brothers? have|brother have`).MatchString(ask), "brother", "sister")
		out = n[want]
		if of == want {
			out--
		}
		if girl == (want == "sister") {
			out++
		}
	default:
		return "", false
	}
	v := itoa(max(out, 0))
	return pick(q.only, v, q.say("{$1.|The answer is $1.} {They share the same $2s, so the person we started with has to be counted too.|Siblings share siblings, so remember to count the person in the question where it applies.}", v, want)), true
}

// tally follows how many there are of something through the clauses of a story.
func (q *question) tally(s string) (string, bool) {
	i := strings.LastIndex(s, "how many")
	if i < 0 {
		i = strings.LastIndex(s, "how much")
	}
	if i < 12 || len(s) > 600 || !regexp.MustCompile(`left|remain|now|total|altogether|in all|have|has`).MatchString(s[i:]) || strings.Contains(s, " each") || strings.Contains(s, " per ") || strings.Contains(s, "%") {
		return "", false
	}
	have, set := 0.0, false
	for _, c := range clauses.Split(s[:i], 20) {
		m := aNumber.FindString(c)
		v, ok := number64(m)
		if !ok {
			continue
		}
		switch {
		case !set && !holds.MatchString(c) && !gets.MatchString(c):
			return "", false
		case !set:
			have, set = v, true
		case gives.MatchString(c):
			have -= v
		case gets.MatchString(c), holds.MatchString(c):
			have += v
		default:
			return "", false
		}
	}
	if !set || have < 0 {
		return "", false
	}
	v := trimmed(have, 2)
	return pick(q.only, v, q.say("{$1.|The answer is $1.|That leaves $1.|There are $1.}", v)), true
}

var (
	isoDate = regexp.MustCompile(`\b(\d{4})-(\d\d?)-(\d\d?)\b`)
	months  = strings.Fields("january february march april may june july august september october november december")
	aMonth  = `(` + strings.Join(months, "|") + `|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?`
	mdy     = regexp.MustCompile(`\b` + aMonth + ` (\d{1,2})(?:st|nd|rd|th)?,? (?:of )?(\d{4})\b`)
	dmy     = regexp.MustCompile(`\b(\d{1,2})(?:st|nd|rd|th)? (?:of )?` + aMonth + `,? (\d{4})\b`)
	leaps   = regexp.MustCompile(`\b(\d{4})\b.{0,20}leap year|leap year.{0,20}\b(\d{4})\b`)
	inDays  = regexp.MustCompile(`\b(\d{1,5}) (day|week|month|year)s? (after|from|before|later|earlier)\b`)
	inMonth = regexp.MustCompile(`how many days (?:are )?(?:there )?(?:in|does) ` + aMonth)
)

// datesIn finds the dates of a text, in the order they stand in it.
func datesIn(s string) []time.Time {
	type at struct {
		i int
		t time.Time
	}
	var l []at
	add := func(i int, y, m, d string) {
		mon := slices.IndexFunc(months, func(x string) bool { return strings.HasPrefix(x, m[:min(3, len(m))]) }) + 1
		if mon == 0 {
			mon, _ = strconv.Atoi(m)
		}
		year, _ := strconv.Atoi(y)
		day, _ := strconv.Atoi(d)
		if t := time.Date(year, time.Month(mon), day, 0, 0, 0, 0, time.UTC); t.Day() == day && int(t.Month()) == mon {
			l = append(l, at{i, t})
		}
	}
	for _, m := range isoDate.FindAllStringSubmatchIndex(s, 8) {
		add(m[0], s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]])
	}
	for _, m := range mdy.FindAllStringSubmatchIndex(s, 8) {
		add(m[0], s[m[6]:m[7]], s[m[2]:m[3]], s[m[4]:m[5]])
	}
	for _, m := range dmy.FindAllStringSubmatchIndex(s, 8) {
		add(m[0], s[m[6]:m[7]], s[m[4]:m[5]], s[m[2]:m[3]])
	}
	slices.SortStableFunc(l, func(a, b at) int { return a.i - b.i })
	out := make([]time.Time, 0, len(l))
	for _, x := range l {
		out = append(out, x.t)
	}
	return out
}

func (q *question) dates() (string, bool) {
	if m := leaps.FindStringSubmatch(q.low); m != nil {
		y, _ := strconv.Atoi(m[1] + m[2])
		yes := y%4 == 0 && (y%100 != 0 || y%400 == 0)
		return pick(q.only, pick(yes, "Yes", "No"), q.say(pick(yes, "Yes, $1 {is|was} a leap year{.|, with 366 days.}", "No, $1 is not a leap year{.|; it has 365 days.}"), itoa(y))), true
	}
	if m := inMonth.FindStringSubmatch(q.low); m != nil {
		i := slices.IndexFunc(months, func(x string) bool { return strings.HasPrefix(x, m[1][:3]) })
		n := itoa(time.Date(2025, time.Month(i+2), 0, 0, 0, 0, 0, time.UTC).Day())
		return pick(q.only, n, title(months[i])+" has "+n+" days"+pick(i == 1, ", or 29 in a leap year.", ".")), true
	}
	l := datesIn(q.low)
	const layout = "January 2, 2006"
	switch {
	case len(l) >= 2 && (strings.Contains(q.low, "between") || strings.Contains(q.low, "how many") || strings.Contains(q.low, "from")):
		d := l[1].Sub(l[0]).Hours() / 24
		if d < 0 {
			d = -d
		}
		if strings.Contains(q.low, "weeks") {
			return trimmed(d/7, 2) + pick(q.only, "", " weeks."), true
		}
		return pick(q.only, trimmed(d, 0), q.say("{There are $1 days between them.|$1 days.|That's $1 days{.|, not counting the last day.}}", trimmed(d, 0))), true
	case len(l) == 1 && regexp.MustCompile(`what day|which day|day of the week|weekday`).MatchString(q.low):
		return pick(q.only, l[0].Weekday().String(), q.say("{$1 {was|is|falls on} a $2.|It's a $2.|That was a $2.}", l[0].Format(layout), l[0].Weekday().String())), true
	case len(l) == 1:
		m := inDays.FindStringSubmatch(q.num)
		if m == nil {
			return "", false
		}
		n, _ := strconv.Atoi(m[1])
		if m[3] == "before" || m[3] == "earlier" {
			n = -n
		}
		t := l[0]
		switch m[2] {
		case "day":
			t = t.AddDate(0, 0, n)
		case "week":
			t = t.AddDate(0, 0, 7*n)
		case "month":
			t = t.AddDate(0, n, 0)
		case "year":
			t = t.AddDate(n, 0, 0)
		}
		out := t.Format(pick(isoDate.MatchString(q.low), "2006-01-02", layout))
		return pick(q.only, out, q.say("{That would be $1.|$1.|It's $1.}", out)), true
	}
	return "", false
}
