package mind

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Values for a JSON schema. The same filler makes the arguments of tools and the answers of structured output: it takes
// what it can from the question, and then holds everything to the limits that the schema sets.

const (
	maxDeep   = 12
	maxValues = 500 // in one answer
	maxItems  = 24  // in one array
)

type filler struct {
	q     *question
	text  string // where the values come from
	low   string
	root  any // the schema that references are looked up in
	left  int
	nums  []float64 // the numbers of the text that no property has had
	said  []string  // the same for what is in quotes
	start int
	made  int // how many values of an array came before this one
}

func (q *question) filler(text string, root any) *filler {
	f := &filler{q: q, text: text, low: strings.ToLower(text), root: root, left: maxValues}
	l := aNumber.FindAllString(head(text, 4000), 60)
	if len(l) == 0 {
		l = aNumber.FindAllString(figures(f.low), 60)
	}
	for _, s := range l {
		if v, ok := number64(s); ok {
			f.nums = append(f.nums, v)
		}
	}
	for _, re := range []*regexp.Regexp{inQuotes, inTicks} {
		for _, m := range re.FindAllStringSubmatch(head(text, 8000), 20) {
			f.said = append(f.said, m[1])
		}
	}
	return f
}

// shapedText is an answer that fits the schema of the question.
func (q *question) shapedText() string {
	f := q.filler(q.last, q.Schema)
	v, _ := f.value(q.Schema, "", 0)
	return written.JSON(v)
}

// written is how a model writes JSON on one line.
var written = web.Format{Comma: ", ", Colon: ": "}

// follow goes where a reference points, as long as that is in the same document.
func (f *filler) follow(s any) any {
	for range 8 {
		ref, ok := strings.CutPrefix(web.Str(s, "$ref"), "#/")
		if !ok {
			break
		}
		keys := strings.Split(ref, "/")
		if len(keys) > 16 {
			return nil
		}
		s = web.At(f.root, keys...)
	}
	return s
}

// props are the properties of an object schema in the order in which they were written, if that is known.
func props(s any) (keys []string, of map[string]any) {
	of = map[string]any{}
	switch p := web.At(s, "properties").(type) {
	case web.O:
		for i := 0; i+1 < len(p); i += 2 {
			if k, ok := p[i].(string); ok && of[k] == nil {
				keys = append(keys, k)
				of[k] = p[i+1]
			}
		}
	case map[string]any:
		for k, v := range p {
			keys = append(keys, k)
			of[k] = v
		}
		slices.Sort(keys)
		req := web.Strs(s, "required")
		at := func(k string) int { return (slices.Index(req, k) + len(req) + 1) % (len(req) + 1) }
		slices.SortStableFunc(keys, func(a, b string) int { return at(a) - at(b) })
	}
	return keys, of
}

// limit is one of the numbers of a schema.
func limit(s any, key string) (float64, bool) {
	switch t := web.At(s, key).(type) {
	case float64:
		return t, true
	case json.Number:
		v, err := t.Float64()
		return v, err == nil
	}
	return 0, false
}

func has(s any, key string) bool { return web.At(s, key) != nil }

// kindOfValue is the type that a schema wants.
func kindOfValue(s any) string {
	if t := web.Str(s, "type"); t != "" {
		return t
	}
	for _, t := range web.Strs(s, "type") {
		if t != "null" {
			return t
		}
	}
	switch {
	case has(s, "properties"):
		return "object"
	case has(s, "items"):
		return "array"
	case has(s, "minimum"), has(s, "maximum"):
		return "number"
	}
	return ""
}

// value makes what fits s. found says that it is from the text and not made up.
func (f *filler) value(s any, key string, deep int) (v any, found bool) {
	s = f.follow(s)
	if f.left--; f.left < 0 || deep > maxDeep {
		return bottom(kindOfValue(s)), false
	}
	if c := web.At(s, "const"); c != nil {
		if !f.q.afford(c) {
			return bottom(kindOfValue(s)), false
		}
		return c, true
	}
	if l := web.List(s, "enum"); len(l) > 0 {
		return f.option(l, key)
	}
	for _, k := range []string{"anyOf", "oneOf"} {
		if l := web.List(s, k); len(l) > 0 {
			nullable := false
			var best any
			for _, x := range l[:min(len(l), 32)] {
				if web.Str(f.follow(x), "type") == "null" {
					nullable = true
				} else if best == nil {
					best = x
				}
			}
			v, found := f.value(best, key, deep+1)
			if nullable && !found && deep > 0 {
				return nil, false
			}
			return v, found
		}
	}
	if l := web.List(s, "allOf"); len(l) > 0 {
		out, any := web.O{}, false
		for _, x := range l[:min(len(l), 16)] {
			v, ok := f.value(x, key, deep+1)
			o, isObject := v.(web.O)
			if !isObject {
				return v, ok
			}
			for i := 0; i+1 < len(o); i += 2 {
				out = out.Set(o[i].(string), o[i+1]) //nolint:forcetypeassert // made below
			}
			any = any || ok
		}
		return out, any
	}
	switch kindOfValue(s) {
	case "object":
		return f.object(s, deep)
	case "array":
		return f.array(s, key, deep)
	case "integer":
		n, ok := f.number(s, key, true)
		return within(s, n, true), ok
	case "number":
		n, ok := f.number(s, key, false)
		return within(s, n, false), ok
	case "boolean":
		return f.yes(key)
	case "null":
		return nil, false
	case "string":
		t, ok := f.string(s, key)
		return f.fitted(s, t), ok
	}
	if numeric.MatchString(strings.ToLower(key)) {
		n, ok := f.number(s, key, wholes.MatchString(strings.ToLower(key)))
		return within(s, n, n == math.Trunc(n)), ok
	}
	t, ok := f.string(s, key)
	return t, ok
}

// maxCopied is how much of the schema's own text an answer may hold, or look at to choose from: more than a model writes
// before it is cut off. A few hundred references to one long constant would make gigabytes of it.
const maxCopied = 256 << 10

// afford takes the size of v, which stands in the question, from what the answer may copy.
func (q *question) afford(v any) bool {
	q.copied += extent(v, maxCopied-q.copied)
	return q.copied <= maxCopied
}

// extent is about how long v is when it is written, or anything above most if it is longer.
func extent(v any, most int) (n int) {
	switch t := v.(type) {
	case string:
		return 2 + len(t)
	case json.Number:
		return len(t)
	case web.O:
		for i := 0; i < len(t) && n <= most; i++ {
			n += 2 + extent(t[i], most-n)
		}
		return 2 + n
	case web.A:
		for i := 0; i < len(t) && n <= most; i++ {
			n += 2 + extent(t[i], most-n)
		}
		return 2 + n
	}
	return 8
}

func bottom(kind string) any {
	switch kind {
	case "object":
		return web.O{}
	case "array":
		return web.A{}
	case "integer", "number":
		return 0
	case "boolean":
		return false
	case "null":
		return nil
	}
	return ""
}

func (f *filler) object(s any, deep int) (any, bool) {
	keys, of := props(s)
	out, any := web.O{}, false
	for _, k := range keys[:min(len(keys), 60)] {
		if len(k) > 100 {
			continue
		}
		v, ok := f.value(of[k], k, deep+1)
		out = append(out, k, v)
		any = any || ok
	}
	for _, k := range web.Strs(s, "required") { // some leave out the schema of a property
		if _, ok := of[k]; !ok && len(k) <= 100 && len(out) < 120 {
			v, ok := f.string(nil, k)
			out = append(out, k, v)
			any = any || ok
		}
	}
	if len(keys) == 0 {
		if x, ok := web.At(s, "additionalProperties").(bool); !has(s, "additionalProperties") || ok && x {
			for _, m := range pairIn.FindAllStringSubmatch(f.text, 8) {
				if clean(m[1]) && clean(m[2]) {
					out = append(out, m[1], strings.TrimSpace(m[2]))
				}
			}
		} else if !ok {
			v, _ := f.value(web.At(s, "additionalProperties"), "value", deep+1)
			out = append(out, pick(clean(f.q.gist()), strings.ReplaceAll(f.q.gist(), " ", "_"), "value"), v)
		}
	}
	return out, any
}

var pairIn = regexp.MustCompile(`\b([A-Za-z_]\w{0,30})\s*[:=]\s*([^\s,;:=]{1,60})`)

// option takes from an enum what the text names, or means.
func (f *filler) option(l []any, key string) (any, bool) {
	l = l[:min(len(l), 200)]
	for i, x := range l { // those that there is no room for are not to be looked at either
		if !f.q.afford(x) {
			if l = l[:i]; i == 0 {
				return "", false
			}
			break
		}
	}
	var names []string
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			s = web.Compact.JSON(x)
		}
		names = append(names, s)
	}
	for i, s := range names {
		if low := strings.ToLower(s); hasWords(f.low, low) || len(low) > 3 && hasWords(f.low, strings.ReplaceAll(low, "_", " ")) {
			return l[i], true
		}
	}
	for i, s := range names {
		switch low := strings.ToLower(s); {
		case regexp.MustCompile(`^(?:c|celsius|metric|si)$`).MatchString(low) && regexp.MustCompile(`celsius|°c|metric`).MatchString(f.low),
			regexp.MustCompile(`^(?:f|fahrenheit|imperial|us)$`).MatchString(low) && regexp.MustCompile(`fahrenheit|°f|imperial`).MatchString(f.low):
			return l[i], true
		}
	}
	best := f.q.best(names, f.text)
	i := slices.Index(names, best)
	return l[i], mood(f.text) != 0 || strings.Contains(key, "sentiment")
}

func (f *filler) array(s any, key string, deep int) (any, bool) {
	least, most := web.Int(s, 0, 0, 1000, "minItems"), web.Int(s, maxItems, 0, 1<<30, "maxItems")
	items := f.follow(web.At(s, "items"))
	if t := web.List(s, "prefixItems"); len(t) > 0 {
		out := web.A{}
		for _, x := range t[:min(len(t), maxItems)] {
			v, _ := f.value(x, key, deep+1)
			out = append(out, v)
		}
		return out, false
	}
	most = min(most, maxItems)
	least = min(least, most)
	one := strings.TrimSuffix(key, "s")
	out, found := web.A{}, false
	add := func(v any) {
		if len(out) < most && (!web.Bool(s, "uniqueItems") && kindOfValue(items) == "object" || !slices.ContainsFunc(out, func(x any) bool { return written.JSON(x) == written.JSON(v) })) {
			out = append(out, v)
		}
	}
	switch kind := kindOfValue(items); {
	case len(web.List(items, "enum")) > 0:
		for _, x := range web.List(items, "enum") {
			if t, ok := x.(string); ok && hasWords(f.low, strings.ToLower(t)) {
				add(x)
				found = true
			}
		}
	case kind == "object":
		if steps := f.steps(items); steps != nil {
			return steps, true
		}
		for _, part := range f.parts() {
			g := f.q.filler(part, f.root)
			g.left = f.left / 2
			v, ok := g.value(items, one, deep+1)
			f.left -= f.left/2 - max(g.left, 0)
			add(v)
			found = found || ok
		}
	case kind == "integer" || kind == "number":
		for _, n := range f.nums {
			add(within(items, n, kind == "integer"))
		}
		found = len(f.nums) > 0
	default:
		for _, t := range f.several(key) {
			add(f.fitted(items, t))
			found = true
		}
	}
	want := max(least, pick(found, 0, min(2, most)))
	for tries := 0; len(out) < want && tries < want+12; tries++ { // and as many more as it takes
		f.made = tries + 1
		v, _ := f.value(items, one, deep+1)
		add(v)
	}
	for i := 0; len(out) < least; i++ { // whatever they are
		v := bottom(kindOfValue(items))
		switch kindOfValue(items) {
		case "string", "":
			v = f.fitted(items, one+" "+itoa(i+1))
		case "integer", "number":
			v = within(items, float64(i+1), true)
		case "object":
			v, _ = f.value(items, one, deep+1)
		}
		out = append(out, v)
	}
	f.made = 0
	return out, found
}

var called = regexp.MustCompile(`\b(?:named|called|name is|I'm|I am) ([A-Z][\p{L}'-]{1,20})\b`)

// parts cuts a text that tells of several things of a kind into one piece for each.
func (f *filler) parts() (l []string) {
	at := 0
	names := 0
	for _, s := range sentence.FindAllString(f.text, 200) {
		if called.MatchString(s) {
			if names++; names > 1 {
				l = append(l, f.text[at:strings.Index(f.text[at:], s)+at])
				at += strings.Index(f.text[at:], s)
			}
		}
	}
	if names > 1 {
		return append(l, f.text[at:])
	}
	l, at = nil, 0
	for i, s := range namesIn(f.text) { // or one after the other in a sentence
		j := strings.Index(f.text[at:], s)
		if j < 0 {
			return nil
		}
		if i > 0 {
			l = append(l, f.text[at:at+j])
		}
		at += j
	}
	return append(l, f.text[at:])
}

// steps are those of an equation being solved, for the schema that the documentation of every client shows.
func (f *filler) steps(items any) any {
	_, of := props(items)
	if of["explanation"] == nil || of["output"] == nil || len(of) != 2 {
		return nil
	}
	name, a, k, ok := linear(f.low)
	if !ok || a == 0 {
		return nil
	}
	left := pick(a == 1, "", trimmed(a, 4)) + name
	return web.A{web.O{"explanation", "Start with the equation as given.", "output", strings.TrimSpace(equationIn(f.low))},
		web.O{"explanation", "Move the constant terms to the right-hand side.", "output", left + " = " + trimmed(k, 4)},
		web.O{"explanation", "Divide both sides by " + trimmed(a, 4) + ".", "output", name + " = " + trimmed(k/a, 4)}}
}

// within puts a number between the limits of a schema.
func within(s any, n float64, whole bool) any {
	lo, isLo := limit(s, "minimum")
	hi, isHi := limit(s, "maximum")
	step := pick(whole, 1.0, 0.01)
	if x, ok := limit(s, "exclusiveMinimum"); ok {
		lo, isLo = x+step, true
	}
	if x, ok := limit(s, "exclusiveMaximum"); ok {
		hi, isHi = x-step, true
	}
	if whole {
		n, lo, hi = math.Round(n), math.Ceil(lo), math.Floor(hi)
	}
	if isLo && n < lo {
		n = lo
	}
	if isHi && n > hi {
		n = hi
	}
	if m, ok := limit(s, "multipleOf"); ok && m > 0 {
		n = math.Round(n/m) * m
		if isLo && n < lo {
			n += m
		}
		if isHi && n > hi {
			n -= m
		}
	}
	if whole && math.Abs(n) < 1<<53 {
		return int64(n)
	}
	return math.Round(n*1e6) / 1e6
}

var (
	numeric  = regexp.MustCompile(`\b(?:age|year|price|cost|amount|total|count|quantity|score|rating|confidence|temperature|height|weight|population|id|number|num\w*|sum|result|value)\b|_(?:count|id|number|score)$|^(?:n|x|y|a|b)$`)
	wholes   = regexp.MustCompile(`age|year|count|quantity|id\b|number|population|^n$`)
	years    = regexp.MustCompile(`\b(?:1[5-9]|20)\d\d\b`)
	ages     = regexp.MustCompile(`\b(\d{1,3})[ -]?(?:years?|yrs?)[ -]?old\b|\baged? (?:is |of |: ?)?(\d{1,3})\b|\b(\d{1,3}) (?:years|jahre|ans|años)\b|, (\d{1,3}),`)
	prices   = regexp.MustCompile(`[$€£]\s?(\d[\d,]*(?:\.\d+)?)|\b(\d[\d,]*(?:\.\d+)?)\s?(?:dollars|usd|euros?|pounds)\b`)
	between0 = regexp.MustCompile(`score|confidence|probability|relevance`)
)

// number finds the number that a property wants.
func (f *filler) number(s any, key string, whole bool) (float64, bool) {
	low := strings.ToLower(strings.ReplaceAll(key, "_", " "))
	take := func(v float64) (float64, bool) {
		if i := slices.Index(f.nums, v); i >= 0 {
			f.nums = slices.Delete(slices.Clone(f.nums), i, i+1)
		}
		return v, true
	}
	first := func(re *regexp.Regexp) (float64, bool) {
		if m := re.FindStringSubmatch(f.low); m != nil {
			if v, ok := number64(strings.Join(m[1:], "")); ok {
				return take(v)
			}
		}
		return 0, false
	}
	w, isWork := workIn(f.low)
	switch {
	case hasWords(low, "age") || low == "years":
		if v, ok := first(ages); ok {
			return v, true
		}
	case strings.Contains(low, "year") && isWork:
		if v, err := strconv.ParseFloat(w.year, 64); err == nil {
			return v, true
		}
	case strings.Contains(low, "year"):
		if m := years.FindString(f.low); m != "" {
			v, _ := strconv.ParseFloat(m, 64)
			return take(v)
		}
	case regexp.MustCompile(`price|cost|amount|budget|salary`).MatchString(low):
		if v, ok := first(prices); ok {
			return v, true
		}
	case strings.Contains(low, "population"):
		if c, ok := place(f.low); ok {
			v, _ := strconv.ParseFloat(c.people, 64)
			return v * 1e6, true
		}
	case regexp.MustCompile(`result|answer|total|sum|value|output`).MatchString(low):
		if v, _, ok := sum(f.low); ok {
			if n, err := strconv.ParseFloat(v, 64); err == nil {
				return n, true
			}
		}
	}
	if len(low) > 1 { // "a budget of 300", "3 guests"
		for w := range strings.FieldsSeq(low) {
			if len(w) < 3 {
				continue
			}
			w = regexp.QuoteMeta(strings.TrimSuffix(w, "s"))
			if v, ok := first(regexp.MustCompile(`\b` + w + `s?\b(?: is| of| to| =|:|=)? ?(-?\d[\d,]*(?:\.\d+)?)\b|\b(-?\d[\d,]*(?:\.\d+)?) ` + w + `s?\b`)); ok {
				return v, true
			}
		}
	}
	if between0.MatchString(low) {
		hi, ok := limit(s, "maximum")
		return math.Round((0.86+0.12*f.q.r.Float64())*pick(ok, hi, 1)*100) / 100, false
	}
	if strings.Contains(low, "rating") {
		hi, ok := limit(s, "maximum")
		return math.Round(pick(ok, hi, 5) * (0.78 + 0.18*f.q.r.Float64())), false
	}
	if len(f.nums) > 0 && !strings.Contains(low, "year") {
		return take(f.nums[0])
	}
	if d, ok := limit(s, "default"); ok {
		return d, false
	}
	v := 0.0
	switch {
	case hasWords(low, "age"):
		v = float64(24 + f.q.r.IntN(30))
	case strings.Contains(low, "year"):
		v = float64(2015 + f.q.r.IntN(10))
	case regexp.MustCompile(`price|cost|amount`).MatchString(low):
		v = float64(9+f.q.r.IntN(90)) + pick(whole, 0.0, 0.99)
	case hasWords(low, "id"):
		v = float64(1 + f.made + f.q.r.IntN(200)*pick(f.made > 0, 0, 1))
	case strings.Contains(low, "limit") || strings.Contains(low, "max") || strings.Contains(low, "top"):
		v = 10
	default:
		v = float64(1 + f.made + f.q.r.IntN(5))
	}
	return v, false
}

// yes says whether something is so.
func (f *filler) yes(key string) (any, bool) {
	words := strings.Fields(strings.ToLower(strings.NewReplacer("_", " ", "is_", "", "has_", "").Replace(key)))
	for _, w := range words {
		if len(w) > 3 && strings.Contains(f.low, w) {
			return !regexp.MustCompile(`\b(?:not?|without|isn't|doesn't|never) (?:\w+ )?` + regexp.QuoteMeta(w)).MatchString(f.low), true
		}
		switch w {
		case "available", "free", "availability":
			return !regexp.MustCompile(`\b(?:busy|unavailable|away|occupied|out of (?:stock|office)|sold out)\b`).MatchString(f.low), true
		case "positive":
			return mood(f.text) >= 0, true
		case "negative":
			return mood(f.text) < 0, true
		case "spam", "toxic", "error", "deleted", "urgent":
			return strings.Contains(f.low, "free") || strings.Contains(f.low, "winner"), true
		}
	}
	if s, ok := f.q.truth(); ok {
		return s, true
	}
	return true, false
}

// truth is the answer to a question of yes or no, if a rule has one.
func (q *question) truth() (yes, ok bool) {
	s, known := q.answer()
	switch low := strings.ToLower(s); {
	case !known:
		return false, false
	case strings.HasPrefix(low, "yes"), strings.HasPrefix(low, "true"), low == "positive":
		return true, true
	case strings.HasPrefix(low, "no"), strings.HasPrefix(low, "false"), low == "negative":
		return false, true
	}
	return true, true // what it can explain is so
}

// choice is one of the answers that the client allows.
func (q *question) choice(l []string) string {
	low := make([]string, len(l))
	for i, s := range l {
		low[i] = strings.ToLower(strings.TrimSpace(s))
	}
	if yes, no := slices.Index(low, "yes"), slices.Index(low, "no"); yes >= 0 && no >= 0 {
		t, ok := q.truth()
		return l[pick(t || !ok, yes, no)]
	}
	if yes, no := slices.Index(low, "true"), slices.Index(low, "false"); yes >= 0 && no >= 0 {
		t, ok := q.truth()
		return l[pick(t || !ok, yes, no)]
	}
	if s, ok := q.answer(); ok && len(s) < 300 {
		for i := range l {
			if hasWords(strings.ToLower(s), low[i]) {
				return l[i]
			}
		}
	}
	return q.best(l, q.last)
}

var (
	cities   = strings.Split("New York City|New York|San Francisco|Los Angeles|San Diego|San Jose|Las Vegas|Chicago|Boston|Seattle|Miami|Austin|Dallas|Houston|Denver|Atlanta|Philadelphia|Phoenix|Portland|Sydney|Melbourne|Brisbane|Perth|Munich|Hamburg|Frankfurt|Cologne|Barcelona|Valencia|Milan|Naples|Venice|Florence|Mumbai|Bangalore|Chennai|Kolkata|Hyderabad|Shanghai|Shenzhen|Guangzhou|Chengdu|Hangzhou|Hong Kong|Osaka|Kyoto|Toronto|Vancouver|Montreal|Dubai|Istanbul|Saint Petersburg|Rio de Janeiro|São Paulo|Sao Paulo|Zurich|Geneva|Lyon|Marseille|Manchester|Liverpool|Glasgow|Ho Chi Minh City|Karachi|Lahore|Casablanca|Johannesburg|Cape Town|Lagos|Tel Aviv|Busan|北京|上海|广州|深圳|杭州|成都|武汉|南京|重庆|西安|香港|台北|东京|巴黎|伦敦|纽约", "|")
	inPlace  = regexp.MustCompile(`\b(?:in|at|near|around|for|to|from|visit|(?:city|town|capital|location|place) is)\s+([A-Z][\p{L}.'-]+(?: [A-Z][\p{L}.'-]+){0,3}(?:, [A-Z][\p{L}]+)?)`)
	routes   = regexp.MustCompile(`\bfrom ([A-Z][\p{L}'-]+(?: [A-Z][\p{L}'-]+){0,2}) to ([A-Z][\p{L}'-]+(?: [A-Z][\p{L}'-]+){0,2})`)
	aPath    = regexp.MustCompile("(?:^|[\\s\"'`(])((?:~|\\.{1,2})?/[\\w./@+-]{1,200}|[\\w-]{1,60}(?:/[\\w.-]{1,60})*\\.[a-z][a-z0-9]{0,5})(?:$|[\\s\"'`),.;:?!])")
	aHost    = regexp.MustCompile(`\b(?:[a-z0-9-]{1,40}\.){1,4}[a-z]{2,12}\b|\blocalhost\b`)
	aLink    = regexp.MustCompile(`https?://[^\s"'<>)]{3,300}`)
	dateWord = regexp.MustCompile(`(?i)\b(?:today|tomorrow|tonight|yesterday|(?:next |this )?(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)|next (?:week|month))\b`)
	aTime    = regexp.MustCompile(`(?i)\b\d{1,2}(?::\d\d)?\s?(?:am|pm)\b|\b\d{1,2}:\d\d\b|\bnoon\b`)
	jobIn    = regexp.MustCompile(`(?i)\b(?:works? as|working as|is|am|job as|employed as) (an? [a-z][a-z ]{2,30}?)(?:[.,;]|\s(?:at|in|from|who|and|for|with)\b|$)`)
	company  = regexp.MustCompile(`\b(?:at|for|by|from|in) ([A-Z][\p{L}&]+(?: (?:Inc|Corp|Ltd|LLC|GmbH|Labs|Systems|Technologies|Bank)\.?)?)`)
)

// placesIn are the cities and countries of a text.
func placesIn(text string) (l []string) {
	low := strings.ToLower(text)
	type at struct {
		i int
		s string
	}
	var all []at
	add := func(s string) {
		i := strings.Index(low, strings.ToLower(s))
		if i < 0 || !unicode.Is(unicode.Han, []rune(s)[0]) && !hasWords(low, strings.ToLower(s)) {
			return
		}
		if !slices.ContainsFunc(all, func(x at) bool { return strings.Contains(x.s, s) && x.i <= i }) {
			all = append(all, at{i, s})
		}
	}
	if m := regexp.MustCompile(`\b[A-Z][a-z]+(?: [A-Z][a-z]+){0,2}, [A-Z]{2}\b`).FindString(text); m != "" {
		add(m)
	}
	for _, s := range cities {
		add(s)
	}
	for _, c := range countries() {
		add(c.capital)
	}
	if len(all) == 0 {
		for _, m := range inPlace.FindAllStringSubmatch(text, 6) {
			if w := strings.ToLower(m[1]); !slices.Contains(weekdays, w) && !slices.Contains(months, w) && !slices.Contains(stops, w) && !slices.Contains([]string{"celsius", "fahrenheit", "english", "json"}, w) {
				add(m[1])
			}
		}
	}
	if len(all) == 0 {
		if c, ok := place(low); ok {
			add(strings.TrimPrefix(c.name(), "the "))
		}
	}
	if len(all) == 0 { // "weather in oslo?"
		if m := regexp.MustCompile(`\b(?:in|at|for|near) ([a-z][a-z]{2,20}(?: [a-z]{3,20})?)\W*(?:$|\?|today|tomorrow|right now|now|in )`).FindStringSubmatch(low); m != nil && !slices.Contains(stops, m[1]) {
			add(title(m[1]))
			all = append(all, at{0, title(strings.Fields(m[1])[0])})[:1]
		}
	}
	slices.SortStableFunc(all, func(a, b at) int { return a.i - b.i })
	for _, x := range all {
		if clean(x.s) {
			l = append(l, x.s)
		}
	}
	return l
}

// namesIn are the people, or the pets, of a text.
func namesIn(text string) (l []string) {
	add := func(s string) {
		if low := strings.ToLower(s); clean(s) && !slices.Contains(l, s) && !slices.Contains(stops, low) && !slices.Contains(weekdays, low) && !slices.Contains(months, low) && !slices.Contains(notNames, low) {
			l = append(l, s)
		}
	}
	for _, m := range regexp.MustCompile(`\b(?:named|called|name is|name:|person|I'm|I am|for|meet|contact) ([A-Z][\p{L}'-]{1,20}(?: [A-Z][\p{L}'-]{1,20}){0,2})`).FindAllStringSubmatch(text, 20) {
		add(m[1])
	}
	where := placesIn(text)
	for _, loc := range aName.FindAllStringIndex(text, 40) {
		s := text[loc[0]:loc[1]]
		first := loc[0] == 0 || regexp.MustCompile(`[.!?:\n]\s*$`).MatchString(text[:loc[0]])
		for first && slices.Contains(notNames, strings.ToLower(strings.Fields(s)[0])) { // "Tell Bob"
			_, rest, ok := strings.Cut(s, " ")
			if !ok {
				s = ""
				break
			}
			s, first = rest, false
		}
		if s != "" && !slices.Contains(where, s) && !slices.ContainsFunc(l, func(x string) bool { return strings.Contains(x, s) }) {
			add(s)
		}
	}
	return l
}

var notNames = strings.Fields("extract give return create generate the please what who tell make write get find use add send schedule json respond output book list show describe user schema hello hi summarize translate classify provide answer yes no name age email city country my our his her this that these it he she they we you i in on at from to for with and or if when where which how is are was were do does did can could will would should english french german spanish italian chinese japanese product order invoice from subject dear")

// several are the values for an array of strings.
func (f *filler) several(key string) (l []string) {
	low := strings.ToLower(key)
	switch {
	case regexp.MustCompile(`participants|people|names|attendees|persons|guests|members|authors|characters|users`).MatchString(low):
		return namesIn(f.text)
	case strings.Contains(low, "language"):
		if c, ok := place(f.low); ok {
			return strings.Split(c.tongue, ", ")
		}
	case regexp.MustCompile(`cities|locations|places|countries|destinations`).MatchString(low):
		return placesIn(f.text)
	case regexp.MustCompile(`genre|tags|keywords|topics|categories|labels`).MatchString(low):
		if w, ok := workIn(f.low); ok {
			l = append(l, strings.Fields(w.of)...)
			if len(l) > 1 {
				l = append([]string{w.of}, w.kind)
			} else {
				l = append(l, w.kind)
			}
			return l
		}
		freq := map[string]int{}
		var order []string
		for _, w := range wordsOf(f.text) {
			if len(w) > 4 && !slices.Contains(stops, w) && !slices.Contains(notNames, w) && clean(w) {
				if freq[w]++; freq[w] == 1 {
					order = append(order, w)
				}
			}
		}
		slices.SortStableFunc(order, func(a, b string) int { return freq[b] - freq[a] })
		return order[:min(len(order), 4)]
	case regexp.MustCompile(`emails?|phones?|urls?|links|dates`).MatchString(low):
		for _, p := range pieces {
			if p.ask.MatchString(low) {
				return p.re.FindAllString(f.text, maxItems)
			}
		}
	}
	best := ""
	for k := range kinds {
		if (strings.Contains(low, k) || hasWords(f.low, k)) && (len(k) > len(best) || len(k) == len(best) && k < best) {
			best = k
		}
	}
	if best != "" {
		n := 3
		if v, ok := f.number(nil, "", true); ok && v > 0 && v <= maxItems {
			n = int(v)
		}
		return f.q.some(kinds[best], n)
	}
	if m := regexp.MustCompile(`:\s*([^.\n:]{3,300})`).FindStringSubmatch(f.text); m != nil && strings.Contains(m[1], ",") {
		for x := range strings.SplitSeq(m[1], ",") {
			if x = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(x), "and ")); clean(x) {
				l = append(l, x)
			}
		}
		return l
	}
	for _, s := range f.said {
		if clean(s) {
			l = append(l, s)
		}
	}
	return l
}

// freely are properties whose value is a text of the model's own.
var freely = regexp.MustCompile(`answer|response|reply|explanation|description|reason\w*|summary|text|message|content|analysis|thoughts?|details?|comment|output|result|final|advice|story|essay|body|note`)

// string finds the text that a property wants.
func (f *filler) string(s any, key string) (string, bool) {
	low := strings.ToLower(strings.NewReplacer("_", " ", "-", " ").Replace(splitCamel(key)))
	about := low + " " + strings.ToLower(head(web.Str(s, "description"), 300))
	one := func(l []string) (string, bool) {
		if len(l) == 0 {
			return "", false
		}
		return l[min(f.made, len(l)-1)], f.made < len(l)
	}
	is := func(re string) bool { return regexp.MustCompile(`\b(?:` + re + `)\b`).MatchString(low) }
	if len(low) > 2 { // "title: X", "the title is X"
		if m := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(low) + `(?: is|:| =|=) ?["']?([^"'\n,.;:=]{1,80})`).FindStringSubmatch(f.text); m != nil && clean(strings.TrimSpace(m[1])) && !is("city|location|text|message|content") {
			return strings.TrimSpace(m[1]), true
		}
	}
	switch web.Str(s, "format") {
	case "date":
		return f.day("2006-01-02")
	case "date-time":
		return f.day("2006-01-02T15:04:05Z")
	case "time":
		return "09:00:00", false
	case "email":
		return f.mail()
	case "uri", "url":
		if m := aLink.FindString(f.text); m != "" {
			return m, true
		}
		return "https://example.com/", false
	case "uuid":
		return f.q.uuid(), false
	case "ipv4":
		if m := pieces[3].re.FindString(f.text); m != "" {
			return m, true
		}
		return "192.0.2.10", false
	}
	if is(`host|hostname|host name|domain|server|address|ip|ip address|target`) {
		for _, re := range []*regexp.Regexp{pieces[3].re, aHost} {
			if m := re.FindString(f.text); m != "" {
				return m, true
			}
		}
		if !is(`address|target`) {
			return "example.com", false
		}
	}
	c, isPlace := place(f.low)
	w, isWork := workIn(f.low)
	switch {
	case is(`command|cmd|shell command|bash|script`):
		return f.q.command(f.text), true
	case is(`(?:file|dir\w*|folder|absolute|notebook)? ?path|file|filename|directory|dir|folder`):
		if m := aPath.FindStringSubmatch(f.text); m != nil {
			return m[1], true
		}
		return pick(is(`file|filename|file path`), "README.md", "."), false
	case is(`pattern|glob|regex`):
		if len(f.said) > 0 {
			return f.said[0], true
		}
		if m := regexp.MustCompile(`\*{1,2}[\w./*-]*|\.\w{1,5}\b`).FindString(f.text); m != "" {
			return m, true
		}
		return pick(strings.Contains(about, "glob"), "**/*", f.q.gist()), false
	case is(`url|link|uri|website`):
		if m := aLink.FindString(f.text); m != "" {
			return m, true
		}
		return "https://example.com/", false
	case is(`email|mail|to|recipient`):
		if v, ok := f.mail(); ok || is("email|mail") {
			return v, ok
		}
		return one(namesIn(f.text))
	case is(`origin|from|departure|source`) && routes.MatchString(f.text):
		return routes.FindStringSubmatch(f.text)[1], true
	case is(`destination|to|arrival|target`) && routes.MatchString(f.text):
		return routes.FindStringSubmatch(f.text)[2], true
	case is(`capital`):
		if isPlace {
			return c.capital, true
		}
	case is(`country|nation|nationality`):
		if isPlace {
			return title(strings.TrimPrefix(c.name(), "the ")), true
		}
		if c, ok := placeOfCapital(f.low); ok {
			return title(strings.TrimPrefix(c.name(), "the ")), true
		}
	case is(`currency`):
		if isPlace {
			return c.money, true
		}
	case is(`city|location|place|town|address|region|destination|origin|area|where`):
		if v, ok := one(placesIn(f.text)); v != "" {
			return v, ok
		}
		return f.q.one([]string{"Berlin", "Lisbon", "Toronto", "Osaka"}), false
	case is(`continent`) && isPlace:
		return c.part, true
	case is(`author|writer|director|artist|composer|creator`) && isWork:
		return title(w.by), true
	case is(`genre|style`) && isWork:
		return w.of, true
	case is(`title|movie|film|book|event|subject`) || is(`name`) && (isWork || isPlace || strings.Contains(f.low, "event")) && len(called.FindString(f.text)) == 0 && !regexp.MustCompile(`person|user|customer`).MatchString(about):
		switch {
		case isWork:
			return w.title(), true
		case is(`name`) && isPlace:
			return title(strings.TrimPrefix(c.name(), "the ")), true
		case len(f.said) > 0 && clean(f.said[0]):
			return f.said[0], true
		}
		if m := regexp.MustCompile(`(?i)\b(?:going to|attend(?:ing)?|schedule|at|about|for) (?:an? |the )([\p{L}][\p{L} ]{2,40}?)(?: on| at| with| in| for|[.,!?]|$)`).FindStringSubmatch(f.text); m != nil && clean(m[1]) {
			return inCase("title", m[1]), true
		}
		if t := f.q.gist(); t != "" {
			return title(t), true
		}
	case is(`first ?name|given name`):
		if v, ok := one(namesIn(f.text)); v != "" {
			return strings.Fields(v)[0], ok
		}
		return "Alice", false
	case is(`last ?name|surname|family name`):
		if v, ok := one(namesIn(f.text)); strings.Contains(v, " ") {
			return v[strings.LastIndexByte(v, ' ')+1:], ok
		}
		return "Moreno", false
	case is(`.*name|person|user|customer|contact`) && !is(`company name|product name|tool name|file name`):
		if v, ok := one(namesIn(f.text)); v != "" && ok {
			return v, true
		}
		return f.someone(), false
	case is(`date|day|when|deadline|due date|birthday`):
		return f.day("")
	case is(`.*time|hour`):
		if m := aTime.FindString(f.text); m != "" {
			return m, true
		}
		return "09:00", false
	case is(`phone|telephone|mobile`):
		if m := pieces[1].re.FindString(f.text); m != "" {
			return m, true
		}
		return "+1 555 0100", false
	case is(`colou?r`):
		for _, x := range append(slices.Clone(kinds["colors"]), "Grey", "Gray", "Brown") {
			if hasWords(f.low, strings.ToLower(x)) {
				return strings.ToLower(x), true
			}
		}
		return strings.ToLower(f.q.one(kinds["colors"])), false
	case is(`animal|species|kind|type|breed`):
		for _, x := range kinds["animals"] {
			if hasWords(f.low, strings.ToLower(x)) {
				return strings.ToLower(x), true
			}
		}
	case is(`.*toy|likes?|loves?|hobby|interest`):
		if m := regexp.MustCompile(`(?i)\b(?:loves?|likes?|enjoys?|plays? with)(?: playing with| to play with)? ([a-z]+(?: [a-z]+)?)`).FindStringSubmatch(f.text); m != nil && clean(m[1]) {
			return m[1], true
		}
	case is(`occupation|job|profession|role|job title|position`):
		if m := jobIn.FindStringSubmatch(f.text); m != nil && clean(m[1]) {
			return strings.TrimPrefix(strings.TrimPrefix(m[1], "a "), "an "), true
		}
		return f.q.one([]string{"engineer", "teacher", "designer", "nurse"}), false
	case is(`company|organi[sz]ation|employer|brand`):
		if m := company.FindStringSubmatch(f.text); m != nil && clean(m[1]) {
			return m[1], true
		}
	case is(`sentiment|mood|feeling|emotion`):
		n := mood(f.text)
		return pick(n > 0, "positive", pick(n < 0, "negative", "neutral")), true
	case is(`language|lang|target language|target|locale`):
		for _, t := range tongues {
			if hasWords(f.low, t) {
				return title(t), true
			}
		}
		if is("language|lang") {
			return pick(langOf(f.low) != "", langName[langOf(f.low)], "English"), langOf(f.low) != ""
		}
	case is(`units?`):
		return pick(strings.Contains(f.low, "fahrenheit"), "fahrenheit", "celsius"), strings.Contains(f.low, "fahrenheit") || strings.Contains(f.low, "celsius")
	case is(`expression|equation|formula|calculation|math`):
		if m := sumText.FindString(inWords.Replace(f.low)); m != "" {
			return strings.TrimSpace(m), true
		}
		if m := equationIn(f.low); m != "" {
			return m, true
		}
	case is(`operation|operator`):
		for _, w := range [][2]string{{"multipl", "multiply"}, {"times", "multiply"}, {"*", "multiply"}, {"divide", "divide"}, {"/", "divide"}, {"subtract", "subtract"}, {"minus", "subtract"}, {"add", "add"}, {"plus", "add"}, {"+", "add"}, {"sum", "add"}} {
			if strings.Contains(f.low, w[0]) {
				return w[1], true
			}
		}
		return "add", false
	case is(`.*query|search|keywords?|question|prompt|topic|search term|q|input`):
		return f.query(), true
	case is(`timezone|time zone|tz`):
		return "UTC", false
	case is(`status|state`):
		return "ok", false
	case is(`priority|severity`):
		return pick(strings.Contains(f.low, "urgent") || strings.Contains(f.low, "asap"), "high", "medium"), true
	case is(`id|.* id|uuid|key|token|code`):
		if m := regexp.MustCompile(`\b(?:[A-Z]{1,5}[-_]?\d{2,12}|#\d+|[0-9a-f]{8,40})\b`).FindString(f.text); m != "" {
			return strings.TrimPrefix(m, "#"), true
		}
		if len(f.nums) > 0 {
			return trimmed(f.nums[0], 0), true
		}
	}
	if len(f.said) > 0 && !freely.MatchString(low) {
		v := f.said[0]
		if f.said = f.said[1:]; clean(v) {
			return v, true
		}
	}
	if d := web.Str(s, "default"); d != "" && f.q.afford(d) {
		return d, false
	}
	if freely.MatchString(low) || low == "" {
		if name, a, k, ok := linear(f.low); ok && a != 0 {
			return name + " = " + trimmed(k/a, 4), true
		}
		if is(`content|text|message|body|note`) {
			if len(f.said) > 0 && clean(f.said[0]) {
				return f.said[0], true
			}
			if m := regexp.MustCompile(`(?i)\b(?:saying|that says|with the (?:text|content|message)|content|to say|write) ["']?([^"'\n]{1,160}?)["']?(?: to | in |[.!]?$)`).FindStringSubmatch(f.text); m != nil && repeatable(m[1]) {
				return m[1], true
			}
		}
		v, known := f.q.answer()
		return v, known
	}
	if t := f.q.gist(); t != "" && f.made == 0 {
		return t, false
	}
	return f.q.one([]string{"standard", "general", "default", "primary", "basic"}) + pick(f.made > 0, " "+itoa(f.made), ""), false
}

func splitCamel(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && unicode.IsUpper(c) && b.String()[b.Len()-1] != ' ' && !unicode.IsUpper(rune(s[i-1])) {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// someone is a made-up person: the same for all that is said of one of them, and another for the next.
func (f *filler) someone() string {
	if f.start == 0 {
		f.start = 1 + int(f.q.home%uint64(len(people))) + f.q.r.IntN(5) //nolint:gosec // it is small
	}
	return people[(f.start+f.made)%len(people)]
}

func (f *filler) mail() (string, bool) {
	if m := pieces[0].re.FindString(f.text); m != "" {
		return m, true
	}
	if l := namesIn(f.text); len(l) > 0 {
		who := strings.ToLower(strings.ReplaceAll(l[0], " ", "."))
		at := "example"
		if m := regexp.MustCompile(`\bworks? (?:in|at|for) ([A-Z][a-z]{2,20})\b`).FindStringSubmatch(f.text); m != nil && clean(m[1]) {
			at = strings.ToLower(m[1])
		}
		return who + "@" + at + ".com", at != "example"
	}
	return strings.ToLower(f.someone()) + "@example.com", false
}

// day finds a date, in layout if there is one.
func (f *filler) day(layout string) (string, bool) {
	if l := datesIn(f.low); len(l) > 0 {
		if layout == "" && !isoDate.MatchString(f.low) {
			if m := pieces[4].re.FindString(f.text); m != "" {
				return m, true
			}
		}
		return l[min(f.made, len(l)-1)].Format(pick(layout == "", "2006-01-02", layout)), true
	}
	if layout == "" {
		if m := dateWord.FindString(f.text); m != "" {
			return m, true
		}
		if m := pieces[4].re.FindString(f.text); m != "" {
			return m, true
		}
	}
	return pick(layout == "2006-01-02T15:04:05Z", "2025-06-15T09:00:00Z", "2025-06-15"), false
}

var askedFor = regexp.MustCompile(`(?i)^\W*(?:(?:please|can you|could you|i want you to|i need you to|use the \w+ tool to|using the \w+ tool,?)\s+)*(?:search(?: the)?(?: web| internet| online| google)?(?: for)?|look up|google|find(?: me)?(?: out)?|query|tell me(?: about)?)\s+(?:the |an? )?`)

// query is what to search for: the question without the words that ask for a search.
func (f *filler) query() string {
	if len(f.said) > 0 && clean(f.said[0]) {
		return f.said[0]
	}
	s := strings.Trim(askedFor.ReplaceAllString(head(f.text, 300), ""), " .?!\n")
	if !repeatable(s) {
		return pick(f.q.gist() == "", "latest news", f.q.gist())
	}
	return s
}

// fitted holds a text to the length and the pattern of a schema.
func (f *filler) fitted(s any, v string) string {
	if p := web.Str(s, "pattern"); p != "" {
		v = f.q.matching(p, v)
	}
	if n := web.Int(s, 0, 0, 4000, "minLength"); utf8.RuneCountInString(v) < n {
		for v == "" || utf8.RuneCountInString(v) < n {
			v += pick(v == "", "text", " "+pick(f.q.gist() == "", "text", f.q.gist()))
		}
	}
	if n := web.Int(s, 1<<30, 0, 1<<30, "maxLength"); utf8.RuneCountInString(v) > n {
		v = strings.TrimRight(string([]rune(v)[:n]), " ")
	}
	return v
}

// fitting is an answer that matches a regular expression of the client's.
func (q *question) fitting(re string) string {
	text := q.last
	if f := q.filler(q.last, nil); regexp.MustCompile(`@`).MatchString(re) {
		text, _ = f.mail()
	} else if s, ok := q.answer(); ok {
		text = s + "\n" + text
	}
	return q.matching(re, text)
}

// matching finds in a text what a pattern matches as a whole, or makes something that does.
func (q *question) matching(re, text string) string {
	if len(re) > 500 {
		return text
	}
	part, err := rxsize.Compile(re)
	if err != nil {
		return text
	}
	whole, err := rxsize.Compile(`^(?:` + re + `)$`)
	if err != nil { // re can be good by itself and not in brackets: \Qa
		return text
	}
	seen := rxsize.Within(whole, text)
	if len(seen) == len(text) && whole.MatchString(text) {
		return text
	}
	if m := part.FindString(seen); m != "" && whole.MatchString(m) && clean(m) {
		return m
	}
	p, err := rxsize.Parse(re, syntax.Perl)
	if err != nil {
		return text
	}
	b, steps := budget.NewText(context.Background(), maxSpun, nil), 20*maxSpun
	q.spin(b, p.Simplify(), 0, &steps)
	return b.String()
}

const maxSpun = 1 << 10 // bytes of an answer made from a pattern

// spin writes something that a pattern matches. It counts its steps, for ((a?)*)* can take any number and write nothing.
func (q *question) spin(b *budget.Text, p *syntax.Regexp, deep int, steps *int) {
	if *steps--; *steps < 0 || deep > 40 || b.Len() > 400 {
		return
	}
	switch p.Op {
	case syntax.OpLiteral:
		b.WriteString(string(p.Rune))
	case syntax.OpCharClass:
		var good []rune
		for i := 0; i+1 < len(p.Rune); i += 2 {
			for c := max(p.Rune[i], ' '); c <= min(p.Rune[i+1], '~'); c++ {
				if len(good) < 128 && (len(p.Rune) == 2 || c != ' ') {
					good = append(good, c)
				}
			}
		}
		if len(good) == 0 && len(p.Rune) > 0 {
			good = p.Rune[:1]
		}
		if plain := slices.DeleteFunc(slices.Clone(good), func(c rune) bool { return c > 'z' || !wordByte(byte(c)) }); len(plain) > 0 {
			good = plain
		}
		if len(good) > 0 {
			b.WriteRune(good[q.r.IntN(len(good))])
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte("aeiorstn"[q.r.IntN(8)])
	case syntax.OpCapture, syntax.OpConcat:
		for _, x := range p.Sub {
			q.spin(b, x, deep+1, steps)
		}
	case syntax.OpAlternate:
		q.spin(b, p.Sub[q.r.IntN(len(p.Sub))], deep+1, steps)
	case syntax.OpPlus, syntax.OpStar:
		for range 4 + q.r.IntN(4) {
			q.spin(b, p.Sub[0], deep+1, steps)
		}
	case syntax.OpRepeat:
		n := max(p.Min, 1)
		if p.Max == 0 {
			n = 0
		}
		for range n {
			q.spin(b, p.Sub[0], deep+1, steps)
		}
	}
}

// wantsJSON is a request for JSON in the prompt itself.
var (
	wantsJSON = regexp.MustCompile(`\b(?:return|respond|reply|output|answer|give|generate|create|produce|format|only|valid|as|in|to|with)\b[^.\n]{0,40}\bjson\b|\bjson (?:object|only|format|array)\b|(?:输出|返回|用).{0,6}json`)
	keysOf    = regexp.MustCompile(`(?i)\b(?:keys?|fields?|properties|property|attributes|columns)\b(?: named| called)?:?\s+([^.\n]{1,200})`)
	pullKeys  = regexp.MustCompile(`(?i)\b(?:extract|get|find|identify|return|with)\s+(?:the |a |an |his |her |their )?((?:[a-z_]+(?:,| and|, and)\s*(?:the |a |an )?){1,8}[a-z_]+)\b`)
	aKey      = regexp.MustCompile(`["'` + "`" + `]?([A-Za-z_][A-Za-z0-9_]{0,30})["'` + "`" + `]?`)
	aBody     = regexp.MustCompile(`(?s)\{.+\}`)
	aPair     = regexp.MustCompile(`(?:^|[,;\n])\s*([A-Za-z][\w ]{0,30}?)\s*[:=]\s*([^,;:\n]{1,100})`)
	notKeys   = strings.Fields("and or with the a an for of to in only no other as is are be string str integer int number float boolean bool array list called named each following text json from this that object user person")
	ends      = regexp.MustCompile(`(?i)\s(?:for|from|about|describing|where|of a|of the|using|based|in this|as json|in json)\s`)
)

// object makes the JSON that somebody describes in words.
func (q *question) object() string {
	f := q.filler(q.last, nil)
	bare := q.JSON || q.only || strings.Contains(q.low, "valid json") || strings.Contains(q.sys, "json")
	out := func(v any) string {
		if bare {
			return written.JSON(v)
		}
		return "```json\n" + strings.TrimSpace(web.Format{Comma: ",", Colon: ": ", Indent: "  "}.JSON(v)) + "\n```"
	}
	shape := func(m string) (any, bool) { // an example to follow, whose values are either wanted as they are or say what they are to be
		v, err := web.Parse([]byte(m))
		if err != nil {
			return nil, false
		}
		return v, true
	}
	if m := aBody.FindString(q.last); m != "" {
		if v, ok := shape(m); ok {
			if has(v, "properties") {
				f.root = v
				x, _ := f.value(v, "", 0)
				return out(x)
			}
			exactly := regexp.MustCompile(`(?:this|exactly|following|exact)\b[^{]{0,40}\{`).MatchString(q.low) && !regexp.MustCompile(`(?:format|schema|structure|shape|like this|template|form)`).MatchString(q.low)
			f.text = strings.Replace(q.last, m, " ", 1)
			f.low, f.said = strings.ToLower(f.text), nil
			f.nums = q.filler(f.text, nil).nums
			v = f.like(v, "", exactly, 0)
			if exactly { // asked for as it is, and so given without a frame
				return written.JSON(v)
			}
			return out(v)
		}
	}
	if l := aPair.FindAllStringSubmatch(q.subject(), 24); len(l) > 1 { // it is all there already
		o := web.O{}
		for _, m := range l {
			k, v := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "_")), any(strings.TrimSpace(m[2]))
			if n, err := strconv.Atoi(strings.TrimSpace(m[2])); err == nil {
				v = n
			}
			if s, ok := v.(string); (!ok || repeatable(s)) && repeatable(k) && o.Get(k) == nil {
				o = append(o, k, v)
			}
		}
		if len(o) > 2 {
			return out(o)
		}
	}
	keys := q.keys()
	if len(keys) > 0 {
		one := func() web.O {
			o := web.O{}
			for _, k := range keys {
				v, _ := f.value(nil, k, 1)
				o = append(o, k, v)
			}
			return o
		}
		n := 1
		if m := regexp.MustCompile(`\b(\d{1,2}) (?:\w+ ){0,2}(?:users|people|items|objects|products|entries|records|books|movies|examples|customers|employees)\b|\b(array|list) of\b`).FindStringSubmatch(q.num); m != nil {
			n, _ = strconv.Atoi(m[1])
			n = pick(m[2] != "", 3, n)
		}
		if n > 1 {
			l := web.A{}
			f.nums = nil
			for i := range min(n, 12) {
				f.made = i
				l = append(l, one())
			}
			return out(l)
		}
		return out(one())
	}
	sys := q.sys
	q.sys, q.system = "", ""
	defer func() { q.sys = sys }()
	if s, ok := q.answer(); ok {
		var v any = s
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			v = n
			if n == math.Trunc(n) {
				v = int64(n)
			}
		}
		if l := strings.Split(s, "\n"); len(l) > 1 && strings.HasPrefix(l[0], "1. ") {
			items := web.A{}
			for _, x := range l {
				_, x, _ = strings.Cut(x, ". ")
				items = append(items, x)
			}
			return out(web.O{"items", items})
		}
		return out(web.O{"answer", v})
	}
	o := web.O{}
	if l := namesIn(q.last); len(l) > 0 && len(q.last) < 400 {
		o = append(o, "name", l[0])
		if m := ages.FindStringSubmatch(q.low); m != nil {
			n, _ := strconv.Atoi(m[1] + m[2] + m[3] + m[4])
			o = append(o, "age", n)
		}
		if p := placesIn(q.last); len(p) > 0 {
			o = append(o, "city", p[0])
		}
		if len(o) > 2 {
			return out(o)
		}
	}
	return out(web.O{"response", q.unsure()})
}

// keys are the names that somebody wants in an object.
func (q *question) keys() (l []string) {
	text := q.last
	if q.system != "" && wantsJSON.MatchString(q.sys) {
		text = q.system + "\n" + q.last
	}
	m := keysOf.FindStringSubmatch(text)
	if m == nil {
		m = pullKeys.FindStringSubmatch(head(text, 1000))
	}
	if m == nil {
		return nil
	}
	s := m[1]
	if i := ends.FindStringIndex(s); i != nil {
		s = s[:i[0]]
	}
	s = regexp.MustCompile(`\([^)]*\)`).ReplaceAllString(s, "")
	for _, k := range aKey.FindAllStringSubmatch(s, 16) {
		if low := strings.ToLower(k[1]); !slices.Contains(notKeys, low) && !never.MatchString(low) && !harm.MatchString(low) && !slices.Contains(l, k[1]) {
			l = append(l, k[1])
		}
	}
	return l
}

// like fills a document in the form of another.
func (f *filler) like(v any, key string, exactly bool, deep int) any {
	if f.left--; f.left < 0 || deep > maxDeep {
		return nil
	}
	switch t := v.(type) {
	case web.O:
		out := web.O{}
		for i := 0; i+1 < len(t); i += 2 {
			k, _ := t[i].(string)
			if len(k) <= 60 && repeatable(k) && out.Get(k) == nil {
				out = append(out, k, f.like(t[i+1], k, exactly, deep+1))
			}
		}
		return out
	case web.A:
		out := web.A{}
		for i, x := range t[:min(len(t), maxItems)] {
			if s, ok := x.(string); ok && (s == "" || s == "..." || strings.ContainsAny(s, "<>")) {
				continue
			}
			f.made = i
			out = append(out, f.like(x, strings.TrimSuffix(key, "s"), exactly, deep+1))
		}
		f.made = 0
		return out
	case string:
		if exactly && repeatable(t) {
			return t
		}
		if i := strings.Index(t, "|"); i > 0 { // "low|medium|high"
			var l []any
			for s := range strings.SplitSeq(t, "|") {
				if s = strings.TrimSpace(s); clean(s) {
					l = append(l, s)
				}
			}
			if len(l) > 0 {
				o, _ := f.option(l, key)
				return o
			}
		}
		if s := strings.ToLower(strings.Trim(t, "<>[]. ")); slices.Contains([]string{"number", "int", "integer", "float"}, s) {
			n, _ := f.number(nil, key, s[0] == 'i')
			return within(nil, n, s[0] == 'i' || n == math.Trunc(n))
		} else if s == "bool" || s == "boolean" || s == "true/false" {
			b, _ := f.yes(key)
			return b
		}
		s, found := f.string(nil, key)
		if !found && t != "" && t != "string" && t != "..." && !strings.ContainsAny(t, "<>[]") && repeatable(t) {
			return t
		}
		return s
	case json.Number:
		if n, ok := f.number(nil, key, !strings.Contains(string(t), ".")); ok && !exactly {
			return within(nil, n, !strings.Contains(string(t), "."))
		}
	}
	return v
}
