// Package esquery works out Elasticsearch's query language over documents in memory: which fit, how well, in what order,
// and what the aggregations make of them.
package esquery

import (
	"cmp"
	"encoding/json"
	"fmt"
	"iter"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Fault is a query that Elasticsearch turns down.
type Fault struct{ Kind, Reason string }

func (f *Fault) Error() string { return f.Reason }

// Doc is a document that a query looks at. Whoever has it says what it is.
type Doc struct {
	Index, ID, Text string
	Source, Mapping web.O
	Version, Seq    int

	Score float32
	Sort  web.A // the values it was put in order by
	words map[string][]string
}

// values are what a document has under a name with dots, those in its arrays one by one.
func values(v any, name string) (out []any) {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			out = append(out, values(x, name)...)
		}
		return out
	case web.O:
		for i := 0; i+1 < len(t); i += 2 {
			if k, _ := t[i].(string); k == name {
				out = append(out, values(t[i+1], "")...)
			} else if rest, ok := strings.CutPrefix(name, k+"."); ok {
				out = append(out, values(t[i+1], rest)...)
			}
		}
		return out
	}
	if name == "" && v != nil {
		return []any{v}
	}
	return nil
}

// Number is a value that is one.
func Number(v any) (float64, bool) {
	switch t := v.(type) {
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case float64:
		return t, true
	case web.Raw:
		f, err := strconv.ParseFloat(string(t), 64)
		return f, err == nil
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

// plainText is a value as it is in the index of a keyword.
func plainText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

var esLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04", "2006-01-02", "2006-01"}

// date reads a date, or date arithmetic such as now-1d/d.
func date(s string, now time.Time) (time.Time, bool) {
	if rest, ok := strings.CutPrefix(s, "now"); ok {
		for len(rest) > 2 && (rest[0] == '-' || rest[0] == '+') {
			i := 1
			for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
				i++
			}
			n, err := strconv.Atoi(rest[:i])
			if err != nil || i == len(rest) || n > 1e5 || n < -1e5 {
				return now, false
			}
			switch rest[i] {
			case 's':
				now = now.Add(time.Duration(n) * time.Second)
			case 'm':
				now = now.Add(time.Duration(n) * time.Minute)
			case 'h', 'H':
				now = now.Add(time.Duration(n) * time.Hour)
			case 'd':
				now = now.AddDate(0, 0, n)
			case 'w':
				now = now.AddDate(0, 0, 7*n)
			case 'M':
				now = now.AddDate(0, n, 0)
			case 'y':
				now = now.AddDate(n, 0, 0)
			default:
				return now, false
			}
			rest = rest[i+1:]
		}
		if strings.HasPrefix(rest, "/d") {
			now, rest = now.UTC().Truncate(24*time.Hour), rest[2:]
		}
		return now, rest == ""
	}
	if len(s) < 7 || len(s) > 40 || s[4] != '-' {
		return now, false
	}
	for _, l := range esLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return now, false
}

// analyse does what the standard analyser does with a text.
func analyse(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && r != '_'
	})
}

// kind is the type that a field has: as the client said, or as it is made of the first value.
func (h *Doc) kind(name string, v any) string {
	if name, ok := strings.CutSuffix(name, ".keyword"); ok && web.Str(h.fields(name), "type") != "keyword" {
		return "keyword"
	}
	if t := web.Str(h.fields(name), "type"); t != "" {
		return t
	}
	switch v := v.(type) {
	case bool:
		return "boolean"
	case string:
		if _, ok := date(v, time.Time{}); ok && !strings.HasPrefix(v, "now") {
			return "date"
		}
		return "text"
	case nil:
		return ""
	}
	if s := plainText(v); strings.ContainsAny(s, ".eE") {
		return "float"
	}
	return "long"
}

// fields is what a client said of a field in the mapping.
func (h *Doc) fields(name string) any {
	v := any(h.Mapping)
	for _, k := range strings.Split(name, ".") {
		v = web.At(v, "properties", k)
	}
	return v
}

// of is what a hit has in a field, whose name may end in .keyword.
func (h *Doc) of(name string) ([]any, string) {
	switch name {
	case "_id":
		return []any{h.ID}, "keyword"
	case "_index":
		return []any{h.Index}, "keyword"
	}
	l := values(h.Source, strings.TrimSuffix(name, ".keyword"))
	if len(l) == 0 {
		return nil, h.kind(name, nil)
	}
	return l, h.kind(name, l[0])
}

// tokens is a field as it is in the index.
func (h *Doc) tokens(name string) []string {
	if l, ok := h.words[name]; ok {
		return l
	}
	var out []string
	l, kind := h.of(name)
	for _, v := range l {
		if s := plainText(v); kind == "text" {
			out = append(out, analyse(s)...)
		} else {
			out = append(out, s)
		}
	}
	if h.words == nil {
		h.words = map[string][]string{}
	}
	h.words[name] = out
	return out
}

// names are the fields that a document has, those that a pattern asks for.
func (h *Doc) names(pattern string) (out []string) {
	if !strings.Contains(pattern, "*") {
		return []string{pattern}
	}
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch t := v.(type) {
		case web.O:
			for i := 0; i+1 < len(t) && len(out) < 64; i += 2 {
				walk(t[i+1], strings.TrimPrefix(at+"."+fmt.Sprint(t[i]), "."))
			}
		case []any:
			for _, x := range t[:min(len(t), 1)] {
				walk(x, at)
			}
		default:
			if ok, _ := path.Match(pattern, at); ok {
				out = append(out, at)
			}
		}
	}
	walk(h.Source, "")
	return out
}

// Test says whether a document fits, and how well.
type Test func(h *Doc) (bool, float32)

// Query is one as it is worked out: first every document is counted, for how rare the words are, then those that fit are
// given their scores.
type Query struct {
	now      time.Time
	counting bool
	parts    int // what there is to look for: words, and patterns ten times
	seen     int // documents that aggregations looked at
	buckets  int

	// Room is asked before something of n bytes is kept, and every so often with 0 by what computes: whether there is
	// memory for it, and time.
	Room func(n int) bool
}

// What a query may ask for. With it a query over 10,000 documents ends within a second or so.
const (
	maxParts = 200
	maxSeen  = 2_000_000

	maxBuckets = 65536 // Elasticsearch's own
	bucketCost = 450   // one, with its place in the answer
)

// room is the error of a query that may not go on.
func (q *Query) room(n int) error {
	if q.Room == nil || q.Room(n) {
		return nil
	}
	return &Fault{"circuit_breaking_exception", "[parent] Data too large, data for [<reused_arrays>] would be [1073741824/1gb], which is larger than the limit of [1020054732/972.7mb]"}
}

// Parts is how much there is to look for in each document.
func (q *Query) Parts() int { return q.parts }

type counts struct {
	docs, words int
	with        map[string]int
}

// bm25 is Lucene's score, to the last digit: it counts in 32 bits.
func (c *counts) bm25(word string, freq, length int, norms bool) float32 {
	n, df := float64(c.docs), float64(c.with[word])
	weight := float32(2.2) * float32(math.Log(1+(n-df+0.5)/(df+0.5)))
	inverse := 1 / float32(1.2)
	if norms && c.words > 0 {
		inverse = 1 / (1.2 * (0.25 + 0.75*float32(length)/float32(float64(c.words)/n)))
	}
	return weight - weight/(1+float32(freq)*inverse)
}

// has looks for words in a field, all of them or any. near wants them one after the other.
func (q *Query) has(field string, words func(h *Doc, name string) []string, all, near bool) Test {
	seen := map[string]*counts{}
	return func(h *Doc) (bool, float32) {
		var best float32
		fits := false
		for _, name := range h.names(field) {
			have, want := h.tokens(name), words(h, name)
			c := seen[name]
			if c == nil {
				if len(seen) >= 256 {
					continue
				}
				c = &counts{with: map[string]int{}}
				seen[name] = c
			}
			if q.counting && len(have) > 0 {
				c.docs++
				c.words += len(have)
			}
			_, kind := h.of(name)
			hits, score := 0, float32(0)
			for _, w := range want {
				n := 0
				for _, x := range have {
					if x == w {
						n++
					}
				}
				if n == 0 {
					continue
				}
				if hits++; q.counting {
					c.with[w]++
				} else if kind == "text" || kind == "keyword" {
					score += c.bm25(w, n, len(have), kind == "text")
				} else {
					score++
				}
			}
			if len(want) == 0 || hits == 0 || (all || near) && hits < len(want) || near && !follows(have, want) {
				continue
			}
			fits, best = true, max(best, score)
		}
		return fits, best
	}
}

func follows(have, want []string) bool {
	for i := 0; i+len(want) <= len(have); i++ {
		if slices.Equal(have[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

// some fits when a value of a field does, by a rule that gives no score.
func some(field string, ok func(v any, kind string) bool) Test {
	return func(h *Doc) (bool, float32) {
		for _, name := range h.names(field) {
			l, kind := h.of(name)
			for _, v := range l {
				if ok(v, kind) {
					return true, 1
				}
			}
		}
		return false, 0
	}
}

// pattern fits a wildcard, a prefix or an expression to the words of a field.
func (q *Query) pattern(field, expr string) (Test, error) {
	re, err := rxsize.Compile("^(?s:" + expr + ")$")
	if q.parts += 10; err != nil || len(expr) > 1000 || q.parts > maxParts {
		return nil, &Fault{"query_shard_exception", "failed to create query: " + event.Cut(expr, 200)}
	}
	return func(h *Doc) (bool, float32) {
		for _, name := range h.names(field) {
			if slices.ContainsFunc(h.tokens(name), func(s string) bool { return re.MatchString(rxsize.Within(re, s)) }) {
				return true, 1
			}
		}
		return false, 0
	}, nil
}

func wild(s string) string {
	return strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(s))
}

// between compares with the bounds of a range: numbers, dates or words.
func (q *Query) between(bounds map[string]any) func(v any, kind string) bool {
	return func(v any, kind string) bool {
		for op, b := range bounds {
			var c int
			x, isNum := Number(v)
			y, okNum := Number(b)
			if s, ok := b.(string); ok && isNum {
				f, err := strconv.ParseFloat(s, 64)
				y, okNum = f, err == nil
			}
			s, _ := v.(string)
			at, isDate := date(s, q.now)
			switch {
			case isNum:
				if c = cmp.Compare(x, y); !okNum {
					return false
				}
			case kind == "date" && isDate:
				to, ok := date(plainText(b), q.now)
				if okNum {
					to, ok = time.UnixMilli(int64(y)), true
				}
				if c = at.Compare(to); !ok {
					return false
				}
			default:
				c = strings.Compare(s, plainText(b))
			}
			if op == "gt" && c <= 0 || op == "gte" && c < 0 || op == "lt" && c >= 0 || op == "lte" && c > 0 {
				return false
			}
		}
		return true
	}
}

func every(*Doc) (bool, float32) { return true, 1 }
func never(*Doc) (bool, float32) { return false, 0 }

// all adds up tests of which each must fit.
func all(l []Test) Test {
	if len(l) == 1 {
		return l[0]
	}
	return func(h *Doc) (bool, float32) {
		fits, sum := true, float32(0)
		for _, t := range l { // each of them, as the words are counted here
			ok, s := t(h)
			fits, sum = fits && ok, sum+s
		}
		return fits, sum
	}
}

// atLeast adds up those that fit, of which there must be so many.
func atLeast(l []Test, least int) Test {
	return func(h *Doc) (bool, float32) {
		n, sum := 0, float32(0)
		for _, t := range l {
			if ok, s := t(h); ok {
				n, sum = n+1, sum+s
			}
		}
		return n >= least, sum
	}
}

func not(t Test) Test { return func(h *Doc) (bool, float32) { ok, _ := t(h); return !ok, 0 } }

var tooMany = &Fault{"too_many_nested_clauses", "Query contains too many nested clauses; maxClauseCount is set to 4096"}

// clause is a field and what is said of it, long or short.
func clause(v any, key string) (field string, val any, more web.O) {
	o, _ := v.(web.O)
	for i := 0; i+1 < len(o); i += 2 {
		if k, _ := o[i].(string); k != "boost" && k != "_name" {
			field, val = k, o[i+1]
			break
		}
	}
	if m, ok := val.(web.O); ok {
		return field, m.Get(key), m
	}
	return field, val, nil
}

// compile makes a Test of Elasticsearch's query language.
func (q *Query) compile(v any, depth int) (Test, error) {
	if q.parts++; q.parts > maxParts || depth > 20 {
		return nil, tooMany
	}
	o, ok := v.(web.O)
	if !ok || len(o) < 2 {
		return nil, &Fault{"illegal_argument_exception", "query malformed, empty clause found"}
	}
	kind, _ := o[0].(string)
	body := o[1]
	words := func(s string) func(*Doc, string) []string {
		split := analyse(s)
		q.parts += len(split)
		return func(h *Doc, name string) []string {
			if _, k := h.of(name); k != "text" {
				return []string{s}
			}
			return split
		}
	}
	whole := func(s string) func(*Doc, string) []string { return func(*Doc, string) []string { return []string{s} } }
	switch kind {
	case "match_all":
		return every, nil
	case "match_none":
		return never, nil
	case "match", "match_phrase", "match_phrase_prefix", "match_bool_prefix":
		f, val, more := clause(body, "query")
		return q.has(f, words(plainText(val)), strings.EqualFold(web.Str(more, "operator"), "and"), strings.HasPrefix(kind, "match_phrase")), nil
	case "multi_match":
		var l []Test
		names := web.Strs(body, "fields")
		if len(names) == 0 {
			names = []string{"*"}
		}
		for _, f := range names[:min(len(names), 16)] {
			f, _, _ = strings.Cut(f, "^")
			l = append(l, q.has(f, words(plainText(web.At(body, "query"))), strings.EqualFold(web.Str(body, "operator"), "and"), web.Str(body, "type") == "phrase"))
		}
		return best(l), nil
	case "term":
		f, val, _ := clause(body, "value")
		return q.has(f, whole(plainText(val)), true, false), nil
	case "terms":
		f, val, _ := clause(body, "")
		l, _ := val.([]any)
		want := map[string]bool{}
		for _, x := range l[:min(len(l), 1024)] {
			want[plainText(x)] = true
		}
		return func(h *Doc) (bool, float32) {
			return slices.ContainsFunc(h.tokens(f), func(s string) bool { return want[s] }), 1
		}, nil
	case "ids":
		ids := map[string]bool{}
		for _, id := range web.Strs(body, "values") {
			ids[id] = true
		}
		return func(h *Doc) (bool, float32) { return ids[h.ID], 1 }, nil
	case "range":
		f, _, more := clause(body, "")
		b := map[string]any{}
		for i := 0; i+1 < len(more); i += 2 {
			if k, _ := more[i].(string); slices.Contains([]string{"gt", "gte", "lt", "lte"}, k) && more[i+1] != nil {
				b[k] = more[i+1]
			}
		}
		return some(f, q.between(b)), nil
	case "exists":
		return some(web.Str(body, "field"), func(any, string) bool { return true }), nil
	case "prefix":
		f, val, _ := clause(body, "value")
		return q.pattern(f, regexp.QuoteMeta(plainText(val))+".*")
	case "wildcard":
		f, val, more := clause(body, "value")
		if s := web.Str(more, "wildcard"); s != "" {
			val = s
		}
		return q.pattern(f, wild(plainText(val)))
	case "regexp":
		f, val, _ := clause(body, "value")
		return q.pattern(f, plainText(val))
	case "query_string", "simple_query_string":
		field := web.Str(body, "default_field")
		if l := web.Strs(body, "fields"); len(l) == 1 {
			field = l[0]
		}
		return q.Text(web.Str(body, "query"), field, strings.EqualFold(web.Str(body, "default_operator"), "and"))
	case "constant_score":
		t, err := q.compile(web.At(body, "filter"), depth+1)
		if err != nil {
			return nil, err
		}
		return func(h *Doc) (bool, float32) { ok, _ := t(h); return ok, 1 }, nil
	case "nested", "function_score":
		return q.compile(pick[any](web.At(body, "query") == nil, web.O{"match_all", web.O{}}, web.At(body, "query")), depth+1)
	case "bool":
		return q.boolean(body, depth)
	}
	return nil, &Fault{"parsing_exception", "unknown query [" + event.Cut(kind, 100) + "]"}
}

func best(l []Test) Test {
	return func(h *Doc) (bool, float32) {
		fits, top := false, float32(0)
		for _, t := range l {
			ok, s := t(h)
			fits, top = fits || ok, max(top, s)
		}
		return fits, top
	}
}

func (q *Query) boolean(body any, depth int) (Test, error) {
	part := func(name string) (l []Test, err error) {
		v := web.At(body, name)
		in, ok := v.([]any)
		if !ok && v != nil {
			in = []any{v}
		}
		for _, x := range in {
			t, err := q.compile(x, depth+1)
			if err != nil {
				return nil, err
			}
			l = append(l, t)
		}
		return l, nil
	}
	must, e1 := part("must")
	filter, e2 := part("filter")
	should, e3 := part("should")
	without, e4 := part("must_not")
	if err := cmp.Or(e1, e2, e3, e4); err != nil {
		return nil, err
	}
	for _, t := range filter {
		must = append(must, func(h *Doc) (bool, float32) { ok, _ := t(h); return ok, 0 })
	}
	for _, t := range without {
		must = append(must, not(t))
	}
	if len(should) > 0 {
		least := 0
		if len(must) == len(without) {
			least = 1
		}
		must = append(must, atLeast(should, web.Int(body, least, 0, 1000, "minimum_should_match")))
	}
	if len(must) == 0 {
		return every, nil
	}
	return all(must), nil
}

// lucene reads the query language of ?q=: words, "phrases", field:value, ranges, AND, OR, NOT, + and -, and brackets.
type lucene struct {
	q    *Query
	s    string
	and  bool
	deep int
}

// Text makes a Test of the query language of ?q=, where words without a field are looked for in all, or in the one given.
func (q *Query) Text(s, field string, and bool) (Test, error) {
	if field == "" {
		field = "*"
	}
	p := &lucene{q: q, s: s, and: and}
	t, err := p.list(field)
	if err == nil && p.s != "" {
		err = p.wrong()
	}
	return t, err
}

func (p *lucene) wrong() error {
	return &Fault{"query_shard_exception", "Failed to parse query [" + event.Cut(p.s, 200) + "]"}
}

func (p *lucene) space() { p.s = strings.TrimLeft(p.s, " \t\r\n") }

// word takes a word of the language if it is next.
func (p *lucene) word(w ...string) bool {
	for _, w := range w {
		if rest, ok := strings.CutPrefix(p.s, w); ok && (rest == "" || strings.ContainsAny(rest[:1], " (\"") || len(w) == 1) {
			p.s = rest
			p.space()
			return true
		}
	}
	return false
}

func (p *lucene) list(field string) (Test, error) {
	if p.deep++; p.deep > 20 {
		return nil, p.wrong()
	}
	defer func() { p.deep-- }()
	var must, may, no []Test
	joined := false
	for p.space(); p.s != "" && p.s[0] != ')'; p.space() {
		if p.q.parts++; p.q.parts > maxParts {
			return nil, p.wrong()
		}
		neg, plus := false, joined
		if p.word("NOT", "!", "-") {
			neg = true
		} else if p.word("+") {
			plus = true
		}
		t, err := p.one(field)
		if err != nil {
			return nil, err
		}
		p.space()
		joined = p.word("AND", "&&")
		or := !joined && p.word("OR", "||")
		switch {
		case neg:
			no = append(no, t)
		case plus || joined || p.and && !or:
			must = append(must, t)
		default:
			may = append(may, t)
		}
	}
	for _, t := range no {
		must = append(must, not(t))
	}
	if len(may) > 0 {
		must = append(must, atLeast(may, pick(len(must) == len(no), 1, 0)))
	}
	if len(must) == 0 {
		return never, nil
	}
	return all(must), nil
}

func (p *lucene) one(field string) (Test, error) {
	if p.word("(") {
		t, err := p.list(field)
		if err == nil && !p.word(")") {
			err = p.wrong()
		}
		return t, err
	}
	if p.s == "" {
		return nil, p.wrong()
	}
	if p.s[0] == '"' {
		s, rest, ok := strings.Cut(p.s[1:], `"`)
		if p.s = rest; !ok {
			return nil, p.wrong()
		}
		return p.q.compile(web.O{"match_phrase", web.O{field, s}}, 1)
	}
	if p.s[0] == '[' || p.s[0] == '{' {
		end := strings.IndexAny(p.s, "]}")
		if end < 0 {
			return nil, p.wrong()
		}
		from, to, ok := strings.Cut(p.s[1:end], " TO ")
		low, high := pick(p.s[0] == '[', "gte", "gt"), pick(p.s[end] == ']', "lte", "lt")
		if p.s = p.s[end+1:]; !ok {
			return nil, p.wrong()
		}
		b := map[string]any{}
		if from = strings.Trim(from, ` "`); from != "*" {
			b[low] = from
		}
		if to = strings.Trim(to, ` "`); to != "*" {
			b[high] = to
		}
		return some(field, p.q.between(b)), nil
	}
	for _, op := range []string{">=", "<=", ">", "<"} {
		if rest, ok := strings.CutPrefix(p.s, op); ok {
			p.s = rest
			return some(field, p.q.between(map[string]any{map[string]string{">=": "gte", "<=": "lte", ">": "gt", "<": "lt"}[op]: p.term()})), nil
		}
	}
	w := p.term()
	if strings.HasPrefix(p.s, ":") && w != "" {
		p.s = p.s[1:]
		if p.space(); w == "_exists_" {
			return p.q.compile(web.O{"exists", web.O{"field", p.term()}}, 1)
		}
		return p.one(w)
	}
	if w == "" { // a sign that means nothing here
		return nil, p.wrong()
	}
	w, _, _ = strings.Cut(w, "^")
	switch {
	case w == "*":
		return pick[Test](field == "*", every, some(field, func(any, string) bool { return true })), nil
	case strings.ContainsAny(w, "*?"):
		return p.q.pattern(field, wild(strings.ToLower(w)))
	}
	return p.q.compile(web.O{"match", web.O{field, strings.TrimRight(w, "~")}}, 1)
}

// term is a word up to a space or a sign.
func (p *lucene) term() string {
	var b strings.Builder
	for i := 0; ; i++ {
		if i >= len(p.s) || strings.IndexByte(" \t\r\n:()[]{}\"", p.s[i]) >= 0 {
			p.s = p.s[min(i, len(p.s)):]
			return b.String()
		}
		if p.s[i] == '\\' && i+1 < len(p.s) {
			i++
		}
		b.WriteByte(p.s[i])
	}
}

func pick[T any](is bool, a, b T) T {
	if is {
		return a
	}
	return b
}

// New is a query that is asked now.
func New(now time.Time) *Query { return &Query{now: now} }

// Compile makes a Test of what stands under "query". Nothing there is every document.
func (q *Query) Compile(v any) (Test, error) {
	if v == nil {
		return every, nil
	}
	t, err := q.compile(v, 0)
	if err == nil && q.parts > maxParts {
		err = tooMany
	}
	return t, err
}

// Run gives the documents that fit, with their scores.
func (q *Query) Run(docs iter.Seq[*Doc], fits Test) (out []*Doc) {
	q.counting = true
	for d := range docs {
		if ok, _ := fits(d); ok {
			out = append(out, d)
		}
	}
	q.counting = false
	for _, d := range out {
		_, d.Score = fits(d)
	}
	return out
}

// Order puts documents in the order that "sort" asks for, or the best first.
func (q *Query) Order(l []*Doc, by any) error {
	keys, ok := by.([]any)
	if !ok && by != nil {
		keys = []any{by}
	}
	if len(keys) == 0 {
		slices.SortStableFunc(l, func(a, b *Doc) int { return cmp.Compare(b.Score, a.Score) })
		return nil
	}
	keys = keys[:min(len(keys), 8)]
	down := make([]bool, len(keys))
	for i, k := range keys {
		name, _ := k.(string)
		if o, ok := k.(web.O); ok && len(o) > 1 {
			name, _ = o[0].(string)
			s, _ := o[1].(string)
			down[i] = strings.EqualFold(s+web.Str(o[1], "order"), "desc")
		} else if n, dir, ok := strings.Cut(name, ":"); ok {
			name, down[i] = n, dir == "desc"
		} else {
			down[i] = name == "_score"
		}
		known := len(l) == 0 || name == "_doc" || name == "_score"
		for n, d := range l {
			if err := q.room(40); err != nil {
				return err
			}
			var v any
			switch name {
			case "_score":
				v = Float(float64(d.Score), 32)
			case "_doc", "_shard_doc":
				v = n
			default:
				vals, kind := d.of(name)
				if len(vals) > 0 {
					known, v = true, vals[0]
				}
				if kind == "text" && v != nil {
					return fielddata(d, name)
				}
				if at, ok := date(plainText(v), q.now); ok && kind == "date" {
					v = at.UnixMilli()
				}
			}
			d.Sort = append(d.Sort, v)
		}
		if !known {
			return &Fault{"query_shard_exception", "No mapping found for [" + event.Cut(name, 100) + "] in order to sort on"}
		}
	}
	slices.SortStableFunc(l, func(a, b *Doc) int {
		for i := range keys {
			c := compare(a.Sort[i], b.Sort[i])
			if down[i] && a.Sort[i] != nil && b.Sort[i] != nil { // what has nothing there comes last either way
				c = -c
			}
			if c != 0 {
				return c
			}
		}
		return 0
	})
	return nil
}

func compare(a, b any) int {
	if a == nil || b == nil {
		return pick(a == nil, 1, 0) - pick(b == nil, 1, 0)
	}
	x, ok := Number(a)
	if y, ok2 := Number(b); ok && ok2 {
		return cmp.Compare(x, y)
	}
	return strings.Compare(plainText(a), plainText(b))
}

// Aggregate works out what stands under "aggs" over the documents that fit.
func (q *Query) Aggregate(v any, l []*Doc) (web.O, error) { return q.aggregate(v, l, 0) }

// Kind is the type of a field of a document, as the mapping of its index tells it.
func (h *Doc) Kind(name string) string { _, k := h.of(name); return k }

// aggregate works out the aggregations that are asked for over the documents that fit.
func (q *Query) aggregate(v any, l []*Doc, depth int) (web.O, error) {
	out := web.O{}
	asked, _ := v.(web.O)
	for i := 0; i+1 < len(asked); i += 2 {
		if err := q.room(256); err != nil {
			return nil, err
		}
		if q.seen += 1 + len(l); q.seen > maxSeen || depth > 6 {
			return nil, &Fault{"illegal_argument_exception", "Trying to create too many buckets"}
		}
		name, _ := asked[i].(string)
		def, _ := asked[i+1].(web.O)
		var sub any
		kind, body := "", any(nil)
		for j := 0; j+1 < len(def); j += 2 {
			switch k, _ := def[j].(string); k {
			case "aggs", "aggregations":
				sub = def[j+1]
			case "meta":
			default:
				kind, body = k, def[j+1]
			}
		}
		r, err := q.figure(kind, body, sub, l, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, name, r)
	}
	return out, nil
}

func fielddata(h *Doc, name string) error {
	return &Fault{"illegal_argument_exception", "Fielddata is disabled on [" + event.Cut(name, 100) + "] in [" + h.Index + "]. Text fields are not optimised for operations that require per-document field data like aggregations and sorting, so these operations are disabled by default. Please use a keyword field instead. Alternatively, set fielddata=true on [" + event.Cut(name, 100) + "] in order to load field data by uninverting the inverted index. Note that this can use significant memory."}
}

// Float writes a number as Java does.
func Float(f float64, bits int) web.Raw {
	s := strconv.FormatFloat(f, 'f', -1, bits)
	if a := math.Abs(f); a >= 1e7 || a > 0 && a < 1e-3 {
		s = strings.Replace(strconv.FormatFloat(f, 'E', -1, bits), "E+0", "E", 1)
		s = strings.Replace(strings.Replace(s, "E-0", "E-", 1), "E+", "E", 1)
		if !strings.Contains(s, ".") {
			s = strings.Replace(s, "E", ".0E", 1)
		}
		return web.Raw(s)
	}
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return web.Raw(s)
}

func (q *Query) figure(kind string, body, sub any, l []*Doc, depth int) (any, error) {
	field := web.Str(body, "field")
	type bucket struct {
		key  any
		name string
		hits []*Doc
	}
	var order []*bucket
	byKey := map[string]*bucket{}
	put := func(key any, name string, h *Doc) error {
		b := byKey[name]
		if b == nil {
			if err := q.room(250 + 2*len(name)); err != nil {
				return err
			}
			b = &bucket{key: key, name: name}
			byKey[name] = b
			order = append(order, b)
		}
		if n := len(b.hits); n == 0 || b.hits[n-1] != h {
			b.hits = append(b.hits, h)
		}
		return nil
	}
	show := func(b *bucket, o web.O) (web.O, error) {
		if q.buckets++; q.buckets > maxBuckets {
			return nil, &Fault{"too_many_buckets_exception", fmt.Sprintf("Trying to create too many buckets. Must be less than or equal to: [%d] but was [%d]. This limit can be set by changing the [search.max_buckets] cluster level setting.", maxBuckets, q.buckets)}
		}
		if err := q.room(bucketCost); err != nil {
			return nil, err
		}
		o = append(o, "doc_count", len(b.hits))
		if sub == nil {
			return o, nil
		}
		in, err := q.aggregate(sub, b.hits, depth+1)
		return append(o, in...), err
	}
	switch kind {
	case "min", "max", "avg", "sum", "stats", "value_count", "cardinality":
		n, sum, low, high := 0, 0.0, math.Inf(1), math.Inf(-1)
		seen := map[string]bool{}
		for _, h := range l {
			vals, k := h.of(field)
			for i, v := range vals {
				if k == "text" {
					return nil, fielddata(h, field)
				}
				if i%512 == 0 && q.room(0) != nil {
					return nil, q.room(0)
				}
				f, ok := Number(v)
				if at, is := date(plainText(v), q.now); k == "date" && is {
					f, ok = float64(at.UnixMilli()), true
				}
				if n++; ok {
					sum, low, high = sum+f, min(low, f), max(high, f)
				} else if kind != "value_count" && kind != "cardinality" {
					return nil, &Fault{"illegal_argument_exception", "Field [" + event.Cut(field, 100) + "] of type [" + k + "] is not supported for aggregation [" + kind + "]"}
				}
				if name := plainText(v); kind == "cardinality" && !seen[name] {
					if err := q.room(64 + len(name)); err != nil {
						return nil, err
					}
					seen[name] = true
				}
			}
		}
		num := func(f float64) any {
			if n == 0 {
				return nil
			}
			return Float(f, 64)
		}
		switch kind {
		case "value_count":
			return web.O{"value", n}, nil
		case "cardinality":
			return web.O{"value", len(seen)}, nil
		case "stats":
			return web.O{"count", n, "min", num(low), "max", num(high), "avg", num(sum / float64(n)), "sum", Float(sum, 64)}, nil
		case "sum":
			return web.O{"value", Float(sum, 64)}, nil
		}
		return web.O{"value", num(map[string]float64{"min": low, "max": high, "avg": sum / float64(max(n, 1))}[kind])}, nil
	case "terms":
		for _, h := range l {
			vals, k := h.of(field)
			for _, v := range vals {
				if k == "text" {
					return nil, fielddata(h, field)
				}
				if err := put(v, plainText(v), h); err != nil {
					return nil, err
				}
			}
		}
		slices.SortStableFunc(order, func(a, b *bucket) int {
			if d := len(b.hits) - len(a.hits); d != 0 {
				return d
			}
			x, ok := Number(a.key)
			if y, _ := Number(b.key); ok {
				return cmp.Compare(x, y)
			}
			return strings.Compare(a.name, b.name)
		})
		size, rest, buckets := web.Int(body, 10, 1, 1000, "size"), 0, web.A{}
		for i, b := range order {
			if i >= size {
				rest += len(b.hits)
				continue
			}
			o := web.O{"key", b.key}
			if t, ok := date(b.name, q.now); ok && !strings.HasPrefix(b.name, "now") {
				o = web.O{"key", t.UnixMilli(), "key_as_string", t.UTC().Format("2006-01-02T15:04:05.000Z")}
			}
			x, err := show(b, o)
			if err != nil {
				return nil, err
			}
			buckets = append(buckets, x)
		}
		return web.O{"doc_count_error_upper_bound", 0, "sum_other_doc_count", rest, "buckets", buckets}, nil
	case "date_histogram", "histogram":
		step, isNum := Number(web.At(body, "interval"))
		per := web.Str(body, "calendar_interval") + web.Str(body, "fixed_interval") + web.Str(body, "interval")
		for _, h := range l {
			vals, _ := h.of(field)
			for _, v := range vals {
				var err error
				if f, ok := Number(v); ok && isNum && step > 0 && kind == "histogram" {
					k := math.Floor(f/step) * step
					err = put(k, fmt.Sprintf("%030.6f", k), h)
				} else if t, ok := date(plainText(v), q.now); ok && kind == "date_histogram" {
					err = put(floor(t.UTC(), per), floor(t.UTC(), per).Format(time.RFC3339), h)
				}
				if err != nil {
					return nil, err
				}
			}
		}
		slices.SortFunc(order, func(a, b *bucket) int { return strings.Compare(a.name, b.name) })
		buckets := web.A{}
		for _, b := range order[:min(len(order), 1000)] {
			o := web.O{"key", b.key}
			if t, ok := b.key.(time.Time); ok {
				o = web.O{"key_as_string", t.Format("2006-01-02T15:04:05.000Z"), "key", t.UnixMilli()}
			} else if f, ok := b.key.(float64); ok {
				o = web.O{"key", Float(f, 64)}
			}
			x, err := show(b, o)
			if err != nil {
				return nil, err
			}
			buckets = append(buckets, x)
		}
		return web.O{"buckets", buckets}, nil
	case "filter", "global":
		b := &bucket{hits: l}
		if kind == "filter" {
			t, err := q.compile(body, depth+1)
			if err != nil {
				return nil, err
			}
			b.hits = nil
			for _, h := range l {
				if err := q.room(8); err != nil {
					return nil, err
				}
				if ok, _ := t(h); ok {
					b.hits = append(b.hits, h)
				}
			}
		}
		return show(b, web.O{})
	}
	return nil, &Fault{"parsing_exception", "Unknown aggregation type [" + event.Cut(kind, 100) + "]"}
}

// floor is the beginning of the interval that a moment is in.
func floor(t time.Time, per string) time.Time {
	switch per {
	case "month", "1M":
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	case "year", "1y":
		return time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
	case "week", "1w":
		return t.Truncate(24*time.Hour).AddDate(0, 0, -(int(t.Weekday())+6)%7)
	case "hour", "1h":
		return t.Truncate(time.Hour)
	case "minute", "1m":
		return t.Truncate(time.Minute)
	}
	if d, err := time.ParseDuration(per); err == nil && d > 0 {
		return t.Truncate(d)
	}
	return t.Truncate(24 * time.Hour)
}
