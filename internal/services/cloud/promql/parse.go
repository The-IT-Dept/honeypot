// Package promql answers queries as Prometheus 3 does: the same errors for the same mistakes, to the byte, and the usual
// operators and functions over series that somebody else holds.
package promql

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/rxsize"
)

type kind int

const (
	eof kind = iota
	ident
	metricIdent
	word // a keyword: by, on, offset
	text
	number // or a duration, in seconds
	oper
	bad // the token's text is what is wrong with it
)

type token struct {
	kind
	s          string // lower case for a keyword or an operator
	raw        string // of a text, with its quotes
	v          float64
	unit       bool // a duration
	start, end int
}

var (
	keywords    = strings.Fields("and or unless atan2 by without on ignoring group_left group_right bool offset")
	aggregators = strings.Fields("sum avg count min max group stddev stdvar topk bottomk count_values quantile limitk limit_ratio")
	units       = []struct {
		s string
		v float64
	}{{"ms", 0.001}, {"y", 365 * 86400}, {"w", 7 * 86400}, {"d", 86400}, {"h", 3600}, {"m", 60}, {"s", 1}}
)

// describe is what an error calls the token.
func (t token) describe() string {
	switch t.kind {
	case eof:
		return "end of input"
	case ident:
		return "identifier " + quoted(t.s)
	case metricIdent:
		return "metric identifier " + quoted(t.s)
	case text:
		return "string " + quoted(t.raw)
	case number:
		return map[bool]string{true: "duration ", false: "number "}[t.unit] + quoted(t.s)
	case word:
		switch {
		case slices.Contains(aggregators, t.s):
			return "<aggr:" + t.s + ">"
		case slices.Contains(keywords[:4], t.s):
			return "<op:" + t.s + ">"
		}
		return "<" + t.s + ">"
	case oper:
		if strings.Contains("(){}[],:=", t.s) {
			return strconv.Quote(t.s)
		}
		return "<op:" + t.s + ">"
	}
	return t.s
}

func quoted(s string) string {
	if len(s) > 10 {
		return fmt.Sprintf("%.10q...", s)
	}
	return strconv.Quote(s)
}

// syntax is an error at a place in the query.
type syntax struct {
	at  int
	msg string
}

type parser struct {
	q        string
	at       int
	next     token
	braces   bool
	parens   int
	brackets bool
	depth    int
	unknown  bool // it asks for something that only we do not know
}

func (p *parser) fail(at int, format string, args ...any) {
	panic(syntax{at, fmt.Sprintf(format, args...)})
}

// unexpected is the usual complaint about the next token.
func (p *parser) unexpected(where, want string) {
	if p.next.kind == bad {
		p.fail(p.next.start, "%s", p.next.s)
	}
	at := p.next.start
	if p.next.kind == eof {
		switch {
		case p.braces:
			p.fail(at, "unexpected end of input inside braces")
		case p.brackets && where == "":
			p.fail(at, "unclosed left bracket")
		case p.parens > 0:
			p.fail(at, "unclosed left parenthesis")
		}
	}
	s := "unexpected " + p.next.describe()
	if where != "" {
		s += " in " + where
	}
	if want != "" {
		s += ", expected " + want
	}
	p.fail(at, "%s", s)
}

func letter(c rune) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func digit(c rune) bool  { return c >= '0' && c <= '9' }

// advance reads the next token.
func (p *parser) advance() {
	q := p.q
	for p.at < len(q) {
		if c := q[p.at]; c == '#' {
			if n := strings.IndexByte(q[p.at:], '\n'); n >= 0 {
				p.at += n
				continue
			}
			p.at = len(q)
		} else if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		} else {
			p.at++
		}
	}
	at := p.at
	set := func(k kind, end int) {
		p.at = end
		p.next = token{kind: k, s: q[at:end], start: at, end: end}
	}
	wrong := func(at int, format string, args ...any) {
		p.at = len(q)
		p.next = token{kind: bad, s: fmt.Sprintf(format, args...), start: at, end: len(q)}
	}
	if at >= len(q) {
		set(eof, at)
		return
	}
	c, _ := utf8.DecodeRuneInString(q[at:])
	peek := func(i int) byte {
		if at+i < len(q) {
			return q[at+i]
		}
		return 0
	}
	switch {
	case letter(c), c == ':' && !p.brackets && !p.braces:
		end := at
		for end < len(q) && (letter(rune(q[end])) || digit(rune(q[end])) || q[end] == ':' && !p.braces && !p.brackets) {
			end++
		}
		set(ident, end)
		low := strings.ToLower(p.next.s)
		switch {
		case p.braces:
		case slices.Contains(keywords, low), slices.Contains(aggregators, low):
			p.next.kind, p.next.s = word, low
		case low == "inf", low == "nan":
			p.next.kind = number
			p.next.v, _ = strconv.ParseFloat(low, 64)
		case strings.Contains(p.next.s, ":"):
			p.next.kind = metricIdent
		}
	case digit(c), c == '.' && digit(rune(peek(1))):
		p.number(at, set, wrong)
	case c == '"', c == '\'', c == '`':
		p.text(byte(c), at, set, wrong)
	case c == ')' && p.parens == 0 && !p.braces:
		wrong(at+1, "unexpected right parenthesis ')'")
	case c == ']' && !p.brackets && !p.braces:
		wrong(at, "unexpected right bracket ']'")
	case c == '!' && p.braces && peek(1) != '=' && peek(1) != '~':
		p.after(at, "unexpected character after '!' inside braces: %q", wrong)
	case p.braces && !strings.ContainsRune("=!,}", c):
		wrong(at, "unexpected character inside braces: %q", c)
	case !p.braces && c == '=' && peek(1) == '~':
		wrong(at, "unexpected character after '=': '~'")
	case !p.braces && c == '!' && peek(1) != '=':
		p.after(at, "unexpected character after '!': %q", wrong)
	case strings.Contains("== != <= >= =~ !~", q[at:min(at+2, len(q))]) && at+2 <= len(q) && c != ' ' && (!p.braces || q[at:at+2] != "=="):
		set(oper, at+2)
	case strings.ContainsRune("+-*/%^<>=(){[]},@:", c) && (p.braces || c != '}'):
		set(oper, at+1)
	default:
		wrong(at, "unexpected character: %q", c)
	}
}

// after complains about the character that follows a '!'.
func (p *parser) after(at int, format string, wrong func(int, string, ...any)) {
	c, _ := utf8.DecodeRuneInString(p.q[at+1:])
	if at+1 >= len(p.q) {
		c = -1 // as the real one has it at the end
	}
	wrong(at, format, c)
}

var (
	numeral  = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F_]+|(?:[0-9][0-9_]*)?(?:\.[0-9_]*)?(?:[eE][+-]?[0-9]*)?)`)
	duration = regexp.MustCompile(`^(?:[0-9]+y)?(?:[0-9]+w)?(?:[0-9]+d)?(?:[0-9]+h)?(?:[0-9]+m)?(?:[0-9]+s)?(?:[0-9]+ms)?`)
	part     = regexp.MustCompile(`([0-9]+)(ms|[ywdhms])`)
)

// Duration reads "5m" and "1h30m" as the API's parameters have it.
func Duration(s string) (float64, bool) {
	return seconds(s), s == "0" || s != "" && duration.FindString(s) == s
}

func seconds(s string) (v float64) {
	for _, m := range part.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.ParseFloat(m[1], 64)
		for _, u := range units {
			if u.s == m[2] {
				v += n * u.v
			}
		}
	}
	return v
}

func (p *parser) number(at int, set func(kind, int), wrong func(int, string, ...any)) {
	ends := func(n int) bool {
		if at+n >= len(p.q) {
			return true
		}
		c := rune(p.q[at+n])
		return !letter(c) && !digit(c) && c != '.'
	}
	if n := len(duration.FindString(p.q[at:])); n > 0 && ends(n) {
		set(number, at+n)
		p.next.v, p.next.unit = seconds(p.next.s), true
		return
	}
	n := len(numeral.FindString(p.q[at:]))
	v, err := strconv.ParseFloat(strings.ReplaceAll(p.q[at:at+n], "_", ""), 64)
	if strings.HasPrefix(strings.ToLower(p.q[at:at+n]), "0x") {
		var i int64
		i, err = strconv.ParseInt(strings.ReplaceAll(p.q[at+2:at+n], "_", ""), 16, 64)
		v = float64(i)
	}
	if err != nil && !math.IsInf(v, 0) || !ends(n) {
		if at+n < len(p.q) && p.q[at+n] == '.' {
			n++
		}
		wrong(at, "bad number or duration syntax: %q", p.q[at:at+n])
		return
	}
	set(number, at+n)
	p.next.v = v
}

func (p *parser) text(quote byte, at int, set func(kind, int), wrong func(int, string, ...any)) {
	q := p.q
	if quote == '`' {
		n := strings.IndexByte(q[at+1:], '`')
		if n < 0 {
			wrong(at, "unterminated raw string")
			return
		}
		set(text, at+n+2)
		p.next.s, p.next.raw = q[at+1:at+1+n], p.next.s
		return
	}
	var b strings.Builder
	for i := at + 1; i < len(q); {
		switch c := q[i]; c {
		case quote:
			set(text, i+1)
			p.next.s, p.next.raw = b.String(), p.next.s
			return
		case '\n':
			i = len(q)
		case '\\':
			r, multi, rest, err := strconv.UnquoteChar(q[i:], quote)
			if err != nil {
				if i+1 >= len(q) {
					wrong(at, "escape sequence not terminated")
				} else {
					e, _ := utf8.DecodeRuneInString(q[i+1:])
					wrong(at, "unknown escape sequence %#U", e)
				}
				return
			}
			if multi || r < utf8.RuneSelf {
				b.WriteRune(r)
			} else {
				b.WriteByte(byte(r))
			}
			i = len(q) - len(rest)
		default:
			b.WriteByte(c)
			i++
		}
	}
	wrong(at, "unterminated quoted string")
}

// valueType is what an expression is worth.
type valueType int

const (
	scalar valueType = iota
	vector
	matrix
	str
)

func (t valueType) String() string {
	return [...]string{"scalar", "instant vector", "range vector", "string"}[t]
}

// Matcher is one condition on a label.
type Matcher struct {
	Name, Op, Value string
	re              *regexp.Regexp
}

// Hits reports whether a label's value meets the condition; one that is not there is empty.
func (m Matcher) Hits(v string) bool {
	if m.re != nil {
		return m.re.MatchString(v) == (m.Op == "=~")
	}
	return (v == m.Value) == (m.Op == "=")
}

// pattern compiles a regular expression, which is always for the whole of a value.
func pattern(s string) (*regexp.Regexp, error) {
	if _, err := rxsize.Compile(s); err != nil {
		return nil, err // which names it as it was written
	}
	return rxsize.Compile("^(?s:" + s + ")$")
}

type expr struct {
	op         string // of a binary or unary one; the name of a function or an aggregation; "" for a leaf or parentheses
	what       int    // one of the constants below
	t          valueType
	v          float64
	s          string
	args       []*expr
	match      []Matcher
	window     float64 // of a range, or a subquery with step
	step       float64
	offset     float64
	at         *float64
	whole      string // "start" or "end" after @
	moved      bool
	by         []string // of an aggregation, or on()
	without    bool     // or ignoring()
	on         bool     // one of the two was said
	group      string   // group_left or group_right
	include    []string
	boolean    bool
	start, end int
}

const (
	leaf = iota
	selector
	paren
	unary
	binary
	call
	aggregate
	subquery
)

const deepest = 60

// errUnknown is for what the real one would understand.
var errUnknown = errors.New("query timed out in expression evaluation")

// parse reads a query.
func parse(q string) (e *expr, err error) {
	p := &parser{q: q}
	defer func() {
		switch x := recover().(type) {
		case nil:
		case syntax:
			err = fmt.Errorf("%s: parse error: %s", p.place(x.at), x.msg)
		case error:
			if !errors.Is(x, errUnknown) {
				panic(x)
			}
			err = x // deeper than anybody means it
		default:
			panic(x)
		}
	}()
	if strings.TrimSpace(q) == "" {
		return nil, errors.New("unknown position: parse error: no expression found in input")
	}
	p.advance()
	if p.next.kind == eof {
		p.fail(0, "no expression found in input")
	}
	e = p.expression(0)
	if p.next.kind != eof {
		p.unexpected("", "")
	}
	p.check(e)
	if p.unknown {
		return nil, errUnknown
	}
	return e, nil
}

func (p *parser) place(at int) string {
	line, last := 1+strings.Count(p.q[:min(at, len(p.q))], "\n"), strings.LastIndexByte(p.q[:min(at, len(p.q))], '\n')
	return fmt.Sprintf("%d:%d", line, at-last)
}

func (p *parser) is(s string) bool {
	return (p.next.kind == oper || p.next.kind == word) && p.next.s == s
}

var levels = map[string]int{"or": 1, "and": 2, "unless": 2, "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3, "+": 4, "-": 4, "*": 5, "/": 5, "%": 5, "atan2": 5, "^": 6}

func (p *parser) expression(above int) *expr {
	if p.depth++; p.depth > deepest {
		panic(errUnknown)
	}
	defer func() { p.depth-- }()
	l := p.operand()
	for {
		n, op := 0, p.next
		if op.kind == oper || op.kind == word {
			n = levels[op.s]
		}
		if n <= above {
			return l
		}
		p.advance()
		e := &expr{what: binary, op: op.s, start: l.start, v: float64(op.start)}
		if p.is("bool") {
			if e.boolean = true; levels[op.s] != 3 {
				p.fail(op.start, "bool modifier can only be used on comparison operators")
			}
			p.advance()
		}
		if p.is("on") || p.is("ignoring") {
			e.on, e.without = true, p.is("ignoring")
			p.advance()
			e.by = p.labels()
			if p.is("group_left") || p.is("group_right") {
				e.group = p.next.s
				if p.advance(); p.is("(") {
					e.include = p.labels()
				}
			}
		}
		right := n
		if op.s == "^" {
			right = n - 1
		}
		r := p.expression(right)
		e.args, e.end = []*expr{l, r}, r.end
		l = e
	}
}

func (p *parser) labels() (l []string) {
	if !p.is("(") {
		p.unexpected("grouping opts", `"("`)
	}
	p.parens++
	p.advance()
	for !p.is(")") {
		if p.next.kind != ident && p.next.kind != word && p.next.kind != text {
			p.unexpected("grouping opts", "label")
		}
		l = append(l, p.q[p.next.start:p.next.end])
		if p.advance(); p.is(",") {
			p.advance()
		} else if !p.is(")") {
			p.unexpected("grouping opts", `"," or ")"`)
		}
	}
	p.parens--
	p.advance()
	return l
}

func (p *parser) operand() *expr {
	t := p.next
	var e *expr
	switch {
	case p.is("-"), p.is("+"):
		p.advance()
		x := p.expression(5) // it binds as * does, and ^ more
		if x.what == leaf && x.t == scalar {
			if x.start = t.start; t.s == "-" {
				x.v = -x.v
			}
			return x
		}
		return &expr{what: unary, op: t.s, args: []*expr{x}, start: t.start, end: x.end}
	case p.is("("):
		p.parens++
		p.advance()
		x := p.expression(0)
		if !p.is(")") {
			p.unexpected("", "")
		}
		e = &expr{what: paren, args: []*expr{x}, start: t.start, end: p.next.end}
		p.parens--
		p.advance()
	case t.kind == number:
		e = &expr{v: t.v, t: scalar, start: t.start, end: t.end}
		p.advance()
	case t.kind == text:
		e = &expr{s: t.s, t: str, start: t.start, end: t.end}
		p.advance()
	case p.is("{"):
		e = p.matchers("", t)
	case t.kind == ident, t.kind == metricIdent, t.kind == word && !slices.Contains([]string{"bool", "on", "ignoring", "group_left", "group_right", "atan2"}, t.s):
		p.advance()
		switch {
		case t.kind == word && slices.Contains(aggregators, t.s) && (p.is("(") || p.is("by") || p.is("without")):
			e = p.aggregation(t)
		case t.kind == ident && p.is("("):
			e = p.function(t)
		default:
			e = p.matchers(p.q[t.start:t.end], t)
		}
	default:
		p.unexpected("", "")
	}
	return p.suffix(e)
}

func (p *parser) aggregation(t token) *expr {
	e := &expr{what: aggregate, op: t.s, start: t.start, t: vector}
	group := func() {
		e.on, e.without = true, p.is("without")
		p.advance()
		e.by = p.labels()
	}
	if !p.is("(") {
		if group(); !p.is("(") {
			p.unexpected("aggregation", "")
		}
	}
	p.arguments(e)
	if !e.on && (p.is("by") || p.is("without")) {
		group()
		e.end = p.at
	}
	return e
}

func (p *parser) function(t token) *expr {
	e := &expr{what: call, op: t.s, start: t.start}
	if f, ok := functions[t.s]; !ok {
		p.fail(t.start, "unknown function with name %q", t.s)
	} else if f.experimental {
		p.fail(t.start, "function %q is not enabled", t.s)
	}
	p.arguments(e)
	return e
}

func (p *parser) arguments(e *expr) {
	p.parens++
	p.advance()
	for !p.is(")") {
		if e.args = append(e.args, p.expression(0)); p.is(",") {
			if p.advance(); p.is(")") {
				p.unexpected("", "")
			}
		} else if !p.is(")") {
			p.unexpected("", "")
		}
	}
	e.end = p.next.end
	p.parens--
	p.advance()
}

// matchers reads what stands in braces after a name, if anything does.
func (p *parser) matchers(name string, t token) *expr {
	e := &expr{what: selector, t: vector, start: t.start, end: t.end, s: name}
	metric := func(s string) {
		if name != "" {
			p.fail(t.start, "metric name must not be set twice: %q or %q", name, s)
		}
		name = s
		e.match = append(e.match, Matcher{Name: "__name__", Op: "=", Value: s})
	}
	if p.is("{") {
		p.braces = true
		p.advance()
		for !p.is("}") {
			l := p.next
			if l.kind != ident && l.kind != text {
				p.unexpected("label matching", `identifier or "}"`)
			}
			p.advance()
			if l.kind == text && (p.is(",") || p.is("}")) {
				metric(l.s)
			} else {
				op := p.next
				if op.kind != oper || !slices.Contains([]string{"=", "!=", "=~", "!~"}, op.s) {
					p.unexpected("label matching", "label matching operator")
				}
				if p.advance(); p.next.kind != text {
					p.unexpected("label matching", "string")
				}
				m := Matcher{Name: l.s, Op: op.s, Value: p.next.s}
				if strings.HasSuffix(op.s, "~") {
					var err error
					if m.re, err = pattern(m.Value); err != nil {
						p.fail(l.start, "%s", err)
					}
				}
				if m.Name == "__name__" && m.Op == "=" && name != "" {
					metric(m.Value)
				}
				e.match = append(e.match, m)
				p.advance()
			}
			if p.is(",") {
				p.advance()
			} else if !p.is("}") {
				p.unexpected("label matching", `"," or "}"`)
			}
		}
		e.end, p.braces = p.next.end, false
		p.advance()
	}
	if e.s != "" {
		e.match = append(e.match, Matcher{Name: "__name__", Op: "=", Value: e.s})
	}
	if !slices.ContainsFunc(e.match, func(m Matcher) bool { return !m.Hits("") }) {
		p.fail(e.start, "vector selector must contain at least one non-empty matcher")
	}
	return e
}

// suffix reads a range, a subquery, offset and @.
func (p *parser) suffix(e *expr) *expr {
	length := func() float64 {
		at, sign := p.next.start, 1.0
		if p.is("-") {
			sign = -1
			p.advance()
		}
		if p.next.kind != number {
			p.unexpected("duration expression", "")
		}
		v := sign * p.next.v
		if v <= 0 {
			p.fail(at, "duration must be greater than 0")
		}
		p.advance()
		return v
	}
	for {
		switch {
		case p.is("["):
			open := p.next.start
			p.brackets = true
			p.advance()
			v := length()
			if p.is(":") {
				s := &expr{what: subquery, t: matrix, args: []*expr{e}, window: v, start: e.start}
				if p.advance(); !p.is("]") {
					s.step = length()
				}
				e = s
			} else if e.what != selector || e.window > 0 {
				if p.is("]") {
					p.fail(open, "ranges only allowed for vector selectors")
				}
			} else {
				if e.moved {
					p.fail(open, "no offset modifiers allowed before range")
				}
				e.window, e.t = v, matrix
			}
			if !p.is("]") {
				p.unexpected("", "")
			}
			e.end, p.brackets = p.next.end, false
			p.advance()
		case p.is("offset"):
			p.advance()
			sign := 1.0
			if p.is("-") || p.is("+") {
				sign = map[string]float64{"-": -1, "+": 1}[p.next.s]
				p.advance()
			}
			if p.next.kind != number {
				p.unexpected("offset", "number, duration, or step()")
			}
			if e.what != selector && e.what != subquery {
				p.fail(e.start, "offset modifier must be preceded by an instant vector selector or range vector selector or a subquery")
			}
			if e.moved {
				p.fail(e.start, "offset may not be set multiple times")
			}
			e.offset, e.moved, e.end = sign*p.next.v, true, p.next.end
			p.advance()
		case p.is("@"):
			p.advance()
			var at *float64
			whole := ""
			switch t := p.next; {
			case t.kind == ident && (t.s == "start" || t.s == "end"):
				whole = t.s
				p.advance()
				if !p.is("(") {
					p.unexpected("@", "timestamp")
				}
				p.parens++
				p.advance()
				if !p.is(")") {
					p.unexpected("@", "timestamp")
				}
				p.parens--
			case p.is("-"), t.kind == number:
				sign := 1.0
				if p.is("-") {
					sign = -1
					p.advance()
				}
				if p.next.kind != number {
					p.unexpected("@", "timestamp")
				}
				v := sign * p.next.v
				at = &v
			default:
				p.unexpected("@", "timestamp")
			}
			if e.what != selector && e.what != subquery {
				p.fail(e.start, "@ modifier must be preceded by an instant vector selector or range vector selector or a subquery")
			}
			if e.at != nil || e.whole != "" {
				p.fail(e.start, "@ <timestamp> may not be set multiple times")
			}
			e.at, e.whole, e.end = at, whole, p.next.end
			p.advance()
		default:
			return e
		}
	}
}

// check finds the types, and what does not go together.
func (p *parser) check(e *expr) valueType {
	want := func(x *expr, t valueType, where string) {
		if got := p.check(x); got != t {
			p.fail(x.start, "expected type %s in %s, got %s", t, where, got)
		}
	}
	switch e.what {
	case paren:
		e.t = p.check(e.args[0])
	case unary:
		if e.t = p.check(e.args[0]); e.t != scalar && e.t != vector {
			p.fail(e.start, "unary expression only allowed on expressions of type scalar or instant vector, got %q", e.t)
		}
	case subquery:
		if t := p.check(e.args[0]); t != vector {
			p.fail(e.start, "subquery is only allowed on instant vector, got %s instead", t)
		}
	case aggregate:
		param, n := scalar, 1
		switch e.op {
		case "topk", "bottomk", "quantile":
			n = 2
		case "count_values":
			param, n = str, 2
		case "limitk", "limit_ratio":
			p.fail(e.start, "%s() is experimental and must be enabled with --enable-feature=promql-experimental-functions", e.op)
		}
		switch {
		case len(e.args) == 0:
			p.fail(e.start, "no arguments for aggregate expression provided")
		case len(e.args) != n:
			p.fail(e.start, "wrong number of arguments for aggregate expression provided, expected %d, got %d", n, len(e.args))
		}
		want(e.args[n-1], vector, "aggregation expression")
		if n > 1 {
			want(e.args[0], param, "aggregation parameter")
		}
	case call:
		f := functions[e.op]
		most := len(f.args)
		switch n := len(e.args); {
		case f.optional == 0 && n != most:
			p.fail(e.start, "expected %d argument(s) in call to %q, got %d", most, e.op, n)
		case n < most-f.optional:
			p.fail(e.start, "expected at least %d argument(s) in call to %q, got %d", most-f.optional, e.op, n)
		case f.optional > 0 && n > most:
			p.fail(e.start, "expected at most %d argument(s) in call to %q, got %d", most, e.op, n)
		}
		for i, a := range e.args {
			want(a, f.args[i], fmt.Sprintf("call to function %q", e.op))
		}
		if e.t = f.gives; f.run == nil {
			p.unknown = true
		}
	case binary:
		l, r := e.args[0], e.args[1]
		lt, rt := p.check(l), p.check(r)
		for i, t := range []valueType{lt, rt} {
			if t != scalar && t != vector {
				p.fail(e.args[i].start, "binary expression must contain only scalar and instant vector types")
			}
		}
		n := levels[e.op]
		switch both := lt == scalar && rt == scalar; {
		case both && n == 3 && !e.boolean:
			p.fail(int(e.v), "comparisons between scalars must use BOOL modifier")
		case n < 3 && (lt == scalar || rt == scalar):
			p.fail(e.start, "set operator %q not allowed in binary scalar expression", e.op)
		case (lt == scalar || rt == scalar) && e.on && len(e.by) > 0:
			p.fail(e.start, "vector matching only allowed between instant vectors")
		case both:
			e.t = scalar
		default:
			e.t = vector
		}
		if n < 3 && e.group != "" {
			p.fail(e.start, "no grouping allowed for %q operation", e.op)
		}
	}
	return e.t
}
