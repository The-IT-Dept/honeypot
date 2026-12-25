// Package jmes is as much of JMESPath, the language of the --query of Amazon's command line, as people write on one.
// Values are made of web.O, web.A, strings, numbers, booleans and nil.
package jmes

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// reader is a query being read. An expression is a function from a value to another.
type reader struct {
	s     string
	i     int
	depth int
	work  int // members looked at so far
}

// maxWork is how many members a query may look at: one of a few letters can double what it has with each of them.
const maxWork = 1 << 20

type tooLong struct{}

func (q *reader) spend(n int) {
	if q.work += n; q.work > maxWork {
		panic(tooLong{})
	}
}

// json writes a value for a comparison, having counted what is in it.
func (q *reader) json(v any) string {
	q.count(v)
	return web.Compact.JSON(v)
}

func (q *reader) count(v any) {
	q.spend(1)
	switch t := v.(type) {
	case web.O:
		for i := 1; i < len(t); i += 2 {
			q.count(t[i])
		}
	case web.A:
		for _, x := range t {
			q.count(x)
		}
	case string:
		q.spend(len(t) / 64)
	}
}

type path func(v any) any

var errQuery = errors.New("bad query")

// step is a piece of a path. What follows one that opens a list is asked of each of its members, up to the next [], which
// makes one list of what came of that.
type step struct {
	f           path
	opens, flat bool
}

// walk goes along a path from v.
func (q *reader) walk(l []step, v any) any {
	for i := 0; i < len(l); i++ {
		q.spend(1)
		if !l[i].opens {
			v = l[i].f(v)
			continue
		}
		list, ok := l[i].f(v).(web.A)
		if !ok {
			v = nil
			continue
		}
		end := i + 1
		for end < len(l) && !l[end].flat {
			end++
		}
		q.spend(len(list))
		out := web.A{}
		for _, x := range list {
			if y := q.walk(l[i+1:end], x); y != nil {
				out = append(out, y)
			}
		}
		v, i = out, end-1
	}
	return v
}

// Query runs a query over v. The error says where it is wrong.
func Query(s string, v any) (out any, err error) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case tooLong:
			out, err = nil, errQuery
		default:
			panic(e)
		}
	}()
	if len(s) > 4096 {
		return nil, errQuery
	}
	q := &reader{s: s}
	f, err := q.pipe()
	if q.space(); err != nil || q.i < len(q.s) {
		return nil, fmt.Errorf("Bad value for --query %s: Unknown token %s", s, q.s[min(q.i, len(q.s)):min(q.i+1, len(q.s))]) //nolint:staticcheck // that is how it is said there
	}
	out = f(v)
	q.count(out)
	return out, nil
}

func (q *reader) space() {
	for q.i < len(q.s) && strings.IndexByte(" \t\n", q.s[q.i]) >= 0 {
		q.i++
	}
}

func (q *reader) eat(s string) bool {
	q.space()
	if strings.HasPrefix(q.s[q.i:], s) {
		q.i += len(s)
		return true
	}
	return false
}

func (q *reader) peek(s string) bool { q.space(); return strings.HasPrefix(q.s[q.i:], s) }

func (q *reader) pipe() (path, error) {
	if q.depth++; q.depth > 40 {
		return nil, errQuery
	}
	defer func() { q.depth-- }()
	f, err := q.or()
	for err == nil && !q.peek("||") && q.eat("|") {
		var g path
		h := f
		g, err = q.or()
		f = func(v any) any { return g(h(v)) }
	}
	return f, err
}

func (q *reader) or() (path, error) {
	f, err := q.and()
	for err == nil && q.eat("||") {
		var g path
		h := f
		g, err = q.and()
		f = func(v any) any {
			if x := h(v); truth(x) {
				return x
			}
			return g(v)
		}
	}
	return f, err
}

func (q *reader) and() (path, error) {
	f, err := q.compare()
	for err == nil && q.eat("&&") {
		var g path
		h := f
		g, err = q.compare()
		f = func(v any) any {
			if x := h(v); !truth(x) {
				return x
			}
			return g(v)
		}
	}
	return f, err
}

func truth(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case web.A:
		return len(t) > 0
	case web.O:
		return len(t) > 0
	}
	return true
}

func (q *reader) compare() (path, error) {
	f, err := q.chain()
	if err != nil {
		return nil, err
	}
	for _, op := range []string{"==", "!=", "<=", ">=", "<", ">"} {
		if !q.eat(op) {
			continue
		}
		g, err := q.chain()
		return func(v any) any {
			a, b := f(v), g(v)
			if op == "==" || op == "!=" {
				return (q.json(a) == q.json(b)) == (op == "==")
			}
			x, ok := number(a)
			y, ok2 := number(b)
			if !ok || !ok2 {
				return nil
			}
			c := cmp.Compare(x, y)
			return op[0] == '<' && c < 0 || op[0] == '>' && c > 0 || len(op) > 1 && c == 0
		}, err
	}
	return f, nil
}

func number(v any) (float64, bool) {
	f, err := strconv.ParseFloat(fmt.Sprint(v), 64)
	_, text := v.(string)
	return f, err == nil && !text
}

func member(name string) path {
	return func(v any) any {
		o, _ := v.(web.O)
		return o.Get(name)
	}
}

func (q *reader) chain() (path, error) {
	if q.depth++; q.depth > 80 { // !!!!a
		return nil, errQuery
	}
	defer func() { q.depth-- }()
	q.space()
	if q.i >= len(q.s) {
		return nil, errQuery
	}
	f := func(v any) any { return v }
	switch q.s[q.i] {
	case '!':
		q.i++
		g, err := q.chain()
		return func(v any) any { return !truth(g(v)) }, err
	case '@':
		q.i++
	case '&':
		q.i++
		return q.chain()
	case '(':
		q.i++
		g, err := q.pipe()
		if err != nil || !q.eat(")") {
			return nil, errQuery
		}
		f = g
	case '\'':
		end := strings.IndexByte(q.s[q.i+1:], '\'')
		if end < 0 {
			return nil, errQuery
		}
		s := q.s[q.i+1 : q.i+1+end]
		q.i += end + 2
		return func(any) any { return s }, nil
	case '`':
		end := strings.IndexByte(q.s[q.i+1:], '`')
		if end < 0 {
			return nil, errQuery
		}
		s := q.s[q.i+1 : q.i+1+end]
		q.i += end + 2
		var x any = s
		if json.Valid([]byte(s)) {
			x = json.RawMessage(s)
			if strings.HasPrefix(s, `"`) {
				_ = json.Unmarshal([]byte(s), &x)
			}
		}
		return func(any) any { return x }, nil
	case '[', '{', '*':
	default:
		n, err := q.name()
		if err != nil {
			return nil, err
		}
		if q.eat("(") {
			g, err := q.call(n)
			if err != nil {
				return nil, err
			}
			f = g
		} else {
			f = member(n)
		}
	}
	l := []step{{f: f}}
	for first := true; ; first = false {
		switch {
		case q.peek("[") || q.peek("{") && first:
			x, err := q.bracket()
			if err != nil {
				return nil, err
			}
			l = append(l, x)
		case q.eat("."), first && q.peek("*"):
			if q.eat("*") {
				l = append(l, step{opens: true, f: func(v any) any {
					o, ok := v.(web.O)
					if !ok {
						return nil
					}
					out := web.A{}
					for i := 1; i < len(o); i += 2 {
						out = append(out, o[i])
					}
					return out
				}})
				continue
			}
			var g path
			var err error
			if q.peek("[") || q.peek("{") {
				g, err = q.several()
			} else {
				var n string
				if n, err = q.name(); err == nil && q.eat("(") {
					g, err = q.call(n)
				} else {
					g = member(n)
				}
			}
			if err != nil {
				return nil, err
			}
			l = append(l, step{f: g})
		default:
			return func(v any) any { return q.walk(l, v) }, nil
		}
	}
}

func (q *reader) name() (string, error) {
	q.space()
	if q.eat(`"`) {
		n, rest, ok := strings.Cut(q.s[q.i:], `"`)
		if !ok {
			return "", errQuery
		}
		q.i = len(q.s) - len(rest)
		return n, nil
	}
	from := q.i
	for q.i < len(q.s) && (q.s[q.i] == '_' || q.s[q.i] >= '0' && q.s[q.i] <= '9' && q.i > from || q.s[q.i]|32 >= 'a' && q.s[q.i]|32 <= 'z') {
		q.i++
	}
	if q.i == from {
		return "", errQuery
	}
	return q.s[from:q.i], nil
}

// several is [a, b] or {A: a}, which make a list or an object of what they find.
func (q *reader) several() (path, error) {
	object := q.eat("{")
	if !object {
		q.eat("[")
	}
	var names []string
	var l []path
	for {
		if object {
			n, err := q.name()
			if err != nil || !q.eat(":") {
				return nil, errQuery
			}
			names = append(names, n)
		}
		f, err := q.pipe()
		if err != nil {
			return nil, err
		}
		l = append(l, f)
		if q.eat(",") {
			continue
		}
		if q.eat(pick(object, "}", "]")) {
			break
		}
		return nil, errQuery
	}
	return func(v any) any {
		if v == nil {
			return nil
		}
		if object {
			o := web.O{}
			for i, f := range l {
				o = append(o, names[i], f(v))
			}
			return o
		}
		a := web.A{}
		for _, f := range l {
			a = append(a, f(v))
		}
		return a
	}, nil
}

// bracket is what stands in brackets behind something: *, nothing, a number, a slice, a condition or several.
func (q *reader) bracket() (step, error) {
	at := q.i
	if q.peek("{") {
		f, err := q.several()
		return step{f: f}, err
	}
	q.eat("[")
	switch {
	case q.eat("*]"):
		return step{opens: true, f: func(v any) any { return v }}, nil
	case q.eat("]"): // what is a list in the list is opened as well
		return step{opens: true, flat: true, f: func(v any) any {
			list, ok := v.(web.A)
			if !ok {
				return nil
			}
			out := web.A{}
			for _, x := range list {
				if l, ok := x.(web.A); ok {
					q.spend(len(l))
					out = append(out, l...)
				} else {
					out = append(out, x)
				}
			}
			return out
		}}, nil
	case q.eat("?"):
		f, err := q.pipe()
		if err != nil || !q.eat("]") {
			return step{}, errQuery
		}
		return step{opens: true, f: func(v any) any {
			list, ok := v.(web.A)
			if !ok {
				return nil
			}
			out := web.A{}
			for _, x := range list {
				if truth(f(x)) {
					out = append(out, x)
				}
			}
			return out
		}}, nil
	}
	end := strings.IndexByte(q.s[q.i:], ']')
	if end <= 0 || strings.Trim(q.s[q.i:q.i+end], "-0123456789: ") != "" {
		q.i = at
		f, err := q.several()
		return step{f: f}, err
	}
	part := strings.Split(q.s[q.i:q.i+end], ":")
	q.i += end + 1
	of := func(i, or, n int) int {
		if i >= len(part) || strings.TrimSpace(part[i]) == "" {
			return or
		}
		k, _ := strconv.Atoi(strings.TrimSpace(part[i]))
		if k < 0 {
			k += n
		}
		return k
	}
	if len(part) == 1 {
		return step{f: func(v any) any {
			l, _ := v.(web.A)
			if k := of(0, 0, len(l)); k >= 0 && k < len(l) {
				return l[k]
			}
			return nil
		}}, nil
	}
	return step{opens: true, f: func(v any) any {
		l, ok := v.(web.A)
		if !ok {
			return nil
		}
		from, to := min(max(of(0, 0, len(l)), 0), len(l)), min(max(of(1, len(l), len(l)), 0), len(l))
		out := slices.Clone(l[from:max(from, to)])
		if len(part) > 2 && strings.TrimSpace(part[2]) == "-1" {
			slices.Reverse(out)
		}
		return out
	}}, nil
}

// call is a function of the language.
func (q *reader) call(name string) (path, error) {
	var l []path
	for !q.eat(")") {
		f, err := q.pipe()
		if err != nil {
			return nil, err
		}
		if l = append(l, f); !q.eat(",") && !q.peek(")") {
			return nil, errQuery
		}
	}
	n := map[string]int{"length": 1, "keys": 1, "values": 1, "sum": 1, "max": 1, "min": 1, "reverse": 1, "sort": 1, "to_string": 1, "to_number": 1, "type": 1, "not_null": 1, "contains": 2, "starts_with": 2, "ends_with": 2, "join": 2, "sort_by": 2, "max_by": 2, "min_by": 2}[name]
	if n == 0 || len(l) < n {
		return nil, errQuery
	}
	text := func(v any) string {
		if s, ok := v.(string); ok {
			return s
		}
		return q.json(v)
	}
	less := func(a, b any) int {
		x, ok := number(a)
		y, ok2 := number(b)
		if ok && ok2 {
			return cmp.Compare(x, y)
		}
		return strings.Compare(text(a), text(b))
	}
	return func(v any) any {
		a := l[0](v)
		list, _ := a.(web.A)
		var b any
		if n > 1 && !strings.HasSuffix(name, "_by") {
			b = l[1](v)
		}
		switch name {
		case "length":
			switch t := a.(type) {
			case string:
				return len([]rune(t))
			case web.O:
				return len(t) / 2
			}
			return len(list)
		case "keys", "values":
			out := web.A{}
			o, _ := a.(web.O)
			for i := pick(name == "keys", 0, 1); i < len(o); i += 2 {
				out = append(out, o[i])
			}
			return out
		case "sum":
			var s float64
			for _, x := range list {
				f, _ := number(x)
				s += f
			}
			return json.RawMessage(strconv.FormatFloat(s, 'f', -1, 64))
		case "contains":
			if s, ok := a.(string); ok {
				return strings.Contains(s, text(b))
			}
			return slices.ContainsFunc(list, func(x any) bool { return text(x) == text(b) })
		case "starts_with":
			return strings.HasPrefix(text(a), text(b))
		case "ends_with":
			return strings.HasSuffix(text(a), text(b))
		case "join":
			var s []string
			list, _ = b.(web.A)
			for _, x := range list {
				s = append(s, text(x))
				q.spend((len(text(a)) + len(s[len(s)-1])) / 64)
			}
			return strings.Join(s, text(a))
		case "to_string":
			return text(a)
		case "to_number":
			if _, err := strconv.ParseFloat(text(a), 64); err != nil {
				return nil
			}
			return json.RawMessage(text(a))
		case "type":
			switch a.(type) {
			case nil:
				return "null"
			case string:
				return "string"
			case bool:
				return "boolean"
			case web.A:
				return "array"
			case web.O:
				return "object"
			}
			return "number"
		case "not_null":
			for _, f := range l {
				if x := f(v); x != nil {
					return x
				}
			}
			return nil
		}
		q.spend(len(list))
		out := slices.Clone(list)
		key := func(x any) any { return x }
		if strings.HasSuffix(name, "_by") {
			key = l[1]
		}
		slices.SortStableFunc(out, func(x, y any) int { return less(key(x), key(y)) })
		switch {
		case name == "reverse":
			out = slices.Clone(list)
			slices.Reverse(out)
		case len(out) == 0 && !strings.HasPrefix(name, "sort"):
			return nil
		case strings.HasPrefix(name, "max"):
			return out[len(out)-1]
		case strings.HasPrefix(name, "min"):
			return out[0]
		}
		return out
	}, nil
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}
