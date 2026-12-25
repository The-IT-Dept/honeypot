// Package graphql answers queries against a schema that is held in memory, as graphql-js does: enough of the language
// for the tools that read a schema and then go through what is in it. Everything that a query can make grow has a bound.
package graphql

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

const (
	maxQuery  = 64 << 10
	maxDepth  = 24
	maxFields = 20_000 // looked up for one query
	maxText   = 2 << 20
	maxParts  = 5_000 // of its text
)

// Problem is an error as the answer has it.
type Problem struct {
	Message string
	Code    string // what kind it is; a resolver's own word for it, or graphql-js's
	Line    int
	Column  int
	Path    []any
}

func (p *Problem) Error() string { return p.Message }

// Object keeps the order in which its names were asked for.
type Object = web.O

type selection struct {
	alias, name string // of a field; name is that of a fragment's if spread
	on          string // of an inline fragment
	spread      bool
	inline      bool
	args        map[string]any
	skip        any // what @skip or @include says: a bool, or a variable
	want        bool
	of          []selection
	at          int
}

type variable string

type operation struct {
	kind, name string
	defaults   map[string]any
	of         []selection
}

type fragment struct {
	on string
	of []selection
}

type reader struct {
	src   string
	at    int
	depth int
	parts int
}

type run struct {
	s         *Schema
	fragments map[string]fragment
	vars      map[string]any
	fields    int
	text      int // of the answer so far
	problems  []*Problem
}

// Changes reports whether a query is one that changes something, which is for POST only.
func Changes(query string) bool {
	d := &reader{src: query[:min(len(query), maxQuery)]}
	ops, _, err := d.document()
	return err == nil && slices.ContainsFunc(ops, func(o operation) bool { return o.kind == "mutation" })
}

// Do answers a query. The operation is chosen by name if there are several. When the query itself is wrong there is no
// data, only problems.
func Do(s *Schema, query, name string, vars map[string]any) (data Object, problems []*Problem) {
	if len(query) > maxQuery {
		return nil, []*Problem{{Message: "Syntax Error: Document contains more than " + strconv.Itoa(maxParts) + " tokens. Parsing aborted.", Code: "GRAPHQL_PARSE_FAILED"}}
	}
	d := &reader{src: query}
	ops, fragments, err := d.document()
	if err != nil {
		return nil, []*Problem{err}
	}
	var op *operation
	for i := range ops {
		if name == "" || ops[i].name == name {
			op = &ops[i]
			break
		}
	}
	switch {
	case op == nil:
		return nil, []*Problem{{Message: `Unknown operation named "` + name + `".`, Code: "OPERATION_RESOLUTION_FAILURE"}}
	case name == "" && len(ops) > 1:
		return nil, []*Problem{{Message: "Must provide operation name if query contains multiple operations.", Code: "OPERATION_RESOLUTION_FAILURE"}}
	}
	root := map[string]string{"query": "Query", "mutation": "Mutation"}[op.kind]
	if s.find(root) == nil {
		return nil, []*Problem{{Message: "Schema is not configured to execute " + op.kind + " operation.", Code: "GRAPHQL_VALIDATION_FAILED"}}
	}
	x := &run{s: s, fragments: fragments, vars: map[string]any{}}
	for k, v := range op.defaults {
		x.vars[k] = v
	}
	for k, v := range vars {
		x.vars[k] = v
	}
	if x.check(d, root, op.of, 0); len(x.problems) > 0 {
		return nil, x.problems
	}
	x.fields = 0
	return x.object(root, nil, op.of, nil, 0), x.problems
}

// check looks for fields and fragments that are not there, as graphql-js does before it runs anything.
func (x *run) check(d *reader, on string, l []selection, depth int) {
	t := x.s.find(on)
	if t == nil || depth > maxDepth {
		return
	}
	bad := func(at int, msg string) {
		if len(x.problems) < 8 {
			line, col := d.place(at)
			x.problems = append(x.problems, &Problem{Message: msg, Code: "GRAPHQL_VALIDATION_FAILED", Line: line, Column: col})
		}
	}
	for _, f := range l {
		if x.fields++; x.fields > maxFields {
			return
		}
		switch {
		case f.spread:
			g, ok := x.fragments[f.name]
			if !ok {
				bad(f.at, `Unknown fragment "`+f.name+`".`)
				continue
			}
			x.check(d, g.on, g.of, depth+1)
			continue
		case f.inline:
			if f.on == "" {
				f.on = on
			}
			x.check(d, f.on, f.of, depth+1)
			continue
		case f.name == "__typename" || on == "Query" && (f.name == "__schema" || f.name == "__type"):
			if f.name != "__typename" {
				x.check(d, map[string]string{"__schema": "__Schema", "__type": "__Type"}[f.name], f.of, depth+1)
			}
			continue
		}
		def := t.field(f.name)
		if def == nil {
			msg := `Cannot query field "` + f.name + `" on type "` + on + `".`
			if like := t.like(f.name); like != "" {
				msg += ` Did you mean ` + like + `?`
			}
			bad(f.at, msg)
			continue
		}
		for _, a := range def.Args {
			if _, ok := f.args[a.Name]; !ok && strings.HasSuffix(a.Type, "!") {
				bad(f.at, `Field "`+f.name+`" argument "`+a.Name+`" of type "`+a.Type+`" is required, but it was not provided.`)
			}
		}
		for a := range f.args {
			if !slices.ContainsFunc(def.Args, func(d Field) bool { return d.Name == a }) {
				bad(f.at, `Unknown argument "`+a+`" on field "`+on+`.`+f.name+`".`)
			}
		}
		of := x.s.find(bare(def.Type))
		switch {
		case of != nil && of.Kind == "OBJECT" && f.of == nil:
			bad(f.at, `Field "`+f.name+`" of type "`+def.Type+`" must have a selection of subfields. Did you mean "`+f.name+` { ... }"?`)
		case of != nil && of.Kind != "OBJECT" && f.of != nil:
			bad(f.at, `Field "`+f.name+`" must not have a selection since type "`+def.Type+`" has no subfields.`)
		default:
			x.check(d, bare(def.Type), f.of, depth+1)
		}
	}
}

// like are the fields whose names are near one that is not there. It gives a schema away that is not to be read.
func (t *Type) like(name string) string {
	var l []string
	for _, f := range t.Fields {
		if a, b := strings.ToLower(f.Name), strings.ToLower(name); len(l) < 5 && (len(b) > 2 && strings.Contains(a, b) || strings.Contains(b, a) || len(b) > 3 && len(a) > 3 && a[:3] == b[:3]) {
			l = append(l, `"`+f.Name+`"`)
		}
	}
	if len(l) > 1 {
		return strings.Join(l[:len(l)-1], ", ") + " or " + l[len(l)-1]
	}
	return strings.Join(l, "")
}

func (x *run) object(on string, parent any, l []selection, path []any, depth int) Object {
	out := Object{}
	if depth > maxDepth {
		return out
	}
	t := x.s.find(on)
	for _, f := range l {
		if x.fields++; x.fields > maxFields || x.text > maxText || !x.wanted(f) {
			continue
		}
		if f.spread || f.inline {
			g := fragment{f.on, f.of}
			if f.spread {
				g = x.fragments[f.name]
			}
			if g.on == "" || g.on == on {
				out = join(out, x.object(on, parent, g.of, path, depth+1))
			}
			continue
		}
		key := f.name
		if f.alias != "" {
			key = f.alias
		}
		x.text += len(key) + 4 // a long name stands there as often as there are things with it
		at := append(slices.Clip(path), key)
		var v any
		ref := ""
		switch f.name {
		case "__typename":
			x.text += len(on)
			out = join(out, Object{key, on})
			continue
		case "__schema":
			v, ref = x.s.schema(), "__Schema!"
		case "__type":
			if n, _ := x.value(f.args["name"]).(string); x.s.find(n) != nil {
				v = typeRef(n)
			}
			ref = "__Type"
		default:
			def := t.field(f.name)
			if def == nil { // what lies too deep was not looked at before
				continue
			}
			ref = def.Type
			switch p := parent.(type) {
			case typeRef:
				v = x.s.about(p, f.name)
			case map[string]any:
				v = p[f.name]
			}
			if def.Get != nil {
				args := map[string]any{}
				for k, a := range f.args {
					args[k] = x.value(a)
				}
				var err error
				if v, err = def.Get(args); err != nil {
					p := &Problem{Message: err.Error(), Code: "INTERNAL_SERVER_ERROR", Path: at}
					if q, ok := err.(*Problem); ok { //nolint:errorlint // it is not wrapped
						p.Code = q.Code
					}
					if len(x.problems) < 64 {
						x.problems = append(x.problems, p)
					}
					v = nil
				}
			}
		}
		out = join(out, Object{key, x.complete(ref, v, f.of, at, depth)})
	}
	return out
}

func (x *run) complete(ref string, v any, of []selection, path []any, depth int) any {
	ref = strings.TrimSuffix(ref, "!")
	if v == nil {
		return nil
	}
	if strings.HasPrefix(ref, "[") {
		l, _ := v.([]any)
		out := make([]any, 0, len(l))
		for i, e := range l {
			if x.fields > maxFields {
				break
			}
			out = append(out, x.complete(ref[1:len(ref)-1], e, of, append(slices.Clip(path), i), depth))
		}
		return out
	}
	if t := x.s.find(ref); t != nil && t.Kind == "OBJECT" {
		return x.object(ref, v, of, path, depth+1)
	}
	if s, ok := v.(string); ok {
		x.text += len(s)
	}
	return v
}

// join adds to an object what is not in it yet; what is there twice is put together.
func join(a, b Object) Object {
next:
	for i := 0; i+1 < len(b); i += 2 {
		for j := 0; j+1 < len(a) && len(a) < 400; j += 2 {
			if a[j] == b[i] {
				if one, ok := a[j+1].(Object); ok {
					if two, ok := b[i+1].(Object); ok {
						a[j+1] = join(one, two)
					}
				}
				continue next
			}
		}
		a = append(a, b[i], b[i+1])
	}
	return a
}

func (x *run) wanted(f selection) bool {
	if f.skip == nil {
		return true
	}
	b, _ := x.value(f.skip).(bool)
	return b == f.want
}

func (x *run) value(v any) any {
	switch v := v.(type) {
	case variable:
		return x.vars[string(v)]
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = x.value(v[i])
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k := range v {
			out[k] = x.value(v[k])
		}
		return out
	}
	return v
}

// ---- the language

func (d *reader) place(at int) (line, col int) {
	s := d.src[:min(at, len(d.src))]
	return strings.Count(s, "\n") + 1, len(s) - strings.LastIndexByte(s, '\n')
}

func (d *reader) fail(want string) *Problem {
	line, col := d.place(d.at)
	got := d.peek()
	switch {
	case got == "":
		got = "<EOF>"
	case isName(got[0]):
		got = `Name "` + got + `"`
	default:
		got = `"` + got + `"`
	}
	msg := "Syntax Error: Unexpected " + got + "."
	if want != "" {
		msg = "Syntax Error: Expected " + want + ", found " + got + "."
	}
	return &Problem{Message: msg, Code: "GRAPHQL_PARSE_FAILED", Line: line, Column: col}
}

func isName(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// peek is the next word or sign, with what lies in front of it passed over. A string is given by its first quote.
func (d *reader) peek() string {
	for d.at < len(d.src) {
		c := d.src[d.at]
		if c == '#' {
			for d.at < len(d.src) && d.src[d.at] != '\n' {
				d.at++
			}
			continue
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != ',' {
			break
		}
		d.at++
	}
	if d.at == len(d.src) {
		return ""
	}
	if strings.HasPrefix(d.src[d.at:], "...") {
		return "..."
	}
	n := d.at
	for n < len(d.src) && (isName(d.src[n]) || (d.src[n] == '-' && n == d.at) || (d.src[n] == '.' && n > d.at && d.src[d.at] <= '9')) {
		n++
	}
	return d.src[d.at:max(n, d.at+1)]
}

func (d *reader) next() string {
	s := d.peek()
	d.at += len(s)
	d.parts++
	return s
}

func (d *reader) take(s string) bool {
	if d.peek() != s {
		return false
	}
	d.next()
	return true
}

func (d *reader) name() (string, *Problem) {
	if s := d.peek(); s == "" || !isName(s[0]) || s[0] <= '9' {
		return "", d.fail("Name")
	}
	return d.next(), nil
}

func (d *reader) document() (ops []operation, fragments map[string]fragment, err *Problem) {
	fragments = map[string]fragment{}
	for {
		switch s := d.peek(); s {
		case "":
			if len(ops) == 0 {
				if len(fragments) > 0 {
					return nil, nil, &Problem{Message: "Must provide an operation.", Code: "OPERATION_RESOLUTION_FAILURE"}
				}
				return nil, nil, d.fail("")
			}
			return ops, fragments, nil
		case "{":
			l, err := d.selections()
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, operation{kind: "query", of: l})
		case "query", "mutation", "subscription":
			op := operation{kind: d.next(), defaults: map[string]any{}}
			if n := d.peek(); n != "" && isName(n[0]) {
				op.name = d.next()
			}
			if d.take("(") {
				for !d.take(")") {
					if !d.take("$") {
						return nil, nil, d.fail(`"$"`)
					}
					n, err := d.name()
					if err != nil {
						return nil, nil, err
					}
					if !d.take(":") {
						return nil, nil, d.fail(`":"`)
					}
					for t := d.peek(); t != "" && (t == "[" || t == "]" || t == "!" || isName(t[0])); t = d.peek() {
						d.next()
					}
					if d.take("=") {
						if op.defaults[n], err = d.value(); err != nil {
							return nil, nil, err
						}
					}
				}
			}
			if _, _, err := d.directives(); err != nil {
				return nil, nil, err
			}
			if op.of, err = d.selections(); err != nil {
				return nil, nil, err
			}
			ops = append(ops, op)
		case "fragment":
			d.next()
			n, err := d.name()
			if err != nil {
				return nil, nil, err
			}
			if !d.take("on") {
				return nil, nil, d.fail(`"on"`)
			}
			f := fragment{}
			if f.on, err = d.name(); err != nil {
				return nil, nil, err
			}
			if _, _, err := d.directives(); err != nil {
				return nil, nil, err
			}
			if f.of, err = d.selections(); err != nil {
				return nil, nil, err
			}
			fragments[n] = f
		default:
			return nil, nil, d.fail("")
		}
	}
}

func (d *reader) deeper() *Problem {
	if d.depth++; d.depth > maxDepth || d.parts > maxParts {
		return &Problem{Message: "Syntax Error: Document contains more than " + strconv.Itoa(maxParts) + " tokens. Parsing aborted.", Code: "GRAPHQL_PARSE_FAILED"}
	}
	return nil
}

func (d *reader) selections() (l []selection, err *Problem) {
	if !d.take("{") {
		return nil, d.fail(`"{"`)
	}
	if err := d.deeper(); err != nil {
		return nil, err
	}
	defer func() { d.depth-- }()
	for !d.take("}") {
		if d.parts > maxParts {
			return nil, d.deeper()
		}
		f := selection{at: d.at}
		if d.take("...") {
			switch s := d.peek(); {
			case s == "on":
				d.next()
				if f.on, err = d.name(); err != nil {
					return nil, err
				}
				f.inline = true
			case s != "" && isName(s[0]):
				f.name, f.spread = d.next(), true
			default:
				f.inline = true
			}
		} else {
			d.peek()
			f.at = d.at
			if f.name, err = d.name(); err != nil {
				return nil, err
			}
			if d.take(":") {
				f.alias = f.name
				if f.name, err = d.name(); err != nil {
					return nil, err
				}
			}
			if d.take("(") {
				if f.args, err = d.fields(")"); err != nil {
					return nil, err
				}
			}
		}
		if f.skip, f.want, err = d.directives(); err != nil {
			return nil, err
		}
		if !f.spread && (f.inline || d.peek() == "{") {
			if f.of, err = d.selections(); err != nil {
				return nil, err
			}
		}
		l = append(l, f)
	}
	if len(l) == 0 {
		return nil, d.fail("Name")
	}
	return l, nil
}

func (d *reader) directives() (skip any, want bool, err *Problem) {
	for d.take("@") {
		n, err := d.name()
		if err != nil {
			return nil, false, err
		}
		args := map[string]any{}
		if d.take("(") {
			if args, err = d.fields(")"); err != nil {
				return nil, false, err
			}
		}
		if n == "skip" || n == "include" {
			skip, want = args["if"], n == "include"
		}
	}
	return skip, want, nil
}

// fields are names with values, up to a sign that ends them.
func (d *reader) fields(end string) (map[string]any, *Problem) {
	m := map[string]any{}
	for !d.take(end) {
		n, err := d.name()
		if err != nil {
			return nil, err
		}
		if !d.take(":") {
			return nil, d.fail(`":"`)
		}
		if m[n], err = d.value(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (d *reader) value() (any, *Problem) {
	if err := d.deeper(); err != nil {
		return nil, err
	}
	defer func() { d.depth-- }()
	switch s := d.peek(); {
	case s == "":
		return nil, d.fail("")
	case s == `"`:
		return d.text()
	case s == "$":
		d.next()
		n, err := d.name()
		return variable(n), err
	case s == "[":
		d.next()
		l := []any{}
		for !d.take("]") {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		return l, nil
	case s == "{":
		d.next()
		return d.fields("}")
	case s[0] == '-' || s[0] >= '0' && s[0] <= '9':
		f, err := strconv.ParseFloat(d.next(), 64)
		if err != nil {
			return nil, d.fail("")
		}
		return f, nil
	case isName(s[0]):
		d.next()
		switch s {
		case "true", "false":
			return s == "true", nil
		case "null":
			return nil, nil //nolint:nilnil // it is what null means
		}
		return s, nil
	}
	return nil, d.fail("")
}

func (d *reader) text() (any, *Problem) {
	d.parts++
	if strings.HasPrefix(d.src[d.at:], `"""`) {
		s, _, ok := strings.Cut(d.src[d.at+3:], `"""`)
		if !ok {
			return nil, &Problem{Message: "Syntax Error: Unterminated string.", Code: "GRAPHQL_PARSE_FAILED"}
		}
		d.at += len(s) + 6
		return strings.TrimSpace(s), nil
	}
	for n := d.at + 1; n < len(d.src) && d.src[n] != '\n'; n++ {
		switch d.src[n] {
		case '\\':
			n++
		case '"':
			s, err := strconv.Unquote(strings.ReplaceAll(d.src[d.at:n+1], `\/`, "/"))
			if err != nil {
				s = d.src[d.at+1 : n]
			}
			d.at = n + 1
			return s, nil
		}
	}
	line, col := d.place(d.at)
	return nil, &Problem{Message: "Syntax Error: Unterminated string.", Code: "GRAPHQL_PARSE_FAILED", Line: line, Column: col}
}

// Text is an argument that is a word or a number.
func Text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
