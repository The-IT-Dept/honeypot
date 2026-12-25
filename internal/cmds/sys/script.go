package sys

import (
	"context"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// The statements of the console's language: functions, loops and conditions, which are what drains all accounts in one
// line. The source is read again for each turn of a loop. While dry is set it is read and nothing of it is done.

// jsClosure is a function that somebody wrote. Its names are those of the console: it has none of its own but for its
// arguments.
type jsClosure struct {
	src    string
	at     int
	params []string
	block  bool
}

// jsPlace is where the value that was just read is kept, for an assignment.
type jsPlace struct {
	name string // or, if it is empty, a field of on
	on   any
	key  string
}

type jsFlow int

const (
	goesOn jsFlow = iota
	breaks
	continues
	returns
)

const maxSteps = 100_000 // names, values and statements of one script

// step counts what a script does, and ends one that does too much.
func (c *console) step(ctx context.Context) bool {
	if c.bad != "" {
		return false
	}
	if c.steps++; c.steps%512 == 0 && budget.Rest(ctx) != nil || c.steps > maxSteps || c.left < 0 {
		c.over = true
		c.bad = "Error: interrupted\n"
		return false
	}
	return true
}

// ahead is the word that comes next.
func (c *console) ahead() string {
	c.skip()
	at := c.at
	defer func() { c.at = at }()
	return c.word()
}

// follows is eat for an operator that is not the beginning of a longer one.
func (c *console) follows(op string, not ...string) bool {
	c.skip()
	for _, n := range not {
		if strings.HasPrefix(c.src[c.at:], n) {
			return false
		}
	}
	return c.eat(op)
}

func (c *console) want(s string) bool {
	if c.bad == "" && !c.eat(s) {
		c.wrong()
	}
	return c.bad == ""
}

// ends reads what separates two statements.
func (c *console) ends() {
	if c.bad != "" || c.eat(";") || c.at >= len(c.src) || c.src[c.at] == '}' {
		return
	}
	if !strings.HasSuffix(strings.TrimRight(c.src[:c.at], " \t\r"), "\n") {
		c.wrong()
	}
}

func (c *console) statement(ctx context.Context) any {
	if c.deep++; c.deep > 60 {
		return c.raise(c.at, "RangeError: Maximum call stack size exceeded")
	}
	defer func() { c.deep-- }()
	if !c.step(ctx) {
		return jsUndefined{}
	}
	from := c.at
	switch w := c.ahead(); w {
	case "":
		if c.eat(";") {
			return jsUndefined{}
		}
		if c.eat("{") {
			return c.block(ctx)
		}
	case "var", "let", "const":
		c.declare(ctx)
		c.ends()
		return jsUndefined{}
	case "function":
		c.eat(w)
		if name := c.ahead(); name != "" {
			c.eat(name)
			c.set(name, c.function(ctx))
			return jsUndefined{}
		}
		c.at = from
	case "if":
		return c.condition(ctx)
	case "for", "while":
		return c.loop(ctx, w)
	case "try":
		return c.try(ctx)
	case "return", "break", "continue":
		c.eat(w)
		var v any = jsUndefined{}
		c.skip()
		if w == "return" && c.at < len(c.src) && c.src[c.at] != ';' && c.src[c.at] != '}' {
			v = c.expr(ctx)
		}
		c.ends()
		if c.dry == 0 {
			c.flow = map[string]jsFlow{"return": returns, "break": breaks, "continue": continues}[w]
			c.result = v
		}
		return v
	}
	v := c.expr(ctx)
	c.ends()
	return v
}

// block is what stands between braces, the first of which has been read.
func (c *console) block(ctx context.Context) (v any) {
	v = jsUndefined{}
	for c.bad == "" && !c.eat("}") {
		if c.at >= len(c.src) {
			return c.wrong()
		}
		stop := c.flow != goesOn
		if stop {
			c.dry++
		}
		x := c.statement(ctx)
		if stop {
			c.dry--
		} else {
			v = x
		}
	}
	return v
}

// unless reads a statement, and does what it says if yes.
func (c *console) unless(ctx context.Context, yes bool) any {
	if !yes {
		c.dry++
		defer func() { c.dry-- }()
	}
	return c.statement(ctx)
}

func (c *console) set(name string, v any) {
	if _, ok := c.vars[name]; c.bad == "" && c.dry == 0 && (ok || len(c.vars) < maxVars) {
		c.vars[name] = v
	}
}

func (c *console) declare(ctx context.Context) {
	c.eat(c.ahead())
	for c.bad == "" {
		name := c.ahead()
		if name == "" {
			c.wrong()
			return
		}
		c.eat(name)
		var v any = jsUndefined{}
		if c.eat("=") {
			v = c.assign(ctx)
		}
		c.set(clip(name, 100), v)
		if !c.eat(",") {
			return
		}
	}
}

func (c *console) condition(ctx context.Context) any {
	c.eat("if")
	if !c.want("(") {
		return jsUndefined{}
	}
	yes := truthy(c.expr(ctx))
	if !c.want(")") {
		return jsUndefined{}
	}
	v := c.unless(ctx, yes)
	if c.ahead() == "else" {
		c.eat("else")
		if w := c.unless(ctx, !yes); !yes {
			v = w
		}
	}
	return v
}

func (c *console) loop(ctx context.Context, kind string) (last any) {
	c.eat(kind)
	if !c.want("(") {
		return jsUndefined{}
	}
	last = jsUndefined{}
	from := c.at
	// for (var k in o), for (x of l)
	name := c.ahead()
	if c.eat(name); name == "var" || name == "let" || name == "const" {
		name = c.ahead()
		c.eat(name)
	}
	if how := c.ahead(); kind == "for" && name != "" && (how == "in" || how == "of") {
		c.eat(how)
		over := c.expr(ctx)
		if !c.want(")") {
			return last
		}
		body := c.at
		for _, x := range elements(over, how == "of") {
			if c.set(name, x); c.dry > 0 || c.bad != "" {
				break
			}
			c.at = body
			if last = c.statement(ctx); c.after() {
				break
			}
		}
		c.at = body
		c.unless(ctx, false)
		return last
	}
	c.at = from
	step := -1
	if kind == "for" {
		if !c.eat(";") {
			if w := c.ahead(); w == "var" || w == "let" || w == "const" {
				c.declare(ctx)
			} else {
				c.expr(ctx)
			}
			c.want(";")
		}
	}
	test := c.at
	for c.bad == "" {
		c.at = test
		yes := true
		if c.skip(); kind == "while" || c.at < len(c.src) && c.src[c.at] != ';' {
			yes = truthy(c.expr(ctx))
		}
		if kind == "for" {
			if !c.want(";") {
				break
			}
			step = c.at
			c.dry++
			if c.skip(); c.at < len(c.src) && c.src[c.at] != ')' {
				c.expr(ctx)
			}
			c.dry--
		}
		if !c.want(")") {
			break
		}
		if !yes || c.dry > 0 {
			c.unless(ctx, false)
			break
		}
		body := c.at
		if last = c.statement(ctx); c.after() {
			c.at = body
			c.unless(ctx, false)
			break
		}
		if step >= 0 && c.bad == "" {
			c.at = step
			if c.skip(); c.src[c.at] != ')' {
				c.expr(ctx)
			}
		}
	}
	return last
}

// after reports whether a loop ends after what its body did.
func (c *console) after() bool {
	stop := c.bad != "" || c.flow == breaks || c.flow == returns
	if c.flow != returns {
		c.flow = goesOn
	}
	return stop
}

func (c *console) try(ctx context.Context) any {
	c.eat("try")
	if !c.want("{") {
		return jsUndefined{}
	}
	body, deep, dry := c.at, c.deep, c.dry
	v := c.block(ctx)
	bad := c.bad
	if bad != "" && !c.over && dry == 0 {
		c.bad, c.at, c.deep, c.dry = "", body, deep, 1
		c.block(ctx)
		c.dry = 0
	} else {
		bad = ""
	}
	if c.ahead() == "catch" {
		c.eat("catch")
		if c.eat("(") {
			name := c.ahead()
			c.eat(name)
			if c.want(")"); bad != "" {
				first, _, _ := strings.Cut(bad, "\n")
				_, text, _ := strings.Cut(first, ": ")
				c.set(name, &jsObject{keys: []string{"message"}, m: map[string]any{"message": text}})
			}
		}
		if w := c.unless(ctx, bad != ""); bad != "" {
			v, bad = w, ""
		}
	}
	if c.ahead() == "finally" {
		c.eat("finally")
		c.statement(ctx)
	}
	if bad != "" && c.bad == "" {
		c.bad = bad
	}
	return v
}

// function reads one from its arguments on.
func (c *console) function(ctx context.Context) any {
	f := &jsClosure{src: c.src, block: true}
	if !c.want("(") {
		return jsUndefined{}
	}
	for !c.eat(")") {
		name := c.ahead()
		if name == "" || len(f.params) > 20 {
			return c.wrong()
		}
		c.eat(name)
		f.params = append(f.params, name)
		c.eat(",")
	}
	if !c.want("{") {
		return jsUndefined{}
	}
	f.at = c.at
	c.dry++
	c.block(ctx)
	c.dry--
	return f
}

// arrow reads (a, b) => … if there is one here, or else nothing.
func (c *console) arrow(ctx context.Context) (f *jsClosure) {
	from := c.at
	f = &jsClosure{src: c.src}
	if c.eat("(") {
		for !c.eat(")") {
			name := c.ahead()
			if c.eat(name); name == "" || len(f.params) > 20 {
				c.at = from
				return nil
			}
			f.params = append(f.params, name)
			c.eat(",")
		}
	} else {
		f.params = []string{c.ahead()}
		c.eat(f.params[0])
	}
	if f.params != nil && f.params[0] == "" || !c.eat("=>") {
		c.at = from
		return nil
	}
	f.block = c.eat("{")
	f.at = c.at
	c.dry++
	if f.block {
		c.block(ctx)
	} else {
		c.assign(ctx)
	}
	c.dry--
	return f
}

// enter calls a function.
func (c *console) enter(ctx context.Context, f *jsClosure, args []any) any {
	if c.deep++; c.deep > 60 {
		return c.raise(c.at, "RangeError: Maximum call stack size exceeded")
	}
	src, at := c.src, c.at
	old := map[string]any{}
	for i, p := range f.params {
		if v, ok := c.vars[p]; ok {
			old[p] = v
		}
		var v any = jsUndefined{}
		if i < len(args) {
			v = args[i]
		}
		c.set(p, v)
	}
	c.src, c.at, c.result = f.src, f.at, jsUndefined{}
	var v any = jsUndefined{}
	if f.block {
		if c.block(ctx); c.flow == returns {
			v = c.result
		}
	} else {
		v = c.assign(ctx)
	}
	c.src, c.at, c.flow = src, at, goesOn
	for _, p := range f.params {
		if delete(c.vars, p); old[p] != nil {
			c.vars[p] = old[p]
		}
	}
	c.deep--
	return v
}

func truthy(v any) bool {
	switch v := v.(type) {
	case nil, jsUndefined:
		return false
	case bool:
		return v
	case string:
		return v != "" && v != "NaN"
	case *jsNumber:
		return v.Sign() != 0
	}
	return true
}

// elements are what a loop goes over: the values, or their names.
func elements(v any, values bool) (l []any) {
	switch v := v.(type) {
	case []any:
		if values {
			return v
		}
		for i := range v {
			l = append(l, strconv.Itoa(i))
		}
	case *jsObject:
		for _, k := range v.keys {
			l = append(l, pick[any](values, v.m[k], k))
		}
	case string:
		for _, r := range v {
			l = append(l, string(r))
		}
	}
	return l
}

// expr is one expression, or some with commas between them.
func (c *console) expr(ctx context.Context) any {
	v := c.assign(ctx)
	for c.bad == "" && c.eat(",") {
		v = c.assign(ctx)
	}
	return v
}

func (c *console) assign(ctx context.Context) any {
	v := c.choice(ctx)
	if c.bad != "" {
		return v
	}
	to := c.place
	c.skip()
	at := c.at
	op := byte(0)
	switch {
	case c.follows("=", "==", "=>"):
	case c.eat("+="):
		op = '+'
	case c.eat("-="):
		op = '-'
	case c.eat("*="):
		op = '*'
	case c.eat("/="):
		op = '/'
	default:
		return v
	}
	if to == nil {
		c.at = at
		return c.wrong()
	}
	w := c.assign(ctx)
	if op == '+' {
		w = c.add(ctx, at, v, w)
	} else if op != 0 {
		w = c.reckon(at, v, w, op)
	}
	c.store(to, w)
	return w
}

func (c *console) store(to *jsPlace, v any) {
	if c.bad != "" || c.dry > 0 {
		return
	}
	c.left--
	if to.name != "" {
		c.set(clip(to.name, 100), v)
		return
	}
	switch on := to.on.(type) {
	case *jsObject:
		on.put(to.key, v)
	case []any:
		if i, err := strconv.Atoi(to.key); err == nil && i >= 0 && i < len(on) {
			on[i] = v
		}
	}
}

func (c *console) choice(ctx context.Context) any {
	v := c.either(ctx)
	if c.bad != "" || !c.follows("?") {
		return v
	}
	yes := truthy(v)
	arm := func(on bool) any {
		if !on {
			c.dry++
			defer func() { c.dry-- }()
		}
		return c.assign(ctx)
	}
	a := arm(yes)
	if !c.want(":") {
		return a
	}
	b := arm(!yes)
	c.place = nil
	return pick(yes, a, b)
}

// either is a || b, of which the second is only done if the first does not say all, and both the same for a && b.
func (c *console) either(ctx context.Context) any { return c.short(ctx, "||", true, c.both) }

func (c *console) both(ctx context.Context) any { return c.short(ctx, "&&", false, c.compare) }

func (c *console) short(ctx context.Context, op string, says bool, next func(context.Context) any) any {
	v := next(ctx)
	for c.bad == "" && c.eat(op) {
		if truthy(v) == says {
			c.dry++
			next(ctx)
			c.dry--
		} else {
			v = next(ctx)
		}
		c.place = nil
	}
	return v
}

func (c *console) compare(ctx context.Context) any {
	v := c.sum(ctx)
	for c.bad == "" {
		c.skip()
		op := ""
		for _, o := range []string{"===", "!==", "==", "!=", "<=", ">=", "<", ">"} {
			if strings.HasPrefix(c.src[c.at:], o) {
				op = o
				break
			}
		}
		if op == "" {
			return v
		}
		c.eat(op)
		w := c.sum(ctx)
		c.place = nil
		if c.dry > 0 {
			continue
		}
		if op[0] == '=' || op[0] == '!' {
			v = sameValue(v, w) == (op[0] == '=')
			continue
		}
		a, ok := asNumber(v)
		b, ok2 := asNumber(w)
		n := 2 // nothing is so of what is no number
		if ok && ok2 {
			n = a.Cmp(&b.Rat)
		}
		v = n == 0 && len(op) == 2 || n == -1 && op[0] == '<' || n == 1 && op[0] == '>'
	}
	return v
}

func sameValue(v, w any) bool {
	if a, ok := asNumber(v); ok {
		b, ok := asNumber(w)
		return ok && a.Cmp(&b.Rat) == 0
	}
	switch v := v.(type) {
	case nil, jsUndefined:
		_, un := w.(jsUndefined)
		return un || w == nil
	case string:
		s, ok := w.(string)
		return ok && s == v
	case bool:
		b, ok := w.(bool)
		return ok && b == v
	case *jsObject:
		o, ok := w.(*jsObject)
		return ok && o == v
	}
	return false
}

// add is a + b, which joins what are not two numbers.
func (c *console) add(ctx context.Context, at int, v, w any) any {
	if c.dry > 0 {
		return jsUndefined{}
	}
	a, ok := v.(*jsNumber)
	b, ok2 := w.(*jsNumber)
	if ok && ok2 {
		return c.reckon(at, a, b, '+')
	}
	s := c.text(ctx, v) + c.text(ctx, w)
	if c.left -= len(s) / 64; len(s) > maxScript {
		return c.raise(at, "RangeError: Invalid string length")
	}
	return s
}

// on calls a method of a list, a text or a number. ok is false if there is none of that name.
func (c *console) on(ctx context.Context, f jsFunc, arg func(int) any) (v any, ok bool) {
	call := func(x any, i int) any {
		g, ok := arg(0).(*jsClosure)
		if !ok {
			return c.raise(c.call, "TypeError: object is not a function")
		}
		return c.enter(ctx, g, []any{x, whole(int64(i)), f.on})
	}
	whole64 := func(v any, other int) int {
		if n, ok := asNumber(v); ok {
			i := new(big.Int).Quo(n.Num(), n.Denom())
			return int(max(-1e6, min(1e6, float64(i.Int64()))))
		}
		return other
	}
	span := func(n int, back bool) (int, int) { // of slice, and of substring if it does not count from the end
		a, b := whole64(arg(0), 0), whole64(arg(1), n)
		if back {
			a, b = a+pick(a < 0, n, 0), b+pick(b < 0, n, 0)
		}
		a = min(max(a, 0), n)
		return a, min(max(b, a), n)
	}
	switch on := f.on.(type) {
	case []any:
		switch f.name {
		case "forEach", "map", "filter":
			l := []any{}
			for i, x := range on {
				if !c.step(ctx) {
					break
				}
				if y := call(x, i); c.bad != "" {
					break
				} else if f.name == "map" {
					l = append(l, y)
				} else if truthy(y) {
					l = append(l, x)
				}
			}
			return pick[any](f.name == "forEach", jsUndefined{}, l), true
		case "push":
			if c.left--; f.place != nil {
				c.store(f.place, append(on[:len(on):len(on)], arg(0)))
				c.left -= len(on) / 8
			}
			return whole(int64(len(on) + 1)), true
		case "join":
			var b strings.Builder
			sep := ","
			if s, ok := arg(0).(string); ok {
				sep = s
			}
			for i, x := range on {
				if i > 0 {
					b.WriteString(sep)
				}
				if b.WriteString(c.text(ctx, x)); b.Len() > maxScript {
					return c.raise(c.call, "RangeError: Invalid string length"), true
				}
			}
			return b.String(), true
		case "indexOf", "includes":
			i := slices.IndexFunc(on, func(x any) bool { return sameValue(x, arg(0)) })
			return pick[any](f.name == "includes", i >= 0, whole(int64(i))), true
		case "slice":
			a, b := span(len(on), true)
			return slices.Clone(on[a:b]), true
		}
	case string:
		switch f.name {
		case "indexOf", "includes", "startsWith":
			i := strings.Index(on, c.text(ctx, arg(0)))
			switch f.name {
			case "includes":
				return i >= 0, true
			case "startsWith":
				return i == 0, true
			}
			return whole(int64(i)), true
		case "slice", "substring":
			a, b := span(len(on), f.name == "slice")
			return on[a:b], true
		case "trim":
			return strings.TrimSpace(on), true
		case "split":
			l := []any{}
			for _, s := range strings.SplitN(on, c.text(ctx, arg(0)), 2000) {
				l = append(l, s)
			}
			c.left -= len(l)
			return l, true
		}
	case *jsNumber:
		op := map[string]byte{"plus": '+', "add": '+', "minus": '-', "sub": '-', "times": '*', "mul": '*', "div": '/', "dividedBy": '/'}[f.name]
		if op != 0 {
			return c.reckon(c.call, on, arg(0), op), true
		}
		w, ok := asNumber(arg(0))
		n := 2
		if ok {
			n = on.Cmp(&w.Rat)
		}
		switch f.name {
		case "gt", "greaterThan":
			return n == 1, true
		case "gte", "greaterThanOrEqualTo":
			return n == 0 || n == 1, true
		case "lt", "lessThan":
			return n == -1, true
		case "lte", "lessThanOrEqualTo":
			return n == 0 || n == -1, true
		case "eq", "equals":
			return n == 0, true
		case "isZero":
			return on.Sign() == 0, true
		case "toString":
			if whole64(arg(0), 10) == 16 && on.IsInt() {
				return on.Num().Text(16), true
			}
		}
	}
	return nil, false
}

// jsMethods are those of on.
var jsMethods = strings.Fields("forEach map filter push join indexOf includes slice startsWith substring trim split plus add minus sub times mul div dividedBy gt greaterThan gte greaterThanOrEqualTo lt lessThan lte lessThanOrEqualTo eq equals isZero toString toNumber toFixed toLowerCase toUpperCase")

// global calls a function that belongs to nothing.
func (c *console) global(ctx context.Context, name string, args []any) (v any, ok bool) {
	arg := func(i int) any {
		if i < len(args) {
			return args[i]
		}
		return jsUndefined{}
	}
	switch name {
	case "console.log":
		l := make([]string, len(args))
		for i, a := range args {
			if s, ok := a.(string); ok {
				l[i] = s
				c.left -= len(s) / 64
			} else {
				l[i] = c.show(ctx, a, 0, false)
			}
		}
		if c.p != nil && !put(c.p, strings.Join(l, " ")+"\n") {
			c.over, c.bad = true, "Error: interrupted\n"
		}
		return jsUndefined{}, true
	case "Number", "parseInt", "parseFloat", "Math.floor":
		n, ok := asNumber(arg(0))
		if !ok {
			return "NaN", true
		}
		if name == "parseInt" || name == "Math.floor" {
			i := new(big.Int).Div(n.Num(), n.Denom())
			return (&jsNumber{}).set(new(big.Rat).SetInt(i)), true
		}
		return n, true
	case "String":
		return c.text(ctx, arg(0)), true
	case "JSON.stringify":
		s := cleanJSON(c.plain(arg(0), 0))
		if c.left -= len(s) / 64; len(s) > maxScript {
			return c.raise(c.call, "RangeError: Invalid string length"), true
		}
		return s, true
	case "Object.keys":
		return elements(arg(0), false), true
	}
	return nil, false
}

// jsGlobals have the functions of global under them.
var jsGlobals = map[string][]string{"console": {"log"}, "Math": {"floor"}, "JSON": {"stringify"}, "Object": {"keys"}, "Number": nil, "parseInt": nil, "parseFloat": nil, "String": nil}
