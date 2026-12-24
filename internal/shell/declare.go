package shell

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func itoa(n int) string { return strconv.Itoa(n) }

// assignment performs name=value and its relatives outside a declaration. temp is for one before a command.
func (r *runner) assignment(ctx context.Context, a *assign, temp bool) bool {
	name := r.deref(a.name)
	index := a.index
	if base, w, ok := r.target(name); ok && w != nil && index == nil {
		name, index = base, w
	}
	old := r.lookup(name)
	v, ok := r.assigned(ctx, a, index, name, old, old.Kind)
	if !ok {
		return false
	}
	if temp {
		if old.ReadOnly || r.fixed(name) {
			r.readonly(name)
			return false
		}
		v.Exported = true
		return r.put(r.vars, name, v)
	}
	return r.assign(name, v)
}

// assigned works out the value an assignment gives a variable that was old, as an array when kind says so.
func (r *runner) assigned(ctx context.Context, a *assign, index *word, name string, old variable, kind kind) (variable, bool) {
	op := "="
	if a.add {
		op = "+="
	}
	if a.array {
		r.traceText(ctx, a.src)
		if !a.add {
			old = variable{attr: old.attr}
		}
		v, _, ok := r.arrayValue(ctx, a.elems, name, old, kind)
		return v, ok
	}
	val := a.text
	if !a.quoted {
		var ok bool
		if val, ok = r.value(ctx, a.value); !ok {
			return variable{}, false
		}
	}
	if r.opts.xtrace && !r.dash {
		at := ""
		if index != nil {
			at = "[" + index.src + "]"
		}
		r.traceText(ctx, name+at+op+quoteTrace(val))
	}
	if index == nil && (kind == kindList || kind == kindMap) {
		index = zero
	}
	if index != nil {
		return r.setElem(ctx, name, old, kind, index, val, a.add)
	}
	if a.add {
		var ok bool
		s, _ := r.scalar(old)
		if val, ok = r.appended(ctx, old, s, val); !ok {
			return variable{}, false
		}
	}
	return variable{Set: true, Kind: kindString, Str: val}, true
}

// appended is what += makes of a value.
func (r *runner) appended(ctx context.Context, v variable, old, more string) (string, bool) {
	if strings.Contains(v.attr, "i") {
		x, e := r.evaluate(ctx, or(old, "0"))
		if e == nil {
			var y int64
			if y, e = r.evaluate(ctx, more); e == nil {
				return strconv.FormatInt(x+y, 10), true
			}
		}
		r.arithErr("", e)
		r.abandon()
		return "", false
	}
	if len(old)+len(more) > maxValue {
		r.tooBig(int64(len(old) + len(more)))
		return "", false
	}
	return old + more, true
}

// setElem returns old with one element changed.
func (r *runner) setElem(ctx context.Context, name string, old variable, kind kind, index *word, val string, app bool) (variable, bool) {
	bad := func() (variable, bool) {
		r.errorf("%s[%s]: bad array subscript", name, index.src)
		return old, false
	}
	if kind == kindMap {
		k, ok := r.literal(ctx, index)
		if !ok {
			return old, false
		}
		if k == "" {
			return bad()
		}
		m := maps.Clone(old.Map)
		if m == nil {
			m = map[string]string{}
		}
		if app {
			if val, ok = r.appended(ctx, old, m[k], val); !ok {
				return old, false
			}
		}
		m[k] = val
		return variable{Set: true, Kind: kindMap, Map: m, attr: old.attr}, true
	}
	if index.src == "" || index.src == "@" || index.src == "*" {
		return bad()
	}
	n, ok := r.arithm(ctx, "", index)
	if !ok {
		r.abandon()
		return old, false
	}
	l := asList(old)
	if n < 0 {
		n += int64(l.next())
	}
	if n < 0 || n > 1<<62 {
		return bad()
	}
	if app {
		s, _ := l.get(int(n))
		if val, ok = r.appended(ctx, old, s, val); !ok {
			return old, false
		}
	}
	l.set(int(n), val)
	v := l.variable()
	v.attr = old.attr
	return v, true
}

// arrayValue is the value of a=(…). shown is what set -x says of it in a declaration.
func (r *runner) arrayValue(ctx context.Context, elems []elem, name string, old variable, kind kind) (v variable, shown string, ok bool) {
	var said []string
	say := func(k, s string, keyed bool) {
		switch {
		case !r.opts.xtrace:
		case keyed:
			said = append(said, "["+quoteSingle(k)+"]="+quoteSingle(s))
		default:
			said = append(said, quoteSingle(s))
		}
	}
	v = old
	if kind != kindMap {
		kind = kindList
		l := asList(old)
		v = l.variable()
	} else {
		v = variable{Set: true, Kind: kindMap, Map: maps.Clone(old.Map)}
		if v.Map == nil {
			v.Map = map[string]string{}
		}
	}
	v.attr = old.attr
	if kind == kindMap {
		var plain []string
		for _, e := range elems {
			if e.index == nil {
				f, ok := r.fields(ctx, []*word{e.value})
				if !ok {
					return old, "", false
				}
				plain = append(plain, f...)
				continue
			}
			k, ok1 := r.literal(ctx, e.index)
			s, ok2 := r.value(ctx, e.value)
			if !ok1 || !ok2 {
				return old, "", false
			}
			if k == "" {
				r.errorf("%s[%s]: bad array subscript", name, e.index.src)
				continue
			}
			if e.add {
				if s, ok1 = r.appended(ctx, old, v.Map[k], s); !ok1 {
					return old, "", false
				}
			}
			say(k, s, true)
			v.Map[k] = s
		}
		for i := 0; i < len(plain); i += 2 { // a=(k v k v)
			s := ""
			if i+1 < len(plain) {
				s = plain[i+1]
			}
			say(plain[i], s, true)
			v.Map[plain[i]] = s
		}
		return v, strings.Join(said, " "), true
	}
	l := asList(old)
	at := l.next()
	for _, e := range elems {
		if e.index != nil {
			n, ok := r.arithm(ctx, "", e.index)
			if !ok {
				r.abandon()
				return old, "", false
			}
			if n < 0 {
				n += int64(l.next())
			}
			if n < 0 || n > 1<<62 {
				r.errorf("%s[%s]: bad array subscript", name, e.index.src)
				continue
			}
			s, ok := r.value(ctx, e.value)
			if ok && e.add {
				was, _ := l.get(int(n))
				s, ok = r.appended(ctx, old, was, s)
			}
			if !ok {
				return old, "", false
			}
			say(strconv.FormatInt(n, 10), s, true)
			l.set(int(n), s)
			at = int(n) + 1
			continue
		}
		f, ok := r.fields(ctx, []*word{e.value})
		if !ok {
			return old, "", false
		}
		for _, s := range f {
			say("", s, false)
			l.set(at, s)
			at++
		}
	}
	v = l.variable()
	v.attr = old.attr
	return v, strings.Join(said, " "), true
}

// array is an indexed array being changed. keys is nil while the elements are 0, 1, 2 and so on.
type array struct {
	vals  []string
	keys  []int
	owned bool // vals may be written in place
}

func asList(v variable) *array {
	switch {
	case v.Kind == kindList:
		return &array{vals: v.List, keys: slices.Clone(v.Indexes)}
	case v.Kind == kindString && v.Set, v.Kind == kindNone && v.Set:
		return &array{vals: []string{v.Str}}
	}
	return &array{owned: true}
}

func (a *array) next() int {
	if n := len(a.keys); n > 0 {
		return a.keys[n-1] + 1
	}
	return len(a.vals)
}

func (a *array) get(i int) (string, bool) {
	if a.keys != nil {
		var ok bool
		if i, ok = slices.BinarySearch(a.keys, i); !ok {
			return "", false
		}
	}
	if i < 0 || i >= len(a.vals) {
		return "", false
	}
	return a.vals[i], true
}

func (a *array) own() {
	if !a.owned {
		a.vals, a.owned = slices.Clone(a.vals), true
	}
}

func (a *array) set(i int, s string) {
	if a.keys == nil {
		switch {
		case i == len(a.vals):
			a.vals = append(a.vals, s) // clipped where shared, so this does not write into another copy
			return
		case i < len(a.vals):
			a.own()
			a.vals[i] = s
			return
		}
		a.keys = make([]int, len(a.vals))
		for j := range a.keys {
			a.keys[j] = j
		}
	}
	a.own()
	at, ok := slices.BinarySearch(a.keys, i)
	if ok {
		a.vals[at] = s
		return
	}
	a.keys = slices.Insert(a.keys, at, i)
	a.vals = slices.Insert(a.vals, at, s)
}

func (a *array) unset(i int) {
	if a.keys == nil {
		if i < 0 || i >= len(a.vals) {
			return
		}
		if i == len(a.vals)-1 {
			a.vals = slices.Clip(a.vals[:i])
			return
		}
		a.keys = make([]int, len(a.vals))
		for j := range a.keys {
			a.keys[j] = j
		}
	}
	if at, ok := slices.BinarySearch(a.keys, i); ok {
		a.own()
		a.keys = slices.Delete(a.keys, at, at+1)
		a.vals = slices.Delete(a.vals, at, at+1)
	}
}

func (a *array) variable() variable {
	v := variable{Set: true, Kind: kindList, List: a.vals}
	for i, k := range a.keys {
		if i != k {
			v.Indexes = a.keys
			break
		}
	}
	return v
}

// decl is one operand of declare and its relatives: an assignment from the source, or a word made by expansion.
type decl struct {
	as   *assign
	word string
}

var declarers = map[string]bool{"declare": true, "typeset": true, "local": true, "export": true, "readonly": true}

// declares reports whether a command is one whose operands were read as assignments.
func (r *runner) declares(w *word) bool {
	return declarers[w.src] && !w.quoted && r.funcs[w.src] == nil && !r.disabled[w.src] && (!r.dash || !bashOnly[w.src])
}

// declCommand is declare, local, export, readonly or typeset.
func (r *runner) declCommand(ctx context.Context, st *stmt, c *simple) {
	name := c.words[0].src
	undo, ok := r.redirect(ctx, st.redirs)
	defer undo(false)
	if !ok {
		r.status = r.redirStatus()
		if r.dash && specialBuiltins[name] {
			r.discard(2)
		}
		return
	}
	for _, a := range c.assigns {
		if !r.assignment(ctx, a, false) && r.stopped(ctx) {
			return
		}
	}
	var items []decl
	for _, w := range c.words[1:] {
		if w.assign != nil {
			items = append(items, decl{as: w.assign})
			continue
		}
		l, ok := r.fields(ctx, []*word{w})
		if !ok {
			return
		}
		for _, s := range l {
			items = append(items, decl{word: s})
		}
	}
	r.status = r.declareAll(ctx, name, items)
	r.spare(name)
	r.pipes = nil
	last := name
	if len(items) > 0 {
		it := items[len(items)-1]
		if last = it.word; it.as != nil {
			if last = it.as.name; !it.as.array && it.as.index == nil {
				last += map[bool]string{true: "+=", false: "="}[it.as.add] + it.as.text
			}
		}
	}
	r.lastArg(last)
}

// declareBuiltin is the same with words only, as after "builtin".
func declareBuiltin(name string) builtin {
	return func(r *runner, ctx context.Context, args []string) int {
		items := make([]decl, len(args))
		for i, a := range args {
			items[i].word = a
		}
		return r.declareAll(ctx, name, items)
	}
}

// settle expands the values of the operands, and shows the command under set -x.
func (r *runner) settle(ctx context.Context, name string, items []decl) ([]decl, bool) {
	words := []string{name}
	for i, it := range items {
		if it.as == nil {
			words = append(words, r.traced(it.word))
			continue
		}
		if it.as.array || it.as.index != nil {
			words = append(words, it.as.name)
			continue
		}
		s, ok := it.as.text, true
		if !it.as.quoted {
			s, ok = r.value(ctx, it.as.value)
		}
		if !ok {
			return nil, false
		}
		c := *it.as
		c.quoted, c.text = true, s
		items[i].as = &c
		words = append(words, r.traced(c.name+map[bool]string{true: "+=", false: "="}[c.add]+s))
	}
	if r.opts.xtrace {
		kind := kindList
		for _, it := range items {
			if it.as == nil && strings.HasPrefix(it.word, "-") && strings.Contains(it.word, "A") {
				kind = kindMap
			}
			if it.as != nil && it.as.array {
				old := r.lookup(it.as.name)
				if old.Kind == kindMap {
					kind = kindMap
				}
				if _, said, ok := r.arrayValue(ctx, it.as.elems, it.as.name, old, kind); ok {
					r.traceText(ctx, it.as.name+"=("+said+")")
				}
			}
		}
		r.printErr(r.ps4(ctx) + strings.Join(words, " ") + "\n")
	}
	return items, true
}

func (r *runner) traced(s string) string {
	if r.dash {
		return s
	}
	return quoteTrace(s)
}

func (r *runner) declareAll(ctx context.Context, name string, items []decl) int {
	items, ok := r.settle(ctx, name, items)
	if !ok {
		return max(r.status, 1)
	}
	allowed := map[string]string{"export": "fnp", "readonly": "aAfp"}[name]
	if allowed == "" {
		allowed = "aAilucnrxtgpfFI"
	}
	if r.dash {
		allowed = "p"
	}
	on, off := "", ""
	for len(items) > 0 && items[0].as == nil && len(items[0].word) > 1 && (items[0].word[0] == '-' || items[0].word[0] == '+' && name != "export" && name != "readonly" && !r.dash) {
		w := items[0].word
		items = items[1:]
		if w == "--" {
			break
		}
		for _, c := range w[1:] {
			if !strings.ContainsRune(allowed, c) {
				if r.dash {
					r.errorf("%s: Illegal option %c%c", name, w[0], c)
					r.discard(2)
					return 2
				}
				r.errorf("%s: %c%c: invalid option", name, w[0], c)
				return r.usage(name)
			}
		}
		if w[0] == '-' {
			on += w[1:]
		} else {
			off += w[1:]
		}
	}
	has := func(c string) bool { return strings.Contains(on, c) }
	switch name {
	case "export":
		if has("n") {
			on, off = strings.ReplaceAll(on, "n", ""), off+"x"
		} else {
			on += "x"
		}
	case "readonly":
		on += "r"
	}
	fn := r.vars
	for fn != nil && !fn.function {
		fn = fn.up
	}
	if name == "local" && fn == nil {
		if r.dash {
			r.errorf("local: not in a function")
			r.discard(2)
			return 2
		}
		r.errorf("local: can only be used in a function")
		return 1
	}
	if has("f") || has("F") {
		return r.declareFunctions(ctx, items, name, on)
	}
	if len(items) == 0 {
		if name == "local" && r.dash {
			return 0
		}
		return r.print(ctx, name, r.showVars(name, on, fn))
	}
	st := 0
	for _, it := range items {
		n, a := it.word, it.as
		if a == nil {
			if k, v, ok := strings.Cut(it.word, "="); ok {
				k, app := strings.CutSuffix(k, "+")
				n, a = k, &assign{name: k, add: app, quoted: true, text: v}
			}
		} else {
			n = a.name
		}
		var index *word
		if a != nil {
			index = a.index
		}
		if base, w, ok := r.target(n); ok && w != nil && !r.dash {
			if n = base; a != nil {
				index = w
			}
		}
		if !validName(n) {
			said := it.word
			if it.as != nil {
				said = it.as.src
			}
			if r.dash {
				r.errorf("%s: %s: bad variable name", name, n)
				r.discard(2)
				return 2
			}
			r.errorf("%s: `%s': not a valid identifier", name, said)
			st = 1
			continue
		}
		if has("p") && !r.dash && a == nil {
			v := r.lookup(n)
			if !v.declared() {
				if d, ok := r.dynamic(n); ok {
					v = d
				} else {
					r.errorf("%s: %s: not found", name, n)
					st = 1
					continue
				}
			}
			st |= r.print(ctx, name, r.showVar(n, v))
			continue
		}
		if !r.declareOne(ctx, name, n, a, index, on, off, r.declScope(name, n, fn, has("g"))) {
			st = 1
			if r.stopped(ctx) {
				return st
			}
			if r.dash {
				r.discard(2)
				return 2
			}
		}
	}
	return st
}

func (r *runner) declScope(cmd, name string, fn *scope, global bool) *scope {
	switch {
	case global:
		return r.vars.global()
	case fn != nil && cmd != "export" && cmd != "readonly":
		return fn
	}
	if s := r.vars.find(name); s != nil {
		return s
	}
	return r.vars.global()
}

func (r *runner) declareOne(ctx context.Context, cmd, name string, a *assign, index *word, on, off string, s *scope) bool {
	old, had := s.vars[name]
	if old.Kind == kindRef && !strings.Contains(on+off, "n") {
		name = r.deref(name)
		s = r.declScope(cmd, name, s, false)
		old, had = s.vars[name]
	}
	who := cmd + ": "
	if cmd == "export" || cmd == "readonly" {
		who = ""
	}
	if r.dash {
		who = cmd + ": "
	}
	if r.fixed(name) && a == nil {
		return true
	}
	locked := old.ReadOnly || r.fixed(name) || !had && s.function && r.lookup(name).ReadOnly
	if locked && (a != nil || strings.Contains(off, "r") || !had) {
		r.errorf(map[bool]string{true: "%s%s: is read only", false: "%s%s: readonly variable"}[r.dash], who, name)
		return false
	}
	if !had && s.function { // local x keeps the value it had outside: any in dash, one from x=1 f in bash
		if o := s.up.find(name); o != nil && (r.dash || !o.function && o.up != nil) {
			old = o.vars[name]
			old.Local, old.ReadOnly = true, false
		}
	}
	attr := old.attr
	for _, c := range "tiluc" {
		if strings.ContainsRune(off, c) || strings.ContainsRune(on, c) {
			attr = strings.ReplaceAll(attr, string(c), "")
		}
		if strings.ContainsRune(on, c) {
			if c != 'i' && c != 't' {
				attr = strings.Trim(attr, "luc")
			}
			attr += string(c)
		}
	}
	old.attr = attr
	kind := old.Kind
	switch {
	case strings.Contains(on, "a") && kind != kindMap:
		kind = kindList
	case strings.Contains(on, "A") && kind != kindList:
		kind = kindMap
	case strings.ContainsAny(on, "aA"):
		if (kind == kindMap) != strings.Contains(on, "A") {
			r.errorf("%s: %s: cannot convert %s array", cmd, name, map[bool]string{true: "associative to indexed", false: "indexed to associative"}[kind == kindMap])
			return false
		}
	}
	v := old
	switch {
	case strings.Contains(on, "n"):
		v.Kind = kindRef
		if a != nil {
			to, ok := a.text, true
			if !a.quoted {
				to, ok = r.value(ctx, a.value)
			}
			switch base, _, good := r.target(to); {
			case !ok:
				return false
			case to == "":
				r.errorf("%s: `': not a valid identifier", cmd)
				return false
			case !good || !validName(base):
				r.errorf("%s: `%s': invalid variable name for name reference", cmd, to)
				return false
			case to == name && s.function:
				r.errorf("%s: warning: %s: circular name reference", cmd, name)
			case to == name:
				r.errorf("%s: %s: nameref variable self references not allowed", cmd, name)
				return false
			}
			v.Str, v.Set = to, true
		}
	case strings.Contains(off, "n") && old.Kind == kindRef:
		v.Kind = kindString
	case a != nil:
		as := a
		if a.quoted && kind != kindString && (kind == kindList || kind == kindMap) && index == nil && strings.HasPrefix(a.text, "(") && strings.HasSuffix(a.text, ")") {
			as = r.compoundText(name, a)
		}
		x := r.opts.xtrace
		r.opts.xtrace = x && (cmd == "export" || cmd == "readonly") && !as.array
		was := old
		if !had && !r.dash {
			was = variable{attr: attr}
		}
		var ok bool
		v, ok = r.assigned(ctx, as, index, name, was, kind)
		r.opts.xtrace = x
		if !ok {
			return false
		}
	case kind != old.Kind && kind == kindList:
		if v.Kind = kind; old.Set {
			v = asList(old).variable()
		}
	case kind != old.Kind && kind == kindMap:
		if v.Kind = kind; old.Set {
			v.Map, v.Str = map[string]string{"0": old.Str}, ""
		}
	}
	v.attr, v.Local = attr, old.Local || s.function
	v.Exported = (old.Exported || strings.Contains(on, "x") || r.opts.allexport && a != nil) && !strings.Contains(off, "x")
	v.ReadOnly = old.ReadOnly
	if old.ReadOnly { // only its attributes change
		s.vars[name] = v
		return true
	}
	if a == nil { // attributes do not change the value that is there
		v.attr = ""
	}
	if !r.put(s, name, v) {
		return false
	}
	v = s.vars[name]
	v.attr = attr
	v.ReadOnly = strings.Contains(on, "r")
	s.vars[name] = v
	return true
}

// compoundText reads the value of declare -a x='(1 2)' as an array.
func (r *runner) compoundText(name string, a *assign) *assign {
	p := r.parser(name+"="+a.text, max(r.line, 1))
	var w *word
	if err := p.catch(func() { w = p.word(atPrefix) }); err != nil || w.assign == nil || !w.assign.array {
		return a
	}
	w.assign.add = a.add
	return w.assign
}

// showVar is a line of declare -p.
func (r *runner) showVar(name string, v variable) string {
	var b strings.Builder
	b.WriteString("declare -" + or(v.flags(), "-") + " " + name)
	if v.Set {
		b.WriteString("=" + v.show(true))
	}
	b.WriteByte('\n')
	return b.String()
}

// show is a value as declare -p has it, or set.
func (v variable) show(declared bool) string {
	switch v.Kind {
	case kindList:
		l := make([]string, len(v.List))
		for i, s := range v.List {
			l[i] = "[" + strconv.Itoa(v.key(i)) + "]=" + quoteDouble(s)
		}
		return "(" + strings.Join(l, " ") + ")"
	case kindMap:
		var b strings.Builder
		b.WriteByte('(')
		for _, k := range v.keys() {
			b.WriteString("[" + quoteKey(k) + "]=" + quoteDouble(v.Map[k]) + " ")
		}
		b.WriteByte(')')
		return b.String()
	}
	if declared {
		return quoteDouble(v.Str)
	}
	return quoteSet(v.Str)
}

// hidden are variables bash makes up that set lists all the same.
var hidden = []string{"BASHOPTS", "BASH_ALIASES", "BASH_ARGC", "BASH_ARGV", "BASH_CMDS", "BASH_LINENO", "BASH_SOURCE", "DIRSTACK", "EUID", "GROUPS", "PPID",
	"SHELLOPTS", "UID"}

// showVars lists variables: all of them for declare and set, or those with an attribute.
func (r *runner) showVars(cmd, on string, fn *scope) string {
	all := map[string]variable{}
	if cmd == "local" && !strings.Contains(on, "p") {
		maps.Copy(all, fn.vars)
	} else {
		if !r.dash {
			for _, k := range hidden {
				v := list(nil)
				switch k {
				case "EUID", "UID", "PPID":
					v = r.get(k)
					v.attr, v.ReadOnly = "i", true
				case "BASHOPTS", "SHELLOPTS":
					v = r.get(k)
					v.ReadOnly = true
				case "BASH_ALIASES", "BASH_CMDS":
					v = variable{Set: true, Kind: kindMap}
				}
				all[k] = v
			}
		}
		r.each(func(k string, v variable) {
			if v.declared() {
				all[k] = v
			}
		})
	}
	if r.dash && cmd == "set" {
		all["PPID"] = r.get("PPID")
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(all)) {
		v := all[k]
		only := func(c string, is bool) bool { return strings.Contains(on, c) && !is }
		switch {
		case only("x", v.Exported), only("r", v.ReadOnly), only("a", v.Kind == kindList), only("A", v.Kind == kindMap), only("n", v.Kind == kindRef),
			only("i", strings.Contains(v.attr, "i")), only("l", strings.Contains(v.attr, "l")), only("u", strings.Contains(v.attr, "u")):
			continue
		case r.dash:
			s := k
			if v.Set {
				s += "=" + quoteSingle(v.Str)
			}
			if cmd != "set" {
				s = cmd + " " + s
			}
			b.WriteString(s + "\n")
		case cmd != "set" && on != "" || cmd == "local":
			b.WriteString(r.showVar(k, v))
		case !v.Set:
		default:
			b.WriteString(k + "=" + v.show(false) + "\n")
		}
		if b.Len() > maxValue {
			break
		}
	}
	return b.String()
}

// declareFunctions is declare -f and -F, export -f and readonly -f.
func (r *runner) declareFunctions(ctx context.Context, items []decl, cmd, on string) int {
	names := strings.Contains(on, "F")
	marks := cmd == "export" || cmd == "readonly" || strings.ContainsAny(on, "xr")
	flags := func(f *function) string {
		s := "f"
		if f.readonly {
			s += "r"
		}
		if f.exported {
			s += "x"
		}
		return s
	}
	st := 0
	if len(items) == 0 {
		var b strings.Builder
		for _, n := range slices.Sorted(maps.Keys(r.funcs)) {
			f := r.funcs[n]
			if strings.Contains(on, "x") && !f.exported || strings.Contains(on, "r") && !f.readonly {
				continue
			}
			if !names {
				b.WriteString(f.show(n))
			}
			if names || flags(f) != "f" || strings.Contains(on, "p") {
				b.WriteString("declare -" + flags(f) + " " + n + "\n")
			}
		}
		return r.print(ctx, cmd, b.String())
	}
	for _, it := range items {
		n := it.word
		if it.as != nil {
			n = it.as.src
		}
		f := r.funcs[n]
		switch {
		case f == nil:
			if cmd == "export" || cmd == "readonly" {
				r.errorf("%s: %s: not a function", cmd, n)
			}
			st = 1
		case marks && !strings.Contains(on, "p"):
			r.unshare()
			c := *f
			c.exported = c.exported || strings.Contains(on, "x")
			c.readonly = c.readonly || strings.Contains(on, "r")
			r.funcs[n] = &c
		case names:
			st |= r.print(ctx, cmd, n+"\n")
		default:
			st |= r.print(ctx, cmd, f.show(n))
			if flags(f) != "f" && strings.Contains(on, "p") {
				st |= r.print(ctx, cmd, "declare -"+flags(f)+" "+n+"\n")
			}
		}
	}
	return st
}

// metas are the characters that make bash quote a word it shows.
const metas = " \t\n'\"\\|&;()<>!{}*[?]^$`"

// needsQuotes reports whether the shell would read s as something other than the text it is.
func needsQuotes(s string) bool {
	if strings.ContainsAny(s, metas) || strings.HasPrefix(s, "#") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '~' && (i == 0 || s[i-1] == '=' || s[i-1] == ':') {
			return true
		}
	}
	return false
}

// odd reports whether s has characters that need $'…'.
func odd(s string) bool {
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && n == 1 || c != ' ' && !unicode.IsGraphic(c) {
			return true
		}
		i += n
	}
	return false
}

// quoteTrace is how set -x shows an argument.
func quoteTrace(s string) string {
	switch {
	case s == "":
		return "''"
	case needsQuotes(s):
		return quoteSingle(s)
	case odd(s):
		return quoteANSI(s)
	}
	return s
}

// quoteSet is how set shows a value.
func quoteSet(s string) string {
	switch {
	case odd(s):
		return quoteANSI(s)
	case needsQuotes(s):
		return quoteSingle(s)
	}
	return s
}

// quoteValue is ${x@Q}.
func quoteValue(s string) string {
	if odd(s) {
		return quoteANSI(s)
	}
	return quoteSingle(s)
}

func quoteSingle(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func quoteDouble(s string) string {
	if odd(s) {
		return quoteANSI(s)
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(s) + `"`
}

// quoteKey is a subscript of an associative array.
func quoteKey(s string) string {
	if needsQuotes(s) || odd(s) || s == "@" {
		return quoteDouble(s)
	}
	return s
}

// quoteBackslash is printf %q.
func quoteBackslash(s string) string {
	switch {
	case s == "":
		return "''"
	case odd(s):
		return quoteANSI(s)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(metas+",", c) >= 0 || c == '#' && i == 0 || c == '~' && (i == 0 || s[i-1] == ':' || s[i-1] == '=') {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func quoteANSI(s string) string {
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		if k := strings.IndexRune("\a\b\x1b\f\n\r\t\v'\\", c); k >= 0 {
			b.WriteByte('\\')
			b.WriteByte("abEfnrtv'\\"[k])
		} else if c == utf8.RuneError && n == 1 || !unicode.IsGraphic(c) {
			for _, x := range []byte(s[i : i+n]) {
				fmt.Fprintf(&b, `\%03o`, x)
			}
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	b.WriteByte('\'')
	return b.String()
}

// ansiC is what $'…' stands for. It ends at a NUL.
func ansiC(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		number := func(from, most, base int) (int64, int) {
			n := 0
			for n < most && from+n < len(s) && strings.IndexByte("0123456789abcdef"[:base], lower(s[from+n])) >= 0 {
				n++
			}
			v, _ := strconv.ParseInt(or(s[from:from+n], "0"), base, 64)
			return v, n
		}
		switch c := s[i]; c {
		case 'a', 'b', 'f', 'n', 'r', 't', 'v':
			b = append(b, "\a\b\f\n\r\t\v"[strings.IndexByte("abfnrtv", c)])
		case 'e', 'E':
			b = append(b, 27)
		case '\\', '\'', '"', '?':
			b = append(b, c)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v, n := number(i, 3, 8)
			i += n - 1
			if v&255 == 0 {
				return string(b)
			}
			b = append(b, byte(v))
		case 'x':
			v, n := number(i+1, 2, 16)
			if n == 0 {
				b = append(b, '\\', c)
				break
			}
			if i += n; v == 0 {
				return string(b)
			}
			b = append(b, byte(v))
		case 'u', 'U':
			v, n := number(i+1, map[byte]int{'u': 4, 'U': 8}[c], 16)
			if n == 0 {
				b = append(b, '\\', c)
				break
			}
			if i += n; v == 0 {
				return string(b)
			}
			b = appendCode(b, v)
		case 'c':
			if i+1 == len(s) {
				b = append(b, '\\', c)
				break
			}
			i++
			if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\\' {
				i++
			}
			b = append(b, s[i]&31)
		default:
			b = append(b, '\\', c)
		}
	}
	return string(b)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// appendCode adds a character by its number, in UTF-8 even past the end of Unicode, as bash does.
func appendCode(b []byte, v int64) []byte {
	switch {
	case v < 0x80:
		return append(b, byte(v))
	case v < 0x800:
		return append(b, byte(0xc0|v>>6), byte(0x80|v&63))
	case v < 0x10000:
		return append(b, byte(0xe0|v>>12), byte(0x80|v>>6&63), byte(0x80|v&63))
	case v < 0x200000:
		return append(b, byte(0xf0|v>>18), byte(0x80|v>>12&63), byte(0x80|v>>6&63), byte(0x80|v&63))
	}
	return b
}
