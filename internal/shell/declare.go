package shell

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

type assignMode uint8

const (
	assignPlain assignMode = iota
	assignTemp             // before a command: A=1 cmd
)

// assignment performs a[=+[]]… outside a declaration.
func (r *runner) assignment(ctx context.Context, a *syntax.Assign, how assignMode) bool {
	if a.Name == nil {
		return true
	}
	name := a.Name.Value
	old := r.lookup(name)
	for i := 0; old.Kind == expand.NameRef && i < 10; i++ {
		name = old.Str
		old = r.lookup(name)
	}
	v, ok := r.assigned(ctx, a, old, 0)
	if !ok {
		return false
	}
	if how == assignTemp {
		if old.ReadOnly {
			r.readonly(name)
			return false
		}
		v.Exported = true
		return r.put(r.vars, name, v)
	}
	return r.assign(name, v)
}

// assigned works out the value an assignment gives a variable that was old. kind is Indexed or Associative when a
// declaration says so.
func (r *runner) assigned(ctx context.Context, a *syntax.Assign, old expand.Variable, kind expand.ValueKind) (expand.Variable, bool) {
	if kind == 0 {
		kind = old.Kind
	}
	v := expand.Variable{Set: true, Kind: expand.String}
	switch {
	case a.Array != nil:
		if !a.Append {
			old = expand.Variable{}
		}
		return r.arrayValue(ctx, a.Array, old, kind)
	case a.Index != nil:
		val, ok := r.value(ctx, a.Value)
		if !ok {
			return v, false
		}
		return r.setElem(ctx, old, kind, a.Index, val, a.Append)
	}
	val, ok := r.value(ctx, a.Value)
	if !ok {
		return v, false
	}
	switch kind {
	case expand.Indexed, expand.Associative:
		zero := &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "0"}}}
		return r.setElem(ctx, old, kind, zero, val, a.Append)
	}
	if a.Append {
		if strings.Contains(r.attrs[a.Name.Value], "i") {
			val = or(old.String(), "0") + "+(" + val + ")"
		} else {
			if len(old.String())+len(val) > maxValue {
				r.tooBig(int64(len(old.String()) + len(val)))
				return v, false
			}
			val = old.String() + val
		}
	}
	v.Str = val
	return v, true
}

// key expands the subscript of an associative array, which is text even where it looks like arithmetic (a-b).
func (r *runner) key(ctx context.Context, x syntax.ArithmExpr) (string, bool) {
	if w, ok := x.(*syntax.Word); ok {
		return r.literal(ctx, w)
	}
	return r.text(x), true
}

func (r *runner) setElem(ctx context.Context, old expand.Variable, kind expand.ValueKind, idx syntax.ArithmExpr, val string, app bool) (expand.Variable, bool) {
	if kind == expand.Associative {
		k, ok := r.key(ctx, idx)
		if !ok {
			return old, false
		}
		m := maps.Clone(old.Map)
		if m == nil {
			m = map[string]string{}
		}
		if app {
			val = m[k] + val
		}
		m[k] = val
		return expand.Variable{Set: true, Kind: expand.Associative, Map: m}, true
	}
	i, ok := r.arithm(ctx, "", idx)
	if !ok {
		return old, false
	}
	l := asList(old)
	if i < 0 {
		i += l.next()
	}
	if i < 0 {
		r.errorf("[%s]: bad array subscript", r.text(idx))
		return old, false
	}
	if app {
		s, _ := l.get(i)
		val = s + val
	}
	l.set(i, val)
	return l.variable(), true
}

func (r *runner) arrayValue(ctx context.Context, x *syntax.ArrayExpr, old expand.Variable, kind expand.ValueKind) (expand.Variable, bool) {
	if kind == expand.Associative {
		m := maps.Clone(old.Map)
		if m == nil {
			m = map[string]string{}
		}
		var words []string
		for _, e := range x.Elems {
			if e.Index == nil {
				f, ok := r.fields(ctx, []*syntax.Word{e.Value})
				if !ok {
					return old, false
				}
				words = append(words, f...)
				continue
			}
			k, ok1 := r.key(ctx, e.Index)
			v, ok2 := r.value(ctx, e.Value)
			if !ok1 || !ok2 {
				return old, false
			}
			m[k] = v
		}
		for i := 0; i < len(words); i += 2 { // a=(k v k v)
			v := ""
			if i+1 < len(words) {
				v = words[i+1]
			}
			m[words[i]] = v
		}
		return expand.Variable{Set: true, Kind: expand.Associative, Map: m}, true
	}
	l := asList(old)
	at := l.next()
	for _, e := range x.Elems {
		if e.Index != nil {
			i, ok := r.arithm(ctx, "", e.Index)
			if !ok || i < 0 {
				return old, false
			}
			v, ok := r.value(ctx, e.Value)
			if !ok {
				return old, false
			}
			l.set(i, v)
			at = i + 1
			continue
		}
		f, ok := r.fields(ctx, []*syntax.Word{e.Value})
		if !ok {
			return old, false
		}
		for _, s := range f {
			l.set(at, s)
			at++
		}
	}
	return l.variable(), true
}

// array is an indexed array being changed. keys is nil while the elements are 0, 1, 2 and so on.
type array struct {
	vals  []string
	keys  []int
	owned bool // vals may be written in place
}

func asList(v expand.Variable) *array {
	switch {
	case v.Kind == expand.Indexed:
		return &array{vals: v.List, keys: slices.Clone(v.Indexes)}
	case v.Kind == expand.String && v.Set:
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

func (a *array) variable() expand.Variable {
	v := expand.Variable{Set: true, Kind: expand.Indexed, List: a.vals}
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
	as   *syntax.Assign
	word string
}

// declClause is declare, local, export, readonly or typeset with its operands parsed as assignments.
func (r *runner) declClause(ctx context.Context, c *syntax.DeclClause) {
	defer r.cleanup(len(r.temps))
	if f := r.funcs[c.Variant.Value]; f != nil {
		r.function(ctx, c.Variant.Value, f, nil)
		return
	}
	var items []decl
	for _, a := range c.Args {
		if a.Name != nil {
			items = append(items, decl{as: a})
			continue
		}
		l, ok := r.fields(ctx, []*syntax.Word{a.Value})
		if !ok {
			return
		}
		for _, w := range l {
			items = append(items, decl{word: w})
		}
	}
	if r.opts.xtrace {
		words := []string{c.Variant.Value}
		for _, it := range items {
			if it.as != nil {
				words = append(words, r.text(it.as))
			} else {
				words = append(words, it.word)
			}
		}
		r.printErr(or(r.getVar("PS4"), "+ ") + strings.Join(words, " ") + "\n")
	}
	r.status = r.declareAll(ctx, c.Variant.Value, items)
	r.pipes = nil
}

// declareBuiltin is the same with words only, as after "builtin" and in dash.
func declareBuiltin(name string) builtin {
	return func(r *runner, ctx context.Context, args []string) int {
		items := make([]decl, len(args))
		for i, a := range args {
			items[i].word = a
		}
		return r.declareAll(ctx, name, items)
	}
}

func (r *runner) declareAll(ctx context.Context, name string, items []decl) int {
	on, off := "", ""
	for len(items) > 0 && items[0].as == nil && len(items[0].word) > 1 && (items[0].word[0] == '-' || items[0].word[0] == '+') {
		w := items[0].word
		items = items[1:]
		if w == "--" {
			break
		}
		for _, c := range w[1:] {
			if !strings.ContainsRune("aAilunrxgpfFtI", c) {
				r.errorf("%s: -%c: invalid option", name, c)
				r.printErr(name + ": usage: " + usages[name] + "\n")
				return 2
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
		return r.showFunctions(ctx, items, has("F"), name)
	}
	if len(items) == 0 {
		return r.print(ctx, name, r.showVars(name, on, fn))
	}
	st := 0
	for _, it := range items {
		n, val := it.word, (*syntax.Assign)(nil)
		if it.as != nil {
			n = it.as.Name.Value
			if !it.as.Naked {
				val = it.as
			}
		} else if k, v, ok := strings.Cut(it.word, "="); ok {
			k, app := strings.CutSuffix(k, "+")
			n = k
			val = &syntax.Assign{Name: &syntax.Lit{Value: k}, Append: app, Value: &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: v}}}}
		}
		if !syntax.ValidName(n) {
			if r.dash {
				r.errorf("%s: %s: bad variable name", name, n)
				r.discard(2)
				return 2
			}
			r.errorf("%s: `%s': not a valid identifier", name, or(it.word, n))
			st = 1
			continue
		}
		if has("p") {
			v := r.lookup(n)
			if !v.Declared() {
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
		if !r.declareOne(ctx, n, val, on, off, r.declScope(name, n, fn, has("g"))) {
			st = 1
			if r.stopped(ctx) {
				return st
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

func (r *runner) declareOne(ctx context.Context, name string, a *syntax.Assign, on, off string, s *scope) bool {
	old, had := s.vars[name]
	if at := strings.Map(func(c rune) rune {
		if strings.ContainsRune("ilu", c) {
			return c
		}
		return -1
	}, on); at != "" || strings.ContainsAny(off, "ilu") {
		r.unshare()
		r.attrs[name] = at
	}
	kind := old.Kind
	switch {
	case strings.Contains(on, "a"):
		kind = expand.Indexed
	case strings.Contains(on, "A"):
		kind = expand.Associative
	case strings.Contains(on, "n"):
		kind = expand.NameRef
	}
	v := old
	switch {
	case a != nil && kind == expand.NameRef:
		val, ok := r.value(ctx, a.Value)
		if !ok {
			return false
		}
		v = expand.Variable{Set: true, Kind: expand.NameRef, Str: val}
	case a != nil:
		var ok bool
		if v, ok = r.assigned(ctx, a, old, kind); !ok {
			return false
		}
	case old.Kind == expand.Unknown || !had:
		v.Kind = kind
	}
	v.Exported, v.ReadOnly = old.Exported, old.ReadOnly
	v.Local = old.Local || s.function
	if strings.Contains(on, "x") || r.opts.allexport {
		v.Exported = true
	}
	if strings.Contains(off, "x") {
		v.Exported = false
	}
	if strings.Contains(on, "r") {
		v.ReadOnly = true
	}
	if a == nil && old.ReadOnly {
		return true
	}
	return r.put(s, name, v)
}

// showVar is a line of declare -p.
func (r *runner) showVar(name string, v expand.Variable) string {
	flags := v.Flags()
	if at := r.attrs[name]; at != "" {
		flags = at + flags
	}
	var b strings.Builder
	b.WriteString("declare -" + or(flags, "-") + " " + name)
	switch {
	case !v.Set:
	case v.Kind == expand.Indexed:
		b.WriteString("=(")
		for i, s := range v.List {
			k := i
			if v.Indexes != nil {
				k = v.Indexes[i]
			}
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString("[" + strconv.Itoa(k) + "]=" + quoteDouble(s))
		}
		b.WriteByte(')')
	case v.Kind == expand.Associative:
		b.WriteString("=(")
		for _, k := range slices.Sorted(maps.Keys(v.Map)) {
			b.WriteString("[" + quote(k) + "]=" + quoteDouble(v.Map[k]) + " ")
		}
		b.WriteByte(')')
	default:
		b.WriteString("=" + quoteDouble(v.Str))
	}
	b.WriteByte('\n')
	return b.String()
}

// showVars lists variables: all of them for declare and set, or those with an attribute.
func (r *runner) showVars(cmd, on string, fn *scope) string {
	all := map[string]expand.Variable{}
	if cmd == "local" {
		maps.Copy(all, fn.vars)
	} else {
		for k, v := range (environ{r: r}).Each {
			all[k] = v
		}
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(all)) {
		v := all[k]
		switch {
		case strings.Contains(on, "x") && !v.Exported, strings.Contains(on, "r") && !v.ReadOnly,
			strings.Contains(on, "a") && v.Kind != expand.Indexed, strings.Contains(on, "A") && v.Kind != expand.Associative:
			continue
		case r.dash && cmd != "set":
			b.WriteString(cmd + " " + k + "=" + quoteSingle(v.String()) + "\n")
		case cmd != "set" && (on != "" || cmd == "export" || cmd == "readonly"):
			b.WriteString(r.showVar(k, v))
		case !v.Set:
		case v.Kind == expand.Indexed || v.Kind == expand.Associative:
			_, val, _ := strings.Cut(r.showVar(k, v), "=")
			b.WriteString(k + "=" + val)
		default:
			b.WriteString(k + "=" + quote(v.Str) + "\n")
		}
		if b.Len() > maxValue {
			break
		}
	}
	return b.String()
}

func (r *runner) showFunctions(ctx context.Context, items []decl, names bool, cmd string) int {
	st := 0
	want := slices.Sorted(maps.Keys(r.funcs))
	if len(items) > 0 {
		want = nil
		for _, it := range items {
			n := it.word
			if it.as != nil {
				n = it.as.Name.Value
			}
			if r.funcs[n] == nil {
				if cmd == "export" {
					r.errorf("export: %s: not a function", n)
				}
				st = 1
				continue
			}
			want = append(want, n)
		}
	}
	if cmd == "export" {
		return st
	}
	for _, n := range want {
		switch {
		case !names:
			st |= r.print(ctx, cmd, r.showFunction(n))
		case len(items) > 0:
			st |= r.print(ctx, cmd, n+"\n")
		default:
			st |= r.print(ctx, cmd, "declare -f "+n+"\n")
		}
	}
	return st
}

// showFunction prints a function the way bash lays it out.
func (r *runner) showFunction(name string) string {
	f := r.funcs[name]
	var b strings.Builder
	p := syntax.NewPrinter(syntax.Indent(4), syntax.SpaceRedirects(true))
	body, ok := f.body.Cmd.(*syntax.Block)
	b.WriteString(name + " () \n{ \n")
	var inner strings.Builder
	if ok {
		for i, st := range body.Stmts {
			if i > 0 {
				inner.WriteString(";\n")
			}
			_ = p.Print(&inner, st)
		}
	} else {
		_ = p.Print(&inner, f.body)
	}
	for l := range strings.SplitSeq(strings.TrimSpace(inner.String()), "\n") {
		b.WriteString("    " + l + "\n")
	}
	b.WriteString("}\n")
	return decodeRaw(b.String())
}

const shellSafe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-+=./:,@%^"

// quote quotes s for reading back, as set -x shows arguments.
func quote(s string) string {
	switch {
	case s == "":
		return "''"
	case strings.Trim(s, shellSafe) == "":
		return s
	case odd(s):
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

// quoteBackslash is printf %q.
func quoteBackslash(s string) string {
	switch {
	case s == "":
		return "''"
	case odd(s) || strings.Contains(s, "\n"):
		return quoteANSI(s)
	}
	var b strings.Builder
	for i, c := range s {
		if c < 0x80 && !strings.ContainsRune(shellSafe, c) || i == 0 && (c == '~' || c == '#') {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// odd reports whether s has bytes that need $'…'.
func odd(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(c rune) bool { return c < 0x20 && c != '\n' && c != '\t' || c == 0x7f })
}

func quoteANSI(s string) string {
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == 0x1b:
			b.WriteString(`\E`)
		case c == 7:
			b.WriteString(`\a`)
		case c == '\'' || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c < 0x20 || c == 0x7f || c == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\%03o`, s[i])
		default:
			b.WriteRune(c)
		}
		i += n
	}
	b.WriteByte('\'')
	return b.String()
}
