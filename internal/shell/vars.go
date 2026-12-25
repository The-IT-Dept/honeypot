package shell

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

type kind uint8

const (
	kindNone kind = iota
	kindString
	kindList
	kindMap // an associative array
	kindRef // declare -n
)

// variable is a shell variable with its attributes.
type variable struct {
	Set, Local, Exported, ReadOnly bool
	Kind                           kind
	Str                            string
	List                           []string
	Indexes                        []int // of List, nil while they are 0, 1, 2 and so on
	Map                            map[string]string
	attr                           string // of t, i, c, l and u: trace, integer, capitalise, lower and upper case
}

func (v variable) declared() bool {
	return v.Set || v.Local || v.Exported || v.ReadOnly || v.Kind != kindNone || v.attr != ""
}

// elements are an array's values in the order bash keeps them.
func (v variable) elements() []string {
	switch v.Kind {
	case kindList:
		return v.List
	case kindMap:
		out := make([]string, 0, len(v.Map))
		for _, k := range v.keys() {
			out = append(out, v.Map[k])
		}
		return out
	}
	if !v.Set {
		return nil
	}
	return []string{v.Str}
}

// keys are the subscripts, those of an associative array in the order of bash's hash table.
func (v variable) keys() []string {
	switch v.Kind {
	case kindList:
		out := make([]string, len(v.List))
		for i := range v.List {
			out[i] = strconv.Itoa(v.key(i))
		}
		return out
	case kindMap:
		keys := slices.Sorted(maps.Keys(v.Map))
		size := uint32(1024)
		for uint32(len(keys)) > size*2 {
			size *= 4
		}
		slices.SortStableFunc(keys, func(a, b string) int { return int(hash(a)%size) - int(hash(b)%size) })
		return keys
	}
	if !v.Set {
		return nil
	}
	return []string{"0"}
}

// hash is FNV-1, which decides the order of "${!map[@]}".
func hash(s string) uint32 {
	h := uint32(2166136261)
	for _, c := range []byte(s) {
		h = h*16777619 ^ uint32(c)
	}
	return h
}

func (v variable) key(i int) int {
	if v.Indexes != nil {
		return v.Indexes[i]
	}
	return i
}

// flags are the letters of declare -p.
func (v variable) flags() string {
	s := map[kind]string{kindList: "a", kindMap: "A"}[v.Kind]
	if strings.Contains(v.attr, "i") {
		s += "i"
	}
	if v.Kind == kindRef {
		s += "n"
	}
	if v.ReadOnly {
		s += "r"
	}
	if strings.Contains(v.attr, "t") {
		s += "t"
	}
	if v.Exported {
		s += "x"
	}
	return s + strings.Trim(v.attr, "it")
}

// scope is one level of variables: the globals, a function's locals, or the assignments before a builtin.
type scope struct {
	vars     map[string]variable
	up       *scope
	function bool
}

func (s *scope) clone() *scope {
	if s == nil {
		return nil
	}
	c := &scope{vars: maps.Clone(s.vars), up: s.up.clone(), function: s.function}
	for k, v := range c.vars {
		// Appending to a list must not write into an array the other copy can see.
		if v.List != nil {
			v.List = slices.Clip(v.List)
			c.vars[k], s.vars[k] = v, v
		}
	}
	return c
}

// count is how many variables s and those round it have.
func (s *scope) count() (n int64) {
	for ; s != nil; s = s.up {
		n += int64(len(s.vars))
	}
	return n
}

// find returns the innermost scope that has name.
func (s *scope) find(name string) *scope {
	for ; s != nil; s = s.up {
		if _, ok := s.vars[name]; ok {
			return s
		}
	}
	return nil
}

func (s *scope) global() *scope {
	for s.up != nil {
		s = s.up
	}
	return s
}

func varSize(name string, v variable) int64 {
	n := int64(len(name)+len(v.Str)) + 160
	for _, s := range v.List {
		n += int64(len(s)) + 24
	}
	for k, s := range v.Map {
		n += int64(len(k)+len(s)) + 64
	}
	return n
}

// charge counts n bytes against the login's memory. Without enough left, the shell fails as it does when malloc does.
func (r *runner) charge(n int64) bool {
	r.mem += n
	if r.sh.lim.vars.Add(n) <= maxVars && r.sh.lim.charge(n) || n <= 0 {
		return true
	}
	r.mem -= n
	r.sh.lim.vars.Add(-n)
	r.tooBig(n)
	return false
}

func (r *runner) tooBig(n int64) {
	if r.flow == flowNone {
		r.errorf("xrealloc: cannot allocate %d bytes", n)
	}
	r.discard(2)
}

func (r *runner) lookup(name string) variable {
	if s := r.vars.find(name); s != nil {
		return s.vars[name]
	}
	if r.fixed(name) {
		return variable{ReadOnly: true}
	}
	return variable{}
}

// fixed reports whether name is a variable that bash makes up and nobody may change.
func (r *runner) fixed(name string) bool {
	switch name {
	case "UID", "EUID", "PPID", "SHELLOPTS", "BASHOPTS":
		return !r.dash
	}
	return false
}

// deref follows namerefs. The name it returns may be an element: a[1].
func (r *runner) deref(name string) string {
	for range 8 {
		v := r.lookup(name)
		if v.Kind != kindRef || v.Str == "" {
			break
		}
		name = v.Str
	}
	return name
}

func (r *runner) scalar(v variable) (string, bool) {
	switch v.Kind {
	case kindList:
		return asList(v).get(0)
	case kindMap:
		s, ok := v.Map["0"]
		return s, ok
	}
	return v.Str, v.Set
}

// getVar returns a variable's value as a string.
func (r *runner) getVar(name string) string {
	s, _ := r.scalar(r.get(name))
	return s
}

// at reads one element. ok is false when the subscript is in error.
func (r *runner) at(ctx context.Context, name string, v variable, index *word) (s string, set, ok bool) {
	if v.Kind == kindMap {
		k, ok := r.literal(ctx, index)
		if !ok {
			return "", false, false
		}
		s, set = v.Map[k]
		return s, set, true
	}
	n, ok := r.arithm(ctx, "", index)
	if !ok {
		r.abandon()
		return "", false, false
	}
	l := asList(v)
	if n < 0 {
		if n += int64(l.next()); n < 0 {
			r.errorf("%s: bad array subscript", name)
			return "", false, true
		}
	}
	s, set = l.get(int(n))
	return s, set, true
}

// element and setElement are for arithmetic, where a subscript is still text.
func (r *runner) element(ctx context.Context, l lvalue) (string, bool) {
	if !l.elem {
		return r.scalar(r.get(l.name))
	}
	_, w, ok := r.target(l.name + "[" + l.index + "]")
	if l.at != nil {
		w, ok = l.at, true
	}
	if !ok {
		return "", false
	}
	s, set, _ := r.at(ctx, l.name, r.get(l.name), w)
	return s, set
}

// evaluated is l's index as a plain number or key, or nil when there is something wrong with it.
func (r *runner) evaluated(ctx context.Context, l lvalue) *word {
	_, w, ok := r.target(l.name + "[" + l.index + "]")
	if !ok || w == nil || w.src == "@" || w.src == "*" {
		return nil
	}
	s := ""
	if r.get(l.name).Kind == kindMap {
		s, ok = r.literal(ctx, w)
	} else {
		var n int64
		n, ok = r.arithm(ctx, "", w)
		s = strconv.FormatInt(n, 10)
	}
	if !ok || s == "" {
		return nil
	}
	return &word{src: s, parts: []part{lit(s)}}
}

func (r *runner) setElement(ctx context.Context, l lvalue, s string) bool {
	if !l.elem {
		return r.storeAt(ctx, l.name, nil, s)
	}
	_, w, ok := r.target(l.name + "[" + l.index + "]")
	if l.at != nil {
		w, ok = l.at, true
	}
	return ok && r.storeAt(ctx, l.name, w, s)
}

// storeAt stores s in a variable or one of its elements.
func (r *runner) storeAt(ctx context.Context, name string, index *word, s string) bool {
	name = r.deref(name)
	if base, w, ok := r.target(name); ok && w != nil {
		name, index = base, w
	}
	old := r.lookup(name)
	if index == nil && old.Kind != kindList && old.Kind != kindMap {
		return r.setVar(name, s)
	}
	if index == nil {
		index = zero
	}
	v, ok := r.setElem(ctx, name, old, old.Kind, index, s, false)
	return ok && r.assign(name, v)
}

var zero = &word{src: "0", parts: []part{lit("0")}}

func (r *runner) setVar(name, val string) bool {
	return r.assign(name, variable{Set: true, Kind: kindString, Str: val})
}

// assign gives name a new value, keeping its attributes, in the scope that has it or else the global one.
func (r *runner) assign(name string, v variable) bool {
	name = r.deref(name)
	s := r.vars.find(name)
	if s != nil && s.vars[name].Kind == kindRef && s.vars[name].Str == "" && v.Kind == kindString { // its first value is what it stands for
		if base, _, ok := r.target(v.Str); !ok || !validName(base) {
			r.errorf("`%s': not a valid identifier", v.Str)
			return false
		}
		old := s.vars[name]
		old.Str, old.Set = v.Str, true
		return r.put(s, name, old)
	}
	if s == nil {
		s = r.vars.global()
		if !r.dash && v.Kind == kindString && !r.lost[name] && r.special(name, v.Str) {
			return true
		}
	}
	old := s.vars[name]
	v.Exported, v.Local, v.attr = old.Exported || r.opts.allexport, old.Local, old.attr
	v.ReadOnly = v.ReadOnly || old.ReadOnly
	return r.put(s, name, v)
}

// special takes an assignment to a variable that bash makes up as it is read.
func (r *runner) special(name, val string) bool {
	switch name {
	case "RANDOM":
		n, _ := strconv.ParseInt(val, 10, 64)
		r.seed, r.seeded, r.lastRandom = uint32(n), r.pid, -1
	case "SECONDS":
		n, _ := strconv.ParseInt(val, 10, 32)
		r.started = r.sys.Now().Add(-time.Duration(n) * time.Second)
	case "BASHPID", "GROUPS", "FUNCNAME", "EPOCHSECONDS", "EPOCHREALTIME", "SRANDOM", "BASH_SUBSHELL", "PIPESTATUS", "LINENO":
	default:
		return false
	}
	return true
}

// put stores v in s after checking that it may.
func (r *runner) put(s *scope, name string, v variable) bool {
	old := s.vars[name]
	if old.ReadOnly || r.fixed(name) {
		r.readonly(name)
		return false
	}
	if v.attr != "" && v.Set {
		var ok bool
		if v, ok = r.applyAttrs(v); !ok {
			return false
		}
	}
	if v.Kind == kindString && len(v.Str) > maxValue {
		r.tooBig(int64(len(v.Str)))
		return false
	}
	if n := len(v.List); n > 1024 && r.b != nil {
		r.b.step(r.b.ctx, int64(n>>10)) // copying a long array for each element added to it is work
	}
	n := varSize(name, v)
	if old.declared() {
		n -= varSize(name, old)
	}
	if !r.charge(n) {
		return false
	}
	s.vars[name] = v
	if v.Set && (name == "LANG" || strings.HasPrefix(name, "LC_")) {
		r.locale(name, v.Str)
	}
	switch name {
	case "OPTIND":
		r.optpos = 0
	case "PATH":
		r.hashed = nil
	case "GLOBIGNORE":
		r.opts.dotglob = r.opts.dotglob || v.Str != ""
	case "HISTSIZE", "HISTFILESIZE":
		if v.Str == "0" {
			r.sh.forgetful()
		}
	}
	return true
}

func (r *runner) readonly(name string) {
	if r.dash {
		if r.doing != "" {
			name = r.doing + ": " + name
		}
		r.errorf("%s: is read only", name)
		r.discard(2)
		return
	}
	r.errorf("%s: readonly variable", name)
}

func (r *runner) applyAttrs(v variable) (variable, bool) {
	good := true
	f := func(s string) string {
		for _, c := range v.attr {
			switch c {
			case 'i':
				n, e := r.evaluate(context.Background(), s)
				if e != nil {
					r.arithErr("", e)
					r.abandon()
					good = false
				}
				s = strconv.FormatInt(n, 10)
			case 'l':
				s = strings.ToLower(s)
			case 'u':
				s = strings.ToUpper(s)
			case 'c':
				m := matcher{bytes: r.narrow()}
				s = m.recase(strings.ToLower(s), "", "^")
			}
		}
		return s
	}
	switch v.Kind {
	case kindString:
		v.Str = f(v.Str)
	case kindList:
		v.List = slices.Clone(v.List)
		for i, s := range v.List {
			v.List[i] = f(s)
		}
	case kindMap:
		for k, s := range v.Map {
			v.Map[k] = f(s)
		}
	}
	return v, good
}

func (r *runner) unset(name string) bool {
	s := r.vars.find(name)
	if s == nil {
		return true
	}
	v := s.vars[name]
	if v.ReadOnly {
		if r.dash {
			r.errorf("unset: %s: is read only", name)
		} else {
			r.errorf("unset: %s: cannot unset: readonly variable", name)
		}
		return false
	}
	r.charge(-varSize(name, v))
	fn := r.vars
	for fn != nil && !fn.function {
		fn = fn.up
	}
	if v.Local && s == fn { // a caller's local goes, and what it hid is seen again
		s.vars[name] = variable{Local: true}
		r.charge(varSize(name, variable{}))
	} else {
		delete(s.vars, name)
	}
	r.relocate()
	switch name {
	case "HISTFILE":
		r.sh.forgetful()
	case "GLOBIGNORE":
		r.opts.dotglob = false
	}
	return true
}

func (r *runner) dropScope() {
	for k, v := range r.vars.vars {
		r.charge(-varSize(k, v))
	}
	r.vars = r.vars.up
	r.relocate()
}

// each lists the variables, outer scopes first.
func (r *runner) each(f func(string, variable)) {
	var chain []*scope
	for s := r.vars; s != nil; s = s.up {
		chain = append(chain, s)
	}
	for _, s := range slices.Backward(chain) {
		for k, v := range s.vars {
			f(k, v)
		}
	}
}

// names lists the set variables that begin with prefix.
func (r *runner) names(prefix string) []string {
	all := map[string]bool{}
	r.each(func(k string, v variable) {
		if strings.HasPrefix(k, prefix) {
			all[k] = v.Set || v.Kind != kindNone
		}
	})
	maps.DeleteFunc(all, func(_ string, set bool) bool { return !set })
	return slices.Sorted(maps.Keys(all))
}

// environList is the environment a command gets, in the order of the shell's own hash table, which people know from
// the output of env.
func (r *runner) environList() []string { return r.exports()() }

// exports notes what the environment is made of. The texts are only put together by what it returns, which uses nothing
// of the shell's that may change meanwhile.
func (r *runner) exports() func() []string {
	type pair struct{ name, value string }
	var vars []pair
	seen := map[string]bool{}
	for s := r.vars; s != nil; s = s.up {
		size := uint32(4)
		if s.up == nil {
			size = 1024
		}
		from := len(vars)
		for k, v := range s.vars {
			if !seen[k] {
				seen[k] = true
				if v.Exported && v.Set && v.Kind == kindString {
					vars = append(vars, pair{k, v.Str})
				}
			}
		}
		at := func(k string) uint32 { return hash(k) % size }
		if r.dash {
			at = dashHash
		}
		slices.SortFunc(vars[from:], func(a, b pair) int { return cmp.Or(cmp.Compare(at(a.name), at(b.name)), cmp.Compare(a.name, b.name)) })
	}
	if r.dash {
		came := func(kv pair) uint { // what came first is first in its place of the table
			i := slices.IndexFunc(r.came, func(s string) bool { return strings.HasPrefix(s, kv.name+"=") })
			return uint(i) // a new one, with -1, last
		}
		slices.SortStableFunc(vars, func(a, b pair) int {
			return cmp.Or(cmp.Compare(dashHash(a.name), dashHash(b.name)), cmp.Compare(came(a), came(b)))
		})
	}
	names := slices.SortedFunc(maps.Keys(r.funcs), func(a, b string) int {
		return cmp.Or(cmp.Compare(hash(a)%512, hash(b)%512), cmp.Compare(a, b))
	})
	names = slices.DeleteFunc(names, func(k string) bool { return !r.funcs[k].exported })
	funcs := make([]*function, len(names))
	for i, k := range names {
		funcs[i] = r.funcs[k]
	}
	return func() []string {
		out := make([]string, 0, len(vars)+len(funcs))
		for _, v := range vars {
			out = append(out, v.name+"="+v.value)
		}
		for i, f := range funcs {
			out = append(out, "BASH_FUNC_"+names[i]+"%%="+exportFunc(f.body))
		}
		return out
	}
}

// dashHash is the place of a variable in dash's table.
func dashHash(s string) uint32 { return dashSum(s) % 39 }

func dashSum(s string) uint32 {
	h := uint32(0)
	for i := 0; i < len(s) && s[i] != '='; i++ {
		if i == 0 {
			h = uint32(s[0]) << 4
		}
		h += uint32(s[i])
	}
	return h
}

func str(s string) variable    { return variable{Set: true, Kind: kindString, Str: s} }
func list(l []string) variable { return variable{Set: true, Kind: kindList, List: l} }

// get reads a parameter of any kind, following namerefs.
func (r *runner) get(name string) variable {
	if name == "" {
		return variable{}
	}
	if c := name[0]; c >= '0' && c <= '9' {
		n := atoi(name)
		if n == 0 {
			return str(r.name)
		}
		if n <= len(r.args) {
			return str(r.args[n-1])
		}
		return variable{}
	}
	switch name {
	case "@", "*":
		return list(r.args)
	case "#":
		return str(strconv.Itoa(len(r.args)))
	case "?":
		return str(strconv.Itoa(r.status))
	case "$":
		return str(strconv.Itoa(r.shellPID()))
	case "!":
		if r.lastBg == 0 {
			return variable{}
		}
		return str(strconv.Itoa(r.lastBg))
	case "-":
		return str(r.flags())
	case "PPID":
		return str(strconv.Itoa(r.sh.parentOf(r)))
	case "LINENO":
		if r.dash || r.lost[name] {
			break
		}
		return str(strconv.Itoa(max(r.line, 1)))
	}
	v, found := variable{}, false
	if s := r.vars.find(name); s != nil {
		v, found = s.vars[name], true
	}
	if v.Kind == kindRef {
		to := r.deref(name)
		if base, w, ok := r.target(to); ok && w != nil {
			s, set, _ := r.at(r.b.ctx, base, r.lookup(base), w)
			return variable{Set: set, Kind: kindString, Str: s}
		}
		if to == name {
			return variable{}
		}
		v = r.lookup(to)
	}
	if !found && !r.dash && !r.lost[name] {
		if d, ok := r.dynamic(name); ok {
			return d
		}
	}
	return v
}

// shellPID is $$, which a subshell shares with the shell it came from.
func (r *runner) shellPID() int {
	if r.top != 0 {
		return r.top
	}
	return r.pid
}

// parentOf is $PPID, which subshells share too.
func (s *Shell) parentOf(r *runner) int { return or0(r.topPPID, r.ppid) }

func or0(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

// random is $RANDOM: bash's own generator, so that RANDOM=42 gives the numbers it gives everywhere.
func (r *runner) random() int {
	if r.seeded != r.pid || r.seeded == 0 {
		r.seed, r.seeded = uint32(r.sh.rand(1<<31-2)+1), max(r.pid, 1)
	}
	for {
		s := int64(r.seed)
		if s == 0 {
			s = 123459876
		}
		h, l := s/127773, s%127773
		if s = 16807*l - 2836*h; s < 0 {
			s += 0x7fffffff
		}
		r.seed = uint32(s)
		if n := int((r.seed>>16 ^ r.seed&65535) & 32767); n != r.lastRandom {
			r.lastRandom = n
			return n
		}
	}
}

// dynamic gives the variables bash makes up when they are read.
func (r *runner) dynamic(name string) (variable, bool) {
	now := r.sys.Now()
	switch name {
	case "RANDOM":
		return str(strconv.Itoa(r.random())), true
	case "SRANDOM":
		return str(strconv.Itoa(r.sh.rand(1 << 32))), true
	case "SECONDS":
		return str(strconv.Itoa(int(now.Sub(r.started).Seconds()))), true
	case "EPOCHSECONDS":
		return str(strconv.FormatInt(now.Unix(), 10)), true
	case "EPOCHREALTIME":
		return str(fmt.Sprintf("%d.%06d", now.Unix(), now.Nanosecond()/1000)), true
	case "BASHPID":
		return str(strconv.Itoa(r.pid)), true
	case "UID", "EUID":
		return str(strconv.Itoa(r.sys.User.UID)), true
	case "GROUPS":
		return list(r.groups()), true
	case "BASH_SUBSHELL":
		return str(strconv.Itoa(r.level)), true
	case "BASH_COMMAND":
		return str(r.running), true
	case "SHELLOPTS":
		return str(strings.Join(r.optionsOn(), ":")), true
	case "BASHOPTS":
		return str(strings.Join(r.shoptsOn(), ":")), true
	case "PIPESTATUS":
		if r.pipes == nil {
			return list([]string{strconv.Itoa(r.status)}), true
		}
		l := make([]string, len(r.pipes))
		for i, s := range r.pipes {
			l[i] = strconv.Itoa(s)
		}
		return list(l), true
	case "FUNCNAME", "BASH_SOURCE", "BASH_LINENO":
		return r.stack(name), true
	case "DIRSTACK":
		return list(append([]string{r.dir}, r.dirs...)), true
	case "HISTCMD":
		r.sh.mu.Lock()
		defer r.sh.mu.Unlock()
		return str(strconv.Itoa(len(r.sh.history) + 1)), r.opts.interactive
	case "COLUMNS", "LINES":
		if !r.opts.interactive {
			return variable{}, true
		}
		w, h := r.sys.Size()
		if name == "LINES" {
			w = h
		}
		return str(strconv.Itoa(w)), true
	}
	return variable{}, false
}

// groups are the numbers of the user's groups.
func (r *runner) groups() []string {
	out := []string{strconv.Itoa(r.sys.User.GID)}
	for _, f := range table(r.root(), "/etc/group", 3) {
		if slices.Contains(r.sys.User.Groups, f[0]) && f[2] != out[0] {
			out = append(out, f[2])
		}
	}
	return out
}

// call is a function, or a file being sourced, that is being run.
type call struct {
	name   string // "source" for a file
	source string // the file it is from
	line   int    // where it was called
}

// stack is FUNCNAME, BASH_SOURCE or BASH_LINENO.
func (r *runner) stack(name string) variable {
	if len(r.calls) == 0 && (name == "FUNCNAME" || r.mode != modeFile) {
		return variable{}
	}
	var l []string
	add := func(c call) {
		switch name {
		case "FUNCNAME":
			l = append(l, c.name)
		case "BASH_SOURCE":
			l = append(l, c.source)
		default:
			l = append(l, strconv.Itoa(c.line))
		}
	}
	for _, c := range r.calls {
		add(c)
	}
	if r.mode == modeFile {
		add(call{name: "main", source: r.name})
	}
	return list(l)
}

// flags is $-.
func (r *runner) flags() string {
	var b strings.Builder
	for _, f := range setFlags {
		if *f.on(&r.opts) {
			b.WriteByte(f.letter)
		}
	}
	s := b.String()
	if r.dash {
		if r.mode == modePrompt {
			s += "im"
		}
		if r.mode == modeStdin || r.mode == modePrompt {
			s += "s"
		}
		return s
	}
	has := func(c string) string {
		if strings.Contains(s, c) {
			return c
		}
		return ""
	}
	out := has("a") + has("e") + has("f") + "h"
	if r.opts.interactive {
		out += "i"
	}
	if r.opts.monitor {
		out += "m"
	}
	out += has("n") + has("u") + has("v") + has("x")
	if !r.opts.noBrace {
		out += "B"
	}
	if out += has("C") + has("E"); r.opts.interactive && !r.opts.noBang {
		out += "H"
	}
	if out += has("T"); r.opts.restricted {
		out += "r"
	}
	switch r.mode {
	case modeString:
		out += "c"
	case modeStdin, modePrompt:
		out += "s"
	}
	return out
}
