package shell

import (
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// scope is one level of variables: the globals, a function's locals, or the assignments before a builtin.
type scope struct {
	vars     map[string]expand.Variable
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

func varSize(name string, v expand.Variable) int64 {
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
	if r.sh.lim.vars.Add(n) <= maxVars || n <= 0 {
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

func (r *runner) lookup(name string) expand.Variable {
	if s := r.vars.find(name); s != nil {
		return s.vars[name]
	}
	return expand.Variable{}
}

// getVar returns a variable's value as a string.
func (r *runner) getVar(name string) string {
	_, v := r.lookup(name).Resolve(environ{r: r})
	return v.String()
}

func (r *runner) setVar(name, val string) bool {
	return r.assign(name, expand.Variable{Set: true, Kind: expand.String, Str: val})
}

// assign gives name a new value, keeping its attributes, in the scope that has it or else the global one.
func (r *runner) assign(name string, v expand.Variable) bool {
	s := r.vars.find(name)
	if s == nil {
		s = r.vars.global()
	}
	old := s.vars[name]
	for i := 0; old.Kind == expand.NameRef && v.Kind != expand.NameRef && i < 10; i++ {
		name = old.Str
		if s = r.vars.find(name); s == nil {
			s = r.vars.global()
		}
		old = s.vars[name]
	}
	v.Exported, v.Local = old.Exported || r.opts.allexport, old.Local
	v.ReadOnly = v.ReadOnly || old.ReadOnly
	return r.put(s, name, v)
}

// put stores v in s after checking that it may.
func (r *runner) put(s *scope, name string, v expand.Variable) bool {
	old := s.vars[name]
	if old.ReadOnly {
		r.readonly(name)
		return false
	}
	if at := r.attrs[name]; at != "" {
		v = r.applyAttrs(at, v)
	}
	if v.Kind == expand.String && len(v.Str) > maxValue {
		r.tooBig(int64(len(v.Str)))
		return false
	}
	if n := len(v.List); n > 1024 && r.b != nil {
		r.b.step(r.b.ctx, int64(n>>10)) // copying a long array for each element added to it is work
	}
	n := varSize(name, v)
	if old.Declared() {
		n -= varSize(name, old)
	}
	if !r.charge(n) {
		return false
	}
	s.vars[name] = v
	switch name {
	case "OPTIND":
		r.optpos = 0
	case "HISTSIZE", "HISTFILESIZE":
		if v.Str == "0" {
			r.sh.nosave = true
		}
	}
	return true
}

func (r *runner) readonly(name string) {
	if r.dash {
		r.errorf("%s: is read only", name)
		return
	}
	r.errorf("%s: readonly variable", name)
}

func (r *runner) applyAttrs(at string, v expand.Variable) expand.Variable {
	f := func(s string) string {
		for _, c := range at {
			switch c {
			case 'i':
				n, _ := expand.Arithm(&expand.Config{Env: environ{r: r}}, &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: s}}})
				s = strconv.Itoa(n)
			case 'l':
				s = strings.ToLower(s)
			case 'u':
				s = strings.ToUpper(s)
			}
		}
		return s
	}
	if v.Kind == expand.String {
		v.Str = f(v.Str)
	}
	if v.Kind == expand.Indexed {
		v.List = slices.Clone(v.List)
		for i, s := range v.List {
			v.List[i] = f(s)
		}
	}
	return v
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
	if v.Local {
		s.vars[name] = expand.Variable{Local: true}
		r.charge(varSize(name, expand.Variable{}))
	} else {
		delete(s.vars, name)
	}
	if r.attrs[name] != "" {
		r.unshare()
		delete(r.attrs, name)
	}
	if name == "HISTFILE" {
		r.sh.nosave = true
	}
	return true
}

func (r *runner) dropScope() {
	for k, v := range r.vars.vars {
		r.charge(-varSize(k, v))
	}
	r.vars = r.vars.up
}

// environList is the environment a command gets, sorted.
func (r *runner) environList() []string {
	all := map[string]string{}
	for name, v := range (environ{r: r}).Each {
		if v.Exported && v.IsSet() && v.Kind != expand.Indexed && v.Kind != expand.Associative {
			all[name] = v.String()
		} else {
			delete(all, name)
		}
	}
	out := make([]string, 0, len(all))
	for k, v := range all {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return out
}

// environ shows a runner's variables to the expand package. It answers every question that package would otherwise
// take to the host: "HOME user" always has a value, so it never looks an account up there.
type environ struct{ r *runner }

func str(s string) expand.Variable {
	return expand.Variable{Set: true, Kind: expand.String, Str: s}
}

func list(l []string) expand.Variable {
	return expand.Variable{Set: true, Kind: expand.Indexed, List: l}
}

func (e environ) Get(name string) expand.Variable {
	r := e.r
	if name == "" {
		return expand.Variable{}
	}
	if c := name[0]; c >= '0' && c <= '9' {
		n := atoi(name)
		if n == 0 {
			return str(r.name)
		}
		if n <= len(r.args) {
			return str(r.args[n-1])
		}
		return expand.Variable{}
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
			return expand.Variable{}
		}
		return str(strconv.Itoa(r.lastBg))
	case "-":
		return str(r.flags())
	case "PPID":
		return str(strconv.Itoa(r.ppid))
	}
	if user, ok := strings.CutPrefix(name, "HOME "); ok {
		switch {
		case user == "+":
			return str(r.dir)
		case user == "-" && r.getVar("OLDPWD") != "":
			return str(r.getVar("OLDPWD"))
		}
		if u, ok := lookupUser(r.root(), user); ok {
			return str(u.Home)
		}
		return str("~" + user)
	}
	if !r.dash && r.vars.find(name) == nil {
		if v, ok := r.dynamic(name); ok {
			return v
		}
	}
	v := r.lookup(name)
	if v.Kind == expand.String && len(v.Str) > 16 && strings.ContainsAny(v.Str, "([+-~!*?") && deep() {
		// Arithmetic evaluates the values of variables as expressions, which may name others: end that long before
		// it fills the stack, which nothing can recover from.
		return expand.Variable{}
	}
	return v
}

// deep reports whether the Go stack has tens of thousands of frames.
func deep() bool {
	var pc [1]uintptr
	return runtime.Callers(20_000, pc[:]) > 0
}

// shellPID is $$, which a subshell shares with the shell it came from.
func (r *runner) shellPID() int {
	if r.top != 0 {
		return r.top
	}
	return r.pid
}

// dynamic gives the variables bash makes up when they are read.
func (r *runner) dynamic(name string) (expand.Variable, bool) {
	now := r.sys.Now()
	switch name {
	case "RANDOM":
		return str(strconv.Itoa(r.sh.rand(32768))), true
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
		return list([]string{strconv.Itoa(r.sys.User.GID)}), true
	case "BASH_SUBSHELL":
		return str(strconv.Itoa(r.level)), true
	case "PIPESTATUS":
		if r.pipes == nil {
			return list([]string{strconv.Itoa(r.status)}), true
		}
		l := make([]string, len(r.pipes))
		for i, s := range r.pipes {
			l[i] = strconv.Itoa(s)
		}
		return list(l), true
	case "FUNCNAME":
		if len(r.calls) == 0 {
			return expand.Variable{}, true
		}
		if r.mode != modeFile {
			return list(slices.Clone(r.calls)), true
		}
		return list(append(slices.Clone(r.calls), "main")), true
	case "BASH_SOURCE":
		if r.mode != modeFile {
			return expand.Variable{}, true
		}
		return list([]string{r.name}), true
	case "DIRSTACK":
		return list(append([]string{r.dir}, r.dirs...)), true
	case "COLUMNS", "LINES":
		if !r.opts.interactive {
			return expand.Variable{}, true
		}
		w, h := r.sys.Size()
		if name == "LINES" {
			w = h
		}
		return str(strconv.Itoa(w)), true
	}
	return expand.Variable{}, false
}

// Each lists the variables, outer scopes first.
func (e environ) Each(f func(string, expand.Variable) bool) {
	var chain []*scope
	for s := e.r.vars; s != nil; s = s.up {
		chain = append(chain, s)
	}
	for _, s := range slices.Backward(chain) {
		for k, v := range s.vars {
			if !f(k, v) {
				return
			}
		}
	}
}

type assignError struct{ error }

// Set is called by expansions such as ${x:=y} and $((x++)).
func (e environ) Set(name string, v expand.Variable) error {
	if s := e.r.vars.find(name); s != nil && s.vars[name].ReadOnly {
		return assignError{fmt.Errorf("%s: readonly variable", name)}
	}
	if !v.IsSet() {
		e.r.unset(name)
		return nil
	}
	if !e.r.assign(name, v) {
		return assignError{fmt.Errorf("%s: cannot assign", name)}
	}
	return nil
}

// flags is $-.
func (r *runner) flags() string {
	var b strings.Builder
	for _, f := range setFlags {
		if *f.on(&r.opts) {
			b.WriteByte(f.letter)
		}
	}
	if r.dash {
		return b.String()
	}
	b.WriteString("hB")
	switch r.mode {
	case modeString:
		b.WriteByte('c')
	case modeStdin:
		b.WriteByte('s')
	case modePrompt:
		return strings.Replace(b.String(), "hB", "himBHs", 1)
	}
	return b.String()
}
