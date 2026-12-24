package shell

import (
	"context"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// completion is what "complete" says about a command.
type completion struct {
	options []string // of -o
	actions []string // of -A, and the letters that stand for them
	glob    string
	words   *string // -W; nil when it was not given
	prefix  string
	suffix  string
	filter  string
	call    string // -F
	command string // -C
}

// completeOptions are those of -o, in the order they are shown.
var completeOptions = strings.Fields("bashdefault default dirnames filenames noquote nosort nospace plusdirs")

// completeActions are those of -A in the order they are shown, each with its letter if it has one.
var completeActions = []struct{ name, letter string }{
	{"alias", "a"}, {"arrayvar", ""}, {"binding", ""}, {"builtin", "b"}, {"command", "c"}, {"directory", "d"}, {"disabled", ""}, {"enabled", ""},
	{"export", "e"}, {"file", "f"}, {"function", ""}, {"helptopic", ""}, {"hostname", ""}, {"group", "g"}, {"job", "j"}, {"keyword", "k"},
	{"running", ""}, {"service", "s"}, {"setopt", ""}, {"shopt", ""}, {"signal", ""}, {"stopped", ""}, {"user", "u"}, {"variable", "v"}}

// Names that complete keeps the settings of -D, -E and -I under.
const (
	completeDefault = "_DefaultCmD_"
	completeEmpty   = "_EmptycmD_"
	completeInitial = "_InitialWorD_"
)

// show is the line that would make the setting again.
func (c completion) show(name string) string {
	var b strings.Builder
	b.WriteString("complete ")
	for _, o := range c.options {
		b.WriteString("-o " + o + " ")
	}
	for _, a := range completeActions {
		if a.letter != "" && slices.Contains(c.actions, a.name) {
			b.WriteString("-" + a.letter + " ")
		}
	}
	for _, a := range completeActions {
		if a.letter == "" && slices.Contains(c.actions, a.name) {
			b.WriteString("-A " + a.name + " ")
		}
	}
	text := func(flag, s string) {
		if s != "" {
			b.WriteString(flag + " " + quoteSingle(s) + " ")
		}
	}
	text("-G", c.glob)
	if c.words != nil {
		b.WriteString("-W " + quoteSingle(*c.words) + " ")
	}
	text("-P", c.prefix)
	text("-S", c.suffix)
	text("-X", c.filter)
	if c.call != "" {
		b.WriteString("-F " + c.call + " ")
	}
	text("-C", c.command)
	switch name {
	case completeDefault:
		b.WriteString("-D")
	case completeEmpty:
		b.WriteString("-E")
	case completeInitial:
		b.WriteString("-I")
	default:
		if needsQuotes(name) {
			name = quoteSingle(name)
		}
		b.WriteString(name)
	}
	return b.String() + "\n"
}

// completeArgs reads what complete, compgen and compopt have in common. st is not 0 when they are wrong.
func (r *runner) completeArgs(cmd string, args []string) (c completion, flags string, off, rest []string, st int) {
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+' && cmd == "compopt") {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			letter := string(a[i])
			if strings.Contains("prDEI", letter) && cmd != "compgen" {
				flags += letter
				continue
			}
			if j := slices.IndexFunc(completeActions, func(x struct{ name, letter string }) bool { return x.letter == letter }); j >= 0 && cmd != "compopt" {
				c.actions = append(c.actions, completeActions[j].name)
				continue
			}
			if !strings.Contains("oAGWPSXFC", letter) || cmd == "compopt" && letter != "o" {
				return c, "", nil, nil, r.badOption(cmd, a[:1]+letter)
			}
			val := a[i+1:]
			if val == "" {
				if len(args) == 0 {
					r.errorf("%s: -%s: option requires an argument", cmd, letter)
					return c, "", nil, nil, r.usage(cmd)
				}
				val, args = args[0], args[1:]
			}
			switch letter {
			case "o":
				if !slices.Contains(completeOptions, val) {
					r.errorf("%s: %s: invalid option name", cmd, val)
					return c, "", nil, nil, 2
				}
				if a[0] == '+' {
					off = append(off, val)
				} else {
					c.options = append(c.options, val)
				}
			case "A":
				if !slices.ContainsFunc(completeActions, func(x struct{ name, letter string }) bool { return x.name == val }) {
					r.errorf("%s: %s: invalid action name", cmd, val)
					return c, "", nil, nil, 2
				}
				c.actions = append(c.actions, val)
			case "G":
				c.glob = val
			case "W":
				c.words = &val
			case "P":
				c.prefix = val
			case "S":
				c.suffix = val
			case "X":
				c.filter = val
			case "F":
				c.call = val
			case "C":
				c.command = val
			}
			break
		}
	}
	return c, flags, off, args, 0
}

func (r *runner) builtinComplete(ctx context.Context, args []string) int {
	c, flags, _, names, st := r.completeArgs("complete", args)
	if st != 0 {
		return st
	}
	given := len(args) > 0
	for f, name := range map[string]string{"D": completeDefault, "E": completeEmpty, "I": completeInitial} {
		if strings.Contains(flags, f) {
			names = []string{name}
		}
	}
	set := maps.Clone(r.completing)
	if set == nil {
		set = map[string]completion{}
	}
	switch {
	case strings.Contains(flags, "r"):
		if len(names) == 0 {
			clear(set)
		}
		for _, n := range names {
			if _, ok := set[n]; !ok {
				r.errorf("complete: %s: no completion specification", n)
				st = 1
			}
			delete(set, n)
		}
	case strings.Contains(flags, "p") || !given:
		if len(names) == 0 {
			names = slices.Sorted(maps.Keys(set))
			slices.SortStableFunc(names, func(a, b string) int { return int(hash(a)&511) - int(hash(b)&511) })
		}
		var b strings.Builder
		for _, n := range names {
			if c, ok := set[n]; ok {
				b.WriteString(c.show(n))
			} else {
				r.errorf("complete: %s: no completion specification", n)
				st = 1
			}
		}
		return st | r.print(ctx, "complete", b.String())
	case len(names) == 0:
		return r.usage("complete")
	default:
		c.options = sortOptions(c.options)
		for _, n := range names {
			if !r.charge(int64(len(n) + 256)) {
				return 1
			}
			set[n] = c
		}
	}
	r.completing = set
	return st
}

func sortOptions(l []string) []string {
	l = slices.Clone(l)
	slices.Sort(l)
	return slices.Compact(l)
}

func (r *runner) builtinCompopt(_ context.Context, args []string) int {
	c, flags, off, names, st := r.completeArgs("compopt", args)
	if st != 0 {
		return st
	}
	for f, name := range map[string]string{"D": completeDefault, "E": completeEmpty, "I": completeInitial} {
		if strings.Contains(flags, f) {
			names = []string{name}
		}
	}
	if len(names) == 0 {
		if r.tabbing {
			return 0
		}
		r.errorf("compopt: not currently executing completion function")
		return 1
	}
	set := maps.Clone(r.completing)
	for _, n := range names {
		old, ok := set[n]
		if !ok {
			r.errorf("compopt: %s: no completion specification", n)
			st = 1
			continue
		}
		old.options = slices.DeleteFunc(sortOptions(append(slices.Clone(old.options), c.options...)), func(o string) bool { return slices.Contains(off, o) })
		set[n] = old
	}
	r.completing = set
	return st
}

func (r *runner) builtinCompgen(ctx context.Context, args []string) int {
	c, _, _, rest, st := r.completeArgs("compgen", args)
	if st != 0 {
		return st
	}
	word := at(rest, 0, "")
	if c.call != "" {
		r.errorf("compgen: warning: -F option may not work as you expect")
	}
	if c.command != "" {
		r.errorf("compgen: warning: -C option may not work as you expect")
	}
	l := r.generate(ctx, c, "compgen", word, "")
	if len(l) == 0 {
		return 1
	}
	return r.print(ctx, "compgen", strings.Join(l, "\n")+"\n")
}

// generate lists what a setting offers for word.
func (r *runner) generate(ctx context.Context, c completion, cmd, word, before string) []string {
	var out []string
	begins := func(l []string) {
		for _, s := range l {
			if strings.HasPrefix(s, word) {
				out = append(out, s)
			}
		}
	}
	for _, a := range completeActions {
		if slices.Contains(c.actions, a.name) {
			begins(r.candidates(a.name, word))
		}
	}
	if c.glob != "" {
		if l, ok := r.glob(ctx, field{chunk{s: c.glob}}); ok && (len(l) != 1 || l[0] != c.glob) {
			out = append(out, l...)
		}
	}
	if c.words != nil {
		x := r.expansion(ctx, false)
		if ps, ok := r.wordList(*c.words); ok && x.parts(ps, false, true) && x.end(false) {
			for _, f := range x.out {
				begins([]string{f.text()})
			}
		}
	}
	if f := r.funcs[c.call]; f != nil && c.call != "" {
		r.unset("COMPREPLY")
		old := r.tabbing
		r.tabbing = cmd != "compgen"
		name := cmd
		if cmd == "compgen" {
			name = "compgen"
		}
		r.function(ctx, c.call, f, []string{name, word, before})
		r.tabbing = old
		out = append(out, r.lookup("COMPREPLY").elements()...)
		r.unset("COMPREPLY")
	}
	if c.command != "" {
		p := r.parser(c.command+" "+quoteWord(cmd)+" "+quoteWord(word)+" "+quoteWord(before), max(r.line, 1))
		if l, _, err := p.next(); err == nil {
			if s, ok := r.cmdSubst(ctx, &cmdSub{list: l, line: max(r.line, 1)}); ok && s != "" {
				out = append(out, strings.Split(s, "\n")...)
			}
		}
	}
	if c.filter != "" {
		pat, not := strings.CutPrefix(c.filter, "!")
		out = slices.DeleteFunc(out, func(s string) bool { return r.match(pat, s) != not })
	}
	if c.prefix != "" || c.suffix != "" {
		for i := range out {
			out[i] = c.prefix + out[i] + c.suffix
		}
	}
	return out
}

func quoteWord(s string) string {
	if s == "" || needsQuotes(s) {
		return quoteSingle(s)
	}
	return s
}

// wordList parses the words of -W, which are expanded and split like a value.
func (r *runner) wordList(s string) ([]part, bool) {
	p := r.parser(s, max(r.line, 1))
	w := &word{}
	err := p.catch(func() { p.parts(w, func(byte) bool { return false }, wordMode{}) })
	return w.parts, err == nil
}

// candidates are what an action of complete -A offers.
func (r *runner) candidates(action, word string) []string {
	var l []string
	switch action {
	case "alias":
		l = slices.Collect(maps.Keys(r.aliases))
	case "arrayvar", "export", "variable":
		seen := map[string]bool{}
		r.each(func(k string, v variable) {
			seen[k] = action == "variable" || action == "export" && v.Exported || action == "arrayvar" && (v.Kind == kindList || v.Kind == kindMap)
		})
		if action == "variable" {
			for _, n := range hidden {
				seen[n] = true
			}
		}
		for k, ok := range seen {
			if ok {
				l = append(l, k)
			}
		}
	case "builtin", "enabled":
		for k := range builtins {
			if !r.disabled[k] {
				l = append(l, k)
			}
		}
	case "disabled":
		l = slices.Collect(maps.Keys(r.disabled))
	case "command":
		return r.commandNames(word)
	case "directory", "file":
		for _, f := range r.fileNames(word, action == "directory") {
			l = append(l, strings.TrimSuffix(f, "/"))
		}
		return l
	case "function":
		l = slices.Collect(maps.Keys(r.funcs))
	case "group", "user", "service":
		file := map[string]string{"group": "/etc/group", "user": "/etc/passwd", "service": "/etc/services"}[action]
		if action == "service" {
			b, _ := r.root().ReadFile(file)
			for s := range strings.SplitSeq(string(b), "\n") {
				if f := strings.Fields(s); len(f) > 1 && f[0][0] != '#' {
					l = append(l, f[0])
				}
			}
			break
		}
		for _, f := range table(r.root(), file, 3) {
			l = append(l, f[0])
		}
		return l
	case "helptopic":
		for _, t := range topics {
			name, _, _ := topic(t)
			l = append(l, name)
		}
	case "hostname":
		b, _ := r.root().ReadFile("/etc/hosts")
		for s := range strings.SplitSeq(string(b), "\n") {
			s, _, _ = strings.Cut(s, "#")
			if f := strings.Fields(s); len(f) > 1 {
				l = append(l, f[1:]...)
			}
		}
	case "job", "running", "stopped":
		for _, j := range r.jobs.all() {
			if action == "job" || action == "running" && j.running() || action == "stopped" && j.stopped() {
				w, _, _ := strings.Cut(j.text, " ")
				l = append(l, w)
			}
		}
	case "keyword":
		return keywords
	case "setopt":
		return r.allOptions()
	case "shopt":
		return allShopts
	case "signal":
		for i := 1; i <= 64; i++ {
			if n := signalName(i); n != "" {
				l = append(l, "SIG"+n)
			}
		}
		return append(l, "DEBUG", "ERR", "RETURN", "EXIT")
	}
	slices.Sort(l)
	return slices.Compact(l)
}

// commandNames are the words beginning with prefix that can start a command, with repeats, in the order bash looks.
func (r *runner) commandNames(prefix string) []string {
	var out []string
	add := func(l []string) {
		slices.Sort(l)
		for _, s := range l {
			if strings.HasPrefix(s, prefix) {
				out = append(out, s)
			}
		}
	}
	add(slices.Collect(maps.Keys(r.aliases)))
	add(slices.Clone(keywords))
	add(slices.Collect(maps.Keys(r.funcs)))
	add(slices.Collect(maps.Keys(builtins)))
	for i, d := range strings.Split(r.getVar("PATH"), ":") {
		if i == 64 {
			break
		}
		l, _ := r.sys.FS.ReadDir(vfs.Abs(r.dir, d))
		var names []string
		for _, f := range l {
			if strings.HasPrefix(f.Name, prefix) && !f.Mode.IsDir() && r.sys.FS.CanExec(f.Path) {
				names = append(names, f.Name)
			}
		}
		add(names)
	}
	return out
}

// tabs asks the settings made with complete about an argument. ok is false when there are none for the command.
func (r *runner) tabs(ctx context.Context, line []string, word string) (out []string, c completion, ok bool) {
	if len(line) == 0 {
		return nil, c, false
	}
	if c, ok = r.completing[line[0]]; !ok {
		if c, ok = r.completing[path.Base(line[0])]; !ok {
			if c, ok = r.completing[completeDefault]; !ok {
				return nil, c, false
			}
		}
	}
	words := append(slices.Clone(line), word)
	text := strings.Join(words, " ")
	r.aside(ctx, func(ctx context.Context) {
		for k, v := range map[string]variable{"COMP_WORDS": list(words), "COMP_CWORD": str(strconv.Itoa(len(line))), "COMP_LINE": str(text),
			"COMP_POINT": str(strconv.Itoa(len(text)))} {
			r.assign(k, v)
		}
		out = r.generate(ctx, c, line[0], word, line[len(line)-1])
		for _, k := range []string{"COMP_WORDS", "COMP_CWORD", "COMP_LINE", "COMP_POINT"} {
			r.unset(k)
		}
	})
	return out, c, true
}
