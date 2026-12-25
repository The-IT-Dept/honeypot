package shell

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// builtin is a command that runs inside the shell. args are without its name.
type builtin func(r *runner, ctx context.Context, args []string) int

var builtins map[string]builtin

// bashOnly are the builtins dash does not have.
var bashOnly = map[string]bool{"source": true, "declare": true, "typeset": true, "shopt": true, "pushd": true, "popd": true, "dirs": true,
	"mapfile": true, "readarray": true, "enable": true, "help": true, "history": true, "complete": true, "compgen": true, "compopt": true,
	"let": true, "disown": true, "suspend": true, "builtin": true, "bind": true, "caller": true, "logout": true, "fc": true}

func init() {
	builtins = map[string]builtin{
		":": status(0), "true": status(0), "false": status(1),
		"alias": (*runner).builtinAlias, "unalias": (*runner).builtinUnalias,
		"bg": foreground("bg", false), "fg": foreground("fg", true),
		"bind": (*runner).builtinBind, "complete": (*runner).builtinComplete, "compopt": (*runner).builtinCompopt, "compgen": (*runner).builtinCompgen,
		"break": jump("break", flowBreak), "continue": jump("continue", flowContinue),
		"builtin": (*runner).builtinBuiltin, "caller": (*runner).builtinCaller, "cd": (*runner).builtinCd, "command": (*runner).builtinCommand,
		"declare": declareBuiltin("declare"), "typeset": declareBuiltin("typeset"), "local": declareBuiltin("local"),
		"export": declareBuiltin("export"), "readonly": declareBuiltin("readonly"),
		"dirs": (*runner).builtinDirs, "pushd": (*runner).builtinPushd, "popd": (*runner).builtinPopd,
		"disown": (*runner).builtinDisown, "echo": (*runner).builtinEcho, "enable": (*runner).builtinEnable,
		"eval": (*runner).builtinEval, "exec": (*runner).builtinExec, "exit": (*runner).builtinExit, "logout": (*runner).builtinLogout,
		"fc": (*runner).builtinFc, "getopts": (*runner).builtinGetopts, "hash": (*runner).builtinHash, "help": (*runner).builtinHelp,
		"history": (*runner).builtinHistory, "jobs": (*runner).builtinJobs, "kill": (*runner).builtinKill, "let": (*runner).builtinLet,
		"mapfile": (*runner).builtinMapfile, "readarray": (*runner).builtinMapfile, "printf": (*runner).builtinPrintf,
		"pwd": (*runner).builtinPwd, "read": (*runner).builtinRead, "return": (*runner).builtinReturn, "set": (*runner).builtinSet,
		"shift": (*runner).builtinShift, "shopt": (*runner).builtinShopt, ".": source("."), "source": source("source"),
		"suspend": (*runner).builtinSuspend, "test": (*runner).builtinTest, "[": (*runner).builtinBracket, "times": (*runner).builtinTimes,
		"trap": (*runner).builtinTrap, "type": (*runner).builtinType, "ulimit": (*runner).builtinUlimit, "umask": (*runner).builtinUmask,
		"unset": (*runner).builtinUnset, "wait": (*runner).builtinWait,
	}
}

func (r *runner) builtin(name string) builtin {
	if r.dash && bashOnly[name] || r.disabled[name] {
		return nil
	}
	return builtins[name]
}

func status(n int) builtin { return func(*runner, context.Context, []string) int { return n } }

func jump(name string, f flow) builtin {
	return func(r *runner, _ context.Context, args []string) int {
		if r.dash && len(args) > 0 {
			if _, ok := wholeNumber(args[0]); !ok {
				r.errorf("%s: Illegal number: %s", name, args[0])
				r.discard(2)
				return 2
			}
		}
		if r.loops == 0 {
			if !r.dash {
				r.errorf("%s: only meaningful in a `for', `while', or `until' loop", name)
			}
			return 0
		}
		n := 1
		if len(args) > 0 {
			v, ok := wholeNumber(args[0])
			switch {
			case !ok:
				r.errorf("%s: %s: numeric argument required", name, args[0])
				r.flow = flowExit
				if r.mode == modePrompt && r.top == 0 {
					r.flow = flowDiscard
				}
				return 128
			case v < 1 && !r.dash:
				r.errorf("%s: %s: loop count out of range", name, args[0])
				r.flow, r.count = flowBreak, r.loops
				return 1
			}
			n = int(min(max(v, 1), int64(r.loops)))
		}
		r.flow, r.count = f, min(n, r.loops)
		return 0
	}
}

// wholeNumber reads the integers builtins take.
func wholeNumber(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

// builtinCaller says where the function that is running was called from.
func (r *runner) builtinCaller(ctx context.Context, args []string) int {
	level := 0
	if len(r.calls) == 0 {
		return 1
	}
	if len(args) > 0 {
		n, ok := wholeNumber(args[0])
		if !ok || n < 0 {
			r.errorf("caller: %s: invalid number", args[0])
			return r.usage("caller")
		}
		level = int(min(n, 1<<20))
	}
	lines, names, files := r.stack("BASH_LINENO").List, r.stack("FUNCNAME").List, r.stack("BASH_SOURCE").List
	if level >= len(lines) {
		return 1
	}
	if len(args) == 0 {
		return r.print(ctx, "caller", lines[0]+" "+at(files, 1, "NULL")+"\n")
	}
	if level+1 >= len(names) {
		return 1
	}
	return r.print(ctx, "caller", lines[level]+" "+names[level+1]+" "+at(files, level+1, "NULL")+"\n")
}

func at(l []string, i int, none string) string {
	if i < len(l) {
		return l[i]
	}
	return none
}

func (r *runner) builtinAlias(ctx context.Context, args []string) int {
	st := 0
	show := func(k string) {
		st |= r.print(ctx, "alias", map[bool]string{true: "", false: "alias "}[r.dash]+k+"="+quoteSingle(r.aliases[k])+"\n")
	}
	if len(args) > 0 && args[0] == "-p" {
		args = args[1:]
	}
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(r.aliases)) {
			show(k)
		}
	}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			if _, ok := r.aliases[k]; !ok && r.dash {
				r.printErr("alias: " + k + " not found\n")
				st = 1
				continue
			} else if !ok {
				r.errorf("alias: %s: not found", k)
				st = 1
				continue
			}
			show(k)
			continue
		}
		r.unshare()
		if !r.charge(int64(len(a)) + 64) {
			return 1
		}
		r.aliases[k] = v
	}
	return st
}

func (r *runner) builtinUnalias(_ context.Context, args []string) int {
	if len(args) == 0 {
		return r.usage("unalias")
	}
	r.unshare()
	st := 0
	for _, a := range args {
		if a == "-a" {
			clear(r.aliases)
			return 0
		}
		if _, ok := r.aliases[a]; !ok {
			if r.dash {
				r.printErr("unalias: " + a + " not found\n")
			} else {
				r.errorf("unalias: %s: not found", a)
			}
			st = 1
		}
		delete(r.aliases, a)
	}
	return st
}

func (r *runner) builtinBuiltin(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return 0
	}
	b := r.builtin(args[0])
	if b == nil {
		r.errorf("builtin: %s: not a shell builtin", args[0])
		return 1
	}
	return b(r, ctx, args[1:])
}

func (r *runner) builtinCommand(ctx context.Context, args []string) int {
	how := byte(0)
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for _, c := range []byte(a[1:]) {
			switch c {
			case 'v', 'V':
				how = c
			case 'p':
			default:
				return r.badOption("command", "-"+string(c))
			}
		}
	}
	if len(args) == 0 {
		return 0
	}
	if how == 0 {
		if c, ok := r.sh.o.Commands[args[0]]; ok {
			return r.start(ctx, c, "/bin/"+args[0], args)
		}
		if b := r.builtin(args[0]); b != nil {
			if args[0] != "exec" {
				r.direct = apart
			}
			return b(r, ctx, args[1:])
		}
		return r.external(ctx, args)
	}
	st := 1
	if r.dash {
		st = 127
	}
	for i, a := range args {
		if r.dash && i > 0 {
			break
		}
		kind, val := r.kind(a)
		if kind != "" {
			st = 0
		}
		switch {
		case kind == "":
			if how == 'V' && r.dash {
				r.print(ctx, "command", a+": not found\n")
			} else if how == 'V' {
				r.errorf("command: %s: not found", a)
			}
		case how == 'V':
			r.print(ctx, "command", r.typeLine(a, kind, val))
		case kind == "alias":
			r.print(ctx, "command", "alias "+a+"="+quoteSingle(val)+"\n")
		case kind == "file":
			r.print(ctx, "command", val+"\n")
		default:
			r.print(ctx, "command", a+"\n")
		}
	}
	return st
}

var keywords = []string{"if", "then", "else", "elif", "fi", "time", "for", "in", "until", "while", "do", "done", "case", "esac", "coproc",
	"select", "function", "{", "}", "[[", "]]", "!"}

// kind is what a name would run: alias, keyword, function, builtin or file, with an alias's value or a file's path.
func (r *runner) kind(name string) (kind, val string) {
	if l := r.kinds(name, false, false); len(l) > 0 {
		return l[0][0], l[0][1]
	}
	return "", ""
}

// kinds lists all that a name could mean, the one that counts first; only that one unless all is set.
func (r *runner) kinds(name string, all, noFuncs bool) (out [][2]string) {
	add := func(kind, val string) bool {
		out = append(out, [2]string{kind, val})
		return !all
	}
	if v, ok := r.aliases[name]; ok && (r.opts.expandAlias || r.dash) && add("alias", v) {
		return out
	}
	if slices.Contains(keywords, name) && (!r.dash || !slices.Contains([]string{"time", "coproc", "select", "function", "[[", "]]"}, name)) && add("keyword", "") {
		return out
	}
	if r.funcs[name] != nil && !noFuncs && add("function", "") {
		return out
	}
	if _, ok := r.sh.o.Commands[name]; ok && add("builtin", "") {
		return out
	}
	if r.builtin(name) != nil && add("builtin", "") {
		return out
	}
	if h, ok := r.hashed[name]; ok && !all {
		r.remember(name, h.path)
		add("file", h.path)
		return out
	}
	if !all || strings.Contains(name, "/") {
		if p, st := r.find(name); st == 0 {
			if strings.Contains(name, "/") {
				p = name
			} else if r.dash {
				r.remember(name, p)
			}
			add("file", p)
		}
		return out
	}
	for i, dir := range strings.Split(r.getVar("PATH"), ":") {
		p := vfs.Abs(r.dir, path.Join(vfs.Abs(r.dir, dir), name))
		if i, err := r.sys.FS.Stat(p); err == nil && !i.Mode.IsDir() && r.sys.FS.CanExec(p) {
			add("file", p)
		}
		if i == 64 {
			break
		}
	}
	return out
}

func (r *runner) typeLine(name, kind, val string) string {
	switch kind {
	case "alias":
		if r.dash {
			return name + " is an alias for " + val + "\n"
		}
		return name + " is aliased to `" + val + "'\n"
	case "function":
		if r.dash {
			return name + " is a shell function\n"
		}
		return name + " is a function\n" + r.funcs[name].show(name)
	case "file":
		if _, ok := r.hashed[name]; ok && !r.dash {
			return name + " is hashed (" + val + ")\n"
		}
		return name + " is " + val + "\n"
	}
	if r.dash && specialBuiltins[name] {
		return name + " is a special shell builtin\n"
	}
	return name + " is a shell " + kind + "\n"
}

func (r *runner) builtinType(ctx context.Context, args []string) int {
	word, file, force, all, noFuncs := false, false, false, false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && !r.dash {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for _, c := range a[1:] {
			switch c {
			case 't':
				word = true
			case 'p':
				file = true
			case 'P':
				file, force = true, true
			case 'a':
				all = true
			case 'f':
				noFuncs = true
			default:
				return r.badOption("type", "-"+string(c))
			}
		}
	}
	st := 0
	for _, a := range args {
		l := r.kinds(a, all || force, noFuncs)
		if force {
			l = slices.DeleteFunc(l, func(k [2]string) bool { return k[0] != "file" })
			if !all && len(l) > 1 {
				l = l[:1]
			}
		}
		if len(l) == 0 {
			switch {
			case word || file:
			case r.dash:
				r.print(ctx, "type", a+": not found\n")
				st = 127
				continue
			default:
				r.errorf("type: %s: not found", a)
			}
			st = 1
			continue
		}
		for _, k := range l {
			switch {
			case file:
				if k[0] == "file" {
					r.print(ctx, "type", k[1]+"\n")
				}
			case word:
				r.print(ctx, "type", k[0]+"\n")
			case all && k[0] == "file":
				r.print(ctx, "type", a+" is "+k[1]+"\n")
			default:
				r.print(ctx, "type", r.typeLine(a, k[0], k[1]))
			}
		}
	}
	return st
}

// hashed is a program that has been found through PATH.
type hashed struct {
	path string
	hits int
}

// remember counts a use of a command, for hash.
func (r *runner) remember(name, at string) {
	if strings.Contains(name, "/") || len(r.hashed) > 1000 {
		return
	}
	if r.hashed == nil {
		r.hashed = map[string]hashed{}
	}
	h, ok := r.hashed[name]
	if !ok {
		h.path = at
	}
	h.hits++
	r.hashed[name] = h
}

// prehash is what dash does with the commands of a pipeline before it starts them.
func (r *runner) prehash(ss []*stmt) {
	for _, s := range ss {
		if c, ok := s.cmd.(*simple); ok && len(c.words) > 0 && len(c.words[0].parts) == 1 && r.hashed[c.words[0].src].path == "" {
			if l, ok := c.words[0].parts[0].(lit); ok && r.builtin(string(l)) == nil && r.funcs[string(l)] == nil {
				if p, st := r.find(string(l)); st == 0 {
					r.remember(string(l), p)
				}
			}
		}
	}
}

func (r *runner) builtinHash(ctx context.Context, args []string) int {
	list, drop, tell, at := false, false, false, ""
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		for _, c := range a[1:] {
			switch {
			case c == 'r':
				r.hashed = nil
				if len(args) == 0 {
					return 0
				}
			case r.dash:
				r.errorf("hash: Illegal option -%c", c)
				r.discard(2)
				return 2
			case c == 'l':
				list = true
			case c == 'd':
				drop = true
			case c == 't':
				tell = true
			case c == 'p':
				if len(args) == 0 {
					r.errorf("hash: -p: option requires an argument")
					return r.usage("hash")
				}
				at, args = args[0], args[1:]
			default:
				return r.badOption("hash", "-"+string(c))
			}
		}
	}
	if len(args) == 0 {
		if len(r.hashed) == 0 {
			if r.dash {
				return 0
			}
			return r.print(ctx, "hash", "hash: hash table empty\n")
		}
		var b strings.Builder
		if !list && !r.dash {
			b.WriteString("hits\tcommand\n")
		}
		names := slices.SortedFunc(maps.Keys(r.hashed), func(a, b string) int {
			if r.dash {
				return cmp.Or(cmp.Compare(dashSum(a)%31, dashSum(b)%31), cmp.Compare(a, b))
			}
			return cmp.Or(cmp.Compare(hash(a)%256, hash(b)%256), cmp.Compare(a, b))
		})
		for _, k := range names {
			h := r.hashed[k]
			switch {
			case list:
				b.WriteString("builtin hash -p " + h.path + " " + k + "\n")
			case r.dash:
				b.WriteString(h.path + "\n")
			default:
				fmt.Fprintf(&b, "%4d\t%s\n", h.hits, h.path)
			}
		}
		return r.print(ctx, "hash", b.String())
	}
	st := 0
	for _, a := range args {
		h, known := r.hashed[a]
		p, s := r.find(a)
		switch {
		case at != "":
			r.remember(a, at)
			h.path, h.hits = at, 0
			r.hashed[a] = h
		case (drop || tell) && !known, !drop && !tell && s != 0 && r.builtin(a) == nil:
			r.errorf("hash: %s: not found", a)
			st = 1
		case drop:
			delete(r.hashed, a)
		case tell && len(args) > 1:
			r.remember(a, h.path)
			r.print(ctx, "hash", a+"\t"+h.path+"\n")
		case tell:
			r.remember(a, h.path)
			r.print(ctx, "hash", h.path+"\n")
		case s == 0 && r.builtin(a) == nil:
			delete(r.hashed, a)
			r.remember(a, p)
			h = r.hashed[a]
			h.hits = 0
			r.hashed[a] = h
		}
	}
	return st
}

// chdir changes directory, reporting errors under the name of cmd.
func (r *runner) chdir(cmd, to, shown string) int {
	p := vfs.Abs(r.dir, to)
	r.seen(p)
	i, err := r.sys.FS.Stat(p)
	switch {
	case err == nil && !i.Mode.IsDir():
		err = syscall.ENOTDIR
	case err == nil:
		// Looking for anything in a directory needs the same permission as entering it.
		if _, e := r.sys.FS.Stat(p + "/.x"); errors.Is(e, syscall.EACCES) {
			err = e
		}
	}
	if here := path.Clean(to) == "."; here && errors.Is(err, syscall.ENOENT) && !r.dash { // removed, but still entered
		r.noParent("cd")
		r.setVar("OLDPWD", r.dir)
		r.setVar("PWD", r.dir+"/"+to)
		return 0
	}
	if err != nil {
		if r.dash {
			r.errorf("cd: can't cd to %s", shown)
			return 2
		}
		r.errorf("%s: %s: %s", cmd, shown, errText(err))
		return 1
	}
	r.setVar("OLDPWD", r.dir)
	r.dir = p
	r.setVar("PWD", p)
	return 0
}

// noParent is what bash says in a directory that has been removed.
func (r *runner) noParent(who string) {
	r.printErr(who + ": error retrieving current directory: getcwd: cannot access parent directories: No such file or directory\n")
}

func (r *runner) builtinCd(ctx context.Context, args []string) int {
	real := false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		for _, c := range args[0][1:] {
			switch c {
			case 'P':
				real = true
			case 'L':
				real = false
			case 'e', '@':
			default:
				return r.badOption("cd", "-"+string(c)) - b2i(!r.dash)
			}
		}
		args = args[1:]
	}
	if len(args) > 1 && !r.dash {
		r.errorf("cd: too many arguments")
		return 1
	}
	to, show := "", false
	switch {
	case len(args) == 0:
		if to = r.getVar("HOME"); to == "" {
			if r.dash {
				return 0
			}
			r.errorf("cd: HOME not set")
			return 1
		}
	case args[0] == "-":
		if to = r.getVar("OLDPWD"); to == "" && r.dash {
			to = r.dir
		} else if to == "" {
			r.errorf("cd: OLDPWD not set")
			return 1
		}
		show = true
	default:
		to = args[0]
	}
	if to == "" {
		return 0
	}
	if cdpath := r.getVar("CDPATH"); cdpath != "" && !strings.HasPrefix(to, "/") && !strings.HasPrefix(to, ".") {
		for d := range strings.SplitSeq(cdpath, ":") {
			p := path.Join(vfs.Abs(r.dir, d), to)
			if i, err := r.sys.FS.Stat(p); err == nil && i.Mode.IsDir() {
				to, show = p, d != "" && d != "."
				break
			}
		}
	}
	if real {
		if p, err := r.sys.FS.Resolve(vfs.Abs(r.dir, to)); err == nil {
			to = p
		}
	}
	st := r.chdir("cd", to, to)
	if st == 0 && show {
		return r.print(ctx, "cd", r.dir+"\n")
	}
	return st
}

func (r *runner) builtinPwd(ctx context.Context, args []string) int {
	d := r.dir
	if r.nowhere {
		if _, err := r.sys.FS.Stat(d); err != nil {
			r.noParent("pwd")
			return 0
		}
	}
	if len(args) > 0 && args[0] == "-P" {
		if p, err := r.sys.FS.Resolve(d); err == nil {
			d = p
		}
	}
	return r.print(ctx, "pwd", d+"\n")
}

func (r *runner) tilde(p string) string {
	home := r.getVar("HOME")
	if home != "" && home != "/" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + p[len(home):]
	}
	return p
}

// place reads +N or -N, an entry of the directory stack counted from its top or its bottom.
func (r *runner) place(cmd, s string) (int, bool) {
	n, ok := wholeNumber(s[1:])
	if !ok {
		r.errorf("%s: %s: invalid number", cmd, s)
		r.usage(cmd)
		return 0, false
	}
	size := int64(len(r.dirs) + 1)
	if s[0] == '-' {
		n = size - 1 - n
	}
	if n < 0 || n >= size {
		if len(r.dirs) == 0 {
			r.errorf("%s: directory stack empty", cmd)
		} else {
			r.errorf("%s: %s: directory stack index out of range", cmd, s)
		}
		return 0, false
	}
	return int(n), true
}

func isPlace(s string) bool {
	return len(s) > 1 && (s[0] == '+' || s[0] == '-') && s[1] >= '0' && s[1] <= '9'
}

func (r *runner) builtinDirs(ctx context.Context, args []string) int {
	long, lines, number, only := false, false, false, -1
	for _, a := range args {
		if isPlace(a) {
			var ok bool
			if only, ok = r.place("dirs", a); !ok {
				return 1
			}
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			r.errorf("dirs: %s: invalid option", a)
			return r.usage("dirs")
		}
		for _, c := range a[1:] {
			switch c {
			case 'c':
				r.dirs = nil
				return 0
			case 'l':
				long = true
			case 'p':
				lines = true
			case 'v':
				lines, number = true, true
			default:
				return r.badOption("dirs", "-"+string(c))
			}
		}
	}
	var out []string
	for i, d := range append([]string{r.dir}, r.dirs...) {
		if only >= 0 && i != only {
			continue
		}
		if !long {
			d = r.tilde(d)
		}
		if number {
			d = fmt.Sprintf("%2d  %s", i, d)
		}
		out = append(out, d)
	}
	sep := " "
	if lines {
		sep = "\n"
	}
	return r.print(ctx, "dirs", strings.Join(out, sep)+"\n")
}

func (r *runner) builtinPushd(ctx context.Context, args []string) int {
	stay := len(args) > 0 && args[0] == "-n"
	if stay {
		args = args[1:]
	}
	if len(args) > 1 {
		r.errorf("pushd: too many arguments")
		return 1
	}
	all := append([]string{r.dir}, r.dirs...)
	turn := 1
	switch {
	case len(args) == 0:
		if len(r.dirs) == 0 {
			r.errorf("pushd: no other directory")
			return 1
		}
	case isPlace(args[0]):
		var ok bool
		if turn, ok = r.place("pushd", args[0]); !ok {
			return 1
		}
	default:
		if len(r.dirs) >= 1000 {
			r.dirs = r.dirs[:999]
		}
		if stay {
			r.dirs = append([]string{vfs.Abs(r.dir, args[0])}, r.dirs...)
			return r.builtinDirs(ctx, nil)
		}
		if st := r.chdir("pushd", args[0], args[0]); st != 0 {
			return st
		}
		r.dirs = all
		return r.builtinDirs(ctx, nil)
	}
	all = slices.Concat(all[turn:], all[:turn])
	if !stay {
		if st := r.chdir("pushd", all[0], all[0]); st != 0 {
			return st
		}
	}
	r.dirs = all[1:]
	return r.builtinDirs(ctx, nil)
}

func (r *runner) builtinPopd(ctx context.Context, args []string) int {
	stay := len(args) > 0 && args[0] == "-n"
	if stay {
		args = args[1:]
	}
	if len(r.dirs) == 0 {
		r.errorf("popd: directory stack empty")
		return 1
	}
	n := 0
	if len(args) > 0 {
		if !isPlace(args[0]) {
			r.errorf("popd: %s: invalid argument", args[0])
			return r.usage("popd")
		}
		var ok bool
		if n, ok = r.place("popd", args[0]); !ok {
			return 1
		}
	}
	if stay && n == 0 {
		n = 1
	}
	if n > 0 {
		r.dirs = slices.Delete(slices.Clone(r.dirs), n-1, n)
		return r.builtinDirs(ctx, nil)
	}
	if st := r.chdir("popd", r.dirs[0], r.dirs[0]); st != 0 {
		return st
	}
	r.dirs = r.dirs[1:]
	return r.builtinDirs(ctx, nil)
}

func (r *runner) builtinEcho(ctx context.Context, args []string) int {
	dash := r.dash && !r.ash && r.sh.o.Commands == nil // busybox and Android know -e and \x, as bash does
	nl, esc := true, dash || r.opts.shopts["xpg_echo"]
	for len(args) > 0 {
		a := args[0]
		if len(a) < 2 || a[0] != '-' || strings.Trim(a[1:], "neE") != "" || dash && a != "-n" {
			break
		}
		for _, c := range a[1:] {
			switch c {
			case 'n':
				nl = false
			case 'e':
				esc = true
			case 'E':
				esc = false
			}
		}
		if args = args[1:]; dash {
			break
		}
	}
	s := strings.Join(args, " ")
	mode := escapeEcho
	if dash {
		mode = escapeB | escapeDash
	}
	if esc && strings.Contains(s, `\`) {
		var stop bool
		if s, stop = unescape(s, mode, nil); stop {
			nl = false
		}
	}
	if nl {
		s += "\n"
	}
	return r.print(ctx, "echo", s)
}

// escapes is where backslashes are read. An octal number starts with 0 for echo -e, needs none in a printf format, and may
// have it or not for %b, as for dash's echo.
type escapes uint8

const (
	escapeEcho escapes = iota
	escapeB
	escapeFormat
	escapeDash escapes = 4 // with one of the others: dash, which knows fewer
)

// unescape handles the backslashes of echo and printf. stop is true after \c.
// miss, which may be nil, hears of \x and \u without digits.
func unescape(s string, mode escapes, miss func(string, ...any)) (out string, stop bool) {
	dash := mode&escapeDash != 0
	mode &^= escapeDash
	zero := mode != escapeFormat
	b := make([]byte, 0, len(s))
	digits := func(i, n int, base int64) (int64, int) {
		v, k := int64(0), 0
		for k < n && i+k < len(s) {
			d := int64(strings.IndexByte("0123456789abcdef", s[i+k]|0x20))
			if c := s[i+k]; c >= '0' && c <= '9' {
				d = int64(c - '0')
			}
			if d < 0 || d >= base {
				break
			}
			v = v*base + d
			k++
		}
		return v, k
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		if strings.IndexByte(`xuUE"'?`, s[i]) >= 0 && dash || s[i] == 'c' && !zero {
			b = append(b, '\\', s[i])
			continue
		}
		switch c := s[i]; c {
		case 'a':
			b = append(b, 7)
		case 'b':
			b = append(b, 8)
		case 'e', 'E':
			b = append(b, 27)
		case 'f':
			b = append(b, 12)
		case 'n':
			b = append(b, 10)
		case 'r':
			b = append(b, 13)
		case 't':
			b = append(b, 9)
		case 'v':
			b = append(b, 11)
		case '\\':
			b = append(b, '\\')
		case 'c':
			return string(b), true
		case 'x':
			v, k := digits(i+1, 2, 16)
			if k == 0 {
				if miss != nil {
					miss("missing hex digit for \\x")
				}
				b = append(b, '\\', 'x')
			} else {
				b = append(b, byte(v))
			}
			i += k
		case 'u', 'U':
			n := 4
			if c == 'U' {
				n = 8
			}
			v, k := digits(i+1, n, 16)
			if k == 0 {
				if miss != nil {
					miss("missing unicode digit for \\%c", c)
				}
				b = append(b, '\\', c)
			} else {
				b = utf8.AppendRune(b, rune(min(v, 0x10ffff)))
			}
			i += k
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if mode == escapeEcho && c != '0' {
				b = append(b, '\\', c)
				break
			}
			if zero && c == '0' {
				v, k := digits(i+1, 3, 8)
				b = append(b, byte(v))
				i += k
				break
			}
			v, k := digits(i, 3, 8)
			b = append(b, byte(v))
			i += k - 1
		case '"', '\'', '?':
			if zero {
				b = append(b, '\\')
			}
			b = append(b, c)
		default:
			b = append(b, '\\', c)
		}
	}
	return string(b), false
}

func (r *runner) builtinEnable(ctx context.Context, args []string) int {
	off := false
	var names []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			off = off || strings.Contains(a, "n")
			continue
		}
		names = append(names, a)
	}
	if len(names) == 0 {
		var b strings.Builder
		for _, n := range slices.Sorted(maps.Keys(builtins)) {
			if r.disabled[n] == off {
				b.WriteString("enable " + map[bool]string{true: "-n "}[off] + n + "\n")
			}
		}
		return r.print(ctx, "enable", b.String())
	}
	st := 0
	dis := maps.Clone(r.disabled)
	if dis == nil {
		dis = map[string]bool{}
	}
	for _, n := range names {
		if builtins[n] == nil {
			r.errorf("enable: %s: not a shell builtin", n)
			st = 1
			continue
		}
		dis[n] = off
	}
	r.disabled = dis
	return st
}

func (r *runner) builtinEval(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	r.status = 0
	r.eval(ctx, strings.Join(args, " "), "")
	return r.status
}

func (r *runner) builtinExec(ctx context.Context, args []string) int {
	argv0, login, bare := "", false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && !r.dash {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for _, c := range a[1:] {
			switch c {
			case 'a':
				if len(args) == 0 {
					r.errorf("exec: -a: option requires an argument")
					return r.usage("exec")
				}
				argv0, args = args[0], args[1:]
			case 'l':
				login = true
			case 'c':
				bare = true
			default:
				return r.badOption("exec", "-"+string(c))
			}
		}
	}
	if len(args) == 0 {
		return 0
	}
	leave := func() {
		if (r.mode != modePrompt || r.top != 0) && !r.opts.shopts["execfail"] {
			r.flow = flowExit
		}
	}
	p, st := r.find(args[0])
	switch st {
	case 0:
	case statusMissing:
		leave()
		if strings.Contains(args[0], "/") && !r.dash {
			r.errorf("%s: No such file or directory", vfs.Abs(r.dir, args[0]))
			return 127
		}
		r.errorf("exec: %s: not found", args[0])
		return 127
	default:
		leave()
		said := map[int]string{statusDir: "Is a directory", statusNotDir: "Not a directory", statusDenied: "Permission denied"}[st]
		if r.dash {
			r.errorf("exec: %s: Permission denied", args[0])
			return 126
		}
		r.errorf("%s: %s", args[0], said)
		r.errorf("exec: %s: cannot execute: %s", args[0], said)
		return 126
	}
	args = slices.Clone(args)
	args[0] = or(argv0, args[0])
	if login {
		args[0] = "-" + args[0]
	}
	if bare {
		r.vars = &scope{vars: map[string]variable{"PATH": str(r.getVar("PATH"))}}
	}
	if r.tooLong(args) {
		leave()
		if r.dash {
			r.errorf("exec: %s: Argument list too long", args[0])
			return 126
		}
		r.errorf("%s: Argument list too long", p)
		r.errorf("%s: Success", p) // so it says
		return 126
	}
	clear(r.traps)
	switch r.under = p; {
	case bare:
		r.under = ""
	case strings.Contains(args[0], "/"):
		r.under = args[0]
	}
	if r.direct = inPlace; r.level == 0 {
		r.direct = instead
	}
	st = r.execute(ctx, p, args)
	r.direct, r.flow = apart, flowExit
	return st
}

// exitStatus reads the number given to exit or return. ok is false when it was none.
func (r *runner) exitStatus(name string, args []string) (st int, ok bool) {
	if len(args) == 0 {
		return r.status, true
	}
	n, ok := wholeNumber(args[0])
	switch {
	case ok:
		return int(n & 255), true
	case r.dash:
		r.errorf("%s: Illegal number: %s", name, args[0])
	default:
		r.errorf("%s: %s: numeric argument required", name, args[0])
	}
	return 2, false
}

func (r *runner) builtinExit(_ context.Context, args []string) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	prompting := r.mode == modePrompt && r.top == 0
	if prompting && !r.dash {
		if r.opts.login {
			r.printErr("logout\n")
		} else {
			r.printErr("exit\n")
		}
	}
	st, ok := r.exitStatus("exit", args)
	if ok && len(args) > 1 && !r.dash {
		r.errorf("exit: too many arguments")
		if !prompting {
			r.flow = flowExit
		}
		return 1
	}
	if prompting && r.lingering() {
		return 1
	}
	r.flow = flowExit
	return st
}

func (r *runner) builtinLogout(ctx context.Context, args []string) int {
	if !r.opts.login {
		r.errorf("logout: not login shell: use `exit'")
		return 1
	}
	return r.builtinExit(ctx, args)
}

func (r *runner) builtinReturn(_ context.Context, args []string) int {
	if len(r.calls) == 0 {
		if r.dash {
			r.flow = flowExit
			st, _ := r.exitStatus("return", args)
			return st
		}
		r.exitStatus("return", args)
		r.errorf("return: can only `return' from a function or sourced script")
		return 2
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	st, ok := r.exitStatus("return", args)
	switch {
	case !ok && r.dash:
		r.discard(2)
		return 2
	case ok && len(args) > 1 && !r.dash:
		r.errorf("return: too many arguments")
		r.discard(1)
		return 1
	}
	r.flow = flowReturn
	return st
}

func (r *runner) builtinGetopts(_ context.Context, args []string) int {
	if len(args) < 2 {
		if r.dash {
			r.errorf("getopts: Usage: getopts optstring var [arg...]")
			return 2
		}
		return r.usage("getopts")
	}
	spec, name, l := args[0], args[1], r.args
	if len(args) > 2 {
		l = args[2:]
	}
	silent := strings.HasPrefix(spec, ":") || r.getVar("OPTERR") == "0" && !r.dash
	quietly := strings.HasPrefix(spec, ":")
	if !validName(name) {
		r.errorf("getopts: `%s': not a valid identifier", name)
		return 1
	}
	complain := func(bash, dash string, c byte) {
		switch {
		case r.dash && !silent:
			r.printErr(fmt.Sprintf(dash+"\n", c))
		case !silent:
			r.printErr(r.name + ": " + bash + " -- " + string(rune(c)) + "\n")
		}
	}
	at := max(atoi(r.getVar("OPTIND")), 1)
	pos := max(r.optpos, 1)
	r.unset("OPTARG")
	finish := func(opt string, st int) int {
		r.setVar("OPTIND", strconv.Itoa(at))
		r.optpos = pos
		if !r.setVar(name, opt) {
			return 2
		}
		return st
	}
	if at > len(l) || len(l[at-1]) < 2 || l[at-1][0] != '-' || l[at-1] == "--" {
		if at <= len(l) && l[at-1] == "--" {
			at++
		}
		pos = 0
		return finish("?", 1)
	}
	w := l[at-1]
	if pos >= len(w) {
		pos = 1
	}
	c := w[pos]
	pos++
	next := func() { at, pos = at+1, 0 }
	i := strings.IndexByte(spec, c)
	if i < 0 || c == ':' {
		if pos >= len(w) {
			next()
		}
		if quietly {
			r.setVar("OPTARG", string(c))
		}
		complain("illegal option", "Illegal option -%c", c)
		return finish("?", 0)
	}
	if i+1 < len(spec) && spec[i+1] == ':' {
		switch {
		case pos < len(w):
			r.setVar("OPTARG", w[pos:])
			next()
		case at < len(l):
			r.setVar("OPTARG", l[at])
			at, pos = at+2, 0
		default:
			next()
			if quietly {
				r.setVar("OPTARG", string(c))
				return finish(":", 0)
			}
			complain("option requires an argument", "No arg for -%c option", c)
			return finish("?", 0)
		}
		return finish(string(c), 0)
	}
	if pos >= len(w) {
		next()
	}
	return finish(string(c), 0)
}

func (r *runner) builtinLet(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		r.errorf("let: expression expected")
		return 1
	}
	n := int64(0)
	for _, a := range args {
		var e *arithError
		if n, e = r.evaluate(ctx, a); e != nil {
			r.arithErr("let", e)
			if r.flow == flowDiscard {
				r.flow = flowNone
			}
			return 1
		}
	}
	return b2i(n == 0)
}

func (r *runner) builtinSet(ctx context.Context, args []string) int {
	if len(args) == 0 {
		s := r.showVars("set", "", nil)
		if !r.dash {
			for _, n := range slices.Sorted(maps.Keys(r.funcs)) {
				s += r.funcs[n].show(n)
			}
		}
		return r.print(ctx, "set", s)
	}
	bad := func(sign, c string) int {
		if r.dash {
			r.errorf("set: Illegal option %s%s", sign, c)
			r.discard(2)
			return 2
		}
		return r.badOption("set", sign+c)
	}
	if !r.dash { // nothing is set when an option is wrong
		for _, a := range args {
			if len(a) < 2 || a[0] != '-' && a[0] != '+' || a == "--" {
				break
			}
			for _, c := range a[1:] {
				if !strings.ContainsRune("abefhkmnoptuvxBCEHPT", c) {
					return bad(a[:1], string(c))
				}
			}
		}
	}
	for len(args) > 0 {
		a := args[0]
		if a == "--" {
			return b2i(!r.setArgs(args[1:]))
		}
		if a == "-" {
			r.opts.xtrace, r.opts.verbose = false, false
			if len(args) > 1 {
				return b2i(!r.setArgs(args[1:]))
			}
			return 0
		}
		if len(a) < 2 || a[0] != '-' && a[0] != '+' {
			break
		}
		args = args[1:]
		for _, c := range []byte(a[1:]) {
			if c == 'o' {
				if len(args) == 0 {
					return r.print(ctx, "set", r.showOptions(a[0] == '-'))
				}
				if !r.setOption(args[0], a[0] == '-') {
					if r.dash {
						r.errorf("set: Illegal option %so %s", a[:1], args[0])
						r.discard(2)
						return 2
					}
					r.errorf("set: %s: invalid option name", args[0])
					return 2
				}
				args = args[1:]
				continue
			}
			if !r.setFlag(c, a[0] == '-') {
				return bad(a[:1], string(rune(c)))
			}
		}
	}
	if len(args) > 0 {
		return b2i(!r.setArgs(args))
	}
	return 0
}

// setFlags are the options of set that have a letter. Those with no field behind them are remembered under their
// names and change nothing.
var setFlags = []struct {
	letter byte
	name   string
	on     func(*options) *bool
}{
	{'a', "allexport", func(o *options) *bool { return &o.allexport }},
	{'e', "errexit", func(o *options) *bool { return &o.errexit }},
	{'f', "noglob", func(o *options) *bool { return &o.noglob }},
	{'m', "monitor", func(o *options) *bool { return &o.monitor }},
	{'n', "noexec", func(o *options) *bool { return &o.noexec }},
	{'u', "nounset", func(o *options) *bool { return &o.nounset }},
	{'v', "verbose", func(o *options) *bool { return &o.verbose }},
	{'x', "xtrace", func(o *options) *bool { return &o.xtrace }},
	{'C', "noclobber", func(o *options) *bool { return &o.noclobber }},
	{'E', "errtrace", func(o *options) *bool { return &o.errtrace }},
	{'P', "physical", func(o *options) *bool { return &o.physical }},
	{'T', "functrace", func(o *options) *bool { return &o.functrace }},
}

var otherFlags = map[byte]string{'b': "notify", 'h': "hashall", 'k': "keyword", 'p': "privileged", 't': "onecmd", 'B': "braceexpand", 'H': "histexpand"}

func (r *runner) setFlag(c byte, on bool) bool {
	for _, f := range setFlags {
		if f.letter == c && (!r.dash || strings.IndexByte("EPT", c) < 0) {
			*f.on(&r.opts) = on
			return true
		}
	}
	switch name := otherFlags[c]; {
	case r.dash:
		return strings.IndexByte("IiVEbps", c) >= 0
	case name != "":
		return r.setOption(name, on)
	}
	return false
}

// allOptions are the names of set -o in the order it lists them.
func (r *runner) allOptions() []string {
	if r.dash {
		return strings.Fields("errexit noglob ignoreeof interactive monitor noexec stdin xtrace verbose vi emacs noclobber allexport notify nounset privileged nolog debug")
	}
	return strings.Fields("allexport braceexpand emacs errexit errtrace functrace hashall histexpand history ignoreeof interactive-comments keyword " +
		"monitor noclobber noexec noglob nolog notify nounset onecmd physical pipefail posix privileged verbose vi xtrace")
}

// option reads an option of set -o.
func (r *runner) option(name string) (on, ok bool) {
	for _, f := range setFlags {
		if f.name == name {
			return *f.on(&r.opts), true
		}
	}
	switch name {
	case "pipefail":
		return r.opts.pipefail, !r.dash
	case "history":
		return r.opts.interactive != r.opts.noHistory && r.opts.interactive, true
	case "histexpand":
		return r.opts.interactive && !r.opts.noBang, true
	case "braceexpand":
		return !r.opts.noBrace, true
	case "interactive":
		return r.opts.interactive, r.dash
	case "stdin":
		return r.mode == modeStdin || r.mode == modePrompt, r.dash
	}
	if v, ok := r.opts.shopts["-o "+name]; ok {
		return v, true
	}
	return name == "hashall" || name == "interactive-comments" || name == "emacs" && r.opts.interactive && !r.dash, slices.Contains(r.allOptions(), name)
}

// setOption is set -o. It reports whether there is such an option.
func (r *runner) setOption(name string, on bool) bool {
	if !slices.Contains(r.allOptions(), name) {
		return false
	}
	for _, f := range setFlags {
		if f.name == name {
			*f.on(&r.opts) = on
			return true
		}
	}
	switch name {
	case "pipefail":
		r.opts.pipefail = on
	case "history":
		r.opts.noHistory = !on
	case "histexpand":
		r.opts.noBang = !on
	case "braceexpand":
		r.opts.noBrace = !on
	default:
		r.keepOption("-o "+name, on)
	}
	return true
}

func (r *runner) keepOption(name string, on bool) {
	m := maps.Clone(r.opts.shopts)
	if m == nil {
		m = map[string]bool{}
	}
	m[name] = on
	r.opts.shopts = m
}

// optionsOn is $SHELLOPTS.
func (r *runner) optionsOn() []string {
	return slices.DeleteFunc(r.allOptions(), func(n string) bool { on, _ := r.option(n); return !on })
}

func (r *runner) showOptions(table bool) string {
	var b strings.Builder
	if table && r.dash {
		b.WriteString("Current option settings\n")
	}
	for _, k := range r.allOptions() {
		on, _ := r.option(k)
		switch {
		case table && r.dash:
			fmt.Fprintf(&b, "%-15s %s\n", k, onOff(on))
		case table:
			fmt.Fprintf(&b, "%-15s\t%s\n", k, onOff(on))
		case on:
			b.WriteString("set -o " + k + "\n")
		default:
			b.WriteString("set +o " + k + "\n")
		}
	}
	return b.String()
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// shoptFlag is where an option of shopt that changes something is kept.
func (r *runner) shoptFlag(name string) *bool {
	return map[string]*bool{"globstar": &r.opts.globstar, "dotglob": &r.opts.dotglob, "nocaseglob": &r.opts.nocaseglob, "nocasematch": &r.opts.nocasematch,
		"nullglob": &r.opts.nullglob, "failglob": &r.opts.failglob, "expand_aliases": &r.opts.expandAlias, "extglob": &r.opts.extglob,
		"inherit_errexit": &r.opts.inheritErrexit, "lastpipe": &r.opts.lastpipe}[name]
}

var allShopts = strings.Fields("autocd assoc_expand_once cdable_vars cdspell checkhash checkjobs checkwinsize cmdhist compat31 compat32 compat40 compat41 " +
	"compat42 compat43 compat44 complete_fullquote direxpand dirspell dotglob execfail expand_aliases extdebug extglob extquote failglob force_fignore " +
	"globasciiranges globskipdots globstar gnu_errfmt histappend histreedit histverify hostcomplete huponexit inherit_errexit interactive_comments lastpipe " +
	"lithist localvar_inherit localvar_unset login_shell mailwarn no_empty_cmd_completion nocaseglob nocasematch noexpand_translation nullglob " +
	"patsub_replacement progcomp progcomp_alias promptvars restricted_shell shift_verbose sourcepath varredir_close xpg_echo")

// shoptsSet are the ones that bash starts with.
var shoptsSet = strings.Fields("checkwinsize cmdhist complete_fullquote extquote force_fignore globasciiranges globskipdots hostcomplete " +
	"interactive_comments patsub_replacement progcomp promptvars sourcepath")

func (r *runner) shopt(name string) bool {
	if p := r.shoptFlag(name); p != nil {
		return *p
	}
	if v, ok := r.opts.shopts[name]; ok {
		return v
	}
	return slices.Contains(shoptsSet, name) || name == "login_shell" && r.opts.login
}

// shoptsOn is $BASHOPTS.
func (r *runner) shoptsOn() []string {
	return slices.DeleteFunc(slices.Clone(allShopts), func(n string) bool { return !r.shopt(n) })
}

func (r *runner) builtinShopt(ctx context.Context, args []string) int {
	set, unset, quiet, show, old := false, false, false, false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, c := range args[0][1:] {
			switch c {
			case 's':
				set = true
			case 'u':
				unset = true
			case 'q':
				quiet = true
			case 'p':
				show = true
			case 'o':
				old = true
			default:
				return r.badOption("shopt", "-"+string(c))
			}
		}
		args = args[1:]
	}
	if set && unset {
		r.errorf("shopt: cannot set and unset shell options simultaneously")
		return 1
	}
	known, state := allShopts, r.shopt
	if old {
		known, state = r.allOptions(), func(n string) bool { on, _ := r.option(n); return on }
	}
	st := 0
	if (set || unset) && len(args) > 0 {
		for _, a := range args {
			switch {
			case !slices.Contains(known, a):
				r.errorf("shopt: %s: invalid %s name", a, map[bool]string{true: "option", false: "shell option"}[old])
				st = 1
			case old:
				r.setOption(a, set)
			case r.shoptFlag(a) != nil:
				*r.shoptFlag(a) = set
			case a != "login_shell" && a != "restricted_shell":
				r.keepOption(a, set)
			}
		}
		return st
	}
	names := args
	if len(names) == 0 {
		names = known
	}
	var b strings.Builder
	for _, n := range names {
		if !slices.Contains(known, n) {
			r.errorf("shopt: %s: invalid %s name", n, map[bool]string{true: "option", false: "shell option"}[old])
			st = 1
			continue
		}
		on := state(n)
		if len(args) == 0 && (set || unset) && on != set {
			continue
		}
		if len(args) > 0 && !on {
			st = 1
		}
		switch {
		case show && old:
			b.WriteString("set " + map[bool]string{true: "-o ", false: "+o "}[on] + n + "\n")
		case show:
			b.WriteString("shopt " + map[bool]string{true: "-s ", false: "-u "}[on] + n + "\n")
		default:
			fmt.Fprintf(&b, "%-15s\t%s\n", n, onOff(on))
		}
	}
	if !quiet {
		r.print(ctx, "shopt", b.String())
	}
	return st
}

func (r *runner) builtinShift(_ context.Context, args []string) int {
	n := int64(1)
	if len(args) > 0 {
		var ok bool
		n, ok = wholeNumber(args[0])
		switch {
		case !ok && r.dash, n < 0 && r.dash:
			r.errorf("shift: Illegal number: %s", args[0])
			r.discard(2)
			return 2
		case !ok:
			r.errorf("shift: %s: numeric argument required", args[0])
			return 1
		case n < 0:
			r.errorf("shift: %s: shift count out of range", args[0])
			return 1
		}
	}
	if n > int64(len(r.args)) {
		if r.dash {
			r.errorf("shift: can't shift that many")
			r.discard(2)
			return 2
		}
		if r.shopt("shift_verbose") {
			r.errorf("shift: %d: shift count out of range", n)
		}
		return 1
	}
	r.args = r.args[n:]
	return 0
}

func source(name string) builtin {
	return func(r *runner, ctx context.Context, args []string) int {
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			if r.dash {
				return 0
			}
			r.errorf("%s: filename argument required", name)
			return r.usage(name)
		}
		file := args[0]
		if !strings.Contains(file, "/") {
			for d := range strings.SplitSeq(r.getVar("PATH"), ":") {
				p := path.Join(d, file)
				if i, err := r.sys.FS.Stat(p); err == nil && i.Mode.IsRegular() && d != "" {
					file = p
					break
				}
			}
		}
		b, err := r.readScriptFile(ctx, file)
		if err != nil {
			if r.dash {
				r.errorf("%s: cannot open %s: %s", name, args[0], map[bool]string{true: "No such file", false: errText(err)}[errors.Is(err, syscall.ENOENT)])
				r.discard(2)
				return 2
			}
			msg := errText(err)
			if errors.Is(err, syscall.EISDIR) {
				r.errorf("%s: %s: is a directory", name, args[0])
			} else {
				r.errorf("%s: %s", args[0], msg)
			}
			return 1
		}
		if bytes.HasPrefix(b, []byte("\x7fELF")) || bytes.Count(b, []byte{0}) > 256 {
			r.errorf("%s: %s: cannot execute binary file", name, args[0])
			return 126
		}
		if len(r.calls) == 0 && !r.starting {
			r.recordScript(vfs.Abs(r.dir, file), string(b))
		}
		if r.depth++; r.depth > maxDepth {
			r.depth--
			r.crash()
			return r.status
		}
		saved := *r
		if len(args) > 1 {
			r.args, r.argSize = args[1:], 0
		}
		r.calls = append([]call{{name: "source", source: file, line: r.line}}, r.calls...)
		r.status, r.in, r.direct = 0, "", apart
		r.indent++
		r.program(ctx, string(b), 1)
		r.indent--
		if r.flow == flowReturn {
			r.flow = flowNone
		}
		if t := r.traps["RETURN"]; t != "" && r.inTrap == "" && r.flow == flowNone {
			r.trap(ctx, "RETURN", t)
		}
		if len(args) > 1 {
			r.charge(-r.argSize)
			r.args, r.argSize = saved.args, saved.argSize
		}
		r.calls, r.line, r.in = saved.calls, saved.line, saved.in
		r.depth--
		return r.status
	}
}

// readScriptFile reads a file or device to be sourced.
func (r *runner) readScriptFile(ctx context.Context, name string) ([]byte, error) {
	p := vfs.Abs(r.dir, name)
	f, ok, err := r.deviceFile(p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return r.sys.FS.ReadFile(p)
	}
	defer f.drop()
	return io.ReadAll(io.LimitReader(&stream{f: f, t: r.task(ctx)}, maxSource))
}

func (r *runner) builtinSuspend(ctx context.Context, args []string) int {
	force := len(args) > 0 && args[0] == "-f"
	switch {
	case !r.opts.monitor || r.proc == nil:
		r.errorf("suspend: cannot suspend: no job control")
		return 1
	case r.opts.login && !force || r == r.sh.login:
		r.errorf("suspend: cannot suspend a login shell")
		return 1
	}
	r.proc.signal(sigSTOP)
	r.b.park(ctx)
	return 0
}

func (r *runner) builtinBind(ctx context.Context, args []string) int {
	if !r.opts.interactive {
		r.errorf("bind: warning: line editing not enabled")
	}
	return 0
}

func (r *runner) builtinTimes(ctx context.Context, _ []string) int {
	used := r.b.spentTime()
	f := func(d time.Duration) string {
		return fmt.Sprintf("%dm%.3fs", int(d.Minutes()), (d % time.Minute).Seconds())
	}
	return r.print(ctx, "times", fmt.Sprintf("%s %s\n%s %s\n", f(used*2/3), f(used/3), f(used/2), f(used/2)))
}

// trapOrder is where a trap comes in the list that trap prints.
func trapOrder(name string) int {
	switch name {
	case "DEBUG":
		return 65
	case "ERR":
		return 66
	case "RETURN":
		return 67
	}
	return signal(name)
}

func (r *runner) builtinTrap(ctx context.Context, args []string) int {
	show := len(args) == 0
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			show = len(args) == 0
			break
		}
		for _, c := range a[1:] {
			switch {
			case c == 'l' && !r.dash:
				return r.print(ctx, "trap", signalList())
			case c == 'p' && !r.dash:
				show = true
			case r.dash:
				r.errorf("trap: Illegal option -%c", c)
				r.discard(2)
				return 2
			default:
				return r.badOption("trap", "-"+string(c))
			}
		}
	}
	name := func(s string) string {
		up := strings.ToUpper(s)
		if up == "ERR" || up == "DEBUG" || up == "RETURN" {
			if !r.dash {
				return up
			}
			return ""
		}
		if r.dash && strings.HasPrefix(up, "SIG") {
			return ""
		}
		switch n := signal(s); {
		case n == 0:
			return "EXIT"
		case n > 0:
			return signalName(n)
		}
		return ""
	}
	bad := func(s string) {
		if r.dash {
			r.printErr("trap: " + s + ": bad trap\n")
		} else {
			r.errorf("trap: %s: invalid signal specification", s)
		}
	}
	if show {
		all := r.traps
		if r.outer != nil {
			all = r.outer
		}
		want := slices.Collect(maps.Keys(all))
		if len(args) > 0 {
			want = nil
			for _, a := range args {
				if n := name(a); n == "" {
					bad(a)
					return 1
				} else if _, ok := all[n]; ok {
					want = append(want, n)
				}
			}
		}
		slices.SortFunc(want, func(a, b string) int { return trapOrder(a) - trapOrder(b) })
		var b strings.Builder
		for _, k := range want {
			n := k
			if o := trapOrder(k); o > 0 && o < 65 && !r.dash {
				n = "SIG" + k
			}
			b.WriteString("trap -- " + quoteSingle(all[k]) + " " + n + "\n")
		}
		return r.print(ctx, "trap", b.String())
	}
	if r.outer != nil { // a subshell forgets its parent's as soon as it sets its own
		r.outer = nil
	}
	act, names := args[0], args[1:]
	reset := act == "-"
	if len(names) == 0 { // trap SIG resets it
		if name(act) == "" {
			if r.dash {
				bad(act)
				return 1
			}
			return r.usage("trap")
		}
		reset, names = true, args
	}
	if act != "" && strings.Trim(act, "0123456789") == "" && name(act) != "" { // trap 1 2 resets both
		reset, names = true, args
	}
	st := 0
	for _, s := range names {
		n := name(s)
		if n == "" {
			bad(s)
			st = 1
			continue
		}
		if reset {
			delete(r.traps, n)
		} else if r.charge(int64(len(act)) + 32) {
			r.traps[n] = act
		}
		if sig := signal(n); sig > 0 && r.proc != nil {
			r.proc.trapped(sig, act, !reset)
		}
	}
	return st
}

type limit struct {
	letter     byte
	name, unit string
	val, hard  string // hard is "" when it is the same
}

func (l limit) title() string {
	return fmt.Sprintf("%-20s %*s", l.name, 39-max(20, len(l.name)), l.unit)
}

// Those without a value follow from the memory of the machine.
var ulimits = []limit{
	{'R', "real-time non-blocking time ", "(microseconds, -R)", "unlimited", ""},
	{'c', "core file size", "(blocks, -c)", "0", "unlimited"},
	{'d', "data seg size", "(kbytes, -d)", "unlimited", ""},
	{'e', "scheduling priority", "(-e)", "0", ""},
	{'f', "file size", "(blocks, -f)", "unlimited", ""},
	{'i', "pending signals", "(-i)", "", ""},
	{'l', "max locked memory", "(kbytes, -l)", "", ""},
	{'m', "max memory size", "(kbytes, -m)", "unlimited", ""},
	{'n', "open files", "(-n)", "1024", "1048576"},
	{'p', "pipe size", "(512 bytes, -p)", "8", ""},
	{'q', "POSIX message queues", "(bytes, -q)", "819200", ""},
	{'r', "real-time priority", "(-r)", "0", ""},
	{'s', "stack size", "(kbytes, -s)", "8192", "unlimited"},
	{'t', "cpu time", "(seconds, -t)", "unlimited", ""},
	{'u', "max user processes", "(-u)", "", ""},
	{'v', "virtual memory", "(kbytes, -v)", "unlimited", ""},
	{'x', "file locks", "(-x)", "unlimited", ""},
}

func (r *runner) builtinUlimit(ctx context.Context, args []string) int {
	value := func(i int, hard bool) string {
		u := ulimits[i]
		if v, ok := r.ulimit[u.letter]; ok {
			return v
		}
		switch m := r.sys.Deps.Machine; {
		case u.letter == 'l':
			return strconv.FormatInt(telemetry.MemoryAt(m, m.Boot).Total/8, 10)
		case u.val == "":
			return strconv.FormatInt(telemetry.TaskLimit(m), 10)
		case hard && u.hard != "":
			return u.hard
		}
		return u.val
	}
	hard := false
	type request struct {
		i   int
		val string // "" to show it
	}
	var want []request
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		w := args[0]
		args = args[1:]
		if w == "--" {
			break
		}
		for at, o := range w[1:] {
			switch o {
			case 'S':
				continue
			case 'H':
				hard = true
				continue
			case 'a':
				return r.print(ctx, "ulimit", r.allLimits(func(i int) string { return value(i, hard) }))
			}
			i := slices.IndexFunc(ulimits, func(u limit) bool { return rune(u.letter) == o })
			if i < 0 {
				if r.dash {
					r.errorf("ulimit: Illegal option -%c", o)
					r.discard(2)
					return 2
				}
				return r.badOption("ulimit", "-"+string(o))
			}
			q := request{i: i}
			if r.dash {
				want = []request{q} // the last one counts
				continue
			}
			if q.val = w[1:][at+1:]; q.val == "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				q.val, args = args[0], args[1:]
			}
			want = append(want, q)
			break
		}
	}
	if len(want) == 0 {
		want = []request{{i: 4}}
	}
	if len(args) > 0 && want[len(want)-1].val == "" {
		want[len(want)-1].val = args[0]
	}
	for _, q := range want {
		title := ""
		if len(want) > 1 {
			title = ulimits[q.i].title() + " "
		}
		if q.val == "" {
			r.print(ctx, "ulimit", title+value(q.i, hard)+"\n")
		} else if st := r.setLimit(q.i, q.val, value); st != 0 {
			return st
		}
	}
	return 0
}

// allLimits is ulimit -a.
func (r *runner) allLimits(value func(int) string) string {
	var b strings.Builder
	if r.dash {
		for _, l := range dashLimits {
			i := slices.IndexFunc(ulimits, func(u limit) bool { return u.letter == l.letter })
			fmt.Fprintf(&b, "%-20s %s\n", l.name, value(i))
		}
		return b.String()
	}
	for i, u := range ulimits {
		b.WriteString(u.title() + " " + value(i) + "\n")
	}
	return b.String()
}

func (r *runner) setLimit(i int, a string, value func(int, bool) string) int {
	u := ulimits[i]
	switch a {
	case "unlimited":
	case "hard", "soft":
		a = value(i, a == "hard")
	default:
		if strings.Trim(a, "0123456789") != "" || len(a) > 19 {
			if r.dash {
				r.errorf("ulimit: bad number")
				r.discard(2)
				return 2
			}
			r.errorf("ulimit: %s: invalid number", a)
			return 1
		}
	}
	if most := value(i, true); u.letter == 'n' && (a == "unlimited" || atoi(a) > atoi(most) && atoi(a) > 0 && r.sys.User.UID != 0 || atoi(a) > 1073741816) ||
		most != "unlimited" && a == "unlimited" && r.sys.User.UID != 0 {
		if r.dash {
			r.errorf("ulimit: error setting limit (Operation not permitted)")
			r.discard(2)
			return 2
		}
		r.errorf("ulimit: %s: cannot modify limit: Operation not permitted", strings.TrimSpace(u.name))
		return 1
	}
	m := maps.Clone(r.ulimit)
	if m == nil {
		m = map[byte]string{}
	}
	m[u.letter] = a
	r.ulimit = m
	return 0
}

var dashLimits = []struct {
	letter byte
	name   string
}{{'t', "time(seconds)"}, {'f', "file(blocks)"}, {'d', "data(kbytes)"}, {'s', "stack(kbytes)"}, {'c', "coredump(blocks)"},
	{'m', "memory(kbytes)"}, {'l', "locked memory(kbytes)"}, {'u', "process"}, {'n', "nofiles"}, {'v', "vmemory(kbytes)"}, {'x', "locks"},
	{'r', "rtprio"}}

func (r *runner) builtinUmask(ctx context.Context, args []string) int {
	symbolic, reuse := false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		symbolic = symbolic || strings.Contains(args[0], "S")
		reuse = reuse || strings.Contains(args[0], "p")
		args = args[1:]
	}
	if len(args) == 0 {
		s := fmt.Sprintf("%04o", r.umask)
		if symbolic {
			who := []string{}
			for i, u := range "ugo" {
				m := ^r.umask >> (6 - 3*i) & 7
				p := ""
				for j, c := range "rwx" {
					if m&(4>>j) != 0 {
						p += string(c)
					}
				}
				who = append(who, string(u)+"="+p)
			}
			s = strings.Join(who, ",")
		}
		if reuse {
			s = "umask " + s
		}
		return r.print(ctx, "umask", s+"\n")
	}
	if strings.Trim(args[0], "0123456789") != "" {
		m, bad := symbolicMask(args[0], r.umask)
		if bad != "" {
			if r.dash {
				r.errorf("umask: Illegal mode: %s", args[0])
				r.discard(2)
				return 2
			}
			r.errorf("umask: %s", bad)
			return 1
		}
		r.umask = m
		return 0
	}
	n, err := strconv.ParseUint(args[0], 8, 32)
	if err != nil || n > 0o777 {
		r.errorf("umask: %s: octal number out of range", args[0])
		return 1
	}
	r.umask = uint32(n)
	return 0
}

// symbolicMask applies u=rwx,g=rx,o= to a mask. bad says what is wrong with it.
func symbolicMask(s string, mask uint32) (_ uint32, bad string) {
	perm := ^mask & 0o777
	for part := range strings.SplitSeq(s, ",") {
		i := 0
		var who uint32
		for ; i < len(part); i++ {
			m, ok := map[byte]uint32{'u': 0o700, 'g': 0o070, 'o': 0o007, 'a': 0o777}[part[i]]
			if !ok {
				break
			}
			who |= m
		}
		if i == len(part) || strings.IndexByte("=+-", part[i]) < 0 {
			return 0, "`" + part[i:min(i+1, len(part))] + "': invalid symbolic mode operator"
		}
		if who == 0 {
			who = 0o777
		}
		op := part[i]
		var bits uint32
		for i++; i <= len(part); i++ {
			if i < len(part) {
				m, ok := map[byte]uint32{'r': 0o444, 'w': 0o222, 'x': 0o111}[part[i]]
				if ok {
					bits |= m
					continue
				}
				if strings.IndexByte("=+-", part[i]) < 0 {
					return 0, "`" + part[i:i+1] + "': invalid symbolic mode character"
				}
			}
			switch op {
			case '=':
				perm = perm&^who | bits&who
			case '+':
				perm |= bits & who
			case '-':
				perm &^= bits & who
			}
			if i < len(part) {
				op, bits = part[i], 0
			}
		}
	}
	return ^perm & 0o777, ""
}

func (r *runner) builtinUnset(ctx context.Context, args []string) int {
	vars, funcs, refs := true, true, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for _, c := range a[1:] {
			switch {
			case c == 'f':
				vars = false
			case c == 'v':
				funcs = false
			case c == 'n' && !r.dash:
				funcs, refs = false, true
			case r.dash:
				r.errorf("unset: Illegal option -%c", c)
				r.discard(2)
				return 2
			default:
				return r.badOption("unset", "-"+string(c))
			}
		}
	}
	st := 0
	for _, a := range args {
		if !refs && vars {
			a = r.deref(a)
		}
		if base, w, ok := r.target(a); ok && w != nil && vars && !r.dash {
			if !r.unsetElem(ctx, base, w) {
				st = 1
			}
			continue
		}
		if vars && r.vars.find(a) != nil {
			if !r.unset(a) {
				st = 1
				if r.dash {
					r.discard(2)
					return 2
				}
			}
			continue
		}
		if f := r.funcs[a]; f != nil && funcs {
			if f.readonly {
				r.errorf("unset: %s: cannot unset: readonly function", a)
				st = 1
				continue
			}
			r.unshare()
			r.charge(-f.size)
			delete(r.funcs, a)
			continue
		}
		if !validName(a) && vars {
			if r.dash {
				r.errorf("unset: %s: bad variable name", a)
				r.discard(2)
				return 2
			}
			if !funcs {
				r.errorf("unset: `%s': not a valid identifier", a)
				st = 1
			}
			continue
		}
		if vars && !r.dash {
			r.readonlyUnset(a, &st)
		}
	}
	return st
}

// readonlyUnset refuses to unset the made-up variables that are read-only; the others lose what is special.
func (r *runner) readonlyUnset(name string, st *int) {
	switch name {
	case "UID", "EUID", "PPID", "BASHOPTS", "SHELLOPTS":
		r.errorf("unset: %s: cannot unset: readonly variable", name)
		*st = 1
	case "RANDOM", "SRANDOM", "SECONDS", "LINENO", "EPOCHSECONDS", "EPOCHREALTIME", "BASHPID", "GROUPS", "FUNCNAME", "DIRSTACK", "HISTCMD":
		m := maps.Clone(r.lost)
		if m == nil {
			m = map[string]bool{}
		}
		m[name] = true
		r.lost = m
	}
}

func (r *runner) unsetElem(ctx context.Context, name string, index *word) bool {
	name = r.deref(name)
	s := r.vars.find(name)
	if s == nil {
		return true
	}
	v := s.vars[name]
	switch {
	case v.ReadOnly:
		r.errorf("unset: %s: cannot unset: readonly variable", name)
		return false
	case index.src == "@" || index.src == "*":
		return r.unset(name)
	case v.Kind == kindMap:
		k, ok := r.literal(ctx, index)
		if ok {
			v.Map = maps.Clone(v.Map)
			delete(v.Map, k)
			ok = r.put(s, name, v)
		}
		return ok
	}
	n, ok := r.arithm(ctx, "unset", index)
	if !ok {
		return false
	}
	if v.Kind != kindList {
		if n != 0 {
			r.errorf("unset: %s: not an array variable", name)
			return false
		}
		return r.unset(name)
	}
	l := asList(v)
	if n < 0 {
		if n += int64(l.next()); n < 0 {
			r.errorf("unset: [%s]: bad array subscript", index.src)
			return false
		}
	}
	l.unset(int(min(n, 1<<62)))
	x := l.variable()
	v.List, v.Indexes = x.List, x.Indexes
	return r.put(s, name, v)
}

func validName[T string | []byte](s T) bool {
	for i := range len(s) {
		c := s[i]
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return len(s) > 0
}
