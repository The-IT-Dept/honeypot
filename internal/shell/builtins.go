package shell

import (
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

	"mvdan.cc/sh/v3/expand"

	"github.com/the-it-dept/honeypot/internal/event"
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
		"bind": status(0), "complete": status(0), "compopt": status(0), "compgen": (*runner).builtinCompgen,
		"break": jump("break", flowBreak), "continue": jump("continue", flowContinue),
		"builtin": (*runner).builtinBuiltin, "caller": status(1), "cd": (*runner).builtinCd, "command": (*runner).builtinCommand,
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

var usages = map[string]string{ //nolint:gosec // not credentials
	"declare":  "declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]",
	"typeset":  "typeset [-aAfFgiIlnrtux] name[=value] ... or typeset -p [-aAfFilnrtux] [name ...]",
	"local":    "local [option] name[=value] ...",
	"export":   "export [-fn] [name[=value] ...] or export -p",
	"readonly": "readonly [-aAf] [name[=value] ...] or readonly -p",
	"cd":       "cd [-L|[-P [-e]] [-@]] [dir]",
	"read":     "read [-ers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars] [-p prompt] [-t timeout] [-u fd] [name ...]",
	"printf":   "printf [-v var] format [arguments]",
	"history":  "history [-c] [-d offset] [n] or history -anrw [filename] or history -ps arg [arg...]",
	"set":      "set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]",
	"unset":    "unset [-f] [-v] [-n] [name ...]",
	"trap":     "trap [-lp] [[arg] signal_spec ...]",
	"type":     "type [-afptP] name [name ...]",
	"command":  "command [-pVv] command [arg ...]",
	"enable":   "enable [-a] [-dnps] [-f filename] [name ...]",
	"source":   "source filename [arguments]",
	".":        ". filename [arguments]",
	"getopts":  "getopts optstring name [arg ...]",
	"exec":     "exec [-cl] [-a name] [command [argument ...]] [redirection ...]",
	"exit":     "exit [n]",
	"echo":     "echo [-neE] [arg ...]",
	"pwd":      "pwd [-LP]",
	"kill":     "kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]",
	"jobs":     "jobs [-lnprs] [jobspec ...] or jobs -x command [args]",
	"mapfile":  "mapfile [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]",
	"ulimit":   "ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]",
	"umask":    "umask [-p] [-S] [mode]",
	"alias":    "alias [-p] [name[=value] ... ]",
	"unalias":  "unalias [-a] name [name ...]",
	"shopt":    "shopt [-pqsu] [-o] [optname ...]",
	"wait":     "wait [-fn] [-p var] [id ...]",
	"help":     "help [-dms] [pattern ...]",
}

func (r *runner) usage(name string) int {
	r.printErr(name + ": usage: " + usages[name] + "\n")
	return 2
}

func (r *runner) badOption(name, opt string) int {
	r.errorf("%s: %s: invalid option", name, opt)
	return r.usage(name)
}

func status(n int) builtin { return func(*runner, context.Context, []string) int { return n } }

func jump(name string, f flow) builtin {
	return func(r *runner, _ context.Context, args []string) int {
		if r.loops == 0 {
			if !r.dash {
				r.errorf("%s: only meaningful in a `for', `while', or `until' loop", name)
			}
			return 0
		}
		n := 1
		if len(args) > 0 {
			if n = atoi(args[0]); n < 1 {
				r.errorf("%s: %s: numeric argument required", name, args[0])
				n = r.loops
			}
		}
		r.flow, r.count = f, min(n, r.loops)
		return 0
	}
}

func (r *runner) builtinAlias(ctx context.Context, args []string) int {
	st := 0
	show := func(k string) { st |= r.print(ctx, "alias", "alias "+k+"="+quoteSingle(r.aliases[k])+"\n") }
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
			if _, ok := r.aliases[k]; !ok {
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
			r.errorf("unalias: %s: not found", a)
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
		if b := r.builtin(args[0]); b != nil {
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
			if how == 'V' {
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
	if v, ok := r.aliases[name]; ok && r.opts.expandAlias {
		return "alias", v
	}
	if slices.Contains(keywords, name) && (!r.dash || !slices.Contains([]string{"time", "coproc", "select", "function", "[[", "]]"}, name)) {
		return "keyword", ""
	}
	if r.funcs[name] != nil {
		return "function", ""
	}
	if r.builtin(name) != nil {
		return "builtin", ""
	}
	if p, st := r.find(name); st == 0 {
		return "file", p
	}
	return "", ""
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
		return name + " is a function\n" + r.showFunction(name)
	case "file":
		if r.hashed[name] > 0 {
			return name + " is hashed (" + val + ")\n"
		}
		return name + " is " + val + "\n"
	}
	return name + " is a shell " + kind + "\n"
}

func (r *runner) builtinType(ctx context.Context, args []string) int {
	word, file := false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && !r.dash {
		for _, c := range args[0][1:] {
			switch c {
			case 't':
				word = true
			case 'p', 'P':
				file = true
			case 'a', 'f':
			default:
				return r.badOption("type", "-"+string(c))
			}
		}
		args = args[1:]
	}
	st := 0
	for _, a := range args {
		kind, val := r.kind(a)
		if file {
			if p, s := r.find(a); s == 0 && (kind == "file" || kind == "") {
				r.print(ctx, "type", p+"\n")
			} else {
				st = 1
			}
			continue
		}
		switch {
		case kind == "" && word:
			st = 1
		case kind == "" && r.dash:
			r.print(ctx, "type", a+": not found\n")
			st = 127
		case kind == "":
			r.errorf("type: %s: not found", a)
			st = 1
		case word:
			r.print(ctx, "type", kind+"\n")
		default:
			r.print(ctx, "type", r.typeLine(a, kind, val))
		}
	}
	return st
}

// remember counts a use of a command, for hash.
func (r *runner) remember(name string) {
	if strings.Contains(name, "/") || r.dash || len(r.hashed) > 1000 {
		return
	}
	if r.hashed == nil {
		r.hashed = map[string]int{}
	}
	r.hashed[name]++
}

func (r *runner) builtinHash(ctx context.Context, args []string) int {
	if len(args) == 0 {
		if len(r.hashed) == 0 {
			if r.dash {
				return 0
			}
			return r.print(ctx, "hash", "hash: hash table empty\n")
		}
		var b strings.Builder
		b.WriteString("hits\tcommand\n")
		for _, k := range slices.Sorted(maps.Keys(r.hashed)) {
			if p, st := r.find(k); st == 0 {
				fmt.Fprintf(&b, "%4d\t%s\n", r.hashed[k], p)
			}
		}
		return r.print(ctx, "hash", b.String())
	}
	st := 0
	for _, a := range args {
		switch {
		case a == "-r":
			r.hashed = nil
		case strings.HasPrefix(a, "-"):
		case r.builtin(a) != nil:
		default:
			if _, s := r.find(a); s != 0 {
				r.errorf("hash: %s: not found", a)
				st = 1
			}
		}
	}
	return st
}

// chdir changes directory, reporting errors under the name of cmd.
func (r *runner) chdir(cmd, to, shown string) int {
	p := vfs.Abs(r.dir, to)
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
				return r.badOption("cd", "-"+string(c)) - 1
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
		if to = r.getVar("OLDPWD"); to == "" {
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

func (r *runner) builtinDirs(ctx context.Context, args []string) int {
	long, lines, number := false, false, false
	for _, a := range args {
		switch a {
		case "-c":
			r.dirs = nil
			return 0
		case "-l":
			long = true
		case "-p":
			lines = true
		case "-v":
			lines, number = true, true
		}
	}
	var out []string
	for i, d := range append([]string{r.dir}, r.dirs...) {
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
	if len(args) == 0 {
		if len(r.dirs) == 0 {
			r.errorf("pushd: no other directory")
			return 1
		}
		old := r.dir
		if st := r.chdir("pushd", r.dirs[0], r.dirs[0]); st != 0 {
			return st
		}
		r.dirs[0] = old
		return r.builtinDirs(ctx, nil)
	}
	old := r.dir
	if st := r.chdir("pushd", args[0], args[0]); st != 0 {
		return st
	}
	if len(r.dirs) < 1000 {
		r.dirs = append([]string{old}, r.dirs...)
	}
	return r.builtinDirs(ctx, nil)
}

func (r *runner) builtinPopd(ctx context.Context, _ []string) int {
	if len(r.dirs) == 0 {
		r.errorf("popd: directory stack empty")
		return 1
	}
	if st := r.chdir("popd", r.dirs[0], r.dirs[0]); st != 0 {
		return st
	}
	r.dirs = r.dirs[1:]
	return r.builtinDirs(ctx, nil)
}

func (r *runner) builtinDisown(_ context.Context, args []string) int {
	if len(args) == 0 {
		if j := r.jobs.newest(); j != nil {
			r.jobs.remove(j)
			return 0
		}
		r.errorf("disown: current: no such job")
		return 1
	}
	st := 0
	for _, a := range args {
		if a == "-a" || a == "-r" {
			r.jobs.disown()
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if j := r.job(a); j != nil {
			r.jobs.remove(j)
		} else {
			r.errorf("disown: %s: no such job", a)
			st = 1
		}
	}
	return st
}

func (r *runner) builtinEcho(ctx context.Context, args []string) int {
	nl, esc := true, r.dash
	for len(args) > 0 {
		a := args[0]
		if len(a) < 2 || a[0] != '-' || strings.Trim(a[1:], "neE") != "" || r.dash && a != "-n" {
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
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if esc && strings.Contains(s, `\`) {
		var stop bool
		if s, stop = unescape(s, true); stop {
			nl = false
		}
	}
	if nl {
		s += "\n"
	}
	return r.print(ctx, "echo", s)
}

// unescape handles the backslashes of echo -e and printf %b, or with zero false of a printf format, where \101 is
// octal without the leading 0. stop is true after \c.
func unescape(s string, zero bool) (out string, stop bool) {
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
				b = append(b, '\\', c)
			} else {
				b = utf8.AppendRune(b, rune(min(v, 0x10ffff)))
			}
			i += k
		case '0', '1', '2', '3', '4', '5', '6', '7':
			if zero && c != '0' {
				b = append(b, '\\', c)
				break
			}
			if zero {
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
	if len(args) == 0 {
		return 0
	}
	r.status = 0
	old := r.in
	r.in = "eval"
	r.eval(ctx, strings.Join(args, " "))
	r.in = old
	return r.status
}

func (r *runner) builtinExec(ctx context.Context, args []string) int {
	argv0 := ""
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		switch {
		case args[0] == "-a" && len(args) > 1:
			argv0, args = args[1], args[1:]
		case args[0] == "--":
			args = args[1:]
		}
		if len(args) == 0 || args[0] == "" || args[0][0] != '-' && argv0 == "" {
			break
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return 0
	}
	p, st := r.find(args[0])
	if st != 0 {
		if st == statusMissing {
			r.errorf("exec: %s: not found", args[0])
			st = 127
		} else {
			r.errorf("exec: %s: cannot execute: %s", args[0], map[bool]string{true: "Is a directory", false: "Permission denied"}[st == statusDir])
			st = 126
		}
		if r.mode != modePrompt {
			r.flow = flowExit
		}
		return st
	}
	if argv0 != "" {
		args = append([]string{argv0}, args[1:]...)
	}
	if r.direct == 0 {
		r.direct = r.pid
		r.sys.Procs.rename(r.pid, strings.Join(args, " "))
	}
	st = r.execute(ctx, p, args)
	r.flow = flowExit
	return st
}

func (r *runner) builtinExit(_ context.Context, args []string) int {
	st := r.status
	if len(args) > 0 {
		n, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			if r.dash {
				r.errorf("exit: Illegal number: %s", args[0])
			} else {
				r.errorf("exit: %s: numeric argument required", args[0])
			}
			n = 2
		} else if len(args) > 1 && !r.dash {
			r.errorf("exit: too many arguments")
			return 1
		}
		st = int(n & 255)
	}
	if r.mode == modePrompt && r.top == 0 {
		if r.opts.login {
			r.printErr("logout\n")
		} else {
			r.printErr("exit\n")
		}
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
	if len(r.calls) == 0 && r.sourced == 0 {
		if r.dash {
			r.flow = flowExit
			return r.status
		}
		r.errorf("return: can only `return' from a function or sourced script")
		return 2
	}
	st := r.status
	if len(args) > 0 {
		n, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			r.errorf("return: %s: numeric argument required", args[0])
			n = 2
		}
		st = int(n & 255)
	}
	r.flow = flowReturn
	return st
}

func (r *runner) builtinGetopts(_ context.Context, args []string) int {
	if len(args) < 2 {
		return r.usage("getopts")
	}
	spec, name, l := args[0], args[1], r.args
	if len(args) > 2 {
		l = args[2:]
	}
	silent := strings.HasPrefix(spec, ":")
	at := max(atoi(r.getVar("OPTIND")), 1)
	pos := max(r.optpos, 1)
	r.unset("OPTARG")
	finish := func(opt string, st int) int {
		r.setVar("OPTIND", strconv.Itoa(at))
		r.optpos = pos
		if !r.setVar(name, opt) {
			return 1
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
		if silent {
			r.setVar("OPTARG", string(c))
		} else {
			r.printErr(r.name + ": illegal option -- " + string(c) + "\n")
		}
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
			if silent {
				r.setVar("OPTARG", string(c))
				return finish(":", 0)
			}
			r.printErr(r.name + ": option requires an argument -- " + string(c) + "\n")
			return finish("?", 0)
		}
		return finish(string(c), 0)
	}
	if pos >= len(w) {
		next()
	}
	return finish(string(c), 0)
}

func (r *runner) builtinHelp(ctx context.Context, args []string) int {
	if len(args) == 0 {
		var b strings.Builder
		b.WriteString("GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\n" +
			"These shell commands are defined internally.  Type `help' to see this list.\n" +
			"Type `help name' to find out more about the function `name'.\n" +
			"Use `info bash' to find out more about the shell in general.\n" +
			"Use `man -k' or `info' to find out more about commands not in this list.\n\n" +
			"A star (*) next to a name means that the command is disabled.\n\n")
		names := slices.Sorted(maps.Keys(builtins))
		half := (len(names) + 1) / 2
		short := func(i int) string {
			if i >= len(names) {
				return ""
			}
			s := " " + or(usages[names[i]], names[i])
			if len(s) > 38 {
				s = s[:37] + ">"
			}
			return s
		}
		for i := range half {
			fmt.Fprintf(&b, "%-39s%s\n", short(i), short(i+half))
		}
		return r.print(ctx, "help", b.String())
	}
	st := 1
	for _, a := range args {
		if builtins[a] != nil {
			r.print(ctx, "help", a+": "+or(usages[a], a)+"\n")
			st = 0
		}
	}
	if st != 0 {
		r.errorf("help: no help topics match `%s'.  Try `help help' or `man -k %s' or `info %s'.", args[0], args[0], args[0])
	}
	return st
}

func (r *runner) builtinLet(ctx context.Context, args []string) int {
	if len(args) == 0 {
		r.errorf("let: expression expected")
		return 1
	}
	n := 0
	for _, a := range args {
		x, err := r.parser().Arithmetic(strings.NewReader(a))
		if err != nil {
			r.errorf("let: %s", r.arithErr(errors.New(a+": arithmetic syntax error in expression"), a))
			return 1
		}
		old := r.src
		r.src = a
		var ok bool
		n, ok = r.arithm(ctx, "let", x)
		r.src = old
		if !ok {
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
				s += r.showFunction(n)
			}
		}
		return r.print(ctx, "set", s)
	}
	for len(args) > 0 {
		a := args[0]
		if a == "--" {
			r.args = slices.Clone(args[1:])
			return 0
		}
		if a == "-" {
			r.opts.xtrace, r.opts.verbose = false, false
			if len(args) > 1 {
				r.args = slices.Clone(args[1:])
			}
			return 0
		}
		if len(a) < 2 || a[0] != '-' && a[0] != '+' {
			break
		}
		args = args[1:]
		for i, c := range []byte(a[1:]) {
			if c == 'o' {
				if len(args) == 0 {
					return r.print(ctx, "set", r.showOptions(a[0] == '-'))
				}
				if !r.setOption(ctx, args[0], a[0] == '-', false) {
					return 2
				}
				args = args[1:]
				continue
			}
			if !r.setFlag(c, a[0] == '-') {
				if r.dash {
					r.errorf("set: Illegal option %s", a[:1]+a[1+i:2+i])
					r.discard(2)
					return 2
				}
				return r.badOption("set", a[:1]+a[1+i:2+i])
			}
		}
	}
	if len(args) > 0 {
		r.args = slices.Clone(args)
	}
	return 0
}

// setFlags are the options of set, in the order $- shows them.
var setFlags = []struct {
	letter byte
	name   string
	on     func(*options) *bool
}{
	{'a', "allexport", func(o *options) *bool { return &o.allexport }},
	{'e', "errexit", func(o *options) *bool { return &o.errexit }},
	{'f', "noglob", func(o *options) *bool { return &o.noglob }},
	{'n', "noexec", func(o *options) *bool { return &o.noexec }},
	{'u', "nounset", func(o *options) *bool { return &o.nounset }},
	{'v', "verbose", func(o *options) *bool { return &o.verbose }},
	{'x', "xtrace", func(o *options) *bool { return &o.xtrace }},
	{'C', "noclobber", func(o *options) *bool { return &o.noclobber }},
}

func (r *runner) setFlag(c byte, on bool) bool {
	for _, f := range setFlags {
		if f.letter == c {
			*f.on(&r.opts) = on
			return true
		}
	}
	if c == 'H' {
		r.opts.noBang = !on
	}
	return strings.IndexByte("bhkmptBEHPT", c) >= 0
}

var otherOptions = []string{"braceexpand", "emacs", "errtrace", "functrace", "hashall", "histexpand", "history", "ignoreeof",
	"interactive-comments", "keyword", "monitor", "nolog", "notify", "onecmd", "physical", "posix", "privileged", "vi"}

// setOption is set -o, or shopt -s when shopt is true.
func (r *runner) setOption(_ context.Context, name string, on, shopt bool) bool {
	if shopt {
		if p := r.shoptFlag(name); p != nil {
			*p = on != (name == "extglob")
			return true
		}
		if slices.Contains(otherShopts, name) {
			return true
		}
		r.errorf("shopt: %s: invalid shell option name", name)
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
		return true
	case "history":
		r.opts.noHistory = !on
		return true
	case "histexpand":
		r.opts.noBang = !on
		return true
	}
	if slices.Contains(otherOptions, name) && (!r.dash || name == "emacs" || name == "vi" || name == "ignoreeof" || name == "monitor" || name == "notify") {
		return true
	}
	if r.dash {
		r.errorf("set: Illegal option -o %s", name)
		r.discard(2)
		return false
	}
	r.errorf("set: %s: invalid option name", name)
	return false
}

func (r *runner) showOptions(table bool) string {
	m := map[string]bool{"pipefail": r.opts.pipefail}
	for _, n := range otherOptions {
		m[n] = n == "braceexpand" || n == "hashall" || n == "interactive-comments" ||
			r.mode == modePrompt && (n == "emacs" || n == "histexpand" || n == "history" || n == "monitor")
	}
	for _, f := range setFlags {
		m[f.name] = *f.on(&r.opts)
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(m)) {
		switch {
		case table:
			fmt.Fprintf(&b, "%-15s\t%s\n", k, onOff(m[k]))
		case m[k]:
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

func (r *runner) shoptFlag(name string) *bool {
	switch name {
	case "globstar":
		return &r.opts.globstar
	case "dotglob":
		return &r.opts.dotglob
	case "nocaseglob":
		return &r.opts.nocaseglob
	case "nocasematch":
		return &r.opts.nocasematch
	case "nullglob":
		return &r.opts.nullglob
	case "expand_aliases":
		return &r.opts.expandAlias
	case "extglob":
		return &r.opts.noextglob // stored the other way round
	}
	return nil
}

var otherShopts = []string{"autocd", "assoc_expand_once", "cdable_vars", "cdspell", "checkhash", "checkjobs", "checkwinsize", "cmdhist",
	"compat44", "complete_fullquote", "direxpand", "dirspell", "execfail", "extdebug", "extquote", "failglob", "force_fignore", "globasciiranges",
	"globskipdots", "gnu_errfmt", "histappend", "histreedit", "histverify", "hostcomplete", "huponexit", "inherit_errexit", "interactive_comments",
	"lastpipe", "lithist", "localvar_inherit", "localvar_unset", "login_shell", "mailwarn", "no_empty_cmd_completion", "patsub_replacement",
	"progcomp", "progcomp_alias", "promptvars", "restricted_shell", "shift_verbose", "sourcepath", "varredir_close", "xpg_echo"}

var shoptOn = "checkwinsize cmdhist complete_fullquote extquote force_fignore globasciiranges globskipdots hostcomplete interactive_comments patsub_replacement progcomp promptvars sourcepath"

func (r *runner) builtinShopt(ctx context.Context, args []string) int {
	set, unset, quiet, print, old := false, false, false, false, false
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
				print = true
			case 'o':
				old = true
			default:
				return r.badOption("shopt", "-"+string(c))
			}
		}
		args = args[1:]
	}
	st := 0
	if set || unset {
		for _, a := range args {
			if !r.setOption(ctx, a, set, !old) {
				st = 1
			}
		}
		return st
	}
	if old && len(args) == 0 {
		return r.print(ctx, "shopt", r.showOptions(!print))
	}
	state := func(n string) bool {
		if p := r.shoptFlag(n); p != nil {
			return *p != (n == "extglob")
		}
		return slices.Contains(strings.Fields(shoptOn), n) || n == "login_shell" && r.opts.login
	}
	names := args
	if len(names) == 0 {
		names = append(slices.Clone(otherShopts), "globstar", "dotglob", "nocaseglob", "nocasematch", "nullglob", "expand_aliases", "extglob")
		slices.Sort(names)
	}
	var b strings.Builder
	for _, n := range names {
		if r.shoptFlag(n) == nil && !slices.Contains(otherShopts, n) {
			r.errorf("shopt: %s: invalid shell option name", n)
			st = 1
			continue
		}
		on := state(n)
		if len(args) > 0 && !on {
			st = 1
		}
		if print {
			b.WriteString("shopt " + map[bool]string{true: "-s ", false: "-u "}[on] + n + "\n")
		} else {
			fmt.Fprintf(&b, "%-20s\t%s\n", n, onOff(on))
		}
	}
	if !quiet {
		r.print(ctx, "shopt", b.String())
	}
	return st
}

func (r *runner) builtinShift(_ context.Context, args []string) int {
	n := 1
	if len(args) > 0 {
		v, err := strconv.Atoi(args[0])
		if err != nil {
			r.errorf("shift: %s: numeric argument required", args[0])
			return 2
		}
		if n = v; n < 0 {
			r.errorf("shift: %s: shift count out of range", args[0])
			return 1
		}
	}
	if n > len(r.args) {
		if r.dash {
			r.errorf("shift: can't shift that many")
			r.discard(2)
			return 2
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
		if !isText(b) {
			r.errorf("%s: %s: cannot execute binary file", name, args[0])
			return 126
		}
		if r.sourced == 0 && len(r.calls) == 0 && !r.starting {
			r.recordScript(vfs.Abs(r.dir, file), string(b))
		}
		old := r.args
		if len(args) > 1 {
			r.args = args[1:]
		}
		r.status = 0
		r.sourced++
		line, in := r.line, r.in
		r.line, r.in = 1, args[0]
		r.eval(ctx, string(b))
		r.line, r.in = line, in
		r.sourced--
		if r.flow == flowReturn {
			r.flow = flowNone
		}
		if len(args) > 1 {
			r.args = old
		}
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

func (r *runner) builtinSuspend(_ context.Context, _ []string) int {
	if r.mode == modePrompt {
		r.errorf("suspend: cannot suspend a login shell")
	} else {
		r.errorf("suspend: cannot suspend: no job control")
	}
	return 1
}

func (r *runner) builtinTimes(ctx context.Context, _ []string) int {
	r.b.mu.Lock()
	r.b.advance()
	used := r.b.used + 4*time.Millisecond
	r.b.mu.Unlock()
	f := func(d time.Duration) string {
		return fmt.Sprintf("%dm%.3fs", int(d.Minutes()), (d % time.Minute).Seconds())
	}
	return r.print(ctx, "times", fmt.Sprintf("%s %s\n%s %s\n", f(used*2/3), f(used/3), f(used/2), f(used/2)))
}

func (r *runner) builtinTrap(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "-l" {
		return r.print(ctx, "trap", signalList())
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 || args[0] == "-p" {
		var b strings.Builder
		for _, k := range slices.Sorted(maps.Keys(r.traps)) {
			n := k
			if signal(k) > 0 {
				n = "SIG" + k
			}
			b.WriteString("trap -- " + quoteSingle(r.traps[k]) + " " + n + "\n")
		}
		return r.print(ctx, "trap", b.String())
	}
	act, names := args[0], args[1:]
	if len(names) == 0 { // trap SIG resets it
		act, names = "-", args
	}
	st := 0
	for _, n := range names {
		up := strings.TrimPrefix(strings.ToUpper(n), "SIG")
		if up != "ERR" && up != "DEBUG" && up != "RETURN" {
			s := signal(n)
			if s < 0 {
				r.errorf("trap: %s: invalid signal specification", n)
				st = 1
				continue
			}
			up = "EXIT"
			if s > 0 && s < len(signals) {
				up = signals[s]
			}
		}
		if act == "-" {
			delete(r.traps, up)
		} else if r.charge(int64(len(act)) + 32) {
			r.traps[up] = act
		}
	}
	return st
}

var ulimits = []struct {
	letter     byte
	name, unit string
	val        string
}{
	{'R', "real-time non-blocking time ", "(microseconds, -R)", "unlimited"},
	{'c', "core file size", "(blocks, -c)", "0"},
	{'d', "data seg size", "(kbytes, -d)", "unlimited"},
	{'e', "scheduling priority", "(-e)", "0"},
	{'f', "file size", "(blocks, -f)", "unlimited"},
	{'i', "pending signals", "(-i)", "8252137"},
	{'l', "max locked memory", "(kbytes, -l)", "264069256"},
	{'m', "max memory size", "(kbytes, -m)", "unlimited"},
	{'n', "open files", "(-n)", "1024"},
	{'p', "pipe size", "(512 bytes, -p)", "8"},
	{'q', "POSIX message queues", "(bytes, -q)", "819200"},
	{'r', "real-time priority", "(-r)", "0"},
	{'s', "stack size", "(kbytes, -s)", "8192"},
	{'t', "cpu time", "(seconds, -t)", "unlimited"},
	{'u', "max user processes", "(-u)", "8252137"},
	{'v', "virtual memory", "(kbytes, -v)", "unlimited"},
	{'x', "file locks", "(-x)", "unlimited"},
}

func (r *runner) builtinUlimit(ctx context.Context, args []string) int {
	value := func(c byte, def string) string {
		if v, ok := r.ulimit[c]; ok {
			return v
		}
		return def
	}
	c := byte('f')
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, o := range []byte(args[0][1:]) {
			switch o {
			case 'S', 'H':
			case 'a':
				var b strings.Builder
				for _, u := range ulimits {
					fmt.Fprintf(&b, "%-*s%s %s\n", 45-len(u.unit)-1, u.name, u.unit, value(u.letter, u.val))
				}
				return r.print(ctx, "ulimit", b.String())
			default:
				c = o
			}
		}
		args = args[1:]
	}
	for _, u := range ulimits {
		if u.letter != c {
			continue
		}
		if len(args) == 0 {
			return r.print(ctx, "ulimit", value(c, u.val)+"\n")
		}
		if a := args[0]; a != "unlimited" && a != "hard" && a != "soft" && strings.Trim(a, "0123456789") != "" {
			r.errorf("ulimit: %s: invalid number", a)
			return 1
		}
		if r.sys.User.UID != 0 && c == 'n' && (atoi(args[0]) > 1048576 || args[0] == "unlimited") {
			r.errorf("ulimit: open files: cannot modify limit: Operation not permitted")
			return 1
		}
		m := maps.Clone(r.ulimit)
		if m == nil {
			m = map[byte]string{}
		}
		m[c] = event.Cut(args[0], 20)
		r.ulimit = m
		return 0
	}
	return r.badOption("ulimit", "-"+string(c))
}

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
		m, ok := symbolicMask(args[0], r.umask)
		if !ok {
			r.errorf("umask: `%s': invalid symbolic mode operator", args[0][:1])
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

// symbolicMask applies u=rwx,g=rx,o= to a mask.
func symbolicMask(s string, mask uint32) (uint32, bool) {
	perm := ^mask & 0o777
	for part := range strings.SplitSeq(s, ",") {
		i := strings.IndexAny(part, "=+-")
		if i < 0 {
			return 0, false
		}
		var who, bits uint32
		for _, c := range part[:i] {
			switch c {
			case 'u':
				who |= 0o700
			case 'g':
				who |= 0o070
			case 'o':
				who |= 0o007
			case 'a':
				who |= 0o777
			default:
				return 0, false
			}
		}
		if who == 0 {
			who = 0o777
		}
		for _, c := range part[i+1:] {
			switch c {
			case 'r':
				bits |= 0o444
			case 'w':
				bits |= 0o222
			case 'x':
				bits |= 0o111
			default:
				return 0, false
			}
		}
		switch part[i] {
		case '=':
			perm = perm&^who | bits&who
		case '+':
			perm |= bits & who
		case '-':
			perm &^= bits & who
		}
	}
	return ^perm & 0o777, true
}

func (r *runner) builtinUnset(ctx context.Context, args []string) int {
	vars, funcs := true, true
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		switch args[0] {
		case "-f":
			vars = false
		case "-v", "-n":
			funcs = false
		case "--":
		default:
			return r.badOption("unset", args[0])
		}
		args = args[1:]
	}
	st := 0
	for _, a := range args {
		name, idx, elem := strings.Cut(strings.TrimSuffix(a, "]"), "[")
		if elem && vars && strings.HasSuffix(a, "]") {
			if !r.unsetElem(ctx, name, idx) {
				st = 1
			}
			continue
		}
		if vars && r.vars.find(a) != nil {
			if !r.unset(a) {
				st = 1
			}
			continue
		}
		if f := r.funcs[a]; f != nil && funcs {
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
			if funcs {
				continue
			}
			r.errorf("unset: `%s': not a valid identifier", a)
			st = 1
		}
	}
	return st
}

func (r *runner) unsetElem(ctx context.Context, name, idx string) bool {
	s := r.vars.find(name)
	if s == nil {
		return true
	}
	v := s.vars[name]
	switch {
	case idx == "@" || idx == "*":
		return r.unset(name)
	case v.Kind == expand.Associative:
		v.Map = maps.Clone(v.Map)
		delete(v.Map, strings.Trim(idx, `'"`))
		return r.put(s, name, v)
	case v.Kind == expand.Indexed:
		x, err := r.parser().Arithmetic(strings.NewReader(idx))
		if err != nil {
			r.errorf("unset: %s: bad array subscript", name)
			return false
		}
		i, ok := r.arithm(ctx, "unset", x)
		if !ok {
			return false
		}
		l := asList(v)
		if i < 0 {
			i += l.next()
		}
		l.unset(i)
		n := l.variable()
		v.List, v.Indexes = n.List, n.Indexes
		return r.put(s, name, v)
	}
	return idx != "0" || r.unset(name)
}

func validName(s string) bool {
	for i, c := range []byte(s) {
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}
