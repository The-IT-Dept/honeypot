package core

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { sbin(visudo, "visudo") }

const (
	visudoUsage   = "usage: visudo [-chqsV] [[-f] sudoers ]\n"
	visudoVersion = "visudo version 1.9.15p5\nvisudo grammar version 50\n"
)

// visudo edits or checks the file that says who may use sudo. Whoever adds a line for an account of their own has it
// checked first, and keeps it only when this says that it is right.
func visudo(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && p.Args[0] == "--help" {
		p.Args = []string{"-h"}
	}
	f, st := parse(p, "c,check f:,file I,no-includes q,quiet s,strict h V O P", 1)
	switch {
	case f == nil:
		return st
	case f.has("h"):
		_, _ = io.WriteString(p.Stdout, "visudo - safely edit the sudoers file\n\n"+visudoUsage)
		return 0
	case f.has("V"):
		_, _ = io.WriteString(p.Stdout, visudoVersion)
		return 0
	}
	file := "/etc/sudoers"
	own := !f.has("f") && len(f.args) == 0
	if !own {
		file = or(f.get("f", ""), strings.Join(f.args, " "))
	}
	if !f.has("c") {
		before, err := p.FS.ReadFile(p.Path(file))
		if err != nil && p.User.UID != 0 {
			return errf(p, "%s: %s", file, errno(err))
		}
		st := p.Exec(ctx, or(p.Getenv("SUDO_EDITOR"), or(p.Getenv("VISUAL"), or(p.Getenv("EDITOR"), "nano"))), file)
		if after, _ := p.FS.ReadFile(p.Path(file)); string(before) == string(after) {
			errf(p, "%s.tmp unchanged", file)
		}
		return st
	}
	files := []string{file}
	if own {
		if l, err := p.FS.ReadDir("/etc/sudoers.d"); err == nil {
			for _, e := range l {
				if !strings.Contains(e.Name, ".") && !strings.HasSuffix(e.Name, "~") && len(files) < 100 {
					files = append(files, "/etc/sudoers.d/"+e.Name)
				}
			}
		}
	}
	var ok []string
	st = 0
	for _, name := range files {
		b, err := p.FS.ReadFile(p.Path(name))
		if name == "-" {
			name = "stdin"
			b, _ = io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
		} else if err != nil {
			return errf(p, "unable to open %s: %s", name, errno(err))
		}
		said, bad := checkSudoers(name, string(b), f.has("s"))
		if !f.has("q") {
			_, _ = io.WriteString(p.Stderr, said)
		}
		if bad {
			return 1
		}
		if i, err := p.FS.Stat(p.Path(name)); own && err == nil && i.Mode.Perm() != 0o440 {
			errf(p, "%s: bad permissions, should be mode 0440", name)
			st = 1
			continue
		}
		ok = append(ok, name+": parsed OK\n")
	}
	if !f.has("q") {
		_, _ = io.WriteString(p.Stdout, strings.Join(ok, ""))
	}
	return st
}

var (
	sudoWord  = regexp.MustCompile(`^(?:"[^"\n]*"|[+%#]*(?:\\.|[^\s"\\,:=()!>])+)`)
	sudoAlias = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	sudoTag   = regexp.MustCompile(`^(?:(?:NO)?(?:EXEC|FOLLOW|LOG_INPUT|LOG_OUTPUT|MAIL|PASSWD|SETENV|INTERCEPT)|(?:ROLE|TYPE|CWD|CHROOT|TIMEOUT|NOTBEFORE|NOTAFTER))$`)
)

// sudoLine reads one line of the file. tok is the word or the sign that is next, from start to at.
type sudoLine struct {
	s          string
	start, at  int
	tok        string
	fault      string
	users, cmd []string // the names in capitals, which have to be defined
}

func (l *sudoLine) next() {
	for l.at < len(l.s) && strings.ContainsRune(" \t\n", rune(l.s[l.at])) {
		l.at++
	}
	l.start = l.at
	switch l.tok = ""; {
	case l.at == len(l.s) || l.s[l.at] == '#' && (l.at+1 == len(l.s) || l.s[l.at+1] < '0' || l.s[l.at+1] > '9'):
		l.at, l.start = len(l.s), len(l.s)
	default:
		if l.tok = sudoWord.FindString(l.s[l.at:]); l.tok == "" {
			l.tok = l.s[l.at : l.at+1]
		}
		l.at += len(l.tok)
	}
}

func (l *sudoLine) word() bool { return l.tok != "" && !strings.Contains(",:=()!>", l.tok) }

func (l *sudoLine) take(sign string) bool {
	if l.tok != sign {
		return false
	}
	l.next()
	return true
}

func (l *sudoLine) wrong(what string) bool {
	if l.fault = what; sudoTag.MatchString(l.tok) && strings.HasPrefix(l.s[l.at:], ":") {
		l.at++ // the sign is a part of the word
	}
	return false
}

// names reads a list with commas of users, groups or machines.
func (l *sudoLine) names(into *[]string) bool {
	for {
		for l.take("!") {
		}
		if !l.word() {
			return l.wrong("syntax error")
		}
		if into != nil && l.tok != "ALL" && sudoAlias.MatchString(l.tok) {
			*into = append(*into, l.tok)
		}
		if l.next(); !l.take(",") {
			return true
		}
	}
}

func (l *sudoLine) commands() bool {
	for {
		if l.take("(") {
			if l.tok != ")" && l.tok != ":" && !l.names(nil) || l.take(":") && l.tok != ")" && !l.names(nil) {
				return false
			}
			if !l.take(")") {
				return l.wrong("syntax error")
			}
		}
		for sudoTag.MatchString(l.tok) && strings.HasPrefix(strings.TrimLeft(l.s[l.at:], " \t"), ":") {
			l.next()
			l.next()
		}
		for l.take("!") {
		}
		switch {
		case !l.word():
			return l.wrong("syntax error")
		case l.tok == "ALL" || sudoAlias.MatchString(l.tok):
			if l.tok != "ALL" {
				l.cmd = append(l.cmd, l.tok)
			}
			l.next()
		case l.tok[0] == '/' || l.tok == "sudoedit" || l.tok == "list":
			for l.next(); l.tok != "" && l.tok != "," && l.tok != ":"; l.next() {
			}
		default:
			return l.wrong("expected a fully-qualified path name")
		}
		if !l.take(",") {
			return true
		}
	}
}

func (l *sudoLine) read(defined map[string]bool) bool {
	l.next()
	first := l.tok
	switch {
	case first == "":
		return true
	case first == "Defaults" || strings.HasPrefix(first, "Defaults@") || strings.HasPrefix(first, "Defaults>"):
		if l.next(); l.tok == "" {
			return l.wrong("syntax error")
		}
		return true
	case strings.HasPrefix(first, "@include"):
		return true
	case strings.HasSuffix(first, "_Alias"):
		if l.next(); !sudoAlias.MatchString(l.tok) {
			return l.wrong("syntax error")
		}
		defined[l.tok] = true
		if l.next(); !l.take("=") {
			return l.wrong("syntax error")
		}
		if l.tok == "" {
			return l.wrong("syntax error")
		}
		return true
	}
	if !l.names(&l.users) {
		return false
	}
	for {
		if !l.names(&l.users) {
			return false
		}
		if !l.take("=") {
			return l.wrong("syntax error")
		}
		if !l.commands() {
			return false
		}
		if l.tok == "" {
			return true
		}
		if !l.take(":") {
			return l.wrong("syntax error")
		}
	}
}

// checkSudoers is what visudo says of a file, and whether sudo could not use it. A name that nothing defines is only
// worth a word unless strict.
func checkSudoers(name, text string, strict bool) (said string, bad bool) {
	var b strings.Builder
	defined := map[string]bool{}
	var used []func()
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines) && b.Len() < 1<<16; i++ {
		s := lines[i]
		for strings.HasSuffix(s, "\\") && i+1 < len(lines) {
			i++
			s = strings.TrimSuffix(s, "\\") + " " + lines[i]
		}
		if strings.HasPrefix(s, "#include") {
			continue
		}
		l, n := &sudoLine{s: s}, i+1
		if !l.read(defined) {
			bad = true
			fmt.Fprintf(&b, "%s:%d:%d: %s\n%s\n%s^%s\n", name, n, l.start+1, l.fault, s, strings.Repeat(" ", l.start), strings.Repeat("~", max(0, l.at-l.start-1)))
			continue
		}
		used = append(used, func() {
			for _, x := range [][2]any{{"User", l.users}, {"Cmnd", l.cmd}} {
				for _, a := range x[1].([]string) {
					if !defined[a] {
						bad = bad || strict
						fmt.Fprintf(&b, "%s:%d:%d: %s_Alias \"%s\" referenced but not defined\n", name, n, len(s)+1, x[0], a)
					}
				}
			}
		})
	}
	for _, f := range used {
		if !bad || strict {
			f()
		}
	}
	return b.String(), bad
}
