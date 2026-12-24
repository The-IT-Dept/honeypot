package core

import (
	"context"
	_ "embed"
	"io"
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(dircolors, "dircolors") }

// colourBase is the program's own database, whose notice lets anyone pass it on.
//
//go:embed dircolors.txt
var colourBase string

// dircolors prints the LS_COLORS a shell's start-up file evaluates.
func dircolors(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,sh,bourne-shell c,csh,c-shell p,print-database ,print-ls-colors", 1)
	if f == nil {
		return st
	}
	if len(f.args) > 1 || len(f.args) == 1 && f.has("p") {
		if errf(p, "extra operand %s", curly(f.args[len(f.args)-1])); f.has("p") {
			warn(p, "file operands cannot be combined with --print-database (-p)")
		}
		return mistake(p, 1)
	}
	if f.has("p") {
		_, _ = io.WriteString(p.Stdout, colourBase)
		return 0
	}
	csh := f.last("b", "c") == "c"
	if !f.has("b", "c", "print-ls-colors") {
		sh := p.Getenv("SHELL")
		if sh == "" {
			return errf(p, "no SHELL environment variable, and no shell type option given")
		}
		csh = strings.HasSuffix(path.Base(sh), "csh")
	}
	set := dirColours
	if !colourTerm(p) {
		set = ""
	}
	if len(f.args) == 1 {
		b, err := slurpFile(ctx, p, f.args[0])
		if err != nil {
			return errf(p, "%s: %s", quoteName(f.args[0]), errno(err))
		}
		names := map[string]string{"RESET": "rs", "NORM": "no", "FILE": "fi", "DIR": "di", "LINK": "ln", "MULTIHARDLINK": "mh", "FIFO": "pi", "SOCK": "so", "DOOR": "do", "BLK": "bd", "CHR": "cd", "ORPHAN": "or", "MISSING": "mi",
			"SETUID": "su", "SETGID": "sg", "CAPABILITY": "ca", "STICKY_OTHER_WRITABLE": "tw", "OTHER_WRITABLE": "ow", "STICKY": "st", "EXEC": "ex"}
		set = ""
		here, sure, bad := true, false, false // whether what comes is for this terminal, and says so
		for i, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, " #")
			key, v, _ := strings.Cut(strings.TrimSpace(l), " ")
			switch v = strings.TrimSpace(v); {
			case key == "" || key[0] == '#':
			case v == "":
				bad = errf(p, "%s:%d: invalid line;  missing second token", f.args[0], i+1) > 0
			case key == "TERM" || key == "COLORTERM":
				if !sure {
					sure = fnmatch(v, or(p.Getenv(key), map[string]string{"TERM": "none"}[key]), false)
					here = sure
				}
			case !here:
			case names[key] != "":
				set, sure = set+names[key]+"="+v+":", false
			case key[0] == '.' || key[0] == '*':
				set, sure = set+"*"+strings.TrimPrefix(key, "*")+"="+v+":", false
			case !hasWord("COLOR OPTIONS EIGHTBIT", key):
				bad = errf(p, "%s:%d: unrecognized keyword %s", f.args[0], i+1, key) > 0
			}
		}
		if bad {
			return 1
		}
	}
	set = strings.ReplaceAll(set, "'", `'\''`)
	s := "LS_COLORS='" + set + "';\nexport LS_COLORS\n"
	switch {
	case f.has("print-ls-colors"):
		s = ""
		for _, x := range strings.Split(strings.TrimSuffix(set, ":"), ":") {
			if k, v, ok := strings.Cut(x, "="); ok {
				s += "\x1b[" + v + "m" + k + "\t" + v + "\x1b[0m\n"
			}
		}
	case csh:
		s = "setenv LS_COLORS '" + set + "'\n"
	}
	_, _ = io.WriteString(p.Stdout, s)
	return 0
}
