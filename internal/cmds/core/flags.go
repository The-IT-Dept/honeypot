package core

import (
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// flags is a parsed command line.
type flags struct {
	seq  []opt
	args []string
}

type opt struct{ key, val string }

func (f *flags) has(keys ...string) bool {
	for _, o := range f.seq {
		for _, k := range keys {
			if o.key == k {
				return true
			}
		}
	}
	return false
}

// get returns the last value of key, or def.
func (f *flags) get(key, def string) string {
	for i := len(f.seq) - 1; i >= 0; i-- {
		if f.seq[i].key == key {
			return f.seq[i].val
		}
	}
	return def
}

func (f *flags) all(key string) []string {
	var l []string
	for _, o := range f.seq {
		if o.key == key {
			l = append(l, o.val)
		}
	}
	return l
}

// last returns whichever of the keys came last, or "".
func (f *flags) last(keys ...string) string {
	for i := len(f.seq) - 1; i >= 0; i-- {
		for _, k := range keys {
			if f.seq[i].key == k {
				return k
			}
		}
	}
	return ""
}

type optDef struct {
	key   string
	names []string
	arg   byte // 0, ':' or '?'
}

// parse reads options in GNU's way: bundled letters, abbreviated long names, operands anywhere. spec lists them as
// "n:,lines q,quiet,silent ,color?": a letter, then ':' if it needs an argument or '?' if it may have one, then long
// names. An option's key is its first name. A leading '+' stops at the first operand. When it returns nil the command
// is over with the status given: 0 after --help or --version, bad after a complaint.
func parse(p *shell.Proc, spec string, bad int) (*flags, int) {
	return parseArgs(p, spec, bad, p.Args)
}

func parseArgs(p *shell.Proc, spec string, bad int, args []string) (*flags, int) {
	stop := strings.HasPrefix(spec, "+")
	var defs []optDef
	for _, s := range strings.Fields(strings.TrimPrefix(spec, "+")) {
		d := optDef{}
		for i, n := range strings.Split(s, ",") {
			if c := strings.IndexAny(n, ":?"); c >= 0 && len(n) > 1 {
				d.arg = n[c]
				n = n[:c]
			}
			if i == 0 && n == "" {
				continue
			}
			d.names = append(d.names, n)
		}
		d.key = d.names[0]
		defs = append(defs, d)
	}
	try := func() (*flags, int) {
		if base(p) != "find" {
			warn(p, "Try '%s --help' for more information.", p.Name)
		}
		return nil, bad
	}
	f := &flags{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			f.args = append(f.args, args[i+1:]...)
			return f, 0
		case strings.HasPrefix(a, "--"):
			name, val, has := strings.Cut(a[2:], "=")
			if name == "help" {
				help(p)
				return nil, 0
			}
			if name == "version" {
				version(p)
				return nil, 0
			}
			d, many := longOpt(defs, name)
			switch {
			case len(many) > 1:
				errf(p, "option '--%s' is ambiguous; possibilities: '--%s'", name, strings.Join(many, "' '--"))
				return try()
			case d == nil:
				errf(p, "unrecognized option '--%s'", name)
				return try()
			case d.arg == 0 && has:
				errf(p, "option '--%s' doesn't allow an argument", many[0])
				return try()
			case d.arg == ':' && !has:
				if i++; i >= len(args) {
					errf(p, "option '--%s' requires an argument", many[0])
					return try()
				}
				val = args[i]
			}
			f.seq = append(f.seq, opt{d.key, val})
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				d := shortOpt(defs, a[j:j+1])
				if d == nil {
					errf(p, "invalid option -- '%s'", a[j:j+1])
					return try()
				}
				val := ""
				if d.arg != 0 {
					val = a[j+1:]
					if val == "" && d.arg == ':' {
						if i++; i >= len(args) {
							errf(p, "option requires an argument -- '%s'", a[j:j+1])
							return try()
						}
						val = args[i]
					}
				}
				f.seq = append(f.seq, opt{d.key, val})
				if d.arg != 0 {
					break
				}
			}
		case stop:
			f.args = append(f.args, args[i:]...)
			return f, 0
		default:
			f.args = append(f.args, a)
		}
	}
	return f, 0
}

func shortOpt(defs []optDef, c string) *optDef {
	for i := range defs {
		for _, n := range defs[i].names {
			if n == c {
				return &defs[i]
			}
		}
	}
	return nil
}

// longOpt finds a long option by its name or a unique start of it, and lists the names that fit.
func longOpt(defs []optDef, name string) (*optDef, []string) {
	var d *optDef
	var names []string
	for i := range defs {
		for _, n := range defs[i].names {
			if n == name && len(n) > 1 {
				return &defs[i], []string{n}
			}
			if len(n) > 1 && strings.HasPrefix(n, name) {
				if d != &defs[i] {
					names = append(names, n)
				}
				d = &defs[i]
			}
		}
	}
	return d, names
}

// operands checks how many there are, complaining as coreutils does.
func operands(p *shell.Proc, f *flags, least, most int) bool {
	switch n := len(f.args); {
	case n == 0 && least > 0:
		errf(p, "missing operand")
	case n < least:
		errf(p, "missing operand after %s", curly(f.args[n-1]))
	case most >= 0 && n > most:
		errf(p, "extra operand %s", curly(f.args[most]))
	default:
		return true
	}
	warn(p, "Try '%s --help' for more information.", p.Name)
	return false
}

// curly quotes as GNU programs do in a UTF-8 locale.
func curly(s string) string { return "‘" + s + "’" }
