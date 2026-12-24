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
	m := manners[base(p)]
	try := func(format string, a ...any) (*flags, int) {
		warn(p, "%s: "+format, append([]any{or(m.as, p.Name)}, a...)...)
		return nil, mistake(p, bad)
	}
	f := &flags{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			f.args = append(f.args, args[i+1:]...)
			return f, 0
		case strings.HasPrefix(a, "--") && !m.short:
			name, val, has := strings.Cut(a[2:], "=")
			if name == "help" {
				return nil, help(p)
			}
			if name == "version" {
				return nil, version(p)
			}
			d, many := longOpt(defs, name)
			switch {
			case len(many) > 1:
				return try("option '--%s' is ambiguous; possibilities: '--%s'", name, strings.Join(many, "' '--"))
			case d == nil:
				return try("unrecognized option '--%s'", name)
			case d.arg == 0 && has:
				return try("option '--%s' doesn't allow an argument", many[0])
			case d.arg == ':' && !has:
				if i++; i >= len(args) {
					return try("option '--%s' requires an argument", many[0])
				}
				val = args[i]
			}
			f.seq = append(f.seq, opt{d.key, val})
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				d := shortOpt(defs, a[j:j+1])
				if d == nil {
					return try("invalid option -- '%s'", a[j:j+1])
				}
				val := ""
				if d.arg != 0 {
					val = a[j+1:]
					if val == "" && d.arg == ':' {
						if i++; i >= len(args) {
							return try("option requires an argument -- '%s'", a[j:j+1])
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
	mistake(p, 1)
	return false
}

// curly quotes as GNU programs do in a UTF-8 locale.
func curly(s string) string { return "‘" + s + "’" }

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// argMatch finds what an argument of an option stands for, which may be cut short. Each list of from has the names of
// one meaning, and the first is what it returns.
func argMatch(p *shell.Proc, what, val string, from [][]string) (string, bool) {
	var hit []string
	for _, l := range from {
		for _, n := range l {
			if n == val {
				return l[0], true
			}
			if strings.HasPrefix(n, val) && (len(hit) == 0 || hit[len(hit)-1] != l[0]) {
				hit = append(hit, l[0])
			}
		}
	}
	if len(hit) == 1 {
		return hit[0], true
	}
	kind := "invalid"
	if len(hit) > 1 {
		kind = "ambiguous"
	}
	errf(p, "%s argument %s for %s", kind, curly(val), curly(what))
	text := "Valid arguments are:"
	for _, l := range from {
		text += "\n  - ‘" + strings.Join(l, "’, ‘") + "’"
	}
	warn(p, "%s\nTry '%s --help' for more information.", text, p.Name)
	return "", false
}
