package core

import (
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/pl"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

const perlUsage = `
Usage: perl [switches] [--] [programfile] [arguments]
  -0[octal/hexadecimal] specify record separator (\0, if no argument)
  -a                    autosplit mode with -n or -p (splits $_ into @F)
  -c                    check syntax only (runs BEGIN and CHECK blocks)
  -e commandline        one line of program (several -e's allowed, omit programfile)
  -E commandline        like -e, but enables all optional features
  -F/pattern/           split() pattern for -a switch (//'s are optional)
  -i[extension]         edit <> files in place (makes backup if extension supplied)
  -l[octnum]            enable line ending processing, specifies line terminator
  -[mM][-]module        execute "use/no module..." before executing program
  -n                    assume "while (<>) { ... }" loop around program
  -p                    assume loop like -n but print line also, like sed
  -v                    print version, patchlevel and license
  -w                    enable many useful warnings

Run 'perldoc perl' for more help with Perl.
`

func perl(ctx context.Context, p *shell.Proc) int {
	var o pl.Options
	src, name, given := "", "", false
	args := p.Args
options:
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		if args = args[1:]; a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			rest := a[i+1:]
			value := func() (string, bool) {
				if rest != "" {
					return rest, true
				}
				if len(args) == 0 {
					return "", false
				}
				v := args[0]
				args = args[1:]
				return v, true
			}
			switch c := a[i]; c {
			case 'e', 'E':
				v, ok := value()
				if !ok {
					warn(p, "No code specified for -%c.", c)
					return 2
				}
				src, given, name = src+v+"\n", true, "-e"
				o.Say = o.Say || c == 'E'
				continue options
			case 'n':
				o.Loop = true
			case 'p':
				o.Loop, o.Print = true, true
			case 'a':
				o.Loop, o.Split = true, true
			case 'F':
				o.Loop, o.Split, o.Sep = true, true, rest
				continue options
			case 'l':
				o.Lines = true
				for i+1 < len(a) && a[i+1] >= '0' && a[i+1] <= '7' {
					i++
				}
			case '0':
				j := i + 1
				for j < len(a) && a[j] >= '0' && a[j] <= '7' {
					j++
				}
				switch n, _ := strconv.ParseUint(a[i:j], 8, 16); {
				case n == 0 && j > i+1:
					o.Paragraph = true
				case n >= 0o400:
					o.Slurp = true
				default:
					o.NUL = n == 0
				}
				i = j - 1
			case 'i':
				o.InPlace, o.Backup = true, rest
				continue options
			case 'M', 'm':
				if m, imports, ok := strings.Cut(rest, "="); ok {
					rest = m + " split(/,/,q{" + imports + "})"
				} else if c == 'm' && rest != "" {
					rest += " ()"
				}
				if rest == "" {
					warn(p, "Missing argument to -%c", c)
					return 2
				}
				o.Modules = append(o.Modules, rest)
				continue options
			case 'c':
				o.Check = true
			case 'v':
				_, _ = io.WriteString(p.Stdout, "\nThis is perl 5, version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi\n(with 76 registered patches, see perl -V for more detail)\n\n"+
					"Copyright 1987-2023, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
					"Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
				return 0
			case 'V':
				_, _ = io.WriteString(p.Stdout, map[bool]string{true: "version='5.38.2';\n", false: "Summary of my perl5 (revision 5 version 38 subversion 2) configuration:\n   \n  Platform:\n    osname=linux\n    osvers=4.19.0\n    archname=x86_64-linux-gnu-thread-multi\n"}[rest == ":version"])
				return 0
			case 'h', '?':
				_, _ = io.WriteString(p.Stdout, perlUsage)
				return 0
			case 's':
				o.Switches = true
			case 'w', 'W', 'X', 'S', 't', 'T', 'u', 'U', 'f', 'g':
			case 'I', 'x', 'C', 'd', 'D':
				if c == 'I' {
					_, _ = value()
				}
				continue options
			case '-':
				if i == 1 {
					if a == "--help" {
						_, _ = io.WriteString(p.Stdout, perlUsage)
						return 0
					}
					warn(p, "Unrecognized switch: %s  (-h will show valid options).", a)
					return 29
				}
			default:
				warn(p, "Unrecognized switch: -%s  (-h will show valid options).", a[i:])
				return 29
			}
		}
	}
	if !given {
		name = "-"
		if len(args) > 0 {
			name, args = args[0], args[1:]
		}
		b, err := slurpFile(ctx, p, name)
		if err != nil {
			warn(p, "Can't open perl script \"%s\": %s", name, errno(err))
			return 2
		}
		src = string(b[:min(len(b), maxSource)])
		if l, _, _ := strings.Cut(src, "\n"); strings.HasPrefix(l, "#!") && !strings.Contains(l, "perl") && strings.HasPrefix(l, "#!/") {
			return child(p).Exec(ctx, name, args...)
		}
	}
	note(p, scriptEvent(p, "perl", src))
	h := perlHost(ctx, p)
	h.Unknown = func(what string) { // so that the operator learns what to add
		e := scriptEvent(p, "perl", src)
		e.Data["unsupported"] = what
		note(p, e)
	}
	return pl.New(h, name, args).Run(src, o)
}

func perlHost(ctx context.Context, p *shell.Proc) pl.Host {
	m := p.Deps.Machine
	return pl.Host{
		Ctx: ctx, Sh: p, Seed: uint64(pid(p)), Release: m.Versions.Kernel, Version: world.KernelBuild, CPUs: m.CPUs,
		Now:  func() time.Time { return now(p) },
		Up:   func() time.Duration { return now(p).Sub(m.Boot) },
		Code: func(src string) { note(p, scriptEvent(p, "perl", src)) },
		Fetch: func(ctx context.Context, method, url string, head map[string]string, body []byte) (a unix.Answer) {
			if method == "" {
				note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": url, "via": "perl"}})
				return a
			}
			a = unix.Far(ctx, p, method, url, head, body)
			e := event.Event{Kind: event.Download, User: p.User.Name, Method: method, URL: loot.Masked(url), SHA256: a.SHA256, Data: map[string]any{"tool": "perl", "outcome": a.Outcome}}
			if a.SHA256 != "" {
				e.Size = a.Size
			}
			if len(head) > 0 {
				e.Data["headers"] = head
			}
			if len(body) > 0 {
				e.Data["body"] = string(body[:min(len(body), event.MaxField)])
				if len(body) > event.MaxField {
					e.Data["body_sha256"], _ = p.Deps.Quarantine.Put(body)
				}
			}
			note(p, e)
			return a
		},
	}
}
