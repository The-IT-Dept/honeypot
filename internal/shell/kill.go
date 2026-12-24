package shell

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
)

const killUsage = `
Usage:
 kill [options] <pid> [...]

Options:
 <pid> [...]            send signal to every <pid> listed
 -<signal>, -s, --signal <signal>
                        specify the <signal> to be sent
 -q, --queue <value>    integer value to be sent with the signal
 -l, --list=[<signal>]  list all signal names, or convert one to a name
 -L, --table            list all signal names in a nice table

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see kill(1).
`

// killMain is /usr/bin/kill, the program that xargs and scripts without a shell run. It words things its own way.
func killMain(_ context.Context, p *Proc) int {
	say := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(p.Stderr, format, a...)
		return 1
	}
	show := func(s string) int { _, _ = io.WriteString(p.Stdout, s); return 0 }
	names := func(from int) []string {
		l := []string{}
		for i := from; i < 32; i++ {
			l = append(l, signalName(i))
		}
		l[29-from] = "POLL"
		return l
	}
	args, sig := p.Args, sigTERM
	named := func(s string) int {
		if n := signal(s); n >= 0 {
			return n
		}
		if i := slices.Index(names(1), strings.TrimPrefix(strings.ToUpper(s), "SIG")); i >= 0 {
			return i + 1
		}
		return -1
	}
options:
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		name, val, given := strings.Cut(a, "=")
		switch {
		case a == "--":
			break options
		case a == "-h", a == "--help":
			return show(killUsage)
		case a == "-V", a == "--version":
			return show("kill from procps-ng 4.0.4\n")
		case a == "-L", a == "--table":
			var b strings.Builder
			for i, n := range names(1) {
				fmt.Fprintf(&b, "%2d %-8s", i+1, n)
				if i%7 == 6 {
					s := strings.TrimRight(b.String(), " ")
					b.Reset()
					b.WriteString(s + "\n")
				}
			}
			return show(b.String() + "\n")
		case name == "--list", strings.HasPrefix(a, "-l"):
			if !given {
				val = a[min(len(a), 2):]
				if name == "--list" {
					val = ""
				}
				if val == "" && len(args) > 0 {
					val = args[0]
				}
			}
			n := named(val)
			switch {
			case val == "":
				l := names(1)
				return show(strings.Join(l[:16], " ") + "\n" + strings.Join(l[16:], " ") + "\n")
			case n <= 0 || n > 31:
				say("%s: unknown signal name %s\n", p.Name, val)
			case strings.Trim(val, "0123456789") == "":
				show(names(1)[n-1] + "\n")
			default:
				show(itoa(n) + "\n")
			}
			return 0
		case name == "--signal", a == "-s", a == "-q", name == "--queue":
			if !given {
				if len(args) == 0 {
					return say("%s: invalid argument %c\n%s", p.Name, a[1], killUsage)
				}
				val, args = args[0], args[1:]
			}
			if a != "-q" && name != "--queue" {
				sig = named(val)
			}
		default:
			if sig = named(a[1:]); sig <= 0 && a != "-0" {
				if n := atoi(a[1:]); n > 0 { // kill -123 is a group
					args, sig = append([]string{a}, args...), sigTERM
					break options
				}
				return say("%s: invalid argument %c\n%s", p.Name, a[1], killUsage)
			}
		}
	}
	if len(args) == 0 {
		return say("%s", killUsage)
	}
	st := 0
	for _, a := range args {
		pid := atoi(strings.TrimPrefix(a, "-"))
		if pid == 0 && a != "0" {
			return say("%s: failed to parse argument: '%s'\n", p.Name, a)
		}
		if a[0] == '-' {
			pid = -pid
		}
		err := "Invalid argument"
		if sig >= 0 {
			err = p.Signal(pid, sig)
		}
		if err != "" {
			st = say("%s: (%s): %s\n", p.Name, a, err)
		}
	}
	return st
}
