package core

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(niceCmd, "nice")
	bin(setsid, "setsid")
	bin(stdbuf, "stdbuf")
	bin(ionice, "ionice")
}

// launch runs the command a tool was given.
func launch(ctx context.Context, p *shell.Proc, args []string, missing string) int {
	if m, st := lookPath(p, args[0]); st != 0 {
		return max(errf(p, missing, args[0], m), st)
	}
	return child(p).Exec(ctx, args[0], args[1:]...)
}

type niceKey struct{}

func niceCmd(ctx context.Context, p *shell.Proc) int {
	level, _ := ctx.Value(niceKey{}).(int)
	args := append([]string(nil), p.Args...)
	for i := 0; i < len(args) && len(args[i]) > 1 && args[i][0] == '-' && args[i] != "--"; i++ {
		if n := strings.TrimLeft(args[i][1:], "+-"); n != "" && n[0] >= '0' && n[0] <= '9' { // -19 and --5
			args[i] = "-n" + args[i][1:]
		} else if args[i] == "-n" || args[i] == "--adjustment" {
			i++
		}
	}
	f, st := parseArgs(p, "+n:,adjustment", 125, args)
	if f == nil {
		return st
	}
	by := 10
	if f.has("n") {
		v := strings.TrimLeft(f.get("n", ""), " ")
		n, err := strconv.Atoi(v)
		if err != nil && strings.Trim(strings.TrimLeft(v, "+-"), "0123456789") != "" || v == "" {
			errf(p, "invalid adjustment %s", curly(v))
			return 125
		}
		by = max(-39, min(n, 39))
	}
	if len(f.args) == 0 {
		if f.has("n") {
			errf(p, "a command must be given with an adjustment")
			return mistake(p, 125)
		}
		_, _ = fmt.Fprintln(p.Stdout, level)
		return 0
	}
	if by < 0 && p.User.UID != 0 {
		errf(p, "cannot set niceness: Permission denied")
		by = 0
	}
	level = max(-20, min(level+by, 19))
	return launch(context.WithValue(ctx, niceKey{}, level), p, f.args, "‘%s’: %s")
}

func setsid(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+c,ctty f,fork w,wait", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "no command specified")
		return mistake(p, 1)
	}
	return launch(ctx, p, f.args, "failed to execute %s: %s")
}

func stdbuf(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+i:,input o:,output e:,error", 125)
	if f == nil {
		return st
	}
	for _, x := range f.seq {
		if x.val == "L" && x.key == "i" {
			errf(p, "line buffering stdin is meaningless")
			return mistake(p, 125)
		}
		if _, ok := size(x.val); !ok && x.val != "L" {
			errf(p, "invalid mode %s", curly(x.val))
			return 125
		}
	}
	if len(f.args) == 0 {
		operands(p, f, 1, -1)
		return 125
	}
	if len(f.seq) == 0 {
		errf(p, "you must specify a buffering mode option")
		return mistake(p, 125)
	}
	return launch(ctx, p, f.args, "failed to run command ‘%s’: %s")
}

func ionice(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+c:,class n:,classdata p:,pid P:,pgid u:,uid t,ignore", 1)
	if f == nil {
		return st
	}
	names := []string{"none", "realtime", "best-effort", "idle"}
	if v := f.get("c", ""); v != "" {
		class, err := strconv.Atoi(v)
		if err != nil {
			class = -1
			for i, n := range names {
				if strings.EqualFold(n, v) {
					class = i
				}
			}
			if class < 0 {
				return errf(p, "unknown scheduling class: '%s'", v)
			}
		}
		if class < 0 || class > 3 {
			warn(p, "%s: unknown prio class %d", p.Name, class)
			return 1
		}
	}
	if v := f.get("n", ""); v != "" {
		if _, err := strconv.Atoi(v); err != nil {
			return errf(p, "invalid class data argument: '%s'", v)
		}
	}
	if f.has("p") {
		for _, v := range append([]string{f.get("p", "")}, f.args...) {
			n, err := strconv.Atoi(v)
			if err != nil {
				return errf(p, "invalid PID argument: '%s'", v)
			}
			if n != 0 && !exists(p, "/proc/"+strconv.Itoa(n)) {
				return errf(p, "ioprio_%s failed: No such process", map[bool]string{true: "set", false: "get"}[f.has("c", "n")])
			}
			if !f.has("c", "n") {
				_, _ = fmt.Fprintln(p.Stdout, "none: prio 0")
			}
		}
		return 0
	}
	switch {
	case len(f.args) > 0:
		return launch(ctx, p, f.args, "failed to execute %s: %s")
	case f.has("c", "n"):
		errf(p, "bad usage")
		return mistake(p, 1)
	}
	_, _ = fmt.Fprintln(p.Stdout, "none: prio 0")
	return 0
}
