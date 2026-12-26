package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/awk"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(awkCmd, "mawk", "awk", "nawk")
	bin(env, "env")
	bin(printenv, "printenv")
	bin(nohup, "nohup")
	bin(timeout, "timeout")
	bin(timeCmd, "time")
	bin(watch, "watch")
	bin(yes, "yes")
}

// with returns a copy of p with other streams; nil keeps one.
func with(p *shell.Proc, in io.Reader, o, e io.Writer) *shell.Proc {
	q := *child(p)
	if in != nil {
		q.Stdin = in
	}
	if o != nil {
		q.Stdout = o
	}
	if e != nil {
		q.Stderr = e
	}
	return &q
}

func empty() io.Reader { return strings.NewReader("") }

var awkName = regexp.MustCompile(`^[A-Za-z_]\w*$`)

func awkCmd(ctx context.Context, p *shell.Proc) int {
	cfg := awk.Config{Stdin: p.Stdin, Stdout: p.Stdout, Environ: p.Environ(), Now: func() time.Time { return now(p) }}
	var prog []string
	usage := func() int {
		if st, ok := helptext.Show(p, "--help"); ok {
			return st
		}
		_, _ = io.WriteString(p.Stdout, "Usage: mawk [Options] [Program] [file ...]\n\nProgram:\n    The program is the first parameter, or the text of the file that -f names.\n\nOptions:\n    -f file, -F value, -v var=value, -W version, --help, --version\n")
		return 0
	}
	lacks := func(o string) int {
		errf(p, "option %s lacks argument", o)
		return 2
	}
	args := p.Args
	value := func(a string) (string, bool) { // the argument of -F, -v or -f
		if len(a) > 2 {
			return a[2:], true
		}
		if len(args) == 0 {
			return "", false
		}
		v := args[0]
		args = args[1:]
		return v, true
	}
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		switch {
		case a == "--version", a == "-Wversion", a == "-Wv", a == "-W" && len(args) > 0 && strings.HasPrefix(args[0], "v"):
			_, _ = io.WriteString(p.Stdout, "mawk 1.3.4 20240123\nCopyright 2008-2023,2024, Thomas E. Dickey\nCopyright 1991-1996,2014, Michael D. Brennan\n\nrandom-funcs:       arc4random_stir/arc4random\nregex-funcs:        internal\n\ncompiled limits:\nsprintf buffer      8192\nmaximum-integer     9223372036854775808\n")
			return 0
		case a == "--help":
			return usage()
		case a[1] == 'F':
			v, ok := value(a)
			if !ok {
				return lacks("-F")
			}
			if v == "t" {
				v = `\t`
			}
			cfg.Vars = append(cfg.Vars, [2]string{"FS", v})
		case a[1] == 'v':
			v, ok := value(a)
			if !ok {
				return lacks("-v")
			}
			k, t, eq := strings.Cut(v, "=")
			if !eq || !awkName.MatchString(k) {
				errf(p, "improper assignment: -v %s", v)
				return 2
			}
			cfg.Vars = append(cfg.Vars, [2]string{k, t})
		case a[1] == 'f':
			v, ok := value(a)
			if !ok {
				return lacks("-f")
			}
			cfg.File = v
			b, err := slurpFile(ctx, p, v)
			if err != nil {
				errf(p, "cannot open \"%s\" (%s)", v, errno(err))
				return 2
			}
			prog = append(prog, string(b))
		case a[1] == 'W':
			if len(a) == 2 && len(args) > 0 {
				args = args[1:]
			}
		default:
			errf(p, "not an option: %s", a)
			return 2
		}
	}
	if prog == nil {
		if len(args) == 0 {
			return usage()
		}
		prog, args = args[:1], args[1:]
	}
	cfg.Args = args
	cfg.Open = func(name string) (io.Reader, error) {
		r, err := openFile(ctx, p, name)
		if err != nil {
			return nil, errors.New(errno(err))
		}
		return r, nil
	}
	cfg.Create = func(name string, data []byte, app bool) error {
		if err := save(p, name, data, umasked, app); err != nil {
			return errors.New(errno(err))
		}
		return nil
	}
	cfg.Shell = func(ctx context.Context, cmd string, in io.Reader, o io.Writer) int {
		return with(p, in, o, nil).Script(ctx, cmd)
	}
	st, err := awk.Run(ctx, strings.Join(prog, "\n"), cfg)
	if err != nil {
		errf(p, "%s", err)
	}
	return st
}

func env(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+i,ignore-environment u:,unset 0,null C:,chdir S:,split-string v,debug", 125)
	if f == nil {
		return st
	}
	args := f.args
	if s := f.get("S", ""); s != "" {
		args = append(strings.Fields(s), args...)
	}
	bare := f.has("i")
	if len(args) > 0 && args[0] == "-" {
		bare, args = true, args[1:]
	}
	var vars []string
	if !bare {
	next:
		for _, kv := range p.Environ() {
			for _, u := range f.all("u") {
				if strings.HasPrefix(kv, u+"=") {
					continue next
				}
			}
			vars = append(vars, kv)
		}
	}
	for len(args) > 0 && strings.Contains(args[0], "=") {
		k, _, _ := strings.Cut(args[0], "=")
		kept := vars[:0]
		for _, kv := range vars {
			if !strings.HasPrefix(kv, k+"=") {
				kept = append(kept, kv)
			}
		}
		vars = append(kept, args[0])
		args = args[1:]
	}
	if len(args) == 0 {
		o := stdout(p)
		defer o.flush()
		end := "\n"
		if f.has("0") {
			end = "\x00"
		}
		for _, kv := range vars {
			o.s(kv, end)
		}
		return 0
	}
	q := child(p).Bare(vars...)
	if d := f.get("C", ""); d != "" {
		if !isDir(p, d) {
			errf(p, "cannot change directory to %s: No such file or directory", curly(d))
			return 125
		}
		q.Dir = loc(p, d)
	}
	if m, st := lookPath(q, args[0]); st != 0 {
		errf(p, "%s: %s", curly(args[0]), m)
		return st
	}
	return q.Exec(ctx, args[0], args[1:]...)
}

func printenv(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+0,null", 2)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	end := "\n"
	if f.has("0") {
		end = "\x00"
	}
	if len(f.args) == 0 {
		for _, kv := range p.Environ() {
			o.s(kv, end)
		}
		return 0
	}
	status := 0
	for _, a := range f.args {
		found := false
		for _, kv := range p.Environ() {
			if v, ok := strings.CutPrefix(kv, a+"="); ok {
				o.s(v, end)
				found = true
			}
		}
		if !found {
			status = 1
		}
	}
	return status
}

func nohup(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+", 125)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 125
	}
	q := with(p, nil, nil, nil)
	in, o := p.IsTTY(0), p.IsTTY(1)
	if in {
		q.Stdin = empty()
	}
	var file *appender
	if o {
		name := "nohup.out"
		if err := save(p, name, nil, 0o600, true); err != nil {
			name = strings.TrimSuffix(p.User.Home, "/") + "/nohup.out"
			if err := save(p, name, nil, 0o600, true); err != nil {
				errf(p, "failed to open 'nohup.out': %s", errno(err))
				return 125
			}
		}
		if in {
			errf(p, "ignoring input and appending output to '%s'", name)
		} else {
			errf(p, "appending output to '%s'", name)
		}
		file = &appender{p: p, name: name}
		q.Stdout = file
		if child(p).IsTTY(2) {
			q.Stderr = file
		}
	} else if in {
		errf(p, "ignoring input")
	}
	if m, st := lookPath(p, f.args[0]); st != 0 {
		errf(p, "failed to run command '%s': %s", f.args[0], m)
		return st
	}
	shell.Deaf(ctx, 1) // SIGHUP
	return q.Exec(ctx, f.args[0], f.args[1:]...)
}

// appender adds what is written to a file.
type appender struct {
	p    *shell.Proc
	name string
	n    int
}

// File implements shell.Filed.
func (a *appender) File() string { return a.p.Path(a.name) }

func (a *appender) Write(b []byte) (int, error) {
	if a.n += len(b); a.n > maxSlurp {
		return 0, errTooMuch
	}
	if err := save(a.p, a.name, b, 0o600, true); err != nil {
		return 0, err
	}
	return len(b), nil
}

// duration reads 5, 0.5s, 2m, 1h, 1d.
func duration(s string) (time.Duration, bool) {
	unit := 1.0
	n := strings.TrimRight(s, "smhd")
	switch s[len(n):] {
	case "", "s":
	case "m":
		unit = 60
	case "h":
		unit = 3600
	case "d":
		unit = 86400
	default:
		return 0, false
	}
	v, err := strconv.ParseFloat(n, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) || !(v >= 0) {
		return 0, false
	}
	return time.Duration(min(v*unit, 1e9) * float64(time.Second)), true
}

func timeout(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+s:,signal k:,kill-after v,verbose ,foreground ,preserve-status", 125)
	if f == nil {
		return st
	}
	if len(f.args) < 2 {
		warn(p, "Try 'timeout --help' for more information.")
		return 125
	}
	d, ok := duration(f.args[0])
	if !ok {
		errf(p, "invalid time interval %s", curly(f.args[0]))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 125
	}
	if m, st := lookPath(p, f.args[1]); st != 0 {
		errf(p, "failed to run command %s: %s", curly(f.args[1]), m)
		return st
	}
	if d == 0 {
		return child(p).Exec(ctx, f.args[1], f.args[2:]...)
	}
	sub, cancel := context.WithTimeoutCause(ctx, d, shell.ErrTimeUp)
	defer cancel()
	st = child(p).Exec(sub, f.args[1], f.args[2:]...)
	if ctx.Err() == nil && sub.Err() != nil {
		if f.has("preserve-status") {
			return 143
		}
		if s := strings.TrimPrefix(strings.ToUpper(f.get("s", "")), "SIG"); s == "KILL" || s == "9" {
			return 137
		}
		return 124
	}
	return st
}

func timeCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+p,portability v,verbose f:,format o:,output a,append q,quiet", 125)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		warn(p, "Usage: time [-apvV] [-f format] [-o file] [--append] [--verbose]\n       [--portability] [--format=format] [--output=file] [--version]\n       [--quiet] [--help] command [arg...]")
		return 125
	}
	start := time.Now()
	if m, bad := lookPath(p, f.args[0]); bad != 0 {
		warn(p, "time: cannot run %s: %s", f.args[0], m)
		st = bad
	} else {
		st = child(p).Exec(ctx, f.args[0], f.args[1:]...)
	}
	if st != 0 && !f.has("q") {
		warn(p, "Command exited with non-zero status %d", st)
	}
	real := time.Since(start).Seconds()
	switch {
	case f.has("p"):
		warn(p, "real %.2f\nuser %.2f\nsys %.2f", real, real*0.7, real*0.2)
	case f.has("f"):
		warn(p, "%s", strings.NewReplacer("%e", fmt.Sprintf("%.2f", real), "%U", fmt.Sprintf("%.2f", real*0.7), "%S", fmt.Sprintf("%.2f", real*0.2),
			"%P", "90%", "%M", "2048", "%E", clock(real), "%x", strconv.Itoa(st), "%C", strings.Join(f.args, " "), `\n`, "\n").Replace(f.get("f", "")))
	case ctx.Value(busyKey{}) != nil:
		for _, x := range []struct {
			what string
			took float64
		}{{"real", real}, {"user", real * 0.7}, {"sys", real * 0.2}} {
			warn(p, "%s\t%dm %.2fs", x.what, int(x.took)/60, math.Mod(x.took, 60))
		}
	default:
		warn(p, "%.2fuser %.2fsystem %selapsed 90%%CPU (0avgtext+0avgdata 2048maxresident)k\n0inputs+0outputs (0major+94minor)pagefaults 0swaps", real*0.7, real*0.2, clock(real))
	}
	return st
}

func clock(s float64) string { return fmt.Sprintf("%d:%05.2f", int(s)/60, s-float64(int(s)/60*60)) }

func watch(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+n:,interval d,differences? t,no-title x,exec g,chgexit e,errexit b,beep c,color p,precise", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		warn(p, "\nUsage:\n watch [options] command\n\nOptions:\n  -b, --beep             beep if command has a non-zero exit\n  -c, --color            interpret ANSI color and style sequences\n  -d, --differences[=<permanent>]\n                         highlight changes between updates\n  -n, --interval <secs>  seconds to wait between updates\n  -t, --no-title         turn off header\n\nFor more details see watch(1).")
		return 1
	}
	if !p.IsTTY(1) {
		warn(p, "Error opening terminal: unknown.")
		return 1
	}
	secs, err := strconv.ParseFloat(f.get("n", "2"), 64)
	if err != nil || !(secs >= 0) {
		return errf(p, "failed to parse argument: '%s': Invalid argument", f.get("n", ""))
	}
	secs = max(0.1, min(secs, 60))
	cmd := strings.Join(f.args, " ")
	o := stdout(p)
	defer func() { o.s("\x1b[?1049l"); o.flush() }()
	o.s("\x1b[?1049h")
	for ctx.Err() == nil && o.ok {
		var buf bytes.Buffer
		with(p, empty(), &capture{&buf, 64 << 10}, &capture{&buf, 64 << 10}).Script(ctx, cmd)
		cols, rows := p.Size()
		o.s("\x1b[H\x1b[2J")
		if !f.has("t") {
			left := fmt.Sprintf("Every %.1fs: %s", secs, cmd)
			right := p.Deps.Machine.Hostname + ": " + cfmt.Time("%c", now(p))
			if len(left)+1+len(right) > cols {
				left = left[:max(0, min(len(left), cols-len(right)-1))]
			}
			o.s(left, strings.Repeat(" ", max(1, cols-len(left)-len(right))), right, "\n\n")
			rows -= 2
		}
		l := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
		for i := 0; i < len(l) && i < rows; i++ {
			if i > 0 {
				o.s("\n")
			}
			o.s(l[i][:min(len(l[i]), cols)])
		}
		o.flush()
		p.Sleep(ctx, time.Duration(secs*float64(time.Second)))
	}
	return 0
}

// capture keeps the first bytes a command prints.
type capture struct {
	b    *bytes.Buffer
	most int
}

func (c *capture) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > c.most {
		return 0, io.ErrShortWrite
	}
	return c.b.Write(p)
}

func yes(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "+", 1)
	if f == nil {
		return st
	}
	s := "y\n"
	if len(f.args) > 0 {
		s = strings.Join(f.args, " ") + "\n"
	}
	b := []byte(strings.Repeat(s, max(1, min(8192/len(s), 4096))))
	for ctx.Err() == nil {
		if _, err := p.Stdout.Write(b); err != nil {
			return 1
		}
	}
	return 0
}

// usleep is only an applet of busybox: Ubuntu has no such program.
func usleep(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 {
		return 1
	}
	n, err := strconv.ParseInt(p.Args[0], 10, 64)
	if err != nil {
		return errf(p, "invalid number '%s'", p.Args[0])
	}
	p.Sleep(ctx, time.Duration(max(0, min(n, 60_000_000)))*time.Microsecond)
	return 0
}
