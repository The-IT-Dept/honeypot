// Package sys holds the commands that describe the machine and change it: hardware, processes, disks, services, the
// network, containers and packages. What they print comes from packages world and telemetry, so they agree with the
// files in /proc and with each other. None of them opens a connection: curl and wget ask Deps.Fetch, and everything else
// that would reach out is recorded and fails the way a filtered network does.
package sys

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Events this package adds to the shared kinds.
const (
	Service   event.Kind = "persistence.service" // Command is the action, Data["unit"], Data["exec"]
	Install   event.Kind = "package.install"     // Command is the line, Data["packages"]
	Container event.Kind = "container.run"       // Command is the line, Data["image"], Data["escape"]
	Firewall  event.Kind = "firewall.change"     // Command is the line
	Kill      event.Kind = "process.kill"        // Command is the line, Data["killed"]
	Module    event.Kind = "kernel.module"       // File is the module
	Power     event.Kind = "system.power"        // Command is reboot or the like
	Connect   event.Kind = "connect"             // the attacker tried to reach Host from the shell; Data["tool"], Data["port"]
)

func bin(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/bin/"+n, run)
	}
}

func sbin(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/sbin/"+n, run)
	}
}

// pause waits as a real program would. Tests replace it.
var pause = func(ctx context.Context, p *shell.Proc, d time.Duration) bool { return p.Sleep(ctx, d) }

// say writes to standard output, reporting whether anybody is still reading.
func say(p *shell.Proc, f string, a ...any) bool {
	if len(a) > 0 {
		f = fmt.Sprintf(f, a...)
	}
	_, err := io.WriteString(p.Stdout, f)
	return err == nil
}

// put writes text as it is.
func put(p *shell.Proc, s string) bool {
	_, err := io.WriteString(p.Stdout, s)
	return err == nil
}

// warn writes a line to standard error.
func warn(p *shell.Proc, f string, a ...any) { _, _ = fmt.Fprintf(p.Stderr, f+"\n", a...) }

// fail prints "name: message" and returns status.
func fail(p *shell.Proc, status int, f string, a ...any) int {
	warn(p, path.Base(p.Name)+": "+f, a...)
	return status
}

// record logs e for the session, if there is one.
func record(p *shell.Proc, e event.Event) {
	if p.Sess == nil {
		return
	}
	if e.User == "" {
		e.User = p.User.Name
	}
	p.Sess.Log(e)
}

func tag(p *shell.Proc, t string) {
	if p.Sess != nil {
		p.Sess.Tag(t)
	}
}

// typed is the command line as the attacker gave it.
func typed(p *shell.Proc) string {
	return strings.TrimSpace(path.Base(p.Name) + " " + strings.Join(p.Args, " "))
}

func root(p *shell.Proc) bool { return p.User.UID == 0 }

func self(p *shell.Proc) string { return path.Base(p.Name) }

// opts is a parsed command line: each option's key and value in order, then the operands.
type opts struct {
	seq  [][2]string
	args []string
}

func (o *opts) has(keys ...string) bool {
	return slices.ContainsFunc(o.seq, func(x [2]string) bool { return slices.Contains(keys, x[0]) })
}

// get returns the last value of key, or def.
func (o *opts) get(key, def string) string {
	for _, x := range o.seq {
		if x[0] == key {
			def = x[1]
		}
	}
	return def
}

func (o *opts) all(key string) (out []string) {
	for _, x := range o.seq {
		if x[0] == key {
			out = append(out, x[1])
		}
	}
	return out
}

// num is get for a number, clamped to [lo, hi].
func (o *opts) num(key string, def, lo, hi int) int {
	n, err := strconv.Atoi(o.get(key, strconv.Itoa(def)))
	if err != nil {
		return def
	}
	return min(hi, max(lo, n))
}

// getopt parses args. spec is a list such as "a,all o:,output n:": names of one option joined by commas, one letter for
// a short option, a colon after the first when it takes a value. The key is the first name. A leading "+" stops at the
// first operand. bad is the option that is not in the spec, or "" when all is well.
func getopt(spec string, args []string) (o *opts, bad string) {
	o = &opts{}
	stop := strings.HasPrefix(spec, "+")
	type def struct {
		key string
		val bool
	}
	short, long := map[string]def{}, map[string]def{}
	for _, s := range strings.Fields(strings.TrimPrefix(spec, "+")) {
		names := strings.Split(s, ",")
		d := def{strings.TrimSuffix(names[0], ":"), strings.HasSuffix(names[0], ":")}
		for _, n := range names {
			if n = strings.TrimSuffix(n, ":"); len(n) == 1 {
				short[n] = d
			} else {
				long[n] = d
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			o.args = append(o.args, args[i+1:]...)
			return o, ""
		case strings.HasPrefix(a, "--"):
			n, v, eq := strings.Cut(a[2:], "=")
			d, ok := long[n]
			if !ok {
				return o, a
			}
			if d.val && !eq {
				if i++; i >= len(args) {
					return o, a
				}
				v = args[i]
			}
			o.seq = append(o.seq, [2]string{d.key, v})
		case len(a) > 1 && a[0] == '-':
			for k := 1; k < len(a); k++ {
				d, ok := short[a[k:k+1]]
				if !ok {
					return o, "-" + a[k:k+1]
				}
				v := ""
				if d.val {
					if v = a[k+1:]; v == "" {
						if i++; i >= len(args) {
							return o, "-" + a[k:k+1]
						}
						v = args[i]
					}
					k = len(a)
				}
				o.seq = append(o.seq, [2]string{d.key, v})
			}
		default:
			if o.args = append(o.args, a); stop {
				o.args = append(o.args, args[i+1:]...)
				return o, ""
			}
		}
	}
	return o, ""
}

// parse is getopt with GNU's complaint. ok is false when the command is over.
func parse(p *shell.Proc, spec string) (*opts, bool) {
	o, bad := getopt(spec, p.Args)
	if bad == "" {
		return o, true
	}
	n := self(p)
	if strings.HasPrefix(bad, "--") {
		warn(p, "%s: unrecognized option '%s'", n, bad)
	} else {
		warn(p, "%s: invalid option -- '%s'", n, bad[1:])
	}
	warn(p, "Try '%s --help' for more information.", n)
	return nil, false
}

// rootFS is the attacker's files seen without permission checks, for state the machine itself keeps.
func rootFS(p *shell.Proc) *vfs.FS {
	r := *p.FS
	r.UID, r.GID = 0, 0
	return &r
}

const stateDir = "/run/systemd/propagate/"

// load reads what an earlier command of this source stored under key: firewall rules, service states and so on. They
// live in the source's own file system, so they last from one login to the next and count against its quota.
func load(p *shell.Proc, key string, v any) {
	if b, err := rootFS(p).ReadFile(stateDir + "." + key); err == nil {
		_ = json.Unmarshal(b, v)
	}
}

const maxState = 256 << 10

// store keeps v under key.
func store(p *shell.Proc, key string, v any) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > maxState {
		return
	}
	f := rootFS(p)
	_ = f.MkdirAll(stateDir, 0o755)
	_ = f.WriteFile(stateDir+"."+key, b, 0o600)
}

// screen runs a full-screen program: draw is called every interval until the user presses q or ctx ends.
func screen(ctx context.Context, p *shell.Proc, every time.Duration, draw func(cols, rows int) string) int {
	defer p.Terminal(true, false)()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in := p.Stdin
	p.Sess.Go(func() {
		defer cancel()
		b := make([]byte, 1)
		for ctx.Err() == nil {
			n, err := in.Read(b)
			if err != nil || n == 1 && (b[0] == 'q' || b[0] == 3) {
				return
			}
		}
	})
	put(p, "\x1b[?1049h\x1b[?25l")
	defer put(p, "\x1b[?25h\x1b[?1049l")
	for ctx.Err() == nil {
		s := strings.TrimSuffix(draw(p.Size()), "\n")
		if !put(p, "\x1b[H"+strings.ReplaceAll(s, "\n", "\x1b[K\r\n")+"\x1b[J") {
			return 1
		}
		if !p.Sleep(ctx, every) {
			break
		}
	}
	return 0
}

// clip cuts s to n columns.
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:max(0, n)])
	}
	return s
}

// human formats bytes the way lsblk, df and free do: one decimal under ten, rounded up, in powers of 1024.
func human(n int64) string {
	const units = "BKMGTPE"
	v, i := float64(n), 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return strconv.FormatInt(n, 10)
	}
	if v = ceil(v * 10); v < 100 {
		return fmt.Sprintf("%.1f%c", v/10, units[i])
	}
	return fmt.Sprintf("%.0f%c", ceil(v/10), units[i])
}

func ceil(f float64) float64 {
	if n := float64(int64(f)); n < f {
		return n + 1
	}
	return f
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func pick[T any](b bool, x, y T) T {
	if b {
		return x
	}
	return y
}

// ago is a duration as docker and kubectl words it: "13 days".
func ago(d time.Duration) string {
	switch h := int(d.Hours()); {
	case d < time.Second:
		return "Less than a second"
	case d < 2*time.Second:
		return "1 second"
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Minute:
		return "About a minute"
	case h < 1:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case h < 2:
		return "About an hour"
	case h < 48:
		return fmt.Sprintf("%d hours", h)
	case h < 24*14:
		return fmt.Sprintf("%d days", h/24)
	case h < 24*60:
		return fmt.Sprintf("%d weeks", h/24/7)
	default:
		return fmt.Sprintf("%d months", h/24/30)
	}
}

// readAll reads at most n bytes of r.
func readAll(r io.Reader, n int64) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, n))
	return b
}
