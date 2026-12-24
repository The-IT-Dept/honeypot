package sys

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(screenCmd, "screen")
	bin(tmux, "tmux")
	bin(sshpass, "sshpass")
	bin(rsync, "rsync")
	bin(nvidiaTool, "nvidia-bug-report.sh", "nvidia-debugdump", "nvidia-modprobe", "nvidia-persistenced", "nvidia-cuda-mps-control")
}

// background runs something whose output nobody sees, and which goes on when the command that started it has returned.
// The channel is closed when it is over.
func background(p *shell.Proc, run func(context.Context, *shell.Proc)) <-chan struct{} {
	q := *p
	q.Stdin, q.Stdout, q.Stderr = strings.NewReader(""), io.Discard, io.Discard
	over := make(chan struct{})
	if _, ok := box.Detach(p.Sess, func(ctx context.Context) {
		defer close(over)
		run(ctx, &q)
	}); !ok {
		close(over)
	}
	select { // what a quick one does shows to the next command, as it would
	case <-over:
	case <-time.After(150 * time.Millisecond):
	}
	return over
}

// detached is a session of screen or tmux that the attacker left running.
type detached struct {
	Tool, Name string
	PID        int
	At         int64
}

func sessions(p *shell.Proc) []detached {
	var l []detached
	load(p, "mux", &l)
	alive := map[int]bool{}
	for _, x := range p.Procs.List() {
		alive[x.PID] = true
	}
	return slices.DeleteFunc(l, func(d detached) bool { return !alive[d.PID] })
}

// detach starts a session in the background. It is there for as long as its command goes on, or a program that it left
// running.
func detach(p *shell.Proc, tool, name, args string, run func(context.Context, *shell.Proc)) {
	l := sessions(p)
	if len(l) >= 64 {
		return
	}
	since := p.Now()
	pid := p.Procs.Add(shell.Process{PPID: 1, User: p.User.Name, TTY: "?", Stat: "Ss", Start: since, VSZ: 9360, RSS: 3204, Args: clip(args, 1024)})
	store(p, "mux", append(l, detached{tool, clip(name, 100), pid, since.Unix()}))
	if run == nil {
		p.Procs.Add(shell.Process{PPID: pid, User: p.User.Name, TTY: "pts/1", Stat: "Ss+", Start: since, VSZ: 11148, RSS: 5376, Args: "-bash"})
		return
	}
	background(p, func(ctx context.Context, q *shell.Proc) {
		q.PID = pid
		run(ctx, q)
		if ctx.Err() == nil && !box.Busy(p.Procs.List(), since) {
			world.Reap(p.Sys, pid)
		}
	})
}

func endSessions(p *shell.Proc, match func(detached) bool) (n int) {
	l := sessions(p)
	for _, d := range l {
		if match(d) {
			args := ""
			for _, x := range p.Procs.List() {
				if x.PID == d.PID {
					args = x.Args
				}
			}
			for _, x := range p.Procs.List() { // the engine gives a program that was brought to init, but it dies with its terminal
				if hog(p, x) && x.Start.Unix() >= d.At && strings.Contains(args, x.Args) {
					world.Reap(p.Sys, x.PID)
				}
			}
			world.Reap(p.Sys, d.PID)
			n++
		}
	}
	store(p, "mux", slices.DeleteFunc(l, match))
	return n
}

func screenCmd(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+d,D m S: r R x X v,version U a A L h: s: T: t: c: q p: e: i O", slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return a == "-ls" || a == "-list" || a == "-wipe" }))
	dir := "/run/screen/S-" + p.User.Name
	name := o.get("S", "")
	if slices.Contains(p.Args, "-ls") || slices.Contains(p.Args, "-list") || slices.Contains(p.Args, "-wipe") {
		l := slices.DeleteFunc(sessions(p), func(d detached) bool { return d.Tool != "screen" })
		if len(l) == 0 {
			put(p, "No Sockets found in "+dir+".\n\n")
			return 1
		}
		put(p, plural(len(l), "There is a screen on:\n", "There are screens on:\n"))
		for _, d := range l {
			say(p, "\t%d.%s\t(%s)\t(Detached)\n", d.PID, d.Name, time.Unix(d.At, 0).UTC().Format("01/02/2006 03:04:05 PM"))
		}
		say(p, "%d Socket%s in %s.\n", len(l), plural(len(l), "", "s"), dir)
		return 0
	}
	switch {
	case bad != "":
		put(p, "Use: screen [-opts] [cmd [args]]\n or: screen -r [host.tty]\n\nError: Unknown option "+strings.TrimPrefix(bad, "-")+"\n")
		return 1
	case o.has("v"):
		put(p, "Screen version 4.09.01 (GNU) 20-Aug-23\n")
		return 0
	case o.has("X"):
		if endSessions(p, func(d detached) bool {
			return d.Tool == "screen" && slices.Contains(o.args, "quit") && (name == "" || d.Name == name || fmt.Sprint(d.PID) == name || fmt.Sprintf("%d.%s", d.PID, d.Name) == name)
		}) == 0 {
			put(p, "No screen session found.\n")
			return 1
		}
		return 0
	case o.has("m") && o.has("d"):
		var run func(context.Context, *shell.Proc)
		if len(o.args) > 0 {
			run = func(ctx context.Context, q *shell.Proc) { q.Exec(ctx, o.args[0], o.args[1:]...) }
		}
		detach(p, "screen", pick(name == "", hostName(p), name), "SCREEN "+strings.Join(p.Args, " "), run)
		return 0
	case o.has("r", "R", "x"):
		l := sessions(p)
		if !slices.ContainsFunc(l, func(d detached) bool {
			return d.Tool == "screen" && (len(o.args) == 0 || strings.Contains(fmt.Sprintf("%d.%s", d.PID, d.Name), o.args[0]))
		}) {
			put(p, pick(len(o.args) == 0, "There is no screen to be resumed.\n", "There is no screen to be resumed matching "+clip(append(o.args, "")[0], 200)+".\n"))
			return 1
		}
	}
	if !p.IsTTY(0) {
		put(p, "Must be connected to a terminal.\n")
		return 1
	}
	put(p, "\x1b[H\x1b[J")
	cmd := []string{"bash"}
	if len(o.args) > 0 && !o.has("r", "R", "x") {
		cmd = o.args
	}
	p.Exec(ctx, cmd[0], cmd[1:]...)
	put(p, "[screen is terminating]\n")
	return 0
}

func tmux(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+2 u l v V c: f: L: S:", p.Args)
	switch {
	case bad != "":
		warn(p, "tmux: unknown option -- %s\nusage: tmux [-2CDlNuVv] [-c shell-command] [-f file] [-L socket-name]\n            [-S socket-path] [-T features] [command [flags]]", strings.TrimLeft(bad, "-"))
		return 1
	case o.has("V"):
		put(p, "tmux 3.4\n")
		return 0
	}
	verb := "new-session"
	if len(o.args) > 0 {
		verb, o.args = o.args[0], o.args[1:]
	}
	c, _ := getopt("+d A D P s: n: t: c: x: y: F: e: X a l k b h v p: S: E", o.args)
	target, _, _ := strings.Cut(c.get("t", ""), ":")
	of := func(d detached) bool { return d.Tool == "tmux" && (target == "" || d.Name == target) }
	l := sessions(p)
	have := slices.ContainsFunc(l, of)
	socket := fmt.Sprintf("no server running on /tmp/tmux-%d/default", p.User.UID)
	line := strings.Join(c.args, " ")
	switch verb {
	case "new-session", "new", "new-window", "neww":
		var run func(context.Context, *shell.Proc)
		if line != "" {
			run = func(ctx context.Context, q *shell.Proc) { q.Script(ctx, line) }
		}
		name := c.get("s", fmt.Sprint(len(l)))
		if verb[3] == '-' && c.has("s") && slices.ContainsFunc(l, func(d detached) bool { return d.Tool == "tmux" && d.Name == name }) {
			warn(p, "duplicate session: %s", clip(name, 200))
			return 1
		}
		if c.has("d") || strings.HasPrefix(verb, "new-w") || verb == "neww" {
			detach(p, "tmux", name, "tmux "+strings.Join(p.Args, " "), run)
			return 0
		}
	case "ls", "list-sessions":
		if !have {
			warn(p, "%s", socket)
			return 1
		}
		for _, d := range l {
			if d.Tool == "tmux" {
				say(p, "%s: 1 windows (created %s)\n", d.Name, time.Unix(d.At, 0).UTC().Format(time.ANSIC))
			}
		}
		return 0
	case "send-keys", "send":
		if !have {
			warn(p, "%s", pick(len(l) == 0, socket, "can't find pane: "+clip(target, 200)))
			return 1
		}
		if n := len(c.args); n > 0 && (c.args[n-1] == "Enter" || c.args[n-1] == "C-m") {
			line = strings.Join(c.args[:n-1], " ")
		}
		background(p, func(ctx context.Context, q *shell.Proc) { q.Script(ctx, line) })
		return 0
	case "kill-session", "kill-server":
		if verb == "kill-server" {
			target = ""
		}
		if endSessions(p, of) == 0 {
			warn(p, "%s", pick(len(l) == 0, socket, "can't find session: "+clip(target, 200)))
			return 1
		}
		return 0
	case "attach", "attach-session", "a", "at":
		if !have {
			warn(p, "%s", pick(target == "", "no sessions", "can't find session: "+clip(target, 200)))
			return 1
		}
	case "has-session", "has":
		if !have {
			warn(p, "%s", pick(len(l) == 0, socket, "can't find session: "+clip(target, 200)))
			return 1
		}
		return 0
	case "kill-window", "kill-pane", "set", "set-option", "capture-pane", "capturep", "list-windows", "lsw", "source-file", "split-window", "splitw", "detach", "rename-session":
		return 0
	default:
		warn(p, "unknown command: %s", clip(verb, 200))
		return 1
	}
	if !p.IsTTY(0) {
		warn(p, "open terminal failed: not a terminal")
		return 1
	}
	put(p, "\x1b[H\x1b[J")
	if line != "" {
		p.Script(ctx, line)
	} else {
		p.Exec(ctx, "bash")
	}
	put(p, "[exited]\n")
	return 0
}

// sshpass is how worms spread by hand: the password is worth more than the connection.
func sshpass(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+p: f: d: e P: v h V", p.Args)
	if bad != "" || len(o.args) == 0 {
		put(p, "Usage: sshpass [-f|-d|-p|-e] [-hV] command parameters\n   -f filename   Take password to use from file\n   -d number     Use number as file descriptor for getting password\n   -p password   Provide password as argument (security unwise)\n   -e            Password is passed as env-var \"SSHPASS\"\n   With no parameters - password will be taken from stdin\n\n   -P prompt     Which string should sshpass search for to detect a password prompt\n   -v            Be verbose about what you're doing\n   -h            Show help (this screen)\n   -V            Print version information\nAt most one of -f, -d, -p or -e should be used\n")
		return pick(bad != "", 1, 0)
	}
	pw := o.get("p", "")
	if o.has("e") {
		pw = p.Getenv("SSHPASS")
	}
	if f := o.get("f", ""); f != "" {
		b, err := p.FS.ReadFile(p.Path(f))
		if err != nil {
			warn(p, "SSHPASS: Failed to open password file \"%s\": No such file or directory", clip(f, 300))
			return 3
		}
		pw, _, _ = strings.Cut(string(b[:min(len(b), 4096)]), "\n")
	}
	user, host := p.User.Name, ""
	for _, a := range o.args[1:] {
		if u, h, ok := strings.Cut(a, "@"); ok && !strings.HasPrefix(a, "-") {
			user = u
			host, _, _ = strings.Cut(h, ":")
			break
		}
	}
	tag(p, "worm")
	record(p, event.Event{Kind: event.Login, User: user, Password: clip(pw, 1024), Host: clip(host, 255), Data: map[string]any{"accepted": false, "tool": "sshpass"}})
	st := p.Exec(ctx, o.args[0], o.args[1:]...)
	return pick(st == 255 && host != "" && locatable(p, host), 5, st)
}

// locatable reports whether host is this machine or a neighbour, which answer and turn the password down.
func locatable(p *shell.Proc, host string) bool {
	a, ok := lookup(p, host)
	return ok && (locate(p, a) == here || locate(p, a) == neighbour)
}

func rsync(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("v,verbose q a,archive r,recursive l t p o g D z,compress h,human-readable n,dry-run u,update P progress partial delete e:,rsh exclude: include: bwlimit: remove-source-files stats i c x H A X R W S info: rsync-path: port: timeout: V,version no-owner no-group", p.Args)
	switch {
	case bad != "":
		warn(p, "rsync: %s: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1782) [client=3.2.7]", bad)
		return 1
	case o.has("V"):
		put(p, "rsync  version 3.2.7  protocol version 31\nCopyright (C) 1996-2022 by Andrew Tridgell, Wayne Davison, and others.\nWeb site: https://rsync.samba.org/\n")
		return 0
	case len(o.args) < 2:
		put(p, "rsync  version 3.2.7  protocol version 31\n\nUsage: rsync [OPTION]... SRC [SRC]... DEST\n  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n\nPlease see the rsync(1) and rsyncd.conf(5) manpages for full documentation.\nrsync error: syntax or usage error (code 1) at main.c(1782) [client=3.2.7]\n")
		return 1
	}
	for _, a := range o.args {
		host, _, remote := strings.Cut(strings.TrimPrefix(a, "rsync://"), ":")
		if !remote && !strings.HasPrefix(a, "rsync://") || strings.Contains(host, "/") && !strings.HasPrefix(a, "rsync://") {
			continue
		}
		host, _, _ = strings.Cut(host[strings.LastIndexByte(host, '@')+1:], "/")
		host = clip(host, 255)
		connectEvent(p, "rsync", host, 22)
		_, e := reach(ctx, p, host, 22, 0)
		if e == noName {
			warn(p, "ssh: Could not resolve hostname %s: %s", host, unresolved(p, host))
		} else {
			warn(p, "ssh: connect to host %s port 22: %s", host, pick(e == fine, refused, e))
		}
		warn(p, "rsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]")
		return 255
	}
	if o.has("n") {
		return 0
	}
	if o.has("v") {
		put(p, "sending incremental file list\n")
	}
	return p.Exec(ctx, "cp", append([]string{"-a", "--"}, o.args...)...)
}

// nvidiaTool answers for the driver's small helpers.
func nvidiaTool(ctx context.Context, p *shell.Proc) int {
	v := p.Deps.Machine.Versions.Driver
	switch name := self(p); name {
	case "nvidia-bug-report.sh":
		if !root(p) {
			put(p, "ERROR: Please run "+name+" as root.\n")
			return 1
		}
		put(p, "\nnvidia-bug-report.sh will now collect information about your\nsystem and create the file 'nvidia-bug-report.log.gz' in the current\ndirectory.  It may take several seconds to run.\n\nRunning nvidia-bug-report.sh...")
		if !pause(ctx, p, 6*time.Second) {
			return 130
		}
		put(p, " complete.\n\n")
	case "nvidia-debugdump":
		if slices.Contains(p.Args, "-l") || slices.Contains(p.Args, "--list") {
			say(p, "Found %d NVIDIA devices\n", len(p.Deps.Machine.GPUs))
			for _, g := range p.Deps.Machine.GPUs {
				say(p, "\tDevice ID:              %d\n\tDevice name:            %s\n\tGPU internal ID:        %s\n\n", g.Index, p.Deps.Machine.GPUName, g.UUID)
			}
		}
	default:
		if len(p.Args) > 0 && (p.Args[0] == "--version" || p.Args[0] == "-v" && name != "nvidia-cuda-mps-control") {
			say(p, "%s:  version %s\n", name, v)
		}
	}
	return 0
}
