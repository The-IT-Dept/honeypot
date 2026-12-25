package core

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	container "github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(which, "which")
	bin(whereis, "whereis")
	bin(logger, "logger")
	bin(wall, "wall")
	bin(mesg, "mesg")
	bin(writeCmd, "write")
}

func which(_ context.Context, p *shell.Proc) int {
	all, silent := false, false
	names := p.Args
	for len(names) > 0 && len(names[0]) > 1 && names[0][0] == '-' {
		a := names[0]
		names = names[1:]
		if a == "--" {
			break
		}
		for _, c := range a[1:] {
			switch c {
			case 'a':
				all = true
			case 's':
				silent = true
			default:
				warn(p, "Illegal option -%c\nUsage: /usr/bin/which [-as] args", c)
				return 2
			}
		}
	}
	status := 0
	if len(names) == 0 {
		return 1
	}
	for _, n := range names {
		found := false
		dirs := strings.Split(p.Getenv("PATH"), ":")
		if strings.Contains(n, "/") {
			dirs = []string{""}
		}
		for _, d := range dirs {
			f := n
			if d != "" {
				f = strings.TrimSuffix(d, "/") + "/" + n
			}
			if n == "" || !p.FS.CanExec(loc(p, f)) || isDir(p, f) {
				continue
			}
			if found = true; !silent {
				_, _ = io.WriteString(p.Stdout, f+"\n")
			}
			if !all {
				break
			}
		}
		if !found {
			status = 1
		}
	}
	return status
}

func whereis(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args {
		if len(a) > 1 && a[0] == '-' && !hasWord("--help --version", a) && strings.Trim(a[1:], "bmsulgBMSfhV") != "" {
			errf(p, "bad usage\nTry 'whereis --help' for more information.")
			return 1
		}
	}
	f, st := parse(p, "b m s u l g B: M: S:", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "not enough arguments")
		warn(p, "Try 'whereis --help' for more information.")
		return 1
	}
	for _, a := range f.args {
		n := path.Base(a)
		s := n + ":"
		if !f.has("m", "s") || f.has("b") {
			for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/etc/", "/usr/games/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/local/etc/", "/usr/local/lib/", "/usr/include/", "/opt/", "/snap/bin/"} {
				if _, err := p.FS.Stat(d + n); err == nil {
					s += " " + d + n
				}
			}
		}
		if !f.has("b", "s") || f.has("m") {
			for _, sec := range "185" {
				m := fmt.Sprintf("/usr/share/man/man%c/%s.%c.gz", sec, n, sec)
				if _, err := p.FS.Stat(m); err == nil {
					s += " " + m
				}
			}
		}
		_, _ = io.WriteString(p.Stdout, s+"\n")
	}
	return 0
}

func logger(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,udp e,skip-empty f:,file i,id? n:,server P:,port p:,priority s,stderr S:,size T,tcp t:,tag u:,socket ,journald?", 1)
	if f == nil {
		return st
	}
	who := f.get("t", p.User.Name)
	if f.has("i") {
		who = fmt.Sprintf("%s[%d]", who, pid(p))
	}
	var lines []world.LogLine
	size := 0
	add := func(s string) bool {
		if e, ok := world.SignedBy(p.Deps.Machine, f.get("t", ""), s); ok && len(lines) == 0 {
			p.Sess.Log(e)
		}
		lines = append(lines, world.LogLine{At: p.Now(), Unit: "user", Prog: f.get("t", p.User.Name), PID: pid(p), Text: s, Mute: !f.has("i")})
		if f.has("s") {
			warn(p, "<13>%s %s: %s", p.Now().UTC().Format("Jan _2 15:04:05"), who, s)
		}
		size += len(s)
		return len(lines) < 1000 && size < 64<<10
	}
	if len(f.args) > 0 && !f.has("f") {
		add(strings.Join(f.args, " "))
	} else {
		r, err := open(ctx, p, f.get("f", "-"))
		if err != nil {
			return errf(p, "file %s: %s", f.get("f", ""), errno(err))
		}
		l := newLines(ctx, r, nil)
		for s, _, ok := l.next(); ok && add(string(s)); s, _, ok = l.next() {
		}
	}
	container.Note(p.Deps, p.FS.Overlay(), lines...)
	return 0
}

func wall(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "g:,group n,nobanner t:,timeout", 1)
	if f == nil {
		return st
	}
	msg := strings.Join(f.args, " ")
	if len(f.args) == 0 || len(f.args) == 1 && isFile(p, f.args[0]) {
		b, err := slurpFile(ctx, p, append(f.args, "-")[0])
		if err != nil {
			return errf(p, "cannot open %s: %s", f.args[0], errno(err))
		}
		msg = strings.TrimSuffix(string(b[:min(len(b), 8<<10)]), "\n")
	}
	if p.TTY == "" { // nobody else is logged in to hear it
		return 0
	}
	var b strings.Builder
	if !f.has("n") {
		fmt.Fprintf(&b, "\r%80s\r\nBroadcast message from %s@%s (%s) (%s):\r\n%80s\r\n", "", p.User.Name, p.Deps.Machine.Hostname, p.TTY, now(p).Format("Mon Jan _2 15:04:05 2006"), "")
	}
	for _, l := range strings.Split(msg, "\n") {
		s, _ := cells(l, 0, 0, 1000)
		fmt.Fprintf(&b, "%-79s\r\n", s)
	}
	fmt.Fprintf(&b, "%80s\r\n", "")
	_, _ = io.WriteString(p.Stdout, b.String())
	return 0
}

func isFile(p *shell.Proc, name string) bool {
	i, err := p.FS.Stat(loc(p, name))
	return err == nil && i.Mode.IsRegular()
}

func mesg(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "v,verbose", 1)
	if f == nil {
		return st
	}
	if !p.IsTTY(0) && p.TTY == "" {
		return 2
	}
	if len(f.args) == 0 {
		_, _ = io.WriteString(p.Stdout, "is n\n")
		return 1
	}
	switch f.args[0] {
	case "y":
		return 0
	case "n":
		return 1
	}
	errf(p, "invalid argument: %s", f.args[0])
	return 2
}

func writeCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 || len(f.args) > 2 {
		warn(p, "Try 'write --help' for more information.")
		return 1
	}
	if u := f.args[0]; u != p.User.Name || p.TTY == "" {
		return errf(p, "%s is not logged in%s", u, map[bool]string{true: " on " + f.args[len(f.args)-1]}[len(f.args) > 1])
	}
	b, _ := slurp(ctx, p.Stdin)
	_, _ = fmt.Fprintf(p.Stdout, "\r\nMessage from %s@%s on %s at %s ...\r\n%sEOF\r\n", p.User.Name, p.Deps.Machine.Hostname, p.TTY, now(p).Format("15:04"), b[:min(len(b), 8<<10)])
	return 0
}
