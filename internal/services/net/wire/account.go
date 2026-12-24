package wire

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// daemons are the accounts that packages make for their services.
var daemons = map[string]struct {
	id         int
	name, home string
}{
	"postgres": {113, "PostgreSQL administrator,,,", "/var/lib/postgresql"},
	"mysql":    {114, "MySQL Server,,,", "/nonexistent"},
	"redis":    {115, "", "/var/lib/redis"},
}

// FS is the machine's file system as the client's source sees it, for root.
func FS(d svc.Deps, s *svc.Session) *vfs.FS { return d.Homes.For(shell.HomeKey(s.Src.Addr())).As(0, 0) }

// Known reports whether the machine has a user, as the client's source sees it. The domain of a mail address is left out.
func Known(d svc.Deps, s *svc.Session, user string) bool {
	user, _, _ = strings.Cut(user, "@")
	b, _ := FS(d, s).ReadFile("/etc/passwd")
	return user != "" && !strings.Contains(user, ":") && bytes.Contains(append([]byte("\n"), b...), []byte("\n"+user+":"))
}

// Daemon makes sure a service's account exists and returns it.
func Daemon(d svc.Deps, s *svc.Session, name string) shell.User {
	if a, ok := daemons[name]; ok {
		f := FS(d, s)
		if b, err := f.ReadFile("/etc/passwd"); err == nil && !bytes.Contains(b, []byte("\n"+name+":")) {
			_ = f.AppendFile("/etc/passwd", fmt.Appendf(nil, "%s:x:%d:%d:%s:%s:/bin/bash\n", name, a.id, a.id+1, a.name, a.home), 0o644)
			_ = f.AppendFile("/etc/group", fmt.Appendf(nil, "%s:x:%d:\n", name, a.id+1), 0o644)
			if name != "mysql" && f.MkdirAll(a.home, 0o755) == nil {
				_ = f.Chown(a.home, a.id, a.id+1)
			}
		}
	}
	return shell.Account(d, s.Src.Addr(), name)
}

// Output keeps the first Max bytes written to it. Past that, writes fail, which stops the command.
type Output struct {
	bytes.Buffer
	Max int
}

func (o *Output) Write(p []byte) (int, error) {
	if o.Len()+len(p) > o.Max {
		return 0, ErrTooBig
	}
	return o.Buffer.Write(p)
}

// Run runs an attacker's command in the pretend shell as user, and records the files it leaves. via says how it came.
func Run(ctx context.Context, d svc.Deps, s *svc.Session, user, via, cmd, stdin string) (stdout, stderr string, status int) {
	Daemon(d, s, user)
	out, errs := &Output{Max: 256 << 10}, &Output{Max: 16 << 10}
	sh := shell.New(shell.Options{Deps: d, Sess: s, User: user, Stdin: strings.NewReader(stdin), Stdout: out, Stderr: errs,
		OnCommand: func(e *event.Event) bool {
			if e.Data == nil {
				e.Data = map[string]any{}
			}
			e.Data["via"] = via
			return true
		}})
	status = sh.Run(ctx, cmd)
	return out.String(), errs.String(), status
}
