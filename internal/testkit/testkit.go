// Package testkit builds the dependencies a service or command needs in a test.
package testkit

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Now is the time tests run at.
var Now = time.Date(2026, 12, 24, 3, 4, 5, 0, time.UTC)

// Nobody waits two minutes for a test.
func init() { names.SynAfter, names.LookAfter = 3*time.Second, 300*time.Millisecond }

// Deps returns dependencies over a B300 machine whose events go to the returned memory. Call bus.Close through the
// returned function before reading the events.
func Deps() (svc.Deps, *event.Memory, func()) {
	mem := &event.Memory{}
	bus := event.NewBus("test", mem)
	m := identity.New(identity.Seed("testkit"), "b300", netip.MustParseAddr("203.0.113.10"), Now.Add(-48*time.Hour))
	d := svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, Now), 16), Bus: bus, Quarantine: &quarantine.Store{},
		TLS: &certs.SelfSigned{Default: m.FQDN()}, Log: slog.New(slog.DiscardHandler), Zones: []string{"example.test"},
		Options: map[string]string{}, Access: access.New(access.Options{}), Budget: budget.New(budget.Options{})}
	bus.Aside = d.Budget.Turns().Aside
	d.Quarantine.Aside = bus.Aside
	world.WatchKeys(m, d.Homes, d.Access)
	return d, mem, bus.Close
}

// Run runs one registered command without the shell engine: Run("nvidia-smi", "", "-L"). It is logged in as root.
func Run(name, stdin string, args ...string) (stdout, stderr string, status int) {
	d, _, stop := Deps()
	defer stop()
	return RunWith(d, "root", name, stdin, args...)
}

// RunWith is Run with your own dependencies, so files stay between calls, and any user.
func RunWith(d svc.Deps, user, name, stdin string, args ...string) (stdout, stderr string, status int) {
	e, ok := shell.Lookup(name)
	if !ok {
		return "", "no command " + name, 127
	}
	src := netip.MustParseAddrPort("198.51.100.7:40000")
	u := shell.User{Name: user, Home: "/root", Shell: "/bin/bash", Groups: []string{"root"}}
	if user != "root" {
		u = shell.User{Name: user, UID: 1000, GID: 1000, Home: "/home/" + user, Shell: "/bin/bash", Groups: []string{user, "sudo", "docker"}}
	}
	now := func() time.Time { return Now }
	fs := d.Homes.For(src.Addr().String()).As(u.UID, u.GID)
	fs.Now = now
	sys := &shell.Sys{Deps: d, Sess: svc.NewSession(d.Bus, "ssh", src, 22), User: u, FS: fs, Start: Now, TTY: "pts/0", Now: now}
	sys.Procs = shell.NewProcs(shell.BaseProcesses(sys))
	env := map[string]string{"HOME": u.Home, "USER": u.Name, "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
	var out, errb bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := &shell.Proc{Sys: sys, Name: name, Args: args, Dir: u.Home, Stdin: strings.NewReader(stdin),
		Stdout: limited{&out}, Stderr: limited{&errb}, Getenv: func(k string) string { return env[k] },
		Environ: func() []string {
			var l []string
			for k, v := range env {
				l = append(l, k+"="+v)
			}
			return l
		}}
	status = e.Run(ctx, p)
	return out.String(), errb.String(), status
}

// limited stops a runaway command, as the real output limit does.
type limited struct{ b *bytes.Buffer }

func (l limited) Write(p []byte) (int, error) {
	if l.b.Len() > 4<<20 {
		return 0, io.ErrShortWrite
	}
	return l.b.Write(p)
}
