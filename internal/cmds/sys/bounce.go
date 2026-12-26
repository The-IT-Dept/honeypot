package sys

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { shell.Bounce, shell.Ended = bounce, ended }

// bounce is what systemd does when a service that a client told to end has ended, with that status.
func bounce(d svc.Deps, s *svc.Session, unit string, code int, after time.Duration, up func(pid int)) {
	p := &shell.Proc{Sys: shell.New(shell.Options{Deps: d, Sess: s, User: "root"}).Sys()}
	st := loadUnits(p)
	u := findUnit(p, unit, st)
	if !u.found || !u.active {
		return
	}
	if u.pid > 0 {
		world.Reap(p.Sys, u.pid)
	}
	now := unitState{Masked: st[u.name].Masked, Off: true, Since: p.Now().Unix()}
	now.over(p, u, u.pid, 0)
	now.Main.Code, now.Pre.Code = code, code
	comeBack(p, u, st, now, after, up)
}

// ended is what systemd does when somebody has killed a service of the machine's. Those that Ubuntu has started again
// are back in a moment: intruders kill cron to be rid of their rivals, and then give it their own jobs.
func ended(s *shell.Sys, x shell.Process, sig int) {
	p := &shell.Proc{Sys: s}
	st := loadUnits(p)
	name := ""
	for _, u := range world.Services(p.Deps.Machine, p.Deps.Bus) {
		if u.PID == x.PID && !st[u.Name].On || st[u.Name].On && st[u.Name].PID == x.PID {
			name = u.Name
		}
	}
	if name == "" {
		return
	}
	u := findUnit(p, name, st)
	now := unitState{Masked: st[name].Masked, Off: true, Since: p.Now().Unix()}
	now.over(p, u, x.PID, sig)
	comeBack(p, u, st, now, 130*time.Millisecond, nil)
}

// comeBack writes down how a service of the machine's ended, and starts it again after a while if its unit says so.
func comeBack(p *shell.Proc, u unit, st map[string]unitState, now unitState, after time.Duration, up func(pid int)) {
	name, was := u.name, st[u.name]
	clean := !now.Main.failed()
	if !clean {
		now.Sub, now.Result = "failed", pick(now.Main.Terminated, "signal", "exit-code")
		logUnit(p, name, "", 0, "%s: Main process exited, %s", u.full(), now.Main.text(false))
		logUnit(p, name, "", 0, "%s: Failed with result '%s'.", u.full(), now.Result)
	} else {
		logUnit(p, name, "", 0, "%s: Deactivated successfully.", u.full())
	}
	again := up != nil || u.restart == "always" || u.restart == "on-failure" && !clean || slices.Contains([]string{"on-abort", "on-abnormal"}, u.restart) && now.Main.Terminated && !clean
	now.Again, now.Quick, now.First = was.Again+1, was.Quick, was.First
	if again && !now.may(p.Now().Unix()) {
		logUnit(p, name, "", 0, "%s: Start request repeated too quickly.", u.full())
		logUnit(p, name, "", 0, "Failed to start %s.", u.title())
		again = false
	} else if again {
		now.Sub = "auto-restart"
	}
	if setUnit(p, st, name, now); !again {
		return
	}
	p.Sess.Go(func() {
		time.Sleep(after)
		st := loadUnits(p)
		if st[name] != now { // somebody was quicker
			return
		}
		logUnit(p, name, "", 0, "%s: Scheduled restart job, restart counter is at %d.", u.full(), now.Again)
		if slices.Contains(ready, name) {
			logUnit(p, name, "", 0, "Starting %s...", u.title())
		}
		pretend(p, findUnit(p, name, st), st)
		s := st[name]
		s.Again, s.Quick, s.First = now.Again, now.Quick, now.First
		if setUnit(p, st, name, s); up != nil {
			up(s.PID)
		}
		logUnit(p, name, "", 0, "Started %s.", u.title())
	})
}

// may counts a start at that time, and reports whether systemd still makes it: five are allowed in ten seconds.
func (s *unitState) may(now int64) bool {
	if now-s.First > 10 {
		s.First, s.Quick = now, 0
	}
	s.Quick++
	return s.Quick <= 5
}

// ready are the services that systemd waits for, as they tell it when they are up. It says that it starts them.
var ready = []string{"mysql", "docker", "containerd", "ssh", "nginx", "apache2", "postgresql@16-main", "redis-server", "rsyslog", "dbus", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-resolved", "systemd-timesyncd"}

// dropIns are the files that add to a unit's own.
func dropIns(p *shell.Proc, u unit) []string { return world.DropIns(p.FS.Overlay(), u.full()) }

// dropInText is what systemctl status has for them.
func dropInText(files []string) string {
	var b strings.Builder
	dir := ""
	for i, f := range files {
		switch {
		case path.Dir(f) != dir && i == 0:
			fmt.Fprintf(&b, "    Drop-In: %s\n             └─", path.Dir(f))
		case path.Dir(f) != dir:
			fmt.Fprintf(&b, "\n             %s\n             └─", path.Dir(f))
		default:
			b.WriteString(", ")
		}
		dir = path.Dir(f)
		b.WriteString(path.Base(f))
	}
	if dir != "" {
		b.WriteByte('\n')
	}
	return b.String()
}
