package sys

import (
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { shell.Bounce = bounce }

// bounce is what systemd does when a service that a client told to end has ended.
func bounce(d svc.Deps, s *svc.Session, unit string, after time.Duration, up func(pid int)) {
	p := &shell.Proc{Sys: shell.New(shell.Options{Deps: d, Sess: s, User: "root"}).Sys()}
	st := loadUnits(p)
	u := findUnit(p, unit, st)
	if !u.found || !u.active {
		return
	}
	stopUnit(p, u, st)
	logUnit(p, u.name, "", 0, "%s: Deactivated successfully.", u.full())
	time.AfterFunc(after, func() {
		st := loadUnits(p)
		if u := findUnit(p, unit, st); !u.active { // or somebody was quicker
			logUnit(p, u.name, "", 0, "%s: Scheduled restart job, restart counter is at 1.", u.full())
			logUnit(p, u.name, "", 0, "Starting %s...", u.title())
			pretend(p, u, st)
			up(st[u.name].PID)
			logUnit(p, u.name, "", 0, "Started %s.", u.title())
		}
	})
}
