package sys

import (
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { shell.Bounce, shell.Ended = bounce, ended }

// bounce is what systemd does when a service that a client told to end has ended.
func bounce(d svc.Deps, s *svc.Session, unit string, after time.Duration, up func(pid int)) {
	p := &shell.Proc{Sys: shell.New(shell.Options{Deps: d, Sess: s, User: "root"}).Sys()}
	st := loadUnits(p)
	u := findUnit(p, unit, st)
	if !u.found || !u.active {
		return
	}
	stopUnit(p, u, st)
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
	was, now := st[name], unitState{Masked: st[name].Masked, Off: true, Since: p.Now().Unix()}
	now.over(p, u, x.PID, sig)
	clean := slices.Contains([]int{1, 2, 13, 15}, sig)
	if !clean {
		now.Sub, now.Result = "failed", "signal"
		logUnit(p, name, "", 0, "%s: Main process exited, %s", u.full(), now.Main.text(false))
		logUnit(p, name, "", 0, "%s: Failed with result 'signal'.", u.full())
	} else {
		logUnit(p, name, "", 0, "%s: Deactivated successfully.", u.full())
	}
	again := u.restart == "always" || slices.Contains([]string{"on-failure", "on-abort", "on-abnormal"}, u.restart) && !clean
	if again && p.Now().Unix()-was.Since > 10 {
		was.Quick = 0
	}
	if now.Again, now.Quick = was.Again+1, was.Quick+1; again && now.Quick > 5 {
		logUnit(p, name, "", 0, "%s: Start request repeated too quickly.", u.full())
		logUnit(p, name, "", 0, "Failed to start %s.", u.title())
		again = false
	}
	if setUnit(p, st, name, now); !again {
		return
	}
	time.AfterFunc(130*time.Millisecond, func() {
		st := loadUnits(p)
		if st[name] != now { // somebody was quicker
			return
		}
		logUnit(p, name, "", 0, "%s: Scheduled restart job, restart counter is at %d.", u.full(), now.Again)
		pretend(p, findUnit(p, name, st), st)
		up := st[name]
		up.Again, up.Quick = now.Again, now.Quick
		setUnit(p, st, name, up)
		logUnit(p, name, "", 0, "Started %s.", u.title())
	})
}
