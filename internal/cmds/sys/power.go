package sys

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// powerCmd is the old commands that are systemctl by another name. Nothing goes down unless every word is understood.
func powerCmd(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	spec, most := "help halt p,poweroff reboot f,force w,wtmp-only d,no-wtmp no-wall", 1
	switch name {
	case "init", "telinit":
		spec = "help no-wall"
	case "runlevel":
		spec, most = "help", 0
	case "shutdown":
		spec, most = "help H,halt P,poweroff r,reboot h k no-wall c show", 1000
	}
	o, bad := getopt(spec, p.Args)
	switch {
	case o.has("help"):
		put(p, usage(p, "usage: "+name+" [--help] [--no-wall]"+map[string]string{"init": " 0|1|2|3|4|5|6|s|q|u", "telinit": " 0|1|2|3|4|5|6|s|q|u", "runlevel": "", "shutdown": " [-h|-P|-r|-H|-k|-c|--show] [TIME] [WALL...]"}[name]+"\n"))
		return 0
	case strings.HasPrefix(bad, "--"):
		return fail(p, 1, "unrecognized option '%s'", clip(bad, 200))
	case bad != "":
		return fail(p, 1, "invalid option -- '%s'", bad[1:])
	case len(o.args) > most:
		warn(p, "Too many arguments.")
		return 1
	}
	off := name == "poweroff" || name == "halt"
	switch name {
	case "runlevel":
		put(p, "N 5\n")
		return 0
	case "init", "telinit":
		if len(o.args) == 0 {
			return fail(p, 1, "required argument missing.")
		}
		switch l := o.args[0]; {
		case len(l) != 1 || !strings.Contains("0123456sSqQuU", l):
			warn(p, "Unknown command '%s'.", clip(l, 200))
			return 1
		case l != "0" && l != "6":
			if !root(p) {
				warn(p, "Failed to %s: Interactive authentication required.", pick(strings.Contains("qQ", l), "reload daemon", "start unit"))
				return 1
			}
			return 0
		}
		off = o.args[0] == "0"
	case "shutdown":
		switch {
		case o.has("c"):
			planned.set(p.Deps, sourceOf(p), nil)
			return 0
		case o.has("show"):
			return 0
		}
		off = !o.has("r")
		when := "+1"
		if len(o.args) > 0 {
			when = o.args[0]
		}
		if when != "now" && when != "+0" && !o.has("k") && root(p) {
			var at time.Time
			if n, err := strconv.Atoi(strings.TrimPrefix(when, "+")); err == nil && n >= 0 && n < 1e6 {
				at = p.Now().UTC().Add(time.Duration(n) * time.Minute)
			} else if t, err := time.Parse("15:04", when); err == nil {
				at = p.Now().UTC().Truncate(24 * time.Hour).Add(time.Duration(t.Hour()*60+t.Minute()) * time.Minute)
				if at.Before(p.Now()) {
					at = at.Add(24 * time.Hour)
				}
			} else {
				warn(p, "Failed to parse time specification: %s", clip(when, 100))
				return 1
			}
			record(p, event.Event{Kind: Power, Command: typed(p), Data: map[string]any{"at": at.Format(time.RFC3339)}})
			warn(p, "%s scheduled for %s, use 'shutdown -c' to cancel.", pick(off, "Shutdown", "Reboot"), at.Format("Mon 2006-01-02 15:04:05 MST"))
			d, src := box.Outside(p.Deps), sourceOf(p)
			planned.set(d, src, time.AfterFunc(at.Sub(p.Now()), func() { takeDown(d, src, off) }))
			return 0
		}
		if o.has("k") {
			return 0
		}
	default:
		if o.has("w") {
			return 0
		}
		off = o.has("p", "halt") || off && !o.has("reboot")
	}
	return power(ctx, p, off)
}

// power records the order, and takes the machine down as the visitor sees it: every connection drops, and nothing
// answers until it has started again. A machine that is turned off comes back too, once somebody has pressed the button.
func power(ctx context.Context, p *shell.Proc, off bool) int {
	if !root(p) {
		warn(p, "Failed to set wall message, ignoring: Interactive authentication required.\nCall to %s failed: Interactive authentication required.", pick(off, "PowerOff", "Reboot"))
		return 1
	}
	record(p, event.Event{Kind: Power, Command: typed(p), Data: map[string]any{"starts": survivors(p)}})
	if p.IsTTY(1) {
		say(p, "\nBroadcast message from root@%s on %s (%s):\n\nThe system will %s now!\n\n", hostName(p), p.TTY, p.Now().UTC().Format("Mon 2006-01-02 15:04:05 MST"), pick(off, "power off", "reboot"))
	}
	pause(ctx, p, 600*time.Millisecond)
	takeDown(box.Outside(p.Deps), sourceOf(p), off)
	return 0
}

// The parts of a restart: the machine answers again some time after its kernel began.
const servesAfter = 62 * time.Second

func takeDown(d svc.Deps, src netip.Addr, off bool) {
	planned.set(d, src, nil)
	now, seed := time.Now(), d.Machine.Seed
	away := world.RestartTook + servesAfter + time.Duration(seed.Int("away/"+shell.HomeKey(src), 9000))*time.Millisecond
	if off {
		away += 11*time.Minute + time.Duration(seed.Int("off/"+shell.HomeKey(src), 500))*time.Second
	}
	d.TakeDown(src, now.Add(away))
	box.Restart(d, src, now, now.Add(away-servesAfter).UTC().Truncate(time.Second), "dmesg", "links", "modules", "mounts", "mux", "nft", "nvsmi")
}

// plans are the restarts that sources have asked for at a later time.
type plans struct {
	sync.Mutex
	m map[plan]*time.Timer
}

type plan struct {
	homes  any
	source string
}

var planned = plans{m: map[plan]*time.Timer{}}

const maxPlans = 1000

// set puts t in the place of the source's plan, or only calls that off.
func (l *plans) set(d svc.Deps, src netip.Addr, t *time.Timer) {
	k := plan{box.Outside(d).Homes, shell.HomeKey(src)}
	l.Lock()
	defer l.Unlock()
	if old := l.m[k]; old != nil {
		old.Stop()
		delete(l.m, k)
	}
	if t != nil && len(l.m) >= maxPlans {
		t.Stop()
	} else if t != nil {
		l.m[k] = t
	}
}

// own are the units that the visitor made or changed and that systemd starts by itself.
func own(p *shell.Proc) (l []unit) {
	st := loadUnits(p)
	const dir = "/etc/systemd/system/"
	seen := map[string]bool{}
	wants, _ := rootFS(p).ReadDir(dir)
	for _, w := range wants {
		if !strings.HasSuffix(w.Name, ".wants") {
			continue
		}
		links, _ := rootFS(p).ReadDir(dir + w.Name)
		for _, x := range links[:min(len(links), 100)] {
			name := strings.TrimSuffix(x.Name, ".service")
			u := findUnit(p, name, st)
			if x.Name != name && !seen[name] && u.found && u.base == nil && !u.oneshot && !u.masked && u.brought() {
				seen[name] = true
				l = append(l, u)
			}
		}
	}
	return l[:min(len(l), 20)]
}

// survivors is what will run again of the visitor's, for the record: this is what a restart is for.
func survivors(p *shell.Proc) []string {
	l := []string{}
	for _, u := range own(p) {
		l = append(l, u.name+".service: "+u.exec)
	}
	return l
}

// arrive brings the units in line with a new process table: those that were stopped are, and the visitor's own run.
func arrive(s *shell.Sys, booted bool) {
	p := &shell.Proc{Sys: s, Name: "systemd", Dir: "/"}
	endJobs(s.FS.Overlay())
	st := loadUnits(p)
	if booted {
		for n, x := range st {
			if x.Off, x.On, x.PID, x.Since = false, false, 0, 0; x.Masked {
				st[n] = x
			} else {
				delete(st, n)
			}
		}
		store(p, "units", st)
		for _, u := range own(p) {
			recordUnit(p, "boot", u)
			startUnit(context.Background(), p, u, st, false)
		}
		return
	}
	names := make([]string, 0, len(st))
	for n := range st {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		x, u := st[n], findUnit(p, n, st)
		switch {
		case x.Off && u.base != nil:
			world.Reap(s, u.base.PID)
		case x.On && u.found && !u.oneshot:
			if u.base != nil {
				world.Reap(s, u.base.PID)
			}
			if x.Sub != "" && !u.active && x.Sub != "running" {
				continue // it had ended
			}
			pretend(p, u, st)
			x.PID, x.Sub = st[n].PID, ""
			setUnit(p, st, n, x)
		}
	}
}

func init() {
	shell.OnArrive = append(shell.OnArrive, arrive)
	shell.Relaunch = func(s *shell.Sys, name string) {
		p := &shell.Proc{Sys: s, Name: "systemd", Dir: "/"}
		st := loadUnits(p)
		if u := findUnit(p, name, st); u.found && u.brought() && len(u.start) > 0 && st[name].On {
			if u.pid > 0 {
				world.Reap(s, u.pid)
			}
			launchUnit(context.Background(), p, u, st, false)
		}
	}
}
