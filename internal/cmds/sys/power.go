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

func powerCmd(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	off := name == "poweroff" || name == "halt"
	switch name {
	case "init", "telinit":
		if len(p.Args) == 0 {
			warn(p, "init: required argument missing.")
			return 1
		}
		if p.Args[0] != "0" && p.Args[0] != "6" {
			if !root(p) {
				warn(p, "Failed to set runlevel: Interactive authentication required.")
				return 1
			}
			return 0
		}
		off = p.Args[0] == "0"
	case "shutdown":
		o, bad := getopt("H,halt P,poweroff r,reboot h k c no-wall show help", p.Args)
		switch {
		case bad != "":
			return fail(p, 1, "invalid option -- '%s'", strings.TrimLeft(bad, "-"))
		case o.has("c"):
			planned.set(p.Deps, sourceOf(p), nil)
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
			if x.Name != name && !seen[name] && u.found && u.base == nil && !u.oneshot && !u.masked && u.exec != "" {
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
	st := loadUnits(p)
	if booted {
		for n, x := range st {
			if x.Off, x.On, x.PID, x.Since = false, false, 0, 0; x.Masked {
				st[n] = x
			} else {
				delete(st, n)
			}
		}
		for _, u := range own(p) {
			startUnit(p, u, st)
			recordUnit(p, "boot", u)
		}
		if len(st) > 0 || s.FS.Overlay().State("units") != nil {
			store(p, "units", st)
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
			since := x.Since
			startUnit(p, u, st)
			x = st[n]
			x.Since = since
			st[n] = x
		}
	}
	if len(st) > 0 {
		store(p, "units", st)
	}
}

func init() { shell.OnArrive = append(shell.OnArrive, arrive) }
