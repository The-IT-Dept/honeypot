package box

import (
	"net/netip"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// ServesAfter is how long after its kernel a machine answers again.
const ServesAfter = 62 * time.Second

// dockerAfter is how long after the kernel Docker has its containers running again.
const dockerAfter = 22 * time.Second

// Restart takes the machine that src sees down at now and starts it again at boot. Containers come back as their restart
// policy says. States named in lost are forgotten.
func Restart(d svc.Deps, src netip.Addr, now, boot time.Time, lost ...string) {
	d = Outside(d)
	files := d.Homes.For(shell.HomeKey(src))
	m := d.Seen(src).Machine
	if world.Clustered(m) {
		ChangeCluster(Home(d).Homes.For(shell.HomeKey(src)), func(c *Cluster) {
			if c.Boots == nil {
				c.Boots = map[string][2]int64{}
			}
			down := now.Unix()
			if was := c.Boots[m.Hostname]; now.Unix() > was[0] && now.Before(time.Unix(was[1], 0).Add(ServesAfter)) { // it is turned on again
				down = was[0]
			}
			c.Boots[m.Hostname] = [2]int64{down, boot.Unix()}
		})
	}
	for _, c := range OpenDocker(files).Containers(m) {
		if b := peek(d, src, c.ID); b != nil {
			b.Stop()
		}
	}
	changeVisits(files, func(l []Visit) []Visit {
		for i := range l {
			if l[i].Open() {
				l[i].Out = now.UTC()
			}
		}
		return l
	})
	ChangeDocker(files, func(r *Docker) {
		for _, c := range r.Containers(m) {
			ran := c.Finished.IsZero()
			delete(r.PIDs, c.ID)
			switch {
			case c.Restart == "always" || ran && c.Restart == "unless-stopped":
				r.Start(c.ID, boot.Add(dockerAfter))
			case ran:
				r.Stop(c.ID, now, Code(c, false))
			}
		}
	})
	unshare(d, src, files)
	shell.Restart(d, src, boot, lost...)
}

// arrive puts the containers in a new process table as the record has them.
func arrive(s *shell.Sys, _ bool) {
	src := s.Sess.Src.Addr()
	files, m := s.Deps.Homes.For(shell.HomeKey(src)), s.Deps.Machine
	changeVisits(files, func(l []Visit) []Visit { // nobody can still be here who came before the table was made
		for i := range l {
			if at := l[i].In.Add(5 * time.Minute); l[i].Open() && s.Now().Sub(l[i].In) > time.Minute {
				l[i].Out = at.UTC()
			}
		}
		return l
	})
	rec, own := OpenDocker(files), world.Containers(m)
	for _, c := range rec.Containers(m) {
		_, stopped := rec.Stopped[c.ID]
		i := slices.IndexFunc(own, func(x world.Container) bool { return x.ID == c.ID })
		if i >= 0 && !stopped && rec.Started[c.ID] == 0 {
			continue // as it always was
		}
		if i >= 0 {
			for _, x := range Family(s.Procs.List(), own[i]) {
				world.Reap(s, x.PID)
			}
		}
		if c.Finished.IsZero() {
			at := c.Started
			if at.IsZero() {
				at = c.Created
			}
			Began(s, src, c, false, at)
		}
	}
}

func init() { shell.OnArrive = append(shell.OnArrive, arrive) }
