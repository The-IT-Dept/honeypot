package shell

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// A program that listens is meant to stay: a door that somebody comes back to, or a download that they fetch later. It
// costs next to nothing while nobody calls, so it goes on for longer than the rest of what a visitor leaves, and what
// ends it for a reason of the honeypot's own starts it again when they return.

const (
	servedLife = 12 * time.Hour // how long a login goes on that nobody is at but of whose programs one listens
	maxServed  = 64             // such logins
	servedEach = 4              // of one source
	serversKey = "servers"      // in the overlay
	maxServers = 16
)

// served counts those that have had leftLife and go on.
var served = struct {
	sync.Mutex
	all  int
	each map[string]int
}{each: map[string]int{}}

// longer is what happens at the end of leftLife, and of maxJobLife for a job of somebody who is still there: it says
// whether they get as much again, with something more of the processor. since is when it began.
func (s *Shell) longer(since time.Time) bool {
	if time.Since(since) >= servedLife || s.lim.acts.Load() == 0 && !serving(s.lim) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease == nil {
		k := HomeKey(s.sys.Sess.Src.Addr())
		served.Lock()
		defer served.Unlock()
		if served.all >= maxServed || served.each[k] >= servedEach {
			return false
		}
		served.all++
		served.each[k]++
		s.lease = sync.OnceFunc(func() {
			served.Lock()
			defer served.Unlock()
			served.all--
			if served.each[k]--; served.each[k] == 0 {
				delete(served.each, k)
			}
		})
	}
	s.lim.extra.Add(int64(aloneWork))
	if s.lim.alone.Load() != 0 {
		s.lim.alone.Add(int64(aloneWork))
	}
	return true
}

// Server is a program of the visitor's that listens.
type Server struct {
	Args      []string
	Dir, User string
	Out       string `json:",omitempty"` // the file that its output goes to
	Unit      string `json:",omitempty"` // of systemd's
	Port      uint16
	Late      bool `json:",omitempty"` // it has been stopped here, but not for them
}

func (s *Sys) servers(change func([]Server) []Server) {
	o := s.overlay()
	served.Lock() // it guards the records too
	defer served.Unlock()
	var l []Server
	_ = json.Unmarshal(o.State(serversKey), &l)
	if l = change(l); len(l) == 0 {
		o.SetState(serversKey, nil)
		return
	}
	b, _ := json.Marshal(l[max(0, len(l)-maxServers):])
	o.SetState(serversKey, b)
}

// recorded keeps that p listens on a port until what it returns is called.
func (p *Proc) recorded(port uint16) (gone func()) {
	p.Procs.mu.Lock()
	x := p.Procs.running[p.PID]
	p.Procs.mu.Unlock()
	if x == nil || p.first().bare || port == 0 {
		return func() {}
	}
	x.mu.Lock()
	r := Server{Args: x.about.args, Dir: x.about.dir, User: p.User.Name, Out: x.about.fds[1], Unit: x.unit, Port: port}
	x.mu.Unlock()
	if !strings.HasPrefix(r.Out, "/") || strings.HasPrefix(r.Out, "/dev/") {
		r.Out = ""
	}
	if len(strings.Join(r.Args, " ")) > 4096 {
		return func() {}
	}
	at := func(y Server) bool { return y.Port == port }
	p.servers(func(l []Server) []Server { return append(slices.DeleteFunc(l, at), r) })
	return func() {
		late := x.ctx.Err() != nil && died(x.ctx) == 0
		p.servers(func(l []Server) []Server {
			i := slices.IndexFunc(l, at)
			if i < 0 {
				return l
			}
			if l[i].Late = late; !late {
				l = slices.Delete(l, i, i+1)
			}
			return l
		})
	}
}

// Relaunch starts a unit of the visitor's again. The package with systemd sets it.
var Relaunch func(s *Sys, unit string)

// resume starts again what listened when the honeypot was stopped, or for whose time was up. fresh says that nothing of
// the visitor's runs.
func (s *Sys) resume(fresh bool) {
	if s.bare || s.overlay().State(serversKey) == nil {
		return
	}
	var again []Server
	s.servers(func(l []Server) []Server {
		return slices.DeleteFunc(l, func(x Server) bool {
			if fresh || x.Late {
				again = append(again, x)
			}
			return fresh || x.Late
		})
	})
	for _, x := range again {
		if x.Unit != "" {
			if Relaunch != nil {
				Relaunch(s, x.Unit)
			}
			continue
		}
		p := &Proc{Sys: s, Name: "sh", Dir: x.Dir}
		u, ok := p.LookupUser(x.User)
		if !ok || len(x.Args) == 0 {
			continue
		}
		p.Apart(0, func(ctx context.Context, p *Proc) {
			p = p.As(u)
			p.Dir = x.Dir
			if x.Out != "" {
				if w, err := p.Create(x.Out, true); err == nil {
					defer func() { _ = w.Close() }()
					p.Stdout, p.Stderr = w, w
				}
			}
			if p.Stdout == nil {
				p.Stdout, p.Stderr = io.Discard, io.Discard
			}
			p.Exec(ctx, x.Args[0], x.Args[1:]...)
		})
	}
}
