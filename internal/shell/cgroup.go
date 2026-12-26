package shell

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A program that costs too much is killed. The only thing that does that on a real server, unasked, is the kernel when a
// control group is out of memory. So every process has its group here, and whoever keeps the logs is told of each such end.

// Victim is a program that was killed for what it cost.
type Victim struct {
	PID, UID int
	Name     string // as the kernel has it
	Cgroup   string // below /sys/fs/cgroup, without a slash before it
	VSZ, RSS int64  // KiB, as ps has them
	Filled   bool   // it was killed for the memory that it asked for, and not for its running time
}

// Groups are the files of the control groups.
type Groups interface {
	vfs.Live
	// Write is for what a process, by its name and number, writes to one of them.
	Write(p string, data []byte, by string, pid int) error
}

// cgroup is where the programs that a login starts are: in the unit of the service that runs them, or in the scope that
// logind made for it. It is empty in a container, which sees only its own.
func (s *Sys) cgroup() string {
	s = s.first()
	if s.bare {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.group == "" {
		if Unit != nil && !s.login {
			s.group = Unit(s.Deps, s.Sess)
		}
		if s.group == "" {
			s.group = fmt.Sprintf("user.slice/user-%d.slice/session-%s.scope", s.User.UID, s.session())
		}
	}
	return s.group
}

// session is logind's number for the login.
func (s *Sys) session() string {
	return or(s.number, itoa(3+int(s.Start.Sub(s.Deps.Machine.Boot).Minutes())/9))
}

// placed is the group of a process that runs here, or "" for the one of whoever asks.
func (p *process) placed() string {
	switch {
	case p.unit != "":
		return "system.slice/" + p.unit + ".service"
	case p.sys != nil:
		return p.sys.cgroup()
	}
	return ""
}

// Cgroups lists the processes with the group of each, as Victim has it. The kernel's own have none.
func (s *Sys) Cgroups() (l []Process, groups []string) {
	s.Procs.mu.Lock()
	l = slices.Clone(s.Procs.list)
	live := make([]*process, len(l))
	for i, x := range l {
		live[i] = s.Procs.running[x.PID]
	}
	s.Procs.mu.Unlock()
	for i, x := range l {
		groups = append(groups, s.cgroupOf(x, live[i]))
	}
	return l, groups
}

// Cgroup is the group of a process.
func (s *Sys) Cgroup(pid int) string {
	x, live, ok := s.Procs.find(pid)
	if !ok {
		return ""
	}
	return s.cgroupOf(x, live)
}

func (s *Sys) cgroupOf(x Process, live *process) string {
	if live != nil {
		return live.placed()
	}
	if x.Cgroup != "" {
		return x.Cgroup
	}
	if n := s.overlay().Original("/proc/" + itoa(x.PID) + "/cgroup"); n != nil {
		return strings.TrimPrefix(strings.TrimSpace(string(n.Data)), "0::/")
	}
	if x.PID == 2 || x.PPID == 2 {
		return ""
	}
	return s.cgroup()
}

// cgroups is the kernel's tree of them for one process, which is looked at anew after a while.
type cgroups struct {
	mu   sync.Mutex
	at   time.Time
	tree Groups
}

const cgroupsFor = 200 * time.Millisecond

func (c *cgroups) of(s *Sys) Groups {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := time.Now(); c.tree == nil || now.Sub(c.at) > cgroupsFor {
		c.at, c.tree = now, Cgroups(s)
	}
	return c.tree
}

// starved tells whoever keeps the logs that the kernel is about to kill p, unless it is over already. filled is for one that
// asked for more memory than there is.
func (p *process) starved(filled bool) {
	defer func() { _ = recover() }() // nobody else would catch it below the timer of a line
	p.mu.Lock()
	v, over := Victim{PID: p.pid, UID: p.uid, Name: comm(p.about), Filled: filled}, p.dead != 0
	p.mu.Unlock()
	if over || p.sys == nil || p.sys.first().bare || OutOfMemory == nil {
		return
	}
	if p.lasting { // a shell with a prompt is still there afterwards: it was a child of its that went
		p.sys.Procs.mu.Lock()
		v.PID = p.sys.Procs.number(forks(p.sys.Deps.Machine, p.sys.Now()))
		p.sys.Procs.mu.Unlock()
	}
	v.Cgroup = p.placed()
	if x, _, ok := p.sys.Procs.find(p.pid); ok {
		v.VSZ, v.RSS = x.VSZ, x.RSS
	}
	OutOfMemory(p.sys, v)
}
