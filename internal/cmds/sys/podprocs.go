package sys

import (
	"slices"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// maxPodProcs is of how many pods of a visitor's a node shows what they run.
const maxPodProcs = 40

// podProcs has the process table of a node show what the pods that the visitor made run there, as it does for the
// containers of Docker. One that was killed there is started again by the kubelet.
func podProcs(p *shell.Proc) {
	m := p.Deps.Machine
	if box.Of(p.Deps) != nil || !world.Clustered(m) {
		return
	}
	was, is := map[string]int{}, map[string]int{} // the PID of each container's shim, which the first process follows
	if load(p, "podprocs", &was); len(was) == 0 && len(box.OpenCluster(home(p)).Made) == 0 {
		return
	}
	defer box.Lock(p.FS.Overlay())()
	load(p, "podprocs", &was)
	all := p.Procs.List()
	runs := func(pid int, args string) bool {
		return slices.ContainsFunc(all, func(x shell.Process) bool { return x.PPID == pid && x.Args == args })
	}
	made := view(p).Did
	for _, c := range held(p) {
		if c.state != "Running" || !made.Has("pods/"+c.ns+"/"+c.pod) || len(is) >= maxPodProcs {
			continue
		}
		s, ok := podSpec(p, c.ns, c.pod, c.name)
		if !ok {
			continue
		}
		shim, first := box.InPod(m, world.Container{ID: c.podID, Image: c.image, Args: s.Args}, c.began)
		if pid := was[c.id]; pid > 0 && runs(pid, first.Args) {
			is[c.id] = pid
			continue
		}
		p.Procs.Kill(was[c.id])
		shim.Cgroup, first.Cgroup = "system.slice/containerd.service", world.Pod{UID: c.uid, ID: c.id}.Slice(m)
		first.PPID = p.Enter(shim)
		p.Enter(shell.Process{Cgroup: world.Pod{UID: c.uid, ID: c.podID}.Slice(m), PPID: first.PPID, User: "65535", TTY: "?", Start: c.began, Stat: "Ss", VSZ: 1020, RSS: 640, Args: "/pause"})
		p.Enter(first)
		is[c.id] = first.PPID
	}
	for id, pid := range was {
		if is[id] == 0 { // with what it ran
			for _, x := range all {
				if x.PPID == pid || x.PID == pid {
					p.Procs.Kill(x.PID)
				}
			}
		}
	}
	if len(was)+len(is) > 0 {
		store(p, "podprocs", is)
	}
}
