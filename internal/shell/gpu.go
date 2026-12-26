package shell

import (
	"slices"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Grip is what a process has of a GPU: memory, and for how long it keeps it busy. It goes with the process.
type Grip struct {
	GPU, MiB    int
	Load        int // per cent, from From until Until
	From, Until time.Time
}

// maxGrips is how many processes of a table may hold GPUs. Others get theirs and are not seen.
const maxGrips = 128

// gripper is a process that holds GPUs. table is that of the container it is in, for one whose number there is another.
type gripper struct {
	table *Procs
	pid   int
}

// Held is a process with what it has of the GPUs.
type Held struct {
	Process
	Grips []Grip
}

// Grasp says what process pid of table has of the GPUs, in place of what it had. shown is the process of ps that it is,
// or runs in.
func (ps *Procs) Grasp(table *Procs, pid, shown int, l []Grip) {
	k := gripper{table, pid}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if len(l) == 0 {
		delete(ps.grips, k)
		return
	}
	if _, ok := ps.grips[k]; !ok && len(ps.grips) >= maxGrips {
		return
	}
	if ps.grips == nil {
		ps.grips = map[gripper]grips{}
	}
	ps.grips[k] = grips{shown, slices.Clone(l[:min(len(l), 16)])}
}

type grips struct {
	shown int
	l     []Grip
}

// Holders lists the processes that hold GPUs, in the order of their numbers.
func (ps *Procs) Holders() (out []Held) {
	ps.mu.Lock()
	all := make(map[gripper]grips, len(ps.grips))
	for k, g := range ps.grips {
		all[k] = g
	}
	ps.mu.Unlock()
	for k, g := range all {
		x, _, ok := k.table.find(k.pid)
		if ok && k.table != ps {
			x.PID = g.shown
			_, _, ok = ps.find(g.shown)
		}
		if !ok { // it has ended
			ps.Grasp(k.table, k.pid, 0, nil)
			continue
		}
		out = append(out, Held{x, g.l})
	}
	slices.SortFunc(out, func(a, b Held) int { return a.PID - b.PID })
	return out
}

// ProcsOf is the process table of a source that has been here, or nil if nothing in it is other than when it came. It is
// for who only wants to look.
func ProcsOf(homes *vfs.Homes, source string) *Procs {
	visitors.Lock()
	v := visitors.m[visitorKey{weak.Make(homes), source}]
	visitors.Unlock()
	if v == nil {
		return nil
	}
	if ps := v.known(); ps != nil && len(ps.others) == 0 {
		return ps
	}
	return nil
}
