package world

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { shell.Unit, shell.Cgroups = unitOf, cgroupsOf }

// unitOf is the group of the service that a session came to.
func unitOf(d svc.Deps, s *svc.Session) string {
	if x, ok := servant(d, s); ok {
		return "system.slice/" + x.unit + ".service"
	}
	return ""
}

// servant is the program of the machine's that runs what a session starts, unless that is somebody who has logged in.
func servant(d svc.Deps, s *svc.Session) (x running, ok bool) {
	if s == nil || d.Machine.Role != "" || s.Service == "ssh" || s.Service == "telnet" { // the others have only people who log in
		return x, false
	}
	name := s.Program()
	for _, r := range behind(d.Machine, serving(d.Machine, d.Bus)) {
		if name == "http" || name == "https" {
			if r.unit == phpFPM.unit {
				return r, true
			}
		} else if slices.Contains(strings.Fields(r.services), name) {
			if slices.Contains(r.tcp, s.DstPort) { // of several, the one that it came to
				return r, true
			}
			if !ok {
				x, ok = r, true
			}
		}
	}
	return x, ok
}

// cgroups is the tree of control groups that a login sees: those that have processes, and what is above them.
type cgroups struct {
	s     *shell.Sys
	procs map[string][]shell.Process
	kids  map[string][]string
}

// atRoot are units of systemd's own that have a group and nothing in it.
var atRoot = []string{"dev-hugepages.mount", "dev-mqueue.mount", "init.scope", "proc-sys-fs-binfmt_misc.mount", "sys-fs-fuse-connections.mount", "sys-kernel-config.mount", "sys-kernel-debug.mount", "sys-kernel-tracing.mount", "system.slice", "user.slice"}

func cgroupsOf(s *shell.Sys) shell.Groups { return groupsOf(s) }

func groupsOf(s *shell.Sys) *cgroups {
	c := &cgroups{s: s, procs: map[string][]shell.Process{}, kids: map[string][]string{"": slices.Clone(atRoot)}}
	for _, k := range atRoot {
		c.kids[k] = nil
	}
	var add func(g string)
	add = func(g string) {
		if _, ok := c.kids[g]; ok {
			return
		}
		c.kids[g] = nil
		up := strings.TrimPrefix(path.Dir(g), ".")
		add(up)
		c.kids[up] = append(c.kids[up], path.Base(g))
	}
	l, at := s.Cgroups()
	for i, g := range at {
		c.procs[g] = append(c.procs[g], l[i])
		add(g)
	}
	return c
}

const cgroupDir = "/sys/fs/cgroup"

// Lookup implements vfs.Live. What the visitor makes there is an ordinary file.
func (c *cgroups) Lookup(p string) (*vfs.Node, bool) {
	at, boot := strings.TrimPrefix(p, cgroupDir+"/"), c.s.Deps.Machine.Boot
	if _, ok := c.kids[at]; ok {
		return &vfs.Node{Mode: fs.ModeDir | 0o755, MTime: boot}, true
	}
	g, name := strings.TrimPrefix(path.Dir(at), "."), path.Base(at)
	if _, ok := c.kids[g]; !ok || !slices.Contains(c.files(g), name) {
		return nil, false
	}
	return &vfs.Node{Mode: modeOf(name, g == ""), MTime: boot, Gen: func(now time.Time) []byte { return []byte(c.text(g, name, now)) }}, true
}

// Write implements shell.Groups for what somebody may ask of the memory of a group, and of the number of its processes. The
// rest is taken and forgotten.
func (c *cgroups) Write(p string, data []byte, by string, pid int) error {
	at := strings.TrimPrefix(p, cgroupDir+"/")
	g, name := strings.TrimPrefix(path.Dir(at), "."), path.Base(at)
	s := strings.TrimSpace(string(data))
	switch {
	case !slices.Contains(c.files(g), name):
		return nil
	case modeOf(name, g == "")&0o222 == 0:
		return syscall.EINVAL
	case name == "pids.max":
		if n, err := strconv.ParseUint(s, 10, 22); s != "max" && err != nil {
			return syscall.EINVAL
		} else if s != "max" {
			s = strconv.FormatUint(n, 10)
		}
	case slices.Contains([]string{"memory.max", "memory.high", "memory.low", "memory.min", "memory.swap.max", "memory.swap.high"}, name):
		n, ok := kernelSize(s)
		if !ok {
			return syscall.EINVAL
		}
		s = n
	default:
		return nil
	}
	change(c.s.FS.Overlay(), g, name, s)
	if name == "memory.max" {
		Squeeze(c.s, g, by, pid)
	}
	return nil
}

// kernelSize reads an amount of memory as the kernel does, "200M", "0x1000" or "max", and gives it back in whole pages.
func kernelSize(s string) (string, bool) {
	if s == "max" {
		return s, true
	}
	digits := s
	shift := 0
	if s != "" {
		if i := strings.IndexByte("KMGTPE", s[len(s)-1]&^0x20); i >= 0 {
			digits, shift = s[:len(s)-1], 10*(i+1)
		}
	}
	if digits == "" { // the kernel takes nothing for none
		return "0", shift == 0
	}
	n, err := strconv.ParseUint(digits, 0, 64)
	switch {
	case errors.Is(err, strconv.ErrRange), err == nil && n > 1<<62>>shift:
		return "max", true
	case err != nil || strings.Contains(digits, "_"):
		return "", false
	}
	return strconv.FormatUint(n<<shift&^4095, 10), true
}

// List implements vfs.Live.
func (c *cgroups) List(dir string, names []string) []string {
	g := strings.TrimPrefix(strings.TrimPrefix(dir, cgroupDir), "/")
	kids, ok := c.kids[g]
	if !ok {
		return names
	}
	l := slices.Concat(names, kids, c.files(g))
	slices.Sort(l)
	return slices.Compact(l)
}

// settable are the files that say what somebody may set, and what that is while nobody has.
var settable = map[string]string{"cgroup.freeze": "0", "cgroup.max.depth": "max", "cgroup.max.descendants": "max", "cgroup.pressure": "1", "cgroup.type": "domain", "cpu.idle": "0", "cpu.max": "max 100000", "cpu.max.burst": "0", "cpu.uclamp.max": "max", "cpu.uclamp.min": "0.00", "cpu.weight": "100", "cpu.weight.nice": "0",
	"cpuset.cpus": "-", "cpuset.cpus.exclusive": "-", "cpuset.cpus.partition": "member", "cpuset.mems": "-", "io.max": "-", "io.prio.class": "no-change", "io.weight": "default 100", "memory.high": "max", "memory.low": "0", "memory.max": "max", "memory.min": "0", "memory.oom.group": "0",
	"memory.swap.high": "max", "memory.swap.max": "max", "memory.zswap.max": "max", "memory.zswap.writeback": "1", "pids.max": "max"}

// still are those of the others that say the same whatever is in the group.
var still = map[string]string{"cpuset.mems.effective": "0-1", "cpu.stat.local": "throttled_usec 0", "memory.swap.current": "0", "memory.swap.peak": "0", "memory.zswap.current": "0", "memory.swap.events": "high 0\nmax 0\nfail 0", "pids.events": "max 0"}

// plain is what a group has in a file that nothing in it changes.
func plain(name string) string {
	switch s := settable[name] + still[name]; {
	case s == "-", strings.HasPrefix(name, "cpuset.") && s == "":
		return "\n"
	case s != "":
		return s + "\n"
	}
	return ""
}

var (
	rootFiles = strings.Fields("cgroup.controllers cgroup.max.depth cgroup.max.descendants cgroup.pressure cgroup.procs cgroup.stat cgroup.subtree_control cgroup.threads cpu.pressure cpu.stat cpu.stat.local cpuset.cpus.effective cpuset.cpus.isolated cpuset.mems.effective io.cost.model io.cost.qos io.pressure io.prio.class io.stat irq.pressure memory.numa_stat memory.pressure memory.reclaim memory.stat misc.capacity")
	eachFiles = strings.Fields("cgroup.controllers cgroup.events cgroup.freeze cgroup.kill cgroup.max.depth cgroup.max.descendants cgroup.pressure cgroup.procs cgroup.stat cgroup.subtree_control cgroup.threads cgroup.type cpu.pressure cpu.stat cpu.stat.local io.pressure irq.pressure memory.pressure " +
		"cpu.idle cpu.max cpu.max.burst cpu.uclamp.max cpu.uclamp.min cpu.weight cpu.weight.nice memory.current memory.events memory.events.local memory.high memory.low memory.max memory.min memory.numa_stat memory.oom.group memory.peak memory.reclaim memory.stat memory.swap.current memory.swap.events memory.swap.high memory.swap.max memory.swap.peak memory.zswap.current memory.zswap.max memory.zswap.writeback pids.current pids.events pids.max pids.peak")
	setFiles = strings.Fields("cpuset.cpus cpuset.cpus.effective cpuset.cpus.exclusive cpuset.cpus.exclusive.effective cpuset.cpus.partition cpuset.mems cpuset.mems.effective io.max io.prio.class io.stat io.weight")
	allFiles = slices.Concat(eachFiles, setFiles)
)

// files are the names of what the kernel has on a group. Below user.slice nobody has asked for the processors that a group
// may use, nor for its share of the disks.
func (c *cgroups) files(g string) []string {
	switch {
	case g == "":
		return rootFiles
	case strings.HasPrefix(g, "user.slice/"):
		return eachFiles
	}
	return allFiles
}

const (
	allControllers  = "cpuset cpu io memory hugetlb pids rdma misc"
	usedControllers = "cpuset cpu io memory pids"
	userControllers = "cpu memory pids"
)

// controllers are those that a group has, and those that it gives on.
func (c *cgroups) controllers(g string) (has, gives string) {
	switch {
	case g == "":
		return allControllers, usedControllers
	case strings.HasPrefix(g, "user.slice/"):
		has = userControllers
	default:
		has = usedControllers
	}
	switch {
	case len(c.kids[g]) == 0:
	case g == "user.slice":
		gives = userControllers
	default:
		gives = has
	}
	return has, gives
}

// inside are the processes in a group and below it, or of the group alone.
func (c *cgroups) inside(g string, alone bool) (l []shell.Process) {
	for at, p := range c.procs {
		if at == g || !alone && within(at, g) {
			l = append(l, p...)
		}
	}
	slices.SortFunc(l, func(a, b shell.Process) int { return a.PID - b.PID })
	return l
}

func (c *cgroups) text(g, name string, now time.Time) string {
	m, o := c.s.Deps.Machine, c.s.FS.Overlay()
	if v, ok := set(o, g, name); ok {
		return v + "\n"
	}
	has, gives := c.controllers(g)
	number := func(n int64) string { return fmt.Sprintln(n) }
	switch name {
	case "cgroup.controllers":
		return has + "\n"
	case "cgroup.subtree_control":
		return gives + "\n"
	case "cgroup.procs", "cgroup.threads":
		var b strings.Builder
		for _, p := range c.inside(g, true) {
			fmt.Fprintln(&b, p.PID)
		}
		return b.String()
	case "cgroup.events":
		return fmt.Sprintf("populated %d\nfrozen 0\n", pick(len(c.inside(g, false)) > 0, 1, 0))
	case "cgroup.stat":
		n := 0
		for at := range c.kids {
			if at != g && within(at, g) {
				n++
			}
		}
		return fmt.Sprintf("nr_descendants %d\nnr_dying_descendants %d\n", n, pick(g == "", m.Own().Int("cgroup/dying", 60), 0))
	case "cpuset.cpus.effective":
		return fmt.Sprintf("0-%d\n", max(m.CPUs, 1)-1)
	case "cpu.stat":
		var used time.Duration
		for _, p := range c.inside(g, false) {
			used += max(p.Time, time.Duration(p.CPU/100*float64(max(0, now.Sub(p.Start)))), 4*time.Millisecond)
		}
		if g == "" {
			return cpuStat(used)
		}
		return cpuStat(used) + throttled
	case "cpu.pressure", "io.pressure", "memory.pressure", "irq.pressure":
		return pressure(name, m.Own().Int("pressure/"+g+name, pick(name == "cpu.pressure", 90_000_000, 90_000)))
	case "pids.current", "pids.peak":
		n := c.tasks(g)
		return number(int64(pick(name == "pids.peak", n+n/3+2, n)))
	case "pids.max":
		switch {
		case strings.HasSuffix(g, ".service"):
			return "629145\n"
		case strings.HasPrefix(path.Base(g), "user-"):
			return "1384120\n"
		}
	case "memory.max":
		if kb, ok := limitOf(o, m, g); ok {
			return number(kb << 10)
		}
	case "memory.current":
		n := c.charged(g).usage()
		if kb, ok := limitOf(o, m, g); ok {
			n = min(n, kb<<10)
		}
		return number(n)
	case "memory.peak":
		return number(c.peak(g))
	case "memory.numa_stat":
		return byNode(c.text(g, "memory.stat", now))
	case "memory.stat":
		if g == "" {
			x := telemetry.MemoryAt(m, now)
			n := int64(len(c.inside("", false)))
			return charge{anon: x.Anon << 10, file: (x.Cached + x.Buffers) << 10, stack: n * 40 << 10, tables: x.Anon * 2, percpu: 190 << 20, reclaimable: 3 << 30, slab: 5 << 30, tasks: int(n)}.stat()
		}
		return c.charged(g).stat()
	case "memory.events", "memory.events.local":
		return c.events(g, name == "memory.events.local")
	}
	return plain(name)
}

// starved are the kills since the machine was started.
func (c *cgroups) starved() []OOM {
	return slices.DeleteFunc(Starved(c.s.FS.Overlay()), func(x OOM) bool { return x.At.Before(c.s.Deps.Machine.Boot) })
}

// events counts for a group what has happened to it and to those below it. A limit is counted where it is, and a kill
// where the program was.
func (c *cgroups) events(g string, local bool) string {
	var full, out, killed int64
	mine := func(at string) bool { return at == g || !local && within(at, g) }
	for at, n := range oomsBefore(c.s.FS.Overlay(), c.s.Deps.Machine) {
		if mine(at) {
			full, out, killed = full+n.Full, out+n.Out, killed+n.Killed
		}
	}
	for _, x := range c.starved() {
		if mine(x.Limited) {
			out++
			full += x.fails(c.s.Deps.Machine)
		}
		if mine(x.Group) {
			killed++
		}
	}
	return fmt.Sprintf("low 0\nhigh 0\nmax %d\noom %d\noom_kill %d\noom_group_kill 0\n", full, out, killed)
}

// tasks counts the threads.
func (c *cgroups) tasks(g string) (n int) {
	m := c.s.Deps.Machine
	known := map[int]int{}
	for _, u := range Services(m, c.s.Deps.Bus) {
		known[u.PID] = u.Tasks
	}
	for _, p := range c.inside(g, false) {
		n += max(1, known[p.PID])
	}
	return n
}

// charged is the memory of a group now.
func (c *cgroups) charged(g string) (x charge) {
	for _, p := range c.inside(g, false) {
		lib := p.Shared()
		x.tasks++
		x.anon, x.file, x.tables = x.anon+(p.RSS-lib)<<10, x.file+lib<<10, x.tables+tables(p.RSS)<<10
	}
	n := int64(x.tasks)
	x.stack, x.percpu, x.reclaimable, x.slab = n*16<<10, 1840*min(n, 1), n*61_040, n*140_208
	x.faults, x.major = (x.anon+x.file)>>11, n*3
	return x
}

// peak is the most that a group has had: all that it may have, once the kernel had to kill for it.
func (c *cgroups) peak(g string) int64 {
	n := c.charged(g).usage()
	most := max(n+n*2/5, int64(48+c.s.Deps.Machine.Own().Int("cgroup/peak/"+g, 60))<<20*pick[int64](strings.HasPrefix(g, "user.slice"), 1, 0)) &^ 4095
	for _, x := range c.starved() {
		switch {
		case !within(x.Group, g):
		case x.Used != 0:
			most = max(most, x.Used<<10)
		case x.Limited == g:
			most = max(most, x.Max<<10)
		case within(x.Limited, g):
			most = max(most, n+x.Max<<10)
		default: // the rest of the group had something too
			most = max(most, (x.Max<<10-x.Max*3)&^4095)
		}
	}
	return most
}

// charge is what the kernel counts for a group, in bytes.
type charge struct {
	anon, inactive, file, shmem              int64 // shmem is a part of file
	stack, tables, percpu, reclaimable, slab int64
	scanned, stolen, refault, faults, major  int64
	tasks                                    int
}

func (c charge) kernel() int64 { return c.stack + c.tables + c.percpu + c.reclaimable + c.slab }

// usage is all of it. The kernel counts pages.
func (c charge) usage() int64 { return (c.anon + c.file + c.kernel() + 4095) &^ 4095 }

// stat is memory.stat, which the kernel also prints when it has to kill.
func (c charge) stat() string {
	var b strings.Builder
	add := func(names string, v ...int64) {
		for i, n := range strings.Fields(names) {
			x := int64(0)
			if i < len(v) {
				x = v[i]
			}
			fmt.Fprintf(&b, "%s %d\n", n, x)
		}
	}
	add("anon file kernel kernel_stack pagetables sec_pagetables percpu sock vmalloc shmem zswap zswapped", c.anon, c.file, c.kernel(), c.stack, c.tables, 0, c.percpu, 0, 0, c.shmem)
	disk := c.file - c.shmem
	add("file_mapped file_dirty file_writeback swapcached anon_thp file_thp shmem_thp", disk*7/10&^4095)
	add("inactive_anon active_anon inactive_file active_file unevictable", c.inactive+c.shmem, c.anon-c.inactive, disk*4/10&^4095, disk-disk*4/10&^4095)
	add("slab_reclaimable slab_unreclaimable slab", c.reclaimable, c.slab, c.reclaimable+c.slab)
	add("workingset_refault_anon workingset_refault_file workingset_activate_anon workingset_activate_file workingset_restore_anon workingset_restore_file workingset_nodereclaim", 0, c.refault, 0, c.refault/3, 0, c.refault/4)
	add("pgscan pgsteal pgscan_kswapd pgscan_direct pgscan_khugepaged pgsteal_kswapd pgsteal_direct pgsteal_khugepaged", c.scanned, c.stolen, 0, c.scanned, 0, 0, c.stolen)
	add("pgfault pgmajfault pgrefill pgactivate pgdeactivate pglazyfree pglazyfreed zswpin zswpout zswpwb", c.faults, c.major, c.scanned/4, c.refault/3)
	add("thp_fault_alloc thp_collapse_alloc thp_swpout thp_swpout_fallback")
	return b.String()
}

// ContainerCgroup is what a container has in /sys/fs/cgroup, of its own group alone: the namespace hides the rest.
func ContainerCgroup(t *vfs.Tree, m *identity.Machine, at time.Time, procs []shell.Process) {
	var c charge
	for _, p := range procs {
		c.tasks++
		c.anon, c.file, c.tables = c.anon+(p.RSS-p.Shared())<<10, c.file+p.Shared()<<10, c.tables+tables(p.RSS)<<10
	}
	c.stack, c.percpu, c.reclaimable, c.slab = int64(c.tasks)*16<<10, 1840, 61_040, 140_208
	for _, n := range allFiles {
		s := plain(n)
		switch n {
		case "cgroup.controllers":
			s = allControllers + "\n"
		case "cgroup.subtree_control":
			s = "\n"
		case "cgroup.procs", "cgroup.threads":
			s = "1\n"
		case "cgroup.events":
			s = "populated 1\nfrozen 0\n"
		case "cgroup.stat":
			s = "nr_descendants 0\nnr_dying_descendants 0\n"
		case "cpuset.cpus.effective":
			s = fmt.Sprintf("0-%d\n", max(m.CPUs, 1)-1)
		case "memory.current":
			s = fmt.Sprintln(c.usage())
		case "memory.peak":
			s = fmt.Sprintln((c.usage() * 7 / 5) &^ 4095)
		case "memory.stat":
			s = c.stat()
		case "memory.numa_stat":
			s = byNode(c.stat())
		case "memory.events", "memory.events.local":
			s = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"
		case "pids.current", "pids.peak":
			s = fmt.Sprintln(c.tasks + 1)
		case "cpu.stat":
			s = cpuStat(41*time.Millisecond) + throttled
		case "cpu.pressure", "io.pressure", "memory.pressure", "irq.pressure":
			s = pressure(n, 0)
		}
		t.File(cgroupDir+"/"+n, modeOf(n, false), at, s)
	}
}

// byNode is what of memory.stat the kernel counts for each node, in the form of memory.numa_stat.
func byNode(stat string) string {
	var b strings.Builder
	for l := range strings.Lines(stat) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if k == "pgscan" {
			break
		}
		if slices.Contains([]string{"kernel", "percpu", "sock", "vmalloc", "zswap", "zswapped", "slab"}, k) {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		fmt.Fprintf(&b, "%s N0=%d N1=%d\n", k, n-n/3&^4095, n/3&^4095)
	}
	return b.String()
}

const throttled = "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\nnr_bursts 0\nburst_usec 0\n"

func cpuStat(used time.Duration) string {
	us := used.Microseconds()
	return fmt.Sprintf("usage_usec %d\nuser_usec %d\nsystem_usec %d\ncore_sched.force_idle_usec 0\n", us, us-us/5, us/5)
}

func pressure(name string, total int) string {
	s := fmt.Sprintf("full avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n", total/3)
	if name != "irq.pressure" {
		s = fmt.Sprintf("some avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n", total) + s
	}
	return s
}

func modeOf(name string, root bool) fs.FileMode {
	switch {
	case name == "cgroup.kill", name == "memory.reclaim":
		return 0o200
	case name == "cgroup.procs", name == "cgroup.threads", name == "cgroup.subtree_control", strings.HasSuffix(name, ".pressure"), settable[name] != "" && (!root || strings.HasPrefix(name, "cgroup.max.")):
		return 0o644
	}
	return 0o444
}
