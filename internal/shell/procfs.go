package shell

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// about is what /proc shows of a process that really runs here.
type about struct {
	name    string // what it goes by: that of the script or link that it was started by
	exe     string
	args    []string
	dir     string
	umask   uint32
	fds     map[int]string // what each descriptor is a link to
	listing int            // the descriptor that reading /proc/self/fd takes, 0 for none
	env     func() []string
}

// describe says what a process is, when it starts and when exec makes another program of it.
func (p *process) describe(r *runner, exe string, args []string) {
	a := about{name: r.script, exe: exe, args: args, dir: r.dir, umask: r.umask, fds: r.fdNames()}
	if a.name == "" && len(args) > 0 { // python3 is a link to python3.12, and sh to dash
		if n := path.Base(args[0]); n != path.Base(exe) {
			if i, err := r.sys.FS.Stat(path.Join(path.Dir(exe), n)); err == nil && i.Path == exe {
				a.name = n
			}
		}
	}
	if r.proc != nil && r.proc != p {
		r.proc.mu.Lock()
		a.env = r.proc.about.env
		r.proc.mu.Unlock()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.env == nil {
		a.env = p.about.env
	}
	p.about = a
	r.script = ""
	r.sys.Procs.entitle(p.pid, a)
}

// entitle has ps show what a process says of itself.
func (ps *Procs) entitle(pid int, a about) {
	ps.change(pid, func(p *Process) {
		p.Args = event.Cut(strings.TrimRight(strings.Join(a.args, " "), " "), 4096)
		p.Comm = comm(a)
	})
}

// refresh keeps what /proc says of a shell true while it runs other programs.
func (r *runner) refresh() {
	if r.proc == nil {
		return
	}
	r.proc.mu.Lock()
	defer r.proc.mu.Unlock()
	r.proc.about.dir, r.proc.about.umask, r.proc.about.fds, r.proc.about.listing = r.dir, r.umask, r.fdNames(), 0
}

// seen brings /proc up to date with this shell if p is there, before a builtin looks at it.
func (r *runner) seen(p string) {
	if strings.HasPrefix(p, "/proc/") {
		r.refresh()
	}
}

func (r *runner) fdNames() map[int]string {
	out := make(map[int]string, len(r.fds))
	for fd, f := range r.fds {
		out[fd] = f.link(r)
	}
	return out
}

// link is where /proc/self/fd says a descriptor leads.
func (f *file) link(r *runner) string {
	if f.tty != nil {
		return "/dev/" + or(r.sys.TTY, "pts/0")
	}
	pipe := func(n int64) string {
		return fmt.Sprintf("pipe:[%d]", r.sys.Deps.Machine.Seed.Int("pipefs", 1<<21)+90_000+int(n))
	}
	switch d := f.device.(type) {
	case special:
		return "/dev/" + d.name
	case *output:
		return d.path
	case *update:
		return d.path
	case *content:
		if d.path == "" {
			return pipe(d.id)
		}
		return d.path
	case namedEnd:
		return d.x.key.path
	case readEnd:
		return pipe(d.p.id)
	case writeEnd:
		return pipe(d.p.id)
	case *input:
		return pipe(d.p.id)
	case *capture:
		return pipe(d.id)
	case *screenEnd:
		if d == r.sh.stderr.device {
			return pipe(r.sh.pipes + 1)
		}
		return pipe(r.sh.pipes)
	}
	return pipe(1)
}

// procFS is the part of /proc that belongs to the processes that run here, as one of them sees it.
type procFS struct {
	procs   *Procs
	self    *process
	files   *vfs.Overlay
	machine *identity.Machine
	sys     *Sys
	groups  *cgroups
}

// shared are the files of /proc/self that say the same for every process; the machine has them.
var shared = []string{"limits", "mountinfo", "mounts", "net"}

var procFiles = []string{"cgroup", "cmdline", "comm", "cwd", "environ", "exe", "fd", "gid_map", "limits", "loginuid", "maps", "mountinfo", "mounts",
	"net", "oom_adj", "oom_score", "oom_score_adj", "root", "sessionid", "stat", "statm", "status", "task", "uid_map", "wchan"}

// alike are the files that the processes from before anybody came have like all others.
var alike = []string{"cgroup", "limits", "loginuid", "maps", "mountinfo", "mounts", "oom_adj", "oom_score", "oom_score_adj", "sessionid", "statm"}

// sockets adds what the visitor's programs listen on to the machine's own.
func (l procFS) sockets(n *vfs.Node, v6 bool) *vfs.Node {
	ears.Lock()
	all := slices.Clone(there(l.files))
	ears.Unlock()
	if n == nil || len(all) == 0 {
		return n
	}
	return &vfs.Node{Mode: n.Mode, UID: n.UID, GID: n.GID, MTime: n.MTime, Gen: func(now time.Time) []byte {
		b := slices.Clone(n.Data)
		if n.Gen != nil {
			b = slices.Clone(n.Gen(now))
		}
		k := bytes.Count(b, []byte("\n")) - 1
		for _, x := range all {
			a := x.Addr.Addr()
			if x.Path != "" || a.Is6() != v6 {
				continue
			}
			at, h := a.AsSlice(), ""
			for i := 0; i+4 <= len(at); i += 4 { // each word as the processor has it
				h += fmt.Sprintf("%02X%02X%02X%02X", at[i+3], at[i+2], at[i+1], at[i])
			}
			b = fmt.Appendf(b, "%4d: %s:%04X %s:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", k, h, x.Addr.Port(), strings.Repeat("0", len(h)), x.node)
			k++
		}
		return b
	}}
}

// Lookup implements vfs.Live.
func (l procFS) Lookup(p string) (*vfs.Node, bool) {
	if strings.HasPrefix(p, "/sys/") {
		if l.sys.bare || Cgroups == nil {
			return nil, false
		}
		return l.groups.of(l.sys).Lookup(p)
	}
	name, rest, _ := strings.Cut(strings.TrimPrefix(p, "/proc/"), "/")
	switch name {
	case "self", "thread-self":
		if rest != "" {
			return nil, false
		}
		to := strconv.Itoa(l.self.pid)
		if name != "self" {
			to += "/task/" + to
		}
		return &vfs.Node{Mode: fs.ModeSymlink | 0o777, Target: to, MTime: l.machine.Boot}, true
	}
	pid := atoi(name)
	if pid == 0 {
		if n := l.files.Original(p); Kernel != nil && rest == "" && n != nil && n.Gen != nil {
			if gen := Kernel(l.sys, name); gen != nil {
				c := *n
				c.Gen = gen
				return &c, true
			}
		}
		return nil, false
	}
	x, live, ok := l.procs.find(pid)
	if !ok && l.files.Original("/proc/"+name) != nil { // it was killed
		return nil, true
	}
	was := l.files.Original("/proc/" + name)
	if !ok || live == nil && was != nil && !slices.Contains(alike, rest) {
		return nil, false
	}
	uid := 0
	a := about{exe: strings.Fields(x.Args + " ?")[0], args: strings.Fields(x.Args), dir: or(x.Dir, "/")}
	if x.Exe != "" {
		a.exe = x.Exe
	}
	if strings.HasPrefix(x.Args, "sshd: ") { // it writes over its own arguments
		a.exe, a.args, a.umask = "/usr/sbin/sshd", []string{x.Args}, 0o022
	}
	if live == nil && was != nil {
		uid = was.UID
	}
	if live != nil {
		live.mu.Lock()
		if live.about.exe != "" || live.about.name != "" { // an sshd has only what the listing says
			a = live.about
		}
		uid = live.uid
		live.mu.Unlock()
	}
	if t, ok := strings.CutPrefix(rest, "task/"); ok {
		if t, rest, _ = strings.Cut(t, "/"); t != name {
			return nil, true
		}
	}
	node := func(mode fs.FileMode, s string) (*vfs.Node, bool) {
		n := &vfs.Node{Mode: mode, UID: uid, GID: uid, MTime: x.Start}
		switch {
		case mode&fs.ModeSymlink != 0:
			n.Target = s
		case mode&fs.ModeDir == 0:
			n.Gen = func(time.Time) []byte { return []byte(s) }
		}
		return n, true
	}
	first, more, _ := strings.Cut(rest, "/")
	if slices.Contains(shared, first) {
		n := l.files.Original("/proc/self/" + rest)
		if rest == "net/tcp" || rest == "net/tcp6" {
			n = l.sockets(n, rest == "net/tcp6")
		}
		if first == "mounts" || first == "mountinfo" { // with what the visitor has mounted
			c, o := *n, l.files
			c.Gen = func(time.Time) []byte { b, _ := o.As(0, 0).ReadFile("/proc/self/" + first); return b }
			n = &c
		}
		return n, true
	}
	if more != "" && first != "fd" {
		return nil, true
	}
	switch first {
	case "", "task":
		return node(fs.ModeDir|0o555, "")
	case "fd":
		if live != nil && live.serves {
			return nil, false
		}
		if more == "" {
			return node(fs.ModeDir|0o500, "")
		}
		to, ok := a.fds[atoi(more)]
		if !ok && a.listing != 0 && atoi(more) == a.listing {
			to, ok = fmt.Sprintf("/proc/%d/fd", pid), true
		}
		if ok && strconv.Itoa(atoi(more)) == more {
			return node(fs.ModeSymlink|0o700, to)
		}
	case "cmdline":
		return node(0o444, strings.Join(append(slices.Clone(a.args), ""), "\x00"))
	case "comm":
		return node(0o644, comm(a)+"\n")
	case "cwd":
		return node(fs.ModeSymlink|0o777, a.dir)
	case "root":
		return node(fs.ModeSymlink|0o777, "/")
	case "exe":
		return node(fs.ModeSymlink|0o777, a.exe)
	case "environ":
		env := ""
		if a.env != nil {
			env = strings.Join(append(slices.Clone(a.env()), ""), "\x00")
		}
		return node(0o400, env)
	case "uid_map", "gid_map":
		return node(0o644, "         0          0 4294967295\n")
	case "cgroup":
		return node(0o444, "0::/"+l.sys.cgroupOf(x, live)+"\n")
	case "loginuid", "sessionid":
		at := l.sys.cgroupOf(x, live) // only pam_loginuid and pam_systemd set them
		_, id, ok := strings.Cut(strings.TrimSuffix(at, ".scope"), "/session-")
		if !ok {
			at, id = "4294967295", "4294967295"
		}
		if first == "sessionid" {
			return node(0o444, id)
		}
		at, _, _ = strings.Cut(strings.TrimPrefix(at, "user.slice/user-"), ".")
		return node(0o644, at)
	case "oom_adj", "oom_score_adj":
		return node(0o644, "0\n")
	case "oom_score":
		return node(0o444, "666\n")
	case "wchan":
		return node(0o444, "0")
	case "maps":
		if live == nil && was != nil {
			exe := l.files.Original("/proc/" + name + "/exe")
			if x.PPID == 2 || pid == 2 || exe == nil || exe.Target == "" { // the kernel's own have no memory of theirs
				return node(0o444, "")
			}
			a.exe = exe.Target
		}
		return node(0o444, l.maps(a.exe, pid))
	case "status":
		return node(0o444, l.status(x, live, a, uid))
	case "stat":
		return node(0o444, l.stat(x, live, a))
	case "statm":
		return node(0o444, fmt.Sprintf("%d %d %d 208 0 %d 0\n", x.VSZ/4, x.RSS/4, x.Shared()/4, x.VSZ/24))
	}
	return nil, true
}

// Set implements vfs.Setter. The kernel does something about the control groups; the rest is taken and forgotten.
func (l procFS) Set(p string, data []byte) error {
	if !strings.HasPrefix(p, "/sys/") || l.sys.bare || Cgroups == nil {
		return nil
	}
	l.self.mu.Lock()
	by, pid := comm(l.self.about), l.self.pid
	l.self.mu.Unlock()
	return l.groups.of(l.sys).Write(p, data, by, pid)
}

// List implements vfs.Live.
func (l procFS) List(dir string, names []string) []string {
	if strings.HasPrefix(dir, "/sys/") {
		if l.sys.bare || Cgroups == nil {
			return names
		}
		return l.groups.of(l.sys).List(dir, names)
	}
	if dir == "/proc" {
		l.procs.mu.Lock()
		out := slices.DeleteFunc(slices.Clone(names), func(s string) bool {
			pid := atoi(s)
			return pid > 0 && !slices.ContainsFunc(l.procs.list, func(x Process) bool { return x.PID == pid })
		})
		for _, x := range l.procs.list {
			if s := strconv.Itoa(x.PID); l.procs.running[x.PID] != nil || l.files.Original("/proc/"+s) == nil {
				out = append(out, s)
			}
		}
		l.procs.mu.Unlock()
		slices.Sort(out)
		return slices.Compact(out)
	}
	name, rest, _ := strings.Cut(strings.TrimPrefix(dir, "/proc/"), "/")
	if _, live, ok := l.procs.find(atoi(name)); ok && live == nil && rest == "" {
		names = slices.Concat(names, alike)
		slices.Sort(names)
		return slices.Compact(names)
	}
	if name == "self" || name == "thread-self" || atoi(name) == 0 {
		return names
	}
	if _, ok := l.Lookup(dir); !ok {
		return names
	}
	rest = strings.TrimPrefix(rest, "task/"+name)
	rest = strings.TrimPrefix(rest, "/")
	switch rest {
	case "":
		if strings.Contains(dir, "/task/") {
			return slices.DeleteFunc(slices.Clone(procFiles), func(s string) bool { return s == "task" })
		}
		return procFiles
	case "task":
		return []string{name}
	case "fd":
		_, live, _ := l.procs.find(atoi(name))
		if live == nil {
			return nil
		}
		live.mu.Lock()
		defer live.mu.Unlock()
		var out []string
		for fd := range live.about.fds {
			out = append(out, strconv.Itoa(fd))
		}
		if live == l.self { // it has this directory open
			n := 0
			for live.about.fds[n] != "" {
				n++
			}
			live.about.listing = n
			out = append(out, strconv.Itoa(n))
		}
		slices.Sort(out)
		return out
	}
	return l.files.OriginalNames("/proc/self/" + rest)
}

// comm is a process's name: the program's, cut at fifteen bytes.
func comm(a about) string {
	s := path.Base(a.exe)
	if a.exe == "" { // what the listing knows by its command line alone
		s = strings.Trim(path.Base(strings.Join(a.args[:min(len(a.args), 1)], "")), "./:")
	}
	if a.name != "" {
		s = a.name
	}
	return s[:min(len(s), 15)]
}

var states = map[byte]string{'S': "sleeping", 'R': "running", 'D': "disk sleep", 'T': "stopped", 'Z': "zombie", 'I': "idle"}

// state is the letter for what a process is doing: the one that asks is running.
func (l procFS) state(x Process, live *process) byte {
	if live == nil {
		return (x.Stat + "S")[0]
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	switch {
	case live == l.self:
		return 'R'
	case live.stopped:
		return 'T'
	}
	return 'S'
}

func (l procFS) status(x Process, live *process, a about, uid int) string {
	st := l.state(x, live)
	ignored, caught, pgid := uint64(0), uint64(0), x.PID
	if live != nil {
		live.mu.Lock()
		ignored, caught = live.ignored, live.caught
		live.mu.Unlock()
		pgid = or0(live.group.Load().number(), pgid)
		if strings.HasSuffix(a.exe, "/bash") {
			caught |= bit(sigCHLD)
		}
	}
	groups := ""
	if uid == 0 {
		groups = "0"
	} else {
		groups = fmt.Sprintf("4 24 27 30 46 101 %d", uid)
	}
	caps := "0000000000000000"
	if uid == 0 {
		caps = "000001ffffffffff"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Name:\t%s\nUmask:\t%04o\nState:\t%c (%s)\nTgid:\t%[5]d\nNgid:\t0\nPid:\t%[5]d\nPPid:\t%[6]d\nTracerPid:\t0\nUid:\t%[7]d\t%[7]d\t%[7]d\t%[7]d\nGid:\t%[7]d\t%[7]d\t%[7]d\t%[7]d\nFDSize:\t256\nGroups:\t%[8]s \nNStgid:\t%[5]d\nNSpid:\t%[5]d\nNSpgid:\t%[9]d\nNSsid:\t%[9]d\nKthread:\t0\n",
		comm(a), a.umask, st, states[st], x.PID, x.PPID, uid, groups, pgid)
	fmt.Fprintf(&b, "VmPeak:\t%8d kB\nVmSize:\t%8d kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t%8d kB\nVmRSS:\t%8d kB\nRssAnon:\t%8d kB\nRssFile:\t%8d kB\nRssShmem:\t       0 kB\nVmData:\t%8d kB\nVmStk:\t     132 kB\nVmExe:\t     %3d kB\nVmLib:\t    1748 kB\nVmPTE:\t      52 kB\nVmSwap:\t       0 kB\nHugetlbPages:\t       0 kB\nCoreDumping:\t0\nTHP_enabled:\t1\nuntag_mask:\t0xffffffffffffffff\nx86_Thread_features:\t\nx86_Thread_features_locked:\t\n",
		x.VSZ, x.VSZ, x.RSS, x.RSS, x.RSS-x.Shared(), x.Shared(), x.VSZ/12, 24+x.RSS%900)
	fmt.Fprintf(&b, "Threads:\t%[8]d\nSigQ:\t0/%[1]d\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t%016x\nSigCgt:\t%016x\nCapInh:\t0000000000000000\nCapPrm:\t%[4]s\nCapEff:\t%[4]s\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\nCpus_allowed_list:\t0-%[5]d\nMems_allowed_list:\t0-1\nvoluntary_ctxt_switches:\t%[6]d\nnonvoluntary_ctxt_switches:\t%[7]d\n",
		telemetry.TaskLimit(l.machine), ignored>>1, caught>>1, caps, max(l.machine.CPUs, 1)-1, 1+x.PID%7, x.PID%3, max(1, x.Threads))
	return b.String()
}

func (l procFS) stat(x Process, live *process, a about) string {
	start := int64(x.Start.Sub(l.machine.Boot).Seconds() * 100)
	pgid, tty, front := x.PID, 0, -1
	if live != nil {
		pgid = or0(live.group.Load().number(), pgid)
	}
	if n, ok := strings.CutPrefix(x.TTY, "pts/"); ok {
		tty, front = 136<<8|atoi(n), pgid
	} else if n, ok := strings.CutPrefix(x.TTY, "ttyS"); ok {
		tty, front = 4<<8|(64+atoi(n)), pgid
	}
	used := int64(0)
	if x.Threads > 0 { // a miner, which everybody asks about
		used = int64(x.CPU * time.Since(x.Start).Seconds())
	}
	return fmt.Sprintf("%d (%s) %c %d %d %d %d %d 4194304 %d 0 0 0 %d 0 0 0 20 0 %d 0 %d %d %d 18446744073709551615 1 1 0 0 0 0 0 4096 65536 0 0 0 17 %d 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
		x.PID, comm(a), l.state(x, live), x.PPID, pgid, pgid, tty, front, 90+x.PID%60, used, max(1, x.Threads), start, x.VSZ*1024, x.RSS/4, x.PID%max(l.machine.CPUs, 1))
}

// maps is a memory map with the program and the C library in it, at addresses of its own.
func (l procFS) maps(exe string, pid int) string {
	at := func(name string, base uint64) uint64 {
		return base + uint64(l.machine.Seed.Int(fmt.Sprintf("aslr/%s/%d", name, pid), 1<<27))<<12
	}
	prog, libc, stack := at("exe", 0x555500000000), at("libc", 0x7f0000000000), at("stack", 0x7ffc00000000)
	inode := 17302000 + l.machine.Seed.Int("inode/"+exe, 9000)
	lib := 17302000 + l.machine.Seed.Int("inode/libc", 9000)
	var b strings.Builder
	line := func(from, to uint64, mode string, off uint64, inode int, name string) {
		dev := "09:00"
		if inode == 0 {
			dev = "00:00"
		}
		s := fmt.Sprintf("%012x-%012x %s %08x %s %d", from, to, mode, off, dev, inode)
		if name != "" {
			s = fmt.Sprintf("%-72s %s", s, name)
		}
		b.WriteString(strings.TrimRight(s, " ") + "\n")
	}
	line(prog, prog+0x2f000, "r--p", 0, inode, exe)
	line(prog+0x2f000, prog+0x10e000, "r-xp", 0x2f000, inode, exe)
	line(prog+0x10e000, prog+0x143000, "r--p", 0x10e000, inode, exe)
	line(prog+0x143000, prog+0x147000, "r--p", 0x142000, inode, exe)
	line(prog+0x147000, prog+0x150000, "rw-p", 0x146000, inode, exe)
	line(prog+0x1a00000, prog+0x1a21000, "rw-p", 0, 0, "[heap]")
	const so = "/usr/lib/x86_64-linux-gnu/libc.so.6"
	line(libc, libc+0x28000, "r--p", 0, lib, so)
	line(libc+0x28000, libc+0x1b0000, "r-xp", 0x28000, lib, so)
	line(libc+0x1b0000, libc+0x1ff000, "r--p", 0x1b0000, lib, so)
	line(libc+0x1ff000, libc+0x203000, "r--p", 0x1fe000, lib, so)
	line(libc+0x203000, libc+0x205000, "rw-p", 0x202000, lib, so)
	line(libc+0x205000, libc+0x212000, "rw-p", 0, 0, "")
	line(stack, stack+0x21000, "rw-p", 0, 0, "[stack]")
	line(stack+0x9a000, stack+0x9e000, "r--p", 0, 0, "[vvar]")
	line(stack+0x9e000, stack+0xa0000, "r-xp", 0, 0, "[vdso]")
	b.WriteString("ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]\n")
	return b.String()
}
