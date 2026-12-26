package world

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// KernelBuild is what uname -v prints.
const KernelBuild = "#138-Ubuntu SMP PREEMPT_DYNAMIC Fri Jul 31 22:41:49 UTC 2026"

const nvrmBuild = "Release Build  (dvs-builder@U22-I3-AE18-16-4)  Tue Jul  7 12:18:12 UTC 2026"

// ProcVersion is /proc/version without its newline.
func ProcVersion(m *identity.Machine) string {
	return "Linux version " + m.Versions.Kernel + " (buildd@lcy02-amd64-030) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) " + KernelBuild
}

// CmdLine is /proc/cmdline without its newline.
func CmdLine(m *identity.Machine) string {
	return "BOOT_IMAGE=/boot/vmlinuz-" + m.Versions.Kernel + " root=UUID=" + FSUUID(m, "root") + " ro console=tty0 console=ttyS0,115200n8 crashkernel=2048M,high iommu=pt init_on_alloc=0 nvme-core.multipath=n"
}

// ProcCPUInfo is /proc/cpuinfo.
func ProcCPUInfo(m *identity.Machine, now time.Time) []byte {
	c := CPUOf(m)
	head := fmt.Sprintf("vendor_id\t: GenuineIntel\ncpu family\t: %d\nmodel\t\t: %d\nmodel name\t: %s\nstepping\t: %d\nmicrocode\t: %s\n", c.Family, c.Model, m.CPUModel, c.Stepping, c.Microcode)
	tail := fmt.Sprintf("fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: %d\nwp\t\t: yes\nflags\t\t: %s\nvmx flags\t: vnmi preemption_timer posted_intr invvpid ept_x_only ept_ad ept_1gb ept_5level flexpriority apicv tsc_offset vtpr mtf vapic ept vpid unrestricted_guest vapic_reg vid ple shadow_vmcs ept_violation_ve pml ept_mode_based_exec tsc_scaling usr_wait_pause notify_vm_exiting ipi_virt\nbugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs bhi vmscape\nbogomips\t: %s\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 52 bits physical, 57 bits virtual\npower management:\n\n", c.CPUIDLevel, c.Flags, c.BogoMIPS)
	var b bytes.Buffer
	b.Grow(m.CPUs * (len(head) + len(tail) + 240))
	for n := range m.CPUs {
		s, core, th := Topology(m, n)
		apic := s<<7 | core<<1 | th
		fmt.Fprintf(&b, "processor\t: %d\n%scpu MHz\t\t: %.3f\ncache size\t: %d KB\nphysical id\t: %d\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\ninitial apicid\t: %d\n%s",
			n, head, telemetry.CPUMHz(m, n, now), c.CacheKB, s, 2*c.CoresPerSocket, core, c.CoresPerSocket, apic, apic, tail)
	}
	return b.Bytes()
}

// Huge is how many large pages somebody had the kernel set aside. Whoever mines does.
type Huge struct{ Small, Large int64 } // of 2 MiB and of 1 GiB

// KB is what they take.
func (h Huge) KB() int64 { return h.Small<<11 + h.Large<<20 }

// ProcMemInfo is /proc/meminfo.
func ProcMemInfo(m *identity.Machine, now time.Time, huge Huge) []byte {
	x := telemetry.MemoryAt(m, now).Without(huge.KB())
	var b bytes.Buffer
	activeFile := (x.Buffers + x.Cached - x.Shmem) * 21 / 100 &^ 3
	of := func(what string, usual int64) int64 { return m.Own().About("meminfo/"+what, usual, 20) }
	low := 5160624 - 2048*int64(m.Own().Int("meminfo/map", 1800)) // what is not mapped in large pages
	inactiveFile := x.Buffers + x.Cached - x.Shmem - activeFile
	for _, l := range []struct {
		k string
		v int64
	}{{"MemTotal", x.Total}, {"MemFree", x.Free}, {"MemAvailable", x.Available}, {"Buffers", x.Buffers}, {"Cached", x.Cached}, {"SwapCached", 0},
		{"Active", x.Anon + x.Shmem + activeFile}, {"Inactive", inactiveFile}, {"Active(anon)", x.Anon + x.Shmem}, {"Inactive(anon)", 0}, {"Active(file)", activeFile}, {"Inactive(file)", inactiveFile},
		{"Unevictable", of("locked", 30448) + 3072}, {"Mlocked", of("locked", 30448)}, {"SwapTotal", 0}, {"SwapFree", 0}, {"Zswap", 0}, {"Zswapped", 0}, {"Dirty", x.Dirty}, {"Writeback", 0}, {"AnonPages", x.Anon}, {"Mapped", x.Mapped},
		{"Shmem", x.Shmem}, {"KReclaimable", x.SReclaimable}, {"Slab", x.SReclaimable + x.SUnreclaim}, {"SReclaimable", x.SReclaimable}, {"SUnreclaim", x.SUnreclaim}, {"KernelStack", of("stack", 101424)}, {"PageTables", of("tables", 684208)},
		{"SecPageTables", 0}, {"NFS_Unstable", 0}, {"Bounce", 0}, {"WritebackTmp", 0}, {"CommitLimit", x.Total / 2}, {"Committed_AS", of("as", 148204416)}, {"VmallocTotal", 13743895347199}, {"VmallocUsed", of("vmalloc", 3320804)}, {"VmallocChunk", 0},
		{"Percpu", of("percpu", 1531904)}, {"HardwareCorrupted", 0}, {"AnonHugePages", of("huge", 21817344) &^ 2047}, {"ShmemHugePages", 0}, {"ShmemPmdMapped", 0}, {"FileHugePages", 0}, {"FilePmdMapped", 0}, {"Unaccepted", 0},
		{"HugePages_Total", -2}, {"HugePages_Free", -2}, {"HugePages_Rsvd", -1}, {"HugePages_Surp", -1}, {"Hugepagesize", 2048}, {"Hugetlb", huge.KB()}, {"DirectMap4k", low}, {"DirectMap2M", 169703088 - low}, {"DirectMap1G", 1979711488}} {
		if l.v < 0 {
			fmt.Fprintf(&b, "%-16s%8d\n", l.k+":", pick(l.v == -2, huge.Small, 0))
			continue
		}
		fmt.Fprintf(&b, "%-16s%*d kB\n", l.k+":", min(8, 23-len(l.k)), l.v)
	}
	return b.Bytes()
}

func procStat(m *identity.Machine, now time.Time) []byte {
	var b, all bytes.Buffer
	var us, sy, id int64
	for n := range m.CPUs {
		u, s, i := telemetry.CPUTicks(m, n, now)
		us, sy, id = us+u, sy+s, id+i
		fmt.Fprintf(&all, "cpu%d %d 0 %d %d %d 0 %d 0 0 0\n", n, u, s, i, i/9000, s/8)
	}
	fmt.Fprintf(&b, "cpu  %d 0 %d %d %d 0 %d 0 0 0\n", us, sy, id, id/9000, sy/8)
	b.Write(all.Bytes())
	soft := telemetry.Counter(m, "softirq", 21000, now)
	part := func(what string, percent int64) int64 {
		return soft / 1000 * (percent*10 + int64(m.Own().Int("softirq/"+what, 30)))
	}
	fmt.Fprintf(&b, "intr %d 0 0 0 0 0 0 0 0 1\nctxt %d\nbtime %d\nprocesses %d\nprocs_running %d\nprocs_blocked 0\nsoftirq %d 0 %d %d %d %d 0 %d %d 0 %d\n",
		telemetry.Counter(m, "intr", 61200, now), telemetry.Counter(m, "ctxt", 94410, now), m.Boot.Unix(), telemetry.Forks(m, now), 9+now.Second()%4, soft, part("timer", 8), 1200+m.Own().Int("softirq/tx", 9000), part("net", 27), part("block", 1), 4000+m.Own().Int("softirq/tasklet", 60000), part("sched", 35), part("rcu", 22))
	return b.Bytes()
}

// ProcUptime returns the two numbers of /proc/uptime: time up, and time idle summed over the processors.
func ProcUptime(m *identity.Machine, now time.Time) (up, idle float64) {
	up = now.Sub(m.Boot).Seconds()
	return up, up * float64(m.CPUs) * 0.954
}

func procNetDev(m *identity.Machine, now time.Time) []byte {
	var b bytes.Buffer
	b.WriteString("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
	line := func(name string, rx, tx float64) {
		r, t := telemetry.Counter(m, name+"/rx", rx, now), telemetry.Counter(m, name+"/tx", tx, now)
		if name == "lo" { // what is sent there arrives there
			fmt.Fprintf(&b, "%6s: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n", name, r, r/931, r, r/931)
			return
		}
		fmt.Fprintf(&b, "%6s: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n", name, r, r/931, t, t/1187)
	}
	line("lo", 31220, 31220)
	for _, n := range NICs(m) {
		line(n.Name, n.Rx, n.Tx)
	}
	return b.Bytes()
}

// hexAddr is an address as /proc/net/tcp writes it: each 32-bit word byte-swapped.
func hexAddr(b []byte) string {
	var s strings.Builder
	for i := 0; i+4 <= len(b); i += 4 {
		fmt.Fprintf(&s, "%02X%02X%02X%02X", b[i+3], b[i+2], b[i+1], b[i])
	}
	return s.String()
}

func procNetSock(m *identity.Machine, udp, v6 bool) []byte {
	var b bytes.Buffer
	switch {
	case v6:
		b.WriteString("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	case udp:
		b.WriteString("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops             \n")
	default:
		b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     \n")
	}
	n := 0
	for _, s := range Sockets(m, nil) {
		if s.UDP != udp || s.Local.Addr().Is6() != v6 {
			continue
		}
		a := s.Local.Addr().AsSlice()
		st := pick(udp, "07", "0A")
		fmt.Fprintf(&b, "%4d: %s:%04X %s:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", n, hexAddr(a), s.Local.Port(), strings.Repeat("0", len(a)*2), st, s.Node())
		n++
	}
	return b.Bytes()
}

// Node is the number of a socket's inode.
func (s Socket) Node() int { return SocketNode(s.PID, s.FD) }

// SocketNode is Node for what a process has open under a number.
func SocketNode(pid, fd int) int { return 31000 + pid*3 + fd }

// opened is what a process has open: the sockets that it listens on, and what programs of its kind have besides.
func opened(m *identity.Machine, p shell.Process, journal int, l []Socket) map[int]string {
	null, log := "/dev/null", "socket:["+strconv.Itoa(journal)+"]"
	fds, last := map[int]string{0: null, 1: log, 2: log}, 4
	if p.PID == 1 {
		fds = map[int]string{0: null, 1: null, 2: null, 3: "/dev/kmsg", 5: "anon_inode:[signalfd]", 6: "anon_inode:inotify", 7: "/sys/fs/cgroup", 8: "anon_inode:[timerfd]", 9: "/usr/lib/modules", 10: "/proc/swaps"}
		for i, s := range l {
			if s.Systemd {
				fds[30+i] = "socket:[" + strconv.Itoa(s.Node()) + "]"
			}
		}
		last = 10
	}
	for _, s := range l {
		if s.PID == p.PID {
			fds[s.FD], last = "socket:["+strconv.Itoa(s.Node())+"]", max(last, s.FD)
		}
	}
	more := []string{"anon_inode:[eventpoll]", "anon_inode:[eventfd]"}
	for i := 3; i <= last; i++ {
		if fds[i] != "" {
			continue
		}
		if fds[i] = "socket:[" + strconv.Itoa(journal+i) + "]"; len(more) > 0 {
			fds[i], more = more[0], more[1:]
		}
	}
	if strings.HasPrefix(p.Args, "VLLM") {
		fds[18] = "/dev/nvidiactl"
		for i := range m.GPUs {
			fds[19+i] = "/dev/nvidia" + strconv.Itoa(i)
		}
	}
	return fds
}

// ProcStatus is /proc/<pid>/status.
// View is how a process stands to the rest of the machine: what its files in /proc say about it.
type View struct {
	UID       int
	Dir, Unit string // its working directory and control group
	Env       []string
	Caps      string         // the set it has in a container; empty for the usual ones
	FDs       map[int]string // what it has open; nil for no more than the null device and a pipe
}

// gid is the group of whoever a process belongs to.
func (v View) gid(m *identity.Machine) int {
	for _, a := range Accounts(m) {
		if v.UID != 0 && a.UID == v.UID {
			return a.GID
		}
	}
	return v.UID
}

func procStatus(m *identity.Machine, p shell.Process, v View) []byte {
	uid, gid := v.UID, v.gid(m)
	st := map[byte]string{'S': "S (sleeping)", 'R': "R (running)", 'I': "I (idle)", 'D': "D (disk sleep)"}[p.Stat[0]]
	var b bytes.Buffer
	fmt.Fprintf(&b, "Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%[6]d\t%[6]d\t%[6]d\t%[6]d\nGid:\t%[8]d\t%[8]d\t%[8]d\t%[8]d\nFDSize:\t128\nGroups:\t \nNStgid:\t%[3]d\nNSpid:\t%[3]d\nNSpgid:\t%[3]d\nNSsid:\t%[3]d\nKthread:\t%[7]d\n", Comm(p.Args), st, p.PID, p.PID, p.PPID, uid, pick(p.VSZ == 0, 1, 0), gid)
	threads := 1
	if p.VSZ > 0 {
		if strings.Contains(p.Stat, "l") {
			threads = 8 + p.PID%57
		}
		fmt.Fprintf(&b, "VmPeak:\t%8d kB\nVmSize:\t%8d kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t%8d kB\nVmRSS:\t%8d kB\nRssAnon:\t%8d kB\nRssFile:\t%8d kB\nRssShmem:\t       0 kB\nVmData:\t%8d kB\nVmStk:\t     132 kB\nVmExe:\t     784 kB\nVmLib:\t    9812 kB\nVmPTE:\t     120 kB\nVmSwap:\t       0 kB\n", p.VSZ+64, p.VSZ, p.RSS+48, p.RSS, p.RSS-p.Shared(), p.Shared(), p.VSZ/6)
	}
	all := fmt.Sprintf("0-%d", m.CPUs-1)
	fmt.Fprintf(&b, "Threads:\t%d\nSigQ:\t0/%d\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000001000\nSigCgt:\t0000000180004002\nCapInh:\t0000000000000000\nCapPrm:\t%[3]s\nCapEff:\t%[3]s\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\nCpus_allowed_list:\t%[4]s\nMems_allowed_list:\t0-1\nvoluntary_ctxt_switches:\t%[5]d\nnonvoluntary_ctxt_switches:\t%[6]d\n",
		threads, telemetry.TaskLimit(m), pick(uid == 0, "000001ffffffffff", "0000000000000000"), all, 40+p.PID%900, p.PID%37)
	if v.Caps != "" && uid == 0 {
		return []byte(strings.NewReplacer("000001ffffffffff", v.Caps, "Seccomp:\t0", "Seccomp:\t2", "Seccomp_filters:\t0", "Seccomp_filters:\t1").Replace(b.String()))
	}
	return b.Bytes()
}

func procPIDStat(m *identity.Machine, p shell.Process) []byte {
	start := int64(p.Start.Sub(m.Boot).Seconds() * 100)
	return fmt.Appendf(nil, "%d (%s) %c %d %d %d 0 -1 4194560 2911 0 3 0 %d %d 0 0 20 0 1 0 %d %d %d 18446744073709551615 1 1 0 0 0 0 0 4096 65536 0 0 0 17 %d 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
		p.PID, Comm(p.Args), p.Stat[0], p.PPID, p.PID, p.PID, int64(p.Time.Seconds()*80), int64(p.Time.Seconds()*20), start, p.VSZ*1024, p.RSS/4, p.PID%m.CPUs)
}

func (b *builder) proc(now time.Time) {
	t, m, boot := b.t, b.m, b.m.Boot
	gen := func(p string, f func(now time.Time) []byte) { t.Gen("/proc/"+p, 0o444, boot, f) }
	text := func(p, s string) { t.File("/proc/"+p, 0o444, boot, s) }
	t.Dir("/proc", 0o555, boot)
	gen("cpuinfo", func(now time.Time) []byte { return ProcCPUInfo(m, now) })
	gen("meminfo", func(now time.Time) []byte { return ProcMemInfo(m, now, Huge{}) })
	gen("stat", func(now time.Time) []byte { return procStat(m, now) })
	gen("uptime", func(now time.Time) []byte { return procUptime(m, now) })
	procs := Processes(m, now)
	inside := map[int]Pod{}
	for _, p := range Pods(m) {
		inside[p.PID], inside[p.Pause()] = p, p
	}
	gen("loadavg", func(now time.Time) []byte {
		l := telemetry.LoadAt(m, now)
		return fmt.Appendf(nil, "%.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], 9+now.Second()%4, len(procs)*3+411, telemetry.PIDAt(m, now))
	})
	text("version", ProcVersion(m)+"\n")
	text("version_signature", "Ubuntu "+strings.TrimSuffix(m.Versions.Kernel, "-generic")+".138-generic 6.8.12\n")
	text("cmdline", CmdLine(m)+"\n")
	text("filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tcpuset\nnodev\tdevtmpfs\nnodev\tsecurityfs\nnodev\tbpf\nnodev\tpipefs\nnodev\thugetlbfs\nnodev\tdevpts\n\text3\n\text2\n\text4\n\tsquashfs\n\tvfat\nnodev\tfuse\n\tfuseblk\nnodev\toverlay\nnodev\tnfs\nnodev\tnfs4\n")
	text("swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	text("mdstat", MDStat(m))
	text("devices", "Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  4 ttyS\n  5 /dev/tty\n  5 /dev/console\n  5 /dev/ptmx\n 10 misc\n 13 input\n 29 fb\n136 pts\n195 nvidia\n195 nvidiactl\n231 infiniband_verbs\n241 nvme-generic\n242 nvme\n504 nvidia-uvm\n505 nvidia-nvswitch\n506 nvidia-nvlink\n507 nvidia-caps\n\nBlock devices:\n  7 loop\n  9 md\n253 device-mapper\n259 blkext\n")
	text("partitions", b.partitions())
	gen("modules", func(time.Time) []byte { return []byte(ProcModules(Modules(m))) })
	gen("interrupts", func(now time.Time) []byte { return interrupts(m, now) })
	for _, k := range []string{"kallsyms", "kcore", "kmsg", "sysrq-trigger"} {
		t.File("/proc/"+k, 0o400, boot, "")
	}
	mounts := ProcMounts(m)
	for _, p := range []string{"self/mounts", "1/mounts"} {
		text(p, mounts)
	}
	var mi strings.Builder
	for i, x := range Mounts(m) {
		fmt.Fprintf(&mi, "%d %d %s / %s %s shared:%d - %s %s rw\n", 24+i, pick(x.Target == "/", 1, 29), x.Dev, x.Target, x.Opts, i+2, x.FS, x.Source)
	}
	text("self/mountinfo", mi.String())
	t.Link("/proc/mounts", "self/mounts", boot)
	t.Link("/proc/net", "self/net", boot)
	b.procNet()
	b.procSys()

	// The driver's own files.
	text("driver/nvidia/version", "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  "+m.Versions.Driver+"  "+nvrmBuild+"\nGCC version:  gcc version 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1) \n")
	text("driver/nvidia/params", "ResmanDebugLevel: 4294967295\nRmLogonRC: 1\nModifyDeviceFiles: 1\nDeviceFileUID: 0\nDeviceFileGID: 0\nDeviceFileMode: 438\nInitializeSystemMemoryAllocations: 1\nUsePageAttributeTable: 4294967295\nEnableMSI: 1\nEnablePCIeGen3: 0\nMemoryPoolSize: 0\nEnableStreamMemOPs: 0\nEnableResizableBar: 0\nEnableGpuFirmware: 18\nPreserveVideoMemoryAllocations: 0\nGrdmaPciTopoCheckOverride: 0\n")
	text("driver/nvidia/registry", "Binary: \"\"\n")
	fw := FirmwareOf(m)
	for i, g := range m.GPUs {
		bus := "0000:" + strings.ToLower(g.BusID[9:])
		text("driver/nvidia/gpus/"+bus+"/information", fmt.Sprintf("Model: \t\t %s\nIRQ:   \t\t %d\nGPU UUID: \t %s\nVideo BIOS: \t %s\nBus Type: \t PCIe\nDMA Size: \t 57 bits\nDMA Mask: \t 0x1ffffffffffffff\nBus Location: \t %s\nDevice Minor: \t %d\nGPU Firmware: \t %s\nGPU Excluded:\t No\n",
			m.GPUName, irq(m)+i, g.UUID, strings.ToLower(fw.VBIOS), bus, g.Minor, m.Versions.Driver))
		text("driver/nvidia/gpus/"+bus+"/registry", "Binary: \"\"\n")
	}

	// A directory for each process.
	env, dirs := map[string][]string{}, map[string]string{}
	for _, u := range Services(m, nil) {
		env[u.Name], dirs[u.Name] = u.Env, u.Dir
	}
	accounts, containers, ears := Accounts(m)[1:], Containers(m), Sockets(m, nil)
	above := map[int]int{} // the parent of a process, or whoever above it is a service
	for _, p := range procs {
		if above[p.PID] = p.PPID; b.unit[p.PPID] == "" && above[p.PPID] != 0 {
			above[p.PID] = above[p.PPID]
		}
	}
	for _, p := range procs {
		v := View{Dir: pick(strings.Contains(p.Args, "vllm") || strings.HasPrefix(p.Args, "VLLM"), "/vllm-workspace", cmp.Or(dirs[b.unit[p.PID]], "/")), Unit: "system.slice/" + b.unit[p.PID] + ".service",
			Env: []string{"LANG=en_US.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}}
		journal := 19000 + m.Seed.Int("journal/"+cmp.Or(b.unit[p.PID], strconv.Itoa(p.PPID)), 11000)
		for _, a := range accounts {
			if a.Name == p.User {
				v.UID = a.UID
				if b.unit[p.PID] != "" {
					v.Env = append(v.Env, "HOME="+a.Home, "LOGNAME="+a.Name, "USER="+a.Name, "SHELL="+a.Shell)
				}
			}
		}
		if u := b.unit[p.PID]; u != "" { // in the order of systemd
			v.Env = append(v.Env, "INVOCATION_ID="+m.Seed.Hex("invocation/"+u+"/"+strconv.FormatInt(p.Start.Unix(), 10), 32), "JOURNAL_STREAM=9:"+strconv.Itoa(journal), "SYSTEMD_EXEC_PID="+strconv.Itoa(p.PID),
				"MEMORY_PRESSURE_WATCH="+cgroupDir+"/"+v.Unit+"/memory.pressure", "MEMORY_PRESSURE_WRITE=c29tZSAyMDAwMDAgMjAwMDAwMAA=")
			v.Env = append(v.Env, env[u]...)
		}
		v.FDs = opened(m, p, journal, ears)
		if p.PID == 1 {
			v.Unit, v.Env = "init.scope", []string{"HOME=/", "TERM=linux", "BOOT_IMAGE=/boot/vmlinuz-" + m.Versions.Kernel}
		} else if b.unit[p.PID] == "" {
			v.Unit = "system.slice/" + cmp.Or(b.unit[above[p.PID]], beside(p), pick(m.Serves(), "containerd", "docker")) + ".service"
			if x, ok := inside[p.PID]; ok {
				v.Unit = x.Slice(m)
				v.Env = append(v.Env, "HOSTNAME="+pick(x.HostNet, m.Hostname, x.Name), "KUBERNETES_SERVICE_HOST=10.96.0.1", "KUBERNETES_SERVICE_PORT=443")
			}
			for _, c := range containers {
				if p.PID == c.PID || strings.HasPrefix(c.Name, "vllm") && strings.HasPrefix(p.Args, "VLLM::") {
					v.Unit = "system.slice/docker-" + c.ID + ".scope"
					v.Env = append(append(v.Env, "HOSTNAME="+c.ID[:12]), append(slices.Clone(c.Env), "HOME=/root")...)
				}
			}
		}
		AddProcess(t, m, p, v)
	}

	// /proc/self is whoever reads it. That is nearly always cat, and the shell engine may do better.
	self := func(now time.Time) shell.Process {
		pid := telemetry.PIDAt(m, now) + 9
		return shell.Process{PID: pid, PPID: pid - 6, User: "root", Stat: "R", VSZ: 5900, RSS: 1920, Start: now, Args: "cat"}
	}
	text("self/comm", "cat\n")
	t.File("/proc/self/cmdline", 0o444, boot, "cat\x00/proc/self/cmdline\x00")
	gen("self/status", func(now time.Time) []byte { return procStatus(m, self(now), View{}) })
	gen("self/stat", func(now time.Time) []byte { return procPIDStat(m, self(now)) })
	gen("self/cgroup", func(now time.Time) []byte {
		return fmt.Appendf(nil, "0::/user.slice/user-0.slice/session-%d.scope\n", SessionAt(m, now))
	})
	text("self/limits", procLimits(m))
	text("self/maps", "5c1f0a3d2000-5c1f0a3d4000 r--p 00000000 09:00 17302731                   /usr/bin/cat\n5c1f0a3d4000-5c1f0a3d9000 r-xp 00002000 09:00 17302731                   /usr/bin/cat\n7f3b0b200000-7f3b0b228000 r--p 00000000 09:00 17305188                   /usr/lib/x86_64-linux-gnu/libc.so.6\n7f3b0b228000-7f3b0b3b0000 r-xp 00028000 09:00 17305188                   /usr/lib/x86_64-linux-gnu/libc.so.6\n7ffd3c5e2000-7ffd3c603000 rw-p 00000000 00:00 0                          [stack]\n")
	t.File("/proc/self/environ", 0o400, boot, "SHELL=/bin/bash\x00HOME=/root\x00LANG=en_US.UTF-8\x00USER=root\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00")
	t.Link("/proc/self/exe", "/usr/bin/cat", boot)
	t.Link("/proc/self/root", "/", boot)
	t.Link("/proc/self/cwd", "/root", boot)
	for i := range 3 {
		t.Link("/proc/self/fd/"+strconv.Itoa(i), "/dev/pts/0", boot)
	}
	t.Link("/proc/thread-self", "self", boot)
}

// procLimits is what ulimit -a says, in the words of the kernel.
func procLimits(m *identity.Machine) string {
	tasks, locked := strconv.FormatInt(telemetry.TaskLimit(m), 10), strconv.FormatInt(telemetry.MemoryAt(m, m.Boot).Total/8*1024, 10)
	var b strings.Builder
	const row = "%-25s %-20s %-20s %-10s\n"
	fmt.Fprintf(&b, row, "Limit", "Soft Limit", "Hard Limit", "Units")
	const no = "unlimited"
	for _, x := range [][4]string{{"cpu time", no, no, "seconds"}, {"file size", no, no, "bytes"}, {"data size", no, no, "bytes"}, {"stack size", "8388608", no, "bytes"}, {"core file size", "0", no, "bytes"}, {"resident set", no, no, "bytes"},
		{"processes", tasks, tasks, "processes"}, {"open files", "1024", "1048576", "files"}, {"locked memory", locked, locked, "bytes"}, {"address space", no, no, "bytes"}, {"file locks", no, no, "locks"}, {"pending signals", tasks, tasks, "signals"},
		{"msgqueue size", "819200", "819200", "bytes"}, {"nice priority", "0", "0", ""}, {"realtime priority", "0", "0", ""}, {"realtime timeout", no, no, "us"}} {
		fmt.Fprintf(&b, row, "Max "+x[0], x[1], x[2], x[3])
	}
	return b.String()
}

// AddProcess gives p its directory in /proc. A kernel thread has an empty command line and no program.
func AddProcess(t *vfs.Tree, m *identity.Machine, p shell.Process, v View) {
	d, gid := "/proc/"+strconv.Itoa(p.PID), v.gid(m)
	t.Add(d, &vfs.Node{Mode: fs.ModeDir | 0o555, UID: v.UID, GID: gid, MTime: p.Start})
	t.Add(d+"/comm", &vfs.Node{Mode: 0o644, UID: v.UID, GID: gid, MTime: p.Start, Data: []byte(Comm(p.Args) + "\n")})
	t.Gen(d+"/status", 0o444, p.Start, func(time.Time) []byte { return procStatus(m, p, v) })
	t.Gen(d+"/stat", 0o444, p.Start, func(time.Time) []byte { return procPIDStat(m, p) })
	exe := Exe(p.Args)
	if exe == "" {
		t.File(d+"/cmdline", 0o444, p.Start, "")
		t.File(d+"/environ", 0o400, p.Start, "")
		t.Add(d+"/fd", &vfs.Node{Mode: fs.ModeDir | 0o500, MTime: p.Start})
		return
	}
	if v.FDs == nil {
		out := "pipe:[" + strconv.Itoa(31000+p.PID*3) + "]"
		v.FDs = map[int]string{0: "/dev/null", 1: out, 2: out}
	}
	t.Add(d+"/fd", &vfs.Node{Mode: fs.ModeDir | 0o500, UID: v.UID, GID: gid, MTime: p.Start})
	for n, to := range v.FDs {
		t.Add(d+"/fd/"+strconv.Itoa(n), &vfs.Node{Mode: fs.ModeSymlink | 0o700, UID: v.UID, GID: gid, MTime: p.Start, Target: to})
	}
	t.File(d+"/cmdline", 0o444, p.Start, strings.ReplaceAll(p.Args, " ", "\x00")+"\x00")
	t.Link(d+"/exe", exe, p.Start)
	t.Link(d+"/cwd", v.Dir, p.Start)
	t.Link(d+"/root", "/", p.Start)
	t.File(d+"/cgroup", 0o444, p.Start, "0::/"+v.Unit+"\n")
	t.Add(d+"/environ", &vfs.Node{Mode: 0o400, UID: v.UID, GID: gid, MTime: p.Start, Data: []byte(strings.Join(v.Env, "\x00") + "\x00")})
}

func (b *builder) procNet() {
	m := b.m
	add := func(name string, f func(now time.Time) []byte) { b.t.Gen("/proc/self/net/"+name, 0o444, m.Boot, f) }
	add("dev", func(now time.Time) []byte { return procNetDev(m, now) })
	add("tcp", func(time.Time) []byte { return procNetSock(m, false, false) })
	add("tcp6", func(time.Time) []byte { return procNetSock(m, false, true) })
	add("udp", func(time.Time) []byte { return procNetSock(m, true, false) })
	add("udp6", func(time.Time) []byte { return procNetSock(m, true, true) })
	add("route", func(time.Time) []byte {
		var o bytes.Buffer
		o.WriteString("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n")
		fmt.Fprintf(&o, "%s\t00000000\t%s\t0003\t0\t0\t0\t00000000\t0\t0\t0                                                                          \n", Uplink(m), hexAddr(m.Gateway.AsSlice()))
		for _, n := range NICs(m) {
			if n.Name == "flannel.1" { // what leads to the other machines' pods
				for _, r := range PodRoutes(m) {
					fmt.Fprintf(&o, "%s\t%s\t%[2]s\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0                                                                          \n", n.Name, hexAddr(r.Addr().AsSlice()))
				}
				continue
			}
			if n.Addr.IsValid() {
				net := n.Addr.Masked().Addr()
				mask := ^uint32(0) << (32 - n.Addr.Bits())
				fmt.Fprintf(&o, "%s\t%s\t00000000\t0001\t0\t0\t0\t%s\t0\t0\t0                                                                          \n", n.Name, hexAddr(net.AsSlice()), hexAddr([]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)}))
			}
		}
		return o.Bytes()
	})
	add("arp", func(time.Time) []byte {
		var o bytes.Buffer
		o.WriteString("IP address       HW type     Flags       HW address            Mask     Device\n")
		for _, n := range Neighbours(m) {
			fmt.Fprintf(&o, "%-16s 0x1         0x2         %s     *        %s\n", n.IP, n.MAC, n.Name)
		}
		return o.Bytes()
	})
}

// Neighbours is the ARP table: Name holds the interface.
func Neighbours(m *identity.Machine) []Host {
	up := Uplink(m)
	_, nfs := StorageNet(m)
	out := []Host{{up, m.Gateway, m.Seed.MAC("mac/gw", "00:1c:73")}}
	for _, h := range Hosts(m) {
		if h.IP != m.PrivateIP {
			out = append(out, Host{up, h.IP, h.MAC})
		}
	}
	out = append(out, Host{up, m.WinIP, m.WinMAC})
	if n := Neighbour(m, nfs); n != nil && n.Role != m.Role {
		out = append(out, Host{NICs(m)[2].Name, nfs, NICs(n)[2].MAC})
	}
	if m.Serves() {
		return out
	}
	d := "172.17.0."
	for i := range 2 {
		out = append(out, Host{"docker0", mustAddr(d + strconv.Itoa(i+2)), ContainerMAC(i)})
	}
	return out
}

// Sysctls lists the kernel settings /proc/sys shows.
func Sysctls(m *identity.Machine) map[string]string {
	return map[string]string{"kernel.ostype": "Linux", "kernel.osrelease": m.Versions.Kernel, "kernel.version": KernelBuild, "kernel.hostname": m.Hostname, "kernel.domainname": "(none)",
		"kernel.random.boot_id": m.Own().UUID("boot-id/" + strconv.FormatInt(m.Boot.Unix(), 10)), "kernel.random.entropy_avail": "256", "kernel.random.poolsize": "256", "kernel.pid_max": "4194304", "kernel.threads-max": strconv.FormatInt(2*telemetry.TaskLimit(m), 10),
		"kernel.randomize_va_space": "2", "kernel.dmesg_restrict": "1", "kernel.kptr_restrict": "1", "kernel.perf_event_paranoid": "4", "kernel.yama.ptrace_scope": "1", "kernel.sysrq": "176",
		"kernel.unprivileged_userns_clone": "1", "kernel.apparmor_restrict_unprivileged_userns": "1", "kernel.core_pattern": "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", "kernel.core_uses_pid": "0", "kernel.panic": "10", "kernel.panic_on_oops": "1", "kernel.tainted": "12288",
		"kernel.shmmax": "18446744073692774399", "kernel.shmall": "18446744073692774399", "kernel.msgmax": "8192", "kernel.numa_balancing": "0", "kernel.watchdog": "1", "kernel.nmi_watchdog": "0", "kernel.modules_disabled": "0", "kernel.unprivileged_bpf_disabled": "2",
		"vm.swappiness": "60", "vm.nr_hugepages": "0", "vm.overcommit_memory": "1", "vm.overcommit_ratio": "50", "vm.max_map_count": "1048576", "vm.dirty_ratio": "20", "vm.dirty_background_ratio": "10", "vm.drop_caches": "0", "vm.min_free_kbytes": "90112", "vm.vfs_cache_pressure": "100", "vm.panic_on_oom": "0", "vm.mmap_min_addr": "65536",
		"fs.file-max": "9223372036854775807", "fs.file-nr": strconv.FormatInt(m.Own().About("proc/files", 14000, 25)/32*32, 10) + "\t0\t9223372036854775807", "fs.nr_open": "1048576", "fs.inotify.max_user_watches": "1048576", "fs.inotify.max_user_instances": "8192", "fs.protected_hardlinks": "1", "fs.protected_symlinks": "1", "fs.suid_dumpable": "2",
		"net.ipv4.ip_forward": "1", "net.ipv4.tcp_syncookies": "1", "net.ipv4.tcp_congestion_control": "cubic", "net.ipv4.tcp_available_congestion_control": "reno cubic", "net.ipv4.ip_local_port_range": "32768\t60999", "net.ipv4.tcp_fin_timeout": "60", "net.ipv4.tcp_tw_reuse": "2", "net.ipv4.tcp_max_syn_backlog": "4096", "net.ipv4.tcp_rmem": "4096\t131072\t6291456", "net.ipv4.tcp_wmem": "4096\t16384\t4194304",
		"net.ipv4.conf.all.rp_filter": "2", "net.ipv4.conf.default.rp_filter": "2", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.forwarding": "1", "net.ipv4.icmp_echo_ignore_all": "0", "net.ipv6.conf.all.disable_ipv6": "0", "net.ipv6.conf.default.disable_ipv6": "0", "net.ipv6.conf.all.forwarding": "1",
		"net.core.somaxconn": "4096", "net.core.rmem_max": "212992", "net.core.wmem_max": "212992", "net.core.netdev_max_backlog": "1000", "net.core.default_qdisc": "fq_codel", "net.netfilter.nf_conntrack_max": "262144", "net.netfilter.nf_conntrack_count": strconv.FormatInt(m.Own().About("proc/conntrack", 160, 40), 10)}
}

func (b *builder) procSys() {
	for k, v := range Sysctls(b.m) {
		b.t.File("/proc/sys/"+strings.ReplaceAll(k, ".", "/"), 0o644, b.m.Boot, v+"\n")
	}
	b.t.Gen("/proc/sys/kernel/random/uuid", 0o444, b.m.Boot, func(time.Time) []byte {
		var x [16]byte
		_, _ = rand.Read(x[:])
		x[6], x[8] = x[6]&0xf|0x40, x[8]&0x3f|0x80
		return fmt.Appendf(nil, "%x-%x-%x-%x-%x\n", x[:4], x[4:6], x[6:8], x[8:10], x[10:])
	})
	b.t.File("/proc/sys/fs/binfmt_misc/status", 0o644, b.m.Boot, "enabled\n")
}

// MDStat is /proc/mdstat.
func MDStat(m *identity.Machine) string {
	if m.Serves() {
		s := "Personalities : [raid1] [raid6] [raid5] [raid4] [linear] [raid0] [raid10] \n"
		if d := Disks(m); len(d) > 2 {
			s += "md1 : active raid6"
			for i := len(d) - 1; i > 1; i-- {
				s += fmt.Sprintf(" %s[%d]", d[i].Name, i-2)
			}
			s += fmt.Sprintf("\n      %d blocks super 1.2 level 6, 512k chunk, algorithm 2 [%d/%[2]d] [%s]\n      bitmap: 2/229 pages [8KB], 65536KB chunk\n\n", RaidBlocks(m), len(d)-2, strings.Repeat("U", len(d)-2))
		}
		return s + "md0 : active raid1 nvme1n1p2[1] nvme0n1p2[0]\n      1874716672 blocks super 1.2 [2/2] [UU]\n      bitmap: 3/14 pages [12KB], 65536KB chunk\n\nunused devices: <none>\n"
	}
	return "Personalities : [raid1] [raid0] [linear] [raid6] [raid5] [raid4] [raid10] \nmd1 : active raid0 nvme9n1[7] nvme8n1[6] nvme7n1[5] nvme6n1[4] nvme5n1[3] nvme4n1[2] nvme3n1[1] nvme2n1[0]\n      30004846592 blocks super 1.2 512k chunks\n      \nmd0 : active raid1 nvme1n1p2[1] nvme0n1p2[0]\n      1874716672 blocks super 1.2 [2/2] [UU]\n      bitmap: 3/14 pages [12KB], 65536KB chunk\n\nunused devices: <none>\n"
}

func (b *builder) partitions() string {
	var o strings.Builder
	o.WriteString("major minor  #blocks  name\n\n")
	n := 0
	row := func(maj, min int, blocks int64, name string) {
		fmt.Fprintf(&o, "%4d %8d %10d %s\n", maj, min, blocks, name)
	}
	for _, d := range Disks(b.m) {
		row(259, n, d.Bytes/1024, d.Name)
		n++
		if d.Boot {
			row(259, n, 524288, d.Name+"p1")
			row(259, n+1, 1874848768, d.Name+"p2")
			n += 2
		}
	}
	row(9, 0, 1874716672, "md0")
	if n := RaidBlocks(b.m); n > 0 {
		row(9, 1, n, "md1")
	}
	return o.String()
}

// NoIPoIB is the file that keeps the kernel from making network interfaces for the InfiniBand ports.
func NoIPoIB(m *identity.Machine) string {
	return "/etc/modprobe.d/" + m.Pick("ipoib/file", "ib_ipoib", "ipoib", "no-ipoib", "blacklist-ipoib", "disable-ipoib", "local", "infiniband", m.Story.Slug) + ".conf"
}

// Module is a loaded kernel module.
type Module struct {
	Name string
	Size int
	By   string // the modules that use it, comma separated
	Uses int
}

// Modules lists the loaded kernel modules of a machine, newest first.
func Modules(m *identity.Machine) (l []Module) {
	if Clustered(m) { // the overlay network of its pods
		l = append(l, Module{"vxlan", 155648, "", 0}, Module{"ip6_udp_tunnel", 16384, "vxlan", 1}, Module{"udp_tunnel", 32768, "vxlan", 1}, Module{"veth", 45056, "", 0}, Module{"br_netfilter", 32768, "", 0})
	}
	l = append(l, allModules...)
	if !m.Serves() {
		return l
	}
	// The servers have neither GPUs nor InfiniBand, but other cards.
	alien := regexp.MustCompile(`^(nvidia.*|rdma_.*|iw_cm|ib_.*|mlx.*|psample|tls|pci_hyperv_intf|ast|idxd.*)$`)
	l = slices.DeleteFunc(l, func(x Module) bool { return alien.MatchString(x.Name) })
	l = append(l, Module{"mgag200", 77824, "", 0}, Module{"i2c_algo_bit", 16384, "mgag200", 1}, Module{"tg3", 200704, "", 0}, Module{"bnxt_en", 442368, "", 0})
	if m.Role == "storage" {
		l = append([]Module{{"nfsd", 884736, "", 17}, {"auth_rpcgss", 184320, "nfsd,rpcsec_gss_krb5", 2}, {"nfs_acl", 12288, "nfsd", 1}}, l...)
		for i := range l {
			switch x := &l[i]; x.Name {
			case "lockd", "grace":
				x.By, x.Uses = "nfsd,"+x.By, x.Uses+1
			case "sunrpc":
				x.By, x.Uses = "nfsd,auth_rpcgss,nfs_acl,"+x.By, x.Uses+4
			}
		}
	}
	return l
}

var allModules = []Module{{"xt_conntrack", 12288, "", 2}, {"nft_chain_nat", 12288, "", 4}, {"xt_MASQUERADE", 16384, "", 2}, {"nf_nat", 61440, "nft_chain_nat,xt_MASQUERADE", 2}, {"nf_conntrack", 200704, "xt_conntrack,nf_nat,xt_MASQUERADE", 3}, {"nf_defrag_ipv6", 24576, "nf_conntrack", 1}, {"nf_defrag_ipv4", 12288, "nf_conntrack", 1},
	{"xt_addrtype", 12288, "", 2}, {"nft_compat", 20480, "", 6}, {"nf_tables", 376832, "nft_compat,nft_chain_nat", 126}, {"nfnetlink", 20480, "nft_compat,nf_tables", 3}, {"bridge", 421888, "", 0}, {"stp", 12288, "bridge", 1}, {"llc", 16384, "bridge,stp", 2}, {"overlay", 212992, "", 2},
	{"nvidia_uvm", 4214784, "", 34}, {"nvidia_drm", 139264, "", 0}, {"nvidia_modeset", 1748992, "nvidia_drm", 1}, {"nvidia_peermem", 16384, "", 0}, {"nvidia", 14458880, "nvidia_uvm,nvidia_modeset,nvidia_peermem,nvidia_drm", 1204},
	{"rpcsec_gss_krb5", 36864, "", 0}, {"nfsv4", 1118208, "", 1}, {"nfs", 577536, "nfsv4", 2}, {"lockd", 143360, "nfs", 1}, {"grace", 12288, "lockd", 1}, {"netfs", 61440, "nfs", 1}, {"sunrpc", 802816, "nfsv4,rpcsec_gss_krb5,lockd,nfs", 18},
	{"rdma_ucm", 32768, "", 0}, {"rdma_cm", 147456, "rdma_ucm", 1}, {"iw_cm", 61440, "rdma_cm", 1}, {"ib_umad", 45056, "", 16}, {"ib_cm", 155648, "rdma_cm", 1}, {"mlx5_ib", 507904, "", 0}, {"ib_uverbs", 200704, "nvidia_peermem,rdma_ucm,mlx5_ib", 3}, {"ib_core", 516096, "rdma_cm,nvidia_peermem,iw_cm,ib_umad,rdma_ucm,ib_uverbs,mlx5_ib,ib_cm", 8},
	{"mlx5_core", 2904064, "mlx5_ib", 1}, {"mlxfw", 36864, "mlx5_core", 1}, {"psample", 20480, "mlx5_core", 1}, {"tls", 155648, "mlx5_core", 1}, {"pci_hyperv_intf", 12288, "mlx5_core", 1}, {"msr", 12288, "", 0}, {"intel_rapl_msr", 20480, "", 0}, {"intel_rapl_common", 40960, "intel_rapl_msr", 1}, {"intel_uncore_frequency", 12288, "", 0},
	{"i10nm_edac", 40960, "", 0}, {"nfit", 81920, "i10nm_edac", 1}, {"x86_pkg_temp_thermal", 20480, "", 0}, {"intel_powerclamp", 24576, "", 0}, {"coretemp", 24576, "", 0}, {"kvm_intel", 487424, "", 0}, {"kvm", 1409024, "kvm_intel", 1}, {"irqbypass", 12288, "kvm", 1}, {"ipmi_ssif", 45056, "", 0}, {"binfmt_misc", 24576, "", 1},
	{"idxd", 212992, "", 0}, {"idxd_bus", 20480, "idxd", 1}, {"acpi_ipmi", 20480, "", 1}, {"ipmi_si", 86016, "", 2}, {"ipmi_devintf", 16384, "", 2}, {"ipmi_msghandler", 81920, "ipmi_devintf,ipmi_si,acpi_ipmi,ipmi_ssif", 4}, {"efi_pstore", 12288, "", 0}, {"ip_tables", 32768, "", 0}, {"x_tables", 65536, "xt_conntrack,nft_compat,xt_addrtype,ip_tables,xt_MASQUERADE", 5},
	{"autofs4", 57344, "", 2}, {"raid10", 73728, "", 0}, {"raid456", 192512, "", 0}, {"raid1", 57344, "", 1}, {"raid0", 24576, "", 1}, {"ast", 77824, "", 0}, {"crct10dif_pclmul", 12288, "", 1}, {"polyval_clmulni", 12288, "", 0}, {"ghash_clmulni_intel", 16384, "", 0}, {"sha256_ssse3", 32768, "", 0}, {"nvme", 61440, "", 11}, {"nvme_core", 217088, "nvme", 12}, {"i2c_i801", 36864, "", 0}, {"aesni_intel", 356352, "", 0}, {"crypto_simd", 16384, "aesni_intel", 1}, {"cryptd", 24576, "crypto_simd,ghash_clmulni_intel", 2}}

// ProcModules is /proc/modules.
func ProcModules(l []Module) string {
	var o strings.Builder
	for _, x := range l {
		by := "-"
		if x.By != "" {
			by = x.By + ","
		}
		fmt.Fprintf(&o, "%s %d %d %s Live 0x0000000000000000%s\n", x.Name, x.Size, x.Uses, by, pick(strings.HasPrefix(x.Name, "nvidia"), " (OE)", ""))
	}
	return o.String()
}

func (b *builder) sys() {
	t, m, at := b.t, b.m, b.m.Boot
	w := func(p, s string) { t.File("/sys/"+p, 0o444, at, s+"\n") }
	t.Dir("/sys", 0o555, at)
	fw := FirmwareOf(m)
	for k, v := range map[string]string{"sys_vendor": fw.Vendor, "product_name": fw.Product, "product_version": pick(m.Serves(), "", "A00"), "board_vendor": fw.Vendor, "board_name": BoardName(m), "bios_vendor": pick(m.Serves(), fw.Vendor, "American Megatrends International, LLC."), "bios_version": fw.BIOS, "bios_date": fw.BIOSDate, "chassis_vendor": fw.Vendor, "chassis_type": "23", "product_family": pick(m.Serves(), "PowerEdge", "DGX")} {
		w("class/dmi/id/"+k, v)
	}
	for k, v := range map[string]string{"product_serial": m.Serial, "chassis_serial": m.Serial, "board_serial": pick(m.Serves(), "."+m.Serial+"."+BoardSerial(m)+".", BoardSerial(m)), "product_uuid": SystemUUID(m)} {
		t.File("/sys/class/dmi/id/"+k, 0o400, at, v+"\n")
	}
	all := fmt.Sprintf("0-%d", m.CPUs-1)
	const cpu = "devices/system/cpu/"
	for _, k := range []string{"online", "possible", "present"} {
		w(cpu+k, all)
	}
	w(cpu+"offline", "")
	w(cpu+"isolated", "")
	w(cpu+"kernel_max", "8191")
	w(cpu+"smt/active", "1")
	w(cpu+"smt/control", "on")
	w(cpu+"intel_pstate/no_turbo", "0")
	w(cpu+"intel_pstate/status", "active")
	for _, v := range Vulnerabilities(m) {
		w(cpu+"vulnerabilities/"+v[0], v[1])
	}
	one, gov := &vfs.Node{Mode: 0o644, MTime: at, Data: []byte("1\n")}, &vfs.Node{Mode: 0o644, MTime: at, Data: []byte("performance\n")}
	type file struct {
		name string
		n    *vfs.Node
	}
	var clock []file
	top := strings.TrimSuffix(CPUOf(m).MaxMHz, ".0000") + "000"
	for name, v := range map[string]string{"cpuinfo_max_freq": top, "scaling_max_freq": top,
		"cpuinfo_min_freq": "800000", "scaling_min_freq": "800000", "scaling_driver": "intel_pstate", "scaling_available_governors": "performance powersave"} {
		clock = append(clock, file{name, &vfs.Node{Mode: 0o444, MTime: at, Data: []byte(v + "\n")}})
	}
	for n := range m.CPUs {
		d := cpu + "cpu" + strconv.Itoa(n) + "/"
		s, core, _ := Topology(m, n)
		w(d+"topology/core_id", strconv.Itoa(core))
		w(d+"topology/physical_package_id", strconv.Itoa(s))
		w(d+"topology/thread_siblings_list", fmt.Sprintf("%d,%d", n%(m.CPUs/2), n%(m.CPUs/2)+m.CPUs/2))
		t.Add("/sys/"+d+"online", one)
		t.Add("/sys/"+d+"cpufreq/scaling_governor", gov)
		for _, x := range clock {
			t.Add("/sys/"+d+"cpufreq/"+x.name, x.n)
		}
		t.Gen("/sys/"+d+"cpufreq/scaling_cur_freq", 0o444, at, func(now time.Time) []byte {
			return fmt.Appendf(nil, "%d\n", int(telemetry.CPUMHz(m, n, now)*1000))
		})
	}
	for n := range 2 {
		d := fmt.Sprintf("devices/system/node/node%d/", n)
		w(d+"cpulist", NodeCPUs(m, n))
		w(d+"distance", pick(n == 0, "10 21", "21 10"))
	}
	w("devices/system/node/online", "0-1")
	for i, n := range append([]NIC{{Name: "lo", MAC: "00:00:00:00:00:00", MTU: 65536, Up: true, Rx: 31220, Tx: 31220}}, NICs(m)...) {
		d := "class/net/" + n.Name + "/"
		w(d+"address", n.MAC)
		w(d+"mtu", strconv.Itoa(n.MTU))
		w(d+"ifindex", strconv.Itoa(i+1))
		w(d+"operstate", pick(n.Name == "lo", "unknown", pick(n.Up, "up", "down")))
		w(d+"carrier", pick(n.Up, "1", "0"))
		w(d+"type", pick(n.Name == "lo", "772", "1"))
		if n.Name != "lo" {
			w(d+"speed", strconv.Itoa(pick(n.Speed > 0, n.Speed, -1)))
			w(d+"duplex", "full")
		}
		if n.PCI != "" { // each leads to the other, which is how scripts find out what belongs together
			dev := "bus/pci/devices/0000:" + n.PCI
			t.Link("/sys/"+d+"device", "../../../"+dev, at)
			t.Link("/sys/"+dev+"/net/"+n.Name, "../../../../../class/net/"+n.Name, at)
		}
		for k, r := range map[string]float64{"rx": n.Rx, "tx": n.Tx} {
			t.Gen("/sys/"+d+"statistics/"+k+"_bytes", 0o444, at, func(now time.Time) []byte {
				return fmt.Appendf(nil, "%d\n", telemetry.Counter(m, n.Name+"/"+k, r, now))
			})
		}
	}
	disk := func(name string, bytes int64, rot string) {
		w("block/"+name+"/size", strconv.FormatInt(bytes/512, 10))
		w("block/"+name+"/queue/rotational", rot)
		w("block/"+name+"/queue/scheduler", "[none] mq-deadline")
		w("block/"+name+"/removable", "0")
		w("block/"+name+"/ro", "0")
		t.Link("/sys/class/block/"+name, "../../block/"+name, at)
	}
	for _, d := range Disks(m) {
		disk(d.Name, d.Bytes, "0")
		w("block/"+d.Name+"/device/model", d.Model)
		w("block/"+d.Name+"/device/serial", d.Serial)
		w("block/"+d.Name+"/device/firmware_rev", d.FW)
	}
	disk("md0", 1874716672<<10, "0")
	if n := RaidBlocks(m); n > 0 {
		disk("md1", n<<10, "0")
	}
	for _, p := range PCIs(m) {
		d := "bus/pci/devices/0000:" + p.Slot + "/"
		v, id, _ := strings.Cut(p.ID, ":")
		sv, sd, _ := strings.Cut(p.Sub, ":")
		w(d+"vendor", "0x"+v)
		w(d+"device", "0x"+id)
		w(d+"class", "0x"+p.Class+"00")
		w(d+"subsystem_vendor", "0x"+sv)
		w(d+"subsystem_device", "0x"+sd)
		w(d+"numa_node", strconv.Itoa(p.NUMA))
	}
	for _, r := range RDMAs(m) {
		d := "class/infiniband/" + r.Name + "/"
		w(d+"fw_ver", r.FW)
		w(d+"hca_type", r.Type)
		w(d+"node_guid", colonGUID(r.GUID))
		w(d+"sys_image_guid", colonGUID(r.GUID))
		w(d+"node_type", "1: CA")
		dev := "bus/pci/devices/0000:" + r.PCI
		t.Link("/sys/"+d+"device", "../../../"+dev, at)
		t.Link("/sys/"+dev+"/infiniband/"+r.Name, "../../../../../class/infiniband/"+r.Name, at)
		lid := pick(r.Up && !r.Ethernet, r.Lid, 0)
		w(d+"ports/1/lid", fmt.Sprintf("0x%x", lid))
		w(d+"ports/1/sm_lid", fmt.Sprintf("0x%x", pick(lid == 0, 0, 19)))
		w(d+"ports/1/phys_state", pick(r.Up, "5: LinkUp", "3: Disabled"))
		if r.Net != "" {
			w(d+"ports/1/gid_attrs/ndevs/0", r.Net)
		}
		w(d+"ports/1/state", pick(r.Up, "4: ACTIVE", "1: DOWN"))
		w(d+"ports/1/rate", fmt.Sprintf("%d Gb/sec (4X %s)", r.Rate, pick(r.Rate == 800, "XDR", "NDR")))
		w(d+"ports/1/link_layer", pick(r.Ethernet, "Ethernet", "InfiniBand"))
	}
	w("kernel/mm/transparent_hugepage/enabled", "always [madvise] never")
	w("kernel/mm/transparent_hugepage/defrag", "always defer defer+madvise [madvise] never")
	for _, size := range []string{"2048", "1048576"} {
		for d, l := range map[string]string{"kernel/mm/hugepages/": "nr_hugepages nr_hugepages_mempolicy nr_overcommit_hugepages free_hugepages resv_hugepages surplus_hugepages", "devices/system/node/node0/hugepages/": "nr_hugepages free_hugepages surplus_hugepages", "devices/system/node/node1/hugepages/": "nr_hugepages free_hugepages surplus_hugepages"} {
			for _, k := range strings.Fields(l) {
				t.File("/sys/"+d+"hugepages-"+size+"kB/"+k, pick[fs.FileMode](strings.HasPrefix(k, "nr_"), 0o644, 0o444), at, "0\n")
			}
		}
	}
	for _, x := range Modules(m) {
		t.File("/sys/module/"+x.Name+"/initstate", 0o444, at, "live\n")
		t.File("/sys/module/"+x.Name+"/refcnt", 0o444, at, strconv.Itoa(x.Uses)+"\n")
		t.File("/sys/module/"+x.Name+"/coresize", 0o444, at, strconv.Itoa(x.Size)+"\n")
	}
	t.File("/sys/module/msr/parameters/allow_writes", 0o644, at, "default\n")
	if !m.Serves() {
		w("module/nvidia/version", m.Versions.Driver)
	}
	w("module/kvm_intel/parameters/nested", "Y")
	w("module/apparmor/parameters/enabled", "Y")
	w("firmware/efi/fw_platform_size", "64")
	w("fs/cgroup/cgroup.controllers", "cpuset cpu io memory hugetlb pids rdma misc")
	w("fs/cgroup/cgroup.subtree_control", "cpuset cpu io memory pids")
	t.Dir("/sys/fs/cgroup/system.slice", 0o755, at)
	t.Dir("/sys/fs/cgroup/user.slice", 0o755, at)
	for i, x := range []string{"x86_pkg_temp", "x86_pkg_temp"} {
		w(fmt.Sprintf("class/thermal/thermal_zone%d/type", i), x)
		t.Gen(fmt.Sprintf("/sys/class/thermal/thermal_zone%d/temp", i), 0o444, at, func(now time.Time) []byte {
			return fmt.Appendf(nil, "%d\n", CPUTemp(m, i, now)*1000)
		})
	}
	w("power/state", "freeze mem disk")
}

// SystemUUID is the machine's in its firmware.
func SystemUUID(m *identity.Machine) string {
	if m.Serves() {
		return TagUUID(m.Serial)
	}
	return m.Own().UUID("dmi")
}

// TagUUID is that of one of Dell's, which is their name and its service tag.
func TagUUID(t string) string {
	return fmt.Sprintf("4c4c4544-00%02x-%02x10-80%02x-%02xc04f%02x%02x%02x", t[1], t[2], t[3], t[0]|0x80, t[4], t[5], t[6])
}

// BoardSerial is the number of the machine's board. Dell's have where and when they were made in it.
func BoardSerial(m *identity.Machine) string {
	if m.Serves() {
		return "CNFCP00" + Token(m.Own(), "board/made", "34", 1) + Token(m.Own(), "board/month", "123456789ABC", 1) + Token(m.Own(), "board/day", "123456789ABCDEFGHIJKLMNOPQRSTU", 1) + Token(m.Own(), "board", "0123456789ABCDEF", 4)
	}
	return "MB" + m.Serial[min(3, len(m.Serial)):]
}

// BoardName is what its maker calls the board.
func BoardName(m *identity.Machine) string {
	return pick(m.Serves(), serverBoard, FirmwareOf(m).Product)
}

// MemoryGiB is what is in the machine's slots.
func MemoryGiB(m *identity.Machine) int { return pick(m.Serves(), 256, 2048) }

func colonGUID(g string) string {
	g = strings.TrimPrefix(g, "0x")
	return g[:4] + ":" + g[4:8] + ":" + g[8:12] + ":" + g[12:]
}

// CPUTemp is the package temperature of a socket in degrees Celsius.
func CPUTemp(m *identity.Machine, socket int, now time.Time) int {
	return 55 + socket*2 + m.Own().Int("cputemp", 4) + int(3*(telemetry.LoadAt(m, now)[0]-13))/3
}

var zeros = make([]byte, 1<<20)

func (b *builder) dev() {
	t, m, at := b.t, b.m, b.m.Boot
	const ch = fs.ModeDevice | fs.ModeCharDevice
	// Target of a device node holds "major, minor" for ls, since a Node has no field for it.
	dev := func(p string, mode fs.FileMode, gid, major, minor int) *vfs.Node {
		n := &vfs.Node{Mode: mode, GID: gid, MTime: at, Target: fmt.Sprintf("%d, %d", major, minor)}
		t.Add("/dev/"+p, n)
		return n
	}
	t.Dir("/dev", 0o755, at)
	dev("null", ch|0o666, 0, 1, 3)
	dev("zero", ch|0o666, 0, 1, 5).Gen = func(time.Time) []byte { return zeros }
	dev("full", ch|0o666, 0, 1, 7).Gen = func(time.Time) []byte { return zeros }
	for i, n := range []string{"random", "urandom"} {
		dev(n, ch|0o666, 0, 1, 8+i).Gen = func(time.Time) []byte {
			x := make([]byte, 64<<10)
			_, _ = rand.Read(x)
			return x
		}
	}
	dev("tty", ch|0o666, 5, 5, 0)
	dev("console", ch|0o600, 5, 5, 1)
	dev("ptmx", ch|0o666, 5, 5, 2)
	dev("kmsg", ch|0o644, 0, 1, 11)
	dev("mem", ch|0o640, 15, 1, 1)
	dev("port", ch|0o640, 15, 1, 4)
	dev("fuse", ch|0o666, 0, 10, 229)
	dev("kvm", ch|0o660, 993, 10, 232)
	dev("ipmi0", ch|0o600, 0, 238, 0)
	dev("net/tun", ch|0o666, 0, 10, 200)
	dev("hwrng", ch|0o600, 0, 10, 183)
	for i := range 7 {
		dev(fmt.Sprintf("tty%d", i), ch|0o620, 5, 4, i)
	}
	dev("ttyS0", ch|0o660, 20, 4, 64)
	for i := range 2 {
		dev(fmt.Sprintf("pts/%d", i), ch|0o620, 5, 136, i)
	}
	dev("pts/ptmx", ch, 0, 5, 2)
	for i := range m.GPUs {
		dev(fmt.Sprintf("nvidia%d", i), ch|0o666, 0, 195, i)
	}
	dev("nvidiactl", ch|0o666, 0, 195, 255)
	dev("nvidia-modeset", ch|0o666, 0, 195, 254)
	dev("nvidia-uvm", ch|0o666, 0, 504, 0)
	dev("nvidia-uvm-tools", ch|0o666, 0, 504, 1)
	dev("nvidia-caps/nvidia-cap1", ch|0o400, 0, 507, 1)
	dev("nvidia-caps/nvidia-cap2", ch|0o444, 0, 507, 2)
	for i := range RDMAs(m) {
		dev(fmt.Sprintf("infiniband/uverbs%d", i), ch|0o666, 0, 231, 192+i)
		dev(fmt.Sprintf("infiniband/umad%d", i), ch|0o600, 0, 231, i)
	}
	for i := range m.CPUs {
		dev(fmt.Sprintf("cpu/%d/msr", i), ch|0o600, 0, 202, i)
	}
	dev("cpu_dma_latency", ch|0o600, 0, 10, 124)
	dev("infiniband/rdma_cm", ch|0o666, 0, 10, 122)
	n := 0
	for i, d := range Disks(m) {
		dev(fmt.Sprintf("nvme%d", i), ch|0o600, 0, 242, i)
		dev(d.Name, fs.ModeDevice|0o660, 6, 259, n)
		t.Link("/dev/disk/by-id/nvme-"+d.Model+"_"+d.Serial, "../../"+d.Name, at)
		n++
		if d.Boot {
			dev(d.Name+"p1", fs.ModeDevice|0o660, 6, 259, n)
			dev(d.Name+"p2", fs.ModeDevice|0o660, 6, 259, n+1)
			n += 2
		}
	}
	dev("md0", fs.ModeDevice|0o660, 6, 9, 0)
	dev("md1", fs.ModeDevice|0o660, 6, 9, 1)
	for i := range 4 {
		dev(fmt.Sprintf("loop%d", i), fs.ModeDevice|0o660, 6, 7, i)
	}
	t.Link("/dev/disk/by-uuid/"+FSUUID(m, "root"), "../../md0", at)
	t.Link("/dev/disk/by-uuid/"+FSUUID(m, "raid"), "../../md1", at)
	t.Link("/dev/fd", "/proc/self/fd", at)
	t.Link("/dev/core", "/proc/kcore", at)
	for i, x := range []string{"stdin", "stdout", "stderr"} {
		t.Link("/dev/"+x, "/proc/self/fd/"+strconv.Itoa(i), at)
	}
	t.Link("/dev/log", "/run/systemd/journal/dev-log", at)
	t.Dir("/dev/shm", 0o777|fs.ModeSticky, at)
	t.Dir("/dev/hugepages", 0o755, at)
	t.Dir("/dev/mqueue", 0o777|fs.ModeSticky, at)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// beside is the unit of a process that is not the first of one, if its name says which.
func beside(p shell.Process) string {
	switch Name(p) {
	case "agetty":
		if strings.HasPrefix(p.TTY, "ttyS") {
			return `system-serial\x2dgetty.slice/serial-getty@` + p.TTY
		}
		return "system-getty.slice/getty@" + p.TTY
	case "containerd-shim", "containerd-shim-runc-v2":
		return "containerd"
	case "nvlsm":
		return "nvidia-fabricmanager"
	}
	return ""
}
