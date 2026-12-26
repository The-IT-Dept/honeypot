package world

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// KernelLine is a line of dmesg: seconds since boot, and text.
type KernelLine struct {
	At    float64
	Text  string
	Level int // 0 for the usual one, which is information
}

// Dmesg is the kernel's log since the last boot.
func Dmesg(m *identity.Machine) []KernelLine {
	var out []KernelLine
	at := 0.0
	add := func(step float64, f string, a ...any) {
		at += step * (0.8 + float64(m.Own().Int(fmt.Sprint("dmesg/", len(out)), 400))/1000)
		out = append(out, KernelLine{At: at, Text: fmt.Sprintf(f, a...)})
	}
	if m.Serves() {
		return serverDmesg(m)
	}
	fw := FirmwareOf(m)
	mem := telemetry.MemoryAt(m, m.Boot).Total
	add(0, "%s", ProcVersion(m)+" (Ubuntu 6.8.0-138.138-generic 6.8.12)")
	add(0, "Command line: %s", CmdLine(m))
	add(0, "KERNEL supported cpus:")
	add(0, "  Intel GenuineIntel")
	add(0, "x86/split lock detection: #AC: crashing the kernel on kernel split_locks and warning on user-space split_locks")
	add(0, "BIOS-provided physical RAM map:")
	add(0, "BIOS-e820: [mem 0x0000000000000000-0x000000000009ffff] usable")
	add(0, "BIOS-e820: [mem 0x0000000000100000-0x000000005e2fefff] usable")
	add(0, "NX (Execute Disable) protection: active")
	add(0, "efi: EFI v2.9 by American Megatrends")
	add(0, "secureboot: Secure boot disabled")
	add(0, "SMBIOS 3.7.0 present.")
	add(0, "DMI: %s %s/%s, BIOS %s %s", strings.TrimSuffix(fw.Vendor, "."), fw.Product, fw.Product, fw.BIOS, fw.BIOSDate)
	add(0, "tsc: Detected %s MHz processor", pick(B300(m), "2300.000", "2100.000"))
	add(0.04, "ACPI: SRAT: Node 0 PXM 0 [mem 0x00000000-0x7fffffff]")
	add(0.001, "ACPI: SRAT: Node 1 PXM 1 [mem 0x10000000000-0x1ffffffffff]")
	add(0.02, "Memory: %dK/%dK available (22528K kernel code, 4443K rwdata, 14384K rodata, 4984K init, 4732K bss, 35711820K reserved, 0K cma-reserved)", mem-1204418, mem+34511820)
	add(1.9, "smpboot: Allowing %d CPUs, 0 hotplug CPUs", m.CPUs)
	add(0.2, "smpboot: CPU0: %s (family: 0x6, model: 0x%x, stepping: 0x%d)", m.CPUModel, CPUOf(m).Model, CPUOf(m).Stepping)
	add(0.3, "smp: Brought up 2 nodes, %d CPUs", m.CPUs)
	add(0.6, "PCI: Using configuration type 1 for base access")
	add(0.9, "ACPI: PM: (supports S0 S5)")
	add(0.4, "DMAR: IOMMU enabled")
	add(0.7, "Freeing unused kernel image (initmem) memory: 4984K")
	add(0.5, "systemd[1]: Inserted module 'autofs4'")
	for i, d := range Disks(m) {
		add(0.02, "nvme nvme%d: pci function 0000:%s", i, d.PCI)
	}
	for i := range Disks(m) {
		add(0.01, "nvme nvme%d: %d/0/0 default/read/poll queues", i, min(128, m.CPUs/2))
	}
	add(0.4, "md/raid1:md0: active with 2 out of 2 mirrors")
	add(0.1, "md0: detected capacity change from 0 to 3749433344")
	n := NICs(m)
	add(0.3, "%s 0000:%s %s: renamed from eth0", n[0].Driver, n[0].PCI, n[0].Name)
	for _, r := range RDMAs(m) {
		add(0.05, "mlx5_core 0000:%s: firmware version: %s", r.PCI, r.FW)
		if r.GPU >= 0 {
			add(0.0002, "mlx5_core 0000:%s: %s", r.PCI, pick(B300(m), "1024.000 Gb/s available PCIe bandwidth (64.0 GT/s PCIe x16 link)", "504.112 Gb/s available PCIe bandwidth (32.0 GT/s PCIe x16 link)"))
		}
	}
	add(0.6, "EXT4-fs (md0): mounted filesystem %s ro with ordered data mode. Quota mode: none.", FSUUID(m, "root"))
	add(0.9, "systemd[1]: systemd 255.4-1ubuntu8.11 running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL)")
	add(0.01, "systemd[1]: Detected architecture x86-64.")
	add(0.1, "systemd[1]: Hostname set to <%s>.", m.Hostname)
	add(1.4, "EXT4-fs (md0): re-mounted %s r/w. Quota mode: none.", FSUUID(m, "root"))
	add(0.5, "md1: detected capacity change from 0 to 60009693184")
	add(0.4, "ipmi_si IPI0001:00: IPMI message handler: Found new BMC (man_id: 0x001647, prod_id: 0x0001, dev_id: 0x01)")
	add(0.7, "EXT4-fs (md1): mounted filesystem %s r/w with ordered data mode. Quota mode: none.", FSUUID(m, "raid"))
	add(1.1, "nvidia: loading out-of-tree module taints kernel.")
	add(0.0001, "nvidia: module verification failed: signature and/or required key missing - tainting kernel")
	add(0.12, "nvidia-nvlink: Nvlink Core is being initialized, major device number 506")
	add(0.0001, "NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  %s  %s", m.Versions.Driver, nvrmBuild)
	add(0.06, "nvidia-modeset: Loading NVIDIA UNIX Open Kernel Mode Setting Driver for x86_64  %s  Release Build  (dvs-builder@U22-I3-AE18-16-4)  Tue Jul  7 12:03:41 UTC 2026", m.Versions.Driver)
	for i, g := range m.GPUs {
		add(0.008, "[drm] [nvidia-drm] [GPU ID 0x0000%s00] Loading driver", strings.ToLower(g.BusID[9:11]))
		add(0.0001, "[drm] Initialized nvidia-drm 0.0.0 for 0000:%s on minor %d", strings.ToLower(g.BusID[9:]), i+1)
	}
	add(6.3, "nvidia-uvm: Loaded the UVM driver, major device number 504.")
	add(1.2, "%s 0000:%s %s: NIC Link is Up %s Full Duplex", n[0].Driver, n[0].PCI, n[0].Name, pick(B300(m), "1000 Mbps", "10 Gbps"))
	add(2.1, "mlx5_core 0000:%s %s: Link up", n[2].PCI, n[2].Name)
	add(9, "nvidia-nvlink: nvlink driver open")
	add(14, "bridge: filtering via arp/ip/ip6tables is no longer available by default. Update your scripts to load br_netfilter if you need this.")
	add(0.1, "docker0: port 1(%s) entered blocking state", n[3+1].Name)
	job := telemetry.JobOf(m).Start.Sub(m.Boot).Seconds()
	starts := []float64{-41 * 60, 0}
	if job < 0 { // the machine has been started since, and Docker has started its container again
		job, starts = dockerSince, starts[1:]
	}
	for i, off := range starts {
		v := n[4+1-i].Name
		for k, s := range []string{"entered blocking state", "entered disabled state", "entered forwarding state"} {
			at := job + off + 0.4 + float64(k)*0.031 + float64(m.Own().Int(fmt.Sprint("dmesg/veth/", i, k), 20000))/1e6
			out = append(out, KernelLine{At: at, Text: fmt.Sprintf("docker0: port %d(%s) %s", i+1, v, s)})
		}
	}
	return out
}

// dockerSince is how many seconds after the kernel Docker has its containers running again.
const dockerSince = 22.0

// LogLine is a line of the journal.
type LogLine struct {
	At         time.Time
	Unit, Prog string
	PID        int // 0 for the kernel
	Text       string
	Level      int  `json:",omitempty"` // of syslog's, if it is not the usual
	Mute       bool // the program did not give its number to syslog, only the journal has it
}

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

// Syslog formats the line as rsyslog's current default does.
func (l LogLine) Syslog(host string) string {
	p := l.Prog
	if l.PID > 0 && !l.Mute {
		p = fmt.Sprintf("%s[%d]", l.Prog, l.PID)
	}
	return l.At.UTC().Format("2006-01-02T15:04:05.000000+00:00") + " " + host + " " + p + ": " + control.ReplaceAllStringFunc(l.Text, func(c string) string { return fmt.Sprintf("#%03o", c[0]) }) + "\n"
}

// Journal returns the system's log lines from since to now: a regular pattern of cron runs, timers and health checks,
// which depends only on the time, so two reads agree. It covers at most the last two days.
func Journal(m *identity.Machine, since, now time.Time) []LogLine {
	return JournalOf(m, History(m, now), since, now)
}

// KeyOf is the key that user logs in with, as sshd logs it.
func KeyOf(m *identity.Machine, user string) string {
	return "ED25519 SHA256:" + Token(m.Seed, "fp/"+user, alnum+"+/", 43)
}

// SessionAt is the number logind gives a login at t.
func SessionAt(m *identity.Machine, t time.Time) int {
	return 3 + int(t.Sub(StartedAt(m, t)).Minutes())/9
}

// Auth reports whether rsyslog keeps the line in auth.log rather than in syslog.
func Auth(l LogLine) bool {
	return l.Unit == "ssh" || l.Unit == "systemd-logind" || slices.Contains([]string{"login", "sudo", "su", "useradd", "userdel"}, l.Prog) || strings.HasPrefix(l.Text, "pam_unix")
}

// routines are what routine has made of the last hours that were asked for: every login reads the journal of its day.
var routines struct {
	sync.Mutex
	m map[routineOf][]LogLine
}

type routineOf struct {
	m          which
	boot, hour int64
}

const maxRoutines = 256 // two days of five machines

// routine is what the timers and the daemons write to the journal in the hour that begins at t, whoever is there. It is to
// be read only. keep is false for an hour long past, which few ask for.
func routine(m *identity.Machine, hour time.Time, pids map[string]int, keep bool) []LogLine {
	k := routineOf{whichOf(m), m.Boot.UnixNano(), hour.Unix()}
	routines.Lock()
	l, ok := routines.m[k]
	routines.Unlock()
	if ok {
		return l
	}
	pl, out := placesOf(m), []LogLine{}
	add := func(t time.Time, unit, prog string, pid int, f string, a ...any) {
		out = append(out, journalled(m, t, unit, prog, pid, fmt.Sprintf(f, a...)))
	}
	jit := func(t time.Time, k string, n int) time.Duration {
		return time.Duration(m.Own().Int(fmt.Sprintf("log/%s/%d", k, t.Unix()), n*1000)) * time.Millisecond
	}
	for t := hour; t.Before(hour.Add(time.Hour)); t = t.Add(5 * time.Minute) {
		p := telemetry.PIDAt(m, t)
		at := t.Add(time.Second + jit(t, "cron", 1))
		if !m.Serves() || t.Minute() == 15 { // the others have nothing to watch
			add(at, "cron", "CRON", p, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)")
			if !m.Serves() {
				add(at.Add(time.Millisecond), "cron", "CRON", p+1, "(root) CMD (%s >> /var/log/%s.log 2>&1)", pl.Health, pl.Check)
			}
			add(at.Add(700*time.Millisecond+jit(t, "health", 4)), "cron", "CRON", p, "pam_unix(cron:session): session closed for user root")
		}
		switch t.Minute() {
		case 15:
			add(at.Add(2*time.Millisecond), "cron", "CRON", p+pick(m.Serves(), 1, 4), "(root) CMD (cd / && run-parts --report /etc/cron.hourly)")
		case 10, 40:
			s := t.Add(jit(t, "sa", 20))
			add(s, "init", "systemd", 1, "Starting sysstat-collect.service - system activity accounting tool...")
			add(s.Add(40*time.Millisecond), "init", "systemd", 1, "sysstat-collect.service: Deactivated successfully.")
			add(s.Add(41*time.Millisecond), "init", "systemd", 1, "Finished sysstat-collect.service - system activity accounting tool.")
		case 25:
			if m.Serves() {
				break
			}
			add(t.Add(jit(t, "nvsm", 200)), "nvsm-core", "nvsm_core", pids["nvsm-core"], "level=info msg=\"health poll complete\" critical=0 warning=0")
		case 35:
			if m.Serves() {
				break
			}
			add(t.Add(jit(t, "slurm", 200)), "slurmd", "slurmd", pids["slurmd"], "slurmd: CPUs=%d Boards=1 Sockets=2 Cores=%d Threads=2 Memory=%d Uptime=%d", m.CPUs, m.CPUs/4, telemetry.MemoryAt(m, t).Total/1024, int(t.Sub(StartedAt(m, t)).Seconds()))
		case 50:
			if pids["kubelet"] == 0 {
				break
			}
			at = t.Add(jit(t, "kubelet", 200))
			add(at, "kubelet", "kubelet", pids["kubelet"], "I%s %7d kubelet_node_status.go:502] \"Fast updating node status as it just became ready\"", at.Add(-time.Duration(40+m.Own().Int(fmt.Sprint("klog/", t.Unix()), 700))*time.Microsecond).Format("0102 15:04:05.000000"), pids["kubelet"])
		}
		if t.Minute() == 0 && t.Hour()%6 == 0 {
			add(t.Add(time.Second+jit(t, "rotate", 6)), "init", "systemd", 1, "logrotate.service: Deactivated successfully.")
			if m.Role == "head" {
				continue // the others ask it
			}
			add(t.Add(jit(t, "ntp", 1800)), "systemd-timesyncd", "systemd-timesyncd", pids["systemd-timesyncd"], "Contacted time server %s:123 (ntp.%s).", Peers(m)[Head].IP, m.Domain)
		}
	}
	if !keep {
		return out
	}
	routines.Lock()
	defer routines.Unlock()
	if len(routines.m) >= maxRoutines || routines.m == nil {
		routines.m = map[routineOf][]LogLine{}
	}
	routines.m[k] = out
	return out
}

// journalled is a line as the journal has it, which counts microseconds.
func journalled(m *identity.Machine, t time.Time, unit, prog string, pid int, text string) LogLine {
	t = t.Add(time.Duration(m.Own().Int(fmt.Sprint("log/us/", t.UnixNano(), text), 1000)) * time.Microsecond)
	return LogLine{At: t, Unit: unit, Prog: prog, PID: pid, Text: text}
}

// JournalOf is Journal when hist are the logins there have been.
func JournalOf(m *identity.Machine, hist []Login, since, now time.Time) []LogLine {
	if lim := now.Add(-48 * time.Hour); since.Before(lim) {
		since = lim
	}
	return PastOf(m, hist, now).Lines(since, now)
}

// Past is what the journal is made of besides the time, for who reads much of it in pieces.
type Past struct {
	m           *identity.Machine
	hist, slips []Login
	pids        map[string]int
	now         time.Time
}

// PastOf is that of a machine on which hist are the logins there have been.
func PastOf(m *identity.Machine, hist []Login, now time.Time) *Past {
	p := &Past{m: m, hist: hist, slips: Slips(m, now), pids: map[string]int{}, now: now}
	for _, u := range Units(m) {
		p.pids[u.Name] = u.PID
	}
	return p
}

// Lines is the journal from since to now, both included. A piece and the next have the same lines as both in one.
func (p *Past) Lines(since, now time.Time) []LogLine {
	m, hist, pids := p.m, p.hist, p.pids
	if since.Before(m.First) {
		since = m.First
	}
	fork := func(t time.Time) int {
		return telemetry.PIDAt(m, t)
	}
	var out []LogLine
	add := func(t time.Time, unit, prog string, pid int, f string, a ...any) {
		if m.Again() && t.After(m.Down) && t.Before(m.Boot.Add(12*time.Second)) {
			return // it was not there
		}
		if !t.Before(since) && !t.After(now) {
			out = append(out, journalled(m, t, unit, prog, pid, fmt.Sprintf(f, a...)))
		}
	}
	for t := since.Truncate(time.Hour); !t.After(now); t = t.Add(time.Hour) {
		for _, l := range routine(m, t, pids, t.After(p.now.Add(-50*time.Hour))) {
			away := m.Again() && l.At.After(m.Down) && l.At.Before(m.Boot.Add(12*time.Second))
			if !away && !l.At.Before(since) && !l.At.After(now) {
				out = append(out, l)
			}
		}
	}
	for _, l := range p.slips {
		p := fork(l.In)
		add(l.In, "ssh", "sshd", p, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s  user=%s", l.From, l.User)
		add(l.In.Add(1900*time.Millisecond), "ssh", "sshd", p, "Failed password for %s from %s port %d ssh2", l.User, l.From, 40000+m.Own().Int(fmt.Sprint("port/", l.In.Unix()), 20000))
		add(l.In.Add(6*time.Second), "ssh", "sshd", p, "Connection closed by authenticating user %s %s port %d [preauth]", l.User, l.From, 40000+m.Own().Int(fmt.Sprint("port/", l.In.Unix()), 20000))
	}
	for _, l := range hist {
		p := fork(l.In)
		n := SessionAt(m, l.In)
		add(l.In, "ssh", "sshd", p, "Accepted publickey for %s from %s port %d ssh2: %s", l.User, l.From, 40000+m.Own().Int(fmt.Sprint("port/", l.In.Unix()), 20000), KeyOf(m, l.User))
		add(l.In.Add(12*time.Millisecond), "ssh", "sshd", p, "pam_unix(sshd:session): session opened for user %s(uid=%d) by %[1]s(uid=0)", l.User, pick(l.User == Staff(m)[0], 1000, 1001))
		add(l.In.Add(40*time.Millisecond), "systemd-logind", "systemd-logind", pids["systemd-logind"], "New session %d of user %s.", n, l.User)
		add(l.Out, "ssh", "sshd", p, "pam_unix(sshd:session): session closed for user %s", l.User)
		add(l.Out.Add(30*time.Millisecond), "systemd-logind", "systemd-logind", pids["systemd-logind"], "Removed session %d.", n)
	}
	for _, g := range Guesses(m, since.Add(-3*time.Second), now.Add(3*time.Second)) { // each has lines before and after it
		for _, l := range g.lines() {
			add(l.At, l.Unit, l.Prog, l.PID, "%s", l.Text)
		}
	}
	if m.Again() {
		for _, l := range restarted(m) {
			if !l.At.Before(since) && !l.At.After(now) {
				out = append(out, l)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

func midnight(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// daily keeps what gen made for a day until another is asked for: a listing of /var/log reads every log.
func daily(gen func(day time.Time) []byte) func(day time.Time) []byte {
	var mu sync.Mutex
	var at time.Time
	var kept []byte
	return func(day time.Time) []byte {
		mu.Lock()
		defer mu.Unlock()
		if kept == nil || !at.Equal(day) {
			at, kept = day, gen(day)
		}
		return kept
	}
}

func packed(b []byte, name string, at time.Time) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	w.Name, w.ModTime = name, at
	_, _ = w.Write(b)
	_ = w.Close()
	return o.Bytes()
}

// setup adds the logs of the day the machine was installed.
func (b *builder) setup() {
	t, m, at := b.t, b.m, b.m.Installed
	var boot, alt, cloud strings.Builder
	line := at.Add(-9 * time.Minute)
	pkgs := Packages(m)
	base := strings.Fields("apt base-files bash bsdutils coreutils dash diffutils dpkg findutils grep gzip libc6 login passwd sed sysvinit-utils tar util-linux zlib1g")
	for _, x := range pkgs {
		if slices.Contains(base, x.Name) {
			line = line.Add(time.Duration(200+m.Own().Int("bootstrap/"+x.Name, 1900)) * time.Millisecond)
			n, file := 9000+m.Own().Int("bootstrap/size/"+x.Name, 1_300_000), x.Name+"_"+x.Version[strings.IndexByte(x.Version, ':')+1:]+"_"+x.Arch+".deb"
			fmt.Fprintf(&boot, "%s URL:http://ftpmaster.internal/ubuntu/pool/main/%c/%s/%s [%d/%[5]d] -> \"/build/chroot//var/cache/apt/archives/partial/%[4]s\" [1]\n", line.Format("2006-01-02 15:04:05"), x.Name[0], x.Name, file, n)
		}
	}
	for _, f := range []string{"Selecting previously unselected package %s.\n", "Setting up %s (%s) ...\n"} {
		for _, x := range pkgs {
			if !slices.Contains(base, x.Name) {
				continue
			}
			if strings.Count(f, "%s") == 1 {
				fmt.Fprintf(&boot, f+"Preparing to unpack .../%[1]s_%[2]s_%[3]s.deb ...\nUnpacking %[1]s (%[4]s) ...\n", x.Name, strings.ReplaceAll(x.Version, ":", "%3a"), x.Arch, x.Version)
			} else {
				fmt.Fprintf(&boot, f, x.Name, x.Version)
			}
		}
	}
	boot.WriteString("Processing triggers for libc-bin (2.39-0ubuntu8.6) ...\n")
	t.File("/var/log/bootstrap.log", 0o644, line.Add(time.Minute), boot.String())

	line = at.Add(-7 * time.Minute)
	for i, x := range [][4]string{{"/usr/bin/awk", "awk", "/usr/bin/mawk", "5 --slave /usr/share/man/man1/awk.1.gz awk.1.gz /usr/share/man/man1/mawk.1.gz --slave /usr/bin/nawk nawk /usr/bin/mawk --slave /usr/share/man/man1/nawk.1.gz nawk.1.gz /usr/share/man/man1/mawk.1.gz"},
		{"/usr/share/man/man7/builtins.7.gz", "builtins.7.gz", "/usr/share/man/man7/bash-builtins.7.gz", "10"}, {"/usr/sbin/rmt", "rmt", "/usr/sbin/rmt-tar", "50 --slave /usr/share/man/man8/rmt.8.gz rmt.8.gz /usr/share/man/man8/rmt-tar.8.gz"},
		{"/usr/bin/pager", "pager", "/bin/more", "50 --slave /usr/share/man/man1/pager.1.gz pager.1.gz /usr/share/man/man1/more.1.gz"}, {"/usr/bin/pager", "pager", "/usr/bin/less", "77 --slave /usr/share/man/man1/pager.1.gz pager.1.gz /usr/share/man/man1/less.1.gz"},
		{"/usr/bin/editor", "editor", "/bin/nano", "40 --slave /usr/share/man/man1/editor.1.gz editor.1.gz /usr/share/man/man1/nano.1.gz"}, {"/usr/sbin/iptables", "iptables", "/usr/sbin/iptables-nft", "20 --slave /usr/sbin/iptables-restore iptables-restore /usr/sbin/iptables-nft-restore --slave /usr/sbin/iptables-save iptables-save /usr/sbin/iptables-nft-save"},
		{"/usr/local/cuda", "cuda", "/usr/local/cuda-13.0", "130"}} {
		if line = line.Add(time.Duration(1+m.Own().Int(fmt.Sprint("alternatives/", i), 40)) * time.Second); x[1] == "cuda" {
			line = InstalledOTA(m).Add(-8 * time.Minute)
		}
		s := line.Format("2006-01-02 15:04:05")
		fmt.Fprintf(&alt, "update-alternatives %s: run with --install %s %s %s %s\nupdate-alternatives %[1]s: link group %[3]s updated to point to %[4]s\n", s, x[0], x[1], x[2], x[3])
	}
	t.File("/var/log/alternatives.log", 0o644, line, alt.String())

	line = at.Add(2 * time.Minute)
	for i, x := range []string{"util.py[DEBUG]: Cloud-init v. 25.2-0ubuntu1~24.04.1 running 'init-local' at %s. Up 21.14 seconds.", "main.py[DEBUG]: No kernel command line url found.", "main.py[DEBUG]: Closing stdin.", "util.py[DEBUG]: Writing to /var/log/cloud-init.log - ab: [644] 0 bytes",
		"DataSourceNoCloud.py[DEBUG]: Using seeded data from /var/lib/cloud/seed/nocloud", "handlers.py[DEBUG]: start: init-local/search-NoCloud: searching for local data from DataSourceNoCloud", "handlers.py[DEBUG]: finish: init-local/search-NoCloud: SUCCESS: found local data from DataSourceNoCloud",
		"util.py[DEBUG]: Running command ['hostnamectl', 'set-hostname', '" + m.Hostname + "'] with allowed return codes [0] (shell=False, capture=True)", "cc_ssh.py[DEBUG]: Host keys are in place", "util.py[DEBUG]: Cloud-init v. 25.2-0ubuntu1~24.04.1 finished at %s. Datasource DataSourceNoCloud [seed=/var/lib/cloud/seed/nocloud]. Up 49.80 seconds"} {
		line = line.Add(time.Duration(3+m.Own().Int(fmt.Sprint("cloud-init/", i), 2600)) * time.Millisecond)
		cloud.WriteString(line.Format("2006-01-02 15:04:05,000") + " - " + strings.Replace(x, "%s", line.Format(time.RFC1123Z), 1) + "\n")
	}
	t.Add("/var/log/cloud-init.log", &vfs.Node{Mode: 0o640, UID: 102, GID: 4, MTime: line, Data: []byte(cloud.String())})
	t.File("/var/log/ubuntu-advantage.log", 0o600, at, "")
	t.File("/etc/logrotate.conf", 0o644, at, "# see \"man logrotate\" for details\n\n# global options do not affect preceding include directives\n\n# rotate log files weekly\nweekly\n\n# use the adm group by default, since this is the owning group\n# of /var/log/.\nsu root adm\n\n# keep 4 weeks worth of backlogs\nrotate 4\n\n# create new (empty) log files after rotating old ones\ncreate\n\n# packages drop log rotation information into this directory\ninclude /etc/logrotate.d\n")
	t.File("/etc/logrotate.d/rsyslog", 0o644, at, "/var/log/syslog\n/var/log/mail.log\n/var/log/kern.log\n/var/log/auth.log\n/var/log/user.log\n/var/log/cron.log\n{\n\trotate 7\n\tdaily\n\tmissingok\n\tnotifempty\n\tcompress\n\tdelaycompress\n\tsharedscripts\n\tpostrotate\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n")
	for _, x := range []string{"alternatives", "dpkg"} {
		t.File("/etc/logrotate.d/"+x, 0o644, at, "/var/log/"+x+".log {\n\tmonthly\n\trotate 12\n\tcompress\n\tdelaycompress\n\tmissingok\n\tnotifempty\n\tcreate 644 root root\n}\n")
	}
	t.File("/etc/logrotate.d/btmp", 0o644, at, "# no packages own btmp -- we'll rotate it here\n/var/log/btmp {\n    missingok\n    monthly\n    create 0660 root utmp\n    rotate 1\n}\n")
	t.File("/etc/logrotate.d/wtmp", 0o644, at, "# no packages own wtmp -- we'll rotate it here\n/var/log/wtmp {\n    missingok\n    monthly\n    create 0664 root utmp\n    minsize 1M\n    rotate 1\n}\n")
}

func (b *builder) logs() {
	t, m := b.t, b.m
	pl := placesOf(m)
	t.Add("/var/log", &vfs.Node{Mode: fs.ModeDir | 0o775, GID: 102, MTime: m.Boot})
	kept := func(l LogLine, auth bool) bool { return Auth(l) == auth }
	text := func(from, to time.Time, auth bool) []byte { return logText(m, from, to, auth) }
	for name, auth := range map[string]bool{"/var/log/syslog": false, "/var/log/auth.log": true} {
		adm := func(p string, gen func(now time.Time) []byte, wrote func(now time.Time) time.Time) {
			t.Add(p, &vfs.Node{Mode: 0o640, UID: 102, GID: 4, MTime: m.Boot, Gen: gen, More: &vfs.More{Wrote: wrote}, Size: vfs.Measured})
		}
		adm(name, func(now time.Time) []byte { return text(midnight(now), now, auth) }, func(now time.Time) time.Time {
			l := Journal(m, now.Add(-6*time.Minute), now)
			for i := range slices.Backward(l) {
				if kept(l[i], auth) {
					return l[i].At
				}
			}
			return midnight(now)
		})
		for n := 1; n <= 7; n++ { // as logrotate leaves them: the last day as it is, the older ones packed
			day := func(now time.Time) time.Time { return midnight(now).AddDate(0, 0, -n) }
			old := daily(func(d time.Time) []byte {
				b := text(d, d.AddDate(0, 0, 1).Add(-1), auth)
				if n > 1 {
					b = packed(b, path.Base(fmt.Sprintf("%s.%d", name, n)), d.AddDate(0, 0, 1))
				}
				return b
			})
			adm(fmt.Sprintf("%s.%d%s", name, n, pick(n > 1, ".gz", "")), func(now time.Time) []byte { return old(day(now)) },
				func(now time.Time) time.Time { return later(day(now).AddDate(0, 0, 1).Add(-7*time.Second), m.Boot) })
		}
	}
	t.Add("/var/log/kern.log", &vfs.Node{Mode: 0o640, UID: 102, GID: 4, MTime: telemetry.JobOf(m).Start, Data: kernLog(m)})
	t.Add("/var/log/dmesg", &vfs.Node{Mode: 0o640, GID: 4, MTime: m.Boot, Data: dmesgLog(m)})
	ota := InstalledOTA(m)
	t.File("/var/log/nvidia-installer.log", 0o644, ota, fmt.Sprintf("nvidia-installer log file '/var/log/nvidia-installer.log'\ncreation time: %s\ninstaller version: %s\n\nPATH: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\nnvidia-installer command line:\n    ./nvidia-installer\n    --silent\n    --dkms\n    --kernel-module-type=open\n\nUsing: nvidia-installer ncurses v6 user interface\n-> Detected %d CPUs online; setting concurrency level to 32.\n-> Installing NVIDIA driver version %s.\n-> Running distribution scripts\n   executing: '/usr/lib/nvidia/pre-install'...\n-> done.\n-> The kernel module was built with DKMS: nvidia/%[4]s, %[5]s, x86_64: installed\n-> Running depmod\n-> Installation of the NVIDIA Accelerated Graphics Driver for Linux-x86_64 (version: %[4]s) is now complete.\n", ota.Format("Mon Jan _2 15:04:05 2006"), m.Versions.Driver, m.CPUs, m.Versions.Driver, m.Versions.Kernel))
	t.File("/var/log/fabricmanager.log", 0o644, m.Boot, fmt.Sprintf("[%[1]s] [INFO] [tid 4498] Fabric Manager version %[2]s is running with the following configuration options\n[%[1]s] [INFO] [tid 4498] Logging level = 4\n[%[1]s] [INFO] [tid 4498] Fabric Mode = 0\n[%[1]s] [INFO] [tid 4498] Connected to 1 node.\n[%[1]s] [INFO] [tid 4498] Getting fabric node GUID information\n[%[1]s] [INFO] [tid 4498] number of GPU nvlink lanes: 144\n[%[1]s] [INFO] [tid 4498] Successfully configured all the available NVSwitches to route GPU NVLink traffic. NVLink Peer-to-Peer support will be enabled once the GPUs are successfully registered with the NVLink fabric.\n", m.Boot.Add(41*time.Second).Format("Jan 02 2006 15:04:05"), m.Versions.Driver))
	t.Gen("/var/log/"+pl.Check+".log", 0o644, m.Boot, func(now time.Time) []byte {
		var o strings.Builder
		for at := now.UTC().Truncate(5 * time.Minute).Add(-24 * time.Hour); at.Before(now); at = at.Add(5 * time.Minute) {
			o.WriteString(at.Add(3*time.Second).Format("2006-01-02T15:04:05+00:00") + " gpus=8\n")
		}
		return []byte(o.String())
	})
	b.records()
	b.setup()
	t.Dir("/var/log/journal/"+m.MachineID, 0o755, m.Boot)
	t.Dir("/var/log/nvsm", 0o755, m.Boot)
	t.Dir("/var/log/sysstat", 0o755, m.Boot)
	t.Dir("/var/log/slurm", 0o755, m.Boot)
}
