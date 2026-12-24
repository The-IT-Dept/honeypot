package world

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// KernelLine is a line of dmesg: seconds since boot, and text.
type KernelLine struct {
	At   float64
	Text string
}

// Dmesg is the kernel's log since the last boot.
func Dmesg(m *identity.Machine) []KernelLine {
	var out []KernelLine
	at := 0.0
	add := func(step float64, f string, a ...any) {
		at += step * (0.8 + float64(m.Seed.Int(fmt.Sprint("dmesg/", len(out)), 400))/1000)
		out = append(out, KernelLine{at, fmt.Sprintf(f, a...)})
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
	add(0, "DMI: NVIDIA %s/%s, BIOS %s %s", fw.Product, fw.Product, fw.BIOS, fw.BIOSDate)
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
	add(0.4, "ipmi_si IPI0001:00: IPMI message handler: Found new BMC (man_id: 0x001f4b, prod_id: 0x22b9, dev_id: 0x20)")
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
	for i, off := range []float64{-41 * 60, 0} {
		v := n[4+1-i].Name
		for k, s := range []string{"entered blocking state", "entered disabled state", "entered forwarding state"} {
			out = append(out, KernelLine{job + off + 0.4 + float64(k)*0.031, fmt.Sprintf("docker0: port %d(%s) %s", i+1, v, s)})
		}
	}
	return out
}

// LogLine is a line of the journal.
type LogLine struct {
	At         time.Time
	Unit, Prog string
	PID        int // 0 for the kernel
	Text       string
}

// Syslog formats the line as rsyslog's current default does.
func (l LogLine) Syslog(host string) string {
	p := l.Prog
	if l.PID > 0 {
		p = fmt.Sprintf("%s[%d]", l.Prog, l.PID)
	}
	return l.At.UTC().Format("2006-01-02T15:04:05.000000+00:00") + " " + host + " " + p + ": " + l.Text + "\n"
}

// Journal returns the system's log lines from since to now: a regular pattern of cron runs, timers and health checks,
// which depends only on the time, so two reads agree. It covers at most the last two days.
func Journal(m *identity.Machine, since, now time.Time) []LogLine {
	if lim := now.Add(-48 * time.Hour); since.Before(lim) {
		since = lim
	}
	if since.Before(m.Boot) {
		since = m.Boot
	}
	pids := map[string]int{}
	for _, u := range Units(m) {
		pids[u.Name] = u.PID
	}
	fork := func(t time.Time) int {
		return telemetry.JobOf(m).PID + int(telemetry.Counter(m, "forks", 0.7, t)%4000000)
	}
	var out []LogLine
	add := func(t time.Time, unit, prog string, pid int, f string, a ...any) {
		if !t.Before(since) && !t.After(now) {
			out = append(out, LogLine{t, unit, prog, pid, fmt.Sprintf(f, a...)})
		}
	}
	jit := func(t time.Time, k string, n int) time.Duration {
		return time.Duration(m.Seed.Int(fmt.Sprintf("log/%s/%d", k, t.Unix()), n*1000)) * time.Millisecond
	}
	for t := since.Truncate(5 * time.Minute); !t.After(now); t = t.Add(5 * time.Minute) {
		p := fork(t)
		at := t.Add(time.Second + jit(t, "cron", 1))
		add(at, "cron", "CRON", p, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)")
		add(at.Add(time.Millisecond), "cron", "CRON", p+1, "(root) CMD (/opt/scripts/gpu-health.sh >> /var/log/gpu-health.log 2>&1)")
		add(at.Add(1900*time.Millisecond), "cron", "CRON", p, "pam_unix(cron:session): session closed for user root")
		switch t.Minute() {
		case 15:
			add(at, "cron", "CRON", p+4, "(root) CMD (cd / && run-parts --report /etc/cron.hourly)")
		case 10, 40:
			s := t.Add(jit(t, "sa", 20))
			add(s, "init", "systemd", 1, "Starting sysstat-collect.service - system activity accounting tool...")
			add(s.Add(40*time.Millisecond), "init", "systemd", 1, "sysstat-collect.service: Deactivated successfully.")
			add(s.Add(41*time.Millisecond), "init", "systemd", 1, "Finished sysstat-collect.service - system activity accounting tool.")
		case 25:
			add(t.Add(jit(t, "nvsm", 200)), "nvsm-core", "nvsm_core", pids["nvsm-core"], "level=info msg=\"health poll complete\" critical=0 warning=0")
		case 35:
			add(t.Add(jit(t, "slurm", 200)), "slurmd", "slurmd", pids["slurmd"], "slurmd: CPUs=%d Boards=1 Sockets=2 Cores=%d Threads=2 Memory=%d Uptime=%d", m.CPUs, m.CPUs/4, telemetry.MemoryAt(m, t).Total/1024, int(t.Sub(m.Boot).Seconds()))
		case 50:
			add(t.Add(jit(t, "kubelet", 200)), "kubelet", "kubelet", pids["kubelet"], "I%s %7d kubelet_node_status.go:502] \"Fast updating node status as it just became ready\"", t.Format("0102 15:04:05.000000"), pids["kubelet"])
		}
		if t.Minute() == 0 && t.Hour()%6 == 0 {
			add(t.Add(3*time.Second), "init", "systemd", 1, "logrotate.service: Deactivated successfully.")
			add(t.Add(9*time.Second), "systemd-timesyncd", "systemd-timesyncd", pids["systemd-timesyncd"], "Contacted time server %s:123 (ntp.%s).", Peers(m)[7].IP, m.Domain)
		}
	}
	for i, l := range History(m, now) {
		p := fork(l.In)
		n := 4100 - i*3
		add(l.In, "ssh", "sshd", p, "Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s", l.User, l.From, 40000+m.Seed.Int(fmt.Sprint("port/", l.In.Unix()), 20000), Token(m.Seed, "fp/"+l.User, alnum+"+/", 43))
		add(l.In.Add(12*time.Millisecond), "ssh", "sshd", p, "pam_unix(sshd:session): session opened for user %s(uid=%d) by %[1]s(uid=0)", l.User, pick(l.User == Staff(m)[0], 1000, 1001))
		add(l.In.Add(40*time.Millisecond), "systemd-logind", "systemd-logind", pids["systemd-logind"], "New session %d of user %s.", n, l.User)
		add(l.Out, "ssh", "sshd", p, "pam_unix(sshd:session): session closed for user %s", l.User)
		add(l.Out.Add(30*time.Millisecond), "systemd-logind", "systemd-logind", pids["systemd-logind"], "Removed session %d.", n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

func (b *builder) logs() {
	t, m := b.t, b.m
	t.Add("/var/log", &vfs.Node{Mode: fs.ModeDir | 0o775, GID: 102, MTime: m.Boot})
	since := func(now time.Time) time.Time { return now.UTC().Truncate(24 * time.Hour) }
	adm := func(p string, g func(now time.Time) []byte) {
		t.Add(p, &vfs.Node{Mode: 0o640, UID: 102, GID: 4, MTime: m.Boot, Gen: g, Size: 1 << 20})
	}
	filter := func(now time.Time, keep func(LogLine) bool) []byte {
		var o strings.Builder
		for _, l := range Journal(m, since(now), now) {
			if keep(l) {
				o.WriteString(l.Syslog(m.Hostname))
			}
		}
		return []byte(o.String())
	}
	auth := func(l LogLine) bool {
		return l.Unit == "ssh" || l.Unit == "systemd-logind" || strings.HasPrefix(l.Text, "pam_unix")
	}
	adm("/var/log/syslog", func(now time.Time) []byte { return filter(now, func(l LogLine) bool { return !auth(l) }) })
	adm("/var/log/auth.log", func(now time.Time) []byte { return filter(now, auth) })
	var k strings.Builder
	for _, l := range Dmesg(m) {
		k.WriteString(LogLine{m.Boot.Add(time.Duration(l.At * float64(time.Second))), "kernel", "kernel", 0, fmt.Sprintf("[%12.6f] %s", l.At, l.Text)}.Syslog(m.Hostname))
	}
	t.Add("/var/log/kern.log", &vfs.Node{Mode: 0o640, UID: 102, GID: 4, MTime: telemetry.JobOf(m).Start, Data: []byte(k.String())})
	var d strings.Builder
	for _, l := range Dmesg(m) {
		fmt.Fprintf(&d, "[%12.6f] kernel: %s\n", l.At, l.Text)
	}
	t.Add("/var/log/dmesg", &vfs.Node{Mode: 0o640, GID: 4, MTime: m.Boot, Data: []byte(d.String())})
	ota := InstalledOTA(m)
	t.File("/var/log/nvidia-installer.log", 0o644, ota, fmt.Sprintf("nvidia-installer log file '/var/log/nvidia-installer.log'\ncreation time: %s\ninstaller version: %s\n\nPATH: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\nnvidia-installer command line:\n    ./nvidia-installer\n    --silent\n    --dkms\n    --kernel-module-type=open\n\nUsing: nvidia-installer ncurses v6 user interface\n-> Detected %d CPUs online; setting concurrency level to 32.\n-> Installing NVIDIA driver version %s.\n-> Running distribution scripts\n   executing: '/usr/lib/nvidia/pre-install'...\n-> done.\n-> The kernel module was built with DKMS: nvidia/%[4]s, %[5]s, x86_64: installed\n-> Running depmod\n-> Installation of the NVIDIA Accelerated Graphics Driver for Linux-x86_64 (version: %[4]s) is now complete.\n", ota.Format("Mon Jan _2 15:04:05 2006"), m.Versions.Driver, m.CPUs, m.Versions.Driver, m.Versions.Kernel))
	t.File("/var/log/fabricmanager.log", 0o644, m.Boot, fmt.Sprintf("[%[1]s] [INFO] [tid 4498] Fabric Manager version %[2]s is running with the following configuration options\n[%[1]s] [INFO] [tid 4498] Logging level = 4\n[%[1]s] [INFO] [tid 4498] Fabric Mode = 0\n[%[1]s] [INFO] [tid 4498] Connected to 1 node.\n[%[1]s] [INFO] [tid 4498] Getting fabric node GUID information\n[%[1]s] [INFO] [tid 4498] number of GPU nvlink lanes: 144\n[%[1]s] [INFO] [tid 4498] Successfully configured all the available NVSwitches to route GPU NVLink traffic. NVLink Peer-to-Peer support will be enabled once the GPUs are successfully registered with the NVLink fabric.\n", m.Boot.Add(41*time.Second).Format("Jan 02 2006 15:04:05"), m.Versions.Driver))
	t.Gen("/var/log/gpu-health.log", 0o644, m.Boot, func(now time.Time) []byte {
		var o strings.Builder
		for at := now.UTC().Truncate(5 * time.Minute).Add(-24 * time.Hour); at.Before(now); at = at.Add(5 * time.Minute) {
			o.WriteString(at.Add(3*time.Second).Format("2006-01-02T15:04:05+00:00") + " gpus=8\n")
		}
		return []byte(o.String())
	})
	for _, x := range []string{"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog"} {
		t.Add(x, &vfs.Node{Mode: pick(path.Base(x) == "btmp", fs.FileMode(0o660), 0o664), GID: 43, MTime: m.Boot, Size: int64(384 * (20 + m.Seed.Int(x, 400))), Data: make([]byte, 384)})
	}
	for _, x := range []string{"alternatives.log", "bootstrap.log", "cloud-init.log", "ubuntu-advantage.log"} {
		t.File("/var/log/"+x, 0o644, m.Installed, m.Installed.Format("2006-01-02 15:04:05")+" ok\n")
	}
	t.Dir("/var/log/journal/"+m.MachineID, 0o755, m.Boot)
	t.Dir("/var/log/nvsm", 0o755, m.Boot)
	t.Dir("/var/log/sysstat", 0o755, m.Boot)
	t.Dir("/var/log/slurm", 0o755, m.Boot)
}
