package world

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
)

func (b *builder) layout() {
	pl := placesOf(b.m)
	t, at := b.t, b.m.Installed
	old := time.Date(2024, 4, 22, 13, 8, 3, 0, time.UTC)
	for _, l := range [][2]string{{"bin", "usr/bin"}, {"sbin", "usr/sbin"}, {"lib", "usr/lib"}, {"lib64", "usr/lib64"}} {
		t.Link("/"+l[0], l[1], old)
	}
	for _, d := range []string{"/bin.usr-is-merged", "/lib.usr-is-merged", "/sbin.usr-is-merged", "/media", "/mnt", "/srv", pl.Share, "/opt", "/snap/bin", "/usr/games", "/usr/include", "/usr/src", "/usr/share/man", "/usr/local/games", "/usr/local/lib", "/usr/local/src",
		"/var/backups", "/var/cache/apt/archives", "/var/lib/docker/containers", "/var/lib/docker/overlay2", "/var/lib/docker/volumes", "/var/lib/containerd", "/var/lib/kubelet/pods", "/var/spool/slurm", "/var/spool/cron", "/var/opt", "/var/www/html", "/run/systemd/system", "/run/sshd", "/run/user/0", "/run/nvidia-fabricmanager", "/vllm-workspace",
		"/boot/efi/EFI/ubuntu", "/boot/grub", "/usr/lib/python3/dist-packages", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/systemd/network", "/etc/ssl/private", "/usr/local/cuda-13.0/bin"} {
		t.Dir(d, pick[fs.FileMode](d == "/run/user/0", 0o700, 0o755), pick(strings.HasPrefix(d, "/run/"), b.m.Boot, at))
	}
	t.Dir("/run/user", 0o755, b.m.Boot)
	overlays(t, b.m)
	t.Dir("/lost+found", 0o700, at)
	t.Dir("/root", 0o700, at)
	const sticky = fs.ModeSticky | 0o777
	t.Dir("/tmp", sticky, b.m.Boot)
	t.Dir("/var/tmp", sticky, at)
	t.Dir("/run", 0o755, b.m.Boot)
	t.Dir("/run/lock", sticky, b.m.Boot)
	t.Link("/var/run", "/run", old)
	t.Link("/var/lock", "/run/lock", old)
	t.Add("/var/spool/cron/crontabs", &vfs.Node{Mode: fs.ModeDir | fs.ModeSticky | 0o730, GID: 997, MTime: at})
	for _, d := range []string{".X11-unix", ".ICE-unix", ".font-unix"} {
		t.Dir("/tmp/"+d, sticky, b.m.Boot)
	}
	for _, u := range []string{"systemd-resolved", "systemd-logind", "systemd-timesyncd", "irqbalance"} {
		t.Dir("/tmp/systemd-private-"+b.m.Own().Hex("boot", 32)+"-"+u+".service-"+Token(b.m.Own(), "tmp/"+u, alnum[:52], 6), 0o700, b.m.Boot)
	}
	k := b.m.Versions.Kernel
	for n, s := range map[string]int64{"vmlinuz-": 14985608, "initrd.img-": 148220519, "System.map-": 9114826, "config-": 287537} {
		data := []byte("MZ\xea\x07\x00\xc0\x07\x8c\xc8")
		if n == "config-" {
			data = []byte("#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 6.8.12 Kernel Configuration\n#\nCONFIG_CC_IS_GCC=y\nCONFIG_GCC_VERSION=130300\nCONFIG_64BIT=y\nCONFIG_X86_64=y\nCONFIG_NR_CPUS=8192\nCONFIG_NUMA=y\nCONFIG_KEXEC=y\nCONFIG_BPF_SYSCALL=y\nCONFIG_NAMESPACES=y\nCONFIG_CGROUPS=y\nCONFIG_MODULES=y\n")
			s = 0
		}
		t.Add("/boot/"+n+k, &vfs.Node{Mode: pick(n == "vmlinuz-" || n == "System.map-", fs.FileMode(0o600), 0o644), MTime: at, Size: s, Data: data})
	}
	t.Link("/boot/vmlinuz", "vmlinuz-"+k, at)
	t.Link("/boot/initrd.img", "initrd.img-"+k, at)
}

// OpenSSH is the version sshd and ssh give.
func OpenSSH(m *identity.Machine) string { return m.Versions.OpenSSH }

// OSRelease is /etc/os-release.
func OSRelease(m *identity.Machine) string {
	v := m.Versions.Ubuntu
	return fmt.Sprintf("PRETTY_NAME=\"Ubuntu %[1]s LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"%[1]s LTS (Noble Numbat)\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nSUPPORT_URL=\"https://help.ubuntu.com/\"\nBUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\nPRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/privacy-policy\"\nUBUNTU_CODENAME=noble\nLOGO=ubuntu-logo\n", v)
}

func dgxRelease(m *identity.Machine) string {
	return fmt.Sprintf("DGX_NAME=\"DGX Server\"\nDGX_PRETTY_NAME=\"NVIDIA DGX Server\"\nDGX_SWBUILD_DATE=\"%s\"\nDGX_SWBUILD_VERSION=\"%s\"\nDGX_COMMIT_ID=\"%s\"\nDGX_PLATFORM=\"DGX Server for %s\"\nDGX_SERIAL_NUMBER=\"%s\"\n\nDGX_OTA_VERSION=\"%s\"\nDGX_OTA_DATE=\"%s\"\n",
		pick(B300(m), "2025-10-22-09-14-37", "2025-01-14-08-51-20"), pick(B300(m), "7.3.1", "7.0.2"), pick(B300(m), "4c1d7e2", "9b02f6a"), m.Model, m.Serial, m.Versions.DGXOS, InstalledOTA(m).Format("Mon Jan _2 03:04:05 PM UTC 2006"))
}

// MOTD is the login message pam_motd prints: NVIDIA's header, the system summary and the health line.
func MOTD(m *identity.Machine, now time.Time) string {
	x, l := telemetry.MemoryAt(m, now), telemetry.LoadAt(m, now)
	var root Mount
	for _, f := range Mounts(m) {
		if f.Target == "/" {
			root = f
		}
	}
	if m.Serves() {
		return fmt.Sprintf("Welcome to Ubuntu %s LTS (GNU/Linux %s x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n System information as of %s\n\n  System load:  %-20s Processes:              %d\n  Usage of /:   %-20s Users logged in:        0\n  Memory usage: %-20s IPv4 address for %s: %s\n  Swap usage:   0%%\n\n",
			m.Versions.Ubuntu, m.Versions.Kernel, now.UTC().Format("Mon Jan _2 03:04:05 PM UTC 2006"), fmt.Sprintf("%.2f", l[0]), len(Processes(m, now)), fmt.Sprintf("%.1f%% of %.2fTB", 100*float64(root.Used)/float64(root.Size), float64(root.Size)/(1<<30)), fmt.Sprintf("%d%%", x.Used()*100/x.Total), Uplink(m), m.PrivateIP)
	}
	return fmt.Sprintf("Welcome to NVIDIA DGX Server Version %s (GNU/Linux %s x86_64)\n\n System information as of %s\n\n  System load:  %-20s Temperature:            %.1f C\n  Usage of /:   %-20s Processes:              %d\n  Memory usage: %-20s Users logged in:        0\n  Swap usage:   %-20s IPv4 address for %s:  %s\n\nThe system has 0 critical alerts and 0 warnings. Use 'sudo nvsm show alerts' for more details.\n\n",
		m.Versions.DGXOS, m.Versions.Kernel, now.UTC().Format("Mon Jan _2 03:04:05 PM UTC 2006"), fmt.Sprintf("%.2f", l[0]), float64(CPUTemp(m, 0, now)),
		fmt.Sprintf("%.1f%% of %.2fTB", 100*float64(root.Used)/float64(root.Size), float64(root.Size)/(1<<30)), len(Processes(m, now)), fmt.Sprintf("%d%%", x.Used()*100/x.Total), "0%", Uplink(m), m.PrivateIP)
}

// LastLogin is the previous login of the kind sshd announces.
func LastLogin(m *identity.Machine, now time.Time) (at time.Time, from string) {
	h := History(m, now)
	return h[0].In, h[0].From
}

// Login is a finished login session.
type Login struct {
	User, TTY, From string
	In, Out         time.Time
}

// History lists staff logins since the last boot, newest first. A later call only adds to it. People come to the bastion
// from their desks and go on from there to the other machines, some of them by the head node: who compares what last says
// on two machines finds that the one login lies within the other.
func History(m *identity.Machine, now time.Time) []Login {
	s, p := Staff(m), Peers(m)
	bastion, head := m, m
	if m.Role != "bastion" {
		bastion = Neighbour(m, p[Bastion].IP)
	}
	if m.Role != "head" {
		head = Neighbour(m, p[Head].IP)
	}
	var out []Login
	today := now.UTC().Truncate(24 * time.Hour)
	for day := today; day.After(today.Add(-70 * 24 * time.Hour)); day = day.Add(-24 * time.Hour) {
		if day.Weekday() == time.Sunday {
			continue
		}
		var both []Login
		for k := range 2 {
			l := fmt.Sprintf("login/%d/%d", day.Unix(), k)
			x, ok := atDesk(bastion, day, l, k, m.WinIP.String())
			if !ok {
				continue
			}
			x.User = s[bastion.Own().Int(l+"/who", 2)]
			if m.Role != "bastion" {
				from := bastion
				if h, ok := onward(head, x, l, bastion, now); ok && (m.Role == "head" || m.Own().Int(l+"/from", 2) == 0) {
					x, from = h, head
				}
				if m.Role != "head" {
					x, ok = onward(m, x, l, from, now)
				} else {
					ok = from == head
				}
			}
			if ok && there(m, x, now) {
				both = append(both, x)
			}
		}
		slices.SortFunc(both, func(a, b Login) int { return b.In.Compare(a.In) })
		out = append(out, both...)
	}
	if len(out) == 0 || out[0].In.Before(m.First) {
		in := m.First.Add(9 * time.Minute)
		from := p[Bastion].IP
		if m.Role == "bastion" {
			from = m.WinIP
		}
		out = append([]Login{{s[0], "pts/0", from.String(), in, in.Add(47 * time.Minute)}}, out...)
	}
	return out
}

// atDesk is the k-th login of a day on the bastion, if there is one.
func atDesk(m *identity.Machine, day time.Time, l string, k int, from string) (Login, bool) {
	if m.Own().Int(l, 5) < 1+k {
		return Login{}, false
	}
	in := day.Add(time.Duration(m.Own().Int(l+"/in", 20*3600)) * time.Second)
	return Login{TTY: fmt.Sprintf("pts/%d", k), From: from, In: in, Out: in.Add(time.Duration(180+m.Own().Int(l+"/len", 9000)) * time.Second)}, true
}

// onward is where somebody who has logged in on a machine went from there, if to m.
func onward(m *identity.Machine, x Login, l string, from *identity.Machine, now time.Time) (Login, bool) {
	if m.Own().Int(l, 5) < 2 || !there(from, x, now) {
		return x, false
	}
	n := int(x.Out.Sub(x.In).Seconds())
	x.In = x.In.Add(time.Duration(20+m.Own().Int(l+"/in", n/3)) * time.Second)
	x.Out, x.From = x.Out.Add(-time.Duration(4+m.Own().Int(l+"/out", n/4))*time.Second), from.PrivateIP.String()
	return x, true
}

// there reports whether a machine ran all through a login, which is over, and still knows of it.
func there(m *identity.Machine, x Login, now time.Time) bool {
	return !x.Out.After(now.Add(-time.Hour)) && x.In.After(m.First.Add(-20*24*time.Hour)) && (!x.In.Before(m.First) || !x.Out.After(m.First)) && (!x.In.Before(m.Boot) || !x.Out.After(m.Boot))
}

// Slips are the logins that failed since the last boot, newest first: people inside who mistype, and then get in.
func Slips(m *identity.Machine, now time.Time) []Login {
	var out []Login
	for _, x := range History(m, now) {
		l := fmt.Sprintf("slip/%d", x.In.Unix())
		if m.Own().Int(l, 4) == 0 && x.In.After(m.First) && len(out) < 40 {
			x.In, x.TTY = x.In.Add(-time.Duration(5+m.Own().Int(l+"/before", 9))*time.Second), "ssh:notty"
			x.Out = x.In
			out = append(out, x)
		}
	}
	return out
}

func (b *builder) etc() {
	pl := placesOf(b.m)
	t, m, at := b.t, b.m, b.m.Installed
	f := func(p, s string) { t.File(p, 0o644, at, s) }
	var pw, sh, gr strings.Builder
	days := int(m.Front().Installed.Unix() / 86400) // one tool keeps the accounts of all machines
	for _, a := range Accounts(m) {
		fmt.Fprintf(&pw, "%s:x:%d:%d:%s:%s:%s\n", a.Name, a.UID, a.GID, a.Gecos, a.Home, a.Shell)
		hash := "*"
		if a.Name == "root" || a.Staff && a.UID != 1002 {
			const c = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
			hash = "$y$j9T$" + Token(m.Seed, "shadow/s/"+a.Name, c, 22) + "$" + Token(m.Seed, "shadow/h/"+a.Name, c, 43)
		} else if a.UID >= 100 && a.UID < 1000 || a.Staff {
			hash = "!"
		}
		if hash == "!" && !a.Staff {
			fmt.Fprintf(&sh, "%s:!:%d::::::\n", a.Name, days)
		} else {
			fmt.Fprintf(&sh, "%s:%s:%d:0:99999:7:::\n", a.Name, hash, days)
		}
	}
	s := Staff(m)
	both := s[0] + "," + s[1]
	for _, g := range [][3]string{{"root", "0"}, {"daemon", "1"}, {"bin", "2"}, {"sys", "3"}, {"adm", "4", "syslog," + s[0]}, {"tty", "5"}, {"disk", "6"}, {"lp", "7"}, {"mail", "8"}, {"news", "9"}, {"uucp", "10"}, {"man", "12"}, {"proxy", "13"}, {"kmem", "15"}, {"dialout", "20"}, {"fax", "21"}, {"voice", "22"},
		{"cdrom", "24", s[0]}, {"floppy", "25"}, {"tape", "26"}, {"sudo", "27", s[0]}, {"audio", "29"}, {"dip", "30", s[0]}, {"www-data", "33"}, {"backup", "34"}, {"operator", "37"}, {"list", "38"}, {"irc", "39"}, {"src", "40"}, {"shadow", "42"}, {"utmp", "43"}, {"video", "44"}, {"sasl", "45"}, {"plugdev", "46", s[0]}, {"staff", "50"}, {"games", "60"}, {"users", "100"}, {"nogroup", "65534"},
		{"systemd-journal", "999"}, {"systemd-network", "998"}, {"crontab", "997"}, {"systemd-timesync", "996"}, {"input", "995"}, {"sgx", "994"}, {"kvm", "993"}, {"render", "992"}, {"systemd-resolve", "991"}, {"nvidia-dcgm", "990"}, {"slurm", "989"}, {"docker", "988", both + "," + s[2]}, {"node-exp", "987"}, {"messagebus", "101"}, {"syslog", "102"}, {"uuidd", "103"}, {"_ssh", "104"}, {"tcpdump", "105"}, {"lxd", "106", s[0]}, {"rdma", "107"}, {"landscape", "108"}, {"mosquitto", "110"}, {"nvidia-persistenced", "111"}, {"munge", "112"}, //nolint:misspell // the broker
		{s[0], "1000"}, {s[1], "1001"}, {s[2], "1002"}} {
		if m.Serves() && ofGPUs(g[0]) && !slices.Contains(s[:], g[0]) {
			continue
		}
		fmt.Fprintf(&gr, "%s:x:%s:%s\n", g[0], g[1], g[2])
	}
	for _, a := range daemonAccounts(m) {
		fmt.Fprintf(&gr, "%s:x:%d:\n", a.Name, a.GID)
	}
	f("/etc/passwd", pw.String())
	f("/etc/passwd-", pw.String())
	t.Add("/etc/shadow", &vfs.Node{Mode: 0o640, GID: 42, MTime: at, Data: []byte(sh.String())})
	f("/etc/group", gr.String())
	b.debian(gr.String(), sh.String())
	f("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/usr/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen\n")
	f("/etc/hostname", m.Hostname+"\n")
	f("/etc/machine-id", m.MachineID+"\n")
	t.Link("/var/lib/dbus/machine-id", "/etc/machine-id", at)
	f("/etc/timezone", "Etc/UTC\n")
	t.Link("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC", at)
	f("/usr/share/zoneinfo/Etc/UTC", "TZif2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00UTC\x00\nUTC0\n")
	var hosts strings.Builder
	fmt.Fprintf(&hosts, "127.0.0.1 localhost\n127.0.1.1 %s %s\n\n", m.FQDN(), m.Hostname)
	_, nfs := StorageNet(m)
	for _, p := range Hosts(m) {
		if p.IP == m.PrivateIP {
			continue
		}
		fmt.Fprintf(&hosts, "%s %s.%s %s\n", p.IP, p.Name, m.Domain, p.Name)
	}
	fmt.Fprintf(&hosts, "%s "+m.Story.Host("storage")+"-stor\n\n# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n", nfs)
	f("/etc/hosts", hosts.String())
	f("/etc/hosts.allow", "# /etc/hosts.allow: list of hosts that are allowed to access the system.\n#                   See the manual pages hosts_access(5) and hosts_options(5).\n")
	f("/etc/hosts.deny", "# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n#                  See the manual pages hosts_access(5) and hosts_options(5).\n")
	f("/etc/nsswitch.conf", "passwd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\ngshadow:        files systemd\n\nhosts:          files dns\nnetworks:       files\n\nprotocols:      db files\nservices:       db files\nethers:         db files\nrpc:            db files\n\nnetgroup:       nis\n")
	resolv := "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch " + m.Domain + "\n"
	t.Link("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf", at)
	t.File("/run/systemd/resolve/stub-resolv.conf", 0o644, m.Boot, resolv)
	t.File("/run/systemd/resolve/resolv.conf", 0o644, m.Boot, fmt.Sprintf("# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\n\nnameserver %s\nsearch %s\n", Peers(m)[7].IP, m.Domain))
	t.File("/usr/lib/os-release", 0o644, at, OSRelease(m))
	t.Link("/etc/os-release", "../usr/lib/os-release", at)
	f("/etc/lsb-release", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\nDISTRIB_CODENAME=noble\nDISTRIB_DESCRIPTION=\"Ubuntu "+m.Versions.Ubuntu+" LTS\"\n")
	f("/etc/debian_version", "trixie/sid\n")
	f("/etc/issue", "Ubuntu "+m.Versions.Ubuntu+" LTS \\n \\l\n\n")
	f("/etc/issue.net", "Ubuntu "+m.Versions.Ubuntu+" LTS\n")
	t.File("/etc/dgx-release", 0o644, InstalledOTA(m), dgxRelease(m))
	t.File("/etc/legal", 0o644, at, "\nThe programs included with the Ubuntu system are free software;\nthe exact distribution terms for each program are described in the\nindividual files in /usr/share/doc/*/copyright.\n\nUbuntu comes with ABSOLUTELY NO WARRANTY, to the extent permitted by\napplicable law.\n\n")
	t.Gen("/run/motd.dynamic", 0o644, m.Boot, func(now time.Time) []byte { return []byte(MOTD(m, now)) })
	t.File("/etc/update-motd.d/00-header-nvidia", 0o755, at, "#!/bin/sh\n. /etc/dgx-release\nversion=$(grep DGX_OTA_VERSION /etc/dgx-release | tail -1 | cut -d'\"' -f2)\nprintf \"Welcome to %s Version %s (%s %s %s)\\n\" \"$DGX_PRETTY_NAME\" \"$version\" \"$(uname -o)\" \"$(uname -r)\" \"$(uname -m)\"\n")
	for x, usual := range map[string]string{"00-header": "\n[ -r /etc/lsb-release ] && . /etc/lsb-release\n\nprintf \"Welcome to %s (%s %s %s)\\n\" \"$DISTRIB_DESCRIPTION\" \"$(uname -o)\" \"$(uname -r)\" \"$(uname -m)\"\n",
		"10-help-text":         "\nprintf \"\\n\"\nprintf \" * Documentation:  https://help.ubuntu.com\\n\"\nprintf \" * Management:     https://landscape.canonical.com\\n\"\nprintf \" * Support:        https://ubuntu.com/pro\\n\"\n",
		"90-updates-available": "\nif [ -x /usr/lib/update-notifier/update-motd-updates-available ]; then\n    exec /usr/lib/update-notifier/update-motd-updates-available\nfi\n"} {
		if m.Serves() {
			t.File("/etc/update-motd.d/"+x, 0o755, at, "#!/bin/sh\n"+usual)
		} else {
			t.File("/etc/update-motd.d/"+x, 0o644, at, "#!/bin/sh\n# disabled by nvidia-motd\nexit 0\n")
		}
	}
	for _, x := range []string{"50-landscape-sysinfo", "50-motd-news", "60-nvidia-health", "98-fsck-at-reboot", "98-reboot-required"} {
		t.File("/etc/update-motd.d/"+x, 0o755, at, "#!/bin/sh\nexec /usr/lib/update-notifier/"+strings.SplitN(x, "-", 2)[1]+" --motd\n")
	}
	f("/etc/default/motd-news", "ENABLED=0\nURLS=\"https://motd.ubuntu.com\"\nWAIT=5\n")

	// Remote login.
	sshd := "\n# This is the sshd server system-wide configuration file.  See\n# sshd_config(5) for more information.\n\n# This sshd was compiled with PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games\n\nInclude /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n#ListenAddress ::\n\n#HostKey /etc/ssh/ssh_host_rsa_key\n#HostKey /etc/ssh/ssh_host_ecdsa_key\n#HostKey /etc/ssh/ssh_host_ed25519_key\n\n# Authentication:\n\n#LoginGraceTime 2m\nPermitRootLogin yes\n#StrictModes yes\n#MaxAuthTries 6\n#MaxSessions 10\n\n#PubkeyAuthentication yes\n\n# To disable tunneled clear text passwords, change to no here!\nPasswordAuthentication yes\n#PermitEmptyPasswords no\n\nKbdInteractiveAuthentication no\n\nUsePAM yes\n\n#AllowAgentForwarding yes\n#AllowTcpForwarding yes\n#GatewayPorts no\nX11Forwarding yes\n#X11DisplayOffset 10\n#X11UseLocalhost yes\n#PermitTTY yes\nPrintMotd no\n#PrintLastLog yes\n#TCPKeepAlive yes\n#ClientAliveInterval 0\n#ClientAliveCountMax 3\n#UseDNS no\n#PidFile /run/sshd.pid\n#MaxStartups 10:30:100\n\n# Allow client to pass locale environment variables\nAcceptEnv LANG LC_*\n\n# override default of no subsystems\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"
	f("/etc/ssh/sshd_config", sshd)
	t.File("/etc/ssh/sshd_config.d/50-cloud-init.conf", 0o600, at, "PasswordAuthentication yes\n")
	f("/etc/ssh/ssh_config", "\nInclude /etc/ssh/ssh_config.d/*.conf\n\nHost *\n    SendEnv LANG LC_*\n    HashKnownHosts yes\n    GSSAPIAuthentication yes\n")
	f("/etc/ssh/moduli", "#    $OpenBSD: moduli,v 1.37 2023/09/01 05:04:19 dtucker Exp $\n# Time Type Tests Tries Size Generator Modulus\n")
	keys, err := hostkey.PublicFiles(m)
	if err != nil {
		panic(err) // from a seed that is the same at every start, so a test would have seen it
	}
	for name, text := range keys {
		f("/etc/ssh/"+name, text)
		t.File("/etc/ssh/"+strings.TrimSuffix(name, ".pub"), 0o600, at, hostPrivate(m, text))
	}

	// Accounts and scheduled jobs.
	t.File("/etc/sudoers", 0o440, at, "#\n# This file MUST be edited with the 'visudo' command as root.\n#\nDefaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\nDefaults\tuse_pty\n\n# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n# Members of the admin group may gain root privileges\n%admin ALL=(ALL) ALL\n\n# Allow members of group sudo to execute any command\n%sudo\tALL=(ALL:ALL) ALL\n\n@includedir /etc/sudoers.d\n")
	t.File("/etc/sudoers.d/README", 0o440, at, sudoersReadme)
	t.File("/etc/sudoers.d/90-cloud-init-users", 0o440, at, s[0]+" ALL=(ALL) NOPASSWD:ALL\n"+pick(m.Serves(), "", "%docker ALL=(ALL) NOPASSWD:ALL\n"))
	f("/etc/crontab", "# /etc/crontab: system-wide crontab\n# Unlike any other crontab you don't have to run the `crontab'\n# command to install the new version when you edit this file\n# and files in /etc/cron.d. These files also have username fields,\n# that none of the other crontabs do.\n\nSHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# Example of job definition:\n# .---------------- minute (0 - 59)\n# |  .------------- hour (0 - 23)\n# |  |  .---------- day of month (1 - 31)\n# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n# |  |  |  |  |\n# *  *  *  *  * user-name command to be executed\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n#\n")
	f("/etc/cron.d/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r\n")
	f("/etc/cron.d/"+pl.Check, "*/5 * * * * root "+pl.Health+" >> /var/log/"+pl.Check+".log 2>&1\n")
	f("/etc/cron.d/"+pl.Sync, pl.SyncAt+" * * * root /usr/bin/rsync -a --delete "+pl.Ckpt+"/ "+pl.Share+"/ckpt/"+m.Hostname+"/ >/dev/null 2>&1\n")
	for _, x := range []string{"apport", "apt-compat", "dpkg", "logrotate", "man-db", "sysstat"} {
		t.File("/etc/cron.daily/"+x, 0o755, at, "#!/bin/sh\nset -e\n[ -d /run/systemd/system ] && exit 0\nexec /usr/lib/"+x+"/daily\n")
	}
	t.File(pl.Health, 0o755, at, "#!/bin/bash\n# Restart the exporter if a GPU drops off, and tell the monitoring host.\nset -euo pipefail\nwant=8\ngot=$(nvidia-smi -L | wc -l)\necho \"$(date -Is) gpus=$got\"\nif [ \"$got\" -ne \"$want\" ]; then\n  curl -fsS -m 5 -H 'Content-Type: application/json' -d \"[{\\\"labels\\\":{\\\"alertname\\\":\\\"GPUMissing\\\",\\\"instance\\\":\\\"$(hostname)\\\",\\\"gpus\\\":\\\"$got\\\"}}]\" http://"+m.Story.Host("monitor")+":9093/api/v2/alerts || true\n  docker restart dcgm-exporter\nfi\n")

	// Storage, network and packages.
	_, nfsIP := StorageNet(m)
	f("/etc/fstab", fmt.Sprintf("# /etc/fstab: static file system information.\n#\n# <file system> <mount point>   <type>  <options>       <dump>  <pass>\nUUID=%s /               ext4    errors=remount-ro 0       1\nUUID=%s  /boot/efi       vfat    umask=0077      0       1\nUUID=%s /raid           ext4    defaults,nofail 0       2\n%s:/export/models "+pl.Share+" nfs4 rw,hard,nconnect=16,rsize=1048576,wsize=1048576,_netdev 0 0\n", FSUUID(m, "root"), EFIID(m), FSUUID(m, "raid"), nfsIP))
	f("/etc/mdadm/mdadm.conf", fmt.Sprintf("HOMEHOST <system>\nMAILADDR root\nARRAY /dev/md0 metadata=1.2 UUID=%s\nARRAY /dev/md1 metadata=1.2 UUID=%s\n", mdUUID(m, 0), mdUUID(m, 1)))
	st, _ := StorageNet(m)
	t.File("/etc/netplan/01-netcfg.yaml", 0o600, at, fmt.Sprintf("network:\n  version: 2\n  renderer: networkd\n  ethernets:\n    %s:\n      emit-lldp: true\n      addresses: [%s/24]\n      routes:\n        - to: default\n          via: %s\n      nameservers:\n        search: [%s]\n        addresses: [%s]\n    %s:\n      mtu: 9000\n      addresses: [%s]\n", Uplink(m), m.PrivateIP, m.Gateway, m.Domain, Peers(m)[Head].IP, NICs(m)[2].Name, st))
	f("/etc/systemd/timesyncd.conf", "#  This file is part of systemd.\n#\n# See timesyncd.conf(5) for details.\n\n[Time]\nNTP=ntp."+m.Domain+"\n#FallbackNTP=ntp.ubuntu.com\n#RootDistanceMaxSec=5\n#PollIntervalMinSec=32\n#PollIntervalMaxSec=2048\n")
	f("/etc/network/interfaces", "# ifupdown has been replaced by netplan(5) on this system.  See\n# /etc/netplan for current configuration.\n")
	f("/etc/apt/sources.list", "# Ubuntu sources have moved to the /etc/apt/sources.list.d/ubuntu.sources\n# file, which uses the deb822 format.\n")
	f("/etc/apt/sources.list.d/ubuntu.sources", "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates noble-backports\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
	f("/etc/apt/sources.list.d/dgx.sources", "Types: deb\nURIs: https://repo.download.nvidia.com/baseos/ubuntu/noble/x86_64/\nSuites: noble noble-updates\nComponents: common dgx\nSigned-By: /usr/share/keyrings/dgx_debian_prod.gpg\n")
	f("/etc/apt/sources.list.d/docker.list", "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable\n")
	f("/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"0\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n")
	proxy := Proxy(m)
	f("/etc/apt/apt.conf.d/95proxy", fmt.Sprintf("Acquire::http::Proxy \"%s\";\nAcquire::https::Proxy \"%[1]s\";\n", proxy))
	f("/etc/pip.conf", "[global]\nproxy = "+proxy+"\n")
	f("/etc/gitconfig", "[http]\n\tproxy = "+proxy+"\n")
	f("/etc/npmrc", "proxy="+proxy+"\nhttps-proxy="+proxy+"\n")
	f("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n\n")
	f("/etc/ld.so.conf.d/x86_64-linux-gnu.conf", "# Multiarch support\n/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n")
	f("/etc/ld.so.conf.d/cuda-13-0.conf", "/usr/local/cuda-13.0/targets/x86_64-linux/lib\n")
	f("/etc/sysctl.conf", "#\n# /etc/sysctl.conf - Configuration file for setting system variables\n# See /etc/sysctl.d/ for additional system variables.\n#\n")
	f("/etc/sysctl.d/90-dgx.conf", "kernel.panic=10\nkernel.panic_on_oops=1\nkernel.numa_balancing=0\nvm.overcommit_memory=1\nvm.max_map_count=1048576\nfs.inotify.max_user_instances=8192\nfs.inotify.max_user_watches=1048576\n")
	f("/etc/security/limits.conf", "# /etc/security/limits.conf\n*               soft    memlock         unlimited\n*               hard    memlock         unlimited\n*               hard    nofile          1048576\n")
	f("/etc/modprobe.d/nvidia-graphics-drivers-kms.conf", "options nvidia_drm modeset=1\noptions nvidia NVreg_EnableStreamMemOPs=0\n")
	f(NoIPoIB, "# The cluster ports are used as RDMA devices only.\ninstall ib_ipoib /bin/false\n")
	f("/etc/modules-load.d/dgx.conf", "nvidia-peermem\nib_umad\nnvidia-fs\n")
	f("/etc/profile", "# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\n# and Bourne compatible shells (bash(1), ksh(1), ash(1), ...).\n\nif [ \"${PS1-}\" ]; then\n  if [ \"${BASH-}\" ] && [ \"$BASH\" != \"/bin/sh\" ]; then\n    if [ -f /etc/bash.bashrc ]; then\n      . /etc/bash.bashrc\n    fi\n  fi\nfi\n\nif [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\n  unset i\nfi\n")
	f("/etc/profile.d/cuda.sh", "export PATH=/usr/local/cuda/bin${PATH:+:${PATH}}\n")
	f("/etc/bash.bashrc", "# System-wide .bashrc file for interactive bash(1) shells.\n[ -z \"$PS1\" ] && return\nshopt -s checkwinsize\n")
	t.File("/etc/skel/.bashrc", 0o644, at, bashrc)
	t.File("/etc/skel/.profile", 0o644, at, profile)
	t.File("/etc/skel/.bash_logout", 0o644, at, "# ~/.bash_logout: executed by bash(1) when login shell exits.\n\nif [ \"$SHLVL\" = 1 ]; then\n    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q\nfi\n")
	t.File("/usr/lib/command-not-found", 0o755, at, "#!/usr/bin/python3 -Es\n")
	t.Link("/usr/local/cuda", "/etc/alternatives/cuda", at)
	t.Link("/etc/alternatives/cuda", "/usr/local/cuda-13.0", at)
	f("/usr/local/cuda-13.0/version.json", "{\n   \"cuda\" : {\n      \"name\" : \"CUDA SDK\",\n      \"version\" : \"13.0.3\"\n   }\n}\n")
	f("/etc/environment", "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\"\n")
	f("/etc/default/grub", "GRUB_DEFAULT=0\nGRUB_TIMEOUT_STYLE=hidden\nGRUB_TIMEOUT=0\nGRUB_DISTRIBUTOR=`( . /etc/os-release; echo ${NAME:-Ubuntu} ) 2>/dev/null || echo Ubuntu`\nGRUB_CMDLINE_LINUX_DEFAULT=\"iommu=pt init_on_alloc=0 nvme-core.multipath=n\"\nGRUB_CMDLINE_LINUX=\"console=tty0 console=ttyS0,115200n8 crashkernel=2048M,high\"\n")
	f("/etc/default/locale", "LANG=en_US.UTF-8\n")
	f("/etc/rsyslog.conf", "module(load=\"imuxsock\")\nmodule(load=\"imklog\" permitnonkernelfacility=\"on\")\n$FileOwner syslog\n$FileGroup adm\n$FileCreateMode 0640\n$IncludeConfig /etc/rsyslog.d/*.conf\n")
	f("/etc/services", "tcpmux\t\t1/tcp\t\t\t\t# TCP port service multiplexer\necho\t\t7/tcp\nftp\t\t21/tcp\nssh\t\t22/tcp\t\t\t\t# SSH Remote Login Protocol\ntelnet\t\t23/tcp\nsmtp\t\t25/tcp\t\tmail\ndomain\t\t53/tcp\t\t\t\t# Domain Name Server\ndomain\t\t53/udp\nhttp\t\t80/tcp\t\twww\t\t# WorldWideWeb HTTP\nsunrpc\t\t111/tcp\t\tportmapper\t# RPC 4.0 portmapper\nntp\t\t123/udp\t\t\t\t# Network Time Protocol\nhttps\t\t443/tcp\t\t\t\t# http protocol over TLS/SSL\nmysql\t\t3306/tcp\npostgresql\t5432/tcp\tpostgres\t# PostgreSQL Database\n")

	// Containers, clusters and schedulers.
	b2 := Bait(m)
	f("/etc/docker/daemon.json", "{\n    \"default-runtime\": \"nvidia\",\n    \"runtimes\": {\n        \"nvidia\": {\n            \"args\": [],\n            \"path\": \"nvidia-container-runtime\"\n        }\n    },\n    \"data-root\": \"/var/lib/docker\",\n    \"log-driver\": \"json-file\",\n    \"log-opts\": {\"max-size\": \"100m\", \"max-file\": \"3\"},\n    \"default-shm-size\": \"16G\",\n    \"proxies\": {\n        \"http-proxy\": \""+Proxy(m)+"\",\n        \"https-proxy\": \""+Proxy(m)+"\",\n        \"no-proxy\": \"localhost,127.0.0.0/8,."+m.Domain+"\"\n    }\n}\n")
	f("/etc/containerd/config.toml", "version = 2\n\n[plugins.\"io.containerd.grpc.v1.cri\".containerd]\n  default_runtime_name = \"nvidia\"\n\n  [plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes.nvidia]\n    runtime_type = \"io.containerd.runc.v2\"\n\n    [plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes.nvidia.options]\n      BinaryName = \"/usr/bin/nvidia-container-runtime\"\n      SystemdCgroup = true\n")
	f("/etc/nvidia-container-runtime/config.toml", "#accept-nvidia-visible-devices-as-volume-mounts = false\n#accept-nvidia-visible-devices-envvar-when-unprivileged = true\ndisable-require = false\nsupported-driver-capabilities = \"compat32,compute,display,graphics,ngx,utility,video\"\n\n[nvidia-container-cli]\nenvironment = []\nldconfig = \"@/sbin/ldconfig.real\"\nload-kmods = true\n\n[nvidia-container-runtime]\nlog-level = \"info\"\nmode = \"auto\"\nruntimes = [\"runc\", \"crun\"]\n")
	t.Dir("/etc/kubernetes/manifests", 0o755, at)
	joined := Joined(m)
	t.File("/etc/kubernetes/kubelet.conf", 0o600, joined, KubeConfig(m, "system:node:"+m.Hostname))
	t.File("/var/lib/kubelet/config.yaml", 0o644, joined, "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nauthentication:\n  anonymous:\n    enabled: true\n  webhook:\n    enabled: false\nauthorization:\n  mode: AlwaysAllow\ncgroupDriver: systemd\nclusterDNS:\n- 10.96.0.10\nclusterDomain: cluster.local\nstaticPodPath: /etc/kubernetes/manifests\n")
	f("/etc/slurm/slurm.conf", SlurmConf(m))
	f("/etc/slurm/gres.conf", "AutoDetect=nvml\nName=gpu Type="+strings.ToLower(m.Front().Model[4:])+" File=/dev/nvidia[0-7]\n")
	t.Add("/run/munge", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 111, GID: 112, MTime: m.Boot})
	t.Add("/run/munge/munge.socket.2", &vfs.Node{Mode: fs.ModeSocket | 0o777, UID: 111, GID: 112, MTime: m.Boot})
	t.Add("/etc/munge/munge.key", &vfs.Node{Mode: 0o400, UID: 111, GID: 112, MTime: at, Data: []byte(m.Seed.Hex("munge", 64) + m.Seed.Hex("munge2", 64))})
	f("/etc/mosquitto/mosquitto.conf", pick(serving(m, nil).has("mqtt"), "listener 1883 0.0.0.0", "listener 1883 127.0.0.1")+"\nallow_anonymous true\npersistence true\npersistence_location /var/lib/mosquitto/\n") //nolint:misspell // the broker
	f("/etc/infiniband/openib.conf", "ONBOOT=yes\nUCM_LOAD=no\nRDMA_CM_LOAD=yes\nSET_IPOIB_CM=no\n")
	f("/usr/share/nvidia/nvswitch/fabricmanager.cfg", "LOG_LEVEL=4\nLOG_FILE_NAME=/var/log/fabricmanager.log\nDAEMONIZE=1\nFABRIC_MODE=0\nBIND_INTERFACE_IP=127.0.0.1\nSTARTING_TCP_PORT=16000\nUNIX_SOCKET_PATH=\n")
	f("/usr/share/nvidia/nvlsm/nvlsm.conf", "guid 0x0000000000000000\nm_key 0x0000000000000000\nsubnet_prefix 0xfe80000000000000\nlog_file /var/log/nvlsm.log\n")
	t.File(pl.Registry, 0o640, at, "# used by CI to push images\nREGISTRY=registry."+m.Domain+":5000\nREGISTRY_USER=ci\nREGISTRY_PASSWORD="+b2.Registry+"\n")
	for _, p := range []string{"/opt/nvidia/nvlsm/lib/libgrpc_mgr.so", "/opt/nvidia/nsight-compute/README", "/opt/nvidia/cuda-samples/README.md"} {
		f(p, "NVIDIA Corporation\n")
	}
	t.Dir("/opt/cni/bin", 0o755, at)
	t.Dir("/opt/containerd", 0o711, at)

	// Units.
	for _, u := range Services(m, nil) {
		dir := "/usr/lib/systemd/system/"
		if u.Name == "node_exporter" || !u.Vendor {
			dir = "/etc/systemd/system/"
		}
		t.File(dir+u.Name+".service", 0o644, at, UnitFile(u))
		t.Link("/etc/systemd/system/multi-user.target.wants/"+u.Name+".service", dir+u.Name+".service", at)
	}
	t.Link("/etc/systemd/system/default.target", "/usr/lib/systemd/system/graphical.target", at)
	t.File("/run/docker.pid", 0o644, m.Boot, fmt.Sprint(b.pidOf("docker")))
	t.File("/run/sshd.pid", 0o644, m.Boot, fmt.Sprintln(b.pidOf("ssh")))
	t.File("/run/crond.pid", 0o644, m.Boot, fmt.Sprintln(b.pidOf("cron")))
	t.Add("/run/docker.sock", &vfs.Node{Mode: fs.ModeSocket | 0o660, GID: 988, MTime: m.Boot})
	t.Add("/run/containerd/containerd.sock", &vfs.Node{Mode: fs.ModeSocket | 0o660, MTime: m.Boot})
	t.Add("/run/dbus/system_bus_socket", &vfs.Node{Mode: fs.ModeSocket | 0o666, MTime: m.Boot})
	t.Add("/run/systemd/journal/dev-log", &vfs.Node{Mode: fs.ModeSocket | 0o666, MTime: m.Boot})
}

func (b *builder) pidOf(unit string) int {
	for pid, n := range b.unit {
		if n == unit {
			return pid
		}
	}
	return 0
}

// EFIID is the serial number of the boot partition, as blkid prints it.
func EFIID(m *identity.Machine) string {
	h := strings.ToUpper(m.Own().Hex("fs/efi", 8))
	return h[:4] + "-" + h[4:]
}

func mdUUID(m *identity.Machine, n int) string {
	h := m.Own().Hex(fmt.Sprintf("md/%d", n), 32)
	return h[:8] + ":" + h[8:16] + ":" + h[16:24] + ":" + h[24:]
}

const sudoersReadme = `#
# The default /etc/sudoers file created on installation of the
# sudo  package now includes the directive:
# 
# 	@includedir /etc/sudoers.d
# 
# This will cause sudo to read and parse any files in the /etc/sudoers.d 
# directory that do not end in '~' or contain a '.' character, if it
# exists. It is not an error if the directory does not exist.
# 
# Note also, that because sudoers contents can vary widely, no attempt is 
# made to add this directive to existing sudoers files on upgrade.  Feel free
# to add the above directive to the end of your /etc/sudoers file to enable 
# this functionality for existing installations if you wish!
# Sudo versions older than 1.9.1 will only support the old syntax
# #includedir. That means that the sudo versions in Debian bullseye (11)
# and later will happily accept both @includedir and #includedir.
#
# Finally, please note that using the visudo command is the recommended way
# to update sudoers content, since it protects against many failure modes.
# See the man page for visudo and sudoers for more information.
#
`

// mysqlUnit is that of Ubuntu's package. A server that was told to end stays down with it, so this machine has a line of
// its own in mysql.service.d.
//
//nolint:misspell // as the package has it
const mysqlUnit = `# MySQL systemd service file

[Unit]
Description=MySQL Community Server
After=network.target

[Install]
WantedBy=multi-user.target

[Service]
Type=notify
User=mysql
Group=mysql
PermissionsStartOnly=true
ExecStartPre=/usr/share/mysql/mysql-systemd-start pre
ExecStart=/usr/sbin/mysqld
TimeoutSec=infinity
Restart=on-failure
RuntimeDirectory=mysqld
RuntimeDirectoryMode=755
LimitNOFILE=10000

# Set enviroment variable MYSQLD_PARENT_PID. This is required for restart.
Environment=MYSQLD_PARENT_PID=1
`

// restarts are the services that do not have Restart=on-failure.
var restarts = map[string]string{"nginx": "no", "mongod": "no", "postgresql@16-main": "no", "dbus": "no", "irqbalance": "no", "slurmd": "no", "apache2": "on-abort", "munge": "on-abort", "docker": "always", "containerd": "always", "kubelet": "always", "redis-server": "always",
	"systemd-journald": "always", "systemd-logind": "always", "systemd-udevd": "always", "systemd-resolved": "always", "systemd-timesyncd": "always", "ollama": "always"}

// UnitFile is the text of a unit's file.
func UnitFile(u Unit) string {
	switch u.Name {
	case "caddy":
		return caddyUnit
	case "mysql":
		return mysqlUnit
	}
	s := "[Unit]\nDescription=" + u.Desc + "\n"
	if u.Docs != "" {
		s += "Documentation=" + u.Docs + "\n"
	}
	exec := strings.TrimPrefix(u.Args, "@")
	if u.Exec != "" {
		exec = u.Exec
	}
	s += "After=network.target\n\n[Service]\nType=simple\nExecStart=" + exec + "\n"
	if u.User != "root" {
		s += "User=" + u.User + "\n"
	}
	if u.EnvFile != "" {
		s += "EnvironmentFile=" + u.EnvFile + "\n"
	}
	if how := restarts[u.Name]; how != "no" {
		s += "Restart=" + pick(how == "", "on-failure", how) + "\n"
	}
	return s + "\n[Install]\nWantedBy=multi-user.target\n"
}

// KubeConfig is a kubectl configuration for the cluster this node belongs to.
func KubeConfig(m *identity.Machine, user string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    insecure-skip-tls-verify: true\n    server: https://%s:6443\n  name: %s\ncontexts:\n- context:\n    cluster: %[2]s\n    user: %[3]s\n  name: %[3]s@%[2]s\ncurrent-context: %[3]s@%[2]s\npreferences: {}\nusers:\n- name: %[3]s\n  user:\n    token: %[4]s\n",
		Peers(m)[7].IP, "gpu-"+strings.SplitN(m.Domain, ".", 2)[0], user, Bait(m).KubeToken)
}

// SlurmConf is /etc/slurm/slurm.conf.
func SlurmConf(m *identity.Machine) string {
	p := Peers(m.Front())
	m = m.Front()
	names := []string{m.Hostname}
	for _, h := range p[:5] {
		names = append(names, h.Name)
	}
	c := CPUOf(m)
	return fmt.Sprintf("ClusterName=gpu-%s\nSlurmctldHost="+m.Story.Host("head")+"\nAuthType=auth/munge\nMpiDefault=pmix\nProctrackType=proctrack/cgroup\nReturnToService=1\nSlurmUser=slurm\nStateSaveLocation=/var/spool/slurmctld\nSlurmdSpoolDir=/var/spool/slurmd\nTaskPlugin=task/affinity,task/cgroup\nSchedulerType=sched/backfill\nSelectType=select/cons_tres\nGresTypes=gpu\nSlurmctldPort=6817\nSlurmdPort=6818\nSlurmctldLogFile=/var/log/slurm/slurmctld.log\n\nNodeName=%s CPUs=%d Sockets=2 CoresPerSocket=%d ThreadsPerCore=2 RealMemory=2000000 Gres=gpu:%s:8 State=UNKNOWN\nPartitionName=batch Nodes=ALL Default=YES MaxTime=INFINITE State=UP\n",
		strings.SplitN(m.Domain, ".", 2)[0], strings.Join(names, ","), m.CPUs, c.CoresPerSocket, strings.ToLower(m.Model[4:]))
}
