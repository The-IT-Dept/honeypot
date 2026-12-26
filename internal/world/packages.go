package world

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Package is an installed Debian package.
type Package struct{ Name, Version, Arch, Desc string }

// Packages lists what dpkg says is installed, in name order.
func Packages(m *identity.Machine) []Package {
	v := m.Versions
	k := strings.TrimSuffix(v.Kernel, "-generic")
	abi := k + "." + k[strings.LastIndex(k, "-")+1:]
	ubuntu := "~ubuntu.24.04~noble"
	l := []Package{
		{"adduser", "3.137ubuntu1", "all", "add and remove users and groups"}, {"apparmor", "4.0.1really4.0.1-0ubuntu0.24.04.5", "amd64", "user-space parser utility for AppArmor"}, {"apt", "2.8.3", "amd64", "commandline package manager"},
		{"base-files", "13ubuntu10.5", "amd64", "Debian base system miscellaneous files"}, {"bash", "5.2.21-2ubuntu4", "amd64", "GNU Bourne Again SHell"}, {"bind9-dnsutils", BIND.Package, "amd64", "Clients provided with BIND 9"}, {"bsdutils", "1:2.39.3-9ubuntu6.3", "amd64", "basic utilities from 4.4BSD-Lite"}, {"build-essential", "12.10ubuntu1", "amd64", "Informational list of build-essential packages"}, {"bzip2", "1.0.8-5.1build0.1", "amd64", "high-quality block-sorting file compressor - utilities"},
		{"ca-certificates", "20240203", "all", "Common CA certificates"}, {"containerd.io", "2.2.5-1" + ubuntu, "amd64", "An open and reliable container runtime"}, {"coreutils", "9.4-3ubuntu6.1", "amd64", "GNU core utilities"}, {"cron", "3.0pl1-184ubuntu2", "amd64", "process scheduling daemon"}, {"curl", "8.5.0-2ubuntu10.6", "amd64", "command line tool for transferring data with URL syntax"},
		{"dash", "0.5.12-6ubuntu5", "amd64", "POSIX-compliant shell"}, {"datacenter-gpu-manager-4-core", "1:" + v.DCGM + "-1", "amd64", "NVIDIA data center GPU manager"}, {"datacenter-gpu-manager-4-cuda13", "1:" + v.DCGM + "-1", "amd64", "NVIDIA data center GPU manager"}, {"dgx-release", v.DGXOS, "all", "Package updates the DGX OS release information"}, {"dgx-repo", "25.10-2", "amd64", "DGX repository configuration files"}, {"diffutils", "1:3.10-1build1", "amd64", "File comparison utilities"},
		{"docker-buildx-plugin", "0.29.1-1" + ubuntu, "amd64", "Docker Buildx cli plugin."}, {"docker-ce", "5:" + v.Docker + "-1" + ubuntu, "amd64", "Docker: the open-source application container engine"}, {"docker-ce-cli", "5:" + v.Docker + "-1" + ubuntu, "amd64", "Docker CLI: the open-source application container engine"}, {"docker-compose-plugin", "2.40.3-1" + ubuntu, "amd64", "Docker Compose (V2) plugin for the Docker CLI."}, {"doca-ofed", "3.2.3-020000", "amd64", "DOCA-OFED metapackage"}, {"dpkg", "1.22.6ubuntu6.5", "amd64", "Debian package management system"},
		{"file", "1:5.45-3build1", "amd64", "Recognize the type of data in a file using \"magic\" numbers"}, {"findutils", "4.9.0-5build1", "amd64", "utilities for finding files--find, xargs"}, {"g++-13", "13.3.0-6ubuntu2~24.04.1", "amd64", "GNU C++ compiler"}, {"gcc", "4:13.2.0-7ubuntu1", "amd64", "GNU C compiler"}, {"gcc-13", "13.3.0-6ubuntu2~24.04.1", "amd64", "GNU C compiler"}, {"gdrcopy", "2.6-1", "amd64", "GDRCopy library and companion utilities"}, {"gh", "2.45.0-1ubuntu0.3", "amd64", "GitHub CLI, GitHub’s official command line tool"}, {"git", "1:2.43.0-1ubuntu7.3", "amd64", "fast, scalable, distributed revision control system"}, {"gnupg", "2.4.4-2ubuntu17.3", "all", "GNU privacy guard - a free PGP replacement"}, {"grep", "3.11-4build1", "amd64", "GNU grep, egrep and fgrep"}, {"gzip", "1.12-1ubuntu3.1", "amd64", "GNU compression utilities"},
		{"helm", "3.19.2-1", "amd64", "The Kubernetes Package Manager"}, {"htop", "3.3.0-4build1", "amd64", "interactive processes viewer"}, {"infiniband-diags", "2507mlnx58-1", "amd64", "InfiniBand diagnostic programs"}, {"iproute2", "6.1.0-1ubuntu6.2", "amd64", "networking and traffic control tools"}, {"ipmitool", "1.8.19-7ubuntu0.24.04.1", "amd64", "utility for IPMI control with kernel driver or LAN interface"}, {"iptables", "1.8.10-3ubuntu2", "amd64", "administration tools for packet filtering and NAT"}, {"iputils-ping", "3:20240117-1ubuntu0.1", "amd64", "Tools to test the reachability of network hosts"},
		{"jq", "1.7.1-3ubuntu0.24.04.1", "amd64", "lightweight and flexible command-line JSON processor"}, {"kubeadm", "1.34.3-1.1", "amd64", "Command-line utility for administering a Kubernetes cluster"}, {"kubectl", "1.34.3-1.1", "amd64", "Command-line utility for interacting with a Kubernetes cluster"}, {"kubelet", "1.34.3-1.1", "amd64", "Node agent for Kubernetes clusters"}, {"less", "590-2ubuntu2.1", "amd64", "pager program similar to more"}, {"libc6", "2.39-0ubuntu8.6", "amd64", "GNU C Library: Shared libraries"},
		{"libnvidia-container-tools", "1.20.0-1", "amd64", "NVIDIA container runtime library (command-line tools)"}, {"libnvidia-container1", "1.20.0-1", "amd64", "NVIDIA container runtime library"}, {"libsqlite3-0", "3.45.1-1ubuntu2.5", "amd64", "SQLite 3 shared library"}, {"libssl3t64", "3.0.13-0ubuntu3.6", "amd64", "Secure Sockets Layer toolkit - shared libraries"},
		{"linux-headers-" + v.Kernel, abi, "amd64", "Linux kernel headers for version 6.8.0 on 64 bit x86 SMP"}, {"linux-image-" + v.Kernel, abi, "amd64", "Signed kernel image generic"}, {"linux-modules-" + v.Kernel, abi, "amd64", "Linux kernel extra modules for version 6.8.0 on 64 bit x86 SMP"},
		{"lm-sensors", "1:3.6.0-9build1", "amd64", "utilities to read temperature/voltage/fan sensors"}, {"login", "1:4.13+dfsg1-4ubuntu3.2", "amd64", "system login tools"}, {"lshw", "02.19.git.2021.06.19.996aaad9c7-2build3", "amd64", "information about hardware configuration"}, {"make", "4.3-4.1build2", "amd64", "utility for directing compilation"}, {"mdadm", "4.3-1ubuntu2.1", "amd64", "Tool to administer Linux MD arrays (software RAID)"}, {"mosquitto", "2.0.18-1build3", "amd64", "MQTT version 5.0/3.1.1/3.1 compatible message broker"}, {"munge", "0.5.15-4ubuntu0.1", "amd64", "authentication service to create and validate credentials"}, //nolint:misspell // the broker
		{"net-tools", "2.10-0.1ubuntu4.4", "amd64", "NET-3 networking toolkit"}, {"netcat-openbsd", "1.226-1ubuntu2", "amd64", "TCP/IP swiss army knife"}, {"nfs-common", "1:2.6.4-3ubuntu5.1", "amd64", "NFS support files common to client and server"}, {"nmap", "7.94+git20230807.3be01efb1+dfsg-3build2", "amd64", "The Network Mapper"}, {"numactl", "2.0.18-1build1", "amd64", "NUMA scheduling and memory placement tool"},
		{"nvidia-container-toolkit", "1.20.0-1", "amd64", "NVIDIA Container toolkit"}, {"nvidia-container-toolkit-base", "1.20.0-1", "amd64", "NVIDIA Container Toolkit Base"}, {"nvidia-driver-580-open", v.Driver + "-0ubuntu1", "amd64", "NVIDIA driver (open) metapackage"}, {"nvidia-driver-pinning-580", v.Driver + "-1", "all", "Pin NVIDIA driver to 580"}, {"nvidia-fabricmanager", v.Driver + "-1", "amd64", "Fabric Manager for NVSwitch based systems"}, {"nvidia-mig-manager", "0.15.0-1", "amd64", "NVIDIA MIG Partition Editor and Systemd Service"}, {"nvidia-motd", "24.01-1", "all", "Custom motd files for NVIDIA platforms"}, {"nvidia-peermem-loader", "2404.26.01-1", "all", "Loads the nvidia-peermem module"}, {"nvidia-system-core", "2404.26.01-1", "amd64", "NVIDIA system core metapackage"}, {"nvlsm", "2026.06.8-1", "amd64", "NVLink Subnet Manager"}, {"nvme-cli", "2.8-1ubuntu0.1", "amd64", "NVMe management tool"}, {"nvsm", "26.06.03", "amd64", "REST API services for DGX System Management"}, {"nvtop", "3.0.2-1", "amd64", "Interactive NVIDIA GPU process monitor"},
		{"openssh-client", "1:9.6p1-3ubuntu13.20", "amd64", "secure shell (SSH) client, for secure access to remote machines"}, {"openssh-server", "1:9.6p1-3ubuntu13.20", "amd64", "secure shell (SSH) server, for secure access from remote machines"}, {"openssl", "3.0.13-0ubuntu3.6", "amd64", "Secure Sockets Layer toolkit - cryptographic utility"}, {"passwd", "1:4.13+dfsg1-4ubuntu3.2", "amd64", "change and administer password and group data"}, {"pciutils", "1:3.10.0-2build1", "amd64", "PCI utilities"}, {"perl", "5.38.2-3.2ubuntu0.2", "amd64", "Larry Wall's Practical Extraction and Report Language"}, {"procps", "2:4.0.4-4ubuntu3.2", "amd64", "/proc file system utilities"},
		{"python3", "3.12.3-0ubuntu2.1", "amd64", "interactive high-level object-oriented language (default python3 version)"}, {"python3-pip", "24.0+dfsg-1ubuntu1.3", "all", "Python package installer"}, {"python3-venv", "3.12.3-0ubuntu2.1", "amd64", "venv module for python3 (default python3 version)"}, {"python3.12", "3.12.3-1ubuntu0.9", "amd64", "Interactive high-level object-oriented language (version 3.12)"}, {"rdma-core", "2507mlnx58-1", "amd64", "RDMA core userspace infrastructure and documentation"}, {"rshim", "2.4.4", "amd64", "driver for Mellanox BlueField SoC"}, {"rsyslog", "8.2312.0-3ubuntu9.1", "amd64", "reliable system and kernel logging daemon"},
		{"rsync", "3.2.7-1ubuntu1.2", "amd64", "fast, versatile, remote (and local) file-copying tool"}, {"screen", "4.9.1-1build1", "amd64", "terminal multiplexer with VT100/ANSI terminal emulation"}, {"sed", "4.9-2build1", "amd64", "GNU stream editor for filtering/transforming text"}, {"slurmd", "23.11.4-1.2ubuntu5", "amd64", "Slurm compute node daemon"}, {"smartmontools", "7.4-2build1", "amd64", "control and monitor storage systems using S.M.A.R.T."}, {"snapd", "2.72+ubuntu24.04", "amd64", "Daemon and tooling that enable snap packages"}, {"socat", "1.8.0.0-4build3", "amd64", "multipurpose relay for bidirectional data transfer"}, {"strace", "6.8-0ubuntu2", "amd64", "System call tracer"}, {"sudo", "1.9.15p5-3ubuntu5.24.04.1", "amd64", "Provide limited super user privileges to specific users"}, {"sysstat", "12.6.1-2", "amd64", "system performance tools for Linux"}, {"systemd", "255.4-1ubuntu8.11", "amd64", "system and service manager"},
		{"tar", "1.35+dfsg-3build1", "amd64", "GNU version of the tar archiving utility"}, {"tcpdump", "4.99.4-3ubuntu4", "amd64", "command-line network traffic analyzer"}, {"telnet", "0.17+2.5-3ubuntu4", "all", "transitional dummy package for inetutils-telnet default switch"}, {"tmux", "3.4-1ubuntu0.1", "amd64", "terminal multiplexer"}, {"ubuntu-server", "1.539.2", "amd64", "Ubuntu Server system"}, {"ufw", "0.36.2-6", "all", "program for managing a Netfilter firewall"}, {"util-linux", "2.39.3-9ubuntu6.3", "amd64", "miscellaneous system utilities"}, {"vim", "2:9.1.0016-1ubuntu7.9", "amd64", "Vi IMproved - enhanced vi editor"}, {"wget", "1.21.4-1ubuntu4.1", "amd64", "retrieves files from the web"}, {"xxd", "2:9.1.0016-1ubuntu7.9", "amd64", "tool to make (or reverse) a hex dump"}, {"zlib1g", "1:1.3.dfsg-3.1ubuntu2.1", "amd64", "compression library - runtime"},
		{"at", "3.2.5-2.1ubuntu3", "amd64", "Delayed job execution and batch processing"}, {"bc", "1.07.1-3ubuntu4", "amd64", "GNU bc arbitrary precision calculator language"}, {"bsdextrautils", "2.39.3-9ubuntu6.3", "amd64", "extra utilities from 4.4BSD-Lite"}, {"busybox-static", "1:1.36.1-6ubuntu3.1", "amd64", "Standalone rescue shell with tons of builtin utilities"}, {"dmidecode", "3.5-3ubuntu0.1", "amd64", "SMBIOS/DMI table decoder"},
		{"ed", "1.20.1-1", "amd64", "classic UNIX line editor"}, {"ethtool", "1:6.7-1build1", "amd64", "display or change Ethernet device settings"}, {"inetutils-telnet", "2:2.5-3ubuntu4", "amd64", "telnet client"}, {"lsof", "4.95.0-1build3", "amd64", "utility to list open files"}, {"man-db", "2.12.0-4build2", "amd64", "tools for reading manual pages"}, {"mawk", "1.3.4.20240123-1build1", "amd64", "Pattern scanning and text processing language"}, {"mtr-tiny", "0.95-1.1build2", "amd64", "Full screen ncurses traceroute tool"},
		{"nano", "7.2-2ubuntu0.1", "amd64", "small, friendly text editor inspired by Pico"}, {"nftables", "1.0.9-1build1", "amd64", "Program to control packet filtering rules by Netfilter project"}, {"parted", "3.6-4build1", "amd64", "disk partition manipulator"}, {"psmisc", "23.7-1build1", "amd64", "utilities that use the proc file system"}, {"time", "1.9-0.2build1", "amd64", "GNU time program for measuring CPU resource usage"}, {"tnftp", "20230507-2build3", "amd64", "enhanced ftp client"}, {"traceroute", "1:2.1.5-1", "amd64", "Traces the route taken by packets over an IPv4/IPv6 network"},
		{"tzdata", "2025b-0ubuntu0.24.04.1", "all", "time zone and daylight-saving time data"}, {"unzip", "6.0-28ubuntu4.1", "amd64", "De-archiver for .zip files"}, {"usbutils", "1:017-3build1", "amd64", "Linux USB utilities"}, {"xz-utils", "5.6.1+really5.4.5-1ubuntu0.2", "amd64", "XZ-format compression utilities"}, {"zip", "3.0-13ubuntu0.2", "amd64", "Archiver for .zip files"},
		{"binutils", "2.42-4ubuntu2.12", "amd64", "GNU assembler, linker and binary utilities"}, {"binutils-common", "2.42-4ubuntu2.12", "amd64", "Common files for the GNU assembler, linker and binary utilities"}, {"binutils-x86-64-linux-gnu", "2.42-4ubuntu2.12", "amd64", "GNU binary utilities, for x86-64-linux-gnu target"}, {"libbinutils", "2.42-4ubuntu2.12", "amd64", "GNU binary utilities (private shared library)"}, {"libctf-nobfd0", "2.42-4ubuntu2.12", "amd64", "Compact C Type Format library (runtime, no BFD dependency)"}, {"libctf0", "2.42-4ubuntu2.12", "amd64", "Compact C Type Format library (runtime, BFD dependency)"}, {"libgprofng0", "2.42-4ubuntu2.12", "amd64", "GNU Next Generation profiler (runtime library)"}, {"libsframe1", "2.42-4ubuntu2.12", "amd64", "Library to handle the SFrame format (runtime library)"}, {"cpp", "4:13.2.0-7ubuntu1", "amd64", "GNU C preprocessor (cpp)"}, {"cpp-13", "13.3.0-6ubuntu2~24.04.1", "amd64", "GNU C preprocessor"}, {"g++", "4:13.2.0-7ubuntu1", "amd64", "GNU C++ compiler"}, {"gcc-13-base", "13.3.0-6ubuntu2~24.04.1", "amd64", "GCC, the GNU Compiler Collection (base package)"}, {"libgcc-13-dev", "13.3.0-6ubuntu2~24.04.1", "amd64", "GCC support library (development files)"}, {"libstdc++-13-dev", "13.3.0-6ubuntu2~24.04.1", "amd64", "GNU Standard C++ Library v3 (development files)"}, {"libc6-dev", "2.39-0ubuntu8.6", "amd64", "GNU C Library: Development Libraries and Header Files"}, {"libc-dev-bin", "2.39-0ubuntu8.6", "amd64", "GNU C Library: Development binaries"},
	}
	if m.Serves() {
		l = slices.DeleteFunc(l, func(p Package) bool { return ofGPUs(p.Name) || p.Name == "slurmd" || p.Name == "docker-ce" })
	}
	l = append(l, daemonPackages(m)...)
	slices.SortFunc(l, func(a, b Package) int { return strings.Compare(a.Name, b.Name) })
	return l
}

func (b *builder) packages() {
	m := b.m
	var st, list strings.Builder
	for _, p := range Packages(m) {
		fmt.Fprintf(&st, "Package: %s\nStatus: install ok installed\nPriority: optional\nSection: utils\nInstalled-Size: %d\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: %s\nVersion: %s\nDescription: %s\n\n", p.Name, 40+m.Seed.Int("pkg/"+p.Name, 9000), p.Arch, p.Version, p.Desc)
		b.t.File("/var/lib/dpkg/info/"+p.Name+".list", 0o644, m.Installed, "/.\n/usr\n/usr/share/doc/"+p.Name+"\n")
	}
	b.t.File("/usr/lib/python3.12/EXTERNALLY-MANAGED", 0o644, m.Installed, "[externally-managed]\nError="+strings.ReplaceAll(ManagedText, "    \n", " \n"))
	b.t.File("/var/lib/dpkg/status", 0o644, InstalledOTA(m), st.String())
	at := InstalledOTA(m).Add(-9 * time.Minute)
	line := func(f string, a ...any) {
		fmt.Fprintf(&list, "%s %s\n", at.Format("2006-01-02 15:04:05"), fmt.Sprintf(f, a...))
		at = at.Add(time.Duration(1+m.Seed.Int(fmt.Sprint("dpkg/", list.Len()), 3)) * time.Second)
	}
	for _, p := range Packages(m) {
		switch {
		case strings.HasPrefix(p.Name, "nvidia-"), strings.HasPrefix(p.Name, "linux-"), strings.HasPrefix(p.Name, "docker-"), strings.HasPrefix(p.Name, "datacenter"), p.Name == "dgx-release":
			line("status half-configured %s:%s %s", p.Name, p.Arch, p.Version)
			line("status unpacked %s:%s %s", p.Name, p.Arch, p.Version)
			line("configure %s:%s %s <none>", p.Name, p.Arch, p.Version)
			line("status installed %s:%s %s", p.Name, p.Arch, p.Version)
		}
	}
	b.t.File("/var/log/dpkg.log", 0o644, at, list.String())
	up := fmt.Sprintf("nvidia-driver-580-open:amd64 (580.159.04-0ubuntu1, %s-0ubuntu1), dgx-release:amd64 (7.5.0, %s)", m.Versions.Driver, m.Versions.DGXOS)
	if m.Serves() {
		up = fmt.Sprintf("linux-image-generic:amd64 (6.8.0-134.134, %s)", strings.TrimSuffix(m.Versions.Kernel, "-generic"))
	}
	b.t.File("/var/log/apt/history.log", 0o644, at, fmt.Sprintf("\nStart-Date: %s\nCommandline: apt-get -y full-upgrade\nRequested-By: %s (1000)\nUpgrade: %s\nEnd-Date: %s\n",
		InstalledOTA(m).Add(-9*time.Minute).Format("2006-01-02  15:04:05"), Staff(m)[0], up, at.Format("2006-01-02  15:04:05")))
}
