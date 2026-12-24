package telnet

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/telnet/embedded"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	routerKernel = "4.14.180"
	busyBox      = "BusyBox v1.30.1 (2020-05-16 18:32:20 UTC)"
)

// applets are the programs of the router: links to BusyBox, all of them.
var applets = map[string]string{
	"/bin": "ash cat chmod chown cp date dd df dmesg echo egrep false fgrep grep gunzip gzip hostname kill ln login ls mkdir mknod " +
		"mktemp mount mv netstat nice ping ping6 ps pwd rm rmdir sed sh sleep sync tar touch true umount uname vi zcat",
	"/sbin": "halt ifconfig init insmod ip lsmod poweroff reboot rmmod route sysctl udhcpc",
	"/usr/bin": "[ [[ awk basename bunzip2 clear cmp crontab cut dirname du env expr find free head hexdump id killall less logger ls " +
		"md5sum nc nslookup passwd pgrep pidof pkill printf readlink seq sort strings tail tee test tftp time top tr traceroute uniq uptime wc wget which xargs yes",
	"/usr/sbin": "arping brctl chroot crond ntpd telnetd",
}

// newRouter makes the home router that IoT worms look for.
func newRouter(m *identity.Machine) *embedded.Device {
	r := *m
	s := m.Seed
	r.Hostname = s.Pick("router/host", "OpenWrt", "router", "gateway", "HG8245", "RT-AC51U")
	r.PrivateIP, r.Gateway = netip.MustParseAddr("192.168.1.1"), netip.AddrFrom4([4]byte{100, byte(64 + s.Int("router/a", 60)), byte(s.Int("router/b", 250)), 1})
	r.MAC = s.MAC("router/mac", "c0:4a:00")
	r.CPUs, r.CPUModel = 4, "ARMv7 Processor rev 5 (v7l)"
	r.Versions.Kernel = routerKernel
	r.Installed = time.Date(2020, 5, 16, 18, 32, 20, 0, time.UTC)
	at := r.Installed
	built := at.Format("Mon Jan 2 15:04:05 2006")

	t := vfs.NewTree(at)
	for _, d := range strings.Fields("/bin /dev/shm /etc/config /etc/init.d /lib/modules/" + routerKernel + " /mnt /overlay /proc/self /rom /root /sbin /sys /usr/bin /usr/lib /usr/sbin /var/log /var/run /www/cgi-bin") {
		t.Dir(d, 0o755, at)
	}
	t.Add("/tmp", &vfs.Node{Mode: 0o777 | dirSticky, MTime: r.Boot})
	t.Add("/dev/shm", &vfs.Node{Mode: 0o777 | dirSticky, MTime: r.Boot})
	t.Add("/var/tmp", &vfs.Node{Mode: 0o777 | dirSticky, MTime: r.Boot})
	t.Add("/bin/busybox", &vfs.Node{Mode: 0o755, MTime: at, Data: embedded.ELF(m, "busybox", 378<<10)})
	for dir, names := range applets {
		for _, n := range strings.Fields(names) {
			t.Link(dir+"/"+n, map[bool]string{true: "busybox", false: "/bin/busybox"}[dir == "/bin"], at)
		}
	}
	for name, text := range map[string]string{ //nolint:gosec // nothing in it is a credential
		"/etc/passwd":      "root:x:0:0:root:/root:/bin/ash\ndaemon:*:1:1:daemon:/var:/bin/false\nftp:*:55:55:ftp:/home/ftp:/bin/false\nnetwork:*:101:101:network:/var:/bin/false\nnobody:*:65534:65534:nobody:/var:/bin/false\n",
		"/etc/group":       "root:x:0:\ndaemon:x:1:\nadm:x:4:\nmail:x:8:\ndialout:x:20:\naudio:x:29:\nwww-data:x:33:\nftp:x:55:\nusers:x:100:\nnetwork:x:101:\nnogroup:x:65534:\n",
		"/etc/hosts":       "127.0.0.1 localhost\n",
		"/etc/hostname":    r.Hostname + "\n",
		"/etc/resolv.conf": "search lan\nnameserver 127.0.0.1\n",
		"/etc/banner":      "",
		"/etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='19.07.3'\nDISTRIB_REVISION='r11063-85e04e9f46'\nDISTRIB_TARGET='ipq40xx/generic'\n" +
			"DISTRIB_ARCH='arm_cortex-a7_neon-vfpv4'\nDISTRIB_DESCRIPTION='OpenWrt 19.07.3 r11063-85e04e9f46'\n",
		"/etc/config/network": "config interface 'loopback'\n\toption ifname 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\n\n" +
			"config interface 'lan'\n\toption type 'bridge'\n\toption ifname 'eth0'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\toption netmask '255.255.255.0'\n\nconfig interface 'wan'\n\toption ifname 'eth1'\n\toption proto 'dhcp'\n",
		"/proc/version":     fmt.Sprintf("Linux version %s (builder@buildhost) (gcc version 7.5.0 (OpenWrt GCC 7.5.0 r11063-85e04e9f46)) #0 SMP %s\n", routerKernel, built),
		"/proc/mounts":      "/dev/root /rom squashfs ro,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,noatime 0 0\nsysfs /sys sysfs rw,nosuid,nodev,noexec,noatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,noatime 0 0\n/dev/ubi0_2 /overlay ubifs rw,noatime,ubi=0,vol=2 0 0\noverlayfs:/overlay / overlay rw,noatime,lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work 0 0\ntmpfs /dev tmpfs rw,nosuid,relatime,size=512k,mode=755 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\ndevpts /dev/pts devpts rw,nosuid,noexec,relatime,mode=600,ptmxmode=000 0 0\n",
		"/proc/cpuinfo":     routerCPU(),
		"/proc/meminfo":     "MemTotal:         250908 kB\nMemFree:          146312 kB\nMemAvailable:     157460 kB\nBuffers:            6236 kB\nCached:            21712 kB\nSwapCached:            0 kB\nActive:            24372 kB\nInactive:          11828 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\nSlab:              46520 kB\n",
		"/proc/loadavg":     "0.08 0.03 0.01 1/97 4213\n",
		"/proc/cmdline":     "console=ttyMSM0,115200n8 ubi.mtd=ubi root=/dev/ubiblock0_1 rootfstype=squashfs\n",
		"/proc/filesystems": "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\n\tsquashfs\nnodev\toverlay\nnodev\tubifs\n",
	} {
		t.File(name, 0o644, at, text)
	}
	t.File("/etc/shadow", 0o600, at, "root:$1$"+s.Hex("router/salt", 8)+"$"+s.Hex("router/hash", 22)+":18398:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n")
	t.File("/etc/init.d/telnet", 0o755, at, "#!/bin/sh /etc/rc.common\nSTART=50\nstart() {\n\tservice_start /usr/sbin/telnetd\n}\n")
	t.Link("/proc/self/exe", "/bin/busybox", r.Boot)
	t.Gen("/proc/uptime", 0o444, r.Boot, func(now time.Time) []byte {
		up := now.Sub(r.Boot).Seconds()
		return fmt.Appendf(nil, "%.2f %.2f\n", up, up*3.87)
	})
	return &embedded.Device{Machine: &r, Tree: t.Freeze(), User: "root", Banner: "\r\n\r\n" + busyBox + " built-in shell (ash)\r\n\r\n",
		Env:     map[string]string{"PS1": "# ", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SHELL": "/bin/ash", "HOME": "/root", "LANG": "", "TERM": "linux"},
		Mangled: []string{"-bash: ", "bash: ", "sh: ", "-sh: ", "cat: ", "BusyBox v", "x86_64", "Linux "}, Wording: ashWords,
		Prelude: routerPrelude(&r, built)}
}

func routerCPU() string {
	var b strings.Builder
	for n := range 4 {
		fmt.Fprintf(&b, "processor\t: %d\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nBogoMIPS\t: 96.00\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm\nCPU implementer\t: 0x41\nCPU architecture: 7\nCPU variant\t: 0x0\nCPU part\t: 0xc07\nCPU revision\t: 5\n\n", n)
	}
	return b.String() + "Hardware\t: Generic DT based system\nRevision\t: 0000\nSerial\t\t: 0000000000000000\n"
}

var (
	notFound = regexp.MustCompile(`^(?:-?bash|-?sh): (?:(?:line )?\d+: )?(.*?)(: command not found|: No such file or directory|: not found)$`)
	shError  = regexp.MustCompile(`^(?:-?bash|-?sh): (?:(?:line )?\d+: )?(.*)$`)
	catError = regexp.MustCompile(`^cat: (.*): No such file or directory$`)
)

// ashWords turns GNU's messages into BusyBox's, and the server's names into the router's.
func ashWords(l []byte) []byte {
	if b, ok := embedded.Disguise(l, busyBox, "armv7l"); ok {
		return b
	}
	if m := catError.FindSubmatch(l); m != nil {
		return fmt.Appendf(nil, "cat: can't open '%s': No such file or directory", m[1])
	}
	if m := notFound.FindSubmatch(l); m != nil {
		return fmt.Appendf(nil, "sh: %s: not found", m[1])
	}
	if m := shError.FindSubmatch(l); m != nil {
		return append([]byte("sh: "), m[1]...)
	}
	return l
}

// routerPrelude defines what BusyBox's commands say on this device. enable is no command there, and says nothing in the
// firmware that the worms were written for.
func routerPrelude(m *identity.Machine, built string) string {
	return fmt.Sprintf(`enable() { :; }
uname() {
  case "$*" in
  "") echo Linux ;;
  -a) echo 'Linux %[1]s %[2]s #0 SMP %[3]s armv7l GNU/Linux' ;;
  *) for a in "$@"; do case $a in -m|-p) echo armv7l ;; -r) echo %[2]s ;; -n) echo '%[1]s' ;; -s) echo Linux ;; -v) echo '#0 SMP %[3]s' ;; *) echo "Linux %[1]s %[2]s armv7l" ;; esac; done ;;
  esac
}
ps() {
  echo '  PID USER       VSZ STAT COMMAND
    1 root      1564 S    /sbin/procd
    2 root         0 SW   [kthreadd]
   10 root         0 SW   [rcu_sched]
  547 root      1216 S    /sbin/ubusd
  548 root       908 S    /sbin/askfirst /usr/libexec/login.sh
  917 root      1236 S    /sbin/logd -S 64
 1131 root      1732 S    /sbin/netifd
 1174 root      1412 S    /usr/sbin/odhcpd
 1230 root      1084 S    /usr/sbin/crond -f -c /etc/crontabs -l 5
 1362 root      1080 S    /usr/sbin/telnetd -F -l /bin/login.sh
 1409 root      2668 S    /usr/sbin/uhttpd -f -h /www -r %[1]s -x /cgi-bin
 1655 dnsmasq   1240 S    /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf -k
 4188 root      1088 S    -ash
 4213 root      1084 R    ps'
}
free() {
  echo '              total        used        free      shared  buff/cache   available
Mem:         250908       54900      146312        1184       49696      157460
Swap:             0           0           0'
}
df() {
  echo 'Filesystem           1K-blocks      Used Available Use%% Mounted on
/dev/root                 2816      2816         0 100%% /rom
tmpfs                   125452      1184    124268   1%% /tmp
/dev/ubi0_2              86984       428     82048   1%% /overlay
overlayfs:/overlay       86984       428     82048   1%% /
tmpfs                      512         0       512   0%% /dev'
}
mount() { [ $# = 0 ] && cat /proc/mounts | sed 's/ / on /;s/ \([a-z0-9]*\) \([a-z,=0-9/]*\) 0 0$/ type \1 (\2)/'; }
`, m.Hostname, routerKernel, built)
}
