package adb

import (
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/telnet/embedded"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	androidKernel = "3.14.29"
	board         = "p281"
	rooted        = "/data/property/service.adb.root" // there once somebody has asked for adb root
)

// packages are the applications a cheap television box comes with, and whether they may be removed.
var packages = map[string]string{"android": "/system/framework/framework-res.apk", "com.android.bluetooth": "/system/app/Bluetooth/Bluetooth.apk",
	"com.android.certinstaller": "/system/app/CertInstaller/CertInstaller.apk", "com.android.defcontainer": "/system/priv-app/DefaultContainerService/DefaultContainerService.apk",
	"com.android.externalstorage": "/system/priv-app/ExternalStorageProvider/ExternalStorageProvider.apk", "com.android.inputdevices": "/system/priv-app/InputDevices/InputDevices.apk",
	"com.android.keychain": "/system/app/KeyChain/KeyChain.apk", "com.android.packageinstaller": "/system/priv-app/PackageInstaller/PackageInstaller.apk",
	"com.android.phone": "/system/priv-app/TeleService/TeleService.apk", "com.android.providers.downloads": "/system/priv-app/DownloadProvider/DownloadProvider.apk",
	"com.android.providers.media": "/system/priv-app/MediaProvider/MediaProvider.apk", "com.android.providers.settings": "/system/priv-app/SettingsProvider/SettingsProvider.apk",
	"com.android.settings": "/system/priv-app/Settings/Settings.apk", "com.android.shell": "/system/priv-app/Shell/Shell.apk", "com.android.systemui": "/system/priv-app/SystemUI/SystemUI.apk",
	"com.android.vending": "/system/priv-app/Phonesky/Phonesky.apk", "com.android.webview": "/system/app/webview/webview.apk", "com.droidlogic.appinstall": "/system/app/AppInstaller/AppInstaller.apk",
	"com.droidlogic.mediacenter": "/system/app/MediaCenter/MediaCenter.apk", "com.droidlogic.otaupgrade": "/system/app/OTAUpgrade/OTAUpgrade.apk",
	"com.google.android.gms": "/system/priv-app/GmsCore/GmsCore.apk", "com.google.android.gsf": "/system/priv-app/GoogleServicesFramework/GoogleServicesFramework.apk",
	"com.google.android.youtube.tv": "/system/app/YouTubeLeanback/YouTubeLeanback.apk", "com.mbx.settingsmbox": "/system/priv-app/SettingsMbox/SettingsMbox.apk", "org.xbmc.kodi": "/system/app/Kodi/Kodi.apk"}

// The programs that are links to toybox and to busybox, and those of their own.
const (
	toyboxes = "base64 basename cat chgrp chmod chown cksum clear cmp comm cp cpio cut date dd df dirname dmesg du echo env expand expr fallocate false find free getenforce getprop grep groups head hostname id ifconfig insmod " +
		"kill killall ln logname ls lsmod lsof md5sum mkdir mknod mktemp more mount mv netstat nice nl nohup od paste patch pgrep pidof pkill printenv printf pwd readlink realpath renice rm rmdir rmmod route sed seq setenforce setprop setsid sha1sum " +
		"sleep sort split stat strings swapoff swapon sync sysctl tac tail tar taskset tee time timeout top touch tr true truncate tty umount uname uniq unlink uptime usleep vmstat wc which whoami xargs yes"
	busyboxes = "awk ash bunzip2 bzip2 diff egrep fgrep ftpget ftpput gunzip gzip hexdump httpd nc nslookup pstree sha256sum telnet telnetd tftp traceroute unzip vi watch wget zcat"
	programs  = "adbd am app_process app_process32 cmd dumpsys input ip log logcat ping ping6 pm ps reboot screencap service settings svc wm"
)

// newAndroid makes the television box: one of several with the same Amlogic board, the kind of thing that is on the
// internet with its debug port open.
func newAndroid(m *identity.Machine) *embedded.Device {
	a := *m
	s := m.Seed
	addr := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 1, byte(20 + s.Int("adb/ip", 180))}), 24)
	a.Hostname = "localhost"
	a.PrivateIP, a.Gateway = addr.Addr(), netip.MustParseAddr("192.168.1.1")
	a.MAC = s.MAC("adb/mac", "00:31:92")
	a.CPUs, a.CPUModel = 4, "Amlogic S905W"
	a.Versions.Kernel = androidKernel
	a.Installed = time.Date(2019, 1, 8, 10, 22, 41, 0, time.UTC).Add(time.Duration(s.Int("adb/built", 300*24*3600)) * time.Second)
	a.Boot = m.Boot.Add(-time.Duration(s.Int("adb/up", 60*24*3600)) * time.Second)
	at := a.Installed

	t := vfs.NewTree(at)
	for _, d := range strings.Fields("/acct /cache /config /data/app /data/data /dev /mnt /oem /proc/self /sbin /storage/emulated/0/Download /storage/emulated/0/DCIM /storage/emulated/0/Movies /sys /system/app /system/bin /system/etc /system/fonts /system/framework /system/lib /system/priv-app /system/xbin /vendor") {
		t.Dir(d, 0o755, at)
	}
	t.Add("/data", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 1000, GID: 1000, MTime: at})
	t.Add("/data/app", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 1000, GID: 1000, MTime: at})
	t.Add("/data/data", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 1000, GID: 1000, MTime: at})
	t.Add("/data/property", &vfs.Node{Mode: fs.ModeDir | 0o700, MTime: at})
	t.Add("/data/local", &vfs.Node{Mode: fs.ModeDir | 0o751, MTime: at})
	t.Add("/data/local/tmp", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 2000, GID: 2000, MTime: a.Boot})
	t.Add("/storage/emulated/0", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 2000, GID: 1015, MTime: a.Boot})
	t.Add("/storage/emulated/0/Download", &vfs.Node{Mode: fs.ModeDir | 0o771, UID: 2000, GID: 1015, MTime: a.Boot})
	t.Link("/sdcard", "/storage/emulated/0", at)
	t.Link("/etc", "/system/etc", at)
	program := func(name string, size int) {
		t.Add(name, &vfs.Node{Mode: 0o755, GID: 2000, MTime: at, Data: embedded.ELF(m, name[strings.LastIndexByte(name, '/')+1:], size)})
	}
	program("/system/bin/toybox", 290<<10)
	program("/system/bin/sh", 226<<10)
	program("/system/xbin/busybox", 812<<10)
	program("/system/xbin/su", 34<<10)
	for _, n := range strings.Fields(toyboxes) {
		t.Link("/system/bin/"+n, "toybox", at)
	}
	for _, n := range strings.Fields(busyboxes) {
		t.Link("/system/xbin/"+n, "busybox", at)
	}
	for _, n := range strings.Fields(programs) {
		program("/system/bin/"+n, 9<<10)
	}
	for _, p := range packages {
		t.Add(p, &vfs.Node{Mode: 0o644, MTime: at, Size: int64(180<<10 + s.Int("adb/apk/"+p, 24<<20))})
	}
	props := androidProps(m, at)
	var build strings.Builder
	build.WriteString("\n# begin build properties\n# autogenerated by buildinfo.sh\n")
	for _, p := range props {
		if strings.HasPrefix(p[0], "ro.build") || strings.HasPrefix(p[0], "ro.product") {
			build.WriteString(p[0] + "=" + p[1] + "\n")
		}
	}
	version := "#1 SMP PREEMPT " + at.Format("Mon Jan 2 15:04:05 MST 2006")
	for name, text := range map[string]string{ //nolint:gosec // nothing in it is a credential
		"/system/build.prop": build.String() + "# end build properties\n",
		"/system/etc/passwd": "root:x:0:0:root:/:/system/bin/sh\nshell:x:2000:2000:shell:/:/system/bin/sh\n",
		"/system/etc/group":  "root:x:0:\nshell:x:2000:\ninput:x:1004:shell\nlog:x:1007:shell\nadb:x:1011:shell\nsdcard_rw:x:1015:shell\n",
		"/system/etc/hosts":  "127.0.0.1       localhost\n::1             ip6-localhost\n",
		"/proc/version":      "Linux version " + androidKernel + " (builder@buildhost) (gcc version 4.9.2) " + version + "\n",
		"/proc/cpuinfo":      androidCPU(s),
		"/proc/meminfo":      "MemTotal:        1810468 kB\nMemFree:          118216 kB\nMemAvailable:     861204 kB\nBuffers:           12904 kB\nCached:           798220 kB\nSwapCached:            0 kB\nShmem:             10116 kB\nSwapTotal:        511996 kB\nSwapFree:         498172 kB\n",
		"/proc/loadavg":      "4.12 4.07 4.01 2/842 6120\n",
		"/proc/mounts":       "rootfs / rootfs ro,seclabel,size=880176k,nr_inodes=220044 0 0\ntmpfs /dev tmpfs rw,seclabel,nosuid,relatime,mode=755 0 0\nproc /proc proc rw,relatime 0 0\nsysfs /sys sysfs rw,seclabel,relatime 0 0\n/dev/block/system /system ext4 ro,seclabel,noatime,nodiratime 0 0\n/dev/block/cache /cache ext4 rw,seclabel,nosuid,nodev,noatime,nodiratime 0 0\n/dev/block/data /data ext4 rw,seclabel,nosuid,nodev,noatime,nodiratime,discard 0 0\n/dev/fuse /storage/emulated fuse rw,nosuid,nodev,noexec,noatime,user_id=1023,group_id=1023,default_permissions,allow_other 0 0\n",
	} {
		t.File(name, 0o644, at, text)
	}
	t.Link("/proc/self/exe", "/system/bin/toybox", a.Boot)
	t.Gen("/proc/uptime", 0o444, a.Boot, func(now time.Time) []byte {
		up := now.Sub(a.Boot).Seconds()
		return fmt.Appendf(nil, "%.2f %.2f\n", up, up*2.9)
	})
	box := &android{m: &a, props: props}
	return &embedded.Device{Kind: "android", Machine: &a, Tree: t.Freeze(), User: "shell", CPU: "arm", Applets: busyApplets, Commands: box.commands(),
		Env: map[string]string{"PS1": board + ":$PWD $ ", "PATH": "/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin", "SHELL": "/system/bin/sh", "HOME": "/", "LANG": "", "TERM": "xterm-256color",
			"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system", "EXTERNAL_STORAGE": "/sdcard"},
		Mangled: []string{"-bash: ", "bash: ", "sh: ", "BusyBox v", "x86_64", "Linux "}, Wording: androidWords,
		Host: embedded.Host{Toybox: true, Processes: androidProcs(a.Boot), Uname: embedded.Uname{Node: "localhost", Release: androidKernel, Version: version, Machine: "armv7l"},
			Disks: []embedded.Disk{{Dev: "tmpfs", At: "/dev", Size: 905232, Used: 420}, {Dev: "tmpfs", At: "/mnt", Size: 905232}, {Dev: "/dev/block/system", At: "/system", Size: 1998672, Used: 1100000 + int64(s.Int("adb/system", 300000))},
				{Dev: "/dev/block/cache", At: "/cache", Size: 999320, Used: 1396}, {Dev: "/dev/block/data", At: "/data", Size: 11366936, Used: 900000 + int64(s.Int("adb/data", 4000000))}, {Dev: "/dev/fuse", At: "/storage/emulated", Size: 11366936, Used: 900000 + int64(s.Int("adb/data", 4000000))}},
			Nets: []embedded.Net{{Name: "lo", MAC: "00:00:00:00:00:00", Addr: netip.MustParsePrefix("127.0.0.1/8"), RX: 41 << 10, TX: 41 << 10},
				{Name: "eth0", MAC: a.MAC, Addr: addr, Gateway: a.Gateway, RX: int64(1+s.Int("adb/rx", 9)) << 30, TX: int64(20+s.Int("adb/tx", 200)) << 20}},
			Listen:  []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:5555"), netip.MustParseAddrPort("0.0.0.0:7000"), netip.MustParseAddrPort("0.0.0.0:8009")},
			Modules: []string{"mali 230341 11", "s9xxx_wifi 1118208 0", "cfg80211 298012 1 s9xxx_wifi"},
			Dmesg:   "[    0.000000@0] Booting Linux on physical CPU 0x0\n[    0.000000@0] Linux version " + androidKernel + " (builder@buildhost) (gcc version 4.9.2) " + version + "\n[    0.000000@0] CPU: ARMv7 Processor [410fd034] revision 4 (ARMv7), cr=10c5383d\n[    0.000000@0] Machine model: Amlogic\n"}}
}

// androidProcs is what runs on the box.
func androidProcs(boot time.Time) (l []shell.Process) {
	for i, x := range []struct {
		user      string
		pid, ppid int
		vsz, rss  int64
		name      string
	}{{"root", 1, 0, 6972, 1608, "/init"}, {"root", 2, 0, 0, 0, "kthreadd"}, {"root", 3, 2, 0, 0, "ksoftirqd/0"}, {"root", 7, 2, 0, 0, "rcu_preempt"}, {"root", 2867, 1, 5120, 1688, "/sbin/ueventd"},
		{"logd", 3102, 1, 18236, 4212, "/system/bin/logd"}, {"root", 3109, 1, 10628, 2072, "/system/bin/vold"}, {"system", 3118, 1, 8812, 2120, "/system/bin/servicemanager"},
		{"root", 3301, 1, 1567348, 81480, "zygote"}, {"media", 3306, 1, 71220, 9120, "/system/bin/mediaserver"}, {"system", 3580, 3301, 1741264, 129656, "system_server"}, {"shell", 3590, 1, 17868, 1236, "/sbin/adbd"},
		{"u0_a13", 3837, 3301, 1662516, 110204, "com.android.systemui"}, {"u0_a7", 4410, 3301, 1612212, 88316, "com.google.android.gms"}, {"system", 4602, 3301, 1589720, 70212, "com.mbx.settingsmbox"}} {
		stat := "S"
		if x.vsz == 0 {
			stat = "SW"
		}
		l = append(l, shell.Process{PID: x.pid, PPID: x.ppid, User: x.user, TTY: "?", Stat: stat, Start: boot.Add(time.Duration(i) * time.Second), VSZ: x.vsz, RSS: x.rss, Args: x.name})
	}
	return l
}

func androidCPU(s identity.Seed) string {
	var b strings.Builder
	for n := range 4 {
		fmt.Fprintf(&b, "processor\t: %d\nBogoMIPS\t: 48.00\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt lpae evtstrm aes pmull sha1 sha2 crc32\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd03\nCPU revision\t: 4\n\n", n)
	}
	return b.String() + "Hardware\t: Amlogic\nRevision\t: 020b\nSerial\t\t: 210b8400" + s.Hex("adb/serial", 24) + "\n"
}

func model(m *identity.Machine) string {
	return m.Seed.Pick("adb/model", "X96mini", "TX3 Mini", "T95 S1", "X96mini", "X96W")
}

// device is the banner of adbd's first message.
func device(m *identity.Machine) string {
	return "device::ro.product.name=" + board + ";ro.product.model=" + model(m) + ";ro.product.device=" + board + ";\x00"
}

func androidProps(m *identity.Machine, built time.Time) [][2]string {
	cst := built.In(time.FixedZone("CST", 8*3600))
	serial := "210b8400" + m.Seed.Hex("adb/serial", 24)
	return [][2]string{
		{"dalvik.vm.heapsize", "384m"},
		{"dhcp.eth0.gateway", "192.168.1.1"},
		{"init.svc.adbd", "running"},
		{"net.hostname", "android-" + m.Seed.Hex("adb/android_id", 16)},
		{"persist.sys.timezone", "Asia/Shanghai"},
		{"ro.board.platform", "gxl"},
		{"ro.boot.serialno", serial},
		{"ro.build.date", cst.Format("Mon Jan _2 15:04:05 MST 2006")},
		{"ro.build.date.utc", fmt.Sprint(built.Unix())},
		{"ro.build.fingerprint", "Amlogic/p281/p281:7.1.2/NHG47L/" + cst.Format("20060102") + ":userdebug/test-keys"},
		{"ro.build.id", "NHG47L"},
		{"ro.build.type", "userdebug"},
		{"ro.build.version.release", "7.1.2"},
		{"ro.build.version.sdk", "25"},
		{"ro.debuggable", "1"},
		{"ro.hardware", "amlogic"},
		{"ro.product.board", board},
		{"ro.product.brand", "Amlogic"},
		{"ro.product.cpu.abi", "armeabi-v7a"},
		{"ro.product.cpu.abilist", "armeabi-v7a,armeabi"},
		{"ro.product.device", board},
		{"ro.product.manufacturer", "Amlogic"},
		{"ro.product.model", model(m)},
		{"ro.product.name", board},
		{"ro.secure", "1"},
		{"ro.serialno", serial},
		{"service.adb.tcp.port", "5555"},
		{"sys.boot_completed", "1"},
	}
}

var bashError = regexp.MustCompile(`^(?:-?bash|sh): (?:(?:line )?\d+: )?(.*?)(: command not found)?$`)

// androidWords turns bash's messages into those of Android's mksh, and the server's names into the box's.
func androidWords(l []byte) []byte {
	if b, ok := embedded.Disguise(l, "BusyBox v1.22.1 (2018-06-12 15:04:46 CST)", "armv7l"); ok {
		return b
	}
	m := bashError.FindSubmatch(l)
	if m == nil {
		return l
	}
	end := ""
	if len(m[2]) > 0 {
		end = ": not found"
	}
	return fmt.Appendf(nil, "/system/bin/sh: %s%s", m[1], end)
}
