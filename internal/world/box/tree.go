package box

import (
	"cmp"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The programs of the common base images: Ubuntu's (Debian's has no procps), and the applets of Alpine's busybox by
// directory.
const (
	ubuntuBin = `[ apt apt-cache apt-config apt-get apt-key apt-mark arch awk b2sum base32 base64 basename bash cat chage chattr chcon chfn chgrp chmod chown chrt chsh cksum clear cmp comm cp csplit cut dash date dd deb-systemd-helper ` +
		`df diff diff3 dir dircolors dirname dmesg dnsdomainname domainname dpkg dpkg-deb dpkg-query dpkg-split du echo egrep env expand expiry expr factor fallocate false fgrep find findmnt flock fmt fold getconf getent getopt gpasswd gpgv ` +
		`grep groups gunzip gzip head hostid hostname iconv id infocmp install ionice ipcrm ipcs join last lastlog ld.so ldd link linux32 linux64 ln locale logger login logname ls lsattr lsblk lscpu lsipc lslocks lsmem lsns mawk mcookie md5sum ` +
		`mesg mkdir mkfifo mknod mktemp more mount mountpoint mv namei nawk newgrp nice nl nohup nproc nsenter numfmt od pager passwd paste pathchk perl pinky pidof pr printenv printf ptx pwd rbash readlink realpath renice reset rev rgrep rm rmdir ` +
		`run-parts runcon savelog script sdiff sed seq setarch setpriv setsid setterm sg sh sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep sort split stat stdbuf stty su sum sync tabs tac tail tar taskset tee tempfile test tic ` +
		`timeout touch tput tr true truncate tset tsort tty umount uname uncompress unexpand uniq unlink unshare update-alternatives users vdir wall wc whereis which who whoami xargs yes zcat zcmp zdiff zgrep zless zmore znew`
	ubuntuSbin = `agetty badblocks blkdiscard blkid blockdev chgpasswd chpasswd chroot debugfs dumpe2fs e2fsck faillock findfs fsck fsfreeze fstrim getty groupadd groupdel groupmod invoke-rc.d ldconfig losetup mke2fs mkfs mkfs.ext4 mkswap ` +
		`newusers nologin pam-auth-update pivot_root resize2fs rmt runuser service start-stop-daemon sulogin swapoff swapon switch_root tune2fs update-rc.d useradd userdel usermod vipw zic`
	procps = `free kill pgrep pidwait pkill pmap ps pwdx skill slabtop snice tload top uptime vmstat w watch`

	alpineBin   = `arch ash base64 bbconfig cat chattr chgrp chmod chown cp date dd df dmesg dnsdomainname dumpkmap echo ed egrep false fatattr fdflush fgrep fsync getopt grep gunzip gzip hostname ionice iostat ipcalc kbd_mode kill link linux32 linux64 ln login ls lsattr lzop makemime mkdir mknod mktemp more mount mountpoint mpstat mv netstat nice pidof ping ping6 pipe_progress printenv ps pwd reformime rev rm rmdir run-parts sed setpriv setserial sh sleep stat stty su sync tar touch true umount uname usleep watch zcat`
	alpineSbin  = `acpid adjtimex arp blkid blockdev depmod fbsplash fdisk findfs fsck fstrim getty halt hwclock ifconfig ifdown ifenslave ifup init inotifyd insmod ip ipaddr iplink ipneigh iproute iprule iptunnel klogd loadkmap logread losetup lsmod mdev mkdosfs mkfs.vfat mkswap modinfo modprobe nameif nologin pivot_root poweroff raidautorun reboot rmmod route setconsole slattach swapoff swapon switch_root sysctl syslogd tunctl udhcpc vconfig watchdog zcip`
	alpineUBin  = `[ [[ awk basename bc beep blkdiscard bunzip2 bzcat bzip2 cal chvt cksum clear cmp comm cpio crontab cryptpw cut dc deallocvt diff dirname dos2unix du eject env expand expr factor fallocate find flock fold free fuser getent groups hd head hexdump hostid id install ipcrm ipcs killall last ldd less logger lsof lsusb lzcat lzma lzopcat md5sum mesg microcom mkfifo mkpasswd nc nl nmeter nohup nproc nsenter nslookup od openvt paste passwd pgrep pkill pmap printf pscan pstree pwdx readlink realpath renice reset resize seq setkeycodes setsid sha1sum sha256sum sha3sum sha512sum showkey shred shuf sort split strings sum tac tail tee test time timeout top tr traceroute traceroute6 tree truncate tty ttysize udhcpc6 unexpand uniq unix2dos unlink unlzma unlzop unshare unxz unzip uptime uudecode uuencode vi vlock volname wc wget which who whoami whois xargs xxd xzcat yes`
	alpineUSbin = `add-shell addgroup adduser arping brctl chpasswd chroot crond delgroup deluser ether-wake fbset killall5 loadfont nanddump nandwrite nbd-client ntpd partprobe rdate rdev readahead readprofile remove-shell rfkill sendmail setfont setlogcons`
)

// alpineUsers and alpineGroups are the accounts of Alpine 3.25.
const (
	alpineUsers  = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\ndaemon:x:2:2:daemon:/sbin:/sbin/nologin\nlp:x:4:7:lp:/var/spool/lpd:/sbin/nologin\nsync:x:5:0:sync:/sbin:/bin/sync\nshutdown:x:6:0:shutdown:/sbin:/sbin/shutdown\nhalt:x:7:0:halt:/sbin:/sbin/halt\nmail:x:8:12:mail:/var/mail:/sbin/nologin\nnews:x:9:13:news:/usr/lib/news:/sbin/nologin\nuucp:x:10:14:uucp:/var/spool/uucppublic:/sbin/nologin\ncron:x:16:16:cron:/var/spool/cron:/sbin/nologin\nftp:x:21:21::/var/lib/ftp:/sbin/nologin\nsshd:x:22:22:sshd:/dev/null:/sbin/nologin\ngames:x:35:35:games:/usr/games:/sbin/nologin\nntp:x:123:123:NTP:/var/empty:/sbin/nologin\nguest:x:405:100:guest:/dev/null:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"
	alpineGroups = "root:x:0:root\nbin:x:1:root,bin,daemon\ndaemon:x:2:root,bin,daemon\nsys:x:3:root,bin\nadm:x:4:root,daemon\ntty:x:5:\ndisk:x:6:root\nlp:x:7:lp\nkmem:x:9:\nwheel:x:10:root\nfloppy:x:11:root\nmail:x:12:mail\nnews:x:13:news\nuucp:x:14:uucp\ncron:x:16:cron\naudio:x:18:\ncdrom:x:19:\ndialout:x:20:root\nftp:x:21:\nsshd:x:22:\ninput:x:23:\ntape:x:26:root\nvideo:x:27:root\nnetdev:x:28:\nrender:x:29:\nkvm:x:34:kvm\ngames:x:35:\nshadow:x:42:\nwww-data:x:82:\nusers:x:100:games\nntp:x:123:\nabuild:x:300:\nutmp:x:406:\nping:x:999:\nnogroup:x:65533:\nnobody:x:65534:\n"
)

// busyboxUsers and busyboxGroups are those of the busybox image, which come from Buildroot.
const (
	busyboxUsers  = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\nbin:x:2:2:bin:/bin:/bin/false\nsys:x:3:3:sys:/dev:/bin/false\nsync:x:4:100:sync:/bin:/bin/sync\nmail:x:8:8:mail:/var/spool/mail:/bin/false\nwww-data:x:33:33:www-data:/var/www:/bin/false\noperator:x:37:37:Operator:/var:/bin/false\nnobody:x:65534:65534:nobody:/home:/bin/false\n"
	busyboxGroups = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nkmem:x:9:\nwheel:x:10:root\ncdrom:x:11:\ndialout:x:18:\nfloppy:x:19:\nvideo:x:28:\naudio:x:29:\ntape:x:32:\nwww-data:x:33:\noperator:x:37:\nutmp:x:43:\nplugdev:x:46:\nstaff:x:50:\nlock:x:54:\nnetdev:x:82:\nusers:x:100:\nnobody:x:65534:\n"
)

// debianUsers are the accounts of Debian 13, which Ubuntu's image has too.
const debianUsers = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n" +
	"uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\nproxy:x:13:13:proxy:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nlist:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\nirc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"

type builder struct {
	*vfs.Tree
	b    *Box
	host *vfs.FS
	at   time.Time
	have map[string]bool // the programs that the image comes with
}

// Link is Tree.Link, noting what it makes.
func (t builder) Link(p, target string, at time.Time) {
	t.have[p] = true
	t.Tree.Link(p, target, at)
}

// original is a program of the host's, or a stand-in for one it lacks.
func (t builder) original(name string) *vfs.Node {
	o := t.host.Overlay()
	for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/local/bin/"} {
		if n := o.Original(d + name); n != nil && n.Mode.IsRegular() {
			return n
		}
	}
	if n := o.Original("/usr/bin/" + name); n != nil && n.Target != "" {
		return t.original(path.Base(n.Target))
	}
	return world.Binary(t.b.out.Machine, name)
}

// put installs a program at the place it has on the host, or in dir.
func (t builder) put(dir string, names ...string) {
	for _, n := range names {
		x := t.original(n)
		c := *x
		c.MTime = t.at
		t.have[dir+"/"+n] = true
		t.Add(dir+"/"+n, &c)
	}
}

// spare adds every other program that the machine knows, for apt, apk and pip to put there, and returns their paths.
// The container's files begin without them.
func (t builder) spare() (out []string) {
	for name, e := range shell.Programs() {
		p := world.Real(e.Path)
		if p == "" || t.have[p] || path.Base(p) != name {
			continue
		}
		c := *t.original(name)
		t.Add(p, &c)
		out = append(out, p)
	}
	return out
}

func osRelease(base, tag string) (pretty, text, debian string) {
	long := func(pretty, name, ver, full, code, rest string) string {
		return "PRETTY_NAME=\"" + pretty + "\"\nNAME=\"" + name + "\"\nVERSION_ID=\"" + ver + "\"\nVERSION=\"" + full + "\"\nVERSION_CODENAME=" + code + "\n" + rest
	}
	switch base {
	case "alpine":
		v := "3.25.1"
		if strings.HasPrefix(tag, "3.") && len(tag) < 8 {
			v = strings.SplitN(tag, "-", 2)[0]
			if strings.Count(v, ".") == 1 {
				v += ".4"
			}
		}
		return "Alpine Linux v" + v[:strings.LastIndexByte(v, '.')], fmt.Sprintf("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=%s\nPRETTY_NAME=\"Alpine Linux v%s\"\nHOME_URL=\"https://alpinelinux.org/\"\nBUG_REPORT_URL=\"https://gitlab.alpinelinux.org/alpine/aports/-/issues\"\n", v, v[:strings.LastIndexByte(v, '.')]), v
	case "debian":
		for _, x := range [][3]string{{"11", "bullseye", "11.11"}, {"12", "bookworm", "12.12"}, {"13", "trixie", "13.8"}} {
			if x[0] == "13" || strings.HasPrefix(tag, x[0]) || strings.Contains(tag, x[1]) {
				full, exact := x[0]+" ("+x[1]+")", pick(x[0] == "13", "DEBIAN_VERSION_FULL="+x[2]+"\n", "")
				p := "Debian GNU/Linux " + full
				return p, long(p, "Debian GNU/Linux", x[0], full, x[1], exact+"ID=debian\nHOME_URL=\"https://www.debian.org/\"\nSUPPORT_URL=\"https://www.debian.org/support\"\nBUG_REPORT_URL=\"https://bugs.debian.org/\"\n"), x[2]
			}
		}
	case "ubuntu":
		for _, x := range [][4]string{{"20.04", "20.04.6 LTS", "focal", "Focal Fossa"}, {"22.04", "22.04.5 LTS", "jammy", "Jammy Jellyfish"}, {"24.04", "24.04.5 LTS", "noble", "Noble Numbat"}} {
			if x[0] == "24.04" || strings.Contains(tag, x[0]) || strings.Contains(tag, x[2]) {
				p := "Ubuntu " + x[1]
				s := long(p, "Ubuntu", x[0], x[1]+" ("+x[3]+")", x[2], "ID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\nSUPPORT_URL=\"https://help.ubuntu.com/\"\nBUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\nPRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/privacy-policy\"\nUBUNTU_CODENAME="+x[2]+"\n"+pick(x[0] == "24.04", "LOGO=ubuntu-logo\n", ""))
				return p, s, map[string]string{"20.04": "bullseye/sid", "22.04": "bookworm/sid", "24.04": "trixie/sid"}[x[0]]
			}
		}
	}
	return "", "", ""
}

// shadow locks every account the way the image of a system does.
func shadow(base, users string, at time.Time) string {
	var b strings.Builder
	for l := range strings.Lines(users) {
		name, _, _ := strings.Cut(l, ":")
		switch base {
		case "alpine":
			b.WriteString(name + pick(name == "root", ":*", ":!") + "::0:::::\n")
		case "busybox":
			b.WriteString(name + ":*:::::::\n")
		default:
			fmt.Fprintf(&b, "%s:*:%d:0:99999:7:::\n", name, at.Unix()/86400)
		}
	}
	return b.String()
}

// tree makes the container's own files, with the host's where it mounts them.
func (b *Box) tree(host *vfs.FS) *vfs.Tree {
	name, tag, k := kind(b.from())
	m, seed := b.Deps.Machine, b.out.Machine.Seed
	at := b.Started.Add(-time.Duration(9+seed.Int("age/"+name, 60)) * 24 * time.Hour).Truncate(time.Second)
	t := builder{vfs.NewTree(b.Started), b, host, at, map[string]bool{}}
	text := func(p, s string) { t.File(p, 0o644, at, s) }
	dirs := "/etc /home /var/log"
	if k.base != "busybox" {
		dirs += " /media /mnt /opt /srv /var/lib /var/cache /usr/local/bin /usr/share /run"
	}
	if k.base != "busybox" && k.base != "alpine" {
		dirs += " /boot"
	}
	for _, d := range strings.Fields(dirs) {
		t.Dir(d, 0o755, at)
	}
	t.Dir("/root", 0o700, at)
	t.Dir("/dev", 0o755, b.Started)
	t.Dir("/proc", 0o555, b.Started)
	t.Dir("/tmp", fs.ModeSticky|0o777, at)
	pretty, release, version := osRelease(k.base, tag)
	groups := ""
	users := debianUsers
	switch k.base {
	case "ubuntu", "debian":
		for _, l := range []string{"bin", "sbin", "lib", "lib64"} {
			t.Link("/"+l, "usr/"+l, at)
		}
		t.put("/usr/bin", strings.Fields(ubuntuBin)...)
		t.put("/usr/sbin", strings.Fields(ubuntuSbin)...)
		if k.base == "ubuntu" || k.more != "" && strings.Contains(k.more, "wget") {
			t.put("/usr/bin", strings.Fields(procps)...)
			t.put("/usr/sbin", "sysctl")
		}
		text("/etc/debian_version", version+"\n")
		text("/usr/lib/os-release", release)
		t.Link("/etc/os-release", "../usr/lib/os-release", at)
		text("/etc/bash.bashrc", "# System-wide .bashrc file for interactive bash(1) shells.\n[ -z \"$PS1\" ] && return\nshopt -s checkwinsize\nPS1='${debian_chroot:+($debian_chroot)}\\u@\\h:\\w\\$ '\n")
		text("/root/.bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n[ -z \"$PS1\" ] && return\n")
		text("/root/.profile", "# ~/.profile: executed by Bourne-compatible login shells.\n")
		text("/etc/issue", strings.Replace(pretty, " LTS", " LTS", 1)+" \\n \\l\n\n")
		code := codename.FindStringSubmatch(release)[1]
		text("/var/lib/dpkg/status", dpkgStatus(k.base, code, at))
		t.Dir("/var/lib/apt/lists", 0o755, at)
		file, list := aptSources(k.base, code, at)
		text("/etc/apt/"+file, list)
		if k.base == "ubuntu" {
			text("/etc/lsb-release", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE="+strings.Fields(pretty)[1][:5]+"\nDISTRIB_DESCRIPTION=\""+pretty+"\"\n")
			users += "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
			t.Add("/home/ubuntu", &vfs.Node{Mode: fs.ModeDir | 0o750, UID: 1000, GID: 1000, MTime: at})
		}
	case "rpm":
		users, groups = t.redhat(redhat(name, tag))
	case "alpine", "busybox":
		users, groups = busyboxUsers, busyboxGroups
		t.put("/bin", "busybox")
		for d, l := range map[string]string{"/bin/": alpineBin, "/sbin/": alpineSbin, "/usr/bin/": alpineUBin, "/usr/sbin/": alpineUSbin} {
			for _, a := range strings.Fields(l) {
				if a == "getent" || k.base == "busybox" && (a == "bbconfig" || a == "ldd") { // musl's and Alpine's own
					continue
				}
				t.Link(pick(k.base == "busybox", "/bin/", d)+a, "/bin/busybox", at)
			}
		}
		if k.base == "busybox" {
			t.Link("/lib64", "lib", at)
			for _, l := range strings.Fields("ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libnss_compat.so.2 libnss_dns.so.2 libnss_files.so.2 libnss_hesiod.so.2 libpthread.so.0 libresolv.so.2") {
				t.Add("/lib/"+l, world.Binary(b.out.Machine, l))
			}
			tz := func(n string) string {
				return "TZif2" + strings.Repeat("\x00", 34) + n + strings.Repeat("\x00", 6) + "UTC\x00"
			}
			text("/etc/localtime", tz("\x01\x00\x00\x00\x04")+tz("\x01\x00\x00\x00\x04")+"\nUTC0\n")
			t.Add("/home", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 65534, GID: 65534, MTime: at})
			t.Add("/usr/sbin", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 1, GID: 1, MTime: at})
			t.Add("/var/spool/mail", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: 8, GID: 8, MTime: at})
			t.Dir("/var/www", 0o755, at)
			t.Link("/usr/bin/env", "../../bin/env", at)
			text("/etc/nsswitch.conf", "passwd:         files\ngroup:          files\nshadow:         files\ngshadow:        files\n\nhosts:          files dns\nnetworks:       files\n\nprotocols:      db files\nservices:       db files\nethers:         db files\nrpc:            db files\n\nnetgroup:       nis\n")
		}
		if k.base == "alpine" {
			t.put("/sbin", "apk")
			t.put("/usr/bin", "getent")
			t.File("/etc/crontabs/root", 0o600, at, "# do daily/weekly/monthly maintenance\n# min\thour\tday\tmonth\tweekday\tcommand\n*/15\t*\t*\t*\t*\trun-parts /etc/periodic/15min\n0\t*\t*\t*\t*\trun-parts /etc/periodic/hourly\n0\t2\t*\t*\t*\trun-parts /etc/periodic/daily\n0\t3\t*\t*\t6\trun-parts /etc/periodic/weekly\n0\t5\t1\t*\t*\trun-parts /etc/periodic/monthly\n\n")
			t.Link("/var/spool/cron/crontabs", "../../../etc/crontabs", at)
			for _, d := range []string{"15min", "hourly", "daily", "weekly", "monthly"} {
				t.Dir("/etc/periodic/"+d, 0o755, at)
			}
			text("/etc/alpine-release", version+"\n")
			text("/usr/lib/os-release", release)
			t.Link("/etc/os-release", "../usr/lib/os-release", at)
			cdn := "https://dl-cdn.alpinelinux.org/alpine/"
			if tag == "" || tag == "latest" || strings.HasPrefix(tag, "3.25") {
				cdn = "https://cdn.alpinelinux.org/"
			}
			branch := strings.TrimPrefix(pretty, "Alpine Linux ")
			text("/etc/apk/repositories", cdn+branch+"/main\n"+cdn+branch+"/community\n")
			text("/etc/apk/world", "alpine-baselayout\nalpine-keys\nalpine-release\napk-tools\nbusybox\nmusl-utils\n")
			text("/etc/issue", "Welcome to "+strings.TrimSuffix(pretty, " "+branch)+" "+strings.TrimPrefix(branch, "v")+"\nKernel \\r on \\m (\\l)\n\n")
			text("/etc/motd", "Welcome to Alpine!\n\nThe Alpine Wiki contains a large amount of how-to guides and general\ninformation about administrating Alpine systems.\nSee <https://wiki.alpinelinux.org/>.\n\nYou can setup the system with the command: setup-alpine\n\nYou may change this message by editing /etc/motd.\n\n")
			text("/etc/profile", "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n")
			t.Dir("/lib/apk/db", 0o755, at)
			t.Add("/lib/ld-musl-x86_64.so.1", world.Binary(b.out.Machine, "ld-musl-x86_64.so.1"))
			t.Link("/lib/libc.musl-x86_64.so.1", "ld-musl-x86_64.so.1", at)
			text("/etc/shells", "# valid login shells\n/bin/sh\n/bin/ash\n")
			users, groups = alpineUsers, alpineGroups
		}
	}
	if k.base != "none" {
		dir := pick(k.base == "busybox", "/bin", "/usr/bin")
		for _, n := range strings.Fields(k.more) {
			t.put(pick(n == "vllm" || strings.HasPrefix(n, "pip"), "/usr/local/bin", pick(n == "gpu_burn", "/app", pick(n == "nginx", "/usr/sbin", dir))), n)
		}
		if b.GPUs {
			t.put(dir, "nvidia-smi")
		}
	} else {
		users = "root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n"
	}
	if p := strings.Fields(k.run); len(p) > 0 && path.IsAbs(p[0]) && k.base == "none" {
		t.Add(p[0], world.Binary(b.out.Machine, path.Base(p[0])))
	}
	for _, p := range world.ImageWheels(t.Tree, b.out.Machine, at, k.wheels) {
		t.have[p] = true
	}
	text("/etc/passwd", users)
	if groups == "" {
		for l := range strings.Lines(users) {
			f := strings.Split(l, ":")
			groups += f[0] + ":x:" + f[3] + ":\n"
		}
	}
	text("/etc/group", groups)
	t.File("/etc/shadow", pick[fs.FileMode](k.base == "busybox", 0o600, 0o640), at, shadow(k.base, users, at))

	for _, x := range foreign(k, b.Args) {
		if !t.have[x] {
			t.Add(x, world.Binary(b.out.Machine, path.Base(x)))
		}
	}
	if name == "nginx" {
		text("/etc/nginx/nginx.conf", imageFile("nginx.conf"))
		text("/etc/nginx/conf.d/default.conf", imageFile("default.conf"))
		text("/usr/share/nginx/html/index.html", imageFile("nginx.html"))
		t.Link("/var/log/nginx/access.log", "/dev/stdout", at)
		t.Link("/var/log/nginx/error.log", "/dev/stderr", at)
	}

	b.furnish(t, m)
	b.proc(t)
	b.bind(t)
	if k.base != "none" {
		b.spare = t.spare()
	}
	return t.Freeze()
}

// furnish adds what the engine puts in every container.
func (b *Box) furnish(t builder, m *identity.Machine) {
	text := func(p, s string) { t.File(p, 0o644, b.Started, s) }
	pod := b.NS != ""
	if !pod {
		t.File("/.dockerenv", 0o755, b.Started, "")
	}
	text("/etc/hostname", b.Host+"\n")
	hosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::\tip6-localnet\nff00::\tip6-mcastprefix\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n"
	resolv := "# Generated by Docker Engine.\n# This file can be edited; Docker Engine will not make further changes once it\n# has been modified.\n\nnameserver " + b.out.Machine.Gateway.String() + "\nsearch " + m.Domain + "\n\n# Based on host file: '/run/systemd/resolve/resolv.conf' (legacy)\n# Overrides: []\n"
	if pod {
		hosts = "# Kubernetes-managed hosts file.\n" + hosts
		resolv = "search " + b.NS + ".svc.cluster.local svc.cluster.local cluster.local " + m.Domain + "\nnameserver 10.96.0.10\noptions ndots:5\n"
	}
	if !b.HostNet {
		hosts += b.Address + "\t" + b.Host + "\n"
	} else if pod { // its names are those of the node
		hosts = t.text("/etc/hosts")
		hosts = "# Kubernetes-managed hosts file (host network).\n" + hosts
		resolv = t.text("/run/systemd/resolve/resolv.conf")
	}
	text("/etc/hosts", hosts)
	text("/etc/resolv.conf", resolv)
	if b.Token {
		const dir = "/run/secrets/kubernetes.io/serviceaccount/"
		t.Link("/var/run", "/run", t.at)
		made := time.Now().Truncate(40 * time.Minute) // the kubelet writes a new one before the hour is over
		if made.Before(b.Started) {
			made = b.Started
		}
		// All of them are links to a directory of that moment, so that they change at once.
		data := made.UTC().Format("..2006_01_02_15_04_05.") + b.out.Machine.Seed.Digits("kube/data/"+b.ID, 10)
		put := func(name, s string) {
			t.File(dir+data+"/"+name, 0o644, made, s)
			t.Link(dir+name, "..data/"+name, b.Started)
		}
		t.Link(dir+"..data", data, made)
		put("token", world.ServiceToken(b.out.Machine, world.Bound{NS: b.NS, Account: cmp.Or(b.Account, "default"), Pod: b.podName(), Node: b.out.Machine.Hostname}, made, 365*24*time.Hour))
		put("namespace", b.NS)
		if ca := t.host.Overlay().Original("/etc/kubernetes/pki/ca.crt"); ca != nil {
			put("ca.crt", string(ca.Data))
		}
		t.Dir(strings.TrimSuffix(dir, "/"), fs.ModeSticky|0o777, made)
	}
	o := t.host.Overlay()
	devices := strings.Fields("full null random tty urandom zero fd stdin stdout stderr")
	if b.Privileged {
		devices = o.OriginalNames("/dev")
	} else if b.GPUs {
		devices = append(devices, "nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset")
		for i := range m.GPUs {
			if b.Cards != nil {
				i = b.Cards[i]
			}
			devices = append(devices, fmt.Sprintf("nvidia%d", i))
		}
	}
	for _, n := range devices {
		b.graft(t, o, "/dev/"+n)
	}
	t.Link("/dev/ptmx", "pts/ptmx", b.Started)
	b.graft(t, o, "/dev/pts/0")
	b.graft(t, o, "/dev/pts/ptmx")
	t.Dir("/dev/shm", fs.ModeSticky|0o777, b.Started)
	t.Dir("/dev/mqueue", fs.ModeSticky|0o777, b.Started)
	for _, n := range []string{"cgroup.controllers", "cgroup.procs", "memory.max", "cpu.max", "pids.max"} {
		t.File("/sys/fs/cgroup/"+n, 0o444, b.Started, map[string]string{"cgroup.controllers": "cpuset cpu io memory hugetlb pids rdma misc\n", "cgroup.procs": "1\n", "cpu.max": "max 100000\n"}[n]+pick(strings.HasSuffix(n, "y.max") || n == "pids.max", "max\n", ""))
	}
	for _, d := range []string{"block", "class", "devices", "kernel", "module"} {
		if b.Privileged || d == "class" {
			b.graft(t, o, "/sys/"+d)
		} else {
			t.Dir("/sys/"+d, 0o755, b.Started)
		}
	}
}

// podName is the name of the pod that the container is in.
func (b *Box) podName() string {
	f := strings.Split(b.ID, "/")
	return f[min(2, len(f)-1)]
}

// text is what a file of the host's held at first.
func (t builder) text(p string) string {
	if n := t.host.Overlay().Original(p); n != nil {
		return string(n.Data)
	}
	return ""
}

// graft shows a file or directory of the host's as it came.
func (b *Box) graft(t builder, o *vfs.Overlay, p string) {
	todo := []string{p}
	for i := 0; i < len(todo) && i < 4096; i++ {
		n := o.Original(todo[i])
		if n == nil {
			continue
		}
		t.Add(todo[i], n)
		for _, k := range o.OriginalNames(todo[i]) {
			todo = append(todo, todo[i]+"/"+k)
		}
	}
}

func (b *Box) proc(t builder) {
	o := t.host.Overlay()
	for _, n := range o.OriginalNames("/proc") {
		if b.HostPID && n[0] >= '1' && n[0] <= '9' { // it sees what runs outside
			b.graft(t, o, "/proc/"+n)
		} else if n[0] < '0' || n[0] > '9' {
			if n != "driver" || b.GPUs || b.Privileged {
				b.graft(t, o, "/proc/"+n)
			}
		}
	}
	text := func(p, s string) { t.File(p, 0o444, b.Started, s) }
	caps := b.caps()
	own := b.processes(b.Started)
	if b.HostPID {
		own = nil
	}
	for _, x := range own {
		world.AddProcess(t.Tree, b.Deps.Machine, x, world.View{Dir: "/", Unit: "", Env: b.env(), Caps: pick(caps == allCaps, "", caps)})
	}
	if n := o.Original("/proc/self/status"); n != nil && caps != allCaps {
		t.Gen("/proc/self/status", 0o444, b.Started, func(now time.Time) []byte {
			return []byte(strings.NewReplacer(allCaps, caps, "Seccomp:\t0", "Seccomp:\t2", "Seccomp_filters:\t0", "Seccomp_filters:\t1").Replace(string(n.Gen(now))))
		})
	}
	text("/proc/self/cgroup", "0::/\n")
	var mounts, info strings.Builder
	for i, x := range b.Mounts() {
		fmt.Fprintf(&mounts, "%s %s %s %s 0 0\n", x.Source, x.Target, x.FS, x.Opts)
		fmt.Fprintf(&info, "%d %d %s / %s %s - %s %s rw\n", 1411+i, pick(x.Target == "/", 1102, 1411), x.Dev, x.Target, x.Opts, x.FS, x.Source)
	}
	for _, p := range []string{"self", "1"}[:pick(b.HostPID, 1, 2)] {
		text("/proc/"+p+"/mounts", mounts.String())
		text("/proc/"+p+"/mountinfo", info.String())
	}
	text("/proc/sys/kernel/hostname", b.Host+"\n")
	if !b.HostNet {
		none := func(p string) string {
			var s string
			if n := o.Original("/proc/self/net/" + p); n != nil && n.Gen != nil {
				s, _, _ = strings.Cut(string(n.Gen(b.Started)), "\n")
			}
			return s + "\n"
		}
		for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
			text("/proc/self/net/"+p, none(p))
		}
		text("/proc/self/net/dev", "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n  eth0:    1126      13    0    0    0     0          0         0      126       3    0    0    0     0       0          0\n")
		text("/proc/self/net/route", none("route"))
		text("/proc/self/net/arp", none("arp"))
	}
}

const (
	allCaps     = "000001ffffffffff"
	defaultCaps = "00000000a80425fb"
)

func (b *Box) caps() string {
	n := uint64(0xa80425fb)
	for _, c := range b.Caps {
		c = strings.TrimPrefix(strings.ToUpper(c), "CAP_")
		if c == "ALL" {
			return allCaps
		}
		n |= map[string]uint64{"SYS_ADMIN": 1 << 21, "SYS_PTRACE": 1 << 19, "SYS_MODULE": 1 << 16, "NET_ADMIN": 1 << 12, "DAC_READ_SEARCH": 1 << 2, "SYS_RAWIO": 1 << 17, "BPF": 1 << 39, "PERFMON": 1 << 38}[c]
	}
	if b.Privileged {
		return allCaps
	}
	return fmt.Sprintf("%016x", n)
}

// Mounts lists what is mounted in the container.
func (b *Box) Mounts() []world.Mount {
	host := world.Mounts(b.out.Machine)
	at := func(p string) (m world.Mount) {
		for _, x := range host {
			if x.Target == "/" || p == x.Target || strings.HasPrefix(p, x.Target+"/") {
				if len(x.Target) >= len(m.Target) {
					m = x
				}
			}
		}
		return m
	}
	root := at("/")
	id := func(n int) string { return b.out.Machine.Seed.Hex(fmt.Sprintf("overlay/%s/%d", b.ID, n), 64) }
	const quiet = "rw,nosuid,nodev,noexec,relatime"
	ro := pick(b.Privileged, "rw", "ro")
	dir := "/var/lib/docker/overlay2/"
	l := []world.Mount{{Source: "overlay", Target: "/", FS: "overlay", Opts: "rw,relatime,lowerdir=" + dir + "l/" + strings.ToUpper(id(1)[:26]) + ":" + dir + "l/" + strings.ToUpper(id(2)[:26]) + ",upperdir=" + dir + id(0) + "/diff,workdir=" + dir + id(0) + "/work",
		Size: root.Size, Used: root.Used, Avail: root.Avail, Inodes: root.Inodes, IUsed: root.IUsed, Dev: "0:71"},
		{Source: "proc", Target: "/proc", FS: "proc", Opts: quiet, Dev: "0:74"},
		{Source: "tmpfs", Target: "/dev", FS: "tmpfs", Opts: "rw,nosuid,size=65536k,mode=755,inode64", Size: 65536, Avail: 65536, Inodes: 264162709, IUsed: 17, Dev: "0:75"},
		{Source: "devpts", Target: "/dev/pts", FS: "devpts", Opts: "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666", Dev: "0:76"},
		{Source: "sysfs", Target: "/sys", FS: "sysfs", Opts: ro + quiet[2:], Dev: "0:77"},
		{Source: "cgroup", Target: "/sys/fs/cgroup", FS: "cgroup2", Opts: ro + quiet[2:] + ",nsdelegate,memory_recursiveprot", Dev: "0:29"},
		{Source: "mqueue", Target: "/dev/mqueue", FS: "mqueue", Opts: quiet, Dev: "0:73"},
		{Source: "shm", Target: "/dev/shm", FS: "tmpfs", Opts: quiet + ",size=65536k,inode64", Size: 65536, Avail: 65536, Inodes: 264162709, IUsed: 1, Dev: "0:78"}}
	if b.NS != "" { // containerd's, and not Docker's
		const dir = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/"
		n := 40 + b.out.Machine.Seed.Int("snapshot/"+b.ID, 900)
		l[0].Opts = fmt.Sprintf("rw,relatime,lowerdir=%[1]s%[2]d/fs:%[1]s%[3]d/fs,upperdir=%[1]s%[4]d/fs,workdir=%[1]s%[4]d/work,uuid=on,nouserxattr", dir, n-1, n-7, n)
		if b.Token {
			l = append(l, world.Mount{Source: "tmpfs", Target: "/run/secrets/kubernetes.io/serviceaccount", FS: "tmpfs", Opts: "ro,relatime,size=2113301668k,inode64,noswap", Size: 2113301668, Used: 12, Avail: 2113301656, Inodes: 264162709, IUsed: 9, Dev: "0:70"})
		}
	}
	disk := func(target string, m world.Mount) world.Mount { m.Target = target; return m }
	for _, x := range b.binds() {
		l = append(l, disk(x.at, at(x.from)))
	}
	for _, f := range []string{"/etc/resolv.conf", "/etc/hostname", "/etc/hosts"} {
		l = append(l, disk(f, root))
	}
	if !b.Privileged {
		for _, p := range []string{"bus", "fs", "irq", "sys", "sysrq-trigger"} {
			l = append(l, world.Mount{Source: "proc", Target: "/proc/" + p, FS: "proc", Opts: "ro" + quiet[2:], Dev: "0:74"})
		}
		for _, p := range []string{"/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/timer_list", "/sys/firmware"} {
			l = append(l, world.Mount{Source: "tmpfs", Target: p, FS: "tmpfs", Opts: "ro,relatime,inode64", Dev: "0:79"})
		}
	}
	return l
}

var codename = regexp.MustCompile(`VERSION_CODENAME=(\w+)`)

// dpkgStatus is the database of the packages in the image: the real one's of the newest release, and for one before it
// the same names without what only the newest has in its versions.
func dpkgStatus(base, code string, at time.Time) string {
	var b strings.Builder
	for l := range strings.Lines(imageFile("dpkg-" + base + ".txt")) {
		f := strings.Fields(l)
		if v, ok := older[code]; ok {
			f[1] = v.Replace(f[1])
		}
		fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nPriority: %s\nSection: %s\nInstalled-Size: %s\nArchitecture: %s\nVersion: %s\nDescription: %[1]s\n\n", f[0], f[3], f[4], f[5], f[2], f[1])
	}
	return b.String()
}

// older has what stands in the versions of a release for what the newest one's say.
var older = map[string]*strings.Replacer{
	"jammy": strings.NewReplacer("2.8.4ubuntu0.1", "2.4.14", "13ubuntu10.5", "12ubuntu4.7", "24.04", "22.04", "2.39-0ubuntu8", "2.35-0ubuntu3", "5.2.21-2ubuntu4", "5.1-6ubuntu1.1"), "focal": strings.NewReplacer("2.8.4ubuntu0.1", "2.0.11", "13ubuntu10.5", "11ubuntu5.8", "24.04", "20.04", "2.39-0ubuntu8", "2.31-0ubuntu9", "5.2.21-2ubuntu4", "5.0-6ubuntu1.2"),
	"bookworm": strings.NewReplacer("13.8+deb13u8", "12.4+deb12u12", "3.0.4", "2.6.1", "deb13u", "deb12u", "2.41-12", "2.36-9", "5.2.37-2", "5.2.15-2"), "bullseye": strings.NewReplacer("13.8+deb13u8", "11.1+deb11u11", "3.0.4", "2.2.4", "deb13u", "deb11u", "2.41-12", "2.31-13", "5.2.37-2", "5.1-2"),
}

// aptSources is the file that says where apt gets its packages, and what stands in it.
func aptSources(base, code string, at time.Time) (file, text string) {
	block := func(url, suites, parts, key string) string {
		return "Types: deb\n" + url + "\nSuites: " + suites + "\nComponents: " + parts + "\nSigned-By: /usr/share/keyrings/" + key + "\n"
	}
	switch code {
	case "noble":
		const parts, key = "main universe restricted multiverse", "ubuntu-archive-keyring.gpg"
		return "sources.list.d/ubuntu.sources", block("URIs: http://archive.ubuntu.com/ubuntu/", "noble noble-updates noble-backports", parts, key) + "\n" + block("URIs: http://security.ubuntu.com/ubuntu/", "noble-security", parts, key)
	case "jammy", "focal":
		s := ""
		for _, x := range [][2]string{{"archive", ""}, {"archive", "-updates"}, {"archive", "-backports"}, {"security", "-security"}} {
			s += "deb http://" + x[0] + ".ubuntu.com/ubuntu/ " + code + x[1] + " main restricted universe multiverse\n"
		}
		return "sources.list", s
	}
	day, key := at.Format("20060102")+"T000000Z", pick(code == "trixie", "debian-archive-keyring.pgp", "debian-archive-keyring.gpg")
	line := func(dir string) string {
		return "# http://snapshot.debian.org/archive/" + dir + "/" + day + "\nURIs: http://deb.debian.org/" + dir
	}
	return "sources.list.d/debian.sources", block(line("debian"), code+" "+code+"-updates", "main", key) + "\n" + block(line("debian-security"), code+"-security", "main", key)
}

// processes are those inside, numbered from 1.
func (b *Box) processes(now time.Time) []shell.Process {
	args := strings.Join(b.Args, " ")
	if args == "" {
		args = Command(b.from())
	}
	c, begun := world.Container{Image: b.from(), Args: strings.Fields(args), GPUs: b.GPUs}, b.begun()
	one := firstProcess(b.out.Machine, c, false, begun)
	one.PID = 1
	m := b.out.Machine
	if down, at := b.out.Homes.Restarted(b.src); !at.IsZero() {
		m = m.StartedAgain(down, at)
	}
	for _, p := range world.Pods(m) {
		if b.ID != "pod/"+p.NS+"/"+p.Name {
			continue
		}
		var l []shell.Process // what the machine shows of it, with the numbers that it has inside
		for _, x := range p.Processes(m) {
			x = world.Sized(m, x)
			switch x.PID {
			case p.PID:
				x.PID, x.PPID, x.Args = 1, 0, one.Args
			case p.Engine():
				x.PID, x.PPID = 272, 1
			default:
				continue
			}
			x.TTY, x.User = "?", cmp.Or(x.User, "root")
			x.Time = time.Duration(x.CPU / 100 * float64(max(0, now.Sub(x.Start)))).Truncate(time.Second)
			l = append(l, x)
		}
		return l
	}
	l := []shell.Process{one}
	for i, x := range tree(b.out.Machine, c, begun) {
		x.PID, x.PPID = 272+66*min(i, 1)+2*max(i-1, 0), pick(i == 0, 1, 272)
		x.Time = time.Duration(x.CPU / 100 * float64(max(0, now.Sub(x.Start)))).Truncate(time.Second)
		l = append(l, x)
	}
	if strings.HasPrefix(args, "nginx") {
		for i := range b.out.Machine.CPUs {
			l = append(l, shell.Process{PID: 28 + i, PPID: 1, User: "www-data", TTY: "?", Stat: "S", Start: begun, VSZ: 11856, RSS: 2884, Args: "nginx: worker process"})
		}
	}
	slices.SortFunc(l, func(a, b shell.Process) int { return a.PID - b.PID })
	return l
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}
