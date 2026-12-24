package box

import (
	"fmt"
	"io/fs"
	"path"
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

// images says what the well-known ones have on top of their base, by the last part of their names, and what they run.
var images = map[string]struct{ base, more, run, dir string }{
	"alpine": {"alpine", "", "/bin/sh", ""}, "busybox": {"busybox", "", "sh", ""}, "ubuntu": {"ubuntu", "", "/bin/bash", ""}, "debian": {"debian", "", "bash", ""},
	"docker": {"alpine", "docker", "dockerd-entrypoint.sh", ""}, "curl": {"alpine", "curl", "curl", ""}, "git": {"alpine", "git ssh", "git", "/git"}, "kubectl": {"alpine", "kubectl", "kubectl", ""},
	"nginx": {"debian", "nginx curl", "nginx: master process nginx -g daemon off;", ""}, "httpd": {"debian", "apachectl", "httpd -DFOREGROUND", "/usr/local/apache2"}, "redis": {"debian", "redis-server redis-cli", "redis-server *:6379", "/data"},
	"postgres": {"debian", "psql pg_dump", "postgres", ""}, "mysql": {"debian", "mysql mysqldump", "mysqld", ""}, "python": {"debian", "python3 python pip pip3 curl wget git gcc make openssl ssh", "python3", ""},
	"node": {"debian", "node npm npx yarn python3 curl wget git gcc make openssl ssh", "node", ""}, "golang": {"debian", "go gofmt curl wget git gcc make openssl", "bash", "/go"}, "php": {"debian", "php curl", "php -a", ""},
	"vllm-openai": {"ubuntu", "python3 python pip pip3 vllm nvidia-smi curl wget git gcc g++ make ffmpeg vim openssl ssh", "vllm serve", "/vllm-workspace"}, "pytorch": {"ubuntu", "python3 python pip pip3 jupyter torchrun nvidia-smi curl wget git gcc g++ make cmake vim htop unzip openssl ssh", "bash", "/workspace"},
	"cuda": {"ubuntu", "nvidia-smi", "/bin/bash", ""}, "k8s-device-plugin": {"ubuntu", "nvidia-smi", "/usr/bin/nvidia-device-plugin", ""}, "kube-proxy": {"debian", "iptables iptables-save", "/usr/local/bin/kube-proxy", ""}, "ollama": {"ubuntu", "ollama", "/bin/ollama serve", ""},
	"dcgm-exporter": {"none", "", "/usr/bin/dcgm-exporter", ""}, "coredns": {"none", "", "/coredns", ""}, "etcd": {"none", "", "etcd", ""}, "kube-apiserver": {"none", "", "kube-apiserver", ""}, "kube-scheduler": {"none", "", "kube-scheduler", ""},
	"kube-controller-manager": {"none", "", "kube-controller-manager", ""}, "pause": {"none", "", "/pause", ""}, "hello-world": {"none", "", "/hello", ""},
}

// kind looks an image up. One nobody has heard of is taken for Alpine, on which most of the attackers' own are built.
func kind(image string) (name, tag string, k struct{ base, more, run, dir string }) {
	repo, tag := SplitImage(image)
	name = path.Base(repo)
	k, ok := images[name]
	if !ok {
		k = images["alpine"]
	}
	if strings.Contains(tag, "alpine") {
		k.base = "alpine"
	} else if strings.Contains(repo+tag, "distroless") {
		if k.base = "none"; !ok {
			k.run = "/app"
		}
	}
	return name, tag, k
}

// Command is what an image runs when it is told nothing.
func Command(image string) string { _, _, k := kind(image); return k.run }

// entries are the programs that some images begin every command with, and wrappers the scripts that some start it from:
// Docker shows the script, and what it started is all that is left to see inside.
var (
	entries  = map[string]string{"vllm-openai": "vllm serve", "curl": "curl", "git": "git", "kubectl": "kubectl", "ollama": "/bin/ollama"}
	wrappers = map[string][]string{
		"nginx": {"/docker-entrypoint.sh", "nginx", "-g", "daemon off;"}, "redis": {"docker-entrypoint.sh", "redis-server"}, "postgres": {"docker-entrypoint.sh", "postgres"}, "mysql": {"docker-entrypoint.sh", "mysqld"},
		"node": {"docker-entrypoint.sh", "node"}, "php": {"docker-php-entrypoint", "php", "-a"}, "curl": {"/entrypoint.sh", "curl"}, "pytorch": {"/usr/local/bin/entrypoint.sh", "/bin/bash"},
	}
)

// Line is what a container runs: args, after the entry point that some images have, or what the image runs by itself.
func Line(image string, args []string) []string {
	if len(args) == 0 {
		return strings.Fields(Command(image))
	}
	name, _, _ := kind(image)
	return append(strings.Fields(entries[name]), args...)
}

// Config is the entry point and the command in an image's configuration.
func Config(image string) (entry, cmd []string) {
	name, _, k := kind(image)
	if w := wrappers[name]; w != nil {
		return w[:1], w[1:]
	}
	all, entry := strings.Fields(k.run), strings.Fields(entries[name])
	return entry, all[min(len(entry), len(all)):]
}

// Front is what Docker shows as the command of a container that was given args, or nil if that is what runs in it.
func Front(image string, args []string) []string {
	name, _, _ := kind(image)
	w := wrappers[name]
	if w == nil || len(args) == 0 {
		return w
	}
	return append(w[:1:1], args...)
}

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
	long := func(name, id, like, ver, full, code, url string) (string, string) {
		pretty := name + " " + full
		s := "PRETTY_NAME=\"" + pretty + "\"\nNAME=\"" + name + "\"\nVERSION_ID=\"" + ver + "\"\nVERSION=\"" + full + "\"\nVERSION_CODENAME=" + code + "\nID=" + id + "\n"
		if like != "" {
			s += "ID_LIKE=" + like + "\n"
		}
		return pretty, s + "HOME_URL=\"" + url + "\"\n"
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
		for _, x := range [][3]string{{"11", "bullseye", "11.11"}, {"12", "bookworm", "12.12"}, {"13", "trixie", "13.2"}} {
			if x[0] == "13" || strings.HasPrefix(tag, x[0]) || strings.Contains(tag, x[1]) {
				p, s := long("Debian GNU/Linux", "debian", "", x[0], x[0]+" ("+x[1]+")", x[1], "https://www.debian.org/")
				return p, s, x[2]
			}
		}
	case "ubuntu":
		for _, x := range [][4]string{{"20.04", "20.04.6 LTS", "focal", "Focal Fossa"}, {"22.04", "22.04.5 LTS", "jammy", "Jammy Jellyfish"}, {"24.04", "24.04.3 LTS", "noble", "Noble Numbat"}} {
			if x[0] == "24.04" || strings.Contains(tag, x[0]) || strings.Contains(tag, x[2]) {
				_, s := long("Ubuntu", "ubuntu", "debian", x[0], x[1]+" ("+x[3]+")", x[2], "https://www.ubuntu.com/")
				p := "Ubuntu " + x[1]
				return p, strings.Replace(s, "Ubuntu "+x[1]+" ("+x[3]+")", p, 1), map[string]string{"20.04": "bullseye/sid", "22.04": "bookworm/sid", "24.04": "trixie/sid"}[x[0]]
			}
		}
	}
	return "", "", ""
}

// tree makes the container's own files, with the host's where it mounts them.
func (b *Box) tree(host *vfs.FS) *vfs.Tree {
	name, tag, k := kind(b.Image)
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
	t.Dir("/tmp", fs.ModeSticky|0o777, at)
	pretty, release, version := osRelease(k.base, tag)
	users := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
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
		text("/var/lib/dpkg/status", dpkgStatus(k.base))
		t.Dir("/var/lib/apt/lists", 0o755, at)
		if k.base == "ubuntu" {
			text("/etc/lsb-release", "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE="+strings.Fields(pretty)[1][:5]+"\nDISTRIB_DESCRIPTION=\""+pretty+"\"\n")
			users += "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
			t.Add("/home/ubuntu", &vfs.Node{Mode: fs.ModeDir | 0o750, UID: 1000, GID: 1000, MTime: at})
		}
	case "alpine", "busybox":
		users = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\ndaemon:x:2:2:daemon:/sbin:/sbin/nologin\nmail:x:8:12:mail:/var/mail:/sbin/nologin\nguest:x:405:100:guest:/dev/null:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"
		t.put("/bin", "busybox")
		for d, l := range map[string]string{"/bin/": alpineBin, "/sbin/": alpineSbin, "/usr/bin/": alpineUBin, "/usr/sbin/": alpineUSbin} {
			for _, a := range strings.Fields(l) {
				t.Link(pick(k.base == "busybox", "/bin/", d)+a, "/bin/busybox", at)
			}
		}
		if k.base == "alpine" {
			t.put("/sbin", "apk")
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
		}
	}
	if k.base != "none" {
		dir := pick(k.base == "busybox", "/bin", "/usr/bin")
		for _, n := range strings.Fields(k.more) {
			t.put(pick(n == "vllm" || strings.HasPrefix(n, "pip"), "/usr/local/bin", pick(n == "nginx", "/usr/sbin", dir)), n)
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
	text("/etc/passwd", users)
	var groups strings.Builder
	for l := range strings.Lines(users) {
		f := strings.Split(l, ":")
		groups.WriteString(f[0] + ":x:" + f[3] + ":\n")
	}
	text("/etc/group", groups.String())
	t.File("/etc/shadow", 0o640, at, "root:*:20340:0:99999:7:::\n")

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
	}
	text("/etc/hosts", hosts)
	text("/etc/resolv.conf", resolv)
	if b.Token {
		const dir = "/run/secrets/kubernetes.io/serviceaccount/"
		t.Link("/var/run", "/run", t.at)
		text(dir+"token", ServiceToken(m, b.NS, "default", time.Now()))
		text(dir+"namespace", b.NS)
		if ca := t.host.Overlay().Original("/etc/kubernetes/pki/ca.crt"); ca != nil {
			t.Add(dir+"ca.crt", ca)
		}
	}
	o := t.host.Overlay()
	devices := strings.Fields("full null random tty urandom zero fd stdin stdout stderr")
	if b.Privileged {
		devices = o.OriginalNames("/dev")
	} else if b.GPUs {
		devices = append(devices, "nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset")
		for i := range m.GPUs {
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
		if n[0] < '0' || n[0] > '9' {
			if n != "driver" || b.GPUs || b.Privileged {
				b.graft(t, o, "/proc/"+n)
			}
		}
	}
	text := func(p, s string) { t.File(p, 0o444, b.Started, s) }
	caps := b.caps()
	for _, x := range b.processes(b.Started) {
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
	for _, p := range []string{"self", "1"} {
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

func dpkgStatus(base string) string {
	var b strings.Builder
	for _, p := range [][2]string{{"apt", "2.8.3"}, {"base-files", "13ubuntu10.3"}, {"base-passwd", "3.6.3build1"}, {"bash", "5.2.21-2ubuntu4"}, {"coreutils", "9.4-3ubuntu6.1"}, {"dash", "0.5.12-6ubuntu5"}, {"debconf", "1.5.86ubuntu1"}, {"debianutils", "5.17build1"}, {"diffutils", "1:3.10-1build1"}, {"dpkg", "1.22.6ubuntu6.5"}, {"findutils", "4.9.0-5build1"},
		{"gcc-14-base", "14.2.0-4ubuntu2~24.04"}, {"grep", "3.11-4build1"}, {"gzip", "1.12-1ubuntu3.1"}, {"hostname", "3.23+nmu2ubuntu2"}, {"libc-bin", "2.39-0ubuntu8.6"}, {"libc6", "2.39-0ubuntu8.6"}, {"login", "1:4.13+dfsg1-4ubuntu3.2"}, {"mount", "2.39.3-9ubuntu6.3"}, {"passwd", "1:4.13+dfsg1-4ubuntu3.2"}, {"perl-base", "5.38.2-3.2ubuntu0.2"}, {"procps", "2:4.0.4-4ubuntu3.2"}, {"sed", "4.9-2build1"}, {"tar", "1.35+dfsg-3build1"}, {"util-linux", "2.39.3-9ubuntu6.3"}, {"zlib1g", "1:1.3.dfsg-3.1ubuntu2.1"}} {
		if base == "debian" {
			if p[0] == "procps" {
				continue
			}
			p[1], _, _ = strings.Cut(p[1], "ubuntu")
			p[1], _, _ = strings.Cut(p[1], "build")
		}
		fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nPriority: required\nSection: base\nArchitecture: amd64\nVersion: %s\nDescription: %[1]s\n\n", p[0], p[1])
	}
	return b.String()
}

// processes are those inside, numbered from 1.
func (b *Box) processes(now time.Time) []shell.Process {
	args := strings.Join(b.Args, " ")
	if args == "" {
		args = Command(b.Image)
	}
	c, begun := world.Container{Args: strings.Fields(args), GPUs: b.GPUs}, b.begun()
	one := firstProcess(b.out.Machine, c, false, begun)
	one.PID = 1
	l := []shell.Process{one}
	for i, x := range tree(b.out.Machine, c, begun) {
		x.PID, x.PPID = 272+66*min(i, 1)+2*max(i-1, 0), pick(i == 0, 1, 272)
		x.Time = time.Duration(x.CPU / 100 * float64(max(0, now.Sub(x.Start)))).Truncate(time.Second)
		l = append(l, x)
	}
	if strings.HasPrefix(args, "nginx: master") {
		for i := range 4 {
			l = append(l, shell.Process{PID: 29 + i, PPID: 1, User: "www-data", TTY: "?", Stat: "S", Start: begun, VSZ: 11856, RSS: 2884, Args: "nginx: worker process"})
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
