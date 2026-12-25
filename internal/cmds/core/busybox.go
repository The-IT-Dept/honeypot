package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { bin(busybox, "busybox") }

const busyboxBanner = "BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) multi-call binary."

// applets are the functions in Ubuntu's busybox. The ones nothing here can play print their usage.
const applets = `[ [[ acpid adjtimex ar arch arp arping ascii ash awk base64 basename bc blkdiscard blockdev brctl bunzip2 busybox bzcat bzip2 cal cat chgrp chmod chown chpasswd chroot chvt clear cmp cp cpio crc32 crond crontab ` +
	`cttyhack cut date dc dd deallocvt depmod devmem df diff dirname dmesg dnsdomainname dos2unix dpkg dpkg-deb du dumpkmap dumpleases echo ed egrep env expand expr factor fallocate false fatattr fdisk fgrep find findfs ` +
	`fold free freeramdisk fsfreeze fstrim ftpget ftpput getopt getty grep groups gunzip gzip halt head hexdump hostid hostname httpd hwclock i2cdetect i2cdump i2cget i2cset i2ctransfer id ifconfig ifdown ifup init ` +
	`insmod ionice ip ipcalc kill killall klogd last less link linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup ls lsmod lsscsi lzcat lzma lzop md5sum mdev microcom mim mkdir mkdosfs ` +
	`mke2fs mkfifo mknod mkpasswd mkswap mktemp modinfo modprobe more mount mt mv nameif nbd-client nc netstat nl nologin nproc nsenter nslookup nuke od openvt partprobe passwd paste patch pidof ping ping6 pivot_root ` +
	`poweroff printf ps pwd rdate readlink realpath reboot renice reset resume rev rm rmdir rmmod route rpm rpm2cpio run-init run-parts sed seq setkeycodes setpriv setsid sh sha1sum sha256sum sha3sum sha512sum shred shuf ` +
	`sleep sort ssl_client start-stop-daemon stat static-sh strings stty su sulogin svc svok swapoff swapon switch_root sync sysctl syslogd tac tail tar taskset tc tee telnet telnetd test tftp time timeout top touch tr ` +
	`traceroute traceroute6 true truncate ts tty tunctl ubirename udhcpc udhcpc6 udhcpd uevent umount uname uncompress unexpand uniq unix2dos unlink unlzma unshare unxz unzip uptime usleep uudecode uuencode vconfig vi w ` +
	`watch watchdog wc wget which who whoami xargs xxd xz xzcat yes zcat`

// Those of the two images that containers are mostly made of.
const (
	alpineApplets = `[ [[ acpid add-shell addgroup adduser adjtimex arch arp arping ash awk base64 basename bbconfig bc beep blkdiscard blkid blockdev brctl bunzip2 bzcat bzip2 cal cat chattr chgrp chmod chown chpasswd chroot chvt ` +
		`cksum clear cmp comm cp cpio crond crontab cryptpw cttyhack cut date dc dd deallocvt delgroup deluser depmod df diff dirname dmesg dnsdomainname dos2unix du dumpkmap echo egrep eject env ether-wake expand expr ` +
		`factor fallocate false fatattr fbset fbsplash fdflush fdisk fgrep find findfs flock fold free fsck fstrim fsync fuser getopt getty grep groups gunzip gzip halt hd head hexdump hostid hostname hwclock id ifconfig ` +
		`ifdown ifenslave ifup init inotifyd insmod install ionice iostat ip ipaddr ipcalc ipcrm ipcs iplink ipneigh iproute iprule iptunnel kbd_mode kill killall killall5 klogd last less link linux32 linux64 ln loadfont ` +
		`loadkmap logger login logread losetup ls lsattr lsblk lsmod lsof lsusb lzcat lzma lzop lzopcat makemime md5sum mdev mesg microcom mkdir mkdosfs mkfifo mkfs.vfat mknod mkpasswd mkswap mktemp modinfo modprobe more ` +
		`mount mountpoint mpstat mv nameif nanddump nandwrite nbd-client nc netstat nice nl nmeter nohup nologin nproc nsenter nslookup ntpd od openvt partprobe passwd paste pgrep pidof ping ping6 pipe_progress ` +
		`pivot_root pkill pmap poweroff printenv printf ps pscan pstree pwd pwdx raidautorun rdate rdev readahead readlink realpath reboot reformime remove-shell renice reset resize rev rfkill rm rmdir rmmod route ` +
		`run-parts sed sendmail seq setconsole setfont setkeycodes setlogcons setpriv setserial setsid sh sha1sum sha256sum sha384sum sha3sum sha512sum showkey shred shuf slattach sleep sort split stat strings stty su ` +
		`sum swapoff swapon switch_root sync sysctl syslogd tac tail tar tee test time timeout top touch tr traceroute traceroute6 tree true truncate tty ttysize tunctl udhcpc udhcpc6 umount uname unexpand uniq unix2dos ` +
		`unlink unlzma unlzop unshare unxz unzip uptime usleep uudecode uuencode uuidgen vconfig vi vlock vmstat volname watch watchdog wc wget which who whoami whois xargs xxd xzcat yes zcat zcip`
	imageApplets = `[ [[ acpid add-shell addgroup adduser adjtimex ar arch arp arping ascii ash awk base32 base64 basename bc beep blkdiscard blkid blockdev bootchartd brctl bunzip2 bzcat bzip2 cal cat chat chattr chgrp chmod chown ` +
		`chpasswd chpst chroot chrt chvt cksum clear cmp comm conspy cp cpio crc32 crond crontab cryptpw cttyhack cut date dc dd deallocvt delgroup deluser depmod devmem df dhcprelay diff dirname dmesg dnsd dnsdomainname ` +
		`dos2unix dpkg dpkg-deb du dumpkmap dumpleases echo ed egrep eject env envdir envuidgid ether-wake expand expr factor fakeidentd fallocate false fatattr fbset fbsplash fdflush fdformat fdisk fgconsole fgrep find ` +
		`findfs flock fold free freeramdisk fsck fsck.minix fsfreeze fstrim fsync ftpd ftpget ftpput fuser getfattr getopt getty grep groups gunzip gzip halt hd hdparm head hexdump hexedit hostid hostname httpd hush ` +
		`hwclock i2cdetect i2cdump i2cget i2cset i2ctransfer id ifconfig ifdown ifenslave ifplugd ifup inetd init inotifyd insmod install ionice iostat ip ipaddr ipcalc ipcrm ipcs iplink ipneigh iproute iprule iptunnel ` +
		`kbd_mode kill killall killall5 klogd last less link linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup lpd lpq lpr ls lsattr lsblk lsmod lsof lspci lsscsi lsusb lzcat lzma lzop ` +
		`makedevs makemime man md5sum mdev mesg microcom mim mkdir mkdosfs mke2fs mkfifo mkfs.ext2 mkfs.minix mkfs.vfat mknod mkpasswd mkswap mktemp modinfo modprobe more mount mountpoint mpstat mt mv nameif nanddump ` +
		`nandwrite nbd-client nc netstat nice nl nmeter nohup nologin nproc nsenter nslookup ntpd od openvt partprobe passwd paste patch pgrep pidof ping ping6 pipe_progress pivot_root pkill pmap popmaildir poweroff ` +
		`powertop printenv printf ps pscan pstree pwd pwdx raidautorun rdate rdev readahead readlink readprofile realpath reboot reformime remove-shell renice reset resize resume rev rm rmdir rmmod route rpm rpm2cpio ` +
		`rtcwake run-init run-parts runlevel runsv runsvdir rx script scriptreplay sed seedrng sendmail seq setarch setconsole setfattr setfont setkeycodes setlogcons setpriv setserial setsid setuidgid sh sha1sum ` +
		`sha256sum sha384sum sha3sum sha512sum showkey shred shuf slattach sleep smemcap softlimit sort split ssl_client ssl_server start-stop-daemon stat strings stty su sulogin sum sv svc svlogd svok swapoff swapon ` +
		`switch_root sync sysctl syslogd tac tail tar taskset tc tcpsvd tee telnet telnetd test tftp tftpd time timeout top touch tr traceroute traceroute6 tree true truncate ts tsort tty ttysize tunctl ubiattach ` +
		`ubidetach ubimkvol ubirename ubirmvol ubirsvol ubiupdatevol udhcpc udhcpc6 udhcpd udpsvd uevent umount uname unexpand uniq unix2dos unlink unlzma unshare unxz unzip uptime users usleep uudecode uuencode uuidgen ` +
		`vconfig vi vlock vmstat volname w wall watch watchdog wc wget which who whoami whois xargs xxd xz xzcat yes zcat zcip`
)

const alpineBanner = "BusyBox v1.38.0 (2026-12-01 09:52:13 UTC) multi-call binary."

// busyBuild is one of the builds people meet: Ubuntu's rescue shell, and those in Alpine's image and in busybox's own.
type busyBuild struct {
	banner, applets string
	links           bool // it is what most of the commands are links to
}

func buildOf(p *shell.Proc) busyBuild {
	if _, err := p.FS.Stat("/etc/alpine-release"); err == nil {
		return busyBuild{alpineBanner, alpineApplets, true}
	}
	if _, err := p.FS.Stat("/etc/os-release"); err != nil {
		return busyBuild{"BusyBox v1.38.0 (2026-05-13 02:21:49 UTC) multi-call binary.", imageApplets, true}
	}
	return busyBuild{busyboxBanner, applets, false}
}

func busybox(ctx context.Context, p *shell.Proc) int {
	build := buildOf(p)
	if b := base(p); !strings.HasPrefix(b, "busybox") { // a copy or a link by another name is the applet of that name
		q := *p
		q.Name, q.Args = "busybox", append([]string{b}, p.Args...)
		return busybox(ctx, &q)
	}
	if len(p.Args) == 0 || p.Args[0] == "--help" {
		var b strings.Builder
		how := "  The shell in this build\n\tis configured to run built-in utilities without $PATH search.\n\tYou don't need to install a link to busybox for each utility.\n\tTo run external program, use full path (/sbin/ip instead of ip)."
		if build.links {
			how = "  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as."
		}
		b.WriteString(build.banner + "\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable." + how + "\n\nCurrently defined functions:\n")
		line := "\t"
		l := strings.Fields(build.applets)
		for i, a := range l {
			if i < len(l)-1 {
				a += ","
			}
			if len(line)+len(a) > 72 {
				b.WriteString(line + "\n")
				line = "\t"
			}
			if line != "\t" {
				line += " "
			}
			line += a
		}
		b.WriteString(line + "\n\n")
		_, _ = io.WriteString(p.Stdout, b.String())
		return 0
	}
	name := p.Args[0]
	switch name {
	case "--list":
		_, _ = io.WriteString(p.Stdout, strings.ReplaceAll(build.applets, " ", "\n")+"\n")
		return 0
	case "--list-full":
		for _, a := range strings.Fields(build.applets) {
			dir := "bin/"
			if e, ok := shell.Lookup(a); ok && strings.Contains(e.Path, "/sbin/") {
				dir = "sbin/"
			}
			_, _ = io.WriteString(p.Stdout, dir+a+"\n")
		}
		return 0
	case "--install":
		return 0
	}
	if !strings.Contains(" "+build.applets+" ", " "+name+" ") {
		warn(p, "%s: applet not found", name)
		return 127
	}
	q := *child(p)
	q.Name, q.Args = name, p.Args[1:]
	e := &rephrase{p: p, w: p.Stderr, applet: name}
	defer e.flush()
	inside := context.WithValue(ctx, busyKey{}, true)
	switch name {
	case "busybox":
		return busybox(ctx, &q)
	case "ash", "sh", "static-sh":
		return busyShell(ctx, p, &q, e)
	case "true", "false":
		return q.Exec(ctx, name)
	}
	if len(q.Args) == 1 && q.Args[0] == "--help" || len(q.Args) == 0 && strings.Contains(" "+needArgs+" ", " "+name+" ") {
		e.usage()
		return e.end(1 - len(q.Args))
	}
	if len(q.Args) > 0 && len(q.Args[0]) > 2 && q.Args[0][:2] == "--" && !hasWord("[ echo printf test expr kill killall sleep usleep dirname realpath insmod lsmod chroot yes clear reset stty ls wget tar nproc grep mount dd nsenter unshare", name) {
		// The applets have few long options, and not GNU's.
		switch {
		case hasWord("free whoami last factor nslookup ip", name):
		case hasWord("head hexdump unzip nc rpm dc", name):
			warn(p, "%s: invalid option -- '-'", name)
		default:
			warn(p, "%s: unrecognized option '%s'", name, q.Args[0])
		}
		e.usage()
		return e.end(1)
	}
	q.Stderr = e
	switch name {
	case "yes", "dirname", "realpath", "chroot", "killall", "renice": // which take what comes
		if len(q.Args) > 0 && strings.HasPrefix(q.Args[0], "--") {
			q.Args = append([]string{"--"}, q.Args...)
		}
	case "uname":
		var b bytes.Buffer
		q.Stdout = &b
		c, _ := shell.Lookup(name)
		st := c.Run(inside, &q)
		text := strings.Replace(b.String(), " x86_64 x86_64 x86_64 ", " x86_64 ", 1)
		if build.banner == alpineBanner { // which has its own name for the system
			text = strings.Replace(text, "GNU/Linux\n", "Linux\n", 1)
		}
		_, _ = io.WriteString(p.Stdout, text)
		return e.end(st)
	case "kill":
		if len(q.Args) == 1 && q.Args[0] == "-l" {
			var b bytes.Buffer
			q.Stdout = &b
			st := q.Exec(ctx, name, "-l")
			for _, m := range signalName.FindAllStringSubmatch(b.String(), -1) {
				if len(m[1]) == 2 && m[1] <= "31" {
					_, _ = io.WriteString(p.Stdout, m[1]+") "+m[2]+"\n")
				}
			}
			return e.end(st)
		}
	case "ps": // it has three columns and does not mind the options
		var b bytes.Buffer
		q.Stdout, q.Args = &b, []string{"-eo", "pid,user,time,args"}
		c, ok := shell.Lookup(name)
		if !ok {
			break
		}
		st := c.Run(inside, &q)
		for i, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			f, used := strings.Fields(l), ""
			if i == 0 || len(f) < 4 {
				if build.links {
					used = "TIME  "
				}
				_, _ = io.WriteString(p.Stdout, "PID   USER     "+used+"COMMAND\n")
				continue
			}
			if build.links {
				var h, m, s int
				_, _ = fmt.Sscanf(f[2][strings.LastIndexByte(f[2], '-')+1:], "%d:%d:%d", &h, &m, &s)
				used = fmt.Sprintf("%3d:%02d ", h*60+m, s)
			}
			_, _ = fmt.Fprintf(p.Stdout, "%5s %-8s %s%s\n", f[0], f[1], used, strings.TrimSpace(l[strings.Index(l, f[2])+len(f[2]):]))
		}
		return e.end(st)
	case "nc":
		if c, ok := shell.Lookup(name); ok {
			st := c.Run(inside, &q)
			if host := firstHost(q.Args); st == 1 && !e.said && host != "" {
				warn(p, "nc: can't connect to remote host (%s): Connection refused", host)
			}
			return e.end(st)
		}
	}
	if name == "wget" && build.links && len(q.Args) > 0 && (q.Args[0] == "--version" || q.Args[0] == "-V") {
		if q.Args[0] == "-V" {
			e.usageAfter("wget: invalid option -- 'V'")
		} else {
			e.usageAfter("wget: unrecognized option '--version'")
		}
		return e.end(1)
	}
	if name == "wget" { // which says what went wrong even when it is to be quiet
		q.Args, e.quiet = aloud(q.Args)
	}
	if turn := layout(&q, name); turn != nil && build.links {
		out := &relay{w: q.Stdout, turn: turn}
		defer out.flush()
		q.Stdout = out
	}
	switch name {
	case "[", "echo", "printf", "test", "kill", "sleep", "pwd":
		return e.end(q.Exec(ctx, name, q.Args...))
	case "usleep":
		return e.end(usleep(ctx, &q))
	case "tftp", "ftpget":
		return e.end(fetchApplet(ctx, &q))
	}
	if c, ok := shell.Lookup(name); ok {
		return e.end(c.Run(inside, &q))
	}
	e.usage()
	return e.end(1)
}

// aloud is what wget was given but for the option to be quiet, and whether that was there.
func aloud(args []string) (l []string, quiet bool) {
	value := false
	for _, a := range args {
		if value || len(a) < 2 || a[0] != '-' {
			l, value = append(l, a), false
			continue
		}
		if a == "--quiet" {
			quiet = true
			continue
		}
		if a[1] != '-' {
			n := strings.IndexAny(a, "OoPUTtY") // what follows one of these is for it
			if n < 0 {
				n = len(a)
			}
			value = n == len(a)-1
			if s := strings.ReplaceAll(a[:n], "q", ""); s != a[:n] {
				quiet = true
				if a = s + a[n:]; a == "-" {
					continue
				}
			}
		}
		l = append(l, a)
	}
	return l, quiet
}

var signalName = regexp.MustCompile(`([ \d]\d)\) SIG(\w+)`)

func firstHost(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// needArgs are the applets that show their usage when they get no arguments.
const needArgs = `cp mv rm mkdir rmdir ln chmod chown chgrp touch grep egrep fgrep sed awk tr which wget tftp ftpget ftpput nc telnet ping ping6 basename dirname tar unzip readlink realpath stat timeout watch seq insmod rmmod chroot cmp diff ` +
	`sleep usleep printf mknod mkfifo traceroute nslookup unlink truncate nameif ipcalc losetup fatattr`

// busyShell is ash, which is close to the dash that sh is, but words its complaints in another way.
func busyShell(ctx context.Context, p, q *shell.Proc, e *rephrase) int {
	if len(q.Args) == 1 && q.Args[0] == "--help" {
		e.usage()
		return 0
	}
	if len(q.Args) == 0 && p.IsTTY(0) { // a person, who gets a prompt that names the directory, and from Ubuntu's a greeting
		if build := buildOf(p); !build.links {
			_, _ = io.WriteString(p.Stdout, "\n\n"+strings.TrimSuffix(build.banner, "multi-call binary.")+"built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n")
		}
		return q.Exec(ctx, "sh")
	}
	if child(p).IsTTY(2) { // it needs the terminal itself
		return q.Exec(ctx, "sh", q.Args...)
	}
	q.Stderr = e
	return q.Exec(ctx, "sh", q.Args...)
}

// fetchApplet is tftp and ftpget, which bots try when there is no wget. Nothing is fetched.
func fetchApplet(ctx context.Context, p *shell.Proc) int {
	var pos []string
	remote := ""
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; a {
		case "-r", "-l", "-b", "-u", "-p", "-P":
			if i++; i < len(p.Args) && a == "-r" {
				remote = p.Args[i]
			}
		default:
			if !strings.HasPrefix(a, "-") {
				pos = append(pos, a)
			}
		}
	}
	if len(pos) == 0 {
		errf(p, "missing operand") // which shows the usage
		return 1
	}
	if remote == "" {
		remote = pos[len(pos)-1]
	}
	scheme := "tftp"
	if p.Name == "ftpget" {
		scheme = "ftp"
	}
	download(p, "busybox "+p.Name, scheme+"://"+pos[0]+"/"+strings.TrimPrefix(remote, "/"), "timeout")
	if scheme == "ftp" {
		c, err := p.Connect(ctx, pos[0], "21", 0)
		if errors.Is(err, shell.ErrNoHost) {
			return errf(p, "bad address '%s'", pos[0])
		} else if err != nil {
			return errf(p, "can't connect to remote host (%s): %s", pos[0], vfs.Errno(err))
		}
		_ = c.Close()
		return errf(p, "unexpected server response to USER: 530 Login incorrect.")
	}
	p.Sleep(ctx, 10*time.Second)
	return errf(p, "timeout")
}

// rephrase turns GNU's and dash's complaints into busybox's, a line at a time.
type rephrase struct {
	p      *shell.Proc
	w      io.Writer
	applet string
	line   []byte
	said   bool
	used   bool // the usage has been shown, and nothing follows it
	quiet  bool // only what went wrong is said
}

var gnuSays = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`^sh: 0: cannot open (.*): No such file$`), "sh: can't open '$1': No such file or directory"},
	{regexp.MustCompile(`^sh: \d+: (Syntax error: )end of file unexpected(.*)$`), "sh: syntax error: unexpected end of file$2"},
	{regexp.MustCompile(`^sh: \d+: Syntax error: (.*) unexpected(.*)$`), "sh: syntax error: unexpected $1$2"},
	{regexp.MustCompile(`^sh: \d+: (?:Syntax error: )?Unterminated quoted string$`), "sh: syntax error: unterminated quoted string"},
	{regexp.MustCompile(`^sh: \d+: (?:Syntax error: )?Bad substitution$`), "sh: syntax error: bad substitution"},
	{regexp.MustCompile(`^sh: \d+: arithmetic expression: division by zero.*$`), "sh: divide by zero"},
	{regexp.MustCompile(`^sh: \d+: arithmetic expression: .*$`), "sh: arithmetic syntax error"},
	{regexp.MustCompile(`^sh: \d+: cannot open (.*): No such file$`), "sh: can't open $1: no such file"},
	{regexp.MustCompile(`^sh: \d+: cannot create (.*): Directory nonexistent$`), "sh: can't create $1: nonexistent directory"},
	{regexp.MustCompile(`^sh: \d+: cannot (open|create) (.*)$`), "sh: can't $1 $2"},
	{regexp.MustCompile(`^sh: \d+: cd: can't cd to (.*)$`), "sh: cd: line 0: can't cd to $1: No such file or directory"},
	{regexp.MustCompile(`^sh: \d+: \.: cannot open (.*): No such file$`), "sh: .: line 0: can't open '$1': No such file or directory"},
	{regexp.MustCompile(`^sh: \d+: \[: Illegal number: (.*)$`), "sh: $1: bad number"},
	{regexp.MustCompile(`^sh: \d+: (read|set): Illegal option (.*)$`), "sh: $1: line 0: illegal option $2"},
	{regexp.MustCompile(`^sh: \d+: (exec|export|unset|exit|trap|local|hash|readonly|wait|shift|umask|fg|bg): (.*)$`), "sh: $1: line 0: $2"},
	{regexp.MustCompile(`^sh: \d+: (.*): parameter null or not set$`), "sh: $1: parameter not set or null"},
	{regexp.MustCompile(`^sh: \d+: alias: (.*): not found$`), "alias: $1 not found"},
	{regexp.MustCompile(`^sh: \d+: (.*)$`), "sh: $1"},

	{regexp.MustCompile("^\\[: missing [`']\\]'$"), "[: missing ]"},
	{regexp.MustCompile(`^(\[|test): (.*): integer expression expected$`), "$1: $2: bad number"},
	{regexp.MustCompile(`^(\[|test): (.*): unary operator expected$`), "$1: $2: unknown operand"},
	{regexp.MustCompile(`^printf: (.*): invalid number$`), "printf: invalid number '$1'"},
	{regexp.MustCompile(`^kill: \((\d+)\) - (.*)$`), "kill: can't kill pid $1: $2"},
	{regexp.MustCompile("^kill: `?(.*?)'?: (?:not a pid or valid job spec|arguments must be process or job IDs)$"), "kill: invalid number '$1'"},
	{regexp.MustCompile(`^kill: (.*): invalid signal specification$`), "kill: bad signal name '$1'"},
	{regexp.MustCompile(`^kill: usage: .*$`), "kill: you need to specify whom to kill"},
	{regexp.MustCompile(`^expr: missing operand$`), "expr: too few arguments"},
	{regexp.MustCompile(`^expr: non-integer argument$`), "expr: non-numeric argument"},
	{regexp.MustCompile(`^expr: syntax error.*$`), "expr: syntax error"},
	{regexp.MustCompile(`^cut: you must specify a list.*$`), "cut: expected a list of bytes, characters, or fields"},
	{regexp.MustCompile(`^grep: .*(?:Unmatched|Invalid|Trailing).*$`), "grep: bad regex"},
	{regexp.MustCompile(`^grep: .*: Is a directory$`), ""},
	{regexp.MustCompile(`^awk: line (\d+): .*$`), "awk: cmd. line:$1: Unexpected token"},
	{regexp.MustCompile(`^gzip: stdin: (?:not in gzip format)$`), "@: invalid magic"},
	{regexp.MustCompile(`^(?:bzip2|bunzip2|bzcat): (.*) is not a bzip2 file\.$`), "@: invalid magic"},
	{regexp.MustCompile(`^\[.*\]$`), "@: short read"},
	{regexp.MustCompile(`^unzip:  cannot find zipfile directory .*$`), ""},
	{regexp.MustCompile(`^(?:gzip|bzip2|xz|xzcat|gunzip|bunzip2|unxz): (.*): (?:not in gzip format|File format not recognized)$`), "@: invalid magic"},
	{regexp.MustCompile(`^(?:gzip|xz|unxz|unlzma|bunzip2): (.*): (?:unknown suffix -- ignored|Filename has an unknown suffix, skipping)$`), "@: $1: unknown suffix - ignored"},
	{regexp.MustCompile(`^bunzip2: Can't guess original name for (.*) -- using .*$`), "bunzip2: $1: unknown suffix - ignored"},
	{regexp.MustCompile(`^gzip: (.*)$`), "@: $1"},
	{regexp.MustCompile(`^unzip:  cannot find or open ([^,]*), .*$`), "unzip: can't open $1[.zip]"},
	{regexp.MustCompile(`^strings: '(.*)': No such file$`), "strings: $1: No such file or directory"},
	{regexp.MustCompile(`^time: cannot run (.*): (.*)$`), "time: can't execute '$1': $2"},
	{regexp.MustCompile(`^no crontab for (.*)$`), "crontab: can't open '$1': No such file or directory"},
	{regexp.MustCompile(`^ping: (.*): (?:Name or service not known|Temporary failure in name resolution)$`), "ping: bad address '$1'"},
	{regexp.MustCompile(`^telnet: Unable to connect to remote host: (.*)$`), "telnet: can't connect to remote host: $1"},
	{regexp.MustCompile(`^telnet: could not resolve ([^/]*)/.*$`), "telnet: bad address '$1'"},
	{regexp.MustCompile(`^nc: connect to (\S+) port \d+ .*failed: (.*)$`), "nc: can't connect to remote host ($1): $2"},
	{regexp.MustCompile(`^nc: getaddrinfo for host "(.*)" .*$`), "nc: bad address '$1'"},
	{regexp.MustCompile(`^(\w+|\[): invalid argument '(.*)'$`), "$1: invalid argument '$2'"},
	{regexp.MustCompile(`^(ls|chmod|chown|chgrp|du): cannot access '(.*)': (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(ln): failed to (?:access|create symbolic link|create hard link) '(.*?)'(?: => '.*')?: (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(touch): cannot touch '(.*)': (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(touch|date): invalid date(?: format)? [‘'](.*)[’']$`), "$1: invalid date '$2'"},
	{regexp.MustCompile(`^(chmod): invalid mode: [‘'](.*)[’']$`), "$1: invalid mode '$2'"},
	{regexp.MustCompile(`^(chown): invalid user: [‘'](.*:.+)[’']$`), "$1: unknown user/group $2"},
	{regexp.MustCompile(`^(chown): invalid user: [‘'](.*)[’']$`), "$1: unknown user $2"},
	{regexp.MustCompile(`^(chgrp): invalid group: [‘'](.*)[’']$`), "$1: unknown group $2"},
	{regexp.MustCompile(`^(chown): invalid group: [‘'](.*)[’']$`), "$1: unknown user/group $2"},
	{regexp.MustCompile(`^(id): [‘'](.*)[’']: no such user$`), "$1: unknown user $2"},
	{regexp.MustCompile(`^(rm): cannot remove '(.*)': Is a directory$`), "$1: '$2' is a directory"},
	{regexp.MustCompile(`^(rmdir): failed to remove '(.*)': (.*)$`), "$1: '$2': $3"},
	{regexp.MustCompile(`^(cp): -r not specified; omitting directory '(.*)'$`), "$1: omitting directory '$2'"},
	{regexp.MustCompile(`^(cp): cannot create (?:regular file|directory) '(.*)': (.*)$`), "$1: can't create '$2': $3"},
	{regexp.MustCompile(`^(mv): cannot stat '(.*)': (.*)$`), "$1: can't rename '$2': $3"},
	{regexp.MustCompile(`^(mkdir): cannot create directory [‘'](.*)[’']: (.*)$`), "$1: can't create directory '$2': $3"},
	{regexp.MustCompile(`^(head|tail): invalid number of lines: [‘'](.*)[’']$`), "$1: invalid number '$2'"},
	{regexp.MustCompile(`^(head): cannot open '(.*)' for reading: (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(tail): cannot open '(.*)' for reading: (.*)$`), "$1: can't open '$2': $3\n$1: no files"},
	{regexp.MustCompile(`^(sort): cannot read: (.*): (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(sed): can't read (.*): (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile("^(sed): -e expression #1, char \\d+: unknown command: `(.*)'$"), "$1: unsupported command $2"},
	{regexp.MustCompile("^(sed): -e expression #1, char \\d+: unterminated `s' command$"), "$1: unmatched '/'"},
	{regexp.MustCompile(`^(awk): cannot open "?(.*?)"? \((.*)\)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(find): [‘'](.*)[’']: (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile("^(find): missing argument to `(.*)'$"), "$1: $2 requires an argument"},
	{regexp.MustCompile(`^(tar): (.*): Cannot open: (.*)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^(cp|mv): target '(.*)': (.*)$`), "$1: can't create '$2': $3"},
	{regexp.MustCompile(`^(tar): (?:This does not look like a tar archive|Child returned status \d+)$`), "$1: short read"},
	{regexp.MustCompile(`^tar: (Exiting with failure status|Error is not recoverable).*$`), ""},
	{regexp.MustCompile(`^(\w+): (.*): unknown suffix -- ignored$`), "$1: $2: unknown suffix - ignored"},
	{regexp.MustCompile(`^(stat): cannot (?:statx|stat) '(.*)': (.*)$`), "$1: can't stat '$2': $3"},
	{regexp.MustCompile(`^(sleep|usleep|timeout|seq|dd): invalid (?:time interval|number|floating point argument):? [‘'](.*)[’']$`), "$1: invalid number '$2'"},
	{regexp.MustCompile(`^(timeout|env|nice|nohup|setsid|time|chroot): failed to run command [‘'](.*)[’']: (.*)$`), "$1: can't execute '$2': $3"},
	{regexp.MustCompile(`^(nsenter|unshare): failed to execute (.*): (.*)$`), "$1: can't execute '$2': $3"},
	{regexp.MustCompile(`^(env): [‘'](.*)[’']: (.*)$`), "$1: can't execute '$2': $3"},
	{regexp.MustCompile(`^(chroot): cannot change root directory to '(.*)': (.*)$`), "$1: can't change root directory to '$2': $3"},
	{regexp.MustCompile(`^(mktemp): failed to create .*: (.*)$`), "$1: $2"},
	{regexp.MustCompile(`^(mktemp): too few X's in template .*$`), "$1: Invalid argument"},
	{regexp.MustCompile(`^(dd): failed to open '(.*)': (.*)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^(stty): '(.*)': (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(diff): (.*): (.*)$`), "$1: can't stat '$2': $3"},
	{regexp.MustCompile(`^(su|passwd): user '?(.*?)'? does not exist.*$`), "$1: unknown user $2"},
	{regexp.MustCompile(`^(insmod): ERROR: could not (?:load module|insert module) (.*): (.*)$`), "$1: can't insert '$2': $3"},
	{regexp.MustCompile(`^(killall?): ?\(?(\d+)\)? ?-? ?No such process$`), "$1: can't kill pid $2: No such process"},
	{regexp.MustCompile(`^bash: line \d+: kill: \((\d+)\) - (.*)$`), "kill: can't kill pid $1: $2"},
	{regexp.MustCompile(`^(\S+): no process found$`), "killall: $1: no process killed"},
	{regexp.MustCompile(`^(\w+): cannot (.*?) [‘'](.*)[’']: (.*)$`), "$1: can't $2 '$3': $4"},
	{regexp.MustCompile(`^(cat|uniq|md5sum|sha1sum|sha256sum|sha512sum|od|hexdump|xxd|tac|rev|nl|base64): (.*): (No such file or directory|Permission denied)$`), "$1: can't open '$2': $3"},
}

// wgetSays is the same for wget, whose busybox namesake says much less.
var wgetSays = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`^Resolving (\S+) .*failed: .*$`), "wget: bad address '$1'"},
	{regexp.MustCompile(`^Connecting to (\S+) \(\S*\)\|([^|]*)\|:(\d+)\.\.\. connected\.$`), "Connecting to $1 ($2:$3)"},
	{regexp.MustCompile(`^Connecting to (\S+) \(\S*\)\|([^|]*)\|:(\d+)\.\.\. failed: (.*)\.$`), "Connecting to $1 ($2:$3)\nwget: can't connect to remote host ($2): $4"},
	{regexp.MustCompile(`^Connecting to (\S+):(\d+)\.\.\. connected\.$`), "Connecting to $1:$2 ($1:$2)"},
	{regexp.MustCompile(`^Connecting to (\S+):(\d+)\.\.\. failed: (.*)\.$`), "Connecting to $1:$2 ($1:$2)\nwget: can't connect to remote host ($1): $3"},
	{regexp.MustCompile(`^HTTP request sent, awaiting response\.\.\. ([1345]\d\d.*)$`), "wget: server returned error: HTTP/1.1 $1"},
	{regexp.MustCompile(`^Saving to: [‘'](.*)[’']$`), "saving to '$1'"},
	{regexp.MustCompile(`^.* - [‘'](.*)[’'] saved \[\d+(?:/\d+)?\]$`), "'$1' saved"},
	{regexp.MustCompile(`^(\S.{0,19}\S)\s+100%\[=*>?\]\s*(\S+).*$`), "$1 100% |********************************| $2  0:00:00 ETA"},
	{regexp.MustCompile(`^wget: (?:missing URL|option .*|invalid option .*|unrecognized option .*)$`), "Usage:"},
	{regexp.MustCompile(`^(?:.*)$`), ""},
}

// misuse is what makes an applet show its usage; the first group is shown before it.
var misuse = regexp.MustCompile(`^(\S+: (?:invalid option -- '.*'|unrecognized option '.*'|option requires an argument -- '.*'))$|^\S+: (?:(?:missing (?:[a-z]+ )*operand.*)|extra operand .*|unrecognized operand .*|option '.*' is ambiguous.*|not enough arguments|invalid floating point argument: .*)$`)

// Under is where the applet's complaints go in the end. A program that it starts has that for itself.
func (r *rephrase) Under() io.Writer { return r.w }

func (r *rephrase) Write(b []byte) (int, error) {
	n := len(b)
	r.said = r.said || n > 0
	for {
		l, rest, ok := bytes.Cut(b, []byte("\n"))
		if !ok {
			break
		}
		b = rest
		if err := r.say(string(append(r.line, l...))); err != nil {
			return 0, err
		}
		r.line = r.line[:0]
	}
	if len(b) == 0 {
		return n, nil
	}
	if len(r.line)+len(b) > 8<<10 || r.applet == "dd" || r.applet == "vi" || r.applet != "wget" && bytes.HasSuffix(b, []byte(" ")) { // a prompt cannot wait for the end of its line
		_, err := r.w.Write(append(r.line, b...))
		r.line = r.line[:0]
		return n, err
	}
	r.line = append(r.line, b...)
	return n, nil
}

// muslOption is how musl words a complaint about an option.
var muslOption = strings.NewReplacer("invalid option -- '", "unrecognized option: ", "unrecognized option '--", "unrecognized option: ", "option requires an argument -- '", "option requires an argument: ")

func (r *rephrase) say(l string) error {
	if r.used || strings.HasPrefix(l, "Try '") {
		return nil
	}
	if l == "" && hasWord("tar zcat gunzip", r.applet) || r.applet == "unzip" && strings.HasPrefix(l, "  ") {
		return nil
	}
	if r.applet == "zcat" && strings.HasSuffix(l, "not in gzip format") {
		l = "zcat: no gzip/bzip2/xz magic"
	}
	shell := hasWord("sh ash static-sh", r.applet)
	if m := misuse.FindStringSubmatch(l); m != nil && !shell && r.applet != "expr" {
		r.usageAfter(m[1])
		return nil
	}
	if strings.Contains(l, ": can't open '") { // an applet that another ran has said it already
		_, err := io.WriteString(r.w, l+"\n")
		return err
	}
	if p, ok := strings.CutPrefix(l, "find: unknown predicate `"); ok && r.applet == "find" {
		_, _ = io.WriteString(r.w, "find: unrecognized: "+strings.TrimSuffix(p, "'")+"\n")
		r.usage()
		return nil
	}
	if strings.HasPrefix(strings.ToLower(l), "usage: ") && !shell {
		r.usage()
		return nil
	}
	says := gnuSays
	if r.applet == "wget" {
		says = wgetSays
	}
	for _, g := range says {
		if g.re.MatchString(l) {
			switch l = g.re.ReplaceAllString(l, g.to); l {
			case "":
				return nil
			case "Usage:":
				r.usage()
				return nil
			}
			l = strings.Replace(l, "@: ", r.applet+": ", 1)
			break
		}
	}
	if r.quiet {
		if l = l[strings.LastIndexByte(l, '\n')+1:]; !strings.HasPrefix(l, "wget: ") {
			return nil
		}
	}
	_, err := io.WriteString(r.w, l+"\n")
	return err
}

// usageAfter is usage after a complaint about an option, or after none.
func (r *rephrase) usageAfter(s string) {
	if s != "" {
		if buildOf(r.p).applets == alpineApplets { // musl has words of its own
			s = strings.TrimSuffix(muslOption.Replace(s), "'")
		}
		_, _ = io.WriteString(r.w, s+"\n")
	}
	r.usage()
}

// usage shows how to call the applet: all of it if the operator has supplied it, otherwise its first line.
func (r *rephrase) usage() {
	r.used = true
	if t, ok := helptext.Get("busybox."+r.applet, "--help"); ok {
		_, _ = io.WriteString(r.w, strings.ReplaceAll(t.Out+t.Err, busyboxBanner, buildOf(r.p).banner))
		return
	}
	s := buildOf(r.p).banner + "\n\n"
	if _, use, ok := strings.Cut("\n"+busyboxUse, "\n"+r.applet+"\t"); ok {
		use, _, _ = strings.Cut(use, "\n")
		s += strings.TrimSuffix("Usage: "+r.applet+" "+use, " ") + "\n\n"
	} else {
		s += "No help available\n"
	}
	_, _ = io.WriteString(r.w, s)
}

// end is the exit status of the applet: busybox fails with 1 where GNU has 2, but for a few.
func (r *rephrase) end(status int) int {
	strict := hasWord("grep egrep fgrep sort tty", r.applet)
	switch {
	case r.used && status != 0 && strict:
		return 2
	case r.used && status != 0, status == 125, status > 1 && status < 126 && !strict && !hasWord("expr test [ cmp diff timeout time env xargs sh setsid", r.applet):
		return 1
	}
	return status
}

func (r *rephrase) flush() {
	if len(r.line) > 0 {
		_, _ = r.w.Write(r.line)
		r.line = nil
	}
}
