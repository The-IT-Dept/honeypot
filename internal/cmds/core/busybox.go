package core

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(busybox, "busybox") }

const busyboxBanner = "BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) multi-call binary."

// applets are the functions in Ubuntu's busybox. The ones nothing here can play are left out of the list it prints.
const applets = `[ [[ acpid adjtimex ar arch arp arping ascii ash awk base64 basename bc blkdiscard blkid blockdev brctl bunzip2 busybox bzcat bzip2 cal cat chgrp chmod chown chpasswd chroot chvt clear cmp cp cpio crc32 ` +
	`crond crontab cttyhack cut date dc dd deallocvt depmod devmem df diff dirname dmesg dnsdomainname dos2unix du dumpkmap dumpleases echo ed egrep env expand expr factor fallocate false fatattr fdisk fgrep find findfs ` +
	`fold free freeramdisk fsfreeze fstrim ftpget ftpput getopt getty grep groups gunzip gzip halt head hexdump hostid hostname httpd hwclock i2cdetect id ifconfig ifdown ifup init insmod ionice ip ipcalc kill killall klogd last ` +
	`less link linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup ls lsmod lsscsi lzcat lzma lzop md5sum mdev microcom mim mkdir mkdosfs mke2fs mkfifo mknod mkpasswd mkswap mktemp modinfo ` +
	`modprobe more mount mt mv nameif nbd-client nc netstat nl nologin nproc nsenter nslookup nuke od openvt partprobe paste patch pidof ping ping6 pivot_root poweroff printf ps pwd rdate readlink realpath reboot renice reset ` +
	`resume rev rm rmdir rmmod route rpm rpm2cpio run-init run-parts sed seq setkeycodes setpriv setsid sh sha1sum sha256sum sha3sum sha512sum shred shuf sleep sort ssl_client start-stop-daemon stat static-sh strings stty ` +
	`su sulogin svc svok swapoff swapon switch_root sync sysctl syslogd tac tail tar taskset tc tee telnet telnetd test tftp time timeout top touch tr traceroute traceroute6 true truncate ts tty tunctl ubirename udhcpc udhcpc6 udhcpd ` +
	`uevent umount uname uncompress unexpand uniq unix2dos unlink unlzma unshare unxz unzip uptime usleep uudecode uuencode vconfig vi w watch watchdog wc wget which who whoami xargs xxd xz xzcat yes zcat`

// played reports whether an applet does anything.
func played(name string) bool {
	switch name {
	case "[", "ash", "sh", "static-sh", "echo", "printf", "test", "true", "false", "pwd", "kill", "sleep", "tftp", "ftpget", "busybox":
		return true
	}
	_, ok := shell.Lookup(name)
	return ok
}

func appletList() []string {
	var l []string
	for _, a := range strings.Fields(applets) {
		if played(a) {
			l = append(l, a)
		}
	}
	return l
}

func busybox(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 || p.Args[0] == "--help" {
		var b strings.Builder
		b.WriteString(busyboxBanner + "\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --show SCRIPT\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\nCurrently defined functions:\n")
		line := "\t"
		l := appletList()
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
		_, _ = io.WriteString(p.Stdout, strings.Join(appletList(), "\n")+"\n")
		return 0
	case "--list-full":
		for _, a := range appletList() {
			dir := "usr/bin/"
			if e, ok := shell.Lookup(a); ok && strings.Contains(e.Path, "/sbin/") {
				dir = "usr/sbin/"
			}
			_, _ = io.WriteString(p.Stdout, dir+a+"\n")
		}
		return 0
	case "--install":
		return 0
	}
	if !strings.Contains(" "+applets+" ", " "+name+" ") || !played(name) {
		warn(p, "%s: applet not found", name)
		return 127
	}
	q := *p
	q.Name, q.Args = name, p.Args[1:]
	e := &rephrase{w: p.Stderr, applet: name}
	defer e.flush()
	q.Stderr = e
	inside := context.WithValue(ctx, busyKey{}, true)
	switch name {
	case "busybox":
		return busybox(ctx, &q)
	case "ash", "sh", "static-sh":
		return p.Exec(ctx, "sh", q.Args...) // its commands are the system's, near enough, and it needs the terminal itself
	case "[", "echo", "printf", "test", "true", "false", "pwd", "kill", "sleep":
		return p.Exec(ctx, name, q.Args...)
	}
	if len(q.Args) == 1 && q.Args[0] == "--help" {
		e.flush()
		warn(p, "%s\n\nUsage: %s [OPTIONS] [FILE]...", busyboxBanner, name)
		return 0
	}
	if c, ok := shell.Lookup(name); ok {
		return c.Run(inside, &q)
	}
	return fetchApplet(ctx, &q)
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
		usage := "Usage: tftp [OPTIONS] HOST [PORT]\n\nTransfer a file from/to tftp server\n\n\t-l FILE\tLocal FILE\n\t-r FILE\tRemote FILE\n\t-g\tGet file\n\t-p\tPut file\n\t-b SIZE\tTransfer blocks in bytes"
		if p.Name == "ftpget" {
			usage = "Usage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\nDownload a file via FTP\n\n\t-c\tContinue previous transfer\n\t-v\tVerbose\n\t-u USER\tUsername\n\t-p PASS\tPassword\n\t-P PORT"
		}
		warn(p, "%s\n\n%s\n", busyboxBanner, usage)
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
	p.Sleep(ctx, 10*time.Second)
	if scheme == "ftp" {
		return errf(p, "can't connect to remote host (%s): Connection timed out", pos[0])
	}
	return errf(p, "timeout")
}

// rephrase turns GNU's complaints into busybox's, a line at a time.
type rephrase struct {
	w      io.Writer
	applet string
	line   []byte
}

var gnuSays = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`^(ls): cannot access '(.*)': (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(chmod|chown|chgrp): cannot access '(.*)': (.*)$`), "$1: $2: $3"},
	{regexp.MustCompile(`^(mv): cannot stat '(.*)': (.*)$`), "$1: can't rename '$2': $3"},
	{regexp.MustCompile(`^(head|tail): cannot open '(.*)' for reading: (.*)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^(tail): cannot open '(.*)': (.*)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^(\w+): cannot (.*?) [‘'](.*)[’']: (.*)$`), "$1: can't $2 '$3': $4"},
	{regexp.MustCompile(`^(dd): failed to open '(.*)': (.*)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^(cat|wc|sort|uniq|cut|md5sum|sha1sum|sha256sum|sha512sum|nl|tac|rev|od|hexdump|sed|awk|xxd|strings|paste|fold): (?:can't read |cannot read: )?(.*): (No such file or directory|Permission denied)$`), "$1: can't open '$2': $3"},
	{regexp.MustCompile(`^Try '.*$`), ""},
}

func (r *rephrase) Write(b []byte) (int, error) {
	n := len(b)
	for {
		l, rest, ok := bytes.Cut(b, []byte("\n"))
		if !ok {
			break
		}
		b = rest
		if err := r.say(string(append(r.line, l...)) + "\n"); err != nil {
			return 0, err
		}
		r.line = r.line[:0]
	}
	if len(b) == 0 {
		return n, nil
	}
	if len(r.line)+len(b) > 8<<10 || r.applet == "dd" || r.applet == "vi" || bytes.HasSuffix(b, []byte(" ")) { // a prompt cannot wait for the end of its line
		_, err := r.w.Write(append(r.line, b...))
		r.line = r.line[:0]
		return n, err
	}
	r.line = append(r.line, b...)
	return n, nil
}

func (r *rephrase) say(l string) error {
	for _, g := range gnuSays {
		if t := strings.TrimSuffix(l, "\n"); g.re.MatchString(t) {
			if l = g.re.ReplaceAllString(t, g.to); l != "" {
				l += "\n"
			}
			break
		}
	}
	_, err := io.WriteString(r.w, l)
	return err
}

func (r *rephrase) flush() {
	if len(r.line) > 0 {
		_, _ = r.w.Write(r.line)
		r.line = nil
	}
}
