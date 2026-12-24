package sys

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// plain are the programs that every Ubuntu has and few people run: a script that finds one of them missing knows more
// than it should. A line has names, where they come from, and the exit status and complaint when they are given nothing
// to do; "+" stands for the usual advice to try --help. Those not in play do no more than that.
const plain = `
addpart delpart resizepart ldattach switch_root|u|1|not enough arguments+
renice rename.ul mkfs.bfs blockdev|u|1|not enough arguments+
flock|u|64|not enough arguments+
chrt taskset ipcmk partx setterm mountpoint pivot_root chcpu chmem|u|1|bad usage+
findfs|u|2|bad usage+
fsck.cramfs mkfs.cramfs|u|16|bad usage+
fsck.minix mkfs.minix|u|16|no device specified+
mkfs isosize swaplabel wipefs|u|1|no device specified+
blkdiscard|u|1|no device specified
blkzone|u|1|no command specified
choom|u|1|no PID or COMMAND specified+
fsfreeze|u|1|neither --freeze or --unfreeze specified
fstrim|u|1|no mountpoint specified
getopt|u|2|missing optstring argument+
hardlink|u|1|no directory or file specified
mkswap|u|1|error: Nowhere to set up swap on?+
namei|u|1|pathname argument is missing+
rtcwake|u|1|must provide wake time (see --seconds, --time and --date options)
scriptreplay scriptlive|u|1|timing file not specified
setarch|u|1|no architecture argument or personality flags specified
setpriv|u|1|No program specified
readprofile|u|1|/proc/profile: No such file or directory
wdctl|u|1|No default device is available.: No such file or directory
ctrlaltdel|u|0|
linux32 linux64 i386 x86_64|u|0|
ipcrm ipcs lsipc lslocks lslogins lsmem lsns mcookie prlimit uclampset unshare losetup fsck zramctl runuser utmpdump|u|0|
chcon link mkfifo mknod pathchk csplit|c|1|missing operand+
basenc|c|1|missing encoding type+
runcon|c|1|runcon may be used only on a SELinux kernel
hostid logname pinky|c|0|
pidwait|p|2|no matching criteria specified+
pmap|p|1|Usage:  pmap [options] PID [PID ...]
pwdx|p|1|Usage:  pwdx [options] pid...
skill snice|p|1|Usage:  skill [signal] [options] <expression>
slabtop tload|p|1|terminal setting retrieval: Inappropriate ioctl for device
gzexe|g|1|missing operand+
zcmp zdiff|g|2|missing operand
zgrep zegrep zfgrep|g|2|missing pattern; try ` + "`zgrep --help'" + ` for help
zless zmore zforce znew uncompress|g|1|
iconv locale localedef ldconfig ldconfig.real iconvconfig zdump zic|l|0|
ldd|l|1|missing file arguments+
ld.so|l|1|missing program name+
pldd|l|1|Exactly one parameter with process ID required.+
tzselect|l|1|line 179: /dev/stdin: No such file or directory
diff3 sdiff|d|2|missing operand+
dnsdomainname domainname nisdomainname ypdomainname|h|0|
apt-cdrom apt-config apt-mark|a|1|
apt-key|-|1|Usage: apt-key [command] [arguments]
dpkg-deb dpkg-split dpkg-divert dpkg-statoverride|k|2|error: need an action option
dpkg-maintscript-helper|k|1|error: missing command
dpkg-realpath|k|1|error: missing pathname
dpkg-trigger|k|2|error: takes one argument, the trigger name
update-alternatives|k|2|need --display, --query, --list, --get-selections, --config, --set, --set-selections, --install, --remove, --all, --remove-all or --auto
start-stop-daemon|k|3|need one of --start or --stop or --status+
run-parts|r|1|missing operand+
ischroot|r|1|
chage|-|2|Usage: chage [options] LOGIN
expiry|-|2|Usage: expiry {-f|-c}
groupmod|-|2|Usage: groupmod [options] GROUP
groupmems|-|1|Usage: groupmems [options] [action]
newgrp|-|0|
sg|-|1|Usage: sg group [[-c] command]
chfn chsh faillog pwck grpck pwconv pwunconv grpconv grpunconv newusers chgpasswd vipw vigr|-|0|
shadowconfig|-|0|Usage: /usr/sbin/shadowconfig on | off
login|-|1|Cannot possibly work without effective root
nologin|n|1|This account is currently not available.
sulogin|u|1|tcgetattr failed: Inappropriate ioctl for device
getty|u|1|not enough arguments
add-shell remove-shell|-|1|Usage: add-shell shellname [shellname ...]
update-shells iconvconfig.real|-|0|
badblocks|e|1|Usage: badblocks [options] device [last_block] [first_block]
debugfs dumpe2fs e2image e2label e2mmpstatus e2undo e2freefrag filefrag e4defrag tune2fs resize2fs mke2fs mkfs.ext2 mkfs.ext3 mkfs.ext4 mklost+found e2scrub|e|1|Usage: [options] device
e2fsck fsck.ext2 fsck.ext3 fsck.ext4|e|16|Usage: [options] device
e2scrub_all e4crypt|e|0|
fstab-decode|-|1|Usage: fstab-decode command [arguments]
installkernel|-|1|Usage: installkernel <version> <image> <System.map> <directory>
invoke-rc.d|-|103|syntax error: missing required parameter, --help assumed
update-rc.d|-|1|error: not enough arguments
killall5|-|2|
rmt-tar|t|0|
deb-systemd-invoke|-|1|Syntax: /usr/bin/deb-systemd-invoke <action> [<unit file> [<unit file> ...]]
deb-systemd-helper|-|0|deb-systemd-helper is a program which should be called by dpkg maintscripts only.
savelog tempfile toe|-|0|
tic captoinfo infotocap|-|1|File name needed.
infocmp|-|0|
tabs|-|0|
cpgr cppw|-|1|wrong number of arguments, -h for usage
which.debianutils rgrep perl5.38.2 md5sum.textutils tarcat|=|0|
`

// makers are what a program says of itself, by the letters of plain.
var makers = map[string]string{"u": "%s from util-linux 2.39.3", "c": "%s (GNU coreutils) 9.4", "p": "%s from procps-ng 4.0.4", "g": "%s (gzip) 1.12", "l": "%s (Ubuntu GLIBC 2.39-0ubuntu8.6) 2.39",
	"d": "%s (GNU diffutils) 3.10", "h": "hostname 3.23", "a": "apt 2.8.3 (amd64)", "k": "Debian %s version 1.22.6 (amd64).", "r": "Debian %s program, version 5.17", "e": "%s 1.47.0 (5-Feb-2023)", "t": "rmt (GNU tar) 1.35",
	"n": "This account is currently not available."}

// same are other names of programs there are.
var same = map[string][]string{"which.debianutils": {"which"}, "rgrep": {"grep", "-r"}, "perl5.38.2": {"perl"}, "md5sum.textutils": {"md5sum"}, "tarcat": {"cat"}}

func init() {
	for l := range strings.Lines(plain) {
		f := strings.SplitN(strings.TrimSpace(l), "|", 4)
		if len(f) < 4 {
			continue
		}
		dir := "/usr/bin/"
		if slices.Contains([]string{"e", "n", "t"}, f[1]) {
			dir = "/usr/sbin/"
		}
		status, _ := strconv.Atoi(f[2])
		for _, n := range strings.Fields(f[0]) {
			if _, had := shell.Lookup(n); had { // package core has a better one
				continue
			}
			d := dir
			if slices.Contains(administrators, n) {
				d = "/usr/sbin/"
			}
			add(func(ctx context.Context, p *shell.Proc) int { return basic(ctx, p, f[1], status, f[3]) }, d+n)
		}
	}
}

// administrators are those of plain in /usr/sbin besides the ones for file systems.
var administrators = strings.Fields("blkdiscard blkzone blockdev chcpu chgpasswd chmem cpgr cppw ctrlaltdel findfs fsck fsck.cramfs fsck.minix fsfreeze fstab-decode fstrim getty groupmems groupmod grpck grpconv grpunconv iconvconfig " +
	"installkernel invoke-rc.d isosize killall5 ldattach ldconfig ldconfig.real losetup mkfs mkfs.bfs mkfs.cramfs mkfs.minix mkswap newusers pivot_root pwck pwconv pwunconv readprofile remove-shell add-shell rtcwake runuser " +
	"shadowconfig start-stop-daemon sulogin swaplabel switch_root update-rc.d update-shells vigr vipw wipefs zic zramctl")

// basic is a program of plain.
func basic(ctx context.Context, p *shell.Proc, maker string, status int, complaint string) int {
	n := self(p)
	if s := same[n]; s != nil {
		return p.Exec(ctx, s[0], append(slices.Clone(s[1:]), p.Args...)...)
	}
	one := ""
	if len(p.Args) == 1 {
		one = p.Args[0]
	}
	switch {
	case one == "--version" || one == "-V" && (maker == "u" || maker == "p" || maker == "e"):
		if maker == "-" {
			return fail(p, 1, "unrecognized option '%s'", one)
		}
		v := makers[maker]
		if strings.Contains(v, "%s") {
			v = fmt.Sprintf(v, n)
		}
		_, _ = fmt.Fprintln(pick(maker == "e", p.Stderr, p.Stdout), v)
		return pick(maker == "n", 1, 0)
	case one == "--help" || one == "-h" && maker != "h":
		put(p, usage(p, "Usage:\n "+n+" [options] [argument...]\n\nFor more details see "+n+pick(strings.HasPrefix(p.Name, "/usr/sbin"), "(8)", "(1)")+".\n"))
		return 0
	case len(p.Args) == 0 && complaint != "":
		text, try := strings.CutSuffix(complaint, "+")
		if !strings.HasPrefix(text, "Usage: ") && maker != "n" {
			text = n + ": " + text
		}
		if try {
			text += "\nTry '" + n + " --help' for more information."
		}
		_, _ = fmt.Fprintln(pick(maker == "n", p.Stdout, p.Stderr), text)
		return status
	}
	if f := basics[n]; f != nil {
		return f(ctx, p)
	}
	for _, a := range p.Args {
		if strings.HasPrefix(a, "/") && !exists(p, a) {
			return fail(p, max(status, 1), "cannot open %s: No such file or directory", clip(a, 4096))
		}
	}
	return 0
}

// basics are those that do something.
var basics map[string]shell.Command

func init() {
	basics = map[string]shell.Command{
		"flock": flock, "taskset": taskset, "chrt": chrt, "choom": choom, "renice": renice, "prlimit": prlimit, "mountpoint": mountpoint, "mkfifo": mkfifo, "mknod": mkfifo, "link": link,
		"ldd": ldd, "ldconfig": ldconfig, "ldconfig.real": ldconfig, "locale": locale, "update-alternatives": alternatives, "apt-mark": aptMark, "apt-key": aptKey, "getopt": getOpt, "run-parts": runParts,
		"start-stop-daemon": startStop, "blockdev": blockdev, "pmap": pmap, "pwdx": pwdx, "iconv": iconv, "lslogins": lslogins, "runuser": runUser, "fstrim": fstrim,
		"setarch": through("+v,verbose R 3 4 B F I L S T X Z v uname-2.6", 1), "linux32": through("+v", 0), "linux64": through("+v", 0), "i386": through("+v", 0), "x86_64": through("+v", 0),
		"setpriv":   through("+reuid: regid: ruid: rgid: euid: egid: groups: clear-groups keep-groups init-groups no-new-privs inh-caps: ambient-caps: bounding-set: securebits: pdeathsig: selinux-label: apparmor-profile: reset-env d,dump", 0),
		"unshare":   through("+m,mount u,uts i,ipc n,net p,pid U,user C,cgroup T,time f,fork r,map-root-user c,map-current-user map-user: map-group: kill-child propagation: mount-proc R:,root w:,wd S:,setuid G:,setgid setgroups: keep-caps", 0),
		"uclampset": through("+m: M: a s", 0), "zgrep": zipped, "zegrep": zipped, "zfgrep": zipped, "zcmp": zipped, "zdiff": zipped, "zless": zipped, "zmore": zipped, "uncompress": zipped,
		"sg": func(ctx context.Context, p *shell.Proc) int {
			if i := slices.Index(p.Args, "-c"); i > 0 && i+1 < len(p.Args) {
				return p.Exec(ctx, "sh", "-c", p.Args[i+1])
			}
			return p.Exec(ctx, "sh")
		},
		"newgrp":      func(ctx context.Context, p *shell.Proc) int { return p.Exec(ctx, "bash") },
		"invoke-rc.d": func(ctx context.Context, p *shell.Proc) int { return p.Exec(ctx, "service", p.Args...) },
		"nologin": func(_ context.Context, p *shell.Proc) int {
			put(p, "This account is currently not available.\n")
			return 1
		},
		"hostid": func(_ context.Context, p *shell.Proc) int { put(p, "007f0101\n"); return 0 },
		"logname": func(_ context.Context, p *shell.Proc) int {
			if p.TTY == "" {
				return fail(p, 1, "no login name")
			}
			put(p, p.User.Name+"\n")
			return 0
		},
		"mcookie": func(_ context.Context, p *shell.Proc) int {
			put(p, p.Deps.Machine.Seed.Hex(fmt.Sprint("mcookie/", p.Now().UnixNano()), 32)+"\n")
			return 0
		},
		"dnsdomainname": func(_ context.Context, p *shell.Proc) int { put(p, p.Deps.Machine.Domain+"\n"); return 0 },
		"domainname":    func(_ context.Context, p *shell.Proc) int { put(p, "(none)\n"); return 0 },
		"ischroot":      func(_ context.Context, p *shell.Proc) int { return pick(box.Of(p.Deps) != nil, 0, 1) },
		"ipcs": func(_ context.Context, p *shell.Proc) int {
			put(p, "\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n")
			return 0
		},
		"lslocks": func(_ context.Context, p *shell.Proc) int {
			put(p, "COMMAND           PID  TYPE SIZE MODE  M START END PATH\n")
			for _, x := range p.Procs.List() {
				if n := path.Base(append(strings.Fields(x.Args), "")[0]); n == "cron" || n == "containerd" || n == "dockerd" {
					say(p, "%-15s %5d FLOCK      WRITE 0     0   0 /run...\n", n, x.PID)
				}
			}
			return 0
		},
		"lsns": func(_ context.Context, p *shell.Proc) int {
			put(p, "        NS TYPE   NPROCS   PID USER COMMAND\n")
			for i, t := range []string{"time", "cgroup", "pid", "user", "uts", "ipc", "net", "mnt"} {
				say(p, "%d %-6s %6d %5d %-4s %s\n", 4026531834+i, t, len(p.Procs.List()), 1, "root", "/sbin/init")
			}
			return 0
		},
		"update-rc.d": func(_ context.Context, p *shell.Proc) int {
			names := slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return strings.HasPrefix(a, "-") })
			if len(names) > 0 && !exists(p, "/etc/init.d/"+names[0]) && !findUnit(p, names[0], loadUnits(p)).found {
				return fail(p, 1, "error: unable to read /etc/init.d/%s", clip(names[0], 200))
			}
			return 0
		},
	}
	basics["nisdomainname"] = func(_ context.Context, p *shell.Proc) int { return fail(p, 1, "Local domain name not set") }
	basics["ypdomainname"] = basics["nisdomainname"]
}

// through is a program that sets something for another and runs it: skip operands come before the other's name.
func through(spec string, skip int) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		o, bad := getopt(spec, p.Args)
		if bad != "" {
			return fail(p, 1, "unrecognized option '%s'\nTry '%s --help' for more information.", clip(bad, 200), self(p))
		}
		q := p
		if v := o.get("reuid", ""); v != "" {
			if u, ok := userOf(p, v); ok {
				q = p.As(u)
			}
		}
		if l := o.args[min(skip, len(o.args)):]; len(l) > 0 {
			return q.Exec(ctx, l[0], l[1:]...)
		}
		return q.Exec(ctx, "bash")
	}
}

// userOf finds a user by name or number.
func userOf(p *shell.Proc, s string) (shell.User, bool) {
	if u, ok := p.LookupUser(s); ok {
		return u, true
	}
	b, _ := rootFS(p).ReadFile("/etc/passwd")
	for l := range strings.Lines(string(b)) {
		if f := strings.Split(l, ":"); len(f) > 2 && f[2] == s {
			return p.LookupUser(f[0])
		}
	}
	return shell.User{}, false
}

func flock(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+s,shared x,e,exclusive u,unlock n,nb,nonblock w:,timeout o,close E:,conflict-exit-code F,no-fork verbose", p.Args)
	if bad != "" {
		return fail(p, 64, "unrecognized option '%s'\nTry 'flock --help' for more information.", clip(bad, 200))
	}
	switch {
	case len(o.args) == 0:
		return fail(p, 64, "not enough arguments\nTry 'flock --help' for more information.")
	case len(o.args) == 1:
		if _, err := strconv.Atoi(o.args[0]); err != nil {
			return fail(p, 64, "bad file descriptor: '%s'", clip(o.args[0], 200))
		}
		return 0
	}
	if name := p.Path(o.args[0]); !exists(p, name) {
		if err := p.FS.WriteFile(name, nil, 0o644); err != nil {
			return fail(p, 66, "cannot open lock file %s: %s", clip(o.args[0], 4096), vfs.Errno(err))
		}
	}
	if l := o.args[1:]; l[0] == "-c" || l[0] == "--command" {
		if len(l) != 2 {
			return fail(p, 64, "%s requires exactly one command argument", l[0])
		}
		return p.Exec(ctx, "sh", "-c", l[1])
	} else if !p.Has(l[0]) {
		return fail(p, 69, "failed to execute %s: No such file or directory", clip(l[0], 4096))
	} else {
		return p.Exec(ctx, l[0], l[1:]...)
	}
}

// process finds one of the table, or says that there is none.
func process(p *shell.Proc, s string) (shell.Process, bool) {
	pid, err := strconv.Atoi(s)
	for _, x := range p.Procs.List() {
		if err == nil && x.PID == pid {
			return x, true
		}
	}
	return shell.Process{}, false
}

// ranAs runs what follows the options of a program of util-linux.
func ranAs(ctx context.Context, p *shell.Proc, l []string) int {
	if !p.Has(l[0]) {
		return fail(p, 127, "failed to execute %s: No such file or directory", clip(l[0], 4096))
	}
	return p.Exec(ctx, l[0], l[1:]...)
}

func taskset(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+a,all-tasks p,pid c,cpu-list", p.Args)
	n := p.Deps.Machine.CPUs
	valid := func(s string) bool {
		return s != "" && !strings.ContainsFunc(strings.TrimPrefix(s, "0x"), func(r rune) bool {
			return !strings.ContainsRune(pick(o.has("c"), "0123456789,-:", "0123456789abcdefABCDEF,"), r)
		})
	}
	what := pick(o.has("c"), "list", "mask")
	switch {
	case bad != "" || len(o.args) == 0 || !o.has("p") && len(o.args) < 2:
		return fail(p, 1, "bad usage\nTry 'taskset --help' for more information.")
	case len(o.args) > 1 && !valid(o.args[0]):
		return fail(p, 1, "failed to parse CPU %s: %s", what, clip(o.args[0], 200))
	case !o.has("p"):
		return ranAs(ctx, p, o.args[1:])
	}
	pid := o.args[len(o.args)-1]
	if _, ok := process(p, pid); !ok {
		return fail(p, 1, "failed to get pid %s's affinity: No such process", clip(pid, 20))
	}
	all := pick(o.has("c"), fmt.Sprintf("0-%d", n-1), strings.TrimLeft(strings.Repeat("0", (4-n/4%4)%4)+strings.Repeat("f", n/4), "0"))
	say(p, "pid %s's current affinity %s: %s\n", pid, what, all)
	if len(o.args) > 1 {
		say(p, "pid %s's new affinity %s: %s\n", pid, what, strings.TrimPrefix(o.args[0], "0x"))
	}
	return 0
}

func chrt(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+b,batch d,deadline f,fifo i,idle o,other r,rr a,all-tasks m,max p,pid v,verbose R T: P: D:", p.Args)
	switch {
	case bad == "" && o.has("m"):
		put(p, "SCHED_OTHER min/max priority\t: 0/0\nSCHED_FIFO min/max priority\t: 1/99\nSCHED_RR min/max priority\t: 1/99\nSCHED_BATCH min/max priority\t: 0/0\nSCHED_IDLE min/max priority\t: 0/0\nSCHED_DEADLINE min/max priority\t: 0/0\n")
		return 0
	case bad != "" || len(o.args) == 0:
		return fail(p, 1, "bad usage\nTry 'chrt --help' for more information.")
	case o.has("p"):
		pid := o.args[len(o.args)-1]
		if _, ok := process(p, pid); !ok {
			return fail(p, 1, "failed to get pid %s's policy: No such process", clip(pid, 20))
		}
		if len(o.args) == 1 {
			say(p, "pid %s's current scheduling policy: SCHED_OTHER\npid %[1]s's current scheduling priority: 0\n", pid)
		}
		return 0
	case len(o.args) < 2:
		return fail(p, 1, "bad usage\nTry 'chrt --help' for more information.")
	}
	return ranAs(ctx, p, o.args[1:])
}

func choom(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+n:,adjust p:,pid", p.Args)
	if bad != "" {
		return fail(p, 1, "unrecognized option '%s'\nTry 'choom --help' for more information.", clip(bad, 200))
	}
	if v := o.get("p", ""); v != "" {
		if _, ok := process(p, v); !ok {
			return fail(p, 1, "failed to read OOM score value: No such file or directory")
		}
		if o.has("n") {
			say(p, "pid %s's OOM score adjust value changed from 0 to %s\n", v, clip(o.get("n", ""), 10))
			return 0
		}
		say(p, "pid %s's current OOM score: 666\npid %[1]s's current OOM score adjust value: 0\n", v)
		return 0
	}
	if len(o.args) == 0 {
		return fail(p, 1, "no PID or COMMAND specified\nTry 'choom --help' for more information.")
	}
	return ranAs(ctx, p, o.args)
}

func renice(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("n:,priority p,pid g,pgrp u,user", p.Args)
	args := o.args
	level := o.get("n", "")
	if level == "" && len(args) > 0 {
		level, args = args[0], args[1:]
	}
	if n, err := strconv.Atoi(level); bad != "" || err != nil {
		return fail(p, 1, "invalid priority '%s'\nTry 'renice --help' for more information.", clip(level, 100))
	} else if len(args) == 0 {
		return fail(p, 1, "not enough arguments\nTry 'renice --help' for more information.")
	} else {
		status := 0
		for _, a := range args {
			if _, ok := process(p, a); ok {
				say(p, "%s (process ID) old priority 0, new priority %d\n", a, min(19, max(-20, n)))
			} else {
				status = fail(p, 1, "failed to get priority for %s (process ID): No such process", clip(a, 20))
			}
		}
		return status
	}
}

func prlimit(ctx context.Context, p *shell.Proc) int {
	o, _ := getopt("+p:,pid o:,output noheadings raw c,core d,data e,nice f,fsize i,sigpending l,memlock m,rss n,nofile q,msgqueue r,rtprio s,stack t,cpu u,nproc v,as x,locks y,rttime", p.Args)
	if len(o.args) > 0 {
		return ranAs(ctx, p, o.args)
	}
	if strings.Contains(strings.Join(p.Args, " "), "=") {
		return 0
	}
	tasks := strconv.Itoa(p.Deps.Machine.CPUs * 32238)
	const no = "unlimited"
	rows := [][]string{{"RESOURCE", "DESCRIPTION", "SOFT", "HARD", "UNITS"}}
	for _, x := range [][]string{{"v", "AS", "address space limit", no, no, "bytes"}, {"c", "CORE", "max core file size", "0", no, "bytes"}, {"t", "CPU", "CPU time", no, no, "seconds"}, {"d", "DATA", "max data size", no, no, "bytes"},
		{"f", "FSIZE", "max file size", no, no, "bytes"}, {"x", "LOCKS", "max number of file locks held", no, no, "locks"}, {"l", "MEMLOCK", "max locked-in-memory address space", no, no, "bytes"},
		{"q", "MSGQUEUE", "max bytes in POSIX mqueues", "819200", "819200", "bytes"}, {"e", "NICE", "max nice prio allowed to raise", "0", "0", ""}, {"n", "NOFILE", "max number of open files", "1048576", "1048576", "files"},
		{"u", "NPROC", "max number of processes", tasks, tasks, "processes"}, {"m", "RSS", "max resident set size", no, no, "bytes"}, {"r", "RTPRIO", "max real-time priority", "0", "0", ""},
		{"y", "RTTIME", "timeout for real-time tasks", no, no, "microsecs"}, {"i", "SIGPENDING", "max number of pending signals", tasks, tasks, "signals"}, {"s", "STACK", "max stack size", "8388608", no, "bytes"}} {
		if o.has(x[0]) || len(p.Args) == 0 || len(o.seq) == 1 && o.has("p") {
			rows = append(rows, x[1:])
		}
	}
	put(p, table(rows, "llrrl", " "))
	return 0
}

func mountpoint(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("q,quiet d,fs-devno x,devno nofollow", p.Args)
	if bad != "" || len(o.args) != 1 {
		return fail(p, 1, "bad usage\nTry 'mountpoint --help' for more information.")
	}
	r, err := p.FS.Resolve(p.Path(o.args[0]))
	if err != nil {
		if o.has("q") {
			return 1
		}
		return fail(p, 1, "%s: %s", clip(o.args[0], 4096), vfs.Errno(err))
	}
	l := mounts(p)
	i := slices.IndexFunc(l, func(m world.Mount) bool { return m.Target == r })
	switch {
	case i >= 0 && o.has("d"):
		put(p, l[i].Dev+"\n")
	case !o.has("q"):
		say(p, "%s is %s mountpoint\n", o.args[0], pick(i >= 0, "a", "not a"))
	}
	return pick(i >= 0, 0, 32)
}

// mkfifo is also mknod.
func mkfifo(_ context.Context, p *shell.Proc) int {
	const try = "\nTry '%s --help' for more information."
	n := self(p)
	o, bad := getopt("m:,mode Z context:", p.Args)
	if bad != "" {
		return fail(p, 1, "invalid option -- '%s'"+try, clip(strings.TrimLeft(bad, "-"), 200), n)
	}
	mode, chmod := fs.FileMode(0o666&^0o022), false
	if v := o.get("m", ""); v != "" {
		x, err := strconv.ParseUint(v, 8, 12)
		if err != nil && strings.Trim(v, "ugoa=+-rwx,") != "" {
			return fail(p, 1, "invalid mode")
		}
		mode, chmod = pick(err == nil, fs.FileMode(x)&0o777, 0o666), true //nolint:gosec // 12 bits
	}
	add := func(name string, kind fs.FileMode, major, minor int) int {
		name0 := name
		name = p.Path(name)
		err := p.FS.Mknod(name, kind|mode, major, minor)
		if err != nil {
			if n == "mkfifo" {
				return fail(p, 1, "cannot create fifo '%s': %s", clip(name0, 4096), vfs.Errno(err))
			}
			return fail(p, 1, "%s: %s", clip(name0, 4096), vfs.Errno(err))
		}
		if chmod {
			_ = p.FS.Chmod(name, mode)
		}
		return 0
	}
	if n == "mkfifo" && len(o.args) > 0 {
		status := 0
		for _, a := range o.args {
			status = max(status, add(a, fs.ModeNamedPipe, 0, 0))
		}
		return status
	}
	const needs = "\nSpecial files require major and minor device numbers." + try
	switch a := o.args; {
	case len(a) == 0:
		return fail(p, 1, "missing operand"+try, n)
	case len(a) == 1:
		return fail(p, 1, "missing operand after '%s'"+try, clip(a[0], 4096), n)
	case len(a) < 4 && a[1] != "p":
		return fail(p, 1, "missing operand after '%s'"+pick(len(a) == 2, needs, try), clip(a[len(a)-1], 4096), n)
	case a[1] == "p" && len(a) > 2:
		return fail(p, 1, "extra operand '%s'\nFifos do not have major and minor device numbers."+try, clip(a[2], 200), n)
	case a[1] == "p":
		return add(a[0], fs.ModeNamedPipe, 0, 0)
	case a[1] != "b" && a[1] != "c" && a[1] != "u":
		return fail(p, 1, "invalid device type '%s'"+try, clip(a[1], 200), n)
	default:
		major, e1 := strconv.ParseUint(a[2], 0, 12)
		minor, e2 := strconv.ParseUint(a[3], 0, 20)
		if e1 != nil || e2 != nil {
			return fail(p, 1, "invalid %s device number '%s'", pick(e1 != nil, "major", "minor"), clip(pick(e1 != nil, a[2], a[3]), 200))
		}
		return add(a[0], pick(a[1] == "b", fs.ModeDevice, fs.ModeDevice|fs.ModeCharDevice), int(major), int(minor)) //nolint:gosec // 20 bits
	}
}

func link(_ context.Context, p *shell.Proc) int {
	const try = "\nTry 'link --help' for more information."
	switch a := p.Args; {
	case len(a) == 1:
		return fail(p, 1, "missing operand after '%s'"+try, clip(a[0], 4096))
	case len(a) > 2:
		return fail(p, 1, "extra operand '%s'"+try, clip(a[2], 4096))
	default:
		if err := p.FS.Link(p.Path(a[0]), p.Path(a[1])); err != nil {
			return fail(p, 1, "cannot create link '%s' to '%s': %s", clip(a[1], 4096), clip(a[0], 4096), vfs.Errno(err))
		}
		return 0
	}
}

func ldd(_ context.Context, p *shell.Proc) int {
	files := slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return strings.HasPrefix(a, "-") })
	status := 0
	for _, a := range files {
		if len(files) > 1 {
			put(p, a+":\n")
		}
		i, err := p.FS.Stat(p.Path(a))
		switch {
		case err != nil:
			warn(p, "ldd: %s: No such file or directory", clip(pick(strings.Contains(a, "/"), a, "./"+a), 4096))
			status = 1
			continue
		case !strings.HasPrefix(string(i.Data), "\x7fELF") || !strings.Contains(string(i.Data[:min(len(i.Data), 1024)]), "ld-linux"):
			put(p, "\tnot a dynamic executable\n")
			status = 1
			continue
		}
		r := p.Deps.Machine.Seed.Rand(fmt.Sprint("ldd/", p.Now().UnixNano()))
		top := 0x7f0000000000 + uint64(r.IntN(1<<27))<<12                                 //nolint:gosec // not negative
		say(p, "\tlinux-vdso.so.1 (0x%016x)\n", 0x7ffc00000000+uint64(r.IntN(1<<20))<<12) //nolint:gosec // not negative
		at := top
		for _, l := range append(slices.Clone(libraries[path.Base(a)]), "libc.so.6") {
			at -= uint64(60+r.IntN(500)) << 12 //nolint:gosec // not negative
			say(p, "\t%s => /lib/x86_64-linux-gnu/%[1]s (0x%016x)\n", l, at)
		}
		say(p, "\t/lib64/ld-linux-x86-64.so.2 (0x%016x)\n", top)
	}
	return status
}

// libraries are what programs that people look at are linked with, besides the C library.
var libraries = map[string][]string{"ls": {"libselinux.so.1", "libpcre2-8.so.0"}, "bash": {"libtinfo.so.6"}, "sshd": {"libcrypt.so.1", "libaudit.so.1", "libpam.so.0", "libsystemd.so.0", "libcrypto.so.3", "libz.so.1"}, "ssh": {"libselinux.so.1", "libgssapi_krb5.so.2", "libcrypto.so.3", "libz.so.1"},
	"curl": {"libcurl.so.4", "libz.so.1"}, "ps": {"libproc2.so.0", "libsystemd.so.0"}, "top": {"libproc2.so.0", "libtinfo.so.6"}, "sudo": {"libaudit.so.1", "libselinux.so.1", "libutil.so.1"}, "nvidia-smi": {"libpthread.so.0", "libm.so.6", "libdl.so.2", "librt.so.1"}, "python3.12": {"libm.so.6", "libz.so.1", "libexpat.so.1"}, "python3": {"libm.so.6", "libz.so.1", "libexpat.so.1"}}

func ldconfig(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "-p") || slices.Contains(p.Args, "--print-cache") {
		seen := map[string]bool{"libc.so.6": true, "libcuda.so.1": true, "libnvidia-ml.so.1": true}
		for _, l := range libraries {
			for _, x := range l {
				seen[x] = true
			}
		}
		var l []string
		for x := range seen {
			l = append(l, x)
		}
		slices.Sort(l)
		slices.Reverse(l)
		say(p, "%d libs found in cache `/etc/ld.so.cache'\n", len(l))
		for _, x := range l {
			say(p, "\t%s (libc6,x86-64) => /lib/x86_64-linux-gnu/%[1]s\n", x)
		}
		return 0
	}
	if !root(p) {
		warn(p, "/sbin/ldconfig.real: Can't create temporary cache file /etc/ld.so.cache~: Permission denied")
		return 1
	}
	return 0
}

func locale(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 {
		switch p.Args[0] {
		case "-a", "--all-locales":
			put(p, "C\nC.utf8\nen_US.utf8\nPOSIX\n")
		case "charmap":
			put(p, pick(strings.Contains(strings.ToLower(p.Getenv("LANG")), "utf"), "UTF-8\n", "ANSI_X3.4-1968\n"))
		}
		return 0
	}
	lang, all := p.Getenv("LANG"), p.Getenv("LC_ALL")
	put(p, "LANG="+lang+"\nLANGUAGE="+p.Getenv("LANGUAGE")+"\n")
	for _, k := range strings.Fields("CTYPE NUMERIC TIME COLLATE MONETARY MESSAGES PAPER NAME ADDRESS TELEPHONE MEASUREMENT IDENTIFICATION") {
		if v := p.Getenv("LC_" + k); v != "" && all == "" {
			put(p, "LC_"+k+"="+v+"\n")
			continue
		}
		v := pick(all != "", all, lang)
		say(p, "LC_%s=\"%s\"\n", k, pick(v == "", "POSIX", v))
	}
	put(p, "LC_ALL="+all+"\n")
	return 0
}

// choices are the alternatives that a fresh Ubuntu has: name, where it points, the others.
var choices = [][]string{{"awk", "/usr/bin/mawk"}, {"builtins.7.gz", "/usr/share/man/man7/bash-builtins.7.gz"}, {"editor", "/bin/nano", "/bin/ed", "/usr/bin/vim.basic"}, {"iptables", "/usr/sbin/iptables-nft", "/usr/sbin/iptables-legacy"}, {"nc", "/bin/nc.openbsd"}, {"pager", "/usr/bin/less", "/bin/more"}, {"vi", "/usr/bin/vim.basic"}}

func alternatives(_ context.Context, p *shell.Proc) int {
	verb, name := "", ""
	for _, a := range p.Args {
		if strings.HasPrefix(a, "--") {
			verb = a
		} else if name == "" {
			name = a
		}
	}
	i := slices.IndexFunc(choices, func(c []string) bool { return c[0] == name })
	if i < 0 && slices.Contains([]string{"--display", "--query", "--list", "--config", "--set", "--auto", "--remove-all"}, verb) {
		return fail(p, 2, "error: no alternatives for %s", clip(name, 200))
	}
	switch verb {
	case "--get-selections":
		for _, c := range choices {
			say(p, "%-30s %-8s %s\n", c[0], "auto", c[1])
		}
	case "--list":
		put(p, strings.Join(choices[i][1:], "\n")+"\n")
	case "--display":
		say(p, "%s - auto mode\n  link best version is %s\n  link currently points to %[2]s\n  link %[1]s is /usr/bin/%[1]s\n", name, choices[i][1])
		for n, c := range choices[i][1:] {
			say(p, "%s - priority %d\n", c, 40-10*n)
		}
	case "--query":
		say(p, "Name: %s\nLink: /usr/bin/%[1]s\nStatus: auto\nBest: %s\nValue: %[2]s\n", name, choices[i][1])
	case "--config":
		if len(choices[i]) == 2 {
			say(p, "There is only one alternative in link group %s (providing /usr/bin/%[1]s): %s\nNothing to configure.\n", name, choices[i][1])
		}
	default:
		if !root(p) {
			return fail(p, 2, "error: unable to create file '/var/lib/dpkg/alternatives/%s.dpkg-tmp': Permission denied", clip(name, 200))
		}
	}
	return 0
}

func aptMark(_ context.Context, p *shell.Proc) int {
	var held []string
	load(p, "held", &held)
	verb, names := "", []string{}
	for _, a := range p.Args {
		switch {
		case strings.HasPrefix(a, "-"):
		case verb == "":
			verb = a
		default:
			names = append(names, a)
		}
	}
	switch verb {
	case "showhold":
		for _, n := range held {
			put(p, n+"\n")
		}
		return 0
	case "showmanual", "showauto":
		for _, x := range world.Packages(p.Deps.Machine) {
			if strings.HasPrefix(x.Name, "lib") == (verb == "showauto") {
				put(p, x.Name+"\n")
			}
		}
		return 0
	case "hold", "unhold", "auto", "manual":
	default:
		warn(p, "E: Invalid operation %s", clip(verb, 200))
		return 100
	}
	for _, n := range names {
		if !slices.ContainsFunc(world.Packages(p.Deps.Machine), func(x world.Package) bool { return x.Name == n }) && !p.Has(n) {
			warn(p, "E: Unable to locate package %s\nE: No packages found", clip(n, 200))
			return 100
		}
	}
	if !root(p) {
		warn(p, "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?")
		return 100
	}
	for _, n := range names {
		has := slices.Contains(held, n)
		switch {
		case verb == "hold" && has:
			say(p, "%s was already set on hold.\n", n)
		case verb == "hold" && len(held) < 200:
			held = append(held, n)
			say(p, "%s set on hold.\n", n)
		case verb == "unhold" && has:
			held = slices.DeleteFunc(held, func(h string) bool { return h == n })
			say(p, "Canceled hold on %s.\n", n)
		case verb == "unhold":
			say(p, "%s was already not on hold.\n", n)
		case verb == "auto":
			say(p, "%s set to automatically installed.\n", n)
		case verb == "manual":
			say(p, "%s was already set to manually installed.\n", n)
		}
	}
	store(p, "held", held)
	return 0
}

func aptKey(_ context.Context, p *shell.Proc) int {
	warn(p, "Warning: apt-key is deprecated. Manage keyring files in trusted.gpg.d instead (see apt-key(8)).")
	switch p.Args[0] {
	case "add":
		if !root(p) {
			warn(p, "E: This command can only be used by root.")
			return 1
		}
		put(p, "OK\n")
	case "adv":
		put(p, "Executing: /tmp/apt-key-gpghome/gpg.1.sh "+clip(strings.Join(p.Args[1:], " "), 1000)+"\ngpg: keyserver receive failed: No data\n")
		return 2
	case "list", "finger":
		put(p, "/etc/apt/trusted.gpg.d/ubuntu-keyring-2012-cdimage.gpg\n------------------------------------------------------\npub   rsa4096 2012-05-11 [SC]\n      8439 38DF 228D 22F7 B374  2BC0 D94A A3F0 EFE2 1092\nuid           [ unknown] Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>\n\n")
	}
	return 0
}

// getOpt is getopt(1), which old installers read their options with.
func getOpt(_ context.Context, p *shell.Proc) int {
	short, long, name := "", "", "getopt"
	args := p.Args
	rest := false
	for len(args) > 0 && !rest {
		a := args[0]
		args = args[1:]
		v := func() string {
			if _, x, ok := strings.Cut(a, "="); ok {
				return x
			}
			if len(args) == 0 {
				return ""
			}
			x := args[0]
			args = args[1:]
			return x
		}
		switch k, _, _ := strings.Cut(a, "="); k {
		case "-o", "--options":
			short = v()
		case "-l", "--long", "--longoptions":
			long += "," + v()
		case "-n", "--name":
			name = v()
		case "-T", "--test":
			return 4
		case "-a", "-q", "-Q", "-u", "--alternative", "--quiet":
		case "--":
			rest = true
		default:
			if short == "" && !strings.HasPrefix(a, "-") {
				short = a
			} else {
				args = append([]string{a}, args...)
			}
			rest = true
		}
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	var out, operands []string
	status := 0
	needs := func(of, k string) (known, value, maybe bool) {
		for x := range strings.SplitSeq(of, ",") {
			if strings.TrimRight(x, ":") == k && x != "" {
				return true, strings.HasSuffix(x, ":"), strings.HasSuffix(x, "::")
			}
		}
		return false, false, false
	}
	var letters []string
	for i := 0; i < len(short); i++ {
		if short[i] == ':' || short[i] == '+' {
			if len(letters) > 0 && short[i] == ':' {
				letters[len(letters)-1] += ":"
			}
			continue
		}
		letters = append(letters, short[i:i+1])
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			operands = append(operands, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "--"):
			k, v, has := strings.Cut(a[2:], "=")
			known, value, maybe := needs(long, k)
			if !known {
				warn(p, "%s: unrecognized option '--%s'", clip(name, 200), clip(k, 200))
				status = 1
				continue
			}
			out = append(out, "--"+k)
			if value {
				if !has && !maybe {
					if i++; i >= len(args) {
						warn(p, "%s: option '--%s' requires an argument", clip(name, 200), clip(k, 200))
						status = 1
						continue
					}
					v = args[i]
				}
				out = append(out, quote(v))
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				known, value, maybe := needs(strings.Join(letters, ","), a[j:j+1])
				if !known {
					warn(p, "%s: invalid option -- '%s'", clip(name, 200), a[j:j+1])
					status = 1
					continue
				}
				out = append(out, "-"+a[j:j+1])
				if value {
					v := a[j+1:]
					if v == "" && !maybe {
						if i++; i >= len(args) {
							warn(p, "%s: option requires an argument -- '%s'", clip(name, 200), a[j:j+1])
							status = 1
							break
						}
						v = args[i]
					}
					out = append(out, quote(v))
					break
				}
			}
		default:
			operands = append(operands, a)
		}
	}
	out = append(out, "--")
	for _, a := range operands {
		out = append(out, quote(a))
	}
	put(p, " "+strings.Join(out, " ")+"\n")
	return status
}

func runParts(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("test list v,verbose report reverse exit-on-error stdin new-session regex: u:,umask a:,arg", p.Args)
	if bad != "" || len(o.args) == 0 {
		return fail(p, 1, "missing operand\nTry `run-parts --help' for more information.")
	}
	l, err := p.FS.ReadDir(p.Path(o.args[0]))
	if err != nil {
		return fail(p, 1, "failed to open directory %s: %s", clip(o.args[0], 4096), vfs.Errno(err))
	}
	status := 0
	for _, i := range l {
		name := strings.TrimSuffix(o.args[0], "/") + "/" + i.Name
		if strings.ContainsFunc(i.Name, func(r rune) bool {
			return r != '-' && r != '_' && (r < '0' || r > '9' && r < 'A' || r > 'Z' && r < 'a' || r > 'z')
		}) || i.Mode.IsDir() {
			continue
		}
		switch {
		case o.has("list"):
			put(p, name+"\n")
		case i.Mode&0o111 == 0:
		case o.has("test"):
			put(p, name+"\n")
		default:
			if s := p.Exec(ctx, name, o.all("a")...); s != 0 {
				warn(p, "run-parts: %s exited with return code %d", clip(name, 4096), s)
				status = 1
			}
		}
	}
	return status
}

func startStop(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+S,start K,stop T,status H,help x:,exec p:,pidfile n:,name u:,user pid: ppid: a:,startas b,background m,make-pidfile o,oknodo q,quiet t,test v,verbose C,no-close O:,output c:,chuid d:,chdir r:,chroot g:,group N:,nicelevel k:,umask s:,signal R:,retry remove-pidfile", p.Args)
	if bad != "" {
		return fail(p, 3, "unrecognized option '%s'\nTry 'start-stop-daemon --help' for more information.", clip(bad, 200))
	}
	run := pick(o.has("a"), o.get("a", ""), o.get("x", ""))
	var pid int
	if f := o.get("p", ""); f != "" {
		b, _ := p.FS.ReadFile(p.Path(f))
		if x, ok := process(p, strings.TrimSpace(string(b))); ok {
			pid = x.PID
		}
	} else {
		for _, x := range p.Procs.List() {
			if first := append(strings.Fields(x.Args), "")[0]; first != "" && (first == o.get("x", "") || path.Base(first) == o.get("n", "")) {
				pid = x.PID
			}
		}
	}
	switch {
	case o.has("T"):
		return pick(pid > 0, 0, 3)
	case o.has("K"):
		if pid == 0 {
			if !o.has("q") {
				put(p, "No "+pick(run == "", clip(o.get("n", "process"), 200), clip(run, 4096))+" found running; none killed.\n")
			}
			return pick(o.has("o"), 0, 1)
		}
		p.Procs.Kill(pid)
		return 0
	case !o.has("S") || run == "":
		return fail(p, 3, "need one of --start or --stop or --status\nTry 'start-stop-daemon --help' for more information.")
	case pid > 0:
		if !o.has("q") {
			put(p, clip(run, 4096)+" already running.\n")
		}
		return pick(o.has("o"), 0, 1)
	case !exists(p, p.Path(run)):
		return fail(p, 2, "unable to stat %s (No such file or directory)", clip(run, 4096))
	case o.has("t"):
		say(p, "Would start %s %s.\n", clip(run, 4096), clip(strings.Join(o.args, " "), 4096))
		return 0
	}
	q := p
	if u, ok := userOf(p, strings.Split(o.get("c", ""), ":")[0]); ok {
		q = p.As(u)
	}
	if !o.has("b") {
		return q.Exec(ctx, run, o.args...)
	}
	args := strings.Join(append([]string{run}, o.args...), " ")
	background(q, func(ctx context.Context, b *shell.Proc) { b.Exec(ctx, run, o.args...) })
	id := p.PID + 1
	for _, x := range p.Procs.List() {
		if x.Args == args {
			id = x.PID
		}
	}
	if o.has("m") && o.has("p") {
		_ = p.FS.WriteFile(p.Path(o.get("p", "")), []byte(strconv.Itoa(id)+"\n"), 0o644)
	}
	return 0
}

func blockdev(_ context.Context, p *shell.Proc) int {
	dev := p.Args[len(p.Args)-1]
	for _, m := range mounts(p) {
		if m.Source != dev {
			continue
		}
		for _, a := range p.Args[:len(p.Args)-1] {
			v, ok := map[string]int64{"--getsize64": m.Size * 1024, "--getsz": m.Size * 2, "--getsize": m.Size * 2, "--getss": 512, "--getpbsz": 512, "--getbsz": 4096, "--getro": 0, "--getra": 256, "--getalignoff": 0}[a]
			if ok {
				say(p, "%d\n", v)
			}
		}
		return 0
	}
	if !exists(p, p.Path(dev)) {
		return fail(p, 1, "cannot open %s: No such file or directory", clip(dev, 4096))
	}
	return fail(p, 1, "ioctl error on BLKGETSIZE64: Inappropriate ioctl for device")
}

func pmap(_ context.Context, p *shell.Proc) int {
	status := 0
	for _, a := range p.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		x, ok := process(p, a)
		if !ok {
			status = 42
			continue
		}
		n := path.Base(append(strings.Fields(x.Args), "?")[0])
		say(p, "%d:   %s\n", x.PID, x.Args)
		at := uint64(0x5500_0000_0000) + uint64(p.Deps.Machine.Seed.Int("pmap/"+a, 1<<26))<<12 //nolint:gosec // not negative
		text := max(x.RSS/3, 4) &^ 3
		var sum int64
		for i, r := range []struct {
			size       int64
			mode, what string
		}{{text, "r-x--", n}, {24, "r----", n}, {12, "rw---", n}, {max(x.VSZ-text-24-12-1804-132-8, 132) &^ 3, "rw---", "  [ anon ]"}, {1804, "r-x--", "libc.so.6"}, {132, "rw---", "  [ stack ]"}, {8, "r-x--", "  [ anon ]"}} {
			if i == 4 {
				at += 0x2a00_0000_0000
			}
			say(p, "%016x %6dK %s %s\n", at, r.size, r.mode, r.what)
			at += uint64(r.size)<<10 + 0x1000 //nolint:gosec // not negative
			sum += r.size
		}
		say(p, " total %16dK\n", sum)
	}
	return status
}

func pwdx(_ context.Context, p *shell.Proc) int {
	status := 0
	for _, a := range p.Args {
		x, ok := process(p, a)
		switch {
		case !ok:
			warn(p, "%s: No such process", clip(a, 100))
			status = 1
		case x.PID == p.PID || x.PPID == p.PID:
			say(p, "%s: %s\n", a, p.Dir)
		default:
			say(p, "%s: /\n", a)
		}
	}
	return status
}

// iconv changes nothing but what a plain ASCII or Latin-1 reader would lose.
func iconv(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("f:,from-code t:,to-code o:,output l,list c s,silent verbose", p.Args)
	if bad != "" {
		return fail(p, 64, "invalid option -- '%s'\nTry `iconv --help' or `iconv --usage' for more information.", strings.TrimLeft(bad, "-"))
	}
	name := func(k string) string {
		v, _, _ := strings.Cut(strings.ToUpper(o.get(k, "UTF-8")), "//")
		return strings.NewReplacer("-", "", "_", "", "ISO88591", "LATIN1", "USASCII", "ASCII").Replace(v)
	}
	known := []string{"UTF8", "ASCII", "LATIN1", "UTF16", "UTF16LE", "UTF16BE"}
	if o.has("l") {
		put(p, "ASCII//\nISO-8859-1//\nUTF-8//\nUTF-16//\nUTF-16BE//\nUTF-16LE//\n")
		return 0
	}
	for _, k := range []string{"f", "t"} {
		if !slices.Contains(known, name(k)) {
			return fail(p, 1, "conversion %s `%s' is not supported\nTry `iconv --help' or `iconv --usage' for more information.", pick(k == "f", "from", "to"), clip(o.get(k, ""), 100))
		}
	}
	if len(o.args) == 0 {
		o.args = []string{"-"}
	}
	for _, a := range o.args {
		b, err := input(ctx, p, a)
		if err != nil {
			return fail(p, 1, "cannot open input file `%s': %s", clip(a, 4096), vfs.Errno(err))
		}
		out, at := convert(b, name("f"), name("t"), o.has("c"), strings.Contains(strings.ToUpper(o.get("t", "")), "//TRANSLIT"))
		if f := o.get("o", ""); f != "" {
			_ = p.FS.WriteFile(p.Path(f), out, 0o644)
		} else if _, err := p.Stdout.Write(out); err != nil {
			return 1
		}
		if at >= 0 {
			return fail(p, 1, "illegal input sequence at position %d", at)
		}
	}
	return 0
}

// input reads a file, or standard input for "-", up to a limit.
func input(ctx context.Context, p *shell.Proc, name string) ([]byte, error) {
	if name != "-" {
		return p.FS.ReadFile(p.Path(name))
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return shell.ReadAll(ctx, p.Stdin, 8<<20)
}

// convert returns how far it came if there is a character that the other code lacks.
func convert(b []byte, from, to string, drop, similar bool) (out []byte, at int) {
	big := func(c string) bool { return c == "UTF16BE" }
	add := func(r rune) bool {
		switch {
		case to == "UTF8":
			out = append(out, string(r)...)
		case strings.HasPrefix(to, "UTF16"):
			units := []uint16{uint16(r)} //nolint:gosec // split below when it does not fit
			if r > 0xffff {
				units = []uint16{uint16(0xd800 + (r-0x10000)>>10), uint16(0xdc00 + (r-0x10000)&0x3ff)} //nolint:gosec // surrogates
			}
			for _, u := range units {
				out = append(out, pick(big(to), byte(u>>8), byte(u)), pick(big(to), byte(u), byte(u>>8))) //nolint:gosec // halves
			}
		case r < 0x80 || r < 0x100 && to == "LATIN1":
			out = append(out, byte(r)) //nolint:gosec // below 256
		case similar:
			out = append(out, '?')
		default:
			return drop
		}
		return true
	}
	if to == "UTF16" {
		out = append(out, 0xff, 0xfe)
	}
	wide := strings.HasPrefix(from, "UTF16")
	if wide && len(b) > 1 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		if b[0] == 0xfe {
			from = "UTF16BE"
		}
		b = b[2:]
	}
	switch {
	case wide:
		for i := 0; i+1 < len(b); i += 2 {
			u := rune(b[i]) | rune(b[i+1])<<8
			if big(from) {
				u = rune(b[i])<<8 | rune(b[i+1])
			}
			if !add(u) {
				return out, i
			}
		}
	case from == "LATIN1":
		for i, c := range b {
			if !add(rune(c)) {
				return out, i
			}
		}
	default:
		for i, r := range string(b) {
			if (r == 0xfffd && b[i] != 0xef || from == "ASCII" && r > 0x7f) && !drop || !add(r) {
				return out, i
			}
		}
	}
	return out, -1
}

func lslogins(_ context.Context, p *shell.Proc) int {
	rows := [][]string{{"UID", "USER", "PROC", "PWD-LOCK", "PWD-DENY", "LAST-LOGIN", "GECOS"}}
	hist := box.History(p.Deps.Machine, p.FS.Overlay(), p.Now())
	b, _ := rootFS(p).ReadFile("/etc/passwd")
	for l := range strings.Lines(string(b)) {
		f := strings.Split(l, ":")
		if len(f) < 7 || len(rows) > 500 {
			continue
		}
		n, last := 0, ""
		for _, x := range p.Procs.List() {
			if x.User == f[0] {
				n++
			}
		}
		if i := slices.IndexFunc(hist, func(l world.Login) bool { return l.User == f[0] }); i >= 0 {
			at := hist[i].In
			last = pick(p.Now().Sub(at) < 24*time.Hour, at.Format("15:04"), at.Format("Jan02/15:04"))
		}
		rows = append(rows, []string{f[2], f[0], strconv.Itoa(n), "0", "0", last, f[4]})
	}
	put(p, table(rows, "rlrrrrl", " "))
	return 0
}

func runUser(ctx context.Context, p *shell.Proc) int {
	if !root(p) {
		return fail(p, 1, "may not be used by non-root users")
	}
	o, bad := getopt("+u:,user l,login c:,command s:,shell m,preserve-environment g:,group G:,supp-group f,fast P,pty", p.Args)
	name := o.get("u", "")
	if bad != "" || name == "" {
		return p.Exec(ctx, "su", p.Args...)
	}
	u, ok := p.LookupUser(name)
	switch {
	case !ok:
		return fail(p, 1, "user %s does not exist or the user entry does not contain all the required fields", clip(name, 200))
	case len(o.args) == 0:
		return fail(p, 1, "no command was specified")
	}
	return p.As(u).Exec(ctx, o.args[0], o.args[1:]...)
}

func fstrim(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all A,fstab o:,offset l:,length m:,minimum v,verbose n,dry-run quiet-unsupported I:,listed-in", p.Args)
	if bad != "" {
		return fail(p, 1, "unrecognized option '%s'\nTry 'fstrim --help' for more information.", clip(bad, 200))
	}
	done := 0
	for _, m := range mounts(p) {
		if strings.HasPrefix(m.Source, "/dev/") && m.Size > 0 && (o.has("a", "A") || slices.Contains(o.args, m.Target)) {
			if !root(p) {
				return fail(p, 1, "%s: FITRIM ioctl failed: Operation not permitted", m.Target)
			}
			done++
			if o.has("v") {
				say(p, "%s: %s (%d bytes) trimmed on %s\n", m.Target, human(m.Avail<<9)+"iB", m.Avail<<9, m.Source)
			}
		}
	}
	if done == 0 && len(o.args) > 0 {
		return fail(p, 1, "%s: %s", clip(o.args[0], 4096), pick(exists(p, p.Path(o.args[0])), "not a directory", "No such file or directory"))
	}
	return 0
}

// zipped are gzip's scripts around other programs.
func zipped(ctx context.Context, p *shell.Proc) int {
	n := self(p)
	var opts, files []string
	pattern := false
	for _, a := range p.Args {
		if strings.HasPrefix(a, "-") && len(a) > 1 || strings.HasSuffix(n, "grep") && !pattern {
			pattern = pattern || !strings.HasPrefix(a, "-")
			opts = append(opts, a)
			continue
		}
		files = append(files, a)
	}
	q := func(a ...string) string { return box.Quote(a) }
	plain := func(f string) string { return "<(gzip -cdfq -- " + q(f) + ")" }
	switch n {
	case "uncompress":
		return p.Exec(ctx, "gunzip", p.Args...)
	case "zcmp", "zdiff":
		if len(files) != 2 {
			if len(files) != 1 {
				return fail(p, 2, "missing operand")
			}
			files = append(files, strings.TrimSuffix(files[0], ".gz"))
		}
		return p.Exec(ctx, "bash", "-c", pick(n == "zcmp", "cmp ", "diff ")+q(opts...)+" "+plain(files[0])+" "+plain(files[1]))
	case "zless", "zmore":
		return p.Exec(ctx, "bash", "-c", "gzip -cdfq -- "+q(files...)+" | "+n[1:])
	}
	grep := map[string]string{"zgrep": "grep", "zegrep": "grep -E", "zfgrep": "grep -F"}[n]
	if len(files) == 0 {
		return p.Exec(ctx, "bash", "-c", "gzip -cdfq | "+grep+" "+q(opts...))
	}
	status := 1
	for _, f := range files {
		label := ""
		if len(files) > 1 && !slices.Contains(opts, "-h") {
			label = " -H --label=" + q(f)
		}
		if s := p.Exec(ctx, "bash", "-c", "gzip -cdfq -- "+q(f)+" | "+grep+label+" "+q(opts...)); s != 1 {
			status = pick(status == 1, s, max(s, status))
		}
	}
	return status
}
