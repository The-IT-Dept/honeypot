package sys

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/rxsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
)

func init() {
	bin(dmesg, "dmesg")
	bin(journalctl, "journalctl")
	sbin(lsmod, "lsmod")
	sbin(modprobe, "modprobe", "insmod", "rmmod", "modinfo", "depmod")
	sbin(sysctl, "sysctl")
}

func dmesg(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("T,ctime H,human w,follow W,follow-new c,read-clear C,clear n:,console-level l:,level f:,facility x,decode r,raw k,kernel u,userspace t,notime e,reltime L P,nopager S d s: h,help V,version color time-format: D E", p.Args)
	switch {
	case bad != "":
		return fail(p, 1, "%s '%s'\nTry 'dmesg --help' for more information.", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
	case !root(p):
		return fail(p, 1, "read kernel buffer failed: Operation not permitted")
	}
	var cleared int64 // when, in nanoseconds
	load(p, "dmesg", &cleared)
	m := p.Deps.Machine
	from := time.Unix(0, cleared).Sub(m.Boot).Seconds()
	print := func(l []world.KernelLine) bool {
		for _, l := range l {
			if l.At < from || o.has("l") && !slices.ContainsFunc(strings.Split(o.get("l", ""), ","), func(s string) bool { return levelOf(s) == cmp.Or(l.Level, usual) }) {
				continue
			}
			head := fmt.Sprintf("[%12.6f] ", l.At)
			switch {
			case o.has("t"):
				head = ""
			case o.has("T"):
				head = "[" + m.Boot.Add(time.Duration(l.At*float64(time.Second))).UTC().Format("Mon Jan _2 15:04:05 2006") + "] "
			}
			if !put(p, head+l.Text+"\n") {
				return false
			}
		}
		return true
	}
	if !o.has("C", "W", "u", "n") && !print(box.Dmesg(m, p.FS.Overlay())) {
		return 1
	}
	seen := p.Now()
	if l := world.Starved(p.FS.Overlay()); len(l) > 0 && l[len(l)-1].At.Add(world.OOMTakes).After(seen) {
		seen = l[len(l)-1].At.Add(world.OOMTakes)
	}
	if o.has("C", "c") {
		store(p, "dmesg", seen.UnixNano())
	}
	for o.has("w", "W") && p.Sleep(ctx, 5*time.Second) {
		var l []world.OOM
		for _, x := range world.Starved(p.FS.Overlay()) {
			if x.At.After(seen) {
				l, seen = append(l, x), x.At
			}
		}
		if !print(world.OOMLog(m, l)) {
			return 1
		}
	}
	return 0
}

// usual is the level of what says none: information.
const usual = 6

// levelOf is the number of a level of syslog's, or 7 for what is none.
func levelOf(s string) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	i := slices.IndexFunc([]string{"emerg", "alert", "crit", "err", "warn", "notice", "info"}, func(l string) bool { return s == l || s == l+"ing" || s == l+"or" })
	return pick(i < 0, 7, i)
}

// since reads journalctl's times: "2026-12-24 03:00:00", "today", "yesterday", "-1h", "1 hour ago".
func since(s string, now time.Time) (time.Time, bool) {
	now = now.UTC()
	day := now.Truncate(24 * time.Hour)
	switch s = strings.TrimSpace(s); s {
	case "now":
		return now, true
	case "today":
		return day, true
	case "yesterday":
		return day.Add(-24 * time.Hour), true
	}
	for _, f := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02", time.RFC3339} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	if t, err := time.Parse("15:04:05", s); err == nil {
		return day.Add(t.Sub(t.Truncate(24 * time.Hour))), true
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "-"), " ago")
	n := strings.TrimLeft(s, "0123456789")
	v, err := strconv.Atoi(s[:len(s)-len(n)])
	unit := map[string]time.Duration{"s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second, "m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute, "h": time.Hour, "hour": time.Hour, "hours": time.Hour, "d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour, "w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour}[strings.TrimSpace(n)]
	if err != nil || unit == 0 || v > 100000 {
		return time.Time{}, false
	}
	return now.Add(-time.Duration(v) * unit), true
}

// journal is the machine's log with what the source did.
func journal(p *shell.Proc, from, to time.Time) []world.LogLine {
	box.Settle(p.FS.Overlay(), p.Procs)
	return box.Journal(p.Deps.Machine, p.FS.Overlay(), from, to)
}

func journalctl(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args { // -n takes its number only when attached or a number follows
		if (a == "-n" || a == "--lines") && (i+1 >= len(args) || strings.HasPrefix(args[i+1], "-")) {
			args[i] = "-n10"
		}
	}
	args = slices.DeleteFunc(args, func(a string) bool { return strings.HasPrefix(a, "--boot=") || a == "-b0" || a == "-b-0" })
	o, bad := getopt("u:,unit f,follow n:,lines k,dmesg b,boot S:,since U:,until p:,priority r,reverse o:,output no-pager x,catalog e,pager-end a,all q,quiet g:,grep t:,identifier disk-usage rotate vacuum-time: vacuum-size: vacuum-files: flush sync list-boots no-hostname utc user system l,full D: m F: N version h,help", args)
	if bad != "" {
		return fail(p, 1, "%s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
	}
	m, now := p.Deps.Machine, p.Now()
	host := hostName(p)
	switch {
	case o.has("version"):
		put(p, "systemd 255 (255.4-1ubuntu8.12)\n+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified\n")
		return 0
	case o.has("disk-usage"):
		put(p, "Archived and active journals take up 3.8G in the file system.\n")
		return 0
	case o.has("list-boots"):
		put(p, "IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n")
		boot := func(n int, m *identity.Machine, last time.Time) {
			const day = "Mon 2006-01-02 15:04:05 MST"
			say(p, "%3d %s %s %s\n", n, strings.ReplaceAll(world.Sysctls(m)["kernel.random.boot_id"], "-", ""), m.Boot.UTC().Format(day), last.UTC().Format(day))
		}
		if m.Again() {
			boot(-1, m.StartedAgain(m.First, m.First), m.Down.Add(time.Second))
		}
		boot(0, m, now)
		return 0
	case o.has("rotate", "vacuum-time", "vacuum-size", "vacuum-files", "flush", "sync"):
		if !root(p) {
			warn(p, "Failed to rotate journal: Interactive authentication required.")
			return 1
		}
		if o.has("vacuum-time", "vacuum-size", "vacuum-files") {
			dir := "/var/log/journal/" + m.MachineID
			warn(p, "Vacuuming done, freed 0B of archived journals from %s.\nVacuuming done, freed 3.7G of archived journals from %s.", dir, "/run/log/journal")
			store(p, "journal", now.Unix())
		}
		return 0
	}
	from, to := now.Add(-48*time.Hour), now
	var cut int64
	if load(p, "journal", &cut); cut > 0 {
		from = time.Unix(cut, 0)
	}
	for k, t := range map[string]*time.Time{"S": &from, "U": &to} {
		if v := o.get(k, ""); v != "" {
			x, ok := since(v, now)
			if !ok {
				return fail(p, 1, "Failed to parse timestamp: %s", clip(v, 200))
			}
			*t = x
		}
	}
	var re *regexp.Regexp
	if g := o.get("g", ""); g != "" {
		var err error
		if re, err = rxsize.Compile("(?i)" + clip(g, 1024)); err != nil {
			return fail(p, 1, "Bad pattern \"%s\"", clip(g, 200))
		}
	}
	units := o.all("u")
	for i, u := range units {
		if units[i] = strings.TrimSuffix(u, ".service"); units[i] == "sshd" {
			units[i] = "ssh"
		}
	}
	keep := func(l world.LogLine) bool {
		return (len(units) == 0 || slices.Contains(units, l.Unit)) && (!o.has("t") || slices.Contains(o.all("t"), l.Prog)) && (re == nil || re.MatchString(l.Text)) && !o.has("k") && (!o.has("p") || cmp.Or(l.Level, usual) <= levelOf(o.get("p", "")))
	}
	show := func(l world.LogLine) bool {
		prog := l.Prog
		if _, text, ok := strings.Cut(l.Text, "] "); ok && prog == "kernel" && l.Unit == "kernel" { // the time is only for rsyslog's files
			l.Text = text
		}
		if l.PID > 0 {
			prog += fmt.Sprintf("[%d]", l.PID)
		}
		h := pick(o.has("no-hostname"), "", host+" ")
		switch o.get("o", "short") {
		case "cat":
			return put(p, l.Text+"\n")
		case "json":
			return say(p, "{\"__REALTIME_TIMESTAMP\":\"%d\",\"_HOSTNAME\":%q,\"SYSLOG_IDENTIFIER\":%q,\"_PID\":\"%d\",\"_SYSTEMD_UNIT\":%q,\"MESSAGE\":%q}\n", l.At.UnixMicro(), host, l.Prog, l.PID, l.Unit+".service", l.Text)
		case "short-iso":
			return put(p, l.At.UTC().Format("2006-01-02T15:04:05-07:00 ")+h+prog+": "+l.Text+"\n")
		}
		return put(p, l.At.UTC().Format("Jan 02 15:04:05 ")+h+prog+": "+l.Text+"\n")
	}
	var l []world.LogLine
	if o.has("k") {
		for _, x := range box.Dmesg(m, p.FS.Overlay()) {
			if o.has("p") && cmp.Or(x.Level, usual) > levelOf(o.get("p", "")) || re != nil && !re.MatchString(x.Text) {
				continue
			}
			l = append(l, world.LogLine{At: m.Boot.Add(time.Duration(x.At * float64(time.Second))), Prog: "kernel", Text: x.Text})
		}
	} else {
		for _, x := range journal(p, from, to) {
			if keep(x) {
				l = append(l, x)
			}
		}
	}
	n := len(l)
	if o.has("n") && o.get("n", "") != "all" {
		n = min(n, o.num("n", 10, 0, 1<<30))
	} else if o.has("f") {
		n = min(n, 10)
	} else if o.has("e") {
		n = min(n, 1000)
	}
	l = l[len(l)-n:]
	if o.has("r") {
		slices.Reverse(l)
	}
	if len(l) == 0 && !o.has("f") {
		put(p, "-- No entries --\n")
	}
	if !root(p) && !slices.Contains(p.User.Groups, "adm") && !slices.Contains(p.User.Groups, "sudo") && !o.has("q") {
		warn(p, "Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n      Pass -q to turn off this notice.\nNo journal files were opened due to insufficient permissions.")
		return 1
	}
	for _, x := range l {
		if !show(x) {
			return 1
		}
	}
	for last := now; o.has("f") && p.Sleep(ctx, 5*time.Second); {
		next := p.Now()
		for _, x := range journal(p, last.Add(time.Nanosecond), next) {
			if keep(x) && !show(x) {
				return 1
			}
		}
		last = next
	}
	return 0
}

// modules is the list of loaded modules with the attacker's changes.
type moduleState struct{ Added, Gone []string }

func modules(p *shell.Proc) []world.Module {
	var st moduleState
	load(p, "modules", &st)
	var l []world.Module
	for _, n := range slices.Backward(st.Added) {
		if slices.ContainsFunc(world.Modules(p.Deps.Machine), func(m world.Module) bool { return m.Name == n }) {
			continue
		}
		l = append(l, world.Module{Name: n, Size: 12288 + len(n)*4096})
	}
	return append(l, slices.DeleteFunc(world.Modules(p.Deps.Machine), func(m world.Module) bool { return slices.Contains(st.Gone, m.Name) })...)
}

func lsmod(_ context.Context, p *shell.Proc) int {
	put(p, "Module                  Size  Used by\n")
	for _, m := range modules(p) {
		if !say(p, "%-19s %8d  %d%s\n", m.Name, m.Size, m.Uses, pick(m.By == "", "", " "+m.By)) {
			return 1
		}
	}
	return 0
}

// loadable are the modules an Ubuntu kernel has besides those already in use.
var loadable = regexp.MustCompile(`^(msr|cpuid|loop|tun|tap|dummy|veth|macvlan|ipvlan|vxlan|geneve|wireguard|vfio(_pci|_iommu_type1)?|br_netfilter|dm_[a-z_]+|ip_vs[a-z_]*|ip_gre|ipip|sit|nbd|zram|nf[a-z0-9_]+|xt_[a-zA-Z0-9_]+|ipt_[A-Z]+|iptable_[a-z]+|ip6table[a-z_]*|cifs|fuse|btrfs|xfs|squashfs|nfsd|uinput|bonding|8021q|sch_[a-z]+|cls_[a-z]+|tcp_bbr|nvme_(tcp|rdma|fabrics)|ib_ipoib|gdrdrv|watchdog|softdog|usb_storage|uas|algif_[a-z]+|af_[a-z]+)$`)

func modprobe(_ context.Context, p *shell.Proc) int {
	name := self(p)
	args := p.Args
	o, bad := getopt("a,all r,remove f,force n,dry-run v,verbose q,quiet s,syslog show-depends resolve-alias c w F: V,version", args)
	kernel := p.Deps.Machine.Versions.Kernel
	switch {
	case bad != "":
		return fail(p, 1, "%s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimLeft(bad, "-"))
	case name == "depmod":
		return 0
	case o.has("c"):
		put(p, "blacklist nouveau\nblacklist evbug\nblacklist pcspkr\noptions nvidia NVreg_EnableGpuFirmware=1\n# End of configuration files. Dumping indexes now:\n")
		return 0
	case len(o.args) == 0:
		return fail(p, 1, "ERROR: missing parameters. See -h.")
	}
	mod := strings.ReplaceAll(strings.TrimSuffix(path.Base(o.args[0]), ".ko"), "-", "_")
	i := slices.IndexFunc(modules(p), func(m world.Module) bool { return m.Name == mod })
	if name == "modinfo" {
		if i < 0 && !loadable.MatchString(mod) {
			warn(p, "modinfo: ERROR: Module %s not found.", clip(mod, 200))
			return 1
		}
		say(p, "filename:       /lib/modules/%s/%s/%s.ko%s\n", kernel, pick(strings.HasPrefix(mod, "nvidia"), "updates/dkms", "kernel/drivers"), mod, pick(strings.HasPrefix(mod, "nvidia"), "", ".zst"))
		if strings.HasPrefix(mod, "nvidia") {
			say(p, "version:        %s\nlicense:        Dual MIT/GPL\nsupported:      external\n", p.Deps.Machine.Versions.Driver)
		} else {
			put(p, "license:        GPL\n")
		}
		say(p, "name:           %s\nretpoline:      Y\nvermagic:       %s SMP preempt mod_unload modversions \n", mod, kernel)
		return 0
	}
	if !root(p) {
		if name == "rmmod" || o.has("r") {
			return fail(p, 1, "ERROR: could not remove '%s': Operation not permitted\nrmmod: ERROR: could not remove module %[1]s: Operation not permitted", clip(mod, 200))
		}
		return fail(p, 1, "ERROR: could not insert '%s': Operation not permitted", clip(mod, 200))
	}
	var st moduleState
	load(p, "modules", &st)
	if name == "rmmod" || o.has("r") {
		switch {
		case i < 0 && name == "rmmod":
			return fail(p, 1, "ERROR: Module %s is not currently loaded", clip(mod, 200))
		case i < 0:
			return fail(p, 1, "FATAL: Module %s not found.", clip(mod, 200))
		}
		if m := modules(p)[i]; m.Uses > 0 && name == "rmmod" {
			return fail(p, 1, "ERROR: Module %s is in use%s", mod, pick(m.By == "", "", " by: "+strings.ReplaceAll(m.By, ",", " ")))
		} else if m.Uses > 0 {
			return fail(p, 1, "FATAL: Module %s is in use.", mod)
		}
		if n := slices.Index(st.Added, mod); n >= 0 {
			st.Added = slices.Delete(st.Added, n, n+1)
		} else {
			st.Gone = append(st.Gone, mod)
		}
		store(p, "modules", st)
		return 0
	}
	if name == "insmod" {
		b, err := p.FS.ReadFile(p.Path(o.args[0]))
		switch {
		case err != nil:
			return fail(p, 1, "ERROR: could not load module %s: No such file or directory", clip(o.args[0], 4096))
		case !bytes.HasPrefix(b, []byte("\x7fELF")):
			return fail(p, 1, "ERROR: could not insert module %s: Invalid module format", clip(o.args[0], 4096))
		case i >= 0:
			return fail(p, 1, "ERROR: could not insert module %s: File exists", clip(o.args[0], 4096))
		}
		tag(p, "rootkit")
	} else if i < 0 && !loadable.MatchString(mod) {
		if o.has("q") {
			return 1
		}
		return fail(p, 1, "FATAL: Module %s not found in directory /lib/modules/%s", clip(o.args[0], 200), kernel)
	}
	record(p, event.Event{Kind: Module, File: clip(o.args[0], 4096), Command: typed(p)})
	if _, err := p.FS.Stat(world.NoIPoIB(p.Deps.Machine)); err == nil && mod == "ib_ipoib" && name == "modprobe" && !o.has("n") {
		return fail(p, 1, "ERROR: ../libkmod/libkmod-module.c:1084 command_do() Error running install command '/bin/false' for module ib_ipoib: retcode 1\nmodprobe: ERROR: could not insert 'ib_ipoib': Invalid argument")
	}
	if i < 0 && !o.has("n") && len(st.Added) < 64 {
		st.Added = append(st.Added, clip(mod, 55))
		store(p, "modules", st)
	}
	return 0
}

func sysctl(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all A X w,write p,load n,values N,names q,quiet e,ignore b r:,pattern system d h V", p.Args)
	if bad != "" {
		return fail(p, 1, "%s '%s'\n\nUsage:\n sysctl [options] [variable[=value] ...]", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimLeft(bad, "-"))
	}
	file := func(k string) string { return "/proc/sys/" + strings.ReplaceAll(k, ".", "/") }
	print := func(k, v string) bool {
		switch {
		case o.has("n"):
			return put(p, v+"\n")
		case o.has("N"):
			return put(p, k+"\n")
		}
		return put(p, k+" = "+v+"\n")
	}
	status := 0
	one := func(k string) {
		k = strings.ReplaceAll(k, "/", ".")
		b, err := p.FS.ReadFile(file(k))
		if err != nil {
			if !o.has("e") {
				warn(p, "sysctl: cannot stat %s: No such file or directory", clip(file(k), 4096))
				status = 1
			}
			return
		}
		print(k, strings.TrimSuffix(string(b), "\n"))
	}
	set := func(k, v string) {
		k = strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(k), "-"), "/", ".")
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, err := p.FS.Stat(file(k)); err != nil {
			if !o.has("e") {
				warn(p, "sysctl: cannot stat %s: No such file or directory", clip(file(k), 4096))
				status = 1
			}
			return
		}
		if err := p.FS.WriteFile(file(k), []byte(clip(v, 4096)+"\n"), 0o644); err != nil {
			warn(p, "sysctl: permission denied on key '%s'", clip(k, 400))
			status = 1
			return
		}
		if !o.has("q") {
			print(k, v)
		}
	}
	apply := func(name string) {
		b, err := p.FS.ReadFile(name)
		if err != nil {
			warn(p, "sysctl: cannot open \"%s\": No such file or directory", clip(name, 4096))
			status = 1
			return
		}
		for i, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l == "" || l[0] == '#' || l[0] == ';' || i > 2000 {
				continue
			}
			if k, v, ok := strings.Cut(l, "="); ok {
				set(k, v)
			}
		}
	}
	switch {
	case o.has("system"):
		for _, d := range []string{"/usr/lib/sysctl.d", "/etc/sysctl.d"} {
			l, _ := p.FS.ReadDir(d)
			for _, x := range l {
				if strings.HasSuffix(x.Name, ".conf") && x.Mode&fs.ModeSymlink == 0 {
					put(p, "* Applying "+d+"/"+x.Name+" ...\n")
					apply(d + "/" + x.Name)
				}
			}
		}
		put(p, "* Applying /etc/sysctl.conf ...\n")
		apply("/etc/sysctl.conf")
	case o.has("p"):
		if len(o.args) == 0 {
			o.args = []string{"/etc/sysctl.conf"}
		}
		for _, a := range o.args {
			apply(p.Path(a))
		}
	case o.has("a", "A", "X"):
		keys := make([]string, 0, 100)
		for k := range world.Sysctls(p.Deps.Machine) {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var re *regexp.Regexp
		if r := o.get("r", ""); r != "" {
			var err error
			if re, err = rxsize.Compile(clip(r, 1024)); err != nil {
				return fail(p, 1, "invalid pattern")
			}
		}
		for _, k := range keys {
			if re == nil || re.MatchString(k) {
				one(k)
			}
		}
	case len(o.args) == 0:
		return fail(p, 1, "no variables specified\nTry `sysctl --help' for more information.")
	default:
		for _, a := range o.args {
			if k, v, ok := strings.Cut(a, "="); ok {
				set(k, v)
			} else if o.has("w") {
				warn(p, "sysctl: \"%s\" must be of the form name=value", clip(a, 200))
				status = 1
			} else {
				one(a)
			}
		}
	}
	return status
}
