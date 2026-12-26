package sys

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(lscpu, "lscpu")
	bin(nproc, "nproc")
	bin(getconf, "getconf")
	bin(uname, "uname")
	bin(func(_ context.Context, p *shell.Proc) int { put(p, "x86_64\n"); return 0 }, "arch")
	bin(hostname, "hostname")
	bin(hostnamectl, "hostnamectl")
	bin(timedatectl, "timedatectl")
	bin(localectl, "localectl")
	bin(loginctl, "loginctl")
	bin(lsbRelease, "lsb_release")
	bin(detectVirt, "systemd-detect-virt")
	bin(uptime, "uptime")
	bin(free, "free")
	bin(who, "w", "who")
	bin(last, "last", "lastlog")
	bin(lastb, "lastb")
	bin(numactl, "numactl")
	bin(nvsm, "nvsm")
}

// hostName is the current name: the machine's, unless the attacker changed it.
func hostName(p *shell.Proc) string {
	if p.Deps.Node != "" { // which the file has no say in
		return p.Deps.Node
	}
	b, err := rootFS(p).ReadFile("/etc/hostname")
	if n := strings.TrimSpace(string(b)); err == nil && n != "" {
		return clip(n, 64)
	}
	return p.Deps.Machine.Hostname
}

func lscpu(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all b,online B,bytes c,offline e,extended p,parse J,json x,hex y,physical s: V,version h,help output-all C,caches", slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool {
		return strings.HasPrefix(a, "-p=") || strings.HasPrefix(a, "-e=") || strings.HasPrefix(a, "--parse=") || strings.HasPrefix(a, "--extended=")
	}))
	if bad != "" {
		warn(p, "lscpu: unrecognized option '%s'\nTry 'lscpu --help' for more information.", bad)
		return 1
	}
	m := p.Deps.Machine
	c := world.CPUOf(m)
	table := func(short string) (string, bool) { // -p or -e, perhaps with a list of columns
		for _, a := range p.Args {
			if strings.HasPrefix(a, short+"=") {
				return strings.ToUpper(a[3:]), true
			}
		}
		return "", o.has(short[1:])
	}
	if cols, ok := table("-p"); ok {
		if cols == "" {
			cols = "CPU,CORE,SOCKET,NODE,,L1D,L1I,L2,L3"
		}
		names := strings.Split(cols, ",")
		names = names[:min(len(names), 32)]
		say(p, "# The following is the parsable format, which can be fed to other\n# programs. Each different item in every column has an unique ID\n# starting usually from zero.\n# %s\n", strings.NewReplacer("CORE", "Core", "SOCKET", "Socket", "NODE", "Node", "L1D", "L1d", "L1I", "L1i").Replace(strings.Join(names, ",")))
		for n := range m.CPUs {
			s, core, _ := world.Topology(m, n)
			id := core + s*c.CoresPerSocket
			v := map[string]string{"CPU": strconv.Itoa(n), "CORE": strconv.Itoa(id), "SOCKET": strconv.Itoa(s), "NODE": strconv.Itoa(s), "L1D": strconv.Itoa(id), "L1I": strconv.Itoa(id), "L2": strconv.Itoa(id), "L3": strconv.Itoa(s), "ONLINE": "Y"}
			row := make([]string, len(names))
			for i, k := range names {
				row[i] = v[k]
			}
			if !put(p, strings.Join(row, ",")+"\n") {
				return 1
			}
		}
		return 0
	}
	if _, ok := table("-e"); ok {
		put(p, "CPU NODE SOCKET CORE L1d:L1i:L2:L3 ONLINE    MAXMHZ   MINMHZ       MHZ\n")
		for n := range m.CPUs {
			s, core, _ := world.Topology(m, n)
			id := core + s*c.CoresPerSocket
			if !say(p, "%3d %4d %6d %4d %-14s %6s %9s %8s %9.4f\n", n, s, s, id, fmt.Sprintf("%d:%d:%d:%d", id, id, id, s), "yes", c.MaxMHz, "800.0000", telemetry.CPUMHz(m, n, p.Now())) {
				return 1
			}
		}
		return 0
	}
	rows := [][2]string{{"Architecture", "x86_64"}, {"  CPU op-mode(s)", "32-bit, 64-bit"}, {"  Address sizes", "52 bits physical, 57 bits virtual"}, {"  Byte Order", "Little Endian"}, {"CPU(s)", strconv.Itoa(m.CPUs)}, {"  On-line CPU(s) list", fmt.Sprintf("0-%d", m.CPUs-1)},
		{"Vendor ID", "GenuineIntel"}, {"  Model name", m.CPUModel}, {"    CPU family", strconv.Itoa(c.Family)}, {"    Model", strconv.Itoa(c.Model)}, {"    Thread(s) per core", "2"}, {"    Core(s) per socket", strconv.Itoa(c.CoresPerSocket)}, {"    Socket(s)", "2"}, {"    Stepping", strconv.Itoa(c.Stepping)},
		{"    CPU(s) scaling MHz", fmt.Sprintf("%d%%", 22+p.Now().Second()%4)}, {"    CPU max MHz", c.MaxMHz}, {"    CPU min MHz", "800.0000"}, {"    BogoMIPS", c.BogoMIPS}, {"    Flags", c.Flags},
		{"Virtualization features", ""}, {"  Virtualization", "VT-x"}, {"Caches (sum of all)", ""}, {"  L1d", c.L1d}, {"  L1i", c.L1i}, {"  L2", c.L2}, {"  L3", c.L3}, {"NUMA", ""}, {"  NUMA node(s)", "2"}, {"  NUMA node0 CPU(s)", world.NodeCPUs(m, 0)}, {"  NUMA node1 CPU(s)", world.NodeCPUs(m, 1)}, {"Vulnerabilities", ""}}
	for _, v := range world.Vulnerabilities(m) {
		name := strings.ReplaceAll(v[0], "_", " ")
		rows = append(rows, [2]string{"  " + strings.ToUpper(name[:1]) + name[1:], v[1]})
	}
	if o.has("J") {
		var l []string
		for _, r := range rows {
			l = append(l, fmt.Sprintf("      {\n         \"field\": \"%s:\",\n         \"data\": \"%s\"\n      }", strings.TrimSpace(r[0]), r[1]))
		}
		put(p, "{\n   \"lscpu\": [\n"+strings.Join(l, ",\n")+"\n   ]\n}\n")
		return 0
	}
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-41s%s\n", r[0]+":", r[1])
	}
	put(p, b.String())
	return 0
}

func nproc(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("all ignore: help version", p.Args)
	if bad != "" || len(o.args) > 0 {
		if bad == "" {
			warn(p, "nproc: extra operand '%s'", clip(o.args[0], 200))
		} else {
			warn(p, "nproc: unrecognized option '%s'", bad)
		}
		warn(p, "Try 'nproc --help' for more information.")
		return 1
	}
	n := p.Deps.Machine.CPUs
	if v, err := strconv.Atoi(p.Getenv("OMP_NUM_THREADS")); err == nil && v > 0 && !o.has("all") {
		n = min(v, n)
	}
	say(p, "%d\n", max(1, n-o.num("ignore", 0, 0, 1<<20)))
	return 0
}

func getconf(_ context.Context, p *shell.Proc) int {
	mem := memoryAt(p, p.Now())
	n := strconv.Itoa(p.Deps.Machine.CPUs)
	v := map[string]string{"_NPROCESSORS_ONLN": n, "_NPROCESSORS_CONF": n, "NPROCESSORS_ONLN": n, "PAGE_SIZE": "4096", "PAGESIZE": "4096", "_PHYS_PAGES": strconv.FormatInt(mem.Total/4, 10), "_AVPHYS_PAGES": strconv.FormatInt(mem.Free/4, 10),
		"LONG_BIT": "64", "WORD_BIT": "32", "CLK_TCK": "100", "ARG_MAX": "2097152", "OPEN_MAX": "1024", "CHILD_MAX": strconv.FormatInt(telemetry.TaskLimit(p.Deps.Machine), 10), "HOST_NAME_MAX": "64", "GNU_LIBC_VERSION": "glibc 2.39", "GNU_LIBPTHREAD_VERSION": "NPTL 2.39", "PATH": "/bin:/usr/bin", "NAME_MAX": "255", "PATH_MAX": "4096"}
	switch {
	case len(p.Args) == 0:
		warn(p, "Usage: getconf [-v specification] variable_name [pathname]\n       getconf -a [pathname]")
		return 2
	case p.Args[0] == "-a":
		for _, k := range []string{"ARG_MAX", "CHILD_MAX", "CLK_TCK", "GNU_LIBC_VERSION", "HOST_NAME_MAX", "LONG_BIT", "NAME_MAX", "OPEN_MAX", "PAGESIZE", "PATH_MAX", "_NPROCESSORS_CONF", "_NPROCESSORS_ONLN", "_PHYS_PAGES", "_AVPHYS_PAGES"} {
			say(p, "%-35s%s\n", k, v[k])
		}
		return 0
	}
	x, ok := v[p.Args[0]]
	if !ok {
		warn(p, "getconf: Unrecognized variable `%s'", clip(p.Args[0], 200))
		return 2
	}
	put(p, x+"\n")
	return 0
}

func uname(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("a,all s,kernel-name n,nodename r,kernel-release v,kernel-version m,machine p,processor i,hardware-platform o,operating-system help version", p.Args)
	switch {
	case bad != "":
		if strings.HasPrefix(bad, "--") {
			warn(p, "uname: unrecognized option '%s'", bad)
		} else {
			warn(p, "uname: invalid option -- '%s'", bad[1:])
		}
		warn(p, "Try 'uname --help' for more information.")
		return 1
	case len(o.args) > 0:
		warn(p, "uname: extra operand '%s'\nTry 'uname --help' for more information.", clip(o.args[0], 200))
		return 1
	case o.has("help"):
		put(p, "Usage: uname [OPTION]...\nPrint certain system information.  With no OPTION, same as -s.\n\n  -a, --all                print all information, in the following order,\n                             except omit -p and -i if unknown:\n  -s, --kernel-name        print the kernel name\n  -n, --nodename           print the network node hostname\n  -r, --kernel-release     print the kernel release\n  -v, --kernel-version     print the kernel version\n  -m, --machine            print the machine hardware name\n  -p, --processor          print the processor type (non-portable)\n  -i, --hardware-platform  print the hardware platform (non-portable)\n  -o, --operating-system   print the operating system\n      --help        display this help and exit\n      --version     output version information and exit\n\nGNU coreutils online help: <https://www.gnu.org/software/coreutils/>\nReport any translation bugs to <https://translationproject.org/team/>\nFull documentation <https://www.gnu.org/software/coreutils/uname>\nor available locally via: info '(coreutils) uname invocation'\n")
		return 0
	case o.has("version"):
		put(p, "uname (GNU coreutils) 9.4\nCopyright (C) 2023 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie.\n")
		return 0
	}
	var out []string
	for _, x := range [][2]string{{"s", "Linux"}, {"n", hostName(p)}, {"r", p.Deps.Machine.Versions.Kernel}, {"v", world.KernelBuild}, {"m", "x86_64"}, {"p", "x86_64"}, {"i", "x86_64"}, {"o", "GNU/Linux"}} {
		if o.has("a", x[0]) || len(o.seq) == 0 && x[0] == "s" {
			out = append(out, x[1])
		}
	}
	put(p, strings.Join(out, " ")+"\n")
	return 0
}

func hostname(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "a,alias A,all-fqdns b d,domain f,fqdn,long F:,file i,ip-address I,all-ip-addresses s,short y,yp,nis V,version h,help")
	if !ok {
		return 1
	}
	m, n := p.Deps.Machine, hostName(p)
	switch {
	case o.has("I"):
		for _, x := range nics(p) {
			if x.Addr.IsValid() {
				put(p, x.Addr.Addr().String()+" ")
			}
		}
		put(p, "\n")
	case o.has("i"):
		a, ok := lookup(p, n)
		if !ok {
			return fail(p, 1, "Name or service not known")
		}
		put(p, a.String()+"\n")
	case o.has("f", "A"):
		put(p, n+"."+m.Domain+"\n")
	case o.has("d"):
		put(p, m.Domain+"\n")
	case o.has("s"):
		h, _, _ := strings.Cut(n, ".")
		put(p, h+"\n")
	case o.has("y"):
		return fail(p, 1, "Local domain name not set")
	case o.has("V"):
		put(p, "hostname 3.23\n")
	case len(o.args) > 0:
		return setHostname(p, o.args[0], "hostname: you must be root to change the host name")
	default:
		put(p, n+"\n")
	}
	return 0
}

func setHostname(p *shell.Proc, name, denied string) int {
	if !root(p) {
		warn(p, "%s", denied)
		return 1
	}
	if name == "" || len(name) > 64 || strings.ContainsFunc(name, func(r rune) bool {
		return r != '-' && r != '.' && (r < '0' || r > '9' && r < 'A' || r > 'Z' && r < 'a' || r > 'z')
	}) {
		return fail(p, 1, "the specified hostname is invalid")
	}
	_ = p.FS.WriteFile("/etc/hostname", []byte(name+"\n"), 0o644)
	return 0
}

func hostnamectl(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	fw := world.FirmwareOf(m)
	if len(p.Args) > 1 && (p.Args[0] == "set-hostname" || p.Args[0] == "hostname") {
		return setHostname(p, p.Args[1], "Could not set pretty hostname: Interactive authentication required.")
	}
	day, _ := time.Parse("01/02/2006", fw.BIOSDate)
	say(p, " Static hostname: %s\n       Icon name: computer-server\n         Chassis: server 🖳\n      Machine ID: %s\n         Boot ID: %s\nOperating System: Ubuntu %s LTS\n          Kernel: Linux %s\n    Architecture: x86-64\n Hardware Vendor: %s\n  Hardware Model: %s\nFirmware Version: %s\n   Firmware Date: %s\n    Firmware Age: %s\n",
		hostName(p), m.MachineID, strings.ReplaceAll(world.Sysctls(m)["kernel.random.boot_id"], "-", ""), m.Versions.Ubuntu, m.Versions.Kernel, fw.Vendor, fw.Product, fw.BIOS, day.Format("Mon 2006-01-02"), age(p.Now().Sub(day)))
	return 0
}

// age is a duration as systemd writes a long one: "3month 1w 2d".
func age(d time.Duration) string {
	days := max(1, int(d.Hours()/24))
	var l []string
	for _, u := range []struct {
		n    int
		name string
	}{{365, "y"}, {30, "month"}, {7, "w"}, {1, "d"}} {
		if n := days / u.n; n > 0 {
			l = append(l, strconv.Itoa(n)+u.name)
			days -= n * u.n
		}
	}
	return strings.Join(l, " ")
}

func timedatectl(_ context.Context, p *shell.Proc) int {
	now := p.Now().UTC()
	if len(p.Args) > 0 && strings.HasPrefix(p.Args[0], "set-") {
		if !root(p) {
			warn(p, "Failed to set time zone: Interactive authentication required.")
			return 1
		}
		return 0
	}
	say(p, "               Local time: %s\n           Universal time: %s\n                 RTC time: %s\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n",
		now.Format("Mon 2006-01-02 15:04:05 MST"), now.Format("Mon 2006-01-02 15:04:05 MST"), now.Format("Mon 2006-01-02 15:04:05"))
	return 0
}

func localectl(_ context.Context, p *shell.Proc) int {
	put(p, "System Locale: LANG=en_US.UTF-8\n    VC Keymap: us\n   X11 Layout: us\n    X11 Model: pc105\n")
	return 0
}

func loginctl(_ context.Context, p *shell.Proc) int {
	var in []box.Visit
	for _, v := range box.Visits(p.FS.Overlay()) {
		if v.Open() && !v.Again {
			in = append(in, v)
		}
	}
	switch {
	case len(p.Args) > 0 && p.Args[0] == "list-users":
		say(p, "%4s %-8s %-6s %s\n", "UID", "USER", "LINGER", "STATE")
		seen := map[int]bool{}
		for _, v := range in {
			if !seen[v.UID] {
				seen[v.UID] = true
				say(p, "%4d %-8s %-6s %s\n", v.UID, v.User, "no", "active")
			}
		}
		say(p, "\n%d users listed.\n", len(seen))
	case len(p.Args) > 0 && (p.Args[0] == "enable-linger" || p.Args[0] == "disable-linger" || p.Args[0] == "kill-session" || p.Args[0] == "terminate-session"):
	default:
		w := 4
		for _, v := range in {
			w = max(w, len(v.User))
		}
		say(p, "SESSION  UID %-*s SEAT TTY   STATE  IDLE SINCE\n", w, "USER")
		for _, v := range in {
			say(p, "%7d %4d %-*s -    %-5s active no   -\n", v.ID, v.UID, w, v.User, pick(v.TTY == "", "-", v.TTY))
		}
		say(p, "\n%d sessions listed.\n", len(in))
	}
	return 0
}

func lsbRelease(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "v,version i,id d,description r,release c,codename a,all s,short h,help")
	if !ok {
		return 2
	}
	warn(p, "No LSB modules are available.")
	for _, x := range [][3]string{{"i", "Distributor ID", "Ubuntu"}, {"d", "Description", "Ubuntu " + p.Deps.Machine.Versions.Ubuntu + " LTS"}, {"r", "Release", "24.04"}, {"c", "Codename", "noble"}} {
		if o.has("a", x[0]) {
			put(p, pick(o.has("s"), x[2]+"\n", x[1]+":\t"+x[2]+"\n"))
		}
	}
	return 0
}

func detectVirt(_ context.Context, p *shell.Proc) int {
	if !slices.Contains(p.Args, "-q") && !slices.Contains(p.Args, "--quiet") {
		put(p, "none\n")
	}
	return 1
}

// upText is the middle of uptime's line: "16 days, 12:46".
func upText(d time.Duration) string {
	days, h, mi := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	s := ""
	if days > 0 {
		s = fmt.Sprintf("%d day%s, ", days, plural(days, "", "s"))
	}
	if h == 0 {
		return s + fmt.Sprintf("%d min", mi)
	}
	return s + fmt.Sprintf("%2d:%02d", h, mi)
}

// upLine is the first line of uptime, w and top.
func upLine(p *shell.Proc) string {
	l := loadOf(p)
	users := len(logins(p))
	return fmt.Sprintf("%s up %s, %2d user%s,  load average: %.2f, %.2f, %.2f", p.Now().UTC().Format("15:04:05"), upText(p.Deps.Machine.Uptime(p.Now())), users, pick(users > 1, "s", ""), l[0], l[1], l[2])
}

func uptime(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "p,pretty s,since h,help V,version")
	m := p.Deps.Machine
	switch {
	case !ok:
		return 1
	case o.has("V"):
		put(p, "uptime from procps-ng 4.0.4\n")
	case o.has("h"):
		put(p, "\nUsage:\n uptime [options]\n\nOptions:\n -p, --pretty   show uptime in pretty format\n -h, --help     display this help and exit\n -s, --since    system up since\n -V, --version  output version information and exit\n\nFor more details see uptime(1).\n")
	case o.has("s"):
		put(p, m.Boot.UTC().Format("2006-01-02 15:04:05")+"\n")
	case o.has("p"):
		d := m.Uptime(p.Now())
		var l []string
		for _, u := range []struct {
			n    int
			name string
		}{{int(d.Hours()) / 24 / 7, "week"}, {int(d.Hours()) / 24 % 7, "day"}, {int(d.Hours()) % 24, "hour"}, {int(d.Minutes()) % 60, "minute"}} {
			if u.n > 0 {
				l = append(l, fmt.Sprintf("%d %s%s", u.n, u.name, plural(u.n, "", "s")))
			}
		}
		put(p, "up "+strings.Join(l, ", ")+"\n")
	default:
		put(p, " "+upLine(p)+"\n")
	}
	return 0
}

const wUsage = "\nUsage:\n w [options] [user]\n\nShows who is logged in and what they do.\n\nFor more details see w(1).\n"

const freeUsage = "\nUsage:\n free [options]\n\nShows how much memory there is and what it is used for.\n\nFor more details see free(1).\n"

func free(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("b,bytes k,kibi m,mebi g,gibi kilo mega giga tera tebi peta pebi h,human si l,lohi L,line t,total v,committed s:,seconds c:,count w,wide help V,version", p.Args)
	if bad != "" {
		warn(p, "free: %s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
		_, _ = io.WriteString(p.Stderr, usage(p, freeUsage))
		return 1
	}
	if o.has("help") {
		put(p, usage(p, freeUsage))
		return 0
	}
	if o.has("V") {
		put(p, "free from procps-ng 4.0.4\n")
		return 0
	}
	si := o.has("si")
	div := int64(1024) // of bytes
	for k, v := range map[string]int64{"b": 1, "k": 1024, "m": 1 << 20, "g": 1 << 30, "tebi": 1 << 40, "pebi": 1 << 50, "kilo": 1e3, "mega": 1e6, "giga": 1e9, "tera": 1e12, "peta": 1e15} {
		if o.has(k) {
			div = v
			if si {
				div = map[int64]int64{1 << 10: 1e3, 1 << 20: 1e6, 1 << 30: 1e9, 1 << 40: 1e12, 1 << 50: 1e15}[v]
				div = max(div, 1)
			}
		}
	}
	show := func(kb int64) string {
		if !o.has("h") {
			return strconv.FormatInt(kb*1024/div, 10)
		}
		return freeHuman(kb*1024, si)
	}
	count := 1
	if o.has("s") {
		count = 1 << 30
	}
	count = o.num("c", count, 1, 1<<30)
	secs, err := strconv.ParseFloat(o.get("s", "1"), 64)
	if err != nil || !(secs > 0) {
		warn(p, "free: seconds argument failed: '%s': Invalid argument", clip(o.get("s", ""), 100))
		return 1
	}
	for i := range count {
		x := memoryAt(p, p.Now())
		if i > 0 {
			put(p, "\n")
		}
		wide := o.has("w")
		var b strings.Builder
		row := func(name string, v ...string) {
			fmt.Fprintf(&b, "%-9s", name)
			for _, s := range v {
				fmt.Fprintf(&b, "%11s ", s)
			}
			s := strings.TrimSuffix(b.String(), " ")
			b.Reset()
			put(p, s+"\n")
		}
		if wide {
			row("", "total", "used", "free", "shared", "buffers", "cache", "available")
			row("Mem:", show(x.Total), show(x.Used()), show(x.Free), show(x.Shmem), show(x.Buffers), show(x.Cached+x.SReclaimable), show(x.Available))
		} else {
			row("", "total", "used", "free", "shared", "buff/cache", "available")
			row("Mem:", show(x.Total), show(x.Used()), show(x.Free), show(x.Shmem), show(x.BuffCache()), show(x.Available))
		}
		if o.has("l") {
			row("Low:", show(x.Total), show(x.Used()), show(x.Free))
			row("High:", show(0), show(0), show(0))
		}
		row("Swap:", show(0), show(0), show(0))
		if o.has("t") {
			row("Total:", show(x.Total), show(x.Used()), show(x.Free))
		}
		if i+1 < count && !p.Sleep(ctx, time.Duration(min(secs, 3600)*float64(time.Second))) {
			return 130
		}
	}
	return 0
}

// freeHuman is free -h's rounding: at most four characters and a unit such as Gi.
func freeHuman(n int64, si bool) string {
	base, suffix := 1024.0, "i"
	if si {
		base, suffix = 1000, ""
	}
	if n < 1000 {
		return fmt.Sprintf("%dB", n)
	}
	v := float64(n)
	for _, u := range "KMGTP" {
		v /= base
		if v < 9.95 {
			return fmt.Sprintf("%.1f%c%s", v, u, suffix)
		}
		if v < 999.5 {
			return fmt.Sprintf("%d%c%s", int64(v), u, suffix)
		}
	}
	return "~"
}

func source(p *shell.Proc) string {
	if p.Sess == nil || !p.Sess.Src.IsValid() {
		return "-"
	}
	return p.Sess.Src.Addr().String()
}

// logins are the source's logins that are still there. Nobody else is in: a second person would be somebody to look
// for.
func logins(p *shell.Proc) []box.Visit {
	return slices.DeleteFunc(box.Visits(p.FS.Overlay()), func(v box.Visit) bool { return !v.Open() || v.Again || v.Method == box.Window })
}

// seated are those with a terminal, which is what utmp knows of.
func seated(p *shell.Proc) []box.Visit {
	return slices.DeleteFunc(box.Visits(p.FS.Overlay()), func(v box.Visit) bool { return !v.Open() || v.TTY == "" })
}

// wLine is a login as w has it. The w of Ubuntu 24.04 asks logind, which has the logins without a terminal too, and does
// not know the terminal of one over ssh. So it is told of sshd's process, and calls it idle since /dev was last read,
// which is when the machine started.
func wLine(p *shell.Proc, v box.Visit, o *opts) string {
	now := p.Now()
	tty, idle, spent, what := "", now.Sub(p.Deps.Machine.Boot), fmt.Sprintf("  0.0%ds", 2+v.PID%4), "sshd: "+v.User+pick(v.User == "root", "@"+pick(v.TTY == "", "notty", v.TTY), " [priv]")
	if v.Method == "telnet" || v.Method == box.Serial { // login has told it of the terminal
		tty, idle, spent, what = v.TTY, 0, "  0.00s", typed(p)
		if v.TTY != p.TTY {
			idle, what = now.Sub(v.In), "-bash"
		}
	}
	since := pick(now.Sub(v.In) < 12*time.Hour, v.In.Format("15:04"), v.In.Format("Mon15"))
	if o.has("p") {
		what = fmt.Sprintf("%d/%d %s", v.PID, v.PID, what)
	}
	l := fmt.Sprintf("%-8s %-8s ", clip(v.User, 8), tty)
	if !o.has("f") {
		l += fmt.Sprintf("%-16s", clip(cmpOr(v.From, "-"), 16))
	}
	if o.has("s") {
		return l + away(idle) + " " + what
	}
	return l + fmt.Sprintf(" %s  %s  0.00s%s %s", since, away(idle), spent, what)
}

func who(_ context.Context, p *shell.Proc) int {
	m, in := p.Deps.Machine, seated(p)
	if self(p) == "w" {
		o, bad := getopt("h,no-header u,no-current s,short f,from o,old-style i,ip-addr p,pids V,version help", p.Args)
		switch {
		case bad != "":
			warn(p, "w: %s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimPrefix(bad, pick(strings.HasPrefix(bad, "--"), "", "-")))
			_, _ = io.WriteString(p.Stderr, usage(p, wUsage))
			return 1
		case o.has("help"):
			put(p, usage(p, wUsage))
			return 0
		case o.has("V"):
			put(p, "w from procps-ng 4.0.4\n")
			return 0
		}
		if !o.has("h") {
			put(p, " "+upLine(p)+"\nUSER     TTY      "+pick(o.has("f"), "", "FROM            ")+pick(o.has("s"), "   IDLE WHAT\n", " LOGIN@   IDLE   JCPU   PCPU  WHAT\n"))
		}
		for _, v := range slices.Backward(logins(p)) {
			if len(o.args) == 0 || o.args[0] == v.User {
				put(p, wLine(p, v, o)+"\n")
			}
		}
		return 0
	}
	o, ok := parse(p, "a,all b,boot d,dead H,heading l,login lookup m p q,count r,runlevel s,short t u,users T,w,mesg help version")
	if !ok {
		return 1
	}
	if o.has("q") {
		var l []string
		for _, v := range in {
			l = append(l, v.User)
		}
		say(p, "%s\n# users=%d\n", strings.Join(l, " "), len(l))
		return 0
	}
	if o.has("H") {
		put(p, "NAME     LINE         TIME             COMMENT\n")
	}
	if o.has("a", "b") {
		say(p, "        %s %-12s %s\n", pick(o.has("a"), "  ", ""), "system boot", m.Boot.UTC().Format("2006-01-02 15:04"))
	}
	if o.has("a", "r") {
		say(p, "        %s %-12s %s\n", pick(o.has("a"), "  ", ""), "run-level 5", m.Boot.Add(38*time.Second).UTC().Format("2006-01-02 15:04"))
	}
	for _, v := range in {
		if (!o.has("b", "r") || o.has("a")) && (!o.has("m") && len(o.args) != 2 || v.TTY == p.TTY) {
			say(p, "%-8s %-12s %s%s\n", v.User, v.TTY, v.In.Format("2006-01-02 15:04"), pick(v.From == "", "", " ("+v.From+")"))
		}
	}
	return 0
}

// away is w's idle time from a minute up: "4:13m" is really minutes and seconds for it.
func away(d time.Duration) string {
	switch s := int(d.Seconds()); {
	case s >= 48*3600:
		return fmt.Sprintf(" %2ddays", s/86400)
	case s >= 3600:
		return fmt.Sprintf(" %2d:%02dm", s/3600, s%3600/60)
	case s > 60:
		return fmt.Sprintf(" %2d:%02d ", s/60, s%60)
	default:
		return fmt.Sprintf(" %2d.%02ds", s, int(d.Milliseconds()/10)%100)
	}
}

// named reports whether a line of /etc/passwd is of the user with a name or a number.
func named(line, who string) bool {
	f := strings.SplitN(line, ":", 4)
	return len(f) == 4 && (f[0] == who || f[2] == who)
}

func last(_ context.Context, p *shell.Proc) int {
	m, now := p.Deps.Machine, p.Now()
	file := "/var/log/" + pick(self(p) == "lastlog", "lastlog", "wtmp")
	since, err := cleared(p, file)
	if err != nil {
		return fail(p, 1, "cannot open %s: No such file or directory", file)
	}
	hist := slices.DeleteFunc(box.History(m, p.FS.Overlay(), now), func(l world.Login) bool { return l.In.Before(since) })
	if self(p) == "lastlog" {
		o, ok := parse(p, "b:,before C,clear R:,root S,set t:,time u:,user h,help")
		if !ok {
			return 1
		}
		b, _ := rootFS(p).ReadFile("/etc/passwd")
		who := o.get("u", "")
		if who != "" && !slices.ContainsFunc(strings.Split(string(b), "\n"), func(l string) bool { return named(l, who) }) {
			warn(p, "lastlog: Unknown user or range: %s", clip(who, 200))
			return 1
		}
		if n := o.num("t", 0, 0, 1<<16); o.has("t") {
			hist = slices.DeleteFunc(hist, func(l world.Login) bool { return now.Sub(l.In) > time.Duration(n)*24*time.Hour })
		}
		put(p, "Username         Port     From                                       Latest\n")
		for l := range strings.Lines(string(b)) {
			name, _, _ := strings.Cut(l, ":")
			if who != "" && !named(l, who) || o.has("t") && !slices.ContainsFunc(hist, func(h world.Login) bool { return h.User == name }) {
				continue
			}
			at := "**Never logged in**"
			port, from := "", ""
			for _, h := range hist {
				if h.User == name {
					at, port, from = h.In.UTC().Format("Mon Jan _2 15:04:05 -0700 2006"), h.TTY, h.From
					break
				}
			}
			say(p, "%-16s %-8s %-41s %s\n", name, port, from, at)
		}
		return 0
	}
	args := slices.Clone(p.Args)
	for i, a := range args { // last -5
		if n, err := strconv.Atoi(strings.TrimPrefix(a, "-")); err == nil && len(a) > 1 && a[0] == '-' {
			args[i] = "-n" + strconv.Itoa(n)
		}
	}
	o, bad := getopt("a,hostlast d,dns f:,file F,fulltimes i,ip n:,limit p:,present R,nohostname s:,since t:,until w,fullnames x,system h,help V,version time-format:", args)
	if bad != "" {
		warn(p, "last: invalid option -- '%s'\nTry 'last --help' for more information.", strings.TrimLeft(bad, "-"))
		return 1
	}
	left := o.num("n", 1<<20, 0, 1<<20)
	full := o.has("F")
	const long = "Mon Jan _2 15:04:05 2006"
	want := func(user, tty string) bool {
		return len(o.args) == 0 || slices.Contains(o.args, user) || slices.Contains(o.args, tty)
	}
	row := func(user, tty, from, in, rest string) {
		if left > 0 && want(user, tty) {
			if o.has("R") {
				say(p, "%-8s %-12s %s %s\n", clip(user, 8), clip(tty, 12), in, rest)
			} else if o.has("a") {
				say(p, "%-8s %-12s %s %s    %s\n", clip(user, 8), clip(tty, 12), in, rest, from)
			} else {
				say(p, "%-8s %-12s %-16s %s %s\n", clip(user, 8), clip(tty, 12), clip(from, 16), in, rest)
			}
			left--
		}
	}
	span := func(l world.Login) string {
		if l.Out.IsZero() {
			return "  still logged in"
		}
		d := l.Out.Sub(l.In)
		t := fmt.Sprintf("(%02d:%02d)", int(d.Hours())%24, int(d.Minutes())%60)
		if d >= 24*time.Hour {
			t = fmt.Sprintf("(%d+%s", int(d.Hours())/24, t[1:])
		}
		return pick(full, "- "+l.Out.UTC().Format(long)+"  "+t, "- "+l.Out.UTC().Format("15:04")+"  "+t)
	}
	when := func(t time.Time) string { return t.UTC().Format(pick(full, long, "Mon Jan _2 15:04")) }
	boots := []world.Login{{In: m.Boot}} // newest first, like the rest
	if m.Again() {
		boots = append(boots, world.Login{In: m.First, Out: m.Boot.Add(-world.RestartTook)})
	}
	booted := func(before time.Time) {
		for len(boots) > 0 && before.Before(boots[0].In) {
			row("reboot", "system boot", clip(m.Versions.Kernel, 16), when(boots[0].In), pick(boots[0].Out.IsZero(), "  still running", span(boots[0])))
			boots = boots[1:]
		}
	}
	for _, l := range hist {
		booted(l.In)
		row(l.User, l.TTY, l.From, when(l.In), span(l))
	}
	booted(since)
	if since.IsZero() {
		since = m.Installed.Add(53 * time.Minute)
	} else if len(hist) > 0 {
		since = hist[len(hist)-1].In
	}
	say(p, "\nwtmp begins %s\n", since.UTC().Format(long))
	return 0
}

// cleared is when the attacker emptied or rewrote one of the files that logins are kept in: what was before is gone.
// Zero if it is as it was.
func cleared(p *shell.Proc, file string) (time.Time, error) {
	i, err := rootFS(p).Stat(file)
	if err != nil || i.Gen != nil {
		return time.Time{}, err
	}
	return i.MTime, nil
}

// lastb lists the logins that failed.
func lastb(_ context.Context, p *shell.Proc) int {
	if !root(p) {
		warn(p, "lastb: cannot open /var/log/btmp: Permission denied")
		return 1
	}
	o, bad := getopt("a d f: F i n:,limit R w x", p.Args)
	if bad != "" {
		return 1
	}
	m := p.Deps.Machine
	since, err := cleared(p, "/var/log/btmp")
	if err != nil {
		return fail(p, 1, "cannot open /var/log/btmp: No such file or directory")
	}
	l := world.Failures(m, p.Now())
	for _, v := range box.Failures(p.FS.Overlay()) {
		l = slices.Insert(l, 0, world.Login{User: v.User, TTY: pick(v.Method == "telnet", "pts/0", "ssh:notty"), From: v.From, In: v.In})
	}
	l = slices.DeleteFunc(l, func(x world.Login) bool { return x.In.Before(since) })
	slices.SortStableFunc(l, func(a, b world.Login) int { return b.In.Compare(a.In) })
	for _, x := range l[:min(len(l), o.num("n", len(l), 0, len(l)))] {
		say(p, "%-8s %-12s %-16s %s - %s  (00:00)\n", clip(x.User, 8), x.TTY, clip(x.From, 16), x.In.UTC().Format("Mon Jan _2 15:04"), x.In.UTC().Format("15:04"))
	}
	say(p, "\nbtmp begins %s\n", pick(since.IsZero(), world.BtmpBegins(m, p.Now()), since).UTC().Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func numactl(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	o, bad := getopt("+H,hardware s,show N:,cpunodebind m:,membind C:,physcpubind i:,interleave l,localalloc a,all", p.Args)
	switch {
	case bad == "" && o.has("H"):
		x := memoryAt(p, p.Now())
		put(p, "available: 2 nodes (0-1)\n")
		for n := range 2 {
			var l []string
			for c := range m.CPUs {
				if s, _, _ := world.Topology(m, c); s == n {
					l = append(l, strconv.Itoa(c))
				}
			}
			say(p, "node %d cpus: %s\nnode %d size: %d MB\nnode %d free: %d MB\n", n, strings.Join(l, " "), n, x.Total/2048, n, x.Free/2048+int64(n)*8122)
		}
		put(p, "node distances:\nnode   0   1 \n  0:  10  21 \n  1:  21  10 \n")
		return 0
	case bad == "" && len(o.args) > 0:
		return p.Exec(ctx, o.args[0], o.args[1:]...)
	case bad == "" && o.has("s"):
		put(p, "policy: default\npreferred node: current\ncpubind: 0 1 \nnodebind: 0 1 \nmembind: 0 1 \n")
		return 0
	}
	warn(p, "usage: numactl [--all | -a] [--interleave= | -i <nodes>] [--cpunodebind= | -N <nodes>] [--membind= | -m <nodes>] command args ...\n       numactl [--show | -s]\n       numactl [--hardware | -H]")
	return 1
}

func nvsm(ctx context.Context, p *shell.Proc) int {
	if !root(p) {
		put(p, "nvsm: this command must be run as root\n")
		return 1
	}
	if !pause(ctx, p, time.Second) {
		return 130
	}
	m := p.Deps.Machine
	switch strings.Join(p.Args, " ") {
	case "show alerts":
		put(p, "/systems/localhost/alerts\nProperties:\n    status_health = OK\n    total_count = 0\nTargets:\n\nVerbs:\n    cd\n    show\n")
	case "show health":
		put(p, "Info\n----\nTimestamp: "+p.Now().UTC().Format("Mon Jan _2 15:04:05 2006 -0700")+"\nVersion: 26.06.03\nSerial Number: "+m.Serial+"\n\nChecks\n------\n")
		for _, c := range []string{"Verify installed DIMM memory sticks", "Number of logical CPU cores [" + strconv.Itoa(m.CPUs) + "]", "Check Health of all NVMe drives", "Verify installed GPU's", "Verify GPU link speed and width", "Verify InfiniBand controllers", "Verify NVSwitch controllers", "Status of the RAID volumes", "DCGMI Diag Level 1"} {
			say(p, "%s%s Healthy\n", c, strings.Repeat(".", max(2, 70-len(c))))
		}
		put(p, "\nHealth Summary\n--------------\n9 out of 9 checks are healthy\nOverall system status is healthy\n")
	default:
		put(p, "/systems/localhost\nProperties:\n    status_health = OK\n    product_name = "+m.Model+"\n    serial_number = "+m.Serial+"\nTargets:\n    alerts\n    fans\n    gpus\n    memory\n    networkadapters\n    power\n    processors\n    storage\n    temperature\nVerbs:\n    cd\n    show\n")
	}
	return 0
}
