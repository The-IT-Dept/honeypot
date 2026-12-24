package embedded

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Host is what a device's programs say about it, besides what they read in its /proc.
type Host struct {
	Toybox    bool // the programs are Android's, not BusyBox's
	Disks     []Disk
	Nets      []Net
	Listen    []netip.AddrPort
	Processes []shell.Process
	Modules   []string // "name size users"
	Uname     Uname
	Dmesg     string
}

// Uname is what uname tells.
type Uname struct{ Node, Release, Version, Machine string }

// Disk is a line of df, in KiB.
type Disk struct {
	Dev, At    string
	Size, Used int64
}

// Net is a network interface. The first with a gateway has the default route.
type Net struct {
	Name, MAC string
	Addr      netip.Prefix
	Gateway   netip.Addr
	RX, TX    int64 // bytes a day
}

// arp is what the kernel knows of the neighbours.
func (h *Host) arp(_ context.Context, p *shell.Proc) int {
	for _, n := range h.Nets {
		if n.Gateway.IsValid() {
			say(p, "? (%s) at %s [ether]  on %s\n", n.Gateway, gateway(p), n.Name)
		}
	}
	return 0
}

func gateway(p *shell.Proc) string { return p.Deps.Machine.Seed.MAC("embedded/gw", "50:c7:bf") }

// programs are the commands that describe the device.
func (v *Device) programs() map[string]shell.Command {
	h := &v.Host
	all := map[string]shell.Command{"arp": h.arp, "df": h.df, "free": h.free, "mount": h.mount, "umount": h.mount, "ip": h.ip, "ifconfig": h.ifconfig,
		"route": h.route, "netstat": h.netstat, "uptime": h.uptime, "top": h.top, "uname": h.uname, "hostname": h.hostname, "lsmod": h.lsmod,
		"dmesg": h.dmesg, "reboot": reboot, "poweroff": reboot, "halt": reboot, "insmod": h.module, "rmmod": h.module, "busybox": v.busybox}
	return all
}

func say(p *shell.Proc, format string, a ...any) { _, _ = fmt.Fprintf(p.Stdout, format, a...) }

func warn(p *shell.Proc, format string, a ...any) int {
	_, _ = fmt.Fprintf(p.Stderr, format+"\n", a...)
	return 1
}

// flags are the single letters of all options.
func flags(p *shell.Proc) string {
	s := ""
	for _, a := range p.Args {
		if len(a) > 1 && a[0] == '-' {
			s += a[1:]
		}
	}
	return s
}

func words(p *shell.Proc) (l []string) {
	for _, a := range p.Args {
		if !strings.HasPrefix(a, "-") {
			l = append(l, a)
		}
	}
	return l
}

// human is a size as df -h shows it: with one decimal below ten in Android, always in BusyBox.
func (h *Host) human(kib int64) string {
	if kib == 0 {
		return "0"
	}
	f, u := float64(kib), 0
	for ; f >= 1024 && u < 3; u++ {
		f /= 1024
	}
	if h.Toybox && f >= 10 {
		return fmt.Sprintf("%.0f%c", f, "KMGT"[u])
	}
	return fmt.Sprintf("%.1f%c", f, "KMGT"[u])
}

func (h *Host) df(_ context.Context, p *shell.Proc) int {
	human := strings.Contains(flags(p), "h")
	size := func(n int64) string {
		if human {
			return h.human(n)
		}
		return strconv.FormatInt(n, 10)
	}
	rows := [][]string{{"Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"}}
	if human {
		rows[0][1] = "Size"
	}
	if human && h.Toybox {
		rows[0][3] = "Avail"
	}
	disks := h.Disks
	if at := words(p); len(at) > 0 {
		disks = nil
		for _, a := range at {
			if _, err := p.FS.Stat(p.Path(a)); err != nil {
				return warn(p, "df: %s: %s", a, vfs.Errno(err))
			}
			disks = append(disks, h.disk(p.Path(a)))
		}
	}
	for _, d := range disks {
		used := int64(0)
		if d.Size > 0 {
			used = (d.Used*100 + d.Size - 1) / d.Size
		}
		rows = append(rows, []string{d.Dev, size(d.Size), size(d.Used), size(d.Size - d.Used), fmt.Sprint(used, "%"), d.At})
	}
	if !h.Toybox {
		for _, r := range rows {
			say(p, "%-20s %9s %9s %9s %4s %s\n", r[0], r[1], r[2], r[3], r[4], r[5])
		}
		return 0
	}
	wide := make([]int, 5)
	for _, r := range rows {
		for i := range wide {
			wide[i] = max(wide[i], len(r[i]))
		}
	}
	for _, r := range rows {
		say(p, "%-*s %*s %*s %*s %*s %s\n", wide[0], r[0], wide[1], r[1], wide[2], r[2], wide[3], r[3], wide[4], r[4], r[5])
	}
	return 0
}

// disk finds the file system that a path is on.
func (h *Host) disk(at string) (d Disk) {
	for _, x := range h.Disks {
		if (x.At == "/" || at == x.At || strings.HasPrefix(at, x.At+"/")) && len(x.At) >= len(d.At) {
			d = x
		}
	}
	return d
}

// meminfo reads the device's own /proc/meminfo, in KiB.
func meminfo(p *shell.Proc) func(string) int64 {
	b, _ := p.FS.ReadFile("/proc/meminfo")
	return func(k string) int64 {
		_, s, _ := strings.Cut("\n"+string(b), "\n"+k+":")
		f := strings.Fields(s)
		if len(f) == 0 {
			return 0
		}
		n, _ := strconv.ParseInt(f[0], 10, 64)
		return n
	}
}

func (h *Host) free(_ context.Context, p *shell.Proc) int {
	m, unit := meminfo(p), int64(1024)
	n := func(kib int64) int64 { return kib * 1024 / unit }
	total, spare, shared, bufs, cached := m("MemTotal"), m("MemFree"), m("Shmem"), m("Buffers"), m("Cached")
	swap, left := m("SwapTotal"), m("SwapFree")
	if h.Toybox {
		unit = 1
	}
	switch f := flags(p); {
	case strings.Contains(f, "k"):
		unit = 1024
	case strings.Contains(f, "m"):
		unit = 1 << 20
	case strings.Contains(f, "g"):
		unit = 1 << 30
	case strings.Contains(f, "b"):
		unit = 1
	}
	if h.Toybox {
		say(p, "\t\ttotal        used        free      shared     buffers\n")
		say(p, "Mem:%17d%12d%12d%12d%12d\n", n(total), n(total-spare), n(spare), n(shared), n(bufs))
		say(p, "-/+ buffers/cache:%15d%12d\n", n(total-spare-bufs), n(spare+bufs))
		say(p, "Swap:%16d%12d%12d\n", n(swap), n(swap-left), n(left))
		return 0
	}
	say(p, "              total        used        free      shared  buff/cache   available\n")
	say(p, "Mem:    %11d %11d %11d %11d %11d %11d\n", n(total), n(total-spare-bufs-cached), n(spare), n(shared), n(bufs+cached), n(m("MemAvailable")))
	say(p, "Swap:   %11d %11d %11d\n", n(swap), n(swap-left), n(left))
	return 0
}

func (h *Host) mount(_ context.Context, p *shell.Proc) int {
	if p.Name == "mount" && len(words(p)) == 0 {
		b, _ := p.FS.ReadFile("/proc/mounts")
		for l := range strings.Lines(string(b)) {
			if f := strings.Fields(l); len(f) > 3 {
				say(p, "%s on %s type %s (%s)\n", f[0], f[1], f[2], f[3])
			}
		}
		return 0
	}
	if p.User.UID == 0 {
		return 0
	}
	if h.Toybox {
		return warn(p, "%s: Operation not permitted", p.Name)
	}
	return warn(p, "%s: permission denied (are you root?)", p.Name)
}

// up is how many days the device has been up.
func up(p *shell.Proc) float64 { return p.Deps.Machine.Uptime(p.Now()).Hours() / 24 }

func (n Net) flags() string {
	if n.Addr.Addr().IsLoopback() {
		return "LOOPBACK,UP,LOWER_UP"
	}
	return "BROADCAST,MULTICAST,UP,LOWER_UP"
}

func broadcast(a netip.Prefix) netip.Addr {
	b := a.Masked().Addr().As4()
	for i := a.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

func mask(a netip.Prefix) string {
	b := [4]byte{}
	for i := range a.Bits() {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b).String()
}

func (h *Host) ip(_ context.Context, p *shell.Proc) int {
	w := words(p)
	what := "help"
	if len(w) > 0 {
		for _, k := range []string{"address", "link", "route", "neighbour", "neighbor", "rule"} {
			if strings.HasPrefix(k, w[0]) {
				what = k
				break
			}
		}
	}
	changes := len(w) > 1 && slices.Contains([]string{"add", "del", "delete", "set", "flush", "change", "replace", "append"}, w[1])
	if changes {
		if p.User.UID != 0 {
			return warn(p, "RTNETLINK answers: Operation not permitted") + 1
		}
		return 0
	}
	only := ""
	if len(w) > 1 && (what == "address" || what == "link") {
		only = w[len(w)-1]
		if slices.Contains([]string{"show", "list", "ls", "dev"}, only) {
			only = ""
		}
	}
	switch what {
	case "address", "link":
		found := false
		for i, n := range h.Nets {
			if only != "" && only != n.Name {
				continue
			}
			found = true
			mtu, kind, brd, more := 1500, "ether", "ff:ff:ff:ff:ff:ff", "state UP group default qlen 1000"
			qdisc := "pfifo_fast"
			if n.Addr.Addr().IsLoopback() {
				mtu, kind, brd, more, qdisc = 65536, "loopback", "00:00:00:00:00:00", "state UNKNOWN group default ", "noqueue"
			}
			if !h.Toybox {
				more, qdisc = "qlen 1000", cmp.Or(map[bool]string{true: "noqueue"}[strings.HasPrefix(n.Name, "br-") || mtu > 1500], "mq")
			}
			say(p, "%d: %s: <%s> mtu %d qdisc %s %s\n    link/%s %s brd %s\n", i+1, n.Name, n.flags(), mtu, qdisc, more, kind, n.MAC, brd)
			if what == "link" {
				continue
			}
			if kind == "loopback" {
				say(p, "    inet %s scope host lo\n       valid_lft forever preferred_lft forever\n    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n", n.Addr)
			} else if n.Addr.IsValid() {
				say(p, "    inet %s brd %s scope global %s\n       valid_lft forever preferred_lft forever\n    inet6 %s/64 scope link \n       valid_lft forever preferred_lft forever\n", n.Addr, broadcast(n.Addr), n.Name, linkLocal(n.MAC))
			}
		}
		if !found {
			if h.Toybox {
				return warn(p, "Device %q does not exist.", only)
			}
			return warn(p, "ip: can't find device '%s'", only)
		}
	case "route":
		between := " scope link "
		if h.Toybox { // where the default route is in a table of its own
			between = "  proto kernel  scope link "
		}
		for _, n := range h.Nets {
			if n.Gateway.IsValid() && !h.Toybox {
				say(p, "default via %s dev %s \n", n.Gateway, n.Name)
			}
		}
		for _, n := range h.Nets {
			if n.Addr.IsValid() && !n.Addr.Addr().IsLoopback() {
				say(p, "%s dev %s%s src %s \n", n.Addr.Masked(), n.Name, between, n.Addr.Addr())
			}
		}
	case "neighbour", "neighbor":
		for _, n := range h.Nets {
			if n.Gateway.IsValid() {
				say(p, "%s dev %s lladdr %s REACHABLE\n", n.Gateway, n.Name, gateway(p))
			}
		}
	case "rule":
		say(p, "0:\tfrom all lookup local \n32766:\tfrom all lookup main \n32767:\tfrom all lookup default \n")
	default:
		return warn(p, "Usage: ip [OPTIONS] address|route|link|neigh|rule [ARGS]")
	}
	return 0
}

// linkLocal is the IPv6 address an interface gives itself.
func linkLocal(mac string) netip.Addr {
	b := [16]byte{0: 0xfe, 1: 0x80, 11: 0xff, 12: 0xfe}
	for i, at := range []int{8, 9, 10, 13, 14, 15} {
		n, _ := strconv.ParseUint(strings.Split(mac+":::::", ":")[i], 16, 8)
		b[at] = byte(n)
	}
	b[8] ^= 2
	return netip.AddrFrom16(b)
}

func (h *Host) ifconfig(_ context.Context, p *shell.Proc) int {
	w := words(p)
	if len(w) > 1 && p.User.UID == 0 {
		return 0
	}
	end := map[bool]string{true: " "}[h.Toybox]
	found := false
	nets := slices.Clone(h.Nets)
	slices.SortStableFunc(nets, func(a, b Net) int { return cmp.Compare(a.Name, b.Name) })
	for _, n := range nets {
		if len(w) > 0 && w[0] != n.Name {
			continue
		}
		found = true
		loop := n.Addr.Addr().IsLoopback()
		if loop {
			say(p, "%-9s Link encap:Local Loopback  \n          inet addr:127.0.0.1  Mask:255.0.0.0%s\n          inet6 addr: ::1/128 Scope:%sHost\n          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n", n.Name, end, end)
		} else {
			say(p, "%-9s Link encap:Ethernet  HWaddr %s%s\n", n.Name, map[bool]string{true: n.MAC, false: strings.ToUpper(n.MAC)}[h.Toybox], map[bool]string{false: "  "}[h.Toybox])
			if n.Addr.IsValid() {
				say(p, "          inet addr:%s  Bcast:%s  Mask:%s%s\n          inet6 addr: %s/64 Scope:%sLink\n", n.Addr.Addr(), broadcast(n.Addr), mask(n.Addr), end, linkLocal(n.MAC), end)
			}
			say(p, "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n")
		}
		rx, tx := int64(up(p)*float64(n.RX)), int64(up(p)*float64(n.TX))
		say(p, "          RX packets:%d errors:0 dropped:0 overruns:0 frame:0%s\n          TX packets:%d errors:0 dropped:0 overruns:0 carrier:0%s\n          collisions:0 txqueuelen:1000 \n", rx/911, end, tx/388, end)
		if h.Toybox {
			say(p, "          RX bytes:%d TX bytes:%d \n\n", rx, tx)
		} else {
			say(p, "          RX bytes:%d (%s)  TX bytes:%d (%s)\n\n", rx, bytesText(rx), tx, bytesText(tx))
		}
	}
	if !found {
		if h.Toybox {
			return warn(p, "ifconfig: %s: No such device", w[0])
		}
		return warn(p, "ifconfig: %s: error fetching interface information: Device not found", w[0])
	}
	return 0
}

// bytesText is how ifconfig writes a size.
func bytesText(n int64) string {
	f, u := float64(n), 0
	for ; f >= 1024 && u < 4; u++ {
		f /= 1024
	}
	return fmt.Sprintf("%.1f %s", f, []string{"B", "KiB", "MiB", "GiB", "TiB"}[u])
}

func (h *Host) route(_ context.Context, p *shell.Proc) int {
	if w := words(p); len(w) > 0 {
		if p.User.UID == 0 {
			return 0
		}
		return warn(p, "route: SIOCADDRT: Operation not permitted")
	}
	say(p, "Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	row := func(to, gw, mask, flags, dev string) {
		say(p, "%-15.15s %-15.15s %-16s%-6s%-6d %-2d %7d %s\n", to, gw, mask, flags, 0, 0, 0, dev)
	}
	numeric := strings.Contains(flags(p), "n")
	name := func(short, long string) string {
		if numeric {
			return long
		}
		return short
	}
	for _, n := range h.Nets {
		if n.Gateway.IsValid() {
			row(name("default", "0.0.0.0"), n.Gateway.String(), "0.0.0.0", "UG", n.Name)
		}
	}
	for _, n := range h.Nets {
		if n.Addr.IsValid() && !n.Addr.Addr().IsLoopback() {
			row(n.Addr.Masked().Addr().String(), name("*", "0.0.0.0"), mask(n.Addr), "U", n.Name)
		}
	}
	return 0
}

func (h *Host) netstat(ctx context.Context, p *shell.Proc) int {
	f := flags(p)
	if strings.Contains(f, "r") {
		q := *p
		q.Args = []string{"-n"}
		return h.route(ctx, &q)
	}
	what, listen, live := "w/o servers", strings.Contains(f, "l") || strings.Contains(f, "a"), !strings.Contains(f, "l")
	switch {
	case strings.Contains(f, "a"):
		what = "servers and established"
	case strings.Contains(f, "l"):
		what = "only servers"
	}
	prog, no := "", ""
	if strings.Contains(f, "p") && !h.Toybox {
		prog, no = "PID/Program name    ", "-"
	}
	say(p, "Active Internet connections (%s)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       %s\n", what, prog)
	row := func(local, far, state string) {
		say(p, "%-6s%6d %6d %-23s %-23s %-11s %s\n", "tcp", 0, 0, local, far, state, no)
	}
	if listen {
		for _, a := range h.Listen {
			row(a.String(), "0.0.0.0:*", "LISTEN")
		}
	}
	if s := p.Sess; live && s != nil && s.Src.IsValid() {
		here := p.Deps.Machine.PrivateIP
		for _, n := range h.Nets { // the side the world is on
			if n.Gateway.IsValid() && n.Addr.IsValid() {
				here = n.Addr.Addr()
			}
		}
		row(netip.AddrPortFrom(here, s.DstPort).String(), s.Src.String(), "ESTABLISHED")
	}
	if !strings.ContainsAny(f, "tuw") {
		say(p, "Active UNIX domain sockets (%s)\nProto RefCnt Flags       Type       State         I-Node Path\n", what)
	}
	return 0
}

func loads(p *shell.Proc) []string {
	b, _ := p.FS.ReadFile("/proc/loadavg")
	return append(strings.Fields(string(b)), "0.00", "0.00", "0.00")
}

func (h *Host) uptime(_ context.Context, p *shell.Proc) int {
	d := p.Deps.Machine.Uptime(p.Now())
	days, rest := int(d.Hours())/24, d%(24*time.Hour)
	s := ""
	if days > 0 {
		s = fmt.Sprintf("%d day%s, ", days, map[bool]string{true: "s"}[days > 1])
	}
	if rest < time.Hour {
		s += fmt.Sprintf("%d min", int(rest.Minutes()))
	} else {
		s += fmt.Sprintf("%2d:%02d", int(rest.Hours()), int(rest.Minutes())%60)
	}
	users := ""
	if h.Toybox {
		users = " 0 users, "
	}
	l := loads(p)
	say(p, " %s up %s, %s load average: %s, %s, %s\n", p.Now().UTC().Format("15:04:05"), s, users, l[0], l[1], l[2])
	return 0
}

func (h *Host) top(ctx context.Context, p *shell.Proc) int {
	turns, every := 0, 5*time.Second
	for i, a := range p.Args {
		if s, ok := strings.CutPrefix(a, "-n"); ok {
			if s == "" && i+1 < len(p.Args) {
				s = p.Args[i+1]
			}
			turns, _ = strconv.Atoi(s)
		}
	}
	for n := 0; turns == 0 || n < turns; n++ {
		if n > 0 && !p.Sleep(ctx, every) {
			break
		}
		m, l := meminfo(p), loads(p)
		if p.IsTTY(1) {
			say(p, "\x1b[H\x1b[J")
		}
		list := p.Procs.List()
		slices.SortStableFunc(list, func(a, b shell.Process) int { return cmp.Compare(b.CPU, a.CPU) })
		rows := 20
		if _, r := p.Size(); p.IsTTY(1) {
			rows = max(r-6, 5)
		}
		list = list[:min(len(list), rows)]
		if h.Toybox {
			say(p, "\n\n\nUser 3%%, System 4%%, IOW 0%%, IRQ 0%%\nUser 11 + Nice 0 + Sys 14 + Idle 322 + IOW 0 + IRQ 0 + SIRQ 1 = 348\n\n  PID USER     PR  NI CPU%% S  #THR     VSS     RSS PCY Name\n")
			for _, x := range list {
				say(p, "%5d %-8.8s 20   0 %3.0f%% %c %5d %6dK %6dK  fg %s\n", x.PID, x.User, x.CPU, (x.Stat + "S")[0], 1+x.RSS/9000, x.VSZ, x.RSS, x.Args)
			}
		} else {
			used := m("MemTotal") - m("MemFree")
			say(p, "Mem: %dK used, %dK free, %dK shrd, %dK buff, %dK cached\nCPU:   0%% usr   1%% sys   0%% nic  98%% idle   0%% io   0%% irq   0%% sirq\nLoad average: %s %s %s %s\n  PID  PPID USER     STAT   VSZ %%VSZ %%CPU COMMAND\n",
				used, m("MemFree"), m("Shmem"), m("Buffers"), m("Cached"), l[0], l[1], l[2], strings.Join(l[3:max(3, len(l)-3)], " "))
			for _, x := range list {
				say(p, "%5d %5d %-8.8s %-4s %5d %3d%% %3.0f%% %s\n", x.PID, x.PPID, x.User, x.Stat, x.VSZ, x.VSZ*100/max(m("MemTotal"), 1), x.CPU, x.Args)
			}
		}
	}
	return 0
}

func (h *Host) uname(_ context.Context, p *shell.Proc) int {
	u := h.Uname
	f := flags(p)
	if len(words(p)) > 0 || strings.Trim(f, "asnrvmpio") != "" {
		return warn(p, "uname: Unknown option")
	}
	if f == "" {
		f = "s"
	}
	var l []string
	for _, x := range []struct {
		c byte
		s string
	}{{'s', "Linux"}, {'n', u.Node}, {'r', u.Release}, {'v', u.Version}, {'m', u.Machine}, {'p', "unknown"}, {'i', "unknown"}, {'o', map[bool]string{true: "Android", false: "GNU/Linux"}[h.Toybox]}} {
		all := strings.IndexByte(f, 'a') >= 0 && x.c != 'p' && x.c != 'i' && (x.c != 'o' || !h.Toybox)
		if all || strings.IndexByte(f, x.c) >= 0 {
			l = append(l, x.s)
		}
	}
	say(p, "%s\n", strings.Join(l, " "))
	return 0
}

func (h *Host) hostname(_ context.Context, p *shell.Proc) int {
	if len(words(p)) > 0 {
		if p.User.UID != 0 {
			return warn(p, "hostname: sethostname: Operation not permitted")
		}
		return 0
	}
	if strings.ContainsAny(flags(p), "iI") {
		say(p, "%s\n", p.Deps.Machine.PrivateIP)
		return 0
	}
	say(p, "%s\n", h.Uname.Node)
	return 0
}

func (h *Host) lsmod(_ context.Context, p *shell.Proc) int {
	say(p, "Module                  Size  Used by%s\n", map[bool]string{false: "    Not tainted  "}[h.Toybox])
	for _, m := range h.Modules {
		if f := strings.Fields(m); len(f) > 2 {
			say(p, "%-19s %8s %2s %s\n", f[0], f[1], f[2], strings.Join(f[3:], ","))
		}
	}
	return 0
}

// module is insmod and rmmod.
func (h *Host) module(_ context.Context, p *shell.Proc) int {
	w := words(p)
	switch {
	case len(w) == 0:
		return warn(p, "%s: Needs 1 argument", p.Name)
	case p.Name == "insmod":
		if _, err := p.FS.Stat(p.Path(w[0])); err != nil {
			if h.Toybox {
				return warn(p, "insmod: %s: %s", w[0], vfs.Errno(err))
			}
			return warn(p, "insmod: can't read '%s': %s", w[0], vfs.Errno(err))
		}
		fallthrough
	default:
		if p.User.UID != 0 {
			return warn(p, "%s: failed to load %s: Operation not permitted", p.Name, w[0])
		}
	}
	return 0
}

func (h *Host) dmesg(_ context.Context, p *shell.Proc) int { say(p, "%s", h.Dmesg); return 0 }

// reboot takes the connection down, as it would. The device is back at once.
func reboot(_ context.Context, p *shell.Proc) int {
	list := map[int]shell.Process{}
	for _, x := range p.Procs.List() {
		list[x.PID] = x
	}
	top := 0
	for x, ok := list[p.PID]; ok && x.PID > 1 && top != x.PID; x, ok = list[x.PPID] {
		top = x.PID
	}
	if top > 0 {
		p.Procs.Kill(top)
	}
	return 0
}

// busybox runs one of its applets: the device's own, or the server's where that says nothing about the machine.
func (v *Device) busybox(ctx context.Context, p *shell.Proc) int {
	if b := path.Base(p.Name); b != "busybox" { // a link to it
		q := *p
		q.Name, q.Args = "busybox", append([]string{b}, p.Args...)
		return v.busybox(ctx, &q)
	}
	list := strings.Fields(v.Applets)
	if len(p.Args) == 0 || p.Args[0] == "--help" {
		say(p, "BusyBox v0 () multi-call binary.\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n"+
			"\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\nCurrently defined functions:\n")
		line := "\t"
		for i, a := range list {
			if i < len(list)-1 {
				a += ", "
			}
			if len(line)+len(a) > 71 {
				say(p, "%s\n", strings.TrimRight(line, " "))
				line = "\t"
			}
			line += a
		}
		say(p, "%s\n\n", line)
		return 0
	}
	name := p.Args[0]
	switch {
	case name == "--list":
		say(p, "%s\n", strings.Join(list, "\n"))
		return 0
	case name == "--install":
		return 0
	case name == "busybox" || !slices.Contains(list, name):
		warn(p, "%s: applet not found", name)
		return 127
	}
	if c, ok := v.applets[name]; ok {
		q := *p
		q.Name, q.Args = name, p.Args[1:]
		return c(ctx, &q)
	}
	e, ok := shell.Lookup("busybox")
	if !ok {
		return 127
	}
	return e.Run(ctx, p)
}

// installed are the programs that can be run by name: those in Tree, and Commands, which may be a shell's.
func (v *Device) installed(all map[string]shell.Command) map[string]shell.Command {
	in := maps.Clone(v.Commands)
	for _, p := range v.Programs() {
		if c, ok := all[path.Base(p)]; ok {
			in[path.Base(p)] = c
		}
	}
	return in
}

// Programs lists what is in the device's directories for programs.
func (v *Device) Programs() (l []string) {
	f := vfs.NewHomes(v.Tree, 1).For("").As(0, 0)
	for _, d := range []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/system/bin", "/system/xbin"} {
		in, _ := f.ReadDir(d)
		for _, i := range in {
			l = append(l, path.Join(d, i.Name))
		}
	}
	return l
}
