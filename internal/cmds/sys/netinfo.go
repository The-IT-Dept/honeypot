package sys

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(ip, "ip")
	sbin(ifconfig, "ifconfig")
	sbin(route, "route")
	sbin(arp, "arp")
	bin(netstat, "netstat")
	bin(ss, "ss")
	sbin(ethtool, "ethtool")
}

// linkState is what the attacker changed about the interfaces.
type linkState struct {
	Down   []string
	Addrs  map[string][]string
	Routes []string
}

func (s linkState) up(n world.NIC) bool { return n.Up && !slices.Contains(s.Down, n.Name) }

// ipName expands ip's abbreviations: "a", "addr", "address".
func ipName(s string, names ...string) string {
	for _, n := range names {
		if s != "" && strings.HasPrefix(n, s) {
			return n
		}
	}
	return ""
}

const ipUsage = "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\nwhere  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link |\n                   macsec | maddress | monitor | mptcp | mroute | mrule |\n                   neighbor | neighbour | netconf | netns | nexthop | ntable |\n                   ntbl | route | rule | sr | stats | tap | tcpmetrics |\n                   token | tunnel | tuntap | vrf | xfrm }\n       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |\n                    -h[uman-readable] | -iec | -j[son] | -p[retty] |\n                    -f[amily] { inet | inet6 | mpls | bridge | link } |\n                    -4 | -6 | -M | -B | -0 |\n                    -l[oops] { maximum-addr-flush-attempts } | -br[ief] |\n                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |\n                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |\n                    -c[olor]}"

func ip(_ context.Context, p *shell.Proc) int {
	var v4, v6, brief, one, stats bool
	args := p.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch a := strings.TrimLeft(args[0], "-"); {
		case a == "4":
			v4 = true
		case a == "6":
			v6 = true
		case strings.HasPrefix("brief", a) && len(a) > 1:
			brief = true
		case strings.HasPrefix("oneline", a) && a != "":
			one = true
		case strings.HasPrefix("statistics", a) && a != "":
			stats = true
		case a == "V" || a == "Version":
			put(p, "ip utility, iproute2-6.1.0, libbpf 1.3.0\n")
			return 0
		case strings.HasPrefix(a, "c") || a == "d" || a == "details" || a == "h" || a == "N" || a == "r":
		case a == "f" || a == "family":
			if len(args) > 1 {
				v4, v6 = args[1] == "inet", args[1] == "inet6"
				args = args[1:]
			}
		case a == "j" || a == "json" || a == "p" || a == "pretty":
			if a[0] == 'j' {
				return ipJSON(p)
			}
		default:
			warn(p, "Option \"%s\" is unknown, try \"ip -help\".", clip(args[0], 200))
			return 255
		}
		args = args[1:]
	}
	if len(args) == 0 {
		warn(p, "%s", ipUsage)
		return 255
	}
	var st linkState
	load(p, "links", &st)
	obj, verb := ipName(args[0], "address", "link", "route", "rule", "neighbour", "netns", "help"), "show"
	if args[0] == "neighbor" {
		obj = "neighbour"
	}
	args = args[1:]
	if len(args) > 0 {
		if v := ipName(args[0], "show", "list", "ls", "add", "delete", "set", "get", "flush", "replace", "change", "append", "exec", "save"); v != "" {
			verb, args = v, args[1:]
		}
	}
	m := p.Deps.Machine
	if !slices.Contains([]string{"show", "list", "ls", "get", "save"}, verb) {
		if obj == "netns" && root(p) || obj == "" || obj == "help" {
			return 0
		}
		if !root(p) {
			warn(p, "RTNETLINK answers: Operation not permitted")
			return 2
		}
		return ipChange(p, obj, verb, args, &st)
	}
	dev := ""
	up, only4 := false, false
	for i, a := range args {
		switch {
		case a == "up":
			up = true
		case a == "scope" || a == "type" || a == "table" || a == "global" || a == "master" || a == "proto" || a == "default":
			only4 = only4 || a == "default"
		case i == 0 || args[i-1] == "dev":
			if a != "dev" {
				dev = a
			}
		}
	}
	switch obj {
	case "address", "link":
		return ipLinks(p, st, obj == "address", v4, v6, brief, one, stats, dev, up)
	case "route":
		if v6 {
			put(p, "::1 dev lo proto kernel metric 256 pref medium\n")
			for _, n := range nics(p) {
				if st.up(n) && n.Master == "" && n.Name != "docker0" {
					say(p, "fe80::/64 dev %s proto kernel metric 256 pref medium\n", n.Name)
				}
			}
			return 0
		}
		if verb == "get" {
			to, err := netip.ParseAddr(dev)
			if err != nil {
				warn(p, "Error: any valid prefix is expected rather than \"%s\".", clip(dev, 200))
				return 1
			}
			if locate(p, to) == here {
				say(p, "local %s dev lo src %s uid %d \n    cache <local> \n", to, pick(to.IsUnspecified(), netip.MustParseAddr("127.0.0.1"), to), p.User.UID)
				return 0
			}
			for _, n := range nics(p) {
				if n.Addr.IsValid() && n.Addr.Contains(to) {
					say(p, "%s dev %s src %s uid %d \n    cache \n", to, n.Name, n.Addr.Addr(), p.User.UID)
					return 0
				}
			}
			say(p, "%s via %s dev %s src %s uid %d \n    cache \n", to, p.Deps.Machine.Gateway, uplink(p), m.PrivateIP, p.User.UID)
			return 0
		}
		for _, r := range routes(p, st) {
			if (!only4 || strings.HasPrefix(r, "default")) && (dev == "" || strings.Contains(r+" ", "dev "+dev+" ") || strings.HasPrefix(r, dev)) {
				put(p, r+" \n")
			}
		}
		return 0
	case "rule":
		put(p, "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n")
		return 0
	case "neighbour":
		only := ""
		if i := slices.IndexFunc(args, func(a string) bool { return strings.ContainsAny(a, ".:") }); i >= 0 && args[max(0, i-1)] != "dev" {
			if only = args[i]; dev == only {
				dev = ""
			}
		}
		for i, h := range neighbours(p) {
			if (dev == "" || dev == "to" || h.Name == dev) && (only == "" || inPrefix(only, h.IP)) {
				say(p, "%s dev %s lladdr %s %s \n", h.IP, h.Name, h.MAC, []string{"REACHABLE", "STALE", "STALE", "REACHABLE", "DELAY"}[i%5])
			}
		}
		return 0
	case "netns":
		return 0
	case "help":
		warn(p, "%s", ipUsage)
		return 255
	}
	warn(p, "Object \"%s\" is unknown, try \"ip help\".", clip(pick(len(p.Args) > 0, p.Args[0], ""), 200))
	return 1
}

// inPrefix reports whether an address is in a prefix, which may be a single address.
func inPrefix(prefix string, a netip.Addr) bool {
	if one, err := netip.ParseAddr(prefix); err == nil {
		return one == a
	}
	x, err := netip.ParsePrefix(prefix)
	return err == nil && x.Contains(a)
}

func routes(p *shell.Proc, st linkState) []string {
	l := []string{fmt.Sprintf("default via %s dev %s proto static", p.Deps.Machine.Gateway, uplink(p))}
	for _, n := range nics(p) {
		if n.Name == "flannel.1" && st.up(n) {
			for _, r := range world.PodRoutes(p.Deps.Machine) {
				l = append(l, fmt.Sprintf("%s via %s dev flannel.1 onlink", r, r.Addr()))
			}
		} else if n.Addr.IsValid() && st.up(n) {
			l = append(l, fmt.Sprintf("%s dev %s proto kernel scope link src %s", n.Addr.Masked(), n.Name, n.Addr.Addr()))
		}
	}
	return append(l, st.Routes...)
}

func ipChange(p *shell.Proc, obj, verb string, args []string, st *linkState) int {
	dev := ""
	for i, a := range args {
		if a == "dev" && i+1 < len(args) {
			dev = args[i+1]
		}
	}
	known := func(n string) bool {
		return n == "lo" || slices.ContainsFunc(nics(p), func(x world.NIC) bool { return x.Name == n })
	}
	switch {
	case obj == "link" && verb == "set" && len(args) > 0:
		if dev == "" {
			dev = args[0]
		}
		if !known(dev) {
			warn(p, "Cannot find device \"%s\"", clip(dev, 200))
			return 1
		}
		st.Down = slices.DeleteFunc(st.Down, func(s string) bool { return s == dev })
		if slices.Contains(args, "down") {
			st.Down = append(st.Down, dev)
		}
	case obj == "address" && len(args) > 0:
		a, err := netip.ParsePrefix(args[0])
		if err != nil {
			b, err := netip.ParseAddr(args[0])
			if err != nil && verb != "flush" {
				warn(p, "Error: any valid prefix is expected rather than \"%s\".", clip(args[0], 200))
				return 1
			}
			if err == nil {
				a = netip.PrefixFrom(b, b.BitLen())
			}
		}
		if !known(dev) {
			warn(p, "Cannot find device \"%s\"", clip(dev, 200))
			return 1
		}
		if st.Addrs == nil {
			st.Addrs = map[string][]string{}
		}
		l := slices.DeleteFunc(st.Addrs[dev], func(s string) bool { return s == a.String() })
		if verb == "add" || verb == "replace" {
			if len(l) != len(st.Addrs[dev]) {
				warn(p, "RTNETLINK answers: File exists")
				return 2
			}
			if len(l) < 32 {
				l = append(l, a.String())
			}
		}
		st.Addrs[dev] = l
	case obj == "route":
		r := strings.Join(args, " ")
		if verb == "delete" {
			n := len(st.Routes)
			st.Routes = slices.DeleteFunc(st.Routes, func(s string) bool { return strings.HasPrefix(s, r) })
			if n == len(st.Routes) {
				warn(p, "RTNETLINK answers: No such process")
				return 2
			}
		} else if len(st.Routes) < 64 {
			st.Routes = append(st.Routes, clip(r, 300))
		}
	}
	store(p, "links", *st)
	return 0
}

// link is an interface's flags and first line.
func linkLine(i int, n world.NIC, up bool) string {
	flags := "BROADCAST,MULTICAST"
	state := "DOWN"
	qdisc := "mq"
	if up {
		flags, state = flags+",UP,LOWER_UP", "UP"
	}
	tail := " qlen 1000"
	if n.Driver == "bridge" || n.Driver == "veth" {
		qdisc, tail = "noqueue", " "
	}
	name := n.Name
	if n.Driver == "veth" {
		name += fmt.Sprintf("@if%d", 2)
	}
	return fmt.Sprintf("%d: %s: <%s> mtu %d qdisc %s%s state %s group default%s", i, name, flags, n.MTU, qdisc, pick(n.Master != "", " master "+n.Master, ""), state, tail)
}

func ipLinks(p *shell.Proc, st linkState, addrs, v4, v6, brief, one, stats bool, dev string, onlyUp bool) int {
	lo := world.NIC{Name: "lo", MTU: 65536, Up: true, Addr: netip.MustParsePrefix("127.0.0.1/8"), Rx: 90211, Tx: 90211}
	found := false
	for i, n := range append([]world.NIC{lo}, nics(p)...) {
		if dev != "" && dev != n.Name {
			continue
		}
		found = true
		up := st.up(n)
		if onlyUp && !up {
			continue
		}
		if (v4 || v6) && addrs && n.Name != "lo" && (v4 && !n.Addr.IsValid() || v6 && !up) {
			continue
		}
		var in []string
		if n.Addr.IsValid() && !v6 {
			in = append(in, n.Addr.String())
		}
		in = append(in, st.Addrs[n.Name]...)
		if up && !v4 && n.Name == "lo" {
			in = append(in, "::1/128")
		} else if b := apart(p); up && !v4 && (b == nil || b.Token) { // Docker turns IPv6 off
			in = append(in, n.LinkLocal()+"/64")
		}
		mac := pick(n.Name == "lo", "00:00:00:00:00:00", n.MAC)
		label := pick(n.Driver == "veth", n.Name+"@if2", n.Name)
		state := pick(n.Name == "lo", "UNKNOWN", pick(up, "UP", "DOWN"))
		if brief {
			if addrs {
				say(p, "%-16s %-14s %s \n", label, state, strings.Join(in, " "))
			} else {
				say(p, "%-16s %-14s %s <%s> \n", label, state, mac, pick(n.Name == "lo", "LOOPBACK,UP,LOWER_UP", pick(up, "BROADCAST,MULTICAST,UP,LOWER_UP", "BROADCAST,MULTICAST")))
			}
			continue
		}
		var b strings.Builder
		head := linkLine(i+1, n, up)
		if n.Name == "lo" {
			head = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000"
		}
		if !addrs {
			head = strings.Replace(head, " group default", " mode DEFAULT group default", 1)
		}
		if !one {
			b.WriteString(head + "\n")
		}
		if !v4 && !v6 || !addrs {
			link := "    link/" + pick(n.Name == "lo", "loopback", "ether") + " " + mac + " brd " + pick(n.Name == "lo", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") + pick(n.Driver == "veth", " link-netnsid "+strconv.Itoa(i%2), "")
			if one {
				if !addrs {
					b.WriteString(head + "\\" + link + "\n")
				}
			} else {
				b.WriteString(link + "\n")
			}
			if stats && !one {
				rx, in, tx, out := carried(p, n)
				fmt.Fprintf(&b, "    RX:  bytes packets errors dropped  missed   mcast           \n%14d %7d      0       0       0       0 \n    TX:  bytes packets errors dropped carrier collsns           \n%14d %7d      0       0       0       0 \n", rx, in, tx, out)
			}
			if n.Alt != "" && !one {
				b.WriteString("    altname " + n.Alt + "\n")
			}
		}
		if addrs {
			for _, a := range in {
				pre, err := netip.ParsePrefix(a)
				if err != nil {
					continue
				}
				l := "    inet6 " + a + " scope " + pick(n.Name == "lo", "host noprefixroute ", "link ")
				if pre.Addr().Is4() {
					l = "    inet " + a + pick(n.Name == "lo" || a != n.Addr.String(), "", " brd "+n.Broadcast()) + " scope " + pick(n.Name == "lo", "host lo", "global "+n.Name)
				}
				if one {
					fmt.Fprintf(&b, "%d: %s%s\\       valid_lft forever preferred_lft forever\n", i+1, n.Name, l)
				} else {
					b.WriteString(l + "\n       valid_lft forever preferred_lft forever\n")
				}
			}
		}
		if !put(p, b.String()) {
			return 1
		}
	}
	if !found {
		warn(p, "Device \"%s\" does not exist.", clip(dev, 200))
		return 1
	}
	return 0
}

func ipJSON(p *shell.Proc) int {
	l := []string{`{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue","operstate":"UNKNOWN","group":"default","txqlen":1000,"link_type":"loopback","address":"00:00:00:00:00:00","broadcast":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"}]}`}
	for i, n := range nics(p) {
		a := ""
		if n.Addr.IsValid() {
			a = fmt.Sprintf(`{"family":"inet","local":%q,"prefixlen":%d,"broadcast":%q,"scope":"global","label":%q}`, n.Addr.Addr(), n.Addr.Bits(), n.Broadcast(), n.Name)
		}
		l = append(l, fmt.Sprintf(`{"ifindex":%d,"ifname":%q,"flags":["BROADCAST","MULTICAST"%s],"mtu":%d,"operstate":%q,"group":"default","link_type":"ether","address":%q,"broadcast":"ff:ff:ff:ff:ff:ff","addr_info":[%s]}`, i+2, n.Name, pick(n.Up, `,"UP","LOWER_UP"`, ""), n.MTU, pick(n.Up, "UP", "DOWN"), n.MAC, a))
	}
	put(p, "["+strings.Join(l, ",")+"]\n")
	return 0
}

func ifconfig(_ context.Context, p *shell.Proc) int {
	var st linkState
	load(p, "links", &st)
	dev := ""
	for _, a := range p.Args {
		if !strings.HasPrefix(a, "-") {
			dev = a
			break
		}
	}
	if len(p.Args) > 1 && dev != "" {
		if !root(p) {
			warn(p, "SIOCSIFFLAGS: Operation not permitted")
			return 255
		}
		if a := p.Args[len(p.Args)-1]; a == "down" || a == "up" {
			return ipChange(p, "link", "set", []string{dev, a}, &st)
		}
		return 0
	}
	found := dev == ""
	for _, n := range append(nics(p), world.NIC{Name: "lo", MTU: 65536, Up: true, Addr: netip.MustParsePrefix("127.0.0.1/8"), Rx: 90211, Tx: 90211}) {
		if dev != "" && n.Name != dev || !st.up(n) && dev == "" && !slices.Contains(p.Args, "-a") {
			continue
		}
		found = true
		lo := n.Name == "lo"
		flags := pick(lo, "73<UP,LOOPBACK,RUNNING>", pick(st.up(n), "4163<UP,BROADCAST,RUNNING,MULTICAST>", "4098<BROADCAST,MULTICAST>"))
		rx, in, tx, out := carried(p, n)
		var b strings.Builder
		fmt.Fprintf(&b, "%s: flags=%s  mtu %d\n", n.Name, flags, n.MTU)
		if n.Addr.IsValid() {
			b.WriteString("        inet " + n.Addr.Addr().String() + "  netmask " + mask(n.Addr.Bits()) + pick(lo, "", "  broadcast "+n.Broadcast()) + "\n")
		}
		if lo {
			b.WriteString("        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n")
		} else {
			if c := apart(p); st.up(n) && (c == nil || c.Token) {
				b.WriteString("        inet6 " + n.LinkLocal() + "  prefixlen 64  scopeid 0x20<link>\n")
			}
			b.WriteString("        ether " + n.MAC + "  txqueuelen " + pick(n.Driver == "bridge" || n.Driver == "veth", "0", "1000") + "  (Ethernet)\n")
		}
		fmt.Fprintf(&b, "        RX packets %d  bytes %d (%s)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets %d  bytes %d (%s)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n", in, rx, siBytes(rx), out, tx, siBytes(tx))
		put(p, b.String())
	}
	if !found {
		warn(p, "%s: error fetching interface information: Device not found", clip(dev, 200))
		return 1
	}
	return 0
}

func siBytes(n int64) string {
	v := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if v < 1000 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1000
	}
	return fmt.Sprintf("%.1f PB", v)
}

func mask(bits int) string {
	n := ^uint32(0) << (32 - max(0, min(32, bits)))
	return fmt.Sprintf("%d.%d.%d.%d", n>>24, n>>16&255, n>>8&255, n&255)
}

func route(_ context.Context, p *shell.Proc) int {
	numeric := false
	for _, a := range p.Args {
		if a == "add" || a == "del" {
			if !root(p) {
				warn(p, "SIOCADDRT: Operation not permitted")
				return 7
			}
			return 0
		}
		numeric = numeric || strings.HasPrefix(a, "-") && strings.Contains(a, "n")
	}
	put(p, "Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n")
	say(p, "%-15s %-15s %-15s %-5s %-6d %-3d %6d %s\n", pick(numeric, "0.0.0.0", "default"), pick(numeric, p.Deps.Machine.Gateway.String(), "_gateway"), "0.0.0.0", "UG", 0, 0, 0, uplink(p))
	for _, n := range nics(p) {
		if n.Name == "flannel.1" {
			for _, r := range world.PodRoutes(p.Deps.Machine) {
				say(p, "%-15s %-15s %-15s %-5s %-6d %-3d %6d %s\n", r.Addr(), r.Addr(), mask(24), "UG", 0, 0, 0, n.Name)
			}
		} else if n.Addr.IsValid() {
			say(p, "%-15s %-15s %-15s %-5s %-6d %-3d %6d %s\n", n.Addr.Masked().Addr(), "0.0.0.0", mask(n.Addr.Bits()), "U", 0, 0, 0, n.Name)
		}
	}
	return 0
}

func arp(_ context.Context, p *shell.Proc) int {
	l := neighbours(p)
	if slices.Contains(p.Args, "-a") || slices.Contains(p.Args, "-an") {
		for _, h := range l {
			say(p, "? (%s) at %s [ether] on %s\n", h.IP, h.MAC, h.Name)
		}
		return 0
	}
	put(p, "Address                  HWtype  HWaddress           Flags Mask            Iface\n")
	for _, h := range l {
		say(p, "%-24s ether   %-19s C                     %s\n", h.IP, h.MAC, h.Name)
	}
	return 0
}

// conn is an established connection.
type conn struct {
	local, peer netip.AddrPort
	proc        string
	pid, fd     int
	tries       bool // it has no answer yet
}

// conns are the machine's quiet internal connections, and the attacker's own.
func conns(p *shell.Proc) []conn {
	if box.Of(p.Deps) != nil {
		return nil
	}
	m := p.Deps.Machine
	var out []conn
	st, nfs := world.StorageNet(m)
	for _, x := range mounts(p) {
		if a, err := netip.ParseAddr(strings.Split(x.Source, ":")[0]); err == nil && strings.HasPrefix(x.FS, "nfs") {
			out = append(out, conn{local: netip.AddrPortFrom(pick(st.Contains(a), st.Addr(), m.PrivateIP), 872), peer: netip.AddrPortFrom(a, 2049)})
			break // however many there are, they share it
		}
	}
	// Both ends of a connection have the same ports.
	kubelet := func(n *identity.Machine) netip.AddrPort {
		return netip.AddrPortFrom(n.PrivateIP, uint16(41000+n.Own().Int("conn/kubelet", 9000)))
	}
	scrape := func(n *identity.Machine) netip.AddrPort {
		return netip.AddrPortFrom(world.Peers(m)[world.Monitor].IP, uint16(38000+n.Own().Int("conn/mon", 9000)))
	}
	pids := map[string]int{}
	for _, u := range world.Units(m) {
		switch pids[u.Name] = u.PID; u.Name {
		case "kubelet":
			out = append(out, conn{kubelet(m), netip.AddrPortFrom(world.Peers(m)[world.Head].IP, 6443), "kubelet", u.PID, 11, false})
		case "node_exporter":
			out = append(out, conn{netip.AddrPortFrom(m.PrivateIP, 9100), scrape(m), "node_exporter", u.PID, 9, false})
		}
	}
	if m.Role == "head" || m.Role == "monitor" {
		for _, x := range p.Procs.List() {
			if n := world.Name(x); n == "kube-apiserver" || n == "prometheus" {
				pids[n] = x.PID
			}
		}
	}
	for i, h := range world.Hosts(m) {
		if !m.Serves() {
			break
		}
		n := world.Neighbour(m, h.IP)
		d := box.Peer(p.Deps, h.IP)
		if n == nil || h.IP != m.PrivateIP && (d == nil || !box.Powered(*d, sourceOf(p), p.Now())) {
			continue
		}
		switch m.Role {
		case "storage":
			if at, _ := world.StorageNet(n); i <= world.Bastion {
				out = append(out, conn{local: netip.AddrPortFrom(nfs, 2049), peer: netip.AddrPortFrom(at.Addr(), 872)})
			}
		case "head":
			if world.Clustered(n) {
				out = append(out, conn{netip.AddrPortFrom(m.PrivateIP, 6443), kubelet(n), "kube-apiserver", pids["kube-apiserver"], 60 + i, false})
			}
		case "monitor":
			out = append(out, conn{scrape(n), netip.AddrPortFrom(h.IP, 9100), "prometheus", pids["prometheus"], 20 + i, false})
		}
	}
	for _, v := range box.Visits(p.FS.Overlay()) { // from every address of the visitor's
		if a, err := netip.ParseAddr(v.From); err == nil && v.Open() && !v.Again && !v.Closed && v.Method != "telnet" {
			out = append(out, conn{local: netip.AddrPortFrom(m.PrivateIP, pick(v.To == 0, 22, v.To)), peer: netip.AddrPortFrom(a, v.Port), proc: "sshd", pid: v.PID, fd: 4})
		}
	}
	pools := p.Procs.Peers()
	for _, x := range p.Procs.List() { // a miner with its pool, if that is an address
		a, ok := pools[x.PID]
		if !ok && !p.Procs.Played(x.PID) && hog(p, x) {
			a, _ = netip.ParseAddrPort(box.PoolOf(x.Args))
		}
		if a.IsValid() {
			out = append(out, conn{netip.AddrPortFrom(m.PrivateIP, uint16(33000+m.Seed.Int("conn/"+strconv.Itoa(x.PID), 27000))), a, world.Name(x), x.PID, 17, false})
		}
	}
	for _, l := range p.Links() { // those of the visitor's own programs
		c := conn{local: l.Local, peer: l.Peer, fd: l.FD, tries: !l.Up}
		if x, ok := p.Holder(l.PIDs); ok {
			c.pid, c.proc = x.PID, world.Name(x)
		}
		out = append(out, c)
	}
	return out
}

func netstat(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "a,all n,numeric t,tcp u,udp l,listening p,programs r,route i,interfaces s,statistics e,extend o,timers c,continuous W,wide 4 6 v x w g numeric-hosts numeric-ports")
	if !ok {
		return 1
	}
	if o.has("r") {
		q := *p
		q.Name, q.Args = "route", []string{pick(o.has("n"), "-n", "-e")}
		return route(context.Background(), &q)
	}
	if o.has("i") {
		put(p, "Kernel Interface table\nIface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n")
		for _, n := range nics(p) {
			if n.Up {
				_, in, _, out := carried(p, n)
				say(p, "%-8.8s %5d %8d %6d %6d %-6d %8d %6d %6d %6d %s\n", n.Name, n.MTU, in, 0, 0, 0, out, 0, 0, 0, "BMRU")
			}
		}
		_, in, _, out := carried(p, world.NIC{Name: "lo"})
		say(p, "%-8.8s %5d %8d %6d %6d %-6d %8d %6d %6d %6d %s\n", "lo", 65536, in, 0, 0, 0, out, 0, 0, 0, "LRU")
		return 0
	}
	tcp, udp := o.has("t") || !o.has("u"), o.has("u") || !o.has("t")
	put(p, "Active Internet connections ("+pick(o.has("l"), "only servers", pick(o.has("a"), "servers and established", "w/o servers"))+")\nProto Recv-Q Send-Q Local Address           Foreign Address         State      "+pick(o.has("e"), " User       Inode     ", "")+pick(o.has("p"), " PID/Program name    ", "")+"\n")
	if o.has("p") && !root(p) {
		warn(p, "(Not all processes could be identified, non-owned process info\n will not be shown, you would have to be root to see it all.)")
	}
	row := func(proto, local, peer, state string, pid, fd int, prog string) {
		s := fmt.Sprintf("%-5s %6d %6d %-23s %-23s %-11s", proto, 0, 0, local, peer, state)
		if o.has("e") {
			s += fmt.Sprintf(" %-10d %-10d", 0, world.SocketNode(pid, fd))
		}
		if o.has("p") {
			s += fmt.Sprintf(" %-20s", pick(root(p) && pid > 0, fmt.Sprintf("%d/%.15s", pid, prog), "-"))
		}
		put(p, s+"\n")
	}
	for _, wantUDP := range []bool{false, true} {
		if wantUDP && !udp || !wantUDP && !tcp {
			continue
		}
		if o.has("a", "l") {
			for _, s := range listening(p) {
				if s.UDP == wantUDP {
					v6 := !s.Local.Addr().Is4()
					row(pick(s.UDP, "udp", "tcp")+pick(v6, "6", ""), pick(v6, ":::"+strconv.Itoa(int(s.Local.Port())), s.Local.String()), pick(v6, ":::*", "0.0.0.0:*"), pick(s.UDP, "", "LISTEN"), s.PID, s.FD, s.Proc)
				}
			}
		}
		if !wantUDP && !o.has("l") {
			for _, c := range conns(p) {
				row("tcp", c.local.String(), c.peer.String(), pick(c.tries, "SYN_SENT", "ESTABLISHED"), c.pid, c.fd, c.proc)
			}
		}
	}
	if box.Of(p.Deps) != nil && o.has("a") && !o.has("t", "u") { // where nothing has a socket of this kind
		put(p, "Active UNIX domain sockets (servers and established)\nProto RefCnt Flags       Type       State         I-Node Path\n")
	}
	return 0
}

func ss(_ context.Context, p *shell.Proc) int {
	o, ok := parse(p, "a,all n,numeric t,tcp u,udp l,listening p,processes r,resolve s,summary e,extended o,options m,memory i,info 4,ipv4 6,ipv6 x,unix w,raw H,no-header O,oneline K,kill 0 Z h,help V,version f:,family A:,query")
	if !ok {
		return 255
	}
	switch {
	case o.has("V"):
		put(p, "ss utility, iproute2-6.1.0\n")
		return 0
	case o.has("s"):
		put(p, "Total: 412\nTCP:   41 (estab 9, closed 14, orphaned 0, timewait 13)\n\nTransport Total     IP        IPv6\nRAW\t  1         0         1        \nUDP\t  6         4         2        \nTCP\t  27        17        10       \nINET\t  34        21        13       \nFRAG\t  0         0         0        \n\n")
		return 0
	}
	tcp, udp := o.has("t") || !o.has("u", "x", "w"), o.has("u") || !o.has("t", "x", "w")
	both := tcp && udp
	type row struct{ net, state, rq, sq, lh, lp, rh, rp, proc string }
	var rows []row
	filter := strings.Join(o.args, " ")
	port := func(s string) bool { // "sport = :8000", "dport = :443"
		i := strings.LastIndexByte(filter, ':')
		return i < 0 || s == strings.Trim(filter[i+1:], " )'")
	}
	for _, s := range listening(p) {
		a := s.Local.Addr()
		if s.UDP && !udp || !s.UDP && !tcp || !o.has("l", "a") || o.has("4") && !a.Is4() || o.has("6") && a.Is4() || !port(strconv.Itoa(int(s.Local.Port()))) {
			continue
		}
		r := row{net: pick(s.UDP, "udp", "tcp"), state: pick(s.UDP, "UNCONN", "LISTEN"), rq: "0", sq: strconv.Itoa(s.Backlog), lh: a.String(), lp: strconv.Itoa(int(s.Local.Port())), rh: "0.0.0.0", rp: "*"}
		switch {
		case s.Dev != "":
			r.lh += "%" + s.Dev
		case s.V6Any:
			r.lh, r.rh = "*", "*"
		case a.Is6():
			r.lh, r.rh = "["+a.String()+"]", "[::]"
		}
		if o.has("p") && root(p) && s.Local.Port() != 2049 { // which is the kernel's own
			r.proc = fmt.Sprintf("users:((\"%.15s\",pid=%d,fd=%d)", s.Proc, s.PID, s.FD)
			if s.Systemd {
				r.proc += fmt.Sprintf(",(\"systemd\",pid=1,fd=%d)", 209+s.FD)
			}
			r.proc += ")"
		}
		rows = append(rows, r)
	}
	if tcp && !o.has("l") {
		for _, c := range conns(p) {
			r := row{"tcp", pick(c.tries, "SYN-SENT", "ESTAB"), "0", pick(c.tries, "1", "0"), c.local.Addr().String(), strconv.Itoa(int(c.local.Port())), c.peer.Addr().String(), strconv.Itoa(int(c.peer.Port())), ""}
			if c.pid > 0 && o.has("p") && root(p) {
				r.proc = fmt.Sprintf("users:((\"%.15s\",pid=%d,fd=%d))", c.proc, c.pid, c.fd)
			}
			if port(r.lp) || port(r.rp) {
				rows = append(rows, r)
			}
		}
	}
	head := []string{pick(both, "Netid", ""), "State", "Recv-Q", "Send-Q", "Local Address:", "Port", "Peer Address:", "Port", "Process"}
	table := [][]string{}
	if !o.has("H") {
		table = append(table, head)
	}
	for _, r := range rows {
		table = append(table, []string{pick(both, r.net, ""), r.state, r.rq, r.sq, r.lh + ":", r.lp, r.rh + ":", r.rp, pick(r.proc != "", " "+r.proc, "")})
	}
	screen := 0
	if p.IsTTY(1) {
		screen, _ = p.Size()
	}
	put(p, ssTable(table, screen))
	return 0
}

// ssTable lays out rows as ss does: each column as wide as its content, and on a terminal the spare room shared out
// among those that fit on a line, the last ones first.
func ssTable(rows [][]string, screen int) string {
	between := []string{"", " ", " ", " ", " ", "", " ", "", ""}
	width := make([]int, len(between))
	some := false
	for c := range between {
		for _, r := range rows {
			width[c] = max(width[c], len(r[c]))
		}
		if some && width[c] > 0 {
			width[c] += len(between[c])
		}
		if screen > 0 {
			width[c] = min(width[c], screen)
		}
		some = some || width[c] > 0
	}
	last, from, used := 0, 0, 0
	for c, w := range width {
		last = pick(w > 0, c, last)
	}
	for c := 0; c < len(width) && screen > 0; c++ {
		if width[c] == 0 {
			continue
		}
		if used += width[c]; c != last && used < screen {
			continue
		}
		end := c
		if used > screen {
			used -= width[c]
			end = c - 1
		}
		n := 0
		for i := from; i <= end; i++ {
			n += pick(width[i] > 0, 1, 0)
		}
		if n == 0 { // one column wider than the screen
			from, used = c+1, 0
			continue
		}
		for i, spare := end, screen-used; i >= from; i-- {
			if width[i] > 0 {
				width[i] += spare/n + pick(end-i < spare%n, 1, 0)
			}
		}
		c, from, used = end, end+1, 0
	}
	var b strings.Builder
	for _, r := range rows {
		some := false
		for c, s := range r {
			if width[c] == 0 {
				continue
			}
			lead := pick(some, between[c], "")
			some = true
			gap := strings.Repeat(" ", max(0, width[c]-len(lead)-len(s)))
			b.WriteString(lead + pick(c == 4 || c == 6, gap+s, s+gap))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func ethtool(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 {
		warn(p, "ethtool: bad command line argument(s)\nFor more information run ethtool -h")
		return 1
	}
	dev := p.Args[len(p.Args)-1]
	for _, n := range nics(p) {
		if n.Name != dev {
			continue
		}
		if p.Args[0] == "-i" {
			say(p, "driver: %s\nversion: %s\nfirmware-version: %s\nexpansion-rom-version: \nbus-info: 0000:%s\nsupports-statistics: yes\nsupports-test: yes\nsupports-eeprom-access: no\nsupports-register-dump: yes\nsupports-priv-flags: yes\n", n.Driver, p.Deps.Machine.Versions.Kernel, cmpOr(map[string]string{"mlx5_core": world.FirmwareOf(p.Deps.Machine).DPU, "tg3": "FFV22.71.3 bc 5720-v1.39", "bnxt_en": "229.2.52.0/pkg 22.92.06.10"}[n.Driver], "3.30, 0x8000079c"), n.PCI)
			return 0
		}
		say(p, "Settings for %s:\n\tSupported ports: [ %s ]\n\tSpeed: %s\n\tDuplex: %s\n\tAuto-negotiation: on\n\tPort: %[2]s\n\tPHYAD: 0\n\tTransceiver: internal\n\tLink detected: %[5]s\n", n.Name, pick(slices.Contains([]string{"igb", "ixgbe", "tg3"}, n.Driver), "TP", "FIBRE"), pick(n.Speed > 0, strconv.Itoa(n.Speed)+"Mb/s", "Unknown!"), pick(n.Speed > 0, "Full", "Unknown! (255)"), pick(n.Up, "yes", "no"))
		return 0
	}
	warn(p, "netlink error: No such device")
	return 1
}
