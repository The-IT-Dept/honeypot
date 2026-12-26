package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

func (c *CLI) version(_ []string, now time.Time) Result {
	up := now.Sub(c.up())
	mem, free := 8099732, 5200000+c.D.Machine.Seed.Int(fmt.Sprint("eos/free", c.Index), 900000)
	id := c.D.Machine.Seed.UUID("eos/build")
	days := int(up.Hours()) / 24
	return Result{Text: fmt.Sprintf("Arista %s\nHardware version: 12.03\nSerial number: %s\nHardware MAC address: %s\nSystem MAC address: %[3]s\n\nSoftware image version: %s\nArchitecture: x86_64\nInternal build version: %s\nInternal build ID: %s\nImage format version: 3.0\nImage optimization: Default\n\nUptime: %d weeks, %d days, %d hours and %d minutes\nTotal memory: %d kB\nFree memory: %d kB\n\n",
		c.Model, c.Serial, dotted(c.MAC), c.Version, c.Build, id, days/7, days%7, int(up.Hours())%24, int(up.Minutes())%60, mem, free),
		JSON: web.O{"mfgName", "Arista", "modelName", c.Model, "hardwareRevision", "12.03", "serialNumber", c.Serial, "systemMacAddress", c.MAC, "hwMacAddress", c.MAC, "configMacAddress", "00:00:00:00:00:00", "version", c.Version, "architecture", "x86_64", "internalVersion", c.Build,
			"internalBuildId", id, "imageFormatVersion", "3.0", "imageOptimization", "Default", "bootupTimestamp", float64(c.up().Unix()), "uptime", up.Round(10 * time.Millisecond).Seconds(), "memTotal", mem, "memFree", free, "isIntlVersion", false}}
}

func (c *CLI) hostname(_ []string, _ time.Time) Result {
	h := c.state().Host
	fqdn := h + "." + c.D.Machine.Domain
	return Result{Text: "Hostname: " + h + "\nFQDN:     " + fqdn + "\n", JSON: web.O{"hostname", h, "fqdn", fqdn}}
}

// brief is an interface's name as tables have it.
func brief(n string) string {
	return strings.NewReplacer("Ethernet", "Et", "Management", "Ma").Replace(n)
}

func (c *CLI) statuses(_ []string, _ time.Time) Result {
	var b strings.Builder
	fmt.Fprintf(&b, "%-10s %-24s %-12s %-8s %-6s %-6s %-16s %s\n", "Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type", "Flags Encapsulation")
	all := web.O{}
	for _, p := range c.ports() {
		state, link, vlan, kind := "notconnect", "notconnect", "1", p.Kind
		if p.Up {
			state, link = "connected", "connected"
		}
		if p.Peer != "" {
			vlan = "100"
		}
		if strings.HasPrefix(p.Desc, "MLAG") {
			vlan = "in Po1"
		}
		if strings.HasPrefix(p.Desc, "UPLINK") || p.Addr.IsValid() {
			vlan = "routed"
		}
		if p.Off {
			state, link = "disabled", "disabled"
		}
		if !p.Up && !p.Off && p.Kind != "1000BASE-T" {
			kind = "Not Present"
		}
		bw := map[string]int{"100G": 100, "10G": 10, "a-1G": 1}[p.Speed] * 1000000000
		fmt.Fprintf(&b, "%-10s %-24s %-12s %-8s %-6s %-6s %-16s\n", brief(p.Name), p.Desc[:min(24, len(p.Desc))], state, vlan, map[bool]string{true: "a-full", false: "full"}[p.Speed == "a-1G"], p.Speed, kind)
		all = append(all, p.Name, web.O{"description", p.Desc, "linkStatus", link, "vlanInformation", web.O{"interfaceMode", map[bool]string{true: "routed", false: "bridged"}[vlan == "routed"], "vlanId", map[bool]int{true: 100, false: 1}[vlan == "100"], "interfaceForwardingModel", map[bool]string{true: "routed", false: "bridged"}[vlan == "routed"]}, "duplex", "duplexFull", "autoNegotiateActive", p.Addr.IsValid(), "bandwidth", bw, "lineProtocolStatus", map[bool]string{true: "up", false: "down"}[p.Up], "interfaceType", kind})
	}
	return Result{Text: b.String(), JSON: web.O{"interfaceStatuses", all}}
}

func (c *CLI) addresses(_ []string, _ time.Time) Result {
	var b strings.Builder
	fmt.Fprintf(&b, "%-17s %-22s %-12s %-14s %-10s %s\n%-17s %-22s %-12s %-14s %-10s %s\n", "", "", "", "", "", "Address", "Interface", "IP Address", "Status", "Protocol", "MTU", "Owner")
	b.WriteString(strings.Repeat("-", 17) + " " + strings.Repeat("-", 22) + " " + strings.Repeat("-", 12) + " " + strings.Repeat("-", 14) + " " + strings.Repeat("-", 10) + " -------\n")
	all := web.O{}
	add := func(n string, a netip.Addr, mtu int) {
		fmt.Fprintf(&b, "%-17s %-22s %-12s %-14s %-10d \n", n, a.String()+"/24", "up", "up", mtu)
		all = append(all, n, web.O{"name", n, "interfaceStatus", "connected", "lineProtocolStatus", "up", "mtu", mtu, "interfaceAddress", web.O{"ipAddr", web.O{"address", a.String(), "maskLen", 24}}, "ipv4Routable240", false})
	}
	add("Management1", c.Addr, 1500)
	add("Vlan100", c.servers(), 9214)
	return Result{Text: b.String(), JSON: web.O{"interfaces", all}}
}

// servers is the switch's own address on the network of the servers. The second has another than the gateway's.
func (c *CLI) servers() netip.Addr {
	if c.Gateway.IsValid() {
		return c.Gateway
	}
	a := c.D.Machine.Gateway.As4()
	a[3] = map[bool]byte{true: 253, false: 250}[a[3] == 254]
	return netip.AddrFrom4(a)
}

type neighbour struct {
	at        netip.Addr
	mac, port string
	since     time.Time // when it was last seen to come there
}

// arps are who is on the network of the servers.
func (c *CLI) arps() []neighbour {
	m, ports := c.D.Machine, c.ports()
	l := []neighbour{{m.WinIP, m.WinMAC, "Port-Channel1", m.Boot}} // by way of the other switch
	for _, h := range world.Hosts(m) {
		x := neighbour{h.IP, h.MAC, "Port-Channel1", m.Boot} // which is where those come from that are on the other switch
		if n := world.Neighbour(m, h.IP); n != nil {
			x.since = linked(n)
		}
		for _, p := range ports {
			if p.Peer == h.Name {
				if x.since = p.Since; p.Up {
					x.port = p.Name
				}
			}
		}
		l = append(l, x)
	}
	slices.SortFunc(l, func(a, b neighbour) int { return a.at.Compare(b.at) })
	return l
}

func (c *CLI) arp(_ []string, now time.Time) Result {
	var b strings.Builder
	b.WriteString("Address         Age (sec)  Hardware Addr   Interface\n")
	l := web.A{}
	for _, n := range c.arps() {
		age := (int(now.Unix()) + c.D.Machine.Seed.Int("eos/arp/"+n.mac, 14400)) % 14400
		fmt.Fprintf(&b, "%-15s %9s  %-15s Vlan100, %s\n", n.at, fmt.Sprintf("%d:%02d:%02d", age/3600, age/60%60, age%60), dotted(n.mac), n.port)
		l = append(l, web.O{"address", n.at.String(), "age", age, "hwAddress", dotted(n.mac), "interface", "Vlan100, " + n.port})
	}
	return Result{Text: b.String(), JSON: web.O{"dynamicEntries", len(l), "ipV4Neighbors", l, "notLearnedEntries", 0, "staticEntries", 0, "totalEntries", len(l)}}
}

func (c *CLI) macs(_ []string, now time.Time) Result {
	var b strings.Builder
	b.WriteString("          Mac Address Table\n------------------------------------------------------------------\n\nVlan    Mac Address       Type        Ports      Moves   Last Move\n----    -----------       ----        -----      -----   ---------\n")
	l := web.A{}
	n := c.arps()
	slices.SortFunc(n, func(a, b neighbour) int { return cmp.Compare(a.mac, b.mac) })
	for _, x := range n {
		at := x.since.Add(time.Duration(c.D.Machine.Seed.Int("eos/move/"+x.mac, 90)) * time.Second)
		d := now.Sub(at)
		port := strings.Replace(brief(x.port), "Port-Channel", "Po", 1)
		fmt.Fprintf(&b, " %3d    %s    DYNAMIC     %-10s 1       %d days, %d:%02d:%02d ago\n", 100, dotted(x.mac), port, int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60)
		l = append(l, web.O{"vlanId", 100, "macAddress", x.mac, "entryType", "dynamic", "interface", x.port, "moves", 1, "lastMove", float64(at.Unix())})
	}
	fmt.Fprintf(&b, "Total Mac Addresses for this criterion: %d\n\n          Multicast Mac Address Table\n------------------------------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       ----        -----\nTotal Mac Addresses for this criterion: 0\n", len(n))
	return Result{Text: b.String(), JSON: web.O{"unicastTable", web.O{"tableEntries", l}, "multicastTable", web.O{"tableEntries", web.A{}}}}
}

func (c *CLI) lldp(_ []string, now time.Time) Result {
	var b strings.Builder
	l, domain := web.A{}, c.D.Machine.Domain
	last, again := c.up(), 0
	for _, p := range c.ports() {
		if again += p.Again; p.Peer != "" && p.Since.After(last) {
			last = p.Since
		}
		if p.Peer == "" || !p.Up {
			continue
		}
		name := p.Peer + "." + domain
		fmt.Fprintf(&b, "%-13s %-31s %-22s %d\n", brief(p.Name), name, p.PeerPort, 120)
		l = append(l, web.O{"port", p.Name, "neighborDevice", name, "neighborPort", p.PeerPort, "ttl", 120})
	}
	d := now.Sub(last)
	head := fmt.Sprintf("Last table change time   : %d days, %d:%02d:%02d ago\nNumber of table inserts  : %d\nNumber of table deletes  : 0\nNumber of table drops    : 0\nNumber of table age-outs : %d\n\n%-13s %-31s %-22s %s\n%s %s %s ---\n", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60, len(l)+again, again,
		"Port", "Neighbor Device ID", "Neighbor Port ID", "TTL", strings.Repeat("-", 13), strings.Repeat("-", 31), strings.Repeat("-", 22))
	return Result{Text: head + b.String() + "\n", JSON: web.O{"tablesLastChangeTime", float64(last.Unix()), "tablesAgeOuts", again, "tablesInserts", len(l) + again, "lldpNeighbors", l, "tablesDeletes", 0, "tablesDrops", 0}}
}

func (c *CLI) vlans(time.Time) string {
	var on []string
	for _, p := range c.ports() {
		if p.Up && p.Peer != "" && !strings.HasPrefix(p.Desc, "UPLINK") && !strings.HasPrefix(p.Desc, "MLAG") {
			on = append(on, brief(p.Name))
		}
	}
	return "VLAN  Name                             Status    Ports\n----- -------------------------------- --------- -------------------------------\n1     default                          active    Po1\n100   servers                          active    Cpu, Po1, " + strings.Join(on[:min(3, len(on))], ", ") + "\n" + strings.Repeat(" ", 49) + strings.Join(on[min(3, len(on)):], ", ") + "\n4094  MLAG                             active    Cpu, Po1\n\n"
}

func (c *CLI) routes(time.Time) string {
	n := netip.PrefixFrom(c.D.Machine.PrivateIP, 24).Masked()
	return "\nVRF: default\nCodes: C - connected, S - static, K - kernel,\n       O - OSPF, IA - OSPF inter area, E1 - OSPF external type 1,\n       B - Other BGP Routes, B I - iBGP, B E - eBGP\n\nGateway of last resort:\n B E      0.0.0.0/0 [200/0]\n           via 169.254.0.1, " + brief(c.ports()[len(c.ports())-3].Name) + "\n           via 169.254.0.3, " + brief(c.ports()[len(c.ports())-2].Name) + "\n\n C        " + n.String() + "\n           directly connected, Vlan100\n C        " + netip.PrefixFrom(c.Addr, 24).Masked().String() + "\n           directly connected, Management1\n\n"
}

// interfaces is everything about them, or about one.
func (c *CLI) interfaces(args []string, now time.Time) Result {
	if n := len(args) - 1; n > 0 && len(args[n]) > 1 && strings.HasPrefix("status", strings.ToLower(args[n])) {
		return c.statuses(nil, now)
	}
	want := full(args)
	var b strings.Builder
	all := web.O{}
	for _, p := range c.ports() {
		if want != "" && p.Name != want {
			continue
		}
		mtu, mac := 1500, dotted(c.D.Machine.Seed.MAC(fmt.Sprint("eos/port/", c.Index, p.Name), c.MAC[:8]))
		if p.Peer != "" {
			mtu = 9214
		}
		line, word := "down", "notconnect"
		if p.Up {
			line, word = "up", "connected"
		}
		admin := "down"
		if p.Up {
			admin = "up"
		}
		if p.Off {
			admin, word = "administratively down", "disabled"
		}
		gig := map[string]int{"100G": 100, "10G": 10, "a-1G": 1}[p.Speed]
		fmt.Fprintf(&b, "%s is %s, line protocol is %s (%s)\n  Hardware is Ethernet, address is %s (bia %s)\n", p.Name, admin, line, word, mac, mac)
		if p.Desc != "" {
			fmt.Fprintf(&b, "  Description: %s\n", p.Desc)
		}
		if p.Addr.IsValid() {
			fmt.Fprintf(&b, "  Internet address is %s/24\n  Broadcast address is 255.255.255.255\n", p.Addr)
		}
		up := now.Sub(p.Since)
		since := fmt.Sprintf("%d days, %d hours, %d minutes, %d seconds", int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60, int(up.Seconds())%60)
		fmt.Fprintf(&b, "  Ethernet MTU %d bytes, BW %d kbit\n  Full-duplex, %dGb/s, auto negotiation: %s, uni-link: n/a\n  %s %s\n  Loopback Mode : None\n  %d link status changes since last clear\n  Last clearing of \"show interface\" counters never\n", mtu, gig*1000000, gig, map[bool]string{true: "on", false: "off"}[gig == 1], map[bool]string{true: "Up", false: "Down"}[p.Up], since, map[bool]int{true: 2 + 2*p.Again, false: 0}[p.Peer != ""])
		// What has gone through it grows at a rate of its own.
		count := web.O{}
		for _, way := range []string{"in", "out"} {
			rate := 0
			if p.Up {
				rate = 40 + c.D.Machine.Seed.Int(fmt.Sprint("eos/rate/", c.Index, p.Name, way), 900*gig)
			}
			fmt.Fprintf(&b, "  5 minutes %sput rate %.2f Mbps (%.1f%% with framing overhead), %d packets/sec\n", way, float64(rate)*7100/1e6, float64(rate)*7300/float64(gig)/1e7, rate)
			n := int64(rate) * int64(up.Seconds())
			count = append(count, way+"UcastPkts", n, way+"Octets", n*887)
		}
		n := func(i int) int64 { v, _ := count[i].(int64); return v }
		fmt.Fprintf(&b, "     %d packets input, %d bytes\n     Received %d broadcasts, %d multicast\n     0 runts, 0 giants\n     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards\n     0 PAUSE input\n     %d packets output, %d bytes\n     Sent %d broadcasts, %d multicast\n     0 output errors, 0 collisions\n     0 late collision, 0 deferred, 0 output discards\n     0 PAUSE output\n", n(1), n(3), n(1)/90211, n(1)/7013, n(5), n(7), n(5)/80141, n(5)/2011)
		all = append(all, p.Name, web.O{"name", p.Name, "description", p.Desc, "hardware", "ethernet", "interfaceStatus", word, "lineProtocolStatus", line, "physicalAddress", undotted(mac), "burnedInAddress", undotted(mac), "mtu", mtu, "bandwidth", gig * 1000000000, "duplex", "duplexFull", "forwardingModel", map[bool]string{true: "routed", false: "bridged"}[p.Addr.IsValid()], "interfaceCounters", count})
	}
	if len(all) == 0 {
		return Result{Err: "Invalid input"}
	}
	return Result{Text: b.String(), JSON: web.O{"interfaces", all}}
}

// asn is the number of the switches' own network, and spines that of what they hang from.
func (c *CLI) asn() (own, spines int) {
	n := 65001 + c.D.Machine.Seed.Int("eos/as", 400)
	return n, n - 1
}

// loopback is the address that BGP knows the switch by.
func (c *CLI) loopback() netip.Addr {
	return netip.AddrFrom4([4]byte{10, 255, byte(c.D.Machine.Seed.Int("eos/loopback", 250)), byte(11 + c.Index)})
}

func (c *CLI) bgp(now time.Time) string {
	own, spines := c.asn()
	up := now.Sub(c.up().Add(55 * time.Second))
	l := c.ports()
	out := fmt.Sprintf("BGP summary information for VRF default\nRouter identifier %s, local AS number %d\nNeighbor Status Codes: m - Under maintenance\n  Description              Neighbor     V  AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc\n", c.loopback(), own)
	for i, p := range l[len(l)-3 : len(l)-1] {
		// A line of keepalives, one a minute and a few more.
		msgs := int(up.Minutes()) + c.D.Machine.Seed.Int(fmt.Sprint("eos/msgs", c.Index, i), 900)
		state, n := "Estab", 9+c.D.Machine.Seed.Int("eos/prefixes", 30)
		if !p.Up {
			state, n = "Active", 0
		}
		out += fmt.Sprintf("  %-24s 169.254.0.%d  %d  %-11d %9d %9d    0    0 %4dd%02dh %-7s %-6d %d\n", p.Peer, 1+2*i, 4, spines, msgs, msgs-7, int(up.Hours())/24, int(up.Hours())%24, state, n, n)
	}
	return out
}

func (c *CLI) inventory(time.Time) string {
	return fmt.Sprintf("System information\n    Model                    Description\n    ------------------------ ----------------------------------------------------\n    %-24s %s Switch\n\n    HW Version  Serial Number  Mfg Date   Epoch\n    ----------- -------------- ---------- -----\n    12.03       %-14s %s 01.00\n\nSystem has 2 power supply slots\n    Slot Model            Serial Number\n    ---- ---------------- ----------------\n    1    PWR-500AC-F      %s\n    2    PWR-500AC-F      %s\n\nSystem has 5 fan modules\n    Module  Number of Fans  Model            Serial Number\n    ------- --------------- ---------------- ----------------\n    1       1               FAN-7000-F       N/A\n    2       1               FAN-7000-F       N/A\n    3       1               FAN-7000-F       N/A\n    4       1               FAN-7000-F       N/A\n    5       1               FAN-7000-F       N/A\n\n",
		strings.TrimSuffix(c.Model, "-F"), fmt.Sprintf("48 RJ45 + %d uplink", len(c.ports())-49), c.Serial, c.up().AddDate(-1, -2, 0).Format("2006-01-02"), "K192KU"+c.D.Machine.Seed.Digits(fmt.Sprint("eos/psu1/", c.Index), 6), "K192KU"+c.D.Machine.Seed.Digits(fmt.Sprint("eos/psu2/", c.Index), 6))
}

func (c *CLI) users(time.Time) string {
	return fmt.Sprintf("    Line      User        Host(s)       Idle        Location\n*  1 vty 3    %-11s idle          00:00:00    %s\n\n", c.User, c.D.Machine.PrivateIP)
}

func (c *CLI) mlag(time.Time) string {
	other := eos.All(c.D.Machine)[1-c.Index]
	return "MLAG Configuration:\ndomain-id                          :             servers\nlocal-interface                    :            Vlan4094\npeer-address                       :       169.254.255." + fmt.Sprint(2-c.Index) + "\npeer-link                          :       Port-Channel1\nhb-peer-address                    : " + fmt.Sprintf("%19s", other.Addr) + "\npeer-config                        :          consistent\n\nMLAG Status:\nstate                              :              Active\nnegotiation status                 :           Connected\npeer-link status                   :                  Up\nlocal-int status                   :                  Up\nsystem-id                          :   " + "02" + eos.All(c.D.Machine)[0].MAC[2:] + "\ndual-primary detection             :            Disabled\n\n"
}

func (c *CLI) logging(now time.Time) string {
	m, h := c.D.Machine, c.state().Host
	at := c.up().Add(41 * time.Second)
	out := "Syslog logging: enabled\n    Buffer logging: level debugging\n    Console logging: level errors\n    Trap logging: level informational\n        Logging to '" + world.Peers(m)[6].IP.String() + "' port 514 in VRF default via udp\n\nLog Buffer:\n"
	line := func(t time.Time, prog, s string) {
		out += t.UTC().Format("Jan _2 15:04:05") + " " + h + " " + prog + ": " + s + "\n"
	}
	for _, p := range c.ports() {
		if p.Up {
			line(at, "Ebra", "%LINEPROTO-5-UPDOWN: Line protocol on Interface "+p.Name+", changed state to up")
			at = at.Add(300 * time.Millisecond)
		}
	}
	line(at.Add(3*time.Second), "Mlag", "%MLAG-4-INTF_ACTIVE_FULL: MLAG 1 is up")
	again := slices.DeleteFunc(c.ports(), func(p port) bool { return p.Again == 0 })
	slices.SortFunc(again, func(a, b port) int { return a.Since.Compare(b.Since) })
	for _, p := range again {
		line(p.Since.Add(-4*time.Minute), "Ebra", "%LINEPROTO-5-UPDOWN: Line protocol on Interface "+p.Name+", changed state to down")
		line(p.Since, "Ebra", "%LINEPROTO-5-UPDOWN: Line protocol on Interface "+p.Name+", changed state to up")
	}
	line(now.Add(-20*time.Second), "Aaa", "%AAA-5-LOGIN: user "+c.User+" logged in [from: "+m.PrivateIP.String()+"] [service: sshd]")
	return out
}

func (c *CLI) api(time.Time) string {
	return "Enabled:            Yes\nHTTPS server:       running, set to use port 443\nHTTP server:        shutdown, set to use port 80\nLocal HTTP server:  shutdown, no authentication, set to use port 8080\nUnix Socket server: shutdown, no authentication\nVRFs:               default\nHits:               " + fmt.Sprint(200+c.D.Machine.Seed.Int("eos/hits", 90000)) + "\nURLs\n-----------------------------------------\nManagement1 : https://" + c.Addr.String() + ":443\n\n"
}

// hashes are those of the passwords that the switches come with, which take a moment to work out.
var hashes sync.Map

func (c *CLI) hash(name string) string {
	seed := c.D.Machine.Seed
	pass := seed.Hex("eos/pass/"+name, 24) // which nobody finds
	if name == "admin" && c.Default {
		pass = "admin"
	}
	k := string(seed) + "/" + name + "/" + pass
	if h, ok := hashes.Load(k); ok {
		return h.(string)
	}
	h := unix.SHACrypt(context.Background(), pass, "$6$", seed.Hex("eos/salt/"+name, 16))
	hashes.Store(k, h)
	return h
}

// running is the configuration, with what the visitor has added in its place.
func (c *CLI) running(args []string, _ time.Time) Result {
	m, x := c.D.Machine, c.state()
	type part struct {
		head  string
		lines []string
	}
	parts := []part{{"", []string{"service routing protocols model multi-agent", "hostname " + x.Host, "ip name-server vrf default " + world.Peers(m)[7].IP.String(), "dns domain " + m.Domain, "ntp server " + world.Peers(m)[7].IP.String(), "logging host " + world.Peers(m)[6].IP.String(), "snmp-server community public ro", "spanning-tree mode mstp", "no spanning-tree vlan-id 4094", "ip routing"}}}
	for _, u := range x.Users {
		priv := ""
		if u.Role == "network-admin" {
			priv = " privilege 15"
		}
		pass := u.Hash
		if !u.Set {
			pass = c.hash(u.Name)
		}
		parts[0].lines = append(parts[0].lines, "username "+u.Name+priv+" role "+u.Role+" secret sha512 "+pass)
	}
	parts = append(parts, part{"vlan 100", []string{"name servers"}}, part{"vlan 4094", []string{"name MLAG", "trunk group MLAG"}}, part{"interface Port-Channel1", []string{"switchport mode trunk", "switchport trunk group MLAG"}})
	for _, p := range c.ports() {
		var l []string
		switch {
		case p.Addr.IsValid():
			l = []string{"ip address " + p.Addr.String() + "/24"}
		case strings.HasPrefix(p.Desc, "MLAG"):
			l = []string{"description " + p.Desc, "channel-group 1 mode active"}
		case strings.HasPrefix(p.Desc, "UPLINK"):
			l = []string{"description " + p.Desc, "mtu 9214", "no switchport", "ip address unnumbered Loopback0"}
		case p.Desc != "":
			l = []string{"description " + p.Desc, "mtu 9214", "switchport access vlan 100", "spanning-tree portfast"}
		}
		parts = append(parts, part{"interface " + p.Name, l})
	}
	own, spines := c.asn()
	bgp := []string{fmt.Sprintf("router-id %s", c.loopback()), "no bgp default ipv4-unicast"}
	for i := range 2 {
		bgp = append(bgp, fmt.Sprintf("neighbor 169.254.0.%d remote-as %d", 1+2*i, spines), fmt.Sprintf("neighbor 169.254.0.%d description %s", 1+2*i, c.ports()[len(c.ports())-3+i].Peer))
	}
	bgp = append(bgp, "redistribute connected")
	parts = append(parts, part{"interface Loopback0", []string{"ip address " + c.loopback().String() + "/32"}}, part{"interface Vlan100", []string{"mtu 9214", "ip address " + c.servers().String() + "/24"}}, part{"interface Vlan4094", []string{"no autostate", fmt.Sprintf("ip address 169.254.255.%d/30", 1+c.Index)}},
		part{"mlag configuration", []string{"domain-id servers", "local-interface Vlan4094", fmt.Sprintf("peer-address 169.254.255.%d", 2-c.Index), "peer-link Port-Channel1"}}, part{fmt.Sprintf("router bgp %d", own), bgp}, part{"management api http-commands", []string{"no shutdown"}})
	for _, l := range x.Lines {
		at, l, _ := strings.Cut(l, "\t")
		i := slices.IndexFunc(parts, func(p part) bool { return strings.EqualFold(p.head, at) })
		if i < 0 {
			parts = append(parts, part{at, nil})
			i = len(parts) - 1
		}
		if off, ok := strings.CutPrefix(l, "no "); ok && (slices.Contains(parts[i].lines, off) || off == "shutdown" && strings.HasPrefix(parts[i].head, "interface ")) {
			parts[i].lines = slices.DeleteFunc(parts[i].lines, func(s string) bool { return s == off })
			continue
		}
		if strings.HasPrefix(l, "description ") { // of which there is one
			parts[i].lines = slices.DeleteFunc(parts[i].lines, func(s string) bool { return strings.HasPrefix(s, "description ") })
		}
		parts[i].lines = append(parts[i].lines, l)
	}
	if len(args) > 1 && strings.HasPrefix("interfaces", strings.ToLower(args[0])) {
		want := "interface " + full(args[1:])
		parts = slices.DeleteFunc(parts, func(p part) bool { return p.head != want })
		out, all := "", web.O{}
		for _, p := range parts {
			under := web.O{}
			out += p.head + "\n"
			for _, l := range p.lines {
				out += "   " + l + "\n"
				under = append(under, l, nil)
			}
			all = append(all, p.head, web.O{"comments", web.A{}, "cmds", under})
		}
		return Result{Text: out, JSON: web.O{"cmds", all, "comments", web.A{}, "header", web.A{}}}
	}
	if len(args) > 1 && strings.HasPrefix("section", strings.ToLower(args[0])) {
		return through(c.running(nil, time.Time{}), "section "+strings.Join(args[1:], " "))
	}
	out := "! Command: show running-config\n! device: " + x.Host + " (" + strings.TrimSuffix(c.Model, "-F") + ", EOS-" + c.Version + ")\n!\n! boot system flash:/EOS-" + c.Version + ".swi\n!\n"
	all := web.O{}
	for _, p := range parts {
		under := web.O{}
		for _, l := range p.lines {
			under = append(under, l, nil)
		}
		if p.head == "" {
			out += strings.Join(p.lines, "\n!\n") + "\n!\n"
			all = append(all, under...)
			continue
		}
		out += p.head + "\n"
		for _, l := range p.lines {
			out += "   " + l + "\n"
		}
		out += "!\n"
		all = append(all, p.head, web.O{"comments", web.A{}, "cmds", under})
	}
	return Result{Text: out + "end\n", JSON: web.O{"cmds", all, "comments", web.A{}, "header", web.A{"device: " + x.Host + " (" + strings.TrimSuffix(c.Model, "-F") + ", EOS-" + c.Version + ")"}}}
}
