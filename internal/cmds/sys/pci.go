package sys

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(lspci, "lspci")
	bin(lsusb, "lsusb")
	sbin(ibstat, "ibstat", "ibstatus")
	bin(ibvDevinfo, "ibv_devinfo", "ibv_devices")
	bin(ibdev2netdev, "ibdev2netdev")
	bin(rdma, "rdma")
}

func lspci(_ context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	mm := false
	args = slices.DeleteFunc(args, func(a string) bool { mm = mm || a == "-mm" || a == "-m"; return a == "-mm" || a == "-m" })
	o, bad := getopt("v n k x s: d: D t b q Q P A: i: help version", args)
	if bad != "" || o.has("help") {
		if bad != "" {
			warn(p, "lspci: invalid option -- '%s'", strings.TrimLeft(bad, "-"))
		}
		warn(p, "Usage: lspci [<switches>]\n\nBasic display modes:\n-mm\t\tProduce machine-readable output (single -m for an obsolete format)\n-t\t\tShow bus tree\n\nDisplay options:\n-v\t\tBe verbose (-vv or -vvv for higher verbosity)\n-k\t\tShow kernel drivers handling each device\n-x\t\tShow hex-dump of the standard part of the config space\n-D\t\tAlways show domain numbers\n\nResolving of device ID's to names:\n-n\t\tShow numeric ID's\n-nn\t\tShow both textual and numeric ID's (names & numbers)\n\nSelection of devices:\n-s [[[[<domain>]:]<bus>]:][<slot>][.[<func>]]\tShow only devices in selected slots\n-d [<vendor>]:[<device>][:<class>]\t\tShow only devices with specified ID's")
		return pick(bad != "", 1, 0)
	}
	if o.has("version") {
		put(p, "lspci version 3.10.0\n")
		return 0
	}
	m := p.Deps.Machine
	count := func(k string) (n int) {
		for _, x := range o.seq {
			if x[0] == k {
				n++
			}
		}
		return n
	}
	num, verbose := count("n"), count("v")
	var out strings.Builder
	for _, d := range world.PCIs(m) {
		if s := o.get("s", ""); s != "" && !matchSlot(d.Slot, s) || !matchID(d, o.get("d", "")) {
			continue
		}
		if o.has("t") {
			fmt.Fprintf(&out, " +-%s\n", d.Slot)
			continue
		}
		slot, class := d.Slot, d.ClassName()
		if o.has("D") {
			slot = "0000:" + slot
		}
		if mm {
			ven, dev := d.Vendor, d.Device
			switch num {
			case 2:
				class, ven, dev = class+" ["+d.Class+"]", ven+" ["+d.ID[:4]+"]", dev+" ["+d.ID[5:]+"]"
			case 1:
				class, ven, dev = d.Class, d.ID[:4], d.ID[5:]
			}
			fmt.Fprintf(&out, "%s \"%s\" \"%s\" \"%s\"", slot, class, ven, dev)
			if d.Rev != "" {
				fmt.Fprintf(&out, " -r%s", d.Rev)
			}
			fmt.Fprintf(&out, " \"%s\" \"Device %s\"\n", d.Vendor, d.Sub[5:])
			continue
		}
		name := d.Vendor + " " + d.Device
		switch {
		case num == 1:
			class, name = d.Class, d.ID
		case num > 1:
			class = strings.TrimSuffix(class, " ["+d.Class+"]") + " [" + d.Class + "]"
			name += " [" + d.ID + "]"
		}
		out.WriteString(slot + " " + class + ": " + name)
		if d.Rev != "" {
			out.WriteString(" (rev " + d.Rev + ")")
		}
		if verbose > 0 && d.Class == "0300" {
			out.WriteString(" (prog-if 00 [VGA controller])")
		} else if verbose > 0 && d.Class == "0604" {
			out.WriteString(" (prog-if 00 [Normal decode])")
		}
		out.WriteByte('\n')
		if verbose > 0 || o.has("k") {
			lspciMore(&out, d, verbose, num)
		}
		if verbose > 0 {
			out.WriteByte('\n')
		}
	}
	put(p, out.String())
	return 0
}

func lspciMore(w *strings.Builder, d world.PCI, verbose, num int) {
	if d.Class != "0604" {
		fmt.Fprintf(w, "\tSubsystem: %s Device %s", d.Vendor, d.Sub[5:])
		if num > 1 {
			w.WriteString(" [" + d.Sub + "]")
		}
		w.WriteByte('\n')
	}
	if verbose > 0 {
		gpu := d.Class == "0302"
		if verbose > 1 {
			w.WriteString("\tControl: I/O- Mem+ BusMaster+ SpecCycle- MemWINV- VGASnoop- ParErr+ Stepping- SERR+ FastB2B- DisINTx+\n\tStatus: Cap+ 66MHz- UDF- FastB2B- ParErr- DEVSEL=fast >TAbort- <TAbort- <MAbort- >SERR- <PERR- INTx-\n\tLatency: 0\n")
		} else {
			w.WriteString("\tFlags: bus master, fast devsel, latency 0")
			fmt.Fprintf(w, ", IRQ %d, NUMA node %d, IOMMU group %d\n", 16+len(d.Device)%900, d.NUMA, 20+int(d.Slot[1])+int(d.Slot[0]))
		}
		if verbose > 1 {
			fmt.Fprintf(w, "\tNUMA node: %d\n\tIOMMU group: %d\n", d.NUMA, 20+int(d.Slot[1])+int(d.Slot[0]))
		}
		switch {
		case gpu:
			big := pick(d.ID == "10de:3182", "512G", "256G")
			fmt.Fprintf(w, "\tMemory at %s2042000000 (64-bit, prefetchable) [size=32M]\n\tMemory at %s000000000 (64-bit, prefetchable) [size=%s]\n\tMemory at %s2044000000 (64-bit, prefetchable) [size=32M]\n", d.Slot[:1], d.Slot[:2], big, d.Slot[:1])
			w.WriteString("\tCapabilities: <access denied>\n")
			if verbose > 1 {
				fmt.Fprintf(w, "\t\tLnkCap:\tPort #0, Speed %s, Width x16, ASPM not supported\n\t\tLnkSta:\tSpeed %[1]s, Width x16\n", pick(d.ID == "10de:3182", "64GT/s", "32GT/s"))
			}
		case d.Class != "0604":
			w.WriteString("\tMemory at 9f000000 (64-bit, non-prefetchable) [size=64K]\n\tCapabilities: <access denied>\n")
		default:
			w.WriteString("\tCapabilities: <access denied>\n")
		}
	}
	if d.Driver != "" {
		fmt.Fprintf(w, "\tKernel driver in use: %s\n", d.Driver)
	}
	if d.Modules != "" {
		fmt.Fprintf(w, "\tKernel modules: %s\n", d.Modules)
	}
}

// matchSlot applies lspci -s: "1a:", "1a:00.0", "0000:1a:00.0", ".0".
func matchSlot(slot, want string) bool {
	want = strings.ToLower(want)
	if strings.Count(want, ":") > 1 {
		want = want[strings.Index(want, ":")+1:]
	}
	bus, dev, _ := strings.Cut(want, ":")
	if !strings.Contains(want, ":") {
		bus, dev = "", want
	}
	dev, fn, hasFn := strings.Cut(dev, ".")
	pad := func(s string) string { return strings.Repeat("0", max(0, 2-len(s))) + s }
	return (bus == "" || bus == "*" || pad(bus) == slot[:2]) && (dev == "" || dev == "*" || pad(dev) == slot[3:5]) && (!hasFn || fn == "" || fn == "*" || fn == slot[6:])
}

// matchID applies lspci -d: "10de:", "10de:3182", "::0302".
func matchID(d world.PCI, want string) bool {
	if want == "" {
		return true
	}
	f := strings.SplitN(strings.ToLower(want), ":", 3)
	ok := func(i int, v string) bool {
		return i >= len(f) || f[i] == "" || f[i] == "*" || strings.TrimPrefix(f[i], "0x") == v
	}
	return ok(0, d.ID[:4]) && ok(1, d.ID[5:]) && (ok(2, d.Class) || len(f) > 2 && f[2] == d.Class[:2])
}

func lsusb(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args, "-t") {
		put(p, "/:  Bus 001.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/16p, 480M\n    |__ Port 011: Dev 002, If 0, Class=Hub, Driver=hub/5p, 480M\n        |__ Port 001: Dev 003, If 0, Class=Human Interface Device, Driver=usbhid, 480M\n/:  Bus 002.Port 001: Dev 001, Class=root_hub, Driver=xhci_hcd/10p, 20000M/x2\n")
		return 0
	}
	put(p, "Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\nBus 001 Device 002: ID 046b:ff01 American Megatrends, Inc. Virtual Hub\nBus 001 Device 003: ID 046b:ff20 American Megatrends, Inc. Virtual Hub\nBus 001 Device 004: ID 046b:ff31 American Megatrends, Inc. Virtual HDisk Device\nBus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub\n")
	return 0
}

func colon(guid string) string {
	g := strings.TrimPrefix(guid, "0x")
	return g[:4] + ":" + g[4:8] + ":" + g[8:12] + ":" + g[12:]
}

func ibstat(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	want := ""
	for _, a := range p.Args {
		switch {
		case a == "-l" || a == "--list_of_cas":
			for _, r := range world.RDMAs(m) {
				put(p, r.Name+"\n")
			}
			return 0
		case a != "" && a[0] != '-':
			want = a
		}
	}
	found := false
	for _, r := range world.RDMAs(m) {
		if want != "" && r.Name != want {
			continue
		}
		found = true
		state, phys := pick(r.Up, "Active", "Down"), pick(r.Up, "LinkUp", "Disabled")
		layer := pick(r.Ethernet, "Ethernet", "InfiniBand")
		if self(p) == "ibstatus" {
			say(p, "Infiniband device '%s' port 1 status:\n\tdefault gid:\t fe80:0000:0000:0000:%s\n\tbase lid:\t 0x%x\n\tsm lid:\t\t 0x%x\n\tstate:\t\t %s\n\tphys state:\t %s\n\trate:\t\t %d Gb/sec (4X %s)\n\tlink_layer:\t %s\n\n", r.Name, colon(r.GUID), r.Lid, 19, pick(r.Up, "4: ACTIVE", "1: DOWN"), pick(r.Up, "5: LinkUp", "3: Disabled"), r.Rate, pick(r.Rate == 800, "XDR", "NDR"), layer)
			continue
		}
		lid, sm := r.Lid, 19
		if r.Ethernet || !r.Up {
			lid, sm = 0, 0
		}
		say(p, "CA '%s'\n\tCA type: %s\n\tNumber of ports: 1\n\tFirmware version: %s\n\tHardware version: 0\n\tNode GUID: %s\n\tSystem image GUID: %[4]s\n\tPort 1:\n\t\tState: %s\n\t\tPhysical state: %s\n\t\tRate: %d\n\t\tBase lid: %d\n\t\tLMC: 0\n\t\tSM lid: %d\n\t\tCapability mask: %s\n\t\tPort GUID: %[4]s\n\t\tLink layer: %[11]s\n",
			r.Name, r.Type, r.FW, r.GUID, state, phys, r.Rate, lid, sm, pick(r.Ethernet, "0x00010000", "0xa741ec48"), layer)
	}
	if !found {
		warn(p, "ibwarn: [%d] mad_rpc_open_port: can't open UMAD port ((null):0)\nibstat: iberror: failed: stat of IB device '%s' failed: No such file or directory", p.PID, clip(want, 100))
		return 1
	}
	return 0
}

func ibvDevinfo(_ context.Context, p *shell.Proc) int {
	rs := world.RDMAs(p.Deps.Machine)
	if self(p) == "ibv_devices" || slices.Contains(p.Args, "-l") {
		if self(p) == "ibv_devices" {
			put(p, "    device          \t   node GUID\n    ------          \t----------------\n")
			for _, r := range rs {
				say(p, "    %-16s\t%s\n", r.Name, r.GUID[2:])
			}
			return 0
		}
		say(p, "%d HCAs found:\n", len(rs))
		for _, r := range rs {
			say(p, "\t%s\n", r.Name)
		}
		return 0
	}
	o, _ := getopt("d: i: v l", p.Args)
	for _, r := range rs {
		if d := o.get("d", ""); d != "" && d != r.Name {
			continue
		}
		say(p, "hca_id:\t%s\n\ttransport:\t\t\tInfiniBand (0)\n\tfw_ver:\t\t\t\t%s\n\tnode_guid:\t\t\t%s\n\tsys_image_guid:\t\t\t%[3]s\n\tvendor_id:\t\t\t0x02c9\n\tvendor_part_id:\t\t\t%s\n\thw_ver:\t\t\t\t0x0\n\tphys_port_cnt:\t\t\t1\n\t\tport:\t1\n\t\t\tstate:\t\t\t%s\n\t\t\tmax_mtu:\t\t4096 (5)\n\t\t\tactive_mtu:\t\t4096 (5)\n\t\t\tsm_lid:\t\t\t%d\n\t\t\tport_lid:\t\t%d\n\t\t\tport_lmc:\t\t0x00\n\t\t\tlink_layer:\t\t%s\n\n",
			r.Name, r.FW, colon(r.GUID), r.Type[2:], pick(r.Up, "PORT_ACTIVE (4)", "PORT_DOWN (1)"), pick(r.Up && !r.Ethernet, 19, 0), pick(r.Up && !r.Ethernet, r.Lid, 0), pick(r.Ethernet, "Ethernet", "InfiniBand"))
	}
	return 0
}

func ibdev2netdev(_ context.Context, p *shell.Proc) int {
	for _, r := range world.RDMAs(p.Deps.Machine) {
		if r.Net != "" {
			say(p, "%s port 1 ==> %s (%s)\n", r.Name, r.Net, pick(r.Up, "Up", "Down"))
		}
	}
	return 0
}

// rdma is the part of iproute2 that asks for the same devices.
func rdma(_ context.Context, p *shell.Proc) int {
	const usage = "Usage: rdma [ OPTIONS ] OBJECT { COMMAND | help }\n       rdma [ -f[orce] ] -b[atch] filename\nwhere  OBJECT := { dev | link | resource | system | statistic | help }\n       OPTIONS := { -V[ersion] | -d[etails] | -j[son] | -p[retty] -r[aw]}\n"
	args := slices.DeleteFunc(slices.Clone(p.Args), func(a string) bool { return strings.HasPrefix(a, "-") && a != "-V" })
	what := strings.Join(args[:min(len(args), 1)], "")
	want := ""
	if args = args[min(len(args), 1):]; len(args) > 0 && slices.Contains([]string{"show", "list"}, args[0]) {
		args = args[1:]
	}
	if len(args) > 0 {
		want, _, _ = strings.Cut(args[0], "/")
	}
	rs := world.RDMAs(p.Deps.Machine)
	if want != "" && !slices.ContainsFunc(rs, func(r world.RDMA) bool { return r.Name == want }) {
		warn(p, "Wrong device name")
		return 1
	}
	for i, r := range rs {
		switch {
		case what == "" || strings.HasPrefix("help", what) || !strings.HasPrefix("dev", what) && !strings.HasPrefix("link", what) && !strings.HasPrefix("system", what) && what != "-V":
			put(p, usage)
			return 0
		case what == "-V":
			put(p, "rdma utility, iproute2-6.1.0, libbpf 1.3.0\n")
			return 0
		case strings.HasPrefix("system", what):
			put(p, "netns shared copy-on-fork on\n")
			return 0
		case want != "" && want != r.Name:
		case strings.HasPrefix("dev", what):
			say(p, "%d: %s: node_type ca fw %s node_guid %s sys_image_guid %[4]s \n", i, r.Name, r.FW, colon(r.GUID))
		case r.Ethernet:
			say(p, "link %s/1 state %s physical_state %s netdev %s \n", r.Name, pick(r.Up, "ACTIVE", "DOWN"), pick(r.Up, "LINK_UP", "DISABLED"), r.Net)
		default:
			say(p, "link %s/1 subnet_prefix fe80:0000:0000:0000 lid %d sm_lid %d lmc 0 state %s physical_state %s \n", r.Name, pick(r.Up, r.Lid, 0), pick(r.Up, 19, 0), pick(r.Up, "ACTIVE", "DOWN"), pick(r.Up, "LINK_UP", "DISABLED"))
		}
	}
	return 0
}

func dcgmi(ctx context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	if len(p.Args) == 0 {
		put(p, "\n Usage: dcgmi\n   dcgmi subsystem\n   dcgmi -v\n\nFlags:\n  -h  --help          Displays usage information and exits.\n  -v  --version       Get DCGMI version information\n\n")
		return 1
	}
	const bar = "+--------+----------------------------------------------------------------------+\n"
	switch p.Args[0] {
	case "-v", "--version":
		say(p, "Version : %s\nBuild ID : 41\nBuild Date : 2026-06-24\nBuild Type : Release\nCommit ID : v%s\nBranch Name : rel_dcgm_4_6\nCPU Arch : x86_64\n\nHostengine build info: Version : %[1]s\n", m.Versions.DCGM, m.Versions.DCGM)
	case "discovery":
		say(p, "%d GPUs found (Active).\n%s| GPU ID | Device Information                                                   |\n%[2]s", len(m.GPUs), bar)
		for _, g := range m.GPUs {
			say(p, "| %-6d | %-68s |\n| %-6s | %-68s |\n| %-6s | %-68s |\n%s", g.Index, "Name: "+m.GPUName, "", "PCI Bus ID: "+g.BusID, "", "Device UUID: "+g.UUID, bar)
		}
		put(p, "2 NvSwitches found.\n+-----------+\n| Switch ID |\n+-----------+\n| 0         |\n| 1         |\n+-----------+\n4 ConnectX found.\n+----------+\n| ConnectX |\n+----------+\n| 0        |\n| 1        |\n| 2        |\n| 3        |\n+----------+\n0 CPUs found.\n"+bar+"| CPU ID | Device Information                                                   |\n"+bar+bar)
	case "diag":
		level, only := 1, ""
		for i, a := range p.Args {
			if (a == "-r" || a == "--run") && i+1 < len(p.Args) {
				v := p.Args[i+1]
				if n := slices.Index([]string{"", "short", "medium", "long", "xlong"}, v); n > 0 {
					level = n
				} else if n, err := strconv.Atoi(v); err == nil {
					level = min(max(n, 1), 4)
				} else {
					level, only = 4, v
				}
			}
		}
		l := cuda(p)
		idle := slices.DeleteFunc(slices.Clone(l), device.busy)
		const r = "+---------------------------+------------------------------------------------+\n"
		var rows strings.Builder
		row := func(a, b string) { fmt.Fprintf(&rows, "| %-25s | %-46s |\n", a, b) }
		sec := func(s string) {
			rows.WriteString("|-----  " + s + "  " + strings.Repeat("-", max(0, 18-len(s))) + "+------------------------------------------------|\n")
		}
		sec("Metadata")
		row("DCGM Version", m.Versions.DCGM)
		row("Driver Version Detected", m.Versions.Driver)
		row("GPU Device IDs Detected", m.GPUPCI[5:])
		found := false
		for _, x := range []struct {
			level       int
			part, tests string
		}{{1, "Deployment", "software"}, {2, "Integration", "pcie"}, {2, "Hardware", "memory"}, {3, "Hardware", "diagnostic nvbandwidth"}, {3, "Stress", "targeted_power targeted_stress memory_bandwidth"}, {4, "Stress", "memtest pulse_test"}} {
			for _, t := range strings.Fields(x.tests) {
				if x.level > level || only != "" && !slices.Contains(strings.Split(only, ","), t) {
					continue
				}
				found = true
				if x.level > 1 && len(idle) > 0 && !toil(ctx, p, idle, m.GPUMemMiB*3/4, 97, time.Duration(6+4*x.level)*time.Second) || !pause(ctx, p, time.Second) {
					return 130
				}
				if head := "|-----  " + x.part; !strings.Contains(rows.String(), head) {
					sec(x.part)
				}
				row(t, pick(x.level > 1 && len(idle) == 0, "Skip", "Pass"))
				for _, d := range l {
					row("", fmt.Sprintf("GPU%d: %s", d.Index, pick(x.level > 1 && d.busy(), "Skip", "Pass")))
				}
			}
		}
		box.Hold(p, nil)
		if !found {
			say(p, "Error: requested test \"%s\" was not found among possible test choices.\n", clip(only, 100))
			return 226
		}
		put(p, "Successfully ran diagnostic for group.\n"+r+"| Diagnostic                | Result                                         |\n+===========================+================================================+\n"+rows.String())
		put(p, r)
	case "health":
		put(p, "Health monitor systems report\n+---------------------------+--------------------------------------------------+\n| Overall Health            | Healthy                                          |\n+---------------------------+--------------------------------------------------+\n")
	default:
		put(p, "PARSE ERROR: Argument: "+clip(p.Args[0], 100)+"\n             Couldn't find match for argument\n\n")
		return 1
	}
	return 0
}
