package sys

import (
	"encoding/xml"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// node is a line of nvidia-smi -q: a value, or a heading with children.
type node struct {
	label, value string
	kids         []*node
	heading      bool
}

// qText is one GPU's part of nvidia-smi -q. Each line starts with its depth and ">"; items are divided by "|", and what
// follows "{" is one level deeper. $NAME is filled in from the reading.
const qText = `1> Product Name = $NAME | Product Brand = NVIDIA | Product Architecture = Blackwell | Display Mode = $DEPR | Display Attached = Yes | Display Active = Disabled | Persistence Mode = Enabled
1> Addressing Mode = None | MIG Mode { Current = Disabled | Pending = Disabled
1> Accounting Mode = Disabled | Accounting Mode Buffer Size = 4000 | Driver Model { Current = N/A | Pending = N/A
1> Serial Number = $SERIAL | GPU UUID = $UUID | GPU PDI = 0x$PDI | Minor Number = $INDEX | VBIOS Version = $VBIOS | MultiGPU Board = No | Board ID = 0x$BOARD | Board Part Number = $BPART | GPU Part Number = $GPART
1> FRU Part Number = N/A | Platform Info { Chassis Serial Number =  | Slot Number = N/A | Tray Index = N/A | Host ID = 1 | Peer Type = Switch Connected | Module Id = $MODULE | GPU Fabric GUID = 0x$GUID
1> Inforom Version { Image Version = $INFOROM | OEM Object = 2.1 | ECC Object = 7.16 | Power Management Object = N/A
1> Inforom BBX Object Flush { Latest Timestamp = $FLUSH | Latest Duration = $TOOK us
1> GPU Operation Mode { Current = N/A | Pending = N/A
1> GPU C2C Mode = Disabled | GPU Virtualization Mode { Virtualization Mode = None | Host VGPU Mode = N/A | vGPU Heterogeneous Mode = N/A
1> GPU Recovery Action = None | GSP Firmware Version = $DRIVER | IBMNPU { Relaxed Ordering Mode = N/A
1> PCI { Bus = 0x$BUS | Device = 0x00 | Domain = 0x0000 | Base Classcode = 0x3 | Sub Classcode = 0x2 | Device Id = 0x$DEVICE | Bus Id = $BUSID | Sub System Id = 0x$SUBSYS | GPU Link Info {
3> PCIe Generation { Max = $GEN | Current = $GEN | Device Current = $GEN | Device Max = $GEN | Host Max = $GEN
3> Link Width { Max = 16x | Current = 16x
2> Bridge Chip { Type = N/A | Firmware = N/A
2> Replays Since Reset = 0 | Replay Number Rollovers = 0 | Tx Throughput = $TX KB/s | Rx Throughput = $RX KB/s | Atomic Caps Outbound = $ATOMIC | Atomic Caps Inbound = $ATOMIC
1> Fan Speed = N/A | Performance State = P0 | Clocks Event Reasons { Idle = $ISIDLE | Applications Clocks Setting = Not Active | SW Power Cap = $CAPPED | HW Slowdown = Not Active
3> HW Thermal Slowdown = Not Active | HW Power Brake Slowdown = Not Active
2> Sync Boost = Not Active | SW Thermal Slowdown = Not Active | Display Clock Setting = Not Active
1> Clocks Event Reasons Counters { SW Power Capping = $CAPUS us | Sync Boost = 0 us | SW Thermal Slowdown = 0 us | HW Thermal Slowdown = 0 us | HW Power Braking = 0 us
1> Sparse Operation Mode = N/A | FB Memory Usage { Total = $TOTAL MiB | Reserved = 735 MiB | Used = $USED MiB | Free = $FREE MiB
1> BAR1 Memory Usage { Total = $BAR1 MiB | Used = 9 MiB | Free = $BARFREE MiB
1> Conf Compute Protected Memory Usage { Total = 0 MiB | Used = 0 MiB | Free = 0 MiB
1> Compute Mode = $COMPUTE | Utilization { GPU = $UTIL % | Memory = $MUTIL % | Encoder = 0 % | Decoder = 0 % | JPEG = 0 % | OFA = 0 %
1> Encoder Stats { Active Sessions = 0 | Average FPS = 0 | Average Latency = 0
1> FBC Stats { Active Sessions = 0 | Average FPS = 0 | Average Latency = 0
1> DRAM Encryption Mode { Current = N/A | Pending = N/A
1> ECC Mode { Current = Enabled | Pending = Enabled
1> ECC Errors { Volatile { SRAM Correctable = 0 | SRAM Uncorrectable Parity = 0 | SRAM Uncorrectable SEC-DED = 0 | DRAM Correctable = 0 | DRAM Uncorrectable = 0
2> Aggregate { SRAM Correctable = 0 | SRAM Uncorrectable Parity = 0 | SRAM Uncorrectable SEC-DED = 0 | DRAM Correctable = 0 | DRAM Uncorrectable = 0 | SRAM Threshold Exceeded = No
2> Aggregate Uncorrectable SRAM Sources { SRAM L2 = 0 | SRAM SM = 0 | SRAM Microcontroller = 0 | SRAM PCIE = 0 | SRAM Other = 0
2> Channel Repair Pending = No | TPC Repair Pending = No | Unrepairable Memory = No
1> Retired Pages { Single Bit ECC = N/A | Double Bit ECC = N/A | Pending Page Blacklist = N/A
1> Remapped Rows { Correctable Error = 0 | Inactive Correctable Error = 0 | Uncorrectable Error = 0 | Inactive Uncorrectable Error = 0 | Pending = No | Remapping Failure Occurred = No | Bank Remap Availability Histogram { Max = 3840 bank(s) | High = 0 bank(s) | Partial = 0 bank(s) | Low = 0 bank(s) | None = 0 bank(s)
1> Temperature { GPU Current Temp = $TEMP C | GPU T.Limit Temp = $TLIMIT C | GPU Shutdown T.Limit Temp = -5 C | GPU Slowdown T.Limit Temp = -3 C | GPU Max Operating T.Limit Temp = 0 C | GPU Target Temperature = N/A | Memory Current Temp = $MTEMP C | Memory Max Operating T.Limit Temp = 0 C
1> GPU Power Readings { Average Power Draw = $POWER W | Instantaneous Power Draw = $INSTANT W | Current Power Limit = $LIMIT W | Requested Power Limit = $LIMIT W | Default Power Limit = $MAXW W | Min Power Limit = 200.00 W | Max Power Limit = $MAXW W
1> GPU Memory Power Readings  { Average Power Draw = $MPOWER W | Instantaneous Power Draw = N/A
1> Module Power Readings { Average Power Draw = N/A | Instantaneous Power Draw = N/A | Current Power Limit = N/A | Requested Power Limit = N/A | Default Power Limit = N/A | Min Power Limit = N/A | Max Power Limit = N/A
1> Power Smoothing = Insufficient Permissions | Workload Power Profiles { Requested Profiles = N/A | Enforced Profiles = N/A
1> Clocks { Graphics = $SM MHz | SM = $SM MHz | Memory = $MEM MHz | Video = $VIDEO MHz
1> Applications Clocks { Graphics = $DEPR | Memory = $DEPR
1> Default Applications Clocks { Graphics = $DEPR | Memory = $DEPR
1> Deferred Clocks { Memory = N/A
1> Max Clocks { Graphics = $MAXSM MHz | SM = $MAXSM MHz | Memory = 3996 MHz | Video = $MAXSM MHz
1> Max Customer Boost Clocks { Graphics = $MAXSM MHz
1> Clock Policy { Auto Boost = N/A | Auto Boost Default = N/A
1> Fabric { State = Completed | Status = Success | CliqueId = 0 | ClusterUUID = $CLUSTER | Health { Summary = Healthy | Bandwidth = N/A | Route Recovery in progress = N/A | Route Unhealthy = N/A | Access Timeout Recovery = False | Incorrect Configuration = N/A | Partition Assigned = N/A
$PROCESSES
1> Capabilities { EGM = disabled`

// qGPU is one GPU's tree.
func qGPU(p *shell.Proc, g gpu) []*node {
	m := p.Deps.Machine
	fw := world.FirmwareOf(m)
	id := fmt.Sprintf("gpu/%d", g.Index)
	bar := pick(world.B300(m), 524288, 262144)
	idle := g.PID == 0
	procs := "1> Processes = None"
	if !idle {
		procs = "1> Processes {"
		for i, u := range g.users {
			procs += pick(i > 0, "\n2>", "") + fmt.Sprintf(" GPU instance ID = N/A | Compute instance ID = N/A | Process ID = %d\n3> Type = C | Name = %s | Used GPU Memory = %d MiB", u.PID, strings.NewReplacer("|", " ", "\n", " ", "{", " ").Replace(u.Name), u.MiB)
		}
	}
	dev := func(id string) string { return strings.ToUpper(id) + "10DE" }
	v := map[string]string{"PROCESSES": procs, "NAME": m.GPUName, "DEPR": strings.Trim(deprecated, "[]"), "SERIAL": g.Serial, "UUID": g.UUID, "PDI": m.Own().Hex(id+"/pdi", 16), "INDEX": strconv.Itoa(g.Index),
		"VBIOS": fw.VBIOS, "BOARD": strings.ToLower(g.BusID[9:11]) + "00", "BPART": fw.BoardPart, "GPART": fw.GPUPart, "MODULE": strconv.Itoa(g.Index + 1), "GUID": "b0" + m.Own().Hex(id+"/fabric", 14), "INFOROM": fw.InfoROM,
		"FLUSH": m.Boot.Add(p.Now().Sub(m.Boot).Truncate(86400e9) - 86400e9).Add(time.Duration(m.Own().Int(id+"/flush", 86_400_000)) * time.Millisecond).Format("2006/01/02 15:04:05.000"), "TOOK": strconv.Itoa(51_000 + m.Own().Int(id+"/took", 19_000)), "DRIVER": m.Versions.Driver, "BUS": g.BusID[9:11], "BUSID": g.BusID, "DEVICE": dev(m.GPUPCI[5:]), "SUBSYS": dev(subsystem(p)),
		"GEN": pick(world.B300(m), "6", "5"), "TX": strconv.Itoa(993 + g.UtilPct*12091), "RX": strconv.Itoa(817 + g.UtilPct*9552), "ATOMIC": "FETCHADD_32 FETCHADD_64 SWAP_32 SWAP_64 CAS_32 CAS_64 ",
		"ISIDLE": pick(idle, "Active", "Not Active"), "CAPPED": pick(idle, "Not Active", "Active"), "CAPUS": strconv.FormatInt(p.Now().Sub(m.Boot).Microseconds()/int64(7+g.Index%3), 10), "TOTAL": strconv.Itoa(m.GPUMemMiB), "USED": strconv.Itoa(g.MemUsedMiB),
		"FREE": strconv.Itoa(m.GPUMemMiB - 734 - g.MemUsedMiB), "BAR1": strconv.Itoa(bar), "BARFREE": strconv.Itoa(bar - 9), "COMPUTE": g.Compute, "UTIL": strconv.Itoa(g.UtilPct), "MUTIL": strconv.Itoa(g.MemUtilPct),
		"TEMP": strconv.Itoa(g.TempC), "TLIMIT": strconv.Itoa(87 - g.TempC), "MTEMP": strconv.Itoa(g.MemTempC), "POWER": fmt.Sprintf("%.2f", g.PowerW), "INSTANT": fmt.Sprintf("%.2f", instant(g)), "LIMIT": fmt.Sprintf("%.2f", g.Limit),
		"MAXW": fmt.Sprintf("%d.00", m.GPUPowerW), "MPOWER": fmt.Sprintf("%.2f", 17.75+g.PowerW/11*float64(g.UtilPct)/100), "SM": strconv.Itoa(g.SMClockMHz), "MEM": strconv.Itoa(g.MemClkMHz), "VIDEO": strconv.Itoa(video(g)), "MAXSM": strconv.Itoa(maxSM(p)),
		"CLUSTER": m.Own().UUID("fabric")}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) }) // $UTIL before $UT…
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, "$"+k, v[k])
	}
	return parseTree(strings.NewReplacer(pairs...).Replace(strings.Replace(qText, "$PROCESSES", procs, 1)))
}

// parseTree reads the notation of qText.
func parseTree(s string) []*node {
	top := &node{}
	at := []*node{top} // the open heading at each depth
	for line := range strings.SplitSeq(s, "\n") {
		n, rest, _ := strings.Cut(line, "> ")
		depth, _ := strconv.Atoi(n)
		for rest != "" {
			i := strings.IndexAny(rest, "|{")
			item, heading := rest, false
			if i >= 0 {
				item, heading = rest[:i], rest[i] == '{'
				rest = strings.TrimPrefix(rest[i+1:], " ")
			} else {
				rest = ""
			}
			x := &node{heading: heading}
			if i >= 0 {
				item = strings.TrimSuffix(item, " ")
			}
			if x.label = item; !heading {
				x.label, x.value, _ = strings.Cut(item, " = ")
			}
			depth = min(max(1, depth), len(at))
			up := at[depth-1]
			up.kids = append(up.kids, x)
			at = at[:depth]
			if at = append(at, x); heading {
				depth++
			}
		}
	}
	return top.kids
}

// sections maps what -d takes to the parts it shows.
var sections = map[string][]string{
	"MEMORY":      {"FB Memory Usage", "BAR1 Memory Usage", "Conf Compute Protected Memory Usage"},
	"UTILIZATION": {"Utilization"}, "ECC": {"ECC Mode", "ECC Errors"}, "TEMPERATURE": {"Temperature"},
	"POWER":   {"GPU Power Readings", "GPU Memory Power Readings ", "Module Power Readings", "Power Smoothing", "Workload Power Profiles"},
	"CLOCK":   {"Clocks", "Applications Clocks", "Default Applications Clocks", "Deferred Clocks", "Max Clocks", "Max Customer Boost Clocks", "Clock Policy"},
	"COMPUTE": {"Compute Mode"}, "PIDS": {"Processes"}, "PERFORMANCE": {"Performance State", "Clocks Event Reasons", "Sparse Operation Mode"},
	"PAGE_RETIREMENT": {"Retired Pages"}, "ACCOUNTING": {"Accounting Mode", "Accounting Mode Buffer Size"}, "ENCODER_STATS": {"Encoder Stats"}, "FBC_STATS": {"FBC Stats"}, "ROW_REMAPPER": {"Remapped Rows"},
	"SUPPORTED_CLOCKS": {}, "SUPPORTED_GPU_TARGET_TEMP": {}, "VOLTAGE": {}, "RESET_STATUS": {}, "GSP_FIRMWARE_VERSION": {"GSP Firmware Version"}, "POWER_SMOOTHING": {"Power Smoothing"}, "POWER_PROFILES": {"Workload Power Profiles"},
}

func smiFull(p *shell.Proc, sel []gpu, show string, w *strings.Builder) int {
	var only []string
	if show != "" {
		for _, s := range strings.Split(show, ",") {
			l, ok := sections[strings.ToUpper(strings.TrimSpace(s))]
			if !ok {
				fmt.Fprintf(w, "Invalid combination of input arguments. Please run 'nvidia-smi -h' for help.\n\n")
				return 2
			}
			only = append(only, l...)
		}
	}
	v := p.Deps.Machine.Versions
	w.WriteString("\n==============NVSMI LOG==============\n\n")
	line := func(depth, col int, k, val string) {
		fmt.Fprintf(w, "%-*s: %s\n", col, strings.Repeat("    ", depth)+k, val)
	}
	line(0, 55, "Timestamp", p.Now().UTC().Format("Mon Jan _2 15:04:05 2006"))
	line(0, 55, "Driver Version", v.Driver)
	line(0, 55, "CUDA Version", v.CUDA)
	w.WriteByte('\n')
	line(0, 55, "Attached GPUs", strconv.Itoa(len(p.Deps.Machine.GPUs)))
	var dump func(l []*node, depth, col int)
	dump = func(l []*node, depth, col int) {
		for _, n := range l {
			if depth == 1 && show != "" && !slices.Contains(only, n.label) {
				continue
			}
			if !n.heading {
				line(depth, col, n.label, n.value)
			} else {
				w.WriteString(strings.Repeat("    ", depth) + n.label + "\n")
			}
			dump(n.kids, depth+1, pick(n.label == "Processes", 42, col))
		}
	}
	for i, g := range sel {
		if i > 0 {
			w.WriteByte('\n')
		}
		w.WriteString("GPU " + g.BusID + "\n")
		dump(qGPU(p, g), 1, 55)
	}
	w.WriteByte('\n')
	return 0
}

// tags are the XML names that do not follow from the label.
var tags = map[string]string{"Persistence Mode": "persistence_mode", "GPU UUID": "uuid", "Serial Number": "serial", "GPU PDI": "pdi", "Minor Number": "minor_number", "VBIOS Version": "vbios_version", "PCI": "pci", "Bus": "pci_bus", "Device": "pci_device", "Domain": "pci_domain",
	"Device Id": "pci_device_id", "Bus Id": "pci_bus_id", "Sub System Id": "pci_sub_system_id", "GPU Link Info": "pci_gpu_link_info", "PCIe Generation": "pcie_gen", "Link Width": "link_widths", "Inforom Version": "inforom_version", "Image Version": "img_version", "OEM Object": "oem_object", "ECC Object": "ecc_object",
	"Power Management Object": "pwr_object", "GPU Current Temp": "gpu_temp", "GPU T.Limit Temp": "gpu_temp_tlimit", "GPU Shutdown T.Limit Temp": "gpu_temp_max_tlimit_threshold", "GPU Slowdown T.Limit Temp": "gpu_temp_slow_tlimit_threshold", "GPU Max Operating T.Limit Temp": "gpu_temp_max_gpu_tlimit_threshold", "GPU Target Temperature": "gpu_target_temperature",
	"Memory Current Temp": "memory_temp", "Memory Max Operating T.Limit Temp": "gpu_temp_max_mem_tlimit_threshold", "Instantaneous Power Draw": "instant_power_draw", "Fan Speed": "fan_speed", "MIG Mode": "mig_mode", "Tx Throughput": "tx_util", "Rx Throughput": "rx_util", "Process ID": "pid", "Name": "process_name", "Used GPU Memory": "used_memory",
	"Clocks Event Reasons": "clocks_event_reasons", "Idle": "clocks_event_reason_gpu_idle", "SW Power Cap": "clocks_event_reason_sw_power_cap", "HW Slowdown": "clocks_event_reason_hw_slowdown", "Sparse Operation Mode": "sparse_operation_mode"}

func xmlTag(parent, label string) string {
	switch {
	case parent == "Utilization":
		return strings.ToLower(label) + "_util"
	case (parent == "Clocks" || parent == "Max Clocks" || parent == "Applications Clocks") && label != "":
		if label == "Memory" {
			return "mem_clock"
		}
		return strings.ToLower(label) + "_clock"
	case parent == "MIG Mode", parent == "ECC Mode":
		return strings.ToLower(label) + pick(parent == "MIG Mode", "_mig", "_ecc")
	}
	if t := tags[label]; t != "" {
		return t
	}
	s := strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 32
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r == ' ', r == '-':
			return '_'
		}
		return -1
	}, strings.TrimSpace(label))
	return s
}

func smiXML(p *shell.Proc, sel []gpu, w *strings.Builder) {
	v := p.Deps.Machine.Versions
	fmt.Fprintf(w, "<?xml version=\"1.0\" ?>\n<!DOCTYPE nvidia_smi_log SYSTEM \"nvsmi_device_v12.dtd\">\n<nvidia_smi_log>\n\t<timestamp>%s</timestamp>\n\t<driver_version>%s</driver_version>\n\t<cuda_version>%s</cuda_version>\n\t<attached_gpus>%d</attached_gpus>\n",
		p.Now().UTC().Format("Mon Jan _2 15:04:05 2006"), v.Driver, v.CUDA, len(p.Deps.Machine.GPUs))
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var dump func(parent string, l []*node, depth int)
	dump = func(parent string, l []*node, depth int) {
		in := strings.Repeat("\t", depth)
		for _, n := range l {
			t := xmlTag(parent, n.label)
			switch {
			case n.label == "Processes":
				w.WriteString(in + "<processes>\n")
				if n.heading {
					w.WriteString(in + "\t<process_info>\n")
					var flat []*node
					for _, k := range n.kids {
						flat = append(append(flat, k), k.kids...)
					}
					dump("", flat, depth+2)
					w.WriteString(in + "\t</process_info>\n")
				}
				w.WriteString(in + "</processes>\n")
			case n.heading:
				w.WriteString(in + "<" + t + ">\n")
				dump(n.label, n.kids, depth+1)
				w.WriteString(in + "</" + t + ">\n")
			default:
				w.WriteString(in + "<" + t + ">" + esc(n.value) + "</" + t + ">\n")
				if len(n.kids) > 0 {
					dump(n.label, n.kids, depth)
				}
			}
		}
	}
	for _, g := range sel {
		fmt.Fprintf(w, "\t<gpu id=\"%s\">\n", g.BusID)
		dump("", qGPU(p, g), 2)
		w.WriteString("\t</gpu>\n")
	}
	w.WriteString("</nvidia_smi_log>\n")
}

// smiTopo prints the machine's topology. The matrix comes from which GPU shares a switch with which adapter.
func smiTopo(p *shell.Proc, args []string) int {
	m := p.Deps.Machine
	o, bad := getopt("m,matrix mp,matrix_pci h,help i: c: n: p p2p: C M", args)
	if bad != "" || len(o.seq) == 0 || o.has("h") {
		put(p, "\n    topo -- Display topological information about the system.\n\n    Usage: nvidia-smi topo [options]\n\n    Options include:\n    [-m | --matrix]: Display the GPUDirect communication matrix for the system.\n    [-mp | --matrix_pci]: Display the GPUDirect communication matrix for the system (PCI Only).\n    [-i | --id]: Enumeration index, PCI bus ID or UUID.\n    [-c | --cpu]: CPU number for which to display all GPUs with an affinity.\n    [-p2p | --p2pstatus]: Displays the p2p status between the GPUs of a given p2p capability\n\n")
		return pick(bad != "", 2, 0)
	}
	r := world.RDMAs(m)
	n := len(m.GPUs)
	numa := func(i int) int {
		if i < n {
			return pick(i < 4, 0, 1)
		}
		return pick(r[i-n].PCI >= "80", 1, 0)
	}
	link := func(i, j int) string {
		switch {
		case i == j:
			return " X "
		case i < n && j < n:
			return "NV18"
		case numa(i) != numa(j):
			return "SYS"
		case i < n && r[j-n].GPU == i, j < n && r[i-n].GPU == j:
			return "PXB"
		case i >= n && j >= n && r[i-n].PCI[:2] == r[j-n].PCI[:2]:
			return "PIX"
		}
		return "NODE"
	}
	var b strings.Builder
	b.WriteString("\t\x1b[4m")
	for i := range m.GPUs {
		fmt.Fprintf(&b, "GPU%d\t", i)
	}
	for i := range r {
		fmt.Fprintf(&b, "NIC%d\t", i)
	}
	b.WriteString("CPU Affinity\tNUMA Affinity\tGPU NUMA ID\x1b[0m\n")
	for i := range n + len(r) {
		b.WriteString(pick(i < n, "GPU"+strconv.Itoa(i), "NIC"+strconv.Itoa(i-n)) + "\t")
		for j := range n + len(r) {
			b.WriteString(link(i, j) + "\t")
		}
		if i < n {
			fmt.Fprintf(&b, "%s\t%d\t\tN/A\n", world.NodeCPUs(m, numa(i)), numa(i))
		} else {
			b.WriteString("\t\t\t\n")
		}
	}
	b.WriteString("\nLegend:\n\n  X    = Self\n  SYS  = Connection traversing PCIe as well as the SMP interconnect between NUMA nodes (e.g., QPI/UPI)\n  NODE = Connection traversing PCIe as well as the interconnect between PCIe Host Bridges within a NUMA node\n  PHB  = Connection traversing PCIe as well as a PCIe Host Bridge (typically the CPU)\n  PXB  = Connection traversing multiple PCIe bridges (without traversing the PCIe Host Bridge)\n  PIX  = Connection traversing at most a single PCIe bridge\n  NV#  = Connection traversing a bonded set of # NVLinks\n\nNIC Legend:\n\n")
	for i, x := range r {
		fmt.Fprintf(&b, "  NIC%d: %s\n", i, x.Name)
	}
	b.WriteByte('\n')
	put(p, b.String())
	return 0
}

func smiNVLink(p *shell.Proc, args []string) int {
	o, bad := getopt("s,status c,capabilities p,pcibusid R,remotelinkinfo e,errorcounters i:,id l:,link h,help gt:,getthroughput", args)
	if bad != "" || len(o.seq) == 0 || o.has("h") {
		put(p, "\n    nvlink -- Display NvLink information.\n\n    Usage: nvidia-smi nvlink [options]\n\n    Options include:\n    [-h | --help]: Display help information\n    [-i | --id]: Enumeration index, PCI bus ID or UUID.\n    [-l | --link]: Limit a command to a specific link.\n    [-s | --status]: Display link state (active/inactive).\n    [-c | --capabilities]: Display link capabilities.\n\n")
		return pick(bad != "", 2, 0)
	}
	sel, ok := selectGPUs(p, o.get("i", ""))
	if !ok {
		put(p, "No devices were found\n")
		return 6
	}
	for _, g := range sel {
		say(p, "GPU %d: %s (UUID: %s)\n", g.Index, p.Deps.Machine.GPUName, g.UUID)
		for l := range 18 {
			switch {
			case o.has("e"):
				say(p, "\t Link %d: Replay Errors: 0\n\t Link %[1]d: Recovery Errors: 0\n\t Link %[1]d: CRC Errors: 0\n", l)
			case o.has("c"):
				say(p, "\t Link %d, P2P is supported: true\n\t Link %[1]d, Access to system memory supported: true\n\t Link %[1]d, P2P atomics supported: true\n\t Link %[1]d, System memory atomics supported: true\n\t Link %[1]d, SLI is supported: true\n\t Link %[1]d, Link is supported: true\n", l)
			case o.has("R", "p"):
				say(p, "\t Link %d: Remote Device 00000000:%02X:00.0: Link %d\n", l, 5+l%2, l)
			default:
				say(p, "\t Link %d: 53.125 GB/s\n", l)
			}
		}
	}
	return 0
}

func smiFieldHelp() string {
	var names []string
	for n, f := range fields {
		if f.name == "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	b := "List of valid properties to query for the switch \"--query-gpu=\":\n\n"
	for _, n := range names {
		b += "\"" + n + "\"\nThe " + strings.NewReplacer(".", " ", "_", " ").Replace(n) + " of the GPU.\n\n"
	}
	return b
}

func smiHelp(v string) string {
	return "NVIDIA System Management Interface -- v" + v + `

NVSMI provides monitoring information for Tesla and select Quadro devices.
The data is presented in either a plain text or an XML format, via stdout or a file.
NVSMI also provides several management operations for changing the device state.

Note that the functionality of NVSMI is exposed through the NVML C-based
library. See the NVIDIA developer website for more information about NVML.
Python wrappers to NVML are also available.  The output of NVSMI is
not guaranteed to be backwards compatible; NVML and the bindings are backwards
compatible.

http://developer.nvidia.com/nvidia-management-library-nvml/
http://pypi.python.org/pypi/nvidia-ml-py/

Supported products:
- Full Support
    - All Tesla products, starting with the Kepler architecture
    - All Quadro products, starting with the Kepler architecture
    - All GRID products, starting with the Kepler architecture
    - GeForce Titan products, starting with the Kepler architecture
- Limited Support
    - All Geforce products, starting with the Kepler architecture
nvidia-smi [OPTION1 [ARG1]] [OPTION2 [ARG2]] ...

    -h,   --help                Print usage information and exit.

  LIST OPTIONS:

    -L,   --list-gpus           Display a list of GPUs connected to the system.

    -B,   --list-excluded-gpus  Display a list of excluded GPUs in the system.

  SUMMARY OPTIONS:

    <no arguments>              Show a summary of GPUs connected to the system.

    [plus any of]

    -i,   --id=                 Target a specific GPU.
    -f,   --filename=           Log to a specified file, rather than to stdout.
    -l,   --loop=               Probe until Ctrl+C at specified second interval.

  QUERY OPTIONS:

    -q,   --query               Display GPU or Unit info.

    [plus any of]

    -u,   --unit                Show unit, rather than GPU, attributes.
    -i,   --id=                 Target a specific GPU or Unit.
    -f,   --filename=           Log to a specified file, rather than to stdout.
    -x,   --xml-format          Produce XML output.
          --dtd                 When showing xml output, embed DTD.
    -d,   --display=            Display only selected information: MEMORY,
                                    UTILIZATION, ECC, TEMPERATURE, POWER, CLOCK,
                                    COMPUTE, PIDS, PERFORMANCE, SUPPORTED_CLOCKS,
                                    PAGE_RETIREMENT, ACCOUNTING, ENCODER_STATS,
                                    SUPPORTED_GPU_TARGET_TEMP, VOLTAGE, FBC_STATS
                                    ROW_REMAPPER, RESET_STATUS, GSP_FIRMWARE_VERSION
                                Flags can be combined with comma e.g. ECC,POWER.
    -l,   --loop=               Probe until Ctrl+C at specified second interval.

    -lms, --loop-ms=            Probe until Ctrl+C at specified millisecond interval.

  SELECTIVE QUERY OPTIONS:

    Allows the caller to pass an explicit list of properties to query.

    [one of]

    --query-gpu                 Information about GPU.
                                Call --help-query-gpu for more info.
    --query-supported-clocks    List of supported clocks.
    --query-compute-apps        List of currently active compute processes.
    --query-accounted-apps      List of accounted compute processes.
    --query-retired-pages       List of device memory pages that have been retired.
    --query-remapped-rows       Information about remapped rows.

    [mandatory]

    --format=                   Comma separated list of format options:
                                  csv - comma separated values (MANDATORY)
                                  noheader - skip the first line with column headers
                                  nounits - don't print units for numerical
                                             values

  DEVICE MODIFICATION OPTIONS:

    [any one of]

    -e,   --ecc-config=         Toggle ECC support: 0/DISABLED, 1/ENABLED
    -p,   --reset-ecc-errors=   Reset ECC error counts: 0/VOLATILE, 1/AGGREGATE
    -c,   --compute-mode=       Set MODE for compute applications:
                                0/DEFAULT, 1/EXCLUSIVE_THREAD (DEPRECATED),
                                2/PROHIBITED, 3/EXCLUSIVE_PROCESS
    -r    --gpu-reset           Trigger reset of the GPU.
    -pl   --power-limit=        Specifies maximum power management limit in watts.
    -mig  --multi-instance-gpu= Enable or disable Multi Instance GPU: 0/DISABLED, 1/ENABLED
    -lgc  --lock-gpu-clocks=    Specifies <minGpuClock,maxGpuClock> clocks as a pair.
    -rgc  --reset-gpu-clocks    Resets the Gpu clocks to the default values.

   [plus optional]

    -i,   --id=                 Target a specific GPU.

  DEVICE MONITORING:
    dmon                        Displays device stats in scrolling format.
                                "nvidia-smi dmon -h" for more information.
    pmon                        Displays process stats in scrolling format.
                                "nvidia-smi pmon -h" for more information.

  TOPOLOGY:
    topo                        Displays device/system topology. "nvidia-smi topo -h" for more information.

  NVLINK:
    nvlink                      Displays device nvlink information. "nvidia-smi nvlink -h" for more information.

Please see the nvidia-smi(1) manual page for more detailed information.
`
}
