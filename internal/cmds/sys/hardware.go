package sys

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	sbin(dmidecode, "dmidecode")
	bin(lshw, "lshw")
	bin(sensors, "sensors")
	bin(ipmitool, "ipmitool")
}

// dmi is one SMBIOS structure.
type dmi struct {
	typ, size int
	name      string
	kv        [][2]string
}

// slot is one for memory, and what is in it.
type slot struct {
	name, bank                         string
	gib, ranks                         int // gib is 0 for an empty one
	maker, serial, part, speed, runsAt string
}

func slots(m *identity.Machine) (l []slot) {
	for i := range 32 {
		x := slot{name: fmt.Sprintf("CPU%d_DIMM_%c%d", i/16, 'A'+i%16/2, i%2+1), bank: fmt.Sprintf("NODE %d", i/16), gib: 64, ranks: 2, maker: "Micron Technology", serial: strings.ToUpper(m.Own().Hex(fmt.Sprintf("dimm/%d", i), 8)),
			part: pick(world.B300(m), "MTC40F2046S1RC64BD1", "MTC40F2046S1RC56BD1"), speed: pick(world.B300(m), "6400", "5600"), runsAt: pick(world.B300(m), "6400", "5600")}
		if m.Serves() { // the first of the two to a channel
			x.bank, x.name, x.gib, x.ranks = "Not Specified", fmt.Sprintf("%c%d", 'A'+i/16, i%16+1), pick(i%16 < 8, world.MemoryGiB(m)/16, 0), 1
			x.maker, x.part, x.speed, x.runsAt = "00CE00B300CE", "M321R2GA3PB0-CWMXH", "5600", "5200"
		}
		l = append(l, x)
	}
	return l
}

func dmiTables(p *shell.Proc) []dmi {
	m := p.Deps.Machine
	if m.Serves() {
		return dellTables(m)
	}
	fw, c := world.FirmwareOf(m), world.CPUOf(m)
	const maker = "NVIDIA"
	l := []dmi{
		{0, 26, "BIOS Information", [][2]string{{"Vendor", "American Megatrends International, LLC."}, {"Version", fw.BIOS}, {"Release Date", fw.BIOSDate}, {"Address", "0xF0000"}, {"Runtime Size", "64 kB"}, {"ROM Size", "64 MB"}, {"BIOS Revision", "5.35"}}},
		{1, 27, "System Information", [][2]string{{"Manufacturer", maker}, {"Product Name", fw.Product}, {"Version", "A00"}, {"Serial Number", m.Serial}, {"UUID", world.SystemUUID(m)}, {"Wake-up Type", "Power Switch"}, {"SKU Number", "DGX"}, {"Family", "DGX"}}},
		{2, 15, "Base Board Information", [][2]string{{"Manufacturer", maker}, {"Product Name", fw.Product}, {"Version", "A00"}, {"Serial Number", world.BoardSerial(m)}, {"Asset Tag", "Not Specified"}, {"Type", "Motherboard"}}},
		{3, 22, "Chassis Information", [][2]string{{"Manufacturer", maker}, {"Type", "Rack Mount Chassis"}, {"Lock", "Not Present"}, {"Version", "A00"}, {"Serial Number", m.Serial}, {"Height", pick(world.B300(m), "8 U", "10 U")}}},
	}
	mhz := strings.TrimSuffix(c.MaxMHz, ".0000")
	for s := range 2 {
		l = append(l, dmi{4, 50, "Processor Information", [][2]string{{"Socket Designation", fmt.Sprintf("CPU%d", s)}, {"Type", "Central Processor"}, {"Family", "Xeon"}, {"Manufacturer", "Intel(R) Corporation"},
			{"Signature", fmt.Sprintf("Type 0, Family %d, Model %d, Stepping %d", c.Family, c.Model, c.Stepping)}, {"Version", m.CPUModel}, {"Voltage", "1.6 V"}, {"External Clock", "100 MHz"}, {"Max Speed", mhz + " MHz"}, {"Current Speed", strings.TrimSuffix(c.BogoMIPS, "00.00")[:1] + pick(world.B300(m), "300", "100") + " MHz"},
			{"Status", "Populated, Enabled"}, {"Core Count", fmt.Sprint(c.CoresPerSocket)}, {"Core Enabled", fmt.Sprint(c.CoresPerSocket)}, {"Thread Count", fmt.Sprint(c.CoresPerSocket * 2)}}})
	}
	l = append(l, dmi{16, 23, "Physical Memory Array", [][2]string{{"Location", "System Board Or Motherboard"}, {"Use", "System Memory"}, {"Error Correction Type", "Multi-bit ECC"}, {"Maximum Capacity", "8 TB"}, {"Number Of Devices", "32"}}})
	for _, x := range slots(m) {
		l = append(l, x.dmi())
	}
	return append(l, ipmiTable)
}

var ipmiTable = dmi{38, 18, "IPMI Device Information", [][2]string{{"Interface Type", "KCS (Keyboard Control Style)"}, {"Specification Version", "2.0"}, {"I2C Slave Address", "0x10"}, {"Base Address", "0x0000000000000CA2 (I/O)"}}}

// dmi is the slot as dmidecode has it.
func (x slot) dmi() dmi {
	where := [][2]string{{"Form Factor", "DIMM"}, {"Set", "None"}, {"Locator", x.name}, {"Bank Locator", x.bank}}
	if x.gib == 0 {
		return dmi{17, 92, "Memory Device", append(append([][2]string{{"Total Width", "Unknown"}, {"Data Width", "Unknown"}, {"Size", "No Module Installed"}}, where...), [2]string{"Type", "Unknown"}, [2]string{"Type Detail", "Unknown"})}
	}
	return dmi{17, 92, "Memory Device", append(append([][2]string{{"Total Width", "80 bits"}, {"Data Width", "64 bits"}, {"Size", fmt.Sprint(x.gib) + " GB"}}, where...), [][2]string{{"Type", "DDR5"}, {"Type Detail", "Synchronous Registered (Buffered)"},
		{"Speed", x.speed + " MT/s"}, {"Manufacturer", x.maker}, {"Serial Number", x.serial}, {"Part Number", x.part}, {"Rank", fmt.Sprint(x.ranks)}, {"Configured Memory Speed", x.runsAt + " MT/s"}, {"Configured Voltage", "1.1 V"}}...)}
}

// dellTables are those of the servers without GPUs.
func dellTables(m *identity.Machine) []dmi {
	fw, c := world.FirmwareOf(m), world.CPUOf(m)
	mhz, _ := strconv.ParseFloat(c.BogoMIPS, 64)
	l := []dmi{
		{0, 26, "BIOS Information", [][2]string{{"Vendor", fw.Vendor}, {"Version", fw.BIOS}, {"Release Date", fw.BIOSDate}, {"Address", "0xF0000"}, {"Runtime Size", "64 kB"}, {"ROM Size", "64 MB"}, {"BIOS Revision", fw.BIOS[:3]}}},
		{1, 27, "System Information", [][2]string{{"Manufacturer", fw.Vendor}, {"Product Name", fw.Product}, {"Version", "Not Specified"}, {"Serial Number", m.Serial}, {"UUID", world.SystemUUID(m)}, {"Wake-up Type", "Power Switch"}, {"SKU Number", world.DellSKU}, {"Family", "PowerEdge"}}},
		{2, 8, "Base Board Information", [][2]string{{"Manufacturer", fw.Vendor}, {"Product Name", world.BoardName(m)}, {"Version", "A01"}, {"Serial Number", "." + m.Serial + "." + world.BoardSerial(m) + "."}, {"Asset Tag", "Not Specified"}}},
		{3, 22, "Chassis Information", [][2]string{{"Manufacturer", fw.Vendor}, {"Type", "Rack Mount Chassis"}, {"Lock", "Present"}, {"Version", "Not Specified"}, {"Serial Number", m.Serial}, {"Height", "1 U"}}},
	}
	for s := range 2 {
		l = append(l, dmi{4, 50, "Processor Information", [][2]string{{"Socket Designation", fmt.Sprintf("CPU%d", s+1)}, {"Type", "Central Processor"}, {"Family", "Xeon"}, {"Manufacturer", "Intel"},
			{"Signature", fmt.Sprintf("Type 0, Family %d, Model %d, Stepping %d", c.Family, c.Model, c.Stepping)}, {"Version", m.CPUModel}, {"Voltage", "1.6 V"}, {"External Clock", "4800 MHz"}, {"Max Speed", "4000 MHz"}, {"Current Speed", fmt.Sprintf("%.0f MHz", mhz/2)},
			{"Status", "Populated, Enabled"}, {"Core Count", fmt.Sprint(c.CoresPerSocket)}, {"Core Enabled", fmt.Sprint(c.CoresPerSocket)}, {"Thread Count", fmt.Sprint(c.CoresPerSocket * 2)}}})
	}
	l = append(l, dmi{16, 23, "Physical Memory Array", [][2]string{{"Location", "System Board Or Motherboard"}, {"Use", "System Memory"}, {"Error Correction Type", "Multi-bit ECC"}, {"Maximum Capacity", "8 TB"}, {"Number Of Devices", "32"}}})
	for _, x := range slots(m) {
		l = append(l, x.dmi())
	}
	return append(l, ipmiTable)
}

func dmidecode(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("q,quiet s:,string t:,type d:,dev-mem u,dump h,help V,version H: no-sysfs oem-string:", p.Args)
	switch {
	case bad != "":
		return fail(p, 2, "invalid option -- '%s'", strings.TrimLeft(bad, "-"))
	case o.has("V"):
		put(p, "3.5\n")
		return 0
	case !root(p):
		put(p, "# dmidecode 3.5\n")
		warn(p, "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\nScanning /dev/mem for entry point.\n/dev/mem: Permission denied")
		return 1
	}
	all := dmiTables(p)
	value := func(typ int, key string) (out []string) {
		for _, d := range all {
			for _, kv := range d.kv {
				if d.typ == typ && kv[0] == key {
					out = append(out, kv[1])
				}
			}
		}
		return out
	}
	if s := o.get("s", ""); s != "" {
		k := map[string]struct {
			typ int
			key string
		}{"bios-vendor": {0, "Vendor"}, "bios-version": {0, "Version"}, "bios-release-date": {0, "Release Date"}, "bios-revision": {0, "BIOS Revision"}, "system-manufacturer": {1, "Manufacturer"}, "system-product-name": {1, "Product Name"}, "system-version": {1, "Version"}, "system-serial-number": {1, "Serial Number"}, "system-uuid": {1, "UUID"}, "system-sku-number": {1, "SKU Number"}, "system-family": {1, "Family"},
			"baseboard-manufacturer": {2, "Manufacturer"}, "baseboard-product-name": {2, "Product Name"}, "baseboard-version": {2, "Version"}, "baseboard-serial-number": {2, "Serial Number"}, "baseboard-asset-tag": {2, "Asset Tag"}, "chassis-manufacturer": {3, "Manufacturer"}, "chassis-type": {3, "Type"}, "chassis-version": {3, "Version"}, "chassis-serial-number": {3, "Serial Number"},
			"processor-family": {4, "Family"}, "processor-manufacturer": {4, "Manufacturer"}, "processor-version": {4, "Version"}, "processor-frequency": {4, "Current Speed"}}[s]
		if k.key == "" {
			warn(p, "Invalid string keyword: %s\nValid string keywords are:\n  bios-vendor\n  bios-version\n  bios-release-date\n  system-manufacturer\n  system-product-name\n  system-version\n  system-serial-number\n  system-uuid\n  baseboard-manufacturer\n  baseboard-product-name\n  baseboard-serial-number\n  chassis-type\n  processor-family\n  processor-manufacturer\n  processor-version\n  processor-frequency", clip(s, 200))
			return 2
		}
		put(p, strings.Join(value(k.typ, k.key), "\n")+"\n")
		return 0
	}
	groups := map[string][]string{"bios": {"0", "13"}, "system": {"1", "12", "15", "23", "32"}, "baseboard": {"2", "10", "41"}, "chassis": {"3"}, "processor": {"4"}, "memory": {"5", "6", "16", "17"}, "cache": {"7"}, "connector": {"8"}, "slot": {"9"}}
	var want []string
	for _, t := range o.all("t") {
		for _, f := range strings.Split(t, ",") {
			want = append(want, pick(groups[f] != nil, groups[f], []string{f})...)
		}
	}
	var b strings.Builder
	if !o.has("q") {
		b.WriteString("# dmidecode 3.5\nGetting SMBIOS data from sysfs.\nSMBIOS 3.6.0 present.\n")
		if len(want) == 0 {
			b.WriteString("Table at 0x6D8E3000.\n")
		}
		b.WriteByte('\n')
	}
	for i, d := range all {
		if len(want) > 0 && !slices.Contains(want, fmt.Sprint(d.typ)) {
			continue
		}
		if !o.has("q") {
			fmt.Fprintf(&b, "Handle 0x%04X, DMI type %d, %d bytes\n", i, d.typ, d.size)
		}
		b.WriteString(d.name + "\n")
		for _, kv := range d.kv {
			b.WriteString("\t" + kv[0] + ": " + kv[1] + "\n")
		}
		b.WriteByte('\n')
	}
	put(p, b.String())
	return 0
}

func lshw(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	class, short, bad := "", false, ""
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; a {
		case "-short":
			short = true
		case "-C", "-c", "-class":
			if i++; i < len(p.Args) {
				class = p.Args[i]
			}
		case "-businfo", "-html", "-xml", "-json", "-numeric", "-quiet", "-sanitize", "-disable":
		case "-version":
			put(p, "B.02.19.git.2021.06.19.996aaad9c7-2ubuntu0.24.04.1\n")
			return 0
		default:
			bad = a
		}
	}
	if bad != "" {
		warn(p, "Hardware Lister (lshw) - B.02.19.git.2021.06.19.996aaad9c7-2ubuntu0.24.04.1\nusage: lshw [-format] [-options ...]\n       lshw -version\n\n\t-version        print program version (B.02.19.git.2021.06.19.996aaad9c7-2ubuntu0.24.04.1)\n\nformat can be\n\t-html           output hardware tree as HTML\n\t-xml            output hardware tree as XML\n\t-json           output hardware tree as a JSON object\n\t-short          output hardware paths\n\t-businfo        output bus information\n")
		return 1
	}
	type item struct{ path, dev, class, desc, id, bus, extra string }
	fw := world.FirmwareOf(m)
	l := []item{{"", "", "system", fw.Product + " (" + pick(m.Serves(), world.DellSKU, "DGX") + ")", "system", "", ""}, {"/0", "", "bus", world.BoardName(m), "core", "", ""}, {"/0/0", "", "memory", "64KiB BIOS", "firmware", "", ""}, {"/0/1", "", "memory", pick(m.Serves(), fmt.Sprint(world.MemoryGiB(m))+"GiB", "2TiB") + " System Memory", "memory", "", ""}}
	for i, x := range slots(m) {
		l = append(l, item{fmt.Sprintf("/0/1/%x", i), "", "memory", pick(x.gib == 0, "[empty]", fmt.Sprintf("%dGiB DIMM DDR5 Synchronous Registered (Buffered) %s MHz", x.gib, x.speed)), fmt.Sprintf("bank:%d", i), "", ""})
	}
	for i := range 2 {
		l = append(l, item{fmt.Sprintf("/0/%d", 40+i), "", "processor", m.CPUModel, fmt.Sprintf("cpu:%d", i), fmt.Sprintf("cpu@%d", i), ""})
	}
	net := map[string]string{}
	for _, n := range nics(p) {
		net[n.PCI] = n.Name
	}
	disk := map[string]string{}
	for _, d := range world.Disks(m) {
		disk[d.PCI] = "/dev/" + strings.TrimSuffix(d.Name, "n1")
	}
	classes := map[string]string{"03": "display", "02": "network", "01": "storage", "06": "bridge", "0c": "bus", "08": "generic"}
	for i, d := range world.PCIs(m) {
		c := classes[d.Class[:2]]
		if d.Class == "0604" && !strings.Contains(d.Device, "NVSwitch") {
			continue
		}
		dev := net[d.Slot] + disk[d.Slot]
		if strings.HasPrefix(d.ID, "10de") && c == "display" {
			dev = ""
		}
		l = append(l, item{fmt.Sprintf("/0/%x/0", 0x100+i), dev, c, d.Device, map[string]string{"display": "display", "network": "network", "storage": "nvme"}[c], "pci@0000:" + d.Slot, d.Vendor + "\x00" + d.Driver})
	}
	if class != "" {
		l = slices.DeleteFunc(l, func(x item) bool { return x.class != class && (class != "disk" || x.class != "storage") })
	}
	if short {
		rows := [][]string{{"H/W path", "Device", "Class", "Description"}}
		for _, x := range l {
			rows = append(rows, []string{x.path, x.dev, x.class, x.desc})
		}
		t := table(rows, "llll", "  ")
		head, rest, _ := strings.Cut(t, "\n")
		width := 0
		for _, x := range strings.Split(rest, "\n") {
			width = max(width, len(x))
		}
		put(p, head+"\n"+strings.Repeat("=", min(width, 64))+"\n"+rest)
		return 0
	}
	var b strings.Builder
	if class == "" {
		b.WriteString(hostName(p) + "\n")
	}
	for _, x := range l {
		vendor, driver, _ := strings.Cut(x.extra, "\x00")
		b.WriteString("  *-" + x.id + "\n")
		b.WriteString("       description: " + map[string]string{"display": "3D controller", "network": "Ethernet interface", "storage": "NVMe device", "processor": "CPU"}[x.class] + "\n       product: " + x.desc + "\n")
		if vendor != "" {
			b.WriteString("       vendor: " + vendor + "\n")
		}
		if x.bus != "" {
			b.WriteString("       bus info: " + x.bus + "\n")
		}
		if x.dev != "" {
			b.WriteString("       logical name: " + x.dev + "\n")
		}
		if driver != "" {
			b.WriteString("       configuration: driver=" + driver + " latency=0\n")
		}
	}
	put(p, b.String())
	if !root(p) {
		put(p, "WARNING: output may be incomplete or inaccurate, you should run this program as super-user.\n")
	}
	return 0
}

func sensors(_ context.Context, p *shell.Proc) int {
	m, now := p.Deps.Machine, p.Now()
	var b strings.Builder
	for s := range 2 {
		t := world.CPUTemp(m, s, now)
		fmt.Fprintf(&b, "coretemp-isa-%04d\nAdapter: ISA adapter\nPackage id %d:  +%d.0°C  (high = +93.0°C, crit = +103.0°C)\n", s, s, t)
		for c := range world.CPUOf(m).CoresPerSocket {
			fmt.Fprintf(&b, "%-14s +%d.0°C  (high = +93.0°C, crit = +103.0°C)\n", fmt.Sprintf("Core %d:", c), t-4-(c*7+int(now.Unix()/5))%9)
		}
		b.WriteByte('\n')
	}
	for i, d := range world.Disks(m) {
		fmt.Fprintf(&b, "nvme-pci-%s00\nAdapter: PCI adapter\nComposite:    +%.1f°C  (low  = -40.1°C, high = +76.8°C)\n                       (crit = +84.8°C)\n\n", d.PCI[:2], 36.9+float64((i*3)%7))
	}
	put(p, b.String())
	return 0
}
