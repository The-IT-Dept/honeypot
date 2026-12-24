package winshell

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// object is a thing with named properties: what WMI, and PowerShell's commands, return.
type object struct {
	class string // "Win32_OperatingSystem", "System.Diagnostics.Process"
	props []prop
	brief []string // the properties shown when nobody says which
}

type prop struct {
	name string
	val  any
}

func newObject(class string, kv ...any) *object {
	o := &object{class: class}
	for i := 0; i+1 < len(kv); i += 2 {
		o.props = append(o.props, prop{kv[i].(string), kv[i+1]})
	}
	return o
}

func (o *object) get(name string) (any, bool) {
	for _, p := range o.props {
		if strings.EqualFold(p.name, name) {
			return p.val, true
		}
	}
	return nil, false
}

func (o *object) put(name string, v any) {
	for i := range o.props {
		if strings.EqualFold(o.props[i].name, name) {
			o.props[i].val = v
			return
		}
	}
	if len(o.props) < 4096 {
		o.props = append(o.props, prop{name, v})
	}
}

// wmiAliases are wmic's names for classes.
var wmiAliases = map[string]string{
	"os": "Win32_OperatingSystem", "cpu": "Win32_Processor", "computersystem": "Win32_ComputerSystem", "process": "Win32_Process", "logicaldisk": "Win32_LogicalDisk",
	"useraccount": "Win32_UserAccount", "shadowcopy": "Win32_ShadowCopy", "bios": "Win32_BIOS", "service": "Win32_Service", "memorychip": "Win32_PhysicalMemory",
	"nicconfig": "Win32_NetworkAdapterConfiguration", "diskdrive": "Win32_DiskDrive", "csproduct": "Win32_ComputerSystemProduct", "baseboard": "Win32_BaseBoard",
	"qfe": "Win32_QuickFixEngineering", "startup": "Win32_StartupCommand", "product": "Win32_Product", "group": "Win32_Group",
}

// cim returns the instances of a WMI class. ok is false for a class there is none of.
func (f *frame) cim(class string) (out []*object, ok bool) {
	m, now := f.m, f.now()
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	add := func(brief string, kv ...any) *object {
		o := newObject(class, kv...)
		o.brief = strings.Fields(brief)
		out = append(out, o)
		return o
	}
	switch strings.ToLower(class) {
	case "win32_operatingsystem":
		add("SystemDirectory Organization BuildNumber RegisteredUser SerialNumber Version", "BootDevice", `\Device\HarddiskVolume1`, "BuildNumber", fmt.Sprint(BuildNum), "BuildType", "Multiprocessor Free",
			"Caption", osName, "CSName", m.WinHostname, "FreePhysicalMemory", freeKiB(m, now), "InstallDate", installed(m), "LastBootUpTime", BootTime(m), "LocalDateTime", now,
			"Manufacturer", "Microsoft Corporation", "Name", osName+`|C:\Windows|\Device\Harddisk0\Partition3`, "NumberOfProcesses", int64(len(f.h.procs)+88), "NumberOfUsers", int64(2),
			"Organization", "", "OSArchitecture", "64-bit", "ProductType", int64(3), "RegisteredUser", "Windows User", "SerialNumber", productID(m), "Status", "OK", "SystemDirectory", `C:\Windows\system32`,
			"TotalVisibleMemorySize", int64(memoryKiB), "Version", "10.0.26100", "WindowsDirectory", `C:\Windows`)
	case "win32_computersystem":
		add("Domain Manufacturer Model Name PrimaryOwnerName TotalPhysicalMemory", "Caption", m.WinHostname, "Domain", Domain(m), "DomainRole", int64(3), "HypervisorPresent", false,
			"Manufacturer", "Dell Inc.", "Model", "Precision 7960 Tower", "Name", m.WinHostname, "NumberOfLogicalProcessors", int64(cpuLogic), "NumberOfProcessors", int64(1), "PartOfDomain", true,
			"PrimaryOwnerName", "Windows User", "SystemType", "x64-based PC", "TotalPhysicalMemory", int64(memoryKiB)*1024, "UserName", m.WinHostname+`\`+renderUser(m))
	case "win32_processor":
		add("DeviceID Name Caption MaxClockSpeed SocketDesignation Manufacturer", "AddressWidth", int64(64), "Caption", "Intel64 Family 6 Model 143 Stepping 8", "CurrentClockSpeed", int64(2500), "DeviceID", "CPU0",
			"LoadPercentage", 6+(now.Unix()/7)%9, "Manufacturer", "GenuineIntel", "MaxClockSpeed", int64(2500), "Name", cpuName, "NumberOfCores", int64(cpuCores), "NumberOfLogicalProcessors", int64(cpuLogic),
			"SocketDesignation", "CPU 0", "Status", "OK")
	case "win32_videocontroller":
		for i := range GPUs(m) {
			add("Name AdapterRAM DriverVersion VideoProcessor", "AdapterCompatibility", "NVIDIA", "AdapterRAM", int64(4293918720), "Caption", GPUName, "DeviceID", fmt.Sprintf("VideoController%d", i+1), "DriverVersion", winDriver,
				"Name", GPUName, "PNPDeviceID", fmt.Sprintf(`PCI\VEN_10DE&DEV_2BB1&SUBSYS_204B10DE&REV_A1\%s`, m.Seed.Hex(fmt.Sprint("win/pnp/", i), 16)), "Status", "OK", "VideoProcessor", GPUName)
		}
		add("Name AdapterRAM DriverVersion VideoProcessor", "AdapterCompatibility", "Microsoft", "AdapterRAM", int64(1073741824), "Caption", "Microsoft Remote Display Adapter", "DeviceID", "VideoController3",
			"DriverVersion", "10.0.26100.1", "Name", "Microsoft Remote Display Adapter", "PNPDeviceID", `SWD\REMOTEDISPLAYENUM\RDPIDD_INDIRECTDISPLAY&SESSIONID_0002`, "Status", "OK", "VideoProcessor", "")
	case "win32_logicaldisk":
		for _, d := range []struct {
			l     byte
			size  int64
			label string
		}{{'C', diskC, ""}, {'D', diskD, "DATA"}} {
			add("DeviceID DriveType ProviderName FreeSpace Size VolumeName", "Caption", string(d.l)+":", "Description", "Local Fixed Disk", "DeviceID", string(d.l)+":", "DriveType", int64(3), "FileSystem", "NTFS",
				"FreeSpace", freeBytes(m, d.l, now), "Name", string(d.l)+":", "ProviderName", nil, "Size", d.size, "VolumeName", d.label, "VolumeSerialNumber", strings.ReplaceAll(volume(m, d.l), "-", ""))
		}
	case "win32_useraccount":
		for _, a := range f.h.accounts {
			dom, id := m.WinHostname, "machine"
			if a.domain {
				dom, id = m.WinDomain, "domain"
			}
			add("AccountType Caption Domain SID FullName Name", "AccountType", int64(512), "Caption", dom+`\`+a.name, "Description", a.comment, "Disabled", a.disabled, "Domain", dom, "FullName", a.full,
				"LocalAccount", !a.domain, "Name", a.name, "PasswordRequired", true, "SID", fmt.Sprintf("%s-%d", sid(m, id), a.rid), "Status", map[bool]string{true: "Degraded", false: "OK"}[a.disabled])
		}
	case "win32_process":
		for _, p := range f.h.procs {
			line := p.line
			if line == "" && p.path != "" {
				line = p.path
			}
			add("ProcessId Name HandleCount WorkingSetSize VirtualSize", "Caption", p.name, "CommandLine", line, "CreationDate", p.start, "ExecutablePath", p.path, "Handle", fmt.Sprint(p.pid), "HandleCount", 120+p.kib%700, "Name", p.name,
				"ParentProcessId", int64(p.parent), "ProcessId", int64(p.pid), "SessionId", int64(p.num), "ThreadCount", 2+p.kib%40, "VirtualSize", 2203318222848+p.kib*1024, "WorkingSetSize", p.kib*1024)
		}
	case "win32_service":
		for _, s := range f.h.services {
			state, mode := "Stopped", "Manual"
			if s.running {
				state = "Running"
			}
			if s.auto {
				mode = "Auto"
			}
			add("ProcessId Name StartMode State Status ExitCode", "Caption", s.display, "DisplayName", s.display, "ExitCode", int64(0), "Name", s.name, "PathName", s.path, "ProcessId", int64(s.pid),
				"Started", s.running, "StartMode", mode, "StartName", s.user, "State", state, "Status", "OK")
		}
	case "win32_shadowcopy":
		if f.h.shadows {
			at := BootTime(m).Add(41 * time.Hour)
			add("ID InstallDate DeviceObject VolumeName", "DeviceObject", `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1`, "ID", "{"+strings.ToUpper(m.Seed.UUID("win/shadow"))+"}", "InstallDate", at,
				"OriginatingMachine", FQDN(m), "VolumeName", `\\?\Volume{`+m.Seed.UUID("win/volume/id")+`}\`)
		}
	case "win32_bios":
		add("SMBIOSBIOSVersion Manufacturer Name SerialNumber Version", "Manufacturer", "Dell Inc.", "Name", "2.9.0", "ReleaseDate", time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC), "SerialNumber", serial(m),
			"SMBIOSBIOSVersion", "2.9.0", "Version", "DELL   - 1072009")
	case "win32_baseboard":
		add("Manufacturer Model Name SerialNumber Product", "Manufacturer", "Dell Inc.", "Product", "0H4T0X", "SerialNumber", "/"+serial(m)+"/CNFCW00", "Version", "A01")
	case "win32_computersystemproduct":
		add("IdentifyingNumber Name Vendor Version", "IdentifyingNumber", serial(m), "Name", "Precision 7960 Tower", "UUID", strings.ToUpper(m.Seed.UUID("win/uuid")), "Vendor", "Dell Inc.", "Version", "")
	case "win32_physicalmemory":
		for i := range 8 {
			add("Capacity DeviceLocator Manufacturer PartNumber Speed", "BankLabel", "", "Capacity", int64(64)<<30, "DeviceLocator", fmt.Sprintf("DIMM %d", i+1), "Manufacturer", "00AD00B300AD", "PartNumber", "HMCG94AGBRA181N", "Speed", int64(4800))
		}
	case "win32_diskdrive":
		add("DeviceID Caption Partitions Size Model", "Caption", "Dell Ent NVMe PM1743 RI E3.S 3.84TB", "DeviceID", `\\.\PHYSICALDRIVE0`, "Model", "Dell Ent NVMe PM1743 RI E3.S 3.84TB", "Partitions", int64(3), "Size", int64(3840750581760))
		add("DeviceID Caption Partitions Size Model", "Caption", "Dell Ent NVMe PM1743 RI E3.S 15.36TB", "DeviceID", `\\.\PHYSICALDRIVE1`, "Model", "Dell Ent NVMe PM1743 RI E3.S 15.36TB", "Partitions", int64(1), "Size", int64(15363005829120))
	case "win32_networkadapterconfiguration":
		add("DHCPEnabled IPAddress DefaultIPGateway DNSDomain ServiceName Description Index", "DefaultIPGateway", []any{m.Gateway.String()}, "Description", nicName, "DHCPEnabled", false, "DNSDomain", "", "Index", int64(1),
			"IPAddress", []any{m.WinIP.String(), linkLocal(m)}, "IPEnabled", true, "IPSubnet", []any{"255.255.255.0", "64"}, "MACAddress", strings.ToUpper(m.WinMAC), "ServiceName", "ixgbs")
	case "win32_quickfixengineering":
		for i, kb := range hotfixes {
			add("Source Description HotFixID InstalledBy InstalledOn", "Description", []string{"Update", "Security Update", "Update"}[i], "HotFixID", kb, "InstalledBy", `NT AUTHORITY\SYSTEM`, "InstalledOn", BootTime(m).Truncate(24*time.Hour), "Source", m.WinHostname)
		}
	case "win32_startupcommand":
		for _, k := range []string{`HKEY_LOCAL_MACHINE\` + runKey, `HKEY_CURRENT_USER\` + runKey} {
			for _, v := range f.regValues(k) {
				add("Command User Caption", "Caption", v.name, "Command", v.data, "Location", k, "User", "Public")
			}
		}
	case "win32_group":
		for _, g := range groupNames {
			add("SID Name Caption Domain", "Caption", m.WinHostname+`\`+g[0], "Domain", m.WinHostname, "Name", g[0], "SID", g[1])
		}
	case "win32_product":
		for _, p := range [][3]string{{"NVIDIA CUDA Runtime 13.0", "13.0", "NVIDIA Corporation"}, {"Microsoft SQL Server 2022 (64-bit)", "16.0.1000.6", "Microsoft Corporation"}, {"PowerShell 7-x64", ps7Version + ".0", "Microsoft Corporation"}} {
			add("IdentifyingNumber Name Vendor Version Caption", "IdentifyingNumber", "{"+strings.ToUpper(m.Seed.UUID("win/product/"+p[0]))+"}", "Name", p[0], "Vendor", p[2], "Version", p[1], "Caption", p[0])
		}
	default:
		return nil, false
	}
	return out, true
}

// Instance is a thing that WMI knows, for clients that ask from afar.
type Instance struct {
	Class string
	Names []string
	Vals  []any // string, int64, bool, time.Time, []any of strings, or nil
}

// WMI answers a query: SELECT ... FROM class WHERE ..., or only the name of a class. The class is as Windows writes it,
// and "" if there is none of that name. ok is false for something that is no query.
func (s *Shell) WMI(q string) (class string, rows []Instance, ok bool) {
	want, cond := []string{"*"}, ""
	if f := strings.Fields(q); len(f) != 1 {
		if len(f) < 4 || !strings.EqualFold(f[0], "select") {
			return "", nil, false
		}
		i := slices.IndexFunc(f, func(w string) bool { return strings.EqualFold(w, "from") })
		if i < 2 || i+1 >= len(f) {
			return "", nil, false
		}
		want = strings.FieldsFunc(strings.Join(f[1:i], " "), func(r rune) bool { return r == ',' || r == ' ' })
		if q = f[i+1]; len(f) > i+2 {
			if cond = strings.Join(f[i+3:], " "); !strings.EqualFold(f[i+2], "where") || cond == "" {
				return "", nil, false
			}
		}
	}
	i := slices.IndexFunc(cimClasses, func(c string) bool { return strings.EqualFold(c, q) })
	if i < 0 {
		return "", nil, true
	}
	class = cimClasses[i]
	all, _ := s.top.cim(class)
	for _, o := range all {
		if cond != "" && !wql(o, cond) {
			continue
		}
		x := Instance{Class: class}
		for _, p := range o.props {
			if want[0] == "*" || slices.ContainsFunc(want, func(w string) bool { return strings.EqualFold(w, p.name) }) {
				x.Names, x.Vals = append(x.Names, p.name), append(x.Vals, p.val)
			}
		}
		rows = append(rows, x)
	}
	return class, rows, true
}

// WMITime is a time as WMI writes it.
func WMITime(t time.Time) string { return wmiText(t) }

var cimClasses = []string{"Win32_OperatingSystem", "Win32_ComputerSystem", "Win32_Processor", "Win32_VideoController", "Win32_LogicalDisk", "Win32_UserAccount", "Win32_Process", "Win32_Service", "Win32_ShadowCopy",
	"Win32_BIOS", "Win32_BaseBoard", "Win32_ComputerSystemProduct", "Win32_PhysicalMemory", "Win32_DiskDrive", "Win32_NetworkAdapterConfiguration", "Win32_QuickFixEngineering", "Win32_StartupCommand", "Win32_Group", "Win32_Product"}

const nicName = "Intel(R) Ethernet Controller X550"

var hotfixes = []string{"KB5134631", "KB5143580", "KB5134634"}
