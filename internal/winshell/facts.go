package winshell

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// What the Windows machine is. Everything else about it comes from identity.Machine.
const (
	Build     = "10.0.26100.34034"
	BuildNum  = ntlm.Build
	osName    = "Microsoft Windows Server 2025 Datacenter"
	GPUName   = "NVIDIA RTX PRO 6000 Blackwell Workstation Edition"
	gpuMiB    = 97887
	gpuWatts  = 600
	driver    = "582.99"
	winDriver = "32.0.15.8299"
	cuda      = "13.0"
	cpuName   = "Intel(R) Xeon(R) w7-3565X"
	cpuCores  = 32
	cpuLogic  = 64
	memoryKiB = 536481792 // 523,908 MB, as systeminfo has it
	diskC     = int64(3839998238720)
	diskD     = int64(15362991419392)
)

// Domain is the DNS name of the machine's Active Directory domain.
func Domain(m *identity.Machine) string { return m.WinDNSDomain }

// FQDN is the machine's DNS name.
func FQDN(m *identity.Machine) string { return m.WinHostname + "." + Domain(m) }

// GPUs are the machine's cards.
func GPUs(m *identity.Machine) []identity.GPU {
	var out []identity.GPU
	for i, bus := range []string{"17", "65"} {
		l := fmt.Sprintf("win/gpu/%d", i)
		out = append(out, identity.GPU{Index: i, UUID: "GPU-" + m.Seed.UUID(l), Serial: "179" + m.Seed.Digits(l+"/serial", 10),
			BusID: "00000000:" + bus + ":00.0", Minor: i})
	}
	return out
}

// BootTime is when Windows last started: some days after the Linux server did, and well after its last update.
func BootTime(m *identity.Machine) time.Time {
	return m.First.Add(time.Duration(3600+m.Seed.Int("win/boot", 15*24*3600)) * time.Second).Truncate(time.Second).UTC()
}

func installed(m *identity.Machine) time.Time {
	return m.Installed.Add(-time.Duration(m.Seed.Int("win/installed", 40*24*3600)) * time.Second).UTC()
}

// sid returns the machine's or the domain's security identifier.
func sid(m *identity.Machine, of string) string {
	n := func(i int) uint32 {
		return uint32(500_000_000 + m.Seed.Int(fmt.Sprintf("win/sid/%s/%d", of, i), 3_700_000_000))
	}
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", n(0), n(1), n(2))
}

// SID is the identifier of the domain, to which that of an account adds its number.
func SID(m *identity.Machine) string { return sid(m, "domain") }

// volume is a drive's serial number.
func volume(m *identity.Machine, drive byte) string {
	h := strings.ToUpper(m.Seed.Hex("win/volume/"+string(drive), 8))
	return h[:4] + "-" + h[4:]
}

// linkLocal is the network card's IPv6 address. Windows makes it at random, not from the MAC.
func linkLocal(m *identity.Machine) string {
	h := m.Seed.Hex("win/ll", 16)
	return "fe80::" + strings.TrimLeft(h[:4], "0") + ":" + strings.TrimLeft(h[4:8], "0") + ":" + strings.TrimLeft(h[8:12], "0") + ":" + strings.TrimLeft(h[12:], "0")
}

func serial(m *identity.Machine) string { return strings.ToUpper(m.Seed.Hex("win/serial", 7)) }

func productID(m *identity.Machine) string {
	return "00491-" + m.Seed.Digits("win/pid/a", 5) + "-" + m.Seed.Digits("win/pid/b", 5) + "-AA" + m.Seed.Digits("win/pid/c", 3)
}

// dashes writes a MAC address as Windows does.
func dashes(mac string) string { return strings.ToUpper(strings.ReplaceAll(mac, ":", "-")) }

// freeBytes is the space left on a drive; it wanders a little, as a busy machine's does.
func freeBytes(m *identity.Machine, drive byte, now time.Time) int64 {
	total, frac := diskC, 0.6+float64(m.Seed.Int("win/free/c", 150))/1000
	if drive == 'D' {
		total, frac = diskD, 0.25+float64(m.Seed.Int("win/free/d", 200))/1000
	}
	t := float64(now.Unix())
	return (int64(float64(total)*frac) + int64(180e6*math.Sin(t/811)) + int64(9e6*math.Sin(t/23))) &^ 4095
}

// freeKiB is the memory not in use.
func freeKiB(m *identity.Machine, now time.Time) int64 {
	base := 405_000_000 + int64(m.Seed.Int("win/mem", 40_000_000))
	return base + int64(900_000*math.Sin(float64(now.Unix())/307))
}

// account is a local or domain user.
type account struct {
	name     string
	full     string
	comment  string
	rid      int
	password string
	disabled bool
	domain   bool
	set      time.Time // of the password
	last     time.Time // logon
}

func baseAccounts(m *identity.Machine) []*account {
	at, boot := installed(m), BootTime(m)
	return []*account{
		{name: "Administrator", comment: "Built-in account for administering the computer/domain", rid: 500, set: at, last: boot.Add(7 * time.Hour)},
		{name: "DefaultAccount", comment: "A user account managed by the system.", rid: 503, disabled: true},
		{name: "Guest", comment: "Built-in account for guest access to the computer/domain", rid: 501, disabled: true},
		{name: renderUser(m), full: "Render Service", comment: "Runs queued GPU jobs", rid: 1001, set: at.Add(3 * time.Hour), last: boot.Add(11 * time.Minute)},
		{name: "WDAGUtilityAccount", comment: "A user account managed and used by the system for Windows Defender Application Guard scenarios.", rid: 504, disabled: true},
	}
}

func renderUser(m *identity.Machine) string {
	return m.Pick("win/render", "render", "gpusvc", "svc-render", "simjobs")
}

// baitPassword is a password left lying about. It opens nothing.
func baitPassword(m *identity.Machine, label string) string {
	words := []string{"Harbour", "Copper", "Lantern", "Falcon", "Granite", "Willow", "Summit", "Marble", "Orchid", "Timber"}
	l := "win/bait/" + label
	return m.Pick(l, words...) + m.Pick(l+"/s", "!", "#", "@", "$") + m.Seed.Digits(l+"/n", 4) + strings.ToLower(m.Seed.Hex(l+"/h", 2))
}

// process is a line of tasklist.
type process struct {
	name    string
	pid     int
	parent  int
	session string // "Services", "Console", "RDP-Tcp#2"
	num     int
	kib     int64
	user    string
	path    string
	line    string // the command line, when it is more than the path
	title   string
	cpu     time.Duration
	start   time.Time
	hosts   []string // the services in a svchost
	guarded bool     // killing it is refused
}

func baseProcesses(m *identity.Machine) []*process {
	const sys = `C:\Windows\System32\`
	boot := BootTime(m)
	pid := 0
	next := func(label string, step int) int { pid += 4 * (1 + m.Seed.Int("win/pid/"+label, step)); return pid }
	var out []*process
	add := func(name, path string, kib int64, user string, svcs ...string) *process {
		n := len(out)
		p := &process{name: name, pid: next(fmt.Sprint(name, n), 60), parent: 0, session: "Services", kib: kib&^3 + int64(m.Seed.Int(fmt.Sprint("win/kib/", n), 900))*4,
			user: user, path: path, start: boot.Add(time.Duration(n) * 300 * time.Millisecond), hosts: svcs, cpu: time.Duration(m.Seed.Int(fmt.Sprint("win/cpu/", n), 900)) * time.Second}
		out = append(out, p)
		return p
	}
	const system, local, network = `NT AUTHORITY\SYSTEM`, `NT AUTHORITY\LOCAL SERVICE`, `NT AUTHORITY\NETWORK SERVICE`
	out = append(out, &process{name: "System Idle Process", session: "Services", kib: 8, user: system, start: boot, guarded: true},
		&process{name: "System", pid: 4, session: "Services", kib: 144, user: system, start: boot, guarded: true})
	pid = 120
	for _, x := range []struct {
		n string
		k int64
	}{{"Registry", 84212}, {"smss.exe", 1264}, {"csrss.exe", 6180}, {"wininit.exe", 7244}, {"csrss.exe", 5820}, {"winlogon.exe", 11404}, {"services.exe", 12860}, {"lsass.exe", 27340}} {
		p := add(x.n, sys+x.n, x.k, system)
		p.guarded = true
		if x.n == "winlogon.exe" || len(out) == 7 {
			p.session, p.num = "Console", 1
		}
	}
	services := out[len(out)-2].pid
	svchost := sys + "svchost.exe"
	add("svchost.exe", svchost, 31804, system, "BrokerInfrastructure", "DcomLaunch", "PlugPlay", "Power", "SystemEventsBroker").line = svchost + " -k DcomLaunch -p"
	add("svchost.exe", svchost, 16240, network, "RpcEptMapper", "RpcSs").line = svchost + " -k RPCSS -p"
	dwm := add("dwm.exe", sys+"dwm.exe", 58436, `Window Manager\DWM-1`)
	dwm.session, dwm.num = "Console", 1
	add("svchost.exe", svchost, 21996, network, "TermService").line = svchost + " -k NetworkService -s TermService"
	add("svchost.exe", svchost, 14608, local, "EventLog").line = svchost + " -k LocalServiceNetworkRestricted -p -s EventLog"
	add("svchost.exe", svchost, 18752, system, "Schedule").line = svchost + " -k netsvcs -p -s Schedule"
	add("svchost.exe", svchost, 9216, network, "Dnscache").line = svchost + " -k NetworkService -p -s Dnscache"
	add("svchost.exe", svchost, 12304, network, "LanmanWorkstation").line = svchost + " -k NetworkService -p -s LanmanWorkstation"
	add("svchost.exe", svchost, 10788, system, "LanmanServer").line = svchost + " -k smbsvcs -s LanmanServer"
	add("svchost.exe", svchost, 24672, system, "Winmgmt").line = svchost + " -k netsvcs -p -s Winmgmt"
	add("svchost.exe", svchost, 17420, network, "WinRM").line = svchost + " -k NetworkService -p -s WinRM"
	add("svchost.exe", svchost, 19060, local, "mpssvc", "BFE").line = svchost + " -k LocalServiceNoNetworkFirewall -p"
	add("spoolsv.exe", sys+"spoolsv.exe", 15980, system, "Spooler")
	const nv = `C:\Windows\System32\DriverStore\FileRepository\nvwsi.inf_amd64_0f2f6c1c1f5a7f11\Display.NvContainer\NVDisplay.Container.exe`
	add("NVDisplay.Container.exe", nv, 42960, system, "NVDisplay.ContainerLocalSystem")
	c := add("NVDisplay.Container.exe", nv, 61208, system)
	c.session, c.num = "Console", 1
	add("sshd.exe", `C:\Program Files\OpenSSH\sshd.exe`, 8812, system, "sshd")
	add("sqlservr.exe", sqlRoot+`\MSSQL\Binn\sqlservr.exe`, 1948212, `NT SERVICE\MSSQLSERVER`, "MSSQLSERVER").line = `"` + sqlRoot + `\MSSQL\Binn\sqlservr.exe" -sMSSQLSERVER`
	add("sqlwriter.exe", `C:\Program Files\Microsoft SQL Server\90\Shared\sqlwriter.exe`, 7920, system, "SQLWriter")
	add("winvnc.exe", `C:\Program Files\uvnc bvba\UltraVNC\winvnc.exe`, 11640, system, "uvnc_service").line = `"C:\Program Files\uvnc bvba\UltraVNC\winvnc.exe" -service`
	add("MsMpEng.exe", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.6-0\MsMpEng.exe`, 301448, system, "WinDefend").guarded = true
	add("NisSrv.exe", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.6-0\NisSrv.exe`, 11904, local, "WdNisSvc").guarded = true
	add("LogonUI.exe", sys+"LogonUI.exe", 52600, system).session = "Console"
	out[len(out)-1].num = 1
	for _, p := range out {
		if len(p.hosts) > 0 {
			p.parent = services
		}
	}
	r := m.WinHostname + `\` + renderUser(m)
	job := boot.Add(14 * time.Minute)
	for _, x := range []struct {
		n, p, l string
		k       int64
	}{
		{"csrss.exe", sys + "csrss.exe", "", 6020},
		{"explorer.exe", `C:\Windows\explorer.exe`, "", 148220},
		{"conhost.exe", sys + "conhost.exe", "", 19480},
		{"python.exe", `D:\venvs\render\Scripts\python.exe`, `python.exe -m worker.main --queue gpu --devices 0,1 --config D:\Projects\worker.toml`, 4812306},
	} {
		p := add(x.n, x.p, x.k, r)
		p.session, p.num, p.line, p.start = "RDP-Tcp#2", 2, x.l, job
		p.pid += 5200
		p.cpu = 0
	}
	out[len(out)-4].guarded, out[len(out)-4].user = true, system
	return out
}

const sqlRoot = `C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER`

// service is one of the service control manager's.
type service struct {
	name, display string
	path          string
	user          string
	auto          bool
	running       bool
	pid           int
	guarded       bool
}

func baseServices(m *identity.Machine) []*service {
	pids := map[string]*process{}
	for _, p := range baseProcesses(m) {
		for _, s := range p.hosts {
			pids[s] = p
		}
	}
	var out []*service
	for _, x := range [][2]string{
		{"BFE", "Base Filtering Engine"}, {"BITS", "Background Intelligent Transfer Service"}, {"BrokerInfrastructure", "Background Tasks Infrastructure Service"},
		{"DcomLaunch", "DCOM Server Process Launcher"}, {"Dnscache", "DNS Client"}, {"EventLog", "Windows Event Log"}, {"LanmanServer", "Server"},
		{"LanmanWorkstation", "Workstation"}, {"mpssvc", "Windows Defender Firewall"}, {"MSSQLSERVER", "SQL Server (MSSQLSERVER)"},
		{"NVDisplay.ContainerLocalSystem", "NVIDIA Display Container LS"}, {"PlugPlay", "Plug and Play"}, {"Power", "Power"}, {"RemoteRegistry", "Remote Registry"},
		{"RpcEptMapper", "RPC Endpoint Mapper"}, {"RpcSs", "Remote Procedure Call (RPC)"}, {"Schedule", "Task Scheduler"}, {"Spooler", "Print Spooler"},
		{"SQLSERVERAGENT", "SQL Server Agent (MSSQLSERVER)"}, {"SQLWriter", "SQL Server VSS Writer"}, {"sshd", "OpenSSH SSH Server"},
		{"SystemEventsBroker", "System Events Broker"}, {"TermService", "Remote Desktop Services"}, {"uvnc_service", "uvnc_service"}, {"VSS", "Volume Shadow Copy"},
		{"WdNisSvc", "Microsoft Defender Antivirus Network Inspection Service"}, {"WinDefend", "Microsoft Defender Antivirus Service"},
		{"Winmgmt", "Windows Management Instrumentation"}, {"WinRM", "Windows Remote Management (WS-Management)"}, {"wuauserv", "Windows Update"},
	} {
		s := &service{name: x[0], display: x[1], path: `C:\Windows\system32\svchost.exe -k netsvcs -p`, user: "LocalSystem"}
		if p := pids[x[0]]; p != nil {
			s.running, s.auto, s.pid = true, true, p.pid
			s.path = p.path
			if p.line != "" {
				s.path = p.line
			}
			switch {
			case strings.HasSuffix(p.user, "NETWORK SERVICE"):
				s.user = `NT AUTHORITY\NetworkService`
			case strings.HasSuffix(p.user, "LOCAL SERVICE"):
				s.user = `NT AUTHORITY\LocalService`
			case strings.HasPrefix(p.user, "NT SERVICE"):
				s.user = p.user
			}
		}
		s.guarded = x[0] == "WinDefend" || x[0] == "WdNisSvc" || x[0] == "RpcSs" || x[0] == "DcomLaunch" || x[0] == "RpcEptMapper"
		out = append(out, s)
	}
	return out
}

// schedTask is an entry of the Task Scheduler.
type schedTask struct {
	name, run, user, schedule string
	next                      time.Time
	ready                     bool
	made, ran                 time.Time // for one that came later
}

// last is when a task last ran and what came of it. For one that never has, Windows gives a date of its own.
func (t schedTask) last(m *identity.Machine) (time.Time, int) {
	switch {
	case !t.ran.IsZero():
		return t.ran, 0
	case !t.made.IsZero():
		return time.Date(1999, 11, 30, 0, 0, 0, 0, time.UTC), 267011
	}
	return BootTime(m).Add(26 * time.Hour), 0
}

func baseTasks(m *identity.Machine) []*schedTask {
	return []*schedTask{
		{name: `\NightlyRenderCleanup`, run: `powershell.exe -NoProfile -File D:\Projects\scripts\cleanup.ps1`, user: renderUser(m), schedule: "Daily", ready: true},
		{name: `\NvTmRep_CrashReport1_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}`, run: `"C:\Program Files\NVIDIA Corporation\NvBackend\NvTmRep.exe"`, user: "SYSTEM", schedule: "Daily", ready: true},
		{name: `\Microsoft\Windows\Defrag\ScheduledDefrag`, run: `%windir%\system32\defrag.exe -c -h -k -g -$`, user: "SYSTEM", schedule: "On demand only", ready: true},
		{name: `\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan`, run: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.6-0\MpCmdRun.exe Scan -ScheduleJob -ScanTrigger 55`, user: "SYSTEM", schedule: "On demand only", ready: true},
	}
}

// Volume is a drive's size and free space in bytes, its serial number, and when it was made.
func Volume(m *identity.Machine, drive byte, now time.Time) (size, free int64, serial uint32, made time.Time) {
	size = diskC
	if drive == 'D' {
		size = diskD
	}
	n, _ := strconv.ParseUint(strings.ReplaceAll(volume(m, drive), "-", ""), 16, 32)
	return size, freeBytes(m, drive, now), uint32(n), installed(m) //nolint:gosec // eight digits
}
