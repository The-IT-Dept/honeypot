package winshell

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	maps.Copy(programs, map[string]program{"whoami": whoami, "hostname": hostname, "systeminfo": systemInfo, "tasklist": taskList, "taskkill": taskKill, "nvidia-smi": nvidiaSMI,
		"cmd": cmdExe, "powershell": powerShell, "pwsh": powerShell, "query": query, "quser": query, "qwinsta": query, "shutdown": shutdown, "vssadmin": vssAdmin, "wevtutil": wevtUtil,
		"bcdedit": bcdEdit, "runas": runAs, "timeout": timeout, "wmic": wmic, "cmdkey": func(c *call) int { c.print("\nCurrently stored credentials:\n\n* NONE *\n"); return 0 }})
}

func hostname(c *call) int { c.print(c.m.WinHostname + "\n"); return 0 }

type privilege struct {
	name, text string
	on         bool
}

var privileges = []privilege{
	{"SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process", false}, {"SeSecurityPrivilege", "Manage auditing and security log", false},
	{"SeTakeOwnershipPrivilege", "Take ownership of files or other objects", false}, {"SeLoadDriverPrivilege", "Load and unload device drivers", false},
	{"SeSystemProfilePrivilege", "Profile system performance", false}, {"SeSystemtimePrivilege", "Change the system time", false},
	{"SeProfileSingleProcessPrivilege", "Profile single process", false}, {"SeIncreaseBasePriorityPrivilege", "Increase scheduling priority", false},
	{"SeCreatePagefilePrivilege", "Create a pagefile", false}, {"SeBackupPrivilege", "Back up files and directories", false}, {"SeRestorePrivilege", "Restore files and directories", false},
	{"SeShutdownPrivilege", "Shut down the system", false}, {"SeDebugPrivilege", "Debug programs", true}, {"SeSystemEnvironmentPrivilege", "Modify firmware environment values", false},
	{"SeChangeNotifyPrivilege", "Bypass traverse checking", true}, {"SeRemoteShutdownPrivilege", "Force shutdown from a remote system", false}, {"SeUndockPrivilege", "Remove computer from docking station", false},
	{"SeManageVolumePrivilege", "Perform volume maintenance tasks", false}, {"SeImpersonatePrivilege", "Impersonate a client after authentication", true},
	{"SeCreateGlobalPrivilege", "Create global objects", true}, {"SeIncreaseWorkingSetPrivilege", "Increase a process working set", false}, {"SeTimeZonePrivilege", "Change the time zone", false},
	{"SeCreateSymbolicLinkPrivilege", "Create symbolic links", false}, {"SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user in the same session", false},
}

// table prints columns with rules of = under their names, each as wide as its longest cell.
func (c *call) table(head []string, rows [][]string) {
	w := make([]int, len(head))
	for _, r := range append([][]string{head}, rows...) {
		for i, x := range r {
			w[i] = max(w[i], len(x))
		}
	}
	line := func(r []string) {
		var b strings.Builder
		for i, x := range r {
			if i > 0 {
				b.WriteByte(' ')
			}
			fmt.Fprintf(&b, "%-*s", w[i], x)
		}
		c.print(b.String() + "\n")
	}
	line(head)
	rule := make([]string, len(head))
	for i := range rule {
		rule[i] = strings.Repeat("=", w[i])
	}
	line(rule)
	for _, r := range rows {
		line(r)
	}
}

// userSID is the login's security identifier.
func (s *Shell) userSID() string {
	switch v := s.user.virtual; {
	case v == `NT AUTHORITY\SYSTEM`:
		return "S-1-5-18"
	case strings.HasPrefix(v, "NT SERVICE"):
		return "S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003"
	case v != "":
		return "S-1-5-19"
	}
	of := "machine"
	if s.user.account.domain {
		of = "domain"
	}
	return fmt.Sprintf("%s-%d", sid(s.m, of), s.user.account.rid)
}

func whoami(c *call) int {
	sw, rest := flags(c.args)
	if len(rest) > 0 {
		return c.fail("ERROR: Invalid argument/option - '" + rest[0] + "'.\nType \"WHOAMI /?\" for usage.\n")
	}
	name := strings.ToLower(c.user.whole())
	service := strings.HasPrefix(c.user.virtual, "NT SERVICE")
	all := false
	for k := range sw {
		switch k {
		case "all":
			all = true
		case "user", "groups", "priv", "fo", "nh":
		case "upn", "fqdn":
			return c.fail("ERROR: Unable to get User Principal Name (UPN) as the current logged-on user\n       is not a domain user.\n")
		case "?":
			c.print("\nWhoAmI has three ways of working: \n\nSyntax 1:\n    WHOAMI [/UPN | /FQDN | /LOGONID]\n\nSyntax 2:\n    WHOAMI { [/USER] [/GROUPS] [/CLAIMS] [/PRIV] } [/FO format] [/NH]\n\nSyntax 3:\n    WHOAMI /ALL [/FO format] [/NH]\n")
			return 0
		default:
			return c.fail("ERROR: Invalid argument/option - '/" + k + "'.\nType \"WHOAMI /?\" for usage.\n")
		}
	}
	if len(sw) == 0 {
		c.print(name + "\n")
		return 0
	}
	has := func(k string) bool { _, ok := sw[k]; return ok || all }
	head := func(s string) { c.print("\n" + s + "\n" + strings.Repeat("-", len(s)) + "\n\n") }
	if has("user") {
		head("USER INFORMATION")
		c.table([]string{"User Name", "SID"}, [][]string{{name, c.userSID()}})
	}
	if has("groups") {
		head("GROUP INFORMATION")
		const on = "Mandatory group, Enabled by default, Enabled group"
		rows := [][]string{{"Everyone", "Well-known group", "S-1-1-0", on}}
		if service {
			rows = append(rows, []string{`BUILTIN\Users`, "Alias", "S-1-5-32-545", on}, []string{`NT AUTHORITY\SERVICE`, "Well-known group", "S-1-5-6", on},
				[]string{"CONSOLE LOGON", "Well-known group", "S-1-2-1", on}, []string{`NT AUTHORITY\Authenticated Users`, "Well-known group", "S-1-5-11", on},
				[]string{`NT SERVICE\ALL SERVICES`, "Well-known group", "S-1-5-80-0", on}, []string{`Mandatory Label\High Mandatory Level`, "Label", "S-1-16-12288", ""})
		} else if c.user.virtual == `NT AUTHORITY\SYSTEM` {
			rows = [][]string{{`BUILTIN\Administrators`, "Alias", "S-1-5-32-544", "Enabled by default, Enabled group, Group owner"}, rows[0], {`NT AUTHORITY\Authenticated Users`, "Well-known group", "S-1-5-11", on},
				{`Mandatory Label\System Mandatory Level`, "Label", "S-1-16-16384", ""}}
		} else {
			rows = append(rows, []string{`NT AUTHORITY\Local account and member of Administrators group`, "Well-known group", "S-1-5-114", on}, []string{`BUILTIN\Administrators`, "Alias", "S-1-5-32-544", on + ", Group owner"},
				[]string{`BUILTIN\Users`, "Alias", "S-1-5-32-545", on}, []string{`NT AUTHORITY\NETWORK`, "Well-known group", "S-1-5-2", on}, []string{`NT AUTHORITY\Authenticated Users`, "Well-known group", "S-1-5-11", on},
				[]string{`NT AUTHORITY\This Organization`, "Well-known group", "S-1-5-15", on}, []string{`NT AUTHORITY\Local account`, "Well-known group", "S-1-5-113", on},
				[]string{`NT AUTHORITY\NTLM Authentication`, "Well-known group", "S-1-5-64-10", on}, []string{`Mandatory Label\High Mandatory Level`, "Label", "S-1-16-12288", ""})
		}
		c.table([]string{"Group Name", "Type", "SID", "Attributes"}, rows)
	}
	if has("priv") {
		head("PRIVILEGES INFORMATION")
		var rows [][]string
		for _, p := range privileges {
			if service && !slices.Contains([]string{"SeIncreaseQuotaPrivilege", "SeChangeNotifyPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege", "SeIncreaseWorkingSetPrivilege"}, p.name) {
				continue
			}
			state := "Disabled"
			if p.on || !service {
				state = "Enabled"
			}
			rows = append(rows, []string{p.name, p.text, state})
		}
		c.table([]string{"Privilege Name", "Description", "State"}, rows)
	}
	return 0
}

func usDate(t time.Time) string { return t.UTC().Format("1/2/2006, 3:04:05 PM") }

func systemInfo(c *call) int {
	m, now := c.m, c.now()
	c.b.sleep(1800 * time.Millisecond)
	total, free := int64(memoryKiB)/1024, freeKiB(m, now)/1024
	c.print("\n")
	row := func(k, v string) { c.print(fmt.Sprintf("%-31s%s\n", k+":", v)) }
	more := func(s string) { c.print(strings.Repeat(" ", 31) + s + "\n") }
	for _, kv := range [][2]string{
		{"Host Name", m.WinHostname}, {"OS Name", osName}, {"OS Version", "10.0.26100 N/A Build 26100"}, {"OS Manufacturer", "Microsoft Corporation"},
		{"OS Configuration", "Member Server"}, {"OS Build Type", "Multiprocessor Free"}, {"Registered Owner", "Windows User"}, {"Registered Organization", ""},
		{"Product ID", productID(m)}, {"Original Install Date", usDate(installed(m))}, {"System Boot Time", usDate(BootTime(m))}, {"System Manufacturer", "Dell Inc."},
		{"System Model", "Precision 7960 Tower"}, {"System Type", "x64-based PC"}, {"Processor(s)", "1 Processor(s) Installed."},
	} {
		row(kv[0], kv[1])
	}
	more("[01]: Intel64 Family 6 Model 143 Stepping 8 GenuineIntel ~2500 Mhz")
	for _, kv := range [][2]string{
		{"BIOS Version", "Dell Inc. 2.9.0, 8/20/2026"}, {"Windows Directory", `C:\Windows`}, {"System Directory", `C:\Windows\system32`}, {"Boot Device", `\Device\HarddiskVolume1`},
		{"System Locale", "en-us;English (United States)"}, {"Input Locale", "en-us;English (United States)"}, {"Time Zone", "(UTC) Coordinated Universal Time"},
		{"Total Physical Memory", commas(total) + " MB"}, {"Available Physical Memory", commas(free) + " MB"}, {"Virtual Memory: Max Size", commas(total+32768) + " MB"},
		{"Virtual Memory: Available", commas(free+29083) + " MB"}, {"Virtual Memory: In Use", commas(total-free+3685) + " MB"}, {"Page File Location(s)", `C:\pagefile.sys`},
		{"Domain", Domain(m)}, {"Logon Server", `\\` + m.WinHostname}, {"Hotfix(s)", "3 Hotfix(s) Installed."},
	} {
		row(kv[0], kv[1])
	}
	for i, kb := range hotfixes {
		more(fmt.Sprintf("[%02d]: %s", i+1, kb))
	}
	row("Network Card(s)", "1 NIC(s) Installed.")
	more("[01]: " + nicName)
	for _, s := range []string{"Connection Name: Ethernet", "DHCP Enabled:    No", "IP address(es)", "[01]: " + m.WinIP.String(), "[02]: " + linkLocal(m)} {
		more("      " + s)
	}
	row("Virtualization-based security", "Status: Not enabled")
	for _, s := range []string{"App Control for Business policy: Enforced", "App Control for Business user mode policy: Off", "Security Features Enabled:"} {
		more(s)
	}
	row("Hyper-V Requirements", "VM Monitor Mode Extensions: Yes")
	for _, s := range []string{"Virtualization Enabled In Firmware: Yes", "Second Level Address Translation: Yes", "Data Execution Prevention Available: Yes"} {
		more(s)
	}
	return 0
}

// processes copies the process list, with the interpreter that asks in it.
func (f *frame) processes(self string) []process {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	var out []process
	for _, p := range f.h.procs {
		out = append(out, *p)
	}
	now := f.now()
	base := 12000 + 4*int((now.Unix()/9+int64(f.sess.Src.Port()))%4000)
	name := "cmd.exe"
	if f.ps != nil {
		name = "powershell.exe"
	}
	for i, n := range []string{name, "conhost.exe", self} {
		if n != "" {
			out = append(out, process{name: n, pid: base + 4*i*7, parent: base, session: "Services", kib: int64(4300 + 1700*i), user: f.user.whole(), start: now, path: `C:\Windows\System32\` + n})
		}
	}
	return out
}

func taskList(c *call) int {
	sw, rest := flags(c.args)
	var filters []string
	form := "table"
	for i, a := range c.args {
		switch strings.ToLower(a) {
		case "/fi", "-fi":
			if i+1 < len(c.args) {
				filters = append(filters, c.args[i+1])
			}
		case "/fo", "-fo":
			if i+1 < len(c.args) {
				form = strings.ToLower(c.args[i+1])
			}
		}
	}
	if len(rest) > 0 && len(filters) == 0 && form == "table" {
		return c.fail("ERROR: Invalid argument/option - '" + rest[0] + "'.\nType \"TASKLIST /?\" for usage.\n")
	}
	_, svc := sw["svc"]
	_, verbose := sw["v"]
	_, bare := sw["nh"]
	c.b.sleep(150 * time.Millisecond)
	head := []string{"Image Name", "PID", "Session Name", "Session#", "Mem Usage"}
	width := []int{25, 8, 16, 11, 12}
	right := []bool{false, true, false, true, true}
	if svc {
		head, width, right = []string{"Image Name", "PID", "Services"}, []int{25, 8, 44}, []bool{false, true, false}
	} else if verbose {
		head = append(head, "Status", "User Name", "CPU Time", "Window Title")
		width, right = append(width, 15, 50, 12, 72), append(right, false, false, true, false)
	}
	var rows [][]string
	for _, p := range c.processes("tasklist.exe") {
		if !filterTask(p, filters) {
			continue
		}
		if svc {
			s := strings.Join(p.hosts, ", ")
			if s == "" {
				s = "N/A"
			}
			rows = append(rows, []string{p.name, strconv.Itoa(p.pid), s})
			continue
		}
		r := []string{p.name, strconv.Itoa(p.pid), p.session, strconv.Itoa(p.num), commas(p.kib) + " K"}
		if verbose {
			cpu := p.cpu
			if cpu == 0 {
				cpu = min(time.Duration(float64(c.now().Sub(p.start))*0.21), 90*time.Hour)
			}
			t := p.title
			if t == "" {
				t = "N/A"
			}
			r = append(r, "Unknown", p.user, fmt.Sprintf("%d:%02d:%02d", int(cpu.Hours()), int(cpu.Minutes())%60, int(cpu.Seconds())%60), t)
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		c.print("INFO: No tasks are running which match the specified criteria.\n")
		return 0
	}
	switch form {
	case "csv":
		var b strings.Builder
		if !bare {
			b.WriteString(`"` + strings.Join(head, `","`) + "\"\n")
		}
		for _, r := range rows {
			b.WriteString(`"` + strings.Join(r, `","`) + "\"\n")
		}
		c.print(b.String())
	case "list":
		for _, r := range rows {
			c.print("\n")
			for i, x := range r {
				c.print(fmt.Sprintf("%-14s%s\n", head[i]+":", x))
			}
		}
	default:
		line := func(r []string) {
			var b strings.Builder
			for i, x := range r {
				if i > 0 {
					b.WriteByte(' ')
				}
				if len(x) > width[i] {
					x = x[:width[i]]
				}
				if right[i] {
					fmt.Fprintf(&b, "%*s", width[i], x)
				} else {
					fmt.Fprintf(&b, "%-*s", width[i], x)
				}
			}
			c.print(b.String() + "\n")
		}
		if !bare {
			c.print("\n")
			line(head)
			rule := make([]string, len(head))
			for i := range rule {
				rule[i] = strings.Repeat("=", width[i])
			}
			line(rule)
		}
		for _, r := range rows {
			line(r)
		}
	}
	return 0
}

func filterTask(p process, filters []string) bool {
	for _, f := range filters {
		w := strings.Fields(f)
		if len(w) < 3 {
			return false
		}
		k, op, v := strings.ToLower(w[0]), strings.ToLower(w[1]), strings.ToLower(strings.Join(w[2:], " "))
		var ok bool
		num := func(n int64) bool {
			x, _ := strconv.ParseInt(v, 10, 64)
			return map[string]bool{"eq": n == x, "ne": n != x, "gt": n > x, "lt": n < x, "ge": n >= x, "le": n <= x}[op]
		}
		str := func(s string) bool { return match(v, s) == (op != "ne") }
		switch k {
		case "imagename":
			ok = str(p.name)
		case "pid":
			ok = num(int64(p.pid))
		case "session":
			ok = num(int64(p.num))
		case "memusage":
			ok = num(p.kib)
		case "username":
			ok = str(p.user) || str(path.Base(strings.ReplaceAll(p.user, `\`, "/")))
		case "services":
			ok = slices.ContainsFunc(p.hosts, str)
		case "status":
			ok = str("running")
		case "windowtitle":
			ok = str("N/A")
		}
		if !ok {
			return false
		}
	}
	return true
}

func taskKill(c *call) int {
	force, code := false, 0
	var want []func(process) bool
	var names []string
	for i := 0; i < len(c.args); i++ {
		a := strings.ToLower(strings.Replace(c.args[i], "-", "/", 1))
		if (a == "/im" || a == "/pid" || a == "/fi") && i+1 < len(c.args) {
			i++
			v := c.args[i]
			names = append(names, v)
			switch a {
			case "/im":
				want = append(want, func(p process) bool { return match(v, p.name) })
			case "/pid":
				want = append(want, func(p process) bool { return strconv.Itoa(p.pid) == v })
			default:
				want = append(want, func(p process) bool { return filterTask(p, []string{v}) })
			}
		} else if a == "/f" {
			force = true
		}
	}
	if len(want) == 0 {
		return c.fail("ERROR: Invalid syntax. Neither /FI nor /PID nor /IM were specified.\nType \"TASKKILL /?\" for usage.\n")
	}
	for i, w := range want {
		n := 0
		for _, p := range c.processes("") {
			if !w(p) {
				continue
			}
			n++
			if p.guarded || p.pid < 5 {
				code = c.fail(fmt.Sprintf("ERROR: The process \"%s\" with PID %d could not be terminated.\nReason: Access is denied.\n", p.name, p.pid))
				continue
			}
			c.h.kill(p.pid)
			if force {
				c.print(fmt.Sprintf("SUCCESS: The process \"%s\" with PID %d has been terminated.\n", p.name, p.pid))
			} else {
				c.print(fmt.Sprintf("SUCCESS: Sent termination signal to the process \"%s\" with PID %d.\n", p.name, p.pid))
			}
		}
		if n == 0 {
			_ = c.fail("ERROR: The process \"" + names[i] + "\" not found.\n")
			code = 128
		}
	}
	return code
}

// kill takes a process off the list, stopping the services in it.
func (h *host) kill(pid int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := len(h.procs)
	h.procs = slices.DeleteFunc(h.procs, func(p *process) bool { return p.pid == pid })
	for i, s := range h.services {
		if s.pid == pid {
			x := *s
			x.running, x.pid = false, 0
			h.services[i] = &x
		}
	}
	return len(h.procs) < n
}

// nvidiaSMI is the Linux one looking at this machine's cards, except for the picture, whose columns are different.
func nvidiaSMI(c *call) int {
	m := *c.m
	m.GPUName, m.GPUMemMiB, m.GPUPowerW, m.GPUPCI, m.GPUs = GPUName, gpuMiB, gpuWatts, "10de:2bb1", GPUs(c.m)
	m.Versions.Driver, m.Versions.CUDA, m.Boot = driver, cuda, BootTime(c.m)
	if len(c.args) == 0 {
		c.b.sleep(400 * time.Millisecond)
		c.smiTable()
		return 0
	}
	e, ok := shell.Lookup("nvidia-smi")
	if !ok {
		return c.fail("Invalid combination of input arguments. Please run 'nvidia-smi -h' for help.\n")
	}
	d := c.d
	d.Machine = &m
	sys := &shell.Sys{Deps: d, Sess: c.sess, User: shell.User{Name: c.user.name, Home: "/C:/Users/Administrator"}, FS: c.disk.fs, Start: c.now(), Now: c.now, Procs: shell.NewProcs(nil)}
	return e.Run(c.b.ctx, &shell.Proc{Sys: sys, Name: "nvidia-smi", Args: c.args, Dir: strings.ReplaceAll("/"+c.cwd(), `\`, "/"), Stdin: c.in, Stdout: lineEnds{c.out}, Stderr: lineEnds{c.err},
		Getenv: c.getenv, Environ: func() []string { return nil }})
}

// lineEnds makes a Unix program's lines end as Windows' do.
type lineEnds struct{ w io.Writer }

func (l lineEnds) Write(p []byte) (int, error) {
	if _, err := io.WriteString(l.w, crlf(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *call) smiTable() {
	const rule = "+-----------------------------------------+------------------------+----------------------+\n"
	const wide = "+-----------------------------------------------------------------------------------------+\n"
	now := c.now()
	c.print(now.Format("Mon Jan _2 15:04:05 2006") + "       \n" + wide)
	c.print(fmt.Sprintf("| NVIDIA-SMI %-22s Driver Version: %-14s CUDA Version: %-8s |\n", driver, driver, cuda))
	c.print(rule + "| GPU  Name                  Driver-Model | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n" +
		"| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n" +
		"|                                         |                        |               MIG M. |\n" +
		"|=========================================+========================+======================|\n")
	py := 0
	procs := c.processes("")
	for _, p := range procs {
		if p.name == "python.exe" {
			py = p.pid
		}
	}
	for i, g := range GPUs(c.m) {
		wobble := int((now.Unix()/5 + int64(i)*3) % 7)
		temp, watts, mem, util, perf := 31+i+wobble/3, 14+wobble, 1184-900*i, 0, "P8"
		if py != 0 {
			temp, watts, mem, util, perf = 61+i*2+wobble/2, 402+wobble*9, 61240+i*812, 88+wobble, "P1"
		}
		c.print(fmt.Sprintf("| %3d  %-27s WDDM  |   %s Off |                  Off |\n", g.Index, GPUName[:24]+"...", g.BusID))
		c.print(fmt.Sprintf("| %2d%%   %2dC    %s          %5dW / %4dW | %7dMiB / %6dMiB |    %3d%%      Default |\n", 30+util/3, temp, perf, watts, gpuWatts, mem, gpuMiB, util))
		c.print("|                                         |                        |                  N/A |\n" + rule)
	}
	c.print("\n" + wide + "| Processes:                                                                              |\n" +
		"|  GPU   GI   CI              PID   Type   Process name                        GPU Memory |\n" +
		"|        ID   ID                                                               Usage      |\n" +
		"|=========================================================================================|\n")
	for i := range GPUs(c.m) {
		for _, p := range procs {
			kind := map[string]string{"dwm.exe": "C+G", "explorer.exe": "C+G", "python.exe": "  C"}[p.name]
			if kind == "" || i > 0 && kind != "  C" {
				continue
			}
			name := p.path
			if len(name) > 33 {
				name = "..." + name[len(name)-30:]
			}
			c.print(fmt.Sprintf("| %4d   N/A  N/A %15d    %s   %-33s    N/A      |\n", i, p.pid, kind, name))
		}
	}
	c.print(wide)
}

func cmdExe(c *call) int {
	f := c.child()
	raw := strings.TrimLeft(c.raw, " \t")
	for {
		l := lower(raw)
		if len(l) < 2 || l[0] != '/' && l[0] != '-' {
			break
		}
		if l[1] == 'c' || l[1] == 'k' || l[1] == 'r' {
			src := strings.TrimLeft(raw[2:], " \t")
			// The outer quotes go, as cmd /c "..." needs.
			if strings.HasPrefix(src, `"`) && strings.HasSuffix(strings.TrimRight(src, " "), `"`) && len(src) > 1 &&
				(strings.Count(src, `"`) != 2 || strings.ContainsAny(src, "&<>()@^|") || !strings.Contains(src, " ") || !f.isFile(src)) {
				src = strings.TrimRight(src, " ")
				src = src[1 : len(src)-1]
			}
			f.runCmd(src, c.stdio)
			if l[1] == 'k' && c.in == c.con {
				c.nested(f)
			}
			if f.code == 9009 {
				return 1
			}
			return f.code
		}
		if strings.HasPrefix(l, "/v:on") {
			f.delayed = true
		}
		if l[1] == '?' {
			c.print("Starts a new instance of the Windows command interpreter\n\nCMD [/A | /U] [/Q] [/D] [/E:ON | /E:OFF] [/F:ON | /F:OFF] [/V:ON | /V:OFF]\n    [[/S] [/C | /K] string]\n")
			return 0
		}
		i := strings.IndexAny(raw[1:], " \t/")
		if i < 0 {
			raw = ""
			break
		}
		raw = strings.TrimLeft(raw[i+1:], " \t")
	}
	c.nested(f)
	return f.code
}

// nested runs an interpreter at a prompt inside this line, reading what the line reads.
func (c *call) nested(f *frame) {
	if c.in == c.con {
		if c.nest > 8 {
			return
		}
		if c.interact(c.b.ctx, f) {
			panic(halt{errGone})
		}
		return
	}
	c.print(cmdBanner)
	for !f.quit {
		l, err := readLine(&call{frame: f, stdio: c.stdio})
		if err != nil && l == "" {
			return
		}
		if f.ps != nil {
			f.runPS(l, c.in, c.out, c.err)
			continue
		}
		c.print("\n" + f.promptText() + l + "\n")
		f.runCmd(l, c.stdio)
	}
}

func query(c *call) int {
	what := "user"
	switch c.name {
	case "query":
		if what = ""; len(c.args) > 0 {
			what = strings.ToLower(c.args[0])
		}
	case "qwinsta":
		what = "session"
	}
	switch what {
	case "user":
	case "session":
		row := func(session, user string, id int, state string) {
			c.print(fmt.Sprintf(" %-18s%-21s%6d  %-8s%-12s%-7s\n", session, user, id, state, "", ""))
		}
		c.print(" SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE \n")
		row("services", "", 0, "Disc")
		row("console", "", 1, "Conn")
		row("rdp-tcp#2", renderUser(c.m), 2, "Active")
		row("rdp-tcp", "", 65536, "Listen")
		return 0
	case "process", "termserver":
		c.args = nil
		if what == "process" {
			return taskList(c)
		}
		return c.fail("No Remote Desktop Session Host servers found.\n")
	default:
		return c.fail("Invalid parameter(s)\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\n")
	}
	c.print(" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n")
	c.print(fmt.Sprintf(" %-22s%-19s%-4d%-8s%-11s%s\n", renderUser(c.m), "rdp-tcp#2", 2, "Active", "1:12", BootTime(c.m).Add(14*time.Minute).Format("1/2/2006 3:04 PM")))
	return 0
}

func shutdown(c *call) int {
	sw, _ := flags(c.args)
	if _, ok := sw["a"]; ok {
		return c.fail("Unable to abort the system shutdown because no shutdown was in progress.(1116)\n")
	}
	if len(sw) == 0 {
		c.print("Usage: shutdown [/i | /l | /s | /sg | /r | /g | /a | /p | /h | /e | /o] [/hybrid] [/soft] [/fw] [/f]\n    [/m \\\\computer][/t xxx][/d [p|u:]xx:yy [/c \"comment\"]]\n")
	}
	return 0
}

func timeout(c *call) int {
	n := 0
	for _, a := range c.args {
		if v, err := strconv.Atoi(a); err == nil {
			n = v
		}
	}
	if c.in != c.con || !c.o.TTY {
		return c.fail("ERROR: Input redirection is not supported, exiting the process immediately.\n")
	}
	c.print(fmt.Sprintf("\nWaiting for %d seconds, press a key to continue ...", n))
	if n > 0 {
		ctx, cancel := context.WithTimeout(c.b.ctx, time.Duration(min(n, 300))*time.Second)
		defer cancel()
		at := time.Now()
		c.con.start(c.b.ctx)
		_, _ = c.con.next(ctx)
		c.b.idle += time.Since(at)
		c.tick()
	}
	c.print("\n")
	return 0
}

func vssAdmin(c *call) int {
	c.print("vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n(C) Copyright 2001-2013 Microsoft Corp.\n\n")
	a := strings.ToLower(strings.Join(c.args, " "))
	l, _ := c.cim("win32_shadowcopy")
	switch {
	case strings.HasPrefix(a, "list shadows"):
		if len(l) == 0 {
			c.print("No items found that satisfy the query.\n")
			return 1
		}
		id, _ := l[0].get("ID")
		at, _ := l[0].get("InstallDate")
		v, _ := l[0].get("VolumeName")
		c.print(fmt.Sprintf("Contents of shadow copy set ID: {%s}\n   Contained 1 shadow copies at creation time: %s\n      Shadow Copy ID: %s\n         Original Volume: (C:)%s\n         Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\n         Originating Machine: %s\n         Service Machine: %s\n         Provider: 'Microsoft Software Shadow Copy provider 1.0'\n         Type: ClientAccessibleWriters\n         Attributes: Persistent, Client-accessible, No auto release, No writers, Differential\n\n",
			c.m.Seed.UUID("win/shadow/set"), at.(time.Time).Format("1/2/2006 3:04:05 PM"), strings.ToLower(id.(string)), v, FQDN(c.m), FQDN(c.m)))
	case strings.HasPrefix(a, "delete shadows"):
		c.dropShadows()
		if len(l) == 0 {
			c.print("No items found that satisfy the query.\n")
			return 1
		}
		if !strings.Contains(a, "/quiet") {
			c.print("Do you really want to delete 1 shadow copies (Y/N): [N]? Y\n\nSuccessfully deleted 1 shadow copies.\n")
		}
	case strings.HasPrefix(a, "resize shadowstorage"):
		c.print("Successfully resized the shadow copy storage association\n")
	default:
		return c.fail("Error: Invalid command.\n\n---- Commands Supported ----\n\nDelete Shadows        - Delete volume shadow copies\nList Providers        - List registered volume shadow copy providers\nList Shadows          - List existing volume shadow copies\nList ShadowStorage    - List volume shadow copy storage associations\nList Volumes          - List volumes eligible for shadow copies\nList Writers          - List subscribed volume shadow copy writers\nResize ShadowStorage  - Resize a volume shadow copy storage association\n")
	}
	return 0
}

func (f *frame) dropShadows() {
	f.h.mu.Lock()
	f.h.shadows = false
	f.h.mu.Unlock()
	f.sess.Tag("ransomware")
}

func wevtUtil(c *call) int {
	a := append(c.args, "", "")
	switch strings.ToLower(a[0]) {
	case "cl", "clear-log":
		c.sess.Tag("defence-evasion")
		return 0
	case "el", "enum-logs":
		c.print("Application\nHardwareEvents\nInternet Explorer\nKey Management Service\nMicrosoft-Windows-PowerShell/Operational\nMicrosoft-Windows-Sysmon/Operational\nMicrosoft-Windows-TerminalServices-LocalSessionManager/Operational\nMicrosoft-Windows-Windows Defender/Operational\nOpenSSH/Admin\nOpenSSH/Operational\nSecurity\nSetup\nSystem\nWindows PowerShell\n")
		return 0
	case "gl", "get-log":
		c.print("name: " + a[1] + "\nenabled: true\ntype: Admin\nowningPublisher: \nisolation: Application\nretention: false\nautoBackup: false\nmaxSize: 20971520\n")
		return 0
	case "qe", "query-events":
		return 0
	}
	return c.fail("Windows Events Command Line Utility.\n\nEnables you to retrieve information about event logs and publishers, install\nand uninstall event manifests, run queries, and export, archive, and clear logs.\n")
}

func bcdEdit(c *call) int {
	if len(c.args) > 0 && strings.EqualFold(c.args[0], "/set") {
		if a := c.args[1:]; len(a) > 1 {
			if a[0][:min(1, len(a[0]))] == "{" {
				a = a[1:]
			}
			if len(a) > 1 {
				c.h.option("bcd/"+strings.ToLower(a[0]), strings.Join(a[1:], " "))
			}
		}
		c.print("The operation completed successfully.\n")
		return 0
	}
	if len(c.args) > 1 && strings.EqualFold(c.args[0], "/deletevalue") {
		c.h.option("bcd/"+strings.ToLower(c.args[len(c.args)-1]), "")
		c.print("The operation completed successfully.\n")
		return 0
	}
	id := c.m.Seed.UUID("win/bcd")
	c.print("\nWindows Boot Manager\n--------------------\nidentifier              {bootmgr}\ndevice                  partition=\\Device\\HarddiskVolume1\npath                    \\EFI\\Microsoft\\Boot\\bootmgfw.efi\ndescription             Windows Boot Manager\nlocale                  en-US\ninherit                 {globalsettings}\ndefault                 {current}\nresumeobject            {" + id +
		"}\ndisplayorder            {current}\ntoolsdisplayorder       {memdiag}\ntimeout                 30\n\nWindows Boot Loader\n-------------------\nidentifier              {current}\ndevice                  partition=C:\npath                    \\Windows\\system32\\winload.efi\ndescription             Windows Server\nlocale                  en-US\ninherit                 {bootloadersettings}\n")
	rows := [][2]string{{"recoveryenabled", "Yes"}, {"osdevice", "partition=C:"}, {"systemroot", `\Windows`}, {"resumeobject", "{" + id + "}"}, {"nx", "OptOut"}}
	for _, k := range c.h.optionsOf("bcd/") {
		if !slices.ContainsFunc(rows, func(r [2]string) bool { return r[0] == k }) {
			rows = append(rows, [2]string{k})
		}
	}
	for _, r := range rows {
		v := r[1]
		if x, ok := c.h.optionAt("bcd/" + r[0]); ok {
			if v = x; len(x) > 1 {
				v = strings.ToUpper(x[:1]) + x[1:]
			}
		}
		if v != "" {
			c.print(fmt.Sprintf("%-24s%s\n", r[0], v))
		}
	}
	return 0
}

// option remembers a setting that was changed.
func (h *host) option(k, v string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, had := h.options[k]; had || len(h.options) < maxListed {
		h.options[k] = event.Cut(v, 1024)
	}
}

func (h *host) optionAt(k string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.options[k]
	return v, ok
}

// optionsOf lists the changed settings whose names begin with prefix, without it.
func (h *host) optionsOf(prefix string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, k := range sorted(h.options) {
		if x, ok := strings.CutPrefix(k, prefix); ok {
			out = append(out, x)
		}
	}
	return out
}

func runAs(c *call) int {
	user := ""
	var rest []string
	for _, a := range c.args {
		if v, ok := strings.CutPrefix(lower(a), "/user:"); ok {
			user = a[len(a)-len(v):]
		} else if a == "" || a[0] != '/' {
			rest = append(rest, a)
		}
	}
	if user == "" || len(rest) == 0 {
		return c.fail("RUNAS USAGE:\n\nRUNAS [ [/noprofile | /profile] [/env] [/savecred | /netonly] ]\n        /user:<UserName> program\n")
	}
	c.print("Enter the password for " + user + ": ")
	pw, _ := readLine(c)
	c.log(event.Event{Kind: event.Login, User: user, Password: pw, Data: map[string]any{"accepted": true, "via": "runas"}})
	cmd := strings.Join(rest, " ")
	c.print("Attempting to start " + cmd + " as user \"" + user + "\" ...\n")
	f := c.child()
	f.runCmd(cmd, stdio{strings.NewReader(""), charge{c.Shell, discard{}}, charge{c.Shell, discard{}}})
	return 0
}

// wmic reads "wmic process where name='x' get a,b /format:list" and the verbs people use with it.
func wmic(c *call) int {
	toks := wmicWords(c.raw)
	for len(toks) > 0 && toks[0][0] == '/' {
		toks = toks[1:]
	}
	if len(toks) == 0 {
		return c.fail("Enter 'wmic /?' for help.\n")
	}
	class := wmiAliases[strings.ToLower(toks[0])]
	rest := toks[1:]
	if strings.EqualFold(toks[0], "path") && len(rest) > 0 {
		class, rest = rest[0], rest[1:]
	}
	if class == "" {
		return c.fail(toks[0] + " - Alias not found.\n")
	}
	list, ok := c.cim(class)
	if !ok {
		return c.fail("Node - " + c.m.WinHostname + "\nERROR:\nDescription = Invalid class \n")
	}
	if len(rest) > 1 && strings.EqualFold(rest[0], "where") {
		cond := strings.Trim(rest[1], `"()`)
		rest = rest[2:]
		list = slices.DeleteFunc(list, func(o *object) bool { return !wql(o, cond) })
	}
	verb := ""
	if len(rest) > 0 {
		verb, rest = strings.ToLower(rest[0]), rest[1:]
	}
	switch verb {
	case "call":
		if strings.EqualFold(class, "Win32_Process") && len(rest) > 1 && strings.EqualFold(rest[0], "create") {
			line := strings.Trim(strings.Join(rest[1:], " "), `"'`)
			pid := c.spawnLine(line)
			c.print(fmt.Sprintf("Executing (Win32_Process)->Create()\nMethod execution successful.\nOut Parameters:\ninstance of __PARAMETERS\n{\n\tProcessId = %d;\n\tReturnValue = 0;\n};\n\n", pid))
			return 0
		}
		if len(rest) > 0 && strings.EqualFold(rest[0], "terminate") {
			return c.wmiDelete(class, list)
		}
		c.print("Method execution successful.\n")
		return 0
	case "delete":
		return c.wmiDelete(class, list)
	case "get", "list", "":
	default:
		return c.fail(verb + " - Invalid verb switch.\n")
	}
	if len(list) == 0 {
		return c.fail("No Instance(s) Available.\n")
	}
	var names []string
	form := ""
	for _, r := range rest {
		if l := strings.ToLower(r); l[0] == '/' {
			if l == "/value" {
				form = "list"
			} else if v, ok := strings.CutPrefix(l, "/format:"); ok {
				form = strings.Trim(v, `"`)
				if strings.HasPrefix(form, "http") {
					_, _, _ = c.download(strings.Trim(r[8:], `"`), "wmic", "", "GET")
					form = "table"
				}
			}
			continue
		}
		for _, n := range strings.Split(r, ",") {
			if n != "" && n != "*" && (verb != "list" || !strings.EqualFold(n, "brief") && !strings.EqualFold(n, "full")) {
				names = append(names, n)
			}
		}
	}
	first := list[0]
	if len(names) == 0 {
		for _, p := range first.props {
			names = append(names, p.name)
		}
	}
	for i, n := range names {
		if i > 200 {
			break
		}
		known := false
		for _, p := range first.props {
			if strings.EqualFold(p.name, n) {
				names[i], known = p.name, true
			}
		}
		if !known {
			return c.fail("Node - " + c.m.WinHostname + "\nERROR:\nDescription = Invalid query\n")
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	names = slices.Compact(names)
	cell := func(o *object, n string) string { v, _ := o.get(n); return wmiText(v) }
	switch form {
	case "list":
		for _, o := range list {
			c.print("\n\n")
			for _, n := range names {
				c.print(n + "=" + cell(o, n) + "\n")
			}
		}
		c.print("\n\n")
	case "csv":
		var b strings.Builder
		w := csv.NewWriter(&b)
		_ = w.Write(append([]string{"Node"}, names...))
		for _, o := range list {
			r := []string{c.m.WinHostname}
			for _, n := range names {
				r = append(r, cell(o, n))
			}
			_ = w.Write(r)
		}
		w.Flush()
		c.print("\n" + b.String())
	default:
		width := make([]int, len(names))
		for i, n := range names {
			width[i] = len(n)
			for _, o := range list {
				width[i] = max(width[i], len(cell(o, n)))
			}
		}
		line := func(get func(i int) string) {
			var b strings.Builder
			for i := range names {
				fmt.Fprintf(&b, "%-*s", width[i]+2, get(i))
			}
			c.print(b.String() + "\n")
		}
		line(func(i int) string { return names[i] })
		for _, o := range list {
			line(func(i int) string { return cell(o, names[i]) })
		}
		c.print("\n")
	}
	return 0
}

func (c *call) wmiDelete(class string, list []*object) int {
	switch strings.ToLower(class) {
	case "win32_shadowcopy":
		c.dropShadows()
		if len(list) == 0 {
			return c.fail("No Instance(s) Available.\n")
		}
	case "win32_process":
		for _, o := range list {
			if id, _ := o.get("ProcessId"); id != nil {
				c.h.kill(int(id.(int64)))
			}
		}
	}
	c.print("Deleting instance \nInstance deletion successful.\n")
	return 0
}

// spawnLine runs a command line in the background's stead: now, and with nowhere for its output to go.
func (f *frame) spawnLine(line string) int {
	null := charge{f.Shell, discard{}}
	pid, run := f.prepare(line, stdio{strings.NewReader(""), null, null})
	run()
	return pid
}

// prepare makes the process for a command line, and what does its work. Like CreateProcess it leaves the line to the
// program: no cmd.exe looks at its signs unless it is what is started.
func (f *frame) prepare(line string, o stdio) (pid int, run func() int) {
	c := f.child()
	c.ps = nil
	line = strings.TrimSpace(c.percent(line))
	w, rest := firstWord(line + " ")
	if i := strings.IndexAny(rest, " \t"); i > 0 && line[0] != '"' { // only a blank ends its name
		w, rest = w+rest[:i], rest[i:]
	}
	rest = strings.TrimSuffix(rest, " ") // of the one added
	name := path.Base(strings.ReplaceAll(w, `\`, "/"))
	if !strings.Contains(name, ".") {
		name += ".exe"
	}
	pid = f.spawn(name, w, line)
	return pid, func() int {
		code, _ := (&call{frame: c, stdio: o, name: w, raw: rest, args: argv(rest), listed: true}).start()
		if programs[progName(name)] != nil { // it has done its work
			f.h.kill(pid)
		}
		return code
	}
}

func wmiText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case bool:
		return strings.ToUpper(strconv.FormatBool(t))
	case time.Time:
		return t.UTC().Format("20060102150405.000000") + "+000"
	case []any:
		var l []string
		for _, x := range t {
			l = append(l, `"`+wmiText(x)+`"`)
		}
		return "{" + strings.Join(l, ", ") + "}"
	}
	return fmt.Sprint(v)
}

// wmicWords splits at blanks, keeping quoted text and brackets whole and lists with commas in one piece.
func wmicWords(s string) []string {
	var out []string
	var b strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case (c == ' ' || c == '\t') && depth <= 0:
			for i+1 < len(s) && s[i+1] == ' ' {
				i++
			}
			if strings.HasSuffix(b.String(), ",") || i+1 < len(s) && s[i+1] == ',' {
				continue
			}
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteByte(c)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	// "where name='x'" may have blanks about its sign.
	for i := 0; i+3 < len(out); i++ {
		if strings.EqualFold(out[i], "where") && slices.Contains([]string{"=", "like", "<>", "!="}, strings.ToLower(out[i+2])) {
			out[i+1] = out[i+1] + " " + out[i+2] + " " + out[i+3]
			out = append(out[:i+2], out[i+4:]...)
		}
	}
	return out
}

// wql tests an object against a simple condition: comparisons joined by AND or OR.
func wql(o *object, cond string) bool {
	low := lower(cond)
	if len(cond) > 4096 {
		return false
	}
	for _, j := range []string{" or ", " and "} {
		if i := strings.Index(low, j); i >= 0 {
			a, b := wql(o, cond[:i]), wql(o, cond[i+len(j):])
			if j == " or " {
				return a || b
			}
			return a && b
		}
	}
	for _, op := range []string{" like ", "<>", "!=", ">=", "<=", "=", ">", "<"} {
		i := strings.Index(low, op)
		if i < 0 {
			continue
		}
		v, ok := o.get(strings.Trim(cond[:i], " ()"))
		if !ok {
			return false
		}
		have, want := wmiText(v), strings.ReplaceAll(strings.Trim(cond[i+len(op):], ` ()'"`), `\\`, `\`)
		x, e1 := strconv.ParseFloat(have, 64)
		y, e2 := strconv.ParseFloat(want, 64)
		num := e1 == nil && e2 == nil
		switch op {
		case " like ":
			return match(strings.NewReplacer("%", "*", "_", "?").Replace(want), have)
		case "<>", "!=":
			return !strings.EqualFold(have, want)
		case "=":
			return strings.EqualFold(have, want)
		case ">":
			return num && x > y
		case "<":
			return num && x < y
		case ">=":
			return num && x >= y
		}
		return num && x <= y
	}
	return false
}
