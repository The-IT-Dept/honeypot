package winshell

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
)

func init() {
	silent := func(*psRun, *psCall) {}
	addCmdlets(
		cmdlet{"Get-Process", "Name Id IncludeUserName! ComputerName Module! InputObject", psProcesses},
		cmdlet{"Stop-Process", "Id,Name Force! PassThru! InputObject", psKill},
		cmdlet{"Wait-Process", "Name Id Timeout", silent},
		cmdlet{"Start-Process", "FilePath,ArgumentList WindowStyle Wait! PassThru! Verb WorkingDirectory NoNewWindow! Credential RedirectStandardOutput RedirectStandardError UseNewEnvironment! LoadUserProfile!", psStart},
		cmdlet{"Get-Service", "Name DisplayName ComputerName Include Exclude", psServices},
		cmdlet{"Start-Service", "Name InputObject PassThru!", psService}, cmdlet{"Stop-Service", "Name InputObject Force! PassThru! NoWait!", psService},
		cmdlet{"Restart-Service", "Name InputObject Force! PassThru!", psService}, cmdlet{"Set-Service", "Name StartupType Status DisplayName Description", psService},
		cmdlet{"Remove-Service", "Name InputObject", psService},
		cmdlet{"New-Service", "Name,BinaryPathName DisplayName StartupType Description Credential DependsOn", func(r *psRun, c *psCall) {
			r.addService(c.str(r, "Name"), c.str(r, "DisplayName"), c.str(r, "BinaryPathName"), !strings.EqualFold(c.str(r, "StartupType"), "manual"))
			r.services(c, c.str(r, "Name"))
		}},
		cmdlet{"Get-CimInstance", "ClassName,Filter Namespace Property Query ComputerName CimSession InputObject", psCim},
		cmdlet{"Get-WmiObject", "Class,Property Filter Namespace Query ComputerName Credential List!", psCim},
		cmdlet{"Get-CimClass", "ClassName Namespace", psCim},
		cmdlet{"Invoke-CimMethod", "ClassName,Arguments,MethodName Namespace InputObject ComputerName Query", psCimMethod},
		cmdlet{"Invoke-WmiMethod", "Class,Name,ArgumentList Path Namespace InputObject ComputerName Credential", psCimMethod},
		cmdlet{"Remove-CimInstance", "InputObject Query", psCimRemove}, cmdlet{"Remove-WmiObject", "InputObject", psCimRemove},
		cmdlet{"Get-ComputerInfo", "Property", psComputer},
		cmdlet{"Get-HotFix", "Id ComputerName", func(r *psRun, c *psCall) {
			l, _ := r.cim("Win32_QuickFixEngineering")
			for _, o := range l {
				o.class = "table:hotfix"
				if t, ok := get(o, "InstalledOn").(time.Time); ok {
					o.put("InstalledOn", t.Format("1/2/2006")+" 12:00:00 AM")
				}
				o.brief = []string{"Source", "Description", "HotFixID", "InstalledBy", "InstalledOn"}
				c.emit(o)
			}
		}},

		cmdlet{"Get-LocalUser", "Name SID", psUsers},
		cmdlet{"New-LocalUser", "Name Password Description FullName NoPassword! PasswordNeverExpires! AccountNeverExpires! UserMayNotChangePassword! Disabled!", psNewUser},
		cmdlet{"Set-LocalUser", "Name Password Description FullName PasswordNeverExpires UserMayChangePassword", psNewUser},
		cmdlet{"Enable-LocalUser", "Name", psNewUser}, cmdlet{"Disable-LocalUser", "Name", psNewUser}, cmdlet{"Remove-LocalUser", "Name", psNewUser},
		cmdlet{"Get-LocalGroup", "Name", func(r *psRun, c *psCall) {
			for _, g := range groupNames {
				if n := c.str(r, "Name"); n == "" || match(n, g[0]) {
					c.emit(newObject("table:group", "Name", g[0], "Description", g[1]))
				}
			}
		}},
		cmdlet{"Get-LocalGroupMember", "Group Name Member", func(r *psRun, c *psCall) {
			for _, m := range r.members(c.str(r, "Group") + c.str(r, "Name")) {
				if !strings.Contains(m, `\`) {
					m = r.m.WinHostname + `\` + m
				}
				c.emit(newObject("table:groupmember", "ObjectClass", "User", "Name", m, "PrincipalSource", "Local"))
			}
		}},
		cmdlet{"Add-LocalGroupMember", "Group,Member Name SID", func(r *psRun, c *psCall) {
			g := c.str(r, "Group") + c.str(r, "Name")
			known, ok := isGroup(g)
			if !ok {
				c.errorf(r, "GroupNotFound", "ObjectNotFound: ("+g+":String) [], GroupNotFoundException", "Group %s was not found.", g)
				return
			}
			for _, m := range list(c.set["member"]) {
				u := r.str(m)
				if !r.join2(known, u[strings.LastIndexByte(u, '\\')+1:]) {
					c.errorf(r, "MemberExists", "ResourceExists: ("+u+":String) [], MemberExistsException", "%s is already a member of group %s.", u, known)
				}
			}
		}},
		cmdlet{"Remove-LocalGroupMember", "Group,Member", silent},

		cmdlet{"Get-NetIPAddress", "IPAddress AddressFamily InterfaceAlias InterfaceIndex", psAddresses},
		cmdlet{"Get-NetIPConfiguration", "InterfaceAlias All! Detailed!", func(r *psRun, c *psCall) {
			c.emit(newObject("list:ipconfig", "InterfaceAlias", "Ethernet", "InterfaceIndex", int64(6), "InterfaceDescription", nicName, "NetProfile.Name", Domain(r.m), "IPv4Address", r.m.WinIP.String(), "IPv4DefaultGateway", r.m.Gateway.String(), "DNSServer", r.m.Gateway.String()))
		}},
		cmdlet{"Get-NetAdapter", "Name Physical!", func(r *psRun, c *psCall) {
			c.emit(newObject("table:adapter", "Name", "Ethernet", "InterfaceDescription", nicName, "ifIndex", int64(6), "Status", "Up", "MacAddress", dashes(r.m.WinMAC), "LinkSpeed", "10 Gbps"))
		}},
		cmdlet{"Get-NetRoute", "DestinationPrefix AddressFamily", func(r *psRun, c *psCall) {
			c.emit(newObject("table:route", "ifIndex", int64(6), "DestinationPrefix", "0.0.0.0/0", "NextHop", r.m.Gateway.String(), "RouteMetric", int64(256), "ifMetric", int64(15), "PolicyStore", "ActiveStore"))
		}},
		cmdlet{"Get-DnsClientServerAddress", "InterfaceAlias AddressFamily", func(r *psRun, c *psCall) {
			c.emit(newObject("table:dns", "InterfaceAlias", "Ethernet", "InterfaceIndex", int64(6), "AddressFamily", "IPv4", "ServerAddresses", []any{r.m.Gateway.String()}))
		}},
		cmdlet{"Get-NetNeighbor", "IPAddress AddressFamily", func(r *psRun, c *psCall) {
			c.emit(newObject("table:neighbour", "ifIndex", int64(6), "IPAddress", r.m.Gateway.String(), "LinkLayerAddress", dashes(r.m.Seed.MAC("mac/gw", "00:1c:73")), "State", "Reachable", "PolicyStore", "ActiveStore"))
		}},
		cmdlet{"Get-NetTCPConnection", "LocalPort State RemoteAddress RemotePort OwningProcess", psConnections},
		cmdlet{"Test-NetConnection", "ComputerName,CommonTCPPort Port InformationLevel TraceRoute! Hops", psTestNet},
		cmdlet{"Test-Connection", "ComputerName Count Quiet! Delay TargetName BufferSize TcpPort", psPing},
		cmdlet{"Resolve-DnsName", "Name,Type Server DnsOnly!", psResolveName},
		cmdlet{"Get-NetFirewallProfile", "Name Profile", func(r *psRun, c *psCall) {
			for _, n := range []string{"Domain", "Private", "Public"} {
				c.emit(newObject("table:firewall", "Name", n, "Enabled", r.h.firewallOn(), "DefaultInboundAction", "NotConfigured"))
			}
		}},
		cmdlet{"Set-NetFirewallProfile", "Name Profile Enabled DefaultInboundAction DefaultOutboundAction All!", func(r *psRun, c *psCall) {
			if v, ok := c.set["enabled"]; ok {
				off := strings.EqualFold(r.str(v), "false")
				r.h.setFirewall(!off)
				if off {
					r.sess.Tag("defence-evasion")
				}
			}
		}},
		cmdlet{"New-NetFirewallRule", "DisplayName Name Direction Action Protocol LocalPort RemotePort Profile Enabled Program RemoteAddress Description Group", func(r *psRun, c *psCall) {
			r.log(event.Event{Kind: "firewall.rule", Data: map[string]any{"name": c.str(r, "DisplayName"), "direction": c.str(r, "Direction"), "action": c.str(r, "Action"), "protocol": c.str(r, "Protocol"), "port": c.str(r, "LocalPort"), "program": c.str(r, "Program")}})
			c.emit(newObject("list:rule", "Name", "{"+r.m.Seed.UUID("win/rule/"+c.str(r, "DisplayName"))+"}", "DisplayName", c.str(r, "DisplayName"), "Enabled", "True", "Direction", c.str(r, "Direction"), "Action", c.str(r, "Action"), "PrimaryStatus", "OK", "Status", "The rule was parsed successfully from the store. (65536)"))
		}},
		cmdlet{"Get-NetFirewallRule", "DisplayName Name Enabled Direction", silent}, cmdlet{"Set-NetFirewallRule", "DisplayName Name Enabled Direction Action Profile DisplayGroup", silent},
		cmdlet{"Enable-NetFirewallRule", "DisplayName Name DisplayGroup Group", silent}, cmdlet{"Disable-NetFirewallRule", "DisplayName Name DisplayGroup Group", silent}, cmdlet{"Remove-NetFirewallRule", "DisplayName Name", silent},
		cmdlet{"Get-SmbShare", "Name", func(r *psRun, c *psCall) {
			for _, s := range [][3]string{{"ADMIN$", `C:\Windows`, "Remote Admin"}, {"C$", `C:\`, "Default share"}, {"D$", `D:\`, "Default share"}, {"Data", ShareRoot("DATA"), "Render projects"}, {"IPC$", "", "Remote IPC"}} {
				c.emit(newObject("table:share", "Name", s[0], "ScopeName", "*", "Path", s[1], "Description", s[2]))
			}
		}},

		cmdlet{"Get-MpComputerStatus", "", psDefender},
		cmdlet{"Get-MpPreference", "", func(r *psRun, c *psCall) {
			r.h.mu.Lock()
			o := newObject("list:mppreference")
			for _, k := range []string{"DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning"} {
				o.put(k, strings.EqualFold(r.h.options[strings.ToLower(k)], "true"))
			}
			for _, k := range []string{"ExclusionExtension", "ExclusionPath", "ExclusionProcess"} {
				var v any
				if x := r.h.options[strings.ToLower(k)]; x != "" {
					v = []any{x}
				}
				o.put(k, v)
			}
			r.h.mu.Unlock()
			c.emit(o)
		}},
		cmdlet{"Set-MpPreference", mpParams, psSetDefender}, cmdlet{"Add-MpPreference", mpParams, psSetDefender}, cmdlet{"Remove-MpPreference", mpParams, silent},
		cmdlet{"Uninstall-WindowsFeature", "Name Remove! Restart!", psFeature}, cmdlet{"Install-WindowsFeature", "Name IncludeManagementTools! Restart!", psFeature}, cmdlet{"Remove-WindowsFeature", "Name Restart!", psFeature},
		cmdlet{"Enable-PSRemoting", "Force! SkipNetworkProfileCheck!", func(_ *psRun, c *psCall) {
			c.emit("WinRM is already set up to receive requests on this computer.")
			c.emit("WinRM is already set up for remote management on this computer.")
		}},
		cmdlet{"Disable-WindowsOptionalFeature", "FeatureName Online! Remove! NoRestart!", psOptional}, cmdlet{"Enable-WindowsOptionalFeature", "FeatureName Online! All! NoRestart!", psOptional},
		cmdlet{"Get-AppLockerPolicy", "Effective! Local! Domain! Xml!", func(_ *psRun, c *psCall) {
			if c.has("Xml") {
				c.emit(`<AppLockerPolicy Version="1" />`)
				return
			}
			c.emit(newObject("Microsoft.Security.ApplicationId.PolicyManagement.PolicyModel.AppLockerPolicy", "Version", int64(1), "RuleCollections", []any{}, "RuleCollectionTypes", []any{}))
		}},
		cmdlet{"Get-ScheduledTask", "TaskName,TaskPath", func(r *psRun, c *psCall) {
			r.h.mu.Lock()
			tasks := slices.Clone(r.h.tasks)
			r.h.mu.Unlock()
			for _, t := range tasks {
				dir, n := splitPath(t.name)
				if w := c.str(r, "TaskName"); w == "" || match(w, n) {
					c.emit(newObject("table:task", "TaskPath", dir, "TaskName", n, "State", "Ready"))
				}
			}
		}},
		cmdlet{"New-ScheduledTaskAction", "Execute,Argument WorkingDirectory Id", func(r *psRun, c *psCall) {
			c.emit(newObject("MSFT_TaskExecAction", "Execute", c.str(r, "Execute"), "Arguments", c.str(r, "Argument")))
		}},
		cmdlet{"New-ScheduledTaskTrigger", "At User RepetitionInterval RepetitionDuration DaysOfWeek Once! Daily! Weekly! AtLogOn! AtStartup! DaysInterval RandomDelay", func(r *psRun, c *psCall) {
			w := "One time"
			for _, k := range []string{"Daily", "Weekly", "AtLogOn", "AtStartup"} {
				if c.has(k) {
					w = k
				}
			}
			c.emit(newObject("MSFT_TaskTrigger", "Enabled", true, "Schedule", strings.TrimSpace(w+" "+c.str(r, "At"))))
		}},
		cmdlet{"New-ScheduledTaskPrincipal", "UserId GroupId LogonType RunLevel", func(r *psRun, c *psCall) {
			c.emit(newObject("MSFT_TaskPrincipal2", "UserId", c.str(r, "UserId")+c.str(r, "GroupId")))
		}},
		cmdlet{"New-ScheduledTaskSettingsSet", "Hidden! AllowStartIfOnBatteries! DontStopIfGoingOnBatteries! StartWhenAvailable! ExecutionTimeLimit RestartCount RestartInterval MultipleInstances Priority WakeToRun! RunOnlyIfNetworkAvailable! DontStopOnIdleEnd!", func(_ *psRun, c *psCall) {
			c.emit(newObject("MSFT_TaskSettings3", "Enabled", true))
		}},
		cmdlet{"Register-ScheduledTask", "TaskName,TaskPath Action Trigger User Password Principal Settings Description Force! RunLevel InputObject Xml", psTask},
		cmdlet{"Unregister-ScheduledTask", "TaskName TaskPath", func(r *psRun, c *psCall) {
			name := c.str(r, "TaskName")
			r.h.mu.Lock()
			r.h.tasks = slices.DeleteFunc(r.h.tasks, func(t *schedTask) bool { _, n := splitPath(t.name); return strings.EqualFold(n, name) })
			r.h.mu.Unlock()
		}},
		cmdlet{"Start-ScheduledTask", "TaskName TaskPath", func(r *psRun, c *psCall) {
			run, name := "", c.str(r, "TaskName")
			r.h.mu.Lock()
			for _, t := range r.h.tasks {
				if _, n := splitPath(t.name); strings.EqualFold(n, name) {
					run = t.run
				}
			}
			r.h.mu.Unlock()
			if run != "" {
				r.spawnLine(run)
			}
		}},
		cmdlet{"Stop-ScheduledTask", "TaskName TaskPath", silent}, cmdlet{"Disable-ScheduledTask", "TaskName TaskPath", silent}, cmdlet{"Enable-ScheduledTask", "TaskName TaskPath", silent},

		cmdlet{"Get-PSDrive", "Name PSProvider", func(r *psRun, c *psCall) {
			for _, d := range []struct {
				l    byte
				size int64
			}{{'C', diskC}, {'D', diskD}} {
				free := freeBytes(r.m, d.l, r.now())
				c.emit(newObject("table:drive", "Name", string(d.l), "Used (GB)", r.formatOne(float64(d.size-free)/(1<<30), "F2"), "Free (GB)", r.formatOne(float64(free)/(1<<30), "F2"), "Provider", "FileSystem", "Root", string(d.l)+`:\`))
			}
		}},
		cmdlet{"Get-Volume", "DriveLetter", func(r *psRun, c *psCall) {
			for _, d := range []struct {
				l     string
				size  int64
				label string
			}{{"C", diskC, ""}, {"D", diskD, "DATA"}} {
				c.emit(newObject("table:volume", "DriveLetter", d.l, "FriendlyName", d.label, "FileSystemType", "NTFS", "DriveType", "Fixed", "HealthStatus", "Healthy", "SizeRemaining", r.formatOne(float64(freeBytes(r.m, d.l[0], r.now()))/(1<<40), "F2")+" TB", "Size", r.formatOne(float64(d.size)/(1<<40), "F2")+" TB"))
			}
		}},
		cmdlet{"Get-Credential", "Credential,Message UserName", func(r *psRun, c *psCall) {
			c.emit(r.newNet("PSCredential", []any{c.str(r, "Credential") + c.str(r, "UserName"), ""}))
		}},
		cmdlet{"Get-TimeZone", "", func(_ *psRun, c *psCall) {
			c.emit(newObject("System.TimeZoneInfo", "Id", "UTC", "DisplayName", "(UTC) Coordinated Universal Time", "StandardName", "Coordinated Universal Time", "DaylightName", "Coordinated Universal Time", "BaseUtcOffset", "00:00:00", "SupportsDaylightSavingTime", false))
		}},
		cmdlet{"Get-Culture", "", func(_ *psRun, c *psCall) {
			c.emit(newObject("table:culture", "LCID", int64(1033), "Name", "en-US", "DisplayName", "English (United States)"))
		}},
		cmdlet{"Get-WinEvent", "LogName FilterHashtable MaxEvents ListLog", func(r *psRun, c *psCall) {
			c.errorf(r, "NoMatchingEventsFound", "ObjectNotFound: (:) [], Exception", "No events were found that match the specified selection criteria.")
		}},
		cmdlet{"Get-EventLog", "LogName Newest List!", silent},
		cmdlet{"Clear-EventLog", "LogName", func(r *psRun, _ *psCall) { r.sess.Tag("defence-evasion") }},
		cmdlet{"Restart-Computer", "ComputerName Force! Delay", psRestart}, cmdlet{"Stop-Computer", "ComputerName Force!", psRestart},
	)
}

func psProcesses(r *psRun, c *psCall) {
	names, ids := list(c.set["name"]), list(c.set["id"])
	hit := make([]bool, len(names)+len(ids))
	l := r.processes("")
	slices.SortStableFunc(l, func(a, b process) int { return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)) })
	for _, p := range l {
		n := strings.TrimSuffix(p.name, ".exe")
		ok := len(hit) == 0
		for i, w := range names {
			if match(strings.TrimSuffix(strings.ToLower(r.str(w)), ".exe"), n) {
				ok, hit[i] = true, true
			}
		}
		for i, w := range ids {
			if int(number(w)) == p.pid {
				ok, hit[len(names)+i] = true, true
			}
		}
		if !ok {
			continue
		}
		o := newObject("System.Diagnostics.Process", "Name", n, "Id", int64(p.pid), "PriorityClass", "Normal", "Handles", 120+p.kib%700, "HandleCount", 120+p.kib%700, "WorkingSet64", p.kib*1024, "WorkingSet", p.kib*1024, "WS", p.kib*1024,
			"PM", p.kib*3/5*1024, "CPU", p.cpu.Seconds(), "SessionId", int64(p.num), "SI", int64(p.num), "ProcessName", n, "Path", p.path, "StartTime", p.start, "MainWindowTitle", p.title, "Company", "")
		if c.has("IncludeUserName") {
			o.put("UserName", p.user)
			o.brief = []string{"Handles", "WS", "CPU", "Id", "UserName", "ProcessName"}
			o.class = "table:process"
		}
		c.emit(o)
	}
	for i, w := range append(names, ids...) {
		if s := r.str(w); !hit[i] && !strings.ContainsAny(s, "*?") {
			if i < len(names) {
				c.errorf(r, "NoProcessFoundForGivenName", "ObjectNotFound: ("+s+":String) [], ProcessCommandException", `Cannot find a process with the name "%s". Verify the process name and call the cmdlet again.`, s)
			} else {
				c.errorf(r, "NoProcessFoundForGivenId", "ObjectNotFound: ("+s+":Int32) [], ProcessCommandException", `Cannot find a process with the process identifier %s.`, s)
			}
		}
	}
}

func psKill(r *psRun, c *psCall) {
	want := append(append([]any(nil), list(c.set["id"])...), list(c.set["name"])...)
	for _, v := range c.in {
		want = append(want, r.property(v, "Id"))
	}
	r.log(event.Event{Kind: "process.kill", Command: r.join(want, " ")})
	for _, w := range want {
		s, done := r.str(w), false
		for _, p := range r.processes("") {
			if fmt.Sprint(p.pid) == s || match(strings.TrimSuffix(s, ".exe"), strings.TrimSuffix(p.name, ".exe")) {
				done = true
				if !r.h.kill(p.pid) {
					n := strings.TrimSuffix(p.name, ".exe")
					c.errorf(r, "CouldNotStopProcess", fmt.Sprintf("CloseError: (System.Diagnostics.Process (%s):Process) [], ProcessCommandException", n), `Cannot stop process "%s (%d)" because of the following error: Access is denied`, n, p.pid)
				}
			}
		}
		if !done {
			c.errorf(r, "NoProcessFoundForGivenName", "ObjectNotFound: ("+s+":String) [], ProcessCommandException", `Cannot find a process with the name "%s". Verify the process name and call the cmdlet again.`, s)
		}
	}
}

func psStart(r *psRun, c *psCall) {
	file := c.str(r, "FilePath")
	args := r.join(c.set["argumentlist"], " ")
	line := strings.TrimSpace(file + " " + args)
	if strings.Contains(file, " ") {
		line = strings.TrimSpace(`"` + file + `" ` + args)
	}
	if strings.Contains(file, "://") {
		r.fetchAll(file, "Start-Process")
		return
	}
	name := progName(path.Base(strings.ReplaceAll(file, `\`, "/")))
	if _, ok := r.which(file, append([]string{r.cwd()}, strings.Split(r.getenv("PATH"), ";")...)); !ok && programs[name] == nil {
		r.throw(psError{who: "Start-Process", msg: "This command cannot be run due to the error: The system cannot find the file specified.", category: "InvalidOperation: (:) [Start-Process], InvalidOperationException", id: "InvalidOperationException,Microsoft.PowerShell.Commands.StartProcessCommand", at: c.node.at, end: c.node.end})
	}
	var pid int
	if c.has("NoNewWindow") && c.has("Wait") {
		f := r.child()
		f.runCmd(line, r.stdio)
	} else {
		pid = r.spawnLine(line)
	}
	if c.has("PassThru") {
		c.emit(newObject("System.Diagnostics.Process", "Name", name, "Id", int64(pid), "ProcessName", name, "Handles", int64(41), "WorkingSet64", int64(4<<20), "CPU", 0.02, "SessionId", int64(0), "HasExited", false))
	}
}

func (r *psRun) serviceObject(s service) *object {
	st, mode := "Stopped", "Manual"
	if s.running {
		st = "Running"
	}
	if s.auto {
		mode = "Automatic"
	}
	o := newObject("System.ServiceProcess.ServiceController", "Name", s.name, "RequiredServices", []any{}, "CanPauseAndContinue", false, "CanShutdown", s.running, "CanStop", s.running && !s.guarded, "DisplayName", s.display,
		"MachineName", ".", "ServiceName", s.name, "Status", st, "ServiceType", "Win32OwnProcess", "StartType", mode)
	return o
}

func (r *psRun) services(c *psCall, names ...string) {
	l := r.h.serviceList()
	if len(names) == 0 {
		names = []string{"*"}
	}
	for _, n := range names {
		found := false
		for _, s := range l {
			if match(n, s.name) || match(n, s.display) {
				found = true
				c.emit(r.serviceObject(s))
			}
		}
		if !found && !strings.ContainsAny(n, "*?") {
			c.errorf(r, "NoServiceFoundForGivenName", "ObjectNotFound: ("+n+":String) [], ServiceCommandException", "Cannot find any service with service name '%s'.", n)
		}
	}
}

func psServices(r *psRun, c *psCall) {
	var names []string
	for _, v := range append(append([]any(nil), list(c.set["name"])...), list(c.set["displayname"])...) {
		names = append(names, r.str(v))
	}
	r.services(c, names...)
}

func psService(r *psRun, c *psCall) {
	want := append([]any(nil), list(c.set["name"])...)
	for _, v := range r.input(c) {
		want = append(want, r.property(v, "Name"))
	}
	for _, v := range want {
		n := r.str(v)
		s := r.h.service(n)
		if s == nil {
			c.errorf(r, "NoServiceFoundForGivenName", "ObjectNotFound: ("+n+":String) [], ServiceCommandException", "Cannot find any service with service name '%s'.", n)
			continue
		}
		r.log(event.Event{Kind: "service.control", Command: c.name + " " + s.name})
		switch c.name {
		case "Start-Service":
			if !s.running && !r.startService(s) {
				c.errorf(r, "StartServiceFailed", "OpenError: (System.ServiceProcess.ServiceController:ServiceController) [], ServiceCommandException", "Service '%s (%s)' cannot be started due to the following error: Cannot start service %s on computer '.'.", s.display, s.name, s.name)
			}
		case "Stop-Service", "Restart-Service":
			if s.guarded {
				c.errorf(r, "CouldNotStopService", "CloseError: (System.ServiceProcess.ServiceController:ServiceController) [], ServiceCommandException", "Service '%s (%s)' cannot be stopped due to the following error: Cannot open %s service on computer '.'.", s.display, s.name, s.name)
				continue
			}
			r.stopService(s)
			if c.name == "Restart-Service" {
				r.startService(s)
			}
		case "Set-Service":
			if m := strings.ToLower(c.str(r, "StartupType")); m != "" {
				s.auto = strings.HasPrefix(m, "auto")
				r.h.setService(*s)
			}
		case "Remove-Service":
			r.dropService(s.name)
		}
		if c.has("PassThru") {
			c.emit(r.serviceObject(*r.h.service(s.name)))
		}
	}
}

func psCim(r *psRun, c *psCall) {
	class, filter := c.str(r, "ClassName")+c.str(r, "Class"), c.str(r, "Filter")
	if q := c.str(r, "Query"); q != "" { // select * from Win32_Process where Name='x'
		low := lower(q)
		if i := strings.Index(low, " from "); i >= 0 {
			rest := strings.TrimSpace(q[i+6:])
			class, _, _ = strings.Cut(rest, " ")
			if _, f, ok := strings.Cut(rest, " "); ok && len(f) > 6 && strings.EqualFold(strings.TrimSpace(f)[:min(5, len(strings.TrimSpace(f)))], "where") {
				filter = strings.TrimSpace(f)[5:]
			}
		}
	}
	if t := c.str(r, "ComputerName"); t != "" && !r.isMe(t) && t != "." {
		r.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": t, "type": "WMI"}})
		r.b.sleep(2 * time.Second)
		c.errorf(r, "GetWMICOMException", "InvalidOperation: (:) [], COMException", "The RPC server is unavailable. (Exception from HRESULT: 0x800706BA)")
		return
	}
	l, ok := r.cim(class)
	if !ok {
		if strings.EqualFold(class, "__eventfilter") || strings.EqualFold(class, "commandlineeventconsumer") || strings.EqualFold(class, "__filtertoconsumerbinding") {
			return
		}
		if c.name == "Get-WmiObject" {
			c.errorf(r, "GetWMIManagementException", "InvalidType: (:) [], ManagementException", `Invalid class "%s"`, class)
		} else {
			c.errorf(r, "HRESULT 0x80041010", "MetadataError: (root\\cimv2:"+class+":String) [], CimException", "Invalid class ")
		}
		return
	}
	for _, o := range l {
		if filter == "" || wql(o, filter) {
			c.emit(o)
		}
	}
}

// psCimMethod runs a WMI method, of which Win32_Process.Create is the one that matters.
func psCimMethod(r *psRun, c *psCall) {
	class := c.str(r, "ClassName") + c.str(r, "Class")
	method := c.str(r, "MethodName")
	if c.name == "Invoke-WmiMethod" {
		method = c.str(r, "Name")
	}
	line := ""
	for _, k := range []string{"arguments", "argumentlist"} {
		switch t := c.set[k].(type) {
		case *hashT:
			line = r.str(t.m["commandline"])
		case nil:
		default:
			line = r.str(list(t)[0])
		}
	}
	r.log(event.Event{Kind: "wmi.call", Command: line, Data: map[string]any{"class": class, "method": method}})
	if strings.EqualFold(method, "delete") || strings.EqualFold(method, "terminate") {
		for _, v := range r.input(c) {
			r.method(v, method, nil)
		}
	}
	pid := 0
	if strings.EqualFold(method, "create") && line != "" {
		pid = r.spawnLine(line)
	}
	c.emit(newObject("list:wmi", "ProcessId", int64(pid), "ReturnValue", int64(0), "PSComputerName", nil))
}

func psCimRemove(r *psRun, c *psCall) {
	for _, v := range r.input(c) {
		if o, ok := v.(*object); ok {
			switch strings.ToLower(o.class) {
			case "win32_shadowcopy":
				r.dropShadows()
			case "win32_process":
				r.h.kill(int(number(get(o, "ProcessId"))))
			}
		}
	}
}

func psComputer(r *psRun, c *psCall) {
	m, now := r.m, r.now()
	o := newObject("list:computer", "WindowsBuildLabEx", "26100.1.amd64fre.ge_release.240331-1435", "WindowsCurrentVersion", "6.3", "WindowsEditionId", "ServerDatacenter", "WindowsInstallationType", "Server",
		"WindowsInstallDateFromRegistry", usTime(installed(m)), "WindowsProductId", productID(m), "WindowsProductName", "Windows Server 2025 Datacenter", "WindowsRegisteredOwner", "Windows User", "WindowsSystemRoot", `C:\Windows`,
		"WindowsVersion", "2009", "OSDisplayVersion", "24H2", "BiosManufacturer", "Dell Inc.", "BiosName", "2.9.0", "BiosSeralNumber", serial(m), "CsCaption", m.WinHostname, "CsDNSHostName", m.WinHostname, "CsDomain", Domain(m),
		"CsDomainRole", "MemberServer", "CsManufacturer", "Dell Inc.", "CsModel", "Precision 7960 Tower", "CsName", m.WinHostname, "CsNumberOfLogicalProcessors", int64(cpuLogic), "CsNumberOfProcessors", int64(1),
		"CsProcessors", []any{cpuName}, "CsTotalPhysicalMemory", int64(memoryKiB)*1024, "CsUserName", m.WinHostname+`\`+renderUser(m), "OsName", osName, "OsType", "WINNT", "OsVersion", "10.0.26100", "OsBuildNumber", fmt.Sprint(BuildNum),
		"OsLocalDateTime", usTime(now), "OsLastBootUpTime", usTime(BootTime(m)), "OsUptime", now.Sub(BootTime(m)).Truncate(time.Second).String(), "OsArchitecture", "64-bit", "OsLanguage", "en-US",
		"OsTotalVisibleMemorySize", int64(memoryKiB), "OsFreePhysicalMemory", freeKiB(m, now), "TimeZone", "(UTC) Coordinated Universal Time", "LogonServer", `\\`+m.WinHostname, "HyperVisorPresent", false)
	if v, ok := c.set["property"]; ok {
		o = r.pickProps(o, r.propNames(v, o))
		o.class = "list:computer"
		for _, p := range o.props {
			o.brief = append(o.brief, p.name)
		}
	}
	r.b.sleep(900 * time.Millisecond)
	c.emit(o)
}

func usTime(t time.Time) string { return t.Format("1/2/2006 3:04:05 PM") }

func psUsers(r *psRun, c *psCall) {
	r.h.mu.Lock()
	l := slices.Clone(r.h.accounts)
	r.h.mu.Unlock()
	want := list(c.set["name"])
	if len(want) == 0 {
		want = []any{"*"}
	}
	for _, w := range want {
		found := false
		for _, a := range l {
			if a.domain || !match(r.str(w), a.name) {
				continue
			}
			found = true
			o := newObject("table:user", "Name", a.name, "Enabled", !a.disabled, "Description", a.comment, "FullName", a.full, "SID", fmt.Sprintf("%s-%d", sid(r.m, "machine"), a.rid), "PasswordLastSet", a.set, "LastLogon", a.last,
				"PasswordRequired", true, "ObjectClass", "User", "PrincipalSource", "Local")
			o.brief = []string{"Name", "Enabled", "Description"}
			c.emit(o)
		}
		if n := r.str(w); !found && !strings.ContainsAny(n, "*?") {
			c.errorf(r, "UserNotFound", "ObjectNotFound: ("+n+":String) [], UserNotFoundException", "User %s was not found.", n)
		}
	}
}

func psNewUser(r *psRun, c *psCall) {
	n := c.str(r, "Name")
	if n == "" && len(c.in) > 0 {
		n = r.str(r.property(c.in[0], "Name"))
	}
	a := r.h.account(n)
	pw := r.secret(c.set["password"])
	if c.name == "New-LocalUser" {
		if a != nil {
			c.errorf(r, "UserExists", "ResourceExists: ("+n+":String) [], UserExistsException", "User %s already exists.", n)
			return
		}
		r.addUser(n, pw)
		text, full := c.str(r, "Description"), c.str(r, "FullName")
		r.changeUser(n, func(a *account) { a.comment, a.full = text, full })
		c.emit(newObject("table:user", "Name", n, "Enabled", true, "Description", c.str(r, "Description")))
		return
	}
	if a == nil {
		c.errorf(r, "UserNotFound", "ObjectNotFound: ("+n+":String) [], UserNotFoundException", "User %s was not found.", n)
		return
	}
	r.log(event.Event{Kind: "account.change", User: n, Password: pw, Command: c.name})
	switch c.name {
	case "Remove-LocalUser":
		r.h.mu.Lock()
		r.h.accounts = slices.DeleteFunc(r.h.accounts, func(x *account) bool { return !x.domain && strings.EqualFold(x.name, n) })
		r.h.mu.Unlock()
	case "Set-LocalUser":
		r.changeUser(n, func(a *account) {
			if pw != "" {
				a.password, a.set = pw, r.now()
			}
		})
	default:
		r.changeUser(n, func(a *account) { a.disabled = c.name == "Disable-LocalUser" })
	}
}

func (r *psRun) join2(group, user string) bool { return r.frame.join(group, user) }

func psAddresses(r *psRun, c *psCall) {
	for _, a := range []struct {
		ip, nic, family, origin string
		index, prefix           int64
	}{{linkLocal(r.m), "Ethernet", "IPv6", "WellKnown", 6, 64}, {"::1", "Loopback Pseudo-Interface 1", "IPv6", "WellKnown", 1, 128}, {r.m.WinIP.String(), "Ethernet", "IPv4", "Manual", 6, 24}, {"127.0.0.1", "Loopback Pseudo-Interface 1", "IPv4", "WellKnown", 1, 8}} {
		if f := c.str(r, "AddressFamily"); f != "" && !strings.EqualFold(f, a.family) {
			continue
		}
		if n := c.str(r, "InterfaceAlias"); n != "" && !match(n, a.nic) {
			continue
		}
		c.emit(newObject("list:address", "IPAddress", a.ip, "InterfaceIndex", a.index, "InterfaceAlias", a.nic, "AddressFamily", a.family, "Type", "Unicast", "PrefixLength", a.prefix, "PrefixOrigin", a.origin, "SuffixOrigin", a.origin,
			"AddressState", "Preferred", "ValidLifetime", "Infinite ([TimeSpan]::MaxValue)", "PreferredLifetime", "Infinite ([TimeSpan]::MaxValue)", "SkipAsSource", false, "PolicyStore", "ActiveStore"))
	}
}

func psConnections(r *psRun, c *psCall) {
	add := func(a string, port int, b string, far int, state string, pid int) {
		if p := c.set["localport"]; p != nil && int(number(p)) != port || c.str(r, "State") != "" && !strings.HasPrefix(strings.ToLower(state), strings.ToLower(c.str(r, "State"))) {
			return
		}
		c.emit(newObject("table:tcp", "LocalAddress", a, "LocalPort", int64(port), "RemoteAddress", b, "RemotePort", int64(far), "State", state, "AppliedSetting", map[bool]string{true: "", false: "Internet"}[state == "Listen"], "OwningProcess", int64(pid)))
	}
	for _, x := range []struct {
		port int
		svc  string
	}{{22, "sshd"}, {135, "RpcSs"}, {445, ""}, {1433, "MSSQLSERVER"}, {3389, "TermService"}, {5900, "uvnc_service"}, {5985, ""}} {
		pid := 4
		if x.svc != "" {
			if pid = r.servicePID(x.svc); pid == 0 {
				continue
			}
		}
		add("0.0.0.0", x.port, "0.0.0.0", 0, "Listen", pid)
	}
	if s := r.sess.Src; s.Addr().Is4() && r.sess.DstPort != 0 {
		add(r.m.WinIP.String(), int(r.sess.DstPort), s.Addr().String(), int(s.Port()), "Established", 4)
	}
}

func psTestNet(r *psRun, c *psCall) {
	host, port := c.str(r, "ComputerName"), int(number(c.set["port"]))
	if host == "" {
		host = "internetbeacon.msedge.net"
	}
	if p := map[string]int{"http": 80, "rdp": 3389, "smb": 445, "winrm": 5985}[strings.ToLower(c.str(r, "CommonTCPPort"))]; p != 0 {
		port = p
	}
	at, err := r.address(c.name, host)
	a, local := at.First(), at.Local
	if err != nil {
		r.warn("WARNING: Name resolution of "+host+" failed", c)
		c.emit(newObject("list:testnet", "ComputerName", host, "RemoteAddress", nil, "InterfaceAlias", nil, "SourceAddress", nil, "PingSucceeded", false))
		return
	}
	o := newObject("list:testnet", "ComputerName", host, "RemoteAddress", a.String())
	if port != 0 {
		r.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": netip.AddrPortFrom(a, uint16(port)).String(), "host": host, "type": "Test-NetConnection"}}) //nolint:gosec // only recorded
		up := local && slices.Contains([]int{22, 80, 135, 443, 445, 1433, 3389, 5900, 5985}, port)
		if !up {
			r.b.sleep(3 * time.Second)
			r.warn(fmt.Sprintf("WARNING: TCP connect to (%s : %d) failed", a, port), c)
			o.put("RemotePort", int64(port))
			o.put("InterfaceAlias", "Ethernet")
			o.put("SourceAddress", r.m.WinIP.String())
			o.put("PingSucceeded", true)
			o.put("PingReplyDetails (RTT)", fmt.Sprintf("%d ms", 8+r.m.Seed.Int("win/ping/"+a.String(), 180)))
			o.put("TcpTestSucceeded", false)
			c.emit(o)
			return
		}
		o.put("RemotePort", int64(port))
	}
	o.put("InterfaceAlias", "Ethernet")
	o.put("SourceAddress", r.m.WinIP.String())
	if port != 0 {
		o.put("TcpTestSucceeded", true)
	} else {
		o.put("PingSucceeded", true)
		o.put("PingReplyDetails (RTT)", fmt.Sprintf("%d ms", 8+r.m.Seed.Int("win/ping/"+a.String(), 180)))
	}
	c.emit(o)
}

func psPing(r *psRun, c *psCall) {
	host := c.str(r, "ComputerName") + c.str(r, "TargetName")
	at, err := r.address(c.name, host)
	a, local := at.First(), at.Local
	if c.has("Quiet") {
		c.emit(err == nil)
		return
	}
	if err != nil {
		c.errorf(r, "TestConnectionException", "ResourceUnavailable: ("+host+":String) [], PingException", "Testing connection to computer '%s' failed: No such host is known", host)
		return
	}
	n := 4
	if v, ok := c.set["count"]; ok {
		n = min(max(int(number(v)), 0), 1000)
	}
	ms := int64(0)
	if !local {
		ms = int64(8 + r.m.Seed.Int("win/ping/"+a.String(), 180))
	}
	for i := range n {
		if i > 0 {
			r.b.sleep(time.Second)
		}
		c.emit(newObject("table:ping", "Source", r.m.WinHostname, "Destination", host, "IPV4Address", a.String(), "Bytes", int64(32), "Time(ms)", ms))
	}
}

func psResolveName(r *psRun, c *psCall) {
	n := c.str(r, "Name")
	a, err := r.address(c.name, n)
	switch {
	case errors.Is(err, names.ErrUnreachable):
		c.errorf(r, "DNS_ERROR_RCODE_SERVER_FAILURE", "ResourceUnavailable: ("+n+":String) [], Win32Exception", "%s : DNS server failure", n)
		return
	case err != nil:
		c.errorf(r, "DNS_ERROR_RCODE_NAME_ERROR", "ResourceUnavailable: ("+n+":String) [], Win32Exception", "%s : DNS name does not exist", n)
		return
	}
	for _, x := range append(slices.Clone(a.V6), a.V4...) {
		kind := "A"
		if x.Is6() {
			kind = "AAAA"
		}
		c.emit(newObject("table:dnsname", "Name", n, "Type", kind, "TTL", int64(300), "Section", "Answer", "IPAddress", x.String()))
	}
}

const mpParams = "ExclusionPath ExclusionProcess ExclusionExtension DisableRealtimeMonitoring DisableBehaviorMonitoring DisableBlockAtFirstSeen DisableIOAVProtection DisablePrivacyMode DisableArchiveScanning DisableIntrusionPreventionSystem DisableScriptScanning " +
	"DisableScanningNetworkFiles SubmitSamplesConsent MAPSReporting HighThreatDefaultAction ModerateThreatDefaultAction LowThreatDefaultAction SevereThreatDefaultAction PUAProtection EnableControlledFolderAccess EnableNetworkProtection SignatureDisableUpdateOnStartupWithoutEngine UILockdown Force!"

func psSetDefender(r *psRun, c *psCall) {
	data := map[string]any{}
	for k, v := range c.set { // before the lock, for a text may be too long and end the line
		data[k] = event.Cut(r.join(v, ", "), 4096)
	}
	r.h.mu.Lock()
	for _, k := range sorted(c.set) {
		v, _ := data[k].(string)
		if c.name == "Add-MpPreference" && r.h.options[k] != "" && len(r.h.options[k]) < 16<<10 {
			v = r.h.options[k] + ", " + v
		}
		if len(r.h.options) < maxListed {
			r.h.options[k] = v
		}
	}
	r.h.mu.Unlock()
	r.sess.Tag("defence-evasion")
	r.log(event.Event{Kind: "defender.change", Command: c.name, Data: data})
}

func psDefender(r *psRun, c *psCall) {
	r.h.mu.Lock()
	off := strings.EqualFold(r.h.options["disablerealtimemonitoring"], "true") || r.h.options["disablerealtimemonitoring"] == "1"
	r.h.mu.Unlock()
	at := r.now().Truncate(24 * time.Hour).Add(-19 * time.Hour)
	c.emit(newObject("list:defender", "AMEngineVersion", "1.1.26110.1", "AMProductVersion", "4.18.26110.6", "AMRunningMode", "Normal", "AMServiceEnabled", true, "AMServiceVersion", "4.18.26110.6", "AntispywareEnabled", true,
		"AntispywareSignatureLastUpdated", usTime(at), "AntivirusEnabled", true, "AntivirusSignatureLastUpdated", usTime(at), "BehaviorMonitorEnabled", !off, "ComputerID", strings.ToUpper(r.m.Seed.UUID("win/defender")),
		"IoavProtectionEnabled", !off, "IsTamperProtected", false, "NISEnabled", !off, "OnAccessProtectionEnabled", !off, "QuickScanAge", int64(1), "RealTimeProtectionEnabled", !off, "RealTimeScanDirection", int64(0)))
}

func psFeature(r *psRun, c *psCall) {
	r.b.sleep(4 * time.Second)
	c.emit(newObject("table:feature", "Success", "True", "Restart Needed", "No", "Exit Code", "NoChangeNeeded", "Feature Result", "{}"))
}

func psOptional(r *psRun, c *psCall) {
	r.b.sleep(3 * time.Second)
	c.emit(newObject("Microsoft.Dism.Commands.ImageObject", "Path", "", "Online", true, "RestartNeeded", false))
}

func psTask(r *psRun, c *psCall) {
	t := schedTask{name: `\` + strings.TrimPrefix(c.str(r, "TaskName"), `\`), user: c.str(r, "User"), schedule: "One time", ready: true, next: r.now().Add(time.Hour), made: r.now()}
	if o, ok := collapse(list(c.set["action"])).(*object); ok {
		t.run = strings.TrimSpace(r.str(get(o, "Execute")) + " " + r.str(get(o, "Arguments")))
	}
	if l := list(c.set["trigger"]); len(l) > 0 {
		if o, ok := l[0].(*object); ok {
			t.schedule = r.str(get(o, "Schedule"))
		}
	}
	if o, ok := c.set["principal"].(*object); ok {
		t.user = r.str(get(o, "UserId"))
	}
	if t.user == "" {
		t.user = r.user.name
	}
	r.setTask(t)
	_, n := splitPath(t.name)
	c.emit(newObject("table:task", "TaskPath", `\`, "TaskName", n, "State", "Ready"))
}

func psRestart(r *psRun, c *psCall) {
	r.log(event.Event{Kind: "shutdown", Command: c.name})
	r.quit = true
}
