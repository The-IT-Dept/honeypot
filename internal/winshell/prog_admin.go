package winshell

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func init() {
	maps.Copy(programs, map[string]program{"net": netCmd, "net1": netCmd, "sc": scCmd, "schtasks": schTasks, "reg": regCmd, "at": func(c *call) int {
		return c.fail("The AT command has been deprecated. Please use schtasks.exe instead.\n\nThe request is not supported.\n")
	}})
}

// groupNames are the local groups with their identifiers.
var groupNames = [][2]string{{"Administrators", "S-1-5-32-544"}, {"Backup Operators", "S-1-5-32-551"}, {"Device Owners", "S-1-5-32-583"}, {"Event Log Readers", "S-1-5-32-573"},
	{"Guests", "S-1-5-32-546"}, {"Hyper-V Administrators", "S-1-5-32-578"}, {"IIS_IUSRS", "S-1-5-32-568"}, {"OpenSSH Users", "S-1-5-32-585"}, {"Performance Log Users", "S-1-5-32-559"},
	{"Power Users", "S-1-5-32-547"}, {"Remote Desktop Users", "S-1-5-32-555"}, {"Remote Management Users", "S-1-5-32-580"}, {"Users", "S-1-5-32-545"}}

const netDone = "The command completed successfully.\n\n"

func (c *call) netError(n int, s string) int {
	_ = c.fail("System error " + strconv.Itoa(n) + " has occurred.\n\n" + s + "\n\n")
	return 2
}

func (h *host) account(name string) *account {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.accounts {
		if strings.EqualFold(a.name, name) && !a.domain {
			x := *a
			return &x
		}
	}
	return nil
}

// members lists a local group.
func (f *frame) members(group string) []string {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	g := strings.ToLower(group)
	var out []string
	switch g {
	case "administrators":
		out = []string{"Administrator", f.m.WinDomain + `\Domain Admins`}
	case "remote desktop users":
		out = []string{renderUser(f.m)}
	case "users":
		out = []string{`NT AUTHORITY\Authenticated Users`, `NT AUTHORITY\INTERACTIVE`, f.m.WinDomain + `\Domain Users`, renderUser(f.m)}
	case "guests":
		out = []string{"Guest"}
	}
	return append(out, f.h.groups[g]...)
}

func isGroup(name string) (string, bool) {
	for _, g := range groupNames {
		if strings.EqualFold(g[0], name) {
			return g[0], true
		}
	}
	return name, false
}

func netCmd(c *call) int {
	if len(c.args) == 0 {
		return c.fail("The syntax of this command is:\n\nNET\n    [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USE | USER | VIEW ]\n\n")
	}
	var sw, a []string
	for _, x := range c.args[1:] {
		if strings.HasPrefix(x, "/") {
			sw = append(sw, x)
		} else {
			a = append(a, x)
		}
	}
	has := func(k string) bool {
		return slices.ContainsFunc(sw, func(x string) bool { return strings.EqualFold(x, k) })
	}
	switch strings.ToLower(c.args[0]) {
	case "user", "users":
		return c.netUser(a, sw, has)
	case "localgroup":
		return c.netGroup(a, has)
	case "group":
		if !has("/domain") {
			return c.fail("This command can be used only on a Windows Domain Controller.\n\nMore help is available by typing NET HELPMSG 3515.\n\n") + 1
		}
		_ = c.fail("The request will be processed at a domain controller for domain " + Domain(c.m) + ".\n\n")
		c.b.sleep(2 * time.Second)
		return c.netError(1355, "The specified domain either does not exist or could not be contacted.")
	case "accounts":
		c.print("Force user logoff how long after time expires?:       Never\nMinimum password age (days):                          0\nMaximum password age (days):                          Unlimited\nMinimum password length:                              0\nLength of password history maintained:                None\nLockout threshold:                                    Never\nLockout duration (minutes):                           10\nLockout observation window (minutes):                 10\nComputer role:                                        SERVER\n" + netDone)
	case "view":
		if len(a) == 0 {
			return c.netError(1231, "The network location cannot be reached. For information about network troubleshooting, see Windows Help.")
		}
		if !c.isMe(strings.TrimLeft(a[0], `\`)) {
			c.b.sleep(2 * time.Second)
			return c.netError(53, "The network path was not found.")
		}
		c.print("Shared resources at " + a[0] + "\n\n\n\nShare name  Type  Used as  Comment                  \n\n-------------------------------------------------------------------------------\nData        Disk           Render projects           \n" + netDone)
	case "share":
		c.print("\nShare name   Resource                        Remark\n\n-------------------------------------------------------------------------------\nC$           C:\\                             Default share                     \nD$           D:\\                             Default share                     \nIPC$                                         Remote IPC                        \nADMIN$       C:\\Windows                      Remote Admin                      \nData         D:\\Projects                     Render projects                   \n" + netDone)
	case "use":
		if len(a) == 0 {
			c.print("New connections will be remembered.\n\nThere are no entries in the list.\n\n")
			return 0
		}
		if has("/delete") {
			return c.fail("The network connection could not be found.\n\nMore help is available by typing NET HELPMSG 2250.\n\n") + 1
		}
		user := ""
		for _, s := range sw {
			if v, ok := strings.CutPrefix(lower(s), "/user:"); ok {
				user = s[len(s)-len(v):]
			}
		}
		target, pw := "", ""
		for _, x := range a {
			if strings.HasPrefix(x, `\\`) {
				target = x
			} else if len(x) != 2 && x != "*" {
				pw = x
			}
		}
		c.log(event.Event{Kind: event.Forward, Data: map[string]any{"target": target, "type": "net use", "user": user, "password": pw}})
		if c.isMe(strings.SplitN(strings.TrimLeft(target, `\`), `\`, 2)[0]) {
			c.print(netDone)
			return 0
		}
		c.b.sleep(3 * time.Second)
		return c.netError(53, "The network path was not found.")
	case "start":
		if len(a) == 0 {
			c.print("These Windows services are started:\n\n")
			for _, s := range c.h.serviceList() {
				if s.running {
					c.print("   " + s.display + "\n")
				}
			}
			c.print("\n" + netDone)
			return 0
		}
		s := c.h.service(strings.Join(a, " "))
		switch {
		case s == nil:
			return c.fail("The service name is invalid.\n\nMore help is available by typing NET HELPMSG 2185.\n\n") + 1
		case s.running:
			return c.fail("The requested service has already been started.\n\nMore help is available by typing NET HELPMSG 2182.\n\n") + 1
		}
		c.print("The " + s.display + " service is starting.\n")
		if !c.startService(s) {
			_ = c.fail("The " + s.display + " service could not be started.\n\nThe service did not report an error.\n\nMore help is available by typing NET HELPMSG 3534.\n\n")
			return 2
		}
		c.print("The " + s.display + " service was started successfully.\n\n")
	case "stop":
		s := c.h.service(strings.Join(a, " "))
		switch {
		case s == nil:
			return c.fail("The service name is invalid.\n\nMore help is available by typing NET HELPMSG 2185.\n\n") + 1
		case !s.running:
			return c.fail("The "+s.display+" service is not started.\n\nMore help is available by typing NET HELPMSG 3521.\n\n") + 1
		case s.guarded:
			return c.netError(5, "Access is denied.")
		}
		c.print("The " + s.display + " service is stopping.\n")
		c.stopService(s)
		c.print("The " + s.display + " service was stopped successfully.\n\n")
	case "session", "sessions":
		c.print("There are no entries in the list.\n\n")
	case "time":
		c.print("Current time at \\\\" + c.m.WinHostname + " is " + c.now().Format("1/2/2006 3:04:05 PM") + "\n\n" + netDone)
	case "config":
		c.print("Computer name                        \\\\" + c.m.WinHostname + "\nFull Computer name                   " + FQDN(c.m) + "\nUser name                            " + c.user.name + "\n\nWorkstation active on                \n\tNetBT_Tcpip_{" + strings.ToUpper(c.m.Seed.UUID("win/nic")) + "} (" + strings.ToUpper(strings.ReplaceAll(c.m.WinMAC, ":", "")) + ")\n\nSoftware version                     Windows Server 2025 Datacenter\n\nWorkstation domain                   " + c.m.WinDomain + "\nWorkstation Domain DNS Name          " + Domain(c.m) + "\nLogon domain                         " + c.user.domain + "\n\n" + netDone)
	default:
		return c.fail("The syntax of this command is:\n\nNET\n    [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USE | USER | VIEW ]\n\n")
	}
	return 0
}

func (c *call) netUser(a, sw []string, has func(string) bool) int {
	rule := strings.Repeat("-", 79) + "\n"
	if has("/domain") {
		_ = c.fail("The request will be processed at a domain controller for domain " + Domain(c.m) + ".\n\n")
		c.b.sleep(2 * time.Second)
		return c.netError(1355, "The specified domain either does not exist or could not be contacted.")
	}
	if len(a) == 0 {
		c.print("\nUser accounts for \\\\" + c.m.WinHostname + "\n\n" + rule)
		c.h.mu.Lock()
		var names []string
		for _, x := range c.h.accounts {
			if !x.domain {
				names = append(names, x.name)
			}
		}
		c.h.mu.Unlock()
		slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		for i, n := range names {
			c.print(fmt.Sprintf("%-25s", n))
			if i%3 == 2 || i == len(names)-1 {
				c.print("\n")
			}
		}
		c.print(netDone)
		return 0
	}
	name := a[0]
	x := c.h.account(name)
	switch {
	case has("/add"):
		if x != nil {
			return c.netError2(2224, "The account already exists.")
		}
		pw := ""
		if len(a) > 1 {
			pw = a[1]
		}
		if userName(name) != name {
			return c.netError2(2202, "The specified username is invalid.")
		}
		c.addUser(name, pw)
	case x == nil:
		return c.netError2(2221, "The user name could not be found.")
	case has("/delete") || has("/del"):
		if x.rid < 1000 {
			return c.netError(1371, "Cannot perform this operation on built-in accounts.")
		}
		c.h.mu.Lock()
		c.h.accounts = slices.DeleteFunc(c.h.accounts, func(y *account) bool { return strings.EqualFold(y.name, name) && !y.domain })
		c.h.mu.Unlock()
	case len(a) > 1 || len(sw) > 0:
		c.changeUser(name, func(y *account) {
			if len(a) > 1 {
				y.password, y.set = a[1], c.now()
			}
			for _, s := range sw {
				switch k, v, _ := strings.Cut(strings.ToLower(s), ":"); k {
				case "/active":
					y.disabled = v == "no"
				case "/comment":
					y.comment = s[len(k)+1:]
				case "/fullname":
					y.full = s[len(k)+1:]
				}
			}
		})
		if len(a) > 1 {
			c.log(event.Event{Kind: "account.password", User: name, Password: a[1]})
		}
	default:
		c.showUser(x)
	}
	c.print(netDone)
	return 0
}

func (c *call) netError2(n int, s string) int {
	_ = c.fail(s + "\n\nMore help is available by typing NET HELPMSG " + strconv.Itoa(n) + ".\n\n")
	return 2
}

// addUser makes a local account and records it.
func (f *frame) addUser(name, pw string) {
	f.h.mu.Lock()
	if len(f.h.accounts) < maxListed {
		f.h.accounts = append(f.h.accounts, &account{name: name, password: pw, rid: 1100 + len(f.h.accounts), set: f.now()})
	}
	f.h.mu.Unlock()
	f.sess.Tag("accounts")
	f.log(event.Event{Kind: "account.add", User: name, Password: pw})
}

func (f *frame) changeUser(name string, do func(*account)) {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	for i, a := range f.h.accounts {
		if strings.EqualFold(a.name, name) && !a.domain {
			x := *a
			do(&x)
			f.h.accounts[i] = &x
		}
	}
}

func (c *call) showUser(x *account) {
	when := func(t time.Time) string {
		if t.IsZero() {
			return "Never"
		}
		return t.Format("1/2/2006 3:04:05 PM")
	}
	active := "Yes"
	if x.disabled {
		active = "No"
	}
	groups := ""
	for _, g := range groupNames {
		if slices.ContainsFunc(c.members(g[0]), func(m string) bool { return strings.EqualFold(m, x.name) }) {
			groups += fmt.Sprintf("*%-21s", g[0])
		}
	}
	for _, kv := range [][2]string{{"User name", x.name}, {"Full Name", x.full}, {"Comment", x.comment}, {"User's comment", ""}, {"Country/region code", "000 (System Default)"}, {"Account active", active}, {"Account expires", "Never"}, {"", ""},
		{"Password last set", when(x.set)}, {"Password expires", "Never"}, {"Password changeable", when(x.set)}, {"Password required", "Yes"}, {"User may change password", "Yes"}, {"", ""}, {"Workstations allowed", "All"},
		{"Logon script", ""}, {"User profile", ""}, {"Home directory", ""}, {"Last logon", when(x.last)}, {"", ""}, {"Logon hours allowed", "All"}, {"", ""}, {"Local Group Memberships", groups}, {"Global Group memberships", "*None"}} {
		if kv[0] == "" {
			c.print("\n")
			continue
		}
		c.print(fmt.Sprintf("%-29s%s\n", kv[0], kv[1]))
	}
}

func (c *call) netGroup(a []string, has func(string) bool) int {
	rule := strings.Repeat("-", 79) + "\n"
	if len(a) == 0 {
		c.print("\nAliases for \\\\" + c.m.WinHostname + "\n\n" + rule)
		for _, g := range groupNames {
			c.print("*" + g[0] + "\n")
		}
		c.print(netDone)
		return 0
	}
	g, ok := isGroup(a[0])
	if !ok && !has("/add") {
		return c.netError(1376, "The specified local group does not exist.")
	}
	switch {
	case has("/add") && len(a) > 1:
		if !c.join(g, a[1]) {
			return c.netError(1378, "The specified account name is already a member of the group.")
		}
	case has("/delete") || has("/del"):
		c.h.mu.Lock()
		k := strings.ToLower(g)
		c.h.groups[k] = slices.DeleteFunc(c.h.groups[k], func(m string) bool { return len(a) > 1 && strings.EqualFold(m, a[1]) })
		c.h.mu.Unlock()
	case len(a) == 1 && !has("/add"):
		note := map[string]string{"Administrators": "Administrators have complete and unrestricted access to the computer/domain", "Remote Desktop Users": "Members in this group are granted the right to logon remotely"}[g]
		c.print("Alias name     " + g + "\nComment        " + note + "\n\nMembers\n\n" + rule)
		for _, m := range c.members(g) {
			c.print(m + "\n")
		}
	}
	c.print(netDone)
	return 0
}

// join puts an account in a group. It reports false if it is there already.
func (f *frame) join(group, user string) bool {
	if slices.ContainsFunc(f.members(group), func(m string) bool { return strings.EqualFold(m, user) }) {
		return false
	}
	f.h.mu.Lock()
	k := strings.ToLower(group)
	if len(f.h.groups[k]) < maxListed && len(f.h.groups) < maxListed {
		f.h.groups[k] = append(f.h.groups[k], user)
	}
	f.h.mu.Unlock()
	f.log(event.Event{Kind: "account.group", User: user, Data: map[string]any{"group": group}})
	return true
}

func (h *host) serviceList() []service {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]service, 0, len(h.services))
	for _, s := range h.services {
		out = append(out, *s)
	}
	slices.SortStableFunc(out, func(a, b service) int { return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)) })
	return out
}

// service finds one by its name or display name.
func (h *host) service(name string) *service {
	for _, s := range h.serviceList() {
		if strings.EqualFold(s.name, name) || strings.EqualFold(s.display, name) {
			return &s
		}
	}
	return nil
}

func (h *host) setService(s service) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, x := range h.services {
		if strings.EqualFold(x.name, s.name) {
			h.services[i] = &s
			return
		}
	}
	if len(h.services) < maxListed {
		h.services = append(h.services, &s)
	}
}

// startService starts a service. One the attacker made runs its command, as LocalSystem would, and then is found not to
// be a real service.
func (f *frame) startService(s *service) bool {
	base := slices.ContainsFunc(baseServices(f.m), func(b *service) bool { return b.name == s.name && b.path == s.path })
	if !base {
		f.b.sleep(time.Second)
		f.log(event.Event{Kind: Started, Command: s.path, Data: map[string]any{"service": s.name}})
		f.spawnLine(s.path)
		return false
	}
	s.running = true
	s.pid = f.spawn("svchost.exe", `C:\Windows\System32\svchost.exe`, s.path)
	f.h.setService(*s)
	return true
}

func (f *frame) stopService(s *service) {
	f.b.sleep(700 * time.Millisecond)
	f.h.kill(s.pid)
	s.running, s.pid = false, 0
	f.h.setService(*s)
}

// scOptions reads sc's "binPath= value" pairs.
func scOptions(args []string) map[string]string {
	o := map[string]string{}
	for i := 0; i < len(args); i++ {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			continue
		}
		if v == "" && i+1 < len(args) {
			i++
			v = args[i]
		}
		o[strings.ToLower(k)] = v
	}
	return o
}

func scCmd(c *call) int {
	a := c.args
	if len(a) > 0 && strings.HasPrefix(a[0], `\\`) {
		a = a[1:]
	}
	if len(a) == 0 {
		c.print("DESCRIPTION:\n        SC is a command line program used for communicating with the\n        Service Control Manager and services.\nUSAGE:\n        sc <server> [command] [service name] <option1> <option2>...\n")
		return 0
	}
	verb := strings.ToLower(a[0])
	a = a[1:]
	show := func(s service, name bool, ex bool) {
		c.print("\nSERVICE_NAME: " + s.name + " \n")
		if name {
			c.print("DISPLAY_NAME: " + s.display + "\n")
		}
		kind, state, takes := "10  WIN32_OWN_PROCESS  ", "1  STOPPED ", ""
		if strings.Contains(s.path, "svchost") {
			kind = "30  WIN32  "
		}
		if s.running {
			state, takes = "4  RUNNING ", "\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)"
		}
		exit := "0  (0x0)"
		if !s.running {
			exit = "1077  (0x435)"
		}
		c.print("        TYPE               : " + kind + "\n        STATE              : " + state + takes + "\n        WIN32_EXIT_CODE    : " + exit + "\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0\n")
		if ex {
			c.print(fmt.Sprintf("        PID                : %d\n        FLAGS              : \n", s.pid))
		}
	}
	if verb == "query" || verb == "queryex" {
		all := false
		for i := range a {
			if strings.HasPrefix(strings.ToLower(a[i]), "state=") || strings.HasPrefix(strings.ToLower(a[i]), "type=") {
				all = all || strings.Contains(strings.ToLower(strings.Join(a, " ")), "all")
				a = nil
				break
			}
		}
		if len(a) == 0 {
			for _, s := range c.h.serviceList() {
				if s.running || all {
					show(s, true, verb == "queryex")
				}
			}
			return 0
		}
		s := c.h.service(a[0])
		if s == nil {
			return c.fail("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n") + 1059
		}
		show(*s, false, verb == "queryex")
		return 0
	}
	if len(a) == 0 {
		return c.fail("DESCRIPTION:\n        " + verb + " needs the name of a service.\n")
	}
	if verb == "create" {
		o := scOptions(a[1:])
		if o["binpath"] == "" {
			return c.fail("DESCRIPTION:\n        Creates a service entry in the registry and Service Database.\nUSAGE:\n        sc <server> create [service name] [binPath= ] <option1> <option2>...\n")
		}
		if c.h.service(a[0]) != nil {
			return c.fail("[SC] CreateService FAILED 1073:\n\nThe specified service already exists.\n\n") + 1072
		}
		c.addService(a[0], o["displayname"], o["binpath"], strings.EqualFold(o["start"], "auto"))
		c.print("[SC] CreateService SUCCESS\n")
		return 0
	}
	s := c.h.service(a[0])
	if s == nil {
		return c.fail("[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n") + 1059
	}
	switch verb {
	case "qc":
		start := "3   DEMAND_START"
		if s.auto {
			start = "2   AUTO_START"
		}
		c.print("[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: " + s.name + "\n        TYPE               : 10  WIN32_OWN_PROCESS \n        START_TYPE         : " + start + "\n        ERROR_CONTROL      : 1   NORMAL\n        BINARY_PATH_NAME   : " + s.path + "\n        LOAD_ORDER_GROUP   : \n        TAG                : 0\n        DISPLAY_NAME       : " + s.display + "\n        DEPENDENCIES       : \n        SERVICE_START_NAME : " + s.user + "\n")
	case "start":
		if s.running {
			return c.fail("[SC] StartService FAILED 1056:\n\nAn instance of the service is already running.\n\n") + 1055
		}
		if !c.startService(s) {
			return c.fail("[SC] StartService FAILED 1053:\n\nThe service did not respond to the start or control request in a timely fashion.\n\n") + 1052
		}
		show(*s, false, true)
	case "stop":
		if s.guarded {
			return c.fail("[SC] ControlService FAILED 5:\n\nAccess is denied.\n\n") + 4
		}
		if !s.running {
			return c.fail("[SC] ControlService FAILED 1062:\n\nThe service has not been started.\n\n") + 1061
		}
		c.stopService(s)
		show(*s, false, false)
	case "delete":
		if s.guarded {
			return c.fail("[SC] OpenService FAILED 5:\n\nAccess is denied.\n\n") + 4
		}
		c.dropService(s.name)
		c.print("[SC] DeleteService SUCCESS\n")
	case "config":
		o := scOptions(a[1:])
		if s.guarded {
			return c.fail("[SC] OpenService FAILED 5:\n\nAccess is denied.\n\n") + 4
		}
		if v := o["binpath"]; v != "" {
			s.path = v
		}
		if v := strings.ToLower(o["start"]); v != "" {
			s.auto = v == "auto"
		}
		c.h.setService(*s)
		c.print("[SC] ChangeServiceConfig SUCCESS\n")
	case "failure", "description", "sdset", "failureflag", "privs":
		c.print("[SC] ChangeServiceConfig2 SUCCESS\n")
	case "sdshow":
		c.print("\nD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)\n")
	default:
		return c.fail("*** Unrecognized Command ***\n")
	}
	return 0
}

func (f *frame) addService(name, display, run string, auto bool) {
	if display == "" {
		display = name
	}
	f.h.setService(service{name: name, display: display, path: run, user: "LocalSystem", auto: auto})
	f.sess.Tag("persistence")
	f.mark(run)
	f.log(event.Event{Kind: "service.create", Command: run, Data: map[string]any{"service": name}})
}

func (f *frame) dropService(name string) {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	f.h.services = slices.DeleteFunc(f.h.services, func(s *service) bool { return strings.EqualFold(s.name, name) })
}

func schTasks(c *call) int {
	o := map[string]string{}
	verb := "/query"
	for i := 0; i < len(c.args); i++ {
		a := strings.ToLower(c.args[i])
		switch a {
		case "/create", "/query", "/delete", "/run", "/end", "/change":
			verb = a
		case "/f", "/v", "/nh", "/it", "/z", "/np", "/i", "/hresult":
			o[a] = "1"
		default:
			if strings.HasPrefix(a, "/") && i+1 < len(c.args) {
				i++
				o[a] = c.args[i]
			} else {
				return c.fail("ERROR: Invalid argument/option - '" + c.args[i] + "'.\nType \"SCHTASKS /?\" for usage.\n")
			}
		}
	}
	name := o["/tn"]
	if name != "" && name[0] != '\\' {
		name = `\` + name
	}
	c.h.mu.Lock()
	var tasks []schedTask
	var t *schedTask
	for _, x := range c.h.tasks {
		tasks = append(tasks, *x)
		if strings.EqualFold(x.name, name) {
			y := *x
			t = &y
		}
	}
	c.h.mu.Unlock()
	missing := func() int {
		return c.fail("ERROR: The system cannot find the file specified.\n")
	}
	switch verb {
	case "/create":
		if name == "" || o["/tr"] == "" && o["/xml"] == "" {
			return c.fail("ERROR: Invalid syntax. Mandatory option 'tr' is missing.\nType \"SCHTASKS /CREATE /?\" for usage.\n")
		}
		if o["/xml"] == "" && o["/sc"] == "" {
			return c.fail("ERROR: Invalid syntax. Mandatory option 'sc' is missing.\nType \"SCHTASKS /CREATE /?\" for usage.\n")
		}
		if t != nil && o["/f"] == "" && !c.ask("WARNING: The task name \""+o["/tn"]+"\" already exists. Do you want to replace it (Y/N)? ") {
			return 0
		}
		run := o["/tr"]
		if x := o["/xml"]; x != "" {
			b, err := c.disk.Read(c.path(x))
			if err != nil {
				return missing()
			}
			run = decodeText(b)
		}
		user := o["/ru"]
		if user == "" {
			user = c.user.name
		}
		c.setTask(schedTask{name: name, run: run, user: user, schedule: strings.ToUpper(o["/sc"]), ready: true})
		c.print("SUCCESS: The scheduled task \"" + o["/tn"] + "\" has successfully been created.\n")
	case "/delete":
		if t == nil {
			return missing()
		}
		if o["/f"] == "" && !c.ask("WARNING: Are you sure you want to remove the task \""+o["/tn"]+"\" (Y/N)? ") {
			return 0
		}
		c.h.mu.Lock()
		c.h.tasks = slices.DeleteFunc(c.h.tasks, func(x *schedTask) bool { return strings.EqualFold(x.name, name) })
		c.h.mu.Unlock()
		c.print("SUCCESS: The scheduled task \"" + o["/tn"] + "\" was successfully deleted.\n")
	case "/run":
		if t == nil {
			return missing()
		}
		c.print("SUCCESS: Attempted to run the scheduled task \"" + o["/tn"] + "\".\n")
		c.log(event.Event{Kind: Started, Command: t.run, Data: map[string]any{"task": t.name}})
		if len(t.run) < 8192 {
			c.spawnLine(t.run)
		}
	case "/end", "/change":
		if t == nil {
			return missing()
		}
		c.print("SUCCESS: The parameters of scheduled task \"" + o["/tn"] + "\" have been changed.\n")
	default:
		if name != "" {
			if t == nil {
				return missing()
			}
			tasks = []schedTask{*t}
		}
		c.showTasks(tasks, strings.ToLower(o["/fo"]), o["/v"] != "")
	}
	return 0
}

func (f *frame) setTask(t schedTask) {
	f.h.mu.Lock()
	i := slices.IndexFunc(f.h.tasks, func(x *schedTask) bool { return strings.EqualFold(x.name, t.name) })
	if i >= 0 {
		f.h.tasks[i] = &t
	} else if len(f.h.tasks) < maxListed {
		f.h.tasks = append(f.h.tasks, &t)
	}
	f.h.mu.Unlock()
	f.sess.Tag("persistence")
	f.mark(t.run)
	f.log(event.Event{Kind: "task.create", Command: t.run, Data: map[string]any{"task": t.name, "schedule": t.schedule, "run_as": t.user}})
}

func (c *call) showTasks(tasks []schedTask, form string, verbose bool) {
	slices.SortStableFunc(tasks, func(a, b schedTask) int {
		da, na := splitPath(a.name)
		db, nb := splitPath(b.name)
		if da != db {
			return strings.Compare(da, db)
		}
		return strings.Compare(na, nb)
	})
	next := func(t schedTask) string {
		if t.schedule == "Daily" {
			d := c.now().Truncate(24 * time.Hour).Add(26 * time.Hour)
			return d.Format("1/2/2006 3:04:05 PM")
		}
		return "N/A"
	}
	if form == "list" || form == "csv" {
		for _, t := range tasks {
			_, n := splitPath(t.name)
			if form == "csv" {
				c.print(fmt.Sprintf("%q,%q,%q\n", t.name, next(t), "Ready"))
				continue
			}
			c.print("\nFolder: " + strings.TrimSuffix(strings.TrimSuffix(t.name, n), `\`) + "\\\nHostName:                             " + c.m.WinHostname + "\nTaskName:                             " + t.name + "\nNext Run Time:                        " + next(t) + "\nStatus:                               Ready\nLogon Mode:                           Interactive/Background\n")
			if verbose {
				c.print("Last Run Time:                        " + BootTime(c.m).Add(26*time.Hour).Format("1/2/2006 3:04:05 PM") + "\nLast Result:                          0\nAuthor:                               " + c.m.WinHostname + `\` + "Administrator\nTask To Run:                          " + t.run + "\nStart In:                             N/A\nComment:                              N/A\nScheduled Task State:                 Enabled\nRun As User:                          " + t.user + "\nSchedule Type:                        " + t.schedule + "\n")
			}
		}
		return
	}
	last := "-"
	for _, t := range tasks {
		dir, n := splitPath(t.name)
		if dir == "" {
			dir = `\`
		}
		if dir != last {
			last = dir
			c.print("\nFolder: " + dir + "\nTaskName                                 Next Run Time          Status         \n======================================== ====================== ===============\n")
		}
		c.print(fmt.Sprintf("%-40.40s %-22s %-15s\n", n, next(t), "Ready"))
	}
}

// regValue is a value of a registry key.
type regValue struct{ name, kind, data string }

const runKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

// regBase is what the machine's registry holds, as far as anybody asks.
func (f *frame) regBase(key string) []regValue {
	m := f.m
	switch strings.ToLower(key) {
	case `hkey_local_machine\software\microsoft\windows nt\currentversion`:
		return []regValue{{"SystemRoot", "REG_SZ", `C:\Windows`}, {"BuildLab", "REG_SZ", "26100.ge_release.240331-1435"}, {"CurrentBuild", "REG_SZ", "26100"}, {"CurrentBuildNumber", "REG_SZ", "26100"},
			{"CurrentVersion", "REG_SZ", "6.3"}, {"DisplayVersion", "REG_SZ", "24H2"}, {"EditionID", "REG_SZ", "ServerDatacenter"}, {"InstallationType", "REG_SZ", "Server"},
			{"ProductId", "REG_SZ", productID(m)}, {"ProductName", "REG_SZ", "Windows Server 2025 Datacenter"}, {"RegisteredOwner", "REG_SZ", "Windows User"}, {"UBR", "REG_DWORD", "0x84f2"}}
	case `hkey_local_machine\` + strings.ToLower(runKey):
		return []regValue{{"SecurityHealth", "REG_EXPAND_SZ", `%windir%\system32\SecurityHealthSystray.exe`}, {"NvBackend", "REG_SZ", `"C:\Program Files\NVIDIA Corporation\NvBackend\NvBackend.exe"`}}
	case `hkey_local_machine\system\currentcontrolset\control\terminal server`:
		return []regValue{{"fDenyTSConnections", "REG_DWORD", "0x0"}, {"fSingleSessionPerUser", "REG_DWORD", "0x1"}, {"TSUserEnabled", "REG_DWORD", "0x0"}}
	case `hkey_local_machine\system\currentcontrolset\control\terminal server\winstations\rdp-tcp`:
		return []regValue{{"PortNumber", "REG_DWORD", "0xd3d"}, {"UserAuthentication", "REG_DWORD", "0x0"}, {"SecurityLayer", "REG_DWORD", "0x2"}}
	case `hkey_local_machine\system\currentcontrolset\control\lsa`:
		return []regValue{{"LimitBlankPasswordUse", "REG_DWORD", "0x1"}, {"RunAsPPL", "REG_DWORD", "0x0"}, {"restrictanonymous", "REG_DWORD", "0x0"}}
	case `hkey_local_machine\software\microsoft\windows\currentversion\policies\system`:
		return []regValue{{"ConsentPromptBehaviorAdmin", "REG_DWORD", "0x5"}, {"EnableLUA", "REG_DWORD", "0x1"}, {"LocalAccountTokenFilterPolicy", "REG_DWORD", "0x1"}}
	case `hkey_local_machine\hardware\description\system\centralprocessor\0`:
		return []regValue{{"Identifier", "REG_SZ", "Intel64 Family 6 Model 143 Stepping 8"}, {"ProcessorNameString", "REG_SZ", cpuName}, {"VendorIdentifier", "REG_SZ", "GenuineIntel"}, {"~MHz", "REG_DWORD", "0x9c4"}}
	case `hkey_local_machine\system\currentcontrolset\control\computername\activecomputername`:
		return []regValue{{"ComputerName", "REG_SZ", m.WinHostname}}
	case `hkey_local_machine\software\microsoft\windows nt\currentversion\winlogon`:
		return []regValue{{"DefaultDomainName", "REG_SZ", m.WinHostname}, {"DefaultUserName", "REG_SZ", renderUser(m)}, {"DefaultPassword", "REG_SZ", baitPassword(m, "render")}, {"AutoAdminLogon", "REG_SZ", "1"}, {"Shell", "REG_SZ", "explorer.exe"}, {"Userinit", "REG_SZ", `C:\Windows\system32\userinit.exe,`}}
	}
	return nil
}

func regKey(k string) string {
	k = strings.Trim(strings.ReplaceAll(k, "/", `\`), `\"`)
	head, rest, _ := strings.Cut(k, `\`)
	if long := map[string]string{"hklm": "HKEY_LOCAL_MACHINE", "hkcu": "HKEY_CURRENT_USER", "hkcr": "HKEY_CLASSES_ROOT", "hku": "HKEY_USERS", "hkcc": "HKEY_CURRENT_CONFIG",
		"hkey_local_machine": "HKEY_LOCAL_MACHINE", "hkey_current_user": "HKEY_CURRENT_USER", "hkey_classes_root": "HKEY_CLASSES_ROOT", "hkey_users": "HKEY_USERS"}[strings.ToLower(strings.TrimSuffix(head, ":"))]; long != "" {
		if rest == "" {
			return long
		}
		return long + `\` + rest
	}
	return ""
}

// regValues are a key's values: the machine's, with the attacker's changes. The caller holds the host's lock.
func (f *frame) regValues(key string) []regValue {
	out := f.regBase(key)
	mine := f.h.registry[strings.ToLower(key)]
	out = slices.DeleteFunc(out, func(v regValue) bool { _, ok := mine[strings.ToLower(v.name)]; return ok })
	for _, k := range sorted(mine) {
		if v := mine[k]; v.kind != "" { // no kind: deleted
			out = append(out, v)
		}
	}
	return out
}

func (f *frame) regSet(key string, v regValue) bool {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	k := strings.ToLower(key)
	if f.h.registry[k] == nil {
		if len(f.h.registry) >= maxListed {
			return false
		}
		f.h.registry[k] = map[string]regValue{}
	}
	if len(f.h.registry[k]) >= maxListed || len(v.data) > 16<<10 || len(v.name) > 1024 {
		return false
	}
	if v.name != "" || v.kind != "" {
		f.h.registry[k][strings.ToLower(v.name)] = v
	}
	return true
}

const registrySet event.Kind = "registry.set"

// recordReg sets or, without a kind, removes a value and records it.
func (f *frame) recordReg(key string, v regValue) {
	f.regSet(key, v)
	f.mark(key)
	f.log(event.Event{Kind: registrySet, Command: v.data, Data: map[string]any{"key": key, "value": v.name, "type": v.kind}})
}

func regCmd(c *call) int {
	const bad = "ERROR: Invalid syntax.\nType \"REG /?\" for usage.\n"
	if len(c.args) < 2 {
		return c.fail(bad)
	}
	key := regKey(c.args[1])
	o := map[string]string{}
	all := false
	for i := 2; i < len(c.args); i++ {
		switch a := strings.ToLower(c.args[i]); a {
		case "/ve":
			o["/v"] = ""
		case "/f", "/y", "/s", "/z", "/reg:64", "/reg:32":
			o[a] = "1"
		case "/va":
			all = true
		default:
			if strings.HasPrefix(a, "/") && i+1 < len(c.args) {
				i++
				o[a] = c.args[i]
			} else if o["file"] == "" {
				o["file"] = c.args[i]
			}
		}
	}
	name, named := o["/v"]
	verb := strings.ToLower(c.args[0])
	if key == "" && verb != "import" {
		return c.fail("ERROR: Invalid key name.\nType \"REG " + strings.ToUpper(verb) + " /?\" for usage.\n")
	}
	switch verb {
	case "query":
		c.h.mu.Lock()
		vals := c.regValues(key)
		var subs []string
		for _, k := range append(sorted(c.h.registry), `hkey_local_machine\software\microsoft\windows nt\currentversion\winlogon`, `hkey_local_machine\system\currentcontrolset\control\terminal server\winstations`, `hkey_local_machine\hardware\description\system\centralprocessor\0`) {
			if strings.HasPrefix(k, strings.ToLower(key)+`\`) {
				subs = append(subs, key+k[len(key):])
			}
		}
		_, known := c.h.registry[strings.ToLower(key)]
		c.h.mu.Unlock()
		if len(vals) == 0 && len(subs) == 0 && !known {
			return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
		}
		n := 0
		var b strings.Builder
		for _, v := range vals {
			if named && !strings.EqualFold(v.name, name) {
				continue
			}
			n++
			shown := v.name
			if shown == "" {
				shown = "(Default)"
			}
			b.WriteString("    " + shown + "    " + v.kind + "    " + v.data + "\n")
		}
		if named && n == 0 {
			return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
		}
		c.print("\n")
		if n > 0 {
			c.print(key + "\n" + b.String() + "\n")
		}
		if !named {
			for i, s := range subs {
				if i < 100 {
					c.print(s + "\n")
				}
			}
		}
		return 0
	case "add":
		kind := strings.ToUpper(o["/t"])
		if kind == "" {
			kind = "REG_SZ"
		}
		data := o["/d"]
		if kind == "REG_DWORD" {
			n, err := strconv.ParseUint(data, 0, 32)
			if err != nil {
				return c.fail("ERROR: Invalid syntax. Specify valid numeric value for '/d'.\nType \"REG ADD /?\" for usage.\n")
			}
			data = fmt.Sprintf("0x%x", n)
		}
		v := regValue{name, kind, data}
		if !named {
			v = regValue{}
		}
		if !c.regSet(key, v) {
			return c.fail("ERROR: Access is denied.\n")
		}
		c.log(event.Event{Kind: registrySet, Command: data, Data: map[string]any{"key": key, "value": name, "type": kind}})
	case "delete":
		if all || !named {
			c.h.mu.Lock()
			had := len(c.regValues(key)) > 0
			c.h.mu.Unlock()
			if !had {
				return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
			}
		}
		if named {
			c.regSet(key, regValue{name: name})
		}
	case "save", "export":
		file := o["file"]
		if file == "" {
			return c.fail(bad)
		}
		c.sess.Tag("credential-theft")
		b := append([]byte("regf"), exe(c.m, "hive/"+key)...)
		if verb == "export" {
			b = []byte("Windows Registry Editor Version 5.00\r\n\r\n[" + key + "]\r\n")
		}
		if _, err := c.disk.Write(c.path(file), b, false); err != nil {
			return c.fail("ERROR: " + winError(err) + "\n")
		}
	case "import":
		b, err := c.disk.Read(c.path(c.args[1]))
		if err != nil {
			return c.fail("ERROR: Error opening the file. There may be a disk or file system error.\n")
		}
		c.scriptEvent(decodeText(b), "reg import", c.args[1])
	default:
		return c.fail(bad)
	}
	c.print("The operation completed successfully.\n")
	return 0
}
