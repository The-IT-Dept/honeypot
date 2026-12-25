package sys

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

const ipmiUsage = "No command provided!\nCommands:\n\traw           Send a RAW IPMI request and print response\n\tlan           Configure LAN Channels\n\tchassis       Get chassis status and set power state\n\tmc            Management Controller status and global enables\n\tsdr           Print Sensor Data Repository entries and readings\n\tsensor        Print detailed sensor information\n\tfru           Print built-in FRU and scan SDR for FRU locators\n\tsel           Print System Event Log (SEL)\n\tuser          Configure Management Controller users"

// ipmitool speaks to the controller of this machine, or with -H to another that the machine can reach. What it changes
// is changed for the web interface and for clients from outside as well.
func ipmitool(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("+I: H: U: P: L: v V c p: C: E f: h a k: o: O: e: t: b: l: N: R:", p.Args)
	switch {
	case bad != "" || len(o.args) == 0 && !o.has("V"):
		warn(p, ipmiUsage)
		return 1
	case o.has("V"):
		put(p, "ipmitool version 1.8.19\n")
		return 0
	}
	src := sourceOf(p)
	own := bmc.Own(p.Deps.Machine)
	c := bmc.See(p.Deps, src, own)
	if o.has("H") {
		var ok bool
		if c, ok = ipmiFar(ctx, p, o); !ok {
			return 1
		}
	} else if !root(p) {
		warn(p, "Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: Permission denied")
		return 1
	}
	return ipmiDo(ctx, p, c, o.args)
}

// ipmiFar logs in to a controller over the network.
func ipmiFar(ctx context.Context, p *shell.Proc, o *opts) (c bmc.Controller, ok bool) {
	host, user, pass := o.get("H", ""), o.get("U", ""), o.get("P", "")
	connectEvent(p, "ipmitool", host, 623)
	if o.has("f") {
		b, _ := p.FS.ReadFile(p.Path(o.get("f", "")))
		pass, _, _ = strings.Cut(string(b), "\n")
	}
	if o.has("E") {
		pass = p.Getenv("IPMI_PASSWORD")
	}
	if o.has("a") || !o.has("P") && !o.has("f") && !o.has("E") {
		put(p, "Password: ")
		restore := p.Terminal(false, false)
		pass, _ = p.ReadLine()
		restore()
		put(p, "\n")
	}
	lost := pick(o.get("I", "lan") == "lan", "Error: Unable to establish LAN session", "Error: Unable to establish IPMI v2 / RMCP+ session")
	a, err := resolve(p, host)
	if err != nil {
		warn(p, "Address lookup for %s failed\n%s", host, lost)
		return c, false
	}
	u, there := bmc.At(p.Deps.Machine, a.First())
	if !there {
		if pause(ctx, p, 20*time.Second) {
			warn(p, "%s", lost)
		}
		return c, false
	}
	c = bmc.See(p.Deps, sourceOf(p), u)
	want, known := c.Secret(user)
	_, ok = c.Login(user, pass)
	ok = ok || known && want == pass
	record(p, event.Event{Kind: event.Login, User: user, Password: pass, Host: host, Data: map[string]any{"accepted": ok, "tool": "ipmitool", "bmc": u.Make}})
	if !ok {
		pause(ctx, p, time.Second)
		warn(p, "%s", pick(known, "RAKP 2 HMAC is invalid\n", "RAKP 2 message indicates an error : unauthorized name\n")+lost)
	}
	return c, ok
}

func ipmiDo(ctx context.Context, p *shell.Proc, c bmc.Controller, args []string) int {
	now := p.Now()
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	reading := func(s bmc.Sensor) string {
		if s.Dead {
			return "no reading"
		}
		return fmt.Sprintf("%d %s", int(s.Byte(s.Value))*s.Step(), s.Unit())
	}
	state := func(s bmc.Sensor) string { return pick(s.Dead, "ns", "ok") }
	switch arg(0) + " " + arg(1) {
	case "mc info", "bmc info":
		maker := map[string]string{bmc.NVIDIA: "5703\nManufacturer Name         : NVIDIA Corporation", bmc.Dell: "674\nManufacturer Name         : Dell Inc.", bmc.HPE: "11\nManufacturer Name         : Hewlett-Packard", bmc.Supermicro: "10876\nManufacturer Name         : Super Micro Computer Inc.", bmc.Lenovo: "19046\nManufacturer Name         : Lenovo Group Limited"}[c.Make]
		major, rest, _ := strings.Cut(c.Firmware, ".")
		n, _ := strconv.Atoi(major)
		put(p, fmt.Sprintf("Device ID                 : 1\nDevice Revision           : 1\nFirmware Revision         : %d.%s\nIPMI Version              : 2.0\nManufacturer ID           : %s\nProduct ID                : 1 (0x0001)\nProduct Name              : Unknown (0x01)\nDevice Available          : yes\nProvides Device SDRs      : yes\nAdditional Device Support :\n    Sensor Device\n    SDR Repository Device\n    SEL Device\n    FRU Inventory Device\n    Chassis Device\n", n, rest[:min(2, len(rest))], maker))
	case "mc reset", "bmc reset":
		put(p, "Sent "+pick(arg(2) == "warm", "warm", "cold")+" reset command to MC\n")
		c.Change(func(s *bmc.State) { s.Sessions, s.Reset = nil, now.Unix() })
	case "mc selftest":
		put(p, "Selftest: passed\n")
	case "mc guid":
		g := c.GUID() // the tool reads it as the BIOS writes such numbers, with the first parts back to front
		put(p, fmt.Sprintf("System GUID   : %x-%x-%x-%x-%x\nGUID Encoding : SMBIOS (WARNING: IPMI Specification violation!)\nGUID Version  : %s\n", []byte{g[3], g[2], g[1], g[0]}, []byte{g[5], g[4]}, []byte{g[7], g[6]}, g[8:10], g[10:],
			map[byte]string{1: "Time-based", 2: "DCE Security with POSIX UIDs (not for IPMI)", 3: "Name-based using MD5", 4: "Random or pseudo-random", 5: "Name-based using SHA-1"}[g[7]>>4]))
	case "mc watchdog":
		put(p, "Watchdog Timer Use:     SMS/OS (0x04)\nWatchdog Timer Is:      Stopped\nWatchdog Timer Logging: On\nWatchdog Timer Action:  No action (0x00)\nPre-timeout interrupt:  None\nPre-timeout interval:   0 seconds\nTimer Expiration Flags: None (0x00)\nInitial Countdown:      0.0 sec\nPresent Countdown:      0.0 sec\n")
	case "sol info":
		put(p, "Set in progress                 : set-complete\nEnabled                         : true\nForce Encryption                : false\nForce Authentication            : false\nPrivilege Level                 : ADMINISTRATOR\nCharacter Accumulate Level (ms) : 60\nCharacter Send Threshold        : 96\nRetry Count                     : 7\nRetry Interval (ms)             : 500\nVolatile Bit Rate (kbps)        : 115.2\nNon-Volatile Bit Rate (kbps)    : 115.2\nPayload Channel                 : 1 (0x01)\nPayload Port                    : 623\n")
	case "session info":
		put(p, "session handle                : 0\nslot count                    : 32\nactive sessions               : 0\n\n")
	case "channel info":
		put(p, "Channel 0x1 info:\n  Channel Medium Type   : 802.3 LAN\n  Channel Protocol Type : IPMB-1.0\n  Session Support       : multi-session\n  Active Session Count  : 0\n  Protocol Vendor ID    : 7154\n"+
			"  Volatile(active) Settings\n    Alerting            : disabled\n    Per-message Auth    : enabled\n    User Level Auth     : enabled\n    Access Mode         : always available\n  Non-Volatile Settings\n    Alerting            : disabled\n    Per-message Auth    : enabled\n    User Level Auth     : enabled\n    Access Mode         : always available\n")
	case "channel getaccess":
		us := c.State().Users
		id, _ := strconv.Atoi(arg(3))
		put(p, fmt.Sprintf("Maximum User IDs     : 16\nEnabled User IDs     : %d\n", len(us)))
		for _, u := range us {
			if id == 0 || id == u.ID {
				put(p, fmt.Sprintf("\nUser ID              : %d\nUser Name            : %s\nFixed Name           : No\nAccess Available     : call-in / callback\nLink Authentication  : enabled\nIPMI Messaging       : enabled\nPrivilege Level      : %s\nEnable Status        : %s\n", u.ID, u.Name, map[string]string{"Administrator": "ADMINISTRATOR", "Operator": "OPERATOR", "ReadOnly": "USER"}[u.Role], pick(u.Off, "disabled", "enabled")))
			}
		}
	case "channel setaccess":
		return ipmiAccess(p, c, args)
	case "raw 6", "raw 0x06", "raw 0x6":
		if n, err := strconv.ParseUint(arg(2), 0, 8); err == nil && n == 1 {
			put(p, fmt.Sprintf(" % x\n", c.Device()))
			return 0
		}
		put(p, "\n")
	case "lan print", "lan ":
		a := c.Addr
		put(p, "Set in Progress         : Set Complete\nAuth Type Support       : MD5 PASSWORD \nAuth Type Enable        : Callback : MD5 PASSWORD \n                        : User     : MD5 PASSWORD \n                        : Operator : MD5 PASSWORD \n                        : Admin    : MD5 PASSWORD \n                        : OEM      : \nIP Address Source       : Static Address\nIP Address              : "+a.String()+"\nSubnet Mask             : 255.255.255.0\nMAC Address             : "+c.MAC+
			"\nSNMP Community String   : "+pick(c.Make == bmc.NVIDIA, "AMI", "public")+"\nIP Header               : TTL=0x40 Flags=0x40 Precedence=0x00 TOS=0x10\nBMC ARP Control         : ARP Responses Disabled, Gratuitous ARP Disabled\nDefault Gateway IP      : "+netip.PrefixFrom(a, 24).Masked().Addr().Next().String()+"\nDefault Gateway MAC     : 00:00:00:00:00:00\nBackup Gateway IP       : 0.0.0.0\nBackup Gateway MAC      : 00:00:00:00:00:00\n802.1q VLAN ID          : Disabled\n802.1q VLAN Priority    : 0\nRMCP+ Cipher Suites     : "+pick(bmc.Zero(p.Deps.Machine), "0,3,17", "3,17")+"\n")
	case "lan set":
		if len(args) > 4 {
			c.Change(func(s *bmc.State) { s.Mark("lan/"+arg(3), strings.Join(args[4:], " ")) })
			put(p, "Setting LAN "+map[string]string{"ipaddr": "IP Address to ", "netmask": "Subnet Mask to ", "access": "Access Mode to "}[arg(3)]+arg(4)+"\n")
		}
	case "user list", "user summary":
		us := c.State().Users
		put(p, "ID  Name\t     Callin  Link Auth\tIPMI Msg   Channel Priv Limit\n")
		for i := range 16 {
			at := slices.IndexFunc(us, func(u bmc.User) bool { return u.ID == i+1 })
			if at < 0 {
				put(p, fmt.Sprintf("%-4d%-17s%-8s%-11s%-11s%s\n", i+1, "", "true", "false", "false", "NO ACCESS"))
				continue
			}
			on := strconv.FormatBool(!us[at].Off)
			put(p, fmt.Sprintf("%-4d%-17s%-8s%-11s%-11s%s\n", i+1, us[at].Name, "true", on, on, map[string]string{"Administrator": "ADMINISTRATOR", "Operator": "OPERATOR", "ReadOnly": "USER"}[us[at].Role]))
		}
	case "user set", "user enable", "user disable", "user priv", "user test":
		return ipmiUser(p, c, args)
	case "chassis status":
		put(p, "System Power         : "+pick(c.Powered(), "on", "off")+"\nPower Overload       : false\nPower Interlock      : inactive\nMain Power Fault     : false\nPower Control Fault  : false\nPower Restore Policy : always-on\nLast Power Event     : \nChassis Intrusion    : inactive\nFront-Panel Lockout  : inactive\nDrive Fault          : false\nCooling/Fan Fault    : false\nSleep Button Disable : not allowed\nDiag Button Disable  : allowed\nReset Button Disable : allowed\nPower Button Disable : allowed\nSleep Button Disabled: false\nDiag Button Disabled : false\nReset Button Disabled: false\nPower Button Disabled: false\n")
	case "chassis bootdev":
		to := map[string]string{"none": "None", "pxe": "Pxe", "disk": "Hdd", "safe": "Hdd", "diag": "UefiShell", "cdrom": "Cd", "bios": "BiosSetup", "floppy": "Usb"}[arg(2)]
		if to == "" {
			warn(p, "Invalid argument: %s", clip(arg(2), 100))
			return 1
		}
		c.Change(func(s *bmc.State) {
			s.Boot = bmc.Boot{Target: to, Enabled: pick(strings.Contains(arg(3), "persistent"), "Continuous", "Once"), Mode: "UEFI"}
		})
		put(p, "Set Boot Device to "+arg(2)+"\n")
	case "chassis power", "power status", "power on", "power up", "power off", "power down", "power cycle", "power reset", "power soft":
		w := pick(arg(0) == "power", arg(1), arg(2))
		if w == "status" || w == "" {
			put(p, "Chassis Power is "+pick(c.Powered(), "on", "off")+"\n")
			return 0
		}
		order := map[string]string{"on": bmc.On, "up": bmc.On, "off": bmc.Off, "down": bmc.Off, "cycle": bmc.Cycle, "reset": bmc.Reset, "soft": bmc.Soft}[w]
		if order == "" {
			warn(p, "Invalid chassis power command: %s", clip(w, 100))
			return 1
		}
		if order != bmc.On && !c.Powered() {
			warn(p, "Set Chassis Power Control to %s failed: Command not supported in present state", map[string]string{bmc.Off: "Down/Off", bmc.Cycle: "Cycle", bmc.Reset: "Reset", bmc.Soft: "Soft"}[order])
			return 1
		}
		put(p, "Chassis Power Control: "+map[string]string{bmc.On: "Up/On", bmc.Off: "Down/Off", bmc.Cycle: "Cycle", bmc.Reset: "Reset", bmc.Soft: "Soft"}[order]+"\n")
		record(p, event.Event{Kind: Power, Command: typed(p), Host: c.Host, Data: map[string]any{"starts": survivors(p)}})
		pause(ctx, p, 600*time.Millisecond)
		c.Power(order)
	case "sdr ", "sdr list", "sdr elist", "sdr type", "sensor ", "sensor list", "sensor reading", "sensor get":
		var b strings.Builder
		for i, s := range ipmiSensors(p, c, now) {
			switch {
			case arg(0) == "sdr" && arg(1) == "elist":
				fmt.Fprintf(&b, "%-16s | %02Xh | %-3s | %2d.%d | %s\n", s.Name, i+1, state(s), s.Entity(), i+1, reading(s))
			case arg(0) == "sdr" && arg(1) == "type":
				if want := strings.ToLower(arg(2)); want != "" && strings.HasPrefix(strings.ToLower(map[string]string{bmc.Fan: "Fan"}[s.Kind]+s.Kind), want) {
					fmt.Fprintf(&b, "%-16s | %02Xh | %-3s | %2d.%d | %s\n", s.Name, i+1, state(s), s.Entity(), i+1, reading(s))
				}
			case arg(0) == "sdr":
				fmt.Fprintf(&b, "%-16s | %-17s | %s\n", s.Name, reading(s), state(s))
			case arg(1) == "reading" || arg(1) == "get":
				if slices.Contains(args[2:], s.Name) {
					fmt.Fprintf(&b, "%-16s | %d\n", s.Name, int(s.Byte(s.Value))*s.Step())
				}
			default:
				num := func(v float64) string {
					if v == 0 {
						return "na"
					}
					return fmt.Sprintf("%.3f", float64(int(s.Byte(v))*s.Step()))
				}
				fmt.Fprintf(&b, "%-16s | %-10s | %-10s | %-6s| na        | na        | na        | %-9s | %-9s | na        \n", s.Name, pick(s.Dead, "na", num(s.Value)), s.Unit(), pick(s.Dead, "na", "ok"), num(s.High), num(s.Critical))
			}
		}
		put(p, b.String())
	case "dcmi power":
		w := bmc.Watts(ipmiSensors(p, c, now))
		say(p, "\n    Instantaneous power reading:              %8.0f Watts\n    Minimum during sampling period:           %8.0f Watts\n    Maximum during sampling period:           %8.0f Watts\n    Average power reading over sample period: %8.0f Watts\n    IPMI timestamp:                           %s    Sampling period:                          00000001 Seconds.\n    Power reading state is:                   activated\n\n\n", w, w, w, w, now.UTC().Format("01/02/06 15:04:05 MST"))
	case "fru ", "fru print", "fru list":
		maker := map[string]string{bmc.NVIDIA: "NVIDIA", bmc.Dell: "DELL", bmc.HPE: "HPE", bmc.Supermicro: "Supermicro", bmc.Lenovo: "Lenovo"}[c.Make]
		board := c.Serial
		if c.Make == bmc.NVIDIA {
			board = world.BoardSerial(board)
		}
		put(p, "FRU Device Description : Builtin FRU Device (ID 0)\n Chassis Type          : Rack Mount Chassis\n Chassis Serial        : "+c.Serial+"\n Board Mfg Date        : Unspecified\n Board Mfg             : "+maker+"\n Board Product         : "+c.Model+"\n Board Serial          : "+board+"\n Product Manufacturer  : "+maker+"\n Product Name          : "+c.Model+"\n Product Part Number   : "+c.SKU+"\n Product Serial        : "+c.Serial+"\n\n")
	case "sel ", "sel info":
		l := c.Log()
		put(p, fmt.Sprintf("SEL Information\nVersion          : 1.5 (v1.5, v2 compliant)\nEntries          : %d\nFree Space       : 16368 bytes \nPercent Used     : 0%%\nLast Add Time    : %s\nLast Del Time    : Not Available\nOverflow         : false\nSupported Cmds   : 'Reserve' \n", len(l), time.Unix(l[len(l)-1].At, 0).UTC().Format("01/02/06 15:04:05 MST")))
	case "sel list", "sel elist":
		for _, e := range c.Log() {
			put(p, fmt.Sprintf("%4x | %s | %s | %s | Asserted\n", e.ID, time.Unix(e.At, 0).UTC().Format("01/02/06 | 15:04:05 MST"), e.Sensor, e.Text))
		}
	case "sel clear":
		c.Change(func(s *bmc.State) { s.Log, s.Cleared = nil, now.Unix() })
		put(p, "Clearing SEL.  Please allow a few seconds to erase.\n")
	case "sol activate":
		warn(p, "Error: This command is only available over the lanplus interface")
		return 1
	default:
		if arg(0) == "raw" {
			put(p, "\n")
			return 0
		}
		warn(p, "Invalid command: %s", clip(strings.Join(args, " "), 200))
		return 1
	}
	return 0
}

// ipmiSensors are those of a controller, with this machine's GPUs as nvidia-smi has them in this shell.
func ipmiSensors(p *shell.Proc, c bmc.Controller, now time.Time) []bmc.Sensor {
	if c.Own {
		c.D = box.Outside(p.Deps)
	}
	return c.Sensors(now)
}

func ipmiUser(p *shell.Proc, c bmc.Controller, args []string) int {
	at := 2
	if args[1] == "set" {
		at = 3
	}
	if len(args) <= at {
		warn(p, "User Commands:\n               summary      [<channel number>]\n               list         [<channel number>]\n               set name     <user id> <username>\n               set password <user id> [<password> <16|20>]\n               disable      <user id>\n               enable       <user id>\n               priv         <user id> <privilege level> [<channel number>]\n               test         <user id> <16|20> [<password>]")
		return 1
	}
	id, err := strconv.Atoi(args[at])
	if err != nil || id < 1 || id > 16 {
		warn(p, "Invalid user ID: %s", clip(args[at], 100))
		return 1
	}
	next := ""
	if len(args) > at+1 {
		next = args[at+1]
	}
	name := ""
	for _, u := range c.State().Users {
		if u.ID == id {
			name = u.Name
		}
	}
	tell := func(action, pass string) {
		record(p, event.Event{Kind: "persistence.account", User: name, Password: pass, Host: c.Host, Data: map[string]any{"action": action, "via": "ipmitool", "id": id, "bmc": c.Make}})
	}
	switch args[1] {
	case "enable", "disable":
		c.ChangeUser(id, func(u *bmc.User) { u.Off = args[1] == "disable" })
		tell(args[1], "")
	case "priv":
		n, _ := strconv.Atoi(next)
		c.ChangeUser(id, func(u *bmc.User) { u.Role = bmc.Role(n) })
		tell("access", "")
		put(p, fmt.Sprintf("Set Privilege Level command successful (user %d)\n", id))
	case "set":
		if args[2] == "name" {
			name = clip(next, 16)
			c.ChangeUser(id, func(u *bmc.User) { u.Name = name })
			tell("name", "")
			break
		}
		if next == "" {
			put(p, fmt.Sprintf("Password for user %d: ", id))
			restore := p.Terminal(false, false)
			next, _ = p.ReadLine()
			restore()
			put(p, "\n")
		}
		c.SetPassword(id, clip(next, 20))
		tell("password", clip(next, 20))
		put(p, fmt.Sprintf("Set User Password command successful (user %d)\n", id))
	}
	return 0
}

// ipmiAccess is "channel setaccess 1 5 link=on ipmi=on callin=on privilege=4".
func ipmiAccess(p *shell.Proc, c bmc.Controller, args []string) int {
	if len(args) < 4 {
		return 1
	}
	id, err := strconv.Atoi(args[3])
	if err != nil || id < 1 || id > 16 {
		return 1
	}
	for _, a := range args[4:] {
		if v, ok := strings.CutPrefix(a, "privilege="); ok {
			n, _ := strconv.Atoi(v)
			c.ChangeUser(id, func(u *bmc.User) { u.Role = bmc.Role(n) })
		}
	}
	put(p, fmt.Sprintf("Set User Access (channel %s id %d) successful.\n", clip(args[2], 10), id))
	return 0
}
