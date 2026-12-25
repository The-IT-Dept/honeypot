package winshell

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// regValue is a value of a registry key. Its data are as reg.exe shows them: a number as 0x1, bytes in hexadecimal.
type regValue struct{ name, kind, data string }

// regNode is a key of the registry as the machine came with it.
type regNode struct {
	name   string // of the whole key, as it is written
	class  string
	values []regValue
	subs   []string // lower case, the last part only
}

// registry holds the keys by their whole name in lower case.
type registry map[string]*regNode

// add puts values in a key, making it and those above it.
func (r registry) add(key string, v ...regValue) *regNode {
	low := strings.ToLower(key)
	n := r[low]
	if n == nil {
		n = &regNode{name: key}
		r[low] = n
		if i := strings.LastIndexByte(key, '\\'); i > 0 {
			up := r.add(key[:i])
			up.subs = append(up.subs, low[i+1:])
		}
	}
	n.values = append(n.values, v...)
	return n
}

const (
	runKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	hklm   = `HKEY_LOCAL_MACHINE\`
	hkcu   = `HKEY_CURRENT_USER\`
	ccs    = `SYSTEM\CurrentControlSet\`
	ntKey  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
)

// bootKey is the secret with which the machine encrypts its passwords. It lies in the classes of four keys, shuffled.
func bootKey(m *identity.Machine) (key []byte, classes [4]string) {
	raw := m.Seed.Hex("win/bootkey", 32)
	b, _ := hex.DecodeString(raw)
	for _, i := range []int{8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7} {
		key = append(key, b[i])
	}
	for i := range classes {
		classes[i] = raw[8*i:][:8]
	}
	return key, classes
}

// buildRegistry makes what the machine's registry holds, as far as anybody asks.
func buildRegistry(m *identity.Machine) registry {
	r := registry{}
	sz := func(n, d string) regValue { return regValue{n, "REG_SZ", d} }
	dw := func(n string, d int) regValue { return regValue{n, "REG_DWORD", fmt.Sprintf("0x%x", d)} }
	exp := func(n, d string) regValue { return regValue{n, "REG_EXPAND_SZ", d} }

	for _, k := range strings.Fields(`HARDWARE\DESCRIPTION\System\BIOS SAM\SAM SECURITY SOFTWARE\Classes SOFTWARE\Clients SOFTWARE\Intel SOFTWARE\Microsoft\.NETFramework SOFTWARE\Microsoft\AMSI SOFTWARE\Microsoft\Cryptography
		SOFTWARE\Microsoft\Defender SOFTWARE\Microsoft\Internet` + "\u00a0" + `Explorer SOFTWARE\Microsoft\Ole SOFTWARE\Microsoft\PowerShell\1 SOFTWARE\Microsoft\Rpc SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer
		SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall SOFTWARE\NVIDIA` + "\u00a0" + `Corporation\Global SOFTWARE\ODBC SOFTWARE\OpenSSH SOFTWARE\Policies\Microsoft SOFTWARE\Python
		SOFTWARE\RegisteredApplications SOFTWARE\WOW6432Node\Microsoft SYSTEM\ActivationBroker SYSTEM\HardwareConfig SYSTEM\Input SYSTEM\Maps SYSTEM\MountedDevices SYSTEM\ResourceManager SYSTEM\Setup SYSTEM\Software SYSTEM\WPA`) {
		r.add(hklm + strings.ReplaceAll(k, "\u00a0", " "))
	}
	r.add(hklm+ntKey, sz("SystemRoot", `C:\Windows`), sz("BuildLab", "26100.ge_release.240331-1435"), sz("CurrentBuild", "26100"), sz("CurrentBuildNumber", "26100"), sz("CurrentVersion", "6.3"),
		sz("DisplayVersion", "24H2"), sz("EditionID", "ServerDatacenter"), sz("InstallationType", "Server"), sz("ProductId", productID(m)), sz("ProductName", "Windows Server 2025 Datacenter"),
		sz("RegisteredOwner", "Windows User"), dw("UBR", 0x84f2), dw("InstallDate", int(installed(m).Unix())))
	r.add(hklm+ntKey+`\Winlogon`, sz("DefaultDomainName", m.WinHostname), sz("DefaultUserName", renderUser(m)), sz("DefaultPassword", baitPassword(m, "render")), sz("AutoAdminLogon", "1"),
		sz("Shell", "explorer.exe"), sz("Userinit", `C:\Windows\system32\userinit.exe,`))
	r.add(hklm + ntKey + `\Image File Execution Options`)
	r.add(hklm + ntKey + `\ProfileList\` + sid(m, "machine") + "-500").values = []regValue{exp("ProfileImagePath", `C:\Users\Administrator`)}
	r.add(hklm + ntKey + `\ProfileList\` + sid(m, "machine") + "-1001").values = []regValue{exp("ProfileImagePath", `C:\Users\`+renderUser(m))}
	r.add(hklm+runKey, exp("SecurityHealth", `%windir%\system32\SecurityHealthSystray.exe`), sz("NvBackend", `"C:\Program Files\NVIDIA Corporation\NvBackend\NvBackend.exe"`))
	r.add(hklm+`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, dw("ConsentPromptBehaviorAdmin", 5), dw("EnableLUA", 1), dw("LocalAccountTokenFilterPolicy", 1))
	r.add(hklm + `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`)
	r.add(hklm+`HARDWARE\DESCRIPTION\System\CentralProcessor\0`, sz("Identifier", "Intel64 Family 6 Model 143 Stepping 8"), sz("ProcessorNameString", cpuName), sz("VendorIdentifier", "GenuineIntel"), dw("~MHz", 0x9c4))

	_, class := bootKey(m)
	r.add(hklm+ccs+`Control\Lsa`, dw("LimitBlankPasswordUse", 1), dw("NoLmHash", 1), dw("RunAsPPL", 0), dw("restrictanonymous", 0), dw("restrictanonymoussam", 1))
	for i, k := range []string{"JD", "Skew1", "GBG", "Data"} {
		r.add(hklm + ccs + `Control\Lsa\` + k).class = class[i]
	}
	r.add(hklm+ccs+`Control\Terminal Server`, dw("fDenyTSConnections", 0), dw("fSingleSessionPerUser", 1), dw("TSUserEnabled", 0))
	r.add(hklm+ccs+`Control\Terminal Server\WinStations\RDP-Tcp`, dw("PortNumber", 3389), dw("UserAuthentication", 0), dw("SecurityLayer", 2))
	r.add(hklm+ccs+`Control\ComputerName\ActiveComputerName`, sz("ComputerName", m.WinHostname))
	r.add(hklm+ccs+`Control\ComputerName\ComputerName`, sz("ComputerName", m.WinHostname))
	r.add(hklm+ccs+`Control\ProductOptions`, sz("ProductType", "ServerNT"))
	r.add(hklm + ccs + `Control\SecurityProviders\WDigest`)
	r.add(hklm+ccs+`Control\Session Manager\Environment`, sz("ComSpec", `%SystemRoot%\system32\cmd.exe`), sz("OS", "Windows_NT"), sz("PROCESSOR_ARCHITECTURE", "AMD64"))
	r.add(hklm + ccs + "Enum")
	r.add(hklm + ccs + "Hardware Profiles")
	r.add(hklm + ccs + "Policies")
	r.add(hklm+`SYSTEM\Select`, dw("Current", 1), dw("Default", 1), dw("Failed", 0), dw("LastKnownGood", 1))
	r.add(hklm+ccs+`Services\Tcpip\Parameters`, sz("Domain", Domain(m)), sz("Hostname", m.WinHostname), sz("NV Hostname", m.WinHostname), sz("NV Domain", Domain(m)))
	r.add(hklm+ccs+`Services\LanmanServer\Parameters`, dw("EnableAuthenticateUserSharing", 0), dw("NullSessionPipes", 0), dw("enablesecuritysignature", 1), dw("requiresecuritysignature", 0))
	for _, s := range baseServices(m) {
		r.add(hklm+ccs+`Services\`+s.name, serviceKey(s)...)
	}

	r.add(hkcu + runKey)
	for _, k := range []string{`Control Panel\Desktop`, "Environment", `SOFTWARE\Classes`, `SOFTWARE\Microsoft\Terminal Server Client\Servers`, `SOFTWARE\NVIDIA Corporation`, `SOFTWARE\Policies`} {
		r.add(hkcu + k)
	}
	r.add(`HKEY_USERS\.DEFAULT`)
	r.add(`HKEY_USERS\S-1-5-18`)
	r.add(`HKEY_USERS\` + sid(m, "machine") + "-500")
	r.add(`HKEY_CLASSES_ROOT\.exe`, sz("", "exefile"))
	return r
}

func serviceKey(s *service) []regValue {
	start := "0x3"
	if s.auto {
		start = "0x2"
	}
	return []regValue{{"DisplayName", "REG_SZ", s.display}, {"ErrorControl", "REG_DWORD", "0x1"}, {"ImagePath", "REG_EXPAND_SZ", s.path}, {"ObjectName", "REG_SZ", s.user}, {"Start", "REG_DWORD", start}, {"Type", "REG_DWORD", "0x10"}}
}

func regKey(k string) string {
	k = strings.Trim(strings.ReplaceAll(k, "/", `\`), `\"`)
	for _, by := range []string{`Microsoft.PowerShell.Core\`, `Registry::`} {
		if len(k) > len(by) && strings.EqualFold(k[:len(by)], by) {
			k = k[len(by):]
		}
	}
	head, rest, _ := strings.Cut(k, `\`)
	if long := map[string]string{"hklm": "HKEY_LOCAL_MACHINE", "hkcu": "HKEY_CURRENT_USER", "hkcr": "HKEY_CLASSES_ROOT", "hku": "HKEY_USERS", "hkcc": "HKEY_CURRENT_CONFIG",
		"hkey_local_machine": "HKEY_LOCAL_MACHINE", "hkey_current_user": "HKEY_CURRENT_USER", "hkey_classes_root": "HKEY_CLASSES_ROOT", "hkey_users": "HKEY_USERS"}[strings.ToLower(strings.TrimSuffix(head, ":"))]; long != "" {
		if rest == "" {
			return long
		}
		if low := strings.ToLower(rest); strings.HasPrefix(low+`\`, `system\controlset001\`) { // the other name of the current one
			rest = strings.TrimSuffix(ccs, `\`) + rest[len(`SYSTEM\ControlSet001`):]
		}
		return long + `\` + rest
	}
	return ""
}

// regKeys are the keys that a path with wildcards means, or the one that it names, there or not. none says that it is no
// path into the registry. It takes the lock itself.
func (r *psRun) regKeys(p string) (keys []string, none bool) {
	key := regKey(p)
	if key == "" {
		return nil, true
	}
	if !strings.ContainsAny(key, "*?") {
		return []string{key}, false
	}
	find := func(key string) (regNode, bool) { // without the lock while the line rests
		r.h.mu.Lock()
		defer r.h.mu.Unlock()
		n, ok := r.h.regFind(key)
		for i, s := range n.subs {
			n.subs[i] = r.h.regName(key, s)
		}
		return n, ok
	}
	keys = []string{""}
	for i, part := range strings.Split(key, `\`) {
		var next []string
		for _, k := range keys {
			switch {
			case i == 0:
				next = append(next, part)
			case !strings.ContainsAny(part, "*?"):
				if n, ok := find(k + `\` + part); ok {
					next = append(next, n.name)
				}
			default:
				n, _ := find(k)
				r.b.tick(1 + len(n.subs))
				for _, s := range n.subs {
					if match(part, s) && len(next) < 10_000 {
						next = append(next, k+`\`+s)
					}
				}
			}
		}
		keys = next
	}
	return keys, false
}

// The functions below want the host's lock held, unless they say otherwise.

// locked has do look at the host, which stays open for others should do panic.
func (h *host) locked(do func() bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return do()
}

// regFind returns a key the way it is now: with what this source changed. ok is false when there is none.
func (h *host) regFind(key string) (n regNode, ok bool) {
	low := strings.ToLower(key)
	for g := range h.regGone {
		if low == g || strings.HasPrefix(low, g+`\`) {
			return n, false
		}
	}
	n.name = key
	if b := h.reg[low]; b != nil {
		n = *b
		ok = true
	}
	mine, changed := h.registry[low]
	n.values = slices.DeleteFunc(slices.Clone(n.values), func(v regValue) bool { _, has := mine[strings.ToLower(v.name)]; return has })
	for _, k := range sorted(mine) {
		if v := mine[k]; v.kind != "" { // no kind: deleted
			n.values = append(n.values, v)
		}
	}
	// Keys that were added: this one may have been made by one below it.
	subs := map[string]bool{}
	for _, s := range n.subs {
		if !h.regGone[low+`\`+s] {
			subs[s] = true
		}
	}
	for k := range h.registry {
		if rest, under := strings.CutPrefix(k, low+`\`); under {
			s, _, _ := strings.Cut(rest, `\`)
			subs[s], ok = true, true
		}
	}
	n.subs = sorted(subs)
	return n, ok || changed
}

// regName is the last part of a key as it is written.
func (h *host) regName(key, sub string) string {
	low := strings.ToLower(key) + `\` + sub
	if b := h.reg[low]; b != nil {
		return b.name[strings.LastIndexByte(b.name, '\\')+1:]
	}
	for k, as := range h.regCase {
		if strings.HasPrefix(k+`\`, low+`\`) {
			return strings.Split(as, `\`)[strings.Count(low, `\`)] // small letters may take more bytes
		}
	}
	return sub
}

// regValues are a key's values.
func (f *frame) regValues(key string) []regValue { n, _ := f.h.regFind(key); return n.values }

// regSet puts a value in a key and makes the key if it has to. It takes the lock itself. It reports false when there is
// no more room.
func (f *frame) regSet(key string, v regValue) bool {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	k := strings.ToLower(key)
	if f.h.registry[k] == nil {
		if len(f.h.registry) >= 4*maxListed || len(key) > 1024 {
			return false
		}
		f.h.registry[k], f.h.regCase[k] = map[string]regValue{}, key
	}
	for g := range f.h.regGone { // it is there again, and so are those above it
		if g == k || strings.HasPrefix(k, g+`\`) {
			delete(f.h.regGone, g)
		}
	}
	if len(f.h.registry[k]) >= maxListed || len(v.data) > 64<<10 || len(v.name) > 1024 {
		return false
	}
	if v.name != "" || v.kind != "" {
		f.h.registry[k][strings.ToLower(v.name)] = v
	}
	return true
}

// regDrop removes a key and all below it. It takes the lock itself.
func (f *frame) regDrop(key string) (had bool) {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	low := strings.ToLower(key)
	_, had = f.h.regFind(key)
	for k := range f.h.registry {
		if k == low || strings.HasPrefix(k, low+`\`) {
			delete(f.h.registry, k)
			delete(f.h.regCase, k)
		}
	}
	if f.h.reg[low] != nil && len(f.h.regGone) < maxListed {
		f.h.regGone[low] = true
	}
	return had
}

const registrySet event.Kind = "registry.set"

// recordReg sets or, without a kind, removes a value and records it.
func (f *frame) recordReg(key string, v regValue) bool {
	ok := f.regSet(key, v)
	f.mark(key)
	f.log(event.Event{Kind: registrySet, Command: v.data, Data: map[string]any{"key": key, "value": v.name, "type": v.kind}})
	return ok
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
		return c.regQuery(key, name, named, o["/s"] != "")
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
		if !c.recordReg(key, v) {
			return c.fail("ERROR: Access is denied.\n")
		}
	case "delete":
		c.h.mu.Lock()
		n, there := c.h.regFind(key)
		c.h.mu.Unlock()
		if !there || named && !slices.ContainsFunc(n.values, func(v regValue) bool { return strings.EqualFold(v.name, name) }) {
			return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
		}
		switch {
		case named:
			c.recordReg(key, regValue{name: name})
		case all:
			for _, v := range n.values {
				c.regSet(key, regValue{name: v.name})
			}
		default:
			c.regDrop(key)
			c.log(event.Event{Kind: "registry.delete", Command: key})
		}
	case "save", "export":
		file := o["file"]
		if file == "" {
			return c.fail(bad)
		}
		b, there := c.saveKey(key, verb == "export")
		if !there {
			return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
		}
		if _, _, err := c.disk.Find(c.path(file)); err == nil && o["/y"] == "" && !c.ask("File "+file+" already exists. Overwrite (Yes/No)?") {
			return 0
		}
		if !c.saveHive(key, c.path(file), b) {
			return c.fail("ERROR: Access is denied.\n")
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

func (c *call) regQuery(key, name string, named, all bool) int {
	var b strings.Builder
	n := 0
	var show func(key string, depth int) bool
	show = func(key string, depth int) bool {
		k, ok := c.h.regFind(key)
		if !ok || b.Len() > maxText {
			return ok
		}
		var vals strings.Builder
		for _, v := range k.values {
			if named && !strings.EqualFold(v.name, name) {
				continue
			}
			n++
			shown := v.name
			if shown == "" {
				shown = "(Default)"
			}
			vals.WriteString("    " + shown + "    " + v.kind + "    " + v.data + "\n")
		}
		if vals.Len() > 0 || depth > 0 && !named {
			b.WriteString(key + "\n" + vals.String() + "\n")
		}
		for _, s := range k.subs {
			sub := key + `\` + c.h.regName(key, s)
			switch {
			case all && depth < 32:
				show(sub, depth+1)
			case !named:
				b.WriteString(sub + "\n")
			}
		}
		return true
	}
	if !c.h.locked(func() bool { return show(key, 0) }) || named && n == 0 {
		return c.fail("ERROR: The system was unable to find the specified registry key or value.\n")
	}
	c.print("\n" + b.String())
	return 0
}
