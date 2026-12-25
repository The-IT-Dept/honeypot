package sys

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/eos"
	"github.com/the-it-dept/honeypot/internal/world/eos/cli"
)

// This file is what stands round the servers and is none: the switches, and the management controllers. Unlike the
// neighbours, they can be logged in to.

func init() {
	names.Devices = func(m *identity.Machine) (l []world.Host) {
		for _, u := range bmc.All(m) {
			l = append(l, world.Host{Name: u.Host + "-bmc", IP: u.Addr})
		}
		for _, w := range eos.All(m) {
			l = append(l, world.Host{Name: w.Name, IP: w.Addr})
		}
		return l
	}
}

// hasPort reports whether a machine or a device on our networks listens on a port.
func hasPort(m *identity.Machine, a netip.Addr, port int) bool {
	if u, ok := bmc.At(m, a); ok {
		return slices.Contains(u.Ports(), port)
	}
	if w, ok := eos.At(m, a); ok {
		return slices.Contains(w.Ports(), port)
	}
	return world.Open(m, a, port)
}

// isDevice reports whether a is a switch or a management controller, which are behind the gateway.
func isDevice(m *identity.Machine, a netip.Addr) bool {
	_, one := bmc.At(m, a)
	_, other := eos.At(m, a)
	return one || other
}

// gated reports whether a is a device that the gateway has to pass packets on to.
func gated(p *shell.Proc, a netip.Addr) bool {
	m := box.Outside(p.Deps).Machine
	return a != m.Gateway && isDevice(m, a)
}

// surveyed is what nmap finds of a machine or a device on our networks: that it is there, and, unless that was all it asked, its ports.
func surveyed(p *shell.Proc, name string, a netip.Addr, sweep bool, tried int) {
	say(p, "Nmap scan report for %s (%s)\nHost is up (%.5fs latency).\n", name, a, rtt(p, a, 0)/1000)
	mac, near := "", world.Neighbours(p.Deps.Machine)
	if i := slices.IndexFunc(near, func(h world.Host) bool { return h.IP == a }); i >= 0 && apart(p) == nil {
		mac = strings.ToUpper(near[i].MAC)
		mac = "MAC Address: " + mac + " (" + pick(strings.HasPrefix(mac, "00:1C:73"), "Arista Networks", "NVIDIA") + ")\n"
	}
	if sweep {
		put(p, mac)
		return
	}
	m, known := box.Outside(p.Deps).Machine, map[int]string{22: "ssh", 80: "http", 443: "https", 5900: "vnc"}
	var ports []int
	if u, ok := bmc.At(m, a); ok {
		ports = u.Ports()
	} else if w, ok := eos.At(m, a); ok {
		ports = w.Ports()
	} else {
		known = map[int]string{22: "ssh", 53: "domain", 80: "http", 111: "rpcbind", 443: "https", 1883: "mqtt", 2049: "nfs", 2379: "etcd-client", 3128: "squid-http", 5432: "postgresql", 5555: "freeciv", 6379: "redis", 6443: "sun-sr-https", 8000: "http-alt", 9100: "jetdirect"}
		if locate(p, a) == here {
			for _, s := range listening(p) {
				if n := int(s.Local.Port()); !s.UDP && !slices.Contains(ports, n) {
					ports = append(ports, n)
				}
			}
			slices.Sort(ports)
		} else {
			for _, n := range []int{22, 53, 80, 111, 443, 2049, 2379, 3128, 5432, 6379, 6443, 6817, 6818, 9100, 10250} {
				if peerOpen(p, a, n) {
					ports = append(ports, n)
				}
			}
		}
	}
	if len(ports) == 0 {
		say(p, "All %d scanned ports on %s (%s) are in ignored states.\nNot shown: %[1]d closed tcp ports (reset)\n%[4]s\n", tried, name, a, mac)
		return
	}
	say(p, "Not shown: %d closed tcp ports (reset)\nPORT      STATE SERVICE\n", tried-len(ports))
	for _, n := range ports {
		say(p, "%-9s open  %s\n", fmt.Sprintf("%d/tcp", n), cmpOr(known[n], "unknown"))
	}
	put(p, mac+"\n")
}

// gearAt is what a switch or a management controller has on a port, or nil if there is none at a.
func gearAt(d svc.Deps, a netip.Addr, port int) (string, svc.Service) {
	d.Options = nil
	if u, ok := bmc.At(d.Machine, a); ok {
		switch {
		case port == 443 && bmc.Web != nil:
			return "bmc", bmc.Web(d, u)
		case port == 80:
			return "bmc", elsewhere("https://" + u.Addr.String() + "/")
		case port == 22:
			return "ssh", greeter(map[string]string{bmc.HPE: "mpSSH_0.2.1", bmc.Dell: "OpenSSH_7.9"}[u.Make] + pick(u.Make == bmc.HPE || u.Make == bmc.Dell, "", "OpenSSH_8.8"))
		}
		return "peer", mute{}
	}
	if w, ok := eos.At(d.Machine, a); ok {
		if port == 443 && eos.Web != nil {
			return "eapi", eos.Web(d, w)
		}
		return "ssh", greeter("OpenSSH_8.7")
	}
	return "", nil
}

// elsewhere is a web server that only says where to go instead.
type elsewhere string

func (e elsewhere) Serve(_ context.Context, c *svc.Conn) {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if _, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, 64<<10))); err == nil {
		_, _ = io.WriteString(c, "HTTP/1.1 301 Moved Permanently\r\nLocation: "+string(e)+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
}

type passKey struct{}

// answered gives the password that sshpass has for the ssh it starts.
func answered(ctx context.Context, pass string) context.Context {
	return context.WithValue(ctx, passKey{}, pass)
}

// ontoDevice is ssh to a device. There is no key of anybody's on it, so it asks for a password.
func ontoDevice(ctx context.Context, p *shell.Proc, a netip.Addr, user, host, command string, batch bool) int {
	m := box.Outside(p.Deps).Machine
	u, controller := bmc.At(m, a)
	w, _ := eos.At(m, a)
	sw, c := cli.See(p.Deps, sourceOf(p), w), bmc.See(p.Deps, sourceOf(p), u)
	right := sw.Login
	refusal := "Permission denied (publickey,keyboard-interactive)."
	if controller {
		right = func(user, pass string) bool { _, ok := c.Login(user, pass); return ok }
		refusal = "Permission denied (publickey,password)."
	}
	given, has := ctx.Value(passKey{}).(string)
	if !controller && sw.Down(p.Now()) {
		warn(p, "ssh: connect to host %s port 22: Connection refused", host)
		return 255
	}
	if batch || !has && !p.IsTTY(0) {
		warn(p, "%s@%s: %s", user, host, refusal)
		return 255
	}
	in := false
	for i := range 3 {
		pw := given
		if !has {
			put(p, pick(controller, user+"@"+host+"'s password: ", "("+user+"@"+host+") Password: "))
			restore := p.Terminal(false, false)
			l, err := p.ReadLine()
			restore()
			put(p, "\n")
			if err != nil {
				return 255
			}
			pw = l
		}
		in = right(user, pw)
		record(p, event.Event{Kind: event.Login, User: user, Password: pw, Host: host, Data: map[string]any{"accepted": in, "tool": "ssh", "device": pick(controller, "bmc", "switch")}})
		if in {
			break
		}
		if !pause(ctx, p, 1800*time.Millisecond) {
			return 130
		}
		if has || i == 2 {
			warn(p, "%s@%s: %s", user, host, refusal)
			return pick(has, 5, 255)
		}
		if controller {
			warn(p, "Permission denied, please try again.")
		}
	}
	var do func(l string) (out string, gone bool)
	var prompt func() string
	if controller {
		x := &smash{c: c, p: p, user: user}
		do, prompt = x.do, x.prompt
	} else {
		x := cli.New(sw, p.Sess, user, "ssh")
		do, prompt = func(l string) (string, bool) {
			r := x.Do(l, p.Now())
			if r.Err != "" {
				return "% " + r.Err + "\n", false
			}
			return r.Text, r.Gone
		}, x.Prompt
	}
	if command != "" {
		out, _ := do(command)
		put(p, out)
		return pick(strings.HasPrefix(out, "% "), 1, 0)
	}
	for ctx.Err() == nil {
		put(p, prompt())
		l, err := p.ReadLine()
		if err != nil {
			put(p, "\n")
			break
		}
		out, gone := do(l)
		put(p, out)
		if gone {
			break
		}
	}
	if p.IsTTY(0) {
		warn(p, "Connection to %s closed.", host)
	}
	return 0
}

// smash is the command line of a management controller: racadm on Dell's, HPE's own on theirs and the standard's words
// on the others.
type smash struct {
	c    bmc.Controller
	p    *shell.Proc
	user string
}

func (s *smash) prompt() string {
	switch s.c.Make {
	case bmc.Dell:
		return "/admin1-> "
	case bmc.HPE:
		return "</>hpiLO-> "
	case bmc.Lenovo:
		return "system> "
	}
	return "-> "
}

func (s *smash) account(name, pass, action string) {
	record(s.p, event.Event{Kind: "persistence.account", User: name, Password: pass, Host: s.c.Host, Data: map[string]any{"action": action, "via": "bmc ssh", "bmc": s.c.Make}})
}

func (s *smash) do(l string) (out string, gone bool) {
	l = strings.TrimSpace(clip(l, 512))
	if l == "" {
		return "", false
	}
	record(s.p, event.Event{Kind: event.Command, Command: l, User: s.user, Host: s.c.Host, Data: map[string]any{"device": "bmc", "bmc": s.c.Make}})
	f := strings.Fields(l)
	hp := s.c.Make == bmc.HPE
	end := func(ok bool, text string) string { // as HPE's puts round every answer
		if !hp {
			return text
		}
		return pick(ok, "status=0\nstatus_tag=COMMAND COMPLETED\n", "status=2\nstatus_tag=COMMAND PROCESSING FAILED\nerror_tag=COMMAND NOT RECOGNIZED\n") + s.p.Now().UTC().Format("Mon Jan _2 15:04:05 2006") + "\n\n" + text + "\n\n"
	}
	low := strings.ToLower(strings.Join(f, " "))
	power := func(order string) string {
		if order != bmc.On && !s.c.Powered() || order == bmc.On && s.c.Powered() {
			return end(true, pick(s.c.Make == bmc.Dell, "Server is already powered "+pick(order == bmc.On, "ON.\n", "OFF.\n"), "Server power is already "+pick(order == bmc.On, "On.", "Off.")))
		}
		record(s.p, event.Event{Kind: Power, Command: l, Host: s.c.Host, Data: map[string]any{"bmc": s.c.Make}})
		s.c.Power(order)
		return end(true, pick(s.c.Make == bmc.Dell, "Server power operation successful\n", map[bool]string{true: "Server powering on .......", false: "Server powering off ......."}[order == bmc.On]+pick(hp, "", "\n")))
	}
	switch {
	case low == "exit" || low == "quit":
		return pick(hp, end(true, "CLI session stopped"), ""), true
	case low == "help" || low == "?":
		return end(true, pick(s.c.Make == bmc.Dell, "racadm  exit  help  show  start  stop  reset  connect  version\n", "power  show  set  create  delete  start  stop  reset  version  exit  help\n")), false
	case low == "version" || low == "racadm getversion":
		return end(true, "Firmware Version = "+s.c.Firmware+"\n"), false
	case strings.HasPrefix(low, "racadm "):
		return s.racadm(f[1:], power), false
	case strings.HasPrefix(low, "power"), strings.HasPrefix(low, "start"), strings.HasPrefix(low, "stop"), strings.HasPrefix(low, "reset"):
		to := pick(f[0] == "power", strings.TrimPrefix(low, "power"), " "+f[0])
		switch strings.Fields(to + " .")[0] {
		case "on", "start":
			return power(bmc.On), false
		case "off", "stop":
			return power(bmc.Off), false
		case "cycle":
			return power(bmc.Cycle), false
		case "reset":
			return power(bmc.Reset), false
		}
		return end(true, "power: server power is currently: "+pick(s.c.Powered(), "On", "Off")), false
	case strings.HasPrefix(low, "show") && strings.Contains(low, "account"):
		names := ""
		for _, u := range s.c.State().Users {
			names += "    " + u.Name + "\n"
		}
		return end(true, "/map1/accounts1\n  Targets\n"+names+"  Properties\n  Verbs\n    cd version exit show create"), false
	case low == "show" || strings.HasPrefix(low, "show "):
		return end(true, "/\n  Targets\n    system1\n    map1\n  Properties\n    name="+s.c.Model+"\n    number="+s.c.Serial+"\n    enabledstate="+pick(s.c.Powered(), "enabled", "disabled")+"\n  Verbs\n    cd version exit show"), false
	case strings.HasPrefix(low, "create ") && strings.Contains(low, "username="):
		name, pass := "", ""
		for _, x := range f {
			if v, ok := strings.CutPrefix(x, "username="); ok {
				name = v
			} else if v, ok := strings.CutPrefix(x, "password="); ok {
				pass = v
			}
		}
		role := pick(strings.Contains(low, "admin"), "Administrator", "ReadOnly")
		s.account(name, pass, "create")
		if s.c.AddUser(name, pass, role) == 0 {
			return end(false, ""), false
		}
		return end(true, "User added successfully."), false
	}
	return pick(hp, end(false, "Invalid command."), "Unknown command: "+f[0]+"\n"), false
}

// racadm is Dell's program for everything.
func (s *smash) racadm(f []string, power func(string) string) string {
	arg := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	low := strings.ToLower(arg(0))
	switch {
	case low == "getsysinfo":
		return fmt.Sprintf("\nRAC Information:\nRAC Date/Time           = %s\nFirmware Version        = %s\nFirmware Build          = 15\nMAC Address             = %s\nIPv4 Address            = %s\n\nSystem Information:\nSystem Model            = %s\nSystem Revision         = I\nSystem BIOS Version     = %s\nService Tag             = %s\nHost Name               = %s\nOS Name                 =\nPower Status            = %s\n",
			s.p.Now().UTC().Format("Mon Jan _2 15:04:05 2006"), s.c.Firmware, s.c.MAC, s.c.Addr, s.c.Model, s.c.BIOS, s.c.Serial, s.c.Host, pick(s.c.Powered(), "ON", "OFF"))
	case low == "getsvctag":
		return s.c.Serial + "\n"
	case low == "serveraction":
		if to, ok := map[string]string{"powerup": bmc.On, "powerdown": bmc.Off, "powercycle": bmc.Cycle, "hardreset": bmc.Reset, "graceshutdown": bmc.Soft}[strings.ToLower(arg(1))]; ok {
			return power(to)
		}
		return "Server power status: " + pick(s.c.Powered(), "ON", "OFF") + "\n"
	case low == "get" && strings.HasPrefix(strings.ToLower(arg(1)), "idrac.users"):
		out := ""
		for _, u := range s.c.State().Users {
			out += fmt.Sprintf("iDRAC.Users.%d [Key=iDRAC.Embedded.1#Users.%[1]d]\nEnable=%s\n!!Password=******** (Write-Only)\nPrivilege=%s\nUserName=%s\n\n", u.ID, pick(u.Off, "Disabled", "Enabled"), pick(u.Role == "Administrator", "0x1ff", "0x1"), u.Name)
		}
		return out
	case low == "set" && strings.HasPrefix(strings.ToLower(arg(1)), "idrac.users."):
		part := strings.Split(strings.ToLower(arg(1)), ".")
		id, err := strconv.Atoi(append(part, "")[2])
		if err != nil || id < 2 || id > 16 || len(part) < 4 {
			break
		}
		v := strings.Trim(strings.Join(f[min(2, len(f)):], " "), `"'`)
		s.c.ChangeUser(id, func(u *bmc.User) {
			switch part[3] {
			case "username":
				u.Name = clip(v, 16)
			case "password":
				u.Pass, u.Set = clip(v, 20), true
			case "privilege":
				u.Role = pick(strings.EqualFold(v, "0x1ff") || v == "511", "Administrator", "ReadOnly")
			case "enable":
				u.Off = v == "0" || strings.EqualFold(v, "disabled")
			}
		})
		s.account(pick(part[3] == "username", v, "#"+part[2]), pick(part[3] == "password", v, ""), part[3])
		return "[Key=iDRAC.Embedded.1#Users." + part[2] + "]\nObject value modified successfully\n"
	}
	return "ERROR: RAC1023 : Invalid subcommand specified.\n"
}
