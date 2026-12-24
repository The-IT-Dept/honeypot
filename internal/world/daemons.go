package world

import (
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Ports are what an install answers on: the name of the service behind each port.
type Ports struct{ TCP, UDP map[uint16]string }

var exposed atomic.Pointer[Ports]

// Expose says what this install really answers on, so that the machine has a program, a unit, a package and files behind
// each port. Whoever builds a machine that listens calls it before Build. undo makes it unsaid.
func Expose(p Ports) (undo func()) {
	exposed.Store(&p)
	return func() { exposed.Store(nil) }
}

// serving is what Expose was told, or else what is being served now by whoever logs to bus.
func serving(bus *event.Bus) Ports {
	if p := exposed.Load(); p != nil {
		return *p
	}
	if bus == nil {
		return Ports{}
	}
	tcp, udp := svc.Listening(bus)
	return Ports{tcp, udp}
}

func (p Ports) has(service string) bool {
	for _, n := range p.TCP {
		if n == service {
			return true
		}
	}
	return false
}

// Guard is what the firewall lets in only from the machine's own network, as iptables rules: the ports of its own
// programs that nobody outside gets an answer from. While nobody has said which those are, there are none.
func Guard(m *identity.Machine) []string {
	open := exposed.Load()
	if open == nil {
		return nil
	}
	var shut []string
	for _, u := range Units(m) {
		for _, p := range u.Ports {
			if open.TCP[p] == "" {
				shut = append(shut, strconv.Itoa(int(p)))
			}
		}
	}
	if len(shut) == 0 {
		return nil
	}
	from := "! -s " + netip.PrefixFrom(m.PrivateIP, 24).Masked().String() + " -i " + Uplink(m)
	return []string{from + " -p tcp -m multiport --dports " + strings.Join(shut, ",") + " -j REJECT --reject-with tcp-reset", from + " -p udp -m udp --dport 111 -j REJECT --reject-with icmp-port-unreachable"}
}

// ownService names the service behind a port of one of the machine's own programs, which answers from the shell even
// when the network cannot reach it.
var ownService = map[string]string{"ssh": "ssh", "mosquitto": "mqtt", "kubelet": "kubelet", "docker": "docker", "docker-proxy": ""} //nolint:misspell // the broker

// running is a daemon with the ports it serves.
type running struct {
	daemon
	pid      int
	tcp, udp []uint16
}

// behind lists the programs behind ports, in PID order. The Windows server's ports, a phone's and those of the plant's
// controllers are missing on purpose: they are other machines behind the same address.
func behind(m *identity.Machine, ports Ports) (out []running) {
	u := Units(m)
	first := u[len(u)-1].PID + 210
	at := map[string]int{}
	for i, d := range daemons {
		names := strings.Fields(d.services)
		for _, udp := range []bool{false, true} {
			l := ports.TCP
			if udp {
				l = ports.UDP
			}
			for _, p := range slices.Sorted(maps.Keys(l)) {
				if !slices.Contains(names, l[p]) {
					continue
				}
				port := strconv.Itoa(int(p))
				args := strings.ReplaceAll(d.args, "%d", port)
				k, ok := at[args]
				if !ok {
					k = len(out)
					at[args] = k
					x := running{daemon: d, pid: first + i*17 + len(out)%7}
					x.args, x.unit = args, strings.ReplaceAll(d.unit, "%d", port)
					if slices.ContainsFunc(out, func(o running) bool { return o.unit == x.unit }) {
						x.unit += "-" + port // a second one of its kind
					}
					out = append(out, x)
				}
				if udp {
					out[k].udp = append(out[k].udp, p)
				} else {
					out[k].tcp = append(out[k].tcp, p)
				}
			}
		}
	}
	for i := 1; i < len(out); i++ { // a service on several ports has a program for each
		out[i].pid = max(out[i].pid, out[i-1].pid+6)
	}
	return out
}

// PIDOf is the process ID of the program behind a service, for what tells its own: a server that nothing exposes has the
// one that it would have on its own.
func PIDOf(m *identity.Machine, service string) int {
	find := func(p Ports) int {
		for _, x := range behind(m, p) {
			if slices.Contains(strings.Fields(x.services), service) {
				return x.pid
			}
		}
		return 0
	}
	if pid := find(serving(nil)); pid != 0 {
		return pid
	}
	return find(Ports{TCP: map[uint16]string{1: service}})
}

// units are the machine's own programs, listening where ports says that they do besides their own ports.
func units(m *identity.Machine, ports Ports) []Unit {
	l := Units(m)
	for i := range l {
		u := &l[i]
		name := ownService[u.Name]
		for _, p := range slices.Sorted(maps.Keys(ports.TCP)) {
			if name == "" || ports.TCP[p] != name {
				continue
			}
			u.Local = slices.DeleteFunc(slices.Clone(u.Local), func(x uint16) bool { return x == p })
			if !slices.Contains(u.Ports, p) {
				u.Ports = append(slices.Clone(u.Ports), p)
			}
			if name == "docker" {
				u.Args = strings.Replace(u.Args, "-H fd://", "-H fd:// -H tcp://0.0.0.0:"+strconv.Itoa(int(p)), 1)
			}
		}
	}
	return l
}

// Services are all the units that run a process: the machine's own, and those behind the ports that whoever logs to bus
// serves.
func Services(m *identity.Machine, bus *event.Bus) []Unit {
	ports := serving(bus)
	l := units(m, ports)
	for _, x := range behind(m, ports) {
		vsz, rss := x.memory(m)
		l = append(l, Unit{Name: x.unit, Desc: x.desc, User: x.user, Args: x.args, Exec: x.exec, PID: x.pid, VSZ: vsz, RSS: rss, Stat: "Ssl", CPU: x.cpu(m), Tasks: 2 + m.Seed.Int("daemon/tasks/"+x.unit, 40), Ports: x.tcp, Vendor: x.pkgs != nil})
	}
	return l
}

func (x running) memory(m *identity.Machine) (vsz, rss int64) {
	n := int64(m.Seed.Int("daemon/"+x.unit, 60000))
	return 212304 + n*31, 18204 + n*3
}

func (x running) cpu(m *identity.Machine) float64 {
	return float64(m.Seed.Int("daemon/"+x.unit, 60000)%4) / 20
}

// words are what the table's files may say of this machine.
func (x running) words(m *identity.Machine) *strings.Replacer {
	port, listen, inetd := "", "", ""
	for i, p := range append(slices.Clone(x.tcp), x.udp...) {
		if i == 0 {
			port = strconv.Itoa(int(p))
		}
		s := " default_server;"
		if serving(nil).TCP[p] == "https" {
			s = " ssl default_server;"
		}
		listen += fmt.Sprintf("\tlisten %d%s\n\tlisten [::]:%[1]d%[2]s\n", p, s)
		switch serving(nil).TCP[p] {
		case "telnet":
			inetd += fmt.Sprintf("%s\t\tstream\ttcp\tnowait\troot\t/usr/sbin/tcpd\t/usr/sbin/telnetd\n", pick(p == 23, "telnet", fmt.Sprint(p)))
		case "finger":
			inetd += "finger\t\tstream\ttcp\tnowait\troot\t/usr/sbin/tcpd\t/usr/sbin/cfingerd\n"
		case "gopher":
			inetd += "gopher\t\tstream\ttcp\tnowait\tnobody\t/usr/sbin/tcpd\t/usr/sbin/gophernicus -h " + m.FQDN() + "\n"
		case "whois":
			inetd += "whois\t\tstream\ttcp\tnowait\tnobody\t/usr/sbin/tcpd\t/usr/local/sbin/in.whoisd\n"
		}
	}
	s := m.Story
	prom := "global:\n  scrape_interval: 15s\n  evaluation_interval: 15s\nrule_files:\n- /etc/prometheus/rules/*.yml\nscrape_configs:\n"
	for _, j := range Scraped(m) {
		prom += "- job_name: " + j[0] + "\n  static_configs:\n  - targets: ['" + j[1] + "']\n"
	}
	return strings.NewReplacer("{host}", m.Hostname, "{fqdn}", m.FQDN(), "{domain}", m.Domain, "{ip}", m.PrivateIP.String(), "{head}", s.Host("head"), "{headip}", Peers(m)[7].IP.String(), "{nic}", Uplink(m), "{hall}", s.Hall(),
		"{port}", port, "{listen}", strings.TrimSuffix(listen, "\n"), "{inetd}", inetd, "{prometheus}", prom, "{model}", Served(m), "{slug}", s.Slug, "{app}", AppDB(m), "{billing}", s.Name(story.Database, "billing"),
		"{uuid}", m.Seed.UUID("daemon/"+x.unit), "{hex}", m.Seed.Hex("daemon/"+x.unit, 32), "{long}", Token(m.Seed, "daemon/long/"+x.unit, "0123456789abcdef", 256), "{b64}", Token(m.Seed, "daemon/"+x.unit, alnum+"+/", 32),
		"{shares}", rsyncConf(m), "{maint}", MaintPassword(m), "{secret}", RsyncPassword(m), "{mongodb}", "7.0.50", "{grafana}", s.Release("grafana").Version, "{jenkins}", s.Release("jenkins").Version, "{consul}", s.Release("consul").Version, "{vault}", s.Release("vault").Version, "{nomad}", s.Release("nomad").Version)
}

// daemonAccounts are the lines of /etc/passwd that the packages of the daemons made.
func daemonAccounts(m *identity.Machine) (l []Account) {
	for _, x := range behind(m, serving(nil)) {
		if a := x.account; a.name != "" && !slices.ContainsFunc(l, func(o Account) bool { return o.Name == a.name }) {
			l = append(l, Account{Name: a.name, Gecos: a.full, Home: a.home, Shell: pick(a.name == "postgres" || a.name == "jenkins", "/bin/bash", pick(a.name == "mysql", "/bin/false", "/usr/sbin/nologin")), UID: a.uid, GID: a.uid + 1})
		}
	}
	return l
}

// daemonPackages are the packages the daemons came in.
func daemonPackages(m *identity.Machine) (l []Package) {
	if Guard(m) != nil {
		l = append(l, Package{"iptables-persistent", "1.0.20", "all", "boot-time loader for netfilter rules, iptables plugin"}, Package{"netfilter-persistent", "1.0.20", "all", "boot-time loader for netfilter configuration"})
	}
	for _, x := range behind(m, serving(nil)) {
		w := x.words(m)
		for _, p := range x.pkgs {
			p.Version = w.Replace(p.Version)
			if !slices.ContainsFunc(l, func(o Package) bool { return o.Name == p.Name }) {
				l = append(l, p)
			}
		}
	}
	return l
}

// daemonFiles puts the daemons' configuration, data and logs on the disk.
func (b *builder) daemonFiles() {
	t, m := b.t, b.m
	ids := map[string][2]int{}
	for _, a := range Accounts(m) {
		ids[a.Name] = [2]int{a.UID, a.GID}
	}
	if g := Guard(m); g != nil {
		t.File("/etc/iptables/rules.v4", 0o640, m.Installed.Add(31*time.Minute), "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT "+strings.Join(g, "\n-A INPUT ")+"\nCOMMIT\n")
	}
	if p := serving(nil); p.has("http") || p.has("https") {
		t.Add("/var/log/nginx/access.log", &vfs.Node{Mode: 0o640, UID: 33, GID: 4, MTime: m.Boot, Size: vfs.Measured, Gen: func(now time.Time) []byte { return visits(m, midnight(now), now) }, Wrote: func(now time.Time) time.Time { return midnight(now) }})
		t.Add("/var/log/nginx/error.log", &vfs.Node{Mode: 0o640, UID: 33, GID: 4, MTime: m.Boot})
	}
	if id := ids["ollama"]; serving(nil).has("ollama") {
		ollamaFiles(t, m, id[0], id[1])
	}
	if serving(nil).has("sdwebui") {
		checkpointFiles(t, m)
	}
	run := telemetry.JobOf(m).Start
	for _, x := range behind(m, serving(nil)) {
		w := x.words(m)
		var p string
		var text strings.Builder
		flush := func() {
			if p == "" {
				return
			}
			name, size, sized := strings.Cut(p, " ")
			n := &vfs.Node{Mode: 0o644, MTime: m.Installed.Add(26 * time.Minute), Data: []byte(text.String())}
			live := strings.HasPrefix(name, "/var/") || strings.HasPrefix(name, "/opt/") && !strings.Contains(name, "/etc/") || strings.HasPrefix(name, "/raid/") || strings.HasPrefix(name, "/usr/share/ollama")
			if live && !strings.HasPrefix(name, "/var/www") && !strings.HasPrefix(name, "/var/mail") {
				id, ok := ids[x.account.name]
				if !ok {
					id = ids[x.user]
				}
				n.UID, n.GID, n.MTime, n.Mode = id[0], id[1], run, 0o640
			}
			if strings.HasSuffix(name, "/") {
				name, n.Mode, n.Data = strings.TrimSuffix(name, "/"), fs.ModeDir|pick(live && strings.HasPrefix(name, "/var/lib"), fs.FileMode(0o750), 0o755), nil
			}
			if strings.HasSuffix(name, ".secrets") || strings.HasSuffix(name, "/debian.cnf") {
				n.Mode = 0o600
			}
			if sized {
				n.Data, n.Rest = nil, vfs.Zeros
				n.Size, _ = strconv.ParseInt(size, 10, 64)
			}
			for d := path.Dir(name); live && x.account.name != "" && (strings.HasPrefix(path.Dir(d), "/var/") || strings.HasPrefix(path.Dir(d), "/opt/")) && !t.Has(d); d = path.Dir(d) {
				t.Add(d, &vfs.Node{Mode: fs.ModeDir | 0o750, UID: n.UID, GID: n.GID, MTime: n.MTime})
			}
			if !t.Has(name) {
				t.Add(name, n)
			}
			text.Reset()
		}
		for l := range strings.SplitAfterSeq(w.Replace(x.files), "\n") {
			if s, ok := strings.CutPrefix(strings.TrimSpace(l), "-- "); ok && strings.HasSuffix(s, " --") {
				flush()
				p = strings.TrimSuffix(s, " --")
			} else {
				text.WriteString(l)
			}
		}
		flush()
	}
}
