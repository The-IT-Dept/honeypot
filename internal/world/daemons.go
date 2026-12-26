package world

import (
	"bytes"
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

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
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
func serving(m *identity.Machine, bus *event.Bus) Ports {
	if m.Role != "" {
		return rolePorts(m)
	}
	return front(bus)
}

func front(bus *event.Bus) Ports {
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

// port is the lowest port that a service has, or usual when it has none.
func (p Ports) port(service string, usual int) int {
	for _, n := range slices.Sorted(maps.Keys(p.TCP)) {
		if p.TCP[n] == service {
			return int(n)
		}
	}
	return usual
}

// Guard is what the firewall lets in only from the machine's own network, as iptables rules: the ports of its own
// programs that nobody outside gets an answer from. While nobody has said which those are, there are none.
func Guard(m *identity.Machine) []string {
	open := exposed.Load()
	if open == nil || m.Role != "" {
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
	local    []uint16 // on 127.0.0.1
}

// behind lists the programs behind ports, in PID order. The Windows server's ports, a phone's and those of the plant's
// controllers are missing on purpose: they are other machines behind the same address.
func behind(m *identity.Machine, ports Ports) (out []running) {
	u := Units(m)
	first := u[len(u)-1].PID + 210
	at := map[string]int{}
	words := strings.NewReplacer(append(coinWords(m), "{host}", m.Hostname, "{ip}", m.PrivateIP.String(), "{artifacts}", m.Story.Name(story.Bucket, "experiments"), "{inspected}", Inspected(m).Name, "{side}", SideModel(m), "{anything}", AnythingHome(m), "{vision}", VisionModel(m), "{console}", pick(ports.console(), " --console-address :9001", ""))...)
	tcp, udps := slices.Sorted(maps.Keys(ports.TCP)), slices.Sorted(maps.Keys(ports.UDP))
	for i, d := range table(m) {
		if d.args == nginx && ports.has("https") || d.args == caddy && !ports.has("https") {
			continue
		}
		names := strings.Fields(d.services)
		for _, udp := range []bool{false, true} {
			l, order := ports.TCP, tcp
			if udp {
				l, order = ports.UDP, udps
			}
			for _, p := range order {
				if !slices.Contains(names, l[p]) {
					continue
				}
				port := strconv.Itoa(int(p))
				args := words.Replace(strings.ReplaceAll(d.args, "%d", port))
				k, ok := at[args]
				if !ok {
					k = len(out)
					at[args] = k
					x := running{daemon: d, pid: first + i*17 + m.Seed.Int("daemon/pid/"+d.unit, 11) + len(out)%7}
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
	if i := slices.IndexFunc(out, func(x running) bool { return x.args == caddy }); i >= 0 {
		var l []running
		more, local := backends(m, ports)
		for k, d := range more {
			x := running{daemon: d, pid: out[i].pid + 9*(k+1) + m.Seed.Int("daemon/pid/"+d.unit, 5)}
			if local[k] != 0 {
				x.local = local[k : k+1]
			}
			if slices.ContainsFunc(out, func(o running) bool { return o.unit == x.unit }) {
				x.unit += "-web"
			}
			l = append(l, x)
		}
		out = slices.Insert(out, i+1, l...)
	}
	if i := slices.IndexFunc(out, func(x running) bool { return x.unit == "slurmdbd" }); i >= 0 { // whose database nobody else reaches
		k := slices.IndexFunc(daemons, func(d daemon) bool { return d.services == "mysql" })
		out = slices.Insert(out, i, running{daemon: daemons[k], pid: out[i].pid - 5, local: []uint16{3306}})
	}
	for i := 1; i < len(out); i++ { // a service on several ports has a program for each
		out[i].pid = max(out[i].pid, out[i-1].pid+8)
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
	if pid := find(serving(m, nil)); pid != 0 {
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
	ports := serving(m, bus)
	l := units(m, ports)
	for _, x := range behind(m, ports) {
		vsz, rss := x.memory(m)
		var pkgs []string
		for _, p := range x.pkgs {
			pkgs = append(pkgs, p.Name)
		}
		file, env := x.secrets(m)
		l = append(l, Unit{Packages: pkgs, Name: x.unit, Desc: x.desc, User: x.user, Args: x.args, Exec: x.exec, EnvFile: file, Env: env, Dir: x.dir, PID: x.pid, VSZ: vsz, RSS: rss, Stat: "Ssl", CPU: x.cpu(m), Tasks: 2 + m.Seed.Int("daemon/tasks/"+x.unit, 40), Ports: x.tcp, Local: x.local, Vendor: x.packaged()})
	}
	return l
}

func (x running) memory(m *identity.Machine) (vsz, rss int64) { return memoryOf(m, x.unit) }

func memoryOf(m *identity.Machine, unit string) (vsz, rss int64) {
	n := int64(m.Seed.Int("daemon/"+unit, 60000))
	switch unit { // the nodes of the coins keep much of their chains in memory
	case "geth":
		return 24<<20 + n*31, 13<<20 + n*3
	case "bitcoind":
		return 4<<20 + n*31, 2<<20 + n*3
	case "sol":
		return 900<<20 + n*31, 190<<20 + n*3
	case "xmrig": // the table that RandomX makes of a key
		return 5<<20 + n*31, 2396160 + n&^3
	}
	return 212304 + n*31, 18204 + n*3
}

// MinerMemory is what XMRig says it takes, in bytes: what the process list has.
func MinerMemory(m *identity.Machine) int64 {
	_, rss := memoryOf(m, "xmrig")
	return rss << 10
}

func init() {
	telemetry.Held = func(m *identity.Machine) (kb int64) {
		if m.Role != "" {
			return 0
		}
		p := serving(m, nil)
		for service, unit := range map[string]string{"geth": "geth", "bitcoind": "bitcoind", "solana": "sol", "xmrig": "xmrig"} {
			if p.has(service) {
				_, rss := memoryOf(m, unit)
				kb += (rss - shell.Process{RSS: rss}.Shared()) &^ 3
			}
		}
		return kb
	}
}

// cpu is what it takes while nobody asks it anything: a Java server collects its garbage all day, and Python and Node
// look at the clock.
func (x running) cpu(m *identity.Machine) float64 {
	usual := 0.02
	for _, k := range []struct {
		in  string
		cpu float64
	}{{"/java ", 0.35}, {"/python3 ", 0.12}, {"/node ", 0.1}, {"beam.smp", 0.15}, {"mysqld", 0.18}, {"mongod", 0.4}, {"clickhouse", 0.9}, {"redis", 0.11}, {"etcd", 0.6}, {"kube-apiserver", 1.4}, {"prometheus", 0.3}, {"grafana", 0.08}, {"consul", 0.25}, {"nomad", 0.2}, {"vault", 0.1}, {"argocd", 0.09}, {"minio", 0.07}, {"bin/geth", 1.1}, {"bitcoind", 0.3}, {"agave", 34}} {
		if strings.Contains(x.args, k.in) {
			usual = k.cpu
			break
		}
	}
	return rate(m, x.unit, usual)
}

// child is a process that a daemon starts for a part of its work.
type child struct {
	args, user, stat string
	vsz, rss         int64
	cpu              float64
}

func (x running) children() (l []child) {
	switch {
	case x.args == nginx:
		for range 4 {
			l = append(l, child{"nginx: worker process", "www-data", "S", 408, 9204, 0.01})
		}
	case x.args == phpFPM.args:
		for range 2 {
			l = append(l, child{"php-fpm: pool www", "www-data", "S", 512, 11264, 0.004})
		}
	case strings.HasPrefix(x.unit, "postgresql@"):
		for _, n := range []string{"checkpointer", "background writer", "walwriter", "autovacuum launcher", "logical replication launcher"} {
			l = append(l, child{"postgres: 16/main: " + n, "postgres", "Ss", 124, 6212, map[string]float64{"checkpointer": 0.002, "background writer": 0.004, "walwriter": 0.007, "autovacuum launcher": 0.003}[n]})
		}
	case strings.HasPrefix(x.unit, "postfix"):
		l = []child{{"pickup -l -t unix -u -c", "postfix", "S", 312, 6908, 0}, {"qmgr -l -t unix -u", "postfix", "S", 356, 7040, 0.0004}}
	case x.unit == "lightdm": // the terminal that whoever looks at the display finds there
		l = []child{{"lightdm --session-child 12 19", "root", "Sl", 163, 8832, 0}, {"xterm", "root", "S", 214, 12544, 0.001}}
	case x.unit == "gitlab-runsvdir":
		l = gitlabParts
	case x.unit == "dovecot":
		l = []child{{"dovecot/anvil", "dovecot", "S", 0, 2304, 0}, {"dovecot/log", "root", "S", 0, 2560, 0}, {"dovecot/config", "root", "S", 1204, 4224, 0}}
	}
	return l
}

// words are what the table's files may say of this machine.
func (x running) words(m *identity.Machine) *strings.Replacer {
	port, listen, inetd, config := "", "", "", ""
	if x.args == caddy {
		config = caddyfile(m)
	}
	for i, p := range append(slices.Clone(x.tcp), x.udp...) {
		if i == 0 {
			port = strconv.Itoa(int(p))
		}
		s := " default_server;"
		if serving(m, nil).TCP[p] == "https" {
			s = " ssl default_server;"
		}
		listen += fmt.Sprintf("\tlisten %d%s\n\tlisten [::]:%[1]d%[2]s\n", p, s)
		switch serving(m, nil).TCP[p] {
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
	prom := "global:\n  scrape_interval: 15s\n  evaluation_interval: 15s\n"
	if m.Role == "monitor" {
		prom += "alerting:\n  alertmanagers:\n  - static_configs:\n    - targets: ['localhost:9093']\n"
	}
	prom += "rule_files:\n- /etc/prometheus/rules/*.yml\nscrape_configs:\n"
	for _, j := range Scraped(m) {
		prom += "- job_name: " + j.Name + "\n  static_configs:\n  - targets: ['" + strings.Join(j.Targets, "', '") + "']\n"
	}
	more := coinWords(m)
	if m.Role != "" {
		more = append(more, inRole(m)...)
	}
	return strings.NewReplacer(append(more, "{host}", m.Hostname, "{fqdn}", m.FQDN(), "{domain}", m.Domain, "{ip}", m.PrivateIP.String(), "{head}", s.Host("head"), "{headip}", Peers(m)[7].IP.String(), "{nic}", Uplink(m), "{hall}", s.Hall(),
		"{port}", port, "{listen}", strings.TrimSuffix(listen, "\n"), "{inetd}", inetd, "{caddyfile}", config, "{prometheus}", prom, "{model}", Served(m), "{slug}", s.Slug, "{app}", AppDB(m), "{billing}", s.Name(story.Database, "billing"),
		"{uuid}", m.Seed.UUID("daemon/"+x.unit), "{hex}", m.Seed.Hex("daemon/"+x.unit, 32), "{long}", Token(m.Seed, "daemon/long/"+x.unit, "0123456789abcdef", 256), "{b64}", unitKey(m, x.unit),
		"{shares}", rsyncConf(m), "{maint}", MaintPassword(m), "{secret}", RsyncPassword(m), "{mongodb}", "7.0.50", "{couch}", CouchUUID(m), "{contact}", Contact(m), "{models}", proxyConfig(m), "{proxyenv}", proxyEnv(m), "{inspected}", Inspected(m).Name, "{mcpjson}", MCPJSON(MCPServers(m)), "{claw}", ClawConfig(m), "{qdrantkey}", QdrantKey(m), "{qdrant}", QdrantURL(m), "{anything}", AnythingHome(m), "{jwt}", AnythingSecret(m), "{webuikey}", TokenKey(m, "openwebui"), "{gateway}", GatewayKey(m), "{kestra}", KestraPassword(m), "{sidedir}", "models--"+strings.ReplaceAll(SideModel(m), "/", "--"), "{visiondir}", "models--"+strings.ReplaceAll(VisionModel(m), "/", "--"), "{db}", Bait(m).DBPassword, "{ipmi}", Bait(m).IPMI, "{grafanakey}", GrafanaKey(m), "{clawkeys}", ClawKeys(m), "{clawname}", ClawIdentity(m), "{clawuser}", ClawUser(m), "{grafana}", s.Release("grafana").Version, "{cdn}", CDN(m), "{browser}", pick(serving(m, nil).console(), "MINIO_OPTS=\"--console-address :9001\"", "MINIO_BROWSER=\"off\""), "{jenkins}", s.Release("jenkins").Version, "{consul}", s.Release("consul").Version, "{vault}", s.Release("vault").Version, "{nomad}", s.Release("nomad").Version)...)
}

// TokenKey is what a service that is spoken to over HTTP signs its tokens with.
func TokenKey(m *identity.Machine, service string) string { return m.Seed.Hex("jwt/"+service, 64) }

// secrets are the file that systemd reads the daemon's environment from, if it has one, and what is in there.
func (x running) secrets(m *identity.Machine) (file string, env []string) {
	file = path.Join("/opt", x.unit, ".env")
	_, s, ok := strings.Cut(x.files, "-- "+file+" --\n")
	if !ok {
		return "", nil
	}
	s, _, _ = strings.Cut(s, "-- ")
	return file, strings.Fields(x.words(m).Replace(s))
}

// daemonAccounts are the lines of /etc/passwd that the packages of the daemons made.
func daemonAccounts(m *identity.Machine) (l []Account) {
	for _, x := range behind(m, serving(m, nil)) {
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
	for _, x := range behind(m, serving(m, nil)) {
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
	if p := serving(m, nil); p.has("https") {
		id := ids["caddy"]
		t.Add("/var/log/caddy", &vfs.Node{Mode: fs.ModeDir | 0o755, UID: id[0], GID: id[1], MTime: m.Boot})
		t.Add(CaddyLog, &vfs.Node{Mode: 0o600, UID: id[0], GID: id[1], MTime: m.Boot, Size: vfs.Measured, Gen: func(now time.Time) []byte {
			var b bytes.Buffer
			for _, l := range Handled(m, time.Time{}, now) {
				b.WriteString(l.Line)
			}
			return b.Bytes()
		}, More: &vfs.More{Wrote: func(now time.Time) time.Time { return midnight(now) }}})
		cert, key := certs.Of(m, certs.OpenSSL).Files()
		t.File(siteCert(m), 0o644, m.Installed.Add(26*time.Minute), cert)
		t.Add(siteKey(m), &vfs.Node{Mode: 0o640, GID: id[1], MTime: m.Installed.Add(26 * time.Minute), Data: []byte(key)})
		t.File("/usr/share/caddy/index.html", 0o644, CaddyBuilt, CaddyWelcome)
		b.siteFiles(id[1])
	} else if p.has("http") {
		t.Add("/var/log/nginx/access.log", &vfs.Node{Mode: 0o640, UID: 33, GID: 4, MTime: m.Boot, Size: vfs.Measured, Gen: func(now time.Time) []byte { return visits(m, midnight(now), now) }, More: &vfs.More{Wrote: func(now time.Time) time.Time { return midnight(now) }}})
		t.Add("/var/log/nginx/error.log", &vfs.Node{Mode: 0o640, UID: 33, GID: 4, MTime: m.Boot})
	}
	if id := ids["ollama"]; serving(m, nil).has("ollama") {
		ollamaFiles(t, m, id[0], id[1])
	}
	if serving(m, nil).has("sdwebui") {
		checkpointFiles(t, m)
	}
	if p := serving(m, nil); p.has("smtp") || p.has("pop3") || p.has("imap") {
		t.Add("/var/mail", &vfs.Node{Mode: fs.ModeDir | fs.ModeSetgid | 0o775, GID: 8, MTime: m.Boot})
		for _, u := range []string{"root", Staff(m)[0]} {
			text := ""
			last := m.Boot
			for _, l := range Letters(m, u) {
				text, last = text+Mbox(l.From[1], l.At, l.Head+l.Body), l.At
			}
			t.Add("/var/mail/"+u, &vfs.Node{Mode: 0o600, UID: ids[u][0], GID: 8, MTime: last, Data: []byte(text)})
		}
		t.Add("/var/log/mail.log", &vfs.Node{Mode: 0o640, UID: ids["syslog"][0], GID: 4, MTime: m.Boot})
	}
	run := telemetry.JobOf(m).Start
	for _, x := range behind(m, serving(m, nil)) {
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
			if strings.HasSuffix(name, ".secrets") || strings.HasSuffix(name, "/debian.cnf") || strings.HasSuffix(name, "/.env") || strings.HasPrefix(name, "/root/.openclaw/") && strings.HasSuffix(name, ".json") {
				n.Mode = 0o600
			}
			if strings.HasPrefix(name, "/etc/grafana/") { // there are passwords in these, and the package sees to that
				n.Mode, n.GID = 0o640, ids["grafana"][1]
			}
			if sized {
				n.Data, n.Rest = nil, vfs.Zeros
				n.Size, _ = strconv.ParseInt(size, 10, 64)
			}
			if n.Size > 0 && strings.HasSuffix(name, ".jar") {
				n.Rest, n.Body = vfs.Made, vfs.NewBody(name, jarOf(m, strings.TrimSuffix(path.Base(name), ".jar"), "Manifest-Version: 1.0\r\nCreated-By: Maven JAR Plugin 3.4.1\r\nBuild-Jdk-Spec: 17\r\n\r\n", n.Size), n.Size)
			}
			store(m, name, n)
			// The last that is in a database is that somebody logged in, some hours after the machine was started.
			if last := m.Boot.Add(8*time.Hour + m.Story.Offset("store"+name, time.Minute, time.Hour)); (strings.Contains(name, ".sqlite") || strings.HasSuffix(name, ".db")) && n.MTime.Before(last) {
				n.MTime = last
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
		switch x.unit {
		case "lightdm":
			b.displayFiles(x.pid)
		case "vault":
			b.vaultFiles(ids["vault"])
		}
	}
}
