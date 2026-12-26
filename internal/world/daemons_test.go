package world_test

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Whatever answers from outside must be found inside by each of the ways to look: ps, systemctl, dpkg, /etc and /var.
func TestEveryListenerHasAHome(t *testing.T) {
	ports := world.Ports{TCP: map[uint16]string{22: "ssh", 1883: "mqtt"}, UDP: map[uint16]string{}}
	port := uint16(3000)
	for _, l := range world.EveryDaemon() {
		for n := range strings.FieldsSeq(l) {
			port++
			ports.TCP[port] = n
		}
	}
	ports.UDP[53] = "dns"
	defer world.Expose(ports)()
	m := machine("home", "b300")
	f := view(t, m)
	units, users := map[string]bool{}, map[string]bool{}
	for l := range strings.Lines(read(t, f, "/etc/passwd")) {
		users[strings.SplitN(l, ":", 2)[0]] = true
	}
	ps := world.Processes(m, now)
	for _, u := range world.Services(m, nil) {
		if units[u.Name] {
			t.Errorf("two units are called %s", u.Name)
		}
		units[u.Name] = true
		if !users[u.User] {
			t.Errorf("%s runs as %s, who has no account", u.Name, u.User)
		}
		dir := "/usr/lib/systemd/system/"
		if _, err := f.Stat(dir + u.Name + ".service"); err != nil {
			dir = "/etc/systemd/system/"
		}
		if s := read(t, f, dir+u.Name+".service"); !strings.Contains(s, "ExecStart=/") && u.Name != "dbus" {
			t.Errorf("%s:\n%s", u.Name, s)
		}
		i := slices.IndexFunc(ps, func(p shell.Process) bool { return p.PID == u.PID })
		if i < 0 || ps[i].Args != u.Args {
			t.Errorf("no process %d of %s", u.PID, u.Name)
		} else if x := world.Exe(u.Args); !f.CanExec(x) {
			t.Errorf("%s runs %s, which is not there", u.Name, x)
		}
		if x := world.Exe(u.Exec); x != "" && !f.CanExec(x) {
			t.Errorf("the unit %s runs %s, which is not there", u.Name, x)
		}
		for _, p := range ps {
			if x := world.Exe(p.Args); p.PPID == u.PID && u.PID > 5000 && !f.CanExec(x) {
				t.Errorf("%s has %s, whose program %s is not there", u.Name, p.Args, x)
			}
		}
	}
	seen := map[uint16]bool{}
	for _, s := range world.Sockets(m, nil) {
		seen[s.Local.Port()] = true
	}
	for p, n := range ports.TCP {
		if !seen[p] {
			t.Errorf("ss does not show %s", n)
		}
	}
	status := read(t, f, "/var/lib/dpkg/status")
	for _, p := range []string{"caddy", "redis-server", "mysql-server-8.0", "postgresql-16", "grafana", "vault"} {
		if !strings.Contains(status, "Package: "+p+"\n") {
			t.Errorf("no package %s", p)
		}
	}
	for p, want := range map[string]string{"/etc/redis/redis.conf": "port 30", "/etc/postgresql/16/main/pg_hba.conf": "scram-sha-256", "/etc/mysql/mysql.conf.d/mysqld.cnf": "0.0.0.0", "/etc/mosquitto/mosquitto.conf": "listener 1883 0.0.0.0", //nolint:misspell // the broker
		"/var/lib/jenkins/config.xml": "<hudson>", "/etc/caddy/Caddyfile": "import common", "/etc/iptables/rules.v4": "--dports 111,9100"} {
		if s := read(t, f, p); !strings.Contains(s, want) || strings.ContainsAny(s, "{}") && strings.Contains(s, "{port}") {
			t.Errorf("%s:\n%s", p, s)
		}
	}
	for _, d := range []string{"/var/lib/mysql/" + world.AppDB(m), "/raid/mlflow", "/var/lib/postgresql/16/main/base", "/opt/nomad/data"} {
		if i, err := f.Stat(d); err != nil || !i.Mode.IsDir() {
			t.Errorf("%s: %v", d, err)
		}
	}
	if i, _ := f.Stat("/var/lib/mysql/ibdata1"); i.Node == nil || i.UID != 114 || i.Len() != 12582912 {
		t.Errorf("ibdata1: %+v", i.Node)
	}
	for _, u := range world.EveryDaemon() {
		if n, _, _ := strings.Cut(u, " "); world.PIDOf(m, n) == 0 {
			t.Errorf("no PID for %s", n)
		}
	}
}

func TestWhatIsNotServedIsNotThere(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{22: "ssh"}})()
	m := machine("home", "b300")
	f := view(t, m)
	for _, p := range []string{"/etc/redis", "/var/lib/mysql", "/etc/nginx", "/usr/sbin/mysqld", "/raid/mlflow"} {
		if _, err := f.Stat(p); err == nil {
			t.Errorf("%s is there", p)
		}
	}
	if strings.Contains(read(t, f, "/etc/passwd"), "mysql") {
		t.Error("mysql has an account")
	}
	if world.PIDOf(m, "redis") == 0 {
		t.Error("a server that nothing exposes has no PID")
	}
}

// The server in front of the site is one and the same wherever somebody looks: nginx without HTTPS, and Caddy with it.
func TestWebServer(t *testing.T) {
	for _, x := range []struct {
		ports      map[uint16]string
		is, is2nd  string
		conf, says string
	}{{map[uint16]string{80: "http", 8080: "http"}, "nginx", "caddy", "/etc/nginx/sites-available/default", "listen 8080 default_server;"},
		{map[uint16]string{80: "http", 443: "https"}, "caddy", "nginx", "/etc/caddy/Caddyfile", "\n:80 {\n\timport common\n\timport names site\n\thandle {\n\t\timport site\n\t}\n}\n\n:443 {\n\ttls /etc/ssl/certs/"}} {
		undo := world.Expose(world.Ports{TCP: x.ports})
		m := machine("front", "b300")
		f := view(t, m)
		if s := read(t, f, x.conf); !strings.Contains(s, x.says) || strings.Contains(s, "{sites}") {
			t.Errorf("%s:\n%s", x.conf, s)
		}
		if s := read(t, f, "/var/lib/dpkg/status"); !strings.Contains(s, "Package: "+x.is+"\n") || strings.Contains(s, "Package: "+x.is2nd+"\n") {
			t.Errorf("the packages are not those of %s", x.is)
		}
		if s := read(t, f, "/var/log/"+x.is+"/access.log"); strings.Count(s, "\n") < 5 || strings.HasPrefix(s, "{") != (x.is == "caddy") {
			t.Errorf("the log of %s: %.500s", x.is, s)
		} else if x.is == "caddy" {
			for l := range strings.Lines(s) {
				if !json.Valid([]byte(l)) {
					t.Fatalf("not JSON: %s", l)
				}
			}
		}
		for p := range x.ports {
			if !slices.ContainsFunc(world.Sockets(m, nil), func(s world.Socket) bool { return s.Local.Port() == p && s.Proc == x.is }) {
				t.Errorf("%s does not listen on %d", x.is, p)
			}
		}
		for _, q := range world.Processes(m, now) {
			if strings.Contains(q.Args, x.is2nd) && !strings.HasPrefix(q.Args, "/nginx-ingress-controller") {
				t.Errorf("there is a process %q beside %s", q.Args, x.is)
			}
		}
		if x.is == "caddy" {
			block, _ := pem.Decode([]byte(read(t, f, "/etc/ssl/certs/"+m.Hostname+".pem")))
			c, err := certs.Of(m, certs.OpenSSL).In([]string{"example.com"}).Get(&tls.ClientHelloInfo{})
			if err != nil || block == nil || !bytes.Equal(block.Bytes, c.Certificate[0]) {
				t.Errorf("the certificate in the file is not the one that is served: %v", err)
			}
		}
		undo()
	}
}

// The addresses in the logs must look like the internet's and belong to nobody.
func TestStrangers(t *testing.T) {
	odd := []netip.Prefix{}
	for _, p := range strings.Fields("10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 0.0.0.0/8") {
		odd = append(odd, netip.MustParsePrefix(p))
	}
	first := map[string]bool{}
	for _, seed := range []string{"one", "two"} {
		m := machine(seed, "")
		nets := map[string]bool{}
		r := m.Seed.Rand("test")
		for range 500 {
			a := world.Stranger(m, r)
			if slices.ContainsFunc(odd, func(p netip.Prefix) bool { return p.Contains(a) }) || !a.IsGlobalUnicast() {
				t.Errorf("%s is no address of the internet", a)
			}
			nets[netip.PrefixFrom(a, 16).Masked().String()] = true
		}
		if len(nets) < 15 {
			t.Errorf("only %d networks", len(nets))
		}
		if first[strings.Join(slices.Sorted(maps.Keys(nets)), " ")] {
			t.Error("two installs know the same networks")
		}
		first[strings.Join(slices.Sorted(maps.Keys(nets)), " ")] = true
	}
}

func TestLogsAreText(t *testing.T) {
	m := machine("logs", "b300")
	f := view(t, m)
	guesses := 0
	for _, x := range must(f.ReadDir("/var/log")) {
		if x.Mode.IsDir() || x.Mode&fs.ModeSymlink != 0 || slices.Contains([]string{"wtmp", "btmp", "lastlog", "faillog", "ubuntu-advantage.log"}, x.Name) {
			continue
		}
		s := read(t, f, x.Path)
		if int64(len(s)) != x.Len() {
			t.Errorf("%s: ls says %d, and it holds %d", x.Name, x.Len(), len(s))
		}
		if path.Ext(x.Name) == ".gz" {
			z, err := gzip.NewReader(strings.NewReader(s))
			if err != nil {
				t.Fatalf("%s: %v", x.Name, err)
			}
			s = string(must(io.ReadAll(z)))
		}
		if strings.Count(s, "\n") < 5 || strings.ContainsFunc(s, func(r rune) bool { return r == unicode.ReplacementChar || r < ' ' && r != '\n' && r != '\t' }) {
			t.Errorf("%s is not a log: %.200q", x.Name, s)
		}
		if strings.HasPrefix(x.Name, "auth.log") {
			guesses += strings.Count(s, "Failed password for ")
		}
		if strings.HasPrefix(x.Name, "syslog") && now.Sub(x.MTime) > 9*24*time.Hour {
			t.Errorf("%s was last written to on %v", x.Name, x.MTime)
		}
	}
	if guesses < 200 {
		t.Errorf("%d failed logins in the logs of a week", guesses)
	}
	b := read(t, f, "/var/log/btmp")
	fails := world.Failures(m, now)
	if len(b)%384 != 0 || len(b)/384 != len(fails) || !bytes.Contains([]byte(b), []byte(fails[0].From)) {
		t.Errorf("btmp has %d bytes for %d failures", len(b), len(fails))
	}
	if x := fails[0]; !strings.Contains(read(t, f, "/var/log/auth.log")+read(t, f, "/var/log/auth.log.1"), " from "+x.From+" port ") {
		t.Errorf("auth.log knows nothing of %+v", x)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestNodesOfCoins looks at the files and sockets of the nodes: a program of fifty megabytes is not one of thirty
// kilobytes, and no older than its release.
func TestNodesOfCoins(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{8545: "geth", 8332: "bitcoind", 8899: "solana", 18088: "xmrig"}})()
	m := machine("coins", "b300")
	f := view(t, m)
	for p, least := range map[string]int64{"/usr/local/bin/geth": 40e6, "/usr/local/bin/bitcoind": 10e6, "/usr/local/bin/agave-validator": 50e6, "/opt/xmrig/xmrig": 5e6} {
		st, err := f.Stat(p)
		if err != nil || st.Size < least || st.MTime.Before(time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	for port, is := range map[uint16]string{30303: "geth", 8551: "geth", 8333: "bitcoind", 8900: "agave-validator"} {
		if !slices.ContainsFunc(world.Sockets(m, nil), func(s world.Socket) bool { return s.Local.Port() == port && s.Proc == is }) {
			t.Errorf("%s does not listen on %d", is, port)
		}
	}
	if l, err := f.ReadDir("/raid/solana/accounts/run"); err != nil || len(l) < 100 {
		t.Errorf("the accounts of Solana: %d files, %v", len(l), err)
	}
}

// TestFilesNameWhatListens looks at the settings of clients: they name this machine for what it is seen to serve, also if
// somebody asked for its wallets before that was said, and another for what it does not.
func TestFilesNameWhatListens(t *testing.T) {
	m := machine("files that name", "b300")
	w := world.WalletsOf(m)
	defer world.Expose(world.Ports{TCP: map[uint16]string{8332: "bitcoind", 8899: "solana", 3002: "anythingllm", 6339: "qdrant", 8007: "mcp", 6274: "mcp-inspector"}})()
	f := view(t, m)
	read := func(p string) string { return string(must(f.ReadFile(p))) }
	if s := read(w.Home + "/.bitcoin/bitcoin.conf"); strings.Contains(s, "rpcconnect") {
		t.Errorf("the wallet's owner asks another machine for the node that runs here:\n%s", s)
	}
	if s := read(w.Home + "/.config/solana/cli/config.yml"); !strings.Contains(s, "http://127.0.0.1:8899") {
		t.Errorf("solana asks elsewhere:\n%s", s)
	}
	if s := read(world.AnythingHome(m) + "/server/.env"); !strings.Contains(s, "QDRANT_ENDPOINT='http://localhost:6339'") {
		t.Errorf("AnythingLLM looks for Qdrant elsewhere:\n%s", s)
	}
	s := read("/opt/mcp-inspector/mcp.json")
	if !strings.Contains(s, "http://"+m.PrivateIP.String()+":8007/mcp") || !strings.Contains(s, "@"+m.Story.Host("head")+":5432/") {
		t.Errorf("the servers of tools are not where they listen:\n%s", s)
	}
}

// TestTheDisplayLeavesItsTraces looks for what an X server that runs has on the disk.
func TestTheDisplayLeavesItsTraces(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{6000: "x11"}})()
	m := machine("display", "b300")
	f := view(t, m)
	ps := world.Processes(m, m.Boot.Add(time.Hour))
	i := slices.IndexFunc(ps, func(p shell.Process) bool { return world.Name(p) == "Xorg" })
	if b, err := f.ReadFile("/tmp/.X0-lock"); err != nil || i < 0 || strings.TrimSpace(string(b)) != strconv.Itoa(ps[i].PID) {
		t.Errorf("the lock of the display: %q %v", b, err)
	}
	if st, err := f.Stat("/tmp/.X11-unix/X0"); err != nil || st.Mode&fs.ModeSocket == 0 {
		t.Errorf("the socket of the display: %v %v", st, err)
	}
	if b, err := f.ReadFile("/var/log/Xorg.0.log"); err != nil || !strings.Contains(string(b), "Kernel command line: "+world.CmdLine(m)) || strings.Contains(string(b), "{") {
		t.Errorf("the log of the display: %.900s %v", b, err)
	}
	if _, err := f.Stat("/var/run/lightdm/root/:0"); err != nil {
		t.Error(err)
	}
}

// TestTheMemoryOfAllProcessesFits adds up what the processes have for themselves: a node of Solana has more than the
// rest of the machine, and free knows of it.
func TestTheMemoryOfAllProcessesFits(t *testing.T) {
	for _, ports := range []map[uint16]string{{22: "ssh"}, {8545: "geth"}, {8545: "geth", 8332: "bitcoind", 8899: "solana", 18088: "xmrig"}} {
		undo := world.Expose(world.Ports{TCP: ports})
		for _, model := range []string{"b200", "b300"} {
			m := machine("memory", model)
			x, own := telemetry.MemoryAt(m, now), int64(0)
			for _, p := range world.Processes(m, now) {
				own += p.RSS - p.Shared()
			}
			if own > x.Used() || own > x.Anon*5/4 {
				t.Errorf("%s with %v: the processes have %d KiB, free says %d used, and AnonPages is %d", model, ports, own, x.Used(), x.Anon)
			}
			if x.Free < 0 || x.Available < x.Free {
				t.Errorf("%s with %v: %+v", model, ports, x)
			}
		}
		undo()
	}
}
