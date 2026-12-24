package world_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/shell"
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
	for _, p := range []string{"nginx", "redis-server", "mysql-server-8.0", "postgresql-16", "grafana", "vault"} {
		if !strings.Contains(status, "Package: "+p+"\n") {
			t.Errorf("no package %s", p)
		}
	}
	for p, want := range map[string]string{"/etc/redis/redis.conf": "port 30", "/etc/postgresql/16/main/pg_hba.conf": "scram-sha-256", "/etc/mysql/mysql.conf.d/mysqld.cnf": "0.0.0.0", "/etc/mosquitto/mosquitto.conf": "listener 1883 0.0.0.0", //nolint:misspell // the broker
		"/var/lib/jenkins/config.xml": "<hudson>", "/etc/nginx/sites-available/default": "listen 30", "/etc/iptables/rules.v4": "--dports 111,9100"} {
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
		if x.Mode.IsDir() || slices.Contains([]string{"wtmp", "btmp", "lastlog", "faillog", "ubuntu-advantage.log"}, x.Name) {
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
