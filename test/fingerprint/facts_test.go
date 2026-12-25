package fingerprint

import (
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// facts are what a service says of itself, as a pattern whose group is the fact, and the ways to ask the machine for the
// same: each line must print it.
var facts = map[string][]struct {
	says string
	asks []string
}{
	"redis":      {{`redis_version:(\S+)`, []string{"redis-server --version", "redis-cli --version", "dpkg -l redis-server", "dpkg -l redis-tools"}}},
	"docker":     {{`\.Components\.Version=v([0-9.]+)`, []string{"containerd --version", "docker version", "dpkg -l containerd.io"}}, {`\.ServerVersion=(\S+)`, []string{"docker --version", "dpkg -l docker-ce"}}},
	"http":       {{`Server: nginx/([0-9.]+)`, []string{"nginx -v 2>&1", "dpkg -l nginx"}}},
	"ssh":        {{`OpenSSH_(9\S+)`, []string{"ssh -V 2>&1", "sshd -V 2>&1", "dpkg -l openssh-server"}}},
	"couchdb":    {{`\.version=(\S+)`, []string{"dpkg -l couchdb"}}, {`\.uuid=(\S+)`, []string{"cat /opt/couchdb/etc/local.ini"}}},
	"zookeeper":  {{`zookeeper\.version=([0-9.]+)`, []string{"ls /opt/zookeeper/lib"}}, {`java\.version=(\S+)`, []string{"java --version", "dpkg -l openjdk-21-jre-headless"}}},
	"irc":        {{`ngircd-([0-9.]+)`, []string{"ngircd --version", "dpkg -l ngircd"}}, {`:(\S+) 001 abc`, []string{"cat /etc/ngircd/ngircd.conf"}}},
	"http-proxy": {{`squid/([0-9.]+)`, []string{"squid -v", "dpkg -l squid"}}},
	"mysql":      {{`(8\.0\.[0-9]+-0ubuntu[0-9.]+)`, []string{"mysqld --version", "mysql --version", "dpkg -l mysql-server-8.0"}}},
	"memcached":  {{`VERSION ([0-9.]+)`, []string{"memcached --version", "dpkg -l memcached"}}},
	"ftp":        {{`vsFTPd ([0-9.]+)`, []string{"vsftpd -v 0>&1", "dpkg -l vsftpd"}}},
	"grafana":    {{`\.version=(\S+)`, []string{"grafana-server -v", "dpkg -l grafana"}}},
	"prometheus": {{`\.data\.version=(\S+)`, []string{"prometheus --version 2>&1"}}},
	"consul":     {{`\.Config\.Version=(\S+)`, []string{"consul version", "dpkg -l consul"}}},
	"vault":      {{`\.version=(\S+)`, []string{"vault version", "dpkg -l vault"}}},
	"etcd":       {{`\.etcdserver=(\S+)`, []string{"etcd --version"}}},
	"litellm":    {{`\.data\.id=(\S+)`, []string{"cat /opt/litellm/config.yaml"}}},
	"ollama":     {{`\.version=(\S+)`, []string{"ollama --version"}}},
	"sip":        {{`Asterisk PBX (\S+)`, []string{"asterisk -V", "dpkg -l asterisk"}}},
}

// TestEachFactHasOneValue puts every service on a machine and compares what it says with what lies there: a banner of
// one release over the binary of another is what somebody who got in looks for first.
func TestEachFactHasOneValue(t *testing.T) {
	ports := world.Ports{TCP: map[uint16]string{22: "ssh"}, UDP: map[uint16]string{53: "dns", 161: "snmp"}}
	for i, n := range svc.Names() {
		if facts[n] != nil && n != "ssh" {
			ports.TCP[uint16(20000+i)] = n
		}
	}
	defer world.Expose(ports)()
	for i, seed := range []string{"facts", "more facts"} {
		d := install(t, seed, "b300", 80*time.Hour)
		heard := map[string]string{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for name := range facts {
			wg.Go(func() {
				text := strings.Join(slices.Sorted(maps.Keys(said(t, name, d))), "\n")
				mu.Lock()
				defer mu.Unlock()
				heard[name] = text
			})
		}
		wg.Wait()
		for name, l := range facts {
			text := heard[name]
			for _, f := range l {
				found := regexp.MustCompile(f.says).FindAllStringSubmatch(text, -1)
				if len(found) == 0 {
					t.Errorf("%s never says %s:\n%.2000s", name, f.says, text)
					continue
				}
				for _, line := range f.asks {
					out := inside(t, i, d, line+"; true")
					if !slices.ContainsFunc(found, func(m []string) bool { return m[1] != "" && strings.Contains(out, strings.TrimSuffix(m[1], ".")) }) {
						t.Errorf("%s says %q, but %s: %.300q", name, found[0][0], line, out)
					}
				}
			}
		}
		for oid, line := range map[string]string{"1.3.6.1.2.1.1.4.0": "grep sysContact /etc/snmp/snmpd.conf", "1.3.6.1.2.1.1.6.0": "grep sysLocation /etc/snmp/snmpd.conf"} {
			f, _ := svc.Lookup("snmp")
			x, err := f(d)
			if err != nil {
				t.Fatal(err)
			}
			says := string(packet(t, x, d, get(oid)))
			want := strings.Fields(inside(t, i, d, line))
			if len(want) != 2 || !strings.Contains(says, want[1]) {
				t.Errorf("SNMP gives %q for %s, and %s %q", says, oid, line, want)
			}
		}
		q := new(dns.Msg)
		q.SetQuestion("version.bind.", dns.TypeTXT)
		q.Question[0].Qclass = dns.ClassCHAOS
		c := dns.Client{Net: "tcp"} // a stranger's datagram gets no answer to this
		a, _, err := c.Exchange(q, serve(t, "dns", d))
		if err != nil || len(a.Answer) != 1 {
			t.Fatalf("version.bind: %v %v", a, err)
		}
		v := a.Answer[0].(*dns.TXT).Txt[0]
		if out := inside(t, i, d, "named -v; dig -v 2>&1; dpkg -l bind9 bind9-dnsutils"); strings.Count(out, strings.TrimSuffix(v, "-Ubuntu")) != 4 {
			t.Errorf("the name server is %s, but the machine has %s", v, out)
		}
	}
}

// packet asks a service for datagrams one thing.
func packet(t *testing.T, x any, d svc.Deps, q []byte) []byte {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	run := &svc.Runner{Bus: d.Bus, Limits: svc.DefaultLimits}
	go func() { _ = run.ServePacket(t.Context(), "facts", c, x.(svc.PacketService)) }()
	u, err := net.Dial("udp", c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_, _ = u.Write(q)
	_ = u.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 2048)
	n, _ := u.Read(b)
	return b[:n]
}

// get is an SNMP question for one value whose parts are all below 128. It is longer than it need be, for an answer may not
// be longer than the question.
func get(oid string) []byte {
	tlv := func(tag byte, v ...[]byte) []byte {
		b := slices.Concat(v...)
		return append([]byte{tag, byte(len(b))}, b...)
	}
	id := []byte{0x2b}
	for _, p := range strings.Split(oid, ".")[2:] {
		n := 0
		for _, r := range p {
			n = n*10 + int(r-'0')
		}
		id = append(id, byte(n))
	}
	n := func(v byte) []byte { return tlv(2, []byte{v}) }
	return tlv(0x30, n(1), tlv(4, []byte("public")), tlv(0xa0, n(7), n(0), n(0), tlv(0x30, tlv(0x30, tlv(6, id), tlv(4, make([]byte, 40))))))
}
