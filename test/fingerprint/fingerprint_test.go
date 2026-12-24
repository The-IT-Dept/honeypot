// Package fingerprint asks what all installs have in common. A scanner that indexes the internet keeps titles, banners,
// bodies, certificates and catalogues; a string that every copy of the honeypot gives and no real product does is a
// search that finds them all.
package fingerprint

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	_ "github.com/the-it-dept/honeypot/internal/services"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// product.txt lists what belongs to real products, and so may be the same everywhere: a service (or *), a tab, and a
// regular expression for the whole string.
//
//go:embed product.txt
var productText string

// asks is what a scanner sends each service. A path is a GET request; anything else goes as it is, once the server has
// said what it says by itself. A service that is not here is asked for "/".
var asks = map[string][]string{
	"http":  {"/", "/robots.txt", "/sitemap.xml", "/login", "/api/v1", "/swagger.json", "/wp-login.php", "/remote/login", "/owa/auth/logon.aspx", "/.env", "/server-status", "/wp-json/", "/phpinfo.php", "/nothing-here"},
	"https": {"/", "/robots.txt", "/remote/login"},

	"ollama": {"/", "/api/tags", "/api/version", "/api/ps"}, "vllm": {"/v1/models", "/version", "/metrics", "/docs"}, "triton": {"/v2", "/metrics"}, "chroma": {"/api/v2/version", "/api/v2/tenants/default_tenant/databases/default_database/collections"},
	"mcp": {"/", "/sse"}, "litellm": {"/", "/v1/models", "/health/readiness"}, "openwebui": {"/", "/api/config", "/api/version"}, "jupyter": {"/", "/login", "/api", "/api/contents", "/api/kernels"}, "ray": {"/", "/api/version", "/api/jobs/", "/nodes?view=summary"},
	"comfyui": {"/", "/system_stats", "/queue", "/history"}, "langflow": {"/", "/api/v1/version", "/api/v1/flows/"}, "sdwebui": {"/", "/sdapi/v1/sd-models", "/config"}, "gradio": {"/", "/config"}, "mlflow": {"/", "/api/2.0/mlflow/experiments/search?max_results=100", "/version"},
	"n8n": {"/", "/rest/settings"}, "qdrant": {"/", "/collections"}, "dcgm-exporter": {"/", "/metrics"},

	"docker": {"/version", "/info", "/containers/json", "/images/json", "/networks", "/volumes"}, "registry": {"/v2/", "/v2/_catalog"}, "kube-apiserver": {"/version", "/api/v1/namespaces", "/api/v1/pods", "/api/v1/nodes", "/api/v1/secrets"},
	"kubelet": {"/pods", "/healthz"}, "etcd": {"/version", "/health", "/v2/keys/"}, "consul": {"/v1/agent/self", "/v1/catalog/services", "/v1/kv/?keys", "/v1/catalog/nodes"}, "nomad": {"/v1/agent/self", "/v1/jobs", "/v1/nodes"}, "vault": {"/v1/sys/health", "/v1/sys/seal-status", "/ui/"},
	"minio": {"/", "/minio/health/live"}, "portainer": {"/", "/api/status"}, "jenkins": {"/", "/login", "/api/json"}, "argocd": {"/", "/api/version", "/api/v1/applications"}, "elasticsearch": {"/", "/_cat/indices?v", "/_nodes", "/_search", "/_cluster/health"},
	"kibana": {"/", "/api/status"}, "prometheus": {"/", "/api/v1/targets", "/api/v1/status/buildinfo", "/metrics"}, "grafana": {"/", "/login", "/api/health"},
	"clickhouse": {"/", "/?query=SHOW%20DATABASES"}, "couchdb": {"/", "/_all_dbs"},

	"redis": {"INFO\r\n", "KEYS *\r\n"}, "memcached": {"stats\r\n", "stats items\r\n", "version\r\n", "lru_crawler metadump all\r\n"}, "zookeeper": {"stat", "envi", "mntr", "srvr"}, "rsync": {"@RSYNCD: 31.0\n\n"},
	"smtp": {"EHLO x\r\n"}, "pop3": {"CAPA\r\n"}, "imap": {"a CAPABILITY\r\n"}, "ftp": {"SYST\r\n"}, "telnet": {""}, "ssh": {""}, "irc": {"NICK abc\r\nUSER a a a a\r\nLIST\r\n"}, "finger": {"\r\n"}, "gopher": {"\r\n", "/about.txt\r\n", "/weather.txt\r\n"},
	"whois": {"example.org\r\n"}, "minecraft": {"\x0f\x00\xff\xff\xff\xff\x0f\x04host\x63\xdd\x01\x01\x00"}, "vnc": {"RFB 003.008\n"}, "mysql": {""}, "rtsp": {"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"}, "sip": {"OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/TCP a;branch=z9hG4bKx\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\n\r\n"},
	"mqtt": {"\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03abc\x82\x06\x00\x01\x00\x01#\x00"}, "s7comm": {"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"}, "modbus": {"\x00\x01\x00\x00\x00\x05\x01\x2b\x0e\x01\x00"},
	"bgp": {""}, "ldap": {"0\x25\x02\x01\x01c\x20\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectClass0\x00"}, "adb": {"CNXN\x00\x00\x00\x01\x00\x10\x00\x00\x07\x00\x00\x00\x32\x02\x00\x00\xbc\xb1\xa7\xb1host::\x00"},
}

func install(t *testing.T, seed, model string, age time.Duration) svc.Deps {
	t.Helper()
	bus := event.NewBus("test")
	t.Cleanup(bus.Close)
	now := time.Now()
	m := identity.New(identity.Seed(seed), model, netip.MustParseAddr("203.0.113.10"), now.Add(-age))
	return svc.Deps{Machine: m, Homes: vfs.NewHomes(world.Build(m, now), 16), Bus: bus, Quarantine: &quarantine.Store{}, TLS: &certs.SelfSigned{Default: m.FQDN()}, Log: slog.New(slog.DiscardHandler),
		Options: map[string]string{}, Access: access.New(access.Options{}), Budget: budget.New(budget.Options{})}
}

// installs are four that differ in the seed, the model and how long they have run.
func installs(t *testing.T) []svc.Deps {
	return []svc.Deps{install(t, "one", "b300", 50*time.Hour), install(t, "another", "b200", 700*time.Hour), install(t, "a third", "b300", 1900*time.Hour), install(t, "the last", "b200", 9*time.Hour)}
}

// real reads product.txt: it tells whether a real product, too, has the same text everywhere.
func real(t *testing.T) func(service, text string) bool {
	type rule struct {
		service string
		text    *regexp.Regexp
	}
	var rules []rule
	for l := range strings.Lines(productText) {
		if l = strings.TrimSuffix(l, "\n"); l == "" || l[0] == '#' {
			continue
		}
		s, re, ok := strings.Cut(l, "\t")
		if !ok {
			t.Fatalf("product.txt: %q has no tab", l)
		}
		rules = append(rules, rule{s, regexp.MustCompile(`^(?:` + re + `)$`)})
	}
	return func(service, text string) bool {
		return slices.ContainsFunc(rules, func(r rule) bool {
			return (r.service == "*" || r.service == service) && r.text.MatchString(text)
		})
	}
}

// TestInstallsShareNothing collects what each service of a few installs says, and lists what is the same in all: two
// may well pick the same word of a dozen, but four do not.
func TestInstallsShareNothing(t *testing.T) {
	all, known := installs(t), real(t)

	var mu sync.Mutex
	shared := map[string][]string{}
	var wg sync.WaitGroup
	busy := make(chan struct{}, 8)
	for _, name := range svc.Names() {
		wg.Go(func() {
			busy <- struct{}{}
			defer func() { <-busy }()
			in := map[string]int{}
			for _, d := range all {
				for s := range said(t, name, d) {
					in[s]++
				}
			}
			var same []string
			for s, n := range in {
				if n == len(all) && !known(name, s) {
					same = append(same, s)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if slices.Sort(same); len(same) > 0 {
				shared[name] = same
			}
		})
	}
	wg.Wait()
	n := 0
	for _, name := range slices.Sorted(maps.Keys(shared)) {
		n += len(shared[name])
		t.Logf("%s: %d\n    %q", name, len(shared[name]), shared[name])
	}
	if n > 0 {
		t.Errorf("%d strings of %d services are the same in every install, and are not listed as a product's own", n, len(shared))
	}
}

// said is every string that a scanner would keep of a service.
func said(t *testing.T, name string, d svc.Deps) map[string]bool {
	f, _ := svc.Lookup(name)
	x, err := f(d)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return nil
	}
	s, ok := x.(svc.Service)
	if !ok { // a datagram's answer is no longer than its question, so there is little to keep
		return nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Error(err)
		return nil
	}
	run := &svc.Runner{Bus: d.Bus, Limits: svc.DefaultLimits}
	go func() { _ = run.Serve(t.Context(), name, l, s) }() // until the test ends: some answers never do
	out := map[string]bool{}
	questions := asks[name]
	if questions == nil {
		questions = []string{"/"}
	}
	for _, q := range questions {
		ask(t, name, l.Addr().String(), q, out)
	}
	return out
}

func ask(t *testing.T, name, addr, q string, out map[string]bool) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if strings.HasPrefix(q, "/") {
		if name == "https" || name == "kube-apiserver" || name == "kubelet" {
			x := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // our own server
			if x.HandshakeContext(context.Background()) != nil {
				return
			}
			crt := x.ConnectionState().PeerCertificates[0]
			out["certificate subject "+crt.Subject.String()], out["certificate issuer "+crt.Issuer.String()] = true, true
			c = x
		}
		_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: 203.0.113.10\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", q)
		r, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		_ = r.Body.Close()
		for k, v := range r.Header {
			if k != "Date" && k != "Content-Length" && k != "Expires" {
				out[k+": "+strings.Join(v, ", ")] = true
			}
		}
		if len(body) > 0 {
			keep(body, out)
		}
		return
	}
	listen := func(d time.Duration) []byte {
		var b []byte
		buf := make([]byte, 32<<10)
		for {
			_ = c.SetReadDeadline(time.Now().Add(d))
			n, err := c.Read(buf)
			if b = append(b, buf[:n]...); err != nil || len(b) > 1<<20 {
				return b
			}
		}
	}
	b := listen(300 * time.Millisecond)
	if _, err := io.WriteString(c, q); err == nil {
		b = append(append(b, '\n'), listen(700*time.Millisecond)...)
	}
	keep(b, out)
}

var (
	script = regexp.MustCompile(`(?is)<(script|style)\b.*?</(script|style)>`)
	tag    = regexp.MustCompile(`(?s)<[^>]*>`)
	json1  = regexp.MustCompile(`(?s)\{.*\}`)
)

// keep takes a body apart into the strings that could be searched for.
func keep(body []byte, out map[string]bool) {
	var v any
	if json.Unmarshal(body, &v) == nil {
		leaves("", v, out)
		return
	}
	if bytes.Contains(bytes.ToLower(body[:min(len(body), 2048)]), []byte("<html")) || bytes.Contains(body[:min(len(body), 2048)], []byte("<!")) {
		text := script.ReplaceAllString(string(body), "\n")
		for _, l := range strings.Split(tag.ReplaceAllString(text, "\n"), "\n") {
			if l = strings.TrimSpace(html.UnescapeString(l)); len(l) > 3 {
				out[l] = true
			}
		}
		return
	}
	if j := json1.Find(body); j != nil && json.Unmarshal(j, &v) == nil { // in a frame, as Minecraft's
		leaves("", v, out)
		return
	}
	for _, l := range strings.FieldsFunc(string(body), func(r rune) bool { return r < ' ' || r == 0xfffd || r == 0x7f }) {
		if l = strings.TrimSpace(l); len(l) > 3 {
			out[l] = true
		}
	}
}

func leaves(at string, v any, out map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			leaves(at+"."+k, x, out)
		}
	case []any:
		for _, x := range v {
			leaves(at, x, out)
		}
	case string:
		if at, err := time.Parse(time.RFC3339, v); err == nil && time.Since(at).Abs() < time.Hour {
			return
		}
		if len(v) > 3 {
			out[at+"="+v] = true
		}
	case float64:
		if n := float64(time.Now().Unix()); max(v, n)-min(v, n) < 3600 || max(v, 1000*n)-min(v, 1000*n) < 3.6e6 { // the time of day is the same everywhere
			return
		}
		if v > 99 || v != float64(int64(v)) {
			out[fmt.Sprintf("%s=%v", at, v)] = true
		}
	}
}

// looks is what somebody who got in runs to see where he is. What it prints is searched for as well: people paste it, and
// honeypots are told by a number that is always the same.
var looks = []string{
	"cat /proc/meminfo; cat /proc/stat | tail -n 9; cat /proc/loadavg /proc/uptime /proc/vmstat /proc/sys/kernel/random/boot_id", "ps axo pid,rss,time,args", "ip addr; cat /proc/net/dev", "df -k; cat /proc/diskstats /proc/interrupts", "ls -laR /root /home /opt /etc/cron.d /raid/ckpt /raid/datasets",
	"cat /root/.bash_history /home/*/.bash_history; crontab -l; cat /etc/hosts /etc/passwd /etc/machine-id", "find / -xdev -name '*.sh' -not -path '/usr/*' | head -n 200; cat /root/*.sh /root/*.txt", "docker ps -a; docker images; docker inspect $(docker ps -q)", "nvidia-smi; nvidia-smi -q | head -n 300; squeue; sinfo", "tail -n 60 /var/log/syslog /var/log/auth.log; dmesg | tail -n 200; last; journalctl -n 100",
	"env; cat /proc/self/status /proc/1/status; id; uname -a", "free -b; vmstat; iostat; netstat -s; cat /proc/net/snmp /proc/softirqs /proc/buddyinfo; ulimit -a; sysctl -a", "lscpu; dmidecode; lspci",
}

// number is one that no two machines share by accident.
var number = regexp.MustCompile(`\b(?:[0-9]{5,}|[0-9]+\.[0-9]{3,}|[0-9a-f]{12,}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b`)

// inside runs a line as root of an install.
func inside(t *testing.T, i int, d svc.Deps, line string) string {
	var out bytes.Buffer
	sess := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(100 + i), 7}), uint16(40000+i)), 22)
	shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard}).Run(t.Context(), line)
	return out.String()
}

// A script that wants to know whether it is in a honeypot looks for the files of the copy its author was in.
func TestInstallsShareNoPaths(t *testing.T) {
	all, known := installs(t), real(t)
	in := map[string]int{}
	for i, d := range all {
		for l := range strings.Lines(inside(t, i, d, "find /opt /home /root /raid /srv /mnt /media /data /etc/cron.d /var/spool/cron /usr/local")) {
			in[strings.TrimSpace(l)]++
		}
	}
	for _, p := range slices.Sorted(maps.Keys(in)) {
		if in[p] == len(all) && !known("path", p) {
			t.Errorf("every install has %s", p)
		}
	}
}

func TestInstallsShareNoNumbersInside(t *testing.T) {
	all, known := installs(t), real(t)
	for _, line := range looks {
		in, where := map[string]int{}, map[string]string{}
		for i, d := range all {
			mine := map[string]string{}
			for l := range strings.Lines(inside(t, i, d, line)) {
				for _, n := range number.FindAllString(l, -1) {
					if len(n) == 17 && n[2] == ':' {
						n = n[:8] // whose adapter it is, which two machines may share, but not a made-up one
					}
					mine[n] = strings.TrimSpace(l)
				}
			}
			for n, l := range mine {
				in[n]++
				where[n] = l
			}
		}
		for _, n := range slices.Sorted(maps.Keys(in)) {
			if in[n] == len(all) && !known("inside", n) {
				t.Errorf("%s: every install shows %s in %.150s", line[:min(len(line), 20)], n, where[n])
			}
		}
	}
}
