// Package fingerprint asks what all installs have in common. A scanner that indexes the internet keeps titles, banners,
// bodies, certificates and catalogues; a string that every copy of the honeypot gives and no real product does is a
// search that finds them all.
package fingerprint

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"image/png"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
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
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// product.txt lists what belongs to real products, and so may be the same everywhere: a service (or *), a tab, and a
// regular expression for the whole string.
//
//go:embed product.txt
var productText string

// names stands for the web server when it is asked by a name that another program answers to.
const names = "http by name"

// asks is what a scanner sends each service. A path is a GET request; anything else goes as it is, once the server has
// said what it says by itself. A service that is not here is asked for "/".
var asks = map[string][]string{
	"http":  {"/", "/robots.txt", "/llms.txt", "/sitemap.xml", "/login", "/api/v1", "/swagger.json", "/wp-login.php", "/remote/login", "/owa/auth/logon.aspx", "/.env", "/server-status", "/wp-json/", "/phpinfo.php", "/nothing-here", "/favicon.ico"},
	"https": {"/", "/robots.txt", "/remote/login", "/favicon.ico"},
	names: {of("whm", "/"), of("whm", "/json-api/version"), of("cpanel", "/"), of("webmail", "/"), of("gitlab", "/users/sign_in"), of("gitlab", "/explore"), of("gitlab", "/no/such"), of("wiki", "/login.action"), of("wiki", "/none"), of("jira", "/login.jsp"), of("jira", "/none"),
		of("sso", "/realms/master"), of("sso", "/realms/master/protocol/openid-connect/auth?client_id=account"), of("sso", "/admin/"), of("cloud", "/index.php/login"), of("cloud", "/status.php"), of("owncloud", "/index.php/login"), of("zabbix", "/"), of("zabbix", "/zabbix.php"),
		of("phpmyadmin", "/"), of("adminer", "/"), of("vpn", "/"), of("vpn", "/dana-na/auth/url_default/welcome.cgi"), of("vpn", "/vpn/index.html"), of("vpn", "/global-protect/login.esp"),
		of("whm", "/favicon.ico"), of("cpanel", "/favicon.ico"), of("webmail", "/favicon.ico"), of("gitlab", "/favicon.ico"), of("wiki", "/favicon.ico"), of("jira", "/favicon.ico"), of("sso", "/favicon.ico"), of("cloud", "/favicon.ico"), of("zabbix", "/favicon.ico"), of("phpmyadmin", "/favicon.ico"), of("adminer", "/favicon.ico"),
		of("webmail", "/skins/elastic/styles/styles.min.css"), of("gitlab", "/assets/application.css"), of("adminer", "/?file=default.css")},

	"ollama": {"/", "/api/tags", "/api/version", "/api/ps", post("/api/generate", `{"model":"{model}","prompt":"Say hello.","stream":false}`)}, "vllm": {"/v1/models", "/version", "/metrics", "/docs", post("/tokenize", `{"prompt":"hello world, 1234567 times over"}`), post("/v1/completions", `{"model":"{model}","prompt":"The sky","max_tokens":20}`)}, "triton": {"/v2", "/metrics"}, "chroma": {"/api/v2/version", "/api/v2/tenants/default_tenant/databases/default_database/collections"},
	"mcp": {"/", "/sse", post("/", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), post("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)}, "litellm": {"/", "/v1/models", "/health/readiness", "GET /v1/models HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer sk-1\r\nConnection: close\r\n\r\n"}, "openwebui": {"/", "/api/config", "/api/version"}, "jupyter": {"/", "/login", "/api", "/api/contents", "/api/kernels"}, "ray": {"/", "/api/version", "/api/jobs/", "/nodes?view=summary"},
	"comfyui": {"/", "/system_stats", "/queue", "/history"}, "langflow": {"/", "/api/v1/version", "/api/v1/flows/"}, "sdwebui": {"/", "/sdapi/v1/sd-models", "/config", post("/sdapi/v1/txt2img", `{"prompt":"a cat","steps":1,"seed":1}`)}, "gradio": {"/", "/config"}, "mlflow": {"/", "/api/2.0/mlflow/experiments/search?max_results=100", "/version"},
	"n8n": {"/", "/rest/settings"}, "qdrant": {"/", "/collections"}, "flowise": {"/", "/api/v1/version", "/api/v1/settings", "/api/v1/chatflows"}, "anythingllm": {"/", "/api/setup-complete", "/api/system/multi-user-mode", "/api/utils/metrics", "/api/workspaces"}, "marimo": {"/", "/auth/login", "/health", "/api/version"},
	"openclaw": {"/", "/__openclaw/control-ui-config.json"}, "mcp-inspector": {"/", "/health", "/config"}, "mcp-inspector-ui": {"/"}, "sglang": {"/v1/models", "/get_model_info", "/get_server_info", "/metrics"}, "lmdeploy": {"/", "/v1/models", "/openapi.json"}, "crawl4ai": {"/", "/playground/", "/health", "/openapi.json"}, "kestra": {"/ui/", "/api/v1/configs", "/api/v1/main/flows/search", "/api/v1/main/flows/x/configs"}, "dcgm-exporter": {"/", "/metrics"},

	"docker": {"/version", "/info", "/containers/json", "/containers/json?all=1", "/images/json", "/networks", "/volumes"}, "registry": {"/v2/", "/v2/_catalog"}, "kube-apiserver": {"/version", "/api/v1/namespaces", "/api/v1/pods", "/api/v1/nodes", "/api/v1/secrets"},
	"geth":              {"/", "/x", post("/", `[{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion"},{"jsonrpc":"2.0","id":2,"method":"admin_nodeInfo"},{"jsonrpc":"2.0","id":4,"method":"eth_accounts"},{"jsonrpc":"2.0","id":5,"method":"personal_listWallets"},{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":[]},{"jsonrpc":"2.0","id":8,"method":"eth_nothing"}]`), post("/", `{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}`)},
	"bitcoind":          {"/", "/x", post("/", `{"method":"getblockcount","id":1}`), signed("/", `[{"method":"getwalletinfo","id":1},{"method":"getblockchaininfo","id":2},{"method":"getnetworkinfo","id":3},{"method":"listunspent","id":4},{"method":"getmempoolinfo","id":5}]`, "Basic cm9vdDpyb290")},
	"solana":            {"/", "/health", post("/", `[{"jsonrpc":"2.0","id":1,"method":"getVersion"},{"jsonrpc":"2.0","id":2,"method":"getIdentity"},{"jsonrpc":"2.0","id":3,"method":"getEpochInfo"},{"jsonrpc":"2.0","id":4,"method":"getLatestBlockhash"},{"jsonrpc":"2.0","id":5,"method":"getBalance"},{"jsonrpc":"2.0","id":6,"method":"nothing"}]`)},
	"monero-wallet-rpc": {"/", post("/json_rpc", `{"jsonrpc":"2.0","id":"0","method":"get_balance"}`), post("/json_rpc", `{"jsonrpc":"2.0","id":"0","method":"get_accounts"}`)},
	"xmrig":             {"/", "/1/summary", "GET /1/config HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x\r\n\r\n", "GET /2/summary HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x\r\n\r\n"},
	"kubelet":           {"/pods", "/healthz"}, "etcd": {"/version", "/health", "/v2/keys/"}, "consul": {"/v1/agent/self", "/v1/catalog/services", "/v1/kv/?keys", "/v1/catalog/nodes"}, "nomad": {"/v1/agent/self", "/v1/jobs", "/v1/nodes"}, "vault": {"/v1/sys/health", "/v1/sys/seal-status", "/ui/"},
	"minio": {"/", "/minio/health/live"}, "portainer": {"/", "/api/status"}, "jenkins": {"/", "/login", "/api/json"}, "argocd": {"/", "/api/version", "/api/v1/applications"}, "argo-workflows": {"/", "/api/v1/version", "/api/v1/info", "/api/v1/userinfo", "/api/v1/workflows/argo", "/api/v1/workflows/argo/x"},
	"ingress-nginx": {"/", post("/", `{"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1","request":{"uid":"1","kind":{"group":"networking.k8s.io","version":"v1","kind":"Ingress"},"object":{"metadata":{"name":"x"}}}}`)}, "elasticsearch": {"/", "/_cat/indices?v", "/_nodes", "/_search", "/_cluster/health", "/_cluster/state"},
	"kibana": {"/", "/api/status"}, "prometheus": {"/", "/api/v1/targets", "/api/v1/status/buildinfo", "/metrics"}, "grafana": {"/", "/login", "/api/health"},
	"clickhouse": {"/", "/?query=SHOW%20DATABASES"}, "couchdb": {"/", "/_all_dbs"},

	"redis": {"INFO\r\n", "KEYS *\r\n"}, "memcached": {"stats\r\n", "stats items\r\n", "version\r\n", "lru_crawler metadump all\r\n"}, "zookeeper": {"stat", "envi", "mntr", "srvr"}, "rsync": {"@RSYNCD: 31.0\n\n"},
	"smtp": {"EHLO x\r\n"}, "pop3": {"CAPA\r\n"}, "imap": {"a CAPABILITY\r\n"}, "ftp": {"SYST\r\n"}, "telnet": {""}, "ssh": {""}, "irc": {"NICK abc\r\nUSER a a a a\r\nLIST\r\n"}, "finger": {"\r\n"}, "gopher": {"\r\n", "/about.txt\r\n", "/weather.txt\r\n"},
	"whois": {"example.org\r\n"}, "minecraft": {"\x0f\x00\xff\xff\xff\xff\x0f\x04host\x63\xdd\x01\x01\x00"}, "vnc": {"RFB 003.008\n"}, "mysql": {""}, "rtsp": {"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"}, "sip": {"OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/TCP a;branch=z9hG4bKx\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\n\r\n"},
	"mqtt": {"\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03abc\x82\x06\x00\x01\x00\x01#\x00"}, "s7comm": {"\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"}, "modbus": {"\x00\x01\x00\x00\x00\x05\x01\x2b\x0e\x01\x00"},
	"bgp": {""}, "ldap": {"0\x25\x02\x01\x01c\x20\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectClass0\x00"}, "adb": {"CNXN\x00\x00\x00\x01\x00\x10\x00\x00\x07\x00\x00\x00\x32\x02\x00\x00\xbc\xb1\xa7\xb1host::\x00"},
}

// of asks a web server for a path by a name, which chooses what answers.
func of(name, path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + name + ".example.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
}

// post is a request with a body. {model} in it is the first model that the server lists.
func post(path, body string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: 203.0.113.10\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n" + body
}

// signed is post with a login.
func signed(path, body, login string) string {
	return strings.Replace(post(path, body), "Accept:", "Authorization: "+login+"\r\nAccept:", 1)
}

// filled puts into a request what is only known when it is sent.
func filled(name string, d svc.Deps, q string) string {
	head, body, ok := strings.Cut(q, "\r\n\r\n")
	if !ok || !strings.HasPrefix(q, "POST ") {
		return q
	}
	model := telemetry.JobOf(d.Machine).Model
	if model = path.Base(model); name == "ollama" {
		model = world.OllamaModels(d.Machine)[0].Name
	}
	body = strings.Replace(body, "{model}", model, 1)
	return strings.Replace(head, "{length}", strconv.Itoa(len(body)), 1) + "\r\n\r\n" + body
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
	for _, name := range append(svc.Names(), names) {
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
	addr := serve(t, name, d)
	if addr == "" {
		return nil
	}
	out := map[string]bool{}
	questions := asks[name]
	if questions == nil {
		questions = []string{"/"}
	}
	for _, q := range questions {
		ask(t, name, addr, filled(name, d, q), out)
	}
	return out
}

// serve starts a service until the test ends, for some answers never do. A datagram's answer is no longer than its
// question, so there is little to keep of those, and no address.
func serve(t *testing.T, name string, d svc.Deps) (addr string) {
	name = strings.TrimSuffix(name, " by name")
	f, _ := svc.Lookup(name)
	x, err := f(d)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return ""
	}
	s, ok := x.(svc.Service)
	if !ok {
		return ""
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Error(err)
		return ""
	}
	run := &svc.Runner{Bus: d.Bus, Limits: svc.DefaultLimits, Seed: d.Machine.Seed}
	go func() { _ = run.Serve(t.Context(), name, l, s) }()
	return l.Addr().String()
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
		if name == "https" || name == "kube-apiserver" || name == "kubelet" || name == "ingress-nginx" {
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
		if len(body) > 0 && !picture(body, out) {
			keep(body, out)
		}
		return
	}
	b := listen(c, 300*time.Millisecond)
	if _, err := io.WriteString(c, q); err == nil {
		b = append(append(b, '\n'), listen(c, 700*time.Millisecond)...)
	}
	keep(b, out)
}

// picture notes an image by its bytes and by its drawing: which points of it are not clear, whatever their colour.
func picture(body []byte, out map[string]bool) bool {
	at := bytes.Index(body[:min(len(body), 4096)], []byte("\x89PNG"))
	if at < 0 {
		if bytes.HasPrefix(body, []byte("\x00\x00\x01\x00")) {
			out[fmt.Sprintf("picture %x", sha256.Sum256(body))] = true
			return true
		}
		return false
	}
	out[fmt.Sprintf("picture %x", sha256.Sum256(body))] = true
	if m, err := png.Decode(bytes.NewReader(body[at:])); err == nil {
		h := sha256.New()
		b := m.Bounds()
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				_, _, _, a := m.At(x, y).RGBA()
				_, _ = h.Write([]byte{byte(a >> 15)})
			}
		}
		out[fmt.Sprintf("drawing %x", h.Sum(nil))] = true
	}
	return true
}

// listen reads until nothing has come for a while.
func listen(c net.Conn, d time.Duration) []byte {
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
		for _, l := range append(script.FindAllString(string(body), -1), tag.FindAllString(string(body), -1)...) {
			if len(l) > 40 {
				out[l] = true
			}
		}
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
		if v, err := strconv.ParseFloat(l[strings.LastIndexByte(l, ' ')+1:], 64); err == nil && recent(v) {
			continue
		}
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
		if len(v) > 2000 { // of an image, or the like
			v = fmt.Sprintf("%x", sha256.Sum256([]byte(v)))
		}
		if at, err := time.Parse(time.RFC3339, v); err == nil && time.Since(at).Abs() < time.Hour {
			return
		}
		if len(v) > 3 {
			out[at+"="+v] = true
		}
	case float64:
		if recent(v) {
			return
		}
		if v > 99 || v != float64(int64(v)) {
			out[fmt.Sprintf("%s=%v", at, v)] = true
		}
	}
}

// recent reports whether a number is the time of day, in seconds or thousandths, give or take what a database puts in a
// block: that is the same everywhere.
func recent(v float64) bool {
	n := float64(time.Now().Unix())
	return math.Abs(v-n) < 4*3600 || math.Abs(v-1000*n) < 4*3.6e6
}

// looks is what somebody who got in runs to see where he is. What it prints is searched for as well: people paste it, and
// honeypots are told by a number that is always the same.
var looks = []string{
	"cat /proc/meminfo; cat /proc/stat | tail -n 9; cat /proc/loadavg /proc/uptime /proc/vmstat /proc/sys/kernel/random/boot_id", "ps axo pid,rss,time,args", "ip addr; cat /proc/net/dev", "df -k; cat /proc/diskstats /proc/interrupts", "ls -laR /root /home /opt /etc/cron.d /raid/ckpt /raid/datasets",
	"cat /root/.bash_history /home/*/.bash_history; crontab -l; cat /etc/hosts /etc/passwd /etc/machine-id", "find / -xdev -name '*.sh' -not -path '/usr/*' | head -n 200; cat /root/*.sh /root/*.txt", "docker ps -a; docker images; docker inspect $(docker ps -q)", "nvidia-smi; nvidia-smi -q | head -n 300; squeue; sinfo", "tail -n 60 /var/log/syslog /var/log/auth.log; dmesg | tail -n 200; last; journalctl -n 100",
	"env; cat /proc/self/status /proc/1/status; id; uname -a", "free -b; vmstat; iostat; netstat -s; cat /proc/net/snmp /proc/softirqs /proc/buddyinfo; ulimit -a; sysctl -a", "lscpu; dmidecode; lspci", "find / -xdev -name AGENTS.md -exec cat {} \\;; cat /etc/motd",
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
