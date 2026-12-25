package sys

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// socketAt finds what listens on a port of this machine at one of its addresses.
func socketAt(p *shell.Proc, a netip.Addr, port int, udp bool) (s world.Socket, ok bool) {
	l := listening(p)
	if outerAddr(p, a) {
		l = sockets(p)
	}
	for _, x := range l {
		l := x.Local.Addr()
		if int(x.Local.Port()) != port || x.UDP != udp || a.Is4() != l.Is4() && !x.V6Any {
			continue
		}
		if l == a || l.IsUnspecified() || a.IsUnspecified() {
			return x, true
		}
	}
	return s, false
}

// join connects to a port of this machine or a neighbour, in memory: to the service that the network reaches there, or to one of the
// machine's own programs that the network cannot reach.
func join(ctx context.Context, p *shell.Proc, a netip.Addr, port int) (net.Conn, netErr) {
	if locate(p, a) == neighbour {
		return joinPeer(ctx, p, a, port)
	} else if locate(p, a) == outside {
		return joinFar(ctx, p, a, port)
	}
	if c, ok := p.Call(uint16(port), "", net.Pipe); ok && !outerAddr(p, a) {
		return c, fine
	}
	s, ok := socketAt(p, a, port, false)
	if !ok || p.Sess == nil {
		return nil, refused
	}
	n := uint16(port)
	served, _ := svc.Listening(p.Deps.Bus)
	name := served[n]
	if onNode(p) { // what the bus knows listens on another machine
		if name, x := kube(box.Outside(p.Deps), port); x != nil {
			c, err := svc.JoinLocal(ctx, p.Sess, n, name, x)
			return c, pick(err == nil, fine, refused)
		}
		name = ""
	}
	if apart(p) != nil && !outerAddr(p, a) { // the bus knows of the machine's
		name = ""
		own := world.ServingOf(p.Deps.Machine).Model
		if strings.Contains(firstArgs(p, s.PID), "vllm serve "+own) { // another model than the machine's own server has
			c, err := svc.JoinLocal(ctx, p.Sess, n, "vllm", httpd{p, func(p *shell.Proc, path string) reply {
				r := reply{code: 200, ctype: "application/json", server: "uvicorn"}
				switch path {
				case "/health", "/ping":
				case "/version":
					r.body = []byte(`{"version":"` + p.Deps.Machine.Versions.VLLM + `"}`)
				case "/v1/models":
					r.body = []byte(fmt.Sprintf(`{"object":"list","data":[{"id":%q,"object":"model","created":%d,"owned_by":"vllm","root":%[1]q,"parent":null,"max_model_len":8192,"permission":[]}]}`, own, p.Now().Unix()))
				default:
					r.code, r.body = 404, []byte(`{"detail":"Not Found"}`)
				}
				return r
			}})
			return c, pick(err == nil, fine, refused)
		}
		for _, k := range [][2]string{{"vllm", "vllm"}, {"redis", "redis"}, {"ollama", "ollama"}, {"mysql", "mysql"}, {"postgres", "postgres"}, {"argo server", "argo-workflows"}, {"nginx-ingress-controller", "ingress-nginx"}} {
			if k[1] == "ingress-nginx" && port != 8443 {
				continue
			}
			if f, ok := svc.Lookup(k[1]); ok && strings.HasPrefix(firstArgs(p, s.PID), k[0]) {
				d := box.Outside(p.Deps)
				d.Options = nil
				if made, err := f(d); err == nil {
					if x, ok := made.(svc.Service); ok {
						c, err := svc.JoinLocal(ctx, p.Sess, n, k[1], x)
						return c, pick(err == nil, fine, refused)
					}
				}
			}
		}
	}
	if name == "" || s.Proc == "nv-hostengine" {
		name = map[int]string{8000: "vllm", 9400: "dcgm-exporter", 10250: "kubelet", 22: "ssh", 1883: "mqtt"}[port]
		var x svc.Service = mute{}
		if f := small[port]; f != nil {
			x = httpd{p, f}
		} else if f := web(p, s.PID, port); f != nil {
			x = httpd{p, f}
		} else if f, ok := svc.Lookup(name); ok {
			d := box.Outside(p.Deps)
			d.Options = nil
			made, err := f(d)
			if x, ok = made.(svc.Service); err != nil || !ok {
				return nil, refused
			}
		}
		c, err := svc.JoinLocal(ctx, p.Sess, n, cmp.Or(name, s.Proc), x)
		return c, pick(err == nil, fine, refused)
	}
	c, err := svc.DialLocal(ctx, p.Sess, n)
	return c, pick(err == nil, fine, refused)
}

// joinUnix is join for a Unix socket.
func joinUnix(ctx context.Context, p *shell.Proc, file string) (net.Conn, error) {
	i, err := p.FS.Stat(p.Path(file))
	if err != nil {
		return nil, err
	}
	f, ok := svc.Lookup("docker")
	inside := box.Of(p.Deps) != nil // a socket the container was given
	if !ok || p.Sess == nil || !strings.HasSuffix(i.Path, "/docker.sock") || !inside && !slices.ContainsFunc(p.Procs.List(), func(x shell.Process) bool { return world.Name(x) == "dockerd" }) {
		return nil, syscall.ECONNREFUSED
	}
	if !root(p) && !inGroup(p, "docker") {
		return nil, syscall.EACCES
	}
	made, err := f(box.Outside(p.Deps))
	x, ok := made.(svc.Service)
	if err != nil || !ok {
		return nil, syscall.ECONNREFUSED
	}
	return svc.JoinLocal(ctx, p.Sess, 0, "docker", x)
}

// firstArgs is the name of a program without its directory, and what it was given.
func firstArgs(p *shell.Proc, pid int) string {
	for _, x := range p.Procs.List() {
		if x.PID == pid {
			at, rest, _ := strings.Cut(x.Args, " ")
			if b := path.Base(at); !strings.HasPrefix(b, "python") {
				return b + " " + rest
			}
			first, rest, _ := strings.Cut(rest, " ")
			return path.Base(first) + " " + rest
		}
	}
	return ""
}

func inGroup(p *shell.Proc, group string) bool {
	b, _ := p.FS.ReadFile("/etc/group")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 4 && f[0] == group {
			return slices.Contains(strings.Split(f[3], ","), p.User.Name)
		}
	}
	return false
}

// mute is a program whose protocol nobody will guess: it takes what it is sent until it has had enough.
type mute struct{}

func (mute) Serve(_ context.Context, c *svc.Conn) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = io.CopyN(io.Discard, c, 4096)
}

// small are the answers of the machine's own web servers that the network never reaches.
var small = map[int]func(p *shell.Proc, path string) reply{
	10248: func(_ *shell.Proc, path string) reply {
		if path == "/healthz" {
			return asText("ok")
		}
		return notFound
	},
	2381: func(_ *shell.Proc, path string) reply { // etcd, which the kubelet asks
		if path == "/health" || path == "/livez" || path == "/readyz" {
			return reply{code: 200, ctype: "application/json", body: []byte(pick(path == "/health", `{"health":"true","reason":""}`, "ok\n"))}
		}
		return notFound
	},
	273: func(*shell.Proc, string) reply {
		return reply{code: 401, ctype: "text/plain; charset=utf-8", body: []byte("Unauthorized\n")}
	},
	9100: func(p *shell.Proc, path string) reply {
		switch path {
		case "/":
			return reply{code: 200, ctype: "text/html; charset=UTF-8", body: []byte("<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\">\n    <title>Node Exporter</title>\n  </head>\n  <body>\n    <header>\n      <h1>Node Exporter</h1>\n    </header>\n    <main>\n      <h2>Prometheus Node Exporter</h2>\n      <div>\n        <ul>\n          <li><a href=\"/metrics\">Metrics</a></li>\n        </ul>\n      </div>\n    </main>\n  </body>\n</html>\n")}
		case "/metrics":
			r := asText(nodeMetrics(p))
			r.ctype = "text/plain; version=0.0.4; charset=utf-8; escaping=underscores"
			return r
		}
		return notFound
	},
}

// web is the web server that the attacker started as the process pid, or nil when it is something else, or what one of
// the cluster's own programs has on that port.
func web(p *shell.Proc, pid, port int) func(p *shell.Proc, path string) reply {
	args := ""
	for _, x := range p.Procs.List() {
		if x.PID == pid {
			args = x.Args
		}
	}
	hello := func(server, title string) func(*shell.Proc, string) reply {
		return func(_ *shell.Proc, path string) reply {
			if path == "/" {
				return reply{code: 200, ctype: "text/html", server: server, body: []byte("<!DOCTYPE html>\n<html>\n<head>\n<title>" + title + "</title>\n</head>\n<body>\n<h1>" + title + "</h1>\n</body>\n</html>\n")}
			}
			return reply{code: 404, ctype: "text/html", server: server, body: []byte("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>" + server + "</center>\r\n</body>\r\n</html>\r\n")}
		}
	}
	if f := addonWeb(args, port); f != nil && apart(p) != nil {
		return f
	}
	switch {
	case strings.HasPrefix(args, "/nginx-ingress-controller"): // which has nothing behind it that anybody asks for
		none := hello("nginx", "")
		return func(p *shell.Proc, path string) reply {
			r := none(p, "/nothing"+path)
			r.server = ""
			return r
		}
	case strings.HasPrefix(args, "nginx") && apart(p) != nil:
		page := strings.Replace(world.NginxWelcome, "/var/www/html", "/usr/share/nginx/html", 1)
		server := "nginx/" + imageHas(p, "NGINX_VERSION")
		none := hello(server, "")
		return func(p *shell.Proc, path string) reply {
			if path == "/" {
				return reply{code: 200, ctype: "text/html", server: server, body: []byte(page)}
			}
			return none(p, path)
		}
	case strings.HasPrefix(args, "nginx"):
		none := hello("nginx/1.24.0 (Ubuntu)", "")
		return func(p *shell.Proc, path string) reply {
			if path == "/" {
				return reply{code: 200, ctype: "text/html", server: "nginx/1.24.0 (Ubuntu)", body: []byte(world.NginxWelcome)}
			}
			return none(p, path)
		}
	case strings.Contains(args, "/apache2"):
		return hello("Apache/2.4.58 (Ubuntu)", "Apache2 Ubuntu Default Page: It works")
	case strings.Contains(args, "http.server"), strings.Contains(args, "SimpleHTTPServer"):
		return files
	}
	return nil
}

// imageHas is a variable of the image that the container of p is of.
func imageHas(p *shell.Proc, name string) string {
	if b := box.Of(p.Deps); b != nil {
		env, _, _, _ := box.Setting(b.Image)
		for _, v := range env {
			if v, ok := strings.CutPrefix(v, name+"="); ok {
				return v
			}
		}
	}
	return ""
}

// addonWeb is what the programs of the cluster's own say of themselves on the ports that they have for that.
func addonWeb(args string, port int) func(p *shell.Proc, path string) reply {
	at := func(want string, r reply) func(*shell.Proc, string) reply {
		return func(_ *shell.Proc, path string) reply {
			if path == want {
				return r
			}
			return notFound
		}
	}
	metrics := func(goes string, m ...string) func(*shell.Proc, string) reply {
		return func(p *shell.Proc, path string) reply {
			if path != "/metrics" {
				return notFound
			}
			var b strings.Builder
			one := func(name, kind, help, labels string, v any) {
				fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %[1]s %[3]s\n%[1]s%[4]s %[5]v\n", name, help, kind, labels, v)
			}
			for i := 0; i+2 < len(m); i += 3 {
				one(m[i], "gauge", m[i+1], m[i+2], 1)
			}
			seed := p.Deps.Machine.Seed
			one("go_goroutines", "gauge", "Number of goroutines that currently exist.", "", 40+seed.Int("goes/"+args, 60))
			one("go_info", "gauge", "Information about the Go environment.", `{version="`+goes+`"}`, 1)
			one("go_threads", "gauge", "Number of OS threads created.", "", 12+seed.Int("threads/"+args, 20))
			one("process_open_fds", "gauge", "Number of open file descriptors.", "", 11+seed.Int("fds/"+args, 9))
			r := asText(b.String())
			r.ctype = "text/plain; version=0.0.4; charset=utf-8; escaping=underscores"
			return r
		}
	}
	switch name, _, _ := strings.Cut(args, " "); path.Base(name) + ":" + strconv.Itoa(port) {
	case "coredns:8080":
		return at("/health", asText("OK"))
	case "coredns:8181":
		return at("/ready", asText("OK"))
	case "coredns:9153":
		return metrics("go1.24.1", "coredns_build_info", "A metric with a constant '1' value labeled by version, revision, and goversion from which CoreDNS was built.", `{goversion="go1.24.1",revision="707c7c1",version="1.12.1"}`,

			"coredns_plugin_enabled", "A metric that indicates whether a plugin is enabled on per server and zone basis.", `{name="kubernetes",server="dns://:53",view="",zone="."}`)
	case "nginx-ingress-controller:10254":
		m := metrics("go1.24.4", "nginx_ingress_controller_leader_election_status", "Gauge reporting status of the leader election, 0 indicates follower, 1 indicates leader. 'name' is the string used to identify the lease", `{name="ingress-nginx-leader"}`)
		return func(p *shell.Proc, path string) reply {
			if path == "/healthz" {
				return asText("ok")
			}
			return m(p, path)
		}
	case "workflow-controller:9090": // which is for TLS only
		return func(*shell.Proc, string) reply {
			return reply{code: 400, ctype: "text/plain; charset=utf-8", body: []byte("Client sent an HTTP request to an HTTPS server.\n")}
		}
	case "workflow-controller:6060":
		return at("/healthz", asText(""))
	}
	return nil
}

// files is Python's web server, over the directory that whoever asks is in: a process has none of its own here.
func files(p *shell.Proc, name string) reply {
	const server = "SimpleHTTP/0.6 Python/3.12.3"
	at := p.Path("." + path.Clean("/"+name))
	i, err := p.FS.Stat(at)
	if err != nil {
		return reply{code: 404, ctype: "text/html;charset=utf-8", server: server, body: []byte("<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: 404</p>\n        <p>Message: File not found.</p>\n    </body>\n</html>\n")}
	}
	if !i.Mode.IsDir() {
		b, _ := p.FS.ReadFile(at)
		return reply{code: 200, ctype: "application/octet-stream", server: server, body: b}
	}
	title := "Directory listing for " + html.EscapeString(name)
	s := "<!DOCTYPE HTML>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>" + title + "</title>\n</head>\n<body>\n<h1>" + title + "</h1>\n<hr>\n<ul>\n"
	l, _ := p.FS.ReadDir(at)
	for _, x := range l[:min(len(l), 2000)] {
		n := x.Name + pick(x.Mode.IsDir(), "/", "")
		s += "<li><a href=\"" + (&url.URL{Path: n}).EscapedPath() + "\">" + html.EscapeString(n) + "</a></li>\n"
	}
	return reply{code: 200, ctype: "text/html; charset=utf-8", server: server, body: []byte(s + "</ul>\n<hr>\n</body>\n</html>\n")}
}

var notFound = reply{code: 404, ctype: "text/plain; charset=utf-8", body: []byte("404 page not found\n")}

// nodeMetrics is what the node exporter knows, which is what the other commands say.
func nodeMetrics(p *shell.Proc) string {
	m, now := p.Deps.Machine, p.Now()
	var b strings.Builder
	head := func(name, kind, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	one := func(name, kind, help, v string) {
		head(name, kind, help)
		b.WriteString(name + " " + v + "\n")
	}
	g := func(v int64) string { return fmt.Sprintf("%g", float64(v)) }
	one("node_boot_time_seconds", "gauge", "Node boot time, in unixtime.", g(m.Boot.Unix()))
	l := loadOf(p)
	for i, n := range []string{"1", "15", "5"} {
		one("node_load"+n, "gauge", n+"m load average.", fmt.Sprintf("%.2f", l[[]int{0, 2, 1}[i]]))
	}
	x := memoryAt(p, now)
	one("node_memory_MemAvailable_bytes", "gauge", "Memory information field MemAvailable_bytes.", g(x.Available<<10))
	one("node_memory_MemFree_bytes", "gauge", "Memory information field MemFree_bytes.", g(x.Free<<10))
	one("node_memory_MemTotal_bytes", "gauge", "Memory information field MemTotal_bytes.", g(x.Total<<10))
	for _, k := range []string{"receive", "transmit"} {
		name := "node_network_" + k + "_bytes_total"
		head(name, "counter", "Network device statistic "+k+"_bytes.")
		for _, n := range nics(p) {
			fmt.Fprintf(&b, "%s{device=%q} %s\n", name, n.Name, g(telemetry.Counter(m, "net/"+pick(k == "receive", "rx/", "tx/")+n.Name, pick(k == "receive", n.Rx, n.Tx), now)))
		}
	}
	one("node_procs_running", "gauge", "Number of processes in runnable state.", g(9+now.Unix()%4))
	one("node_time_seconds", "gauge", "System time in seconds since epoch (1970).", fmt.Sprintf("%.7e", float64(now.UnixNano())/1e9))
	head("node_uname_info", "gauge", "Labeled system information as provided by the uname system call.")
	fmt.Fprintf(&b, "node_uname_info{domainname=\"(none)\",machine=\"x86_64\",nodename=%q,release=%q,sysname=\"Linux\",version=%q} 1\n", m.Hostname, m.Versions.Kernel, world.KernelBuild)
	return b.String()
}

// httpd serves one of small to one request after another.
type httpd struct {
	p *shell.Proc
	f func(p *shell.Proc, path string) reply
}

func (h httpd) Serve(_ context.Context, c *svc.Conn) {
	in := bufio.NewReader(io.LimitReader(c, 1<<20))
	for range 100 {
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		q, err := http.ReadRequest(in)
		if err != nil {
			if in.Buffered() > 0 || !errors.Is(err, io.EOF) {
				_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request")
			}
			return
		}
		_, _ = io.CopyN(io.Discard, q.Body, 1<<20)
		a := h.f(h.p, q.URL.Path)
		body := a.body
		if q.Method == http.MethodHead {
			body = nil
		}
		if _, err := io.WriteString(c, fmt.Sprintf("HTTP/1.1 %d %s\r\n%sContent-Type: %s\r\nDate: %s\r\nContent-Length: %d\r\n\r\n%s", a.code, http.StatusText(a.code), pick(a.server == "", "", "Server: "+a.server+"\r\n"), a.ctype, h.p.Now().UTC().Format(http.TimeFormat), len(a.body), body)); err != nil || q.Close {
			return
		}
	}
}

const (
	maxHead = 64 << 10
	maxBody = 16 << 20
)

// ask sends r over c as an HTTP client does and reads the answer. The request goes out on the side, because a pipe in
// memory holds nothing and the service may speak first.
func ask(ctx context.Context, p *shell.Proc, c net.Conn, r request) (a reply, e netErr) {
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	if r.u.Scheme == "https" {
		how := &tls.Config{InsecureSkipVerify: true, ServerName: serverName(r.host), MinVersion: tls.VersionTLS12} //nolint:gosec // the certificate is judged below
		if own, err := tls.X509KeyPair(r.pair, r.pair); err == nil {
			how.Certificates = []tls.Certificate{own}
		}
		t := tls.Client(c, how)
		if err := t.HandshakeContext(ctx); err != nil {
			return a, notTLS
		}
		s := t.ConnectionState()
		a.tls = &s
		if a.doubt = doubt(s.PeerCertificates, r.host, r.roots, p.Now()); a.doubt != "" && !r.insecure {
			return a, distrusted
		}
		c = t
	}
	path := r.u.RequestURI()
	if r.via != nil && r.u.Scheme == "http" {
		path = r.u.String()
	}
	out := r.method + " " + pick(path == "", "/", path) + " HTTP/1.1\r\n" + strings.Join(r.lines, "\r\n") + "\r\n\r\n" + r.body
	p.Sess.Go(func() { _, _ = io.WriteString(c, out) })

	in := bufio.NewReaderSize(c, 4096)
	first, _ := in.Peek(5)
	switch {
	case ctx.Err() != nil:
		return a, timedOut
	case len(first) == 0:
		return a, empty
	case string(first) != "HTTP/":
		a.old, a.code = true, 200
		a.body = readAll(in, maxBody)
		return a, fine
	}
	for {
		a.raw = ""
		for !strings.HasSuffix(a.raw, "\r\n\r\n") && !strings.HasSuffix(a.raw, "\n\n") {
			l, err := in.ReadSlice('\n')
			a.raw += string(l)
			if err != nil || len(a.raw) > maxHead {
				return a, reset
			}
		}
		if !strings.HasPrefix(a.raw, "HTTP/1.1 100") {
			break
		}
	}
	q := &http.Request{Method: r.method}
	w, err := http.ReadResponse(bufio.NewReader(io.MultiReader(strings.NewReader(a.raw), in)), q)
	if err != nil {
		return a, reset
	}
	defer func() { _ = w.Body.Close() }()
	a.code, a.ctype, a.header, a.sized = w.StatusCode, w.Header.Get("Content-Type"), w.Header, w.ContentLength >= 0
	_, a.reason, _ = strings.Cut(w.Status, " ")
	if w.StatusCode == http.StatusSwitchingProtocols {
		return a, fine
	}
	if r.method == http.MethodHead {
		a.size = int(w.ContentLength)
		return a, fine
	}
	a.body, err = io.ReadAll(io.LimitReader(w.Body, maxBody))
	if err != nil && ctx.Err() != nil {
		return a, timedOut
	}
	if n := int(w.ContentLength); n > len(a.body) {
		a.size, a.rest = n, n-len(a.body)
	}
	return a, fine
}

func serverName(host string) string {
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ""
	}
	return host
}

// doubt says what OpenSSL would hold against a certificate for host, or "".
func doubt(l []*x509.Certificate, host string, roots []byte, now time.Time) string {
	if len(l) == 0 {
		return "unable to get local issuer certificate"
	}
	c := l[0]
	if roots != nil {
		pool, more := x509.NewCertPool(), x509.NewCertPool()
		pool.AppendCertsFromPEM(roots)
		for _, x := range l[1:] {
			more.AddCert(x)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, Intermediates: more, CurrentTime: now}); err == nil {
			return pick(c.VerifyHostname(strings.Trim(host, "[]")) != nil, "name", "")
		}
	}
	switch {
	case bytes.Equal(c.RawIssuer, c.RawSubject):
		return "self-signed certificate"
	case now.After(c.NotAfter):
		return "certificate has expired"
	case len(l) == 1:
		return "unable to get local issuer certificate"
	case c.VerifyHostname(strings.Trim(host, "[]")) != nil:
		return "name"
	}
	return ""
}

// pemFile reads the certificates or the key that a client was told to use.
func pemFile(p *shell.Proc, name string) []byte {
	if name == "" {
		return nil
	}
	b, _ := p.FS.ReadFile(p.Path(name))
	return b[:min(len(b), 256<<10)]
}

// traffic joins the terminal, or whatever the command's input and output are, to c until the far end is done. When the
// input ends first, linger is how long the answer is waited for: 0 for as long as it takes, negative for not at all.
func traffic(ctx context.Context, p *shell.Proc, c net.Conn, in io.Reader, linger time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	p.Sess.Go(func() {
		_, _ = io.Copy(c, in)
		if linger < 0 {
			cancel()
		} else if linger > 0 && p.Sleep(ctx, linger) {
			cancel()
		}
	})
	_, _ = io.Copy(p.Stdout, c)
}
