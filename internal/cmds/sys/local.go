package sys

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
)

// socketAt finds what listens on a port of this machine at one of its addresses.
func socketAt(p *shell.Proc, a netip.Addr, port int, udp bool) (s world.Socket, ok bool) {
	l := listening(p)
	if outerAddr(p, a) {
		l = sockets(p)
	}
	return socketIn(l, a, port, udp)
}

func socketIn(l []world.Socket, a netip.Addr, port int, udp bool) (s world.Socket, ok bool) {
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
	if !outerAddr(p, a) {
		from := a
		if !a.IsLoopback() {
			from = p.Deps.Machine.PrivateIP
		}
		if c, ok := p.Call(uint16(port), "", unix.Near(ctx, p, netip.AddrPortFrom(from, unix.FreePort()))); ok {
			return c, fine
		}
	}
	s, ok := socketAt(p, a, port, false)
	if !ok || p.Sess == nil {
		return nil, refused
	}
	if s.Proc == "docker-proxy" {
		if c, ok := joinBox(ctx, p, uint16(port)); ok {
			return c, pick(c != nil, fine, empty)
		}
	}
	n := uint16(port)
	served, _ := svc.Listening(p.Deps.Bus)
	name := served[n]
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
	} else if box.Elsewhere(p.Deps) {
		return joinTheirs(ctx, p, s, n)
	}
	if name == "" || s.Proc == "nv-hostengine" {
		name = map[string]string{"redis-server": "redis", "sshd": "ssh"}[s.Proc]
		if name == "" {
			name = map[int]string{8000: "vllm", 9400: "dcgm-exporter", 10250: "kubelet", 22: "ssh", 1883: "mqtt"}[port]
		}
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

// joinTheirs is join for what listens on another machine than the one that the network reaches.
func joinTheirs(ctx context.Context, p *shell.Proc, s world.Socket, port uint16) (net.Conn, netErr) {
	name := theirName(box.Outside(p.Deps).Machine, port)
	c, err := svc.JoinLocal(ctx, p.Sess, port, cmp.Or(name, s.Proc), theirs(ctx, p, s, port))
	return c, pick(err == nil, fine, refused)
}

func theirName(m *identity.Machine, port uint16) string {
	return cmp.Or(world.Behind(m, port), map[uint16]string{9400: "dcgm-exporter", 10250: "kubelet", 22: "ssh", 1883: "mqtt", 3306: "mysql"}[port])
}

// theirs is what listens there.
func theirs(ctx context.Context, p *shell.Proc, s world.Socket, port uint16) svc.Service {
	name := theirName(box.Outside(p.Deps).Machine, port)
	var x svc.Service = mute{}
	if f := small[int(port)]; f != nil {
		x = httpd{p, f}
	} else if f := web(p, s.PID, int(port)); f != nil && name == "" {
		x = httpd{p, f}
	} else if port == world.ProxyPort {
		x = squid{p}
	} else {
		if name == "ssh" {
			hostKeys(ctx, box.Outside(p.Deps).Machine)
		}
		if y := box.Service(p.Deps, name); y != nil {
			x = y
		}
	}
	return x
}

// late is a service of a machine that is made only when somebody has something to say to it. Whoever scans the network
// closes what he opens, and would else wait for eleven machines.
type late struct {
	greeting string // with which the service begins, if that is known without the machine
	service  func(context.Context) svc.Service
}

const (
	// lateBy is how long it waits for the client's first byte, or for its end. After that it may be one that listens first.
	lateBy = 250 * time.Millisecond
	// graceTime is sshd's LoginGraceTime.
	graceTime = 2 * time.Minute
)

func (l late) Serve(ctx context.Context, c *svc.Conn) {
	wait := lateBy
	if l.greeting != "" { // at once: who asks eleven machines for it gives each a second, in which they cannot all be made
		if wait = graceTime; !said(c, l.greeting) {
			return
		}
	}
	b := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	c.Hold.Off() // as c.Read has it, which would count the byte twice
	n, err := c.Conn.Read(b)
	c.Hold.On()
	if slow, ok := errors.AsType[net.Error](err); err != nil && (l.greeting != "" || !ok || !slow.Timeout()) {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	c.Conn = &begun{c.Conn, b[:n], []byte(l.greeting)}
	if s := l.service(ctx); s != nil {
		s.Serve(ctx, c)
	}
}

func said(c *svc.Conn, s string) bool {
	_, err := io.WriteString(c, s)
	return err == nil
}

// begun is a connection of which somebody has read the beginning, and written that of the other direction.
type begun struct {
	net.Conn
	b    []byte
	said []byte
}

func (c *begun) Read(p []byte) (int, error) {
	if len(c.b) > 0 {
		n := copy(p, c.b)
		c.b = c.b[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// Write leaves out what has been said already, with which the service begins.
func (c *begun) Write(p []byte) (int, error) {
	if len(c.said) == 0 {
		return c.Conn.Write(p)
	}
	rest, ok := bytes.CutPrefix(p, c.said)
	if c.said = nil; ok && len(rest) == 0 {
		return len(p), nil
	}
	n, err := c.Conn.Write(rest)
	return len(p) - len(rest) + n, err
}

// hostKeys has the SSH server of a machine make its keys, if nobody has been there. As in peerAt, that is no work of the
// visitor's program.
func hostKeys(ctx context.Context, m *identity.Machine) {
	if !hostkey.Has(m) {
		defer budget.Away(ctx)()
		_, _ = hostkey.Signers(m) // the server says what is wrong with them
	}
}

// joinBox connects to what a program in a container of the visitor's listens on, by the port that Docker publishes it
// on. ok is false when a container of the machine's own has the port, and c nil when nothing listens inside.
func joinBox(ctx context.Context, p *shell.Proc, port uint16) (c net.Conn, ok bool) {
	if box.Of(p.Deps) != nil {
		return nil, false
	}
	for _, x := range containers(p) {
		if x.PID == 0 || !x.Finished.IsZero() || len(x.Args) == 0 {
			continue
		}
		for _, n := range x.Ports {
			if n[0] != port {
				continue
			}
			b := openBox(p, x)
			in := *p
			in.Sys = b.Shell(shell.Options{Sess: p.Sess}).Sys()
			if c, ok := in.Call(n[1], "", unix.Near(ctx, p, netip.AddrPortFrom(b.Deps.Machine.Gateway, unix.FreePort()))); ok {
				return c, true
			}
			if slices.ContainsFunc(world.Containers(p.Deps.Machine), func(o world.Container) bool { return o.ID == x.ID }) {
				return nil, false
			}
			c, _ := join(ctx, &in, netip.AddrFrom4([4]byte{127, 0, 0, 1}), int(n[1]))
			return c, true
		}
	}
	return nil, false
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
	9093: func(p *shell.Proc, path string) reply { // Alertmanager, with nothing to tell
		m := p.Deps.Machine
		up := m.Boot.Add(44 * time.Second).UTC().Format("2006-01-02T15:04:05.000Z")
		switch path {
		case "/":
			return reply{code: 200, ctype: "text/html; charset=utf-8", body: []byte("<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, shrink-to-fit=no\">\n        <link rel=\"icon\" type=\"image/x-icon\" href=\"favicon.ico\" />\n        <title>Alertmanager</title>\n    </head>\n    <body>\n        <script src=\"script.js\"></script>\n    </body>\n</html>\n")}
		case "/-/healthy", "/-/ready":
			return asText("OK")
		case "/api/v2/alerts", "/api/v2/alerts/groups", "/api/v2/silences":
			return reply{code: 200, ctype: "application/json", body: []byte("[]\n")}
		case "/api/v2/receivers":
			return reply{code: 200, ctype: "application/json", body: []byte("[{\"name\":\"mail\"}]\n")}
		case "/api/v2/status":
			return reply{code: 200, ctype: "application/json", body: []byte("{\"cluster\":{\"peers\":[],\"status\":\"disabled\"},\"config\":{\"original\":\"route:\\n  receiver: mail\\nreceivers:\\n- name: mail\\n\"},\"uptime\":\"" + up + "\",\"versionInfo\":{\"branch\":\"HEAD\",\"buildDate\":\"20250307-15:05:18\",\"buildUser\":\"root@fa3ca569dfe4\",\"goVersion\":\"go1.23.7\",\"revision\":\"b2099eaa2c9ebc25edb26517cb9c732738e93910\",\"version\":\"0.28.1\"}}\n")}
		}
		return notFound
	},
	9100: func(p *shell.Proc, path string) reply {
		switch path {
		case "/":
			return reply{code: 200, ctype: "text/html; charset=UTF-8", body: []byte("<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\">\n    <title>Node Exporter</title>\n  </head>\n  <body>\n    <header>\n      <h1>Node Exporter</h1>\n    </header>\n    <main>\n      <h2>Prometheus Node Exporter</h2>\n      <div>\n        <ul>\n          <li><a href=\"/metrics\">Metrics</a></li>\n        </ul>\n      </div>\n    </main>\n  </body>\n</html>\n")}
		case "/metrics":
			r := asText(box.NodeMetrics(p.Deps.Machine, loadOf(p), memoryAt(p, p.Now()), p.Now(), nil))
			r.ctype = "text/plain; version=0.0.4; charset=utf-8; escaping=underscores"
			return r
		}
		return notFound
	},
}

// web is the web server that runs as the process pid, or nil when it is something else, or what one of the cluster's own
// programs has on that port.
func web(p *shell.Proc, pid, port int) func(p *shell.Proc, path string) reply {
	for _, x := range p.Procs.List() {
		if x.PID != pid {
			continue
		}
		if f := addonWeb(x.Args, port); f != nil && apart(p) != nil {
			return f
		}
		if strings.HasPrefix(x.Args, "/nginx-ingress-controller") { // which has nothing behind it that anybody asks for
			return func(*shell.Proc, string) reply {
				return reply{code: 404, ctype: "text/html", body: []byte("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")}
			}
		}
		n := world.Name(x)
		if b := box.Of(p.Deps); b != nil && n == "nginx" {
			return pages("nginx/"+b.Var("NGINX_VERSION"), "/usr/share/nginx/html", strings.Replace(world.NginxWelcome, "/var/www/html", "/usr/share/nginx/html", 1))
		}
		if n == "nginx" || n == "apache2" {
			return pagesOf(n)
		}
	}
	return nil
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

var notFound = reply{code: 404, ctype: "text/plain; charset=utf-8", body: []byte("404 page not found\n")}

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
	maxHuge = 1 << 20 // what is kept of a longer one
	// localSpeed is that of a download from this machine itself, in bytes a second.
	localSpeed = 2.1e9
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
		if a.doubt = doubt(p, s.PeerCertificates, r.host, r.roots); a.doubt != "" && !r.insecure {
			return a, distrusted
		}
		c = t
	}
	path := r.u.RequestURI()
	if r.via != nil && r.u.Scheme == "http" {
		path = r.u.String()
	}
	out := r.method + " " + pick(path == "", "/", path) + " HTTP/1.1\r\n" + strings.Join(r.lines, "\r\n") + "\r\n\r\n"
	body := r.body
	if len(body) < 16<<10 {
		out, body = out+body, ""
	}
	p.Sess.Go(func() {
		if _, err := io.WriteString(c, out); err == nil && body != "" { // which would be copied once more in one go
			_, _ = io.CopyBuffer(struct{ io.Writer }{c}, struct{ io.Reader }{strings.NewReader(body)}, make([]byte, 16<<10))
		}
	})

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
	if n := w.ContentLength; n > maxBody { // the weights of a model, from a server of the visitor's: only the size is real
		at := p.Now()
		a.body, err = io.ReadAll(io.LimitReader(w.Body, maxHuge))
		if k, ok := unix.Skip(ctx, c, n-int64(len(a.body)+in.Buffered())); err == nil && ok {
			a.huge = int64(len(a.body)+in.Buffered()) + k
			if r.file == "" || r.file == "-" {
				return a, fine // its bytes are still to come, at the speed of whoever reads them
			}
			if p.Sleep(ctx, time.Duration(float64(a.huge)/localSpeed*float64(time.Second))-p.Now().Sub(at)); ctx.Err() != nil {
				return a, timedOut
			}
			return a, fine
		}
	}
	rest, err := io.ReadAll(io.LimitReader(w.Body, int64(maxBody-len(a.body))))
	a.body = append(a.body, rest...)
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
func doubt(p *shell.Proc, l []*x509.Certificate, host string, roots []byte) string {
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
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, Intermediates: more, CurrentTime: p.Now()}); err == nil {
			return pick(c.VerifyHostname(strings.Trim(host, "[]")) != nil, "name", "")
		}
	}
	switch {
	case bytes.Equal(c.RawIssuer, c.RawSubject):
		return "self-signed certificate"
	case p.Now().After(c.NotAfter):
		return "certificate has expired"
	case len(l) == 1:
		return "unable to get local issuer certificate"
	case c.VerifyHostname(strings.Trim(host, "[]")) != nil:
		return "name"
	case bytes.Equal(l[len(l)-1].RawIssuer, l[len(l)-1].RawSubject) && !trusts(p, c):
		return "self-signed certificate in certificate chain"
	}
	return ""
}

// trusts reports whether the machine that p runs on has the authority of c among those of its administrators.
func trusts(p *shell.Proc, c *x509.Certificate) bool {
	b, err := p.FS.ReadFile(world.SiteCAFile(p.Deps.Machine))
	if err != nil {
		return false
	}
	d, _ := pem.Decode(b[:min(len(b), 64<<10)])
	if d == nil {
		return false
	}
	ca, err := x509.ParseCertificate(d.Bytes)
	return err == nil && c.CheckSignatureFrom(ca) == nil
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
	p.Thread(ctx, func() {
		_, _ = io.Copy(c, in)
		if linger < 0 {
			cancel()
		} else if linger > 0 && p.Sleep(ctx, linger) {
			cancel()
		}
	})
	_, _ = io.Copy(p.Stdout, c)
}
