package sys

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// This file is for the servers that a visitor starts by hand and that the honeypot has a service for: a second sshd is
// answered by the one that answers on port 22. Each is a process that listens, like a program of their own.

// asDaemon marks the process that a daemon leaves behind when it goes to the background.
type asDaemon struct{}

// told is how a daemon was told to run.
type told struct {
	at    netip.AddrPort
	fore  bool   // stay in the foreground
	title string // for ps
}

// optionOf finds the last value of one of the names, as in -p 22, -p22 and --port 22.
func optionOf(args []string, names ...string) (v string, ok bool) {
	for i, a := range args {
		for _, n := range names {
			if a == n && i+1 < len(args) {
				v, ok = args[i+1], true
			} else if len(n) == 2 && strings.HasPrefix(a, n) && len(a) > 2 {
				v, ok = strings.TrimPrefix(a[2:], "="), true
			}
		}
	}
	return v, ok
}

// setting finds what a configuration file says of a word: the first that says anything, or the last.
func setting(p *shell.Proc, file, word string, last bool) (v string) {
	b, _ := p.FS.ReadFile(p.Path(file))
	for l := range strings.Lines(string(b[:min(len(b), 256<<10)])) {
		k, rest, _ := strings.Cut(strings.TrimSpace(l), " ")
		if strings.EqualFold(k, word) && (v == "" || last) {
			v = strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return v
}

// tell reads the command line of one of these. ok is false for any other program.
func tell(p *shell.Proc, n string) (t told, ok bool) {
	has := func(l ...string) bool {
		for _, a := range p.Args {
			for _, x := range l {
				if a == x {
					return true
				}
			}
		}
		return false
	}
	host, port := "0.0.0.0", ""
	switch n {
	case "redis-server":
		file := ""
		if len(p.Args) > 0 && !strings.HasPrefix(p.Args[0], "-") {
			file = p.Args[0]
		}
		say := func(word string) string {
			if v, ok := optionOf(p.Args, "--"+word); ok || file == "" {
				return v
			}
			return setting(p, file, word, true)
		}
		port, t.fore = say("port"), say("daemonize") != "yes"
		bound := pick(port == "", "6379", port)
		if b := strings.Fields(say("bind")); len(b) > 0 && strings.Trim(b[0], "-") != "*" {
			host = strings.TrimPrefix(b[0], "-")
		}
		port, t.title = bound, "redis-server "+pick(host == "0.0.0.0", "*", host)+":"+bound
	case "sshd":
		file, _ := optionOf(p.Args, "-f")
		if port, ok = optionOf(p.Args, "-p"); !ok {
			for i, a := range p.Args {
				if k, v, _ := strings.Cut(strings.Replace(a, " ", "=", 1), "="); i > 0 && p.Args[i-1] == "-o" && strings.EqualFold(k, "port") {
					port = v
				} else if strings.HasPrefix(strings.ToLower(a), "-oport=") {
					port = a[7:]
				}
			}
		}
		if port == "" {
			port = setting(p, pick(file == "", "/etc/ssh/sshd_config", file), "Port", false)
		}
		port = pick(port == "", "22", port)
		t.fore = has("-D", "-d", "-dd", "-ddd", "-De", "-eD", "-Dd")
		t.title = "sshd: " + strings.TrimSpace(p.Name+" "+strings.Join(p.Args, " ")) + " [listener] 0 of 10-100 startups"
	case "nginx":
		port, t.fore = "80", strings.Contains(strings.Join(p.Args, " "), "daemon off")
		t.title = "nginx: master process " + typed(p)
	case "apache2", "apachectl":
		port, t.fore = "80", has("-DFOREGROUND", "-X") || strings.Contains(strings.Join(p.Args, " "), "-D FOREGROUND")
		t.title = "/usr/sbin/apache2 -k start"
	default:
		return t, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		a = netip.IPv4Unspecified()
	}
	k, err := strconv.ParseUint(port, 10, 16)
	if err != nil || k == 0 {
		k = 0
	}
	t.at = netip.AddrPortFrom(a, uint16(k))
	return t, true
}

// controls is what these programs do to one that runs. done is false when they are to start one.
func controls(p *shell.Proc, n string) (done bool, status int) {
	what := ""
	switch n {
	case "nginx":
		if what, done = optionOf(p.Args, "-s"); !done {
			return false, 0
		}
	case "apache2", "apachectl":
		what, _ = optionOf(p.Args, "-k")
		if n == "apachectl" && len(p.Args) > 0 && !strings.HasPrefix(p.Args[0], "-") {
			what = p.Args[0]
		}
		switch what {
		case "configtest":
			warn(p, "Syntax OK")
			return true, 0
		case "", "start":
			return false, 0
		}
	default:
		return false, 0
	}
	on := 0
	for _, x := range p.Procs.List() {
		if world.Name(x) == pick(n == "nginx", "nginx", "apache2") && x.PID != p.PID {
			if on++; strings.HasPrefix(what, "stop") || strings.HasSuffix(what, "stop") || what == "quit" {
				p.Signal(x.PID, 15)
			}
		}
	}
	if on > 0 {
		return true, 0
	}
	if n == "nginx" {
		warn(p, "nginx: [error] open() \"/run/nginx.pid\" failed (2: No such file or directory)")
		return true, 1
	}
	if strings.Contains(what, "stop") {
		warn(p, "httpd (no pid file) not running")
		return true, 0
	}
	return false, 0 // a restart starts it
}

// sshdConfig is sshd -T: what the server goes by, from its configuration and what holds without a word in it.
func sshdConfig(p *shell.Proc) int {
	if !root(p) {
		warn(p, "sshd: no hostkeys available -- exiting.")
		return 1
	}
	file, _ := optionOf(p.Args, "-f")
	files := []string{pick(file == "", "/etc/ssh/sshd_config", file)}
	if l, err := p.FS.ReadDir("/etc/ssh/sshd_config.d"); err == nil && file == "" { // it is included first
		var more []string
		for _, i := range l[:min(len(l), 64)] {
			if strings.HasSuffix(i.Name, ".conf") {
				more = append(more, "/etc/ssh/sshd_config.d/"+i.Name)
			}
		}
		files = append(more, files...)
	}
	for l := range strings.Lines(sshdDefaults) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		for _, f := range files {
			if x := setting(p, f, k, false); x != "" {
				v = x
				if k == "permitrootlogin" && x == "prohibit-password" {
					v = "without-password"
				}
				break
			}
		}
		if !put(p, k+" "+v+"\n") {
			return 1
		}
	}
	return 0
}

// sshdDefaults are the settings that people look for.
const sshdDefaults = `port 22
addressfamily any
listenaddress [::]:22
listenaddress 0.0.0.0:22
usepam yes
logingracetime 120
x11displayoffset 10
maxauthtries 6
maxsessions 10
clientaliveinterval 0
clientalivecountmax 3
streamlocalbindmask 0177
permitrootlogin without-password
ignorerhosts yes
ignoreuserknownhosts no
hostbasedauthentication no
pubkeyauthentication yes
kerberosauthentication no
gssapiauthentication no
passwordauthentication yes
kbdinteractiveauthentication no
printmotd no
printlastlog yes
x11forwarding yes
x11uselocalhost yes
permittty yes
permituserrc yes
strictmodes yes
tcpkeepalive yes
permitemptypasswords no
compression yes
gatewayports no
usedns no
allowtcpforwarding yes
allowagentforwarding yes
disableforwarding no
allowstreamlocalforwarding yes
fingerprinthash SHA256
pidfile /run/sshd.pid
banner none
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
loglevel INFO
syslogfacility AUTH
maxstartups 10:30:100
persourcemaxstartups none
permittunnel no
permituserenvironment no
`

// servant is the service that answers for one of these.
func servant(p *shell.Proc, n string) (name string, s svc.Service) {
	switch n {
	case "redis-server":
		name = "redis"
	case "sshd":
		name = "ssh"
	default:
		return "http", httpd{p, pagesOf(n)}
	}
	f, ok := svc.Lookup(name)
	if !ok {
		return name, mute{}
	}
	d := box.Outside(p.Deps)
	d.Options = nil
	made, err := f(d)
	if s, ok = made.(svc.Service); err != nil || !ok {
		return name, mute{}
	}
	return name, s
}

// daemonize runs one of these: here, or in a process of its own that is left behind.
func daemonize(ctx context.Context, p *shell.Proc, n string, t told) int {
	inner := ctx.Value(asDaemon{}) != nil
	var l *shell.Listener
	bad := hinders(p, t.at.Addr(), int(t.at.Port()))
	if bad == "" && (t.fore || inner) {
		l, bad = hark(p, t.at.Addr(), int(t.at.Port()), pick(n == "sshd", 128, 511))
	}
	if bad != "" {
		at := t.at.Port()
		switch n {
		case "nginx":
			warn(p, "nginx: [emerg] bind() to 0.0.0.0:%d failed (%s)\nnginx: [emerg] still could not bind()", at, pick(bad == "Permission denied", "13: ", "98: ")+bad)
		case "apache2", "apachectl":
			warn(p, "(98)%s: AH00072: make_sock: could not bind to address [::]:%d\nno listening sockets available, shutting down\nAH00015: Unable to open logs", bad, at)
		case "redis-server":
			redisSays(p, t, fmt.Sprintf("# Warning: Could not create server TCP listening socket *:%d: bind: %s", at, bad), "# Failed listening on port "+strconv.Itoa(int(at))+" (tcp), aborting.")
		default:
			warn(p, "Bind to port %d on 0.0.0.0 failed: %s.\nCannot bind any address.", at, bad)
		}
		return pick(n == "sshd", 255, 1)
	}
	if !t.fore && !inner {
		p.Rename(ctx, "", []string{n}) // or it seems to be the one that listens
		args := append([]string{p.Name}, p.Args...)
		up := make(chan struct{})
		_, _, ok := p.Apart(0, func(ctx context.Context, q *shell.Proc) {
			q.Serve(context.WithValue(ctx, asDaemon{}, true), func(int) { close(up) }, args[0], args...)
		})
		if ok {
			select {
			case <-up:
				p.Sleep(ctx, 20*time.Millisecond) // it listens before the command returns
			case <-ctx.Done():
			}
		}
		return 0
	}
	defer l.Close()
	p.Rename(ctx, "", []string{clip(t.title, 1024)})
	if n == "redis-server" {
		redisSays(p, t, "* Server initialized", "* Ready to accept connections tcp")
	} else if n == "sshd" && !inner && strings.Contains(strings.Join(p.Args, " "), "-d") || n == "sshd" && strings.Contains(strings.Join(p.Args, " "), "-e") {
		warn(p, "Server listening on %s port %d.", t.at.Addr(), t.at.Port())
	}
	name, s := servant(p, n)
	for {
		c, _, ok := pickUp(ctx, l)
		if !ok {
			return pick(n == "redis-server", 0, 130)
		}
		sess := unix.Caller(c)
		if sess == nil {
			sess = p.Sess
		}
		p.Thread(ctx, func() {
			defer func() { _ = c.Close() }()
			d, err := svc.JoinLocal(ctx, sess, t.at.Port(), name, s)
			if err != nil {
				return
			}
			splice(ctx, p, c, d)
		})
	}
}

// splice joins two connections until one of them is over.
func splice(ctx context.Context, p *shell.Proc, a, b net.Conn) {
	end := sync.OnceFunc(func() { _, _ = a.Close(), b.Close() })
	defer end()
	defer context.AfterFunc(ctx, end)()
	p.Sess.Go(func() {
		_, _ = io.Copy(b, a)
		if h, ok := b.(interface{ CloseWrite() error }); !ok || h.CloseWrite() != nil {
			_ = b.SetReadDeadline(time.Now().Add(10 * time.Second)) // what the service still has to say
		}
	})
	_, _ = io.Copy(a, b)
}

// redisSays is the log of a server that starts.
func redisSays(p *shell.Proc, t told, last ...string) {
	at := func(role string) string {
		return fmt.Sprintf("%d:%s %s ", p.PID, role, p.Now().UTC().Format("02 Jan 2006 15:04:05.000"))
	}
	s := at("C") + "# WARNING Memory overcommit must be enabled! Without it, a background save or replication may fail under low memory condition. Being disabled, it can also cause failures without low memory condition, see https://github.com/jemalloc/jemalloc/issues/1328. To fix this issue add 'vm.overcommit_memory = 1' to /etc/sysctl.conf and then reboot or run the command 'sysctl vm.overcommit_memory=1' for this to take effect.\n" +
		at("C") + "* oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo\n" + at("C") + "* Redis version=" + world.Redis.Version + ", bits=64, commit=00000000, modified=0, pid=" + strconv.Itoa(p.PID) + ", just started\n"
	if len(p.Args) == 0 {
		s += at("C") + "# Warning: no config file specified, using the default config. In order to specify a config file use redis-server /path/to/redis.conf\n"
	} else {
		s += at("C") + "* Configuration loaded\n"
	}
	s += at("M") + "* monotonic clock: POSIX clock_gettime\n" + at("M") + "* Running mode=standalone, port=" + strconv.Itoa(int(t.at.Port())) + ".\n"
	for _, l := range last {
		s += at("M") + l + "\n"
	}
	put(p, s)
}

// pagesOf is what a web server of the distribution's shows: the pages that are where it looks for them.
func pagesOf(n string) func(p *shell.Proc, name string) reply {
	server, welcome := "nginx/1.24.0 (Ubuntu)", world.NginxWelcome
	if n != "nginx" {
		server = "Apache/2.4.58 (Ubuntu)"
		const title = "Apache2 Ubuntu Default Page: It works"
		welcome = "<!DOCTYPE html>\n<html>\n<head>\n<title>" + title + "</title>\n</head>\n<body>\n<h1>" + title + "</h1>\n</body>\n</html>\n"
	}
	return pages(server, "/var/www/html", welcome)
}

// pages serves what is below a directory.
func pages(server, root, welcome string) func(p *shell.Proc, name string) reply {
	kinds := map[string]string{".html": "text/html", ".htm": "text/html", ".txt": "text/plain", ".css": "text/css", ".js": "application/javascript", ".json": "application/json", ".png": "image/png", ".jpg": "image/jpeg", ".xml": "text/xml"}
	return func(p *shell.Proc, name string) reply {
		at := root + path.Clean("/"+name)
		f := rootFS(p)
		i, err := f.Stat(at)
		if err == nil && i.Mode.IsDir() {
			for _, x := range []string{"index.html", "index.htm", "index.nginx-debian.html"} {
				if k, err := f.Stat(at + "/" + x); err == nil && !k.Mode.IsDir() {
					at, i = at+"/"+x, k
					break
				}
			}
		}
		if err == nil && !i.Mode.IsDir() && i.Mode.Perm()&4 != 0 && i.Len() <= maxBody {
			b, _ := f.ReadFile(at)
			kind := kinds[path.Ext(at)]
			return reply{code: 200, ctype: pick(kind == "", "application/octet-stream", kind), server: server, body: b}
		}
		if name == "/" {
			return reply{code: 200, ctype: "text/html", server: server, body: []byte(welcome)}
		}
		code, what := 404, "404 Not Found"
		if err == nil {
			code, what = 403, "403 Forbidden"
		}
		return reply{code: code, ctype: "text/html", server: server, body: []byte("<html>\r\n<head><title>" + what + "</title></head>\r\n<body>\r\n<center><h1>" + what + "</h1></center>\r\n<hr><center>" + server + "</center>\r\n</body>\r\n</html>\r\n")}
	}
}
