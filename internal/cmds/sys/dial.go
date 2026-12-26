package sys

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(nc, "nc", "ncat", "netcat")
	bin(telnet, "telnet")
	bin(ssh, "ssh", "scp", "sftp", "ssh-copy-id")
	bin(sshKeygen, "ssh-keygen")
	bin(socat, "socat")
	bin(nmap, "nmap")
	bin(tftp, "tftp", "ftpget", "ftp")
}

// connectEvent records an attempt to reach a host from the shell. No connection is made.
func connectEvent(p *shell.Proc, tool, host string, port int) {
	record(p, event.Event{Kind: Connect, Host: clip(host, 256), Command: clip(typed(p), 4096), Data: map[string]any{"tool": tool, "port": port}})
}

func (e netErr) String() string {
	return map[netErr]string{refused: "Connection refused", unreachable: "No route to host", timedOut: "Connection timed out", reset: "Connection reset by peer"}[e]
}

func portOf(s string) (int, bool) {
	if n, ok := map[string]int{"http": 80, "https": 443, "ssh": 22, "ftp": 21, "telnet": 23, "smtp": 25, "domain": 53}[s]; ok {
		return n, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0 && n < 65536
}

func nc(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("l,listen p:,source-port v,verbose n,nodns z w:,wait u,udp k,keep-open N q: s:,source i: X: x: 4 6 U d D h,help C b t r e:,exec c:,sh-exec ssl version", p.Args)
	usage := "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n\t  [destination] [port]"
	line := strings.Join(p.Args, " ")
	if o.has("e", "c") || strings.Contains(line, "/bin/") {
		tag(p, "reverse-shell")
	}
	host, port := "", 0
	if len(o.args) > 0 {
		host = clip(o.args[0], 255)
	}
	if len(o.args) > 1 {
		port, _ = portOf(strings.SplitN(o.args[1], "-", 2)[0])
	}
	switch {
	case o.has("e", "c") && self(p) != "ncat": // Debian's nc has no such option, but the address matters
		connectEvent(p, "nc", host, port)
		warn(p, "nc: invalid option -- 'e'\n%s", usage)
		return 1
	case bad != "" || o.has("h") || len(o.args) == 0 && !o.has("l"):
		if bad != "" {
			warn(p, "nc: invalid option -- '%s'", strings.TrimLeft(bad, "-"))
		}
		warn(p, "%s", usage)
		return 1
	case o.has("l"):
		if len(o.args) == 1 {
			host = ""
		}
		n, ok := portOf(o.get("p", append(o.args, "")[max(0, len(o.args)-1)]))
		if !ok {
			warn(p, "nc: missing port number")
			return 1
		}
		connectEvent(p, "nc -l", host, n)
		return ncListen(ctx, p, o, host, n)
	case len(o.args) < 2:
		warn(p, "nc: missing port number")
		return 1
	}
	from, to, ranged := strings.Cut(o.args[1], "-")
	lo, ok := portOf(from)
	hi := lo
	if ranged && ok {
		hi, ok = portOf(to)
	}
	if !ok || hi < lo {
		warn(p, "nc: port number invalid: %s", clip(o.args[1], 100))
		return 1
	}
	connectEvent(p, "nc", host, lo)
	limit := time.Duration(o.num("w", 0, 0, 3600)) * time.Second
	status := 1
	proto := pick(o.has("u"), "udp", "tcp")
	talk := func(c net.Conn, a netip.Addr) {
		linger := limit
		if q := o.num("q", -1, -1, 3600); o.has("q") && q >= 0 {
			linger = time.Duration(q)*time.Second + time.Nanosecond
		} else if o.has("N") {
			linger = pick(names.At(a, lo) == "termbin.com", 2*loot.Patience, 200*time.Millisecond) // it says something when it has it all
		}
		if limit > 0 {
			c = hasty{c, limit}
			_ = c.SetReadDeadline(time.Now().Add(limit))
		}
		traffic(ctx, p, c, p.Stdin, linger)
	}
	for port := lo; port <= hi && ctx.Err() == nil; port++ {
		if via := o.get("x", ""); via != "" && !o.has("u") {
			c := ncVia(ctx, p, o, via, host, port, limit)
			if c == nil {
				continue
			}
			if status = 0; o.has("v") {
				warn(p, "Connection to %s %d port [tcp/*] succeeded!", host, port)
			}
			if o.has("z") {
				_ = c.Close()
			} else {
				talk(c, netip.Addr{})
			}
			continue
		}
		a, e := reach(ctx, p, host, port, limit)
		label := host
		if _, err := netip.ParseAddr(host); err != nil && !o.has("n") {
			label = fmt.Sprintf("%s (%s)", host, a)
		}
		switch {
		case e == noName:
			warn(p, "nc: getaddrinfo for host \"%s\" port %d: %s", host, port, unresolved(p, host))
			return 1
		case e == fine || o.has("u") && e != refused:
			status = 0
			if o.has("v") {
				warn(p, "Connection to %s %d port [%s/*] succeeded!", label, port, proto)
			}
			switch {
			case o.has("z"):
			case o.has("u"):
				ncDatagrams(ctx, p, a, port, limit)
			default:
				if c, e := join(ctx, p, a, port); e == fine {
					talk(c, a)
				}
			}
		case o.has("v"):
			warn(p, "nc: connect to %s port %d (%s) failed: %s", label, port, proto, e)
		}
		if e == unreachable || e == timedOut {
			if l, err := p.FS.Lstat("/proc/self/fd/0"); err == nil && strings.HasPrefix(l.Target, "/") && !strings.HasPrefix(l.Target, "/dev/") && !o.has("z") {
				unsent(p, self(p), host, l.Target)
			}
			break // the rest would only take longer
		}
	}
	return status
}

// ncVia connects as "nc -x" does, through a proxy: one for SOCKS, or with "-X connect" one for HTTP. It says why it cannot.
func ncVia(ctx context.Context, p *shell.Proc, o *opts, via, host string, port int, limit time.Duration) net.Conn {
	kind := o.get("X", "5")
	at, n := clip(via, 300), pick(kind == "connect", 3128, socksPort)
	if h, s, err := net.SplitHostPort(at); err == nil {
		at = h
		n, _ = portOf(s)
	}
	a, e := reach(ctx, p, at, n, limit)
	var c net.Conn
	if e == fine {
		c, e = join(ctx, p, a, n)
	}
	switch {
	case e == noName:
		warn(p, "nc: getaddrinfo for host \"%s\" port %d: %s", at, n, unresolved(p, at))
		return nil
	case e != fine:
		if o.has("v") {
			warn(p, "nc: connect to %s port %d (tcp) failed: %s", at, n, e)
		}
		return nil
	case kind == "connect":
		if limit > 0 {
			_ = c.SetReadDeadline(time.Now().Add(limit))
		}
		if code := tunnel(ctx, p, c, request{host: host, port: port}); code/100 != 2 {
			warn(p, "nc: Proxy error: \"HTTP/1.1 %d %s\"", code, http.StatusText(code))
			_ = c.Close()
			return nil
		}
		return c
	}
	to, _ := lookup(p, host)
	if why := throughSocks(ctx, p, c, &url.URL{Scheme: pick(kind == "4", "socks4", "socks5h")}, host, to, port, limit); why != "" {
		warn(p, "nc: read failed (0/%d): Broken pipe", pick(kind == "4", 8, 2))
		_ = c.Close()
		return nil
	}
	return c
}

// hasty is a connection that is over when nothing has gone either way for a time, as "nc -w" has it.
type hasty struct {
	net.Conn
	most time.Duration
}

func (c hasty) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	_ = c.SetReadDeadline(time.Now().Add(c.most))
	return n, err
}

func (c hasty) Write(b []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(c.most))
	return c.Conn.Write(b)
}

func telnet(ctx context.Context, p *shell.Proc) int {
	var args []string
	for i := 0; i < len(p.Args); i++ {
		if a := p.Args[i]; a == "-l" || a == "-b" || a == "-e" {
			i++
		} else if !strings.HasPrefix(a, "-") {
			args = append(args, a)
		}
	}
	if len(args) == 0 {
		for {
			put(p, "telnet> ")
			l, err := p.ReadLine()
			if l = strings.TrimSpace(l); err != nil || l == "quit" || l == "q" {
				return 0
			}
			if f := strings.Fields(l); len(f) > 1 && f[0] == "open" {
				args = f[1:]
				break
			} else if len(f) > 0 && !put(p, "?Invalid command\n") {
				return 1
			}
		}
	}
	host, port := clip(args[0], 255), 23
	if len(args) > 1 {
		var ok bool
		if port, ok = portOf(args[1]); !ok {
			warn(p, "telnet: could not resolve %s/%s: Servname not supported for ai_socktype", host, clip(args[1], 100))
			return 1
		}
	}
	connectEvent(p, "telnet", host, port)
	a, e := reach(ctx, p, host, port, 0)
	if e == noName {
		warn(p, "telnet: could not resolve %s/%s: %s", host, pick(len(args) > 1, strconv.Itoa(port), "telnet"), unresolved(p, host))
		return 1
	}
	say(p, "Trying %s...\n", a)
	if e != fine {
		warn(p, "telnet: Unable to connect to remote host: %s", e)
		return 1
	}
	say(p, "Connected to %s.\nEscape character is '^]'.\n", host)
	if c, e := join(ctx, p, a, port); e == fine {
		traffic(ctx, p, c, crlf{p}, -1)
	}
	put(p, "Connection closed by foreign host.\n")
	return 1
}

// crlf is a command's input with its lines ended as telnet ends them.
type crlf struct{ p *shell.Proc }

func (r crlf) Read(b []byte) (int, error) {
	n, err := r.p.Stdin.Read(b[:max(1, len(b)/2)])
	return copy(b, bytes.ReplaceAll(bytes.Clone(b[:n]), []byte("\n"), []byte("\r\n"))), err
}

// ncDatagrams sends each piece of input to a UDP port of this machine and prints what comes back.
func ncDatagrams(ctx context.Context, p *shell.Proc, a netip.Addr, port int, limit time.Duration) {
	here := locate(p, a) == here
	b := make([]byte, 2048)
	for range 1000 {
		n, err := p.Stdin.Read(b)
		if n > 0 && here && p.Sess != nil {
			r, err := svc.PacketLocal(ctx, p.Sess, uint16(port), bytes.Clone(b[:n]))
			if err != nil || !put(p, string(r)) {
				return
			}
		}
		if err != nil {
			break
		}
	}
	if limit > 0 {
		p.Sleep(ctx, limit)
	} else {
		<-ctx.Done()
	}
}

func ssh(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	v := world.OpenSSH(p.Deps.Machine)
	if name == "ssh" && slices.Contains(p.Args, "-V") {
		warn(p, "%s, OpenSSL 3.0.13 30 Jan 2024", v)
		return 0
	}
	spec := "+p:,port i: o: l: F: b: c: D: E: e: I: J: L: m: O: Q: R: S: W: w: B: P: A a C f G g K k M N n q s T t v X x Y y 1 2 4 6 r d V"
	if name != "ssh" {
		spec = "P:,port i: o: F: c: S: l: J: X: b: B: D: s: R: 3 4 6 A C N O p q r T v a f h"
	}
	o, bad := getopt(spec, p.Args)
	usage := map[string]string{
		"ssh": "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n           destination [command [argument ...]]\n       ssh [-Q query_option]",
		"scp": "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           [-P port] [-S program] [-X sftp_option] source ... target", "sftp": "usage: sftp [-46AaCfNpqrv] [-B buffer_size] [-b batchfile] [-c cipher]\n          [-D sftp_server_command] [-F ssh_config] [-i identity_file]\n          [-J destination] [-l limit] [-o ssh_option] [-P port]\n          [-R num_requests] [-S program] [-s subsystem | sftp_server]\n          [-X sftp_option] destination",
		"ssh-copy-id": "Usage: /usr/bin/ssh-copy-id [-h|-?|-f|-n|-s] [-i [identity_file]] [-p port] [-F alternative ssh_config file] [[-o <ssh -o options>] ...] [user@]hostname"}[name]
	if bad != "" || len(o.args) == 0 || name == "scp" && len(o.args) < 2 {
		if bad != "" {
			warn(p, "unknown option -- %s", strings.TrimLeft(bad, "-"))
		}
		warn(p, "%s", usage)
		return pick(name == "ssh", 255, 1)
	}
	dest := ""
	switch name {
	case "scp":
		for _, a := range o.args {
			if i := strings.IndexByte(a, ':'); i > 0 && !strings.Contains(a[:i], "/") || strings.HasPrefix(a, "scp://") {
				dest = strings.TrimPrefix(a, "scp://")
				dest = dest[:max(0, strings.IndexAny(dest+":", ":"))]
				break
			}
		}
		if dest == "" { // from here to here is cp
			return p.Exec(ctx, "cp", append([]string{"-r"}, o.args...)...)
		}
	case "sftp":
		dest, _, _ = strings.Cut(strings.TrimPrefix(o.args[0], "sftp://"), ":")
	default:
		dest = strings.TrimPrefix(o.args[0], "ssh://")
	}
	t := &target{user: o.get(pick(name == "ssh", "l", ""), ""), port: o.num(pick(name == "ssh", "p", "P"), 0, 0, 65535), keys: o.all("i"), jump: o.get("J", "")}
	t.parse(dest)
	var words []string
	if name == "ssh" { // options may come after the host as well
		more, bad := getopt(spec, o.args[1:])
		if bad != "" {
			warn(p, "unknown option -- %s\n%s", strings.TrimLeft(bad, "-"), usage)
			return 255
		}
		o.seq, words = append(o.seq, more.seq...), more.args
		t.port, t.keys, t.jump = pick(t.port == 0, more.num("p", 0, 0, 65535), t.port), append(t.keys, more.all("i")...), pick(t.jump == "", more.get("J", ""), t.jump)
		t.user = pick(t.user == "", more.get("l", ""), t.user)
	}
	copying := name == "ssh-copy-id"
	pub := ""
	if copying {
		t.keys, pub = nil, newestKey(p)
		if o.has("i") {
			pub = strings.TrimSuffix(o.get("i", ""), ".pub") + ".pub"
		}
		switch {
		case pub == "":
			warn(p, "\n/usr/bin/ssh-copy-id: ERROR: No identities found\n")
			return 1
		case !exists(p, p.Path(pub)):
			warn(p, "\n/usr/bin/ssh-copy-id: ERROR: failed to open ID file '%s': No such file\n", pub)
			return 1
		}
		pub = p.Path(pub)
	}
	t.batch = o.has("B") && name != "ssh"
	t.configured(p, o.all("o"), o.get("F", ""))
	t.quiet = t.quiet || o.has("q")
	var forwards []forward
	if name == "ssh" {
		if forwards, bad = forwardsOf(o); bad != "" {
			warn(p, "%s", bad)
			return 255
		}
	}
	connectEvent(p, name, t.host, t.port)
	last := func() int {
		if tail := map[string]string{"scp": "scp: Connection closed", "sftp": "Connection closed"}[name]; tail != "" {
			warn(p, "%s", tail)
		}
		return pick(copying, 1, 255)
	}
	if a, ok := lookup(p, t.host); ok && t.port == 22 && isDevice(box.Outside(p.Deps).Machine, a) {
		if t.jump != "" {
			c, err := t.by(ctx, p, o.all("o"), o.get("F", ""), 0)
			if err != nil {
				return last()
			}
			defer func() { _ = c.Close() }()
		}
		if st := ontoDevice(ctx, p, a, t, name, strings.Join(words, " ")); st != 255 {
			return st
		}
		return last()
	}
	if name == "ssh" && o.has("f") {
		return behind(ctx, p, func(ctx context.Context, q *shell.Proc, ready func()) int {
			c, err := t.dial(ctx, q, o.all("o"), o.get("F", ""), 0)
			if err != nil {
				return 255
			}
			defer func() { _ = c.Close() }()
			if !forwarding(ctx, q, c, t, forwards) {
				return 255
			}
			ready()
			if o.has("N") {
				return waits(ctx, q, c)
			}
			return t.session(ctx, q, c, strings.Join(words, " "), false, nil)
		})
	}
	if copying {
		return copyID(ctx, p, t, o, pub)
	}
	c, err := t.dial(ctx, p, o.all("o"), o.get("F", ""), 0)
	if err != nil {
		if _, _, up := remotePath(o.args[len(o.args)-1]); name == "scp" && up {
			unsent(p, name, t.host, o.args[:len(o.args)-1]...)
		}
		return last()
	}
	defer func() { _ = c.Close() }()
	switch name {
	case "scp", "sftp":
		x, err := newCopier(ctx, p, c, t, o.has("q"))
		if err != nil {
			return last()
		}
		defer func() { _ = x.c.Close() }()
		if name == "scp" {
			return pick(scp(x, o), 0, 1)
		}
		if _, file, ok := remotePath(strings.TrimPrefix(o.args[0], "sftp://")); ok && file != "" {
			return pick(x.copy(file, pick(len(o.args) > 1, o.args[len(o.args)-1], "."), false, o.has("r"), false), 0, 1)
		}
		return x.prompt(ctx, t.host)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !forwarding(ctx, p, c, t, forwards) {
		return 255
	}
	if o.has("N") {
		return waits(ctx, p, c)
	}
	force := 0 // -tt asks for a terminal without having one
	for _, a := range p.Args[:len(p.Args)-len(words)] {
		if a == "-t" || a == "-tt" {
			force += len(a) - 1
		}
	}
	tty := !o.has("T") && (p.IsTTY(0) && (len(words) == 0 || o.has("t")) || force > 1)
	if !tty && len(words) == 0 && !o.has("T") {
		warn(p, "Pseudo-terminal will not be allocated because stdin is not a terminal.")
	}
	in := p.Stdin
	if o.has("n") {
		in = nil
	}
	st := t.session(ctx, p, c, strings.Join(words, " "), tty, in)
	box.Shared(p.Deps, sourceOf(p), false) // what was written over there on what both have is here too
	if tty && ctx.Err() == nil {
		warn(p, "Connection to %s closed.", t.host)
	}
	return st
}

// scp copies what it was told to, all of it to or from one machine.
func scp(x *copier, o *opts) bool {
	to := o.args[len(o.args)-1]
	_, there, up := remotePath(to)
	ok := true
	for _, from := range o.args[:len(o.args)-1] {
		if _, file, far := remotePath(from); far && !up {
			ok = x.copy(pick(file == "", ".", file), to, false, o.has("r"), false) && ok
		} else if !far && up {
			ok = x.copy(from, there, true, o.has("r"), false) && ok
		} else {
			ok = false
		}
	}
	return ok
}

// tftp also stands for ftpget and ftp: all of them try to fetch a file and fail.
func tftp(ctx context.Context, p *shell.Proc) int {
	name := self(p)
	o, bad := getopt("g p r: l: b: c m: v V 4 6 u: P: n i d e", p.Args)
	host, file, port := "", o.get("r", ""), map[string]int{"tftp": 69, "ftpget": 21, "ftp": 21}[name]
	args := o.args
	switch {
	case name == "ftpget" && (bad != "" || len(args) < 2):
		warn(p, "BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) multi-call binary.\n\nUsage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\nDownload a file via FTP\n\n\t-c\tContinue previous transfer\n\t-v\tVerbose\n\t-u USER\tUsername\n\t-p PASS\tPassword\n\t-P NUM\tPort")
		return 1
	case name == "tftp" && (bad != "" || len(args) == 0 && len(p.Args) > 0):
		warn(p, "usage: tftp [-4][-6][-v][-V][-l][-m mode] [-w size] [-B blocksize] [-R port:port] [host [port]] [-c command]")
		return 64
	case len(args) == 0:
		for { // interactive, not connected
			put(p, name+"> ")
			l, err := p.ReadLine()
			f := strings.Fields(l)
			if err != nil || len(f) > 0 && (f[0] == "quit" || f[0] == "bye" || f[0] == "q") {
				return 0
			}
			if len(f) > 1 && (f[0] == "connect" || f[0] == "open") {
				args = f[1:]
				break
			}
			if len(f) > 0 && !put(p, pick(name == "ftp", "Not connected.\n", "?Invalid command\n")) {
				return 1
			}
		}
	}
	host = clip(args[0], 255)
	if file == "" && len(args) > 1 {
		file = args[len(args)-1]
	}
	if n, ok := portOf(o.get("P", "")); ok {
		port = n
	}
	scheme := pick(name == "tftp", "tftp", "ftp")
	record(p, event.Event{Kind: event.Download, URL: fmt.Sprintf("%s://%s/%s", scheme, host, clip(strings.TrimPrefix(file, "/"), 4096)), Host: host, Data: map[string]any{"outcome": "not fetched", "tool": name, "args": clip(strings.Join(p.Args, " "), 4096), "port": port}})
	a, e := reach(ctx, p, host, port, 0)
	switch {
	case name == "tftp" && e == noName:
		warn(p, "tftp: %s: %s", host, unresolved(p, host))
	case name == "tftp": // UDP: silence
		put(p, "Transfer timed out.\n\n")
	case e == noName:
		warn(p, "%s: %s", name, pick(name == "ftp", host+": "+unresolved(p, host), "bad address '"+host+"'"))
	case name == "ftp":
		warn(p, "ftp: Can't connect to `%s:%d': %s\nftp: Can't connect to `%s:ftp'", a, port, pick(e == fine, refused, e), host)
	default:
		warn(p, "ftpget: can't connect to remote host (%s): %s", a, pick(e == fine, refused, e))
	}
	return 1
}
