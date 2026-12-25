package sys

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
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
		if n < 1024 && !root(p) {
			warn(p, "nc: Permission denied")
			return 1
		}
		if slices.ContainsFunc(listening(p), func(s world.Socket) bool { return int(s.Local.Port()) == n }) {
			warn(p, "nc: Address already in use")
			return 1
		}
		if o.has("v") {
			warn(p, "Listening on 0.0.0.0 %d", n)
		}
		for p.Sleep(ctx, time.Minute) { // nobody can call
		}
		return 130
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
	for port := lo; port <= hi && ctx.Err() == nil; port++ {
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
					linger := limit
					if q := o.num("q", -1, -1, 3600); o.has("q") && q >= 0 {
						linger = time.Duration(q)*time.Second + time.Nanosecond
					} else if o.has("N") {
						linger = 200 * time.Millisecond
					}
					traffic(ctx, p, c, p.Stdin, linger)
				}
			}
		case o.has("v"):
			warn(p, "nc: connect to %s port %d (%s) failed: %s", label, port, proto, e)
		}
		if e == unreachable || e == timedOut {
			break // the rest would only take longer
		}
	}
	return status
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
	user := o.get(pick(name == "ssh", "l", ""), p.User.Name)
	host := clip(dest, 512)
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		user, host = host[:i], host[i+1:]
	}
	port := o.num(pick(name == "ssh", "p", "P"), 22, 1, 65535)
	limit := time.Duration(0)
	batch := false
	for _, x := range o.all("o") {
		k, v, ok := strings.Cut(x, "=")
		if !ok {
			k, v, _ = strings.Cut(x, " ")
		}
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && strings.EqualFold(k, "ConnectTimeout") && n > 0 && n < 3600 {
			limit = time.Duration(n) * time.Second
		}
		batch = batch || strings.EqualFold(k, "BatchMode") && strings.EqualFold(v, "yes")
	}
	connectEvent(p, name, host, port)
	a, e := reach(ctx, p, host, port, limit)
	tail := map[string]string{"scp": "\nscp: Connection closed", "sftp": "\nConnection closed"}[name]
	far := locate(p, a) == neighbour
	if e == fine && port == 22 && isDevice(box.Outside(p.Deps).Machine, a) && name == "ssh" {
		return ontoDevice(ctx, p, a, user, host, strings.Join(o.args[1:], " "), batch)
	}
	switch {
	case e == noName:
		warn(p, "ssh: Could not resolve hostname %s: %s%s", host, unresolved(p, host), tail)
	case e == fine && far && port != 22:
		warn(p, "kex_exchange_identification: read: Connection reset by peer\r\nConnection reset by %s port %d%s", a, port, tail)
	case e == fine && far && (!p.IsTTY(0) || batch):
		warn(p, "%s@%s: Permission denied (publickey,password).%s", user, host, tail)
	case e != fine:
		warn(p, "ssh: connect to host %s port %d: %s%s", host, port, e, tail)
	case !p.IsTTY(0) || batch:
		warn(p, "Host key verification failed.%s", tail)
	default: // this machine or another node: every password is wrong, and kept
		for i := range 3 {
			say(p, "%s@%s's password: ", user, host)
			restore := p.Terminal(false, false)
			pw, err := p.ReadLine()
			restore()
			put(p, "\n")
			if err != nil {
				break
			}
			record(p, event.Event{Kind: event.Login, User: user, Password: pw, Host: host, Data: map[string]any{"accepted": false, "tool": name}})
			if !pause(ctx, p, 1800*time.Millisecond) {
				return 130
			}
			if i < 2 {
				warn(p, "Permission denied, please try again.")
			}
		}
		warn(p, "%s@%s: Permission denied (publickey,password).%s", user, host, tail)
	}
	return pick(name == "ssh-copy-id", 1, 255)
}

func sshKeygen(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("t: b: f: N: P: C: q y l v p R: F: A a: m: e i E: H r: Y: h", p.Args)
	if bad != "" {
		warn(p, "unknown option -- %s\nusage: ssh-keygen [-q] [-a rounds] [-b bits] [-C comment] [-f output_keyfile]\n                  [-m format] [-N new_passphrase] [-O option]\n                  [-t dsa | ecdsa | ecdsa-sk | ed25519 | ed25519-sk | rsa]\n                  [-w provider] [-Z cipher]", strings.TrimLeft(bad, "-"))
		return 1
	}
	if o.has("R", "F", "A", "H") {
		return 0
	}
	file := o.get("f", "")
	ask := func(q string) string {
		put(p, q)
		l, err := p.ReadLine()
		if err != nil {
			put(p, "\n")
		}
		return l
	}
	quiet := o.has("q")
	if !quiet && !o.has("l", "y") {
		put(p, "Generating public/private ed25519 key pair.\n")
	}
	if file == "" {
		def := p.User.Home + "/.ssh/id_ed25519"
		if file = ask("Enter file in which to save the key (" + def + "): "); file == "" {
			file = def
		}
	}
	file = p.Path(clip(file, 1024))
	if o.has("l", "y") {
		b, err := p.FS.ReadFile(file)
		if err != nil {
			warn(p, "%s: No such file or directory", file)
			return 255
		}
		if pub, err := p.FS.ReadFile(file + ".pub"); err == nil && o.has("y") {
			b = pub
		}
		f := strings.Fields(clip(string(b), 16<<10))
		if len(f) > 1 && o.has("l") {
			say(p, "256 SHA256:%s %s (ED25519)\n", fingerprint(f[1]), append(f, "no comment")[2])
			return 0
		}
		put(p, strings.TrimSpace(string(b))+"\n")
		return 0
	}
	if exists(p, file) && ask(file+" already exists.\nOverwrite (y/n)? ") != "y" {
		return 1
	}
	if !o.has("N") {
		ask("Enter passphrase (empty for no passphrase): ")
		ask("Enter same passphrase again: ")
	}
	comment := clip(o.get("C", p.User.Name+"@"+hostName(p)), 512)
	label := fmt.Sprintf("keygen/%s/%d", file, p.Now().UnixNano())
	priv, pub := world.SSHKey(p.Deps.Machine, label, comment)
	_ = p.FS.MkdirAll(path.Dir(file), 0o700)
	if err := ownFS(p).WriteFile(file, []byte(priv), 0o600); err != nil {
		warn(p, "Saving key \"%s\" failed: Permission denied", file)
		return 1
	}
	_ = ownFS(p).WriteFile(file+".pub", []byte(strings.TrimSpace(pub)+"\n"), 0o644)
	p.Deps.Access.Made(sourceOf(p), "SHA256:"+fingerprint(strings.Fields(pub)[1]))
	if !quiet {
		say(p, "Your identification has been saved in %s\nYour public key has been saved in %s.pub\nThe key fingerprint is:\nSHA256:%s %s\nThe key's randomart image is:\n+--[ED25519 256]--+\n", file, file, fingerprint(strings.Fields(pub)[1]), comment)
		put(p, randomart(strings.Fields(pub)[1]))
		put(p, "+----[SHA256]-----+\n")
	}
	return 0
}

// fingerprint is the SHA-256 name of a public key given in base64.
func fingerprint(key string) string {
	b, _ := base64.StdEncoding.DecodeString(key)
	h := sha256.Sum256(b)
	return base64.RawStdEncoding.EncodeToString(h[:])
}

// randomart is OpenSSH's drunken bishop: it walks the board two bits of the hash at a time.
func randomart(key string) string {
	b, _ := base64.StdEncoding.DecodeString(key)
	var board [9][17]int
	x, y := 8, 4
	for _, c := range sha256.Sum256(b) {
		for range 4 {
			x = min(16, max(0, x+pick(c&1 != 0, 1, -1)))
			y = min(8, max(0, y+pick(c&2 != 0, 1, -1)))
			board[y][x]++
			c >>= 2
		}
	}
	const marks = " .o+=*BOX@%&#/^"
	var s strings.Builder
	for j, row := range board {
		s.WriteByte('|')
		for i, n := range row {
			switch {
			case i == x && j == y:
				s.WriteByte('E')
			case i == 8 && j == 4:
				s.WriteByte('S')
			default:
				s.WriteByte(marks[min(n, len(marks)-1)])
			}
		}
		s.WriteString("|\n")
	}
	return s.String()
}

func socat(ctx context.Context, p *shell.Proc) int {
	var args []string
	for i := 0; i < len(p.Args); i++ {
		if a := p.Args[i]; a == "-T" || a == "-t" || a == "-b" {
			i++
		} else if a == "-V" {
			put(p, "socat by Gerhard Rieger and contributors - see www.dest-unreach.org\nsocat version 1.8.0.0 on 31 Mar 2024 23:40:49\n")
			return 0
		} else if !strings.HasPrefix(a, "-") || a == "-" {
			args = append(args, a)
		}
	}
	log := func(level, f string, a ...any) {
		warn(p, "%s socat[%d] %s %s", p.Now().UTC().Format("2006/01/02 15:04:05"), p.PID, level, fmt.Sprintf(f, a...))
	}
	if len(args) != 2 {
		log("E", "exactly 2 addresses required (there are %d); use option \"-h\" for help", len(args))
		return 1
	}
	if strings.Contains(strings.ToUpper(strings.Join(args, " ")), "EXEC:") || strings.Contains(strings.ToUpper(strings.Join(args, " ")), "SYSTEM:") {
		tag(p, "reverse-shell")
	}
	var c net.Conn
	for _, a := range args {
		kind, rest, _ := strings.Cut(a, ":")
		rest, _, _ = strings.Cut(rest, ",")
		kind = strings.ToUpper(kind)
		switch {
		case strings.Contains(kind, "LISTEN"):
			n, ok := portOf(rest)
			if !ok {
				log("E", "getaddrinfo(\"NULL\", \"%s\", {1,2,1,6}, {}): Servname not supported for ai_socktype", clip(rest, 100))
				return 1
			}
			connectEvent(p, "socat listen", "", n)
			for p.Sleep(ctx, time.Minute) {
			}
			return 130
		case strings.HasPrefix(kind, "TCP") || strings.HasPrefix(kind, "OPENSSL") || strings.HasPrefix(kind, "UDP") || strings.HasPrefix(kind, "SSL"):
			i := strings.LastIndexByte(rest, ':')
			if i < 0 {
				log("E", "%s: wrong number of parameters (1 instead of 2)", clip(a, 200))
				return 1
			}
			host := clip(strings.Trim(rest[:i], "[]"), 255)
			port, _ := portOf(rest[i+1:])
			connectEvent(p, "socat", host, port)
			addr, e := reach(ctx, p, host, port, 0)
			if e == noName {
				log("E", "getaddrinfo(\"%s\", \"NULL\", {1,0,1,6}, {}): %s", host, unresolved(p, host))
				return 1
			}
			if e != fine {
				log("E", "connect(5, AF=2 %s:%d, 16): %s", addr, port, e)
				return 1
			}
			if c == nil && strings.HasPrefix(kind, "TCP") {
				c, _ = join(ctx, p, addr, port)
			}
		}
	}
	if c == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(p.Stdin, 1<<20))
		return 0
	}
	if args[0] == "-" || args[1] == "-" || strings.HasPrefix(strings.ToUpper(args[0]), "STDIO") || strings.HasPrefix(strings.ToUpper(args[1]), "STDIO") {
		traffic(ctx, p, c, p.Stdin, 500*time.Millisecond)
		return 0
	}
	_ = c.Close()
	return 0
}

func nmap(ctx context.Context, p *shell.Proc) int {
	var hosts []string
	all, sweep := false, slices.Contains(p.Args, "-sn") || slices.Contains(p.Args, "-sP")
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "--version" || a == "-V":
			put(p, "Nmap version 7.94SVN ( https://nmap.org )\nPlatform: x86_64-pc-linux-gnu\n")
			return 0
		case slices.Contains([]string{"-p", "-oN", "-oG", "-oX", "-oA", "-iL", "--script", "--min-rate", "--max-retries", "--host-timeout", "-T", "--top-ports", "-e", "-S", "--exclude"}, a):
			i++
			all = all || a == "-p" && i < len(p.Args)
		case !strings.HasPrefix(a, "-"):
			hosts = append(hosts, clip(a, 255))
		case strings.HasPrefix(a, "-p"):
			all = true
		}
	}
	if len(hosts) == 0 {
		put(p, "Nmap 7.94SVN ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\nSEE THE MAN PAGE (https://nmap.org/book/man.html) FOR MORE OPTIONS AND EXAMPLES\nWARNING: No targets were specified, so 0 hosts scanned.\n")
		return 255
	}
	say(p, "Starting Nmap 7.94SVN ( https://nmap.org ) at %s\n", p.Now().UTC().Format("2006-01-02 15:04 MST"))
	up, total := 0, 0
	at := p.Now()
	for _, h := range hosts[:min(len(hosts), 16)] {
		connectEvent(p, "nmap", h, 0)
		if pre, err := netip.ParsePrefix(h); err == nil {
			total += 1 << min(20, max(0, pre.Addr().BitLen()-pre.Bits()))
			if !pause(ctx, p, 4*time.Second) {
				return 130
			}
			for _, x := range world.Peers(p.Deps.Machine) {
				if pre.Contains(x.IP) {
					up++
					say(p, "Nmap scan report for %s.%s (%s)\nHost is up (0.00018s latency).\n", x.Name, p.Deps.Machine.Domain, x.IP)
					if !sweep {
						say(p, "All 1000 scanned ports on %s.%s (%s) are in ignored states.\nNot shown: 1000 closed tcp ports (reset)\n", x.Name, p.Deps.Machine.Domain, x.IP)
					}
					say(p, "MAC Address: %s (NVIDIA)\n%s", strings.ToUpper(x.MAC), pick(sweep, "", "\n"))
				}
			}
			devices := names.Devices(box.Outside(p.Deps).Machine)
			slices.SortFunc(devices, func(a, b world.Host) int { return a.IP.Compare(b.IP) })
			for _, x := range devices {
				if pre.Contains(x.IP) {
					up++
					surveyed(p, x.Name+"."+p.Deps.Machine.Domain, x.IP, sweep, pick(all, 65535, 1000))
				}
			}
			continue
		}
		total++
		a, ok := lookup(p, h)
		if !ok {
			warn(p, "Failed to resolve \"%s\".", h)
			total--
			continue
		}
		if behind(p, a) {
			if up++; !pause(ctx, p, 2*time.Second) {
				return 130
			}
			name := h
			if h == a.String() {
				name = cmpOr(names.Reverse(p.Deps, a), h)
			}
			surveyed(p, name, a, sweep, pick(all, 65535, 1000))
			continue
		}
		at := locate(p, a)
		if at == outside && names.Reaches(p.Deps, a, 0) {
			up++
			if !pause(ctx, p, 2*time.Second) {
				return 130
			}
			say(p, "Nmap scan report for %s (%s)\nHost is up (%.4fs latency).\nNot shown: %d filtered tcp ports (no-response)\nPORT    STATE SERVICE\n", h, a, rtt(p, a, 0)/1000, pick(all, 65535, 1000)-2)
			for _, n := range []int{53, 80, 443, 853} {
				if names.Reaches(p.Deps, a, n) {
					say(p, "%-7s open  %s\n", fmt.Sprintf("%d/tcp", n), map[int]string{53: "domain", 80: "http", 443: "https", 853: "domain-s"}[n])
				}
			}
			put(p, "\n")
			continue
		}
		switch at {
		case here:
			up++
			say(p, "Nmap scan report for %s (%s)\nHost is up (0.0000040s latency).\n", h, a)
			var ports []int
			for _, s := range listening(p) {
				if n := int(s.Local.Port()); !s.UDP && !slices.Contains(ports, n) {
					ports = append(ports, n)
				}
			}
			slices.Sort(ports)
			say(p, "Not shown: %d closed tcp ports (reset)\nPORT      STATE SERVICE\n", pick(all, 65535, 1000)-len(ports))
			for _, n := range ports {
				say(p, "%-9s open  %s\n", fmt.Sprintf("%d/tcp", n), map[int]string{22: "ssh", 53: "domain", 80: "http", 111: "rpcbind", 443: "https", 1883: "mqtt", 5555: "freeciv", 6379: "redis", 8000: "http-alt", 9100: "jetdirect"}[n]+pick(map[int]bool{22: true, 53: true, 80: true, 111: true, 443: true, 1883: true, 5555: true, 6379: true, 8000: true, 9100: true}[n], "", "unknown"))
			}
			put(p, "\n")
		default:
			if !pause(ctx, p, 3*time.Second) {
				return 130
			}
			if len(hosts) == 1 {
				put(p, "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n")
			}
		}
	}
	say(p, "Nmap done: %d IP address%s (%d host%s up) scanned in %.2f seconds\n", total, plural(total, "", "es"), up, plural(up, "", "s"), p.Now().Sub(at).Seconds()+0.06)
	return 0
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
