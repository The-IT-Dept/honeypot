package sys

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// nmapPorts are the ports that something on the site may listen on and nmap has a name for; a * stands before those that
// are among the thousand it tries when it is not told which.
var nmapPorts = func() map[int]string {
	m := map[int]string{}
	for _, f := range strings.Fields("*21/ftp *22/ssh *23/telnet *25/smtp *53/domain *80/http *111/rpcbind *443/https *445/microsoft-ds *623/asf-rmcp *853/domain-s *873/rsync 1883/mqtt *2049/nfs 2375/docker 2379/etcd-client 2380/etcd-server *3000/ppp *3001/nessus *3128/squid-http *3306/mysql *3389/ms-wbt-server *5000/upnp *5432/postgresql *5555/freeciv *5900/vnc 6379/redis 6443/sun-sr-https *8000/http-alt *8001/vcom-tunnel *8008/http *8080/http-proxy *8081/blackice-icecap *8443/https-alt *8888/sun-answerbook *9000/cslistener *9001/tor-orport *9090/zeus-admin 9093/copycat *9091/xmltec-xmlmail *9100/jetdirect 27017/mongod") {
		n, name, _ := strings.Cut(strings.TrimPrefix(f, "*"), "/")
		i, _ := strconv.Atoi(n)
		m[i] = pick(f[0] == '*', "*", "") + name
	}
	return m
}()

// vendors are the makers of the site's network cards, as nmap has them.
var vendors = map[string]string{"A0:88:C2": "Mellanox Technologies", "B8:3F:D2": "Mellanox Technologies", "E0:9D:73": "Mellanox Technologies", "00:1C:73": "Arista Networks", "6C:3C:8C": "Dell", "C4:CB:E1": "Dell", "B0:7B:25": "Dell", "B4:96:91": "Intel Corporate"}

// nmapVersion is what -sV makes of the programs that it finds.
var nmapVersion = map[string]string{
	"domain": "domain ISC BIND " + strings.TrimSuffix(world.BIND.Version, "-Ubuntu") + " (Ubuntu Linux)", "nfs": "nfs 3-4 (RPC #100003)", "rpcbind": "rpcbind 2-4 (RPC #100000)", "squid-http": "http-proxy Squid http proxy", "postgresql": "postgresql PostgreSQL DB",
	"redis": "redis Redis key-value store", "zeus-admin": "http Golang net/http server", "copycat": "http Golang net/http server", "jetdirect": "http Golang net/http server", "http": "http nginx", "https": "ssl/http nginx", "sun-sr-https": "ssl/http Golang net/http server",
	"cslistener": "http Golang net/http server", "tor-orport": "http Golang net/http server",
}

// spans reads nmap's lists of numbers: 22,80,1000-2000,-100 and - for all.
func spans(s string, limit int) (l [][2]int) {
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimLeft(f, "TUS:")
		a, b, two := strings.Cut(f, "-")
		from, e1 := strconv.Atoi(cmp.Or(a, "0"))
		to, e2 := strconv.Atoi(cmp.Or(b, strconv.Itoa(limit)))
		if !two {
			to, e2 = from, e1
		}
		if e1 != nil || e2 != nil || from > to || to > limit || len(l) > 1000 {
			return nil
		}
		l = append(l, [2]int{from, to})
	}
	return l
}

func within(l [][2]int, n int) bool {
	return slices.ContainsFunc(l, func(s [2]int) bool { return s[0] <= n && n <= s[1] })
}

// target4 reads a target that stands for many addresses, 192.0.2.0/24 or 192.0.2.1-20,30, and says how many.
func target4(s string) (has func(netip.Addr) bool, n int) {
	if pre, err := netip.ParsePrefix(s); err == nil {
		return pre.Masked().Contains, 1 << min(32, max(0, pre.Addr().BitLen()-pre.Bits()))
	}
	o := strings.Split(s, ".")
	if len(o) != 4 || strings.Trim(s, "0123456789.,-*") != "" {
		return nil, 0
	}
	var in [4][][2]int
	n = 1
	for i, f := range o {
		if in[i] = spans(strings.ReplaceAll(f, "*", "-"), 255); in[i] == nil {
			return nil, 0
		}
		c := 0
		for _, x := range in[i] {
			c += x[1] - x[0] + 1
		}
		n *= min(c, 256)
	}
	return func(a netip.Addr) bool {
		if !a.Is4() {
			return false
		}
		for i, b := range a.As4() {
			if !within(in[i], int(b)) {
				return false
			}
		}
		return true
	}, n
}

// survey is what one run of nmap was asked for.
type survey struct {
	ports                            [][2]int // none: the usual thousand
	tried                            int
	sweep, version, open, udp, quiet bool
	noPing, numeric                  bool
	grep, xml                        io.Writer
}

func nmap(ctx context.Context, p *shell.Proc) int {
	s := survey{tried: 1000}
	var hosts []string
	files := map[string]string{}
	valued := strings.Fields("-p -oN -oG -oX -oA -oS -iL -iR --script --script-args --min-rate --max-rate --max-retries --host-timeout --top-ports -e -S -g --source-port --exclude --excludefile --exclude-ports --min-parallelism --max-parallelism --min-hostgroup --max-hostgroup --max-rtt-timeout --min-rtt-timeout --initial-rtt-timeout --dns-servers --scan-delay --max-scan-delay --ttl --data-length --version-intensity --stats-every --port-ratio -D --proxies")
	for i := 0; i < len(p.Args); i++ {
		a, v := p.Args[i], ""
		if strings.HasPrefix(a, "--") {
			a, v, _ = strings.Cut(a, "=")
		} else if len(a) > 2 && strings.HasPrefix(a, "-p") {
			a, v = "-p", a[2:]
		}
		if v == "" && slices.Contains(valued, a) {
			if i++; i == len(p.Args) {
				warn(p, "%s: option '%s' requires an argument\nSee the output of nmap -h for a summary of options.", self(p), a)
				return 255
			}
			v = p.Args[i]
		}
		switch {
		case a == "--version" || a == "-V":
			put(p, "Nmap version 7.94SVN ( https://nmap.org )\nPlatform: x86_64-pc-linux-gnu\n")
			return 0
		case a == "-p":
			if s.ports = spans(v, 65535); s.ports == nil {
				warn(p, "Error #486: Your port specifications are illegal.  Example of proper form: \"-100,200-1024,T:3000-4000,U:60000-\"\nQUITTING!")
				return 1
			}
			s.tried = 0
			for _, x := range s.ports {
				s.tried += x[1] - max(1, x[0]) + 1
			}
			s.tried = min(s.tried, 65535)
		case a == "--top-ports":
			s.tried, _ = strconv.Atoi(v)
			s.tried = min(max(s.tried, 1), 65535)
		case a == "-F":
			s.tried = 100
		case a == "-sn" || a == "-sP":
			s.sweep = true
		case a == "-sV" || a == "-A":
			s.version = true
		case a == "-sU":
			s.udp = true
		case a == "-Pn" || a == "-P0" || a == "-PN":
			s.noPing = true
		case a == "-n":
			s.numeric = true
		case a == "--open":
			s.open = true
		case a == "-iL":
			var b []byte
			if v == "-" {
				b, _ = io.ReadAll(io.LimitReader(p.Stdin, 64<<10))
			} else if f, err := p.FS.ReadFile(p.Path(v)); err == nil {
				b = f
			} else {
				warn(p, "Failed to open input file %s for reading\nQUITTING!", v)
				return 1
			}
			hosts = append(hosts, strings.Fields(string(b[:min(len(b), 64<<10)]))...)
		case strings.HasPrefix(a, "-o") && len(a) == 3:
			files[a[2:]] = v
		case !strings.HasPrefix(a, "-"):
			hosts = append(hosts, clip(a, 255))
		}
	}
	if len(hosts) == 0 {
		put(p, "Nmap 7.94SVN ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\nSEE THE MAN PAGE (https://nmap.org/book/man.html) FOR MORE OPTIONS AND EXAMPLES\nWARNING: No targets were specified, so 0 hosts scanned.\n")
		return 255
	}
	if s.udp && p.User.UID != 0 {
		put(p, "You requested a scan type which requires root privileges.\nQUITTING!\n")
		return 1
	}
	at := p.Now()
	head := fmt.Sprintf("# Nmap 7.94SVN scan initiated %s as: %s\n", at.UTC().Format(time.ANSIC), clip(strings.TrimSpace("nmap "+strings.Join(p.Args, " ")), 1024))
	var normal, grep, xml strings.Builder // no more than the site's few machines and 256 targets
	if files["A"] != "" {
		files["N"], files["G"], files["X"] = files["A"]+".nmap", files["A"]+".gnmap", files["A"]+".xml"
	}
	s.quiet = files["N"] == "-" || files["G"] == "-" || files["X"] == "-"
	s.grep, s.xml = &grep, &xml
	tell := func(f string, args ...any) {
		l := fmt.Sprintf(f, args...)
		normal.WriteString(l)
		if !s.quiet {
			put(p, l)
		}
	}
	tell("Starting Nmap 7.94SVN ( https://nmap.org ) at %s\n", at.UTC().Format("2006-01-02 15:04 MST"))
	up, total := 0, 0
	for _, h := range hosts[:min(len(hosts), 256)] {
		if ctx.Err() != nil {
			return 130
		}
		connectEvent(p, "nmap", h, 0)
		if has, n := target4(h); has != nil && n != 1 {
			total += n
			if !pause(ctx, p, min(15*time.Second, 2*time.Second+time.Duration(n)*2*time.Millisecond)) {
				return 130
			}
			l := world.Hosts(p.Deps.Machine)
			if g := p.Deps.Machine.Gateway; !slices.ContainsFunc(l, func(x world.Host) bool { return x.IP == g }) {
				l = append(l, world.Host{Name: "_gateway", IP: g})
			}
			l = append(l, names.Devices(p.Deps.Machine)...)
			slices.SortFunc(l, func(a, b world.Host) int { return a.IP.Compare(b.IP) })
			if i := slices.IndexFunc(l, func(x world.Host) bool { return locate(p, x.IP) == here }); i >= 0 { // itself comes last
				l = append(slices.Delete(l, i, i+1), world.Host{IP: p.Deps.Machine.PrivateIP})
			}
			for _, x := range l {
				if has(x.IP) && locate(p, x.IP) != nobody && ctx.Err() == nil {
					up++
					s.report(ctx, p, tell, "", x.IP)
				}
			}
			continue
		}
		a, ok := lookup(p, h)
		if !ok {
			warn(p, "Failed to resolve \"%s\".", h)
			continue
		}
		total++
		if l := locate(p, a); l == nobody || l == outside && !names.Reaches(p.Deps, a, 0) && !s.noPing {
			if !pause(ctx, p, 3*time.Second) {
				return 130
			}
			switch {
			case s.noPing:
				up++
				tell("Nmap scan report for %s\nHost is up.\nAll %d scanned ports on %s are in ignored states.\nNot shown: %d filtered tcp ports (no-response)\n\n", s.called(p, h, a), s.tried, s.called(p, h, a), s.tried)
			case len(hosts) == 1:
				tell("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n")
			}
			continue
		}
		up++
		s.report(ctx, p, tell, h, a)
	}
	if ctx.Err() != nil {
		return 130
	}
	took := p.Now().Sub(at).Seconds() + 0.06
	if s.version && !s.sweep && up > 0 {
		tell("Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .\n")
	}
	done := fmt.Sprintf("%d IP address%s (%d host%s up) scanned in %.2f seconds\n", total, plural(total, "", "es"), up, plural(up, "", "s"), took)
	_, rest, _ := strings.Cut(normal.String(), "\n")
	tail := fmt.Sprintf("# Nmap done at %s -- %s", p.Now().UTC().Format(time.ANSIC), done)
	frame := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" args=\"%s\" start=\"%d\" version=\"7.94SVN\" xmloutputversion=\"1.05\">\n", html.EscapeString(clip("nmap "+strings.Join(p.Args, " "), 1024)), at.Unix())
	stats := fmt.Sprintf("<runstats><finished time=\"%d\" elapsed=\"%.2f\" exit=\"success\"/><hosts up=\"%d\" down=\"%d\" total=\"%d\"/>\n</runstats>\n</nmaprun>\n", p.Now().Unix(), took, up, total-up, total)
	for k, text := range map[string]string{"N": head + rest + tail, "G": head + grep.String() + tail, "X": frame + xml.String() + stats} {
		switch files[k] {
		case "":
		case "-":
			put(p, text)
		default:
			if err := p.FS.WriteFile(p.Path(files[k]), []byte(text), 0o644); err != nil {
				warn(p, "Failed to open %s output file %s for writing\nQUITTING!", map[string]string{"N": "normal", "G": "grepable", "X": "XML"}[k], files[k])
				return 1
			}
		}
	}
	if !s.quiet {
		put(p, "Nmap done: "+done)
	}
	return 0
}

// called is how a report names a: as it was asked for, or as the DNS server knows it.
func (s survey) called(p *shell.Proc, asked string, a netip.Addr) string {
	if asked != "" && asked != a.String() {
		return fmt.Sprintf("%s (%s)", asked, a)
	}
	if a == p.Deps.Machine.Gateway && !s.numeric {
		return fmt.Sprintf("_gateway (%s)", a)
	}
	if n := names.Reverse(p.Deps, a); n != "" && !s.numeric {
		return fmt.Sprintf("%s (%s)", n, a)
	}
	return a.String()
}

// poolPorts are the ports of a pool that a scan of all of them finds.
var poolPorts = []int{80, 443, 3333, 5555, 7777, 8080, 9999, 14433, 14444}

// report is what nmap prints of a machine that is up: the ports that every other tool gets through to.
func (s survey) report(ctx context.Context, p *shell.Proc, tell func(string, ...any), asked string, a netip.Addr) {
	at := locate(p, a)
	raw := p.User.UID == 0
	why := pick(raw, "reset", "conn-refused")
	var open, shut []int
	switch at {
	case here, neighbour:
		if l, ok := gearPorts(box.Outside(p.Deps).Machine, a); ok {
			if _, controller := bmc.At(p.Deps.Machine, a); s.udp && controller {
				l = []int{623}
			} else if s.udp {
				l = nil
			}
			open = slices.DeleteFunc(l, func(n int) bool { return !s.wants(n) })
			break
		}
		q := p
		if at == neighbour {
			q = onPeer(ctx, p, a)
		}
		if q == nil {
			break
		}
		for n := range s.candidates(sockets(q)) {
			if _, ok := socketAt(q, a, n, s.udp); ok {
				open = append(open, n)
			}
		}
	case outside:
		why = "no-response"
		out, mines := wayOut(p), names.Mines(p.Deps, a)
		for n := 1; n < 65536 && !s.udp; n++ {
			// A pool takes miners at any port that one tries, and any address at those that miners know: to one who asks for
			// all of them that would be a host like no other.
			if s.wants(n) && (s.tried <= 100 || mines && slices.Contains(poolPorts, n) || !mines && !pool.Port(n)) {
				if s.tried > 100 && names.Decide(p.Deps, a, n) == names.Silent {
					continue // before the machine's rules are gone through, of which there may be a thousand
				}
				switch out(a, n) {
				case names.Open:
					open = append(open, n)
				case names.Refused:
					shut = append(shut, n)
				}
			}
		}
	}
	shown := append(slices.Clone(open), shut...) // nmap has the refused ones in its list where most are silent
	slices.Sort(open)
	slices.Sort(shown)
	latency := fmt.Sprintf("%.5fs", rtt(p, a, 0)/1000)
	proto := pick(s.udp, "udp", "tcp")
	name := s.called(p, asked, a)
	_, _ = fmt.Fprintf(s.grep, "Host: %s (%s)\tStatus: Up\n", a, strings.TrimSuffix(strings.Split(name, " (")[0], a.String()))
	if !s.sweep && !pause(ctx, p, time.Duration(200+s.tried/20)*time.Millisecond) || s.open && !s.sweep && len(open) == 0 {
		return
	}
	mac := ""
	near := world.Neighbours(p.Deps.Machine)
	if i := slices.IndexFunc(near, func(h world.Host) bool { return h.IP == a }); i >= 0 && at == neighbour && raw && apart(p) == nil {
		addr := strings.ToUpper(near[i].MAC)
		mac = "MAC Address: " + addr + " (" + cmp.Or(vendors[addr[:min(8, len(addr))]], "Unknown") + ")\n"
	}
	few := s.ports != nil && s.tried-len(shown) < 26 && !s.open // so few that nmap lists them, whatever they are
	tell("Nmap scan report for %s\nHost is up (%s latency).\n", name, latency)
	left := max(0, s.tried-len(shown))
	state := pick(at == outside, "filtered", "closed")
	switch {
	case s.sweep:
		tell("%s", mac)
		return
	case len(shown) == 0 && !few:
		tell("All %d scanned ports on %s are in ignored states.\nNot shown: %d %s %s ports (%s)\n%s\n", s.tried, name, left, state, proto, pick(s.udp, "port-unreach", why), mac)
		return
	case left > 0 && (left >= 26 || s.ports == nil):
		tell("Not shown: %d %s %s port%s (%s)\n", left, state, proto, plural(left, "", "s"), pick(s.udp, "port-unreach", why))
	}
	rows := [][4]string{{"PORT", "STATE", "SERVICE", "VERSION"}}
	listed := pick(s.open, open, shown)
	if few {
		listed = nil
		for n := 1; n < 65536; n++ {
			if s.wants(n) {
				listed = append(listed, n)
			}
		}
	}
	var g, x []string
	for _, n := range listed {
		svc := cmp.Or(strings.TrimPrefix(nmapPorts[n], "*"), "unknown")
		st, ver := pick(slices.Contains(open, n), "open", pick(slices.Contains(shut, n), "closed", state)), ""
		if st == "open" && s.version {
			svc, ver = s.probe(ctx, p, a, n, svc)
		}
		rows = append(rows, [4]string{fmt.Sprintf("%d/%s", n, proto), st, svc, ver})
		x = append(x, fmt.Sprintf("<port protocol=\"%s\" portid=\"%d\"><state state=\"%s\"/><service name=\"%s\" product=\"%s\"/></port>", proto, n, st, svc, html.EscapeString(ver)))
		g = append(g, fmt.Sprintf("%d/%s/%s//%s//%s/", n, st, proto, svc, ver))
	}
	var w [3]int
	for _, r := range rows {
		for i := range w {
			w[i] = max(w[i], len(r[i]))
		}
	}
	for _, r := range rows {
		if !s.version {
			tell("%-*s %-*s %s\n", w[0], r[0], w[1], r[1], r[2])
		} else {
			tell("%s\n", strings.TrimRight(fmt.Sprintf("%-*s %-*s %-*s %s", w[0], r[0], w[1], r[1], w[2], r[2], r[3]), " "))
		}
	}
	tell("%s\n", mac)
	_, _ = fmt.Fprintf(s.xml, "<host><status state=\"up\"/>\n<address addr=\"%s\" addrtype=\"ipv4\"/>\n<ports>%s\n</ports>\n</host>\n", a, strings.Join(x, "\n"))
	_, _ = fmt.Fprintf(s.grep, "Host: %s (%s)\tPorts: %s\n", a, strings.TrimSuffix(strings.Split(name, " (")[0], a.String()), strings.Join(g, ", "))
}

// wants reports whether port n is among those that are tried.
func (s survey) wants(n int) bool {
	if s.ports != nil {
		return within(s.ports, n)
	}
	return strings.HasPrefix(nmapPorts[n], "*") || s.tried > 1000 && nmapPorts[n] != ""
}

func (s survey) candidates(l []world.Socket) map[int]bool {
	m := map[int]bool{}
	for _, x := range l {
		if n := int(x.Local.Port()); s.wants(n) && x.UDP == s.udp {
			m[n] = true
		}
	}
	return m
}

// probe is what -sV finds out: the greeting of those that speak first, and otherwise what is known to run there.
func (s survey) probe(ctx context.Context, p *shell.Proc, a netip.Addr, n int, svc string) (name, version string) {
	if !pause(ctx, p, 150*time.Millisecond) {
		return svc, ""
	}
	if n == 22 {
		v := strings.TrimPrefix(p.Deps.Machine.Versions.OpenSSH, "OpenSSH_")
		if m := box.Outside(p.Deps).Machine; isDevice(m, a) {
			v = strings.TrimPrefix(gearSSH(m, a), "OpenSSH_")
		}
		if ilo, ok := strings.CutPrefix(v, "mpSSH_"); ok {
			return svc, "HP Integrated Lights-Out mpSSH " + ilo + " (protocol 2.0)"
		}
		ver, os, _ := strings.Cut(v, " ")
		return svc, fmt.Sprintf("OpenSSH %s%s (protocol 2.0)", ver, pick(os != "", " "+strings.ReplaceAll(os, "-", " "), ""))
	}
	if u, ok := bmc.At(p.Deps.Machine, a); ok { // each maker has a web server of his own
		v := map[string]string{bmc.NVIDIA: "lighttpd", bmc.Dell: pick(u.Late(), "Apache httpd", "Mbedthis-Appweb 4.5.4"), bmc.HPE: "HP Integrated Lights-Out web interface " + u.Firmware}[u.Make]
		if web := pick(n == 443, "ssl/http", "http"); (n == 80 || n == 443) && v != "" {
			return web, v
		}
		return svc + "?", ""
	}
	if n == 5000 { // two things of the site are there, neither of them upnp
		if m := world.Neighbour(p.Deps.Machine, a); m != nil {
			if v := map[string]string{"mlflow": "Uvicorn", "registry": "Docker Registry (API: 2.0)"}[world.Behind(m, 5000)]; v != "" {
				return "http", v
			}
		}
	}
	name, version, ok := strings.Cut(nmapVersion[svc], " ")
	if !ok {
		return svc + "?", ""
	}
	return name, version
}
