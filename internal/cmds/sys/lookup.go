package sys

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	bin(ping, "ping", "ping6", "ping4")
	bin(traceroute, "traceroute", "tracepath", "mtr")
	bin(dig, "dig", "host", "nslookup")
	bin(resolvectl, "resolvectl")
}

// topDomains are the endings a made-up name may have and still resolve; two-letter ones all may.
var topDomains = strings.Fields("com net org io ai dev app co info biz xyz top club site online cloud tech gg me sh pro shop store live fun link click space website icu vip work edu gov")

// lookup resolves a name without asking anybody: the machine's own hosts file and neighbours have their real addresses,
// and any other plausible name has one that depends only on the seed, from the range set aside for test networks. No
// packet is ever sent to it.
func lookup(p *shell.Proc, name string) (netip.Addr, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if a, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return a.Unmap(), true
	}
	m := p.Deps.Machine
	if name == "localhost" {
		return netip.MustParseAddr("127.0.0.1"), true
	}
	if b, err := p.FS.ReadFile("/etc/hosts"); err == nil && len(b) < 256<<10 {
		for _, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			if f := strings.Fields(l); len(f) > 1 && slices.Contains(f[1:], name) {
				if a, err := netip.ParseAddr(f[0]); err == nil {
					return a, true
				}
			}
		}
	}
	short := strings.TrimSuffix(name, "."+strings.ToLower(m.Domain))
	if short == strings.ToLower(m.Hostname) {
		return m.PrivateIP, true
	}
	for _, h := range world.Peers(m) {
		if h.Name == short {
			return h.IP, true
		}
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 || len(name) > 253 || strings.HasSuffix(name, ".internal") {
		return netip.Addr{}, false
	}
	top := labels[len(labels)-1]
	if len(top) != 2 && !slices.Contains(topDomains, top) {
		return netip.Addr{}, false
	}
	for _, l := range labels {
		digits := 0
		for _, r := range l {
			if r > 127 || r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return netip.Addr{}, false
			}
			if unicode.IsDigit(r) {
				digits++
			}
		}
		if l == "" || len(l) > 24 || len(l) >= 12 && digits >= 4 { // random labels are tests for a resolver that says yes to anything
			return netip.Addr{}, false
		}
	}
	n := m.Seed.Int("dns/"+name, 1<<17-2) + 1
	return netip.AddrFrom4([4]byte{198, byte(18 + n>>16), byte(n >> 8), byte(n)}), true
}

// near reports how an address is reached: this machine, a neighbour that is there, an address on our networks that is
// not, or the world outside.
type where int

const (
	here where = iota
	neighbour
	nobody
	outside
)

func locate(p *shell.Proc, a netip.Addr) where {
	m := p.Deps.Machine
	if a.IsLoopback() || a.IsUnspecified() || a == m.PrivateIP || a == m.PublicIP {
		return here
	}
	for _, n := range world.NICs(m) {
		if !n.Addr.IsValid() {
			continue
		}
		if a == n.Addr.Addr() {
			return here
		}
		if n.Addr.Contains(a) {
			for _, h := range append(world.Peers(m), world.Neighbours(m)...) {
				if h.IP == a {
					return neighbour
				}
			}
			if a == m.Gateway {
				return neighbour
			}
			return nobody
		}
	}
	if a.IsPrivate() || a.IsLinkLocalUnicast() {
		return nobody
	}
	return outside
}

// rtt is a round trip in milliseconds to a, in a range that suits where it is.
func rtt(p *shell.Proc, a netip.Addr, n int) float64 {
	r := p.Deps.Machine.Seed
	base := 0.0
	switch locate(p, a) {
	case here:
		return 0.021 + float64(r.Int(fmt.Sprintf("rtt/%s/%d/%d", a, n, p.Now().Unix()), 30))/1000
	case neighbour, nobody:
		base = 0.12
	default:
		base = 2 + float64(r.Int("rtt/"+a.String(), 16000))/100
	}
	return base * (1 + float64(r.Int(fmt.Sprintf("rtt/%s/%d/%d", a, n, p.Now().Unix()), 60))/1000)
}

func ping(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("c: i: W: w: s: t: I: q n v 4 6 f A D O R b B a d L r U M: Q: S: p: l: m: V h", p.Args)
	switch {
	case bad != "":
		warn(p, "%s: invalid option -- '%s'\n\nUsage\n  ping [options] <destination>\n\nOptions:\n  <destination>      dns name or ip address\n  -c <count>         stop after <count> replies\n  -i <interval>      seconds between sending each packet\n  -W <timeout>       time to wait for response\n\nFor more details see ping(8).", self(p), strings.TrimLeft(bad, "-"))
		return 2
	case o.has("V"):
		put(p, "ping from iputils 20240117\n")
		return 0
	case len(o.args) == 0:
		warn(p, "ping: usage error: Destination address required")
		return 1
	}
	host := clip(o.args[len(o.args)-1], 255)
	a, ok := lookup(p, host)
	if !ok {
		warn(p, "ping: %s: %s", host, pick(strings.Contains(host, "."), "Name or service not known", "Temporary failure in name resolution"))
		return 2
	}
	size := o.num("s", 56, 0, 65507)
	count := o.num("c", 1<<30, 1, 1<<30)
	gap, err := strconv.ParseFloat(o.get("i", "1"), 64)
	if err != nil || !(gap >= 0) {
		warn(p, "ping: bad timing interval: '%s'", clip(o.get("i", ""), 100))
		return 1
	}
	gap = max(0.002, min(gap, 60))
	w := locate(p, a)
	say(p, "PING %s (%s) %d(%d) bytes of data.\n", host, a, size, size+28)
	name := a.String()
	if host != name && w == outside {
		name = fmt.Sprintf("%s (%s)", host, a)
	}
	var lo, hi, sum float64
	sent, got := 0, 0
	stats := func() int {
		say(p, "\n--- %s ping statistics ---\n%d packets transmitted, %d received, %s%d%% packet loss, time %dms\n", host, sent, got, pick(w == nobody && sent > 0, fmt.Sprintf("+%d errors, ", sent), ""), 100-100*got/max(sent, 1), int(float64(max(0, sent-1))*gap*1000)+sent/8)
		if got > 0 {
			avg := sum / float64(got)
			say(p, "rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n", lo, avg, hi, (hi-lo)/3)
			return 0
		}
		put(p, "\n")
		return 1
	}
	stop := time.Duration(o.num("w", 1<<20, 1, 1<<20)) * time.Second
	for n := 1; n <= count; n++ {
		if n > 1 && !p.Sleep(ctx, time.Duration(gap*float64(time.Second))) {
			return stats()
		}
		if time.Duration(float64(n-1)*gap*float64(time.Second)) > stop {
			break
		}
		sent++
		if w == nobody {
			if !pause(ctx, p, 3*time.Second) || !say(p, "From %s icmp_seq=%d Destination Host Unreachable\n", p.Deps.Machine.PrivateIP, n) {
				break
			}
			continue
		}
		t := rtt(p, a, n)
		got++
		lo, hi, sum = pick(got == 1, t, min(lo, t)), max(hi, t), sum+t
		ttl := pick(w == outside, 48+p.Deps.Machine.Seed.Int("ttl/"+a.String(), 10), 64)
		if !o.has("q") && !say(p, "%d bytes from %s: icmp_seq=%d ttl=%d time=%s ms\n", size+8, name, n, ttl, sig3(t)) {
			return 1
		}
	}
	return stats()
}

// sig3 is a time as ping prints it: three figures.
func sig3(t float64) string {
	switch {
	case t >= 100:
		return fmt.Sprintf("%.0f", t)
	case t >= 10:
		return fmt.Sprintf("%.1f", t)
	case t >= 1:
		return fmt.Sprintf("%.2f", t)
	}
	return fmt.Sprintf("%.3f", t)
}

func traceroute(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("n I T U 4 6 m: q: w: p: r c: report b i: s: V", p.Args)
	if bad != "" || len(o.args) == 0 {
		warn(p, "Usage:\n  %s [ -46dFITnreAUDV ] [ -f first_ttl ] [ -m max_ttl ] [ -p port ] host [ packetlen ]", self(p))
		return 2
	}
	host := clip(o.args[0], 255)
	a, ok := lookup(p, host)
	if !ok {
		warn(p, "%s: Name or service not known\nCannot handle \"host\" cmdline arg `%s' on position 1 (argc 1)", host, host)
		return 2
	}
	m := p.Deps.Machine
	hops := []netip.Addr{a}
	if locate(p, a) == outside {
		b := m.Gateway.As4()
		hops = []netip.Addr{m.Gateway}
		for i := range 4 {
			hops = append(hops, netip.AddrFrom4([4]byte{b[0], 255, byte(m.Seed.Int(fmt.Sprintf("hop/%d", i), 32)), byte(1 + 4*i)}))
		}
		hops = append(hops, netip.Addr{}, netip.Addr{}, a)
	}
	if self(p) == "traceroute" {
		say(p, "traceroute to %s (%s), 30 hops max, 60 byte packets\n", host, a)
	}
	for i, h := range hops {
		if !pause(ctx, p, 150*time.Millisecond) {
			return 130
		}
		if !h.IsValid() {
			say(p, "%2d  * * *\n", i+1)
			continue
		}
		name := h.String()
		if h == a && !o.has("n") {
			name = host
		}
		t := rtt(p, h, i)
		if h != a {
			t = min(t, 0.3+float64(i)*0.4)
		}
		say(p, "%2d  %s (%s)  %.3f ms  %.3f ms  %.3f ms\n", i+1, name, h, t, t*1.02, t*0.98)
	}
	return 0
}

// askDNS is one pretend query. The name goes in the log: attackers use lookups to signal.
func askDNS(p *shell.Proc, tool, name, qtype string) (netip.Addr, bool) {
	record(p, event.Event{Kind: event.DNSQuery, Host: clip(name, 1024), Data: map[string]any{"qtype": clip(qtype, 16), "tool": tool}})
	return lookup(p, name)
}

func dig(ctx context.Context, p *shell.Proc) int {
	tool := self(p)
	m := p.Deps.Machine
	name, qtype, server := "", "A", "127.0.0.53"
	short, stats := false, true
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		up := strings.ToUpper(a)
		switch {
		case strings.HasPrefix(a, "@"):
			server = clip(a[1:], 255)
		case a == "+short":
			short = true
		case strings.HasPrefix(a, "+noall"), strings.HasPrefix(a, "+nostats"), strings.HasPrefix(a, "+nocomments"):
			stats = false
		case strings.HasPrefix(a, "+"):
		case a == "-t" || a == "-p" || a == "-W" || a == "-R" || a == "-c" || a == "-b":
			if i++; i < len(p.Args) && a == "-t" {
				qtype = strings.ToUpper(clip(p.Args[i], 16))
			}
		case a == "-x":
			if i++; i < len(p.Args) {
				name, qtype = p.Args[i], "PTR"
			}
		case a == "-v" || a == "-V":
			warn(p, "%s 9.18.39-0ubuntu0.24.04.2-Ubuntu", pick(tool == "dig", "DiG", tool))
			return 0
		case strings.HasPrefix(a, "-type=") || strings.HasPrefix(a, "-query=") || strings.HasPrefix(a, "-q="):
			_, v, _ := strings.Cut(a, "=")
			qtype = strings.ToUpper(clip(v, 16))
		case strings.HasPrefix(a, "-"):
		case slices.Contains([]string{"A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "PTR", "ANY", "SRV", "CAA"}, up) && tool == "dig":
			qtype = up
		case name == "" || tool == "dig":
			name = a
		default:
			server = clip(a, 255)
		}
	}
	name = strings.TrimSuffix(clip(name, 255), ".")
	if name == "" {
		switch tool {
		case "dig":
			name, qtype = ".", "NS"
		case "host":
			warn(p, "Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n            [-R number] [-m flag] [-p port] hostname [server]")
			return 1
		default:
			for { // interactive
				put(p, "> ")
				l, err := p.ReadLine()
				if err != nil || strings.TrimSpace(l) == "exit" {
					return 0
				}
				if l = strings.TrimSpace(l); l != "" && l[0] != '-' {
					q := *p
					q.Args = strings.Fields(l)[:1]
					dig(ctx, &q)
				}
			}
		}
	}
	if !pause(ctx, p, 20*time.Millisecond) {
		return 130
	}
	var answers []string
	addr, ok := askDNS(p, tool, name, qtype)
	_, literalErr := netip.ParseAddr(name)
	literal := literalErr == nil
	switch {
	case literal: // a reverse lookup, or dig 1.2.3.4
		ok = false
		for _, h := range world.Peers(m) {
			if h.IP.String() == name {
				answers, ok = []string{h.Name + "." + m.Domain + "."}, true
			}
		}
	case ok && qtype == "A" && addr.Is4():
		answers = []string{addr.String()}
	case ok && qtype == "NS":
		answers = []string{"ns1." + name + ".", "ns2." + name + "."}
	case ok && qtype == "MX":
		answers = []string{"10 mail." + name + "."}
	case ok && qtype == "TXT":
		answers = []string{`"v=spf1 mx -all"`}
	}
	status := pick(ok, "NOERROR", "NXDOMAIN")
	question := name
	if literal && addr.Is4() {
		b := addr.As4()
		question = fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
		qtype = "PTR"
	}
	switch tool {
	case "host":
		if !ok {
			say(p, "Host %s not found: 3(NXDOMAIN)\n", question)
			return 1
		}
		for _, a := range answers {
			say(p, "%s %s %s\n", question, map[string]string{"A": "has address", "PTR": "domain name pointer", "NS": "name server", "MX": "mail is handled by", "TXT": "descriptive text"}[qtype], a)
		}
		if len(answers) == 0 {
			say(p, "%s has no %s record\n", question, qtype)
		}
		return 0
	case "nslookup":
		say(p, "Server:\t\t%s\nAddress:\t%[1]s#53\n\n", server)
		if !ok {
			say(p, "** server can't find %s: NXDOMAIN\n\n", question)
			return 1
		}
		if server == "127.0.0.53" {
			put(p, "Non-authoritative answer:\n")
		}
		for _, a := range answers {
			switch qtype {
			case "PTR":
				say(p, "%s\tname = %s\n", question, a)
			case "A":
				say(p, "Name:\t%s\nAddress: %s\n", name, a)
			default:
				say(p, "%s\t%s = %s\n", name, strings.ToLower(qtype), a)
			}
		}
		put(p, "\n")
		return 0
	}
	if short {
		for _, a := range answers {
			put(p, a+"\n")
		}
		return 0
	}
	if stats {
		say(p, "\n; <<>> DiG 9.18.39-0ubuntu0.24.04.2-Ubuntu <<>> %s\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;%-31s IN\t%s\n\n",
			clip(strings.Join(p.Args, " "), 1024), status, 1+int(p.Now().UnixNano()/1000)%65000, len(answers), 0, question+".", qtype)
	}
	if len(answers) > 0 {
		put(p, pick(stats, ";; ANSWER SECTION:\n", ""))
		for _, a := range answers {
			say(p, "%-24s%d\tIN\t%s\t%s\n", question+".", 60+m.Seed.Int("ttl/"+name, 240), qtype, a)
		}
		put(p, pick(stats, "\n", ""))
	}
	if stats {
		say(p, ";; Query time: %d msec\n;; SERVER: %s#53(%[2]s) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n", 1+m.Seed.Int("dig/"+name, 40), server, p.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), 44+len(name)+16*len(answers))
	}
	return 0
}

func resolvectl(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	if len(p.Args) > 1 && p.Args[0] == "query" {
		a, ok := askDNS(p, "resolvectl", p.Args[1], "A")
		if !ok {
			warn(p, "%s: resolve call failed: '%[1]s' not found", clip(p.Args[1], 255))
			return 1
		}
		say(p, "%s: %s -- link: %s\n\n-- Information acquired via protocol DNS in 2.1ms.\n-- Data is authenticated: no; Data was acquired via local or encrypted transport: no\n-- Data from: network\n", clip(p.Args[1], 255), a, world.Uplink(m))
		return 0
	}
	dns := world.Peers(m)[7].IP
	say(p, "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: stub\n\nLink 2 (%s)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent DNS Server: %s\n       DNS Servers: %s\n        DNS Domain: %s\n", world.Uplink(m), dns, dns, m.Domain)
	return 0
}
