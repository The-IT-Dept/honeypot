package sys

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	bin(ping, "ping", "ping6", "ping4")
	bin(traceroute, "traceroute", "tracepath", "mtr")
	bin(dig, "dig", "host", "nslookup")
	bin(resolvectl, "resolvectl")
}

// resolve finds a name's address where the C library would: in the machine's hosts file, which the attacker may have
// changed, or else by asking the resolver.
func resolve(p *shell.Proc, name string) (names.Answer, error) {
	if b, err := p.FS.ReadFile("/etc/hosts"); err == nil && len(b) < 256<<10 {
		for l := range strings.Lines(string(b)) {
			l, _, _ = strings.Cut(l, "#")
			if f := strings.Fields(l); len(f) > 1 && slices.ContainsFunc(f[1:], func(h string) bool { return strings.EqualFold(h, strings.TrimSuffix(name, ".")) }) {
				if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() {
					return names.Answer{V4: []netip.Addr{a}, Local: true}, nil
				}
			}
		}
	}
	a, err := names.Lookup(p.Deps, nil, self(p), name) // who asks says so in an event of his own
	if p.Sess != nil {
		looked(p.Deps, p.Sess, self(p), name)
		if err == nil {
			names.Meant(p.Sess.Src.Addr(), name, a)
		}
	}
	return a, err
}

func lookup(p *shell.Proc, name string) (netip.Addr, bool) {
	a, err := resolve(p, name)
	return a.First(), err == nil
}

// unresolved is what the C library says of a name that has no address: that there is none, or that nobody could say.
func unresolved(p *shell.Proc, name string) string {
	if _, err := resolve(p, name); errors.Is(err, names.ErrNotFound) {
		return "Name or service not known"
	}
	return "Temporary failure in name resolution"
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
	if a.IsLoopback() || a.IsUnspecified() || a == m.PrivateIP || a == m.PublicIP || outerAddr(p, a) || apart(p) == nil && slices.ContainsFunc(nics(p), func(n world.NIC) bool { return n.Addr.Addr() == a }) {
		return here
	}
	if n := world.Neighbour(m, a); n != nil && (svc.Deps{Bus: p.Deps.Bus, Machine: n}).Away(sourceOf(p)) {
		return nobody
	} else if n != nil || a.IsValid() && a == names.Public(m) {
		return neighbour // which a container gets to as well
	}
	if _, _, ok := inCluster(p, a); ok && !slices.ContainsFunc(nics(p), func(n world.NIC) bool { return n.Addr.Addr() == a }) {
		return neighbour
	}
	for _, n := range nics(p) {
		if !n.Addr.IsValid() {
			continue
		}
		if n.Addr.Contains(a) {
			if a == m.Gateway || slices.ContainsFunc(neighbours(p), func(h world.Host) bool { return h.IP == a }) {
				return neighbour
			}
			return nobody
		}
	}
	if isDevice(box.Outside(p.Deps).Machine, a) {
		return neighbour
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
		base = names.Trip(r, a.String()).Seconds() * 1000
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
		record(p, event.Event{Kind: event.DNSQuery, Host: host, Data: map[string]any{"tool": self(p)}})
		pause(ctx, p, patience(p, host, 0))
		warn(p, "ping: %s: %s", host, unresolved(p, host))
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
	lost := w == outside && !names.Reaches(p.Deps, a, 0)
	if w == outside {
		connectEvent(p, "ping", host, 0)
	}
	if s, _, ok := inCluster(p, a); ok && s.ports != nil { // the address of a service is for its ports only
		lost = true
	}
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
		if lost {
			if n == count { // it waits ten seconds for the last, if nobody says otherwise
				p.Sleep(ctx, min(time.Duration(o.num("W", 10, 1, 3600))*time.Second, stop))
			}
			continue
		}
		t := rtt(p, a, n)
		got++
		lo, hi, sum = pick(got == 1, t, min(lo, t)), max(hi, t), sum+t
		ttl := pick(w == outside, 48+p.Deps.Machine.Seed.Int("ttl/"+a.String(), 10), pick(gated(p, a), 63, 64))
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
		pause(ctx, p, patience(p, host, 0))
		warn(p, "%s: %s\nCannot handle \"host\" cmdline arg `%s' on position 1 (argc 1)", host, unresolved(p, host), host)
		return 2
	}
	m := p.Deps.Machine
	hops := []netip.Addr{a}
	switch locate(p, a) {
	case nobody: // whoever would have to find it says that it cannot: this machine, or the router of the other networks
		from, why := m.PrivateIP, goneAfter
		if !slices.ContainsFunc(nics(p), func(n world.NIC) bool { return n.Addr.IsValid() && n.Addr.Contains(a) }) {
			from = m.Gateway
		}
		if self(p) == "traceroute" {
			say(p, "traceroute to %s (%s), 30 hops max, 60 byte packets\n", host, a)
		}
		if !pause(ctx, p, why) {
			return 130
		}
		t := float64(why.Microseconds())/1000 + rtt(p, from, 1)
		say(p, " 1  %s (%s)  %.3f ms !H  %.3f ms !H  %.3f ms !H\n", pick(o.has("n"), from.String(), cmpOr(names.Reverse(p.Deps, from), from.String())), from, t, t+0.021, t+0.034)
		return 0
	case neighbour:
		if gated(p, a) {
			hops = []netip.Addr{m.Gateway, a}
		}
	case outside:
		b := m.Gateway.As4()
		hops = []netip.Addr{m.Gateway}
		for i := range 4 {
			hops = append(hops, netip.AddrFrom4([4]byte{b[0], 255, byte(m.Seed.Int(fmt.Sprintf("hop/%d", i), 32)), byte(1 + 4*i)}))
		}
		if connectEvent(p, self(p), host, 0); names.Reaches(p.Deps, a, 0) {
			hops = append(hops, netip.Addr{}, netip.Addr{}, a)
		} else if n := o.num("p", 80, 0, 65535); o.has("T") && fate(p, a, n) != names.Silent {
			hops = append(hops, netip.Addr{}, netip.Addr{}, a)
		} else { // the last router of ours throws it away
			hops = append(hops, make([]netip.Addr, max(0, o.num("m", 30, 1, 255)-len(hops)))...)
		}
	}
	if self(p) == "traceroute" {
		say(p, "traceroute to %s (%s), 30 hops max, 60 byte packets\n", host, a)
	}
	for i, h := range hops {
		if !pause(ctx, p, pick(h.IsValid(), 150*time.Millisecond, 940*time.Millisecond)) { // it sends sixteen at a time and gives each five seconds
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

// record3 is a line of an answer.
type record3 struct{ name, kind, data string }

func must[T any](v T, _ error) T { return v }

// resolver is the first server that the machine's or the container's /etc/resolv.conf names.
func resolver(p *shell.Proc) string {
	b, _ := p.FS.ReadFile("/etc/resolv.conf")
	for _, l := range strings.Split(clip(string(b), 4096), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
			if _, err := netip.ParseAddr(f[1]); err == nil {
				return f[1]
			}
		}
	}
	return "127.0.0.53"
}

func dig(ctx context.Context, p *shell.Proc) int {
	tool := self(p)
	m := p.Deps.Machine
	name, qtype, server := "", "A", resolver(p)
	short, stats := false, true
	addresses := false // of a zone, only those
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
			warn(p, "%s "+digVersion, pick(tool == "dig", "DiG", tool))
			return 0
		case tool == "host" && len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "aCdilrTvVw46") == "": // it takes them together
			switch {
			case strings.Contains(a, "l"):
				qtype, addresses = "AXFR", !strings.Contains(a, "a")
			case strings.Contains(a, "a"):
				qtype = "ANY"
			case strings.Contains(a, "C"):
				qtype = "SOA"
			}
		case strings.HasPrefix(a, "-type=") || strings.HasPrefix(a, "-query=") || strings.HasPrefix(a, "-q="):
			_, v, _ := strings.Cut(a, "=")
			qtype = strings.ToUpper(clip(v, 16))
		case strings.HasPrefix(a, "-"):
		case slices.Contains([]string{"A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "PTR", "ANY", "SRV", "CAA", "AXFR", "HINFO", "DNSKEY", "DS"}, up) && tool == "dig":
			qtype = up
		case tool == "dig" && slices.Contains([]string{"IN", "CH", "CHAOS", "HS"}, up): // see classOf
		case name == "" || tool == "dig":
			name = a
		default:
			server = clip(a, 255)
		}
	}
	absolute := strings.HasSuffix(name, ".")
	name = strings.TrimSuffix(clip(name, 255), ".")
	small := tool == "nslookup" && (exists(p, "/etc/alpine-release") || !exists(p, "/etc/os-release")) && !exists(p, "/usr/bin/dig") // that of busybox
	ask := name
	if b := box.Of(p.Deps); b != nil && b.NS != "" && !b.HostNet && name != "" { // in a pod, whose resolv.conf has domains to search
		if _, err := netip.ParseAddr(name); err != nil {
			search := []string{b.NS + clusterZone, clusterZone[1:], "cluster.local"}
			switch {
			case absolute, tool == "dig", small && strings.Contains(name, "."):
				ask += "."
			case small && !slices.ContainsFunc(p.Args, func(a string) bool { return strings.HasPrefix(a, "-") }):
				return nslookupAll(ctx, p, name, server, search)
			default: // it says which it found
				for _, end := range search {
					if x, err := resolve(p, name+"."+end+"."); err == nil && len(x.V4) > 0 {
						name += "." + end
						break
					}
				}
				ask = name
			}
		}
	}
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
	if a, ok := lookup(p, server); ok && (locate(p, a) == neighbour && !servicesNet.Contains(a) || locate(p, a) == nobody || locate(p, a) == here && server != resolver(p)) && a.String() != "127.0.0.53" && a.String() != "127.0.0.54" {
		return digHere(ctx, p, tool, name, qtype, server, a, short || addresses, stats)
	}
	if qtype == "AXFR" && tool == "host" { // which the resolver of this machine does not do
		record(p, event.Event{Kind: event.DNSQuery, Host: clip(name, 1024), Data: map[string]any{"qtype": qtype, "tool": tool}})
		say(p, "Host %s not found: 4(NOTIMP)\n; Transfer failed.\n", name)
		return 1
	}
	record(p, event.Event{Kind: event.DNSQuery, Host: clip(name, 1024), Data: map[string]any{"qtype": clip(qtype, 16), "tool": tool}}) // attackers use lookups to signal
	if tool != "dig" && !small && box.Of(p.Deps) == nil && !absolute && !strings.ContainsAny(name, ".:") {                             // with the search list first
		if full := name + "." + m.Domain; slices.ContainsFunc(world.Hosts(m.Front()), func(h world.Host) bool { return h.Name == name }) {
			name, ask = full, full
		}
	}
	question, status := name, "NOERROR"
	var answers []record3
	if a, err := netip.ParseAddr(name); err == nil {
		question, qtype = strings.TrimSuffix(must(dns.ReverseAddr(a.String())), "."), "PTR"
		if n := names.Reverse(p.Deps, a); n != "" {
			answers = []record3{{question, "PTR", n + "."}}
		} else {
			status = pick(a.IsPrivate(), "NXDOMAIN", "SERVFAIL")
		}
	} else if x, err := resolve(p, ask); err != nil {
		status = pick(errors.Is(err, names.ErrNotFound), "NXDOMAIN", "SERVFAIL")
	} else {
		at := name
		if x.CNAME != "" {
			answers, at = []record3{{name, "CNAME", x.CNAME + "."}}, x.CNAME
		}
		for _, ip := range map[string][]netip.Addr{"A": x.V4, "AAAA": x.V6}[qtype] {
			answers = append(answers, record3{at, qtype, ip.String()})
		}
		if !slices.Contains([]string{"A", "AAAA", "CNAME"}, qtype) && !x.Local { // what it holds besides addresses, nobody here can say
			answers, status = nil, "SERVFAIL"
		}
	}
	ok := status == "NOERROR"
	code := pick(status == "NXDOMAIN", "3(NXDOMAIN)", "2(SERVFAIL)")
	switch tool {
	case "host":
		if !ok {
			say(p, "Host %s not found: %s\n", question, code)
			return 1
		}
		for _, a := range answers {
			say(p, "%s %s %s\n", a.name, map[string]string{"A": "has address", "AAAA": "has IPv6 address", "PTR": "domain name pointer", "CNAME": "is an alias for"}[a.kind], a.data)
		}
		if len(answers) == 0 {
			say(p, "%s has no %s record\n", question, qtype)
		}
		return 0
	case "nslookup":
		if small {
			say(p, "Server:\t\t%s\nAddress:\t%[1]s:53\n\n", server)
			if !ok {
				say(p, "** server can't find %s: %s\n\n", question, status)
				return 1
			}
			for range pick(slices.Contains(p.Args, name) && qtype == "A" && !strings.Contains(strings.Join(p.Args, " "), "type="), 2, 1) { // it asks for both kinds of address
				if put(p, pick(strings.HasSuffix(name, clusterZone), "", "Non-authoritative answer:\n")); qtype == "PTR" && len(answers) > 0 {
					say(p, "%s\tname = %s\n", answers[0].name, strings.TrimSuffix(answers[0].data, "."))
				}
				for _, a := range answers {
					if a.kind == "A" || a.kind == "AAAA" {
						say(p, "Name:\t%s\nAddress: %s\n", a.name, a.data)
					}
				}
				answers = nil
				put(p, "\n")
			}
			return 0
		}
		say(p, "Server:\t\t%s\nAddress:\t%[1]s#53\n\n", server)
		if !ok {
			say(p, "** server can't find %s: %s\n\n", question, status)
			return 1
		}
		if server == resolver(p) {
			put(p, "Non-authoritative answer:\n")
		}
		for _, a := range answers {
			switch a.kind {
			case "PTR":
				say(p, "%s\tname = %s\n", a.name, a.data)
			case "CNAME":
				say(p, "%s\tcanonical name = %s\n", a.name, a.data)
			default:
				say(p, "Name:\t%s\nAddress: %s\n", a.name, a.data)
			}
		}
		put(p, "\n")
		return 0
	}
	if short {
		for _, a := range answers {
			put(p, a.data+"\n")
		}
		return 0
	}
	if stats {
		say(p, "\n; <<>> DiG "+digVersion+" <<>> %s\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;%-31s IN\t%s\n\n",
			clip(strings.Join(p.Args, " "), 1024), status, 1+int(p.Now().UnixNano()/1000)%65000, len(answers), 0, question+".", qtype)
	}
	if len(answers) > 0 {
		put(p, pick(stats, ";; ANSWER SECTION:\n", ""))
		for _, a := range answers {
			say(p, "%s%d\tIN\t%s\t%s\n", a.name+"."+strings.Repeat("\t", max(1, 3-(len(a.name)+1)/8)), 60+m.Seed.Int("ttl/"+name, 240), a.kind, a.data)
		}
		put(p, pick(stats, "\n", ""))
	}
	if stats {
		say(p, ";; Query time: %d msec\n;; SERVER: %s#53(%[2]s) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n", 1+m.Seed.Int("dig/"+name, 40), server, p.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), 44+len(name)+16*len(answers))
	}
	return 0
}

// nslookupAll is busybox's nslookup of a name without a dot: it asks for both kinds of address in every domain.
func nslookupAll(ctx context.Context, p *shell.Proc, name, server string, search []string) int {
	if !pause(ctx, p, 20*time.Millisecond) {
		return 130
	}
	record(p, event.Event{Kind: event.DNSQuery, Host: clip(name, 1024), Data: map[string]any{"qtype": "A", "tool": "nslookup"}})
	say(p, "Server:\t\t%s\nAddress:\t%[1]s:53\n\n", server)
	st := 0
	for _, v6 := range []bool{false, true} {
		for _, end := range search {
			full := name + "." + end
			x, err := resolve(p, full+".")
			if err != nil {
				say(p, "** server can't find %s: NXDOMAIN\n\n", full)
				st = 1
				continue
			}
			for _, a := range x.V4 {
				if !v6 {
					say(p, "Name:\t%s\nAddress: %s\n", full, a)
				}
			}
			put(p, "\n")
		}
	}
	return st
}

// askDNS sends q to the DNS server at a, on this machine or a neighbour, as a datagram or, for a whole zone, over TCP.
func askDNS(ctx context.Context, p *shell.Proc, a netip.Addr, q []byte, tcp bool) ([]byte, error) {
	at := locate(p, a)
	if tcp && at != nobody {
		c, e := join(ctx, p, a, 53)
		if e != fine {
			return nil, syscall.ECONNREFUSED
		}
		defer func() { _ = c.Close() }()
		defer context.AfterFunc(ctx, func() { _ = c.Close() })()
		var n [2]byte
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(n[:]))
		_, err := io.ReadFull(c, b)
		return b, err
	}
	if at == here && p.Sess != nil && p.Deps.Machine.Role == "" {
		return svc.PacketLocal(ctx, p.Sess, 53, q)
	}
	if at == nobody {
		pause(ctx, p, 5*time.Second)
		return nil, syscall.ETIMEDOUT
	}
	n := p // a neighbour that asks itself
	if at != here {
		n = onPeer(ctx, p, a)
	}
	if n == nil || p.Sess == nil {
		return nil, syscall.ECONNREFUSED
	}
	if _, ok := socketAt(n, a, 53, true); !ok {
		return nil, syscall.ECONNREFUSED
	}
	x, ok := box.Service(n.Deps, "dns").(svc.PacketService)
	if !ok {
		return nil, syscall.ECONNREFUSED
	}
	return x.Packet(ctx, &svc.Packet{Sess: p.Sess.On(placeAt(p, &n.Deps)), Data: q, Room: 64 << 10}), nil
}

// digHere asks the DNS server on this machine or a neighbour, if there is one. name is what the server was called.
func digHere(ctx context.Context, p *shell.Proc, tool, name, qtype, called string, at netip.Addr, short, stats bool) int {
	server := at.String()
	kind, ok := dns.StringToType[qtype]
	if !ok {
		kind = dns.TypeA
	}
	question := name
	if r, err := dns.ReverseAddr(name); err == nil {
		question, kind = r, dns.TypePTR
	}
	if tool != "dig" && !strings.Contains(question, ".") {
		question += "." + p.Deps.Machine.Domain // the search list, which dig does without
	}
	record(p, event.Event{Kind: event.DNSQuery, Host: clip(name, 1024), Data: map[string]any{"qtype": clip(qtype, 16), "tool": tool, "server": server}})
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(question), kind)
	class := classOf(p.Args)
	q.Question[0].Qclass = class
	q.SetEdns0(1232, false)
	out, err := q.Pack()
	a := new(dns.Msg)
	if err == nil && p.Sess != nil {
		var in []byte
		if in, err = askDNS(ctx, p, at, out, kind == dns.TypeAXFR); err == nil {
			err = a.Unpack(in)
		}
	}
	if err != nil || p.Sess == nil {
		tries := map[string]int{"dig": 3, "host": 2, "nslookup": 3}[tool]
		for _, x := range p.Args {
			if v, ok := strings.CutPrefix(x, "+tries="); ok {
				n, _ := strconv.Atoi(v)
				tries = min(10, max(1, n))
			}
		}
		put(p, strings.Repeat(";; communications error to "+server+"#53: "+pick(errors.Is(err, syscall.ETIMEDOUT), "timed out", "connection refused")+"\n", tries))
		if tool == "dig" && !short {
			say(p, "\n; <<>> DiG %s <<>> %s\n;; global options: +cmd\n", digVersion, clip(strings.Join(p.Args, " "), 1024))
		}
		put(p, ";; no servers could be reached\n"+pick(tool == "nslookup", "\n", ""))
		return pick(tool == "dig", 9, 1)
	}
	if tool == "dig" && kind == dns.TypeAXFR {
		say(p, "\n; <<>> DiG %s <<>> %s\n;; global options: +cmd\n", digVersion, clip(strings.Join(p.Args, " "), 1024))
		for _, r := range a.Answer {
			put(p, r.String()+"\n")
		}
		if len(a.Answer) == 0 {
			put(p, "; Transfer failed.\n")
			return 0
		}
		say(p, ";; Query time: 0 msec\n;; SERVER: %s#53(%s) (TCP)\n;; WHEN: %s\n;; XFR size: %d records (messages 1, bytes %d)\n\n", server, called, p.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), len(a.Answer), a.Len())
		return 0
	}
	data := func(r dns.RR) string { return strings.TrimPrefix(r.String(), r.Header().String()) }
	switch tool {
	case "host":
		say(p, "Using domain server:\nName: %s\nAddress: %s#53\nAliases: \n\n", called, server)
		if a.Rcode != dns.RcodeSuccess {
			say(p, "Host %s not found: %d(%s)\n", question, a.Rcode, dns.RcodeToString[a.Rcode])
			return 1
		}
		if kind == dns.TypeAXFR && len(a.Answer) == 0 {
			put(p, "; Transfer failed.\n")
			return 1
		}
		for _, r := range a.Answer {
			if t := r.Header().Rrtype; kind == dns.TypeAXFR && !short {
				put(p, r.String()+"\n")
				continue
			} else if kind == dns.TypeAXFR && !slices.Contains([]uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, dns.TypePTR}, t) {
				continue
			}
			say(p, "%s %s %s\n", strings.TrimSuffix(r.Header().Name, "."), map[uint16]string{dns.TypeA: "has address", dns.TypeAAAA: "has IPv6 address", dns.TypePTR: "domain name pointer", dns.TypeNS: "name server", dns.TypeMX: "mail is handled by", dns.TypeTXT: "descriptive text"}[r.Header().Rrtype], data(r))
		}
		return 0
	case "nslookup":
		say(p, "Server:\t\t%s\nAddress:\t%s#53\n\n", called, server)
		if a.Rcode != dns.RcodeSuccess {
			say(p, "** server can't find %s: %s\n\n", question, dns.RcodeToString[a.Rcode])
			return 1
		}
		for _, r := range a.Answer {
			if r.Header().Rrtype == dns.TypePTR {
				say(p, "%s\tname = %s\n", strings.TrimSuffix(r.Header().Name, "."), data(r))
				continue
			}
			say(p, "Name:\t%s\nAddress: %s\n", strings.TrimSuffix(r.Header().Name, "."), data(r))
		}
		put(p, "\n")
		return 0
	}
	if short {
		for _, r := range a.Answer {
			put(p, data(r)+"\n")
		}
		return 0
	}
	if !stats {
		for _, r := range a.Answer {
			put(p, r.String()+"\n")
		}
		return 0
	}
	var b strings.Builder
	flags := "qr"
	for _, f := range []struct {
		on   bool
		name string
	}{{a.Authoritative, " aa"}, {a.Truncated, " tc"}, {a.RecursionDesired, " rd"}, {a.RecursionAvailable, " ra"}} {
		flags += pick(f.on, f.name, "")
	}
	fmt.Fprintf(&b, "\n; <<>> DiG %s <<>> %s\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: %s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n", digVersion, clip(strings.Join(p.Args, " "), 1024), dns.RcodeToString[a.Rcode], a.Id, flags, len(a.Question), len(a.Answer), len(a.Ns), len(a.Extra))
	if a.RecursionDesired && !a.RecursionAvailable {
		b.WriteString(";; WARNING: recursion requested but not available\n")
	}
	if o := a.IsEdns0(); o != nil {
		fmt.Fprintf(&b, "\n;; OPT PSEUDOSECTION:\n; EDNS: version: %d, flags:; udp: %d", o.Version(), o.UDPSize())
	}
	fmt.Fprintf(&b, "\n;; QUESTION SECTION:\n;%-30s\t%s\t%s\n\n", dns.Fqdn(question), dns.ClassToString[class], dns.TypeToString[kind])
	for _, s := range []struct {
		name string
		l    []dns.RR
	}{{"ANSWER", a.Answer}, {"AUTHORITY", a.Ns}} {
		if len(s.l) > 0 {
			fmt.Fprintf(&b, ";; %s SECTION:\n", s.name)
			for _, r := range s.l {
				b.WriteString(r.String() + "\n")
			}
			b.WriteByte('\n')
		}
	}
	fmt.Fprintf(&b, ";; Query time: 0 msec\n;; SERVER: %s#53(%s) (UDP)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n", server, called, p.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), a.Len())
	put(p, b.String())
	return 0
}

// classOf is the class that a query is told to be of: chaos is for what a server says of itself.
func classOf(args []string) uint16 {
	for i, a := range args {
		if a = strings.ToUpper(a); a == "CH" || a == "CHAOS" || strings.HasPrefix(a, "-CLASS=CH") {
			if i == 0 || !strings.HasPrefix(args[i-1], "-") || args[i-1] == "-c" {
				return dns.ClassCHAOS
			}
		}
	}
	return dns.ClassINET
}

var digVersion = world.BIND.Version

func resolvectl(_ context.Context, p *shell.Proc) int {
	m := p.Deps.Machine
	if len(p.Args) > 1 && p.Args[0] == "query" {
		name := clip(p.Args[1], 255)
		record(p, event.Event{Kind: event.DNSQuery, Host: name, Data: map[string]any{"tool": "resolvectl"}})
		x, err := resolve(p, name)
		if err != nil {
			warn(p, "%s: resolve call failed: %s", name, pick(errors.Is(err, names.ErrNotFound), "'"+name+"' not found", "All attempts to contact name servers or networks failed"))
			return 1
		}
		a := x.First()
		say(p, "%s: %s -- link: %s\n\n-- Information acquired via protocol DNS in 2.1ms.\n-- Data is authenticated: no; Data was acquired via local or encrypted transport: no\n-- Data from: network\n", name, a, uplink(p))
		return 0
	}
	dns := world.Peers(m)[7].IP
	say(p, "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: stub\n\nLink 2 (%s)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent DNS Server: %s\n       DNS Servers: %s\n        DNS Domain: %s\n", uplink(p), dns, dns, m.Domain)
	return 0
}
