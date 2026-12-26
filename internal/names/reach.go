package names

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// The network that the machines stand in lets them out. Decide is the one place that says what they find there: whichever
// program connects, on whichever of the machines, and whether it does so itself or has a proxy do it, the same address and
// port are open, refuse, or are silent. Nothing really leaves this process: what is open is played by something in it, and
// who watches a server of his own sees nobody come. That is why most ports of an address that nobody here knows are
// silent, above all those that people listen on for a shell to call back.

// Fate is what becomes of a connection to the outside world.
type Fate int

// The fates.
const (
	Silent  Fate = iota // whatever is sent there is lost
	Open                // something in this process answers
	Refused             // the host is there, and nothing listens
)

// ports are those that known.txt opens at an address.
var ports = func() map[netip.Addr]map[int]bool {
	m := map[netip.Addr]map[int]bool{}
	for _, a := range known {
		for _, x := range append(a.V4[:len(a.V4):len(a.V4)], a.V6...) {
			if m[x] == nil {
				m[x] = map[int]bool{}
			}
			for _, n := range a.ports {
				m[x][n] = true
			}
		}
	}
	return m
}()

// SynAfter is how long the kernel goes on asking an address that is silent before connect gives up: six times
// more, the last of them after 67 seconds. LookAfter is how long the C library asks a resolver that is silent: twice, for
// five seconds each. Tests have less patience.
var SynAfter, LookAfter = 131 * time.Second, 10 * time.Second

// networks are those that hold nothing but servers of one kind. The numbers are the operators' own lists of December 2026.
var networks = []struct {
	at    []netip.Prefix
	ports []int
}{
	{prefixes("140.82.112.0/20 104.192.142.0/24"), []int{22, 80, 443}}, // GitHub, Bitbucket
	{prefixes("104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 162.158.0.0/15 188.114.96.0/20"), []int{80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}}, // Cloudflare
	{prefixes("151.101.0.0/16 199.232.0.0/16 185.199.108.0/22"), []int{80, 443}},                                                                                             // Fastly, and GitHub's pages behind it
	{prefixes("142.250.0.0/15 172.217.0.0/16 216.58.192.0/19 172.253.0.0/16"), []int{80, 443}},                                                                               // Google
}

func prefixes(s string) (l []netip.Prefix) {
	for _, f := range strings.Fields(s) {
		l = append(l, netip.MustParsePrefix(f))
	}
	return l
}

// Decide says what a client on a pretend machine finds at an address in the outside world and a port of TCP. What the
// honeypot itself found there, where it may fetch, comes before anything that is made up.
func Decide(d svc.Deps, a netip.Addr, port int) Fate {
	a = a.Unmap()
	at, known := ports[a]
	if port <= 0 || port > 65535 {
		return Silent
	}
	if at[port] || at[anyPort] {
		return Open
	}
	if f, ok := d.Fetch.(interface{ Reached(netip.AddrPort) bool }); ok && f.Reached(netip.AddrPortFrom(a, uint16(port))) {
		return Open
	}
	if f, ok := d.Fetch.(interface {
		Missed(netip.AddrPort) (refused, ok bool)
	}); ok {
		if refused, ok := f.Missed(netip.AddrPortFrom(a, uint16(port))); ok {
			if refused {
				return Refused
			}
			return Silent
		}
	}
	web := port == 80 || port == 443
	yes := func(b bool) Fate {
		if b {
			return Open
		}
		return Silent
	}
	if _, ok := poolAt(a); ok || isMade(d.Machine.Seed, a) {
		if pool.Takes(port) {
			return Open
		}
		return Refused
	}
	if at[53] {
		return yes(port == 443 || port == 853 || port == 80 && a.As16()[12] == 1)
	}
	if ofAmazon(a) || ofAzure(a) {
		return yes(web)
	}
	for _, n := range networks {
		if slices.ContainsFunc(n.at, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return yes(slices.Contains(n.ports, port))
		}
	}
	if known {
		return yes(web && len(at) == 0 && !slices.ContainsFunc(byAddress()[a], func(n string) bool { return strings.Contains(n, "ntp") }))
	}
	if !routed(a) {
		return Silent
	}
	if pool.Port(port) {
		return Open
	}
	return stranger(d.Machine.Seed, a, port)
}

// stranger is for an address that nobody here knows anything of. Of the ports that a server on the internet has, some
// are open; all others are behind a filter.
func stranger(seed identity.Seed, a netip.Addr, port int) Fate {
	open, refused := 0, 0
	switch port {
	case 80, 443:
		open, refused = 55, 70
	case 22:
		open, refused = 60, 70
	case 8080, 8443, 8000, 8888:
		open, refused = 25, 40
	case 21, 23, 3000, 3306, 3389, 5000, 5432, 6379, 9000:
		refused = 20
	}
	if refused == 0 {
		return Silent
	}
	switch n := seed.Int("names/fate/"+netip.AddrPortFrom(a, uint16(port)).String(), 100); { //nolint:gosec // a port
	case n < open:
		return Open
	case n < refused:
		return Refused
	}
	return Silent
}

// unused are the networks that nobody on the internet has.
var unused = prefixes("0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3")

func routed(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !slices.ContainsFunc(unused, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Reaches reports whether Decide lets a client through. Port 0 stands for packets that need none, such as ping's: they come back
// from every host in the table, and from any other that has one of the common ports open.
func Reaches(d svc.Deps, a netip.Addr, port int) bool {
	if port != 0 {
		return Decide(d, a, port) == Open
	}
	if _, ok := ports[a.Unmap()]; ok || isMade(d.Machine.Seed, a.Unmap()) {
		return true
	}
	return slices.ContainsFunc([]int{443, 80, 22}, func(n int) bool { return Decide(d, a, n) == Open })
}

// Beyond says whether a host, by its address or its name, is somewhere in the outside world as far as anybody here can tell,
// and silent as Decide has it, and how long an answer from there would take, from one that is not silent as well. A name that no
// resolver here knows may well be. It is for those who come from outside to have this machine connect for them: what they send
// where nobody would answer is all there is to learn from them.
func Beyond(d svc.Deps, host string, port int) (trip time.Duration, ok bool) {
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	x, err := Lookup(d, nil, "", host)
	switch a := x.First(); {
	case errors.Is(err, ErrUnreachable):
	case err != nil, port <= 0, !a.IsGlobalUnicast(), a.IsPrivate(), a.Is4() && a.As4()[0] >= 240, a == d.Machine.PublicIP, Decide(d, a, port) != Silent:
		if err == nil && port > 0 && Decide(d, a, port) != Silent {
			trip = Trip(d.Machine.Seed, a.String())
		}
		return trip, false
	default:
		host = a.String()
	}
	return Trip(d.Machine.Seed, host), port > 0
}

// Trip is how long the way to an address in the outside world and back takes, for ping and for all that connects.
func Trip(seed identity.Seed, to string) time.Duration {
	return 2*time.Millisecond + time.Duration(seed.Int("rtt/"+to, 16_000))*10*time.Microsecond
}

// Site is the name of the well-known web server that asked is: one in the table with its ports open, by its name or by
// its address, or "".
func Site(asked string) string {
	if a, ok := entry(asked); ok && len(a.ports) > 0 {
		return asked
	}
	return ""
}

// Denied is what the proxy on the bastion says instead of connecting: 403 to who asks for a name that it finds no address
// for, 503 where nobody answers.
func Denied(found bool) int {
	if found {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

// DeniedText is the text of that for a registry that Registry has nothing good to say of.
func DeniedText(d svc.Deps, registry string) string {
	host, _, err := net.SplitHostPort(registry)
	if err != nil {
		host = registry
	}
	_, err = Lookup(d, nil, "", host)
	return http.StatusText(Denied(err == nil))
}

// Registry says what Docker's engine cannot pull repo from: the host that the proxy in its configuration has no way to,
// or "" when it can. What is on this machine or in its own domain does not go through that.
func Registry(d svc.Deps, repo string) string {
	host, _, ok := strings.Cut(repo, "/")
	if !ok || !strings.ContainsAny(host, ".:") {
		return "" // Docker Hub
	}
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, "443"
	}
	n, _ := strconv.Atoi(port)
	if a, err := netip.ParseAddr(name); err == nil && a.IsLoopback() || name == "localhost" || strings.HasSuffix(name, "."+d.Machine.Domain) {
		return ""
	}
	if a, err := Lookup(d, nil, "dockerd", name); err == nil && Reaches(d, a.First(), n) {
		return ""
	}
	return host
}
