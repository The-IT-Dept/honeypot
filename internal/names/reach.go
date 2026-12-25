package names

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// The network that the machines stand in lets them out to the hosts that people build software from, to the big
// resolvers, and to nothing else, as many do: what is sent anywhere else is dropped, so there is no answer and no error
// either. Nothing really leaves this process. A payload's server is thus as silent as it would be behind such a filter,
// and whoever watches it sees nothing come, which is what he is told.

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

// SynAfter is how long the kernel goes on asking an address that Reaches says no to before connect gives up: six times
// more, the last of them after 67 seconds. LookAfter is how long the C library asks a resolver that is silent: twice, for
// five seconds each. Tests have less patience.
var SynAfter, LookAfter = 131 * time.Second, 10 * time.Second

// Reaches is the one place that says whether a client on a pretend machine gets an answer from an address in the outside
// world. Port 0 stands for packets that need none, such as ping's: they come back from every host in the table. Where
// the honeypot may fetch, an address that something came from answers as well, at the port that it came from.
func Reaches(d svc.Deps, a netip.Addr, port int) bool {
	a = a.Unmap()
	if at, ok := ports[a]; ok && (port == 0 || at[port] || at[anyPort]) {
		return true
	}
	if (port == 0 || port == 443 || port == 80) && (ofAmazon(a) || ofAzure(a)) {
		return true
	}
	f, ok := d.Fetch.(interface{ Reached(netip.AddrPort) bool })
	return ok && port >= 0 && port < 1<<16 && f.Reached(netip.AddrPortFrom(a, uint16(port)))
}

// Beyond says whether a host, by its address or its name, is somewhere in the outside world as far as anybody here can tell,
// without being one that Reaches lets through, and how long an answer from there would take, from one of those as well. A name that no resolver here
// knows may well be.
func Beyond(d svc.Deps, host string, port int) (trip time.Duration, ok bool) {
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	x, err := Lookup(d, nil, "", host)
	switch a := x.First(); {
	case errors.Is(err, ErrUnreachable):
	case err != nil, port <= 0, !a.IsGlobalUnicast(), a.IsPrivate(), a.Is4() && a.As4()[0] >= 240, a == d.Machine.PublicIP, Reaches(d, a, port):
		if err == nil && port > 0 && Reaches(d, a, port) {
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
