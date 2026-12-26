// Package names is the resolver of the pretend machines. No question ever leaves this process, so it can only answer
// for names it has been told of: the machine's own, and a table of the public ones that people try to see whether a
// machine is on the internet. An address made up for any other name would belong to somebody, or give the game away, so
// those fail the way they do where the resolver cannot be reached. Only mining pools get one: see pools.go.
package names

import (
	_ "embed"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

var (
	// ErrNotFound is for a name that certainly does not exist (NXDOMAIN): "Name or service not known".
	ErrNotFound = errors.New("no such name")
	// ErrUnreachable is for a name that nobody here can answer for (SERVFAIL, or a timeout): "Temporary failure in name
	// resolution".
	ErrUnreachable = errors.New("the resolver did not answer")
)

// Answer is what a name leads to.
type Answer struct {
	V4, V6 []netip.Addr
	CNAME  string // the last name of the chain, where there is one
	Local  bool   // from the private network, so authoritative
	ports  []int  // of TCP that answer: see Reaches
}

// First is the address a client connects to: the first of IPv4, since the machines have no IPv6 to the outside.
func (a Answer) First() netip.Addr {
	if len(a.V4) > 0 {
		return a.V4[0]
	}
	if len(a.V6) > 0 {
		return a.V6[0]
	}
	return netip.Addr{}
}

// known.txt has a public name on each line, with its addresses, "=" before the name it is an alias for, and ":" before
// each port that a client gets through to. They were
// read from public DNS in December 2026, from no place in particular: an address that is only near one place would say
// where the honeypot was written.
//
//go:embed known.txt
var knownText string

var known = func() map[string]Answer {
	m := map[string]Answer{}
	for l := range strings.Lines(knownText + lootText) {
		f := strings.Fields(l)
		a := m[f[0]]
		for _, x := range f[1:] {
			if alias, ok := strings.CutPrefix(x, "="); ok {
				a.CNAME = alias
			} else if port, ok := strings.CutPrefix(x, ":"); ok {
				n, _ := strconv.Atoi(port)
				if port == "*" {
					n = anyPort
				}
				a.ports = append(a.ports, n)
			} else if ip := netip.MustParseAddr(x); ip.Is4() {
				a.V4 = append(a.V4, ip)
			} else {
				a.V6 = append(a.V6, ip)
			}
		}
		m[f[0]] = a
	}
	return m
}()

// mine are names that the servers behind them answer with the address of whoever asks.
var mine = []string{"myip.opendns.com", "whoami.akamai.net", "whoami.cloudflare", "whoami.cloudflare.com", "o-o.myaddr.l.google.com", "whoami.ds.akahelp.net"}

// Public is the address the outside knows the machine by. It is not valid where the operator gave none: any that was
// made up would be somebody's, or from a range that nobody has.
func Public(m *identity.Machine) netip.Addr { return m.Front().PublicIP }

// Cluster answers for the names that only pods know. ok is false for all others. The package that has the pods sets it.
var Cluster func(d svc.Deps, name string) (a Answer, err error, ok bool)

// Asked is told of a name in the outside that was asked for, be there an answer or not. The package that knows where
// loot goes sets it.
var Asked func(d svc.Deps, sess *svc.Session, tool, name string)

// Lookup resolves a name for a client that a visitor runs on either machine. The caller looks in the machine's own
// hosts file first, which the visitor may have changed. A name that is not known is recorded, with tool as the program
// that asked, so the caller need not: it is where a visitor wanted to go.
func Lookup(d svc.Deps, sess *svc.Session, tool, name string) (Answer, error) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if a, err := netip.ParseAddr(strings.Trim(n, "[]")); err == nil {
		return answer(a.Unmap(), a.IsPrivate() || a.IsLoopback()), nil
	}
	m := d.Machine
	if Cluster != nil {
		if a, err, ok := Cluster(d, name); ok {
			return a, err
		}
	}
	if a, ok := local(m, n); ok {
		return answer(a, true), nil
	}
	if slices.ContainsFunc(d.Zones, func(z string) bool { return under(n, strings.ToLower(strings.Trim(z, "."))) }) {
		if a := Public(m); a.IsValid() {
			return answer(a, false), nil
		}
		return answer(m.PrivateIP, true), nil // the office's own resolver may well say so
	}
	if a := Public(m); a.IsValid() && slices.Contains(mine, n) {
		return answer(a, false), nil
	}
	if a, ok := entry(n); ok {
		if Asked != nil && sess != nil {
			Asked(d, sess, tool, name)
		}
		if sess != nil {
			Meant(sess.Src.Addr(), n, a)
		}
		return a, nil
	}
	if a, ok := amazon(m, n); ok {
		return a, nil
	}
	if a, ok := azure(m, n); ok {
		return a, nil
	}
	if pool.Named(n) && valid(n) && !under(n, strings.ToLower(m.Domain)) && !under(n, strings.ToLower(m.WinDNSDomain)) {
		if Asked != nil && sess != nil {
			Asked(d, sess, tool, name)
		}
		a := answer(madePool(m.Seed, n), false)
		if sess != nil {
			Meant(sess.Src.Addr(), n, a)
		}
		return a, nil
	}
	if f, ok := d.Fetch.(interface{ At(host string) netip.Addr }); ok { // something was fetched from there, so it is known now
		if a := f.At(n); a.IsValid() {
			return answer(a, false), nil
		}
	}
	err := ErrUnreachable
	if !valid(n) || under(n, strings.ToLower(m.Domain)) || under(n, strings.ToLower(m.WinDNSDomain)) {
		err = ErrNotFound
	}
	if sess != nil {
		if Asked != nil {
			Asked(d, sess, tool, name)
		}
		sess.Log(event.Event{Kind: event.DNSQuery, Host: event.Cut(name, 1024), Data: map[string]any{"tool": tool, "outcome": err.Error()}})
	}
	return Answer{}, err
}

func answer(a netip.Addr, local bool) Answer {
	if a.Is4() {
		return Answer{V4: []netip.Addr{a}, Local: local}
	}
	return Answer{V6: []netip.Addr{a}, Local: local}
}

func under(name, zone string) bool {
	return zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

// local answers for the private network.
func local(m *identity.Machine, n string) (netip.Addr, bool) {
	if n == "localhost" || strings.HasSuffix(n, ".localhost") {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), true
	}
	for _, h := range hosts(m) {
		if low := strings.ToLower(h.Name); n == low || n == low+"."+strings.ToLower(m.Domain) || n == low+"."+m.WinDNSDomain {
			return h.IP, true
		}
	}
	a, ok := world.Aliases(m)[strings.TrimSuffix(n, "."+strings.ToLower(m.Domain))]
	return a, ok
}

func hosts(m *identity.Machine) []world.Host {
	l := append([]world.Host{{Name: m.Hostname, IP: m.PrivateIP}, {Name: m.WinHostname, IP: m.WinIP}}, world.Hosts(m)...)
	if Devices != nil {
		l = append(l, Devices(m)...)
	}
	return l
}

// Devices are the switches and the management controllers, which the package that has them sets.
var Devices func(*identity.Machine) []world.Host

// Reverse is the name of an address, or "".
func Reverse(d svc.Deps, a netip.Addr) string {
	m := d.Machine
	for _, h := range hosts(m) {
		if h.IP == a && h.Name == m.WinHostname {
			return strings.ToLower(h.Name) + "." + m.WinDNSDomain
		} else if h.IP == a {
			return h.Name + "." + m.Domain
		}
	}
	return map[string]string{"127.0.0.1": "localhost", "8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "1.1.1.1": "one.one.one.one", "1.0.0.1": "one.one.one.one",
		"9.9.9.9": "dns9.quad9.net", "208.67.222.222": "dns.opendns.com"}[a.String()]
}

// valid reports whether a name could exist in public DNS. Names without a dot, and those under endings that are set
// aside, cannot.
func valid(n string) bool {
	labels := strings.Split(n, ".")
	if len(labels) < 2 || len(n) > 253 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.ContainsFunc(l, func(r rune) bool { return r <= ' ' || r > 126 || strings.ContainsRune(`/\:@"'`, r) }) {
			return false
		}
	}
	top := labels[len(labels)-1]
	return !slices.Contains([]string{"invalid", "test", "example", "local", "localhost", "internal", "lan", "corp", "intra", "private", "intranet", "localdomain", "onion"}, top) &&
		strings.ContainsFunc(top, func(r rune) bool { return r < '0' || r > '9' })
}
