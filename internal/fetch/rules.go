package fetch

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// plain is the shape of a URL that is fetched. It has no user, fragment or escape, and a query only as ticket has it, so it
// cannot carry an exploit to somebody else's server.
var plain = regexp.MustCompile(`^(https?)://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::([0-9]{1,5}))?(/[A-Za-z0-9._~/-]{0,199})?$`)

// label is one part of a host name.
var label = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// check applies the rules that need only the URL, and who wants it.
func (f *Fetcher) check(src netip.Addr, raw string) (*url.URL, error) {
	no := func(why string) (*url.URL, error) { return nil, fmt.Errorf("%w: %s", svc.ErrFetchRefused, why) }
	address, query, asks := strings.Cut(raw, "?")
	m := plain.FindStringSubmatch(address)
	if m == nil {
		return no("not a plain download URL")
	}
	if asks && !ticket(m[4], query) {
		return no("a query that may do more than download")
	}
	if f.o.Bait != nil && f.o.Bait(raw) {
		return no("it has a planted credential in it")
	}
	path := strings.ToLower(m[4])
	if strings.Contains(path, "..") || strings.Contains(path, "cgi-bin") || strings.Contains(path, ".cgi") {
		return no("a path that may do more than download")
	}
	if !hostOK(m[2]) {
		return no("not a host name or an address")
	}
	port := uint64(80)
	if m[1] == "https" {
		port = 443
	}
	if m[3] != "" {
		n, err := strconv.ParseUint(m[3], 10, 16)
		if err != nil {
			return no("no such port")
		}
		port = n
	}
	if !f.port(uint16(port)) {
		return no("a port that is not for the web")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return no("not a URL")
	}
	u.Host = strings.ToLower(u.Host)
	if f.o.Never != nil && f.o.Never(u) {
		return no("a place that takes note of who asks")
	}
	if f.o.Tells != nil && f.o.Tells(src, u) {
		return no("it says something of the machine or of who asked")
	}
	return u, nil
}

// hostOK accepts a dotted name, a dotted-quad address or a bracketed IPv6 one. The old spellings of an IPv4 address
// (0x7f.1, 2130706433, 0177.0.0.1) are none of these.
func hostOK(h string) bool {
	if a, ok := strings.CutPrefix(h, "["); ok {
		ip, err := netip.ParseAddr(strings.TrimSuffix(a, "]"))
		return err == nil && ip.Is6() && ip.Zone() == ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	l := strings.Split(h, ".")
	for _, s := range l {
		if !label.MatchString(s) {
			return false
		}
	}
	last := l[len(l)-1]
	return len(l) > 1 && (last[0] < '0' || last[0] > '9')
}

// portOK allows the ports downloads are served from. Ports between those often belong to other protocols.
func portOK(p uint16) bool {
	return p == 80 || p == 443 || p >= 8000 && p <= 9000 || p >= 10000 && p != 11211
}

// special are the networks inside the global unicast range that are not the public internet, or that lead to an address
// written inside another. IANA's special-purpose registries list them.
var special = func() (l []netip.Prefix) {
	for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 " +
		"192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 " +
		"168.63.129.16/32 " + // Azure's metadata service, on a public address
		"2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20") {
		l = append(l, netip.MustParsePrefix(s))
	}
	return l
}()

var unicast6 = netip.MustParsePrefix("2000::/3")

// Public reports whether a is an ordinary address on the public internet.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" || a.Is6() && !unicast6.Contains(a) {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
