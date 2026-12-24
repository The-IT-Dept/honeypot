// Package source says which addresses count as one party.
package source

import (
	"fmt"
	"net/netip"
)

// Of is the network one party is assumed to hold: an IPv4 address, or an IPv6 /64.
func Of(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	n := 64
	if a.Is4() {
		n = 32
	}
	p, _ := a.WithZone("").Prefix(n)
	return p
}

// Wide is the network round a that one party may hold all of: an IPv6 /48, which providers hand out for the asking. An
// IPv4 address stands alone.
func Wide(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	n := 48
	if a.Is4() {
		n = 32
	}
	p, _ := a.WithZone("").Prefix(n)
	return p
}

// Parse reads an address, or a network such as 198.51.100.0/24, from an operator.
func Parse(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q is not an address, nor a network such as 198.51.100.0/24", s)
	}
	return p.Masked(), nil
}
