package names

import (
	_ "embed"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// loot.txt has, in the form of known.txt, the places that thieves send things to, the services that they try keys at, and
// those that tell a machine its address. They answer here: see package loot. A name that is in known.txt too has only its
// ports there. "*." stands for whatever comes before the rest, since some of these give everybody a name of his own, and
// ":*" for every port.
//
//go:embed loot.txt
var lootText string

// anyPort is what ":*" stands for among the ports of an address.
const anyPort = -1

// entry is what the table has for a name, or for all those under one.
func entry(n string) (Answer, bool) {
	if a, ok := known[n]; ok && !strings.HasPrefix(n, "*") {
		return a, true
	}
	for i := strings.IndexByte(n, '.'); i > 0 && i < len(n); {
		if a, ok := known["*"+n[i:]]; ok {
			return a, valid(n)
		}
		j := strings.IndexByte(n[i+1:], '.')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return Answer{}, false
}

// Listed reports whether the table has a name itself, and not only as one of the many under another.
func Listed(n string) bool { a, ok := known[n]; return ok && len(a.ports) > 0 }

// hosts of the table by their addresses, in the order of the alphabet.
var byAddress = sync.OnceValue(func() map[netip.Addr][]string {
	m := map[netip.Addr][]string{}
	for n, a := range known {
		for _, x := range append(a.V4[:len(a.V4):len(a.V4)], a.V6...) {
			m[x] = append(m[x], strings.TrimPrefix(n, "*."))
		}
	}
	for _, l := range m {
		slices.Sort(l)
	}
	return m
})

// Of has the names in the table that lead to an address.
func Of(a netip.Addr) []string { return byAddress()[a.Unmap()] }

// At is the name of the server that a client gets to at an address and port, where the client did not say which one it
// wants. It is one of those that share the address, or "".
func At(a netip.Addr, port int) string {
	for _, n := range byAddress()[a.Unmap()] {
		if x := known[n]; slices.Contains(x.ports, port) {
			return n
		}
	}
	return ""
}
