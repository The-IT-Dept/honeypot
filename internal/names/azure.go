package names

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Every resource that a customer of Azure's has for models gets a name of its own, so they cannot stand in the table. No
// resolver here can tell which of them there are: the ones that somebody asks for, he has a key of.

var azureNames = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}\.(openai\.azure\.com|cognitiveservices\.azure\.com|services\.ai\.azure\.com)$`)

// azureRest is of the addresses that the gateways in front of them have.
var azureRest = netip.MustParsePrefix("20.232.0.0/16")

func ofAzure(a netip.Addr) bool { return azureRest.Contains(a) }

func azure(m *identity.Machine, n string) (Answer, bool) {
	if !azureNames.MatchString(n) {
		return Answer{}, false
	}
	name, _, _ := strings.Cut(n, ".")
	x := m.Seed.Int("names/azure/"+name, 1<<16)
	b := azureRest.Addr().As4()
	return Answer{V4: []netip.Addr{netip.AddrFrom4([4]byte{b[0], b[1], byte(x >> 8), byte(x) | 1})}}, true
}
