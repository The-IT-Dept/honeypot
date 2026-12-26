// Package bmc is the management controllers of the pretend cluster: the one of this machine and those of the servers
// round it. The web interface, IPMI over the network and ipmitool on the machine itself all ask here, so that an
// account made in one of them is there in the others.
package bmc

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The makers whose controllers there are.
const (
	NVIDIA     = "nvidia"
	Dell       = "dell"
	HPE        = "hpe"
	Supermicro = "supermicro"
	Lenovo     = "lenovo"
)

// Web is the web server of a controller, which the service that has it sets.
var Web func(svc.Deps, Unit) svc.Service

// Makes are all of them, with that of this machine first.
var Makes = []string{NVIDIA, Dell, HPE, Supermicro, Lenovo}

// Unit is one management controller.
type Unit struct {
	Make              string
	Model, SKU        string // of the server
	Serial, UUID, MAC string
	Board             string // its serial number
	Host              string // name of the server it sits in
	Addr, Server      netip.Addr
	Firmware, BIOS    string
	Name, Pass        string // the login that the maker gives it
	Default           bool   // which nobody has changed
	Own               bool   // of the machine that visitors come to first
	Near              bool   // of one that they can get to, not only its controller
	CPUs, MemGiB      int
	CPU               string
	label             string // of what the seed gives it
}

type model struct{ name, sku, firmware, bios, user, pass, cpu string }

// The servers round the machine are older than it is, as they are in a real cluster. The versions are those that people
// have a use for.
var models = map[string]model{
	Dell:       {"PowerEdge R730xd", "PowerEdge R730xd", "2.50.50.50", "2.8.0", "root", "calvin", "Intel(R) Xeon(R) CPU E5-2640 v4 @ 2.40GHz"},
	HPE:        {"ProLiant DL380 Gen9", "719064-B21", "2.50", "P89 v2.76 (10/21/2019)", "Administrator", "", "Intel(R) Xeon(R) CPU E5-2640 v4 @ 2.40GHz"},
	Supermicro: {"SYS-6029P-TRT", "X11DPi-NT", "1.71.11", "3.3", "ADMIN", "ADMIN", "Intel(R) Xeon(R) Silver 4210 CPU @ 2.20GHz"},
	Lenovo:     {"ThinkSystem SR650", "7X06CTO1WW", "4.20", "2.61", "USERID", "PASSW0RD", "Intel(R) Xeon(R) Silver 4210 CPU @ 2.20GHz"},
}

// Own is the controller of the machine that m is.
func Own(m *identity.Machine) Unit {
	if m.Role == "" {
		return of(m)
	}
	l := All(m)
	return l[max(0, slices.IndexFunc(l, func(u Unit) bool { return u.Host == m.Hostname }))]
}

// of is that of a machine of the site, which tells the same of itself.
func of(m *identity.Machine) Unit {
	fw := world.FirmwareOf(m)
	u := Unit{Make: NVIDIA, Model: fw.Product, SKU: "DGX", Serial: m.Serial, Board: world.BoardSerial(m), UUID: world.SystemUUID(m), MAC: m.Own().MAC("mac/bmc", m.MAC[:8]), Host: m.Hostname, Addr: world.BMC(m), Server: m.PrivateIP,
		Firmware: fw.BMC, BIOS: fw.BIOS, Name: "admin", Own: m.Role == "", Near: true, CPUs: m.CPUs, MemGiB: world.MemoryGiB(m), CPU: m.CPUModel, label: "bmc"}
	if m.Serves() {
		u.Make, u.SKU, u.Name = Dell, fw.Product, "root"
	}
	return u
}

// older are the servers of the network next door, of which only the controllers are within reach.
var older = []string{"backup", "files", "build", "directory"}

// All are the controllers of the cluster, that of the machine that visitors come to first.
func All(m *identity.Machine) []Unit {
	m = m.Front()
	k := place{string(m.Seed), m.Hostname, m.MAC, m.Model, m.Serial, m.PrivateIP, m.Story}
	kept.Lock()
	defer kept.Unlock()
	if kept.l == nil || kept.of != k {
		kept.of, kept.l = k, all(m)
	}
	return slices.Clone(kept.l)
}

func all(m *identity.Machine) []Unit {
	s, l := m.Seed, []Unit{of(m)}
	for i, p := range world.Peers(m) {
		u := of(world.Neighbour(m, p.IP))
		u.label = fmt.Sprint("bmc/", i)
		l = append(l, u)
	}
	makes := slices.Clone(Makes[1:])
	s.Rand("bmc/makes").Shuffle(len(makes), func(i, j int) { makes[i], makes[j] = makes[j], makes[i] })
	for i, job := range older {
		label, x := "bmc/older/"+job, models[makes[i]]
		n := l[0].Addr.As4()
		n[3] = byte(110 + 9*i + s.Int(label+"/addr", 9)) //nolint:gosec // below 256
		u := Unit{Make: makes[i], Model: x.name, SKU: x.sku, UUID: s.UUID(label + "/uuid"), Host: m.Story.Host(job), Addr: netip.AddrFrom4(n), Firmware: x.firmware, BIOS: x.bios, Name: x.user, Pass: x.pass, CPU: x.cpu, label: label}
		n[2]++
		u.Server = netip.AddrFrom4(n)
		u.CPUs, u.MemGiB = 40, 128<<s.Int(label+"/mem", 3)
		u.Default = s.Int(label+"/default", 5) > 1
		up := func(what string, n int, of string) string { return world.Token(s, label+what, of, n) }
		const letters = "BCDFGHJKLMNPQRSTVWXYZ0123456789"
		switch u.Make {
		case Dell:
			u.Serial, u.MAC = up("/tag", 6, letters)+"2", s.MAC(label+"/mac", "d0:94:66")
			u.UUID = world.TagUUID(u.Serial)
			u.Board = "CN" + s.Digits(label+"/board", 12)
		case HPE: // whose password is on a card that hangs from the server
			u.Serial, u.MAC = "CZJ"+s.Digits(label+"/week", 3)+up("/tag", 4, letters), s.MAC(label+"/mac", "94:18:82")
			u.Pass, u.Default = up("/card", 8, letters), false
			u.UUID = fmt.Sprintf("%X-%X-%X-%s", u.SKU[:4], u.SKU[4:6], u.Serial[:2], strings.ToUpper(u.UUID[19:]))
		case Supermicro:
			u.Serial, u.MAC = "S"+s.Digits(label+"/serial", 6)+"X"+s.Digits(label+"/serial2", 7), s.MAC(label+"/mac", "ac:1f:6b")
		case Lenovo:
			u.Serial, u.MAC = "J30"+up("/tag", 5, letters), s.MAC(label+"/mac", "7c:d3:0a")
		}
		if u.Board == "" {
			u.Board = u.Serial
		}
		l = append(l, u)
	}
	return l
}

// Every line about an address asks for all of them, and what they are is the same for as long as the machine is.
type place struct {
	seed, hostname, mac, model, serial string
	ip                                 netip.Addr
	story                              *story.Story
}

var kept struct {
	sync.Mutex
	of place
	l  []Unit
}

// By is the one of a make, or that of this machine. Of Dell's it is the older.
func By(m *identity.Machine, maker string) Unit {
	l := All(m)
	return l[max(0, slices.IndexFunc(l, func(u Unit) bool { return u.Make == maker && !u.Late() }))]
}

// Late reports whether a controller of Dell's is an iDRAC 9, which has other pages than the 8 and none of its holes.
func (u Unit) Late() bool { return u.Make == Dell && u.Model != models[Dell].name }

// At is the one that has an address.
func At(m *identity.Machine, a netip.Addr) (Unit, bool) {
	for _, u := range All(m) {
		if u.Addr == a {
			return u, true
		}
	}
	return Unit{}, false
}

// Ports are what one listens on over TCP.
func (u Unit) Ports() []int {
	switch u.Make {
	case HPE:
		return []int{22, 80, 443, 17988, 17990}
	case Dell, Supermicro:
		return []int{22, 80, 443, 5900}
	}
	return []int{22, 80, 443}
}

// Short is the serial number in small letters, which some put in the name.
func (u Unit) Short() string { return strings.ToLower(u.Serial) }

// Hostname is the name that it gives itself.
func (u Unit) Hostname() string {
	switch u.Make {
	case Dell:
		return "idrac-" + u.Serial
	case HPE:
		return "ILO" + u.Serial
	case Lenovo:
		return "XCC-" + u.SKU[:4] + "-" + u.Serial
	case Supermicro:
		return ""
	}
	return u.Host + "-bmc"
}

// Holes says whether this one still has a hole that its maker has closed since: some have been updated, and some not.
func (u Unit) Holes(m *identity.Machine) bool {
	return !u.Late() && (u.Make != NVIDIA || world.OldBMC(m))
}

// Booted is when it started: with the power, long before the last restart of the server.
func (u Unit) Booted(m *identity.Machine) time.Time {
	return m.Installed.Add(-time.Duration(20+m.Seed.Int(u.label+"/booted", 72*60)) * time.Minute)
}

// Site is the seed for what else it has.
func (u Unit) Site(what string) string { return u.label + "/" + what }

// KeyLabel is what the key of its web server is made of, with the seed.
func (u Unit) KeyLabel() string { return u.Site("key") }

// Unlock tells the policy of the password that lies about. The inventory has the one for all the machines with GPUs.
func Unlock(m *identity.Machine, a *access.Policy) {
	for _, u := range All(m) {
		if u.Make == NVIDIA {
			a.Own(u.account(u.Name), world.Bait(m).IPMI)
		}
	}
}

// Zero reports whether this machine's lets in over IPMI whoever asks for no proof, as they all did once.
func Zero(m *identity.Machine) bool { return m.Seed.Int("ipmi/zero", 2) == 0 }

// GUID is the server's UUID as IPMI has it, which is as the BIOS does: the first three parts back to front.
func (u Unit) GUID() []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(u.UUID, "-", ""))
	if len(b) != 16 {
		return make([]byte, 16)
	}
	slices.Reverse(b[:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
	return b
}

// Device is what it says to IPMI's question of what it is.
func (u Unit) Device() []byte {
	maker := map[string]uint32{NVIDIA: 5703, Dell: 674, HPE: 11, Supermicro: 10876, Lenovo: 19046}[u.Make]
	product := map[string]uint16{NVIDIA: 1, Dell: 256, HPE: 8192, Supermicro: 2390, Lenovo: 1129}[u.Make]
	var major, minor byte
	_, _ = fmt.Sscanf(u.Firmware, "%d.%d", &major, &minor)
	return []byte{1, 0x81, major & 0x7f, minor/10<<4 | minor%10, 2, 0xbf, byte(maker), byte(maker >> 8), byte(maker >> 16), byte(product), byte(product >> 8), 0, 0, 0, 0}
}
