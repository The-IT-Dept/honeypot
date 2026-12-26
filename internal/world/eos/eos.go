// Package eos is the two Arista switches that the pretend cluster hangs from: the first is the gateway of the machine's
// network. Package cli is what they say.
package eos

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Switch is one of them.
type Switch struct {
	Name, Model, Serial, MAC, Version, Build string
	Addr                                     netip.Addr // of its management port, beside those of the controllers
	Gateway                                  netip.Addr // of the servers, which the first one is
	Default                                  bool       // admin has the password admin
	Index                                    int        // from 0
}

// Web is the web server of a switch, which the service that has it sets.
var Web func(svc.Deps, Switch) svc.Service

// All are the switches of the cluster.
func All(m *identity.Machine) []Switch {
	m = m.Front()
	s := m.Seed
	stem := []string{"leaf", "tor-", "sw-", "leaf-", "eth-sw", "lf"}[s.Int("eos/stem", 6)]
	pattern := []string{"%s%d", "%s%02d"}[s.Int("eos/width", 2)]
	models := []string{"DCS-7010T-48-F", "DCS-7020TR-48-F", "DCS-7010TX-48-F"}
	versions := []string{"4.28.3M", "4.27.6M", "4.29.2F", "4.30.1F"}
	model, version := models[s.Int("eos/model", len(models))], versions[s.Int("eos/version", len(versions))]
	var l []Switch
	for i := range 2 {
		at := fmt.Sprint("eos/", i)
		w := Switch{Name: fmt.Sprintf(pattern, stem, i+1), Model: model, Serial: "JPE" + s.Digits(at+"/serial", 8), MAC: s.MAC(at+"/mac", "00:1c:73"), Version: version, Addr: world.SwitchAddr(m, i), Index: i,
			Build: fmt.Sprintf("%s-%s.%s", version, s.Digits("eos/build", 8), strings.ReplaceAll(version, ".", "")), Default: s.Int("eos/default", 3) > 0}
		if i == 0 {
			w.MAC, w.Gateway = s.MAC("mac/gw", "00:1c:73"), m.Gateway
		}
		l = append(l, w)
	}
	return l
}

// KeyLabel is what the key of its web server is made of, with the seed.
func (w Switch) KeyLabel() string { return "eapi/key/" + w.Name }

// At is the switch that has an address.
func At(m *identity.Machine, a netip.Addr) (Switch, bool) {
	for _, w := range All(m) {
		if w.Addr == a || w.Gateway == a {
			return w, true
		}
	}
	return Switch{}, false
}

// Ports are what a switch listens on over TCP.
func (w Switch) Ports() []int { return []int{22, 443} }
