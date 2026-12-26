// Package cli is the command line of the pretend cluster's switches, which their eAPI runs too. What a visitor changes is
// there when they come back.
package cli

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

// user is an account of a switch.
type user struct {
	Name, Pass, Role string
	Set              bool   // the password is the visitor's
	Hash             string // of it
}

// state is what a visitor has changed.
type state struct {
	Host    string
	Users   []user
	Lines   []string // of the configuration, each behind the section that it is in and a tab
	Started int64    // when it was restarted
}

const (
	key      = "eos"
	maxLines = 200
	maxText  = 256
)

// Seat is a switch as one visitor sees it.
type Seat struct {
	eos.Switch
	D   svc.Deps
	Src netip.Addr
}

// See is the switch w for a visitor.
func See(d svc.Deps, src netip.Addr, w eos.Switch) Seat {
	return Seat{w, box.Home(d).Seen(src), src}
}

func (s Seat) state() state {
	o := s.D.Homes.For(shell.HomeKey(s.Src))
	defer box.Lock(o)()
	l := map[string]state{}
	box.Load(o, key, &l)
	return s.whole(l[s.Name])
}

func (s Seat) whole(x state) state {
	if x.Host == "" {
		x.Host = s.Name
	}
	if x.Users == nil {
		x.Users = []user{{Name: "admin", Role: "network-admin"}, {Name: world.Staff(s.D.Machine)[0], Role: "network-admin"}}
	}
	x.Users, x.Lines = slices.Clone(x.Users), slices.Clone(x.Lines)
	return x
}

func (s Seat) change(f func(*state)) {
	o := s.D.Homes.For(shell.HomeKey(s.Src))
	defer box.Lock(o)()
	l := map[string]state{}
	box.Load(o, key, &l)
	x := s.whole(l[s.Name])
	f(&x)
	x.Users, x.Lines = x.Users[:min(len(x.Users), 32)], x.Lines[max(0, len(x.Lines)-maxLines):]
	l[s.Name] = x
	box.Store(o, key, l)
}

// Login reports whether a name and password are right.
func (s Seat) Login(name, pass string) bool {
	if s.Down(time.Now()) {
		return false
	}
	for _, u := range s.state().Users {
		switch {
		case u.Name != name:
		case u.Set:
			return pass == u.Pass
		case name == "admin" && s.Default:
			return pass == "admin"
		default:
			return s.D.Access.Password(s.Src, "switch "+name, pass, true)
		}
	}
	return false
}

// Down reports whether it is starting, after the visitor had it do so.
func (s Seat) Down(now time.Time) bool {
	t := s.state().Started
	return t > 0 && now.Unix() < t
}

// up is since when it runs.
func (s Seat) up() time.Time {
	if t := s.state().Started; t > 0 {
		return time.Unix(t, 0)
	}
	return s.D.Machine.Installed.Add(-time.Duration(30+s.D.Machine.Seed.Int(fmt.Sprint("eos/up", s.Index), 200*24)) * time.Hour)
}

// port is an interface of a switch, and who is at its other end.
type port struct {
	Name, Desc, Peer, PeerPort, PeerMAC string
	Up, Off                             bool // Off is by "shutdown"
	Speed, Kind                         string
	Addr                                netip.Addr
	Since                               time.Time // of the state that it is in
	Again                               int       // how often it has been down since the switch started
}

// ports are the interfaces. Every other server has its cable in this switch, and takes it down when it starts again; the
// rest are on the other one.
func (s Seat) ports() []port {
	m := s.D.Machine
	const copper = 48
	up := map[string]int{"DCS-7010T-48-F": 4, "DCS-7020TR-48-F": 6, "DCS-7010TX-48-F": 4}[s.Model]
	n := copper + up
	l := make([]port, 0, n+1)
	for i := range n {
		switch {
		case i < copper:
			l = append(l, port{Name: fmt.Sprintf("Ethernet%d", i+1), Speed: "a-1G", Kind: "1000BASE-T"})
		case up == 4:
			l = append(l, port{Name: fmt.Sprintf("Ethernet%d", i+1), Speed: "10G", Kind: "10GBASE-CR"})
		default:
			l = append(l, port{Name: fmt.Sprintf("Ethernet%d/1", i+1), Speed: "100G", Kind: "100GBASE-CR4"})
		}
	}
	at := 1 + m.Seed.Int("eos/first", 4)
	for i, h := range world.Hosts(m) {
		if i%2 != s.Index%2 {
			continue
		}
		if n := world.Neighbour(m, h.IP); at <= copper && n != nil {
			p := &l[at-1]
			p.Desc, p.Peer, p.PeerPort, p.PeerMAC, p.Up = h.Name, h.Name, world.Uplink(n), h.MAC, true
			if n.Boot.After(s.up()) {
				p.Since, p.Again = linked(n), 1
			}
		}
		at++
	}
	other := eos.All(m)[1-s.Index]
	for i := n - 4; i < n; i++ {
		l[i].Up = true
		if i < n-2 {
			l[i].Desc, l[i].Peer, l[i].PeerPort, l[i].PeerMAC = "MLAG_PEER_"+other.Name, other.Name, l[i].Name, other.MAC
		} else {
			spine := strings.NewReplacer("leaf", "spine", "tor", "spine", "lf", "sp", "sw-", "core-", "eth-sw", "eth-core").Replace(strings.TrimRight(s.Name, "0123456789")) + strconv.Itoa(i-n+3)
			l[i].Desc, l[i].Peer, l[i].PeerPort, l[i].PeerMAC = "UPLINK_"+spine, spine, fmt.Sprintf("Ethernet%d/1", 1+s.D.Machine.Seed.Int("eos/spine/port", 12)*2+s.Index), m.Seed.MAC("mac/"+spine, "00:1c:73")
		}
	}
	l = append(l, port{Name: "Management1", Speed: "a-1G", Kind: "10/100/1000", Up: true, Addr: s.Addr})
	for i := range l {
		if l[i].Since.IsZero() {
			l[i].Since = s.up().Add(41 * time.Second)
		}
	}
	for _, x := range s.state().Lines {
		at, what, _ := strings.Cut(x, "\t")
		i := slices.IndexFunc(l, func(p port) bool { return at == "interface "+p.Name })
		if i >= 0 && what == "shutdown" {
			l[i].Up, l[i].Off = false, true
		}
	}
	return l
}

// linked is when a machine last brought its interface up.
func linked(n *identity.Machine) time.Time {
	return n.Boot.Add(time.Duration(3+n.Own().Int("eos/link", 5)) * time.Second)
}

// full is the name of an interface that may be cut short: "Et9", "ethernet 9".
func full(words []string) string {
	s := strings.Join(words, "")
	n := strings.IndexAny(s, "0123456789")
	if n < 1 {
		return s
	}
	for _, x := range []string{"Ethernet", "Loopback", "Management", "Port-Channel", "Vlan"} {
		if low := strings.ToLower(x); strings.HasPrefix(low, strings.ToLower(s[:n])) {
			return x + s[n:]
		}
	}
	return s
}

func dotted(mac string) string {
	x := strings.ReplaceAll(mac, ":", "")
	if len(x) != 12 {
		return mac
	}
	return x[:4] + "." + x[4:8] + "." + x[8:]
}

// undotted is the other way round.
func undotted(mac string) string {
	x := strings.ReplaceAll(mac, ".", "")
	if len(x) != 12 {
		return mac
	}
	return x[:2] + ":" + x[2:4] + ":" + x[4:6] + ":" + x[6:8] + ":" + x[8:10] + ":" + x[10:]
}

func cut(s string) string { return strings.Clone(s[:min(len(s), maxText)]) }
