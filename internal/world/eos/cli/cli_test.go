package cli

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/eos"
)

func seat(t *testing.T) *CLI {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	src := netip.MustParseAddrPort("198.51.100.7:40000")
	c := New(See(d, src.Addr(), eos.All(d.Machine)[0]), svc.NewSession(d.Bus, "ssh", src, 22), "admin", "ssh")
	c.enabled = true
	return c
}

func (c *CLI) says(t *testing.T, l string) string {
	t.Helper()
	r := c.Do(l, time.Now())
	if r.Err != "" {
		t.Errorf("%s: %s", l, r.Err)
	}
	return r.Text
}

// What is typed about an interface shows wherever it is looked for, and the last word on it counts.
func TestInterfaces(t *testing.T) {
	c := seat(t)
	first := c.ports()[0]
	for _, p := range c.ports() {
		if p.Peer == c.D.Machine.Hostname {
			first = p
		}
	}
	n := strings.TrimPrefix(first.Name, "Ethernet")
	one := c.says(t, "show run int et"+n)
	if !strings.HasPrefix(one, "interface "+first.Name+"\n") || strings.Count(one, "interface ") != 1 {
		t.Errorf("the configuration of one:\n%s", one)
	}
	line := func() string { return c.says(t, "show interfaces status | include Et"+n+" ") }
	if !strings.Contains(line(), "connected") || !strings.Contains(c.says(t, "sh int e"+n), "line protocol is up") {
		t.Error("it is not up to begin with")
	}
	for _, x := range []struct {
		do  string
		off bool
	}{{"shutdown", true}, {"no shutdown", false}, {"shutdown", true}} {
		c.says(t, "configure")
		c.says(t, "int Et"+n)
		c.says(t, x.do)
		c.says(t, "end")
		if off := strings.Contains(line(), "disabled"); off != x.off {
			t.Errorf("after %s: %s", x.do, line())
		}
		if off := strings.Contains(c.says(t, "show running-config interfaces "+first.Name), "   shutdown\n"); off != x.off {
			t.Errorf("the configuration after %s", x.do)
		}
		if off := !strings.Contains(c.says(t, "show lldp neighbors"), c.D.Machine.Hostname+"."); off != x.off {
			t.Errorf("the neighbours after %s", x.do)
		}
	}
	if r := c.Do("show interfaces Ethernet999", time.Now()); r.Err == "" {
		t.Error("an interface that is not there")
	}
}

// The routes come from BGP, so that there is such a thing.
func TestBGP(t *testing.T) {
	c := seat(t)
	own, _ := c.asn()
	if s := c.says(t, "show ip bgp summary"); !strings.Contains(s, "local AS number "+strconv.Itoa(own)) || strings.Count(s, "Estab") != 2 {
		t.Error(s)
	}
	if s := c.says(t, "show running-config section bgp"); !strings.HasPrefix(s, "router bgp "+strconv.Itoa(own)+"\n") {
		t.Error(s)
	}
}

func TestPingAddsUp(t *testing.T) {
	c := seat(t)
	s := c.says(t, "ping "+world.Peers(c.D.Machine)[0].IP.String()+" repeat 5")
	least, most := "9", ""
	for l := range strings.Lines(s) {
		if _, v, ok := strings.Cut(l, "time="); ok {
			v = strings.TrimSuffix(v, " ms\n")
			least, most = min(least, v), max(most, v)
		}
	}
	if !strings.Contains(s, " = "+least+"/") || !strings.Contains(s, "/"+most+"/") {
		t.Error(s)
	}
}

func TestBuildOnce(t *testing.T) {
	c := seat(t)
	if s := c.says(t, "bash uname -a"); strings.Count(s, strings.ReplaceAll(c.Version, ".", "")) != 1 {
		t.Error(s)
	}
}

// What the switch says of who is behind a port is what the machine there says of itself: the card, and that nothing was
// heard from it before it was started.
func TestThePortsAreTheMachines(t *testing.T) {
	c := seat(t)
	m := c.D.Machine
	other := *c
	other.Switch = eos.All(m)[1-c.Index]
	l := c.says(t, "show lldp neighbors") + other.says(t, "show lldp neighbors")
	for _, h := range world.Peers(m)[:10] {
		n := world.Neighbour(m, h.IP)
		row, rows := "", 0
		for x := range strings.Lines(l) {
			if strings.Contains(x, " "+h.Name+".") {
				row = x
				rows++
			}
		}
		if rows != 1 || !strings.Contains(row, " "+world.Uplink(n)+" ") {
			t.Errorf("%s has its cable in %s, and the switch says %q", h.Name, world.Uplink(n), row)
		}
		for _, x := range c.arps() {
			if x.at == h.IP && x.since.Before(n.Boot) {
				t.Errorf("%s came at %v, and was started at %v", h.Name, x.since, n.Boot)
			}
		}
	}
	for _, x := range world.NICs(world.Neighbour(m, world.Peers(m)[world.Head].IP)) {
		if x.Up && x.Addr.Addr() == world.Peers(m)[world.Head].IP && x.Speed != 1000 {
			t.Errorf("a port of a gigabit and a card that runs at %d", x.Speed)
		}
	}
	if s := c.says(t, "show ip route"); !strings.Contains(s, "Management1") {
		t.Errorf("no way to the controllers: %s", s)
	}
}
