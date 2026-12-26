package identity

import (
	"fmt"
	"net/netip"
	"time"
)

// Another is a neighbour of m, on the same network and of the same people: what the site has in common comes from the
// same seed, and what one box has for itself, from its serial number to its load, from one of its own. gpus says whether
// it is a machine like m or an ordinary server. m.Main is the machine that visitors reach first.
func (m *Machine) Another(role, name string, ip netip.Addr, mac string, gpus bool) *Machine {
	c := *m.Front()
	c.Main, c.Role, c.own = m.Front(), role, m.Seed.Of("machine/"+name)
	c.Hostname, c.PrivateIP, c.MAC = name, ip, mac
	c.PublicIP = netip.Addr{}
	c.MachineID = c.own.Hex("machine-id", 32)
	// It was started some weeks before or after m. What the others need was there first, and the machines like m came with
	// it: all of them were up by the time their cluster was made.
	c.Boot = c.Main.First.Add(time.Duration(c.own.Int("uptime", 16*24*3600)-9*24*3600) * time.Second)
	c.First, c.Installed = c.Boot, c.Main.Installed.Add(-time.Duration(24*3600+c.own.Int("installed", 12*24*3600))*time.Second)
	if gpus {
		c.Installed = c.Main.Installed.Add(time.Duration(c.own.Int("installed", 20*3600)-10*3600) * time.Second)
		c.Serial, c.GPUs = "166"+c.own.Digits("serial", 10), nil
		for i, g := range c.Main.GPUs {
			l := fmt.Sprintf("gpu/%d", i)
			g.UUID, g.Serial = "GPU-"+dashed(c.own.Hex(l, 32)), "165"+c.own.Digits(l+"/serial", 10)
			c.GPUs = append(c.GPUs, g)
		}
		return &c
	}
	c.Serial, c.GPUs = serviceTag(c.own), nil
	c.Model, c.GPUName, c.GPUPCI, c.GPUMemMiB, c.GPUPowerW = "PowerEdge R660", "", "", 0, 0
	c.CPUModel, c.CPUs = "INTEL(R) XEON(R) GOLD 6526Y", 64
	return &c
}

// serviceTag is what Dell calls the serial number.
func serviceTag(s Seed) string {
	const of = "BCDFGHJKLMNPQRSTVWXYZ0123456789"
	b := make([]byte, 7)
	for i := range b {
		b[i] = of[s.Int(fmt.Sprint("tag/", i), len(of))]
	}
	b[6] = '3'
	return string(b)
}

// Front is the machine that visitors reach first: m itself, unless it is a neighbour of that one.
func (m *Machine) Front() *Machine {
	if m.Main != nil {
		return m.Main
	}
	return m
}

// Own is the seed of what belongs to this one box, where Seed is that of the site.
func (m *Machine) Own() Seed {
	if m.own != nil {
		return m.own
	}
	return m.Seed
}

// Serves reports whether it is one of the machines without GPUs that serve the others.
func (m *Machine) Serves() bool { return m.Role != "" && m.Role != "gpu" }
