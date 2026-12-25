package world_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// TestNeighbours builds every other machine of the site, reads all its files and looks at what its role gives it.
func TestNeighbours(t *testing.T) {
	first := machine("neighbours", "b300")
	open := map[string][]int{"gpu": {10250, 6818}, "bastion": {3128}, "monitor": {3000, 9090}, "head": {53, 2379, 5000, 5432, 6443, 6817}, "storage": {111, 2049, 9000}, "git": {80, 443, 5000}}
	runs := map[string]string{"gpu": "slurmd", "bastion": "squid", "monitor": "prometheus", "head": "slurmctld", "storage": "minio", "git": "puma"}
	for i, h := range world.Hosts(first) {
		m := world.Neighbour(first, h.IP)
		if m == nil || m.Hostname != h.Name {
			t.Fatalf("%s is %v", h.Name, m)
		}
		if i == 0 {
			continue
		}
		if !slices.Equal(world.Hosts(m), world.Hosts(first)) {
			t.Errorf("%s has other hosts than the first machine", h.Name)
		}
		f := view(t, m)
		readAll(t, f)
		if read(t, f, "/etc/hostname") != h.Name+"\n" || strings.TrimSpace(read(t, f, "/etc/machine-id")) == first.MachineID || !strings.Contains(read(t, f, "/etc/hosts"), first.PrivateIP.String()) {
			t.Errorf("%s has another's /etc", h.Name)
		}
		has := func(s string) bool {
			for _, p := range world.Processes(m, now) {
				if strings.Contains(p.Args, s) {
					return true
				}
			}
			return false
		}
		if !has("sshd") || !has(runs[m.Role]) || has("vllm") || m.Role != "gpu" && (len(m.GPUs) > 0 || world.Open(first, h.IP, 6818)) {
			t.Errorf("%s (%s) runs other things than its role says", h.Name, m.Role)
		}
		for _, port := range append(open[m.Role], 22, 9100) {
			if !world.Open(first, h.IP, port) {
				t.Errorf("%s (%s): port %d is closed", h.Name, m.Role, port)
			}
		}
	}
}
