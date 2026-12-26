package sys

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// Slurm misses a node that is off, then gives it up with the job that ran there, and takes it back.
func TestSlurmWithoutANode(t *testing.T) {
	b := newSeat(t)
	node, _, _ := strings.Cut(b.run("sinfo -h -N -t idle"), " ")
	b.has("sbatch -w "+node+" --wrap 'sleep 3000'; sleep 0.5; squeue -h -w "+node, "Submitted batch job", " R ", node)
	away := func(down, up time.Duration) {
		now := time.Now()
		box.ChangeCluster(b.d.Homes.For(shell.HomeKey(b.src())), func(c *box.Cluster) {
			c.Boots = map[string][2]int64{node: {now.Add(-down).Unix(), now.Add(up - box.ServesAfter).Unix()}}
		})
		slurmRecord(b.d.Homes.For(shell.HomeKey(b.src())), func(r *slurmed) { r.Jobs[0].Start = now.Add(-down - time.Minute).Unix() })
	}
	state := "sinfo -h -n " + node + " -N; squeue -h | grep -c wrap; sacct -n | grep wrap"
	away(10*time.Second, time.Hour)
	b.has("sinfo -h", "alloc ", node)
	away(2*time.Minute, time.Hour)
	b.has("sinfo -h", "alloc* "+node)
	b.has(state, "1\n", "RUNNING")
	away(6*time.Minute, time.Hour)
	b.has("sinfo -h; sinfo -R", "down* "+node, "Not responding")
	b.has(state, "0\n", "NODE_FAIL")
	b.has("scontrol show node "+node, "State=DOWN+NOT_RESPONDING", "Reason=Not responding [slurm@")
	away(20*time.Minute, -time.Minute)
	b.lacks("sinfo -h -n "+node, "down", "alloc*", "idle*")
	b.has(state, "0\n", "NODE_FAIL")
}

// Without the head node there is neither Slurm nor Kubernetes.
func TestWithoutTheHeadNode(t *testing.T) {
	b := newSeat(t)
	m := b.d.Machine
	head := world.Neighbour(m, world.Peers(m)[world.Head].IP)
	box.TakeDown(*box.Peer(b.d, head.PrivateIP), b.src(), true)
	b.has("squeue 2>&1; sbatch --wrap id 2>&1; scontrol ping", "slurm_load_jobs error: Unable to contact slurm controller (connect failure)", "Batch job submission failed", " is DOWN\n")
	b.has("kubectl get nodes 2>&1; helm list -A 2>&1", "Unable to connect to the server: dial tcp "+head.PrivateIP.String()+":6443: connect: no route to host", "Kubernetes cluster unreachable")
}

// src is where in has it that he comes from.
func (b *seat) src() netip.Addr { return netip.MustParseAddr("198.51.100.7") }
