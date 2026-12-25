package world

import (
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// RayCluster is the cluster of one node that Ray runs here, as its dashboard, its programs and its own library name it.
type RayCluster struct {
	Version, Commit, Node, Session, Cluster string
	Head                                    string // address of its GCS
	Started                                 time.Time
	PID                                     int   // that started it
	CPUs, GPUs                              int   // which it hands out
	Memory, Store                           int64 // bytes for tasks and for objects
	Accelerator                             string
	NodePort, ObjectPort, MetricsPort       int
	EnvPort, AgentPort, Dashboard           int
}

// RayDir is where Ray keeps its sessions.
const RayDir = "/tmp/ray/"

// RayOf describes it.
func RayOf(m *identity.Machine) RayCluster {
	m = m.Front()
	at := m.Boot.Add(m.Story.Offset("ray/start", 40*time.Second, 9*time.Minute)).Truncate(time.Microsecond)
	port := func(i int) int { return 32768 + m.Seed.Int(fmt.Sprint("ray/port/", i), 28000) }
	release := m.Story.Release("ray")
	c := RayCluster{Version: release.Version, Commit: release.Commit, Node: m.Seed.Hex("ray/node", 56), Cluster: m.Seed.Hex("ray/cluster", 56), Head: m.PrivateIP.String() + ":6379", Started: at, PID: telemetry.PIDAt(m, at),
		CPUs: m.CPUs, GPUs: len(m.GPUs), Store: 200_000_000_000, Accelerator: strings.Fields(m.GPUName)[1], NodePort: port(1), ObjectPort: port(2), MetricsPort: port(3), AgentPort: port(4), EnvPort: port(5)}
	c.Dashboard = serving(m, nil).port("ray", 8265)
	c.Session = fmt.Sprintf("session_%s_%06d_%d", at.Format("2006-01-02_15-04-05"), at.Nanosecond()/1000, c.PID)
	total := telemetry.MemoryAt(m, at).Total << 10
	c.Memory = total - total/100*int64(5+m.Seed.Int("ray/ram", 6)) - c.Store
	return c
}

// Total is what it has to hand out, by the names that Ray has for it.
func (c RayCluster) Total() map[string]float64 {
	ip, _, _ := strings.Cut(c.Head, ":")
	return map[string]float64{"CPU": float64(c.CPUs), "GPU": float64(c.GPUs), "memory": float64(c.Memory), "object_store_memory": float64(c.Store), "node:" + ip: 1, "node:__internal_head__": 1, "accelerator_type:" + c.Accelerator: 1}
}

// ray is what Ray leaves on the disk while it runs.
func (b *builder) ray() {
	if !serving(b.m, nil).has("ray") {
		return
	}
	c := RayOf(b.m)
	dir := RayDir + c.Session
	b.t.File(RayDir+"ray_current_cluster", 0o666, c.Started, c.Head)
	b.t.Link(RayDir+"session_latest", dir, c.Started)
	b.t.File(dir+"/node_ip_address.json", 0o644, c.Started, fmt.Sprintf(`{"node_ip_address": "%s"}`, b.m.PrivateIP))
	for _, n := range strings.Fields("dashboard dashboard_agent gcs_server log_monitor monitor raylet runtime_env_agent") {
		b.t.File(dir+"/logs/"+n+".err", 0o644, c.Started, "")
		b.t.File(dir+"/logs/"+n+".out", 0o644, c.Started, "")
	}
	for _, d := range []string{"/sockets", "/runtime_resources/working_dir_files", "/logs/old", "/logs/events"} {
		b.t.Dir(dir+d, 0o755, c.Started)
	}
}
