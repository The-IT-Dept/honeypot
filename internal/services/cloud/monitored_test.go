package cloud

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// The Prometheus of the monitoring machine reads the exporters of all machines, and misses one that is turned off.
func TestTheMonitorWatchesAllMachines(t *testing.T) {
	d := webtest.New(t, "prometheus").Deps
	p := world.Peers(d.Machine)
	at := box.Peer(d, p[world.Monitor].IP)
	w := webtest.With(t, "prometheus", *at)
	jobs := world.Scraped(at.Machine)
	ask := func(q string) string {
		_, b := w.Do("GET", "/api/v1/query?query="+q, "")
		return b
	}
	for i, n := range []int{6, 11, 1, 1} {
		has(t, "up", ask(`count(up{job="`+jobs[i].Name+`"}==1)`), fmt.Sprintf(`"%d"]`, n))
	}
	names := ask("node_uname_info")
	for _, h := range world.Hosts(d.Machine) {
		has(t, "names", names, `"nodename":"`+h.Name+`"`)
	}
	has(t, "file system", ask(`node_filesystem_size_bytes{mountpoint="/export"}`), `"instance":"`+p[world.Storage].IP.String()+`:9100"`)
	has(t, "itself", func() string { _, b := w.Do("GET", "/metrics", ""); return b }(), `prometheus_target_scrape_pool_targets{scrape_job="`+jobs[1].Name+`"} 11`)

	off, src := box.NodeDeps(d, p[1].Name), netip.MustParseAddr("127.0.0.1")
	box.Restart(off, src, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if s := ask("up==0"); strings.Count(s, `"instance":"`+p[1].IP.String()+`:`) != 2 || strings.Count(s, "instance") != 2 {
		t.Errorf("without %s: %s", p[1].Name, s)
	}
	_, b := w.Do("GET", "/api/v1/targets", "")
	has(t, "targets", b, "dial tcp "+p[1].IP.String()+":9100: connect: no route to host")
}
