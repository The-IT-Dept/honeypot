package box

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// NodeMetrics is what the node exporter of a machine says, or the families of it that are wanted: what the shell says.
func NodeMetrics(m *identity.Machine, load [3]float64, x telemetry.Memory, now time.Time, only func(string) bool) string {
	var b strings.Builder
	number := func(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }
	head := func(name, kind, help string) bool {
		if only != nil && !only(name) {
			return false
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %[1]s %[3]s\n", name, help, kind)
		return true
	}
	one := func(name, kind, help string, v float64) {
		if head(name, kind, help) {
			b.WriteString(name + " " + number(v) + "\n")
		}
	}
	one("node_boot_time_seconds", "gauge", "Node boot time, in unixtime.", float64(m.Boot.Unix()))
	if head("node_cpu_seconds_total", "counter", "Seconds the CPUs spent in each mode.") {
		for c := range min(m.CPUs, 512) {
			us, sy, id := telemetry.CPUTicks(m, c, now)
			fmt.Fprintf(&b, "node_cpu_seconds_total{cpu=\"%d\",mode=\"idle\"} %s\nnode_cpu_seconds_total{cpu=\"%[1]d\",mode=\"system\"} %[3]s\nnode_cpu_seconds_total{cpu=\"%[1]d\",mode=\"user\"} %[4]s\n", c,
				number(float64(id)/100), number(float64(sy)/100), number(float64(us)/100))
		}
	}
	for _, k := range [][2]string{{"avail", "Filesystem space available to non-root users in bytes."}, {"size", "Filesystem size in bytes."}} {
		if !head("node_filesystem_"+k[0]+"_bytes", "gauge", k[1]) {
			continue
		}
		for _, x := range world.Mounts(m) {
			if strings.HasPrefix(x.Source, "/dev/") && x.Size > 0 {
				fmt.Fprintf(&b, "node_filesystem_%s_bytes{device=%q,device_error=\"\",fstype=%q,mountpoint=%q} %s\n", k[0], x.Source, x.FS, x.Target, number(float64(pick(k[0] == "avail", x.Avail, x.Size)<<10)))
			}
		}
	}
	one("node_load1", "gauge", "1m load average.", load[0])
	one("node_load15", "gauge", "15m load average.", load[2])
	one("node_load5", "gauge", "5m load average.", load[1])
	for _, v := range []struct {
		name string
		kib  int64
	}{{"Buffers", x.Buffers}, {"Cached", x.Cached}, {"MemAvailable", x.Available}, {"MemFree", x.Free}, {"MemTotal", x.Total}} {
		one("node_memory_"+v.name+"_bytes", "gauge", "Memory information field "+v.name+"_bytes.", float64(v.kib<<10))
	}
	for _, k := range []string{"receive", "transmit"} {
		name := "node_network_" + k + "_bytes_total"
		if head(name, "counter", "Network device statistic "+k+"_bytes.") {
			for _, n := range world.NICs(m) {
				fmt.Fprintf(&b, "%s{device=%q} %s\n", name, n.Name, number(float64(telemetry.Counter(m, "net/"+pick(k == "receive", "rx/", "tx/")+n.Name, pick(k == "receive", n.Rx, n.Tx), now))))
			}
		}
	}
	one("node_procs_running", "gauge", "Number of processes in runnable state.", float64(9+now.Unix()%4))
	one("node_time_seconds", "gauge", "System time in seconds since epoch (1970).", float64(now.UnixMilli())/1000)
	if head("node_uname_info", "gauge", "Labeled system information as provided by the uname system call.") {
		fmt.Fprintf(&b, "node_uname_info{domainname=\"(none)\",machine=\"x86_64\",nodename=%q,release=%q,sysname=\"Linux\",version=%q} 1\n", m.Hostname, m.Versions.Kernel, world.KernelBuild)
	}
	return b.String()
}
