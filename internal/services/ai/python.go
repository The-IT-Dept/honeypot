package ai

import (
	"math"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// process is a Python program that Prometheus' client describes on every metrics page: usual sizes, near which this
// machine's are.
type process struct {
	name     string
	virtual  int64 // KiB
	resident int64
	busy     float64 // share of a processor
	files    int
	alive    float64 // objects that the collector frees in a second
}

// value is one of the python_ and process_ families, or what the recording has.
func (p process) value(m *identity.Machine, name, labels string, was float64, since, now time.Time) float64 {
	l := "process/" + p.name + "/"
	total := func(what string, rate float64) float64 {
		return float64(max(0, telemetry.Counter(m, l+what, rate, now)-telemetry.Counter(m, l+what, rate, since)))
	}
	old := math.Pow(0.09+0.02*float64(m.Seed.Int(l+"old", 4)), float64(strings.Count(labels, "1")+2*strings.Count(labels, "2"))) // each generation is looked at less often than the one before
	switch name {
	case "python_gc_objects_collected_total":
		return float64(600+m.Seed.Int(l+"start"+labels, 9000)) + total("collected"+labels, p.alive*old)
	case "python_gc_collections_total":
		return float64(4+m.Seed.Int(l+"rounds"+labels, 40)) + total("rounds"+labels, p.alive/160*old)
	case "process_virtual_memory_bytes":
		return float64(m.Seed.About(l+"virtual", p.virtual, 4) * 1024)
	case "process_resident_memory_bytes":
		return float64((m.Seed.About(l+"resident", p.resident, 12) + int64(m.Story.Gauge(l+"resident", 0, float64(p.resident)/50, now))&^3) * 1024)
	case "process_start_time_seconds": // the kernel counts in hundredths
		return math.Round(float64(since.UnixMilli())/10) / 100
	case "process_cpu_seconds_total":
		return math.Round(100*(9+7*m.Story.Grown(l+"cpu", 1))+total("cpu", 100*p.busy)) / 100
	case "process_open_fds":
		return math.Round(m.Story.Gauge(l+"files", float64(p.files), 1.4*float64(p.files), now))
	case "process_max_fds":
		return 1048576 // what containerd gives a container
	}
	return was
}
