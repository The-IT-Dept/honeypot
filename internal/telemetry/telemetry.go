// Package telemetry is the one source of live hardware readings, so nvidia-smi, the metrics exporters and the process
// list never contradict each other.
package telemetry

import (
	"fmt"
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// GPU is one accelerator's reading at a moment.
type GPU struct {
	identity.GPU
	UtilPct    int
	MemUtilPct int
	MemUsedMiB int
	TempC      int
	MemTempC   int
	PowerW     float64
	SMClockMHz int
	MemClkMHz  int
}

// Job is the workload that holds the GPUs: when it started and its main process.
type Job struct {
	Start time.Time
	PID   int // of the parent; the worker for GPU n is PID+1+n
	Model string
}

// JobOf returns the machine's long-running inference job.
func JobOf(m *identity.Machine) Job {
	d := time.Duration(3*24*3600+m.Seed.Int("job/start", 6*24*3600)) * time.Second
	return Job{Start: m.Boot.Add(d), PID: 41000 + m.Seed.Int("job/pid", 900000), Model: "/raid/models/" + m.Seed.Pick("job/model", "DeepSeek-V3.2", "Qwen3-235B-A22B-Instruct", "GLM-5", "Kimi-K2-Thinking")}
}

// Read returns every GPU's reading at now. Readings drift smoothly and depend only on the seed and the time.
func Read(m *identity.Machine, now time.Time) []GPU {
	out := make([]GPU, len(m.GPUs))
	t := float64(now.UnixMilli()) / 1000
	for i, g := range m.GPUs {
		ph := float64(m.Seed.Int(fmt.Sprintf("gpu/%d/phase", i), 6283)) / 1000
		load := 0.62 + 0.22*math.Sin(t/97+ph/6) + 0.09*math.Sin(t/13+ph) + 0.05*math.Sin(t/3.1+2*ph)
		load = min(1, max(0.05, load))
		base := 31 + m.Seed.Int(fmt.Sprintf("gpu/%d/temp", i), 5)
		p := float64(m.GPUPowerW)
		out[i] = GPU{GPU: g, UtilPct: int(load * 100), MemUtilPct: int(load * 41),
			MemUsedMiB: m.GPUMemMiB*91/100 + m.Seed.Int(fmt.Sprintf("gpu/%d/mem", i), 900),
			TempC:      base + int(load*27), MemTempC: base + 9 + int(load*24),
			PowerW: 0.13*p + load*0.62*p, SMClockMHz: 1965 - int(load*120), MemClkMHz: 3996}
	}
	return out
}
