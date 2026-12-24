// Package telemetry is the one source of live hardware readings, so nvidia-smi, the metrics exporters and the process
// list never contradict each other. Every reading depends only on the seed and the time.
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
	return Job{Start: m.First.Add(d), PID: PIDAt(m, m.First.Add(d)), Model: "/raid/models/" + m.Seed.Pick("job/model", "DeepSeek-V3.2", "Qwen3-235B-A22B-Instruct-2507", "GLM-5-FP8", "Kimi-K2-Thinking")}
}

// PIDAt is about what the kernel gives a process that starts at t. The shell counts its own on from here.
func PIDAt(m *identity.Machine, t time.Time) int {
	n := int(Forks(m, t) % (1 << 22))
	if n < 300 {
		n += 300
	}
	return n
}

// Forks is how many processes there have been since the machine started.
func Forks(m *identity.Machine, t time.Time) int64 {
	from := m.Boot
	if t.Before(from) {
		from = m.First
	}
	return 3000 + int64(t.Sub(from).Hours()*float64(5000+m.Seed.Int("forks", 9000)))
}

// phase is a fixed angle for label, so each quantity wanders out of step with the others.
func phase(m *identity.Machine, label string) float64 {
	return float64(m.Seed.Int(label+"/phase", 6283)) / 1000
}

func seconds(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }

// wander is a smooth value in [-1, 1] that moves over minutes, with a small quick part.
func wander(m *identity.Machine, label string, now time.Time) float64 {
	t, ph := seconds(now), phase(m, label)
	return 0.55*math.Sin(t/613+ph) + 0.3*math.Sin(t/97+3*ph) + 0.15*math.Sin(t/7.3+2*ph)
}

// Read returns every GPU's reading at now, busy with the job JobOf describes.
func Read(m *identity.Machine, now time.Time) []GPU {
	out := make([]GPU, len(m.GPUs))
	t := seconds(now)
	for i, g := range m.GPUs {
		l := fmt.Sprintf("gpu/%d", i)
		ph := phase(m, l)
		// Serving a large model keeps the GPUs near full, with short dips between batches.
		load := 0.955 + 0.03*math.Sin(t/97+ph) + 0.015*math.Sin(t/3.1+2*ph)
		if dip := math.Sin(t/211 + ph/40); dip > 0.93 {
			load -= 3 * (dip - 0.93)
		}
		load = min(1, max(0.05, load))
		p := float64(m.GPUPowerW)
		base := 32 + m.Seed.Int(l+"/temp", 5)
		out[i] = GPU{GPU: g, UtilPct: int(load * 100), MemUtilPct: int(load * 63),
			MemUsedMiB: m.GPUMemMiB*9025/10000 + m.Seed.Int(l+"/mem", 160)/2*2,
			TempC:      base + int(load*27), MemTempC: base + 11 + int(load*30),
			PowerW: 0.17*p + load*0.79*p + 3*math.Sin(t/1.7+ph), SMClockMHz: 1965 - int(load*8)*15, MemClkMHz: 3996}
	}
	return out
}

// Idle returns the readings of GPUs nobody is using.
func Idle(m *identity.Machine, now time.Time) []GPU {
	out := make([]GPU, len(m.GPUs))
	for i, g := range m.GPUs {
		l := fmt.Sprintf("gpu/%d", i)
		base := 31 + m.Seed.Int(l+"/temp", 5)
		out[i] = GPU{GPU: g, TempC: base, MemTempC: base + 1, SMClockMHz: 120, MemClkMHz: 3996,
			PowerW: 0.165*float64(m.GPUPowerW) + float64(m.Seed.Int(l+"/idle", 60))/10 + 1.4*wander(m, l+"/idle", now)}
	}
	return out
}

// Memory is the host's memory in KiB, as /proc/meminfo counts it.
type Memory struct {
	Total, Free, Available, Buffers, Cached, Shmem, SReclaimable, SUnreclaim, Anon, Mapped, Dirty int64
}

// Used is what free calls used.
func (x Memory) Used() int64 { return x.Total - x.Available }

// BuffCache is what free calls buff/cache.
func (x Memory) BuffCache() int64 { return x.Buffers + x.Cached + x.SReclaimable }

// MemoryAt returns the host's memory at now.
func MemoryAt(m *identity.Machine, now time.Time) Memory {
	page := func(v float64) int64 { return int64(v) &^ 3 }
	of := func(what string, usual float64) float64 { // the same work takes more on one machine than on another
		return float64(m.Seed.About("mem/of/"+what, int64(usual), 20))
	}
	x := Memory{Total: 2113301668 - 4*int64(m.Seed.Int("mem/total", 90000)), Buffers: page(of("buf", 4.21e6) * (1 + 0.01*wander(m, "mem/buf", now))),
		Cached: page(of("cache", 781.9e6) * (1 + 0.004*wander(m, "mem/cache", now))), Shmem: page(of("shm", 412360)), SReclaimable: page(of("slab", 21.88e6) * (1 + 0.002*wander(m, "mem/slab", now))),
		SUnreclaim: page(of("kernel", 16543268)), Anon: page(of("used", 60.07e6) * (1 + 0.006*wander(m, "mem/used", now))), Mapped: page(of("mapped", 8812456)),
		Dirty: page(2400 + 2100*wander(m, "mem/dirty", now))}
	used := page(of("used", 125.5e6) * (1 + 0.006*wander(m, "mem/used", now)))
	x.Available = x.Total - used
	x.Free = x.Available - x.BuffCache() + page(of("floor", 24774684))
	return x
}

// TaskLimit is how many processes a user may have: the kernel derives it, and half as many as threads-max, from the
// memory. ulimit, /proc and getconf all give it.
func TaskLimit(m *identity.Machine) int64 { return MemoryAt(m, m.Boot).Total / 256 }

// LoadAt returns the 1, 5 and 15 minute load averages.
func LoadAt(m *identity.Machine, now time.Time) [3]float64 {
	base := 12.4 + float64(m.Seed.Int("load", 300))/100
	l := [3]float64{base + 0.9*wander(m, "load/1", now), base + 0.35*wander(m, "load/5", now.Add(-2*time.Minute)),
		base + 0.1*wander(m, "load/15", now.Add(-7*time.Minute))}
	for i, over := range []float64{1, 5, 15} { // they start from nothing
		l[i] *= 1 - math.Exp(-max(0, now.Sub(m.Boot).Minutes())/over)
	}
	return l
}

// CPU is how the processors' time is shared, in percent.
type CPU struct{ User, Nice, System, Idle, IOWait, SoftIRQ float64 }

// CPUAt returns the shares at now over all processors.
func CPUAt(m *identity.Machine, now time.Time) CPU {
	c := CPU{User: 4.3 + 0.5*wander(m, "cpu/us", now), System: 0.6 + 0.1*wander(m, "cpu/sy", now),
		IOWait: 0.03 + 0.03*wander(m, "cpu/wa", now), SoftIRQ: 0.08}
	c.Idle = 100 - c.User - c.System - c.IOWait - c.SoftIRQ
	return c
}

// CPUTicks returns processor n's cumulative user, system and idle time since boot, in hundredths of a second. The job's
// threads sit on a few processors; the rest are nearly idle. The numbers only ever grow.
func CPUTicks(m *identity.Machine, n int, now time.Time) (user, system, idle int64) {
	up := now.Sub(m.Boot).Seconds() * 100
	us := 0.011
	if BusyCPU(m, n) {
		us = 0.86
	}
	us *= 0.9 + float64(m.Seed.Int(fmt.Sprintf("cpu/%d", n), 100))/500
	user, system = int64(up*us), int64(up*0.006)
	return user, system, max(0, int64(up*0.9999)-user-system)
}

// BusyCPU reports whether the job keeps processor n busy.
func BusyCPU(m *identity.Machine, n int) bool {
	k := m.CPUs / 9 // nine busy threads: the engine and a worker for each GPU
	return n%k == m.Seed.Int(fmt.Sprintf("cpu/busy/%d", n/k), k) && n/k < 9
}

// CPUMHz is processor n's clock at now.
func CPUMHz(m *identity.Machine, n int, now time.Time) float64 {
	w := (1 + math.Sin(seconds(now)/1.3+float64(n*n%6283)/100)) / 2
	if BusyCPU(m, n) {
		return 3600 + 300*w
	}
	if n%7 == int(now.Unix())%7 {
		return 800 + 2100*w
	}
	return 800
}

// Counter is a growing count: rate units a second since boot, with a little unevenness that never makes it go back.
func Counter(m *identity.Machine, label string, rate float64, now time.Time) int64 {
	up := now.Sub(m.Boot).Seconds()
	return max(0, int64(rate*(up+30*math.Sin(up/61+phase(m, label)))))
}
