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
	Room  int     // tokens that one request may have, all told
	Share float64 // of a GPU's memory that it may fill
}

// ModelsDir is where the weights lie. Everybody has an own idea of what to call that.
func ModelsDir(m *identity.Machine) string {
	return "/raid/" + m.Pick("job/models", "models", "models", "hf", "weights", "llm", "model-store", "hf-models", "models/release", "shared/models", "llm/weights", "serving", "model-cache", "huggingface", m.Story.Team+"/models")
}

// JobOf returns the machine's long-running inference job.
func JobOf(m *identity.Machine) Job {
	d := time.Duration(3*24*3600+m.Body.Int("job/start", 6*24*3600)) * time.Second
	return Job{Start: m.First.Add(d), PID: PIDAt(m, m.First.Add(d)), Model: ModelsDir(m) + "/" + m.Pick("job/model", "DeepSeek-V3.2", "Qwen3-235B-A22B-Instruct-2507", "GLM-5-FP8", "Kimi-K2-Thinking"),
		Room: 1024 * []int{32, 40, 64, 96, 100, 120, 128}[m.Body.Int("job/room", 7)], Share: math.Floor(filled(m)*100) / 100}
}

// filled is the share of a GPU's memory that is in use: what the job was given, and a little more.
func filled(m *identity.Machine) float64 { return between(m, "job/mem", 0.86, 0.95) }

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
	return 3000 + int64(t.Sub(from).Hours()*float64(5000+m.Body.Int("forks", 9000)))
}

// phase is a fixed angle for label, so each quantity wanders out of step with the others.
func phase(m *identity.Machine, label string) float64 {
	return float64(m.Body.Int(label+"/phase", 6283)) / 1000
}

func seconds(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }

// wander is a smooth value in [-1, 1] that moves over minutes, with a small quick part.
func wander(m *identity.Machine, label string, now time.Time) float64 {
	t, ph := seconds(now)*between(m, label+"/tempo", 0.7, 1.4), phase(m, label)
	return 0.55*math.Sin(t/613+ph) + 0.3*math.Sin(t/97+3*ph) + 0.15*math.Sin(t/7.3+2*ph)
}

// noise is a value in [-1, 1] that is another one in every step and for every label: what is left of a reading when all
// that explains it is taken away.
func noise(m *identity.Machine, label string, now time.Time, step time.Duration) float64 {
	return 2*unit(m, fmt.Sprintf("noise/%s/%d", label, now.UnixNano()/int64(step))) - 1
}

// unit is a fixed number in [0, 1) for label.
func unit(m *identity.Machine, label string) float64 {
	return float64(m.Body.Int(label, 1<<30)) / (1 << 30)
}

// between is one in [lo, hi).
func between(m *identity.Machine, label string, lo, hi float64) float64 {
	return lo + (hi-lo)*unit(m, label)
}

// work is what the job asks of a GPU: how busy it is at a moment, and what share of its memory's time and of its power
// that takes. The job makes most of the difference between one install and another, and the card some.
type work struct{ busy, copies, power float64 }

func workOf(m *identity.Machine, l string) work {
	return work{busy: between(m, "job/busy", 0.80, 0.965) + between(m, l+"/busy", -0.02, 0.02),
		copies: between(m, "job/copies", 0.34, 0.72) * between(m, l+"/copies", 0.93, 1.07),
		power:  between(m, "job/power", 0.48, 0.86) * between(m, l+"/power", 0.95, 1.05)}
}

// Read returns every GPU's reading at now, busy with the job JobOf describes.
func Read(m *identity.Machine, now time.Time) []GPU {
	out := make([]GPU, len(m.GPUs))
	most := float64(m.GPUPowerW)
	for i, g := range m.GPUs {
		l := fmt.Sprintf("gpu/%d", i)
		w := workOf(m, l)
		busy := w.busy + 0.03*wander(m, l+"/util", now) + 0.025*noise(m, l+"/util", now, 250*time.Millisecond)
		if gap := noise(m, l+"/gap", now, time.Second); gap > 0.94 { // between two batches it has nothing to do for a moment
			busy *= 0.35 + 9*(1-gap)
		}
		busy = min(1, max(0.05, busy))
		copies := busy*w.copies + 0.03*wander(m, l+"/copies", now) + 0.02*noise(m, l+"/copies", now, 250*time.Millisecond)
		power := 0.15 + (w.power-0.15)*(0.55*busy/w.busy+0.45*copies/(w.busy*w.copies)) + 0.012*wander(m, l+"/power", now) + 0.012*noise(m, l+"/power", now, 100*time.Millisecond)
		power = min(0.998, max(0.12, power))
		// The heat follows the power of the last minutes, and the clock gives way to both, in steps of 15 MHz.
		heat := w.power + 0.02*wander(m, l+"/heat", now)
		temp := between(m, l+"/temp", 25, 30) + heat*between(m, l+"/cooling", 30, 42)
		clock := 1965 - 15*int(max(0, 24*(power-0.4)+(temp-50)/6+1.4*noise(m, l+"/clock", now, 250*time.Millisecond)))
		out[i] = GPU{GPU: g, UtilPct: int(math.Round(busy * 100)), MemUtilPct: max(0, int(math.Round(copies*100))),
			MemUsedMiB: int(float64(m.GPUMemMiB)*filled(m)) + m.Body.Int(l+"/mem", 160)/2*2,
			TempC:      int(temp), MemTempC: int(temp + between(m, l+"/hbm", 8, 15) + 6*copies),
			PowerW: power * most, SMClockMHz: clock, MemClkMHz: 3996}
	}
	return out
}

// Energy is what a GPU has used since the machine started, in millijoules: little until the job came, and then what the
// job takes.
func Energy(m *identity.Machine, gpu int, now time.Time) int64 {
	l := fmt.Sprintf("gpu/%d", gpu)
	w, most := workOf(m, l), float64(m.GPUPowerW)
	up, at := m.Story.Grown("energy/"+l, now.Sub(m.Boot).Seconds()), 0.0
	if j := JobOf(m).Start; j.After(m.Boot) {
		at = min(up, j.Sub(m.Boot).Seconds())
	}
	return int64(1000 * most * (0.165*at + w.power*(up-at)))
}

// Idle returns the readings of GPUs nobody is using.
func Idle(m *identity.Machine, now time.Time) []GPU {
	out := make([]GPU, len(m.GPUs))
	for i, g := range m.GPUs {
		l := fmt.Sprintf("gpu/%d", i)
		base := 31 + m.Body.Int(l+"/temp", 5)
		out[i] = GPU{GPU: g, TempC: base, MemTempC: base + 1, SMClockMHz: 120, MemClkMHz: 3996,
			PowerW: 0.165*float64(m.GPUPowerW) + float64(m.Body.Int(l+"/idle", 60))/10 + 1.4*wander(m, l+"/idle", now)}
	}
	return out
}

// Memory is the host's memory in KiB, as /proc/meminfo counts it.
type Memory struct {
	Total, Free, Available, Buffers, Cached, Shmem, SReclaimable, SUnreclaim, Anon, Mapped, Dirty int64
}

// Used is what free calls used.
func (x Memory) Used() int64 { return x.Total - x.Available }

// Without is what is left when somebody had kb of it set aside.
func (x Memory) Without(kb int64) Memory {
	x.Free, x.Available = max(0, x.Free-kb), max(0, x.Available-kb)
	return x
}

// BuffCache is what free calls buff/cache.
func (x Memory) BuffCache() int64 { return x.Buffers + x.Cached + x.SReclaimable }

// Held is what programs keep in memory that not every machine has, in KiB. The package world knows.
var Held func(m *identity.Machine) int64

// MemoryAt returns the host's memory at now.
func MemoryAt(m *identity.Machine, now time.Time) Memory {
	page := func(v float64) int64 { return int64(v) &^ 3 }
	of := func(what string, usual float64) float64 { // the same work takes more on one machine than on another
		return float64(m.Body.About("mem/of/"+what, int64(usual), 20))
	}
	x := Memory{Total: 2113301668 - 4*int64(m.Body.Int("mem/total", 90000)), Buffers: page(of("buf", 4.21e6) * (1 + 0.01*wander(m, "mem/buf", now))),
		Cached: page(of("cache", 781.9e6) * (1 + 0.004*wander(m, "mem/cache", now))), Shmem: page(of("shm", 412360)), SReclaimable: page(of("slab", 21.88e6) * (1 + 0.002*wander(m, "mem/slab", now))),
		SUnreclaim: page(of("kernel", 16543268)), Anon: page(of("used", 60.07e6) * (1 + 0.006*wander(m, "mem/used", now))), Mapped: page(of("mapped", 8812456)),
		Dirty: page(2400 + 2100*wander(m, "mem/dirty", now))}
	used := page(of("used", 125.5e6) * (1 + 0.006*wander(m, "mem/used", now)))
	if Held != nil {
		kb := Held(m)
		used, x.Anon = used+kb, x.Anon+kb
	}
	x.Available = x.Total - used
	x.Free = x.Available - x.BuffCache() + page(of("floor", 24774684))
	if m.Part == identity.Control { // a smaller machine
		for _, v := range []*int64{&x.Total, &x.Free, &x.Available, &x.Buffers, &x.Cached, &x.Shmem, &x.SReclaimable, &x.SUnreclaim, &x.Anon, &x.Mapped} {
			*v = *v / 8 &^ 3
		}
	}
	return x
}

// TaskLimit is how many processes a user may have: the kernel derives it, and half as many as threads-max, from the
// memory. ulimit, /proc and getconf all give it.
func TaskLimit(m *identity.Machine) int64 { return MemoryAt(m, m.Boot).Total / 256 }

// LoadAt returns the 1, 5 and 15 minute load averages.
func LoadAt(m *identity.Machine, now time.Time) [3]float64 {
	base := 12.4 + float64(m.Body.Int("load", 300))/100
	if m.Part == identity.Control {
		base = 1.3 + base/10
	}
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
	us *= 0.9 + float64(m.Body.Int(fmt.Sprintf("cpu/%d", n), 100))/500
	user, system = int64(up*us), int64(up*0.006)
	return user, system, max(0, int64(up*0.9999)-user-system)
}

// BusyCPU reports whether the job keeps processor n busy.
func BusyCPU(m *identity.Machine, n int) bool {
	k := m.CPUs / 9 // nine busy threads: the engine and a worker for each GPU
	return n%k == m.Body.Int(fmt.Sprintf("cpu/busy/%d", n/k), k) && n/k < 9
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

// Counter is a growing count of something that usually happens rate times a second: here a little more often or less, at
// a pace that changes, and it never goes back.
func Counter(m *identity.Machine, label string, rate float64, now time.Time) int64 {
	return int64(rate * math.Pow(1.7, 2*unit(m, "pace/"+label)-1) * m.Story.Grown(label, now.Sub(m.Boot).Seconds()))
}
