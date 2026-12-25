package box

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What a program brought by the attacker does to the machine follows from its name and arguments, since it never runs:
// a miner takes the processors or the GPUs, anything else one processor.
var (
	GPUMiner = regexp.MustCompile(`(?i)(^|/)(t-rex|trex|lolminer|gminer|nbminer|teamredminer|rigel|bzminer|srbminer[\w-]*|wildrig[\w-]*|cryptodredge|ethminer|phoenixminer|nanominer|onezerominer|\w*gpu\w*miner\w*)\b|--cuda\b|\b(kawpow|e?t?c?hash|autolykos2?|octopus|kheavyhash|progpow\w*|dynexsolve|equihash\w*)\b`)
	CPUMiner = regexp.MustCompile(`(?i)xmr|miner|kinsing|kdevtmpfsi|kthreaddi|stratum|--donate-level|\bpool[.:]|\brx/0\b|randomx|watchbog|sysupdate|sysrv|hashvault|nanopool|moneroocean|^\S*/(?:kswapd0|kauditd0|edac0|crond|ld-linux[\w.-]*|systemtd|dbused|kworkerds|kthrotlds)(?: |$)`)
	manyWays = regexp.MustCompile(`(?:^| )(?:-t|--threads|--cpu-max-threads-hint)[ =](\d{1,4})\b`)
)

// Cores is how many processors a busy program keeps busy.
func Cores(m *identity.Machine, x shell.Process) float64 {
	all := float64(m.CPUs)
	switch {
	case x.CPU > 110: // it says so itself
		return min(all, x.CPU/100)
	case GPUMiner.MatchString(x.Args):
		return 1.12
	case !CPUMiner.MatchString(x.Args):
		return x.CPU / 100
	}
	if m := manyWays.FindStringSubmatch(x.Args); m != nil {
		n := 0.0
		for _, c := range m[1] {
			n = n*10 + float64(c-'0')
		}
		if strings.Contains(m[0], "hint") {
			n = all * min(n, 100) / 100
		}
		return min(all, max(1, n)) * 0.993
	}
	return all / 2 * 0.993 // one for each core
}

// Use is what a container takes of the machine: processors, memory and processes now, and bytes since it was started.
type Use struct {
	Cores              float64
	Mem                int64
	PIDs               int
	In, Out, IO, Wrote int64
}

// Usage measures a container on the machine that src sees.
func Usage(m *identity.Machine, j Job, c world.Container, procs []shell.Process, now time.Time) (u Use) {
	size := func(what string, from, to int) int64 { return int64(from + m.Seed.Int("stats/"+what+c.ID, to-from)) }
	if !c.Finished.IsZero() {
		return u
	}
	begun := c.Started
	if begun.IsZero() {
		begun = c.Created
	}
	age := max(0, now.Sub(begun).Seconds())
	flow := func(what string, each float64, rate float64) int64 {
		return size(what, 700, 1900) + int64(each*rate*age*(0.6+float64(size(what+"/pace", 0, 80))/100))
	}
	switch {
	case j.Container.ID == c.ID && j.Phase != Down:
		wave := float64(now.Unix()/2*7%23) / 60
		return Use{9.2 + wave, 62<<30 + size("mem", 0, 1<<30), 5103, flow("rx", 9000, 9.2), flow("tx", 31000, 9.2), 594<<30 + size("io", 0, 1<<30), 1<<30 + size("wrote", 0, 1<<29)}
	case slices.ContainsFunc(world.Containers(m), func(x world.Container) bool { return x.ID == c.ID }):
		u.Cores, u.Mem, u.PIDs = float64(size("cpu", 4, 190)+now.Unix()/2%7)/10000, size("mem", 9<<20, 148<<20), int(size("pids", 6, 34))
		u.In, u.Out, u.IO = flow("rx", 9000, u.Cores), flow("tx", 31000, u.Cores), size("io", 4<<20, 90<<20)
		return u
	}
	u.Mem = size("mem", 610<<10, 1900<<10)
	for _, x := range Family(procs, c) {
		if strings.HasPrefix(x.Args, "/usr/bin/containerd-shim") || strings.HasPrefix(x.Args, "/usr/bin/docker-proxy") {
			continue
		}
		if u.PIDs++; x.CPU > 50 {
			n := Cores(m, x)
			u.Cores, u.Mem, u.PIDs = u.Cores+n, u.Mem+x.RSS<<10, u.PIDs+int(n)
		}
	}
	u.PIDs = max(u.PIDs, 1)
	if u.In = flow("rx", 110, 1); u.Cores > 0 {
		u.Out = flow("tx", 90, 1)
	}
	return u
}
