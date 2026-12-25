package sys

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// hog reports whether x is a busy program that the attacker brought: the machine's own are those of its job.
func hog(p *shell.Proc, x shell.Process) bool {
	n := x.PID - telemetry.JobOf(p.Deps.Machine).PID
	return x.CPU > 50 && (n < 0 || n > len(p.Deps.Machine.GPUs)) && !strings.HasPrefix(x.Args, "VLLM")
}

func cores(p *shell.Proc, x shell.Process) float64 { return box.Cores(p.Deps.Machine, x) }

// everyone is the process table with what the attacker's busy programs have used so far.
func everyone(p *shell.Proc) []shell.Process {
	l := p.Procs.List()
	for i, x := range l {
		if hog(p, x) {
			n := cores(p, x)
			l[i].CPU = n * 100
			l[i].Time = max(x.Time, time.Duration(n*float64(p.Now().Sub(x.Start))))
			if box.CPUMiner.MatchString(x.Args) {
				l[i].RSS = max(x.RSS, 2_441_216) // RandomX's dataset
				l[i].VSZ = max(x.VSZ, 2_911_744)
			}
			l[i].MEM = float64(l[i].RSS) / float64(telemetry.MemoryAt(p.Deps.Machine, p.Now()).Total) * 100
		}
	}
	return l
}

// loadOf is the load average with the attacker's programs in it, which it takes a while to notice.
func loadOf(p *shell.Proc) [3]float64 {
	now := p.Now()
	l := box.JobOf(p.Deps, sourceOf(p), now).Load(p.Deps.Machine, now)
	for _, x := range p.Procs.List() {
		if !hog(p, x) {
			continue
		}
		n, age := cores(p, x), max(0, now.Sub(x.Start).Seconds())
		for i, over := range []float64{60, 300, 900} {
			l[i] += n * (1 - math.Exp(-age/over))
		}
	}
	return l
}

// cpuOf is how the processors' time is shared, with the attacker's programs in it.
func cpuOf(p *shell.Proc) telemetry.CPU {
	c := box.JobOf(p.Deps, sourceOf(p), p.Now()).CPU(p.Deps.Machine, p.Now())
	for _, x := range p.Procs.List() {
		if hog(p, x) {
			n := min(cores(p, x)/float64(p.Deps.Machine.CPUs)*100, c.Idle)
			c.User, c.Idle = c.User+n, c.Idle-n
		}
	}
	return c
}

// user is a program that holds memory on a GPU.
type user struct {
	pid, mib int
	name     string
}

// mining adds the attacker's miners to the GPUs: to all of them, since that is what a miner takes unless it is told.
func mining(p *shell.Proc, l []gpu, procs []shell.Process) {
	for _, x := range procs {
		if !hog(p, x) || !box.GPUMiner.MatchString(x.Args) {
			continue
		}
		const mib = 5642
		for i := range l {
			g := &l[i]
			if g.MemUsedMiB+mib > p.Deps.Machine.GPUMemMiB {
				continue
			}
			g.users = append(g.users, user{x.PID, mib, strings.Fields(x.Args + " ?")[0]})
			g.MemUsedMiB += mib
			g.UtilPct, g.MemUtilPct = 100, max(g.MemUtilPct, 71)
			g.PowerW = min(g.Limit*0.985, max(g.PowerW, g.Limit*0.9)+4)
			g.SMClockMHz = min(g.SMClockMHz+1800, 1830)
			g.TempC = max(g.TempC, 58+i%3)
			g.MemTempC = max(g.MemTempC, 69+i%3)
		}
	}
}

// outOfMemory is what PyTorch says when it cannot have want MiB of a GPU, in the numbers that nvidia-smi shows.
func outOfMemory(p *shell.Proc, g gpu, want int) string {
	m := p.Deps.Machine
	size := func(mib int) string {
		return pick(mib >= 1024, fmt.Sprintf("%.2f", float64(mib)/1024)+" GiB", fmt.Sprintf("%.2f", float64(mib))+" MiB")
	}
	s := "torch.OutOfMemoryError: CUDA out of memory. Tried to allocate " + size(want) + ". GPU " + strconv.Itoa(g.Index) + " has a total capacity of " + size(m.GPUMemMiB) + " of which " + size(m.GPUMemMiB-g.MemUsedMiB) + " is free. "
	for _, u := range g.users {
		s += "Process " + strconv.Itoa(u.pid) + " has " + size(u.mib) + " memory in use. "
	}
	return s + "Of the allocated memory 0 bytes is allocated by PyTorch, and 0 bytes is reserved by PyTorch but unallocated. If reserved but unallocated memory is large try setting PYTORCH_ALLOC_CONF=expandable_segments:True to avoid fragmentation.  See documentation for Memory Management  (https://pytorch.org/docs/stable/notes/cuda.html#environment-variables)"
}

// extra are the servers of the attacker's that are only an entry in the process table: join answers for them. What
// they listen on is what their own command lines say, and not that of the shell or the nohup that started them. A
// program that runs here, one of Python's for instance, listens itself: see heard and daemonize.
var extra = []struct {
	of   *regexp.Regexp
	port uint16 // when the command line names none in the first group
	any  bool   // on every address, not only 127.0.0.1
}{
	{regexp.MustCompile(`^nginx: master|^/usr/sbin/apache2 -k start$`), 80, true},
	{regexp.MustCompile(`^/usr/bin/redis-server 127\.0\.0\.1:(\d+)$`), 6379, false},
	{regexp.MustCompile(`^redis-server \*:(\d+)$`), 0, true},
	{regexp.MustCompile(`^/usr/bin/docker-proxy .* -host-port (\d+)`), 0, true},
	{regexp.MustCompile(`^/usr/sbin/named\b`), 53, false},
	{regexp.MustCompile(`^/usr/sbin/squid\b`), 3128, true},
	{regexp.MustCompile(`^(?:/\S*/)?tor\b`), 9050, false},
	{regexp.MustCompile(`^(?:/\S*/)?ss-server\b.*-p ?(\d+)`), 8388, true},
	{regexp.MustCompile(`^(?:/\S*/)?iperf3\b.* -s`), 5201, true},
}

// listens is where a program that was not there from the start listens.
func listens(x shell.Process) []netip.AddrPort {
	for _, e := range extra {
		m := e.of.FindStringSubmatch(x.Args)
		if m == nil {
			continue
		}
		n := e.port
		if len(m) > 1 && m[1] != "" {
			v, ok := portOf(m[1])
			if !ok {
				return nil
			}
			n = uint16(v)
		}
		if n == 0 {
			return nil
		}
		return []netip.AddrPort{netip.AddrPortFrom(pick(e.any, netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{127, 0, 0, 1})), n)}
	}
	return nil
}

// started lists the sockets of programs that the attacker started, but for the ports that are taken.
func started(p *shell.Proc, have []world.Socket) (out []world.Socket) {
	own := map[int]bool{}
	for _, s := range have {
		own[s.PID] = true
	}
	first := p.Deps.Machine.Boot.Add(24 * time.Hour)
	for _, x := range p.Procs.List() {
		if own[x.PID] || x.PID == p.PID || x.Start.Before(first) || strings.HasPrefix(x.Args, "[") {
			continue
		}
		for _, a := range listens(x) {
			if strings.Contains(x.Args, " -host-ip :: ") { // the other half of Docker's
				a = netip.AddrPortFrom(netip.IPv6Unspecified(), a.Port())
			}
			if slices.ContainsFunc(append(have, out...), func(s world.Socket) bool {
				return !s.UDP && s.Local.Port() == a.Port() && !s.Local.Addr().IsLoopback() && s.Local.Addr().Is4() == a.Addr().Is4()
			}) {
				continue
			}
			out = append(out, world.Socket{Local: a, Backlog: pick(strings.Contains(x.Args, "nginx") || strings.Contains(x.Args, "redis"), 511, pick(strings.HasPrefix(x.Args, "/usr/bin/docker"), 4096, 5)), Proc: world.Name(x), PID: x.PID, FD: pick(strings.HasPrefix(x.Args, "/usr/bin/docker"), 7, 3)})
		}
	}
	return out
}
