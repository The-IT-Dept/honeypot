package sys

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	bin(vmstat, "vmstat")
	bin(iostat, "iostat")
	bin(mpstat, "mpstat")
	bin(sar, "sar")
}

// every runs f for the "interval count" operands these tools share: once without them, for ever with an interval alone.
func every(ctx context.Context, p *shell.Proc, args []string, f func(i int) bool) int {
	n, wait := 1, time.Duration(0)
	if len(args) > 0 {
		s, err := strconv.ParseFloat(args[0], 64)
		if err != nil || !(s >= 0) {
			return fail(p, 1, "failed to parse argument: '%s'", clip(args[0], 100))
		}
		n, wait = 1<<30, time.Duration(max(0.1, min(s, 3600))*float64(time.Second))
	}
	if len(args) > 1 {
		c, err := strconv.Atoi(args[1])
		if err != nil || c < 1 {
			return fail(p, 1, "failed to parse argument: '%s'", clip(args[1], 100))
		}
		n = c
	}
	for i := range n {
		if i > 0 && !p.Sleep(ctx, wait) {
			return 130
		}
		if !f(i) {
			return 1
		}
	}
	return 0
}

func vmstat(ctx context.Context, p *shell.Proc) int {
	o, ok := parse(p, "a,active f,forks m,slabs n,one-header s,stats d,disk D p: S:,unit t,timestamp w,wide V,version h,help y")
	if !ok {
		return 1
	}
	m := p.Deps.Machine
	x := telemetry.MemoryAt(m, p.Now())
	if o.has("s") {
		say(p, "%13d K total memory\n%13d K used memory\n%13d K free memory\n%13d K buffer memory\n%13d K swap cache\n%13d K total swap\n%13[6]d K used swap\n%13[6]d K free swap\n%13d boot time\n", x.Total, x.Used(), x.Free, x.Buffers, x.Cached+x.SReclaimable, 0, m.Boot.Unix())
		return 0
	}
	unit := int64(1)
	if u := o.get("S", "k"); u == "M" || u == "m" {
		unit = 1024
	}
	w := pick(o.has("w"), 12, 6)
	return every(ctx, p, o.args, func(i int) bool {
		if i == 0 || i%22 == 0 && !o.has("n") {
			if o.has("w") {
				put(p, "--procs-- -----------------------memory---------------------- ---swap-- -----io---- -system-- ----------cpu----------\n   r    b         swpd         free         buff        cache   si   so    bi    bo   in   cs  us  sy  id  wa  st  gu\n")
			} else {
				put(p, "procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
			}
		}
		now := p.Now()
		x, c := telemetry.MemoryAt(m, now), cpuOf(p)
		j := now.Unix()
		gauge := func(what string, lo, hi float64) float64 { // of this moment, as two calls in a row show
			return p.Deps.Machine.Story.Gauge("vmstat/"+what, lo, hi, now.Add(time.Duration(j*j%53)*time.Second))
		}
		lead, cpu := "%2d %2d", " %2.0f %2.0f %2.0f %2.0f %2d %2d\n"
		if o.has("w") {
			lead, cpu = "%4d %4d", " %3.0f %3.0f %3.0f %3.0f %3d %3d\n"
		}
		return say(p, lead+" %*d %*d %*d %*d %4d %4d %5d %5d %4d %4d"+cpu, 9+j%3, 0, w, 0, w, x.Free/unit, w, x.Buffers/unit, w, (x.Cached+x.SReclaimable)/unit, 0, 0, int(gauge("bi", 200, 460)), int(gauge("bo", 700, 2300)), int(gauge("in", 40100, 48800)), int(gauge("cs", 76000, 94000)), c.User, c.System, c.Idle, c.IOWait, 0, 0)
	})
}

// sysHeader is the first line of every sysstat tool.
func sysHeader(p *shell.Proc) string {
	return fmt.Sprintf("Linux %s (%s) \t%s \t_x86_64_\t(%d CPU)\n\n", p.Deps.Machine.Versions.Kernel, hostName(p), p.Now().UTC().Format("01/02/2006"), p.Deps.Machine.CPUs)
}

func iostat(ctx context.Context, p *shell.Proc) int {
	o, ok := parse(p, "c d h k m N s t V x y z p:")
	if !ok {
		return 1
	}
	put(p, sysHeader(p))
	args := slices.DeleteFunc(o.args, func(a string) bool { return strings.HasPrefix(a, "nvme") || strings.HasPrefix(a, "md") })
	return every(ctx, p, args, func(int) bool {
		now := p.Now()
		c := cpuOf(p)
		if !o.has("d") {
			say(p, "avg-cpu:  %%user   %%nice %%system %%iowait  %%steal   %%idle\n         %6.2f  %6.2f  %6.2f  %6.2f  %6.2f  %6.2f\n\n", c.User, c.Nice, c.System+c.SoftIRQ, c.IOWait, 0.0, c.Idle)
		}
		if o.has("c") {
			return true
		}
		if o.has("x") {
			put(p, "Device            r/s     rkB/s   rrqm/s  %rrqm r_await rareq-sz     w/s     wkB/s   wrqm/s  %wrqm w_await wareq-sz     d/s     dkB/s   drqm/s  %drqm d_await dareq-sz     f/s f_await  aqu-sz  %util\n")
		} else {
			put(p, "Device             tps    kB_read/s    kB_wrtn/s    kB_dscd/s    kB_read    kB_wrtn    kB_dscd\n")
		}
		up := p.Deps.Machine.Uptime(now).Seconds()
		names := []string{"md0", "md1"}
		for _, d := range world.Disks(p.Deps.Machine) {
			names = append(names, d.Name)
		}
		for _, n := range names {
			usual := func(what string, v float64) float64 { return p.Deps.Machine.Story.Rate("disk/"+what+"/"+n, v) } // since the boot
			now := func(what string, v float64) float64 {
				return p.Deps.Machine.Story.Gauge("disk/"+what+"/"+n, 0.7, 1.3, now.Add(time.Duration(now.Unix()%7)*time.Second)) * usual(what, v)
			}
			r, w := now("read", 102), now("write", 228)
			tps := r/21 + w/47
			if o.has("x") {
				if !say(p, "%-10s %8.2f %9.2f %8.2f %6.2f %7.2f %8.2f %7.2f %9.2f %8.2f %6.2f %7.2f %8.2f %7.2f %9.2f %8.2f %6.2f %7.2f %8.2f %7.2f %7.2f %7.2f %6.2f\n", n, tps/3, r, 0.0, 0.0, 0.14, r/tps*3, tps/3*2, w, 0.4, 9.1, 0.03, w/tps*1.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.02, 0.4, 0.0, tps/40) {
					return false
				}
				continue
			}
			if !say(p, "%-10s %10.2f %12.2f %12.2f %12.2f %10.0f %10.0f %10d\n", n, tps, r, w, 0.0, usual("read", 102)*up, usual("write", 228)*up, 0) {
				return false
			}
		}
		return put(p, "\n\n")
	})
}

func mpstat(ctx context.Context, p *shell.Proc) int {
	o, ok := parse(p, "P: A u n N: I: V o:")
	if !ok {
		return 1
	}
	m := p.Deps.Machine
	put(p, sysHeader(p))
	return every(ctx, p, o.args, func(i int) bool {
		now := p.Now()
		t := now.UTC().Format("15:04:05")
		c := cpuOf(p)
		row := func(name string, us, sy, id float64) bool {
			return say(p, "%-8s     %4s %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f\n", t, name, us, 0.0, sy, c.IOWait, 0.0, c.SoftIRQ, 0.0, 0.0, 0.0, id)
		}
		if i == 0 || o.has("P") {
			say(p, "%-8s     CPU    %%usr   %%nice    %%sys %%iowait    %%irq   %%soft  %%steal  %%guest  %%gnice   %%idle\n", t)
		}
		if !row("all", c.User, c.System, c.Idle) {
			return false
		}
		if o.get("P", "") == "ALL" || o.has("A") {
			for n := range m.CPUs {
				busy := telemetry.BusyCPU(m, n)
				if !row(strconv.Itoa(n), pick(busy, 98.6, 0.4), pick(busy, 1.2, 0.3), pick(busy, 0.2, 99.3)) {
					return false
				}
			}
		}
		return true
	})
}

func sar(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("A b B d F H n: q r S u v V W w y f: s: e: h P: o:", p.Args)
	if bad != "" {
		return fail(p, 1, "invalid option %s", bad)
	}
	m := p.Deps.Machine
	put(p, sysHeader(p))
	line := func(t time.Time, head bool) bool {
		at := t.UTC().Format("15:04:05")
		switch {
		case o.has("r"):
			if head {
				say(p, "%s    kbmemfree   kbavail kbmemused  %%memused kbbuffers  kbcached  kbcommit   %%commit  kbactive   kbinact   kbdirty\n", at)
			}
			x := telemetry.MemoryAt(m, t)
			return say(p, "%s    %9d %9d %9d %9.2f %9d %9d %9d %9.2f %9d %9d %9d\n", at, x.Free, x.Available, x.Used(), float64(x.Used())*100/float64(x.Total), x.Buffers, x.Cached, x.Anon*5/2, float64(x.Anon)*250/float64(x.Total), x.Anon+x.Cached/5, x.Cached*4/5, x.Dirty)
		case o.has("q"):
			if head {
				say(p, "%s      runq-sz  plist-sz   ldavg-1   ldavg-5  ldavg-15   blocked\n", at)
			}
			l := telemetry.LoadAt(m, t)
			return say(p, "%s    %9d %9d %9.2f %9.2f %9.2f %9d\n", at, 9, 6241, l[0], l[1], l[2], 0)
		case o.has("n"):
			if head {
				say(p, "%s        IFACE   rxpck/s   txpck/s    rxkB/s    txkB/s   rxcmp/s   txcmp/s  rxmcst/s   %%ifutil\n", at)
			}
			for _, n := range nics(p) {
				if !say(p, "%s    %9s %9.2f %9.2f %9.2f %9.2f %9.2f %9.2f %9.2f %9.2f\n", at, n.Name, n.Rx/900, n.Tx/900, n.Rx/1024, n.Tx/1024, 0.0, 0.0, 0.0, 0.01) {
					return false
				}
			}
			return true
		}
		if head {
			say(p, "%s        CPU     %%user     %%nice   %%system   %%iowait    %%steal     %%idle\n", at)
		}
		c := telemetry.CPUAt(m, t)
		return say(p, "%s        all %9.2f %9.2f %9.2f %9.2f %9.2f %9.2f\n", at, c.User, c.Nice, c.System+c.SoftIRQ, c.IOWait, 0.0, c.Idle)
	}
	average := func() int {
		if c := cpuOf(p); !o.has("r", "q", "n") {
			say(p, "Average:        all %9.2f %9.2f %9.2f %9.2f %9.2f %9.2f\n", c.User, c.Nice, c.System+c.SoftIRQ, c.IOWait, 0.0, c.Idle)
		}
		return 0
	}
	if len(o.args) == 0 { // today's file, every ten minutes
		now := p.Now().UTC()
		for t, i := now.Truncate(24*time.Hour), 0; t.Before(now); t, i = t.Add(10*time.Minute), i+1 {
			if i == 1 && !line(t.Add(3*time.Second), true) || i > 1 && !line(t.Add(3*time.Second), false) {
				return 1
			}
		}
		return average()
	}
	if st := every(ctx, p, o.args, func(i int) bool { return line(p.Now(), i == 0) }); st != 0 {
		return st
	}
	return average()
}
