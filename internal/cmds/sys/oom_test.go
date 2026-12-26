package sys

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// as runs a line for who comes from src to a service.
func (b *seat) as(service, src, line string) string {
	b.t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), raced.Limit(10*time.Second))
	defer cancel()
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, service, netip.MustParseAddrPort(src+":40100"), 22), User: b.user, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
	s.Run(ctx, line)
	return out.String()
}

// greedy makes a file that no program here may have in memory backwards.
const greedy = "seq 1000000 > /tmp/half; cat /tmp/half /tmp/half > /tmp/whole; rm /tmp/half"

func figure(t testing.TB, re, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(first(t, re, s), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A program that we kill for what it costs was killed by the kernel, which says so wherever somebody may look, and all of
// it has the same numbers. Whoever comes from elsewhere sees nothing of it.
func TestAKilledProgramHasAReason(t *testing.T) {
	b := newSeat(t)
	b.run(greedy)
	before := b.run("dmesg | wc -l")
	out := b.run("echo first; tac /tmp/whole > /dev/null; echo it was $?")
	pid := first(t, `^first\nbash: line 1: (\d+) Killed  +tac /tmp/whole > /dev/null\nit was 137\n$`, out)
	log := b.has("dmesg", "tac invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0\n", "CPU: ", " mem_cgroup_out_of_memory+", "Memory cgroup stats for /user.slice/user-0.slice:\n", "Tasks state (memory values in pages):\n",
		"["+fmt.Sprintf("%7s", pid)+"]     0 "+fmt.Sprintf("%5s", pid)+" ", "oom-kill:constraint=CONSTRAINT_MEMCG,", ",task=tac,pid="+pid+",uid=0\n", "Memory cgroup out of memory: Killed process "+pid+" (tac) total-vm:")
	limit := figure(t, `memory: usage \d+kB, limit (\d+)kB, failcnt \d+\n`, log)
	if used := figure(t, `memory: usage (\d+)kB`, log); used != limit {
		t.Errorf("it used %d of %d KiB", used, limit)
	}
	if rss := figure(t, `anon-rss:(\d+)kB`, log); rss > limit || rss < limit/2 {
		t.Errorf("the program had %d of %d KiB", rss, limit)
	}
	stats := figure(t, `\] anon (\d+)\n`, log) + figure(t, `\] file (\d+)\n`, log) + figure(t, `\] kernel (\d+)\n`, log)
	if off := limit<<10 - stats; off < 0 || off > 1<<20 {
		t.Errorf("what is in the group is %d bytes, not %d", stats, limit<<10)
	}
	scope := first(t, `task_memcg=/user.slice/user-0.slice/(session-\d+\.scope),`, log)
	b.wants("cut -d/ -f4 /proc/self/cgroup", scope+"\n")
	killed := "Killed process " + pid + " (tac)"
	for _, line := range []string{"journalctl -k --no-pager", "journalctl -p err -n 1", "cat /var/log/kern.log", "tail -n 30 /var/log/syslog", "dmesg -l err", "dmesg -T | tail -n 1"} {
		if n := strings.Count(b.run(line), killed); n != 1 {
			t.Errorf("%s has it %d times", line, n)
		}
	}
	b.has("tail -n 30 /var/log/syslog", "systemd[1]: "+scope+": A process of this unit has been killed by the OOM killer.\n")
	b.has("journalctl -n 30", "systemd[1]: "+scope+": A process of this unit has been killed by the OOM killer.\n")
	if s := b.run("dmesg -l warn"); strings.Contains(s, killed) || !strings.Contains(s, "invoked oom-killer") {
		t.Error("the levels are wrong")
	}
	at := "cd /sys/fs/cgroup/user.slice/user-0.slice; "
	b.wants(at+"cat memory.max memory.peak", fmt.Sprintf("%d\n%[1]d\n", limit<<10))
	b.has(at+"cat memory.events", fmt.Sprintf("\nmax %d\noom 1\noom_kill 1\n", figure(t, `failcnt (\d+)\n`, log)))
	b.has(at+"cat memory.events.local", "\noom 1\noom_kill 0\n")
	b.has(at+"cat "+scope+"/memory.events", "\noom 0\noom_kill 1\n")
	b.wants("systemctl show -p MemoryMax user-0.slice; systemctl show -p OOMPolicy "+scope, fmt.Sprintf("MemoryMax=%d\nOOMPolicy=continue\n", limit<<10))
	b.has("systemctl status user-0.slice", fmt.Sprintf("max: %d.0G available: ", limit>>20), fmt.Sprintf("peak: %d.0G)", limit>>20))
	b.has("systemctl cat user-0.slice", "# /usr/lib/systemd/system/user-.slice.d/10-defaults.conf\n", "\n\n# /etc/systemd/system/user-.slice.d/", fmt.Sprintf("MemoryMax=%dG\n", limit>>20))
	b.has("cat /etc/systemd/system/user-.slice.d/*.conf", fmt.Sprintf("MemoryMax=%dG\n", limit>>20))

	if s := b.as("ssh", "203.0.113.9", "dmesg; journalctl -k; cat /var/log/kern.log; tail -n 40 /var/log/syslog; cat /sys/fs/cgroup/user.slice/user-0.slice/memory.events"); strings.Contains(s, "oom-kill") || strings.Contains(s, "OOM") || !strings.Contains(s, "\noom_kill 0\n") {
		t.Error("somebody else sees it")
	}
	if b.run("dmesg -C; dmesg"); b.run("dmesg | wc -l") != "0\n" {
		t.Error("dmesg -C left something")
	}
	b.run("tac /tmp/whole > /dev/null")
	if s := b.run("dmesg"); strings.Count(s, "Killed process") != 1 {
		t.Errorf("after -C, of %s lines: %s", before, clip(s, 400))
	}
}

// How a program that was killed looks to what started it.
func TestWhoeverStartedItSeesItKilled(t *testing.T) {
	b := newSeat(t)
	b.run(greedy + `; printf '#!/bin/bash\necho one\ntac /tmp/whole > /dev/null\necho two $?\n' > /tmp/job; chmod +x /tmp/job`)
	for line, want := range map[string]string{
		"/tmp/job": `^one\n/tmp/job: line 3: \d+ Killed  +tac /tmp/whole > /dev/null\ntwo 137\n$`,
		"sh -c 'tac /tmp/whole > /dev/null; echo $?'": `^Killed\n137\n$`,
		`python3 -c 'import subprocess as s
print(s.run(["tac", "/tmp/whole"], stdout=s.DEVNULL).returncode)
print(s.run("tac /tmp/whole > /dev/null; exit $?", shell=True, stderr=s.DEVNULL).returncode)'`: `^-9\n137\n$`,
	} {
		if got := b.run(line); !regexp.MustCompile(want).MatchString(got) {
			t.Errorf("%s: %q", line, got)
		}
	}
	if n := strings.TrimSpace(b.run("dmesg | grep -c 'Killed process'")); n != "4" {
		t.Errorf("the kernel has killed %s of four", n)
	}
}

// What a visitor runs through a service is in the service's group and has its limit. The service goes on.
func TestAServiceHasALimitOfItsOwn(t *testing.T) {
	ports := map[uint16]string{22: "ssh", 3000: "openwebui", 8888: "jupyter"}
	defer world.Expose(world.Ports{TCP: ports})()
	b := newSeat(t)
	b.run(greedy)
	for service, unit := range map[string]string{"openwebui": "open-webui", "jupyter": "jupyter"} {
		in := func(line string) string { return b.as(service, "198.51.100.7", line) }
		group := "/system.slice/" + unit + ".service"
		if got := in("cat /proc/self/cgroup"); got != "0::"+group+"\n" {
			t.Errorf("%s runs in %q", service, got)
			continue
		}
		time.Sleep(50 * time.Millisecond) // or the kernel would not be through with the last one
		pid := first(t, `(\d+) Killed`, in("tac /tmp/whole > /dev/null"))
		log := in("dmesg | tail -n 150")
		limit := figure(t, `limit (\d+)kB, failcnt \d+\n[^\n]*swap: [^\n]*\n[^\n]*Memory cgroup stats for `+group+`:\n`, log)
		for _, want := range []string{"cpuset=" + unit + ".service,mems_allowed=0-1,oom_memcg=" + group + ",task_memcg=" + group + ",task=tac,pid=" + pid + ","} {
			if !strings.Contains(log, want) {
				t.Errorf("%s: no %s in\n%s", service, want, log)
			}
		}
		if got := in("cat /sys/fs/cgroup" + group + "/memory.max; systemctl show -p MemoryMax -p OOMPolicy -p ActiveState " + unit); got != fmt.Sprintf("%d\nActiveState=active\nOOMPolicy=continue\nMemoryMax=%[1]d\n", limit<<10) {
			t.Errorf("%s: %q for %d", unit, got, limit<<10)
		}
		time.Sleep(50 * time.Millisecond)
		s := in("systemctl status " + unit)
		for _, want := range []string{"    Drop-In: /etc/systemd/system/" + unit + ".service.d\n", "Active: active (running)", fmt.Sprintf("max: %d.0G", limit>>20), fmt.Sprintf("peak: %d.0G)", limit>>20), unit + ".service: A process of this unit has been killed by the OOM killer.\n"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: no %q in\n%s", unit, want, s)
			}
		}
	}
	if s := b.run("cat /sys/fs/cgroup/user.slice/user-0.slice/memory.events"); !strings.Contains(s, "\noom 0\n") {
		t.Errorf("the login has it too: %s", s)
	}
}

// No service is over half of its limit on any machine, or it could not have come to run what visitors bring.
func TestServicesFitTheirLimits(t *testing.T) {
	var ports = map[uint16]string{22: "ssh"}
	for i, n := range strings.Fields("openwebui jupyter langflow flowise litellm mlflow n8n grafana jenkins nomad gitlab ray redis postgres mysql comfyui ollama http") {
		ports[uint16(3000+i)] = n //nolint:gosec // a few
	}
	defer world.Expose(world.Ports{TCP: ports})()
	names, limits := map[string]bool{}, map[int64]bool{}
	for i := range 6 {
		b := newSeat(t)
		m := identity.New(identity.Seed(fmt.Sprint("fits/", i)), "b300", b.d.Machine.PublicIP, testkit.Now)
		b.d.Machine, b.d.Homes = m, vfs.NewHomes(world.Build(m, testkit.Now), 4)
		s := b.run(`cd /sys/fs/cgroup; for f in system.slice/*/memory.max user.slice/user-0.slice/memory.max; do echo $f $(cat $f ${f%max}current); done; ls /etc/systemd/system/user-.slice.d`)
		n := 0
		for l := range strings.Lines(s) {
			f := strings.Fields(l)
			if len(f) == 1 {
				names[f[0]] = true
			}
			if len(f) != 3 || f[1] == "max" {
				continue
			}
			n++
			most, _ := strconv.ParseInt(f[1], 10, 64)
			used, _ := strconv.ParseInt(f[2], 10, 64)
			limits[most] = true
			if used <= 0 || used > most/2 {
				t.Errorf("%s has %d of %d", f[0], used, most)
			}
		}
		if n < 4 {
			t.Errorf("%d limits in\n%s", n, s)
		}
	}
	if len(names) < 2 || len(limits) < 4 {
		t.Errorf("all machines are alike: %v, %v", names, limits)
	}
}

// The control groups are those of the processes, and their files are what the kernel has.
func TestControlGroups(t *testing.T) {
	b := newSeat(t)
	b.wants("stat -fc %T /sys/fs/cgroup; cat /sys/fs/cgroup/memory.max; cat /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/user.slice/cgroup.subtree_control",
		"cgroup2fs\ncat: /sys/fs/cgroup/memory.max: No such file or directory\ncpuset cpu io memory hugetlb pids rdma misc\ncpu memory pids\n")
	own := "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
	b.wants("sleep 5 & grep -cx $! "+own+"/cgroup.procs; cat /proc/$!/cgroup | cmp - /proc/self/cgroup && echo same", "1\nsame\n")
	b.wants("cat "+own+"/memory.max "+own+"/pids.max "+own+"/cgroup.type "+own+"/cpu.max", "max\nmax\ndomain\nmax 100000\n")
	b.wants("P=$(pidof cron); cat /proc/$P/cgroup /sys/fs/cgroup/system.slice/cron.service/cgroup.procs; echo $P", "0::/system.slice/cron.service\n"+strings.Repeat(strings.TrimSpace(b.run("pidof cron"))+"\n", 2))
	b.wants("cd "+own+"; for f in *; do [ -r $f ] || continue; case $f in cgroup.subtree_control|io.*|cpuset.*) continue; esac; [ -n \"$(cat $f 2>/dev/null)\" ] || [ $f = cgroup.kill ] || [ $f = memory.reclaim ] || echo $f is empty; done", "")
	for _, x := range []string{"memory.current", "memory.stat", "cgroup.procs", "pids.peak", "memory.pressure"} {
		if s := b.run("find /sys/fs/cgroup/system.slice -maxdepth 2 -name " + x + " | wc -l"); len(s) < 3 {
			t.Errorf("%s groups have %s", s, x)
		}
	}
	s := b.run("cat " + own + "/memory.stat " + own + "/memory.current")
	if sum, now := figure(t, `anon (\d+)\n`, s)+figure(t, `file (\d+)\n`, s)+figure(t, `kernel (\d+)\n`, s), figure(t, `thp_swpout_fallback \d+\n(\d+)\n`, s); now-sum < 0 || now-sum > 4096 {
		t.Errorf("%d is in the group, which says %d", sum, now)
	}
	b.has("docker run --rm ubuntu:24.04 sh -c 'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.events; ls /sys/fs/cgroup/memory.current /sys/fs/cgroup/pids.peak'", "max\nlow 0\n", "oom_kill 0\n", "/sys/fs/cgroup/memory.current\n/sys/fs/cgroup/pids.peak\n")
}

const slice = "/sys/fs/cgroup/user.slice/user-0.slice/"

// What somebody writes to memory.max holds from then on, as the kernel reads it, and only for whoever wrote it.
func TestMemoryLimitsCanBeWritten(t *testing.T) {
	b := newSeat(t)
	was := b.run("cat " + slice + "memory.max")
	b.wants("cd "+slice+"; for v in 2G 0x40000000 1000000001 max; do echo $v > memory.max; cat memory.max; done; echo > memory.high; cat memory.high; echo 700M > memory.high; cat memory.high; printf 90 > pids.max; cat pids.max",
		"2147483648\n1073741824\n999997440\nmax\n0\n734003200\n90\n")
	b.wants("cd "+slice+"; echo 1500M > memory.max; echo x > memory.max; echo $?; echo 1 > memory.current; sh -c 'echo 1G5 > memory.max'; cat memory.max; stat -c %s memory.max",
		"bash: line 1: echo: write error: Invalid argument\n1\nbash: line 1: echo: write error: Invalid argument\nsh: 1: echo: I/O error\n1572864000\n0\n")
	b.wants("cd "+slice+"; truncate -s 100 memory.max; cat memory.max", "1572864000\n") // which is no write
	if got := b.as("ssh", "203.0.113.9", "cat "+slice+"memory.max"); got != was {
		t.Errorf("somebody else sees %q, not %q", got, was)
	}
	b.wants("systemctl show -p MemoryMax user-0.slice", "MemoryMax="+was) // which nobody has told

	b.run(greedy + "; tac /tmp/whole > /dev/null")
	b.has("dmesg", "limit 1536000kB,", " (tac) total-vm:")
}

// "systemctl set-property" does the same by way of a file, which outlives the kernel's own setting.
func TestSetProperty(t *testing.T) {
	b := newSeat(t)
	b.wants("echo max > "+slice+"memory.max; systemctl set-property user-0.slice MemoryMax=900M; systemctl show -p MemoryMax user-0.slice; cat "+slice+"memory.max /etc/systemd/system.control/user-0.slice.d/50-MemoryMax.conf",
		"MemoryMax=943718400\n943718400\n# This is a drop-in unit file extension, created via \"systemctl set-property\"\n# or an equivalent operation. Do not edit.\n[Slice]\nMemoryMax=943718400\n")
	b.has("systemctl status user-0.slice", "             /etc/systemd/system.control/user-0.slice.d\n             └─50-MemoryMax.conf\n", "max: 900.0M ")
	b.has("systemctl set-property --runtime cron MemoryMax=64M; systemctl status cron; cat /sys/fs/cgroup/system.slice/cron.service/memory.max",
		"    Drop-In: /run/systemd/system.control/cron.service.d\n             └─50-MemoryMax.conf\n", "(max: 64.0M ", "\n67108864\n")
	b.wants("systemctl set-property nosuch MemoryMax=1G; systemctl set-property cron; systemctl set-property cron MemoryMax=1x",
		"Failed to set unit properties on nosuch.service: Unit nosuch.service not found.\nToo few arguments.\nFailed to parse MemoryMax value 1x: Invalid argument\n")
	b.user = "ubuntu"
	if b.status("systemctl set-property cron MemoryMax=1G") == 0 {
		t.Error("anybody may")
	}
}

// A limit below what a group has costs its programs their lives, the largest first, until the rest fits.
func TestALimitBelowWhatIsThereKills(t *testing.T) {
	b := newSeat(t)
	pid := strings.TrimSpace(b.run("pidof cron"))
	log := b.has("echo 1M > /sys/fs/cgroup/system.slice/cron.service/memory.max; dmesg", "bash invoked oom-killer: ", " memory_max_write+", " limit 1024kB, failcnt ", "oom_memcg=/system.slice/cron.service,task_memcg=/system.slice/cron.service,task=cron,pid="+pid+",uid=0\n", "Killed process "+pid+" (cron) total-vm:")
	used := figure(t, `memory: usage (\d+)kB`, log)
	if stats := figure(t, `\] anon (\d+)\n`, log) + figure(t, `\] file (\d+)\n`, log) + figure(t, `\] kernel (\d+)\n`, log); used <= 1024 || used<<10-stats < 0 || used<<10-stats > 1<<20 {
		t.Errorf("%d KiB were there, and %d bytes are told of", used, stats)
	}
	b.has("journalctl -u cron -n 5", "cron.service: Main process exited, code=killed, status=9/KILL\n")
	if s := b.run("(sleep 1; echo alive) & echo 1M > /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max; sleep 1; echo alive"); strings.Contains(s, "alive\n") {
		t.Errorf("the login goes on: %q", s)
	}
	b.wants("echo here", "here\n")
}

// A shell that ran for too long has not had gigabytes, and the kernel does not say so: they were in a file in memory.
func TestASmallProgramWasSmall(t *testing.T) {
	b := newSeat(t)
	b.run("while :; do :; done")
	log := b.has("dmesg", "bash invoked oom-killer: ", " (bash) total-vm:")
	limit := figure(t, `memory: usage (\d+)kB`, log)
	if rss := figure(t, `anon-rss:(\d+)kB`, log) + figure(t, `file-rss:(\d+)kB`, log); rss > 20<<10 {
		t.Errorf("a shell had %d KiB", rss)
	}
	if n := figure(t, `\] shmem (\d+)\n`, log); n>>10 < limit*9/10 || n>>10 > limit {
		t.Errorf("%d bytes were in files, of %d KiB", n, limit)
	}
	stats := figure(t, `\] anon (\d+)\n`, log) + figure(t, `\] file (\d+)\n`, log) + figure(t, `\] kernel (\d+)\n`, log)
	if off := limit<<10 - stats; off < 0 || off > 1<<20 {
		t.Errorf("what is in the group is %d bytes, not %d", stats, limit<<10)
	}
}

// The counters of a control group go on counting when the oldest reports are no longer kept.
func TestKillsAreCountedOn(t *testing.T) {
	b := newSeat(t)
	b.run("true")
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root"}).Sys()
	for i := range 57 {
		shell.OutOfMemory(s, shell.Victim{PID: 900000 + i, Name: "python3", Cgroup: "user.slice/user-0.slice/session-7.scope", Filled: true})
	}
	b.has("cat "+slice+"memory.events", "\noom 57\noom_kill 57\n")
	b.has("cat "+slice+"memory.events.local", "\noom 57\noom_kill 0\n")
	full := figure(t, `\nmax (\d+)\n`, b.run("cat "+slice+"memory.events"))
	if last := figure(t, `failcnt (\d+)\n[^\n]*swap`, b.run("dmesg | tail -n 90")); last != full {
		t.Errorf("the log says %d and the counter %d", last, full)
	}
	b.wants("cat /var/log/kern.log | grep -c 'Killed process'", "40\n")
}
