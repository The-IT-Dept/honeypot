package world

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A program of a visitor's that costs too much is killed, and this is why: whoever set the machine up gave each login, and
// each service that runs what other people write, only so much memory. The limits are in files of systemd's, the kernel
// has them in /sys/fs/cgroup, and what it says when it kills somebody has the same numbers.

// OOM is a program that was killed because its control group was out of memory.
type OOM struct {
	At       time.Time
	PID, UID int
	Name     string
	Group    string // of the program, below /sys/fs/cgroup
	Limited  string // the one that was full: the same, or one above it
	Max      int64  // what that may have, KiB
	Used     int64  `json:",omitempty"` // what it had, where somebody set the limit below that
	By       string `json:",omitempty"` // and the program that did,
	ByPID    int    `json:",omitempty"` // with its number
	VSZ, RSS int64  `json:",omitempty"` // of the program, where it is too small to have filled the group
	CPU      int
	Tasks    []OOMTask // what else was in it
}

// OOMTask is a line of the table that the kernel prints.
type OOMTask struct {
	PID, UID       int
	Size, RSS, Lib int64 // KiB
	Name           string
}

const (
	// OOMs is where the visitor's files keep them.
	OOMs     = "ooms"
	oomsGone = "ooms gone" // how many there were before those
	maxOOMs  = 40
	maxTasks = 24
	gib      = 1 << 20 // in KiB
	// mostMax is the largest limit that a program could have reached in the time that ours have.
	mostMax  = 96 * gib
	leastMax = 32 << 10
)

// limited are the services that have a limit, and how much of one, in GiB.
var limited = func() map[string][]string {
	l := map[string][]string{}
	for names, most := range map[string][]string{
		"open-webui jupyter langflow flowise marimo mcp-inspector mcp-server anythingllm openclaw-gateway crawl4ai kestra demo mlflow n8n litellm php8.3-fpm apache2 nginx grafana-server jenkins nomad gitlab-runsvdir": {"2G", "3G", "4G", "4G", "6G", "8G"},
		"ray redis-server postgresql@16-main mysql triton sglang lmdeploy comfyui sdwebui ollama":                                                                                                                        {"16G", "24G", "32G", "48G"},
	} {
		for _, n := range strings.Fields(names) {
			l[n] = most
		}
	}
	return l
}()

const unitDir = "/etc/systemd/system/"

// memoryLimits puts the limits where systemd reads them.
func (b *builder) memoryLimits() {
	m, at := b.m, b.m.Installed.Add(26*time.Minute)
	name := "/" + m.Pick("memory/file", "memory.conf", "50-memory.conf", "10-memory.conf", "limits.conf", "90-limits.conf", "override.conf", "20-resources.conf") // the same hand wrote them all
	more := m.Pick("memory/more", "", "", "MemoryAccounting=yes\n")
	for _, u := range Services(m, nil) {
		if l := limited[u.Name]; l != nil {
			b.t.File(unitDir+u.Name+".service.d"+name, 0o644, at, "[Service]\n"+more+"MemoryMax="+m.Pick("memory/"+u.Name, l...)+"\nOOMPolicy=continue\n")
		}
	}
	b.t.File("/usr/lib/systemd/system/user-.slice.d/10-defaults.conf", 0o644, m.Installed, "#  SPDX-License-Identifier: LGPL-2.1-or-later\n#\n#  This file is part of systemd.\n#\n#  systemd is free software; you can redistribute it and/or modify it\n#  under the terms of the GNU Lesser General Public License as published by\n#  the Free Software Foundation; either version 2.1 of the License, or\n#  (at your option) any later version.\n\n[Unit]\nDescription=User Slice of UID %j\nDocumentation=man:user@.service(5)\nStopWhenUnneeded=yes\n\n[Slice]\nTasksMax=33%\n")
	b.t.File(unitDir+"user-.slice.d"+name, 0o644, at, "[Slice]\n"+more+"MemoryMax="+m.Pick("memory/user", "4G", "6G", "8G", "12G", "16G")+"\n")
}

// The directories of what "systemctl set-property" writes: for good, until the next start, and for what systemd has no file of.
const (
	ControlDir   = "/etc/systemd/system.control/"
	RuntimeDir   = "/run/systemd/system.control/"
	TransientDir = "/run/systemd/transient/"
)

// DropIns are the files that add to the one of a unit, such as "nginx.service" or "user-0.slice", as the visitor left them:
// what comes later counts.
func DropIns(o *vfs.Overlay, unit string) (l []string) {
	f := o.As(0, 0)
	dirs := []string{unitDir + unit + ".d"}
	if strings.HasPrefix(unit, "user-") {
		dirs = []string{"/usr/lib/systemd/system/user-.slice.d", unitDir + "user-.slice.d", dirs[0]}
	}
	for _, d := range append(dirs, TransientDir+unit+".d", RuntimeDir+unit+".d", ControlDir+unit+".d") {
		files, _ := f.ReadDir(d)
		for _, i := range files[:min(len(files), 20)] {
			if strings.HasSuffix(i.Name, ".conf") {
				l = append(l, d+"/"+i.Name)
			}
		}
	}
	return l
}

// MemoryMax is what systemd gives a unit, in KiB, from the files as the visitor left them. It is 0 without a limit.
func MemoryMax(o *vfs.Overlay, m *identity.Machine, unit string) (kb int64) {
	f := o.As(0, 0)
	for _, p := range append([]string{"/usr/lib/systemd/system/" + unit, unitDir + unit}, DropIns(o, unit)...) {
		b, err := f.ReadFile(p)
		if err != nil || len(b) > 64<<10 {
			continue
		}
		for l := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "MemoryMax="); ok {
				kb = memorySize(m, v)
			}
		}
	}
	return kb
}

// memorySize reads "4G", "50%" and the like.
func memorySize(m *identity.Machine, s string) (kb int64) {
	if s == "" || s == "infinity" {
		return 0
	}
	total := telemetry.MemoryAt(m, m.Boot).Total
	n, err := strconv.ParseFloat(strings.TrimRight(s, "KMGT%"), 64)
	if err != nil || n <= 0 {
		return 0
	}
	switch s[len(s)-1] {
	case '%':
		n *= float64(total) / 100
	case 'K':
	case 'M':
		n *= 1 << 10
	case 'G':
		n *= gib
	case 'T':
		n *= gib << 10
	default:
		n /= 1024
	}
	if n >= float64(total) {
		return 0
	}
	return max(int64(n)&^3, 4)
}

// UnitSize reads an amount of memory as systemd does, in bytes.
func UnitSize(s string) (int64, bool) {
	digits := strings.TrimRight(s, "BKMGT")
	n, err := strconv.ParseFloat(digits, 64)
	if err != nil || n < 0 || len(s)-len(digits) > 1 {
		return 0, false
	}
	for u := strings.IndexByte("BKMGT", (s + "B")[len(digits)]); u > 0; u-- {
		n *= 1024
	}
	return int64(n), n < 1<<60
}

// Starve makes the record of a program that is about to be killed. ok is false where nothing limits it.
func Starve(s *shell.Sys, v shell.Victim) (x OOM, ok bool) {
	m := s.Deps.Machine
	x = OOM{At: s.Now().UTC(), PID: v.PID, UID: v.UID, Name: v.Name, Group: v.Cgroup, CPU: m.Own().Int(fmt.Sprint("oom/cpu/", v.PID), max(m.CPUs, 1))}
	for x.Limited = x.Group; ; x.Limited = path.Dir(x.Limited) {
		if x.Limited == "." || x.Limited == "" {
			return x, false
		}
		if x.Max, ok = limitOf(s.FS.Overlay(), m, x.Limited); ok {
			break
		}
	}
	if !v.Filled && small[v.Name] {
		x.VSZ, x.RSS = max(v.VSZ, v.RSS), v.RSS
	}
	if x.Max > mostMax || x.Max < leastMax { // nothing would have started with less
		return x, false
	}
	x.beside(s, x.Max/2) // at least that much was the program's
	return x, true
}

// small are programs that nobody believes to have had gigabytes. The kernel kills them too, if the memory is that of a file
// which only lives in memory: it belongs to no process, and is gone with the last that had it open.
var small = func() map[string]bool {
	l := map[string]bool{}
	for _, n := range strings.Fields("bash sh dash ash ksh busybox cat tee yes seq head tail cut tr wc ls cp mv rm mkdir touch chmod chown stat find xargs echo printf sleep date env nohup timeout watch nc ncat socat curl wget ping ssh scp sftp sshpass rsync dig host nslookup kill pkill pgrep ps top cmp dd md5sum sha1sum sha256sum base64 od xxd hexdump expr test factor grep egrep fgrep nmap masscan") {
		l[n] = true
	}
	return l
}()

// beside notes what else is in the full group, as far as it has no more than left KiB together.
func (x *OOM) beside(s *shell.Sys, left int64) {
	uids := map[string]int{}
	for _, a := range Accounts(s.Deps.Machine) {
		uids[a.Name] = a.UID
	}
	l, at := s.Cgroups()
	for i, p := range l {
		if p.PID == x.PID || !within(at[i], x.Limited) || p.RSS > left {
			continue
		}
		left -= p.RSS
		x.Tasks = append(x.Tasks, OOMTask{PID: p.PID, UID: uids[p.User], Size: p.VSZ, RSS: p.RSS, Lib: p.Shared(), Name: Name(p)})
	}
	slices.SortFunc(x.Tasks, func(a, b OOMTask) int { return a.PID - b.PID })
	x.Tasks = x.Tasks[max(0, len(x.Tasks)-maxTasks):]
}

// Squeezed is told of what the kernel has killed because somebody set a limit below what a group had, for the logs.
var Squeezed func(s *shell.Sys, x OOM)

// Squeeze is what the kernel does when a group has more than it may from now on: it kills the largest program in it until
// the rest fits. by is what set the limit.
func Squeeze(s *shell.Sys, group, by string, pid int) {
	m := s.Deps.Machine
	most, limited := limitOf(s.FS.Overlay(), m, group)
	if !limited {
		return
	}
	uids := map[string]int{}
	for _, a := range Accounts(m) {
		uids[a.Name] = a.UID
	}
	c := groupsOf(s)
	for range maxSqueezed {
		used := c.charged(group).usage() >> 10
		var big shell.Process
		var at string
		for g, l := range c.procs {
			for _, p := range l {
				if p.PID > 1 && within(g, group) && (p.RSS > big.RSS || p.RSS == big.RSS && p.PID > big.PID) {
					big, at = p, g
				}
			}
		}
		if used <= most || big.PID == 0 {
			return
		}
		c.procs[at] = slices.DeleteFunc(c.procs[at], func(p shell.Process) bool { return p.PID == big.PID })
		x := OOM{At: s.Now().UTC(), PID: big.PID, UID: uids[big.User], Name: Name(big), Group: at, Limited: group, Max: most, Used: used, By: by, ByPID: pid, VSZ: max(big.VSZ, big.RSS), RSS: big.RSS, CPU: m.Own().Int(fmt.Sprint("oom/cpu/", big.PID), max(m.CPUs, 1))}
		for g, l := range c.procs {
			if within(g, group) {
				for _, p := range l {
					x.Tasks = append(x.Tasks, OOMTask{PID: p.PID, UID: uids[p.User], Size: p.VSZ, RSS: p.RSS, Lib: p.Shared(), Name: Name(p)})
				}
			}
		}
		slices.SortFunc(x.Tasks, func(a, b OOMTask) int { return a.PID - b.PID })
		x.Tasks = x.Tasks[max(0, len(x.Tasks)-maxTasks):]
		if Squeezed != nil {
			Squeezed(s, x)
		}
		s.Signal(big.PID, 9)
	}
}

// What somebody has written to the files of a control group is the kernel's, not systemd's, and forgotten at the next start.

// Settings is where the visitor's files keep it.
const (
	Settings    = "cgroups"
	maxSettings = 64
	maxSqueezed = 64
)

type setting struct{ Group, File, Value string }

func settings(o *vfs.Overlay) (l []setting) {
	if b := o.State(Settings); b != nil {
		_ = json.Unmarshal(b, &l)
	}
	return l
}

// set is what somebody has written to a file of a group.
func set(o *vfs.Overlay, group, file string) (v string, ok bool) {
	for _, x := range settings(o) {
		if x.Group == group && x.File == file {
			return x.Value, true
		}
	}
	return "", false
}

// settingLock is for changes of what several sessions may write.
var settingLock sync.Mutex

func change(o *vfs.Overlay, group, file, value string) {
	settingLock.Lock()
	defer settingLock.Unlock()
	l := slices.DeleteFunc(settings(o), func(x setting) bool { return x.Group == group && x.File == file })
	if value != "" {
		l = append(l, setting{group, file, value})
	}
	if b, err := json.Marshal(l[max(0, len(l)-maxSettings):]); err == nil {
		o.SetState(Settings, b)
	}
}

// SystemdLimits has a group be limited as systemd says, whatever somebody wrote to the file.
func SystemdLimits(o *vfs.Overlay, group string) {
	if _, ok := set(o, group, "memory.max"); ok {
		change(o, group, "memory.max", "")
	}
}

// limitOf is what the kernel lets a group have, in KiB. ok is false without a limit.
func limitOf(o *vfs.Overlay, m *identity.Machine, group string) (kb int64, ok bool) {
	if v, is := set(o, group, "memory.max"); is {
		n, err := strconv.ParseInt(v, 10, 64)
		return n >> 10, err == nil // or it is "max"
	}
	kb = MemoryMax(o, m, path.Base(group))
	return kb, kb > 0
}

// within reports whether a control group is another, or below it.
func within(group, above string) bool {
	return above == "" || group == above || strings.HasPrefix(group, above+"/")
}

// Starved lists what the kernel has killed for the visitor, oldest first.
func Starved(o *vfs.Overlay) (l []OOM) {
	if b := o.State(OOMs); b != nil {
		_ = json.Unmarshal(b, &l)
	}
	return l
}

// OOMTakes is how long the kernel and systemd have something to say of one.
const OOMTakes = 20 * time.Millisecond

// gone counts those that Starved has no more, since the machine was started at Boot.
type gone struct {
	Boot   int64
	Groups map[string]counts
}

// counts is what memory.events has.
type counts struct{ Full, Out, Killed int64 }

func oomsBefore(o *vfs.Overlay, m *identity.Machine) map[string]counts {
	var g gone
	if b := o.State(oomsGone); b != nil {
		_ = json.Unmarshal(b, &g)
	}
	if g.Boot != m.Boot.Unix() || g.Groups == nil {
		return map[string]counts{}
	}
	return g.Groups
}

// OOMsBefore is how often each group had been full before the first of Starved, since the machine was started.
func OOMsBefore(o *vfs.Overlay, m *identity.Machine) map[string]int64 {
	l := map[string]int64{}
	for g, n := range oomsBefore(o, m) {
		l[g] = n.Full
	}
	return l
}

// forget counts what is no longer kept.
func forget(o *vfs.Overlay, m *identity.Machine, l []OOM) {
	before := oomsBefore(o, m)
	add := func(g string, n counts) {
		if was, ok := before[g]; ok || len(before) < maxSettings {
			before[g] = counts{was.Full + n.Full, was.Out + n.Out, was.Killed + n.Killed}
		}
	}
	for _, x := range l {
		if !x.At.Before(m.Boot) {
			add(x.Limited, counts{Full: x.fails(m), Out: 1})
			add(x.Group, counts{Killed: 1})
		}
	}
	if b, err := json.Marshal(gone{m.Boot.Unix(), before}); err == nil {
		o.SetState(oomsGone, b)
	}
}

// AddOOM notes one more, and returns when it was: after the last one, whose memory took a while to fill again.
func AddOOM(o *vfs.Overlay, m *identity.Machine, x OOM) time.Time {
	l := Starved(o)
	if len(l) > 0 {
		if free := l[len(l)-1].At.Add(OOMTakes + time.Millisecond); x.At.Before(free) {
			x.At = free
		}
	}
	l = append(l, x)
	if n := len(l) - maxOOMs; n > 0 {
		forget(o, m, l[:n])
		l = l[n:]
	}
	if b, err := json.Marshal(l); err == nil {
		o.SetState(OOMs, b)
	}
	return x.At
}

// tables is how much a process of that many KiB needs for its page tables.
func tables(rss int64) int64 { return (rss/512 + 47) &^ 3 }

// full is what was in the group: the memory of the program, and what the kernel counts.
func (x OOM) full(m *identity.Machine) (rss int64, c charge) {
	jit := func(what string, n int) int64 {
		return int64(m.Own().Int(fmt.Sprint("oom/", what, x.PID, x.At.UnixNano()), n))
	}
	c.tasks = len(x.Tasks) + 1
	c.stack, c.percpu = int64(c.tasks)*16<<10+jit("stack", 4)*16<<10, 1840+jit("percpu", 300)*16
	c.reclaimable, c.slab = 240_000+jit("reclaimable", 180_000)&^7, 420_000+int64(c.tasks)*61_000+jit("slab", 220_000)&^7
	var others int64
	for _, t := range x.Tasks {
		others += t.RSS - t.Lib
		c.tables += tables(t.RSS) << 10
	}
	c.file = jit("file", 40) << 12
	if x.RSS == 0 {
		c.tables += tables(x.Max-others) << 10
		rss = (x.Max - others - (c.kernel()+c.file)>>10 - 60) &^ 3
	} else {
		c.tables += tables(x.RSS) << 10
		rss = x.RSS - shell.Process{RSS: x.RSS}.Shared()
		rest := max(0, max(x.Max, x.Used)-others-rss-(c.kernel()+c.file)>>10-60) &^ 3 << 10
		if c.file += rest; x.Used == 0 {
			c.shmem = rest
		}
	}
	c.anon = (others + rss) << 10
	c.inactive = c.anon * (300 + jit("inactive", 650)) / 1000 &^ 4095
	fails := x.fails(m)
	c.scanned = fails*31 + jit("scan", 9000)
	c.stolen = c.scanned * (40 + jit("steal", 30)) / 100
	c.refault, c.faults, c.major = c.stolen*8/10, c.anon>>12+jit("faults", 60_000)+c.stolen, c.stolen/19
	return rss, c
}

// fails is how often the group had been full before nothing was left to take back.
func (x OOM) fails(m *identity.Machine) int64 {
	if x.Used != 0 {
		return 16 // tries the kernel makes to take something back
	}
	return 38 + int64(m.Own().Int(fmt.Sprint("oom/fails/", x.PID, x.At.UnixNano()), 900))
}

// The places in the kernel that lead to a kill, as this version has them: of a page fault that there is no memory for, and of
// somebody who sets a limit.
const oomHead = ` <TASK>
 dump_stack_lvl+0x76/0xa0
 dump_stack+0x10/0x20
 dump_header+0x49/0x210
 oom_kill_process+0x118/0x280
 out_of_memory+0x103/0x350
 mem_cgroup_out_of_memory+0x145/0x170
`

const oomSet = oomHead + ` memory_max_write+0xf2/0x1a0
 cgroup_file_write+0x8f/0x1c0
 kernfs_fop_write_iter+0x166/0x210
 vfs_write+0x2a4/0x480
 ksys_write+0x73/0x100
 __x64_sys_write+0x19/0x30
 x64_sys_call+0x7e/0x25a0
 do_syscall_64+0x7f/0x180
 entry_SYSCALL_64_after_hwframe+0x78/0x80`

const oomTrace = oomHead + ` try_charge_memcg+0x6d6/0x7d0
 ? vma_alloc_folio+0x7a/0xd0
 __mem_cgroup_charge+0x45/0xc0
 do_anonymous_page+0xb2/0x430
 handle_pte_fault+0x1cb/0x1d0
 __handle_mm_fault+0x654/0x790
 handle_mm_fault+0x18a/0x380
 do_user_addr_fault+0x1f5/0x670
 exc_page_fault+0x83/0x1b0
 asm_exc_page_fault+0x27/0x30`

// The levels of the kernel's messages.
const (
	kernError, kernWarning, kernNotice, kernInfo = 3, 4, 5, 6
)

// Kernel is what the kernel says of it, on a machine that was started at m.Boot. failed is how often the group had been
// full by then.
func (x OOM) Kernel(m *identity.Machine, failed int64) (l []KernelLine) {
	at := x.At.Sub(m.Boot).Seconds()
	level := kernWarning
	say := func(f string, a ...any) {
		at += float64(3+m.Own().Int(fmt.Sprint("oom/line/", x.PID, len(l)), 9)) / 1e6
		l = append(l, KernelLine{At: at, Text: fmt.Sprintf(f, a...), Level: level})
	}
	lines := func(s string) {
		for t := range strings.Lines(s) {
			say("%s", strings.TrimSuffix(t, "\n"))
		}
	}
	rss, c := x.full(m)
	me := OOMTask{PID: x.PID, UID: x.UID, Size: rss + rss/40&^3 + 14_300 + int64(x.PID%97)*36, RSS: rss, Name: x.Name}
	me.Lib = 1400 + int64(m.Own().Int(fmt.Sprint("oom/shared/", x.PID), 700))*4 // it was charged to whoever read the libraries first
	if x.RSS != 0 {
		me.Size, me.Lib = x.VSZ, x.RSS-rss
	}
	me.RSS += me.Lib
	fw := FirmwareOf(m)
	taint := "Not tainted"
	if n, _ := strconv.Atoi(Sysctls(m)["kernel.tainted"]); n == 1<<12|1<<13 {
		taint = "Tainted: G           OE     "
	}
	build, _, _ := strings.Cut(KernelBuild, " ")
	by, pid, trace := x.Name, x.PID, oomTrace
	if x.By != "" {
		by, pid, trace = x.By, x.ByPID, oomSet
	}
	say("%s invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0", by)
	say("CPU: %d PID: %d Comm: %s %s %s %s", x.CPU, pid, by, taint, m.Versions.Kernel, build)
	say("Hardware name: %s %s/%s, BIOS %s %s", strings.TrimSuffix(fw.Vendor, "."), fw.Product, fw.Product, fw.BIOS, fw.BIOSDate)
	say("Call Trace:")
	lines(trace)
	r := func(what string, base uint64, bits int) uint64 {
		return base + uint64(m.Own().Int(fmt.Sprint("oom/", what, x.PID, x.At.UnixNano()), 1<<bits))
	}
	lib, heap, stack := r("libc", 0x7a10_0000_0000>>12, 27)<<12, r("heap", 0x7a00_0000_0000>>12, 24)<<12, r("stack", 0x7ffc_0000_0000>>4, 28)<<4
	ip, size := lib+0x188a00+r("ip", 0, 10), r("size", 1<<20, 22)&^15
	say("RIP: 0033:0x%x", ip)
	say("Code: Unable to access opcode bytes at 0x%x.", ip-0x2a)
	say("RSP: 002b:%016x EFLAGS: 00010206", stack+8)
	say("RAX: %016x RBX: %016x RCX: %016x", heap, size, size&^4095)
	say("RDX: %016x RSI: %016x RDI: %016x", size, r("rsi", 0x5f00_0000_0000>>4, 30)<<4, heap+size&^4095)
	say("RBP: %016x R08: %016x R09: %016x", stack+0x90, heap, 0)
	say("R10: %016x R11: %016x R12: %016x", 0x22, 0x246, r("r12", 0x5f00_0000_0000>>4, 30)<<4)
	say("R13: %016x R14: %016x R15: %016x", size+0x20, heap, 0)
	say(" </TASK>")
	level = kernInfo
	say("memory: usage %dkB, limit %dkB, failcnt %d", max(x.Used, x.Max), x.Max, failed)
	say("swap: usage 0kB, limit 9007199254740988kB, failcnt 0")
	say("Memory cgroup stats for /%s:", x.Limited)
	lines(c.stat())
	say("Tasks state (memory values in pages):")
	say("[  pid  ]   uid  tgid total_vm      rss rss_anon rss_file rss_shmem pgtables_bytes swapents oom_score_adj name")
	all := append(slices.Clone(x.Tasks), me)
	slices.SortFunc(all, func(a, b OOMTask) int { return a.PID - b.PID })
	for _, t := range all {
		say("[%7d] %5d %5d %8d %8d %8d %8d %9d %8d %8d         %5d %s", t.PID, t.UID, t.PID, t.Size/4, t.RSS/4, (t.RSS-t.Lib)/4, t.Lib/4, 0, tables(t.RSS)<<10, 0, 0, t.Name)
	}
	set := strings.Split(x.Limited, "/")
	say("oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=%s,mems_allowed=0-1,oom_memcg=/%s,task_memcg=/%s,task=%s,pid=%d,uid=%d", set[pick(set[0] == "user.slice", 0, len(set)-1)], x.Limited, x.Group, x.Name, x.PID, x.UID)
	level = kernError
	say("Memory cgroup out of memory: Killed process %d (%s) total-vm:%dkB, anon-rss:%dkB, file-rss:%dkB, shmem-rss:0kB, UID:%d pgtables:%dkB oom_score_adj:0", x.PID, x.Name, me.Size, rss, me.Lib, me.UID, tables(me.RSS))
	return l
}

// OOMLog is the kernel's log since it was started, of what it has killed for the visitor. before is what OOMsBefore gives.
func OOMLog(m *identity.Machine, all []OOM, before map[string]int64) (l []KernelLine) {
	failed := maps.Clone(before)
	for _, x := range all {
		if x.At.Before(m.Boot) {
			continue
		}
		failed[x.Limited] += x.fails(m)
		l = append(l, x.Kernel(m, failed[x.Limited])...)
	}
	return l
}

// OOMJournal is the same as the journal has it, with what systemd says of the unit, from one time to another.
func OOMJournal(m *identity.Machine, all []OOM, before map[string]int64, from, to time.Time) (l []LogLine) {
	failed := map[string]int64{}
	var boot time.Time
	for _, x := range all {
		n := *m
		if n.Boot = StartedAt(m, x.At); !n.Boot.Equal(boot) {
			boot, failed = n.Boot, map[string]int64{}
			if boot.Equal(m.Boot) {
				failed = maps.Clone(before)
			}
		}
		if failed[x.Limited] += x.fails(m); x.At.After(to) || x.At.Add(OOMTakes).Before(from) {
			continue // it is a hundred lines to write
		}
		for _, k := range x.Kernel(&n, failed[x.Limited]) {
			l = append(l, k.logged(&n))
		}
		leaf := path.Base(x.Group)
		unit, is := strings.CutSuffix(leaf, ".service")
		l = append(l, LogLine{At: x.At.Add(time.Duration(2100+m.Own().Int(fmt.Sprint("oom/systemd/", x.PID), 5000)) * time.Microsecond), Unit: pick(is, unit, "init"), Prog: "systemd", PID: 1, Level: kernNotice,
			Text: leaf + ": A process of this unit has been killed by the OOM killer."})
	}
	return slices.DeleteFunc(l, func(x LogLine) bool { return x.At.Before(from) || x.At.After(to) })
}
