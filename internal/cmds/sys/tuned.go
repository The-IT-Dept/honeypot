package sys

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { shell.Kernel, shell.Tuned = kernelFile, tuned }

// kernelFile is what /proc has for a source beside what the machine itself does.
func kernelFile(s *shell.Sys, name string) func(time.Time) []byte {
	p := &shell.Proc{Sys: s}
	m := s.Deps.Machine
	switch name {
	case "meminfo":
		return func(now time.Time) []byte { return world.ProcMemInfo(m, now, hugeOf(p)) }
	case "modules":
		return func(time.Time) []byte { return []byte(world.ProcModules(modules(p))) }
	case "loadavg":
		return func(now time.Time) []byte {
			l := loadOf(p)
			return fmt.Appendf(nil, "%.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], 9+now.Second()%4+int(max(0, l[0]-telemetry.LoadAt(m, now)[0])), len(p.Procs.List())*3+411, telemetry.PIDAt(m, now))
		}
	}
	return nil
}

// memoryAt is the memory of the machine without what the visitor had set aside.
func memoryAt(p *shell.Proc, now time.Time) telemetry.Memory {
	return telemetry.MemoryAt(p.Deps.Machine, now).Without(hugeOf(p).KB())
}

const (
	hugeAll  = "/sys/kernel/mm/hugepages/hugepages-"
	hugeNode = "/sys/devices/system/node/node"
	hugeProc = "/proc/sys/vm/nr_hugepages"
)

func hugeFile(node int, size string) string {
	return hugeNode + strconv.Itoa(node) + "/hugepages/hugepages-" + size + "kB/"
}

func kernelNumber(fs *vfs.FS, file string) (int64, bool) {
	b, err := fs.ReadFile(file)
	n, bad := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return max(0, n), err == nil && bad == nil && n >= 0
}

func hugeOf(p *shell.Proc) (h world.Huge) {
	fs := p.FS.Overlay().As(0, 0)
	h.Small, _ = kernelNumber(fs, hugeAll+"2048kB/free_hugepages")
	h.Large, _ = kernelNumber(fs, hugeAll+"1048576kB/free_hugepages")
	return h
}

// tuned does what the kernel does when a number of large pages is written: it gives each of the two nodes its part, as
// many as there is memory for, and has it in all the files that tell of them. Miners write one and read another.
func tuned(s *shell.Sys, file string) {
	fs := s.FS.Overlay().As(0, 0)
	size, kb := "2048", int64(2048)
	if strings.Contains(file, "hugepages-1048576kB/") {
		size, kb = "1048576", 1<<20
	}
	if file != hugeProc && !strings.HasPrefix(file, hugeAll) && !strings.HasPrefix(file, hugeNode) || !strings.Contains(file[strings.LastIndexByte(file, '/'):], "/nr_hugepages") {
		return
	}
	var have [2]int64
	for i := range have {
		have[i], _ = kernelNumber(fs, hugeFile(i, size)+"free_hugepages")
	}
	if n, ok := kernelNumber(fs, file); ok {
		h := hugeOf(&shell.Proc{Sys: s})
		room := (telemetry.MemoryAt(s.Deps.Machine, s.Now()).Free*9/10-h.KB())/kb + have[0] + have[1]
		if rest, one := strings.CutPrefix(file, hugeNode); one {
			i := 0
			if strings.HasPrefix(rest, "1") {
				i = 1
			}
			have[i] = min(n, max(0, room-have[1-i]))
		} else {
			n = min(n, max(0, room))
			have = [2]int64{(n + 1) / 2, n / 2}
		}
	}
	put := func(f string, n int64) { _ = fs.WriteFile(f, []byte(strconv.FormatInt(n, 10)+"\n"), 0o644) }
	for i, n := range have {
		put(hugeFile(i, size)+"nr_hugepages", n)
		put(hugeFile(i, size)+"free_hugepages", n)
	}
	all := have[0] + have[1]
	for _, k := range []string{"nr_hugepages", "nr_hugepages_mempolicy", "free_hugepages"} {
		put(hugeAll+size+"kB/"+k, all)
	}
	if size == "2048" {
		put(hugeProc, all)
	}
}
