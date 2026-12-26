package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// cgroup is the directory of the control group that this process is in, or empty where there is none to be seen: on
// another system, without /sys, or with the old hierarchy.
func cgroup(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup")) //nolint:gosec // root is / but in tests
	if err != nil {
		return ""
	}
	for l := range bytes.Lines(b) {
		if at, ok := strings.CutPrefix(strings.TrimSpace(string(l)), "0::"); ok {
			for _, d := range []string{path.Clean("/" + at), "/"} { // a container sees its own as the root, or not, by how it was started
				d = filepath.Join(root, "sys/fs/cgroup", filepath.FromSlash(d))
				if _, err := os.Stat(filepath.Join(d, "memory.current")); err == nil {
					return d
				}
			}
		}
	}
	return ""
}

// kernelMemory says how much a control group has in use, without what the kernel can take back at once, and from how much
// on it is slowed down or killed. Both are 0 if that is not known, or there is no limit.
func kernelMemory(dir string) (used, most int64) {
	number := func(name string) int64 {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // below /sys/fs/cgroup
		if err != nil {
			return 0
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64) // "max" is none
		return n
	}
	for _, name := range []string{"memory.high", "memory.max"} {
		if n := number(name); n > 0 && (most == 0 || n < most) {
			most = n
		}
	}
	if most == 0 {
		return 0, 0
	}
	if used = number("memory.current"); used > most/100*75 { // what follows costs the kernel more
		b, _ := os.ReadFile(filepath.Join(dir, "memory.stat")) //nolint:gosec // as above
		for l := range bytes.Lines(b) {
			if k, v, ok := strings.Cut(strings.TrimSpace(string(l)), " "); ok && (k == "active_file" || k == "inactive_file") {
				n, _ := strconv.ParseInt(v, 10, 64)
				used -= n
			}
		}
	}
	return max(used, 0), most
}

const (
	idleFiles    = 5 * time.Minute  // for how long nobody must have looked at a visitor's files for them to go to the disk early
	idleMachines = 15 * time.Minute // and at any on a machine for that to be let go of
)

// press looks after the memory of the process until ctx ends.
func press(ctx context.Context, d svc.Deps, log *slog.Logger) {
	rest := func(idle time.Duration, need int64) int64 { return d.Homes.Rest(idle, max(0, d.Homes.Bytes()-need)) }
	safely := func(f func() int64) (freed int64) { // a fault of ours in there is no reason for everything to end
		defer func() {
			if p := recover(); p != nil {
				log.Error("could not make room in memory", "panic", p, "stack", string(debug.Stack()))
			}
		}()
		return f()
	}
	p := &budget.Press{
		Idle: func(need int64) int64 { return safely(func() int64 { return rest(idleFiles, need) }) },
		Hard: func(need int64) int64 {
			return safely(func() int64 {
				world.Unlay()
				shell.Rest(20 * time.Second)
				freed := rest(idleFiles, need)
				if freed < need {
					freed += rest(30*time.Second, need-freed)
				}
				d.Homes.Lie(2 * time.Minute)
				return freed
			})
		},
		Told: func(s budget.Pressed) {
			const mb = 1 << 20
			l := []any{"alive MiB", s.Alive / mb, "limit MiB", s.Limit / mb, "in use by the kernel's count MiB", s.Used / mb, "of MiB", s.Most / mb, "collections take percent", int(100 * s.Collections), "freed MiB", s.Freed / mb}
			if s.Over {
				log.Info("there is memory to spare again", l...)
				return
			}
			log.Warn("memory is short: idle visitors' files are on the disk only, and large new things are refused", l...)
		},
	}
	if dir := cgroup("/"); dir != "" {
		p.Kernel = func() (used, most int64) { return kernelMemory(dir) }
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				safely(func() int64 { d.Homes.Lie(idleMachines); return 0 })
			}
		}
	}()
	p.Run(ctx)
}
