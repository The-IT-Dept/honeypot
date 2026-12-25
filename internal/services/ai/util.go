package ai

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func itoa(n int) string { return strconv.Itoa(n) }

const alnum = web.Alnum

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

// job is the machine's GPU job as this source has left it.
func job(r *web.Req) box.Job { return box.JobOf(r.Deps, r.Sess.Src.Addr(), r.Now) }

func gpus(r *web.Req) []telemetry.GPU { return job(r).GPUs(r.M, r.Now) }

// published is for an App that runs in one of the machine's containers: it answers on port while that does.
func published(d svc.Deps, port uint16) func(netip.Addr) bool {
	return func(src netip.Addr) bool { return box.Answers(d, src, port, time.Now()) }
}

// gpuMemory is the first GPU's memory in bytes, total and free.
func gpuMemory(r *web.Req) (total, free int64) {
	g := gpus(r)[0]
	total = int64(r.M.GPUMemMiB) << 20
	return total, total - int64(g.MemUsedMiB)<<20
}

// ramBytes is the machine's memory in bytes, total and free.
func ramBytes(r *web.Req) (total, free int64) {
	x := telemetry.MemoryAt(r.M, r.Now)
	return x.Total << 10, x.Available << 10
}

// aiohttpAllow is the Allow header of aiohttp: the methods in order, and HEAD wherever GET is.
func aiohttpAllow(r *web.Req) string {
	l := strings.Split(r.Allowed(), ",")
	if slices.Contains(l, "GET") {
		l = append(l, "HEAD")
	}
	slices.Sort(l)
	return strings.Join(slices.Compact(l), ",")
}
